param(
    [int]$Port = $(if ($env:PORT) { [int]$env:PORT } else { 8080 }),
    [switch]$SecureCookies,
    [switch]$DisableRegistration,
    [switch]$ResetAdminPassword,
    [string]$StoragePath = $env:LMS_STORAGE_PATH,
    [string]$BootstrapPasswordFile,
    [string]$BootstrapPassword = $env:LMS_BOOTSTRAP_PASSWORD
)

$ErrorActionPreference = 'Stop'
$script:OnWindows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
if ($ResetAdminPassword) {
    if (-not $script:OnWindows) { throw 'Administrator password reset is supported only on Windows.' }
    if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
        throw "Stop the portal server on port $Port before resetting the administrator password."
    }
}
$script:UseDpapi = $script:OnWindows -and [string]::IsNullOrWhiteSpace($env:LMS_ENCRYPTION_KEY)
if ($script:UseDpapi) {
    Add-Type -AssemblyName System.Security
}
elseif ([string]::IsNullOrWhiteSpace($env:LMS_ENCRYPTION_KEY)) {
    throw 'LMS_ENCRYPTION_KEY is required for encrypted storage outside Windows.'
}
if ($script:OnWindows -and -not ('LmsAtomicFile' -as [type])) {
    Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class LmsAtomicFile {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool MoveFileEx(string existingFileName, string newFileName, int flags);
}
'@
}
$script:Root = $PSScriptRoot
$script:StorageRoot = if ($StoragePath) { [IO.Path]::GetFullPath($StoragePath) } else { $script:Root }
$script:UploadRoot = Join-Path $script:StorageRoot 'uploads'
$script:DatabaseRoot = Join-Path $script:StorageRoot 'database'
$script:DataPath = Join-Path $script:StorageRoot 'data.json'
$script:DatabasePath = Join-Path $script:DatabaseRoot 'portal.sqlite3'
$script:SqliteBridgePath = Join-Path $script:Root 'scripts\sqlite-state.js'
$script:LegacyPlaintext = $false
if ($ResetAdminPassword -and -not (Test-Path -LiteralPath $script:DatabasePath -PathType Leaf) -and -not (Test-Path -LiteralPath $script:DataPath -PathType Leaf)) {
    throw "Application data was not found at $script:DatabasePath or $script:DataPath. Refusing to create a new portal store."
}
$script:Sessions = @{}
$script:MfaChallenges = @{}
$script:LoginFailures = @{}
$script:RequestCounts = @{}
$script:SessionLifetime = [TimeSpan]::FromHours(8)
$script:MaxRequestBytes = 15MB
$script:CookieSecurity = if ($SecureCookies -or $env:LMS_SECURE_COOKIES -eq 'true') { '; Secure' } else { '' }
$script:EncryptionEntropy = [Text.Encoding]::UTF8.GetBytes('OurUniversityLearningPortal.Data.v1')
$script:UploadEntropy = [Text.Encoding]::UTF8.GetBytes('OurUniversityLearningPortal.Upload.v1')
$script:DataFormatMarker = [Text.Encoding]::ASCII.GetBytes('LMSD1')
$bootstrapAdminPassword = if ($BootstrapPassword) { $BootstrapPassword } else { 'macdo777' }
if ($BootstrapPassword -and $BootstrapPassword.Length -lt 12) { throw 'The bootstrap administrator password must contain at least 12 characters.' }
if (-not $script:UseDpapi) {
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try { $script:EncryptionKey = $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($env:LMS_ENCRYPTION_KEY)) }
    finally { $sha256.Dispose() }
}
if ($BootstrapPasswordFile) {
    if (-not (Test-Path -LiteralPath $BootstrapPasswordFile -PathType Leaf)) {
        throw "The bootstrap password file was not found: $BootstrapPasswordFile"
    }
    $bootstrapAdminPassword = (Get-Content -LiteralPath $BootstrapPasswordFile -Raw).Trim()
    if ($bootstrapAdminPassword.Length -lt 12) { throw 'The bootstrap administrator password must contain at least 12 characters.' }
}

function Set-PrivateAcl([string]$Path, [switch]$Directory) {
    if (-not $script:OnWindows) {
        $mode = if ($Directory) { '700' } else { '600' }
        & chmod $mode -- $Path
        if ($LASTEXITCODE -ne 0) { throw "Could not restrict permissions on $Path." }
        return
    }
    $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $rights = if ($Directory) { '(OI)(CI)(F)' } else { '(F)' }
    $arguments = @($Path, '/inheritance:r', '/grant:r', ('*' + $currentSid + ':' + $rights), ('*S-1-5-18:' + $rights), ('*S-1-5-32-544:' + $rights))
    & icacls.exe @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict permissions on $Path." }
    if ($Directory) {
        foreach ($file in Get-ChildItem -LiteralPath $Path -File -Recurse) {
            Set-PrivateAcl $file.FullName
        }
    }
}

New-Item -ItemType Directory -Path $script:StorageRoot -Force | Out-Null
New-Item -ItemType Directory -Path $script:UploadRoot -Force | Out-Null
New-Item -ItemType Directory -Path $script:DatabaseRoot -Force | Out-Null
if (-not $script:OnWindows -or $StoragePath) { Set-PrivateAcl $script:StorageRoot -Directory }
Set-PrivateAcl $script:UploadRoot -Directory
Set-PrivateAcl $script:DatabaseRoot -Directory

function Protect-PortalBytes([byte[]]$PlainBytes, [byte[]]$Purpose) {
    if ($script:UseDpapi) {
        $protectedBytes = [Security.Cryptography.ProtectedData]::Protect($PlainBytes, $Purpose, [Security.Cryptography.DataProtectionScope]::CurrentUser)
        return ,$protectedBytes
    }
    $nonce = New-Object byte[] 12
    $tag = New-Object byte[] 16
    $cipherBytes = New-Object byte[] $PlainBytes.Length
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($nonce) }
    finally { $random.Dispose() }
    $aes = [Security.Cryptography.AesGcm]::new($script:EncryptionKey, 16)
    try { $aes.Encrypt($nonce, $PlainBytes, $cipherBytes, $tag, $Purpose) }
    finally { $aes.Dispose() }
    $protectedBytes = New-Object byte[] ($nonce.Length + $tag.Length + $cipherBytes.Length)
    [Array]::Copy($nonce, 0, $protectedBytes, 0, $nonce.Length)
    [Array]::Copy($tag, 0, $protectedBytes, $nonce.Length, $tag.Length)
    [Array]::Copy($cipherBytes, 0, $protectedBytes, $nonce.Length + $tag.Length, $cipherBytes.Length)
    return ,$protectedBytes
}

function Unprotect-PortalBytes([byte[]]$ProtectedBytes, [byte[]]$Purpose) {
    if ($script:UseDpapi) {
        $plainBytes = [Security.Cryptography.ProtectedData]::Unprotect($ProtectedBytes, $Purpose, [Security.Cryptography.DataProtectionScope]::CurrentUser)
        return ,$plainBytes
    }
    if ($ProtectedBytes.Length -lt 28) { throw 'Encrypted data is truncated.' }
    $nonce = New-Object byte[] 12
    $tag = New-Object byte[] 16
    $cipherLength = $ProtectedBytes.Length - $nonce.Length - $tag.Length
    $cipherBytes = New-Object byte[] $cipherLength
    [Array]::Copy($ProtectedBytes, 0, $nonce, 0, $nonce.Length)
    [Array]::Copy($ProtectedBytes, $nonce.Length, $tag, 0, $tag.Length)
    [Array]::Copy($ProtectedBytes, $nonce.Length + $tag.Length, $cipherBytes, 0, $cipherLength)
    $plainBytes = New-Object byte[] $cipherLength
    $aes = [Security.Cryptography.AesGcm]::new($script:EncryptionKey, 16)
    try { $aes.Decrypt($nonce, $cipherBytes, $tag, $plainBytes, $Purpose) }
    finally { $aes.Dispose() }
    return ,$plainBytes
}

function New-PasswordHash([string]$Password) {
    $salt = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($salt)
    $derive = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($Password, $salt, 120000)
    $hash = $derive.GetBytes(32)
    $derive.Dispose()
    return ([Convert]::ToBase64String($salt) + ':' + [Convert]::ToBase64String($hash))
}

function Test-Password([string]$Password, [string]$StoredHash) {
    if (-not $StoredHash -or $StoredHash -notmatch ':') { return $false }
    $parts = $StoredHash.Split(':')
    $salt = [Convert]::FromBase64String($parts[0])
    $expected = [Convert]::FromBase64String($parts[1])
    $derive = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($Password, $salt, 120000)
    $actual = $derive.GetBytes(32)
    $derive.Dispose()
    $difference = 0
    for ($i = 0; $i -lt $expected.Length; $i++) {
        $difference = $difference -bor ($expected[$i] -bxor $actual[$i])
    }
    return ($difference -eq 0)
}

function Invoke-SqliteState([string]$Action, [byte[]]$Payload) {
    $node = Get-Command node.exe -ErrorAction SilentlyContinue
    if (-not $node) { throw 'Node.js 22.5 or newer is required for SQLite storage. Install Node.js and restart the portal.' }
    if (-not (Test-Path -LiteralPath $script:SqliteBridgePath -PathType Leaf)) {
        throw "The SQLite storage helper is missing: $script:SqliteBridgePath"
    }
    if ($Action -eq 'write') {
        if ($null -eq $Payload -or $Payload.Length -eq 0) { throw 'Refusing to persist an empty SQLite state payload.' }
        $encoded = [Convert]::ToBase64String($Payload)
        $output = $encoded | & $node.Source --disable-warning=ExperimentalWarning $script:SqliteBridgePath $Action $script:DatabasePath 2>&1
    }
    else {
        $output = & $node.Source --disable-warning=ExperimentalWarning $script:SqliteBridgePath $Action $script:DatabasePath 2>&1
    }
    if ($LASTEXITCODE -ne 0) { throw "SQLite $Action failed: $($output -join ' ')" }
    return [string]($output -join '')
}

function Save-State {
    $json = ConvertTo-Json -InputObject $script:State -Depth 100
    $plainBytes = [Text.Encoding]::UTF8.GetBytes($json)
    $protectedBytes = Protect-PortalBytes $plainBytes $script:EncryptionEntropy
    $output = New-Object byte[] ($script:DataFormatMarker.Length + $protectedBytes.Length)
    [Array]::Copy($script:DataFormatMarker, 0, $output, 0, $script:DataFormatMarker.Length)
    [Array]::Copy($protectedBytes, 0, $output, $script:DataFormatMarker.Length, $protectedBytes.Length)
    [void](Invoke-SqliteState 'write' $output)
    Set-PrivateAcl $script:DatabasePath

    if ($script:LegacyPlaintext) {
        $legacyPath = $script:DataPath + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
        [IO.File]::WriteAllBytes($legacyPath, $output)
        Set-PrivateAcl $legacyPath
        $moveFlags = 0x8
        if ([IO.File]::Exists($script:DataPath)) { $moveFlags = $moveFlags -bor 0x1 }
        if ($script:OnWindows) {
            if (-not [LmsAtomicFile]::MoveFileEx($legacyPath, $script:DataPath, $moveFlags)) {
                $errorCode = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
                throw "SQLite data was saved, but legacy plaintext could not be replaced with its encrypted snapshot (Windows error $errorCode)."
            }
        }
        else {
            [IO.File]::Move($legacyPath, $script:DataPath, $true)
        }
        Set-PrivateAcl $script:DataPath
        $script:LegacyPlaintext = $false
    }
}

if (Test-Path -LiteralPath $script:DatabasePath -PathType Leaf) {
    $encodedState = Invoke-SqliteState 'read' $null
    if ($encodedState) {
        $storedBytes = [Convert]::FromBase64String($encodedState)
    }
    elseif (Test-Path -LiteralPath $script:DataPath -PathType Leaf) {
        $storedBytes = [IO.File]::ReadAllBytes($script:DataPath)
        $legacyProtected = $storedBytes.Length -gt $script:DataFormatMarker.Length -and [Text.Encoding]::ASCII.GetString($storedBytes, 0, $script:DataFormatMarker.Length) -eq 'LMSD1'
        $script:LegacyPlaintext = -not $legacyProtected
        if ($legacyProtected) { [void](Invoke-SqliteState 'write' $storedBytes) }
    }
    else {
        throw "SQLite database $script:DatabasePath contains no application state."
    }
}
elseif (Test-Path -LiteralPath $script:DataPath -PathType Leaf) {
    $storedBytes = [IO.File]::ReadAllBytes($script:DataPath)
    $legacyProtected = $storedBytes.Length -gt $script:DataFormatMarker.Length -and [Text.Encoding]::ASCII.GetString($storedBytes, 0, $script:DataFormatMarker.Length) -eq 'LMSD1'
    $script:LegacyPlaintext = -not $legacyProtected
    if ($legacyProtected) { [void](Invoke-SqliteState 'write' $storedBytes) }
}
else {
    $storedBytes = $null
}

if ($null -ne $storedBytes) {
    $isProtected = $storedBytes.Length -gt $script:DataFormatMarker.Length
    if ($isProtected) {
        for ($i = 0; $i -lt $script:DataFormatMarker.Length; $i++) {
            if ($storedBytes[$i] -ne $script:DataFormatMarker[$i]) { $isProtected = $false; break }
        }
    }
    if ($isProtected) {
        $protectedBytes = New-Object byte[] ($storedBytes.Length - $script:DataFormatMarker.Length)
        [Array]::Copy($storedBytes, $script:DataFormatMarker.Length, $protectedBytes, 0, $protectedBytes.Length)
        $plainBytes = Unprotect-PortalBytes $protectedBytes $script:EncryptionEntropy
        $jsonText = [Text.Encoding]::UTF8.GetString($plainBytes)
    }
    else {
        $jsonText = [Text.Encoding]::UTF8.GetString($storedBytes)
    }
    if ($jsonText.Length -gt 0 -and $jsonText[0] -eq [char]0xFEFF) { $jsonText = $jsonText.Substring(1) }
    $script:State = $jsonText | ConvertFrom-Json
    $needsSave = -not $isProtected
    if (-not $isProtected) {
        foreach ($account in @($script:State.lecturers) + @($script:State.learners)) {
            if (-not $account.PSObject.Properties['mustChangePassword']) {
                $account | Add-Member -NotePropertyName mustChangePassword -NotePropertyValue $true
            }
        }
    }
    foreach ($name in @('lecturers', 'learners', 'courses', 'enrollments', 'topics', 'resources', 'cats', 'attempts', 'activeAttempts', 'discussions', 'integrityEvents', 'redoApprovals', 'enrollmentRequests', 'assignments', 'assignmentSubmissions', 'courseEvents', 'questionBanks', 'auditEvents')) {
        if ($null -eq $script:State.$name) {
            $script:State | Add-Member -NotePropertyName $name -NotePropertyValue @()
            $needsSave = $true
        }
    }
    if ($null -eq $script:State.admin) {
        $newAdmin = [pscustomobject]@{ username = 'admin'; passwordHash = (New-PasswordHash $bootstrapAdminPassword); name = 'System Administrator'; mustChangePassword = $true }
        if ($script:State.PSObject.Properties['admin']) { $script:State.admin = $newAdmin }
        else { $script:State | Add-Member -NotePropertyName admin -NotePropertyValue $newAdmin }
        $needsSave = $true
    }
    $accountsToMigrate = @(@($script:State.lecturers) + @($script:State.learners) + @($script:State.admin) | Where-Object { $null -ne $_ })
    foreach ($account in $accountsToMigrate) {
        foreach ($property in @(
            @{ Name = 'mfaEnabled'; Value = $false },
            @{ Name = 'mfaSecret'; Value = $null },
            @{ Name = 'mfaPendingSecret'; Value = $null }
        )) {
            if (-not $account.PSObject.Properties[$property.Name]) {
                $account | Add-Member -NotePropertyName $property.Name -NotePropertyValue $property.Value
                $needsSave = $true
            }
        }
    }
    if ($needsSave -and -not $ResetAdminPassword) { Save-State }
    if ($BootstrapPasswordFile -and (Test-Path -LiteralPath $BootstrapPasswordFile)) {
        Remove-Item -LiteralPath $BootstrapPasswordFile -Force
    }
}
else {
    $script:State = [pscustomobject]@{
        admin = [pscustomobject]@{ username = 'admin'; passwordHash = (New-PasswordHash $bootstrapAdminPassword); name = 'System Administrator'; mustChangePassword = $true; mfaEnabled = $false; mfaSecret = $null; mfaPendingSecret = $null }
        lecturers = @()
        learners = @()
        courses = @()
        enrollments = @()
        topics = @()
        resources = @()
        cats = @()
        attempts = @()
        activeAttempts = @()
        discussions = @()
        integrityEvents = @()
        redoApprovals = @()
        enrollmentRequests = @()
        assignments = @()
        assignmentSubmissions = @()
        courseEvents = @()
        questionBanks = @()
        auditEvents = @()
    }
    Save-State
    if ($BootstrapPasswordFile -and (Test-Path -LiteralPath $BootstrapPasswordFile)) {
        Remove-Item -LiteralPath $BootstrapPasswordFile -Force
    }
}

if ($ResetAdminPassword) {
    $securePassword = $null
    $secureConfirmation = $null
    $passwordPointer = [IntPtr]::Zero
    $confirmationPointer = [IntPtr]::Zero
    $plainPassword = $null
    $plainConfirmation = $null
    try {
        $securePassword = Read-Host -Prompt 'New admin password (12 to 1024 characters)' -AsSecureString
        $secureConfirmation = Read-Host -Prompt 'Confirm new admin password' -AsSecureString
        if ($securePassword.Length -lt 12 -or $securePassword.Length -gt 1024) {
            throw 'The administrator password must contain between 12 and 1024 characters.'
        }
        $passwordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
        $confirmationPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureConfirmation)
        $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPointer)
        $plainConfirmation = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($confirmationPointer)
        if ($plainPassword -cne $plainConfirmation) { throw 'The passwords do not match. No changes were saved.' }
        $script:State.admin.passwordHash = New-PasswordHash $plainPassword
        if ($script:State.admin.PSObject.Properties['mustChangePassword']) {
            $script:State.admin.mustChangePassword = $true
        }
        else {
            $script:State.admin | Add-Member -NotePropertyName mustChangePassword -NotePropertyValue $true
        }
        Save-State
    }
    finally {
        if ($passwordPointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPointer) }
        if ($confirmationPointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($confirmationPointer) }
        if ($securePassword) { $securePassword.Dispose() }
        if ($secureConfirmation) { $secureConfirmation.Dispose() }
        $plainPassword = $null
        $plainConfirmation = $null
    }
    Write-Host 'Administrator password reset. Sign in as admin; you will be asked to choose a new password.'
    return
}

function New-Response($Body, [int]$Status = 200) {
    return @{ status = $Status; body = $Body; contentType = 'application/json; charset=utf-8' }
}

function Get-SessionUser($Request) {
    $cookie = $Request.Cookies['lms_session']
    if ($null -eq $cookie) { return $null }
    $key = $cookie.Value
    if ($script:Sessions.ContainsKey($key)) {
        $session = $script:Sessions[$key]
        if ([DateTime]::UtcNow -gt $session.expiresAt) {
            $script:Sessions.Remove($key)
            return $null
        }
        $session.expiresAt = [DateTime]::UtcNow.Add($script:SessionLifetime)
        return $session
    }
    return $null
}

function Get-PublicSessionUser($User) {
    if (-not $User) { return $null }
    return [pscustomobject]@{
        id = $User.id
        name = $User.name
        role = $User.role
        username = $User.username
        mustChangePassword = [bool]$User.mustChangePassword
    }
}

function Get-ClientAddress($Request) {
    return [string]$Request.RemoteEndPoint.Address
}

function Test-LoginAllowed($Request, [string]$Username) {
    $key = (Get-ClientAddress $Request) + '|' + $Username.ToLowerInvariant()
    $now = [DateTime]::UtcNow
    $attempts = @($script:LoginFailures[$key] | Where-Object { $_ -gt $now.AddMinutes(-15) })
    $script:LoginFailures[$key] = $attempts
    return ($attempts.Count -lt 10)
}

function Add-LoginFailure($Request, [string]$Username) {
    $key = (Get-ClientAddress $Request) + '|' + $Username.ToLowerInvariant()
    $script:LoginFailures[$key] = @($script:LoginFailures[$key]) + @([DateTime]::UtcNow)
}

function Clear-LoginFailures($Request, [string]$Username) {
    $key = (Get-ClientAddress $Request) + '|' + $Username.ToLowerInvariant()
    $script:LoginFailures.Remove($key)
}

function Get-Course([string]$CourseId) {
    return $script:State.courses | Where-Object { $_.id -eq $CourseId } | Select-Object -First 1
}

function Get-Account($User) {
    if ($User.role -eq 'admin') { return $script:State.admin }
    if ($User.role -eq 'lecturer') { return $script:State.lecturers | Where-Object { $_.id -eq $User.id } | Select-Object -First 1 }
    if ($User.role -eq 'learner') { return $script:State.learners | Where-Object { $_.id -eq $User.id } | Select-Object -First 1 }
    return $null
}

function Test-CourseManager($User, $Course) {
    return ($User.role -eq 'lecturer' -and $Course.lecturerId -eq $User.id)
}

function ConvertFrom-Base32([string]$Value) {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    $bits = ''
    foreach ($character in $Value.TrimEnd('=').ToUpperInvariant().ToCharArray()) {
        $digit = $alphabet.IndexOf($character)
        if ($digit -lt 0) { throw 'The authenticator secret is invalid.' }
        $bits += [Convert]::ToString($digit, 2).PadLeft(5, '0')
    }
    $bytes = New-Object System.Collections.Generic.List[byte]
    for ($index = 0; $index + 8 -le $bits.Length; $index += 8) {
        $bytes.Add([Convert]::ToByte($bits.Substring($index, 8), 2))
    }
    return ,$bytes.ToArray()
}

function New-Base32Secret {
    $randomBytes = New-Object byte[] 20
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($randomBytes) }
    finally { $random.Dispose() }
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    $bitString = -join ($randomBytes | ForEach-Object { [Convert]::ToString($_, 2).PadLeft(8, '0') })
    $secret = ''
    for ($index = 0; $index -lt $bitString.Length; $index += 5) {
        $count = [Math]::Min(5, $bitString.Length - $index)
        $secret += $alphabet[[Convert]::ToInt32($bitString.Substring($index, $count).PadRight(5, '0'), 2)]
    }
    return $secret
}

function Test-TotpCode([string]$Secret, [string]$Code) {
    if ($Code -notmatch '^\d{6}$') { return $false }
    $secretBytes = ConvertFrom-Base32 $Secret
    $unixSeconds = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    foreach ($offset in @(-1, 0, 1)) {
        $counter = [BitConverter]::GetBytes([long][Math]::Floor($unixSeconds / 30) + $offset)
        if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($counter) }
        $hmac = [Security.Cryptography.HMACSHA1]::new($secretBytes)
        try { $digest = $hmac.ComputeHash($counter) }
        finally { $hmac.Dispose() }
        $position = $digest[$digest.Length - 1] -band 0x0F
        $binary = (($digest[$position] -band 0x7F) -shl 24) -bor (($digest[$position + 1] -band 0xFF) -shl 16) -bor (($digest[$position + 2] -band 0xFF) -shl 8) -bor ($digest[$position + 3] -band 0xFF)
        $expected = ([string]($binary % 1000000)).PadLeft(6, '0')
        if ([Security.Cryptography.CryptographicOperations]::FixedTimeEquals([Text.Encoding]::ASCII.GetBytes($expected), [Text.Encoding]::ASCII.GetBytes($Code))) { return $true }
    }
    return $false
}

function Get-AuditPayload($Event) {
    $createdAt = $Event.createdAt
    if ($createdAt -is [DateTime]) { $createdAt = $createdAt.ToUniversalTime().ToString('o') }
    return [string]::Join('|', @([string]$Event.previousHash, [string]$createdAt, [string]$Event.actorId, [string]$Event.actorRole, [string]$Event.action, [string]$Event.targetId))
}

function Get-AuditHash($Event) {
    $hmac = [Security.Cryptography.HMACSHA256]::new($script:AuditKey)
    try { $hash = $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes((Get-AuditPayload $Event))) }
    finally { $hmac.Dispose() }
    return [Convert]::ToBase64String($hash)
}

function Initialize-AuditKey {
    $script:AuditKeyPath = Join-Path $script:DatabaseRoot 'audit.key'
    if (Test-Path -LiteralPath $script:AuditKeyPath -PathType Leaf) {
        $script:AuditKey = Unprotect-PortalBytes ([IO.File]::ReadAllBytes($script:AuditKeyPath)) ([Text.Encoding]::UTF8.GetBytes('OurUniversityLearningPortal.Audit.v1'))
    }
    else {
        $script:AuditKey = New-Object byte[] 32
        $random = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $random.GetBytes($script:AuditKey) }
        finally { $random.Dispose() }
        $protected = Protect-PortalBytes $script:AuditKey ([Text.Encoding]::UTF8.GetBytes('OurUniversityLearningPortal.Audit.v1'))
        [IO.File]::WriteAllBytes($script:AuditKeyPath, $protected)
        Set-PrivateAcl $script:AuditKeyPath
    }
    if ($script:AuditKey.Length -ne 32) { throw 'The audit-log signing key is invalid.' }
    $previousHash = ''
    foreach ($event in @($script:State.auditEvents)) {
        if ($event.previousHash -cne $previousHash -or (Get-AuditHash $event) -cne [string]$event.hash) {
            throw 'The audit log integrity check failed. The portal will not start with a modified audit history.'
        }
        $previousHash = [string]$event.hash
    }
}

function Add-AuditEvent($User, [string]$Action, [string]$TargetId = '') {
    $previousHash = ''
    if (@($script:State.auditEvents).Count -gt 0) {
        $previousHash = [string]$script:State.auditEvents[-1].hash
    }
    $event = [pscustomobject]@{
        createdAt = [DateTime]::UtcNow.ToString('o')
        actorId = [string]$User.id
        actorRole = [string]$User.role
        action = $Action
        targetId = $TargetId
        previousHash = $previousHash
        hash = ''
    }
    $event.hash = Get-AuditHash $event
    $script:State.auditEvents = @($script:State.auditEvents) + @($event)
}

function ConvertTo-AssessmentQuestions($InputQuestions) {
    $questions = @()
    foreach ($question in @($InputQuestions)) {
        $type = if ($question.type) { [string]$question.type } else { 'text' }
        $prompt = ([string]$question.prompt).Trim()
        $answer = ([string]$question.answer).Trim()
        if (-not $prompt -or -not $answer -or $prompt.Length -gt 1000 -or $answer.Length -gt 500 -or $type -notin @('text', 'multiple-choice')) {
            throw 'Every question needs a prompt, a valid question type, and a correct answer.'
        }
        $options = @()
        if ($type -eq 'multiple-choice') {
            $options = @($question.options | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ } | Select-Object -Unique)
            if ($options.Count -lt 2 -or $options.Count -gt 10 -or ($options | Where-Object { $_.Length -gt 500 }) -or -not ($options -contains $answer)) {
                throw 'Each multiple-choice question needs at least two unique options, including the correct answer.'
            }
        }
        $questions += [pscustomobject]@{ id = [guid]::NewGuid().ToString(); prompt = $prompt; type = $type; options = @($options); answer = $answer }
    }
    return ,$questions
}

function Get-CatAttemptQuestions($Cat) {
    $pool = @($Cat.questions)
    if ($Cat.questionBankId) {
        $bank = $script:State.questionBanks | Where-Object { $_.id -eq $Cat.questionBankId -and $_.courseId -eq $Cat.courseId } | Select-Object -First 1
        if (-not $bank) { throw 'The assessment question bank is no longer available.' }
        $pool = @($bank.questions)
    }
    $count = if ($Cat.questionBankId) { [Math]::Min([int]$Cat.questionCount, $pool.Count) } else { $pool.Count }
    if ($count -lt 1) { throw 'This assessment has no questions available.' }
    $selected = @(Get-Random -InputObject $pool -Count $count)
    if ($Cat.randomize -or $Cat.questionBankId) { $selected = @(Get-Random -InputObject $selected -Count $selected.Count) }
    $result = @()
    foreach ($question in $selected) {
        $options = @($question.options)
        if ($question.type -eq 'multiple-choice' -and ($Cat.randomize -or $Cat.questionBankId)) {
            $options = @(Get-Random -InputObject $options -Count $options.Count)
        }
        $result += [pscustomobject]@{ id = $question.id; prompt = $question.prompt; type = $question.type; options = $options; answer = $question.answer }
    }
    return ,$result
}

function Get-PublicQuestions($Questions) {
    return @($Questions | ForEach-Object {
        [pscustomobject]@{ id = $_.id; prompt = $_.prompt; type = $(if ($_.type) { $_.type } else { 'text' }); options = @($_.options) }
    })
}

function New-LoginResponse($Person, [string]$Role) {
    $token = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
    $mustChangePassword = [bool]$Person.mustChangePassword
    if ($Role -eq 'admin' -and (Test-Password 'macdo777' $Person.passwordHash)) { $mustChangePassword = $true }
    $session = [pscustomobject]@{
        id = $(if ($Role -eq 'admin') { 'admin' } else { $Person.id })
        name = $Person.name
        role = $Role
        username = $(if ($Role -eq 'admin') { 'admin' } elseif ($Role -eq 'lecturer') { $Person.code } else { $Person.registrationNumber })
        mustChangePassword = $mustChangePassword
        expiresAt = [DateTime]::UtcNow.Add($script:SessionLifetime)
    }
    $script:Sessions[$token] = $session
    Add-AuditEvent $session 'login' ''
    Save-State
    return @{
        status = 200
        body = @{ id = $session.id; name = $Person.name; role = $Role; username = $session.username; mustChangePassword = $mustChangePassword }
        contentType = 'application/json; charset=utf-8'
        cookie = "lms_session=$token; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800$script:CookieSecurity"
    }
}

function New-CatAttempt($User, $Cat, $Answers, [object[]]$Questions = @(), [switch]$Expired) {
    $course = Get-Course $Cat.courseId
    if ($Questions.Count -eq 0) { $Questions = @($Cat.questions) }
    if ($Expired) {
        return [pscustomobject]@{
            id = [guid]::NewGuid().ToString()
            catId = $Cat.id
            courseId = $Cat.courseId
            courseTitle = $course.title
            catTitle = $Cat.title
            learnerId = $User.id
            learnerName = $User.name
            registrationNumber = $User.username
            score = 0
            correct = 0
            total = $Questions.Count
            answers = @()
            submittedAt = [DateTime]::UtcNow.ToString('o')
        }
    }

    $provided = @{}
    foreach ($answer in @($Answers)) { $provided[[string]$answer.questionId] = [string]$answer.answer }
    $correct = 0
    $gradedAnswers = @()
    foreach ($question in $Questions) {
        $response = [string]$provided[$question.id]
        $isCorrect = ([string]$response).Trim() -ieq ([string]$question.answer).Trim()
        if ($question.type -eq 'multiple-choice' -and -not (@($question.options) -contains $response.Trim())) { $isCorrect = $false }
        if ($isCorrect) { $correct++ }
        $gradedAnswers += [pscustomobject]@{ questionId = $question.id; answer = $response; correct = $isCorrect }
    }
    $score = [Math]::Round(($correct * 100.0) / $Cat.questions.Count, 1)
    return [pscustomobject]@{
        id = [guid]::NewGuid().ToString()
        catId = $Cat.id
        courseId = $Cat.courseId
        courseTitle = $course.title
        catTitle = $Cat.title
        learnerId = $User.id
        learnerName = $User.name
        registrationNumber = $User.username
        score = $score
        correct = $correct
        total = $Questions.Count
        answers = $gradedAnswers
        submittedAt = [DateTime]::UtcNow.ToString('o')
    }
}

Initialize-AuditKey

function Handle-Request($Request) {
    $method = $Request.HttpMethod.ToUpperInvariant()
    $path = $Request.Url.AbsolutePath
    $user = Get-SessionUser $Request
    $body = $null
    $uploadBytes = $null
    if ($method -in @('POST', 'PUT', 'PATCH')) {
        if ($Request.ContentLength64 -lt 0 -or $Request.ContentLength64 -gt $script:MaxRequestBytes) {
            return (New-Response @{ error = 'Request body exceeds the 15 MB limit.' } 413)
        }
        $reader = New-Object System.IO.StreamReader($Request.InputStream, $Request.ContentEncoding)
        $raw = $reader.ReadToEnd()
        $reader.Dispose()
        if ($raw) {
            try { $body = $raw | ConvertFrom-Json }
            catch { return (New-Response @{ error = 'Invalid JSON request body.' } 400) }
        }
    }

    if ($path -eq '/api/health' -and $method -eq 'GET') {
        return (New-Response @{ status = 'ok'; application = 'Kenya University Learning Portal' })
    }
    if ($path -eq '/api/register' -and $method -eq 'POST') {
        if ($DisableRegistration) { return (New-Response @{ error = 'Learner self-registration is currently closed. Contact the institution administrator.' } 403) }
        if (([string]$body.name).Length -gt 120 -or ([string]$body.registrationNumber).Length -gt 80) {
            return (New-Response @{ error = 'Name or registration number is too long.' } 400)
        }
        if (-not $body.name -or -not $body.registrationNumber -or -not $body.password -or $body.password.Length -lt 12) {
            return (New-Response @{ error = 'Name, registration number, and a password of at least 12 characters are required.' } 400)
        }
        $registration = ([string]$body.registrationNumber).Trim()
        if ($script:State.learners | Where-Object { $_.registrationNumber -ieq $registration }) {
            return (New-Response @{ error = 'That registration number is already registered.' } 409)
        }
        $learner = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); name = ([string]$body.name).Trim(); registrationNumber = $registration; passwordHash = (New-PasswordHash ([string]$body.password)); mustChangePassword = $false; mfaEnabled = $false; mfaSecret = $null; mfaPendingSecret = $null; createdAt = [DateTime]::UtcNow.ToString('o') }
        $script:State.learners = @($script:State.learners) + @($learner)
        Add-AuditEvent ([pscustomobject]@{ id = $learner.id; role = 'learner' }) 'learner_registered' $learner.id
        Save-State
        return (New-Response @{ message = 'Account created. You can now sign in.' })
    }
    if ($path -eq '/api/login' -and $method -eq 'POST') {
        if (-not $body.username -or -not $body.password) { return (New-Response @{ error = 'Enter your username or registration number and password.' } 400) }
        $username = ([string]$body.username).Trim()
        if ($username.Length -gt 120 -or ([string]$body.password).Length -gt 1024) {
            return (New-Response @{ error = 'Username or password is too long.' } 400)
        }
        if (-not (Test-LoginAllowed $Request $username)) { return (New-Response @{ error = 'Too many sign-in attempts. Try again in 15 minutes.' } 429) }
        $person = $null
        $role = ''
        if ($username -ieq 'admin' -and (Test-Password ([string]$body.password) $script:State.admin.passwordHash)) {
            $person = $script:State.admin
            $role = 'admin'
        }
        else {
            $lecturer = $script:State.lecturers | Where-Object { $_.code -ieq $username } | Select-Object -First 1
            $learner = $script:State.learners | Where-Object { $_.registrationNumber -ieq $username } | Select-Object -First 1
            if ($lecturer -and (Test-Password ([string]$body.password) $lecturer.passwordHash)) { $person = $lecturer; $role = 'lecturer' }
            elseif ($learner -and (Test-Password ([string]$body.password) $learner.passwordHash)) { $person = $learner; $role = 'learner' }
        }
        if (-not $person) {
            Add-LoginFailure $Request $username
            return (New-Response @{ error = 'Incorrect username or password.' } 401)
        }
        Clear-LoginFailures $Request $username
        if ([bool]$person.mfaEnabled) {
            $challenge = [guid]::NewGuid().ToString('N')
            $script:MfaChallenges[$challenge] = [pscustomobject]@{
                personId = $(if ($role -eq 'admin') { 'admin' } else { $person.id })
                username = $username
                role = $role
                expiresAt = [DateTime]::UtcNow.AddMinutes(5)
            }
            return (New-Response @{ mfaRequired = $true; challenge = $challenge; name = $person.name })
        }
        return (New-LoginResponse $person $role)
    }
    if ($path -eq '/api/login/mfa' -and $method -eq 'POST') {
        $challenge = [string]$body.challenge
        $pending = $script:MfaChallenges[$challenge]
        if (-not $pending -or [DateTime]::UtcNow -gt $pending.expiresAt) {
            if ($challenge) { $script:MfaChallenges.Remove($challenge) }
            return (New-Response @{ error = 'The authenticator sign-in challenge expired. Please sign in again.' } 401)
        }
        if (-not (Test-LoginAllowed $Request $pending.username)) { return (New-Response @{ error = 'Too many sign-in attempts. Try again in 15 minutes.' } 429) }
        $person = Get-Account ([pscustomobject]@{ id = $pending.personId; role = $pending.role })
        if (-not $person -or -not (Test-TotpCode ([string]$person.mfaSecret) ([string]$body.code))) {
            Add-LoginFailure $Request $pending.username
            return (New-Response @{ error = 'The authenticator code is incorrect.' } 401)
        }
        $script:MfaChallenges.Remove($challenge)
        Clear-LoginFailures $Request $pending.username
        return (New-LoginResponse $person $pending.role)
    }
    if ($path -eq '/api/logout' -and $method -eq 'POST') {
        $cookie = $Request.Cookies['lms_session']
        if ($cookie) { $script:Sessions.Remove($cookie.Value) }
        return @{ status = 200; body = @{ message = 'Signed out.' }; contentType = 'application/json; charset=utf-8'; cookie = "lms_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0$script:CookieSecurity" }
    }
    if ($path -eq '/api/me' -and $method -eq 'GET') {
        if (-not $user) { return (New-Response @{ user = $null }) }
        return (New-Response @{ user = (Get-PublicSessionUser $user) })
    }

    if ($path -like '/api/*' -and -not $user) { return (New-Response @{ error = 'Please sign in to continue.' } 401) }
    if ($user -and $user.mustChangePassword -and $path -notin @('/api/change-password', '/api/logout')) {
        return (New-Response @{ error = 'Change your temporary password before continuing.' } 403)
    }
    if ($path -eq '/api/change-password' -and $method -eq 'POST') {
        if (-not $body.currentPassword -or -not $body.newPassword -or ([string]$body.newPassword).Length -lt 12) {
            return (New-Response @{ error = 'Enter your current password and a new password of at least 12 characters.' } 400)
        }
        $account = Get-Account $user
        if (-not $account -or -not (Test-Password ([string]$body.currentPassword) $account.passwordHash)) {
            return (New-Response @{ error = 'Your current password is incorrect.' } 401)
        }
        if ([string]$body.currentPassword -ceq [string]$body.newPassword) {
            return (New-Response @{ error = 'Choose a new password different from your current password.' } 400)
        }
        $account.passwordHash = New-PasswordHash ([string]$body.newPassword)
        if ($account.PSObject.Properties['mustChangePassword']) { $account.mustChangePassword = $false }
        $user.mustChangePassword = $false
        foreach ($sessionToken in @($script:Sessions.Keys)) {
            $existingSession = $script:Sessions[$sessionToken]
            if ($existingSession.id -eq $user.id -and $sessionToken -ne $Request.Cookies['lms_session'].Value) {
                $script:Sessions.Remove($sessionToken)
            }
        }
        Add-AuditEvent $user 'password_changed' ''
        Save-State
        return (New-Response @{ message = 'Password updated.'; user = $user })
    }
    if ($path -eq '/api/mfa/setup' -and $method -eq 'POST') {
        $account = Get-Account $user
        if (-not $account) { return (New-Response @{ error = 'Account not found.' } 404) }
        if ([bool]$account.mfaEnabled) { return (New-Response @{ error = 'Authenticator MFA is already enabled.' } 409) }
        $account.mfaPendingSecret = New-Base32Secret
        Save-State
        $issuer = [Uri]::EscapeDataString('Kenya University Learning Portal')
        $label = [Uri]::EscapeDataString("${issuer}:$($user.username)")
        return (New-Response @{ secret = $account.mfaPendingSecret; otpauthUrl = "otpauth://totp/$label`?secret=$($account.mfaPendingSecret)&issuer=$issuer" })
    }
    if ($path -eq '/api/mfa/verify' -and $method -eq 'POST') {
        $account = Get-Account $user
        if (-not $account -or -not $account.mfaPendingSecret) { return (New-Response @{ error = 'Start authenticator setup before verifying a code.' } 409) }
        if (-not (Test-TotpCode ([string]$account.mfaPendingSecret) ([string]$body.code))) { return (New-Response @{ error = 'The authenticator code is invalid. Check your device clock and try again.' } 400) }
        $account.mfaSecret = $account.mfaPendingSecret
        $account.mfaPendingSecret = $null
        $account.mfaEnabled = $true
        Add-AuditEvent $user 'mfa_enabled' ''
        Save-State
        return (New-Response @{ message = 'Authenticator MFA is enabled.' })
    }
    if ($path -eq '/api/mfa/disable' -and $method -eq 'POST') {
        $account = Get-Account $user
        if (-not $account -or -not [bool]$account.mfaEnabled) { return (New-Response @{ error = 'Authenticator MFA is not enabled.' } 409) }
        if (-not (Test-Password ([string]$body.password) $account.passwordHash) -or -not (Test-TotpCode ([string]$account.mfaSecret) ([string]$body.code))) {
            return (New-Response @{ error = 'Your password or authenticator code is incorrect.' } 401)
        }
        $account.mfaEnabled = $false
        $account.mfaSecret = $null
        $account.mfaPendingSecret = $null
        Add-AuditEvent $user 'mfa_disabled' ''
        Save-State
        return (New-Response @{ message = 'Authenticator MFA is disabled.' })
    }

    if ($path -eq '/api/data' -and $method -eq 'GET') {
        $courses = @($script:State.courses)
        if ($user.role -eq 'lecturer') { $courses = @($courses | Where-Object { $_.lecturerId -eq $user.id }) }
        if ($user.role -eq 'admin') { $courses = @() }
        $contentCourseIds = @($courses | ForEach-Object { $_.id })
        if ($user.role -eq 'admin') { $contentCourseIds = @() }
        if ($user.role -eq 'learner') {
            $enrolledIds = @($script:State.enrollments | Where-Object { $_.learnerId -eq $user.id } | ForEach-Object { $_.courseId })
            $courses = @($courses | Where-Object { ($enrolledIds -contains $_.id) -or $_.published })
            $contentCourseIds = $enrolledIds
        }
        $visibleCats = @($script:State.cats | Where-Object { $contentCourseIds -contains $_.courseId } | ForEach-Object {
            $cat = $_
            $redoAllowed = $false
            if ($user.role -eq 'learner') {
                $hasApproval = $script:State.redoApprovals | Where-Object { $_.catId -eq $cat.id -and $_.learnerId -eq $user.id -and -not $_.usedAt } | Select-Object -First 1
                $hasActiveAttempt = $script:State.activeAttempts | Where-Object { $_.catId -eq $cat.id -and $_.learnerId -eq $user.id } | Select-Object -First 1
                $redoAllowed = [bool]($hasApproval -or $hasActiveAttempt)
            }
            $questionTotal = if ($cat.questionBankId) { [int]$cat.questionCount } else { @($cat.questions).Count }
            [pscustomobject]@{ id = $cat.id; courseId = $cat.courseId; title = $cat.title; duration = $cat.duration; releaseMarks = $cat.releaseMarks; questionCount = $questionTotal; redoAllowed = $redoAllowed; questions = @(Get-PublicQuestions $cat.questions) }
        })
        $visibleCatIds = @($visibleCats | ForEach-Object { $_.id })
        $visibleAttempts = @($script:State.attempts | Where-Object {
            $candidate = $_
            if ($user.role -eq 'learner') {
                $candidate.learnerId -eq $user.id
            }
            else { $visibleCatIds -contains $candidate.catId }
        } | ForEach-Object {
            $candidate = $_
            $cat = $visibleCats | Where-Object { $_.id -eq $candidate.catId } | Select-Object -First 1
            $released = ($user.role -ne 'learner') -or ($null -ne $cat -and [bool]$cat.releaseMarks)
            [pscustomobject]@{ id = $candidate.id; catId = $candidate.catId; courseId = $candidate.courseId; courseTitle = $candidate.courseTitle; catTitle = $candidate.catTitle; learnerId = $candidate.learnerId; learnerName = $candidate.learnerName; registrationNumber = $(if ($released) { $candidate.registrationNumber } else { $null }); score = $(if ($released) { $candidate.score } else { $null }); correct = $(if ($released) { $candidate.correct } else { $null }); total = $(if ($released) { $candidate.total } else { $null }); submittedAt = $candidate.submittedAt; released = $released }
        })
        $countCourseIds = @($courses | ForEach-Object { $_.id })
        $enrollmentCounts = @{}
        foreach ($courseId in $countCourseIds) { $enrollmentCounts[$courseId] = 0 }
        foreach ($enrollment in $script:State.enrollments) {
            if ($countCourseIds -contains $enrollment.courseId) {
                $enrollmentCounts[$enrollment.courseId]++
            }
        }
        $visibleEnrollments = @($script:State.enrollments | Where-Object {
            if ($user.role -eq 'learner') { $_.learnerId -eq $user.id }
            elseif ($user.role -eq 'lecturer') { $contentCourseIds -contains $_.courseId }
            else { $false }
        } | ForEach-Object { [pscustomobject]@{ courseId = $_.courseId; learnerId = $_.learnerId } })
        $visibleEnrollmentRequests = @($script:State.enrollmentRequests | Where-Object {
            if ($user.role -eq 'learner') { $_.learnerId -eq $user.id }
            elseif ($user.role -eq 'lecturer') { $contentCourseIds -contains $_.courseId }
            else { $false }
        })
        $visibleAssignments = @($script:State.assignments | Where-Object { $contentCourseIds -contains $_.courseId })
        $visibleSubmissions = @($script:State.assignmentSubmissions | Where-Object {
            if ($user.role -eq 'learner') { $_.learnerId -eq $user.id }
            elseif ($user.role -eq 'lecturer') { $contentCourseIds -contains $_.courseId }
            else { $false }
        })
        $visibleCourseEvents = @($script:State.courseEvents | Where-Object { $contentCourseIds -contains $_.courseId })
        $visibleQuestionBanks = @($script:State.questionBanks | Where-Object { $contentCourseIds -contains $_.courseId } | ForEach-Object {
            [pscustomobject]@{ id = $_.id; courseId = $_.courseId; title = $_.title; questionCount = @($_.questions).Count; createdAt = $_.createdAt }
        })
        $uniqueLearners = @($script:State.enrollments | Where-Object { $contentCourseIds -contains $_.courseId } | ForEach-Object { $_.learnerId } | Select-Object -Unique).Count
        $visibleLecturers = @()
        $visibleLearners = @()
        if ($user.role -eq 'admin') {
            $visibleLecturers = @($script:State.lecturers | ForEach-Object { [pscustomobject]@{ id = $_.id; name = $_.name; code = $_.code } })
            $visibleLearners = @($script:State.learners | ForEach-Object { [pscustomobject]@{ id = $_.id; name = $_.name; registrationNumber = $_.registrationNumber } })
        }
        return (New-Response @{
            user = (Get-PublicSessionUser $user)
            courses = $courses
            enrollments = $visibleEnrollments
            enrollmentRequests = $visibleEnrollmentRequests
            enrollmentCounts = $enrollmentCounts
            uniqueLearnerCount = $uniqueLearners
            topics = @($script:State.topics | Where-Object { $contentCourseIds -contains $_.courseId })
            resources = @($script:State.resources | Where-Object { $contentCourseIds -contains $_.courseId })
            cats = $visibleCats
            attempts = $visibleAttempts
            discussions = @($script:State.discussions | Where-Object { $contentCourseIds -contains $_.courseId })
            assignments = $visibleAssignments
            assignmentSubmissions = $visibleSubmissions
            courseEvents = $visibleCourseEvents
            questionBanks = $visibleQuestionBanks
            mfaEnabled = [bool](Get-Account $user).mfaEnabled
            lecturers = $visibleLecturers
            learners = $visibleLearners
        })
    }

    if ($path -eq '/api/courses' -and $method -eq 'POST') {
        if ($user.role -ne 'lecturer') { return (New-Response @{ error = 'Only lecturers can create courses.' } 403) }
        if (-not $body.title -or -not $body.code) { return (New-Response @{ error = 'Course title and course code are required.' } 400) }
        $course = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); title = ([string]$body.title).Trim(); code = ([string]$body.code).Trim().ToUpperInvariant(); description = ([string]$body.description).Trim(); lecturerId = $user.id; lecturerName = $user.name; published = $true; createdAt = [DateTime]::UtcNow.ToString('o') }
        $script:State.courses = @($script:State.courses) + @($course)
        Add-AuditEvent $user 'course_created' $course.id
        Save-State
        return (New-Response @{ course = $course } 201)
    }
    if ($path -eq '/api/enroll' -and $method -eq 'POST') {
        if ($user.role -ne 'learner') { return (New-Response @{ error = 'Only learner accounts can enroll.' } 403) }
        $course = Get-Course ([string]$body.courseId)
        if (-not $course) { return (New-Response @{ error = 'Course not found.' } 404) }
        if ($script:State.enrollments | Where-Object { $_.courseId -eq $course.id -and $_.learnerId -eq $user.id }) { return (New-Response @{ message = 'You are already enrolled in this course.' }) }
        if (-not ($script:State.enrollmentRequests | Where-Object { $_.courseId -eq $course.id -and $_.learnerId -eq $user.id })) {
            $request = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); courseId = $course.id; learnerId = $user.id; learnerName = $user.name; registrationNumber = $user.username; requestedAt = [DateTime]::UtcNow.ToString('o') }
            $script:State.enrollmentRequests = @($script:State.enrollmentRequests) + @($request)
            Add-AuditEvent $user 'enrollment_requested' $course.id
            Save-State
        }
        return (New-Response @{ message = 'Your enrollment request was sent to the course lecturer.' })
    }
    if ($path -eq '/api/enrollments/approve' -and $method -eq 'POST') {
        if ($user.role -ne 'lecturer') { return (New-Response @{ error = 'Only lecturers can verify course enrollments.' } 403) }
        $request = $script:State.enrollmentRequests | Where-Object { $_.id -eq [string]$body.requestId } | Select-Object -First 1
        $course = if ($request) { Get-Course $request.courseId } else { $null }
        if (-not $request -or -not $course) { return (New-Response @{ error = 'Enrollment request not found.' } 404) }
        if ($course.lecturerId -ne $user.id) { return (New-Response @{ error = 'You cannot verify enrollments for this course.' } 403) }
        $script:State.enrollments = @($script:State.enrollments) + @([pscustomobject]@{ id = [guid]::NewGuid().ToString(); courseId = $course.id; learnerId = $request.learnerId; learnerName = $request.learnerName; enrolledAt = [DateTime]::UtcNow.ToString('o'); verifiedBy = $user.id })
        $script:State.enrollmentRequests = @($script:State.enrollmentRequests | Where-Object { $_.id -ne $request.id })
        Add-AuditEvent $user 'enrollment_verified' $course.id
        Save-State
        return (New-Response @{ message = 'Learner enrollment verified.' })
    }
    if ($path -eq '/api/assignments' -and $method -eq 'POST') {
        $course = Get-Course ([string]$body.courseId)
        if (-not $course -or -not (Test-CourseManager $user $course)) { return (New-Response @{ error = 'You cannot create assignments for this course.' } 403) }
        if (-not $body.title -or ([string]$body.title).Length -gt 160 -or ([string]$body.instructions).Length -gt 10000 -or -not $body.dueAt) { return (New-Response @{ error = 'Assignment title, valid instructions, and due date are required.' } 400) }
        try { $dueAt = [DateTimeOffset]::Parse([string]$body.dueAt).ToUniversalTime() } catch { return (New-Response @{ error = 'Enter a valid assignment due date.' } 400) }
        $points = 0
        if (-not [int]::TryParse([string]$body.points, [ref]$points) -or $points -lt 1 -or $points -gt 1000) { return (New-Response @{ error = 'Points must be between 1 and 1000.' } 400) }
        $rubric = @()
        if (@($body.rubric).Count -gt 30) { return (New-Response @{ error = 'A rubric can contain at most 30 criteria.' } 400) }
        foreach ($criterion in @($body.rubric)) {
            $criterionPoints = 0
            if (-not $criterion.title -or ([string]$criterion.title).Length -gt 200 -or -not [int]::TryParse([string]$criterion.points, [ref]$criterionPoints) -or $criterionPoints -lt 0 -or $criterionPoints -gt $points) {
                return (New-Response @{ error = 'Each rubric criterion needs a title and valid points.' } 400)
            }
            $rubric += [pscustomobject]@{ title = ([string]$criterion.title).Trim(); points = $criterionPoints }
        }
        if ($rubric.Count -gt 0 -and (@($rubric | Measure-Object -Property points -Sum)[0].Sum -ne $points)) {
            return (New-Response @{ error = 'Rubric criterion points must add up to the assignment total.' } 400)
        }
        $assignment = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); courseId = $course.id; title = ([string]$body.title).Trim(); instructions = ([string]$body.instructions).Trim(); dueAt = $dueAt.ToString('o'); points = $points; rubric = $rubric; createdAt = [DateTime]::UtcNow.ToString('o') }
        $script:State.assignments = @($script:State.assignments) + @($assignment)
        Add-AuditEvent $user 'assignment_created' $assignment.id
        Save-State
        return (New-Response @{ assignment = $assignment } 201)
    }
    if ($path -eq '/api/assignments/submit' -and $method -eq 'POST') {
        if ($user.role -ne 'learner') { return (New-Response @{ error = 'Only learners can submit assignments.' } 403) }
        $assignment = $script:State.assignments | Where-Object { $_.id -eq [string]$body.assignmentId } | Select-Object -First 1
        if (-not $assignment -or -not ($script:State.enrollments | Where-Object { $_.courseId -eq $assignment.courseId -and $_.learnerId -eq $user.id })) { return (New-Response @{ error = 'Assignment not found or course enrollment is not verified.' } 403) }
        if ([DateTimeOffset]::UtcNow -gt [DateTimeOffset]::Parse($assignment.dueAt)) { return (New-Response @{ error = 'The assignment deadline has passed.' } 409) }
        $submissionText = ([string]$body.text).Trim()
        if (-not $submissionText -or $submissionText.Length -gt 20000) { return (New-Response @{ error = 'Enter a submission (up to 20,000 characters).' } 400) }
        $existing = $script:State.assignmentSubmissions | Where-Object { $_.assignmentId -eq $assignment.id -and $_.learnerId -eq $user.id } | Select-Object -First 1
        if ($existing) {
            $existing.text = $submissionText
            $existing.submittedAt = [DateTime]::UtcNow.ToString('o')
            $existing.grade = $null
            $existing.feedback = ''
        }
        else {
            $existing = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); assignmentId = $assignment.id; courseId = $assignment.courseId; learnerId = $user.id; learnerName = $user.name; text = $submissionText; submittedAt = [DateTime]::UtcNow.ToString('o'); grade = $null; feedback = ''; gradedAt = $null }
            $script:State.assignmentSubmissions = @($script:State.assignmentSubmissions) + @($existing)
        }
        Add-AuditEvent $user 'assignment_submitted' $assignment.id
        Save-State
        return (New-Response @{ message = 'Assignment submitted.' })
    }
    if ($path -eq '/api/assignments/grade' -and $method -eq 'POST') {
        if ($user.role -ne 'lecturer') { return (New-Response @{ error = 'Only lecturers can grade assignments.' } 403) }
        $submission = $script:State.assignmentSubmissions | Where-Object { $_.id -eq [string]$body.submissionId } | Select-Object -First 1
        $assignment = if ($submission) { $script:State.assignments | Where-Object { $_.id -eq $submission.assignmentId } | Select-Object -First 1 } else { $null }
        $course = if ($assignment) { Get-Course $assignment.courseId } else { $null }
        $score = 0.0
        if (-not $submission -or -not $assignment -or -not $course -or $course.lecturerId -ne $user.id) { return (New-Response @{ error = 'You cannot grade this submission.' } 403) }
        if (-not [double]::TryParse([string]$body.grade, [ref]$score) -or $score -lt 0 -or $score -gt $assignment.points) { return (New-Response @{ error = "Enter a grade from 0 to $($assignment.points)." } 400) }
        if ([string]$body.feedback -and ([string]$body.feedback).Length -gt 4000) { return (New-Response @{ error = 'Feedback must be 4000 characters or fewer.' } 400) }
        $submission.grade = $score
        $submission.feedback = [string]$body.feedback
        $submission.gradedAt = [DateTime]::UtcNow.ToString('o')
        Add-AuditEvent $user 'assignment_graded' $submission.id
        Save-State
        return (New-Response @{ message = 'Grade and feedback saved.' })
    }
    if ($path -eq '/api/course-events' -and $method -eq 'POST') {
        $course = Get-Course ([string]$body.courseId)
        if (-not $course -or -not (Test-CourseManager $user $course)) { return (New-Response @{ error = 'You cannot publish to this course.' } 403) }
        $eventType = [string]$body.type
        if ($eventType -notin @('announcement', 'event') -or -not $body.title -or ([string]$body.title).Length -gt 160) { return (New-Response @{ error = 'Choose an announcement or event and provide a title of 160 characters or fewer.' } 400) }
        $startAt = $null
        if ($eventType -eq 'event') {
            if (-not $body.startAt) { return (New-Response @{ error = 'A calendar event requires a start date and time.' } 400) }
            try { $startAt = [DateTimeOffset]::Parse([string]$body.startAt).ToUniversalTime().ToString('o') } catch { return (New-Response @{ error = 'Enter a valid event date and time.' } 400) }
        }
        $message = ([string]$body.body).Trim()
        if ($message.Length -gt 5000) { return (New-Response @{ error = 'The announcement or event description must be 5000 characters or fewer.' } 400) }
        $item = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); courseId = $course.id; type = $eventType; title = ([string]$body.title).Trim(); body = $message; startAt = $startAt; createdBy = $user.id; createdAt = [DateTime]::UtcNow.ToString('o') }
        $script:State.courseEvents = @($script:State.courseEvents) + @($item)
        Add-AuditEvent $user "$($eventType)_published" $item.id
        Save-State
        return (New-Response @{ item = $item } 201)
    }
    if ($path -eq '/api/question-banks' -and $method -eq 'POST') {
        $course = Get-Course ([string]$body.courseId)
        if (-not $course -or -not (Test-CourseManager $user $course)) { return (New-Response @{ error = 'You cannot manage question banks for this course.' } 403) }
        if (-not $body.title -or ([string]$body.title).Length -gt 120) { return (New-Response @{ error = 'Question bank title is required and must be 120 characters or fewer.' } 400) }
        try { $questions = ConvertTo-AssessmentQuestions $body.questions } catch { return (New-Response @{ error = $_.Exception.Message } 400) }
        if ($questions.Count -lt 1 -or $questions.Count -gt 200) { return (New-Response @{ error = 'A question bank must contain between 1 and 200 questions.' } 400) }
        $bank = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); courseId = $course.id; title = ([string]$body.title).Trim(); questions = $questions; createdAt = [DateTime]::UtcNow.ToString('o') }
        $script:State.questionBanks = @($script:State.questionBanks) + @($bank)
        Add-AuditEvent $user 'question_bank_created' $bank.id
        Save-State
        return (New-Response @{ bank = [pscustomobject]@{ id = $bank.id; courseId = $bank.courseId; title = $bank.title; questionCount = $questions.Count } } 201)
    }
    if ($path -eq '/api/topics' -and $method -eq 'POST') {
        $course = Get-Course ([string]$body.courseId)
        if (-not $course -or -not (Test-CourseManager $user $course)) { return (New-Response @{ error = 'You cannot add topics to this course.' } 403) }
        if (-not $body.title) { return (New-Response @{ error = 'Topic title is required.' } 400) }
        $topic = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); courseId = $course.id; parentId = [string]$body.parentId; title = ([string]$body.title).Trim(); description = ([string]$body.description).Trim(); createdAt = [DateTime]::UtcNow.ToString('o') }
        $script:State.topics = @($script:State.topics) + @($topic)
        Add-AuditEvent $user 'topic_created' $topic.id
        Save-State
        return (New-Response @{ topic = $topic } 201)
    }
    if ($path -eq '/api/resources' -and $method -eq 'POST') {
        $course = Get-Course ([string]$body.courseId)
        if (-not $course -or -not (Test-CourseManager $user $course)) { return (New-Response @{ error = 'You cannot add learning materials to this course.' } 403) }
        if (-not $body.title -or -not $body.type) { return (New-Response @{ error = 'A title and material type are required.' } 400) }
        $content = [string]$body.content
        if ($body.type -eq 'file') {
            if (-not $body.fileName -or -not $body.fileData) { return (New-Response @{ error = 'Choose a file to upload.' } 400) }
            if ($body.fileData -notmatch '^data:[^;]+;base64,') { return (New-Response @{ error = 'Unsupported upload format.' } 400) }
            if ($body.fileData.Length -gt 14000000) { return (New-Response @{ error = 'Files must be smaller than 10 MB.' } 413) }
            $extension = [IO.Path]::GetExtension([string]$body.fileName)
            if ($extension -notmatch '^\.[a-zA-Z0-9]{1,10}$') { $extension = '.bin' }
            $storedName = [guid]::NewGuid().ToString('N') + $extension.ToLowerInvariant()
            $base64 = ([string]$body.fileData -split ',', 2)[1]
            $uploadBytes = [Convert]::FromBase64String($base64)
            if ($uploadBytes.Length -gt 10MB) { return (New-Response @{ error = 'Files must be smaller than 10 MB.' } 413) }
            $protectedUpload = Protect-PortalBytes $uploadBytes $script:UploadEntropy
            $storedName += '.lmsenc'
            [IO.File]::WriteAllBytes((Join-Path $script:UploadRoot $storedName), $protectedUpload)
            $content = '/uploads/' + $storedName
        }
        if ($body.type -eq 'link' -and $content -notmatch '^https?://') { return (New-Response @{ error = 'Use a valid http or https video URL.' } 400) }
        $resource = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); courseId = $course.id; topicId = [string]$body.topicId; title = ([string]$body.title).Trim(); type = [string]$body.type; content = $content; fileName = [string]$body.fileName; createdAt = [DateTime]::UtcNow.ToString('o') }
        $script:State.resources = @($script:State.resources) + @($resource)
        Add-AuditEvent $user 'resource_created' $resource.id
        Save-State
        return (New-Response @{ resource = $resource } 201)
    }
    if ($path -eq '/api/cats' -and $method -eq 'POST') {
        $course = Get-Course ([string]$body.courseId)
        if (-not $course -or -not (Test-CourseManager $user $course)) { return (New-Response @{ error = 'You cannot create assessments for this course.' } 403) }
        if (-not $body.title -or [int]$body.duration -lt 1 -or [int]$body.duration -gt 240) { return (New-Response @{ error = 'Provide a title and a duration from 1 to 240 minutes.' } 400) }
        $bankId = [string]$body.questionBankId
        $questionCount = 0
        $questions = @()
        if ($bankId) {
            $bank = $script:State.questionBanks | Where-Object { $_.id -eq $bankId -and $_.courseId -eq $course.id } | Select-Object -First 1
            if (-not $bank) { return (New-Response @{ error = 'Choose a question bank belonging to this course.' } 400) }
            if (-not [int]::TryParse([string]$body.questionCount, [ref]$questionCount) -or $questionCount -lt 1 -or $questionCount -gt @($bank.questions).Count) {
                return (New-Response @{ error = "Choose a question count from 1 to $(@($bank.questions).Count)." } 400)
            }
        }
        else {
            try { $questions = ConvertTo-AssessmentQuestions $body.questions } catch { return (New-Response @{ error = $_.Exception.Message } 400) }
            if ($questions.Count -lt 1 -or $questions.Count -gt 200) { return (New-Response @{ error = 'Provide between 1 and 200 questions or select a question bank.' } 400) }
        }
        $cat = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); courseId = $course.id; title = ([string]$body.title).Trim(); duration = [Math]::Min([int]$body.duration, 240); releaseMarks = [bool]$body.releaseMarks; questions = $questions; questionBankId = $bankId; questionCount = $questionCount; randomize = [bool]$body.randomize; createdAt = [DateTime]::UtcNow.ToString('o') }
        $script:State.cats = @($script:State.cats) + @($cat)
        Add-AuditEvent $user 'cat_created' $cat.id
        Save-State
        return (New-Response @{ cat = [pscustomobject]@{ id = $cat.id; courseId = $cat.courseId; title = $cat.title; duration = $cat.duration; releaseMarks = $cat.releaseMarks; questionBankId = $cat.questionBankId; questionCount = $(if ($bankId) { $questionCount } else { $questions.Count }); questions = @(Get-PublicQuestions $questions) } } 201)
    }
    if ($path -eq '/api/cats/release' -and $method -eq 'POST') {
        $cat = $script:State.cats | Where-Object { $_.id -eq [string]$body.catId } | Select-Object -First 1
        $course = if ($cat) { Get-Course $cat.courseId } else { $null }
        if (-not $cat -or -not $course -or -not (Test-CourseManager $user $course)) { return (New-Response @{ error = 'You cannot release marks for this assessment.' } 403) }
        $cat.releaseMarks = $true
        Add-AuditEvent $user 'cat_marks_released' $cat.id
        Save-State
        return (New-Response @{ message = 'Marks have been released to learners.' })
    }
    if ($path -eq '/api/cats/redo/approve' -and $method -eq 'POST') {
        if ($user.role -ne 'lecturer') { return (New-Response @{ error = 'Only the course lecturer can approve a CAT redo.' } 403) }
        $incident = $script:State.integrityEvents | Where-Object { $_.id -eq [string]$body.incidentId } | Select-Object -First 1
        if (-not $incident) { return (New-Response @{ error = 'Integrity flag not found.' } 404) }
        $course = Get-Course $incident.courseId
        if (-not $course -or $course.lecturerId -ne $user.id) { return (New-Response @{ error = 'You cannot approve a redo for this course.' } 403) }
        if ($script:State.redoApprovals | Where-Object { $_.incidentId -eq $incident.id }) {
            return (New-Response @{ error = 'This integrity flag already has a redo approval.' } 409)
        }
        $approval = [pscustomobject]@{
            id = [guid]::NewGuid().ToString()
            incidentId = $incident.id
            catId = $incident.catId
            courseId = $incident.courseId
            learnerId = $incident.learnerId
            approvedBy = $user.id
            approvedAt = [DateTime]::UtcNow.ToString('o')
            usedAt = $null
        }
        $script:State.redoApprovals = @($script:State.redoApprovals) + @($approval)
        Add-AuditEvent $user 'cat_redo_approved' $incident.id
        Save-State
        return (New-Response @{ message = 'One additional CAT attempt has been approved for this learner.' })
    }
    if ($path -eq '/api/cats/start' -and $method -eq 'POST') {
        if ($user.role -ne 'learner') { return (New-Response @{ error = 'Only learners can take assessments.' } 403) }
        $cat = $script:State.cats | Where-Object { $_.id -eq [string]$body.catId } | Select-Object -First 1
        if (-not $cat) { return (New-Response @{ error = 'Assessment not found.' } 404) }
        if (-not ($script:State.enrollments | Where-Object { $_.courseId -eq $cat.courseId -and $_.learnerId -eq $user.id })) { return (New-Response @{ error = 'Enroll in this course before taking its assessments.' } 403) }
        $active = $script:State.activeAttempts | Where-Object { $_.catId -eq $cat.id -and $_.learnerId -eq $user.id } | Select-Object -First 1
        if ($active) {
            if ([DateTime]::UtcNow -gt [DateTime]::Parse($active.deadline).ToUniversalTime().AddSeconds(2)) {
                $expired = New-CatAttempt -User $user -Cat $cat -Answers @() -Questions @($active.questions) -Expired
                $script:State.attempts = @($script:State.attempts) + @($expired)
                $script:State.activeAttempts = @($script:State.activeAttempts | Where-Object { $_.id -ne $active.id })
                Add-AuditEvent $user 'cat_expired' $cat.id
                Save-State
                return (New-Response @{ error = 'The time limit for this assessment expired. The attempt has been recorded.' } 409)
            }
            if (-not $active.questions -or @($active.questions).Count -eq 0) { $active.questions = Get-CatAttemptQuestions $cat; Save-State }
            return (New-Response @{ cat = [pscustomobject]@{ id = $cat.id; title = $cat.title; duration = $cat.duration; questions = @(Get-PublicQuestions $active.questions) }; deadline = $active.deadline })
        }
        $previousAttempts = @($script:State.attempts | Where-Object { $_.catId -eq $cat.id -and $_.learnerId -eq $user.id })
        if ($previousAttempts.Count -gt 0) {
            $approval = $script:State.redoApprovals | Where-Object { $_.catId -eq $cat.id -and $_.learnerId -eq $user.id -and -not $_.usedAt } | Select-Object -First 1
            if (-not $approval) { return (New-Response @{ error = 'Your lecturer must approve a CAT redo before you can start another attempt.' } 403) }
            $approval.usedAt = [DateTime]::UtcNow.ToString('o')
        }
        $activeQuestions = Get-CatAttemptQuestions $cat
        $active = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); catId = $cat.id; learnerId = $user.id; deadline = [DateTime]::UtcNow.AddMinutes([int]$cat.duration).ToString('o'); questions = $activeQuestions }
        $script:State.activeAttempts = @($script:State.activeAttempts) + @($active)
        Add-AuditEvent $user 'cat_started' $cat.id
        Save-State
        return (New-Response @{ cat = [pscustomobject]@{ id = $cat.id; title = $cat.title; duration = $cat.duration; questions = @(Get-PublicQuestions $active.questions) }; deadline = $active.deadline })
    }
    if ($path -eq '/api/cats/submit' -and $method -eq 'POST') {
        if ($user.role -ne 'learner') { return (New-Response @{ error = 'Only learners can submit assessments.' } 403) }
        $cat = $script:State.cats | Where-Object { $_.id -eq [string]$body.catId } | Select-Object -First 1
        $active = $script:State.activeAttempts | Where-Object { $_.catId -eq [string]$body.catId -and $_.learnerId -eq $user.id } | Select-Object -First 1
        if (-not $cat -or -not $active) { return (New-Response @{ error = 'No active assessment attempt was found.' } 400) }
        if ([DateTime]::UtcNow -gt ([DateTime]::Parse($active.deadline).ToUniversalTime().AddSeconds(2))) {
            $course = Get-Course $cat.courseId
            $questionTotal = @($active.questions).Count
            if ($questionTotal -eq 0) { $questionTotal = if ($cat.questionBankId) { [int]$cat.questionCount } else { @($cat.questions).Count } }
            $expired = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); catId = $cat.id; courseId = $cat.courseId; courseTitle = $course.title; catTitle = $cat.title; learnerId = $user.id; learnerName = $user.name; registrationNumber = $user.username; score = 0; correct = 0; total = $questionTotal; answers = @(); submittedAt = [DateTime]::UtcNow.ToString('o') }
            $script:State.attempts = @($script:State.attempts) + @($expired)
            $script:State.activeAttempts = @($script:State.activeAttempts | Where-Object { $_.id -ne $active.id })
            Add-AuditEvent $user 'cat_expired' $cat.id
            Save-State
            return (New-Response @{ error = 'The assessment time limit expired. Your unanswered questions were recorded as incorrect.' } 408)
        }
        $attempt = New-CatAttempt -User $user -Cat $cat -Answers $body.answers -Questions @($active.questions)
        $script:State.attempts = @($script:State.attempts) + @($attempt)
        $script:State.activeAttempts = @($script:State.activeAttempts | Where-Object { $_.id -ne $active.id })
        Add-AuditEvent $user 'cat_submitted' $cat.id
        Save-State
        return (New-Response @{ score = $attempt.score; correct = $attempt.correct; total = $attempt.total; released = [bool]$cat.releaseMarks })
    }
    if ($path -eq '/api/cats/incident' -and $method -eq 'POST') {
        if ($user.role -ne 'learner') { return (New-Response @{ error = 'Only learners taking an assessment can report a CAT integrity event.' } 403) }
        $eventType = [string]$body.eventType
        if ($eventType -notin @('copy', 'cut', 'paste', 'screenshot_paste', 'print_screen')) {
            return (New-Response @{ error = 'The CAT integrity event type is not supported.' } 400)
        }
        $cat = $script:State.cats | Where-Object { $_.id -eq [string]$body.catId } | Select-Object -First 1
        $active = $script:State.activeAttempts | Where-Object { $_.catId -eq [string]$body.catId -and $_.learnerId -eq $user.id } | Select-Object -First 1
        if (-not $cat -or -not $active) { return (New-Response @{ error = 'No active assessment attempt was found.' } 409) }
        $expired = [DateTime]::UtcNow -gt ([DateTime]::Parse($active.deadline).ToUniversalTime().AddSeconds(2))
        $attempt = New-CatAttempt -User $user -Cat $cat -Answers $body.answers -Questions @($active.questions) -Expired:$expired
        $incident = [pscustomobject]@{
            id = [guid]::NewGuid().ToString()
            catId = $cat.id
            courseId = $cat.courseId
            catTitle = $cat.title
            learnerId = $user.id
            learnerName = $user.name
            eventType = $eventType
            createdAt = [DateTime]::UtcNow.ToString('o')
        }
        $script:State.attempts = @($script:State.attempts) + @($attempt)
        $script:State.integrityEvents = @($script:State.integrityEvents) + @($incident)
        $script:State.activeAttempts = @($script:State.activeAttempts | Where-Object { $_.id -ne $active.id })
        Add-AuditEvent $user "cat_integrity_$eventType" $cat.id
        Save-State
        $sessionCookie = $Request.Cookies['lms_session']
        if ($sessionCookie) { $script:Sessions.Remove($sessionCookie.Value) }
        return @{
            status = 200
            body = @{ message = 'Integrity event recorded; the assessment was submitted and the learner signed out.' }
            contentType = 'application/json; charset=utf-8'
            cookie = "lms_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0$script:CookieSecurity"
        }
    }
    if ($path -eq '/api/discussions' -and $method -eq 'POST') {
        if ($user.role -notin @('learner', 'lecturer')) { return (New-Response @{ error = 'Only learners and course lecturers can post in discussions.' } 403) }
        $course = Get-Course ([string]$body.courseId)
        $topic = $script:State.topics | Where-Object { $_.id -eq [string]$body.topicId -and $_.courseId -eq [string]$body.courseId } | Select-Object -First 1
        if (-not $course -or -not $topic -or -not $body.message) { return (New-Response @{ error = 'Choose a course and topic, then enter a message.' } 400) }
        if ($user.role -eq 'learner' -and -not ($script:State.enrollments | Where-Object { $_.courseId -eq $course.id -and $_.learnerId -eq $user.id })) { return (New-Response @{ error = 'Enroll in this course to join its discussion.' } 403) }
        if ($user.role -eq 'lecturer' -and $course.lecturerId -ne $user.id) { return (New-Response @{ error = 'You cannot post in discussions for this course.' } 403) }
        $discussion = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); courseId = $course.id; topicId = $topic.id; userId = $user.id; userName = $user.name; role = $user.role; message = ([string]$body.message).Trim(); createdAt = [DateTime]::UtcNow.ToString('o') }
        $script:State.discussions = @($script:State.discussions) + @($discussion)
        Add-AuditEvent $user 'discussion_posted' $discussion.id
        Save-State
        return (New-Response @{ discussion = $discussion } 201)
    }
    if ($path -eq '/api/lecturers' -and $method -eq 'POST') {
        if ($user.role -ne 'admin') { return (New-Response @{ error = 'Administrator access is required.' } 403) }
        if (-not $body.name -or -not $body.code -or -not $body.password -or $body.password.Length -lt 12) { return (New-Response @{ error = 'Lecturer name, unique code, and a temporary password of at least 12 characters are required.' } 400) }
        $code = ([string]$body.code).Trim().ToUpperInvariant()
        if ($script:State.lecturers | Where-Object { $_.code -ieq $code }) { return (New-Response @{ error = 'That lecturer code is already in use.' } 409) }
        $lecturer = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); name = ([string]$body.name).Trim(); code = $code; passwordHash = (New-PasswordHash ([string]$body.password)); mustChangePassword = $true; mfaEnabled = $false; mfaSecret = $null; mfaPendingSecret = $null; createdAt = [DateTime]::UtcNow.ToString('o') }
        $script:State.lecturers = @($script:State.lecturers) + @($lecturer)
        Add-AuditEvent $user 'lecturer_created' $lecturer.id
        Save-State
        return (New-Response @{ lecturer = [pscustomobject]@{ id = $lecturer.id; name = $lecturer.name; code = $lecturer.code } } 201)
    }
    if ($path -eq '/api/learners' -and $method -eq 'POST') {
        return (New-Response @{ error = 'Learner accounts cannot be provisioned by administrators. Learners can register themselves.' } 403)
    }
    if ($path -eq '/api/learners/delete' -and $method -eq 'POST') {
        if ($user.role -ne 'admin') { return (New-Response @{ error = 'Administrator access is required.' } 403) }
        $learner = $script:State.learners | Where-Object { $_.id -eq [string]$body.id } | Select-Object -First 1
        if (-not $learner) { return (New-Response @{ error = 'Learner account not found.' } 404) }
        $script:State.learners = @($script:State.learners | Where-Object { $_.id -ne $learner.id })
        $script:State.enrollments = @($script:State.enrollments | Where-Object { $_.learnerId -ne $learner.id })
        $script:State.attempts = @($script:State.attempts | Where-Object { $_.learnerId -ne $learner.id })
        $script:State.activeAttempts = @($script:State.activeAttempts | Where-Object { $_.learnerId -ne $learner.id })
        $script:State.discussions = @($script:State.discussions | Where-Object { $_.userId -ne $learner.id })
        $script:State.integrityEvents = @($script:State.integrityEvents | Where-Object { $_.learnerId -ne $learner.id })
        $script:State.redoApprovals = @($script:State.redoApprovals | Where-Object { $_.learnerId -ne $learner.id })
        $script:State.enrollmentRequests = @($script:State.enrollmentRequests | Where-Object { $_.learnerId -ne $learner.id })
        $script:State.assignmentSubmissions = @($script:State.assignmentSubmissions | Where-Object { $_.learnerId -ne $learner.id })
        foreach ($sessionToken in @($script:Sessions.Keys)) {
            if ($script:Sessions[$sessionToken].id -eq $learner.id) { $script:Sessions.Remove($sessionToken) }
        }
        Add-AuditEvent $user 'learner_deleted' $learner.id
        Save-State
        return (New-Response @{ message = 'Learner account and linked records were deleted.' })
    }
    if ($path -eq '/api/lecturers/delete' -and $method -eq 'POST') {
        return (New-Response @{ error = 'Lecturer accounts cannot be deleted through the administrator portal.' } 403)
    }
    if ($path -eq '/api/results' -and $method -eq 'GET') {
        if ($user.role -ne 'lecturer') { return (New-Response @{ error = 'Only course lecturers can view course results.' } 403) }
        $courseId = $Request.QueryString['courseId']
        $catId = $Request.QueryString['catId']
        $results = @($script:State.attempts)
        if ($courseId) { $results = @($results | Where-Object { $_.courseId -eq $courseId }) }
        if ($catId) { $results = @($results | Where-Object { $_.catId -eq $catId }) }
        $ownedIds = @($script:State.courses | Where-Object { $_.lecturerId -eq $user.id } | ForEach-Object { $_.id })
        $results = @($results | Where-Object { $ownedIds -contains $_.courseId })
        if ($courseId -and $catId) {
            $course = Get-Course $courseId
            $cat = $script:State.cats | Where-Object { $_.id -eq $catId -and $_.courseId -eq $courseId } | Select-Object -First 1
            if (-not $course -or -not $cat) { return (New-Response @{ error = 'Course or assessment not found.' } 404) }
            if ($user.role -eq 'lecturer' -and $course.lecturerId -ne $user.id) { return (New-Response @{ error = 'You cannot view results for this course.' } 403) }
            $enrollments = @($script:State.enrollments | Where-Object { $_.courseId -eq $courseId })
            $catQuestionCount = if ($cat.questionBankId) { [int]$cat.questionCount } else { @($cat.questions).Count }
            $results = @($enrollments | ForEach-Object {
                $enrollment = $_
                $learner = $script:State.learners | Where-Object { $_.id -eq $enrollment.learnerId } | Select-Object -First 1
                $attempt = $script:State.attempts | Where-Object { $_.catId -eq $catId -and $_.learnerId -eq $enrollment.learnerId } | Select-Object -Last 1
                [pscustomobject]@{
                    id = $(if ($attempt) { $attempt.id } else { $null })
                    catId = $cat.id
                    courseId = $course.id
                    courseTitle = $course.title
                    catTitle = $cat.title
                    learnerId = $enrollment.learnerId
                    learnerName = $(if ($learner) { $learner.name } else { $enrollment.learnerName })
                    registrationNumber = $(if ($learner) { $learner.registrationNumber } else { '' })
                    score = $(if ($attempt) { $attempt.score } else { $null })
                    correct = $(if ($attempt) { $attempt.correct } else { $null })
                    total = $catQuestionCount
                    submittedAt = $(if ($attempt) { $attempt.submittedAt } else { $null })
                    attempted = [bool]$attempt
                }
            })
        }
        $results = @($results | ForEach-Object {
            [pscustomobject]@{ id = $_.id; catId = $_.catId; courseId = $_.courseId; courseTitle = $_.courseTitle; catTitle = $_.catTitle; learnerId = $_.learnerId; learnerName = $_.learnerName; registrationNumber = $_.registrationNumber; score = $_.score; correct = $_.correct; total = $_.total; submittedAt = $_.submittedAt; attempted = $(if ($null -ne $_.attempted) { $_.attempted } else { $true }) }
        })
        $integrityEvents = @($script:State.integrityEvents)
        if ($courseId) { $integrityEvents = @($integrityEvents | Where-Object { $_.courseId -eq $courseId }) }
        if ($catId) { $integrityEvents = @($integrityEvents | Where-Object { $_.catId -eq $catId }) }
        $integrityEvents = @($integrityEvents | Where-Object { $ownedIds -contains $_.courseId })
        $integrityEvents = @($integrityEvents | ForEach-Object {
            $incident = $_
            $approved = $script:State.redoApprovals | Where-Object { $_.incidentId -eq $incident.id } | Select-Object -First 1
            [pscustomobject]@{ id = $incident.id; catId = $incident.catId; courseId = $incident.courseId; catTitle = $incident.catTitle; learnerName = $incident.learnerName; eventType = $incident.eventType; createdAt = $incident.createdAt; redoApproved = [bool]$approved }
        })
        return (New-Response @{ results = $results; integrityEvents = $integrityEvents })
    }
    if ($path -eq '/api/gradebook' -and $method -eq 'GET') {
        if ($user.role -ne 'lecturer') { return (New-Response @{ error = 'Only lecturers can view a course gradebook.' } 403) }
        $courseId = $Request.QueryString['courseId']
        $course = Get-Course $courseId
        if (-not $course -or $course.lecturerId -ne $user.id) { return (New-Response @{ error = 'Course not found or you do not manage it.' } 404) }
        $cats = @($script:State.cats | Where-Object { $_.courseId -eq $course.id })
        $assignments = @($script:State.assignments | Where-Object { $_.courseId -eq $course.id })
        $rows = @($script:State.enrollments | Where-Object { $_.courseId -eq $course.id } | ForEach-Object {
            $enrollment = $_
            $learner = $script:State.learners | Where-Object { $_.id -eq $enrollment.learnerId } | Select-Object -First 1
            $catScores = @()
            foreach ($cat in $cats) {
                $attempt = $script:State.attempts | Where-Object { $_.catId -eq $cat.id -and $_.learnerId -eq $enrollment.learnerId } | Select-Object -Last 1
                if ($attempt) { $catScores += [double]$attempt.score }
            }
            $assignmentScores = @()
            foreach ($assignment in $assignments) {
                $submission = $script:State.assignmentSubmissions | Where-Object { $_.assignmentId -eq $assignment.id -and $_.learnerId -eq $enrollment.learnerId -and $null -ne $_.grade } | Select-Object -First 1
                if ($submission) { $assignmentScores += ([double]$submission.grade * 100.0 / [double]$assignment.points) }
            }
            $catAverage = if ($catScores.Count) { [Math]::Round(($catScores | Measure-Object -Average).Average, 1) } else { $null }
            $assignmentAverage = if ($assignmentScores.Count) { [Math]::Round(($assignmentScores | Measure-Object -Average).Average, 1) } else { $null }
            $components = @($catAverage, $assignmentAverage) | Where-Object { $null -ne $_ }
            [pscustomobject]@{
                learnerId = $enrollment.learnerId
                learnerName = $(if ($learner) { $learner.name } else { $enrollment.learnerName })
                registrationNumber = $(if ($learner) { $learner.registrationNumber } else { '' })
                catAverage = $catAverage
                assignmentAverage = $assignmentAverage
                overall = $(if ($components.Count) { [Math]::Round(($components | Measure-Object -Average).Average, 1) } else { $null })
                catCount = $catScores.Count
                assignmentCount = $assignmentScores.Count
            }
        })
        return (New-Response @{ courseTitle = $course.title; rows = $rows; cats = @($cats | ForEach-Object { [pscustomobject]@{ id = $_.id; title = $_.title } }); assignments = @($assignments | ForEach-Object { [pscustomobject]@{ id = $_.id; title = $_.title; points = $_.points } }) })
    }
    if ($path -eq '/api/audit' -and $method -eq 'GET') {
        if ($user.role -ne 'admin') { return (New-Response @{ error = 'Administrator access is required.' } 403) }
        $events = @($script:State.auditEvents | Select-Object -Last 500 | ForEach-Object {
            [pscustomobject]@{ createdAt = $_.createdAt; actorId = $_.actorId; actorRole = $_.actorRole; action = $_.action; targetId = $_.targetId; hash = $_.hash }
        })
        return (New-Response @{ events = $events })
    }

    if ($path -like '/api/*') { return (New-Response @{ error = 'API endpoint not found.' } 404) }

    $relative = $path.TrimStart('/').Replace('/', [IO.Path]::DirectorySeparatorChar)
    if (-not $relative) { $relative = 'index.html' }
    $isUploadRequest = $path.StartsWith('/uploads/', [StringComparison]::OrdinalIgnoreCase)
    if ($isUploadRequest) {
        $uploadRelative = $path.Substring('/uploads/'.Length).Replace('/', [IO.Path]::DirectorySeparatorChar)
        $filePath = [IO.Path]::GetFullPath((Join-Path $script:UploadRoot $uploadRelative))
    }
    else {
        $filePath = [IO.Path]::GetFullPath((Join-Path $script:Root $relative))
    }
    $rootPrefix = [IO.Path]::GetFullPath($script:Root) + [IO.Path]::DirectorySeparatorChar
    $uploadPrefix = [IO.Path]::GetFullPath($script:UploadRoot) + [IO.Path]::DirectorySeparatorChar
    $pdfLibraryPath = Join-Path 'vendor' 'jspdf.umd.min.js'
    $allowedRootFile = @('index.html', 'app.js', 'styles.css', $pdfLibraryPath) -contains $relative
    $allowedUpload = $filePath.StartsWith($uploadPrefix, [StringComparison]::OrdinalIgnoreCase)
    $allowedPath = ($allowedRootFile -and $filePath.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) -or $allowedUpload
    if (-not $allowedPath -or -not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
        return (New-Response @{ error = 'Not found.' } 404)
    }
    if ($allowedUpload) {
        if (-not $user) { return (New-Response @{ error = 'Please sign in to download this material.' } 401) }
        $resource = $script:State.resources | Where-Object { $_.content -eq $path } | Select-Object -First 1
        $course = if ($resource) { Get-Course $resource.courseId } else { $null }
        if (-not $resource -or -not $course) { return (New-Response @{ error = 'Material not found.' } 404) }
        $isEnrolled = $script:State.enrollments | Where-Object { $_.courseId -eq $course.id -and $_.learnerId -eq $user.id } | Select-Object -First 1
        $canAccess = ($user.role -eq 'lecturer' -and $course.lecturerId -eq $user.id) -or ($user.role -eq 'learner' -and $null -ne $isEnrolled)
        if (-not $canAccess) { return (New-Response @{ error = 'Enroll in this course to access its materials.' } 403) }
        if ($filePath.EndsWith('.lmsenc', [StringComparison]::OrdinalIgnoreCase)) {
            $encryptedUpload = [IO.File]::ReadAllBytes($filePath)
            $uploadBytes = Unprotect-PortalBytes $encryptedUpload $script:UploadEntropy
            $originalExtension = [IO.Path]::GetExtension([string]$resource.fileName).ToLowerInvariant()
        }
    }
    $extension = if ($originalExtension) { $originalExtension } else { [IO.Path]::GetExtension($filePath).ToLowerInvariant() }
    $mime = @{ '.html' = 'text/html; charset=utf-8'; '.css' = 'text/css; charset=utf-8'; '.js' = 'application/javascript; charset=utf-8'; '.json' = 'application/json; charset=utf-8'; '.pdf' = 'application/pdf'; '.png' = 'image/png'; '.jpg' = 'image/jpeg'; '.jpeg' = 'image/jpeg'; '.mp4' = 'video/mp4'; '.webm' = 'video/webm'; '.ogg' = 'video/ogg'; '.mov' = 'video/quicktime'; '.txt' = 'text/plain; charset=utf-8'; '.doc' = 'application/msword'; '.docx' = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'; '.ppt' = 'application/vnd.ms-powerpoint'; '.pptx' = 'application/vnd.openxmlformats-officedocument.presentationml.presentation' }
    return @{ status = 200; filePath = $(if ($null -ne $uploadBytes) { $null } else { $filePath }); fileBytes = $uploadBytes; contentType = $(if ($mime.ContainsKey($extension)) { $mime[$extension] } else { 'application/octet-stream' }) }
}

$listener = New-Object System.Net.HttpListener
$listenerHost = if ($script:OnWindows) { 'localhost' } else { '*' }
$listener.Prefixes.Add("http://${listenerHost}:$Port/")
try {
    $listener.Start()
    Write-Host "Kenya University Learning Portal is listening on port $Port."
    Write-Host 'Sign in using the configured administrator credentials.'
    while ($listener.IsListening) {
        $context = $listener.GetContext()
        try {
            $result = Handle-Request $context.Request
            $response = $context.Response
            $response.StatusCode = [int]$result.status
            $response.ContentType = [string]$result.contentType
            $response.Headers.Add('X-Content-Type-Options', 'nosniff')
            $response.Headers.Add('X-Frame-Options', 'DENY')
            $response.Headers.Add('Referrer-Policy', 'strict-origin-when-cross-origin')
            $response.Headers.Add('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
            $response.Headers.Add('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; media-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
            if ($SecureCookies) { $response.Headers.Add('Strict-Transport-Security', 'max-age=31536000; includeSubDomains') }
            if ($result.cookie) { $response.Headers.Add('Set-Cookie', [string]$result.cookie) }
            if ($null -ne $result.fileBytes) {
                $bytes = [byte[]]$result.fileBytes
            }
            elseif ($result.filePath) {
                $bytes = [IO.File]::ReadAllBytes($result.filePath)
            }
            else {
                $json = ConvertTo-Json -InputObject $result.body -Depth 100 -Compress
                $bytes = [Text.Encoding]::UTF8.GetBytes($json)
            }
            $response.ContentLength64 = $bytes.Length
            $response.OutputStream.Write($bytes, 0, $bytes.Length)
            $response.Close()
        }
        catch {
            Write-Host ("Request failed: " + $_.Exception.Message)
            try {
                $payload = [Text.Encoding]::UTF8.GetBytes('{"error":"The server could not complete this request."}')
                $context.Response.StatusCode = 500
                $context.Response.ContentType = 'application/json; charset=utf-8'
                $context.Response.ContentLength64 = $payload.Length
                $context.Response.OutputStream.Write($payload, 0, $payload.Length)
                $context.Response.Close()
            } catch {}
        }
    }
}
finally {
    $listener.Stop()
    $listener.Close()
}
