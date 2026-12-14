param(
    [Parameter(Mandatory = $true)]
    [string]$BackupFile,
    [Parameter(Mandatory = $true)]
    [string]$DestinationPath
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$BackupFile = (Resolve-Path -LiteralPath $BackupFile).Path
$DestinationPath = [IO.Path]::GetFullPath($DestinationPath)
if (Test-Path -LiteralPath $DestinationPath) {
    throw "Destination already exists; choose an empty restore destination: $DestinationPath"
}

$backupBytes = [IO.File]::ReadAllBytes($BackupFile)
if ($backupBytes.Length -le 5 -or [Text.Encoding]::ASCII.GetString($backupBytes, 0, 5) -ne 'LMSB1') {
    throw 'This is not a recognized portal backup.'
}
$protectedBytes = New-Object byte[] ($backupBytes.Length - 5)
[Array]::Copy($backupBytes, 5, $protectedBytes, 0, $protectedBytes.Length)
$entropy = [Text.Encoding]::UTF8.GetBytes('OurUniversityLearningPortal.Backup.v1')
$archiveBytes = [Security.Cryptography.ProtectedData]::Unprotect($protectedBytes, $entropy, [Security.Cryptography.DataProtectionScope]::CurrentUser)

$stagingPath = Join-Path ([IO.Path]::GetTempPath()) ('portal-restore-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stagingPath | Out-Null
try {
    $archivePath = Join-Path $stagingPath 'portal.zip'
    [IO.File]::WriteAllBytes($archivePath, $archiveBytes)
    Expand-Archive -LiteralPath $archivePath -DestinationPath $stagingPath
    $restoredDatabase = Join-Path $stagingPath 'database\portal.sqlite3'
    $restoredData = Join-Path $stagingPath 'data.json'
    if (-not (Test-Path -LiteralPath $restoredDatabase -PathType Leaf) -and -not (Test-Path -LiteralPath $restoredData -PathType Leaf)) {
        throw 'Backup archive contains neither a SQLite database nor legacy application data.'
    }
    New-Item -ItemType Directory -Path $DestinationPath | Out-Null
    if (Test-Path -LiteralPath $restoredDatabase -PathType Leaf) {
        $destinationDatabase = Join-Path $DestinationPath 'database'
        New-Item -ItemType Directory -Path $destinationDatabase | Out-Null
        Copy-Item -LiteralPath $restoredDatabase -Destination (Join-Path $destinationDatabase 'portal.sqlite3')
        $restoredAuditKey = Join-Path $stagingPath 'database\audit.key'
        if (Test-Path -LiteralPath $restoredAuditKey -PathType Leaf) {
            Copy-Item -LiteralPath $restoredAuditKey -Destination (Join-Path $destinationDatabase 'audit.key')
        }
    }
    if (Test-Path -LiteralPath $restoredData -PathType Leaf) {
        $dataBytes = [IO.File]::ReadAllBytes($restoredData)
        if ($dataBytes.Length -le 5 -or [Text.Encoding]::ASCII.GetString($dataBytes, 0, 5) -ne 'LMSD1') {
            throw 'Backup legacy application data is not encrypted.'
        }
        Copy-Item -LiteralPath $restoredData -Destination (Join-Path $DestinationPath 'data.json')
    }
    $restoredUploads = Join-Path $stagingPath 'uploads'
    if (Test-Path -LiteralPath $restoredUploads -PathType Container) {
        Copy-Item -LiteralPath $restoredUploads -Destination (Join-Path $DestinationPath 'uploads') -Recurse
    }
    $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $userDirectoryRule = '*' + $currentSid + ':(OI)(CI)(F)'
    foreach ($directory in @($DestinationPath, (Join-Path $DestinationPath 'database'), (Join-Path $DestinationPath 'uploads'))) {
        if (-not (Test-Path -LiteralPath $directory -PathType Container)) { continue }
        & icacls.exe $directory /inheritance:r /grant:r $userDirectoryRule '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' /T /C | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not restrict permissions on restored directory $directory." }
    }
    $userFileRule = '*' + $currentSid + ':(F)'
    foreach ($file in Get-ChildItem -LiteralPath $DestinationPath -File -Recurse) {
        & icacls.exe $file.FullName /inheritance:r /grant:r $userFileRule '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not restrict permissions on restored file $($file.FullName)." }
    }
    Write-Output "Encrypted backup restored to $DestinationPath. Start the server with -StoragePath `"$DestinationPath`". Legacy data will migrate to SQLite on first start if the backup predates SQLite."
}
finally {
    if (Test-Path -LiteralPath $stagingPath) {
        Remove-Item -LiteralPath $stagingPath -Recurse -Force
    }
}
