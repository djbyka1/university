param(
    [string]$StoragePath = $PSScriptRoot,
    [string]$BackupPath = ''
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$StoragePath = [IO.Path]::GetFullPath($StoragePath)
if (-not $BackupPath) { $BackupPath = Join-Path $StoragePath 'backups' }
$BackupPath = [IO.Path]::GetFullPath($BackupPath)
$dataPath = Join-Path $StoragePath 'data.json'
$databasePath = Join-Path $StoragePath 'database\portal.sqlite3'
$auditKeyPath = Join-Path $StoragePath 'database\audit.key'
$sqliteHelper = Join-Path $PSScriptRoot 'scripts\sqlite-state.js'
$uploadPath = Join-Path $StoragePath 'uploads'
$entropy = [Text.Encoding]::UTF8.GetBytes('OurUniversityLearningPortal.Backup.v1')

if (-not (Test-Path -LiteralPath $databasePath -PathType Leaf)) { throw "SQLite application data was not found at $databasePath." }
if (-not (Test-Path -LiteralPath $auditKeyPath -PathType Leaf)) { throw "Audit signing key was not found at $auditKeyPath." }
if (-not (Test-Path -LiteralPath $sqliteHelper -PathType Leaf)) { throw "SQLite helper was not found at $sqliteHelper." }
$node = Get-Command node.exe -ErrorAction SilentlyContinue
if (-not $node) { throw 'Node.js 22.5 or newer is required to validate the SQLite database before backup.' }
$integrity = & $node.Source --disable-warning=ExperimentalWarning $sqliteHelper check $databasePath 2>&1
if ($LASTEXITCODE -ne 0 -or ($integrity -join '') -ne 'ok') { throw "SQLite integrity check failed: $($integrity -join ' ')" }
if (-not (Test-Path -LiteralPath $uploadPath -PathType Container)) {
    throw "Upload directory was not found at $uploadPath."
}
New-Item -ItemType Directory -Path $BackupPath -Force | Out-Null

$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$userDirectoryRule = '*' + $currentSid + ':(OI)(CI)(F)'
& icacls.exe $BackupPath /inheritance:r /grant:r $userDirectoryRule '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' /T /C | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict permissions on the backup directory.' }

$workingPath = Join-Path $BackupPath ('.staging-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $workingPath | Out-Null
& icacls.exe $workingPath /inheritance:r /grant:r $userDirectoryRule '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' /T /C | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict permissions on the backup staging directory.' }

$archivePath = Join-Path $workingPath 'portal.zip'
try {
    New-Item -ItemType Directory -Path (Join-Path $workingPath 'database') | Out-Null
    $snapshotPath = Join-Path $workingPath 'database\portal.sqlite3'
    & $node.Source --disable-warning=ExperimentalWarning $sqliteHelper backup $databasePath $snapshotPath 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $snapshotPath -PathType Leaf)) {
        throw 'Could not create a consistent SQLite backup snapshot.'
    }
    Copy-Item -LiteralPath $auditKeyPath -Destination (Join-Path $workingPath 'database\audit.key')
    if (Test-Path -LiteralPath $dataPath -PathType Leaf) {
        Copy-Item -LiteralPath $dataPath -Destination (Join-Path $workingPath 'data.json')
    }
    Copy-Item -LiteralPath $uploadPath -Destination (Join-Path $workingPath 'uploads') -Recurse
    $archiveItems = @((Join-Path $workingPath 'database'), (Join-Path $workingPath 'uploads'))
    if (Test-Path -LiteralPath (Join-Path $workingPath 'data.json')) { $archiveItems += Join-Path $workingPath 'data.json' }
    Compress-Archive -Path $archiveItems -DestinationPath $archivePath -CompressionLevel Optimal
    $archiveBytes = [IO.File]::ReadAllBytes($archivePath)
    $protectedBytes = [Security.Cryptography.ProtectedData]::Protect($archiveBytes, $entropy, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    $backupBytes = New-Object byte[] (5 + $protectedBytes.Length)
    [Array]::Copy([Text.Encoding]::ASCII.GetBytes('LMSB1'), 0, $backupBytes, 0, 5)
    [Array]::Copy($protectedBytes, 0, $backupBytes, 5, $protectedBytes.Length)
    $backupFile = Join-Path $BackupPath ('portal-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '.lmsbackup')
    [IO.File]::WriteAllBytes($backupFile, $backupBytes)
    $userFileRule = '*' + $currentSid + ':(F)'
    & icacls.exe $backupFile /inheritance:r /grant:r $userFileRule '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not restrict permissions on the encrypted backup.' }
    Get-ChildItem -LiteralPath $BackupPath -Filter 'portal-*.lmsbackup' -File |
        Where-Object { $_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddDays(-30) } |
        Remove-Item -Force
    Write-Output $backupFile
}
finally {
    if (Test-Path -LiteralPath $workingPath) {
        Remove-Item -LiteralPath $workingPath -Recurse -Force
    }
}
