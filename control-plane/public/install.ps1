param(
  [string]$JoinToken = ""
)

$ErrorActionPreference = "Stop"

$BaseUrl = if ($env:WIREBEAM_DOWNLOAD_URL) { $env:WIREBEAM_DOWNLOAD_URL.TrimEnd("/") } else { "https://wirebeam.io/releases" }
if ($BaseUrl -notmatch '^https://') {
  $IsLoopback = $BaseUrl -match '^http://(127\.0\.0\.1|localhost|\[\:\:1\])(:[0-9]+)?(/|$)'
  if (-not $IsLoopback -and $env:WIREBEAM_ALLOW_HTTP -ne "1") {
    throw "Refusing insecure non-HTTPS download URL '$BaseUrl'. Set `$env:WIREBEAM_ALLOW_HTTP='1' to override for local testing."
  }
}
$Archive = "wirebeam-x86_64-pc-windows-msvc.zip"
$ShaFile = "wirebeam-x86_64-pc-windows-msvc.sha256"

$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$InstallDir = if ($env:WIREBEAM_INSTALL_DIR) {
  $env:WIREBEAM_INSTALL_DIR
} elseif ($IsAdmin) {
  Join-Path $env:ProgramFiles "Wirebeam"
} else {
  Join-Path $env:LOCALAPPDATA "Wirebeam"
}

Write-Host "Installing Wirebeam for Windows (x86_64) into $InstallDir..."
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wirebeam-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
  $ZipPath = Join-Path $TmpDir $Archive
  Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Archive" -OutFile $ZipPath

  $ShaPath = Join-Path $TmpDir $ShaFile
  Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$ShaFile" -OutFile $ShaPath
  $ExpectedHash = ((Get-Content $ShaPath -Raw).Trim() -split '\s+')[0].ToLower()
  if ($ExpectedHash.Length -ne 64) {
    throw "Invalid SHA-256 checksum format in $BaseUrl/$ShaFile. Aborting."
  }
  $ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLower()
  if ($ActualHash -ne $ExpectedHash) {
    throw "Checksum mismatch! Expected $ExpectedHash, got $ActualHash"
  }
  Write-Host "SHA-256 verified."

  $ExtractDir = Join-Path $TmpDir "extract"
  Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force

  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

  # Stop running daemon before replacing binaries
  if ($IsAdmin) {
    Stop-ScheduledTask -TaskName "WirebeamDaemon" -ErrorAction SilentlyContinue
  }
  Get-Process -Name "wirebeam-daemon" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 400

  Copy-Item -Path (Join-Path $ExtractDir "wirebeam.exe") -Destination (Join-Path $InstallDir "wirebeam.exe") -Force
  Copy-Item -Path (Join-Path $ExtractDir "wirebeam-daemon.exe") -Destination (Join-Path $InstallDir "wirebeam-daemon.exe") -Force
  if (Test-Path (Join-Path $ExtractDir "wintun.dll")) {
    Copy-Item -Path (Join-Path $ExtractDir "wintun.dll") -Destination (Join-Path $InstallDir "wintun.dll") -Force
  }

  # Add InstallDir to PATH if missing
  $Scope = if ($IsAdmin) { "Machine" } else { "User" }
  $CurrentPath = [Environment]::GetEnvironmentVariable("Path", $Scope)
  if (-not $CurrentPath) { $CurrentPath = "" }
  $Entries = $CurrentPath -split ";" | Where-Object { $_ -ne "" }
  if ($Entries -notcontains $InstallDir) {
    $NewPath = ($Entries + $InstallDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $NewPath, $Scope)
    $env:Path = "$env:Path;$InstallDir"
    Write-Host "Added $InstallDir to $Scope PATH."
  }

  if ($IsAdmin) {
    $DaemonExe = Join-Path $InstallDir "wirebeam-daemon.exe"
    $Action = New-ScheduledTaskAction -Execute $DaemonExe -WorkingDirectory $InstallDir
    $Trigger = New-ScheduledTaskTrigger -AtStartup
    $Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName "WirebeamDaemon" -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
    Start-ScheduledTask -TaskName "WirebeamDaemon"
    Write-Host "Installed and started WirebeamDaemon scheduled task (SYSTEM / Wintun enabled)."
  } else {
    Write-Host "Installed without Administrator privileges. Re-run PowerShell as Administrator to install the background Wintun tunnel service."
  }

  Write-Host "Wirebeam installed successfully."
  if ($JoinToken) {
    & (Join-Path $InstallDir "wirebeam.exe") up --key $JoinToken
  } else {
    Write-Host "Next step: run 'wirebeam up' (or 'wirebeam up --key <wb_join_...>')"
  }
} finally {
  Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
