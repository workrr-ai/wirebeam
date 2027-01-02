param(
  [string]$JoinToken = ""
)

$ErrorActionPreference = "Stop"

# Enforce TLS 1.2+ on Windows PowerShell 5.1.
if ($PSVersionTable.PSVersion.Major -lt 6) {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

if (-not $JoinToken -and $env:WIREBEAM_AUTH_KEY) {
  $JoinToken = $env:WIREBEAM_AUTH_KEY
}
if ($JoinToken -and $JoinToken -notmatch '^wb_join_[A-Za-z0-9._-]+$') {
  throw "Invalid join token format. Expected a 'wb_join_...' token."
}

# Embed the base64-encoded raw 32-byte Ed25519 release public key here once published.
$PinnedReleasePubKey = ""
if ($PinnedReleasePubKey) {
  if ($env:WIREBEAM_RELEASE_PUBKEY -and $env:WIREBEAM_ALLOW_CUSTOM_PUBKEY -ne "1") {
    throw "Refusing to override pinned release public key without WIREBEAM_ALLOW_CUSTOM_PUBKEY=1."
  }
  $ReleasePubKey = if ($env:WIREBEAM_RELEASE_PUBKEY) { $env:WIREBEAM_RELEASE_PUBKEY } else { $PinnedReleasePubKey }
} else {
  $ReleasePubKey = $env:WIREBEAM_RELEASE_PUBKEY
}

function Assert-SecureUrl {
  param([string]$Url, [string]$Name = "URL", [switch]$ForceHttps)
  if ($Url -match '^https://') { return }
  if ($ForceHttps) {
    throw "Refusing HTTPS-to-non-HTTPS redirect to '$Url'."
  }
  $IsLoopback = $Url -match '^http://(127\.0\.0\.1|localhost|\[\:\:1\])(:[0-9]+)?(/|$)'
  if (-not $IsLoopback -and $env:WIREBEAM_ALLOW_HTTP -ne "1") {
    throw "Refusing insecure non-HTTPS $Name '$Url'. Set `$env:WIREBEAM_ALLOW_HTTP='1' to override for local testing."
  }
}

function Invoke-SecureDownload {
  param([string]$Uri, [string]$OutFile)
  Assert-SecureUrl -Url $Uri -Name "download URL"
  $StartedHttps = $Uri -match '^https://'
  $Current = [Uri]$Uri
  for ($Hop = 0; $Hop -le 5; $Hop++) {
    $Req = [System.Net.HttpWebRequest]::Create($Current)
    $Req.Method = "GET"
    $Req.AllowAutoRedirect = $false
    $Req.UserAgent = "wirebeam-installer"
    $Resp = $null
    try {
      $Resp = [System.Net.HttpWebResponse]$Req.GetResponse()
    } catch [System.Net.WebException] {
      if ($_.Exception.Response) {
        $Resp = [System.Net.HttpWebResponse]$_.Exception.Response
      } else {
        throw
      }
    }
    try {
      $Code = [int]$Resp.StatusCode
      if ($Code -in @(301, 302, 303, 307, 308)) {
        $Loc = $Resp.Headers["Location"]
        if (-not $Loc) { throw "Redirect response ($Code) missing Location header from $Current." }
        $Next = [Uri]::new($Current, $Loc)
        Assert-SecureUrl -Url $Next.AbsoluteUri -Name "redirect URL" -ForceHttps:$StartedHttps
        $Current = $Next
        continue
      }
      if ($Code -lt 200 -or $Code -ge 300) {
        throw "Download failed ($Code) for $Current."
      }
      $Stream = $Resp.GetResponseStream()
      $FileStream = [System.IO.File]::Create($OutFile)
      try {
        $Stream.CopyTo($FileStream)
      } finally {
        $FileStream.Dispose()
        $Stream.Dispose()
      }
      return
    } finally {
      if ($Resp) { $Resp.Dispose() }
    }
  }
  throw "Too many redirects downloading $Uri."
}

function Assert-PrivilegedInstallDir {
  param([string]$Path)
  $Resolved = [System.IO.Path]::GetFullPath($Path)
  $CheckPath = $Resolved
  while (-not (Test-Path $CheckPath)) {
    $Parent = Split-Path -Path $CheckPath -Parent
    if (-not $Parent -or $Parent -eq $CheckPath) { break }
    $CheckPath = $Parent
  }
  $TrustedSids = @(
    "S-1-5-18",     # NT AUTHORITY\SYSTEM
    "S-1-5-32-544", # BUILTIN\Administrators
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" # NT SERVICE\TrustedInstaller
  )
  $WriteMask = (
    [System.Security.AccessControl.FileSystemRights]::WriteData -bor
    [System.Security.AccessControl.FileSystemRights]::AppendData -bor
    [System.Security.AccessControl.FileSystemRights]::CreateFiles -bor
    [System.Security.AccessControl.FileSystemRights]::CreateDirectories -bor
    [System.Security.AccessControl.FileSystemRights]::Write -bor
    [System.Security.AccessControl.FileSystemRights]::Modify -bor
    [System.Security.AccessControl.FileSystemRights]::FullControl -bor
    [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [System.Security.AccessControl.FileSystemRights]::TakeOwnership
  )
  $Acl = Get-Acl -Path $CheckPath
  $OwnerSid = $Acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  if ($TrustedSids -notcontains $OwnerSid) {
    throw "Refusing to register SYSTEM scheduled task for '$Resolved': owner SID $OwnerSid of '$CheckPath' is not SYSTEM/Administrators/TrustedInstaller."
  }
  foreach ($Rule in $Acl.Access) {
    if ($Rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
    if (($Rule.FileSystemRights -band $WriteMask) -eq 0) { continue }
    $Sid = $Rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    if ($TrustedSids -notcontains $Sid -and $Sid -ne "S-1-3-0") {
      throw "Refusing to register SYSTEM scheduled task for '$Resolved': '$CheckPath' grants write access to non-admin identity $($Rule.IdentityReference.Value) ($Sid)."
    }
  }
}

$BaseUrl = if ($env:WIREBEAM_DOWNLOAD_URL) { $env:WIREBEAM_DOWNLOAD_URL.TrimEnd("/") } else { "https://wirebeam.io/releases" }
Assert-SecureUrl -Url $BaseUrl -Name "WIREBEAM_DOWNLOAD_URL"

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

if ($IsAdmin) {
  Assert-PrivilegedInstallDir -Path $InstallDir
}

Write-Host "Installing Wirebeam for Windows (x86_64) into $InstallDir..."
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wirebeam-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
  $ZipPath = Join-Path $TmpDir $Archive
  Invoke-SecureDownload -Uri "$BaseUrl/$Archive" -OutFile $ZipPath

  $ShaPath = Join-Path $TmpDir $ShaFile
  Invoke-SecureDownload -Uri "$BaseUrl/$ShaFile" -OutFile $ShaPath
  $ExpectedHash = ((Get-Content $ShaPath -Raw).Trim() -split '\s+')[0].ToLower()
  if ($ExpectedHash -notmatch '^[0-9a-f]{64}$') {
    throw "Invalid SHA-256 checksum format in $BaseUrl/$ShaFile. Aborting."
  }
  $ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLower()
  if ($ActualHash -ne $ExpectedHash) {
    throw "Checksum mismatch! Expected $ExpectedHash, got $ActualHash"
  }
  Write-Host "SHA-256 verified."

  if ($ReleasePubKey) {
    $OpenSsl = Get-Command openssl -ErrorAction SilentlyContinue
    if (-not $OpenSsl) {
      throw "openssl is required to verify Ed25519 release signatures when WIREBEAM_RELEASE_PUBKEY is set."
    }
    $SigPath = Join-Path $TmpDir "release.sig"
    $VerifyTarget = $ZipPath
    try {
      Invoke-SecureDownload -Uri "$BaseUrl/$Archive.sig" -OutFile $SigPath
    } catch {
      Invoke-SecureDownload -Uri "$BaseUrl/$ShaFile.sig" -OutFile $SigPath
      $VerifyTarget = $ShaPath
    }
    $SigBytes = [System.IO.File]::ReadAllBytes($SigPath)
    $SigBin = Join-Path $TmpDir "release.sig.bin"
    if ($SigBytes.Length -eq 64) {
      [System.IO.File]::WriteAllBytes($SigBin, $SigBytes)
    } else {
      $DecodedSig = [Convert]::FromBase64String(([System.Text.Encoding]::ASCII.GetString($SigBytes)).Trim())
      [System.IO.File]::WriteAllBytes($SigBin, $DecodedSig)
    }
    $RawKey = [Convert]::FromBase64String($ReleasePubKey.Trim())
    if ($RawKey.Length -ne 32) {
      throw "WIREBEAM_RELEASE_PUBKEY must decode to 32 raw Ed25519 bytes (got $($RawKey.Length))."
    }
    [byte[]]$SpkiPrefix = 0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00
    [byte[]]$SpkiDer = $SpkiPrefix + $RawKey
    $SpkiPath = Join-Path $TmpDir "release.pub.der"
    [System.IO.File]::WriteAllBytes($SpkiPath, $SpkiDer)
    & $OpenSsl.Source pkeyutl -verify -pubin -keyform DER -inkey $SpkiPath -rawin -in $VerifyTarget -sigfile $SigBin | Out-Null
    if ($LASTEXITCODE -ne 0) {
      throw "Ed25519 signature verification failed; aborting installation."
    }
    Write-Host "Ed25519 signature verified."
  } elseif ($env:WIREBEAM_REQUIRE_SIGNATURE -eq "1") {
    throw "WIREBEAM_REQUIRE_SIGNATURE=1 requires WIREBEAM_RELEASE_PUBKEY to be configured."
  } else {
    Write-Host "Note: WIREBEAM_RELEASE_PUBKEY not set; relying on HTTPS + SHA-256 verification."
  }

  $ExtractDir = Join-Path $TmpDir "extract"
  New-Item -ItemType Directory -Force -Path $ExtractDir | Out-Null
  $ExtractRoot = [System.IO.Path]::GetFullPath($ExtractDir)
  if (-not $ExtractRoot.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
    $ExtractRoot += [System.IO.Path]::DirectorySeparatorChar
  }
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $Zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
  try {
    foreach ($Entry in $Zip.Entries) {
      $Name = $Entry.FullName
      if (-not $Name) { continue }
      if ($Name.StartsWith("/") -or $Name.StartsWith("\") -or $Name -match '^[A-Za-z]:') {
        throw "Refusing unsafe absolute archive entry '$Name'."
      }
      $Segments = $Name -split '[\\/]'
      if ($Segments -contains "..") {
        throw "Refusing unsafe traversal archive entry '$Name'."
      }
      $UnixType = (($Entry.ExternalAttributes -shr 16) -band 0xF000)
      if ($UnixType -ne 0 -and $UnixType -ne 0x8000 -and $UnixType -ne 0x4000) {
        throw "Refusing unsafe special/link archive entry '$Name'."
      }
      $DestPath = [System.IO.Path]::GetFullPath((Join-Path $ExtractRoot $Name))
      if (-not $DestPath.StartsWith($ExtractRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing archive entry escaping extraction directory: '$Name'."
      }
    }
  } finally {
    $Zip.Dispose()
  }
  Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force

  $WintunSrc = Join-Path $ExtractDir "wintun.dll"
  if (Test-Path $WintunSrc) {
    $WintunSig = Get-AuthenticodeSignature -FilePath $WintunSrc
    if ($WintunSig.Status -ne "Valid") {
      throw "Refusing to install wintun.dll with invalid Authenticode signature (status: $($WintunSig.Status))."
    }
    Write-Host "wintun.dll Authenticode signature verified ($($WintunSig.SignerCertificate.Subject))."
  }

  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  if ($IsAdmin) {
    Assert-PrivilegedInstallDir -Path $InstallDir
  }

  # Stop running daemon before replacing binaries
  if ($IsAdmin) {
    Stop-ScheduledTask -TaskName "WirebeamDaemon" -ErrorAction SilentlyContinue
  }
  Get-Process -Name "wirebeam-daemon" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 400

  Copy-Item -Path (Join-Path $ExtractDir "wirebeam.exe") -Destination (Join-Path $InstallDir "wirebeam.exe") -Force
  Copy-Item -Path (Join-Path $ExtractDir "wirebeam-daemon.exe") -Destination (Join-Path $InstallDir "wirebeam-daemon.exe") -Force
  if (Test-Path $WintunSrc) {
    Copy-Item -Path $WintunSrc -Destination (Join-Path $InstallDir "wintun.dll") -Force
  }

  # Add InstallDir to PATH while preserving REG_EXPAND_SZ value kind.
  $RegRoot = if ($IsAdmin) { [Microsoft.Win32.Registry]::LocalMachine } else { [Microsoft.Win32.Registry]::CurrentUser }
  $RegSubKey = if ($IsAdmin) { "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" } else { "Environment" }
  $ScopeLabel = if ($IsAdmin) { "Machine" } else { "User" }
  $EnvKey = $RegRoot.OpenSubKey($RegSubKey, $true)
  try {
    $CurrentPath = [string]$EnvKey.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $ValueKind = try { $EnvKey.GetValueKind("Path") } catch { [Microsoft.Win32.RegistryValueKind]::ExpandString }
    if ($ValueKind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString -and $ValueKind -ne [Microsoft.Win32.RegistryValueKind]::String) {
      $ValueKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
    }
    $Entries = @($CurrentPath -split ";" | Where-Object { $_ -ne "" })
    if ($Entries -notcontains $InstallDir) {
      $NewPath = ($Entries + $InstallDir) -join ";"
      $EnvKey.SetValue("Path", $NewPath, $ValueKind)
      $env:Path = "$env:Path;$InstallDir"
      Write-Host "Added $InstallDir to $ScopeLabel PATH (preserved $ValueKind)."
    }
  } finally {
    if ($EnvKey) { $EnvKey.Dispose() }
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
    $WirebeamExe = Join-Path $InstallDir "wirebeam.exe"
    $UpHelp = (& $WirebeamExe up --help 2>&1) -join "`n"
    if ($UpHelp -match '--key-stdin') {
      $JoinToken | & $WirebeamExe up --key-stdin
    } elseif ($UpHelp -match 'WIREBEAM_JOIN_TOKEN') {
      $env:WIREBEAM_JOIN_TOKEN = $JoinToken
      try {
        & $WirebeamExe up
      } finally {
        Remove-Item Env:WIREBEAM_JOIN_TOKEN -ErrorAction SilentlyContinue
      }
    } else {
      & $WirebeamExe up --key $JoinToken
    }
  } else {
    Write-Host "Next step: run 'wirebeam up' (or 'wirebeam up --key <wb_join_...>')"
  }
} finally {
  Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
