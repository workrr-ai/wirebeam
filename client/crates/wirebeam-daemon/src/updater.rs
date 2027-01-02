use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::Duration;
use wirebeam_core::VERSION;

pub const INITIAL_CHECK_DELAY: Duration = Duration::from_secs(5 * 60);
pub const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const MAX_UPDATE_ARCHIVE_BYTES: u64 = 200 * 1024 * 1024; // 200 MiB

fn fixed_tool_path(candidates: &[&str]) -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    for c in candidates {
        let p = Path::new(c);
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
    }
    Err(format!("Required system tool not found at fixed path(s): {}", candidates.join(", ")).into())
}

#[cfg(target_os = "windows")]
fn windows_system_tool(rel_under_system32: &str) -> PathBuf {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    Path::new(&sys_root).join("System32").join(rel_under_system32)
}

#[derive(Debug, Deserialize)]
pub struct ReleaseTarget {
    pub url: String,
    pub sha256: String,
    pub sig: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub build: String,
    #[allow(dead_code)]
    pub published_at: Option<String>,
    #[allow(dead_code)]
    pub force_after_hours: Option<u64>,
    pub sig: Option<String>,
    pub targets: HashMap<String, ReleaseTarget>,
}

fn parse_semver_triplet(v: &str) -> Option<(u64, u64, u64)> {
    let stripped = v.trim().trim_start_matches(['v', 'V']);
    let core = stripped.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver_triplet(current), parse_semver_triplet(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

pub fn is_allowed_releases_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if parsed.host_str().is_none() {
        return false;
    }
    if parsed.scheme() == "https" {
        return true;
    }
    if cfg!(debug_assertions) || cfg!(test) {
        return parsed.scheme() == "http"
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    }
    false
}

pub fn extract_url_host(url: &str) -> Option<String> {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        &host_port[1..end]
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

pub fn releases_base_for_control_url(control_url: &str) -> String {
    if let Ok(override_url) = std::env::var("WIREBEAM_RELEASES_URL") {
        let trimmed = override_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if extract_url_host(control_url).as_deref() == Some("dev.wirebeam.io") {
        "https://dev.wirebeam.io/releases".to_string()
    } else {
        "https://wirebeam.io/releases".to_string()
    }
}

/// Validates that an archive member path cannot traverse outside the extraction directory.
pub fn is_safe_archive_entry(entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return false;
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return false;
    }
    if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        return false;
    }
    for part in trimmed.split(['/', '\\']) {
        if part == ".." {
            return false;
        }
    }
    true
}

/// Validates a `tar -tvzf` verbose listing line, allowing only regular files (`-`) and directories (`d`).
/// Rejects symlinks (`l`), hardlinks (`h`), device nodes (`b`/`c`), FIFOs (`p`), sockets (`s`),
/// and link arrow annotations.
pub fn is_safe_tar_verbose_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Some(first) = trimmed.chars().next() else {
        return false;
    };
    if !matches!(first, '-' | 'd') {
        return false;
    }
    if trimmed.contains(" -> ") || trimmed.contains(" link to ") {
        return false;
    }
    true
}

fn should_auto_update_from_env(auto_update: Option<&str>, no_tun: Option<&str>) -> bool {
    if let Some(v) = auto_update {
        let l = v.trim().to_ascii_lowercase();
        if l == "0" || l == "false" {
            return false;
        }
    }
    if let Some(v) = no_tun {
        let l = v.trim().to_ascii_lowercase();
        if l == "1" || l == "true" {
            return false;
        }
    }
    true
}

pub fn should_auto_update_enabled() -> bool {
    let auto_update = std::env::var("WIREBEAM_AUTO_UPDATE").ok();
    let no_tun = std::env::var("WIREBEAM_NO_TUN").ok();
    should_auto_update_from_env(auto_update.as_deref(), no_tun.as_deref())
}

pub fn current_target_triple() -> Option<&'static str> {
    match (std::env::consts::ARCH, std::env::consts::OS) {
        ("aarch64", "macos") => Some("aarch64-apple-darwin"),
        ("x86_64", "macos") => Some("x86_64-apple-darwin"),
        ("x86_64", "linux") => Some("x86_64-unknown-linux-gnu"),
        ("aarch64", "linux") => Some("aarch64-unknown-linux-gnu"),
        ("x86_64", "windows") => Some("x86_64-pc-windows-msvc"),
        _ => None,
    }
}

fn sha256_file_hex(path: &Path) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(target_os = "windows")]
    let out = {
        let ps_exe = windows_system_tool("WindowsPowerShell\\v1.0\\powershell.exe");
        let escaped = path.to_string_lossy().replace('\'', "''");
        let script = format!("(Get-FileHash -LiteralPath '{escaped}' -Algorithm SHA256).Hash.ToLower()");
        StdCommand::new(&ps_exe)
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()?
    };
    #[cfg(target_os = "macos")]
    let out = {
        let shasum = fixed_tool_path(&["/usr/bin/shasum"])?;
        StdCommand::new(shasum).args(["-a", "256"]).arg(path).output()?
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let out = {
        let sha256sum = fixed_tool_path(&["/usr/bin/sha256sum", "/bin/sha256sum"])?;
        StdCommand::new(sha256sum).arg(path).output()?
    };

    if !out.status.success() {
        return Err("Failed to compute SHA-256 checksum.".into());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let hash = text.split_whitespace().next().unwrap_or("").to_lowercase();
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Unexpected SHA-256 output.".into());
    }
    Ok(hash)
}

fn make_temp_dir() -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    let nonce = wirebeam_core::crypto::random_hex_token(16);
    let tmp_dir = std::env::temp_dir().join(format!("wb-autoupdate-{nonce}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&tmp_dir)?;
    }
    #[cfg(target_os = "windows")]
    {
        // Exclusive creation + restrictive DACL (fail closed on error).
        std::fs::DirBuilder::new().create(&tmp_dir)?;
        let icacls = windows_system_tool("icacls.exe");
        let dir_str = tmp_dir.to_string_lossy().into_owned();
        let status = StdCommand::new(&icacls)
            .args([
                &dir_str,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)(F)",
                "/grant:r",
                "*S-1-5-32-544:(OI)(CI)(F)",
            ])
            .status();
        if !matches!(status, Ok(s) if s.success()) {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Failed to apply restrictive ACL to temporary update directory.".into());
        }
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        std::fs::DirBuilder::new().create(&tmp_dir)?;
    }
    Ok(tmp_dir)
}

#[cfg(unix)]
fn atomic_replace_unix(src: &Path, dst: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let src_meta = std::fs::symlink_metadata(src)?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_file() {
        return Err("Refusing to install non-regular or symlink update binary.".into());
    }
    let parent = dst.parent().ok_or("Destination binary has no parent directory")?;
    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Invalid destination filename")?;
    let nonce = wirebeam_core::crypto::random_hex_token(16);
    let staged = parent.join(format!(".{file_name}.update.{nonce}"));
    let mut src_file = std::fs::File::open(src)?;
    let mut dst_file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o755)
        .open(&staged)?;
    if let Err(e) = std::io::copy(&mut src_file, &mut dst_file) {
        drop(dst_file);
        let _ = std::fs::remove_file(&staged);
        return Err(e.into());
    }
    if let Err(e) = dst_file.set_permissions(std::fs::Permissions::from_mode(0o755)) {
        drop(dst_file);
        let _ = std::fs::remove_file(&staged);
        return Err(e.into());
    }
    let _ = dst_file.sync_all();
    drop(dst_file);
    if let Err(e) = std::fs::rename(&staged, dst) {
        let _ = std::fs::remove_file(&staged);
        return Err(e.into());
    }
    Ok(())
}

#[cfg(unix)]
fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .unwrap_or(false)
}

#[cfg(unix)]
fn find_extracted_binary(tmp_dir: &Path, name: &str) -> Option<PathBuf> {
    let direct = tmp_dir.join(name);
    if is_regular_non_symlink(&direct) {
        return Some(direct);
    }
    // macOS release tarball wraps binaries inside Wirebeam.app/Contents/MacOS/
    let app_bin = tmp_dir
        .join("Wirebeam.app")
        .join("Contents")
        .join("MacOS")
        .join(name);
    if is_regular_non_symlink(&app_bin) {
        return Some(app_bin);
    }
    None
}

async fn download_to_file_capped(
    client: &reqwest::Client,
    url: &str,
    dst: &Path,
    max_bytes: u64,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::io::Write;
    let mut resp = client.get(url).send().await?.error_for_status()?;
    if !is_allowed_releases_url(resp.url().as_str()) {
        return Err("Release archive redirect targeted an insecure non-HTTPS URL.".into());
    }
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes {
            return Err(format!("Release archive exceeds maximum size limit ({cl} bytes).").into());
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dst)?;
    let mut total = 0u64;
    while let Some(chunk) = resp.chunk().await? {
        total = total.saturating_add(chunk.len() as u64);
        if total > max_bytes {
            drop(file);
            let _ = std::fs::remove_file(dst);
            return Err(format!("Release archive exceeded maximum size limit ({max_bytes} bytes).").into());
        }
        file.write_all(&chunk)?;
    }
    file.flush()?;
    Ok(())
}

async fn check_and_apply_update(
    control_url: &str,
    manager: &crate::NetworkManager,
    dns_states: &crate::DnsStates,
    attest_hub: &crate::attest::AttestHub,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let Some(target_key) = current_target_triple() else {
        return Ok(());
    };
    let base = releases_base_for_control_url(control_url);
    if !is_allowed_releases_url(&base) {
        return Err(format!("Refusing insecure releases URL: {base}").into());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 10 {
                attempt.error("too many redirects")
            } else if !is_allowed_releases_url(attempt.url().as_str()) {
                attempt.error("refusing redirect to disallowed non-HTTPS releases URL")
            } else {
                attempt.follow()
            }
        }))
        .build()?;
    let manifest_resp = client
        .get(format!("{base}/latest.json"))
        .header("Cache-Control", "no-cache")
        .send()
        .await?
        .error_for_status()?;
    if !is_allowed_releases_url(manifest_resp.url().as_str()) {
        return Err("Refusing release manifest redirected to non-HTTPS URL.".into());
    }
    let manifest: ReleaseManifest = manifest_resp.json().await?;

    if !is_newer_version(VERSION, &manifest.version) {
        return Ok(());
    }

    let Some(target) = manifest.targets.get(target_key) else {
        return Ok(());
    };
    if !is_allowed_releases_url(&target.url) {
        return Err("Refusing to download release archive over non-HTTPS URL.".into());
    }

    verify_release_signature(&manifest, target_key, target)?;

    let exe_path = std::env::current_exe()?;
    let exe_dir = exe_path
        .parent()
        .ok_or("Current daemon executable has no parent directory.")?
        .to_path_buf();

    // Check write permissions before downloading a large archive.
    let probe_path = exe_dir.join(format!(".wirebeam-write-probe.{}", std::process::id()));
    let writable = tokio::task::spawn_blocking(move || {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe_path)
        {
            Ok(_) => {
                let _ = std::fs::remove_file(&probe_path);
                Ok(())
            }
            Err(e) => Err(e),
        }
    })
    .await?;
    if let Err(e) = writable {
        eprintln!(
            "Auto-update v{} available, but {} is not writable ({e}); run `sudo wirebeam update` to upgrade.",
            manifest.version,
            exe_dir.display()
        );
        return Ok(());
    }

    println!(
        "Auto-update: downloading Wirebeam v{} ({}) for {target_key}...",
        manifest.version, manifest.build
    );
    let tmp_dir = tokio::task::spawn_blocking(make_temp_dir).await??;
    let archive_name = if cfg!(target_os = "windows") {
        "update.zip"
    } else {
        "update.tar.gz"
    };
    let archive_path = tmp_dir.join(archive_name);
    if let Err(e) = download_to_file_capped(&client, &target.url, &archive_path, MAX_UPDATE_ARCHIVE_BYTES).await {
        let rm_dir = tmp_dir.clone();
        let _ = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(rm_dir)).await;
        return Err(e);
    }

    let hash_path = archive_path.clone();
    let actual_hash = match tokio::task::spawn_blocking(move || sha256_file_hex(&hash_path)).await? {
        Ok(h) => h,
        Err(e) => {
            let rm_dir = tmp_dir.clone();
            let _ = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(rm_dir)).await;
            return Err(e);
        }
    };
    if actual_hash != target.sha256.to_lowercase() {
        let rm_dir = tmp_dir.clone();
        let _ = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(rm_dir)).await;
        return Err(format!(
            "Auto-update checksum mismatch: expected {}, got {actual_hash}",
            target.sha256
        )
        .into());
    }

    #[cfg(unix)]
    {
        let install_res = {
            let tmp_dir_c = tmp_dir.clone();
            let archive_path_c = archive_path.clone();
            let exe_path_c = exe_path.clone();
            let exe_dir_c = exe_dir.clone();
            tokio::task::spawn_blocking(move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
                let tar_bin = fixed_tool_path(&["/usr/bin/tar", "/bin/tar"])?;
                let verbose_out = StdCommand::new(&tar_bin)
                    .args(["-tvzf"])
                    .arg(&archive_path_c)
                    .output()?;
                if !verbose_out.status.success() {
                    return Err("Failed to inspect auto-update tar.gz archive entry types.".into());
                }
                for line in String::from_utf8_lossy(&verbose_out.stdout).lines() {
                    if !is_safe_tar_verbose_line(line) {
                        return Err(format!("Unsafe archive entry type rejected: {line}").into());
                    }
                }
                let list_out = StdCommand::new(&tar_bin)
                    .args(["-tzf"])
                    .arg(&archive_path_c)
                    .output()?;
                if !list_out.status.success() {
                    return Err("Failed to inspect auto-update tar.gz archive entries.".into());
                }
                for line in String::from_utf8_lossy(&list_out.stdout).lines() {
                    if !is_safe_archive_entry(line) {
                        return Err(format!("Unsafe archive entry rejected: {line}").into());
                    }
                }
                let extract = StdCommand::new(&tar_bin)
                    .args(["-xzf"])
                    .arg(&archive_path_c)
                    .args(["-C"])
                    .arg(&tmp_dir_c)
                    .status()?;
                if !extract.success() {
                    return Err("Failed to extract auto-update tar.gz archive.".into());
                }
                let Some(new_daemon) = find_extracted_binary(&tmp_dir_c, "wirebeam-daemon") else {
                    return Err("Auto-update archive is missing wirebeam-daemon binary.".into());
                };
                atomic_replace_unix(&new_daemon, &exe_path_c)?;
                if let Some(new_cli) = find_extracted_binary(&tmp_dir_c, "wirebeam") {
                    let cli_dst = exe_dir_c.join("wirebeam");
                    if let Err(e) = atomic_replace_unix(&new_cli, &cli_dst) {
                        eprintln!("Auto-update: could not replace {} ({e}).", cli_dst.display());
                    }
                }
                Ok(())
            })
            .await?
        };
        let rm_dir = tmp_dir.clone();
        let _ = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(rm_dir)).await;
        install_res?;

        println!(
            "Auto-update: installed Wirebeam v{}; cleaning up engines & re-execing daemon...",
            manifest.version
        );
        crate::stop_all_slots(manager, dns_states, attest_hub).await;
        use std::os::unix::process::CommandExt;
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        let err = StdCommand::new(&exe_path).args(&args).exec();
        Err(format!("Auto-update re-exec failed: {err}").into())
    }

    #[cfg(target_os = "windows")]
    {
        let install_res = {
            let tmp_dir_c = tmp_dir.clone();
            let archive_path_c = archive_path.clone();
            let exe_path_c = exe_path.clone();
            let exe_dir_c = exe_dir.clone();
            tokio::task::spawn_blocking(move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
                let ps_exe = windows_system_tool("WindowsPowerShell\\v1.0\\powershell.exe");
                let src_escaped = archive_path_c.to_string_lossy().replace('\'', "''");
                let dst_escaped = tmp_dir_c.to_string_lossy().replace('\'', "''");
                let ps = format!(
                    "Add-Type -AssemblyName System.IO.Compression.FileSystem; $z = [System.IO.Compression.ZipFile]::OpenRead('{src_escaped}'); try {{ foreach ($e in $z.Entries) {{ $n = $e.FullName; if ($n -match '(^|[\\\\/])\\.\\.([\\\\/]|$)' -or $n.StartsWith('/') -or $n.StartsWith('\\') -or $n -match '^[A-Za-z]:') {{ throw \"Unsafe archive entry: $n\" }} }} }} finally {{ $z.Dispose() }}; Expand-Archive -LiteralPath '{src_escaped}' -DestinationPath '{dst_escaped}' -Force"
                );
                let extract = StdCommand::new(&ps_exe)
                    .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
                    .status()?;
                if !extract.success() {
                    return Err("Failed to extract auto-update zip archive.".into());
                }
                let new_daemon = tmp_dir_c.join("wirebeam-daemon.exe");
                let d_meta = std::fs::symlink_metadata(&new_daemon)?;
                if d_meta.file_type().is_symlink() || !d_meta.file_type().is_file() {
                    return Err("Auto-update archive is missing regular wirebeam-daemon.exe binary.".into());
                }
                let old_daemon = exe_dir_c.join("wirebeam-daemon.exe.old");
                let _ = std::fs::remove_file(&old_daemon);
                std::fs::rename(&exe_path_c, &old_daemon)?;
                if let Err(e) = std::fs::copy(&new_daemon, &exe_path_c) {
                    let _ = std::fs::rename(&old_daemon, &exe_path_c);
                    return Err(e.into());
                }
                let new_cli = tmp_dir_c.join("wirebeam.exe");
                if let Ok(c_meta) = std::fs::symlink_metadata(&new_cli) {
                    if !c_meta.file_type().is_symlink() && c_meta.file_type().is_file() {
                        let cli_dst = exe_dir_c.join("wirebeam.exe");
                        let old_cli = exe_dir_c.join("wirebeam.exe.old");
                        let _ = std::fs::remove_file(&old_cli);
                        if cli_dst.exists() {
                            let _ = std::fs::rename(&cli_dst, &old_cli);
                        }
                        if let Err(e) = std::fs::copy(&new_cli, &cli_dst) {
                            eprintln!("Auto-update: could not replace {} ({e}).", cli_dst.display());
                        }
                    }
                }
                Ok(())
            })
            .await?
        };
        let rm_dir = tmp_dir.clone();
        let _ = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(rm_dir)).await;
        install_res?;
        println!(
            "Auto-update: installed Wirebeam v{}; cleaning up engines & restarting daemon...",
            manifest.version
        );
        crate::stop_all_slots(manager, dns_states, attest_hub).await;
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        let _ = StdCommand::new(&exe_path).args(&args).spawn();
        std::process::exit(0);
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        Ok(())
    }
}

/// Periodically checks for newer Wirebeam releases and applies updates automatically
/// (initial delay 5 min, interval 6 hours — always within 24 hours).
pub async fn run_auto_updater(
    control_url: String,
    manager: crate::NetworkManager,
    dns_states: crate::DnsStates,
    attest_hub: crate::attest::AttestHub,
) {
    tokio::time::sleep(INITIAL_CHECK_DELAY).await;
    loop {
        if let Err(e) = check_and_apply_update(&control_url, &manager, &dns_states, &attest_hub).await {
            eprintln!("Auto-update check failed: {e}");
        }
        tokio::time::sleep(CHECK_INTERVAL).await;
    }
}

/// CL-04: Resolves the authoritative Ed25519 release public key.
/// Compile-time `option_env!("WIREBEAM_RELEASE_PUBKEY")` takes precedence over runtime env
/// unless `allow_custom_pubkey` is explicitly enabled (debug builds only).
/// Fails closed if no key is configured unless `allow_unsigned` (debug builds only) is true.
fn resolve_release_pubkey(
    compiled: Option<&str>,
    env_override: Option<&str>,
    allow_custom_pubkey: bool,
    allow_unsigned: bool,
) -> Result<Option<String>, String> {
    let norm = |v: Option<&str>| {
        v.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let chosen = if allow_custom_pubkey {
        norm(env_override).or_else(|| norm(compiled))
    } else {
        norm(compiled).or_else(|| norm(env_override))
    };
    match chosen {
        Some(key) => Ok(Some(key)),
        None if allow_unsigned => Ok(None),
        None => Err(
            "Release Ed25519 public key is not configured; refusing unverified update."
                .to_string(),
        ),
    }
}

fn verify_release_signature_with_pubkey(
    manifest: &ReleaseManifest,
    target_key: &str,
    target: &ReleaseTarget,
    release_pubkey: Option<&str>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if let Some(pubkey_b64) = release_pubkey {
        let sig_b64 = target
            .sig
            .as_deref()
            .or(manifest.sig.as_deref())
            .ok_or("Release manifest is missing required Ed25519 signature (`sig`).")?;
        let signed_msg = format!(
            "{}:{}:{}:{}",
            manifest.version, manifest.build, target_key, target.sha256
        );
        wirebeam_core::crypto::verify_ed25519_signature(
            pubkey_b64,
            signed_msg.as_bytes(),
            sig_b64,
        )
        .map_err(|_| "Release manifest Ed25519 signature verification failed.")?;
    }
    Ok(())
}

fn verify_release_signature(
    manifest: &ReleaseManifest,
    target_key: &str,
    target: &ReleaseTarget,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Release builds never honor runtime override flags (WIREBEAM_ALLOW_UNSIGNED_UPDATES /
    // WIREBEAM_ALLOW_CUSTOM_PUBKEY / WIREBEAM_RELEASE_PUBKEY).
    #[cfg(debug_assertions)]
    let (env_pubkey, allow_custom, allow_unsigned) = (
        std::env::var("WIREBEAM_RELEASE_PUBKEY").ok(),
        matches!(
            std::env::var("WIREBEAM_ALLOW_CUSTOM_PUBKEY").as_deref(),
            Ok("1" | "true" | "TRUE")
        ),
        true,
    );
    #[cfg(not(debug_assertions))]
    let (env_pubkey, allow_custom, allow_unsigned): (Option<String>, bool, bool) =
        (None, false, false);

    let release_pubkey = resolve_release_pubkey(
        option_env!("WIREBEAM_RELEASE_PUBKEY"),
        env_pubkey.as_deref(),
        allow_custom,
        allow_unsigned,
    )?;
    verify_release_signature_with_pubkey(manifest, target_key, target, release_pubkey.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_correctly() {
        assert!(is_newer_version("0.2.7", "0.2.8"));
        assert!(is_newer_version("0.2.7", "v0.3.0"));
        assert!(is_newer_version("0.2.7", "1.0.0"));
        assert!(is_newer_version("0.2.7", "0.2.8-rc1"));
        assert!(is_newer_version("0.2", "0.2.1"));
        assert!(!is_newer_version("0.2.8", "0.2.8"));
        assert!(!is_newer_version("0.2.8", "0.2.7"));
        assert!(!is_newer_version("1.0.0", "0.9.9"));
        assert!(!is_newer_version("0.2.7", "invalid"));
    }

    #[test]
    fn resolves_releases_url_for_prod_and_dev() {
        if std::env::var("WIREBEAM_RELEASES_URL").is_err() {
            assert_eq!(
                releases_base_for_control_url("https://app.wirebeam.io"),
                "https://wirebeam.io/releases"
            );
            assert_eq!(
                releases_base_for_control_url("https://dev.wirebeam.io"),
                "https://dev.wirebeam.io/releases"
            );
            assert_eq!(
                releases_base_for_control_url("https://evil.com/dev.wirebeam.io"),
                "https://wirebeam.io/releases"
            );
        }
    }

    #[test]
    fn rejects_unsafe_archive_entries() {
        assert!(is_safe_archive_entry("wirebeam"));
        assert!(is_safe_archive_entry("./Wirebeam.app/Contents/MacOS/wirebeam-daemon"));
        assert!(!is_safe_archive_entry("../etc/passwd"));
        assert!(!is_safe_archive_entry("foo/../../evil"));
        assert!(!is_safe_archive_entry("/usr/local/bin/evil"));
        assert!(!is_safe_archive_entry("C:\\Windows\\evil.exe"));
        assert!(!is_safe_archive_entry(""));

        assert!(is_safe_tar_verbose_line("-rwxr-xr-x  0 root   wheel  1234 Dec 24 00:00 wirebeam"));
        assert!(is_safe_tar_verbose_line("drwxr-xr-x  0 root   wheel     0 Dec 24 00:00 Wirebeam.app/"));
        assert!(!is_safe_tar_verbose_line("lrwxr-xr-x  0 root   wheel     0 Dec 24 00:00 evil -> /etc/passwd"));
        assert!(!is_safe_tar_verbose_line("hrw-r--r--  0 root   wheel     0 Dec 24 00:00 evil link to /etc/passwd"));
        assert!(!is_safe_tar_verbose_line("crw-r--r--  0 root   wheel  1, 3 Dec 24 00:00 dev/null"));
        assert!(!is_safe_tar_verbose_line("brw-r--r--  0 root   wheel  1, 0 Dec 24 00:00 dev/sda"));
        assert!(!is_safe_tar_verbose_line("prw-r--r--  0 root   wheel     0 Dec 24 00:00 fifo"));
    }

    #[test]
    fn validates_releases_url_scheme() {
        assert!(is_allowed_releases_url("https://wirebeam.io/releases"));
        assert!(is_allowed_releases_url("http://127.0.0.1:8080/releases"));
        assert!(is_allowed_releases_url("http://localhost:8080/releases"));
        assert!(is_allowed_releases_url("http://[::1]:8080/releases"));
        assert!(!is_allowed_releases_url("http://127.0.0.1.evil.com/releases"));
        assert!(!is_allowed_releases_url("http://localhost.evil.com/releases"));
        assert!(!is_allowed_releases_url("http://wirebeam.io/releases"));
        assert!(!is_allowed_releases_url("ftp://wirebeam.io/releases"));
    }

    #[test]
    fn evaluates_auto_update_enable_flags() {
        assert!(should_auto_update_from_env(None, None));
        assert!(should_auto_update_from_env(Some("true"), Some("0")));
        assert!(!should_auto_update_from_env(Some("0"), None));
        assert!(!should_auto_update_from_env(Some("false"), None));
        assert!(!should_auto_update_from_env(Some("FALSE"), None));
        assert!(!should_auto_update_from_env(None, Some("1")));
        assert!(!should_auto_update_from_env(None, Some("true")));
    }

    #[test]
    fn release_pubkey_fails_closed_and_prefers_compiled_key() {
        assert!(resolve_release_pubkey(None, None, false, false).is_err());
        assert_eq!(resolve_release_pubkey(None, None, false, true).unwrap(), None);
        assert_eq!(
            resolve_release_pubkey(Some("compiled"), Some("env"), false, false).unwrap(),
            Some("compiled".to_string())
        );
        assert_eq!(
            resolve_release_pubkey(Some("compiled"), Some("env"), true, false).unwrap(),
            Some("env".to_string())
        );
        assert_eq!(
            resolve_release_pubkey(Some("  "), Some("env"), false, false).unwrap(),
            Some("env".to_string())
        );
    }

    #[test]
    fn verifies_ed25519_manifest_signature_and_rejects_tampering_or_missing() {
        const PUB_B64: &str = "6lwf4l5cO2a6irO7mPCvIndGB27mZOnhhIbudRe/1+8=";
        const SIG_B64: &str =
            "A1ZhVo2JB9pBlrrDmtb3uDJpKyiNz2vEPtYz+7azzFDqx0Of5NCkdrYarT6DQp9/jDWGp+5v3AIt1jaAakTCDA==";
        let good_sha = "a".repeat(64);
        let manifest = ReleaseManifest {
            version: "0.3.1".into(),
            build: "b1".into(),
            published_at: None,
            force_after_hours: None,
            sig: None,
            targets: HashMap::new(),
        };
        let target_ok = ReleaseTarget {
            url: "https://wirebeam.io/releases/a.tar.gz".into(),
            sha256: good_sha.clone(),
            sig: Some(SIG_B64.into()),
        };
        assert!(verify_release_signature_with_pubkey(
            &manifest,
            "aarch64-apple-darwin",
            &target_ok,
            Some(PUB_B64)
        )
        .is_ok());

        // Tampered sha256 fails
        let target_bad_sha = ReleaseTarget {
            url: "https://wirebeam.io/releases/a.tar.gz".into(),
            sha256: "b".repeat(64),
            sig: Some(SIG_B64.into()),
        };
        assert!(verify_release_signature_with_pubkey(
            &manifest,
            "aarch64-apple-darwin",
            &target_bad_sha,
            Some(PUB_B64)
        )
        .is_err());

        // Missing signature fails
        let target_no_sig = ReleaseTarget {
            url: "https://wirebeam.io/releases/a.tar.gz".into(),
            sha256: good_sha,
            sig: None,
        };
        assert!(verify_release_signature_with_pubkey(
            &manifest,
            "aarch64-apple-darwin",
            &target_no_sig,
            Some(PUB_B64)
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn sha256_temp_dir_symlink_and_atomic_replace_unix() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = make_temp_dir().unwrap();
        assert_eq!(std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777, 0o700);

        let src = tmp.join("wirebeam-daemon");
        std::fs::write(&src, b"new-binary-content").unwrap();
        let actual_hex = sha256_file_hex(&src).unwrap();
        assert_eq!(actual_hex.len(), 64);
        assert_ne!(actual_hex, "0".repeat(64));

        // find_extracted_binary finds regular files and rejects symlinks
        assert_eq!(find_extracted_binary(&tmp, "wirebeam-daemon"), Some(src.clone()));
        let sym = tmp.join("wirebeam");
        symlink(&src, &sym).unwrap();
        assert_eq!(find_extracted_binary(&tmp, "wirebeam"), None);

        // atomic_replace_unix replaces destination atomically with 0o755
        let dst = tmp.join("installed-daemon");
        std::fs::write(&dst, b"old-binary").unwrap();
        atomic_replace_unix(&src, &dst).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"new-binary-content");
        assert_eq!(std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777, 0o755);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
