use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::Duration;
use wirebeam_core::VERSION;

pub const INITIAL_CHECK_DELAY: Duration = Duration::from_secs(5 * 60);
pub const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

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
    if trimmed.starts_with("https://") {
        return true;
    }
    if cfg!(debug_assertions) || cfg!(test) {
        return trimmed.starts_with("http://127.0.0.1") || trimmed.starts_with("http://localhost");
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
        let escaped = path.to_string_lossy().replace('\'', "''");
        let script = format!("(Get-FileHash -Path '{escaped}' -Algorithm SHA256).Hash.ToLower()");
        StdCommand::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()?
    };
    #[cfg(target_os = "macos")]
    let out = StdCommand::new("shasum")
        .args(["-a", "256"])
        .arg(path)
        .output()?;
    #[cfg(all(unix, not(target_os = "macos")))]
    let out = StdCommand::new("sha256sum").arg(path).output()?;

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
    let nonce = {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u32(std::process::id());
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
        );
        h.finish()
    };
    let tmp_dir = std::env::temp_dir().join(format!("wb-autoupdate-{nonce:016x}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&tmp_dir)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(&tmp_dir)?;
    }
    Ok(tmp_dir)
}

#[cfg(unix)]
fn atomic_replace_unix(src: &Path, dst: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = dst.parent().ok_or("Destination binary has no parent directory")?;
    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Invalid destination filename")?;
    let nonce = {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u32(std::process::id());
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
        );
        h.finish()
    };
    let staged = parent.join(format!(".{file_name}.update.{nonce:016x}"));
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
    drop(dst_file);
    if let Err(e) = std::fs::rename(&staged, dst) {
        let _ = std::fs::remove_file(&staged);
        return Err(e.into());
    }
    Ok(())
}

#[cfg(unix)]
fn find_extracted_binary(tmp_dir: &Path, name: &str) -> Option<PathBuf> {
    let direct = tmp_dir.join(name);
    if direct.is_file() {
        return Some(direct);
    }
    // macOS release tarball wraps binaries inside Wirebeam.app/Contents/MacOS/
    let app_bin = tmp_dir
        .join("Wirebeam.app")
        .join("Contents")
        .join("MacOS")
        .join(name);
    if app_bin.is_file() {
        return Some(app_bin);
    }
    None
}

async fn check_and_apply_update(
    control_url: &str,
    engine_handle: &tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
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
        .build()?;
    let manifest: ReleaseManifest = client
        .get(format!("{base}/latest.json"))
        .header("Cache-Control", "no-cache")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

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
        .ok_or("Current daemon executable has no parent directory.")?;

    // Check write permissions before downloading a large archive.
    let probe_path = exe_dir.join(format!(".wirebeam-write-probe.{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_path)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe_path);
        }
        Err(e) => {
            eprintln!(
                "Auto-update v{} available, but {} is not writable ({e}); run `sudo wirebeam update` to upgrade.",
                manifest.version,
                exe_dir.display()
            );
            return Ok(());
        }
    }

    println!(
        "Auto-update: downloading Wirebeam v{} ({}) for {target_key}...",
        manifest.version, manifest.build
    );
    let bytes = client
        .get(&target.url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    let tmp_dir = make_temp_dir()?;
    let archive_name = if cfg!(target_os = "windows") {
        "update.zip"
    } else {
        "update.tar.gz"
    };
    let archive_path = tmp_dir.join(archive_name);
    if let Err(e) = std::fs::write(&archive_path, &bytes) {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(e.into());
    }

    let actual_hash = match sha256_file_hex(&archive_path) {
        Ok(h) => h,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(e);
        }
    };
    if actual_hash != target.sha256.to_lowercase() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "Auto-update checksum mismatch: expected {}, got {actual_hash}",
            target.sha256
        )
        .into());
    }

    #[cfg(unix)]
    {
        let verbose_out = StdCommand::new("tar")
            .args(["-tvzf"])
            .arg(&archive_path)
            .output()?;
        if !verbose_out.status.success() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Failed to inspect auto-update tar.gz archive entry types.".into());
        }
        for line in String::from_utf8_lossy(&verbose_out.stdout).lines() {
            if !is_safe_tar_verbose_line(line) {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(format!("Unsafe archive entry type rejected: {line}").into());
            }
        }
        let list_out = StdCommand::new("tar")
            .args(["-tzf"])
            .arg(&archive_path)
            .output()?;
        if !list_out.status.success() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Failed to inspect auto-update tar.gz archive entries.".into());
        }
        for line in String::from_utf8_lossy(&list_out.stdout).lines() {
            if !is_safe_archive_entry(line) {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(format!("Unsafe archive entry rejected: {line}").into());
            }
        }
        let extract = StdCommand::new("tar")
            .args(["-xzf"])
            .arg(&archive_path)
            .args(["-C"])
            .arg(&tmp_dir)
            .status()?;
        if !extract.success() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Failed to extract auto-update tar.gz archive.".into());
        }
        let Some(new_daemon) = find_extracted_binary(&tmp_dir, "wirebeam-daemon") else {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Auto-update archive is missing wirebeam-daemon binary.".into());
        };
        if let Err(e) = atomic_replace_unix(&new_daemon, &exe_path) {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(e);
        }
        if let Some(new_cli) = find_extracted_binary(&tmp_dir, "wirebeam") {
            let cli_dst = exe_dir.join("wirebeam");
            if let Err(e) = atomic_replace_unix(&new_cli, &cli_dst) {
                eprintln!("Auto-update: could not replace {} ({e}).", cli_dst.display());
            }
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);

        println!(
            "Auto-update: installed Wirebeam v{}; cleaning up engine & re-execing daemon...",
            manifest.version
        );
        if let Some(h) = engine_handle.lock().await.take() {
            h.abort();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        use std::os::unix::process::CommandExt;
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        let err = StdCommand::new(&exe_path).args(&args).exec();
        Err(format!("Auto-update re-exec failed: {err}").into())
    }

    #[cfg(target_os = "windows")]
    {
        let src_escaped = archive_path.to_string_lossy().replace('\'', "''");
        let dst_escaped = tmp_dir.to_string_lossy().replace('\'', "''");
        let ps = format!(
            "Add-Type -AssemblyName System.IO.Compression.FileSystem; $z = [System.IO.Compression.ZipFile]::OpenRead('{src_escaped}'); try {{ foreach ($e in $z.Entries) {{ $n = $e.FullName; if ($n -match '(^|[\\\\/])\\.\\.([\\\\/]|$)' -or $n.StartsWith('/') -or $n.StartsWith('\\') -or $n -match '^[A-Za-z]:') {{ throw \"Unsafe archive entry: $n\" }} }} }} finally {{ $z.Dispose() }}; Expand-Archive -Path '{src_escaped}' -DestinationPath '{dst_escaped}' -Force"
        );
        let extract = StdCommand::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .status()?;
        if !extract.success() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Failed to extract auto-update zip archive.".into());
        }
        let new_daemon = tmp_dir.join("wirebeam-daemon.exe");
        if !new_daemon.is_file() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Auto-update archive is missing wirebeam-daemon.exe.".into());
        }
        let old_daemon = exe_dir.join("wirebeam-daemon.exe.old");
        let _ = std::fs::remove_file(&old_daemon);
        std::fs::rename(&exe_path, &old_daemon)?;
        if let Err(e) = std::fs::copy(&new_daemon, &exe_path) {
            let _ = std::fs::rename(&old_daemon, &exe_path);
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(e.into());
        }
        let new_cli = tmp_dir.join("wirebeam.exe");
        if new_cli.is_file() {
            let cli_dst = exe_dir.join("wirebeam.exe");
            let old_cli = exe_dir.join("wirebeam.exe.old");
            let _ = std::fs::remove_file(&old_cli);
            if cli_dst.exists() {
                let _ = std::fs::rename(&cli_dst, &old_cli);
            }
            if let Err(e) = std::fs::copy(&new_cli, &cli_dst) {
                eprintln!("Auto-update: could not replace {} ({e}).", cli_dst.display());
            }
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
        println!(
            "Auto-update: installed Wirebeam v{}; cleaning up engine & restarting daemon...",
            manifest.version
        );
        if let Some(h) = engine_handle.lock().await.take() {
            h.abort();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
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
    engine_handle: std::sync::Arc<tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
) {
    tokio::time::sleep(INITIAL_CHECK_DELAY).await;
    loop {
        if let Err(e) = check_and_apply_update(&control_url, &engine_handle).await {
            eprintln!("Auto-update check failed: {e}");
        }
        tokio::time::sleep(CHECK_INTERVAL).await;
    }
}

/// CL-04: Resolves the authoritative Ed25519 release public key.
/// Compile-time `option_env!("WIREBEAM_RELEASE_PUBKEY")` takes precedence over runtime env
/// unless `allow_custom_pubkey` (`WIREBEAM_ALLOW_CUSTOM_PUBKEY=1`) is explicitly enabled.
/// Fails closed if no key is configured unless `allow_unsigned` (debug build or
/// `WIREBEAM_ALLOW_UNSIGNED_UPDATES=1`) is true.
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
            "Release Ed25519 public key is not configured; refusing unverified update (set WIREBEAM_ALLOW_UNSIGNED_UPDATES=1 to override in local dev)."
                .to_string(),
        ),
    }
}

fn verify_release_signature(
    manifest: &ReleaseManifest,
    target_key: &str,
    target: &ReleaseTarget,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let env_pubkey = std::env::var("WIREBEAM_RELEASE_PUBKEY").ok();
    let allow_custom = matches!(
        std::env::var("WIREBEAM_ALLOW_CUSTOM_PUBKEY").as_deref(),
        Ok("1" | "true" | "TRUE")
    );
    let allow_unsigned = cfg!(debug_assertions)
        || matches!(
            std::env::var("WIREBEAM_ALLOW_UNSIGNED_UPDATES").as_deref(),
            Ok("1" | "true" | "TRUE")
        );
    let release_pubkey = resolve_release_pubkey(
        option_env!("WIREBEAM_RELEASE_PUBKEY"),
        env_pubkey.as_deref(),
        allow_custom,
        allow_unsigned,
    )?;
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
            &pubkey_b64,
            signed_msg.as_bytes(),
            sig_b64,
        )
        .map_err(|_| "Release manifest Ed25519 signature verification failed.")?;
    }
    Ok(())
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
}
