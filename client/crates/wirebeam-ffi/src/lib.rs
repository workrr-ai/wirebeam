pub mod tunnel;
#[cfg(target_os = "android")]
pub mod android_jni;

use std::ffi::{c_void, CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use tunnel::{
    enroll_with_join_token, get_handle, register_handle, remove_handle, MobileTunnelEngine,
    PacketCallback,
};
use wirebeam_core::crypto::WirebeamKeypair;
use wirebeam_core::VERSION;

/// Opaque marker type for C ABI compatibility. Values are actually monotonic registry IDs
/// cast to pointers (never dereferenced directly), eliminating raw pointer UAF/double-free.
pub struct WirebeamTunnel;

fn c_str_to_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(|s| s.to_string())
}

fn string_to_c(s: String) -> *mut c_char {
    CString::new(s)
        .map(|c| c.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

/// Returns a static null-terminated version string for mobile FFI callers.
#[no_mangle]
pub extern "C" fn wirebeam_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

/// Generates a Curve25519 public key (base64, caller frees via `wirebeam_free_string`).
/// The private key is dropped and zeroized inside Rust.
#[no_mangle]
pub extern "C" fn wirebeam_generate_public_key() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let kp = WirebeamKeypair::generate();
        string_to_c(kp.public_base64())
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Frees a string previously returned by Wirebeam FFI.
/// # Safety
/// Pointer must have been returned by a Wirebeam FFI function and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn wirebeam_free_string(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            let _ = unsafe { CString::from_raw(ptr) };
        }
    }));
}

/// Helper to read version in Rust tests and bindings.
pub fn core_version() -> &'static str {
    VERSION
}

/// Echo helper validating C-string marshaling.
/// # Safety
/// `input` must be a valid null-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn wirebeam_validate_tag(input: *const c_char) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        if input.is_null() {
            return false;
        }
        unsafe { CStr::from_ptr(input) }
            .to_str()
            .map(|s| !s.is_empty() && s.len() <= 32)
            .unwrap_or(false)
    }))
    .unwrap_or(false)
}

/// Enrolls a mobile device with a `wb_join_...` token and returns a JSON string:
/// `{ "ok": true, "config": { ... } }` or `{ "ok": false, "error": "..." }`.
/// Caller must free the returned string with `wirebeam_free_string`.
/// # Safety
/// All non-null string pointers must be valid null-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn wirebeam_enroll_join_token(
    join_token: *const c_char,
    device_name: *const c_char,
    os_name: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(tok) = c_str_to_string(join_token) else {
            return string_to_c(
                serde_json::json!({ "ok": false, "error": "Missing join_token" }).to_string(),
            );
        };
        let name = c_str_to_string(device_name).unwrap_or_else(|| "mobile-device".to_string());
        let os = c_str_to_string(os_name).unwrap_or_else(|| "ios".to_string());
        let out = match enroll_with_join_token(&tok, &name, &os) {
            Ok(cfg) => serde_json::json!({ "ok": true, "config": cfg }),
            Err(err) => serde_json::json!({ "ok": false, "error": err }),
        };
        string_to_c(out.to_string())
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Starts a mobile tunnel engine attached to an OS TUN file descriptor (Android VpnService).
/// Returns null on failure; caller must later pass non-null handles to `wirebeam_tunnel_stop`.
/// # Safety
/// `config_json` and optional `exit_node` must be valid null-terminated UTF-8 C strings.
#[cfg(unix)]
#[no_mangle]
pub unsafe extern "C" fn wirebeam_tunnel_start_fd(
    config_json: *const c_char,
    tun_fd: i32,
    exit_node: *const c_char,
) -> *mut WirebeamTunnel {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(cfg) = c_str_to_string(config_json) else {
            return std::ptr::null_mut();
        };
        let exit_opt = c_str_to_string(exit_node).filter(|s| !s.trim().is_empty());
        match MobileTunnelEngine::start_with_tun_fd_io(&cfg, tun_fd, exit_opt) {
            Ok(engine) => register_handle(engine) as usize as *mut WirebeamTunnel,
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Starts a mobile tunnel engine using packet callbacks (iOS NEPacketTunnelProvider).
/// Returns null on failure; caller must later pass non-null handles to `wirebeam_tunnel_stop`.
/// # Safety
/// `config_json` and optional `exit_node` must be valid null-terminated UTF-8 C strings.
/// `on_packet` must remain valid and thread-safe until `wirebeam_tunnel_stop` returns,
/// and must not synchronously call `wirebeam_tunnel_stop` on the same handle.
#[no_mangle]
pub unsafe extern "C" fn wirebeam_tunnel_start_callbacks(
    config_json: *const c_char,
    exit_node: *const c_char,
    on_packet: Option<PacketCallback>,
    ctx: *mut c_void,
) -> *mut WirebeamTunnel {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(cfg) = c_str_to_string(config_json) else {
            return std::ptr::null_mut();
        };
        let Some(cb) = on_packet else {
            return std::ptr::null_mut();
        };
        let exit_opt = c_str_to_string(exit_node).filter(|s| !s.trim().is_empty());
        match MobileTunnelEngine::start_with_callback(&cfg, exit_opt, cb, ctx) {
            Ok(engine) => register_handle(engine) as usize as *mut WirebeamTunnel,
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Pushes an outbound raw IPv4 packet from iOS `NEPacketTunnelFlow` into the Rust engine.
/// # Safety
/// `handle` must be a valid active handle and `data` must be readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn wirebeam_tunnel_push_packet(
    handle: *mut WirebeamTunnel,
    data: *const u8,
    len: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || data.is_null() || len == 0 {
            return false;
        }
        let Some(engine) = get_handle(handle as usize as u64) else {
            return false;
        };
        let slice = unsafe { std::slice::from_raw_parts(data, len) };
        engine.push_outbound_packet(slice)
    }))
    .unwrap_or(false)
}

/// Sets or clears (`NULL` / `""` / `"off"`) the active exit node on a running tunnel handle.
/// # Safety
/// `handle` must be a valid active handle; `peer_name_or_id` must be null or valid UTF-8.
#[no_mangle]
pub unsafe extern "C" fn wirebeam_tunnel_set_exit_node(
    handle: *mut WirebeamTunnel,
    peer_name_or_id: *const c_char,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(engine) = get_handle(handle as usize as u64) else {
            return false;
        };
        let target = c_str_to_string(peer_name_or_id);
        engine.set_exit_node(target.as_deref())
    }))
    .unwrap_or(false)
}

/// Returns live `MeshState` JSON for a running tunnel handle.
/// Caller must free the returned string with `wirebeam_free_string`.
/// # Safety
/// `handle` must be a valid active handle.
#[no_mangle]
pub unsafe extern "C" fn wirebeam_tunnel_status_json(handle: *mut WirebeamTunnel) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(engine) = get_handle(handle as usize as u64) else {
            return string_to_c("{}".to_string());
        };
        string_to_c(engine.status_json())
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Stops and releases a running `WirebeamTunnel` handle. Safe against double-stop.
/// Blocks until any in-flight `on_packet` callback returns and prevents future invocations.
/// # Safety
/// `handle` must be null or returned by `wirebeam_tunnel_start_*`.
#[no_mangle]
pub unsafe extern "C" fn wirebeam_tunnel_stop(handle: *mut WirebeamTunnel) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(engine) = remove_handle(handle as usize as u64) {
            engine.stop();
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    extern "C" fn noop_cb(_ctx: *mut c_void, _data: *const u8, _len: usize) {}

    #[test]
    fn ffi_smoke() {
        assert!(!core_version().is_empty());
        let ptr = wirebeam_generate_public_key();
        assert!(!ptr.is_null());
        unsafe { wirebeam_free_string(ptr) };
    }

    #[test]
    fn decodes_wb_join_token_and_rejects_bad_input() {
        let raw = serde_json::json!({
            "u": "https://app.wirebeam.io/",
            "n": "net_123",
            "k": "wb_key_abc"
        })
        .to_string();
        let tok = format!("wb_join_{}", URL_SAFE_NO_PAD.encode(raw.as_bytes()));
        let (url, net, key) = tunnel::decode_join_token(&tok).unwrap();
        assert_eq!(url, "https://app.wirebeam.io");
        assert_eq!(net, "net_123");
        assert_eq!(key, "wb_key_abc");
        assert!(tunnel::decode_join_token("bad_prefix").is_err());
    }

    #[test]
    fn callback_tunnel_lifecycle_status_and_exit_node() {
        let kp = WirebeamKeypair::generate();
        let cfg = serde_json::json!({
            "control_url": "http://127.0.0.1:9",
            "network_id": "net_test",
            "node_id": "node_test",
            "node_name": "iphone",
            "dns_suffix": "test.wirebeam.io",
            "ipv4_cidr": "10.13.0.42/32",
            "device_token": "tok_test",
            "public_key": kp.public_base64(),
            "private_key_base64": kp.private_base64()
        })
        .to_string();
        let c_cfg = CString::new(cfg).unwrap();
        let handle = unsafe {
            wirebeam_tunnel_start_callbacks(
                c_cfg.as_ptr(),
                std::ptr::null(),
                Some(noop_cb),
                std::ptr::null_mut(),
            )
        };
        assert!(!handle.is_null());

        let exit_name = CString::new("node_exit_1").unwrap();
        assert!(unsafe { wirebeam_tunnel_set_exit_node(handle, exit_name.as_ptr()) });

        let status_ptr = unsafe { wirebeam_tunnel_status_json(handle) };
        assert!(!status_ptr.is_null());
        let status_str = unsafe { CStr::from_ptr(status_ptr) }.to_str().unwrap().to_string();
        unsafe { wirebeam_free_string(status_ptr) };
        let parsed: serde_json::Value = serde_json::from_str(&status_str).unwrap();
        assert_eq!(parsed["self_ipv4"], "10.13.0.42/32");
        assert_eq!(parsed["active_exit_node"], "node_exit_1");
        // CL-17: fails closed (approved == false) until control plane sync confirms approval.
        assert_eq!(parsed["approved"], false);

        // Pushing a minimal IPv4 packet should queue cleanly
        let pkt = [0x45u8; 20];
        assert!(unsafe { wirebeam_tunnel_push_packet(handle, pkt.as_ptr(), pkt.len()) });

        assert!(unsafe { wirebeam_tunnel_set_exit_node(handle, std::ptr::null()) });
        unsafe { wirebeam_tunnel_stop(handle) };
        // Double-stop and stale handle queries must be safe no-ops via registry.
        unsafe { wirebeam_tunnel_stop(handle) };
        let stale_ptr = unsafe { wirebeam_tunnel_status_json(handle) };
        let stale = unsafe { CStr::from_ptr(stale_ptr) }.to_str().unwrap().to_string();
        unsafe { wirebeam_free_string(stale_ptr) };
        assert_eq!(stale, "{}");
    }

    #[test]
    fn multithreaded_start_status_stop_registry_stress() {
        let threads: Vec<_> = (0..6)
            .map(|i| {
                std::thread::spawn(move || {
                    let kp = WirebeamKeypair::generate();
                    let cfg = serde_json::json!({
                        "control_url": "http://127.0.0.1:9",
                        "network_id": "net_stress",
                        "node_id": format!("node_{i}"),
                        "node_name": format!("phone-{i}"),
                        "dns_suffix": "test.wirebeam.io",
                        "ipv4_cidr": format!("10.13.0.{}/32", 50 + i),
                        "device_token": "tok_test",
                        "public_key": kp.public_base64(),
                        "private_key_base64": kp.private_base64()
                    })
                    .to_string();
                    let c_cfg = CString::new(cfg).unwrap();
                    let h = unsafe {
                        wirebeam_tunnel_start_callbacks(
                            c_cfg.as_ptr(),
                            std::ptr::null(),
                            Some(noop_cb),
                            std::ptr::null_mut(),
                        )
                    };
                    assert!(!h.is_null());
                    let h_addr = h as usize;
                    let reader = std::thread::spawn(move || {
                        for _ in 0..10 {
                            let p = unsafe { wirebeam_tunnel_status_json(h_addr as *mut WirebeamTunnel) };
                            if !p.is_null() {
                                unsafe { wirebeam_free_string(p) };
                            }
                        }
                    });
                    unsafe { wirebeam_tunnel_stop(h) };
                    reader.join().unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
    }

    #[test]
    fn join_token_rejects_non_loopback_http() {
        let bad = serde_json::json!({
            "u": "http://app.wirebeam.io",
            "n": "net_123",
            "k": "wb_key_abc"
        })
        .to_string();
        let tok = format!("wb_join_{}", URL_SAFE_NO_PAD.encode(bad.as_bytes()));
        assert!(tunnel::decode_join_token(&tok).is_err());
    }
}
