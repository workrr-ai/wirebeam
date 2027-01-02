#![cfg(target_os = "android")]

use crate::tunnel::{enroll_with_join_token, get_handle, register_handle, remove_handle, MobileTunnelEngine};
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use std::panic::{catch_unwind, AssertUnwindSafe};
use wirebeam_core::VERSION;

fn get_optional_jstring(env: &mut JNIEnv, input: &JString) -> Option<String> {
    if input.is_null() {
        return None;
    }
    match env.get_string(input) {
        Ok(s) => Some(s.into()),
        Err(_) => {
            let _ = env.exception_clear();
            None
        }
    }
}

fn new_jstring_or_null(env: &mut JNIEnv, value: &str) -> jstring {
    match env.new_string(value) {
        Ok(s) => s.into_raw(),
        Err(_) => {
            let _ = env.exception_clear();
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_io_wirebeam_app_WirebeamNative_version(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| new_jstring_or_null(&mut env, VERSION)))
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_io_wirebeam_app_WirebeamNative_enrollJoinToken(
    mut env: JNIEnv,
    _class: JClass,
    join_token: JString,
    device_name: JString,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(tok) = get_optional_jstring(&mut env, &join_token) else {
            return new_jstring_or_null(
                &mut env,
                &serde_json::json!({ "ok": false, "error": "Missing join_token" }).to_string(),
            );
        };
        let name = get_optional_jstring(&mut env, &device_name)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "android-device".into());
        let json = match enroll_with_join_token(&tok, &name, "android") {
            Ok(cfg) => serde_json::json!({ "ok": true, "config": cfg }).to_string(),
            Err(err) => serde_json::json!({ "ok": false, "error": err }).to_string(),
        };
        new_jstring_or_null(&mut env, &json)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_io_wirebeam_app_WirebeamNative_startTunnelFd(
    mut env: JNIEnv,
    _class: JClass,
    config_json: JString,
    tun_fd: jint,
    exit_node: JString,
) -> jlong {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(cfg) = get_optional_jstring(&mut env, &config_json) else {
            return 0;
        };
        let exit_opt = get_optional_jstring(&mut env, &exit_node).filter(|s| !s.is_empty());
        match MobileTunnelEngine::start_with_tun_fd_io(&cfg, tun_fd, exit_opt) {
            Ok(engine) => register_handle(engine) as jlong,
            Err(_) => 0,
        }
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "system" fn Java_io_wirebeam_app_WirebeamNative_setExitNode(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    exit_node: JString,
) -> jboolean {
    catch_unwind(AssertUnwindSafe(|| {
        if handle <= 0 {
            return JNI_FALSE;
        }
        let Some(engine) = get_handle(handle as u64) else {
            return JNI_FALSE;
        };
        let target = get_optional_jstring(&mut env, &exit_node);
        if engine.set_exit_node(target.as_deref()) {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    }))
    .unwrap_or(JNI_FALSE)
}

#[no_mangle]
pub extern "system" fn Java_io_wirebeam_app_WirebeamNative_getStatusJson(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        let json = if handle <= 0 {
            "{}".to_string()
        } else if let Some(engine) = get_handle(handle as u64) {
            engine.status_json()
        } else {
            "{}".to_string()
        };
        new_jstring_or_null(&mut env, &json)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_io_wirebeam_app_WirebeamNative_stopTunnel(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if handle <= 0 {
            return;
        }
        if let Some(engine) = remove_handle(handle as u64) {
            engine.stop();
        }
    }));
}
