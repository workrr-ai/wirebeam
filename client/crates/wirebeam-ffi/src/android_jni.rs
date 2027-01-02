#![cfg(target_os = "android")]

use crate::tunnel::{enroll_with_join_token, get_handle, register_handle, remove_handle, MobileTunnelEngine};
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use std::panic::{catch_unwind, AssertUnwindSafe};
use wirebeam_core::VERSION;

#[no_mangle]
pub extern "system" fn Java_io_wirebeam_app_WirebeamNative_version(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        env.new_string(VERSION)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }))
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
        let tok: String = env.get_string(&join_token).map(|s| s.into()).unwrap_or_default();
        let name: String = env
            .get_string(&device_name)
            .map(|s| s.into())
            .unwrap_or_else(|_| "android-device".into());
        let json = match enroll_with_join_token(&tok, &name, "android") {
            Ok(cfg) => serde_json::json!({ "ok": true, "config": cfg }).to_string(),
            Err(err) => serde_json::json!({ "ok": false, "error": err }).to_string(),
        };
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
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
        let cfg: String = env.get_string(&config_json).map(|s| s.into()).unwrap_or_default();
        let exit_opt: Option<String> = if exit_node.is_null() {
            None
        } else {
            env.get_string(&exit_node)
                .ok()
                .map(|s| String::from(s))
                .filter(|s| !s.is_empty())
        };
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
        let target: Option<String> = if exit_node.is_null() {
            None
        } else {
            env.get_string(&exit_node).ok().map(|s| String::from(s))
        };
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
    env: JNIEnv,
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
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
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
