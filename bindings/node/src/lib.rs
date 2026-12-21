//! Node-API (N-API) native binding for Theresav Watcher.
//!
//! Targets the stable Node-API C ABI (compatible with both Node.js and Bun)
//! and uses `napi_create_threadsafe_function` for non-blocking async event delivery.

#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_void, CString};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use theresav_core::{WatchOptions, Watcher};
use theresav_events::WatchEvent;

// ---------------------------------------------------------------------------
// Minimal Node-API C ABI FFI definitions (N-API v4+, Node.js & Bun compatible)
// ---------------------------------------------------------------------------

type napi_env = *mut c_void;
type napi_value = *mut c_void;
type napi_callback_info = *mut c_void;
type napi_threadsafe_function = *mut c_void;
type napi_status = i32;

const NAPI_OK: napi_status = 0;
const NAPI_TSFN_NONBLOCKING: i32 = 0;
const NAPI_TSFN_RELEASE: i32 = 0;

type napi_callback =
    Option<unsafe extern "C" fn(env: napi_env, info: napi_callback_info) -> napi_value>;
type napi_finalize = Option<
    unsafe extern "C" fn(env: napi_env, finalize_data: *mut c_void, finalize_hint: *mut c_void),
>;
type napi_threadsafe_function_call_js = Option<
    unsafe extern "C" fn(
        env: napi_env,
        js_callback: napi_value,
        context: *mut c_void,
        data: *mut c_void,
    ),
>;

#[repr(C)]
struct napi_property_descriptor {
    utf8name: *const c_char,
    name: napi_value,
    method: napi_callback,
    getter: napi_callback,
    setter: napi_callback,
    value: napi_value,
    attributes: u32,
    data: *mut c_void,
}

extern "C" {
    fn napi_get_cb_info(
        env: napi_env,
        cbinfo: napi_callback_info,
        argc: *mut usize,
        argv: *mut napi_value,
        this_arg: *mut napi_value,
        data: *mut *mut c_void,
    ) -> napi_status;
    fn napi_get_value_string_utf8(
        env: napi_env,
        value: napi_value,
        buf: *mut c_char,
        bufsize: usize,
        result: *mut usize,
    ) -> napi_status;
    fn napi_create_string_utf8(
        env: napi_env,
        str_ptr: *const c_char,
        length: usize,
        result: *mut napi_value,
    ) -> napi_status;
    fn napi_create_object(env: napi_env, result: *mut napi_value) -> napi_status;
    fn napi_create_int64(env: napi_env, value: i64, result: *mut napi_value) -> napi_status;
    fn napi_set_named_property(
        env: napi_env,
        object: napi_value,
        utf8name: *const c_char,
        value: napi_value,
    ) -> napi_status;
    fn napi_get_boolean(env: napi_env, value: bool, result: *mut napi_value) -> napi_status;
    fn napi_get_undefined(env: napi_env, result: *mut napi_value) -> napi_status;
    fn napi_get_global(env: napi_env, result: *mut napi_value) -> napi_status;
    fn napi_call_function(
        env: napi_env,
        recv: napi_value,
        func: napi_value,
        argc: usize,
        argv: *const napi_value,
        result: *mut napi_value,
    ) -> napi_status;
    fn napi_create_external(
        env: napi_env,
        data: *mut c_void,
        finalize_cb: napi_finalize,
        finalize_hint: *mut c_void,
        result: *mut napi_value,
    ) -> napi_status;
    fn napi_get_value_external(
        env: napi_env,
        value: napi_value,
        result: *mut *mut c_void,
    ) -> napi_status;
    fn napi_define_properties(
        env: napi_env,
        object: napi_value,
        property_count: usize,
        properties: *const napi_property_descriptor,
    ) -> napi_status;
    fn napi_throw_error(env: napi_env, code: *const c_char, msg: *const c_char) -> napi_status;
    fn napi_create_threadsafe_function(
        env: napi_env,
        func: napi_value,
        async_resource: napi_value,
        async_resource_name: napi_value,
        max_queue_size: usize,
        initial_thread_count: usize,
        thread_finalize_data: *mut c_void,
        thread_finalize_cb: napi_finalize,
        context: *mut c_void,
        call_js_cb: napi_threadsafe_function_call_js,
        result: *mut napi_threadsafe_function,
    ) -> napi_status;
    fn napi_call_threadsafe_function(
        func: napi_threadsafe_function,
        data: *mut c_void,
        is_blocking: i32,
    ) -> napi_status;
    fn napi_release_threadsafe_function(func: napi_threadsafe_function, mode: i32) -> napi_status;
    fn napi_unref_threadsafe_function(env: napi_env, func: napi_threadsafe_function)
        -> napi_status;
}

struct WatcherHandle {
    watcher: Arc<Watcher>,
    tsfn: napi_threadsafe_function,
    tsfn_released: AtomicBool,
}

impl WatcherHandle {
    fn release_tsfn(&self) {
        if !self.tsfn.is_null() && !self.tsfn_released.swap(true, Ordering::AcqRel) {
            // SAFETY: `self.tsfn` is a valid threadsafe function handle released at most once.
            unsafe {
                napi_release_threadsafe_function(self.tsfn, NAPI_TSFN_RELEASE);
            }
        }
    }
}

unsafe fn throw_js_error(env: napi_env, msg: &str) -> napi_value {
    let c_msg = CString::new(msg).unwrap_or_else(|_| CString::new("native watcher error").unwrap());
    // SAFETY: `env` is a valid `napi_env` and `c_msg` is NUL-terminated.
    unsafe {
        napi_throw_error(env, ptr::null(), c_msg.as_ptr());
    }
    ptr::null_mut()
}

unsafe fn read_utf8_arg(env: napi_env, val: napi_value) -> Result<String, &'static str> {
    let mut len: usize = 0;
    // SAFETY: `env` and `val` are valid N-API handles; passing null buf queries required length.
    if unsafe { napi_get_value_string_utf8(env, val, ptr::null_mut(), 0, &mut len) } != NAPI_OK {
        return Err("expected string argument");
    }
    let mut buf = vec![0u8; len + 1];
    let mut copied: usize = 0;
    // SAFETY: `buf` has capacity `len + 1`.
    if unsafe {
        napi_get_value_string_utf8(
            env,
            val,
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            &mut copied,
        )
    } != NAPI_OK
    {
        return Err("failed to read UTF-8 string");
    }
    buf.truncate(copied);
    String::from_utf8(buf).map_err(|_| "invalid UTF-8 string")
}

unsafe fn create_js_string(env: napi_env, s: &str) -> napi_value {
    let mut out: napi_value = ptr::null_mut();
    // SAFETY: `s.as_ptr()` is valid for `s.len()` bytes.
    unsafe {
        napi_create_string_utf8(env, s.as_ptr() as *const c_char, s.len(), &mut out);
    }
    out
}

unsafe extern "C" fn call_js_event(
    env: napi_env,
    js_callback: napi_value,
    _context: *mut c_void,
    data: *mut c_void,
) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` was allocated via `Box::into_raw(Box::new(WatchEvent))`.
    let event = unsafe { Box::from_raw(data as *mut WatchEvent) };
    if env.is_null() || js_callback.is_null() {
        return;
    }

    let mut global: napi_value = ptr::null_mut();
    let mut obj: napi_value = ptr::null_mut();
    let mut ts_val: napi_value = ptr::null_mut();
    // SAFETY: `env` is active on the JS main thread; all N-API handles are valid for this scope.
    unsafe {
        napi_get_global(env, &mut global);
        napi_create_object(env, &mut obj);

        let v_type = create_js_string(env, event.event_type.as_str());
        let v_path = create_js_string(env, &event.path);
        let v_platform = create_js_string(env, event.platform.as_str());
        let v_source = create_js_string(env, event.source.as_str());
        napi_create_int64(env, event.timestamp as i64, &mut ts_val);

        napi_set_named_property(env, obj, c"type".as_ptr(), v_type);
        napi_set_named_property(env, obj, c"path".as_ptr(), v_path);
        napi_set_named_property(env, obj, c"timestamp".as_ptr(), ts_val);
        napi_set_named_property(env, obj, c"platform".as_ptr(), v_platform);
        napi_set_named_property(env, obj, c"source".as_ptr(), v_source);

        if let Some(ref msg) = event.message {
            let v_msg = create_js_string(env, msg);
            napi_set_named_property(env, obj, c"message".as_ptr(), v_msg);
        }

        let mut ignored: napi_value = ptr::null_mut();
        napi_call_function(env, global, js_callback, 1, &obj, &mut ignored);
    }
}

unsafe extern "C" fn finalize_watcher(
    _env: napi_env,
    finalize_data: *mut c_void,
    _finalize_hint: *mut c_void,
) {
    if !finalize_data.is_null() {
        // SAFETY: `finalize_data` was created with `Box::into_raw(Box::new(WatcherHandle))`.
        let handle = unsafe { Box::from_raw(finalize_data as *mut WatcherHandle) };
        handle.watcher.close();
        handle.release_tsfn();
    }
}

unsafe extern "C" fn create_watcher(env: napi_env, info: napi_callback_info) -> napi_value {
    let mut argc: usize = 3;
    let mut argv = [ptr::null_mut(); 3];
    // SAFETY: `argv` has length 3.
    if unsafe {
        napi_get_cb_info(
            env,
            info,
            &mut argc,
            argv.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } != NAPI_OK
        || argc < 3
    {
        return unsafe {
            throw_js_error(
                env,
                "createWatcher(pathsJson, optionsJson, callback) requires 3 arguments",
            )
        };
    }

    let paths_json = match unsafe { read_utf8_arg(env, argv[0]) } {
        Ok(s) => s,
        Err(e) => return unsafe { throw_js_error(env, e) },
    };
    let options_json = match unsafe { read_utf8_arg(env, argv[1]) } {
        Ok(s) => s,
        Err(e) => return unsafe { throw_js_error(env, e) },
    };

    let paths: Vec<PathBuf> = match serde_json::from_str(&paths_json) {
        Ok(p) => p,
        Err(e) => return unsafe { throw_js_error(env, &format!("invalid paths JSON: {e}")) },
    };
    let options: WatchOptions = match serde_json::from_str(&options_json) {
        Ok(o) => o,
        Err(e) => return unsafe { throw_js_error(env, &format!("invalid options JSON: {e}")) },
    };

    let res_name = unsafe { create_js_string(env, "theresav_watcher_event") };
    let mut tsfn: napi_threadsafe_function = ptr::null_mut();
    // SAFETY: `argv[2]` is the JS callback function; `call_js_event` frees boxed `WatchEvent` data.
    if unsafe {
        napi_create_threadsafe_function(
            env,
            argv[2],
            ptr::null_mut(),
            res_name,
            0,
            1,
            ptr::null_mut(),
            None,
            ptr::null_mut(),
            Some(call_js_event),
            &mut tsfn,
        )
    } != NAPI_OK
    {
        return unsafe { throw_js_error(env, "failed to create threadsafe function") };
    }

    let tsfn_addr = tsfn as usize;
    let watcher = match Watcher::start(
        paths,
        options,
        Some(move |ev: WatchEvent| {
            let boxed = Box::into_raw(Box::new(ev)) as *mut c_void;
            // SAFETY: `tsfn_addr` is a valid `napi_threadsafe_function` until `finalize_watcher` or `close`.
            let rc = unsafe {
                napi_call_threadsafe_function(
                    tsfn_addr as napi_threadsafe_function,
                    boxed,
                    NAPI_TSFN_NONBLOCKING,
                )
            };
            if rc != NAPI_OK {
                // SAFETY: `boxed` was not consumed by JS callback, so free it here.
                unsafe {
                    drop(Box::from_raw(boxed as *mut WatchEvent));
                }
            }
        }),
    ) {
        Ok(w) => w,
        Err(e) => {
            // SAFETY: release `tsfn` on startup failure.
            unsafe {
                napi_release_threadsafe_function(tsfn, NAPI_TSFN_RELEASE);
            }
            return unsafe { throw_js_error(env, &e.to_string()) };
        }
    };

    let handle = Box::into_raw(Box::new(WatcherHandle {
        watcher,
        tsfn,
        tsfn_released: AtomicBool::new(false),
    }));
    let mut external: napi_value = ptr::null_mut();
    // SAFETY: `handle` is owned by the JS external object and freed by `finalize_watcher`.
    if unsafe {
        napi_create_external(
            env,
            handle as *mut c_void,
            Some(finalize_watcher),
            ptr::null_mut(),
            &mut external,
        )
    } != NAPI_OK
    {
        unsafe {
            finalize_watcher(env, handle as *mut c_void, ptr::null_mut());
            return throw_js_error(env, "failed to wrap watcher handle");
        }
    }

    external
}

unsafe fn unwrap_handle(env: napi_env, val: napi_value) -> Option<&'static WatcherHandle> {
    let mut ptr_out: *mut c_void = ptr::null_mut();
    // SAFETY: `val` is checked via `napi_get_value_external`.
    if unsafe { napi_get_value_external(env, val, &mut ptr_out) } != NAPI_OK || ptr_out.is_null() {
        return None;
    }
    // SAFETY: `ptr_out` points to a live `WatcherHandle` managed by the JS external.
    Some(unsafe { &*(ptr_out as *const WatcherHandle) })
}

unsafe extern "C" fn watcher_close(env: napi_env, info: napi_callback_info) -> napi_value {
    let mut argc: usize = 1;
    let mut argv = [ptr::null_mut(); 1];
    // SAFETY: `argv` has length 1.
    if unsafe {
        napi_get_cb_info(
            env,
            info,
            &mut argc,
            argv.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } != NAPI_OK
        || argc < 1
    {
        return unsafe { throw_js_error(env, "watcherClose(handle) requires 1 argument") };
    }
    let Some(handle) = (unsafe { unwrap_handle(env, argv[0]) }) else {
        return unsafe { throw_js_error(env, "invalid watcher handle") };
    };
    handle.watcher.close();
    handle.release_tsfn();
    let mut undef: napi_value = ptr::null_mut();
    unsafe { napi_get_undefined(env, &mut undef) };
    undef
}

unsafe extern "C" fn watcher_unwatch(env: napi_env, info: napi_callback_info) -> napi_value {
    let mut argc: usize = 2;
    let mut argv = [ptr::null_mut(); 2];
    if unsafe {
        napi_get_cb_info(
            env,
            info,
            &mut argc,
            argv.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } != NAPI_OK
        || argc < 2
    {
        return unsafe { throw_js_error(env, "watcherUnwatch(handle, path) requires 2 arguments") };
    }
    let Some(handle) = (unsafe { unwrap_handle(env, argv[0]) }) else {
        return unsafe { throw_js_error(env, "invalid watcher handle") };
    };
    let path_str = match unsafe { read_utf8_arg(env, argv[1]) } {
        Ok(s) => s,
        Err(e) => return unsafe { throw_js_error(env, e) },
    };
    let removed = match handle.watcher.unwatch(&PathBuf::from(path_str)) {
        Ok(r) => r,
        Err(e) => return unsafe { throw_js_error(env, &e.to_string()) },
    };
    let mut out: napi_value = ptr::null_mut();
    unsafe { napi_get_boolean(env, removed, &mut out) };
    out
}

unsafe extern "C" fn watcher_add_path(env: napi_env, info: napi_callback_info) -> napi_value {
    let mut argc: usize = 2;
    let mut argv = [ptr::null_mut(); 2];
    if unsafe {
        napi_get_cb_info(
            env,
            info,
            &mut argc,
            argv.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } != NAPI_OK
        || argc < 2
    {
        return unsafe { throw_js_error(env, "watcherAddPath(handle, path) requires 2 arguments") };
    }
    let Some(handle) = (unsafe { unwrap_handle(env, argv[0]) }) else {
        return unsafe { throw_js_error(env, "invalid watcher handle") };
    };
    let path_str = match unsafe { read_utf8_arg(env, argv[1]) } {
        Ok(s) => s,
        Err(e) => return unsafe { throw_js_error(env, e) },
    };
    if let Err(e) = handle.watcher.add_root(&PathBuf::from(path_str)) {
        return unsafe { throw_js_error(env, &e.to_string()) };
    }
    let mut undef: napi_value = ptr::null_mut();
    unsafe { napi_get_undefined(env, &mut undef) };
    undef
}

unsafe extern "C" fn watcher_get_watched(env: napi_env, info: napi_callback_info) -> napi_value {
    let mut argc: usize = 1;
    let mut argv = [ptr::null_mut(); 1];
    if unsafe {
        napi_get_cb_info(
            env,
            info,
            &mut argc,
            argv.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } != NAPI_OK
        || argc < 1
    {
        return unsafe { throw_js_error(env, "watcherGetWatched(handle) requires 1 argument") };
    }
    let Some(handle) = (unsafe { unwrap_handle(env, argv[0]) }) else {
        return unsafe { throw_js_error(env, "invalid watcher handle") };
    };
    let watched = handle.watcher.get_watched();
    let json = serde_json::to_string(&watched).unwrap_or_else(|_| "[]".to_string());
    unsafe { create_js_string(env, &json) }
}

unsafe extern "C" fn watcher_get_status(env: napi_env, info: napi_callback_info) -> napi_value {
    let mut argc: usize = 1;
    let mut argv = [ptr::null_mut(); 1];
    if unsafe {
        napi_get_cb_info(
            env,
            info,
            &mut argc,
            argv.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } != NAPI_OK
        || argc < 1
    {
        return unsafe { throw_js_error(env, "watcherGetStatus(handle) requires 1 argument") };
    }
    let Some(handle) = (unsafe { unwrap_handle(env, argv[0]) }) else {
        return unsafe { throw_js_error(env, "invalid watcher handle") };
    };
    let status = handle.watcher.get_status();
    let json = serde_json::to_string(&status).unwrap_or_else(|_| "{}".to_string());
    unsafe { create_js_string(env, &json) }
}

unsafe extern "C" fn watcher_rescan(env: napi_env, info: napi_callback_info) -> napi_value {
    let mut argc: usize = 1;
    let mut argv = [ptr::null_mut(); 1];
    if unsafe {
        napi_get_cb_info(
            env,
            info,
            &mut argc,
            argv.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } != NAPI_OK
        || argc < 1
    {
        return unsafe { throw_js_error(env, "watcherRescan(handle) requires 1 argument") };
    }
    let Some(handle) = (unsafe { unwrap_handle(env, argv[0]) }) else {
        return unsafe { throw_js_error(env, "invalid watcher handle") };
    };
    let events = match handle.watcher.rescan() {
        Ok(evs) => evs,
        Err(e) => return unsafe { throw_js_error(env, &e.to_string()) },
    };
    let json = serde_json::to_string(&events).unwrap_or_else(|_| "[]".to_string());
    unsafe { create_js_string(env, &json) }
}

const fn prop(name: *const c_char, method: napi_callback) -> napi_property_descriptor {
    napi_property_descriptor {
        utf8name: name,
        name: ptr::null_mut(),
        method,
        getter: None,
        setter: None,
        value: ptr::null_mut(),
        attributes: 0,
        data: ptr::null_mut(),
    }
}

/// Standard Node-API v1+ module entry point recognized by Node.js and Bun.
#[no_mangle]
pub unsafe extern "C" fn napi_register_module_v1(env: napi_env, exports: napi_value) -> napi_value {
    let props = [
        prop(c"createWatcher".as_ptr(), Some(create_watcher)),
        prop(c"watcherClose".as_ptr(), Some(watcher_close)),
        prop(c"watcherUnwatch".as_ptr(), Some(watcher_unwatch)),
        prop(c"watcherAddPath".as_ptr(), Some(watcher_add_path)),
        prop(c"watcherGetWatched".as_ptr(), Some(watcher_get_watched)),
        prop(c"watcherGetStatus".as_ptr(), Some(watcher_get_status)),
        prop(c"watcherRescan".as_ptr(), Some(watcher_rescan)),
    ];

    // SAFETY: `env` and `exports` are valid N-API handles; `props` is a valid static slice.
    unsafe {
        napi_define_properties(env, exports, props.len(), props.as_ptr());
    }
    exports
}
