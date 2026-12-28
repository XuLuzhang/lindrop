// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Universal native Linux WebView & GTK3 dialog helper for LinDrop.
//! Dynamically loads `libwebkit2gtk-4.1.so.0` (Ubuntu 24.04+/Kylin V11/Fedora)
//! or `libwebkit2gtk-4.0.so.37` (Kylin V10 SP1/UOS/Ubuntu 20.04-22.04) via `dlopen`,
//! avoiding compile-time WebKitGTK ABI lock-in and eliminating any browser dependency.

use lindrop::config::xdg_data_home;
use lindrop::ipc::{RpcRequest, rpc_call};
use lindrop::webui::spawn_daemon_ui;
use anyhow::{Result, bail};
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_ulong, c_void};
use std::ptr::{null, null_mut};

#[repr(C)]
struct GSList {
    data: *mut c_void,
    next: *mut GSList,
}

unsafe fn dlopen_first(candidates: &[&[u8]]) -> Option<*mut c_void> {
    for name in candidates {
        let h = unsafe { libc::dlopen(name.as_ptr() as *const c_char, libc::RTLD_NOW | libc::RTLD_GLOBAL) };
        if !h.is_null() {
            return Some(h);
        }
    }
    None
}

unsafe fn load_sym<T: Copy>(name: &[u8]) -> Result<T> {
    let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr() as *const c_char) };
    if ptr.is_null() {
        let s = String::from_utf8_lossy(&name[..name.len().saturating_sub(1)]);
        bail!("missing GTK/WebKit symbol: {s}");
    }
    Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&ptr) })
}

struct GtkBase {
    g_set_prgname: unsafe extern "C" fn(*const c_char),
    g_set_application_name: unsafe extern "C" fn(*const c_char),
    g_signal_connect_data: unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        *const c_void,
        *mut c_void,
        *const c_void,
        c_int,
    ) -> c_ulong,
    g_timeout_add: unsafe extern "C" fn(c_uint, extern "C" fn(*mut c_void) -> c_int, *mut c_void) -> c_uint,
    g_free: unsafe extern "C" fn(*mut c_void),
    g_slist_free: unsafe extern "C" fn(*mut GSList),
    gtk_init_check: unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char) -> c_int,
    gtk_window_new: unsafe extern "C" fn(c_int) -> *mut c_void,
    gtk_window_set_title: unsafe extern "C" fn(*mut c_void, *const c_char),
    gtk_window_set_default_size: unsafe extern "C" fn(*mut c_void, c_int, c_int),
    gtk_window_set_icon_name: unsafe extern "C" fn(*mut c_void, *const c_char),
    gtk_window_set_icon_from_file: unsafe extern "C" fn(*mut c_void, *const c_char, *mut *mut c_void) -> c_int,
    gtk_window_present: unsafe extern "C" fn(*mut c_void),
    gtk_widget_set_size_request: unsafe extern "C" fn(*mut c_void, c_int, c_int),
    gtk_container_add: unsafe extern "C" fn(*mut c_void, *mut c_void),
    gtk_widget_show_all: unsafe extern "C" fn(*mut c_void),
    gtk_widget_destroy: unsafe extern "C" fn(*mut c_void),
    gtk_main: unsafe extern "C" fn(),
    gtk_main_quit: unsafe extern "C" fn(),
    gtk_dialog_run: unsafe extern "C" fn(*mut c_void) -> c_int,
    gtk_dialog_response: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_dialog_add_button: unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> *mut c_void,
    gtk_file_chooser_dialog_new: unsafe extern "C" fn(*const c_char, *mut c_void, c_int, *const c_char, ...) -> *mut c_void,
    gtk_file_chooser_set_select_multiple: unsafe extern "C" fn(*mut c_void, c_int),
    gtk_file_chooser_set_current_folder: unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int,
    gtk_file_chooser_get_filename: unsafe extern "C" fn(*mut c_void) -> *mut c_char,
    gtk_file_chooser_get_filenames: unsafe extern "C" fn(*mut c_void) -> *mut GSList,
    gtk_message_dialog_new: unsafe extern "C" fn(*mut c_void, c_int, c_int, c_int, *const c_char, ...) -> *mut c_void,
}

impl GtkBase {
    unsafe fn load() -> Result<Self> {
        let Some(_) = (unsafe { dlopen_first(&[b"libgtk-3.so.0\0"]) }) else {
            bail!("libgtk-3.so.0 not found");
        };
        Ok(Self {
            g_set_prgname: unsafe { load_sym(b"g_set_prgname\0")? },
            g_set_application_name: unsafe { load_sym(b"g_set_application_name\0")? },
            g_signal_connect_data: unsafe { load_sym(b"g_signal_connect_data\0")? },
            g_timeout_add: unsafe { load_sym(b"g_timeout_add\0")? },
            g_free: unsafe { load_sym(b"g_free\0")? },
            g_slist_free: unsafe { load_sym(b"g_slist_free\0")? },
            gtk_init_check: unsafe { load_sym(b"gtk_init_check\0")? },
            gtk_window_new: unsafe { load_sym(b"gtk_window_new\0")? },
            gtk_window_set_title: unsafe { load_sym(b"gtk_window_set_title\0")? },
            gtk_window_set_default_size: unsafe { load_sym(b"gtk_window_set_default_size\0")? },
            gtk_window_set_icon_name: unsafe { load_sym(b"gtk_window_set_icon_name\0")? },
            gtk_window_set_icon_from_file: unsafe { load_sym(b"gtk_window_set_icon_from_file\0")? },
            gtk_window_present: unsafe { load_sym(b"gtk_window_present\0")? },
            gtk_widget_set_size_request: unsafe { load_sym(b"gtk_widget_set_size_request\0")? },
            gtk_container_add: unsafe { load_sym(b"gtk_container_add\0")? },
            gtk_widget_show_all: unsafe { load_sym(b"gtk_widget_show_all\0")? },
            gtk_widget_destroy: unsafe { load_sym(b"gtk_widget_destroy\0")? },
            gtk_main: unsafe { load_sym(b"gtk_main\0")? },
            gtk_main_quit: unsafe { load_sym(b"gtk_main_quit\0")? },
            gtk_dialog_run: unsafe { load_sym(b"gtk_dialog_run\0")? },
            gtk_dialog_response: unsafe { load_sym(b"gtk_dialog_response\0")? },
            gtk_dialog_add_button: unsafe { load_sym(b"gtk_dialog_add_button\0")? },
            gtk_file_chooser_dialog_new: unsafe { load_sym(b"gtk_file_chooser_dialog_new\0")? },
            gtk_file_chooser_set_select_multiple: unsafe { load_sym(b"gtk_file_chooser_set_select_multiple\0")? },
            gtk_file_chooser_set_current_folder: unsafe { load_sym(b"gtk_file_chooser_set_current_folder\0")? },
            gtk_file_chooser_get_filename: unsafe { load_sym(b"gtk_file_chooser_get_filename\0")? },
            gtk_file_chooser_get_filenames: unsafe { load_sym(b"gtk_file_chooser_get_filenames\0")? },
            gtk_message_dialog_new: unsafe { load_sym(b"gtk_message_dialog_new\0")? },
        })
    }

    unsafe fn init(&self) -> Result<()> {
        let prg = CString::new("lindrop")?;
        let app = CString::new("LinDrop")?;
        unsafe {
            (self.g_set_prgname)(prg.as_ptr());
            (self.g_set_application_name)(app.as_ptr());
        }
        let mut argc: c_int = 0;
        let mut argv: *mut *mut c_char = null_mut();
        if unsafe { (self.gtk_init_check)(&mut argc, &mut argv) } == 0 {
            bail!("GTK3 init failed (no graphical display)");
        }
        Ok(())
    }

    unsafe fn apply_icon(&self, win: *mut c_void) {
        if let Ok(name) = CString::new("lindrop") {
            unsafe { (self.gtk_window_set_icon_name)(win, name.as_ptr()) };
        }
        let svg = xdg_data_home().join("icons/hicolor/scalable/apps/lindrop.svg");
        if svg.is_file()
            && let Some(s) = svg.to_str()
            && let Ok(cs) = CString::new(s)
        {
            unsafe { (self.gtk_window_set_icon_from_file)(win, cs.as_ptr(), null_mut()) };
        }
    }
}

fn resolve_ui_url() -> (String, Option<tokio::runtime::Runtime>) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    if let Ok(resp) = rt.block_on(rpc_call(&RpcRequest::Status, 2))
        && resp.ok
        && let Some(url) = resp.status.and_then(|s| s.ui_url)
    {
        return (url, None);
    }

    if std::process::Command::new("systemctl")
        .args(["--user", "start", "lindrop.service"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        for _ in 0..10 {
            std::thread::sleep(std::time::Duration::from_millis(150));
            if let Ok(resp) = rt.block_on(rpc_call(&RpcRequest::Status, 1))
                && resp.ok
                && let Some(url) = resp.status.and_then(|s| s.ui_url)
            {
                return (url, None);
            }
        }
    }

    let url = rt
        .block_on(spawn_daemon_ui())
        .expect("start fallback embedded UI server");
    (url, Some(rt))
}
struct ConfirmTimeoutCtx {
    dialog: *mut c_void,
    gtk_dialog_response: unsafe extern "C" fn(*mut c_void, c_int),
}

extern "C" fn on_confirm_timeout(data: *mut c_void) -> c_int {
    let ctx = unsafe { &*(data as *const ConfirmTimeoutCtx) };
    unsafe { (ctx.gtk_dialog_response)(ctx.dialog, -6) };
    0 // G_SOURCE_REMOVE
}

fn run_pick_files() -> Result<()> {
    let gtk = unsafe { GtkBase::load()? };
    unsafe { gtk.init()? };
    let title = CString::new("选择要发送到手机的文件")?;
    let cancel = CString::new("取消")?;
    let accept = CString::new("选择")?;
    let dlg = unsafe {
        (gtk.gtk_file_chooser_dialog_new)(
            title.as_ptr(),
            null_mut(),
            0, // GTK_FILE_CHOOSER_ACTION_OPEN
            cancel.as_ptr(),
            -6 as c_int,
            accept.as_ptr(),
            -3 as c_int,
            null::<c_char>(),
        )
    };
    unsafe {
        gtk.apply_icon(dlg);
        (gtk.gtk_file_chooser_set_select_multiple)(dlg, 1);
        let resp = (gtk.gtk_dialog_run)(dlg);
        if resp == -3 {
            let list = (gtk.gtk_file_chooser_get_filenames)(dlg);
            let mut cur = list;
            while !cur.is_null() {
                let p = (*cur).data as *mut c_char;
                if !p.is_null() {
                    if let Ok(s) = CStr::from_ptr(p).to_str() {
                        println!("{s}");
                    }
                    (gtk.g_free)(p as *mut c_void);
                }
                cur = (*cur).next;
            }
            if !list.is_null() {
                (gtk.g_slist_free)(list);
            }
        }
        (gtk.gtk_widget_destroy)(dlg);
    }
    Ok(())
}

fn run_pick_folder(initial: Option<&str>) -> Result<()> {
    let gtk = unsafe { GtkBase::load()? };
    unsafe { gtk.init()? };
    let title = CString::new("选择默认保存目录")?;
    let cancel = CString::new("取消")?;
    let accept = CString::new("选择")?;
    let dlg = unsafe {
        (gtk.gtk_file_chooser_dialog_new)(
            title.as_ptr(),
            null_mut(),
            2, // GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER
            cancel.as_ptr(),
            -6 as c_int,
            accept.as_ptr(),
            -3 as c_int,
            null::<c_char>(),
        )
    };
    unsafe {
        gtk.apply_icon(dlg);
        if let Some(dir) = initial
            && let Ok(cdir) = CString::new(dir)
        {
            (gtk.gtk_file_chooser_set_current_folder)(dlg, cdir.as_ptr());
        }
        let resp = (gtk.gtk_dialog_run)(dlg);
        if resp == -3 {
            let p = (gtk.gtk_file_chooser_get_filename)(dlg);
            if !p.is_null() {
                if let Ok(s) = CStr::from_ptr(p).to_str() {
                    println!("{s}");
                }
                (gtk.g_free)(p as *mut c_void);
            }
        }
        (gtk.gtk_widget_destroy)(dlg);
    }
    Ok(())
}

fn run_confirm(title: &str, body: &str, timeout_secs: u64) -> Result<i32> {
    let gtk = unsafe { GtkBase::load()? };
    unsafe { gtk.init()? };
    let fmt = CString::new("%s")?;
    let cbody = CString::new(body)?;
    let ctitle = CString::new(title)?;
    let accept_lbl = CString::new("接收")?;
    let decline_lbl = CString::new("拒绝")?;
    let dlg = unsafe {
        (gtk.gtk_message_dialog_new)(
            null_mut(),
            0,
            2, // GTK_MESSAGE_QUESTION
            0, // GTK_BUTTONS_NONE
            fmt.as_ptr(),
            cbody.as_ptr(),
        )
    };
    let mut ctx = Box::new(ConfirmTimeoutCtx {
        dialog: dlg,
        gtk_dialog_response: gtk.gtk_dialog_response,
    });
    let accepted = unsafe {
        (gtk.gtk_window_set_title)(dlg, ctitle.as_ptr());
        gtk.apply_icon(dlg);
        (gtk.gtk_dialog_add_button)(dlg, decline_lbl.as_ptr(), -6);
        (gtk.gtk_dialog_add_button)(dlg, accept_lbl.as_ptr(), -3);
        let ms = (timeout_secs.max(1).min(300) * 1000) as c_uint;
        (gtk.g_timeout_add)(ms, on_confirm_timeout, (&mut *ctx as *mut ConfirmTimeoutCtx) as *mut c_void);
        let resp = (gtk.gtk_dialog_run)(dlg);
        (gtk.gtk_widget_destroy)(dlg);
        resp == -3
    };
    Ok(if accepted { 0 } else { 10 })
}

fn run_webview() -> Result<()> {
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        unsafe { std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1") };
    }
    let Some(_) = (unsafe { dlopen_first(&[b"libwebkit2gtk-4.1.so.0\0", b"libwebkit2gtk-4.0.so.37\0"]) }) else {
        // Minimal system without WebKitGTK: fall back to sibling `lindrop ui`
        if let Ok(exe) = std::env::current_exe() {
            let sibling = exe.with_file_name("lindrop");
            if sibling.is_file() {
                let _ = std::process::Command::new(sibling).arg("ui").status();
                return Ok(());
            }
        }
        bail!("未找到 libwebkit2gtk-4.1 或 libwebkit2gtk-4.0");
    };

    let gtk = unsafe { GtkBase::load()? };
    let webkit_web_view_new: unsafe extern "C" fn() -> *mut c_void =
        unsafe { load_sym(b"webkit_web_view_new\0")? };
    let webkit_web_view_load_uri: unsafe extern "C" fn(*mut c_void, *const c_char) =
        unsafe { load_sym(b"webkit_web_view_load_uri\0")? };

    let (url, _fallback_rt) = resolve_ui_url();
    unsafe { gtk.init()? };

    let title = CString::new("LinDrop — 局域网互传")?;
    let curi = CString::new(url)?;
    let destroy_sig = CString::new("destroy")?;

    unsafe {
        let win = (gtk.gtk_window_new)(0);
        (gtk.gtk_window_set_title)(win, title.as_ptr());
        (gtk.gtk_window_set_default_size)(win, 900, 620);
        (gtk.gtk_widget_set_size_request)(win, 720, 480);
        gtk.apply_icon(win);
        (gtk.g_signal_connect_data)(
            win,
            destroy_sig.as_ptr(),
            gtk.gtk_main_quit as *const c_void,
            null_mut(),
            null(),
            0,
        );
        let webview = webkit_web_view_new();
        (gtk.gtk_container_add)(win, webview);
        webkit_web_view_load_uri(webview, curi.as_ptr());
        (gtk.gtk_widget_show_all)(win);
        (gtk.gtk_window_present)(win);
        (gtk.gtk_main)();
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--pick-files") => run_pick_files(),
        Some("--pick-folder") => run_pick_folder(args.get(2).map(String::as_str)),
        Some("--confirm") => {
            let title = args.get(2).map(String::as_str).unwrap_or("LinDrop");
            let body = args.get(3).map(String::as_str).unwrap_or("");
            let timeout = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(26);
            std::process::exit(run_confirm(title, body, timeout)?);
        }
        _ => run_webview(),
    }
}
