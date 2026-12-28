use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use lan_bridge_platform_api::{Rect, ScreenTopology};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, HANDLE, HWND, LPARAM, RECT, WAIT_OBJECT_0,
};
use windows::Win32::Graphics::Gdi::{EnumDisplayMonitors, HDC, HMONITOR};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, WaitForSingleObject, PROCESS_SYNCHRONIZE,
};
use windows::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_SHOWNORMAL,
};

/// Windows 屏幕拓扑实现（初始化 Per-Monitor DPI v2 感知，避免高分屏缩放导致边缘错位）
pub struct WinScreenTopology;

impl WinScreenTopology {
    pub fn new() -> Self {
        unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        }
        Self
    }
}

impl Default for WinScreenTopology {
    fn default() -> Self {
        Self::new()
    }
}

/// 枚举全部显示器矩形（物理像素，Per-Monitor DPI v2 下）。
/// L 形布局的死区处理与边缘判定都以真实显示器矩形为准，
/// 不再只用虚拟桌面包围盒（包围盒包含无显示器覆盖的区域）。
pub fn enumerate_monitors() -> Vec<Rect> {
    unsafe extern "system" fn enum_proc(
        _hmon: HMONITOR,
        _hdc: HDC,
        rect: *mut RECT,
        data: LPARAM,
    ) -> windows::Win32::Foundation::BOOL {
        let monitors = &mut *(data.0 as *mut Vec<Rect>);
        if !rect.is_null() {
            let rc = &*rect;
            monitors.push(Rect {
                left: rc.left,
                top: rc.top,
                right: rc.right,
                bottom: rc.bottom,
            });
        }
        windows::Win32::Foundation::BOOL(1)
    }

    let mut monitors: Vec<Rect> = Vec::new();
    unsafe {
        let _ = EnumDisplayMonitors(
            None,
            None,
            Some(enum_proc),
            LPARAM(&mut monitors as *mut Vec<Rect> as isize),
        );
    }
    monitors
}

impl ScreenTopology for WinScreenTopology {
    fn virtual_bounds(&self) -> Rect {
        unsafe {
            let left = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let top = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let w = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
            let h = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
            Rect {
                left,
                top,
                right: left + w,
                bottom: top + h,
            }
        }
    }

    fn monitors(&self) -> Vec<Rect> {
        let monitors = enumerate_monitors();
        if monitors.is_empty() {
            vec![self.virtual_bounds()]
        } else {
            monitors
        }
    }

    fn primary_bounds(&self) -> Rect {
        unsafe {
            let w = GetSystemMetrics(SM_CXSCREEN).max(1);
            let h = GetSystemMetrics(SM_CYSCREEN).max(1);
            Rect {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            }
        }
    }

    fn is_elevated(&self) -> bool {
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut _),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && elevation.TokenIsElevated != 0
        }
    }
}

/// 等待指定 PID 的进程退出（最多等待 `timeout_ms` 毫秒）。
/// 返回 `true` 表示目标进程已退出或无需等待；返回 `false` 表示权限不足或超时。
pub fn wait_for_process_exit(pid: u32, timeout_ms: u32) -> bool {
    if pid == 0 || pid == std::process::id() {
        return true;
    }
    unsafe {
        match OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
            Ok(handle) => {
                let res = WaitForSingleObject(handle, timeout_ms);
                let _ = CloseHandle(handle);
                res == WAIT_OBJECT_0
            }
            Err(err) => err.code() != ERROR_ACCESS_DENIED.to_hresult(),
        }
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// 通过 `ShellExecuteW("runas", ...)` 弹出 Windows UAC 确认框以管理员身份重新启动当前程序。
/// 通过 `--wait-pid <pid>` 命令行参数将旧进程 PID 跨 UAC 传递给新进程（UAC 不继承自定义环境变量）。
/// 返回 `Ok(())` 表示用户已确认 UAC 且提权进程已拉起；用户取消或失败返回 `Err(原因)`。
pub fn relaunch_as_admin(exe_path: &Path, wait_pid: u32) -> Result<(), String> {
    let verb = to_wide_null(OsStr::new("runas"));
    let file = to_wide_null(exe_path.as_os_str());
    let params = to_wide_null(OsStr::new(&format!("--wait-pid {wait_pid}")));
    let dir_wide = exe_path.parent().map(|d| to_wide_null(d.as_os_str()));
    let dir_ptr = dir_wide
        .as_ref()
        .map(|w| PCWSTR(w.as_ptr()))
        .unwrap_or(PCWSTR::null());

    let hinst = unsafe {
        ShellExecuteW(
            HWND::default(),
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(params.as_ptr()),
            dir_ptr,
            SW_SHOWNORMAL,
        )
    };
    let code = hinst.0 as isize;
    if code > 32 {
        return Ok(());
    }
    if code == 5 {
        return Err("已取消管理员提权重启，或系统拒绝了提权请求".to_string());
    }
    Err(format!("以管理员身份重启失败（ShellExecuteW 返回码: {code}）"))
}
