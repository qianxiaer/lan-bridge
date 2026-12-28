use std::collections::HashMap;
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lan_bridge_platform_api::{
    edge_hit_ratio, should_forward_key_down, BoundedQueue, CaptureEvent, HookHealth,
    HookHealthTracker, InputCapture, ModifierLockState, OverflowPolicy, PlatformError,
    PlatformResult, Rect,
};
use lan_bridge_protocol::{Edge, InputEvent, KeyCode, LockState, ModifierState, MouseButton};
use tokio::sync::mpsc::Sender;
use windows::core::w;
use windows::Win32::Foundation::{HINSTANCE, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThreadId};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYEVENTF_KEYUP, MOUSEEVENTF_MOVE, MOUSEINPUT, VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, CreateCursor, DispatchMessageW, FindWindowW, GetAncestor, GetCursorPos,
    GetForegroundWindow, GetMessageW, GetShellWindow, GetSystemMetrics, GetWindowThreadProcessId,
    PostThreadMessageW, SetCursorPos, SetForegroundWindow, SetSystemCursor, SetWindowsHookExW,
    SystemParametersInfoW, TranslateMessage, UnhookWindowsHookEx, GA_ROOT, HC_ACTION,
    KBDLLHOOKSTRUCT, LLKHF_EXTENDED, LLKHF_INJECTED, MSG, MSLLHOOKSTRUCT, OCR_APPSTARTING,
    OCR_CROSS, OCR_HAND, OCR_IBEAM, OCR_NO, OCR_NORMAL, OCR_SIZEALL, OCR_SIZENESW, OCR_SIZENS,
    OCR_SIZENWSE, OCR_SIZEWE, OCR_UP, OCR_WAIT, SM_CXCURSOR, SM_CXSCREEN, SM_CXVIRTUALSCREEN,
    SM_CYCURSOR, SM_CYSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
    SPI_SETCURSORS, SYSTEM_CURSOR_ID, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, WH_KEYBOARD_LL,
    WH_MOUSE_LL, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP,
    WM_MOUSEHWHEEL, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_QUIT, WM_RBUTTONDOWN, WM_RBUTTONUP,
    WM_SYSKEYDOWN, WM_SYSKEYUP, WM_USER, WM_XBUTTONDOWN, WM_XBUTTONUP,
};

use crate::injector::LANB_EXTRA_INFO;
use crate::keycode_map::vk_to_keycode;
use crate::screen::enumerate_monitors;

const SYSTEM_CURSOR_IDS: &[SYSTEM_CURSOR_ID] = &[
    OCR_NORMAL,
    OCR_IBEAM,
    OCR_WAIT,
    OCR_CROSS,
    OCR_UP,
    OCR_SIZENWSE,
    OCR_SIZENESW,
    OCR_SIZEWE,
    OCR_SIZENS,
    OCR_SIZEALL,
    OCR_NO,
    OCR_HAND,
    OCR_APPSTARTING,
];

/// 钩子健康探针标记：工作线程周期性注入带此标记的无害事件，
/// 钩子回调见到即计数；连续无回报判定钩子被系统摘除并自动重装。
const PROBE_EXTRA_INFO: usize = 0x4C41_5052;
/// 通知钩子线程重装低级钩子
const WM_REINSTALL_HOOKS: u32 = WM_USER + 1;
const MAX_MONITORS: usize = 8;

const EDGE_NONE: u8 = 0;
const EDGE_LEFT: u8 = 1;
const EDGE_RIGHT: u8 = 2;
const EDGE_TOP: u8 = 3;
const EDGE_BOTTOM: u8 = 4;

fn encode_edge(edge: Option<Edge>) -> u8 {
    match edge {
        None => EDGE_NONE,
        Some(Edge::Left) => EDGE_LEFT,
        Some(Edge::Right) => EDGE_RIGHT,
        Some(Edge::Top) => EDGE_TOP,
        Some(Edge::Bottom) => EDGE_BOTTOM,
    }
}

fn decode_edge(raw: u8) -> Option<Edge> {
    match raw {
        EDGE_LEFT => Some(Edge::Left),
        EDGE_RIGHT => Some(Edge::Right),
        EDGE_TOP => Some(Edge::Top),
        EDGE_BOTTOM => Some(Edge::Bottom),
        _ => None,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 钩子共享状态：回调路径只碰原子变量与有界队列投递，
/// 不做锁（队列临界区极短）、不做重系统调用（GetCursorPos/
/// SetCursorPos/GetSystemMetrics 全部移出回调），避免回调超时
/// 被系统摘除钩子。pressed_keys/tx 只由工作线程访问。
struct HookSharedState {
    remote_active: AtomicBool,
    anchor_ready: AtomicBool,
    target_edge: AtomicU8,
    intercept_paste: AtomicBool,
    anchor_x: AtomicI32,
    anchor_y: AtomicI32,
    saved_x: AtomicI32,
    saved_y: AtomicI32,
    has_saved_pos: AtomicBool,
    cursor_hidden: AtomicBool,
    lctrl_down: AtomicBool,
    rctrl_down: AtomicBool,
    lalt_down: AtomicBool,
    ralt_down: AtomicBool,
    entered_ms: AtomicU64,
    last_edge_ms: AtomicU64,
    toggle_key_down: AtomicBool,
    esc_key_down: AtomicBool,
    last_toggle_ms: AtomicU64,
    last_esc_ms: AtomicU64,
    swallow_s_up: AtomicBool,
    swallow_esc_up: AtomicBool,
    swallow_v_up: AtomicBool,
    probe_seen: AtomicU64,
    monitors: [AtomicI32; MAX_MONITORS * 4],
    monitor_count: AtomicUsize,
    running: AtomicBool,
    hook_thread_id: AtomicU32,
    queue: BoundedQueue<CaptureEvent>,
    pressed_keys: Mutex<HashMap<KeyCode, Instant>>,
    tx: Mutex<Option<Sender<CaptureEvent>>>,
    cursor_desired: Mutex<Option<bool>>,
    cursor_cv: Condvar,
}

impl HookSharedState {
    fn new() -> Self {
        Self {
            remote_active: AtomicBool::new(false),
            anchor_ready: AtomicBool::new(false),
            target_edge: AtomicU8::new(EDGE_NONE),
            intercept_paste: AtomicBool::new(false),
            anchor_x: AtomicI32::new(0),
            anchor_y: AtomicI32::new(0),
            saved_x: AtomicI32::new(0),
            saved_y: AtomicI32::new(0),
            has_saved_pos: AtomicBool::new(false),
            cursor_hidden: AtomicBool::new(false),
            lctrl_down: AtomicBool::new(false),
            rctrl_down: AtomicBool::new(false),
            lalt_down: AtomicBool::new(false),
            ralt_down: AtomicBool::new(false),
            entered_ms: AtomicU64::new(0),
            last_edge_ms: AtomicU64::new(0),
            toggle_key_down: AtomicBool::new(false),
            esc_key_down: AtomicBool::new(false),
            last_toggle_ms: AtomicU64::new(0),
            last_esc_ms: AtomicU64::new(0),
            swallow_s_up: AtomicBool::new(false),
            swallow_esc_up: AtomicBool::new(false),
            swallow_v_up: AtomicBool::new(false),
            probe_seen: AtomicU64::new(0),
            monitors: std::array::from_fn(|_| AtomicI32::new(0)),
            monitor_count: AtomicUsize::new(0),
            running: AtomicBool::new(false),
            hook_thread_id: AtomicU32::new(0),
            queue: BoundedQueue::new(1024, OverflowPolicy::DropOldest),
            pressed_keys: Mutex::new(HashMap::new()),
            tx: Mutex::new(None),
            cursor_desired: Mutex::new(None),
            cursor_cv: Condvar::new(),
        }
    }

    fn reset_modifiers(&self) {
        self.lctrl_down.store(false, Ordering::SeqCst);
        self.rctrl_down.store(false, Ordering::SeqCst);
        self.lalt_down.store(false, Ordering::SeqCst);
        self.ralt_down.store(false, Ordering::SeqCst);
    }

    fn is_ctrl_down(&self) -> bool {
        self.lctrl_down.load(Ordering::SeqCst) || self.rctrl_down.load(Ordering::SeqCst)
    }

    fn is_alt_down(&self) -> bool {
        self.lalt_down.load(Ordering::SeqCst) || self.ralt_down.load(Ordering::SeqCst)
    }

    fn clear_key_tracking(&self) {
        self.reset_modifiers();
        self.toggle_key_down.store(false, Ordering::SeqCst);
        self.esc_key_down.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = self.pressed_keys.lock() {
            guard.clear();
        }
    }

    /// 钩子回调投递：有界队列丢最旧，永不阻塞回调。
    fn emit(&self, ev: CaptureEvent) {
        let _ = self.queue.push(ev);
    }

    fn refresh_monitors(&self) {
        let monitors = enumerate_monitors();
        let count = monitors.len().min(MAX_MONITORS);
        for (i, m) in monitors.iter().take(count).enumerate() {
            self.monitors[i * 4].store(m.left, Ordering::SeqCst);
            self.monitors[i * 4 + 1].store(m.top, Ordering::SeqCst);
            self.monitors[i * 4 + 2].store(m.right, Ordering::SeqCst);
            self.monitors[i * 4 + 3].store(m.bottom, Ordering::SeqCst);
        }
        self.monitor_count.store(count, Ordering::SeqCst);
    }

    fn monitors_snapshot_array(&self) -> ([Rect; MAX_MONITORS], usize) {
        let count = self.monitor_count.load(Ordering::SeqCst).min(MAX_MONITORS);
        let mut arr = [Rect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        }; MAX_MONITORS];
        for (i, slot) in arr.iter_mut().enumerate().take(count) {
            *slot = Rect {
                left: self.monitors[i * 4].load(Ordering::SeqCst),
                top: self.monitors[i * 4 + 1].load(Ordering::SeqCst),
                right: self.monitors[i * 4 + 2].load(Ordering::SeqCst),
                bottom: self.monitors[i * 4 + 3].load(Ordering::SeqCst),
            };
        }
        (arr, count)
    }

    fn request_cursor_hidden(&self, hidden: bool) {
        let Ok(mut guard) = self.cursor_desired.lock() else {
            return;
        };
        if !hidden && !self.cursor_hidden.load(Ordering::SeqCst) && *guard != Some(true) {
            return;
        }
        *guard = Some(hidden);
        self.cursor_cv.notify_one();
    }

    fn can_fire_edge(&self) -> bool {
        let now = now_ms();
        let last = self.last_edge_ms.load(Ordering::SeqCst);
        if now.saturating_sub(last) < 350 {
            return false;
        }
        self.last_edge_ms.store(now, Ordering::SeqCst);
        true
    }

    /// 热键防抖（原子版 HotkeyDebouncer）：长按重复 KeyDown 不重复触发。
    fn hotkey_should_fire(
        key_down: &AtomicBool,
        last_fired_ms: &AtomicU64,
        min_interval_ms: u64,
    ) -> bool {
        if key_down.swap(true, Ordering::SeqCst) {
            return false;
        }
        let now = now_ms();
        let last = last_fired_ms.load(Ordering::SeqCst);
        if now.saturating_sub(last) < min_interval_ms {
            return false;
        }
        last_fired_ms.store(now, Ordering::SeqCst);
        true
    }
}

static SHARED: OnceLock<HookSharedState> = OnceLock::new();

fn state() -> &'static HookSharedState {
    SHARED.get_or_init(HookSharedState::new)
}

/// 当本进程（Tauri / WebView2）窗口处于前台焦点时，Chromium 会干扰同进程 `WH_KEYBOARD_LL` 捕获。
/// 进入远程控制时将键盘焦点礼让给 Windows 桌面壳（不隐藏也不最小化主窗口），让键盘钩子立刻恢复响应。
pub fn release_self_foreground_focus() {
    unsafe {
        let fg = GetForegroundWindow();
        if fg.0.is_null() {
            return;
        }
        let current_pid = GetCurrentProcessId();
        let mut fg_pid = 0u32;
        GetWindowThreadProcessId(fg, Some(&mut fg_pid));
        let root = GetAncestor(fg, GA_ROOT);
        let mut root_pid = 0u32;
        if !root.0.is_null() {
            GetWindowThreadProcessId(root, Some(&mut root_pid));
        }

        if fg_pid == current_pid || root_pid == current_pid {
            let shell = GetShellWindow();
            let target = if !shell.0.is_null() {
                Some(shell)
            } else {
                FindWindowW(w!("Shell_TrayWnd"), None).ok()
            };
            if let Some(hwnd) = target {
                if !hwnd.0.is_null() {
                    let _ = SetForegroundWindow(hwnd);
                }
            }
        }
    }
}

static PANIC_HOOK_INSTALLED: OnceLock<()> = OnceLock::new();

/// 使用透明单色光标替换 13 个标准系统光标，确保主控端切入被控机时光标彻底消失。
fn hide_system_cursors() {
    let st = state();
    if st.cursor_hidden.swap(true, Ordering::SeqCst) {
        return;
    }
    unsafe {
        let cw = GetSystemMetrics(SM_CXCURSOR).max(32);
        let ch = GetSystemMetrics(SM_CYCURSOR).max(32);
        // Win32 单色位图按 16-bit (2 字节) 字边界对齐
        let row_bytes = (((cw as usize) + 15) / 16) * 2;
        let plane_len = row_bytes * (ch as usize);
        let and_mask = vec![0xFFu8; plane_len];
        let xor_mask = vec![0x00u8; plane_len];

        let hinst = GetModuleHandleW(None)
            .map(|m| HINSTANCE(m.0))
            .unwrap_or_default();

        for &cursor_id in SYSTEM_CURSOR_IDS {
            // SetSystemCursor 会接管并销毁传入的句柄，因此每个 ID 需独立创建
            if let Ok(blank) = CreateCursor(
                hinst,
                0,
                0,
                cw,
                ch,
                and_mask.as_ptr() as *const _,
                xor_mask.as_ptr() as *const _,
            ) {
                let _ = SetSystemCursor(blank, cursor_id);
            }
        }
    }
}

/// 还原 Windows 当前主题的所有系统光标（幂等，启动自愈/退出/异常均可安全调用）。
pub fn restore_system_cursors() {
    state().cursor_hidden.store(false, Ordering::SeqCst);
    unsafe {
        let _ = SystemParametersInfoW(
            SPI_SETCURSORS,
            0,
            None,
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        );
    }
}

/// 仅在曾隐藏过系统光标时才调用 `SPI_SETCURSORS` 还原，避免热路径无意义系统调用卡顿。
fn restore_system_cursors_if_hidden() {
    if state().cursor_hidden.swap(false, Ordering::SeqCst) {
        unsafe {
            let _ = SystemParametersInfoW(
                SPI_SETCURSORS,
                0,
                None,
                SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
            );
        }
    }
}

/// 专用光标同步线程：将 `CreateCursor`/`SetSystemCursor` 与 `SPI_SETCURSORS` 移出引擎线程。
fn cursor_sync_loop() {
    let st = state();
    loop {
        let desired = {
            let Ok(mut guard) = st.cursor_desired.lock() else {
                break;
            };
            while guard.is_none() && st.running.load(Ordering::SeqCst) {
                guard = match st.cursor_cv.wait(guard) {
                    Ok(g) => g,
                    Err(_) => return,
                };
            }
            if !st.running.load(Ordering::SeqCst) {
                break;
            }
            guard.take()
        };
        match desired {
            Some(true) => hide_system_cursors(),
            Some(false) => restore_system_cursors_if_hidden(),
            None => {}
        }
    }
}

unsafe extern "system" fn keyboard_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        let info = &*(lparam.0 as *const KBDLLHOOKSTRUCT);
        let st = state();
        // 健康探针：计数并吞掉（探针由本程序工作线程注入）
        if info.dwExtraInfo == PROBE_EXTRA_INFO {
            st.probe_seen.fetch_add(1, Ordering::SeqCst);
            return LRESULT(1);
        }
        // 严格过滤本程序自注入以及其他软件/输入法/驱动合成的 LLKHF_INJECTED 按键，杜绝双发连点
        if info.dwExtraInfo == LANB_EXTRA_INFO || (info.flags.0 & LLKHF_INJECTED.0) != 0 {
            return CallNextHookEx(None, code, wparam, lparam);
        }

        let msg = wparam.0 as u32;
        let is_down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
        let is_up = msg == WM_KEYUP || msg == WM_SYSKEYUP;
        if !is_down && !is_up {
            return CallNextHookEx(None, code, wparam, lparam);
        }

        let extended = (info.flags.0 & LLKHF_EXTENDED.0) != 0;

        if let Some(kc) = vk_to_keycode(info.vkCode, extended) {
            match kc {
                KeyCode::ControlLeft => st.lctrl_down.store(is_down, Ordering::SeqCst),
                KeyCode::ControlRight => st.rctrl_down.store(is_down, Ordering::SeqCst),
                KeyCode::AltLeft => st.lalt_down.store(is_down, Ordering::SeqCst),
                KeyCode::AltRight => st.ralt_down.store(is_down, Ordering::SeqCst),
                _ => {}
            }

            if is_up {
                match kc {
                    KeyCode::KeyS => {
                        st.toggle_key_down.store(false, Ordering::SeqCst);
                        if st.swallow_s_up.swap(false, Ordering::SeqCst) {
                            return LRESULT(1);
                        }
                    }
                    KeyCode::Escape => {
                        st.esc_key_down.store(false, Ordering::SeqCst);
                        if st.swallow_esc_up.swap(false, Ordering::SeqCst) {
                            return LRESULT(1);
                        }
                    }
                    KeyCode::KeyV => {
                        if st.swallow_v_up.swap(false, Ordering::SeqCst) {
                            return LRESULT(1);
                        }
                    }
                    _ => {}
                }
            }

            let ctrl = st.is_ctrl_down();
            let alt = st.is_alt_down();

            // 紧急释放热键：Ctrl+Alt+Esc（防抖：长按不重复触发；
            // 光标还原交给引擎线程执行，避免回调内阻塞触发掉钩）
            if is_down && ctrl && alt && kc == KeyCode::Escape {
                st.swallow_esc_up.store(true, Ordering::SeqCst);
                if HookSharedState::hotkey_should_fire(&st.esc_key_down, &st.last_esc_ms, 350) {
                    st.remote_active.store(false, Ordering::SeqCst);
                    st.anchor_ready.store(false, Ordering::SeqCst);
                    st.emit(CaptureEvent::EmergencyRelease);
                }
                return LRESULT(1);
            }

            // 切换热键：Ctrl+Alt+S（防抖：长按反复切换是旧 bug）
            if is_down && ctrl && alt && kc == KeyCode::KeyS {
                st.swallow_s_up.store(true, Ordering::SeqCst);
                if HookSharedState::hotkey_should_fire(&st.toggle_key_down, &st.last_toggle_ms, 350)
                {
                    st.emit(CaptureEvent::ToggleHotkey);
                }
                return LRESULT(1);
            }

            if st.remote_active.load(Ordering::SeqCst) {
                // 只投递到队列，重复过滤/转发由工作线程做
                let ev = if is_down {
                    InputEvent::KeyDown { code: kc }
                } else {
                    InputEvent::KeyUp { code: kc }
                };
                st.emit(CaptureEvent::Input(ev));
                return LRESULT(1);
            }

            // 本地模式：若对端有待粘贴文件且用户按下 Ctrl+V，拦截本次按键触发按需拉取
            if is_down && ctrl && !alt && kc == KeyCode::KeyV {
                if st
                    .intercept_paste
                    .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    st.swallow_v_up.store(true, Ordering::SeqCst);
                    st.emit(CaptureEvent::RemoteFilePasteTriggered);
                    return LRESULT(1);
                }
            }
        }
    }
    CallNextHookEx(None, code, wparam, lparam)
}

/// 计算被 `WH_MOUSE_LL` 返回 `LRESULT(1)` 吞掉的鼠标移动相对增量。
/// 因系统光标被钉在 `(anchor_x, anchor_y)` 不会随被吞事件移动，
/// 每帧 `info.pt` 都是相对锚点偏移后的坐标，必须减固定锚点而不能减上一帧 `info.pt`。
fn compute_swallowed_mouse_delta(
    pt_x: i32,
    pt_y: i32,
    anchor_x: i32,
    anchor_y: i32,
    elapsed_since_enter_ms: u64,
) -> Option<(i32, i32)> {
    let dx = pt_x - anchor_x;
    let dy = pt_y - anchor_y;
    // 过滤刚切入远程模式 35ms 内 SetCursorPos 生效前残留的大跳变过渡帧，
    // 同时放行切入瞬间的高速甩动
    if elapsed_since_enter_ms < 35 && (dx.abs() > 300 || dy.abs() > 300) {
        return None;
    }
    if dx == 0 && dy == 0 {
        return None;
    }
    Some((dx, dy))
}

unsafe extern "system" fn mouse_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        let info = &*(lparam.0 as *const MSLLHOOKSTRUCT);
        let st = state();
        if info.dwExtraInfo == PROBE_EXTRA_INFO {
            st.probe_seen.fetch_add(1, Ordering::SeqCst);
            return LRESULT(1);
        }
        // 仅跳过本程序自注入的鼠标事件，避免误忽略第三方驱动产生的合法事件
        if info.dwExtraInfo == LANB_EXTRA_INFO {
            return CallNextHookEx(None, code, wparam, lparam);
        }

        let msg = wparam.0 as u32;

        if st.remote_active.load(Ordering::SeqCst) {
            match msg {
                WM_MOUSEMOVE => {
                    if !st.anchor_ready.load(Ordering::SeqCst) {
                        return LRESULT(1);
                    }
                    let ax = st.anchor_x.load(Ordering::SeqCst);
                    let ay = st.anchor_y.load(Ordering::SeqCst);
                    let elapsed = now_ms().saturating_sub(st.entered_ms.load(Ordering::SeqCst));
                    if let Some((dx, dy)) =
                        compute_swallowed_mouse_delta(info.pt.x, info.pt.y, ax, ay, elapsed)
                    {
                        st.emit(CaptureEvent::Input(InputEvent::MouseMoveRelative {
                            dx,
                            dy,
                        }));
                    }
                    return LRESULT(1);
                }
                WM_LBUTTONDOWN => {
                    st.emit(CaptureEvent::Input(InputEvent::MouseButtonDown {
                        button: MouseButton::Left,
                    }));
                    return LRESULT(1);
                }
                WM_LBUTTONUP => {
                    st.emit(CaptureEvent::Input(InputEvent::MouseButtonUp {
                        button: MouseButton::Left,
                    }));
                    return LRESULT(1);
                }
                WM_RBUTTONDOWN => {
                    st.emit(CaptureEvent::Input(InputEvent::MouseButtonDown {
                        button: MouseButton::Right,
                    }));
                    return LRESULT(1);
                }
                WM_RBUTTONUP => {
                    st.emit(CaptureEvent::Input(InputEvent::MouseButtonUp {
                        button: MouseButton::Right,
                    }));
                    return LRESULT(1);
                }
                WM_MBUTTONDOWN => {
                    st.emit(CaptureEvent::Input(InputEvent::MouseButtonDown {
                        button: MouseButton::Middle,
                    }));
                    return LRESULT(1);
                }
                WM_MBUTTONUP => {
                    st.emit(CaptureEvent::Input(InputEvent::MouseButtonUp {
                        button: MouseButton::Middle,
                    }));
                    return LRESULT(1);
                }
                WM_XBUTTONDOWN | WM_XBUTTONUP => {
                    let xbtn = ((info.mouseData >> 16) & 0xFFFF) as u16;
                    let button = if xbtn == 1 {
                        MouseButton::X1
                    } else {
                        MouseButton::X2
                    };
                    let ev = if msg == WM_XBUTTONDOWN {
                        InputEvent::MouseButtonDown { button }
                    } else {
                        InputEvent::MouseButtonUp { button }
                    };
                    st.emit(CaptureEvent::Input(ev));
                    return LRESULT(1);
                }
                WM_MOUSEWHEEL => {
                    let delta_y = ((info.mouseData >> 16) as u16 as i16) as i32;
                    st.emit(CaptureEvent::Input(InputEvent::MouseWheel {
                        delta_x: 0,
                        delta_y,
                    }));
                    return LRESULT(1);
                }
                WM_MOUSEHWHEEL => {
                    let delta_x = ((info.mouseData >> 16) as u16 as i16) as i32;
                    st.emit(CaptureEvent::Input(InputEvent::MouseWheel {
                        delta_x,
                        delta_y: 0,
                    }));
                    return LRESULT(1);
                }
                _ => {}
            }
        } else if msg == WM_MOUSEMOVE {
            if let Some(edge) = decode_edge(st.target_edge.load(Ordering::SeqCst)) {
                // 多显示器：以真实显示器矩形判定外边缘，内边界换屏不触发（零堆分配）
                let (monitors, count) = st.monitors_snapshot_array();
                if let Some(ratio) = edge_hit_ratio(&monitors[..count], edge, info.pt.x, info.pt.y)
                {
                    if st.can_fire_edge() {
                        st.emit(CaptureEvent::EdgeHit { edge, ratio });
                    }
                }
            }
        }
    }
    CallNextHookEx(None, code, wparam, lparam)
}

/// 发送钩子健康探针（鼠标 0 移动 + F24 按下/抬起，均带探针标记，
/// 正常时被钩子吞掉；钩子被摘除时 F24 落到前台应用，无实际作用）。
fn send_hook_probes() {
    let inputs = [
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE,
                    time: 0,
                    dwExtraInfo: PROBE_EXTRA_INFO,
                },
            },
        },
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0x87), // VK_F24
                    wScan: 0,
                    dwFlags: Default::default(),
                    time: 0,
                    dwExtraInfo: PROBE_EXTRA_INFO,
                },
            },
        },
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0x87),
                    wScan: 0,
                    dwFlags: KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: PROBE_EXTRA_INFO,
                },
            },
        },
    ];
    unsafe {
        let _ = SendInput(&inputs, std::mem::size_of::<INPUT>() as i32);
    }
}

/// 合并工作线程批次内相邻的鼠标移动与滚轮增量，离散事件保序断开。
fn coalesce_worker_batch(batch: Vec<CaptureEvent>) -> Vec<CaptureEvent> {
    let mut out = Vec::with_capacity(batch.len());
    let mut pending_move: Option<(i32, i32)> = None;
    let mut pending_wheel: Option<(i32, i32)> = None;
    let flush = |out: &mut Vec<CaptureEvent>,
                 pending_move: &mut Option<(i32, i32)>,
                 pending_wheel: &mut Option<(i32, i32)>| {
        if let Some((dx, dy)) = pending_move.take() {
            if dx != 0 || dy != 0 {
                out.push(CaptureEvent::Input(InputEvent::MouseMoveRelative {
                    dx,
                    dy,
                }));
            }
        }
        if let Some((dx, dy)) = pending_wheel.take() {
            if dx != 0 || dy != 0 {
                out.push(CaptureEvent::Input(InputEvent::MouseWheel {
                    delta_x: dx,
                    delta_y: dy,
                }));
            }
        }
    };
    for ev in batch {
        match ev {
            CaptureEvent::Input(InputEvent::MouseMoveRelative { dx, dy }) => {
                let (px, py) = pending_move.unwrap_or((0, 0));
                pending_move = Some((px.saturating_add(dx), py.saturating_add(dy)));
            }
            CaptureEvent::Input(InputEvent::MouseWheel { delta_x, delta_y }) => {
                let (px, py) = pending_wheel.unwrap_or((0, 0));
                pending_wheel = Some((px.saturating_add(delta_x), py.saturating_add(delta_y)));
            }
            other => {
                flush(&mut out, &mut pending_move, &mut pending_wheel);
                out.push(other);
            }
        }
    }
    flush(&mut out, &mut pending_move, &mut pending_wheel);
    out
}

/// 捕获工作线程：消费钩子队列（重复过滤、合并转发引擎），
/// 并周期性做显示器刷新、光标回中、钩子健康探针与自愈重装。
fn capture_worker_loop() {
    let st = state();
    let mut health = HookHealthTracker::new(2);
    // 探针状态机：Idle(下次发送时刻) -> Waiting(已发送时刻) -> Idle(+5s)
    let mut probe_waiting_since: Option<Instant> = None;
    let mut next_probe_at = Instant::now() + Duration::from_secs(5);
    let mut probe_seen_baseline: u64 = st.probe_seen.load(Ordering::SeqCst);
    let mut last_monitor_refresh = Instant::now() - Duration::from_secs(10);
    let mut last_recenter_check = Instant::now() - Duration::from_secs(1);

    while st.running.load(Ordering::SeqCst) {
        if let Some(first) = st.queue.pop_blocking(Duration::from_millis(50)) {
            let mut batch = vec![first];
            batch.extend(st.queue.drain_batch(255));
            let merged = coalesce_worker_batch(batch);
            let tx = st.tx.lock().ok().and_then(|g| g.clone());
            if let Some(tx) = tx {
                for ev in merged {
                    forward_capture_event(ev, &tx);
                }
            }
        }

        if last_monitor_refresh.elapsed() >= Duration::from_secs(2) {
            last_monitor_refresh = Instant::now();
            st.refresh_monitors();
        }

        // 远程模式光标锚点校准/回中（节流每 150ms 检查一次，避免每包 7 次系统调用）
        if st.remote_active.load(Ordering::SeqCst)
            && st.anchor_ready.load(Ordering::SeqCst)
            && last_recenter_check.elapsed() >= Duration::from_millis(150)
        {
            last_recenter_check = Instant::now();
            unsafe {
                let mut pt = POINT::default();
                if GetCursorPos(&mut pt).is_ok() {
                    let left = GetSystemMetrics(SM_XVIRTUALSCREEN);
                    let top = GetSystemMetrics(SM_YVIRTUALSCREEN);
                    let w = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
                    let h = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
                    let cx = GetSystemMetrics(SM_CXSCREEN).max(1) / 2;
                    let cy = GetSystemMetrics(SM_CYSCREEN).max(1) / 2;
                    let ax = st.anchor_x.load(Ordering::SeqCst);
                    let ay = st.anchor_y.load(Ordering::SeqCst);
                    let near_edge = pt.x <= left + 40
                        || pt.x >= left + w - 41
                        || pt.y <= top + 40
                        || pt.y >= top + h - 41;
                    let far_from_center = (pt.x - cx).abs() > 100 || (pt.y - cy).abs() > 100;
                    if near_edge || far_from_center {
                        let _ = SetCursorPos(cx, cy);
                        let mut actual = POINT::default();
                        if GetCursorPos(&mut actual).is_ok() {
                            st.anchor_x.store(actual.x, Ordering::SeqCst);
                            st.anchor_y.store(actual.y, Ordering::SeqCst);
                        } else {
                            st.anchor_x.store(cx, Ordering::SeqCst);
                            st.anchor_y.store(cy, Ordering::SeqCst);
                        }
                    } else if pt.x != ax || pt.y != ay {
                        st.anchor_x.store(pt.x, Ordering::SeqCst);
                        st.anchor_y.store(pt.y, Ordering::SeqCst);
                    }
                }
            }
        }

        // 钩子健康探针：每 5 秒发一次，600ms 后判定
        let now = Instant::now();
        match probe_waiting_since {
            None if now >= next_probe_at => {
                probe_seen_baseline = st.probe_seen.load(Ordering::SeqCst);
                health.record_probe_sent(now);
                send_hook_probes();
                probe_waiting_since = Some(now);
            }
            Some(sent_at) if now.duration_since(sent_at) >= Duration::from_millis(600) => {
                if st.probe_seen.load(Ordering::SeqCst) != probe_seen_baseline {
                    health.record_probe_seen();
                }
                match health.check(now, Duration::from_millis(500)) {
                    HookHealth::NeedsReinstall => {
                        tracing::warn!("低级钩子疑似被系统摘除，自动重装");
                        st.clear_key_tracking();
                        let tid = st.hook_thread_id.load(Ordering::SeqCst);
                        if tid != 0 {
                            unsafe {
                                let _ = PostThreadMessageW(
                                    tid,
                                    WM_REINSTALL_HOOKS,
                                    WPARAM(0),
                                    LPARAM(0),
                                );
                            }
                        }
                    }
                    HookHealth::Missed => {
                        tracing::warn!("钩子探针未回报，继续观察");
                    }
                    HookHealth::Ok => {}
                }
                probe_waiting_since = None;
                next_probe_at = now + Duration::from_secs(5);
            }
            _ => {}
        }
    }
}

fn forward_capture_event(ev: CaptureEvent, tx: &Sender<CaptureEvent>) {
    let st = state();
    // 键盘重复过滤与按下跟踪在工作线程做（不在钩子回调）
    let ev = match ev {
        CaptureEvent::Input(InputEvent::KeyDown { code }) => {
            let forward = st
                .pressed_keys
                .lock()
                .map(|mut map| should_forward_key_down(&mut map, code, Instant::now()))
                .unwrap_or(true);
            if !forward {
                return;
            }
            CaptureEvent::Input(InputEvent::KeyDown { code })
        }
        CaptureEvent::Input(InputEvent::KeyUp { code }) => {
            let was_pressed = st
                .pressed_keys
                .lock()
                .map(|mut map| map.remove(&code).is_some())
                .unwrap_or(true);
            if !was_pressed && !code.is_modifier() {
                return;
            }
            CaptureEvent::Input(InputEvent::KeyUp { code })
        }
        other => other,
    };

    let droppable = matches!(
        ev,
        CaptureEvent::Input(InputEvent::MouseMoveRelative { .. } | InputEvent::MouseWheel { .. })
    );
    if droppable {
        // 移动/滚轮：通道满时丢本次（保最新靠后续事件），不阻塞
        let _ = tx.try_send(ev);
    } else {
        // 离散事件不丢：阻塞等待引擎消费（本线程是 std 线程）
        let _ = tx.blocking_send(ev);
    }
}

/// Windows 低级键鼠 Hook 捕获器
pub struct WinInputCapture {
    thread_id: Option<u32>,
    join_handle: Option<JoinHandle<()>>,
    worker_handle: Option<JoinHandle<()>>,
    cursor_handle: Option<JoinHandle<()>>,
}

impl WinInputCapture {
    pub fn new() -> Self {
        Self {
            thread_id: None,
            join_handle: None,
            worker_handle: None,
            cursor_handle: None,
        }
    }
}

impl Default for WinInputCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl InputCapture for WinInputCapture {
    fn start(&mut self, tx: Sender<CaptureEvent>) -> PlatformResult<()> {
        state().queue.reopen();
        if self.join_handle.is_some() {
            return Ok(());
        }
        // 启动自愈：防止上次异常退出遗留隐身光标
        restore_system_cursors();
        PANIC_HOOK_INSTALLED.get_or_init(|| {
            let prev = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                restore_system_cursors();
                prev(info);
            }));
        });
        {
            let mut guard = state()
                .tx
                .lock()
                .map_err(|_| PlatformError::System("无法锁定输入捕获通道".to_string()))?;
            *guard = Some(tx);
        }
        state().refresh_monitors();
        state().running.store(true, Ordering::SeqCst);

        let (tid_tx, tid_rx) = std::sync::mpsc::sync_channel::<Result<u32, String>>(1);

        let handle = thread::Builder::new()
            .name("lan-bridge-win-hooks".to_string())
            .spawn(move || unsafe {
                let tid = GetCurrentThreadId();
                state().hook_thread_id.store(tid, Ordering::SeqCst);
                let hmod = match GetModuleHandleW(None) {
                    Ok(m) => HINSTANCE(m.0),
                    Err(e) => {
                        let _ = tid_tx.send(Err(format!("GetModuleHandleW 失败: {e}")));
                        return;
                    }
                };

                let install_hooks = |hmod: HINSTANCE| {
                    let kbd = SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook_proc), hmod, 0);
                    let kbd = match kbd {
                        Ok(h) => h,
                        Err(e) => return Err(format!("注册键盘 Hook 失败: {e}")),
                    };
                    match SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook_proc), hmod, 0) {
                        Ok(mouse) => Ok((kbd, mouse)),
                        Err(e) => {
                            let _ = UnhookWindowsHookEx(kbd);
                            Err(format!("注册鼠标 Hook 失败: {e}"))
                        }
                    }
                };

                let (mut kbd_hook, mut mouse_hook) = match install_hooks(hmod) {
                    Ok(pair) => pair,
                    Err(msg) => {
                        let _ = tid_tx.send(Err(msg));
                        return;
                    }
                };

                let _ = tid_tx.send(Ok(tid));

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    if msg.message == WM_REINSTALL_HOOKS {
                        // 钩子自愈：摘除旧钩子并重装（系统静默摘除后恢复）
                        let _ = UnhookWindowsHookEx(mouse_hook);
                        let _ = UnhookWindowsHookEx(kbd_hook);
                        match install_hooks(hmod) {
                            Ok((kbd, mouse)) => {
                                kbd_hook = kbd;
                                mouse_hook = mouse;
                                tracing::info!("低级钩子已重装");
                            }
                            Err(e) => {
                                tracing::error!("低级钩子重装失败: {e}");
                                break;
                            }
                        }
                        continue;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                restore_system_cursors();
                let _ = UnhookWindowsHookEx(mouse_hook);
                let _ = UnhookWindowsHookEx(kbd_hook);
            })
            .map_err(|e| PlatformError::System(format!("启动 Hook 线程失败: {e}")))?;

        match tid_rx.recv() {
            Ok(Ok(tid)) => {
                self.thread_id = Some(tid);
                self.join_handle = Some(handle);
                self.worker_handle = Some(
                    thread::Builder::new()
                        .name("lan-bridge-capture-worker".to_string())
                        .spawn(capture_worker_loop)
                        .map_err(|e| PlatformError::System(format!("启动捕获工作线程失败: {e}")))?,
                );
                self.cursor_handle = Some(
                    thread::Builder::new()
                        .name("lan-bridge-cursor-sync".to_string())
                        .spawn(cursor_sync_loop)
                        .map_err(|e| PlatformError::System(format!("启动光标同步线程失败: {e}")))?,
                );
                Ok(())
            }
            Ok(Err(msg)) => {
                state().running.store(false, Ordering::SeqCst);
                let _ = handle.join();
                Err(PlatformError::System(msg))
            }
            Err(_) => {
                state().running.store(false, Ordering::SeqCst);
                let _ = handle.join();
                Err(PlatformError::System("Hook 线程启动意外中止".to_string()))
            }
        }
    }

    fn set_remote_active(&self, active: bool) {
        let st = state();
        if active {
            st.clear_key_tracking();
            unsafe {
                // 记录离开前光标位置（微缩内侧 12px 防恢复时立刻再次触边穿越）
                let mut pt = POINT::default();
                if GetCursorPos(&mut pt).is_ok() {
                    let left = GetSystemMetrics(SM_XVIRTUALSCREEN);
                    let top = GetSystemMetrics(SM_YVIRTUALSCREEN);
                    let w = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
                    let h = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
                    let sx = pt.x.clamp(left + 12, (left + w - 13).max(left + 12));
                    let sy = pt.y.clamp(top + 12, (top + h - 13).max(top + 12));
                    st.saved_x.store(sx, Ordering::SeqCst);
                    st.saved_y.store(sy, Ordering::SeqCst);
                    st.has_saved_pos.store(true, Ordering::SeqCst);
                }

                // 先开启 remote_active 并锁住过渡帧，防止 SetCursorPos 与切换焦点期间滑离锚点
                let cx = GetSystemMetrics(SM_CXSCREEN).max(1) / 2;
                let cy = GetSystemMetrics(SM_CYSCREEN).max(1) / 2;
                st.anchor_x.store(cx, Ordering::SeqCst);
                st.anchor_y.store(cy, Ordering::SeqCst);
                st.anchor_ready.store(false, Ordering::SeqCst);
                st.remote_active.store(true, Ordering::SeqCst);

                let _ = SetCursorPos(cx, cy);
                let mut actual = POINT::default();
                if GetCursorPos(&mut actual).is_ok() {
                    st.anchor_x.store(actual.x, Ordering::SeqCst);
                    st.anchor_y.store(actual.y, Ordering::SeqCst);
                }

                release_self_foreground_focus();

                // 兜底校准：防止切换焦点期间外部轻微移动光标造成持续零偏
                let mut post = POINT::default();
                if GetCursorPos(&mut post).is_ok() {
                    let cur_ax = st.anchor_x.load(Ordering::SeqCst);
                    let cur_ay = st.anchor_y.load(Ordering::SeqCst);
                    if post.x != cur_ax || post.y != cur_ay {
                        st.anchor_x.store(post.x, Ordering::SeqCst);
                        st.anchor_y.store(post.y, Ordering::SeqCst);
                    }
                }
                st.entered_ms.store(now_ms(), Ordering::SeqCst);
                st.anchor_ready.store(true, Ordering::SeqCst);
            }
            // 异步隐藏系统光标，避免 13 次 CreateCursor/SetSystemCursor 阻塞引擎线程
            st.request_cursor_hidden(true);
        } else {
            st.remote_active.store(false, Ordering::SeqCst);
            st.anchor_ready.store(false, Ordering::SeqCst);
            st.clear_key_tracking();
            st.last_edge_ms.store(now_ms(), Ordering::SeqCst);
            unsafe {
                if st.has_saved_pos.swap(false, Ordering::SeqCst) {
                    let sx = st.saved_x.load(Ordering::SeqCst);
                    let sy = st.saved_y.load(Ordering::SeqCst);
                    let _ = SetCursorPos(sx, sy);
                }
            }
            // 仅在曾隐藏过光标时异步还原，副设备切入时 0 系统调用
            st.request_cursor_hidden(false);
        }
    }

    fn set_target_edge(&self, edge: Option<Edge>) {
        state()
            .target_edge
            .store(encode_edge(edge), Ordering::SeqCst);
    }

    fn set_intercept_paste(&self, intercept: bool) {
        state().intercept_paste.store(intercept, Ordering::SeqCst);
    }

    fn warp_cursor(&self, x: i32, y: i32) -> PlatformResult<()> {
        unsafe {
            SetCursorPos(x, y).map_err(|e| PlatformError::System(format!("SetCursorPos 失败: {e}")))
        }
    }

    fn modifier_lock_state(&self) -> ModifierLockState {
        // VK_CONTROL=0x11, VK_MENU=0x12, VK_SHIFT=0x10, VK_LWIN=0x5B, VK_RWIN=0x5C
        // VK_CAPITAL=0x14, VK_NUMLOCK=0x90, VK_SCROLL=0x91
        unsafe {
            ModifierLockState {
                modifiers: ModifierState {
                    ctrl: GetKeyState(0x11) < 0,
                    alt: GetKeyState(0x12) < 0,
                    shift: GetKeyState(0x10) < 0,
                    meta: GetKeyState(0x5B) < 0 || GetKeyState(0x5C) < 0,
                },
                locks: LockState {
                    caps_lock: (GetKeyState(0x14) & 1) != 0,
                    num_lock: (GetKeyState(0x90) & 1) != 0,
                    scroll_lock: (GetKeyState(0x91) & 1) != 0,
                },
            }
        }
    }

    fn stop(&mut self) {
        state().running.store(false, Ordering::SeqCst);
        state().remote_active.store(false, Ordering::SeqCst);
        state().clear_key_tracking();
        state().cursor_cv.notify_all();
        if let Some(handle) = self.cursor_handle.take() {
            let _ = handle.join();
        }
        restore_system_cursors();
        if let Some(tid) = self.thread_id.take() {
            unsafe {
                let _ = PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0));
            }
        }
        state().queue.close();
        if let Some(handle) = self.worker_handle.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
        if let Ok(mut guard) = state().tx.lock() {
            *guard = None;
        }
    }
}

impl Drop for WinInputCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swallowed_mouse_delta_accumulates_relative_to_fixed_anchor() {
        let (ax, ay) = (960, 540);
        let mut total_dx = 0;
        let mut total_dy = 0;
        // 连续 10 帧被 WH_MOUSE_LL 吞掉的匀速左移（系统光标始终停在锚点）
        for _ in 0..10 {
            let (dx, dy) = compute_swallowed_mouse_delta(ax - 15, ay, ax, ay, 200)
                .expect("匀速左移不得被误判为 0 位移");
            total_dx += dx;
            total_dy += dy;
        }
        assert_eq!(total_dx, -150);
        assert_eq!(total_dy, 0);
    }

    #[test]
    fn swallowed_mouse_delta_filters_zero_and_enter_spike() {
        assert_eq!(compute_swallowed_mouse_delta(960, 540, 960, 540, 200), None);
        // 切入 35ms 内超大过渡帧（边缘到中心跳变）被丢弃
        assert_eq!(compute_swallowed_mouse_delta(960 + 400, 540, 960, 540, 20), None);
        // 切入瞬间正常快速甩动放行
        assert_eq!(
            compute_swallowed_mouse_delta(960 + 180, 540, 960, 540, 20),
            Some((180, 0))
        );
        // 35ms 后更大甩动放行
        assert_eq!(
            compute_swallowed_mouse_delta(960 + 400, 540 - 30, 960, 540, 40),
            Some((400, -30))
        );
    }

    #[test]
    fn coalesce_worker_batch_merges_adjacent_moves_and_keeps_order() {
        let batch = vec![
            CaptureEvent::Input(InputEvent::MouseMoveRelative { dx: 3, dy: -2 }),
            CaptureEvent::Input(InputEvent::MouseMoveRelative { dx: 7, dy: 5 }),
            CaptureEvent::Input(InputEvent::MouseButtonDown {
                button: MouseButton::Left,
            }),
            CaptureEvent::Input(InputEvent::MouseMoveRelative { dx: -4, dy: 1 }),
            CaptureEvent::Input(InputEvent::MouseMoveRelative { dx: -6, dy: 0 }),
            CaptureEvent::Input(InputEvent::MouseWheel {
                delta_x: 0,
                delta_y: 120,
            }),
            CaptureEvent::Input(InputEvent::MouseWheel {
                delta_x: 0,
                delta_y: -120,
            }),
        ];
        let merged = coalesce_worker_batch(batch);
        assert_eq!(merged.len(), 3);
        assert!(matches!(
            merged[0],
            CaptureEvent::Input(InputEvent::MouseMoveRelative { dx: 10, dy: 3 })
        ));
        assert!(matches!(
            merged[1],
            CaptureEvent::Input(InputEvent::MouseButtonDown {
                button: MouseButton::Left
            })
        ));
        assert!(matches!(
            merged[2],
            CaptureEvent::Input(InputEvent::MouseMoveRelative { dx: -10, dy: 1 })
        ));
    }
}
