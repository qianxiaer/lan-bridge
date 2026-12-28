use std::time::{Duration, Instant};

use lan_bridge_platform_api::{
    point_on_edge, EdgePushTracker, InputInjector, ModifierLockState, PlatformError,
    PlatformResult, PressedInputState, Rect,
};
use lan_bridge_protocol::{Edge, InputEvent, KeyCode, MouseButton};
use windows::Win32::Foundation::POINT;
use windows::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTONEAREST,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, MapVirtualKeyW, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE,
    KEYBDINPUT, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, MAPVK_VK_TO_VSC, MAPVK_VK_TO_VSC_EX,
    MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
    MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN,
    MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN,
    MOUSEEVENTF_XUP, MOUSEINPUT, VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetCursorInfo, GetCursorPos, GetSystemMetrics, SetCursorPos, CURSORINFO, CURSOR_SHOWING,
    SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

use crate::keycode_map::keycode_to_vk;
use crate::screen::enumerate_monitors;

/// 标记本程序通过 `SendInput` 注入的键鼠事件，供本地低级 Hook 精确跳过自注入回环
pub const LANB_EXTRA_INFO: usize = 0x4C41_4E42;

/// 将虚拟桌面像素坐标精确映射到 `SendInput` 绝对坐标 `[0, 65535]`（支持多屏与负坐标）
pub fn normalize_virtual_coord(val: i32, origin: i32, span: i32) -> i32 {
    let denom = (span - 1).max(1) as f64;
    let norm = ((val - origin) as f64 * 65535.0 / denom).round();
    norm.clamp(0.0, 65535.0) as i32
}

/// 将像素坐标钳制到半开矩形 `[left, right) × [top, bottom)` 内
pub fn clamp_point_to_rect(
    x: i32,
    y: i32,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
) -> (i32, i32) {
    let max_x = (right - 1).max(left);
    let max_y = (bottom - 1).max(top);
    (x.clamp(left, max_x), y.clamp(top, max_y))
}

/// 在缓存的显示器列表内将坐标钳制到距 `(x, y)` 最近的显示器（屏内快路径零距离直接返回）
pub fn clamp_point_to_monitors(x: i32, y: i32, monitors: &[Rect]) -> Option<(i32, i32)> {
    let mut best: Option<(i64, (i32, i32))> = None;
    for m in monitors {
        if m.right <= m.left || m.bottom <= m.top {
            continue;
        }
        let clamped = clamp_point_to_rect(x, y, m.left, m.top, m.right, m.bottom);
        let dx = x as i64 - clamped.0 as i64;
        let dy = y as i64 - clamped.1 as i64;
        let dist_sq = dx * dx + dy * dy;
        if dist_sq == 0 {
            return Some(clamped);
        }
        if best.map(|(d, _)| dist_sq < d).unwrap_or(true) {
            best = Some((dist_sq, clamped));
        }
    }
    best.map(|(_, pt)| pt)
}

/// Windows 输入注入器（基于 `SendInput`，光标使用 1:1 绝对虚拟桌面坐标避免二次加速）
pub struct WinInputInjector {
    /// 跟踪仍按下的键与鼠标键（断线/切换/异常时全释放，防卡死）
    pressed: PressedInputState,
    cur_x: i32,
    cur_y: i32,
    last_raw_x: i32,
    last_raw_y: i32,
    /// 最近一次移动增量（check_return_edge 累积慢推用，消费后清零）
    last_dx: i32,
    last_dy: i32,
    has_pos: bool,
    entered_at: Option<Instant>,
    last_move_at: Option<Instant>,
    /// 边缘慢推累积器：慢推也能回切，不再要求单次越过阈值
    edge_push: EdgePushTracker,
    /// 缓存虚拟桌面尺寸与显示器矩形，避免高频鼠标移动每帧触发多次 Win32 系统调用
    cached_bounds: (i32, i32, i32, i32),
    cached_monitors: Vec<Rect>,
    metrics_refreshed_at: Option<Instant>,
}

impl WinInputInjector {
    pub fn new() -> Self {
        Self {
            pressed: PressedInputState::new(),
            cur_x: 0,
            cur_y: 0,
            last_raw_x: 0,
            last_raw_y: 0,
            last_dx: 0,
            last_dy: 0,
            has_pos: false,
            entered_at: None,
            last_move_at: None,
            edge_push: EdgePushTracker::new(16),
            cached_bounds: (0, 0, 1, 1),
            cached_monitors: Vec::new(),
            metrics_refreshed_at: None,
        }
    }

    fn refresh_topology(&mut self, force: bool) {
        let expired = self
            .metrics_refreshed_at
            .map(|t| t.elapsed() >= Duration::from_secs(2))
            .unwrap_or(true);
        if force || expired {
            self.cached_bounds = Self::virtual_desktop_metrics();
            self.cached_monitors = enumerate_monitors();
            self.metrics_refreshed_at = Some(Instant::now());
        }
    }

    fn mouse_button_input(button: MouseButton, down: bool) -> INPUT {
        let (dw_flags, mouse_data) = match (button, down) {
            (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
            (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
            (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
            (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
            (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
            (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
            (MouseButton::X1, true) => (MOUSEEVENTF_XDOWN, 1),
            (MouseButton::X1, false) => (MOUSEEVENTF_XUP, 1),
            (MouseButton::X2, true) => (MOUSEEVENTF_XDOWN, 2),
            (MouseButton::X2, false) => (MOUSEEVENTF_XUP, 2),
        };
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: mouse_data,
                    dwFlags: dw_flags,
                    time: 0,
                    dwExtraInfo: LANB_EXTRA_INFO,
                },
            },
        }
    }

    fn lock_is_on(vk: i32) -> bool {
        unsafe { (GetKeyState(vk) & 1) != 0 }
    }

    fn clamp_to_nearest_monitor(x: i32, y: i32) -> (i32, i32) {
        unsafe {
            let hmon = MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST);
            if hmon.0.is_null() {
                return (x, y);
            }
            let mut mi = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            if GetMonitorInfoW(hmon, &mut mi).as_bool() {
                let rc = mi.rcMonitor;
                clamp_point_to_rect(x, y, rc.left, rc.top, rc.right, rc.bottom)
            } else {
                (x, y)
            }
        }
    }

    /// 发送一次极小相对移动以唤醒 Windows「键入时隐藏指针」(`SPI_GETMOUSEVANISH`)
    fn wake_hidden_cursor() {
        let _ = Self::send_single(INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 1,
                    dy: 0,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE,
                    time: 0,
                    dwExtraInfo: LANB_EXTRA_INFO,
                },
            },
        });
    }

    fn virtual_desktop_metrics() -> (i32, i32, i32, i32) {
        unsafe {
            let left = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let top = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let w = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
            let h = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
            (left, top, w, h)
        }
    }

    fn send_absolute_move(
        x: i32,
        y: i32,
        left: i32,
        top: i32,
        w: i32,
        h: i32,
    ) -> PlatformResult<()> {
        let abs_x = normalize_virtual_coord(x, left, w);
        let abs_y = normalize_virtual_coord(y, top, h);
        Self::send_single(INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: abs_x,
                    dy: abs_y,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    time: 0,
                    dwExtraInfo: LANB_EXTRA_INFO,
                },
            },
        })
    }

    fn send_single(input: INPUT) -> PlatformResult<()> {
        let sent = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
        if sent == 0 {
            return Err(PlatformError::System(
                "SendInput 返回 0（可能被 UIPI 或安全策略拦截）".to_string(),
            ));
        }
        Ok(())
    }

    fn make_key_input(code: KeyCode, up: bool) -> INPUT {
        let (vk, mut extended) = keycode_to_vk(code);
        let mapped = unsafe {
            let ex = MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC_EX);
            if ex != 0 {
                ex
            } else {
                MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC)
            }
        };
        let high = (mapped >> 8) & 0xFF;
        if high == 0xE0 || high == 0xE1 {
            extended = true;
        }
        let scan = (mapped & 0xFF) as u16;
        let mut flags = windows::Win32::UI::Input::KeyboardAndMouse::KEYBD_EVENT_FLAGS(0);
        if extended {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        if up {
            flags |= KEYEVENTF_KEYUP;
        }
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(vk),
                    wScan: scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: LANB_EXTRA_INFO,
                },
            },
        }
    }
}

impl Default for WinInputInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl InputInjector for WinInputInjector {
    fn inject(&mut self, event: &InputEvent) -> PlatformResult<()> {
        match *event {
            InputEvent::MouseMoveRelative { dx, dy } => {
                // 仅在首次或停顿 >=120ms 后同步真实光标，避免与异步 SendInput 竞态导致快移回弹
                let should_resync = !self.has_pos
                    || self
                        .last_move_at
                        .map(|t| t.elapsed() >= Duration::from_millis(120))
                        .unwrap_or(false);
                if should_resync {
                    let mut pt = POINT::default();
                    if unsafe { GetCursorPos(&mut pt) }.is_ok() {
                        self.cur_x = pt.x;
                        self.cur_y = pt.y;
                    }
                    if !self.has_pos {
                        self.last_raw_x = self.cur_x;
                        self.last_raw_y = self.cur_y;
                        self.has_pos = true;
                    }
                }
                self.refresh_topology(false);
                let (left, top, w, h) = self.cached_bounds;
                let right = left + w - 1;
                let bottom = top + h - 1;

                let raw_x = self.cur_x.saturating_add(dx);
                let raw_y = self.cur_y.saturating_add(dy);
                self.last_raw_x = raw_x;
                self.last_raw_y = raw_y;

                self.last_dx = dx;
                self.last_dy = dy;
                let clamped_x = raw_x.clamp(left, right);
                let clamped_y = raw_y.clamp(top, bottom);
                let (target_x, target_y) =
                    clamp_point_to_monitors(clamped_x, clamped_y, &self.cached_monitors)
                        .unwrap_or_else(|| Self::clamp_to_nearest_monitor(clamped_x, clamped_y));
                self.cur_x = target_x;
                self.cur_y = target_y;
                self.last_move_at = Some(Instant::now());

                Self::send_absolute_move(target_x, target_y, left, top, w, h)
            }
            InputEvent::MouseButtonDown { button } => {
                // 先跟踪再注入：注入失败也保留跟踪，全释放时兜底抬起
                self.pressed.apply(event);
                Self::send_single(Self::mouse_button_input(button, true))
            }
            InputEvent::MouseButtonUp { button } => {
                let result = Self::send_single(Self::mouse_button_input(button, false));
                if result.is_ok() {
                    self.pressed.apply(event);
                }
                // 失败时保留跟踪，release_all_inputs 会重试抬起
                result
            }
            InputEvent::MouseWheel { delta_x, delta_y } => {
                if delta_y != 0 {
                    Self::send_single(INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: delta_y as u32,
                                dwFlags: MOUSEEVENTF_WHEEL,
                                time: 0,
                                dwExtraInfo: LANB_EXTRA_INFO,
                            },
                        },
                    })?;
                }
                if delta_x != 0 {
                    Self::send_single(INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: delta_x as u32,
                                dwFlags: MOUSEEVENTF_HWHEEL,
                                time: 0,
                                dwExtraInfo: LANB_EXTRA_INFO,
                            },
                        },
                    })?;
                }
                Ok(())
            }
            InputEvent::KeyDown { code } => {
                self.pressed.apply(event);
                Self::send_single(Self::make_key_input(code, false))
            }
            InputEvent::KeyUp { code } => {
                let was_down = self.pressed.pressed_keys().contains(&code);
                if was_down || code.is_modifier() {
                    let result = Self::send_single(Self::make_key_input(code, true));
                    if result.is_ok() {
                        self.pressed.apply(event);
                    }
                    result
                } else {
                    Ok(())
                }
            }
        }
    }

    fn move_cursor_to_edge(&mut self, entry_edge: Edge, ratio: f32) -> PlatformResult<()> {
        self.refresh_topology(true);
        let (left, top, w, h) = self.cached_bounds;
        // 多显示器：按真实显示器矩形算落点，L 形死区吸附到最近显示器
        let (x, y) = if self.cached_monitors.is_empty() {
            let clamped = ratio.clamp(0.02, 0.98);
            let right = left + w - 1;
            let bottom = top + h - 1;
            match entry_edge {
                Edge::Left => ((left + 16).min(right), top + (h as f32 * clamped) as i32),
                Edge::Right => ((right - 16).max(left), top + (h as f32 * clamped) as i32),
                Edge::Top => (left + (w as f32 * clamped) as i32, (top + 16).min(bottom)),
                Edge::Bottom => (left + (w as f32 * clamped) as i32, (bottom - 16).max(top)),
            }
        } else {
            point_on_edge(&self.cached_monitors, entry_edge, ratio, 16)
                .unwrap_or((left + w / 2, top + h / 2))
        };
        let (x, y) = clamp_point_to_monitors(x, y, &self.cached_monitors)
            .unwrap_or_else(|| Self::clamp_to_nearest_monitor(x, y));

        let now = Instant::now();
        self.cur_x = x;
        self.cur_y = y;
        self.last_raw_x = x;
        self.last_raw_y = y;
        self.last_dx = 0;
        self.last_dy = 0;
        self.has_pos = true;
        self.entered_at = Some(now);
        self.last_move_at = Some(now);
        self.edge_push.reset();

        Self::wake_hidden_cursor();
        let res = Self::send_absolute_move(x, y, left, top, w, h);
        if res.is_err() {
            unsafe {
                SetCursorPos(x, y)
                    .map_err(|e| PlatformError::System(format!("SetCursorPos 失败: {e}")))?;
            }
        }
        Ok(())
    }

    fn check_return_edge(&mut self, return_edge: Edge) -> Option<f32> {
        // 切入后 250ms 内忽略返回边缘，防止刚进入就被抖动踢回
        if let Some(ts) = self.entered_at {
            if ts.elapsed() < Duration::from_millis(250) {
                self.last_dx = 0;
                self.last_dy = 0;
                return None;
            }
        }
        if !self.has_pos {
            return None;
        }
        self.refresh_topology(false);
        let (left, top, w, h) = self.cached_bounds;
        let right = left + w - 1;
        let bottom = top + h - 1;

        // 是否贴在返回边缘、以及本次移动朝外的分量。
        // 慢推时光标被钳在边缘、单次增量很小，靠累积器攒够阈值回切；
        // 快推单次增量大，同样累积达阈值立即回切。
        let (at_edge, outward) = match return_edge {
            Edge::Left => (self.cur_x <= left + 2, -self.last_dx),
            Edge::Right => (self.cur_x >= right - 2, self.last_dx),
            Edge::Top => (self.cur_y <= top + 2, -self.last_dy),
            Edge::Bottom => (self.cur_y >= bottom - 2, self.last_dy),
        };
        self.last_dx = 0;
        self.last_dy = 0;
        // 原始位置已明显越过边缘（快推）也直接回切
        let raw_beyond = match return_edge {
            Edge::Left => self.last_raw_x < left - 8,
            Edge::Right => self.last_raw_x > right + 8,
            Edge::Top => self.last_raw_y < top - 8,
            Edge::Bottom => self.last_raw_y > bottom + 8,
        };
        if !raw_beyond && !self.edge_push.accumulate(outward, at_edge, Instant::now()) {
            return None;
        }
        self.edge_push.reset();
        let ratio = match return_edge {
            Edge::Left | Edge::Right => ((self.cur_y - top) as f32 / (h as f32)).clamp(0.0, 1.0),
            Edge::Top | Edge::Bottom => ((self.cur_x - left) as f32 / (w as f32)).clamp(0.0, 1.0),
        };
        Some(ratio)
    }

    fn release_all_inputs(&mut self) {
        // 释放全部仍按下的鼠标键与键（跟踪状态），再无条件抬起全部
        // 修饰键兜底（跟踪可能因注入失败而不完整），杜绝卡键/卡鼠标键。
        for event in self.pressed.take_release_events() {
            match event {
                InputEvent::MouseButtonUp { button } => {
                    let _ = Self::send_single(Self::mouse_button_input(button, false));
                }
                InputEvent::KeyUp { code } => {
                    let _ = Self::send_single(Self::make_key_input(code, true));
                }
                _ => {}
            }
        }
        for code in [
            KeyCode::ControlLeft,
            KeyCode::ControlRight,
            KeyCode::ShiftLeft,
            KeyCode::ShiftRight,
            KeyCode::AltLeft,
            KeyCode::AltRight,
            KeyCode::MetaLeft,
            KeyCode::MetaRight,
        ] {
            let _ = Self::send_single(Self::make_key_input(code, true));
        }
        self.edge_push.reset();
        self.last_dx = 0;
        self.last_dy = 0;
    }

    fn sync_modifier_lock_state(&mut self, state: ModifierLockState) {
        // 修饰键：与主控端状态对齐（按下/抬起），并同步跟踪
        let modifiers = [
            (KeyCode::ControlLeft, state.modifiers.ctrl),
            (KeyCode::AltLeft, state.modifiers.alt),
            (KeyCode::ShiftLeft, state.modifiers.shift),
            (KeyCode::MetaLeft, state.modifiers.meta),
        ];
        for (code, want_down) in modifiers {
            if want_down {
                self.pressed.apply(&InputEvent::KeyDown { code });
                let _ = Self::send_single(Self::make_key_input(code, false));
            } else {
                self.pressed.apply(&InputEvent::KeyUp { code });
                let _ = Self::send_single(Self::make_key_input(code, true));
            }
        }
        // 锁定键：与本机当前状态不一致时发一次按下+抬起翻转
        // VK_CAPITAL=0x14, VK_NUMLOCK=0x90, VK_SCROLL=0x91
        let locks = [
            (KeyCode::CapsLock, 0x14, state.locks.caps_lock),
            (KeyCode::NumLock, 0x90, state.locks.num_lock),
            (KeyCode::ScrollLock, 0x91, state.locks.scroll_lock),
        ];
        for (code, vk, want_on) in locks {
            if Self::lock_is_on(vk) != want_on {
                let _ = Self::send_single(Self::make_key_input(code, false));
                let _ = Self::send_single(Self::make_key_input(code, true));
            }
        }
    }

    fn trigger_paste(&mut self) -> PlatformResult<()> {
        self.release_all_inputs();
        let seq = [
            Self::make_key_input(KeyCode::ControlLeft, false),
            Self::make_key_input(KeyCode::KeyV, false),
            Self::make_key_input(KeyCode::KeyV, true),
            Self::make_key_input(KeyCode::ControlLeft, true),
        ];
        let sent = unsafe { SendInput(&seq, std::mem::size_of::<INPUT>() as i32) };
        if sent == 0 {
            return Err(PlatformError::System("触发粘贴 Ctrl+V 失败".to_string()));
        }
        Ok(())
    }

    fn is_cursor_visible(&self) -> bool {
        unsafe {
            let mut ci = CURSORINFO {
                cbSize: std::mem::size_of::<CURSORINFO>() as u32,
                ..Default::default()
            };
            if GetCursorInfo(&mut ci).is_ok() {
                (ci.flags.0 & CURSOR_SHOWING.0) != 0
            } else {
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_virtual_coord_single_and_multi_monitor() {
        assert_eq!(normalize_virtual_coord(0, 0, 1920), 0);
        assert_eq!(normalize_virtual_coord(1919, 0, 1920), 65535);
        assert_eq!(normalize_virtual_coord(-1920, -1920, 3840), 0);
        assert_eq!(normalize_virtual_coord(1919, -1920, 3840), 65535);
        let mid = normalize_virtual_coord(0, -1920, 3840);
        assert!((32760..=32785).contains(&mid), "mid={mid}");
    }

    #[test]
    fn scan_code_populated_for_common_keys() {
        let keys = [
            KeyCode::KeyA,
            KeyCode::Enter,
            KeyCode::Space,
            KeyCode::Backspace,
            KeyCode::ShiftLeft,
            KeyCode::ControlLeft,
            KeyCode::ArrowLeft,
        ];
        for key in keys {
            let input = WinInputInjector::make_key_input(key, false);
            let ki = unsafe { input.Anonymous.ki };
            assert_ne!(ki.wScan, 0, "expected non-zero scan code for {key:?}");
            assert_eq!(ki.dwExtraInfo, LANB_EXTRA_INFO);
        }
    }

    #[test]
    fn clamp_point_to_rect_keeps_coords_inside_monitor_bounds() {
        // 标准主屏 [0, 1920) × [0, 1080)
        assert_eq!(clamp_point_to_rect(500, 400, 0, 0, 1920, 1080), (500, 400));
        assert_eq!(clamp_point_to_rect(-10, 1200, 0, 0, 1920, 1080), (0, 1079));
        assert_eq!(clamp_point_to_rect(2500, -5, 0, 0, 1920, 1080), (1919, 0));

        // 负坐标副屏与 L 形空洞外落点
        assert_eq!(
            clamp_point_to_rect(-2000, 900, -1920, 0, 0, 720),
            (-1920, 719)
        );
        assert_eq!(clamp_point_to_rect(50, 800, -1920, 0, 0, 720), (-1, 719));
    }

    #[test]
    fn clamp_point_to_monitors_handles_inside_and_l_shape_dead_zone() {
        let monitors = vec![
            Rect {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1080,
            },
            Rect {
                left: 1920,
                top: 0,
                right: 3840,
                bottom: 540,
            },
        ];
        // 屏内快路径原样返回
        assert_eq!(
            clamp_point_to_monitors(2500, 300, &monitors),
            Some((2500, 300))
        );
        // L 形右下死区吸附至最近显示器（右副屏底边）
        assert_eq!(
            clamp_point_to_monitors(2500, 600, &monitors),
            Some((2500, 539))
        );
        // 靠近主屏右缘的死区吸附至主屏
        assert_eq!(
            clamp_point_to_monitors(1930, 900, &monitors),
            Some((1919, 900))
        );
        assert_eq!(clamp_point_to_monitors(0, 0, &[]), None);
    }
}
