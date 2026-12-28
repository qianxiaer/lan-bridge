//! 平台无关的输入/剪贴板状态机纯逻辑：按键与鼠标键跟踪、热键防抖、
//! 边缘慢推回切、多显示器几何、钩子健康检测、剪贴板回声抑制。
//! 放在 platform-api 是为了能在无 Windows 环境下单测；
//! platform-win 只做系统调用胶水。

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use lan_bridge_protocol::{Edge, InputEvent, KeyCode, LockState, ModifierState, MouseButton};
use sha2::{Digest, Sha256};

use crate::{ClipboardContent, Rect};

/// 修饰键 + 锁定键的完整状态（切入被控端时同步）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModifierLockState {
    pub modifiers: ModifierState,
    pub locks: LockState,
}

/// 跟踪仍处于按下状态的键与鼠标键。注入器（被控端）与引擎（主控端
/// 已发送状态）共用：断线/切换/异常时据此全释放，杜绝卡键/卡鼠标键。
#[derive(Debug, Default, Clone)]
pub struct PressedInputState {
    keys: HashSet<KeyCode>,
    buttons: HashSet<MouseButton>,
}

impl PressedInputState {
    pub fn new() -> Self {
        Self::default()
    }

    /// 记录一个事件对按下状态的影响。
    pub fn apply(&mut self, event: &InputEvent) {
        match *event {
            InputEvent::KeyDown { code } => {
                self.keys.insert(code);
            }
            InputEvent::KeyUp { code } => {
                self.keys.remove(&code);
            }
            InputEvent::MouseButtonDown { button } => {
                self.buttons.insert(button);
            }
            InputEvent::MouseButtonUp { button } => {
                self.buttons.remove(&button);
            }
            InputEvent::MouseMoveRelative { .. } | InputEvent::MouseWheel { .. } => {}
        }
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.buttons.is_empty()
    }

    pub fn pressed_keys(&self) -> &HashSet<KeyCode> {
        &self.keys
    }

    pub fn pressed_buttons(&self) -> &HashSet<MouseButton> {
        &self.buttons
    }

    /// 生成释放全部按下键/鼠标键的事件序列并清空跟踪。
    /// 鼠标键先释放（拖拽中卡住最危险），再释放普通键与修饰键。
    pub fn take_release_events(&mut self) -> Vec<InputEvent> {
        let mut out = Vec::with_capacity(self.buttons.len() + self.keys.len());
        for button in self.buttons.drain() {
            out.push(InputEvent::MouseButtonUp { button });
        }
        for code in self.keys.drain() {
            out.push(InputEvent::KeyUp { code });
        }
        out
    }

    pub fn clear(&mut self) {
        self.keys.clear();
        self.buttons.clear();
    }
}

/// 热键防抖：长按时系统以重复 KeyDown 刷事件，只在「新按下」边沿
/// 触发一次，且两次触发至少间隔 min_interval（防 Ctrl+Alt+S 长按
/// 反复切换）。键抬起后复位，下一次按下可立即触发（仍受最小间隔约束）。
#[derive(Debug, Clone)]
pub struct HotkeyDebouncer {
    key_down: bool,
    last_fired: Option<Instant>,
    min_interval: Duration,
}

impl HotkeyDebouncer {
    pub fn new(min_interval: Duration) -> Self {
        Self {
            key_down: false,
            last_fired: None,
            min_interval,
        }
    }

    /// 喂入热键主键的按下/抬起；返回 true 表示本次应触发。
    /// 调用方已确认修饰键组合成立时才对按下调用；抬起无条件调用复位。
    pub fn on_key(&mut self, is_down: bool, now: Instant) -> bool {
        if !is_down {
            self.key_down = false;
            return false;
        }
        if self.key_down {
            // 长按重复 KeyDown：不重复触发
            return false;
        }
        self.key_down = true;
        if let Some(last) = self.last_fired {
            if now.duration_since(last) < self.min_interval {
                return false;
            }
        }
        self.last_fired = Some(now);
        true
    }

    pub fn reset(&mut self) {
        self.key_down = false;
    }
}

/// 异常短间隔重复 KeyDown 过滤阈值（低于 Windows 最短长按重复延迟 250ms）。
pub const KEY_REPEAT_MIN_HOLD: Duration = Duration::from_millis(220);

/// 判断是否应转发本次 KeyDown（过滤同一键尚未抬起且间隔过短的异常重发）。
pub fn should_forward_key_down(
    pressed: &mut HashMap<KeyCode, Instant>,
    kc: KeyCode,
    now: Instant,
) -> bool {
    if let Some(&first_down) = pressed.get(&kc) {
        now.duration_since(first_down) >= KEY_REPEAT_MIN_HOLD
    } else {
        pressed.insert(kc, now);
        true
    }
}

/// 被控端边缘回切的「慢推」累积器。
///
/// 旧逻辑只看单次移动是否越过边缘 2px：慢推时每次 1px、光标被钳在
/// 边缘，永远越不过阈值，回切不了。本累积器把贴边期间向外推的
/// 位移累加，达到阈值即回切；向内移动或长时间停顿则衰减清零，
/// 避免贴边静止后轻碰就误切。
#[derive(Debug, Clone)]
pub struct EdgePushTracker {
    accumulated: i32,
    last_push_at: Option<Instant>,
    threshold: i32,
    decay_after: Duration,
}

impl EdgePushTracker {
    pub fn new(threshold_px: i32) -> Self {
        Self {
            accumulated: 0,
            last_push_at: None,
            threshold: threshold_px.max(1),
            decay_after: Duration::from_millis(900),
        }
    }

    /// 喂入一次移动：`outward_px` 为朝返回边缘方向的位移分量
    /// （正=向外推，负=向内），`at_edge` 为光标当前是否贴在返回边缘。
    /// 返回 true 表示累积已达阈值、应回切（并自动清零）。
    pub fn accumulate(&mut self, outward_px: i32, at_edge: bool, now: Instant) -> bool {
        if !at_edge {
            self.reset();
            return false;
        }
        if let Some(last) = self.last_push_at {
            if now.duration_since(last) > self.decay_after {
                self.accumulated = 0;
            }
        }
        if outward_px > 0 {
            self.accumulated = self.accumulated.saturating_add(outward_px);
            self.last_push_at = Some(now);
        } else if outward_px < 0 {
            // 向内移动：累积清零，用户明确离开边缘
            self.reset();
            return false;
        }
        if self.accumulated >= self.threshold {
            self.reset();
            return true;
        }
        false
    }

    pub fn reset(&mut self) {
        self.accumulated = 0;
        self.last_push_at = None;
    }

    pub fn accumulated(&self) -> i32 {
        self.accumulated
    }
}

/// 多显示器虚拟桌面外框（所有显示器矩形的包围盒）。
pub fn virtual_bounds_of(monitors: &[Rect]) -> Option<Rect> {
    let first = monitors.first()?;
    let mut bounds = *first;
    for m in &monitors[1..] {
        bounds.left = bounds.left.min(m.left);
        bounds.top = bounds.top.min(m.top);
        bounds.right = bounds.right.max(m.right);
        bounds.bottom = bounds.bottom.max(m.bottom);
    }
    Some(bounds)
}

/// 光标是否命中某条「外边缘」：位于某台显示器的该侧边缘、且该方向
/// 相邻位置没有另一台显示器（L 形布局的内凹边缘也算外边缘）。
/// 返回沿虚拟桌面该边的归一化比例 [0,1]（与对端进入位置映射一致）。
pub fn edge_hit_ratio(monitors: &[Rect], edge: Edge, x: i32, y: i32) -> Option<f32> {
    let bounds = virtual_bounds_of(monitors)?;
    // WH_MOUSE_LL 的 MSLLHOOKSTRUCT.pt 为系统钳制前的目标坐标：推向屏幕边缘时
    // 坐标可能越界（如 x < m.left 或 x >= m.right）。先找距 (x, y) 最近的合法显示器
    // 并将坐标钳制至该屏内（点在屏内时 dist_sq == 0 直接命中），既支持 2px 边带也支持越界推边。
    let mut best: Option<(i64, Rect, i32, i32)> = None;
    for &m in monitors {
        if m.right <= m.left || m.bottom <= m.top {
            continue;
        }
        let cx = x.clamp(m.left, m.right - 1);
        let cy = y.clamp(m.top, m.bottom - 1);
        let dx = x as i64 - cx as i64;
        let dy = y as i64 - cy as i64;
        let dist_sq = dx * dx + dy * dy;
        if dist_sq == 0 {
            best = Some((0, m, cx, cy));
            break;
        }
        if best.map(|(d, _, _, _)| dist_sq < d).unwrap_or(true) {
            best = Some((dist_sq, m, cx, cy));
        }
    }
    let (_, m, cx, cy) = best?;
    let (probe_x, probe_y, at_edge) = match edge {
        Edge::Left => (m.left - 1, cy, x <= m.left + 1),
        Edge::Right => (m.right, cy, x >= m.right - 2),
        Edge::Top => (cx, m.top - 1, y <= m.top + 1),
        Edge::Bottom => (cx, m.bottom, y >= m.bottom - 2),
    };
    if !at_edge {
        return None;
    }
    // 探针点固定在当前显示器 m 外侧 1px，避免 x == m.left + 1 等 2px 边带自撞本屏；
    // 若探针落在另一台显示器内，说明这是显示器之间的内边界，穿越它只是换屏、不应切到对端。
    let probe_inside = monitors
        .iter()
        .any(|o| probe_x >= o.left && probe_x < o.right && probe_y >= o.top && probe_y < o.bottom);
    if probe_inside {
        return None;
    }
    let ratio = match edge {
        Edge::Left | Edge::Right => (cy - bounds.top) as f32 / bounds.height().max(1) as f32,
        Edge::Top | Edge::Bottom => (cx - bounds.left) as f32 / bounds.width().max(1) as f32,
    };
    Some(ratio.clamp(0.0, 1.0))
}

/// 计算从某条边按比例进入虚拟桌面时的落点：先按虚拟外框算理想点，
/// 若落在 L 形布局的死区（无显示器覆盖），吸附到最近的显示器边缘段，
/// 保证落点始终在真实显示器内。inset 为距边缘的内缩像素。
pub fn point_on_edge(monitors: &[Rect], edge: Edge, ratio: f32, inset: i32) -> Option<(i32, i32)> {
    let bounds = virtual_bounds_of(monitors)?;
    let clamped = ratio.clamp(0.02, 0.98);
    let ideal = match edge {
        Edge::Left => (
            bounds.left + inset,
            bounds.top + (bounds.height() as f32 * clamped) as i32,
        ),
        Edge::Right => (
            bounds.right - 1 - inset,
            bounds.top + (bounds.height() as f32 * clamped) as i32,
        ),
        Edge::Top => (
            bounds.left + (bounds.width() as f32 * clamped) as i32,
            bounds.top + inset,
        ),
        Edge::Bottom => (
            bounds.left + (bounds.width() as f32 * clamped) as i32,
            bounds.bottom - 1 - inset,
        ),
    };
    // 理想点在某台显示器内则直接用
    if monitors
        .iter()
        .any(|m| ideal.0 >= m.left && ideal.0 < m.right && ideal.1 >= m.top && ideal.1 < m.bottom)
    {
        return Some(ideal);
    }
    // 死区：找边缘段离理想点最近的显示器，钳制进该显示器
    let mut best: Option<(i64, (i32, i32))> = None;
    for m in monitors {
        let cx = ideal.0.clamp(m.left, (m.right - 1).max(m.left));
        let cy = ideal.1.clamp(m.top, (m.bottom - 1).max(m.top));
        let dist = (cx as i64 - ideal.0 as i64).pow(2) + (cy as i64 - ideal.1 as i64).pow(2);
        if best.map(|(d, _)| dist < d).unwrap_or(true) {
            best = Some((dist, (cx, cy)));
        }
    }
    best.map(|(_, p)| p)
}

/// 低级钩子健康检测：系统会静默摘除回调超时的 LL 钩子，无任何通知。
/// 周期性注入带专用标记的探针事件，钩子回调见到探针即回报；
/// 连续多次探针无回报判定钩子已被摘除，需要重装。
#[derive(Debug, Clone)]
pub struct HookHealthTracker {
    probe_sent_at: Option<Instant>,
    probe_seen_since_send: bool,
    consecutive_misses: u32,
    max_misses: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookHealth {
    Ok,
    /// 本次探针未回报（可能只是系统繁忙），继续观察
    Missed,
    /// 连续多次未回报：钩子已被系统摘除，应重装
    NeedsReinstall,
}

impl HookHealthTracker {
    pub fn new(max_misses: u32) -> Self {
        Self {
            probe_sent_at: None,
            probe_seen_since_send: false,
            consecutive_misses: 0,
            max_misses: max_misses.max(1),
        }
    }

    pub fn record_probe_sent(&mut self, now: Instant) {
        self.probe_sent_at = Some(now);
        self.probe_seen_since_send = false;
    }

    pub fn record_probe_seen(&mut self) {
        self.probe_seen_since_send = true;
        self.consecutive_misses = 0;
    }

    /// 探针发出 timeout 后调用判定。
    pub fn check(&mut self, now: Instant, timeout: Duration) -> HookHealth {
        let Some(sent_at) = self.probe_sent_at else {
            return HookHealth::Ok;
        };
        if now.duration_since(sent_at) < timeout {
            return HookHealth::Ok;
        }
        self.probe_sent_at = None;
        if self.probe_seen_since_send {
            self.consecutive_misses = 0;
            return HookHealth::Ok;
        }
        self.consecutive_misses += 1;
        if self.consecutive_misses >= self.max_misses {
            self.consecutive_misses = 0;
            HookHealth::NeedsReinstall
        } else {
            HookHealth::Missed
        }
    }
}

/// 剪贴板内容哈希（防回声/防环路的统一口径）。
pub fn clipboard_content_hash(content: &ClipboardContent) -> [u8; 32] {
    let mut hasher = Sha256::new();
    match content {
        ClipboardContent::Text(s) => {
            hasher.update(b"text:");
            hasher.update(s.as_bytes());
        }
        ClipboardContent::ImagePng(bytes) => {
            hasher.update(b"img:");
            hasher.update(bytes);
        }
        ClipboardContent::Files(paths) => {
            hasher.update(b"files:");
            for p in paths {
                hasher.update(p.to_string_lossy().as_bytes());
                hasher.update(b"\n");
            }
        }
    }
    hasher.finalize().into()
}

/// 本机写入剪贴板后的回声抑制：记住最近写入的若干内容哈希，
/// 监听到相同哈希的更新视为自己写入的回声而忽略。
/// 相比旧的「单哈希 + 2 秒窗」：多条目 + 60 秒窗，大图片解码/写入
/// 慢、系统延迟派发 WM_CLIPBOARDUPDATE 时也不会漏过回声形成环路；
/// 用户在窗口内重新复制完全相同内容会被抑制——但对端已有该内容，
/// 不影响最终一致性。
#[derive(Debug, Clone)]
pub struct ClipboardEchoGuard {
    written: VecDeque<([u8; 32], Instant)>,
    window: Duration,
    capacity: usize,
}

impl ClipboardEchoGuard {
    pub fn new() -> Self {
        Self {
            written: VecDeque::new(),
            window: Duration::from_secs(60),
            capacity: 8,
        }
    }

    pub fn record_written(&mut self, hash: [u8; 32], now: Instant) {
        self.prune(now);
        self.written.retain(|(h, _)| *h != hash);
        self.written.push_back((hash, now));
        while self.written.len() > self.capacity {
            self.written.pop_front();
        }
    }

    pub fn is_echo(&mut self, hash: &[u8; 32], now: Instant) -> bool {
        self.prune(now);
        self.written.iter().any(|(h, _)| h == hash)
    }

    fn prune(&mut self, now: Instant) {
        while let Some((_, ts)) = self.written.front() {
            if now.duration_since(*ts) > self.window {
                self.written.pop_front();
            } else {
                break;
            }
        }
    }
}

impl Default for ClipboardEchoGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pressed_state_tracks_buttons_and_keys_and_releases_all() {
        let mut st = PressedInputState::new();
        st.apply(&InputEvent::MouseButtonDown {
            button: MouseButton::Left,
        });
        st.apply(&InputEvent::KeyDown {
            code: KeyCode::ControlLeft,
        });
        st.apply(&InputEvent::KeyDown {
            code: KeyCode::KeyA,
        });
        st.apply(&InputEvent::MouseMoveRelative { dx: 5, dy: 5 });
        assert!(!st.is_empty());
        st.apply(&InputEvent::KeyUp {
            code: KeyCode::KeyA,
        });
        let released = st.take_release_events();
        // 鼠标键 + 仍按下的 Ctrl 都被释放，KeyA 已抬起不重复释放
        assert_eq!(released.len(), 2);
        assert!(released.contains(&InputEvent::MouseButtonUp {
            button: MouseButton::Left
        }));
        assert!(released.contains(&InputEvent::KeyUp {
            code: KeyCode::ControlLeft
        }));
        assert!(st.is_empty());
        assert!(st.take_release_events().is_empty());
    }

    #[test]
    fn hotkey_long_press_fires_once() {
        let mut d = HotkeyDebouncer::new(Duration::from_millis(350));
        let t0 = Instant::now();
        assert!(d.on_key(true, t0));
        // 长按重复 KeyDown（系统每 ~30ms 一次）不重复触发
        for i in 1..20 {
            assert!(!d.on_key(true, t0 + Duration::from_millis(30 * i)));
        }
        assert!(!d.on_key(false, t0 + Duration::from_millis(700)));
        // 抬起后再次按下：超过最小间隔，可再次触发
        assert!(d.on_key(true, t0 + Duration::from_millis(800)));
        assert!(!d.on_key(false, t0 + Duration::from_millis(900)));
        // 最小间隔内快速连按被防抖
        assert!(!d.on_key(true, t0 + Duration::from_millis(950)));
    }

    #[test]
    fn edge_push_slow_accumulates_and_decays() {
        let mut t = EdgePushTracker::new(24);
        let t0 = Instant::now();
        // 慢推：每次 2px，12 次累积达阈值回切（旧逻辑永远切不了）
        let mut crossed = false;
        for i in 0..12 {
            crossed = t.accumulate(2, true, t0 + Duration::from_millis(50 * i));
        }
        assert!(crossed);
        // 向内移动清零
        t.accumulate(20, true, t0);
        assert_eq!(t.accumulated(), 20);
        assert!(!t.accumulate(-5, true, t0 + Duration::from_millis(50)));
        assert_eq!(t.accumulated(), 0);
        // 长时间停顿后累积衰减：旧累积不与新轻碰叠加误切
        t.accumulate(20, true, t0);
        assert!(!t.accumulate(2, true, t0 + Duration::from_secs(2)));
        assert_eq!(t.accumulated(), 2);
        // 不贴边直接清零
        assert!(!t.accumulate(100, false, t0));
        assert_eq!(t.accumulated(), 0);
    }

    fn rect(l: i32, t: i32, r: i32, b: i32) -> Rect {
        Rect {
            left: l,
            top: t,
            right: r,
            bottom: b,
        }
    }

    #[test]
    fn multi_monitor_edge_hit_ignores_inner_boundary() {
        // 双屏左右并排：左屏 [0,1920)，右屏 [1920,3840)
        let mons = vec![rect(0, 0, 1920, 1080), rect(1920, 0, 3840, 1080)];
        // 左屏右边缘是内边界，推过去只是换屏，不触发跨机
        assert_eq!(edge_hit_ratio(&mons, Edge::Right, 1919, 540), None);
        // 右屏右边缘是外边缘，触发且比例居中
        let ratio = edge_hit_ratio(&mons, Edge::Right, 3839, 540).unwrap();
        assert!((ratio - 0.5).abs() < 0.01);
        // 左外边缘
        assert!(edge_hit_ratio(&mons, Edge::Left, 0, 100).is_some());
        // 屏幕中间不触发
        assert_eq!(edge_hit_ratio(&mons, Edge::Right, 2000, 540), None);
    }

    #[test]
    fn edge_hit_ratio_accepts_unclamped_overshoot_and_2px_band() {
        let mons = vec![rect(0, 0, 1920, 1080)];
        // 未钳制越界推边帧
        let left = edge_hit_ratio(&mons, Edge::Left, -25, 540).unwrap();
        assert!((left - 0.5).abs() < 0.01);
        let right = edge_hit_ratio(&mons, Edge::Right, 1940, 540).unwrap();
        assert!((right - 0.5).abs() < 0.01);
        let top = edge_hit_ratio(&mons, Edge::Top, 960, -15).unwrap();
        assert!((top - 0.5).abs() < 0.01);
        let bottom = edge_hit_ratio(&mons, Edge::Bottom, 960, 1100).unwrap();
        assert!((bottom - 0.5).abs() < 0.01);
        // 边内 2px 带不再因 1px 探针自撞本屏而失效
        assert!(edge_hit_ratio(&mons, Edge::Left, 1, 540).is_some());
        assert!(edge_hit_ratio(&mons, Edge::Right, 1918, 540).is_some());
        assert!(edge_hit_ratio(&mons, Edge::Top, 960, 1).is_some());
        assert!(edge_hit_ratio(&mons, Edge::Bottom, 960, 1078).is_some());
        // 左上角对角越界
        assert_eq!(edge_hit_ratio(&mons, Edge::Left, -15, -5), Some(0.0));
        assert_eq!(edge_hit_ratio(&mons, Edge::Top, -15, -5), Some(0.0));
        // 反方向越界不误触发
        assert_eq!(edge_hit_ratio(&mons, Edge::Right, -25, 540), None);
        assert_eq!(edge_hit_ratio(&mons, Edge::Left, 1940, 540), None);
        assert_eq!(edge_hit_ratio(&mons, Edge::Bottom, 960, -15), None);
        assert_eq!(edge_hit_ratio(&mons, Edge::Top, 960, 1100), None);
    }

    #[test]
    fn edge_hit_ratio_multi_monitor_and_l_shape_overshoot() {
        // 双屏并排：[-1920,0)×[0,1080) 与 [0,1920)×[0,1080)
        let side_by_side = vec![rect(-1920, 0, 0, 1080), rect(0, 0, 1920, 1080)];
        // 内边界不触发跨机
        assert_eq!(edge_hit_ratio(&side_by_side, Edge::Left, 0, 540), None);
        assert_eq!(edge_hit_ratio(&side_by_side, Edge::Right, -1, 540), None);
        // 外边界越界触发
        assert!(edge_hit_ratio(&side_by_side, Edge::Left, -1950, 540).is_some());
        assert!(edge_hit_ratio(&side_by_side, Edge::Right, 1940, 540).is_some());

        // L 形：左短屏 [-1920,0)×[0,720)，右长屏 [0,1920)×[0,1080)
        let l_shape = vec![rect(-1920, 0, 0, 720), rect(0, 0, 1920, 1080)];
        // 从左短屏底边向下越界：最近屏为左短屏，不得误触发 Edge::Left
        assert_eq!(edge_hit_ratio(&l_shape, Edge::Left, -500, 730), None);
        // 从右长屏内凹左外边向左越界：正常触发 Edge::Left
        let ratio = edge_hit_ratio(&l_shape, Edge::Left, -15, 900).unwrap();
        assert!(ratio > 0.8 && ratio < 0.9, "ratio={ratio}");
    }

    #[test]
    fn l_shaped_layout_dead_zone_entry_snaps_to_monitor() {
        // L 形：主屏 [0,1920)x[0,1080)，右上副屏 [1920,3840)x[0,540)
        // 虚拟外框右下区域是死区
        let mons = vec![rect(0, 0, 1920, 1080), rect(1920, 0, 3840, 540)];
        // 从右边缘下部（死区）进入：落点吸附到真实显示器内
        let (x, y) = point_on_edge(&mons, Edge::Right, 0.9, 16).unwrap();
        assert!(
            mons.iter()
                .any(|m| x >= m.left && x < m.right && y >= m.top && y < m.bottom),
            "落点 ({x},{y}) 不在任何显示器内"
        );
        // 从右边缘上部进入：直接落在副屏
        let (x, y) = point_on_edge(&mons, Edge::Right, 0.25, 16).unwrap();
        assert!(x >= 1920 && y < 540, "落点 ({x},{y}) 应在右上副屏");
        // 副屏下边缘（内凹）是外边缘：向下推可跨机
        assert!(edge_hit_ratio(&mons, Edge::Bottom, 2500, 539).is_some());
    }

    #[test]
    fn hook_health_reinstall_after_consecutive_misses() {
        let mut h = HookHealthTracker::new(2);
        let t0 = Instant::now();
        h.record_probe_sent(t0);
        h.record_probe_seen();
        assert_eq!(
            h.check(t0 + Duration::from_secs(1), Duration::from_millis(500)),
            HookHealth::Ok
        );
        // 第一次未回报：观察
        h.record_probe_sent(t0 + Duration::from_secs(2));
        assert_eq!(
            h.check(t0 + Duration::from_secs(3), Duration::from_millis(500)),
            HookHealth::Missed
        );
        // 第二次连续未回报：重装
        h.record_probe_sent(t0 + Duration::from_secs(4));
        assert_eq!(
            h.check(t0 + Duration::from_secs(5), Duration::from_millis(500)),
            HookHealth::NeedsReinstall
        );
    }

    #[test]
    fn clipboard_echo_guard_multi_entry_long_window() {
        let mut g = ClipboardEchoGuard::new();
        let t0 = Instant::now();
        let h1 = clipboard_content_hash(&ClipboardContent::Text("hello".into()));
        let h2 = clipboard_content_hash(&ClipboardContent::Text("world".into()));
        g.record_written(h1, t0);
        g.record_written(h2, t0 + Duration::from_secs(1));
        // 旧 2 秒窗会漏掉的延迟回声（30 秒后）仍被抑制，且多条目都在
        assert!(g.is_echo(&h1, t0 + Duration::from_secs(30)));
        assert!(g.is_echo(&h2, t0 + Duration::from_secs(30)));
        // 超过 60 秒窗后不再抑制
        assert!(!g.is_echo(&h1, t0 + Duration::from_secs(61)));
        // 不同内容不是回声
        let h3 = clipboard_content_hash(&ClipboardContent::Text("other".into()));
        assert!(!g.is_echo(&h3, t0));
    }
}
