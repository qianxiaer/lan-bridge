pub mod queue;
pub mod state;

use std::path::PathBuf;

use lan_bridge_protocol::{Edge, InputEvent};
use thiserror::Error;
use tokio::sync::mpsc::Sender;

pub use queue::{BoundedQueue, OverflowPolicy, PushOutcome};
pub use state::{
    clipboard_content_hash, edge_hit_ratio, point_on_edge, should_forward_key_down,
    virtual_bounds_of, ClipboardEchoGuard, EdgePushTracker, HookHealth, HookHealthTracker,
    HotkeyDebouncer, ModifierLockState, PressedInputState, KEY_REPEAT_MIN_HOLD,
};

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("当前平台不支持该操作: {0}")]
    Unsupported(&'static str),
    #[error("系统 API 调用失败: {0}")]
    System(String),
    #[error("剪贴板被其他程序占用，重试后仍失败")]
    ClipboardBusy,
}

pub type PlatformResult<T> = Result<T, PlatformError>;

/// 矩形区域（屏幕逻辑/物理坐标，与当前平台 DPI 策略一致）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub fn width(&self) -> i32 {
        (self.right - self.left).max(1)
    }

    pub fn height(&self) -> i32 {
        (self.bottom - self.top).max(1)
    }

    pub fn center(&self) -> (i32, i32) {
        (self.left + self.width() / 2, self.top + self.height() / 2)
    }
}

/// 本地输入捕获层抛给核心引擎的事件
#[derive(Debug, Clone)]
pub enum CaptureEvent {
    Input(InputEvent),
    EdgeHit { edge: Edge, ratio: f32 },
    ToggleHotkey,
    EmergencyRelease,
    RemoteFilePasteTriggered,
}

/// 系统剪贴板内容（平台无关）
#[derive(Debug, Clone)]
pub enum ClipboardContent {
    Text(String),
    ImagePng(Vec<u8>),
    Files(Vec<PathBuf>),
}

/// 本地剪贴板变更通知：内容 + 内容哈希（哈希在监听工作线程算好，
/// 引擎线程不做 16MB 图片的哈希/解码）。
#[derive(Debug, Clone)]
pub struct ClipboardUpdate {
    pub content: ClipboardContent,
    pub hash: [u8; 32],
}

/// 1. 屏幕拓扑（用于跨屏边缘检测与按比例映射 Y/X 坐标）
pub trait ScreenTopology: Send + Sync {
    fn virtual_bounds(&self) -> Rect;
    fn primary_bounds(&self) -> Rect;
    /// 全部显示器矩形（L 形布局死区处理用）；默认只有虚拟外框一块。
    fn monitors(&self) -> Vec<Rect> {
        vec![self.virtual_bounds()]
    }
    /// 当前进程是否处于管理员/高完整性级别（Windows UIPI 提示用）
    fn is_elevated(&self) -> bool {
        false
    }
}

/// 2. 本地键鼠捕获与拦截（主控端）
///
/// 通道为有界 Sender：捕获工作线程对输入事件做合并/丢弃策略，
/// 不得无界积压。钩子回调本身只投递到内部有界队列，不做锁与重系统调用。
pub trait InputCapture: Send {
    fn start(&mut self, tx: Sender<CaptureEvent>) -> PlatformResult<()>;
    /// false = 本地模式（仅检测边缘与热键）；true = 远程模式（吞掉本地键鼠事件并转发）
    fn set_remote_active(&self, active: bool);
    /// 设置允许触发跨屏切换的目标边缘
    fn set_target_edge(&self, edge: Option<Edge>);
    /// 当对端已复制文件时开启，拦截本机下一次 Ctrl+V 以触发按需拉取
    fn set_intercept_paste(&self, intercept: bool);
    fn warp_cursor(&self, x: i32, y: i32) -> PlatformResult<()>;
    /// 当前修饰键与锁定键状态（切入被控端时同步给对端）
    fn modifier_lock_state(&self) -> ModifierLockState {
        ModifierLockState::default()
    }
    fn stop(&mut self);
}

/// 3. 远程键鼠事件注入（受控端）
pub trait InputInjector: Send {
    fn inject(&mut self, event: &InputEvent) -> PlatformResult<()>;
    fn move_cursor_to_edge(&mut self, entry_edge: Edge, ratio: f32) -> PlatformResult<()>;
    /// 检测当前光标是否触达返回主控端的边界（含慢推累积），
    /// 返回沿边界的归一化比例 [0.0, 1.0]
    fn check_return_edge(&mut self, return_edge: Edge) -> Option<f32>;
    /// 切回/断线/异常时释放全部仍按下的键与鼠标键，防止卡键/卡鼠标键。
    /// 必须无条件释放（含跟踪之外的修饰键兜底），幂等。
    fn release_all_inputs(&mut self);
    /// 同步主控端修饰键与锁定键状态到本机（切入时调用）。
    fn sync_modifier_lock_state(&mut self, _state: ModifierLockState) {}
    /// 在完成远程文件落盘并写入本地剪贴板后，主动触发一次系统粘贴 (Ctrl+V / Cmd+V)
    fn trigger_paste(&mut self) -> PlatformResult<()>;
    /// 检测当前系统鼠标光标是否处于可见状态（Windows 未插物理鼠标时可能为 false）
    fn is_cursor_visible(&self) -> bool {
        true
    }
}

/// 4. 系统剪贴板监听与读写
///
/// `write` 取 &self 且要求 Sync：引擎把写入（图片解码/编码）放到
/// 专用工作线程执行，不阻塞引擎单线程。写入失败不得先清空用户剪贴板：
/// 实现必须先完成全部编码/校验，再打开并清空剪贴板。
pub trait ClipboardBackend: Send + Sync {
    fn start_watch(&mut self, tx: Sender<ClipboardUpdate>) -> PlatformResult<()>;
    fn write(&self, content: &ClipboardContent) -> PlatformResult<()>;
    /// 停止监听（&self：后端以 Arc 共享给写入工作线程，内部用锁保护状态）
    fn stop(&self);
}
