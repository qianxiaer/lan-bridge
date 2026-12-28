//! macOS 平台适配占位模块（为二期 Windows + macOS 跨平台预留 Trait 实现）。
//!
//! 后续接入 macOS 时对应的原生 API：
//! - `ScreenTopology`   -> `CGMainDisplayID` / `CGDisplayBounds` / `NSScreen`
//! - `InputCapture`     -> `CGEventTapCreate` + `CFRunLoop`（需 Accessibility 辅助功能权限）
//! - `InputInjector`    -> `CGEventCreateKeyboardEvent` / `CGEventCreateMouseEvent` / `CGEventPost`
//! - `ClipboardBackend` -> `NSPasteboard`（`changeCount` 轮询 + `NSFilenamesPboardType` / `NSURL`）

use lan_bridge_platform_api::{
    CaptureEvent, ClipboardBackend, ClipboardContent, ClipboardUpdate, InputCapture, InputInjector,
    PlatformError, PlatformResult, Rect, ScreenTopology,
};
use lan_bridge_protocol::{Edge, InputEvent};
use tokio::sync::mpsc::Sender;

pub struct MacScreenTopology;

impl MacScreenTopology {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MacScreenTopology {
    fn default() -> Self {
        Self::new()
    }
}

impl ScreenTopology for MacScreenTopology {
    fn virtual_bounds(&self) -> Rect {
        Rect {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        }
    }

    fn primary_bounds(&self) -> Rect {
        self.virtual_bounds()
    }
}

pub struct MacInputCapture;

impl MacInputCapture {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MacInputCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl InputCapture for MacInputCapture {
    fn start(&mut self, _tx: Sender<CaptureEvent>) -> PlatformResult<()> {
        Err(PlatformError::Unsupported(
            "macOS InputCapture (CGEventTap) 预留给后续版本实现",
        ))
    }

    fn set_remote_active(&self, _active: bool) {}

    fn set_target_edge(&self, _edge: Option<Edge>) {}

    fn set_intercept_paste(&self, _intercept: bool) {}

    fn warp_cursor(&self, _x: i32, _y: i32) -> PlatformResult<()> {
        Err(PlatformError::Unsupported(
            "macOS warp_cursor (CGWarpMouseCursorPosition) 预留给后续版本实现",
        ))
    }

    fn stop(&mut self) {}
}

pub struct MacInputInjector;

impl MacInputInjector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MacInputInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl InputInjector for MacInputInjector {
    fn inject(&mut self, _event: &InputEvent) -> PlatformResult<()> {
        Err(PlatformError::Unsupported(
            "macOS InputInjector (CGEventPost) 预留给后续版本实现",
        ))
    }

    fn move_cursor_to_edge(&mut self, _entry_edge: Edge, _ratio: f32) -> PlatformResult<()> {
        Err(PlatformError::Unsupported(
            "macOS move_cursor_to_edge 预留给后续版本实现",
        ))
    }

    fn check_return_edge(&mut self, _return_edge: Edge) -> Option<f32> {
        None
    }

    fn release_all_inputs(&mut self) {}

    fn trigger_paste(&mut self) -> PlatformResult<()> {
        Err(PlatformError::Unsupported(
            "macOS trigger_paste (Cmd+V) 预留给后续版本实现",
        ))
    }
}

pub struct MacClipboardBackend;

impl MacClipboardBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MacClipboardBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardBackend for MacClipboardBackend {
    fn start_watch(&mut self, _tx: Sender<ClipboardUpdate>) -> PlatformResult<()> {
        Err(PlatformError::Unsupported(
            "macOS ClipboardBackend (NSPasteboard) 预留给后续版本实现",
        ))
    }

    fn write(&self, _content: &ClipboardContent) -> PlatformResult<()> {
        Err(PlatformError::Unsupported(
            "macOS ClipboardBackend (NSPasteboard) 预留给后续版本实现",
        ))
    }

    fn stop(&self) {}
}
