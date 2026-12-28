#[cfg(target_os = "windows")]
mod capture;
#[cfg(target_os = "windows")]
mod clipboard;
#[cfg(target_os = "windows")]
mod injector;
#[cfg(target_os = "windows")]
pub mod keycode_map;
#[cfg(target_os = "windows")]
mod screen;

#[cfg(target_os = "windows")]
pub use capture::{release_self_foreground_focus, restore_system_cursors, WinInputCapture};
#[cfg(target_os = "windows")]
pub use clipboard::WinClipboardBackend;
#[cfg(target_os = "windows")]
pub use injector::WinInputInjector;
#[cfg(target_os = "windows")]
pub use screen::{
    enumerate_monitors, relaunch_as_admin, wait_for_process_exit, WinScreenTopology,
};
