pub mod config;
pub mod discovery;
pub mod engine;
pub mod folder_access;
pub mod ipc_validation;
pub mod release_update;
pub mod self_update;
pub mod startup_log;
pub mod transfer;
pub mod types;
pub mod window_state;

pub use config::{default_data_dir, local_hostname, local_lan_ips, AppConfig, TrustedPeer};
pub use discovery::DiscoveredPeer;
pub use engine::{engine_event_queue, BridgeEngine, EngineHandle, EngineStartOptions};
pub use folder_access::validate_open_folder_path;
pub use ipc_validation::{
    check_save_dir_acl, is_lan_ip, sanitize_peer_name, truncate_peer_string,
    validate_conflict_names, validate_connect_target, validate_device_name, validate_existing_dir,
    validate_id, validate_pairing_code, validate_path_string, validate_send_paths,
    validate_update_exe_path,
};
pub use lan_bridge_platform_api::{BoundedQueue, OverflowPolicy};
pub use release_update::{
    check_latest_release, download_pending_update, verify_downloaded_update, PendingReleaseUpdate,
    UpdateAssetKind, UpdateCheckResult, UpdateSource,
};
pub use self_update::{
    build_update_offer_meta, cleanup_old_executable_async, dir_is_writable, ensure_not_downgrade,
    parse_version, relaunch_current_as_admin, sibling_with_suffix, spawn_restarted_exe,
    swap_executable, validate_update_offer_meta, validate_windows_exe, verify_update_package,
    wait_for_previous_instance_if_updating, APP_VERSION,
};
pub use startup_log::{install_panic_log_hook, startup_error_log_path, write_startup_error};
pub use transfer::{
    cleanup_old_paste_cache, clear_dir_contents, find_name_conflicts, scan_paths_to_entries,
    validate_offer_manifest, OfferAssembly,
};
pub use types::{
    BridgeSnapshot, ClipboardHistoryItem, ControlMode, DeviceRole, EngineEvent, FileConflictPolicy,
    LogEntry, PairingPrompt, PendingFileOffer, RemoteClipboardFileNotice, TransferDirection,
    TransferProgressEvent, TransferStatus,
};
pub use window_state::{
    compute_window_restore_plan, exceeds_work_area, load_window_state, save_window_state,
    WindowRestorePlan, WindowState, DEFAULT_WINDOW_HEIGHT, DEFAULT_WINDOW_WIDTH, MIN_WINDOW_HEIGHT,
    MIN_WINDOW_WIDTH,
};

use lan_bridge_platform_api::{ClipboardBackend, InputCapture, InputInjector, ScreenTopology};

/// 若当前前台焦点在本应用窗口（WebView2），将焦点礼让给系统壳以防止拦截同进程键盘钩子。
pub fn release_self_foreground_focus() {
    #[cfg(target_os = "windows")]
    {
        lan_bridge_platform_win::release_self_foreground_focus();
    }
}

/// 还原系统光标（用于启动/退出自愈）。
pub fn restore_system_cursors() {
    #[cfg(target_os = "windows")]
    {
        lan_bridge_platform_win::restore_system_cursors();
    }
}

/// 跨平台后端工厂（所有 `#[cfg(target_os = ...)]` 条件集中收口于此处）
pub fn create_platform_backends() -> (
    Box<dyn ScreenTopology>,
    Box<dyn InputCapture>,
    Box<dyn InputInjector>,
    Box<dyn ClipboardBackend>,
) {
    #[cfg(target_os = "windows")]
    {
        use lan_bridge_platform_win::{
            WinClipboardBackend, WinInputCapture, WinInputInjector, WinScreenTopology,
        };
        (
            Box::new(WinScreenTopology::new()),
            Box::new(WinInputCapture::new()),
            Box::new(WinInputInjector::new()),
            Box::new(WinClipboardBackend::new()),
        )
    }
    #[cfg(target_os = "macos")]
    {
        use lan_bridge_platform_macos::{
            MacClipboardBackend, MacInputCapture, MacInputInjector, MacScreenTopology,
        };
        (
            Box::new(MacScreenTopology::new()),
            Box::new(MacInputCapture::new()),
            Box::new(MacInputInjector::new()),
            Box::new(MacClipboardBackend::new()),
        )
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        use lan_bridge_platform_macos::{
            MacClipboardBackend, MacInputCapture, MacInputInjector, MacScreenTopology,
        };
        (
            Box::new(MacScreenTopology::new()),
            Box::new(MacInputCapture::new()),
            Box::new(MacInputInjector::new()),
            Box::new(MacClipboardBackend::new()),
        )
    }
}
