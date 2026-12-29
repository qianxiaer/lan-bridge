use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lan_bridge_core_engine::{
    check_latest_release, check_save_dir_acl, cleanup_old_executable_async,
    compute_window_restore_plan, default_data_dir, dir_is_writable, download_pending_update,
    engine_event_queue, exceeds_work_area, find_name_conflicts,
    install_panic_log_hook, load_window_state, relaunch_current_as_admin, save_window_state,
    sibling_with_suffix, spawn_restarted_exe, swap_executable, validate_conflict_names,
    validate_connect_target, validate_device_name, validate_existing_dir, validate_id,
    validate_open_folder_path, validate_pairing_code, validate_path_string, validate_send_paths,
    validate_update_exe_path, verify_downloaded_update, wait_for_previous_instance_if_updating,
    write_startup_error, BridgeEngine, BridgeSnapshot, DeviceRole, EngineEvent, EngineHandle,
    EngineStartOptions, FileConflictPolicy, PendingReleaseUpdate, UpdateAssetKind,
    UpdateCheckResult, WindowState, APP_VERSION, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH,
};
use lan_bridge_protocol::Edge;
use tauri::{
    menu::{MenuBuilder, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter, LogicalSize, Manager, State, WindowEvent,
};
use tauri_plugin_dialog::DialogExt;

struct WindowStateInner {
    saved: WindowState,
    dirty: bool,
    auto_maximized_for_screen: bool,
    ignore_events_until: Instant,
}

#[derive(Clone)]
struct WindowStateManager {
    data_dir: PathBuf,
    inner: Arc<Mutex<WindowStateInner>>,
    save_gen: Arc<AtomicU64>,
}

impl WindowStateManager {
    fn new(data_dir: PathBuf) -> Self {
        let saved = load_window_state(&data_dir);
        Self {
            data_dir,
            inner: Arc::new(Mutex::new(WindowStateInner {
                saved,
                dirty: false,
                auto_maximized_for_screen: false,
                ignore_events_until: Instant::now() + Duration::from_millis(500),
            })),
            save_gen: Arc::new(AtomicU64::new(0)),
        }
    }

    fn saved(&self) -> WindowState {
        self.inner
            .lock()
            .map(|g| g.saved)
            .unwrap_or_else(|_| WindowState::default())
    }

    fn prepare_programmatic_change(&self, auto_maximized_for_screen: Option<bool>) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(flag) = auto_maximized_for_screen {
                guard.auto_maximized_for_screen = flag;
            }
            guard.ignore_events_until = Instant::now() + Duration::from_millis(500);
        }
    }

    fn schedule_debounced_save(&self) {
        let gen = self.save_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let save_gen = Arc::clone(&self.save_gen);
        let inner = Arc::clone(&self.inner);
        let data_dir = self.data_dir.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            if save_gen.load(Ordering::SeqCst) != gen {
                return;
            }
            let to_write = inner.lock().ok().and_then(|mut guard| {
                if guard.dirty {
                    guard.dirty = false;
                    Some(guard.saved)
                } else {
                    None
                }
            });
            if let Some(state) = to_write {
                if let Err(err) = save_window_state(&data_dir, &state) {
                    tracing::warn!("保存窗口状态失败: {err:#}");
                }
            }
        });
    }

    fn flush_now(&self) {
        let to_write = self.inner.lock().ok().and_then(|mut guard| {
            if guard.dirty {
                guard.dirty = false;
                Some(guard.saved)
            } else {
                None
            }
        });
        if let Some(state) = to_write {
            if let Err(err) = save_window_state(&self.data_dir, &state) {
                tracing::warn!("同步保存窗口状态失败: {err:#}");
            }
        }
    }

    fn record_resize(&self, is_maximized: bool, logical_size: Option<(f64, f64)>) {
        let changed = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            if Instant::now() < guard.ignore_events_until {
                return;
            }
            if is_maximized {
                if !guard.auto_maximized_for_screen && !guard.saved.maximized {
                    guard.saved.maximized = true;
                    guard.dirty = true;
                    true
                } else {
                    false
                }
            } else {
                guard.auto_maximized_for_screen = false;
                let Some((raw_w, raw_h)) = logical_size else {
                    return;
                };
                let w = raw_w.round();
                let h = raw_h.round();
                if w >= MIN_WINDOW_WIDTH - 1.0 && h >= MIN_WINDOW_HEIGHT - 1.0 {
                    let same = (guard.saved.width - w).abs() < 0.5
                        && (guard.saved.height - h).abs() < 0.5
                        && !guard.saved.maximized;
                    if !same {
                        guard.saved.width = w;
                        guard.saved.height = h;
                        guard.saved.maximized = false;
                        guard.dirty = true;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
        };
        if changed {
            self.schedule_debounced_save();
        }
    }
}

struct AppState {
    engine: EngineHandle,
    /// 用户经 Rust 侧原生目录选择框（pick_directory）亲自选过的目录
    /// （规范化路径）。保存目录 ACL 白名单：accept_offer /
    /// set_default_save_dir / check_name_conflicts 只接受这些目录
    /// 或当前默认保存目录，前端凭空传任意目录一律拒绝。
    picked_dirs: Mutex<HashSet<PathBuf>>,
}

impl AppState {
    /// 保存目录统一校验：存在性/类型/UNC/根/系统目录 + ACL 白名单。
    async fn validated_save_dir(&self, raw: &str) -> Result<PathBuf, String> {
        let canonical = validate_existing_dir(raw, "保存目录")?;
        let default_dir = self
            .engine
            .snapshot()
            .await
            .ok()
            .map(|snap| PathBuf::from(snap.default_save_dir));
        let picked = self
            .picked_dirs
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        check_save_dir_acl(&canonical, default_dir.as_deref(), &picked)?;
        Ok(canonical)
    }
}

// ---------------------------------------------------------------------------
// Release 更新检查状态：待下载更新只保存在后端，前端命令不接受
// URL/路径/版本参数（ACL 收窄），下载/安装只能作用于后端刚检查到
// 的本仓库 Release。令牌只报有无，绝不回传前端。
// ---------------------------------------------------------------------------

#[derive(Clone, serde::Serialize)]
struct UpdateStatus {
    current_version: String,
    /// idle / checking / downloading / ready / error
    phase: String,
    check: Option<UpdateCheckResult>,
    downloaded_bytes: u64,
    total_bytes: u64,
    error: Option<String>,
}

#[derive(Clone, serde::Serialize)]
struct UpdateProgress {
    downloaded_bytes: u64,
    total_bytes: u64,
    percent: u64,
}

struct UpdateInner {
    phase: String,
    check: Option<UpdateCheckResult>,
    pending: Option<PendingReleaseUpdate>,
    downloaded: Option<(PathBuf, String)>,
    downloaded_bytes: u64,
    total_bytes: u64,
    error: Option<String>,
    busy: bool,
}

#[derive(Clone)]
struct UpdateManager {
    inner: Arc<Mutex<UpdateInner>>,
}

impl UpdateManager {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(UpdateInner {
                phase: "idle".to_string(),
                check: None,
                pending: None,
                downloaded: None,
                downloaded_bytes: 0,
                total_bytes: 0,
                error: None,
                busy: false,
            })),
        }
    }

    fn status(&self) -> UpdateStatus {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        UpdateStatus {
            current_version: APP_VERSION.to_string(),
            phase: guard.phase.clone(),
            check: guard.check.clone(),
            downloaded_bytes: guard.downloaded_bytes,
            total_bytes: guard.total_bytes,
            error: guard.error.clone(),
        }
    }

    /// 占用更新操作槽位（检查/下载/安装互斥），忙时返回 Err。
    fn try_begin(&self, phase: &str) -> Result<(), String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.busy {
            return Err("更新操作正在进行中，请稍候".to_string());
        }
        guard.busy = true;
        guard.phase = phase.to_string();
        guard.error = None;
        Ok(())
    }

    fn end(&self, phase: &str, error: Option<String>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.busy = false;
        guard.phase = phase.to_string();
        guard.error = error;
    }
}

#[tauri::command]
fn get_update_status(updates: State<'_, UpdateManager>) -> UpdateStatus {
    updates.status()
}

/// 检查本仓库最新 Release（启动时前端自动调用一次，也可手动触发）。
/// 双源免令牌 HTTPS 只读检查：GitHub Releases 主源 + Gitea 静态分发兜底，
/// 待下载更新只保存在后端，前端不能传入 URL/版本/路径。
#[tauri::command]
async fn check_update(updates: State<'_, UpdateManager>) -> Result<UpdateCheckResult, String> {
    let mgr = updates.inner().clone();
    mgr.try_begin("checking")?;
    let result = tauri::async_runtime::spawn_blocking(|| {
        check_latest_release().map_err(|e| format!("{e:#}"))
    })
    .await
    .map_err(|e| format!("检查更新任务失败: {e}"));
    match result {
        Ok(Ok((check, pending))) => {
            {
                let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.check = Some(check.clone());
                guard.pending = pending;
                guard.downloaded = None;
                guard.downloaded_bytes = 0;
                guard.total_bytes = 0;
            }
            mgr.end("idle", None);
            Ok(check)
        }
        Ok(Err(msg)) => {
            mgr.end("error", Some(msg.clone()));
            Err(msg)
        }
        Err(msg) => {
            mgr.end("error", Some(msg.clone()));
            Err(msg)
        }
    }
}

/// 一键下载后端已检查到的更新资产：校验文件先行、SHA-256
/// 校验通过才进入 ready；失败保留待更新信息，可直接重试。
/// 进度经 `update-progress` 事件推送。
#[tauri::command]
async fn download_update(
    app: tauri::AppHandle,
    updates: State<'_, UpdateManager>,
) -> Result<UpdateStatus, String> {
    let mgr = updates.inner().clone();
    let pending = {
        let guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending.clone()
    }
    .ok_or_else(|| "没有可下载的更新，请先检查更新".to_string())?;
    mgr.try_begin("downloading")?;
    {
        let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.downloaded_bytes = 0;
        guard.total_bytes = pending.asset.size;
    }
    let progress_mgr = mgr.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let mut last_percent: Option<u64> = None;
        download_pending_update(&default_data_dir(), &pending, |downloaded, total| {
            let percent = if total > 0 {
                (downloaded.saturating_mul(100) / total).min(100)
            } else {
                0
            };
            if last_percent == Some(percent) && downloaded != total {
                return;
            }
            last_percent = Some(percent);
            {
                let mut guard = progress_mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.downloaded_bytes = downloaded;
                guard.total_bytes = total;
            }
            let _ = app.emit(
                "update-progress",
                UpdateProgress {
                    downloaded_bytes: downloaded,
                    total_bytes: total,
                    percent,
                },
            );
        })
        .map_err(|e| format!("{e:#}"))
    })
    .await
    .map_err(|e| format!("下载更新任务失败: {e}"));
    match result {
        Ok(Ok(downloaded)) => {
            {
                let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.downloaded = Some(downloaded);
            }
            mgr.end("ready", None);
            Ok(mgr.status())
        }
        Ok(Err(msg)) => {
            mgr.end("error", Some(msg.clone()));
            Err(msg)
        }
        Err(msg) => {
            mgr.end("error", Some(msg.clone()));
            Err(msg)
        }
    }
}

/// 一键重启安装已下载并校验通过的更新：
/// - 裸 exe：复检哈希后热替换当前程序并拉起新版、退出旧版；
///   程序目录不可写时明确报错提示以管理员身份运行，不强制提权。
/// - 安装包：复检哈希后拉起安装程序并退出本程序（不静默安装）。
#[tauri::command]
fn apply_update(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    updates: State<'_, UpdateManager>,
) -> Result<(), String> {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (&app, &state, &updates);
        return Err("当前平台暂不支持一键重启更新，请手动下载安装".to_string());
    }
    #[cfg(target_os = "windows")]
    {
        let mgr = updates.inner().clone();
        let (pending, downloaded) = {
            let guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
            (guard.pending.clone(), guard.downloaded.clone())
        };
        let pending = pending.ok_or_else(|| "没有待安装的更新，请先检查更新".to_string())?;
        let (path, expected_sha) =
            downloaded.ok_or_else(|| "更新尚未下载完成，请先下载".to_string())?;
        mgr.try_begin("applying")?;
        let apply_result = (|| -> Result<(), String> {
            verify_downloaded_update(&path, &pending, &expected_sha)
                .map_err(|e| format!("{e:#}"))?;
            match pending.asset_kind {
                UpdateAssetKind::BareExe => {
                    let current_exe = std::env::current_exe()
                        .map_err(|e| format!("无法获取当前程序路径: {e}"))?;
                    let exe_dir = current_exe
                        .parent()
                        .ok_or_else(|| "无法确定当前程序目录".to_string())?;
                    if !dir_is_writable(exe_dir) {
                        return Err(
                            "程序目录不可写，无法替换更新。请以管理员身份运行本程序后重试，或把程序移到用户目录（如桌面/文档）再更新"
                                .to_string(),
                        );
                    }
                    let new_exe = sibling_with_suffix(&current_exe, ".new");
                    if new_exe.exists() {
                        let _ = std::fs::remove_file(&new_exe);
                    }
                    std::fs::copy(&path, &new_exe)
                        .map_err(|e| format!("准备更新文件失败（目录可能无写权限）: {e}"))?;
                    // 拷贝后再复检一次，拷贝损坏/被替换都不进入替换步骤
                    if let Err(e) = verify_downloaded_update(&new_exe, &pending, &expected_sha) {
                        let _ = std::fs::remove_file(&new_exe);
                        return Err(format!("{e:#}"));
                    }
                    swap_executable(&current_exe, &new_exe).map_err(|e| format!("{e:#}"))?;
                    spawn_restarted_exe(&current_exe).map_err(|e| {
                        format!("新版已替换但自动重启失败，请手动重新打开程序: {e:#}")
                    })?;
                    Ok(())
                }
                UpdateAssetKind::Installer => {
                    let is_msi = path
                        .extension()
                        .map(|e| e.eq_ignore_ascii_case("msi"))
                        .unwrap_or(false);
                    let mut cmd = if is_msi {
                        let mut c = Command::new("msiexec");
                        c.arg("/i").arg(&path);
                        c
                    } else {
                        Command::new(&path)
                    };
                    cmd.spawn().map_err(|e| format!("启动安装程序失败: {e}"))?;
                    Ok(())
                }
            }
        })();
        match apply_result {
            Ok(()) => {
                if let Some(mgr) = app.try_state::<WindowStateManager>() {
                    mgr.flush_now();
                }
                state.engine.shutdown();
                app.exit(0);
                Ok(())
            }
            Err(msg) => {
                // 失败保留 ready 状态与已下载文件，修好权限后可直接重试
                mgr.end("ready", Some(msg.clone()));
                Err(msg)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// IPC 命令（32 个）：前端是不可信输入面，每个命令先做参数校验/ACL
// （见 core-engine::ipc_validation），再进引擎。bool/枚举参数由 serde
// 类型系统保证合法值域；字符串/路径/地址类逐个校验长度、格式与权限。
// ---------------------------------------------------------------------------

/// 普通权限运行时触发 Windows UAC 提权重启（用户取消 UAC 时原进程不退出）。
#[tauri::command]
fn restart_as_admin(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let current_exe =
        std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    if let Some(mgr) = app.try_state::<WindowStateManager>() {
        mgr.flush_now();
    }
    relaunch_current_as_admin(&current_exe).map_err(|e| format!("{e:#}"))?;
    state.engine.shutdown();
    app.exit(0);
    Ok(())
}

#[tauri::command]
async fn get_snapshot(state: State<'_, AppState>) -> Result<BridgeSnapshot, String> {
    state.engine.snapshot().await.map_err(|e| e.to_string())
}

#[tauri::command]
fn connect_peer(state: State<'_, AppState>, ip: String, port: u16) -> Result<(), String> {
    // 只连局域网字面 IP + 非特权端口（不做 DNS，防重绑定到公网）
    let (ip, port) = validate_connect_target(&ip, port)?;
    state
        .engine
        .connect_peer(ip, port)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn disconnect_peer(state: State<'_, AppState>) -> Result<(), String> {
    state.engine.disconnect_peer().map_err(|e| e.to_string())
}

#[tauri::command]
fn respond_pairing(
    state: State<'_, AppState>,
    accept: bool,
    device_id: String,
    pairing_code: String,
) -> Result<(), String> {
    // device_id + pairing_code 来自当前配对弹窗，引擎会与待确认槽位绑定校验；
    // 此处先做格式校验（安全标识 + 6 位数字）。
    let device_id = validate_id(&device_id, "设备标识")?;
    let pairing_code = validate_pairing_code(&pairing_code)?;
    state
        .engine
        .respond_pairing(accept, device_id, pairing_code)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_peer_edge(state: State<'_, AppState>, edge: Edge) -> Result<(), String> {
    state.engine.set_peer_edge(edge).map_err(|e| e.to_string())
}

#[tauri::command]
fn set_device_role(state: State<'_, AppState>, role: DeviceRole) -> Result<(), String> {
    state
        .engine
        .set_device_role(role)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_auto_connect_secondary(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    state
        .engine
        .set_auto_connect_secondary(enabled)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_auto_switch_on_connect(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    state
        .engine
        .set_auto_switch_on_connect(enabled)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_default_save_dir(state: State<'_, AppState>, dir: String) -> Result<(), String> {
    // ACL：只能设为用户亲自选过的目录（或当前默认目录本身）
    let canonical = state.validated_save_dir(&dir).await?;
    state
        .engine
        .set_default_save_dir(canonical)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_clipboard_sync(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    state
        .engine
        .set_clipboard_sync_enabled(enabled)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_auto_paste_files(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    state
        .engine
        .set_auto_paste_files_enabled(enabled)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_device_name(state: State<'_, AppState>, name: String) -> Result<(), String> {
    let name = validate_device_name(&name)?;
    state
        .engine
        .set_device_name(name)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn toggle_control_remote(state: State<'_, AppState>) -> Result<(), String> {
    state
        .engine
        .toggle_control_remote()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn emergency_release(state: State<'_, AppState>) -> Result<(), String> {
    state.engine.emergency_release().map_err(|e| e.to_string())
}

#[tauri::command]
fn release_focus_for_remote() {
    lan_bridge_core_engine::release_self_foreground_focus();
}

#[tauri::command]
fn send_files(state: State<'_, AppState>, paths: Vec<String>) -> Result<(), String> {
    // 数量上限 + 逐项存在且为文件/目录 + 拒绝 UNC 与整盘根目录
    let list = validate_send_paths(&paths)?;
    state.engine.send_files(list).map_err(|e| e.to_string())
}

#[tauri::command]
fn push_app_update(state: State<'_, AppState>, exe_path: Option<String>) -> Result<(), String> {
    let target = match exe_path {
        Some(raw) if !raw.trim().is_empty() => Some(validate_update_exe_path(&raw)?),
        _ => None,
    };
    state
        .engine
        .send_app_update(target)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn accept_app_update(state: State<'_, AppState>, transfer_id: String) -> Result<(), String> {
    let transfer_id = validate_id(&transfer_id, "传输标识")?;
    state
        .engine
        .accept_app_update(transfer_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn check_name_conflicts(
    state: State<'_, AppState>,
    save_dir: String,
    names: Vec<String>,
) -> Result<Vec<String>, String> {
    // fail-closed：目录不合法/不在白名单、文件名非法一律报错，
    // 绝不返回空清单冒充「无冲突」（前端据此禁止覆盖接收）。
    let canonical = state.validated_save_dir(&save_dir).await?;
    let names = validate_conflict_names(&names)?;
    Ok(find_name_conflicts(&canonical, &names))
}

#[tauri::command]
async fn accept_offer(
    state: State<'_, AppState>,
    transfer_id: String,
    save_dir: String,
    conflict_policy: Option<FileConflictPolicy>,
) -> Result<(), String> {
    let transfer_id = validate_id(&transfer_id, "传输标识")?;
    // ACL：保存目录只能是默认目录或用户亲自选过的目录
    let canonical = state.validated_save_dir(&save_dir).await?;
    state
        .engine
        .accept_offer(transfer_id, canonical, conflict_policy.unwrap_or_default())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn reject_offer(state: State<'_, AppState>, transfer_id: String) -> Result<(), String> {
    let transfer_id = validate_id(&transfer_id, "传输标识")?;
    state
        .engine
        .reject_offer(transfer_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn cancel_transfer(state: State<'_, AppState>, transfer_id: String) -> Result<(), String> {
    let transfer_id = validate_id(&transfer_id, "传输标识")?;
    state
        .engine
        .cancel_transfer(transfer_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn clear_paste_cache(state: State<'_, AppState>) -> Result<u64, String> {
    state
        .engine
        .clear_paste_cache()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn clear_clipboard_history(state: State<'_, AppState>) -> Result<(), String> {
    state
        .engine
        .clear_clipboard_history()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn remove_trusted_peer(state: State<'_, AppState>, device_id: String) -> Result<(), String> {
    let device_id = validate_id(&device_id, "设备标识")?;
    state
        .engine
        .remove_trusted_peer(device_id)
        .map_err(|e| e.to_string())
}

/// Rust 侧原生目录选择：用户亲自选的目录登记进保存目录白名单，
/// 返回其规范化路径；用户取消返回 None。前端不再用 dialog 插件
/// 直接选保存目录——选择动作与登记都在 Rust 侧，前端无法伪造。
#[tauri::command]
async fn pick_directory(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    title: String,
    default_path: Option<String>,
) -> Result<Option<String>, String> {
    let title = validate_device_name(&title).unwrap_or_else(|_| "选择目录".to_string());
    let mut builder = app.dialog().file().set_title(title);
    if let Some(raw) = default_path.filter(|s| !s.trim().is_empty()) {
        // 起始目录只是对话框的初始位置，不构成授权：默认保存目录被删/
        // 移动盘未插时若在此硬报错，用户连选择框都打不开、无从恢复。
        // 二次审查改为：起始目录不存在就从系统默认位置打开，
        // 真正选中的目录仍走 validate_existing_dir + 白名单登记。
        if let Ok(start) = validate_existing_dir(&raw, "起始目录") {
            builder = builder.set_directory(start);
        }
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    builder.pick_folder(move |path| {
        let _ = tx.send(path);
    });
    let picked = rx.await.map_err(|_| "目录选择已取消".to_string())?;
    let Some(file_path) = picked else {
        return Ok(None);
    };
    let path = file_path
        .into_path()
        .map_err(|_| "所选目录路径无效".to_string())?;
    let canonical = validate_existing_dir(&path.to_string_lossy(), "所选目录")?;
    if let Ok(mut guard) = state.picked_dirs.lock() {
        // 白名单有界：只保留最近选过的若干目录
        if guard.len() >= 32 {
            guard.clear();
        }
        guard.insert(canonical.clone());
    }
    Ok(Some(canonical.to_string_lossy().to_string()))
}

#[tauri::command]
async fn open_folder(state: State<'_, AppState>, path: String) -> Result<(), String> {
    // 先做基础路径校验（长度/控制字符/UNC），再走目录白名单：
    // 只允许打开应用数据目录、默认保存目录（及其子目录）与传输记录的保存目录本身；
    // 任意路径与 UNC 网络共享一律拒绝，避免前端被诱导打开攻击者控制的位置。
    let _ = validate_path_string(&path, "目录")?;
    let mut subtree_roots = vec![default_data_dir()];
    let mut exact_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(snap) = state.engine.snapshot().await {
        subtree_roots.push(PathBuf::from(&snap.default_save_dir));
        exact_dirs.extend(
            snap.transfers
                .iter()
                .filter_map(|tr| tr.save_dir.as_ref().map(PathBuf::from)),
        );
    }
    let p = validate_open_folder_path(&path, &subtree_roots, &exact_dirs)?;
    #[cfg(target_os = "windows")]
    {
        Command::new("explorer")
            .arg(&p)
            .spawn()
            .map_err(|e| format!("打开目录失败: {e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(&p)
            .spawn()
            .map_err(|e| format!("打开目录失败: {e}"))?;
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(&p)
            .spawn()
            .map_err(|e| format!("打开目录失败: {e}"))?;
    }
    Ok(())
}

fn monitor_work_area_logical(win: &tauri::WebviewWindow) -> Option<(f64, f64)> {
    let mon = win
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| win.primary_monitor().ok().flatten())?;
    let scale = mon.scale_factor().max(0.5);
    let area = mon.work_area().size;
    let physical = if area.width > 0 && area.height > 0 {
        area
    } else {
        *mon.size()
    };
    let logical: LogicalSize<f64> = physical.to_logical(scale);
    Some((logical.width, logical.height))
}

fn is_window_on_any_monitor(win: &tauri::WebviewWindow) -> bool {
    let (Ok(pos), Ok(size), Ok(monitors)) = (
        win.outer_position(),
        win.outer_size(),
        win.available_monitors(),
    ) else {
        return true;
    };
    if monitors.is_empty() {
        return true;
    }
    let w_left = pos.x as i64;
    let w_top = pos.y as i64;
    let w_right = w_left + size.width as i64;
    let w_bottom = w_top + size.height as i64;

    monitors.iter().any(|mon| {
        let wa = mon.work_area();
        let (m_left, m_top, m_w, m_h) = if wa.size.width > 0 && wa.size.height > 0 {
            (
                wa.position.x as i64,
                wa.position.y as i64,
                wa.size.width as i64,
                wa.size.height as i64,
            )
        } else {
            let mp = mon.position();
            let ms = mon.size();
            (mp.x as i64, mp.y as i64, ms.width as i64, ms.height as i64)
        };
        let overlap_w = w_right.min(m_left + m_w) - w_left.max(m_left);
        let overlap_h = w_bottom.min(m_top + m_h) - w_top.max(m_top);
        overlap_w >= 40 && overlap_h >= 40
    })
}

fn apply_startup_window_state(win: &tauri::WebviewWindow, mgr: &WindowStateManager) {
    let work_area = monitor_work_area_logical(win);
    let plan = compute_window_restore_plan(mgr.saved(), work_area);
    mgr.prepare_programmatic_change(Some(plan.auto_maximized_for_screen));
    let _ = win.set_size(LogicalSize::new(plan.normal_width, plan.normal_height));
    let _ = win.center();
    if plan.should_maximize {
        let _ = win.maximize();
    }
    let _ = win.show();
    let _ = win.set_focus();
}

fn ensure_window_fits_current_screen(win: &tauri::WebviewWindow, mgr: &WindowStateManager) {
    if !win.is_visible().unwrap_or(false)
        || win.is_minimized().unwrap_or(false)
        || win.is_maximized().unwrap_or(false)
    {
        return;
    }
    let (Ok(inner), Ok(scale)) = (win.inner_size(), win.scale_factor()) else {
        return;
    };
    let logical: LogicalSize<f64> = inner.to_logical(scale.max(0.5));
    if let Some((work_w, work_h)) = monitor_work_area_logical(win) {
        if exceeds_work_area(logical.width, logical.height, work_w, work_h) {
            let plan = compute_window_restore_plan(
                WindowState {
                    width: logical.width,
                    height: logical.height,
                    maximized: false,
                },
                Some((work_w, work_h)),
            );
            mgr.prepare_programmatic_change(Some(true));
            let _ = win.set_size(LogicalSize::new(plan.normal_width, plan.normal_height));
            let _ = win.center();
            let _ = win.maximize();
            return;
        }
    }
    if !is_window_on_any_monitor(win) {
        let _ = win.center();
    }
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        if win.is_minimized().unwrap_or(false) {
            let _ = win.unminimize();
        }
        if let Some(mgr) = app.try_state::<WindowStateManager>() {
            ensure_window_fits_current_screen(&win, mgr.inner());
        }
        let _ = win.set_focus();
    }
}

pub fn run() {
    // 启动失败可见化：GUI 子系统无控制台，panic/启动错误先落盘到
    // 数据目录 startup-error.log，再弹原生对话框，绝不无感知消失。
    install_panic_log_hook(default_data_dir());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    wait_for_previous_instance_if_updating();

    let mut builder = tauri::Builder::default();
    #[cfg(desktop)]
    {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }));
    }

    let run_result = builder
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            // 有界 UI 事件队列（丢最旧保最新）；配对/邀请状态同时
            // 在快照中，事件被淘汰 UI 也能恢复弹窗。
            let ev_tx = engine_event_queue();
            let ev_rx = ev_tx.clone();
            let options = EngineStartOptions::desktop_default();
            let engine = match tauri::async_runtime::block_on(async move {
                if let Ok(exe) = std::env::current_exe() {
                    cleanup_old_executable_async(exe);
                }
                BridgeEngine::start(options, ev_tx)
            }) {
                Ok(engine) => engine,
                Err(err) => {
                    // 不再 expect panic（窗口不可见、无感知）：落盘日志 +
                    // 原生错误弹窗，用户确认后退出。blocking_show 不能在
                    // 主线程调用，故起线程弹窗、确认后 exit(1)。
                    let log_path = write_startup_error(
                        &default_data_dir(),
                        "启动核心引擎失败",
                        &format!("{err:#}"),
                    );
                    tracing::error!("启动核心引擎失败: {err:#}（日志: {}）", log_path.display());
                    let app_handle = app.handle().clone();
                    let message = format!(
                        "LanBridge 启动失败：{err:#}\n\n错误已记录到：{}\n请检查端口占用/数据目录权限后重试。",
                        log_path.display()
                    );
                    std::thread::spawn(move || {
                        app_handle
                            .dialog()
                            .message(message)
                            .title("LanBridge 启动失败")
                            .blocking_show();
                        app_handle.exit(1);
                    });
                    return Ok(());
                }
            };

            app.manage(AppState {
                engine: engine.clone(),
                picked_dirs: Mutex::new(HashSet::new()),
            });
            app.manage(UpdateManager::new());

            let win_state_mgr = WindowStateManager::new(default_data_dir());
            app.manage(win_state_mgr.clone());
            if let Some(main_win) = app.get_webview_window("main") {
                apply_startup_window_state(&main_win, &win_state_mgr);
            }

            // 将核心引擎事件推送给前端，遇重要弹窗时主动唤起窗口
            let app_handle = app.handle().clone();
            let win_state_for_update = win_state_mgr.clone();
            tauri::async_runtime::spawn(async move {
                while let Some(ev) = ev_rx.pop_async().await {
                    if matches!(ev, EngineEvent::ExitForUpdate) {
                        win_state_for_update.flush_now();
                        app_handle.exit(0);
                        break;
                    }
                    if matches!(
                        ev,
                        EngineEvent::PairingRequest(_) | EngineEvent::IncomingFileOffer(_)
                    ) {
                        show_main_window(&app_handle);
                    }
                    let _ = app_handle.emit("bridge-event", &ev);
                }
            });

            // 系统托盘菜单
            let show_item = MenuItem::with_id(app, "show", "打开主界面", true, None::<&str>)?;
            let check_update_item =
                MenuItem::with_id(app, "check_update", "检查更新", true, None::<&str>)?;
            let release_item =
                MenuItem::with_id(app, "release", "紧急释放键鼠 (Ctrl+Alt+Esc)", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出 LanBridge", true, None::<&str>)?;
            let menu = MenuBuilder::new(app)
                .item(&show_item)
                .item(&check_update_item)
                .item(&release_item)
                .separator()
                .item(&quit_item)
                .build()?;

            let engine_for_menu = engine.clone();
            // 缺少默认图标时跳过托盘而不是 panic：主窗口仍可正常使用，
            // 只是没有托盘常驻入口（关闭窗口隐藏后需从任务栏/进程退出）。
            let Some(tray_icon) = app.default_window_icon().cloned() else {
                tracing::warn!("缺少默认窗口图标，跳过系统托盘创建");
                write_startup_error(
                    &default_data_dir(),
                    "托盘创建跳过",
                    "缺少默认窗口图标，主窗口功能不受影响",
                );
                return Ok(());
            };
            let _tray = TrayIconBuilder::with_id("main-tray")
                .icon(tray_icon)
                .tooltip("LanBridge — 局域网键鼠共享与文件互传")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                })
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "check_update" => {
                        show_main_window(app);
                        let _ = app.emit("tray-check-update", ());
                    }
                    "release" => {
                        let _ = engine_for_menu.emergency_release();
                    }
                    "quit" => {
                        if let Some(mgr) = app.try_state::<WindowStateManager>() {
                            mgr.flush_now();
                        }
                        engine_for_menu.shutdown();
                        app.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() != "main" {
                return;
            }
            match event {
                WindowEvent::Resized(physical_size) => {
                    if physical_size.width == 0
                        || physical_size.height == 0
                        || window.is_minimized().unwrap_or(false)
                        || !window.is_visible().unwrap_or(false)
                    {
                        return;
                    }
                    let is_max = window.is_maximized().unwrap_or(false);
                    let logical = if is_max {
                        None
                    } else {
                        let scale = window.scale_factor().unwrap_or(1.0).max(0.5);
                        let sz: LogicalSize<f64> = physical_size.to_logical(scale);
                        Some((sz.width, sz.height))
                    };
                    if let Some(mgr) = window.app_handle().try_state::<WindowStateManager>() {
                        mgr.record_resize(is_max, logical);
                    }
                }
                WindowEvent::ScaleFactorChanged { .. } => {
                    let app_handle = window.app_handle().clone();
                    tauri::async_runtime::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        if let (Some(win), Some(mgr)) = (
                            app_handle.get_webview_window("main"),
                            app_handle.try_state::<WindowStateManager>(),
                        ) {
                            ensure_window_fits_current_screen(&win, mgr.inner());
                        }
                    });
                }
                // 关闭主窗口时先同步落盘窗口状态，再最小化至系统托盘
                WindowEvent::CloseRequested { api, .. } => {
                    if let Some(mgr) = window.app_handle().try_state::<WindowStateManager>() {
                        mgr.flush_now();
                    }
                    api.prevent_close();
                    let _ = window.hide();
                }
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            connect_peer,
            disconnect_peer,
            respond_pairing,
            set_peer_edge,
            set_device_role,
            set_auto_connect_secondary,
            set_auto_switch_on_connect,
            set_default_save_dir,
            set_clipboard_sync,
            set_auto_paste_files,
            set_device_name,
            toggle_control_remote,
            emergency_release,
            release_focus_for_remote,
            send_files,
            push_app_update,
            accept_app_update,
            check_name_conflicts,
            accept_offer,
            reject_offer,
            cancel_transfer,
            clear_paste_cache,
            clear_clipboard_history,
            remove_trusted_peer,
            pick_directory,
            open_folder,
            get_update_status,
            check_update,
            download_update,
            apply_update,
            restart_as_admin,
        ])
        .run(tauri::generate_context!());
    // builder.run 返回 Err 时同样落盘 + stderr 后以非零码退出，
    // 不用 expect panic 把错误吞进不可见的 GUI 进程。
    if let Err(err) = run_result {
        let log_path =
            write_startup_error(&default_data_dir(), "运行 Tauri 应用失败", &err.to_string());
        eprintln!("LanBridge 运行失败: {err}（日志: {}）", log_path.display());
        std::process::exit(1);
    }
}

#[cfg(test)]
mod config_tests {
    //! 第四批工程口径的防回退测试：去管理员、严格 CSP、capabilities
    //! 最小权限。这些文件改回去不会有编译错误，只能靠测试锁住。

    #[test]
    fn manifest_requires_administrator_and_is_ascii() {
        let manifest = include_str!("../app.manifest");
        assert!(
            manifest.is_ascii(),
            "app.manifest 必须为纯 ASCII，避免 Windows rc.exe 转码导致并行配置 14001 错误"
        );
        assert!(manifest.contains(r#"level="requireAdministrator""#));
        assert!(!manifest.contains(r#"level="asInvoker""#));
        // Per-Monitor DPI v2 仍须保留（边缘检测坐标正确性）
        assert!(manifest.contains("PerMonitorV2"));
    }

    #[test]
    fn tauri_conf_has_strict_csp() {
        let conf = include_str!("../tauri.conf.json");
        assert!(!conf.contains(r#""csp": null"#));
        assert!(conf.contains("default-src 'self'"));
        assert!(conf.contains("script-src 'self'"));
        assert!(conf.contains("object-src 'none'"));
        // 生产 CSP 不得含 unsafe-eval；script-src 不得放行 unsafe-inline
        let csp_line = conf
            .lines()
            .find(|l| l.contains(r#""csp":"#))
            .expect("tauri.conf.json 应含 csp");
        assert!(!csp_line.contains("unsafe-eval"));
        assert!(!csp_line.contains("script-src 'self' 'unsafe-inline'"));
    }

    #[test]
    fn capabilities_are_least_privilege() {
        let caps = include_str!("../capabilities/default.json");
        // 不再使用全集权限
        assert!(!caps.contains("core:default"));
        assert!(!caps.contains("dialog:default"));
        assert!(!caps.contains("core:window:default"));
        assert!(!caps.contains("core:event:default"));
        // UI 实际需要的最小集合仍在
        for needed in [
            "core:event:allow-listen",
            "core:window:allow-start-dragging",
            "core:window:allow-minimize",
            "core:window:allow-toggle-maximize",
            "core:window:allow-close",
            "dialog:allow-open",
        ] {
            assert!(caps.contains(needed), "capabilities 缺少 {needed}");
        }
    }
}
