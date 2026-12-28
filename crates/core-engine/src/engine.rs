use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use lan_bridge_platform_api::{
    clipboard_content_hash, point_on_edge, BoundedQueue, CaptureEvent, ClipboardBackend,
    ClipboardContent, ClipboardUpdate, InputCapture, InputInjector, ModifierLockState,
    OverflowPolicy, PressedInputState, PushOutcome, ScreenTopology,
};
use lan_bridge_protocol::{
    derive_pairing_code, ensure_identity, join_transfer_id, offer_chunk_ranges,
    offer_needs_chunking, peer_cert_fingerprint, read_frame, validate_transfer_id, write_frame,
    write_frame_no_flush, ClipboardSyncPayload, ControlMessage, Edge, InputEvent, OsKind,
    TlsIdentity, TransferMode, UpdateOfferMeta, PROTOCOL_VERSION,
};
use rand::RngCore;
use rustls::pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{channel, Sender};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::config::{local_lan_ips, AppConfig, TrustedPeer, DEFAULT_CONTROL_PORT};
use crate::create_platform_backends;
use crate::discovery::{DiscoveredPeer, DiscoveryService};
use crate::ipc_validation::{is_lan_ip, sanitize_peer_name, validate_id, MIN_CONNECT_PORT};
use crate::self_update::{
    build_update_offer_meta, dir_is_writable, sibling_with_suffix, spawn_restarted_exe,
    swap_executable, validate_update_offer_meta, validate_windows_exe, verify_update_package,
};
use crate::transfer::{
    cleanup_old_paste_cache, clear_dir_contents, pull_transfer, run_transfer_server,
    scan_paths_to_entries, validate_offer_manifest, OfferAssembly, PullTransferParams,
    TransferRegistry, MAX_OFFER_ENTRIES, MAX_OFFER_TOTAL_BYTES,
};
use crate::types::{
    offer_ttl, ActiveOfferMeta, BridgeSnapshot, ClipboardHistoryItem, ConnectedPeerInfo,
    ControlMode, DeviceRole, EngineEvent, FileConflictPolicy, IncomingOfferContext, LogEntry,
    PairingPrompt, PendingFileOffer, RemoteClipboardFileNotice, TransferDirection,
    TransferProgressEvent, TransferStatus,
};

const MAX_LOGS: usize = 200;
/// 传输记录保留上限：长驻进程里记录与快照不能无界增长。
const MAX_TRANSFER_RECORDS: usize = 100;
const MAX_CLIP_HISTORY: usize = 50;
/// 心跳超时：1s 一次心跳，容忍约 5 次丢失。二次审查结论：原 3s
/// 在 Wi-Fi 漫游/频段切换、系统短暂卡顿（杀毒扫描、休眠唤醒）时
/// 容易误断已配对会话并触发退避重连；6s 仍能在半开连接时及时
/// 释放键鼠与光标（读空闲超时 15s 为第二道防线）。
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(6);
/// 控制通道并发连接上限（防连接洪泛）
const MAX_CONTROL_CONNECTIONS: usize = 8;
/// TCP 连接 / TLS 握手 / Hello 交换超时
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 剪贴板接收上限（与发送端一致）：文本 2 MiB、图片 16 MiB，超限拒绝且不动本地剪贴板
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CLIPBOARD_IMAGE_BYTES: usize = 16 * 1024 * 1024;
/// 待确认文件邀请上限（防弹窗/offer 刷屏占内存）
const MAX_INCOMING_OFFERS: usize = 8;
/// 用户拒绝配对后，同指纹设备再次弹窗的冷却时间（防配对疲劳攻击）
const PAIRING_REJECT_COOLDOWN: Duration = Duration::from_secs(120);
/// 配对弹窗频率上限：5 分钟内同一指纹最多弹 3 次，超出进入冷却
const PAIRING_PROMPT_WINDOW: Duration = Duration::from_secs(300);
const PAIRING_PROMPT_MAX_IN_WINDOW: usize = 3;
/// 全链路有界通道容量：内部事件队列（输入可淘汰、控制背压不丢）
const INTERNAL_QUEUE_CAP: usize = 1024;
/// UI 事件队列（丢最旧保最新；配对/邀请状态同时进快照，不怕丢事件）
const EVENT_QUEUE_CAP: usize = 512;
/// 会话出站队列（输入可淘汰，控制消息满时拒绝并触发断开收敛）
const OUTBOUND_QUEUE_CAP: usize = 512;
/// 命令通道容量
const COMMAND_CHANNEL_CAP: usize = 64;
/// 控制流写入超时：对端停止读取时写任务不能无限阻塞占住会话
const CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// 控制流读空闲超时：心跳 1s 一次，15s 无任何帧视为半开连接直接断开
const CONTROL_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// 输入事件过期阈值：积压超过此时长的移动/按下事件丢弃，不整批重放；
/// 抬起事件永不过期（丢了会卡键）。
const INPUT_STALE_AFTER: Duration = Duration::from_millis(750);
/// offer 分片组装上限与超时（防半成品组装占内存）
const MAX_PENDING_ASSEMBLIES: usize = 4;
const ASSEMBLY_TTL: Duration = Duration::from_secs(120);
/// 同类 toast 限频间隔（指纹不符/协议不兼容等重复失败不刷屏）
const TOAST_RATE_LIMIT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct EngineStartOptions {
    pub data_dir: PathBuf,
    pub enable_hooks: bool,
    pub enable_clipboard: bool,
    pub enable_mdns: bool,
}

impl EngineStartOptions {
    pub fn desktop_default() -> Self {
        Self {
            data_dir: crate::config::default_data_dir(),
            enable_hooks: true,
            enable_clipboard: true,
            enable_mdns: true,
        }
    }
}

enum EngineCommand {
    GetSnapshot(tokio::sync::oneshot::Sender<BridgeSnapshot>),
    ConnectPeer {
        ip: String,
        port: u16,
    },
    DisconnectPeer,
    RespondPairing {
        accept: bool,
        /// 必须与当前待确认配对请求绑定的设备一致，防止确认被串到别的设备上
        device_id: String,
        pairing_code: String,
    },
    SetPeerEdge(Edge),
    SetDeviceRole(DeviceRole),
    SetAutoConnectSecondary(bool),
    SetAutoSwitchOnConnect(bool),
    SetDefaultSaveDir(PathBuf),
    SetClipboardSyncEnabled(bool),
    SetAutoPasteFilesEnabled(bool),
    SetDeviceName(String),
    ToggleControlRemote,
    EmergencyRelease,
    SendFiles {
        paths: Vec<PathBuf>,
    },
    SendAppUpdate {
        exe_path: Option<PathBuf>,
    },
    AcceptOffer {
        transfer_id: String,
        save_dir: PathBuf,
        conflict_policy: FileConflictPolicy,
    },
    AcceptAppUpdate {
        transfer_id: String,
    },
    RejectOffer {
        transfer_id: String,
    },
    CancelTransfer {
        transfer_id: String,
    },
    ClearPasteCache(tokio::sync::oneshot::Sender<u64>),
    ClearClipboardHistory,
    RemoveTrustedPeer(String),
    Shutdown,
}

/// 会话出站队列：(入队时刻, 消息)，写任务据此丢弃过期输入。
type OutboundQueue = BoundedQueue<(Instant, ControlMessage)>;
/// 引擎内部事件队列（有界，见 INTERNAL_QUEUE_CAP 策略说明）。
type InternalQueue = BoundedQueue<InternalEvent>;

struct ActivePeerSession {
    info: ConnectedPeerInfo,
    remote_ip: String,
    tx: Arc<OutboundQueue>,
    /// 统一关流令牌：断开/拒绝/超时/替换等所有路径都取消它，
    /// run_peer_stream 据此关读写半部，不留僵尸流。
    close: CancellationToken,
    local_approved: bool,
    remote_approved: bool,
    last_heartbeat: Instant,
    session_id: u64,
}

enum PeerWireEvent {
    Connected {
        session_id: u64,
        remote_ip: String,
        remote_port: u16,
        observed_fp: Option<String>,
        hello: ControlMessage,
        tx: Arc<OutboundQueue>,
        close: CancellationToken,
    },
    Message {
        session_id: u64,
        msg: ControlMessage,
        received_at: Instant,
    },
    Disconnected {
        session_id: u64,
        reason: String,
    },
}

/// 剪贴板写入任务（专用工作线程执行解码/编码，不占引擎线程）
struct ClipboardWriteJob {
    content: ClipboardContent,
    kind: &'static str,
    preview: String,
    /// 与此哈希相同则跳过写入（自己刚发出的内容被对端回声回来）
    skip_if_hash: Option<[u8; 32]>,
    purpose: ClipboardWritePurpose,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClipboardWritePurpose {
    SyncFromRemote,
    PasteFiles,
}

/// 大目录 offer 分片组装中的待完成邀请
struct PendingAssembly {
    kind: AssemblyKind,
    assembly: OfferAssembly,
    token: String,
    transfer_port: u16,
    mode: TransferMode,
    top_level_names: Vec<String>,
    total_bytes: u64,
    update_meta: Option<UpdateOfferMeta>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AssemblyKind {
    FileOffer,
    ClipboardFiles,
}

enum InternalEvent {
    Command(EngineCommand),
    Capture(CaptureEvent),
    Clipboard(ClipboardUpdate),
    Peer(PeerWireEvent),
    Discovered(Vec<DiscoveredPeer>),
    TransferProgress(TransferProgressEvent),
    ScanFinishedForSend {
        transfer_id: String,
        mode: TransferMode,
        result: Result<(
            Vec<String>,
            Vec<lan_bridge_protocol::FileEntryMeta>,
            HashMap<String, PathBuf>,
            u64,
        )>,
    },
    ScanFinishedForClipboard {
        result: Result<(
            Vec<String>,
            Vec<lan_bridge_protocol::FileEntryMeta>,
            HashMap<String, PathBuf>,
            u64,
        )>,
    },
    PastePullDone {
        transfer_id: String,
        result: Result<Vec<PathBuf>>,
    },
    ClipboardWriteDone {
        kind: &'static str,
        preview: String,
        hash: Option<[u8; 32]>,
        purpose: ClipboardWritePurpose,
        /// Ok(true)=已写入，Ok(false)=回声跳过，Err=失败原因
        result: std::result::Result<bool, String>,
    },
    TriggerPaste,
    AppUpdatePulled {
        transfer_id: String,
        tmp_root: PathBuf,
        update_meta: UpdateOfferMeta,
        result: Result<Vec<PathBuf>>,
    },
    Tick,
}

#[derive(Clone)]
pub struct EngineHandle {
    cmd_tx: Sender<EngineCommand>,
}

impl EngineHandle {
    fn try_send_cmd(&self, cmd: EngineCommand) -> Result<()> {
        self.cmd_tx.try_send(cmd).map_err(|e| match e {
            tokio::sync::mpsc::error::TrySendError::Full(_) => {
                anyhow!("核心引擎繁忙，请稍后重试")
            }
            tokio::sync::mpsc::error::TrySendError::Closed(_) => anyhow!("核心引擎未运行"),
        })
    }
}

impl EngineHandle {
    pub async fn snapshot(&self) -> Result<BridgeSnapshot> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(EngineCommand::GetSnapshot(tx))
            .await
            .map_err(|_| anyhow!("核心引擎未运行"))?;
        Ok(rx.await?)
    }

    pub fn connect_peer(&self, ip: String, port: u16) -> Result<()> {
        self.try_send_cmd(EngineCommand::ConnectPeer { ip, port })
    }

    pub fn disconnect_peer(&self) -> Result<()> {
        self.try_send_cmd(EngineCommand::DisconnectPeer)
    }

    pub fn respond_pairing(
        &self,
        accept: bool,
        device_id: String,
        pairing_code: String,
    ) -> Result<()> {
        self.try_send_cmd(EngineCommand::RespondPairing {
            accept,
            device_id,
            pairing_code,
        })
    }

    pub fn set_peer_edge(&self, edge: Edge) -> Result<()> {
        self.try_send_cmd(EngineCommand::SetPeerEdge(edge))
    }

    pub fn set_device_role(&self, role: DeviceRole) -> Result<()> {
        self.try_send_cmd(EngineCommand::SetDeviceRole(role))
    }

    pub fn set_auto_connect_secondary(&self, enabled: bool) -> Result<()> {
        self.try_send_cmd(EngineCommand::SetAutoConnectSecondary(enabled))
    }

    pub fn set_auto_switch_on_connect(&self, enabled: bool) -> Result<()> {
        self.try_send_cmd(EngineCommand::SetAutoSwitchOnConnect(enabled))
    }

    pub fn set_default_save_dir(&self, dir: PathBuf) -> Result<()> {
        self.try_send_cmd(EngineCommand::SetDefaultSaveDir(dir))
    }

    pub fn set_clipboard_sync_enabled(&self, enabled: bool) -> Result<()> {
        self.try_send_cmd(EngineCommand::SetClipboardSyncEnabled(enabled))
    }

    pub fn set_auto_paste_files_enabled(&self, enabled: bool) -> Result<()> {
        self.try_send_cmd(EngineCommand::SetAutoPasteFilesEnabled(enabled))
    }

    pub fn set_device_name(&self, name: String) -> Result<()> {
        self.try_send_cmd(EngineCommand::SetDeviceName(name))
    }

    pub fn toggle_control_remote(&self) -> Result<()> {
        self.try_send_cmd(EngineCommand::ToggleControlRemote)
    }

    pub fn emergency_release(&self) -> Result<()> {
        self.try_send_cmd(EngineCommand::EmergencyRelease)
    }

    pub fn send_files(&self, paths: Vec<PathBuf>) -> Result<()> {
        self.try_send_cmd(EngineCommand::SendFiles { paths })
    }

    pub fn send_app_update(&self, exe_path: Option<PathBuf>) -> Result<()> {
        self.try_send_cmd(EngineCommand::SendAppUpdate { exe_path })
    }

    pub fn accept_app_update(&self, transfer_id: String) -> Result<()> {
        self.try_send_cmd(EngineCommand::AcceptAppUpdate { transfer_id })
    }

    pub fn accept_offer(
        &self,
        transfer_id: String,
        save_dir: PathBuf,
        conflict_policy: FileConflictPolicy,
    ) -> Result<()> {
        self.try_send_cmd(EngineCommand::AcceptOffer {
            transfer_id,
            save_dir,
            conflict_policy,
        })
    }

    pub fn reject_offer(&self, transfer_id: String) -> Result<()> {
        self.try_send_cmd(EngineCommand::RejectOffer { transfer_id })
    }

    pub fn cancel_transfer(&self, transfer_id: String) -> Result<()> {
        self.try_send_cmd(EngineCommand::CancelTransfer { transfer_id })
    }

    pub async fn clear_paste_cache(&self) -> Result<u64> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(EngineCommand::ClearPasteCache(tx))
            .await
            .map_err(|_| anyhow!("核心引擎未运行"))?;
        Ok(rx.await?)
    }

    pub fn clear_clipboard_history(&self) -> Result<()> {
        self.try_send_cmd(EngineCommand::ClearClipboardHistory)
    }

    pub fn remove_trusted_peer(&self, device_id: String) -> Result<()> {
        self.try_send_cmd(EngineCommand::RemoveTrustedPeer(device_id))
    }

    pub fn shutdown(&self) {
        let _ = self.cmd_tx.try_send(EngineCommand::Shutdown);
    }
}

pub struct BridgeEngine;

impl BridgeEngine {
    /// 启动引擎。event_tx 为有界 UI 事件队列（丢最旧保最新）；
    /// 配对/邀请等关键状态同时包含在快照中，事件被淘汰也能恢复。
    pub fn start(
        options: EngineStartOptions,
        event_tx: Arc<BoundedQueue<EngineEvent>>,
    ) -> Result<EngineHandle> {
        let data_dir = options.data_dir.clone();
        let config = AppConfig::load_or_create(&data_dir)?;
        let identity = ensure_identity(&data_dir)?;
        let paste_cache_dir = data_dir.join("paste_cache");
        let _ = std::fs::create_dir_all(&paste_cache_dir);
        cleanup_old_paste_cache(&paste_cache_dir, 24);

        let (cmd_tx, mut cmd_rx) = channel::<EngineCommand>(COMMAND_CHANNEL_CAP);
        let int_tx = Arc::new(BoundedQueue::new(
            INTERNAL_QUEUE_CAP,
            OverflowPolicy::Reject,
        ));

        // 转发外部命令：命令不丢弃，队列满时背压等待
        let int_tx_cmd = int_tx.clone();
        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                let outcome = int_tx_cmd
                    .push_wait(InternalEvent::Command(cmd), internal_event_droppable)
                    .await;
                if matches!(outcome, PushOutcome::Closed(_)) {
                    break;
                }
            }
        });

        // 1 秒心跳定时器：Tick 可丢弃/合并，队列满时跳过本次
        let int_tx_tick = int_tx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                interval.tick().await;
                match int_tx_tick.push_evicting(InternalEvent::Tick, internal_event_droppable) {
                    PushOutcome::Closed(_) => break,
                    _ => {}
                }
            }
        });

        let state = EngineState::new(
            data_dir,
            paste_cache_dir,
            config,
            identity,
            options,
            event_tx,
            int_tx,
        )?;

        tokio::spawn(async move {
            state.run().await;
        });

        Ok(EngineHandle { cmd_tx })
    }
}

/// 创建 UI 事件队列（app 层与引擎共用同一有界队列）。
pub fn engine_event_queue() -> Arc<BoundedQueue<EngineEvent>> {
    Arc::new(BoundedQueue::new(
        EVENT_QUEUE_CAP,
        OverflowPolicy::DropOldest,
    ))
}

/// 内部事件是否可淘汰：过期输入移动/滚轮、传输进度、Tick、发现列表
/// 都可被更新的事件顶掉；命令/控制/结果类永不淘汰。
fn internal_event_droppable(ev: &InternalEvent) -> bool {
    match ev {
        InternalEvent::Tick | InternalEvent::Discovered(_) | InternalEvent::TransferProgress(_) => {
            true
        }
        InternalEvent::Capture(CaptureEvent::Input(
            InputEvent::MouseMoveRelative { .. } | InputEvent::MouseWheel { .. },
        )) => true,
        InternalEvent::Peer(PeerWireEvent::Message { msg, .. }) => matches!(
            msg,
            ControlMessage::Input(
                InputEvent::MouseMoveRelative { .. } | InputEvent::MouseWheel { .. }
            )
        ),
        _ => false,
    }
}

struct EngineState {
    data_dir: PathBuf,
    paste_cache_dir: PathBuf,
    config: AppConfig,
    identity: TlsIdentity,
    options: EngineStartOptions,
    event_tx: Arc<BoundedQueue<EngineEvent>>,
    int_tx: Arc<InternalQueue>,
    registry: TransferRegistry,
    screen: Box<dyn ScreenTopology>,
    capture: Box<dyn InputCapture>,
    injector: Box<dyn InputInjector>,
    clipboard: Arc<dyn ClipboardBackend>,
    /// 剪贴板写入工作线程通道（有界；满时引擎保留最新待写任务）
    clip_write_tx: Sender<ClipboardWriteJob>,
    pending_clip_write: Option<ClipboardWriteJob>,
    _discovery: Option<DiscoveryService>,
    control_mode: ControlMode,
    controlled_entry_edge: Option<Edge>,
    session: Option<ActivePeerSession>,
    /// 当前待用户确认的配对请求（绑定 device_id + 配对码），新请求不得覆盖它
    pending_pairing: Option<PairingPrompt>,
    /// 配对防疲劳：指纹 -> 冷却截止时刻（拒绝后/弹窗过频时写入）
    pairing_cooldown_until: HashMap<String, Instant>,
    /// 配对弹窗历史：指纹 -> 最近弹窗时刻队列
    pairing_prompt_history: HashMap<String, VecDeque<Instant>>,
    last_pairing_prompt_sent_at: Option<Instant>,
    last_unpaired_reject_log_at: Option<Instant>,
    next_session_id: u64,
    heartbeat_seq: u64,
    /// 快照序号：每次生成快照递增，前端丢弃旧序号快照（启动竞态防护）
    snapshot_seq: AtomicU64,
    discovered_peers: Vec<DiscoveredPeer>,
    incoming_offers: HashMap<String, IncomingOfferContext>,
    pending_assemblies: HashMap<String, PendingAssembly>,
    pending_remote_paste: Option<IncomingOfferContext>,
    transfers: HashMap<String, TransferProgressEvent>,
    transfer_order: VecDeque<String>,
    clipboard_history: VecDeque<ClipboardHistoryItem>,
    logs: VecDeque<LogEntry>,
    last_sent_clip_preview: Option<String>,
    /// 最近发往对端的剪贴板内容哈希（对端回声回来时识别并丢弃）
    last_sent_clip_hash: Option<[u8; 32]>,
    /// 最近应用到本机的对端剪贴板哈希（本机监听回声时识别并丢弃）
    last_applied_clip_hash: Option<[u8; 32]>,
    /// 主控端已发送到对端且未抬起的键/鼠标键（KeyUp 丢失补救依据）
    remote_pressed: PressedInputState,
    /// 有抬起事件发送失败：下次配对/切入时先发 ReleaseAllInputs 全释放
    pending_release_all: bool,
    last_toggle_at: Option<Instant>,
    last_stale_input_log_at: Option<Instant>,
    last_inject_err_at: Option<Instant>,
    last_hidden_cursor_warn_at: Option<Instant>,
    auto_connect_paused: bool,
    last_auto_connect_try: Option<Instant>,
    /// 自动重连退避：失败后下次尝试时刻（指纹不符等不再每 5 秒刷）
    reconnect_backoff: ReconnectBackoff,
    next_auto_connect_at: Option<Instant>,
    /// 同类 toast 限频：key -> 上次发送时刻
    toast_last_sent: HashMap<&'static str, Instant>,
    outbound_target_port: HashMap<u64, u16>,
    /// 正在进行的出站连接 session_id（防重复并发连接）
    outbound_in_progress: std::collections::HashSet<u64>,
    shutdown_token: CancellationToken,
}

impl EngineState {
    fn new(
        data_dir: PathBuf,
        paste_cache_dir: PathBuf,
        config: AppConfig,
        identity: TlsIdentity,
        options: EngineStartOptions,
        event_tx: Arc<BoundedQueue<EngineEvent>>,
        int_tx: Arc<InternalQueue>,
    ) -> Result<Self> {
        let (screen, mut capture, injector, mut clipboard_box) = create_platform_backends();

        // 剪贴板监听在 Arc 化之前启动（start_watch 需要 &mut）
        if options.enable_clipboard {
            let (clip_tx, mut clip_rx) = channel::<ClipboardUpdate>(8);
            if let Err(e) = clipboard_box.start_watch(clip_tx) {
                tracing::warn!("启动剪贴板监听失败: {e}");
            } else {
                let itx = int_tx.clone();
                tokio::spawn(async move {
                    while let Some(mut update) = clip_rx.recv().await {
                        // 剪贴板只保最新：积压的旧内容直接丢弃
                        while let Ok(newer) = clip_rx.try_recv() {
                            update = newer;
                        }
                        let outcome = itx
                            .push_wait(InternalEvent::Clipboard(update), internal_event_droppable)
                            .await;
                        if matches!(outcome, PushOutcome::Closed(_)) {
                            break;
                        }
                    }
                });
            }
        }
        let clipboard: Arc<dyn ClipboardBackend> = Arc::from(clipboard_box);

        // 剪贴板写入工作线程：图片解码/编码（16MB 级）不在引擎线程做。
        // 有界通道串行执行，避免多次写入乱序覆盖。
        let (clip_write_tx, mut clip_write_rx) = channel::<ClipboardWriteJob>(4);
        {
            let clipboard = clipboard.clone();
            let itx = int_tx.clone();
            tokio::spawn(async move {
                while let Some(job) = clip_write_rx.recv().await {
                    let clipboard = clipboard.clone();
                    let result = tokio::task::spawn_blocking(move || {
                        let hash = clipboard_content_hash(&job.content);
                        if job.skip_if_hash == Some(hash) {
                            return (Some(hash), Ok(false));
                        }
                        match clipboard.write(&job.content) {
                            Ok(()) => (Some(hash), Ok(true)),
                            Err(e) => (Some(hash), Err(e.to_string())),
                        }
                    })
                    .await
                    .unwrap_or_else(|e| (None, Err(format!("剪贴板写入线程异常: {e}"))));
                    let outcome = itx
                        .push_wait(
                            InternalEvent::ClipboardWriteDone {
                                kind: job.kind,
                                preview: job.preview,
                                hash: result.0,
                                purpose: job.purpose,
                                result: result.1,
                            },
                            internal_event_droppable,
                        )
                        .await;
                    if matches!(outcome, PushOutcome::Closed(_)) {
                        break;
                    }
                }
            });
        }

        if options.enable_hooks {
            let (cap_tx, mut cap_rx) = channel::<CaptureEvent>(512);
            if let Err(e) = capture.start(cap_tx) {
                tracing::warn!("启动键鼠 Hook 失败: {e}");
            } else {
                let itx = int_tx.clone();
                tokio::spawn(async move {
                    while let Some(first) = cap_rx.recv().await {
                        // 批量合并积压的鼠标移动（保最新位置增量），
                        // 离散事件（按键/热键）不合并、不丢弃。
                        let mut batch = vec![first];
                        while batch.len() < 256 {
                            match cap_rx.try_recv() {
                                Ok(ev) => batch.push(ev),
                                Err(_) => break,
                            }
                        }
                        for ev in coalesce_capture_events(batch) {
                            let droppable = matches!(
                                ev,
                                CaptureEvent::Input(
                                    InputEvent::MouseMoveRelative { .. }
                                        | InputEvent::MouseWheel { .. }
                                )
                            );
                            if droppable {
                                // 移动事件：满时淘汰旧移动，实在挤不进就丢本次
                                match itx.push_evicting(
                                    InternalEvent::Capture(ev),
                                    internal_event_droppable,
                                ) {
                                    PushOutcome::Closed(_) => return,
                                    _ => {}
                                }
                            } else {
                                // 离散事件不丢：背压等待（上限 5s，超时说明引擎 wedged）
                                let outcome = itx
                                    .push_wait_timeout(
                                        InternalEvent::Capture(ev),
                                        internal_event_droppable,
                                        Duration::from_secs(5),
                                    )
                                    .await;
                                if matches!(outcome, PushOutcome::Closed(_)) {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        }

        let discovery = if options.enable_mdns {
            let (disc_tx, mut disc_rx) = channel::<Vec<DiscoveredPeer>>(4);
            let svc = DiscoveryService::start(
                config.device_id.clone(),
                config.device_name.clone(),
                OsKind::current(),
                config.role,
                config.control_port,
                config.transfer_port,
                identity.fingerprint.clone(),
                disc_tx,
            );
            let itx = int_tx.clone();
            tokio::spawn(async move {
                while let Some(mut list) = disc_rx.recv().await {
                    // 只保留最新发现列表，旧列表直接丢弃
                    while let Ok(newer) = disc_rx.try_recv() {
                        list = newer;
                    }
                    match itx
                        .push_evicting(InternalEvent::Discovered(list), internal_event_droppable)
                    {
                        PushOutcome::Closed(_) => break,
                        _ => {}
                    }
                }
            });
            svc
        } else {
            None
        };

        Ok(Self {
            data_dir,
            paste_cache_dir,
            config,
            identity,
            options,
            event_tx,
            int_tx,
            registry: TransferRegistry::new(),
            screen,
            capture,
            injector,
            clipboard,
            clip_write_tx,
            pending_clip_write: None,
            _discovery: discovery,
            control_mode: ControlMode::Local,
            controlled_entry_edge: None,
            session: None,
            pending_pairing: None,
            pairing_cooldown_until: HashMap::new(),
            pairing_prompt_history: HashMap::new(),
            last_pairing_prompt_sent_at: None,
            last_unpaired_reject_log_at: None,
            next_session_id: 1,
            heartbeat_seq: 0,
            snapshot_seq: AtomicU64::new(0),
            discovered_peers: Vec::new(),
            incoming_offers: HashMap::new(),
            pending_assemblies: HashMap::new(),
            pending_remote_paste: None,
            transfers: HashMap::new(),
            transfer_order: VecDeque::new(),
            clipboard_history: VecDeque::new(),
            logs: VecDeque::new(),
            last_sent_clip_preview: None,
            last_sent_clip_hash: None,
            last_applied_clip_hash: None,
            remote_pressed: PressedInputState::new(),
            pending_release_all: false,
            last_toggle_at: None,
            last_stale_input_log_at: None,
            last_inject_err_at: None,
            last_hidden_cursor_warn_at: None,
            auto_connect_paused: false,
            last_auto_connect_try: None,
            reconnect_backoff: ReconnectBackoff::new(),
            next_auto_connect_at: None,
            toast_last_sent: HashMap::new(),
            outbound_target_port: HashMap::new(),
            outbound_in_progress: std::collections::HashSet::new(),
            shutdown_token: CancellationToken::new(),
        })
    }

    async fn run(mut self) {
        // 启动文件数据通道服务端（支持热重启交接期短暂端口重试）
        let transfer_addr = format!("0.0.0.0:{}", self.config.transfer_port);
        match bind_with_retry(&transfer_addr).await {
            Ok(listener) => {
                let actual_port = listener
                    .local_addr()
                    .map(|a| a.port())
                    .unwrap_or(self.config.transfer_port);
                self.config.transfer_port = actual_port;
                let acceptor = TlsAcceptor::from(self.identity.server_config.clone());
                let registry = self.registry.clone();
                let shutdown = self.shutdown_token.clone();
                let itx = self.int_tx.clone();
                tokio::spawn(run_transfer_server(
                    listener,
                    acceptor,
                    registry,
                    shutdown,
                    move |ev| {
                        // 进度可淘汰旧进度，永不阻塞文件通道线程
                        let _ = itx.push_evicting(
                            InternalEvent::TransferProgress(ev),
                            internal_event_droppable,
                        );
                    },
                ));
                self.push_log("info", format!("文件通道已监听在 {actual_port}"));
            }
            Err(e) => {
                self.push_log("error", format!("文件通道监听失败 ({transfer_addr}): {e}"));
            }
        }

        // 启动控制与输入通道服务端
        let control_addr = format!("0.0.0.0:{}", self.config.control_port);
        match bind_with_retry(&control_addr).await {
            Ok(listener) => {
                let actual_port = listener
                    .local_addr()
                    .map(|a| a.port())
                    .unwrap_or(self.config.control_port);
                self.config.control_port = actual_port;
                let acceptor = TlsAcceptor::from(self.identity.server_config.clone());
                let itx = self.int_tx.clone();
                let shutdown = self.shutdown_token.clone();
                let local_hello = self.build_hello();
                let session_counter = Arc::new(Mutex::new(1000u64));
                // 并发连接上限：超限直接丢弃，防连接洪泛
                let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONTROL_CONNECTIONS));
                tokio::spawn(async move {
                    loop {
                        let accepted = tokio::select! {
                            _ = shutdown.cancelled() => break,
                            res = listener.accept() => res,
                        };
                        let Ok((tcp, peer_addr)) = accepted else {
                            break;
                        };
                        let Ok(permit) = permits.clone().try_acquire_owned() else {
                            tracing::warn!("控制通道连接数已达上限，拒绝 {peer_addr}");
                            drop(tcp);
                            continue;
                        };
                        let _ = tcp.set_nodelay(true);
                        let sid = {
                            let mut g = session_counter.lock().unwrap();
                            *g += 1;
                            *g
                        };
                        let acceptor = acceptor.clone();
                        let itx = itx.clone();
                        let hello = local_hello.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            // 握手超时：半开/慢速连接不能长期占名额
                            let accepted =
                                tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await;
                            match accepted {
                                Ok(Ok(tls)) => {
                                    // 身份只认握手客户端证书指纹（双向 mTLS）
                                    let peer_fp =
                                        peer_cert_fingerprint(tls.get_ref().1.peer_certificates());
                                    run_peer_stream(
                                        sid,
                                        tokio_rustls::TlsStream::Server(tls),
                                        peer_addr.ip().to_string(),
                                        peer_addr.port(),
                                        peer_fp,
                                        hello,
                                        itx,
                                    )
                                    .await;
                                }
                                Ok(Err(e)) => {
                                    tracing::warn!("控制通道 TLS 握手失败: {e}");
                                }
                                Err(_) => {
                                    tracing::warn!("控制通道 TLS 握手超时: {peer_addr}");
                                }
                            }
                        });
                    }
                });
                self.push_log("info", format!("控制通道已监听在 {actual_port}"));
            }
            Err(e) => {
                self.push_log("error", format!("控制通道监听失败 ({control_addr}): {e}"));
            }
        }

        if self.options.enable_hooks {
            self.capture.set_target_edge(Some(self.config.peer_edge));
        }

        if self.options.enable_hooks && !self.screen.is_elevated() {
            self.push_log(
                "warn",
                "当前为普通权限：无法控制以管理员身份运行的窗口（如需请右键管理员启动）"
                    .to_string(),
            );
        }

        self.emit_snapshot();

        while let Some(first) = self.int_tx.pop_async().await {
            let mut batch = vec![first];
            batch.extend(self.int_tx.drain_batch(63));
            for ev in coalesce_internal_events(batch) {
                if self.process_internal_event(ev).await {
                    return;
                }
            }
        }
    }

    async fn process_internal_event(&mut self, ev: InternalEvent) -> bool {
        match ev {
            InternalEvent::Command(EngineCommand::Shutdown) => {
                self.teardown_session("程序退出", None);
                self.shutdown_token.cancel();
                self.capture.stop();
                self.clipboard.stop();
                self.int_tx.close();
                return true;
            }
            InternalEvent::Command(cmd) => self.handle_command(cmd).await,
            InternalEvent::Capture(cap) => self.handle_capture_event(cap),
            InternalEvent::Clipboard(content) => self.handle_local_clipboard(content),
            InternalEvent::Peer(pev) => self.handle_peer_event(pev),
            InternalEvent::Discovered(list) => {
                self.discovered_peers = list;
                self.emit_snapshot();
                self.maybe_auto_connect_secondary();
            }
            InternalEvent::TransferProgress(ev) => self.record_transfer(ev),
            InternalEvent::ScanFinishedForSend {
                transfer_id,
                mode,
                result,
            } => {
                self.finish_scan_for_send(transfer_id, mode, result).await;
            }
            InternalEvent::ScanFinishedForClipboard { result } => {
                self.finish_scan_for_clipboard(result).await;
            }
            InternalEvent::PastePullDone {
                transfer_id,
                result,
            } => {
                self.finish_paste_pull(transfer_id, result);
            }
            InternalEvent::ClipboardWriteDone {
                kind,
                preview,
                hash,
                purpose,
                result,
            } => {
                self.finish_clipboard_write(kind, preview, hash, purpose, result);
            }
            InternalEvent::TriggerPaste => {
                if let Err(e) = self.injector.trigger_paste() {
                    self.toast(
                        "warn",
                        format!("文件已拉取到剪贴板，请再按一次 Ctrl+V（{e}）"),
                    );
                } else {
                    self.toast("success", "跨机文件已粘贴完成");
                }
            }
            InternalEvent::AppUpdatePulled {
                transfer_id,
                tmp_root,
                update_meta,
                result,
            } => {
                if self
                    .finish_app_update_pull(transfer_id, tmp_root, update_meta, result)
                    .await
                {
                    return true;
                }
            }
            InternalEvent::Tick => self.handle_tick(),
        }
        false
    }

    fn build_hello(&self) -> ControlMessage {
        // Hello 只带展示标签；身份由 TLS 握手证书证明，不自报指纹/信任状态
        ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            device_id: self.config.device_id.clone(),
            device_name: self.config.device_name.clone(),
            os: OsKind::current(),
            transfer_port: self.config.transfer_port,
        }
    }

    /// 断开/取消信任时立即失效绑定该设备指纹的全部 outgoing offer 令牌。
    fn invalidate_offers_for_peer(&self, cert_fingerprint: &str) {
        let registry = self.registry.clone();
        let fp = cert_fingerprint.to_string();
        tokio::spawn(async move {
            let removed = registry.remove_offers_for_peer(&fp).await;
            if removed > 0 {
                tracing::info!("已失效 {removed} 个绑定已断开设备的传输令牌");
            }
        });
    }

    fn emit_snapshot(&self) {
        let _ = self.event_tx.push(EngineEvent::Snapshot(self.snapshot()));
    }

    fn snapshot(&self) -> BridgeSnapshot {
        let transfers: Vec<TransferProgressEvent> = self
            .transfer_order
            .iter()
            .filter_map(|id| self.transfers.get(id).cloned())
            .collect();
        let remote_clipboard_files =
            self.pending_remote_paste
                .as_ref()
                .map(|ctx| RemoteClipboardFileNotice {
                    transfer_id: ctx.transfer_id.clone(),
                    top_level_names: ctx.top_level_names.clone(),
                    file_count: ctx.entries.iter().filter(|e| !e.is_dir).count(),
                    total_bytes: ctx.total_bytes,
                });
        let mut incoming_offers: Vec<PendingFileOffer> = self
            .incoming_offers
            .values()
            .map(|ctx| PendingFileOffer {
                transfer_id: ctx.transfer_id.clone(),
                peer_name: ctx.peer_name.clone(),
                peer_ip: ctx.peer_ip.clone(),
                transfer_port: ctx.transfer_port,
                mode: ctx.mode,
                top_level_names: ctx.top_level_names.clone(),
                file_count: ctx.entries.iter().filter(|e| !e.is_dir).count(),
                total_bytes: ctx.total_bytes,
                entries_preview: ctx
                    .entries
                    .iter()
                    .take(12)
                    .map(|e| e.rel_path.clone())
                    .collect(),
                update_version: ctx.update_meta.as_ref().map(|m| m.version.clone()),
            })
            .collect();
        // 确定性顺序：HashMap 迭代序随机会让前端邀请队列无故跳动
        incoming_offers.sort_by(|a, b| a.transfer_id.cmp(&b.transfer_id));
        let mut trusted_peers: Vec<TrustedPeer> =
            self.config.trusted_peers.values().cloned().collect();
        trusted_peers.sort_by(|a, b| a.device_name.cmp(&b.device_name));
        BridgeSnapshot {
            snapshot_seq: self.snapshot_seq.fetch_add(1, Ordering::SeqCst) + 1,
            device_id: self.config.device_id.clone(),
            device_name: self.config.device_name.clone(),
            os: OsKind::current(),
            lan_ips: local_lan_ips(),
            control_port: self.config.control_port,
            transfer_port: self.config.transfer_port,
            cert_fingerprint_short: self.identity.fingerprint.chars().take(16).collect(),
            is_elevated: self.screen.is_elevated(),
            role: self.config.role,
            auto_connect_secondary: self.config.auto_connect_secondary,
            auto_switch_on_connect: self.config.auto_switch_on_connect,
            last_peer_ip: self.config.last_peer_ip.clone(),
            last_peer_port: self.config.last_peer_port,
            peer_edge: self.config.peer_edge,
            default_save_dir: self.config.default_save_dir.to_string_lossy().to_string(),
            clipboard_sync_enabled: self.config.clipboard_sync_enabled,
            auto_paste_files_enabled: self.config.auto_paste_files_enabled,
            control_mode: self.control_mode,
            connected_peer: self.session.as_ref().map(|s| s.info.clone()),
            pending_pairing: self.pending_pairing.clone(),
            incoming_offers,
            discovered_peers: self.discovered_peers.clone(),
            trusted_peers,
            transfers,
            clipboard_history: self.clipboard_history.iter().cloned().collect(),
            remote_clipboard_files,
            logs: self.logs.iter().cloned().collect(),
        }
    }

    fn push_log(&mut self, level: &str, message: String) {
        let entry = LogEntry {
            timestamp: format_clock_now(),
            level: level.to_string(),
            message,
        };
        if self.logs.len() >= MAX_LOGS {
            self.logs.pop_front();
        }
        self.logs.push_back(entry.clone());
        let _ = self.event_tx.push(EngineEvent::Log(entry));
    }

    fn session_paired(&self) -> bool {
        self.session
            .as_ref()
            .map(|s| s.info.paired)
            .unwrap_or(false)
    }

    fn toast(&self, level: &str, message: impl Into<String>) {
        let _ = self.event_tx.push(EngineEvent::Toast {
            level: level.to_string(),
            message: message.into(),
        });
    }

    /// 同类 toast 限频：重复失败（指纹不符、协议不兼容、拒绝配对等）
    /// 在 TOAST_RATE_LIMIT 内只提示一次，避免自动重连刷屏。
    fn toast_rate_limited(&mut self, key: &'static str, level: &str, message: impl Into<String>) {
        let now = Instant::now();
        if let Some(last) = self.toast_last_sent.get(key) {
            if now.duration_since(*last) < TOAST_RATE_LIMIT {
                return;
            }
        }
        self.toast_last_sent.insert(key, now);
        self.toast(level, message);
    }

    /// 向当前会话发送控制消息；返回是否已入队。
    /// 出站队列满且全是控制消息时拒绝——写任务超时会断开流收敛，
    /// 不会静默积压。
    fn send_control(&self, msg: ControlMessage) -> bool {
        match &self.session {
            Some(sess) => push_control(&sess.tx, msg),
            None => false,
        }
    }

    /// 统一会话拆除：所有断开/拒绝/超时/替换/移除信任路径都走这里，
    /// 保证 TCP 流真正关闭（close 令牌）、键鼠全释放、令牌失效、
    /// 待确认状态清空，不留僵尸流与残留状态。
    /// final_msg 会在关流前尽力发出（如拒绝配对的 PairResponse）。
    fn teardown_session(&mut self, reason: &str, final_msg: Option<ControlMessage>) {
        // 先释放控制态：本机捕获关闭、被控注入全释放
        self.controlled_entry_edge = None;
        let was_controlling = self.control_mode != ControlMode::Local;
        if was_controlling {
            self.capture.set_remote_active(false);
            self.injector.release_all_inputs();
            self.control_mode = ControlMode::Local;
            let _ = self
                .event_tx
                .push(EngineEvent::ControlModeChanged(self.control_mode));
        } else {
            self.capture.set_remote_active(false);
            // 即使不在受控模式也兜底释放一次（异常残留）
            self.injector.release_all_inputs();
        }
        if !self.remote_pressed.is_empty() {
            // 对端可能仍有未抬起的键：下次配对/切入时先全释放补救
            self.pending_release_all = true;
            self.remote_pressed.clear();
        }

        if let Some(sess) = self.session.take() {
            if was_controlling {
                let _ = push_control(
                    &sess.tx,
                    ControlMessage::SwitchBackLocal {
                        exit_edge: self.config.peer_edge,
                        ratio: 0.5,
                    },
                );
                let _ = push_control(&sess.tx, ControlMessage::ReleaseAllInputs);
            }
            if let Some(msg) = final_msg {
                let _ = push_control(&sess.tx, msg);
            }
            // 关流：写任务尽力 flush 已排队控制消息后 shutdown，
            // 读任务立即退出，TCP 真正关闭。
            sess.close.cancel();
            sess.tx.close();
            let fp = sess.info.cert_fingerprint.clone();
            self.invalidate_offers_for_peer(&fp);
        }
        self.pending_pairing = None;
        self.incoming_offers.clear();
        self.pending_assemblies.clear();
        self.pending_remote_paste = None;
        self.capture.set_intercept_paste(false);
        let _ = self
            .event_tx
            .push(EngineEvent::RemoteClipboardFilesReady(None));
        let _ = self.event_tx.push(EngineEvent::PairingCleared);
        self.update_capture_edge();
        self.push_log("info", reason.to_string());
        self.emit_snapshot();
    }

    /// 拒绝一条尚未成为会话的新连接：发拒绝原因后立即关流，
    /// 不影响现有会话。旧实现只发 PairResponse 不关流，对端会
    /// 以为还连着、反复心跳，形成僵尸流。
    fn reject_new_connection(
        &self,
        tx: &Arc<OutboundQueue>,
        close: &CancellationToken,
        reason: String,
    ) {
        let _ = push_control(
            tx,
            ControlMessage::PairResponse {
                accepted: false,
                reason: Some(reason),
            },
        );
        close.cancel();
        tx.close();
    }

    fn push_clip_history(&mut self, direction: &str, kind: &str, preview: String) {
        // 历史只存截断预览（内存中、最多 MAX_CLIP_HISTORY 条、不落盘），
        // 此处再兜底截断，任何调用方传超长预览都不会撑爆快照。
        let preview = truncate_chars(&preview, 200);
        let item = ClipboardHistoryItem {
            id: Uuid::new_v4().to_string(),
            timestamp: format_clock_now(),
            direction: direction.to_string(),
            kind: kind.to_string(),
            preview,
        };
        if self.clipboard_history.len() >= MAX_CLIP_HISTORY {
            self.clipboard_history.pop_front();
        }
        self.clipboard_history.push_back(item.clone());
        let _ = self.event_tx.push(EngineEvent::ClipboardUpdated(item));
    }

    fn record_transfer(&mut self, mut ev: TransferProgressEvent) {
        if let Some(prev) = self.transfers.get(&ev.transfer_id) {
            if ev.peer_name == "对端设备" && !prev.peer_name.is_empty() {
                ev.peer_name = prev.peer_name.clone();
            }
        } else {
            self.transfer_order.push_front(ev.transfer_id.clone());
        }
        self.transfers.insert(ev.transfer_id.clone(), ev.clone());
        // 超限时从最旧的终态记录开始淘汰；全是非终态才淘汰最旧一条
        // （其进度事件到达时会重新登记，不影响传输本身）。
        while self.transfer_order.len() > MAX_TRANSFER_RECORDS {
            let pos = self
                .transfer_order
                .iter()
                .rposition(|id| {
                    self.transfers.get(id).map(|t| {
                        matches!(
                            t.status,
                            TransferStatus::Completed
                                | TransferStatus::Failed
                                | TransferStatus::Cancelled
                                | TransferStatus::Rejected
                        )
                    }) == Some(true)
                })
                .unwrap_or(self.transfer_order.len() - 1);
            if let Some(id) = self.transfer_order.remove(pos) {
                self.transfers.remove(&id);
            } else {
                break;
            }
        }
        let _ = self.event_tx.push(EngineEvent::TransferUpdated(ev));
    }

    async fn handle_command(&mut self, cmd: EngineCommand) {
        match cmd {
            EngineCommand::GetSnapshot(reply) => {
                let _ = reply.send(self.snapshot());
            }
            EngineCommand::ConnectPeer { ip, port } => {
                // 手动连接解除自动重连暂停与退避（用户明确意图优先）
                self.auto_connect_paused = false;
                self.reconnect_backoff.reset();
                self.next_auto_connect_at = None;
                if self.session.is_some() {
                    self.teardown_session("切换连接目标，断开旧会话", None);
                }
                self.connect_outbound(ip, port);
            }
            EngineCommand::DisconnectPeer => {
                self.auto_connect_paused = true;
                self.teardown_session("已主动断开连接", None);
            }
            EngineCommand::RespondPairing {
                accept,
                device_id,
                pairing_code,
            } => {
                self.handle_pairing_response(accept, &device_id, &pairing_code);
            }
            EngineCommand::SetPeerEdge(edge) => {
                self.config.peer_edge = edge;
                let _ = self.config.save(&self.data_dir);
                self.update_capture_edge();
                self.emit_snapshot();
            }
            EngineCommand::SetDeviceRole(role) => {
                self.config.role = role;
                let _ = self.config.save(&self.data_dir);
                self.restart_discovery();
                if role == DeviceRole::Primary {
                    self.auto_connect_paused = false;
                    self.last_auto_connect_try = None;
                    self.reconnect_backoff.reset();
                    self.next_auto_connect_at = None;
                    self.push_log(
                        "info",
                        "已切换为主设备（键鼠所在端），将在启动时自动连接副设备".to_string(),
                    );
                    self.emit_snapshot();
                    self.maybe_auto_connect_secondary();
                } else {
                    self.push_log(
                        "info",
                        "已切换为副设备（被控制端），等待主设备自动连接".to_string(),
                    );
                    self.emit_snapshot();
                }
            }
            EngineCommand::SetAutoConnectSecondary(enabled) => {
                self.config.auto_connect_secondary = enabled;
                if enabled {
                    self.auto_connect_paused = false;
                    self.last_auto_connect_try = None;
                    self.reconnect_backoff.reset();
                    self.next_auto_connect_at = None;
                }
                let _ = self.config.save(&self.data_dir);
                self.emit_snapshot();
                if enabled {
                    self.maybe_auto_connect_secondary();
                }
            }
            EngineCommand::SetAutoSwitchOnConnect(enabled) => {
                self.config.auto_switch_on_connect = enabled;
                let _ = self.config.save(&self.data_dir);
                self.emit_snapshot();
            }
            EngineCommand::SetDefaultSaveDir(dir) => {
                self.config.default_save_dir = dir;
                let _ = self.config.save(&self.data_dir);
                self.emit_snapshot();
            }
            EngineCommand::SetClipboardSyncEnabled(enabled) => {
                self.config.clipboard_sync_enabled = enabled;
                let _ = self.config.save(&self.data_dir);
                self.emit_snapshot();
            }
            EngineCommand::SetAutoPasteFilesEnabled(enabled) => {
                self.config.auto_paste_files_enabled = enabled;
                if !enabled {
                    self.capture.set_intercept_paste(false);
                }
                let _ = self.config.save(&self.data_dir);
                self.emit_snapshot();
            }
            EngineCommand::SetDeviceName(name) => {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    self.config.device_name = trimmed.to_string();
                    let _ = self.config.save(&self.data_dir);
                    self.emit_snapshot();
                }
            }
            EngineCommand::ToggleControlRemote => {
                self.toggle_remote_control();
            }
            EngineCommand::EmergencyRelease => {
                self.emergency_release_internal("用户触发紧急释放");
            }
            EngineCommand::SendFiles { paths } => {
                let Some(sess) = self.session.as_ref().filter(|s| s.info.paired) else {
                    self.toast("error", "请先连接并配对对端设备");
                    return;
                };
                let transfer_id = Uuid::new_v4().to_string();
                let peer_name = sess.info.device_name.clone();
                self.record_transfer(TransferProgressEvent {
                    transfer_id: transfer_id.clone(),
                    direction: TransferDirection::Send,
                    mode: TransferMode::ExplicitSend,
                    status: TransferStatus::Pending,
                    peer_name,
                    top_level_names: paths
                        .iter()
                        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
                        .collect(),
                    file_count: 0,
                    transferred_bytes: 0,
                    total_bytes: 0,
                    speed_bytes_per_sec: 0,
                    save_dir: None,
                    error: None,
                });
                let itx = self.int_tx.clone();
                tokio::spawn(async move {
                    let res = tokio::task::spawn_blocking(move || scan_paths_to_entries(&paths))
                        .await
                        .unwrap_or_else(|e| Err(anyhow!("扫描文件线程异常: {e}")));
                    let _ = itx
                        .push_wait(
                            InternalEvent::ScanFinishedForSend {
                                transfer_id,
                                mode: TransferMode::ExplicitSend,
                                result: res,
                            },
                            internal_event_droppable,
                        )
                        .await;
                });
            }
            EngineCommand::SendAppUpdate { exe_path } => {
                let Some(sess) = self.session.as_ref().filter(|s| s.info.paired) else {
                    self.toast("error", "请先连接并配对对端设备");
                    return;
                };
                let target_exe = match exe_path {
                    Some(p) => p,
                    None => match std::env::current_exe() {
                        Ok(p) => p,
                        Err(e) => {
                            self.toast("error", format!("无法获取当前程序路径: {e}"));
                            return;
                        }
                    },
                };
                if let Err(e) = validate_windows_exe(&target_exe) {
                    self.toast("error", format!("所选更新包无效: {e}"));
                    return;
                }
                let transfer_id = Uuid::new_v4().to_string();
                let peer_name = sess.info.device_name.clone();
                self.record_transfer(TransferProgressEvent {
                    transfer_id: transfer_id.clone(),
                    direction: TransferDirection::Send,
                    mode: TransferMode::AppUpdate,
                    status: TransferStatus::Pending,
                    peer_name,
                    top_level_names: target_exe
                        .file_name()
                        .map(|n| vec![n.to_string_lossy().to_string()])
                        .unwrap_or_default(),
                    file_count: 1,
                    transferred_bytes: 0,
                    total_bytes: 0,
                    speed_bytes_per_sec: 0,
                    save_dir: None,
                    error: None,
                });
                let itx = self.int_tx.clone();
                tokio::spawn(async move {
                    let res =
                        tokio::task::spawn_blocking(move || scan_paths_to_entries(&[target_exe]))
                            .await
                            .unwrap_or_else(|e| Err(anyhow!("扫描更新包失败: {e}")));
                    let _ = itx
                        .push_wait(
                            InternalEvent::ScanFinishedForSend {
                                transfer_id,
                                mode: TransferMode::AppUpdate,
                                result: res,
                            },
                            internal_event_droppable,
                        )
                        .await;
                });
            }
            EngineCommand::AcceptOffer {
                transfer_id,
                save_dir,
                conflict_policy,
            } => {
                self.accept_incoming_offer(transfer_id, save_dir, conflict_policy)
                    .await;
            }
            EngineCommand::AcceptAppUpdate { transfer_id } => {
                self.accept_app_update(transfer_id).await;
            }
            EngineCommand::RejectOffer { transfer_id } => {
                self.pending_assemblies.remove(&transfer_id);
                if self.incoming_offers.remove(&transfer_id).is_some() {
                    self.send_control(ControlMessage::FileReject {
                        transfer_id: transfer_id.clone(),
                    });
                    let _ = self.event_tx.push(EngineEvent::OfferCleared {
                        transfer_id: transfer_id.clone(),
                    });
                    if let Some(mut tr) = self.transfers.get(&transfer_id).cloned() {
                        tr.status = TransferStatus::Rejected;
                        self.record_transfer(tr);
                    }
                }
            }
            EngineCommand::CancelTransfer { transfer_id } => {
                // 本地：取消令牌（中断卡住的拉取/发送流）、作废 outgoing
                // offer、清待确认邀请/组装/粘贴，状态收敛为 Cancelled；
                // 同时通知对端取消其一侧，双方状态一致。
                let _ = self.registry.cancel(&transfer_id).await;
                self.registry.remove_offer(&transfer_id).await;
                self.incoming_offers.remove(&transfer_id);
                self.pending_assemblies.remove(&transfer_id);
                if self
                    .pending_remote_paste
                    .as_ref()
                    .map(|ctx| ctx.transfer_id == transfer_id)
                    .unwrap_or(false)
                {
                    self.pending_remote_paste = None;
                    self.capture.set_intercept_paste(false);
                    let _ = self
                        .event_tx
                        .push(EngineEvent::RemoteClipboardFilesReady(None));
                }
                let _ = self.event_tx.push(EngineEvent::OfferCleared {
                    transfer_id: transfer_id.clone(),
                });
                if let Some(mut tr) = self.transfers.get(&transfer_id).cloned() {
                    if !matches!(
                        tr.status,
                        TransferStatus::Completed
                            | TransferStatus::Failed
                            | TransferStatus::Rejected
                    ) {
                        tr.status = TransferStatus::Cancelled;
                        self.record_transfer(tr);
                    }
                }
                self.send_control(ControlMessage::FileCancel { transfer_id });
            }
            EngineCommand::ClearPasteCache(reply) => {
                let freed = clear_dir_contents(&self.paste_cache_dir);
                self.push_log("info", format!("已清理粘贴缓存，释放 {} 字节", freed));
                let _ = reply.send(freed);
            }
            EngineCommand::ClearClipboardHistory => {
                // 清除剪贴板同步历史（仅本机内存中的预览记录；
                // 不动系统剪贴板当前内容，也不通知对端）。
                let cleared = self.clipboard_history.len();
                self.clipboard_history.clear();
                self.last_sent_clip_preview = None;
                self.push_log("info", format!("已清除剪贴板同步历史（{cleared} 条）"));
                self.emit_snapshot();
            }
            EngineCommand::RemoveTrustedPeer(device_id) => {
                // 取消信任立即失效该设备绑定的全部传输令牌
                if let Some(peer) = self.config.trusted_peers.get(&device_id) {
                    let fp = peer.cert_fingerprint.clone();
                    self.invalidate_offers_for_peer(&fp);
                }
                self.config.trusted_peers.remove(&device_id);
                let _ = self.config.save(&self.data_dir);
                // 移除信任必须立即撤销该设备的已配对会话，不能只删配置留着活连接
                let is_current = self
                    .session
                    .as_ref()
                    .map(|s| s.info.device_id == device_id)
                    .unwrap_or(false);
                if is_current {
                    self.teardown_session("已移除对端信任，断开会话", None);
                } else {
                    self.emit_snapshot();
                }
            }
            EngineCommand::Shutdown => {}
        }
    }

    fn restart_discovery(&mut self) {
        if !self.options.enable_mdns {
            return;
        }
        self._discovery = None;
        let (disc_tx, mut disc_rx) = channel::<Vec<DiscoveredPeer>>(4);
        let svc = DiscoveryService::start(
            self.config.device_id.clone(),
            self.config.device_name.clone(),
            OsKind::current(),
            self.config.role,
            self.config.control_port,
            self.config.transfer_port,
            self.identity.fingerprint.clone(),
            disc_tx,
        );
        let itx = self.int_tx.clone();
        tokio::spawn(async move {
            while let Some(mut list) = disc_rx.recv().await {
                while let Ok(newer) = disc_rx.try_recv() {
                    list = newer;
                }
                match itx.push_evicting(InternalEvent::Discovered(list), internal_event_droppable) {
                    PushOutcome::Closed(_) => break,
                    _ => {}
                }
            }
        });
        self._discovery = svc;
    }

    /// 记录一次连接失败并按退避安排下次自动重连时刻。
    fn schedule_reconnect_backoff(&mut self) {
        let delay = self.reconnect_backoff.record_failure();
        self.next_auto_connect_at = Some(Instant::now() + delay);
    }

    fn maybe_auto_connect_secondary(&mut self) {
        if self.config.role != DeviceRole::Primary
            || !self.config.auto_connect_secondary
            || self.auto_connect_paused
            || self.session.is_some()
            || !self.outbound_in_progress.is_empty()
        {
            return;
        }
        // 退避期内不重试（指纹不符/对端离线时不再每 5 秒刷连接与 toast）
        if let Some(at) = self.next_auto_connect_at {
            if Instant::now() < at {
                return;
            }
        }
        if let Some(last) = self.last_auto_connect_try {
            if last.elapsed() < Duration::from_secs(2) {
                return;
            }
        }

        // 安全口径（第四批收尾）：自动连接只连「已信任指纹」的副设备。
        // mDNS 广播可伪造：唯一副设备、记住的 IP 都不能证明对方身份，
        // 盲连陌生人会把配对弹窗送到攻击者面前（配对疲劳/误点风险）。
        // 未信任设备一律由用户在发现列表里手动点击连接并核对配对码。
        // 记住的 last_peer 仅作 UI 提示，不再作为自动连接目标。
        let target = select_auto_connect_target(&self.discovered_peers, &self.config.trusted_peers);

        if let Some((ip, port)) = target {
            self.last_auto_connect_try = Some(Instant::now());
            self.push_log("info", format!("主设备自动连接副设备：{ip}:{port}"));
            self.connect_outbound(ip, port);
        }
    }

    fn on_session_paired(&mut self, remote_ip: String, session_id: u64) {
        // 配对成功：重连退避清零
        self.reconnect_backoff.reset();
        self.next_auto_connect_at = None;
        // 上一会话有抬起事件丢失：先全释放对端残留键/鼠标键再继续
        if self.pending_release_all {
            self.pending_release_all = false;
            self.send_control(ControlMessage::ReleaseAllInputs);
        }
        if self.config.role == DeviceRole::Primary {
            let port = self
                .outbound_target_port
                .get(&session_id)
                .copied()
                .or(self.config.last_peer_port)
                .unwrap_or(DEFAULT_CONTROL_PORT);
            self.config.last_peer_ip = Some(remote_ip);
            self.config.last_peer_port = Some(port);
            let _ = self.config.save(&self.data_dir);
        }
        self.update_capture_edge();
        if self.config.role == DeviceRole::Primary
            && self.config.auto_switch_on_connect
            && self.control_mode == ControlMode::Local
        {
            self.enter_remote_control(self.config.peer_edge, 0.5);
        }
    }

    fn connect_outbound(&mut self, ip: String, port: u16) {
        if !self.outbound_in_progress.is_empty() {
            self.push_log("warn", "已有连接正在进行，忽略重复连接请求".to_string());
            return;
        }
        let sid = self.next_session_id;
        self.next_session_id += 1;
        self.outbound_target_port.insert(sid, port);
        self.outbound_in_progress.insert(sid);
        let itx = self.int_tx.clone();
        let hello = self.build_hello();
        let identity = self.identity.clone();
        self.push_log("info", format!("正在连接 {ip}:{port} ..."));

        tokio::spawn(async move {
            // 出站连接整体超时：TCP + TLS 握手共用一个截止时刻，
            // 半开/慢速对端不能让连接任务无限挂起。
            let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
            let observed_fp = Arc::new(Mutex::new(None));
            // 出示本机证书（双向 mTLS）；对端指纹未知时先记录、握手后按信任记录判定
            let client_cfg = identity.client_config(None, observed_fp.clone());
            let connector = TlsConnector::from(client_cfg);
            let addr = format!("{ip}:{port}");
            let tcp = match tokio::time::timeout_at(deadline, TcpStream::connect(&addr)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    push_peer_disconnected(&itx, sid, format!("连接 {addr} 失败: {e}")).await;
                    return;
                }
                Err(_) => {
                    push_peer_disconnected(&itx, sid, format!("连接 {addr} 超时")).await;
                    return;
                }
            };
            let _ = tcp.set_nodelay(true);
            let Ok(server_name) = ServerName::try_from("lan-bridge.local") else {
                push_peer_disconnected(&itx, sid, "ServerName 无效".to_string()).await;
                return;
            };
            let connected =
                tokio::time::timeout_at(deadline, connector.connect(server_name.to_owned(), tcp))
                    .await;
            match connected {
                Ok(Ok(tls)) => {
                    // 身份只认握手证书指纹，不认 Hello 自报
                    let fp = peer_cert_fingerprint(tls.get_ref().1.peer_certificates());
                    run_peer_stream(
                        sid,
                        tokio_rustls::TlsStream::Client(tls),
                        ip,
                        port,
                        fp,
                        hello,
                        itx,
                    )
                    .await;
                }
                Ok(Err(e)) => {
                    push_peer_disconnected(&itx, sid, format!("TLS 握手失败: {e}")).await;
                }
                Err(_) => {
                    push_peer_disconnected(&itx, sid, "TLS 握手超时".to_string()).await;
                }
            }
        });
    }

    fn handle_peer_event(&mut self, pev: PeerWireEvent) {
        match pev {
            PeerWireEvent::Connected {
                session_id,
                remote_ip,
                remote_port,
                observed_fp,
                hello,
                tx,
                close,
            } => {
                self.outbound_in_progress.remove(&session_id);
                let ControlMessage::Hello {
                    protocol_version,
                    device_id,
                    device_name,
                    os,
                    transfer_port,
                } = hello
                else {
                    close.cancel();
                    tx.close();
                    return;
                };

                if protocol_version != PROTOCOL_VERSION {
                    // 协议不兼容：关流 + 暂停自动重连 + toast 限频，
                    // 不再每 5 秒重连刷屏（旧实现不关流、僵尸流堆积）。
                    self.auto_connect_paused = true;
                    self.toast_rate_limited(
                        "protocol_mismatch",
                        "error",
                        "对端协议版本不兼容，请双方都升级到最新版",
                    );
                    self.reject_new_connection(&tx, &close, "协议版本不兼容".to_string());
                    return;
                }

                // 对端字符串净化：device_id 必须是安全标识、device_name
                // 截断去控制字符、transfer_port 非特权。超长/非法直接拒绝，
                // 不让对端用巨型字符串撑爆弹窗、日志与快照。
                let device_id = match validate_id(&device_id, "对端设备标识") {
                    Ok(id) => id,
                    Err(_) => {
                        self.reject_new_connection(&tx, &close, "对端设备标识非法".to_string());
                        return;
                    }
                };
                let device_name = sanitize_peer_name(&device_name, 64);
                if transfer_port < MIN_CONNECT_PORT {
                    self.reject_new_connection(&tx, &close, "对端文件端口非法".to_string());
                    return;
                }

                // 身份只认握手证书指纹：无证书、或自报 device_id 与信任记录
                // 指纹对不上（冒充已信任设备）一律拒绝。Hello 不再携带
                // 指纹/trusted_me 自报字段，无从伪造。
                let cert_fingerprint = match evaluate_peer_identity(
                    observed_fp.as_deref(),
                    &device_id,
                    &self.config.trusted_peers,
                ) {
                    Ok(fp) => fp,
                    Err(err) => {
                        let reason = err.reason();
                        self.push_log(
                            "error",
                            format!(
                                "安全告警：已拒绝来自 {device_name} ({remote_ip}) 的连接：{reason}"
                            ),
                        );
                        if err == IdentityError::FingerprintMismatch {
                            // 已信任设备指纹变了（重装/换机/冒充）：暂停自动
                            // 重连等用户手动处理，toast 限频，不再刷屏。
                            self.auto_connect_paused = true;
                            self.toast_rate_limited(
                                "fingerprint_mismatch",
                                "error",
                                "对端证书指纹与已信任记录不一致，已暂停自动重连，请核对后手动重新配对",
                            );
                        } else {
                            self.toast_rate_limited(
                                "identity_failed",
                                "error",
                                "对端身份校验失败，连接已拒绝",
                            );
                            self.schedule_reconnect_backoff();
                        }
                        self.reject_new_connection(&tx, &close, reason.to_string());
                        return;
                    }
                };
                let local_trusted = self
                    .config
                    .trusted_by_fingerprint(&cert_fingerprint)
                    .is_some();
                // paired 不再由 Hello 自报决定：本机信任 + 对端经已认证通道
                // 发来 PairResponse(accepted) 后才成立（见 handle_control_message）。
                let paired = false;

                // 配对防疲劳：未信任设备在冷却期内（刚被拒绝/弹窗过频）
                // 直接拒绝，不再弹窗打扰用户。
                if !local_trusted {
                    if let Some(until) = self.pairing_cooldown_until.get(&cert_fingerprint) {
                        if Instant::now() < *until {
                            self.push_log(
                                "warn",
                                format!(
                                    "已拒绝 {device_name} ({remote_ip}) 的配对请求：冷却期内（防配对疲劳）"
                                ),
                            );
                            self.reject_new_connection(
                                &tx,
                                &close,
                                "配对请求过于频繁，请稍后再试".to_string(),
                            );
                            return;
                        }
                    }
                }

                // 新连接不得无条件顶替现有会话：已配对会话活跃、或已有待确认
                // 配对请求时，来自其他设备的连接直接拒绝（同设备重连除外），
                // 避免未配对者踢掉已配对会话或覆盖用户正要确认的配对弹窗。
                let reject_reason = new_session_reject_reason(
                    self.session.as_ref().map(|s| ExistingSession {
                        paired: s.info.paired,
                        device_id: &s.info.device_id,
                        cert_fingerprint: &s.info.cert_fingerprint,
                    }),
                    self.pending_pairing.is_some(),
                    &device_id,
                    &cert_fingerprint,
                );
                if let Some(reason) = reject_reason {
                    self.push_log(
                        "warn",
                        format!("已拒绝来自 {device_name} ({remote_ip}) 的新连接：{reason}"),
                    );
                    self.reject_new_connection(&tx, &close, reason.to_string());
                    self.emit_snapshot();
                    return;
                }

                // 覆盖旧会话前统一拆除：关旧流、释放残留控制态与按键、
                // 作废旧邀请与令牌，避免新旧会话交替造成卡键/僵尸流。
                if self.session.is_some() {
                    self.teardown_session("新连接替换旧会话", None);
                }

                let info = ConnectedPeerInfo {
                    device_id: device_id.clone(),
                    device_name: device_name.clone(),
                    os,
                    addr: format!("{remote_ip}:{remote_port}"),
                    transfer_port,
                    cert_fingerprint: cert_fingerprint.clone(),
                    paired,
                };

                self.session = Some(ActivePeerSession {
                    info,
                    remote_ip: remote_ip.clone(),
                    tx: tx.clone(),
                    close: close.clone(),
                    local_approved: local_trusted,
                    remote_approved: false,
                    last_heartbeat: Instant::now(),
                    session_id,
                });

                self.update_capture_edge();

                if local_trusted {
                    // 本机已信任该指纹：经已认证通道告知对端，等对端同样确认后配对成立
                    let _ = push_control(
                        &tx,
                        ControlMessage::PairResponse {
                            accepted: true,
                            reason: None,
                        },
                    );
                    let _ = self.event_tx.push(EngineEvent::PairingCleared);
                    self.push_log(
                        "info",
                        format!("本机已信任 {device_name}（指纹校验通过），等待对端确认"),
                    );
                } else {
                    // 弹窗频率记账：窗口内超限则进入冷却并拒绝本次
                    let now = Instant::now();
                    let history = self
                        .pairing_prompt_history
                        .entry(cert_fingerprint.clone())
                        .or_default();
                    while history
                        .front()
                        .map(|t| now.duration_since(*t) > PAIRING_PROMPT_WINDOW)
                        .unwrap_or(false)
                    {
                        history.pop_front();
                    }
                    if history.len() >= PAIRING_PROMPT_MAX_IN_WINDOW {
                        self.pairing_cooldown_until
                            .insert(cert_fingerprint.clone(), now + PAIRING_REJECT_COOLDOWN);
                        self.push_log("warn", format!("{device_name} 配对弹窗过频，已进入冷却期"));
                        // 统一拆除刚建立的会话并关流（附拒绝原因）
                        self.teardown_session(
                            "配对弹窗过频，已断开并进入冷却期",
                            Some(ControlMessage::PairResponse {
                                accepted: false,
                                reason: Some("配对请求过于频繁，请稍后再试".to_string()),
                            }),
                        );
                        return;
                    }
                    history.push_back(now);

                    let pairing_code =
                        derive_pairing_code(&self.identity.fingerprint, &cert_fingerprint);
                    let fp_short: String = cert_fingerprint.chars().take(16).collect();
                    let _ = push_control(
                        &tx,
                        ControlMessage::PairRequest {
                            pairing_code: pairing_code.clone(),
                        },
                    );
                    let prompt = PairingPrompt {
                        device_id,
                        device_name: device_name.clone(),
                        fingerprint_short: fp_short,
                        cert_fingerprint,
                        pairing_code,
                        peer_addr: format!("{remote_ip}:{remote_port}"),
                    };
                    // 待确认槽位绑定该设备与配对码，后续新请求不得覆盖（见准入检查）
                    self.pending_pairing = Some(prompt.clone());
                    self.last_pairing_prompt_sent_at = Some(Instant::now());
                    let _ = self.event_tx.push(EngineEvent::PairingRequest(prompt));
                    self.push_log("info", format!("等待配对确认：{device_name}"));
                }
                self.emit_snapshot();
            }
            PeerWireEvent::Message {
                session_id,
                msg,
                received_at,
            } => {
                if self
                    .session
                    .as_ref()
                    .map(|s| s.session_id != session_id)
                    .unwrap_or(true)
                {
                    return;
                }
                self.handle_control_message(msg, received_at);
            }
            PeerWireEvent::Disconnected { session_id, reason } => {
                let was_outbound = self.outbound_in_progress.remove(&session_id);
                self.outbound_target_port.remove(&session_id);
                let is_current = self
                    .session
                    .as_ref()
                    .map(|s| s.session_id == session_id)
                    .unwrap_or(false);
                if is_current {
                    let was_paired = self.session_paired();
                    self.teardown_session(&format!("对端已断开：{reason}"), None);
                    if was_paired {
                        // 已配对会话意外断开：退避后自动重连（主设备）
                        self.schedule_reconnect_backoff();
                        self.toast_rate_limited(
                            "peer_disconnected",
                            "warn",
                            "与对端连接已中断，将自动重连",
                        );
                    }
                } else if was_outbound {
                    // 出站连接失败（对端离线/拒绝）：退避重试，不刷日志
                    self.push_log("warn", reason);
                    self.schedule_reconnect_backoff();
                } else {
                    self.push_log("warn", reason);
                }
                self.emit_snapshot();
            }
        }
    }

    fn handle_pairing_response(&mut self, accept: bool, device_id: &str, pairing_code: &str) {
        // 批准/拒绝必须与当前待确认请求绑定的设备与配对码一致，
        // 否则视为过期或被串话的确认：不生效，并把仍有效的弹窗同步回 UI。
        let matches = pairing_confirmation_matches(
            self.pending_pairing.as_ref(),
            self.session.as_ref().map(|s| s.info.device_id.as_str()),
            device_id,
            pairing_code,
        );
        if !matches {
            self.push_log(
                "warn",
                "配对确认与当前待确认请求不一致（设备或配对码对不上），已忽略".to_string(),
            );
            self.toast("error", "配对请求已变化，请核对当前弹窗后重新确认");
            match &self.pending_pairing {
                Some(prompt) => {
                    let _ = self
                        .event_tx
                        .push(EngineEvent::PairingRequest(prompt.clone()));
                }
                None => {
                    let _ = self.event_tx.push(EngineEvent::PairingCleared);
                }
            }
            self.emit_snapshot();
            return;
        }
        self.pending_pairing = None;
        let _ = self.event_tx.push(EngineEvent::PairingCleared);
        let Some(sess) = self.session.as_mut() else {
            return;
        };
        if !accept {
            // 拒绝后同指纹进入冷却，防反复弹窗疲劳攻击；
            // 统一拆除会话并关流（附拒绝原因），不留僵尸流。
            let fp = sess.info.cert_fingerprint.clone();
            self.pairing_cooldown_until
                .insert(fp, Instant::now() + PAIRING_REJECT_COOLDOWN);
            self.teardown_session(
                "已拒绝配对请求",
                Some(ControlMessage::PairResponse {
                    accepted: false,
                    reason: Some("用户拒绝配对".to_string()),
                }),
            );
            return;
        }

        sess.local_approved = true;
        let tx = sess.tx.clone();
        let _ = push_control(
            &tx,
            ControlMessage::PairResponse {
                accepted: true,
                reason: None,
            },
        );
        let info = sess.info.clone();
        self.pairing_cooldown_until.remove(&info.cert_fingerprint);
        self.pairing_prompt_history.remove(&info.cert_fingerprint);
        // 信任记录绑定握手证书指纹（info.cert_fingerprint 来自握手，非自报）
        self.config.trust_peer(
            info.device_id,
            info.device_name.clone(),
            info.cert_fingerprint,
        );
        let _ = self.config.save(&self.data_dir);

        let mut just_paired: Option<(String, u64)> = None;
        if let Some(sess) = self.session.as_mut() {
            if sess.local_approved && sess.remote_approved {
                sess.info.paired = true;
                just_paired = Some((sess.remote_ip.clone(), sess.session_id));
                self.push_log("info", format!("配对成功：{}", info.device_name));
                self.toast("success", format!("已与 {} 完成配对", info.device_name));
            } else {
                self.push_log(
                    "info",
                    format!("已同意配对，等待 {} 确认", info.device_name),
                );
            }
        }
        if let Some((ip, sid)) = just_paired {
            self.on_session_paired(ip, sid);
        }
        self.emit_snapshot();
    }

    fn handle_control_message(&mut self, msg: ControlMessage, received_at: Instant) {
        // 任意合法帧都证明对端存活：大剪贴板帧/输入洪流期间心跳 Ack
        // 可能排在出站队列后面，只认 Ack 会在对端明明活跃时误判超时。
        if let Some(sess) = self.session.as_mut() {
            sess.last_heartbeat = Instant::now();
        }
        // 未配对门禁：配对完成前只放行握手/配对/心跳消息。键鼠注入、切换控制、
        // 剪贴板、文件与应用更新等一律拒绝，绝不因为对端连上了就默认信任。
        let paired = self
            .session
            .as_ref()
            .map(|s| s.info.paired)
            .unwrap_or(false);
        if !paired && !unpaired_message_allowed(&msg) {
            let should_log = self
                .last_unpaired_reject_log_at
                .map(|t| t.elapsed() >= Duration::from_secs(5))
                .unwrap_or(true);
            if should_log {
                self.last_unpaired_reject_log_at = Some(Instant::now());
                let peer = self
                    .session
                    .as_ref()
                    .map(|s| format!("{} ({})", s.info.device_name, s.remote_ip))
                    .unwrap_or_else(|| "未知对端".to_string());
                self.push_log(
                    "warn",
                    format!(
                        "已拒绝未配对设备 {peer} 的 {} 消息",
                        control_message_kind(&msg)
                    ),
                );
            }
            return;
        }

        match msg {
            ControlMessage::PairRequest { pairing_code } => {
                let Some(sess) = &self.session else { return };
                // 配对码须与双方握手指纹推导一致；弹窗内容一律取会话信息
                // （指纹来自握手），不取对端自报字段。
                let expected_code =
                    derive_pairing_code(&self.identity.fingerprint, &sess.info.cert_fingerprint);
                if pairing_code != expected_code {
                    self.push_log("warn", "已拒绝配对码与双方指纹不一致的配对请求".to_string());
                    return;
                }
                if sess.local_approved {
                    return;
                }
                if let Some(pending) = &self.pending_pairing {
                    if pending.pairing_code == pairing_code
                        && pending.device_id == sess.info.device_id
                        && pending.cert_fingerprint == sess.info.cert_fingerprint
                    {
                        // 同一请求的重复到达：限频同步现有弹窗，不新建、不覆盖、
                        // 不刷屏（5 秒内只同步一次）
                        let should_resend = self
                            .last_pairing_prompt_sent_at
                            .map(|t| t.elapsed() >= Duration::from_secs(5))
                            .unwrap_or(true);
                        if should_resend {
                            self.last_pairing_prompt_sent_at = Some(Instant::now());
                            let _ = self
                                .event_tx
                                .push(EngineEvent::PairingRequest(pending.clone()));
                        }
                    } else {
                        self.push_log(
                            "warn",
                            "已有待确认的配对请求，新的配对请求未覆盖它".to_string(),
                        );
                    }
                    return;
                }
                // 无待确认弹窗时收到 PairRequest（对端主动发起）：同样受冷却约束
                let fp = sess.info.cert_fingerprint.clone();
                if let Some(until) = self.pairing_cooldown_until.get(&fp) {
                    if Instant::now() < *until {
                        return;
                    }
                }
                let prompt = PairingPrompt {
                    device_id: sess.info.device_id.clone(),
                    device_name: sess.info.device_name.clone(),
                    fingerprint_short: sess.info.cert_fingerprint.chars().take(16).collect(),
                    cert_fingerprint: sess.info.cert_fingerprint.clone(),
                    pairing_code: expected_code,
                    peer_addr: sess.info.addr.clone(),
                };
                self.pending_pairing = Some(prompt.clone());
                self.last_pairing_prompt_sent_at = Some(Instant::now());
                let _ = self.event_tx.push(EngineEvent::PairingRequest(prompt));
            }
            ControlMessage::PairResponse { accepted, reason } => {
                if !accepted {
                    // 对端拒绝/冷却中：暂停自动重连，避免每 5 秒重试刷连接；
                    // 用户手动连接会解除暂停。统一拆除并关流，toast 限频。
                    self.auto_connect_paused = true;
                    self.teardown_session("对端拒绝了配对", None);
                    self.toast_rate_limited(
                        "pair_rejected",
                        "error",
                        reason.unwrap_or_else(|| "对端拒绝了配对".to_string()),
                    );
                    return;
                }
                let mut just_paired: Option<(String, u64)> = None;
                if let Some(sess) = self.session.as_mut() {
                    sess.remote_approved = true;
                    if sess.local_approved && sess.remote_approved {
                        sess.info.paired = true;
                        just_paired = Some((sess.remote_ip.clone(), sess.session_id));
                        let name = sess.info.device_name.clone();
                        self.push_log("info", format!("配对完成：{name}"));
                        self.toast("success", format!("已与 {name} 完成配对"));
                    }
                }
                if just_paired.is_some() {
                    self.pending_pairing = None;
                    let _ = self.event_tx.push(EngineEvent::PairingCleared);
                }
                if let Some((ip, sid)) = just_paired {
                    self.on_session_paired(ip, sid);
                }
                self.emit_snapshot();
            }
            ControlMessage::Heartbeat { seq } => {
                if let Some(sess) = self.session.as_mut() {
                    sess.last_heartbeat = Instant::now();
                    let _ = push_control(&sess.tx, ControlMessage::HeartbeatAck { seq });
                }
            }
            ControlMessage::HeartbeatAck { .. } => {
                if let Some(sess) = self.session.as_mut() {
                    sess.last_heartbeat = Instant::now();
                }
            }
            ControlMessage::SwitchToRemote { entry_edge, ratio } => {
                // 切入前先全释放残留键/鼠标键，避免上一会话残留叠加
                self.injector.release_all_inputs();
                self.control_mode = ControlMode::ControlledByRemote;
                self.controlled_entry_edge = Some(entry_edge);
                self.capture.set_remote_active(false);
                self.capture.set_target_edge(None);
                if let Err(e) = self.injector.move_cursor_to_edge(entry_edge, ratio) {
                    self.push_log("warn", format!("切入被控端时定位光标失败: {e}"));
                    self.toast("warn", format!("光标定位失败: {e}"));
                } else if !self.injector.is_cursor_visible() {
                    let should_warn = self
                        .last_hidden_cursor_warn_at
                        .map(|t| t.elapsed() >= Duration::from_secs(30))
                        .unwrap_or(true);
                    if should_warn {
                        self.last_hidden_cursor_warn_at = Some(Instant::now());
                        let tip = "检测到本机光标被系统隐藏（若未接物理鼠标，请在 Windows 设置→辅助功能→鼠标 中开启「鼠标键」）";
                        self.push_log("warn", tip.to_string());
                        self.toast("warn", tip);
                    }
                }
                let _ = self
                    .event_tx
                    .push(EngineEvent::ControlModeChanged(self.control_mode));
            }
            ControlMessage::SwitchBackLocal { exit_edge, ratio } => {
                self.injector.release_all_inputs();
                self.capture.set_remote_active(false);
                self.control_mode = ControlMode::Local;
                self.controlled_entry_edge = None;
                self.update_capture_edge();
                // 恢复光标到对应进入位置（多显示器死区吸附到真实显示器）
                if let Some((x, y)) =
                    point_on_edge(&self.screen.monitors(), exit_edge.opposite(), ratio, 8)
                {
                    let _ = self.capture.warp_cursor(x, y);
                }
                let _ = self
                    .event_tx
                    .push(EngineEvent::ControlModeChanged(self.control_mode));
            }
            ControlMessage::Input(ev) => {
                if self.control_mode == ControlMode::ControlledByRemote {
                    // 过期事件丢弃：积压的移动/滚轮/按下整批重放会造成
                    // 光标乱跳与连打；抬起事件永不过期（丢了会卡键）。
                    if input_event_stale(&ev, received_at, Instant::now()) {
                        let should_log = self
                            .last_stale_input_log_at
                            .map(|t| t.elapsed() >= Duration::from_secs(5))
                            .unwrap_or(true);
                        if should_log {
                            self.last_stale_input_log_at = Some(Instant::now());
                            self.push_log(
                                "warn",
                                "丢弃积压过期的键鼠事件，避免整批重放".to_string(),
                            );
                        }
                        return;
                    }
                    let is_move = matches!(ev, InputEvent::MouseMoveRelative { .. });
                    let is_up = matches!(
                        ev,
                        InputEvent::KeyUp { .. } | InputEvent::MouseButtonUp { .. }
                    );
                    if let Err(e) = self.injector.inject(&ev) {
                        if is_up {
                            // 抬起注入失败：全释放补救，防卡键/卡鼠标键
                            self.injector.release_all_inputs();
                        }
                        let should_notify = self
                            .last_inject_err_at
                            .map(|t| t.elapsed() >= Duration::from_secs(3))
                            .unwrap_or(true);
                        if should_notify {
                            self.last_inject_err_at = Some(Instant::now());
                            self.push_log(
                                "warn",
                                format!("键鼠注入失败（焦点窗口可能需要管理员权限）: {e}"),
                            );
                            self.toast("warn", "被控端焦点窗口可能需要管理员权限");
                        }
                    }
                    if is_move {
                        if let Some(return_edge) = self.controlled_entry_edge {
                            if let Some(ratio) = self.injector.check_return_edge(return_edge) {
                                self.injector.release_all_inputs();
                                self.control_mode = ControlMode::Local;
                                self.controlled_entry_edge = None;
                                self.update_capture_edge();
                                self.send_control(ControlMessage::SwitchBackLocal {
                                    exit_edge: return_edge,
                                    ratio,
                                });
                                self.send_control(ControlMessage::ReleaseAllInputs);
                                let _ = self
                                    .event_tx
                                    .push(EngineEvent::ControlModeChanged(self.control_mode));
                            }
                        }
                    }
                }
            }
            ControlMessage::ReleaseAllInputs => {
                self.injector.release_all_inputs();
            }
            ControlMessage::InputStateSync { modifiers, locks } => {
                if self.control_mode == ControlMode::ControlledByRemote {
                    self.injector
                        .sync_modifier_lock_state(ModifierLockState { modifiers, locks });
                }
            }
            ControlMessage::ClipboardSync(payload) => {
                self.handle_remote_clipboard(payload);
            }
            ControlMessage::FileOffer {
                transfer_id,
                token,
                transfer_port,
                mode,
                top_level_names,
                entries,
                total_bytes,
                update_meta,
            } => {
                self.register_incoming_file_offer(
                    transfer_id,
                    token,
                    transfer_port,
                    mode,
                    top_level_names,
                    entries,
                    total_bytes,
                    update_meta,
                );
            }
            ControlMessage::FileOfferStart {
                transfer_id,
                token,
                transfer_port,
                mode,
                top_level_names,
                total_entries,
                total_bytes,
                update_meta,
            } => {
                self.begin_offer_assembly(
                    AssemblyKind::FileOffer,
                    transfer_id,
                    token,
                    transfer_port,
                    mode,
                    top_level_names,
                    total_entries,
                    total_bytes,
                    update_meta,
                );
            }
            ControlMessage::ClipboardFilesOfferStart {
                transfer_id,
                token,
                transfer_port,
                top_level_names,
                total_entries,
                total_bytes,
            } => {
                self.begin_offer_assembly(
                    AssemblyKind::ClipboardFiles,
                    transfer_id,
                    token,
                    transfer_port,
                    TransferMode::ClipboardPaste,
                    top_level_names,
                    total_entries,
                    total_bytes,
                    None,
                );
            }
            ControlMessage::OfferEntriesChunk {
                transfer_id,
                index,
                total_chunks,
                entries,
            } => {
                self.handle_offer_chunk(transfer_id, index, total_chunks, entries);
            }
            ControlMessage::FileAccept { transfer_id } => {
                self.push_log("info", format!("对端已接受文件传输: {transfer_id}"));
            }
            ControlMessage::FileReject { transfer_id } => {
                let registry = self.registry.clone();
                let tid = transfer_id.clone();
                tokio::spawn(async move { registry.remove_offer(&tid).await });
                if let Some(mut tr) = self.transfers.get(&transfer_id).cloned() {
                    tr.status = TransferStatus::Rejected;
                    self.record_transfer(tr);
                }
                self.toast("warn", "对端拒绝了文件接收");
            }
            ControlMessage::FileCancel { transfer_id } => {
                // 对端取消：中断本地拉取/发送流、作废 offer 与待确认
                // 状态，本地状态收敛为 Cancelled（与对端一致）。
                let registry = self.registry.clone();
                let tid = transfer_id.clone();
                tokio::spawn(async move {
                    let _ = registry.cancel(&tid).await;
                    registry.remove_offer(&tid).await;
                });
                self.incoming_offers.remove(&transfer_id);
                self.pending_assemblies.remove(&transfer_id);
                if self
                    .pending_remote_paste
                    .as_ref()
                    .map(|ctx| ctx.transfer_id == transfer_id)
                    .unwrap_or(false)
                {
                    self.pending_remote_paste = None;
                    self.capture.set_intercept_paste(false);
                    let _ = self
                        .event_tx
                        .push(EngineEvent::RemoteClipboardFilesReady(None));
                }
                let _ = self.event_tx.push(EngineEvent::OfferCleared {
                    transfer_id: transfer_id.clone(),
                });
                if let Some(mut tr) = self.transfers.get(&transfer_id).cloned() {
                    if !matches!(
                        tr.status,
                        TransferStatus::Completed
                            | TransferStatus::Failed
                            | TransferStatus::Rejected
                    ) {
                        tr.status = TransferStatus::Cancelled;
                        self.record_transfer(tr);
                    }
                }
            }
            ControlMessage::Hello { .. } => {}
        }
    }

    /// 注册单帧/组装完成的文件邀请：清单与更新元数据校验不合格
    /// 直接拒绝不弹窗（防超量清单/降级更新刷到用户面前）。
    #[allow(clippy::too_many_arguments)]
    fn register_incoming_file_offer(
        &mut self,
        transfer_id: String,
        token: String,
        transfer_port: u16,
        mode: TransferMode,
        top_level_names: Vec<String>,
        entries: Vec<lan_bridge_protocol::FileEntryMeta>,
        total_bytes: u64,
        update_meta: Option<UpdateOfferMeta>,
    ) {
        let reject = |state: &mut Self, reason: String| {
            state.push_log("warn", format!("已拒绝文件邀请：{reason}"));
            state.send_control(ControlMessage::FileReject {
                transfer_id: transfer_id.clone(),
            });
        };
        if let Err(e) = validate_transfer_id(&transfer_id) {
            reject(self, e.to_string());
            return;
        }
        if self.incoming_offers.contains_key(&transfer_id) {
            reject(self, "重复的 transfer_id".to_string());
            return;
        }
        if self.incoming_offers.len() >= MAX_INCOMING_OFFERS {
            reject(self, "待确认邀请过多".to_string());
            return;
        }
        if let Err(e) = validate_offer_manifest(mode, &top_level_names, &entries, total_bytes) {
            reject(self, e.to_string());
            return;
        }
        // 应用更新必须带版本+SHA-256 元数据且不降级；其余模式不得夹带
        match (mode, &update_meta) {
            (TransferMode::AppUpdate, Some(meta)) => {
                if let Err(e) = validate_update_offer_meta(meta) {
                    reject(self, format!("应用更新校验失败：{e}"));
                    self.toast("error", format!("已拒绝应用更新：{e}"));
                    return;
                }
            }
            (TransferMode::AppUpdate, None) => {
                reject(self, "应用更新缺少版本/SHA-256 元数据".to_string());
                return;
            }
            (_, Some(_)) => {
                reject(self, "非更新传输不得携带更新元数据".to_string());
                return;
            }
            (_, None) => {}
        }
        let Some(sess) = &self.session else { return };
        let file_count = entries.iter().filter(|e| !e.is_dir).count();
        let preview: Vec<String> = entries
            .iter()
            .take(12)
            .map(|e| e.rel_path.clone())
            .collect();
        let offer = PendingFileOffer {
            transfer_id: transfer_id.clone(),
            peer_name: sess.info.device_name.clone(),
            peer_ip: sess.remote_ip.clone(),
            transfer_port,
            mode,
            top_level_names: top_level_names.clone(),
            file_count,
            total_bytes,
            entries_preview: preview,
            update_version: update_meta.as_ref().map(|m| m.version.clone()),
        };
        self.incoming_offers.insert(
            transfer_id.clone(),
            IncomingOfferContext {
                transfer_id,
                peer_ip: sess.remote_ip.clone(),
                peer_name: sess.info.device_name.clone(),
                transfer_port,
                token,
                cert_fingerprint: sess.info.cert_fingerprint.clone(),
                mode,
                top_level_names,
                entries,
                total_bytes,
                update_meta,
                expires_at: Instant::now() + offer_ttl(mode),
            },
        );
        let _ = self.event_tx.push(EngineEvent::IncomingFileOffer(offer));
        self.emit_snapshot();
    }

    /// 开始大目录 offer 分片组装：先做头部限额校验，组装完整后
    /// 再走与单帧完全相同的清单校验（register_*）。
    #[allow(clippy::too_many_arguments)]
    fn begin_offer_assembly(
        &mut self,
        kind: AssemblyKind,
        transfer_id: String,
        token: String,
        transfer_port: u16,
        mode: TransferMode,
        top_level_names: Vec<String>,
        total_entries: u32,
        total_bytes: u64,
        update_meta: Option<UpdateOfferMeta>,
    ) {
        let reject = |state: &mut Self, reason: String| {
            state.push_log("warn", format!("已拒绝分片文件邀请：{reason}"));
            state.send_control(ControlMessage::FileReject {
                transfer_id: transfer_id.clone(),
            });
        };
        if let Err(e) = validate_transfer_id(&transfer_id) {
            reject(self, e.to_string());
            return;
        }
        if self.pending_assemblies.contains_key(&transfer_id)
            || self.incoming_offers.contains_key(&transfer_id)
        {
            reject(self, "重复的 transfer_id".to_string());
            return;
        }
        if self.pending_assemblies.len() >= MAX_PENDING_ASSEMBLIES
            || self.incoming_offers.len() >= MAX_INCOMING_OFFERS
        {
            reject(self, "待组装/待确认邀请过多".to_string());
            return;
        }
        if total_entries == 0 || total_entries as usize > MAX_OFFER_ENTRIES {
            reject(self, format!("清单条目总数 {total_entries} 超出允许范围"));
            return;
        }
        if total_bytes > MAX_OFFER_TOTAL_BYTES {
            reject(self, "传输总大小超过上限".to_string());
            return;
        }
        if top_level_names.is_empty() || top_level_names.len() > 1000 {
            reject(self, "顶层文件列表为空或过长".to_string());
            return;
        }
        if kind == AssemblyKind::ClipboardFiles && !self.config.auto_paste_files_enabled {
            return;
        }
        self.pending_assemblies.insert(
            transfer_id,
            PendingAssembly {
                kind,
                assembly: OfferAssembly::new(total_entries as usize, ASSEMBLY_TTL),
                token,
                transfer_port,
                mode,
                top_level_names,
                total_bytes,
                update_meta,
            },
        );
    }

    fn handle_offer_chunk(
        &mut self,
        transfer_id: String,
        index: u32,
        total_chunks: u32,
        entries: Vec<lan_bridge_protocol::FileEntryMeta>,
    ) {
        let Some(pending) = self.pending_assemblies.get_mut(&transfer_id) else {
            // 无对应组装（已过期/被拒绝/伪造分片）：忽略并限频日志
            let should_log = self
                .last_unpaired_reject_log_at
                .map(|t| t.elapsed() >= Duration::from_secs(5))
                .unwrap_or(true);
            if should_log {
                self.last_unpaired_reject_log_at = Some(Instant::now());
                self.push_log(
                    "warn",
                    format!("收到无对应邀请的分片，已忽略: {transfer_id}"),
                );
            }
            return;
        };
        match pending.assembly.push_chunk(index, total_chunks, entries) {
            Ok(None) => {}
            Ok(Some(full_entries)) => {
                let Some(pending) = self.pending_assemblies.remove(&transfer_id) else {
                    return;
                };
                match pending.kind {
                    AssemblyKind::FileOffer => {
                        self.register_incoming_file_offer(
                            transfer_id,
                            pending.token,
                            pending.transfer_port,
                            pending.mode,
                            pending.top_level_names,
                            full_entries,
                            pending.total_bytes,
                            pending.update_meta,
                        );
                    }
                    AssemblyKind::ClipboardFiles => {
                        self.register_pending_paste(
                            transfer_id,
                            pending.token,
                            pending.transfer_port,
                            pending.top_level_names,
                            full_entries,
                            pending.total_bytes,
                        );
                    }
                }
            }
            Err(e) => {
                self.pending_assemblies.remove(&transfer_id);
                self.push_log("warn", format!("offer 分片组装失败，已拒绝：{e}"));
                self.send_control(ControlMessage::FileReject { transfer_id });
            }
        }
    }

    fn handle_capture_event(&mut self, ev: CaptureEvent) {
        match ev {
            CaptureEvent::EmergencyRelease => {
                self.emergency_release_internal("已通过 Ctrl+Alt+Esc 强制切回本机");
            }
            CaptureEvent::ToggleHotkey => {
                self.toggle_remote_control();
            }
            CaptureEvent::EdgeHit { edge, ratio } => {
                if self.control_mode == ControlMode::Local && edge == self.config.peer_edge {
                    self.enter_remote_control(edge, ratio);
                }
            }
            CaptureEvent::Input(input) => {
                if self.control_mode == ControlMode::ControllingRemote && self.session_paired() {
                    let is_up = matches!(
                        input,
                        InputEvent::KeyUp { .. } | InputEvent::MouseButtonUp { .. }
                    );
                    // 先跟踪已发送按下状态（抬起丢失补救依据），再发送
                    self.remote_pressed.apply(&input);
                    if !self.send_control(ControlMessage::Input(input)) && is_up {
                        // KeyUp/ButtonUp 发送失败：标记待全释放，
                        // 重连/下次切入时先发 ReleaseAllInputs。
                        self.pending_release_all = true;
                    }
                }
            }
            CaptureEvent::RemoteFilePasteTriggered => {
                self.start_paste_pull();
            }
        }
    }

    fn toggle_remote_control(&mut self) {
        // 防抖：Ctrl+Alt+S 长按重复触发已在捕获层过滤，引擎再兜底
        // 最小间隔（UI 按钮连点同样适用），防反复切换抖动。
        let now = Instant::now();
        if let Some(last) = self.last_toggle_at {
            if now.duration_since(last) < Duration::from_millis(350) {
                return;
            }
        }
        self.last_toggle_at = Some(now);
        match self.control_mode {
            ControlMode::Local => self.enter_remote_control(self.config.peer_edge, 0.5),
            ControlMode::ControllingRemote => self.emergency_release_internal("快捷键切回本机"),
            ControlMode::ControlledByRemote => {}
        }
    }

    fn enter_remote_control(&mut self, edge: Edge, ratio: f32) {
        if !self.session_paired() {
            return;
        }
        // 上次有抬起丢失：切入前先全释放对端残留
        if self.pending_release_all {
            self.pending_release_all = false;
            self.send_control(ControlMessage::ReleaseAllInputs);
        }
        self.remote_pressed.clear();
        let entry_edge = edge.opposite();
        if !self.send_control(ControlMessage::SwitchToRemote { entry_edge, ratio }) {
            return;
        }
        // 同步修饰键/锁定键状态，避免切入后 CapsLock 等状态不一致
        let sync = self.capture.modifier_lock_state();
        self.send_control(ControlMessage::InputStateSync {
            modifiers: sync.modifiers,
            locks: sync.locks,
        });
        self.control_mode = ControlMode::ControllingRemote;
        self.capture.set_target_edge(None);
        self.capture.set_remote_active(true);
        let _ = self
            .event_tx
            .push(EngineEvent::ControlModeChanged(self.control_mode));
    }

    fn emergency_release_internal(&mut self, reason: &str) {
        self.controlled_entry_edge = None;
        if self.control_mode != ControlMode::Local {
            self.capture.set_remote_active(false);
            self.injector.release_all_inputs();
            // 通知对端切回并全释放其残留键/鼠标键；发送失败则标记
            // 待补救，下次配对/切入时先发 ReleaseAllInputs。
            let sent = self.send_control(ControlMessage::SwitchBackLocal {
                exit_edge: self.config.peer_edge,
                ratio: 0.5,
            });
            let released = self.send_control(ControlMessage::ReleaseAllInputs);
            if (!sent || !released) && !self.remote_pressed.is_empty() {
                self.pending_release_all = true;
            }
            self.remote_pressed.clear();
            self.control_mode = ControlMode::Local;
            self.update_capture_edge();
            let _ = self
                .event_tx
                .push(EngineEvent::ControlModeChanged(self.control_mode));
            self.push_log("info", reason.to_string());
        } else {
            self.capture.set_remote_active(false);
            self.injector.release_all_inputs();
        }
    }

    fn update_capture_edge(&self) {
        if !self.options.enable_hooks {
            return;
        }
        let paired = self
            .session
            .as_ref()
            .map(|s| s.info.paired)
            .unwrap_or(false);
        if paired && self.control_mode == ControlMode::Local {
            self.capture.set_target_edge(Some(self.config.peer_edge));
        } else {
            self.capture.set_target_edge(None);
        }
    }

    fn handle_local_clipboard(&mut self, update: ClipboardUpdate) {
        if !self.config.clipboard_sync_enabled {
            return;
        }
        if !self.session_paired() {
            return;
        }
        // 哈希防环路：与刚应用到本机的对端内容相同 = 自己写入的回声；
        // 与刚发出的内容相同 = 重复通知。都不再发送，不靠时间窗猜测。
        if Some(update.hash) == self.last_applied_clip_hash
            || Some(update.hash) == self.last_sent_clip_hash
        {
            return;
        }

        // 如果本地复制了新的内容，取消尚未消费的远程文件粘贴拦截
        self.pending_remote_paste = None;
        self.capture.set_intercept_paste(false);
        let _ = self
            .event_tx
            .push(EngineEvent::RemoteClipboardFilesReady(None));

        match update.content {
            ClipboardContent::Text(text) => {
                if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
                    return;
                }
                let preview = truncate_chars(&text, 120);
                self.last_sent_clip_preview = Some(preview.clone());
                if self.send_control(ControlMessage::ClipboardSync(ClipboardSyncPayload::Text {
                    text,
                })) {
                    self.last_sent_clip_hash = Some(update.hash);
                    self.push_clip_history("发送", "文本", preview);
                }
            }
            ClipboardContent::ImagePng(png_bytes) => {
                if png_bytes.len() > MAX_CLIPBOARD_IMAGE_BYTES {
                    self.push_log("warn", "剪贴板图片超过 16MB，已跳过自动同步".to_string());
                    return;
                }
                let preview = format!("图片 ({:.1} KB)", png_bytes.len() as f64 / 1024.0);
                if self.send_control(ControlMessage::ClipboardSync(
                    ClipboardSyncPayload::ImagePng { png_bytes },
                )) {
                    self.last_sent_clip_hash = Some(update.hash);
                    self.push_clip_history("发送", "图片", preview);
                }
            }
            ClipboardContent::Files(paths) => {
                if !self.config.auto_paste_files_enabled {
                    return;
                }
                let itx = self.int_tx.clone();
                tokio::spawn(async move {
                    let res = tokio::task::spawn_blocking(move || scan_paths_to_entries(&paths))
                        .await
                        .unwrap_or_else(|e| Err(anyhow!("扫描剪贴板文件异常: {e}")));
                    let _ = itx
                        .push_wait(
                            InternalEvent::ScanFinishedForClipboard { result: res },
                            internal_event_droppable,
                        )
                        .await;
                });
            }
        }
    }

    /// 把剪贴板写入任务交给工作线程（图片解码/编码不在引擎线程）。
    /// 通道满时保留最新待写任务，工作线程完成一个后引擎再补发。
    fn queue_clipboard_write(&mut self, job: ClipboardWriteJob) {
        match self.clip_write_tx.try_send(job) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(job)) => {
                // 只保最新：旧待写任务被新内容顶掉
                self.pending_clip_write = Some(job);
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                self.push_log("warn", "剪贴板写入线程已关闭".to_string());
            }
        }
    }

    fn finish_clipboard_write(
        &mut self,
        kind: &'static str,
        preview: String,
        hash: Option<[u8; 32]>,
        purpose: ClipboardWritePurpose,
        result: std::result::Result<bool, String>,
    ) {
        // 补发被顶掉的最新待写任务
        if let Some(job) = self.pending_clip_write.take() {
            self.queue_clipboard_write(job);
        }
        match (purpose, result) {
            (ClipboardWritePurpose::SyncFromRemote, Ok(true)) => {
                if let Some(h) = hash {
                    self.last_applied_clip_hash = Some(h);
                }
                self.push_clip_history("接收", kind, preview);
            }
            (ClipboardWritePurpose::SyncFromRemote, Ok(false)) => {
                // 自己发出的内容被回声回来，已在工作线程跳过写入
            }
            (ClipboardWritePurpose::SyncFromRemote, Err(e)) => {
                self.push_log("warn", format!("写入{kind}剪贴板失败: {e}"));
            }
            (ClipboardWritePurpose::PasteFiles, Ok(_)) => {
                if let Some(h) = hash {
                    self.last_applied_clip_hash = Some(h);
                }
                // 等系统剪贴板生效后再触发粘贴（不阻塞引擎线程 sleep）
                let itx = self.int_tx.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let _ = itx
                        .push_wait(InternalEvent::TriggerPaste, internal_event_droppable)
                        .await;
                });
            }
            (ClipboardWritePurpose::PasteFiles, Err(e)) => {
                self.toast("error", format!("写入文件剪贴板失败: {e}"));
            }
        }
    }

    fn handle_remote_clipboard(&mut self, payload: ClipboardSyncPayload) {
        if !self.config.clipboard_sync_enabled {
            return;
        }
        // 接收大小上限：超限直接拒绝，绝不清空/覆盖用户当前剪贴板，
        // 也不动待粘贴状态。
        if let Err(reason) = clipboard_payload_within_limits(&payload) {
            self.push_log("warn", format!("已拒绝超限剪贴板同步：{reason}"));
            return;
        }
        match payload {
            ClipboardSyncPayload::Text { text } => {
                self.pending_remote_paste = None;
                self.capture.set_intercept_paste(false);
                let _ = self
                    .event_tx
                    .push(EngineEvent::RemoteClipboardFilesReady(None));
                let preview = truncate_chars(&text, 120);
                self.queue_clipboard_write(ClipboardWriteJob {
                    content: ClipboardContent::Text(text),
                    kind: "文本",
                    preview,
                    skip_if_hash: self.last_sent_clip_hash,
                    purpose: ClipboardWritePurpose::SyncFromRemote,
                });
            }
            ClipboardSyncPayload::ImagePng { png_bytes } => {
                self.pending_remote_paste = None;
                self.capture.set_intercept_paste(false);
                let _ = self
                    .event_tx
                    .push(EngineEvent::RemoteClipboardFilesReady(None));
                let preview = format!("图片 ({:.1} KB)", png_bytes.len() as f64 / 1024.0);
                // 16MB PNG 解码在剪贴板工作线程做，引擎线程只投递
                self.queue_clipboard_write(ClipboardWriteJob {
                    content: ClipboardContent::ImagePng(png_bytes),
                    kind: "图片",
                    preview,
                    skip_if_hash: self.last_sent_clip_hash,
                    purpose: ClipboardWritePurpose::SyncFromRemote,
                });
            }
            ClipboardSyncPayload::FilesOffer {
                transfer_id,
                token,
                transfer_port,
                top_level_names,
                entries,
                total_bytes,
            } => {
                self.register_pending_paste(
                    transfer_id,
                    token,
                    transfer_port,
                    top_level_names,
                    entries,
                    total_bytes,
                );
            }
        }
    }

    /// 注册待粘贴的远程文件邀请（单帧/分片组装共用）。
    fn register_pending_paste(
        &mut self,
        transfer_id: String,
        token: String,
        transfer_port: u16,
        top_level_names: Vec<String>,
        entries: Vec<lan_bridge_protocol::FileEntryMeta>,
        total_bytes: u64,
    ) {
        if !self.config.auto_paste_files_enabled {
            return;
        }
        // 该 id 拉取时要原样回给发送端、也会拼进粘贴缓存目录，先校验
        if let Err(e) = validate_transfer_id(&transfer_id) {
            self.push_log("warn", format!("已拒绝剪贴板文件邀请：{e}"));
            return;
        }
        if let Err(e) = validate_offer_manifest(
            TransferMode::ClipboardPaste,
            &top_level_names,
            &entries,
            total_bytes,
        ) {
            self.push_log("warn", format!("已拒绝剪贴板文件邀请：{e}"));
            return;
        }
        let Some(sess) = &self.session else { return };
        let file_count = entries.iter().filter(|e| !e.is_dir).count();
        self.pending_remote_paste = Some(IncomingOfferContext {
            transfer_id: transfer_id.clone(),
            peer_ip: sess.remote_ip.clone(),
            peer_name: sess.info.device_name.clone(),
            transfer_port,
            token,
            cert_fingerprint: sess.info.cert_fingerprint.clone(),
            mode: TransferMode::ClipboardPaste,
            top_level_names: top_level_names.clone(),
            entries,
            total_bytes,
            update_meta: None,
            expires_at: Instant::now() + offer_ttl(TransferMode::ClipboardPaste),
        });
        self.capture.set_intercept_paste(true);
        let notice = RemoteClipboardFileNotice {
            transfer_id,
            top_level_names: top_level_names.clone(),
            file_count,
            total_bytes,
        };
        let _ = self
            .event_tx
            .push(EngineEvent::RemoteClipboardFilesReady(Some(notice)));
        self.push_clip_history(
            "接收",
            "待粘贴文件",
            format!(
                "{} ({file_count} 个文件，按 Ctrl+V 拉取)",
                top_level_names.join(", ")
            ),
        );
    }

    async fn finish_scan_for_send(
        &mut self,
        transfer_id: String,
        mode: TransferMode,
        result: Result<(
            Vec<String>,
            Vec<lan_bridge_protocol::FileEntryMeta>,
            HashMap<String, PathBuf>,
            u64,
        )>,
    ) {
        // 扫描期间用户已取消：不再发邀请、不登记令牌
        if self
            .transfers
            .get(&transfer_id)
            .map(|tr| tr.status == TransferStatus::Cancelled)
            .unwrap_or(false)
        {
            self.push_log("info", format!("传输已取消，扫描结果作废: {transfer_id}"));
            return;
        }
        let Some((peer_name, peer_fp, tx)) =
            self.session.as_ref().filter(|s| s.info.paired).map(|s| {
                (
                    s.info.device_name.clone(),
                    s.info.cert_fingerprint.clone(),
                    s.tx.clone(),
                )
            })
        else {
            return;
        };
        match result {
            Ok((top_level_names, entries, files_by_rel, total_bytes)) => {
                // 发送前自检清单；应用更新另生成版本+SHA-256 元数据随 offer 传递
                if let Err(e) =
                    validate_offer_manifest(mode, &top_level_names, &entries, total_bytes)
                {
                    self.toast("error", format!("文件清单校验失败，未发送: {e}"));
                    return;
                }
                let update_meta = if mode == TransferMode::AppUpdate {
                    let Some(exe_path) = files_by_rel.values().next().cloned() else {
                        self.toast("error", "更新包文件缺失，未发送");
                        return;
                    };
                    match tokio::task::spawn_blocking(move || build_update_offer_meta(&exe_path))
                        .await
                    {
                        Ok(Ok(meta)) => Some(meta),
                        Ok(Err(e)) => {
                            self.toast("error", format!("生成更新包校验信息失败: {e}"));
                            return;
                        }
                        Err(e) => {
                            self.toast("error", format!("生成更新包校验信息异常: {e}"));
                            return;
                        }
                    }
                } else {
                    None
                };
                let token = random_token();
                let file_count = entries.iter().filter(|e| !e.is_dir).count();
                self.registry
                    .insert_offer(ActiveOfferMeta {
                        transfer_id: transfer_id.clone(),
                        token: token.clone(),
                        mode,
                        top_level_names: top_level_names.clone(),
                        entries: entries.clone(),
                        files_by_rel,
                        total_bytes,
                        // 令牌绑定接收设备握手指纹 + 过期 + 一次性领取
                        peer_cert_fingerprint: Some(peer_fp),
                        expires_at: Instant::now() + offer_ttl(mode),
                    })
                    .await;
                // 大目录清单分片发送，单帧不超限、不打死控制连接
                let sent = send_file_offer(
                    &tx,
                    &transfer_id,
                    token,
                    self.config.transfer_port,
                    mode,
                    &top_level_names,
                    &entries,
                    total_bytes,
                    update_meta,
                );
                if !sent {
                    self.registry.remove_offer(&transfer_id).await;
                    if let Some(mut tr) = self.transfers.get(&transfer_id).cloned() {
                        tr.status = TransferStatus::Failed;
                        tr.error = Some("发送文件邀请失败（连接已断开或队列积压）".to_string());
                        self.record_transfer(tr);
                    }
                    self.toast("error", "发送文件邀请失败，请检查连接后重试");
                    return;
                }
                self.record_transfer(TransferProgressEvent {
                    transfer_id,
                    direction: TransferDirection::Send,
                    mode,
                    status: TransferStatus::Pending,
                    peer_name,
                    top_level_names,
                    file_count,
                    transferred_bytes: 0,
                    total_bytes,
                    speed_bytes_per_sec: 0,
                    save_dir: None,
                    error: None,
                });
            }
            Err(e) => {
                if let Some(mut tr) = self.transfers.get(&transfer_id).cloned() {
                    tr.status = TransferStatus::Failed;
                    tr.error = Some(e.to_string());
                    self.record_transfer(tr);
                }
                self.toast("error", format!("准备发送文件失败: {e}"));
            }
        }
    }

    async fn finish_scan_for_clipboard(
        &mut self,
        result: Result<(
            Vec<String>,
            Vec<lan_bridge_protocol::FileEntryMeta>,
            HashMap<String, PathBuf>,
            u64,
        )>,
    ) {
        let Some((peer_fp, tx)) = self
            .session
            .as_ref()
            .filter(|s| s.info.paired)
            .map(|s| (s.info.cert_fingerprint.clone(), s.tx.clone()))
        else {
            return;
        };
        if let Ok((top_level_names, entries, files_by_rel, total_bytes)) = result {
            if let Err(e) = validate_offer_manifest(
                TransferMode::ClipboardPaste,
                &top_level_names,
                &entries,
                total_bytes,
            ) {
                self.push_log("warn", format!("剪贴板文件清单校验失败，未发送: {e}"));
                return;
            }
            let transfer_id = Uuid::new_v4().to_string();
            let token = random_token();
            let file_count = entries.iter().filter(|e| !e.is_dir).count();
            self.registry
                .insert_offer(ActiveOfferMeta {
                    transfer_id: transfer_id.clone(),
                    token: token.clone(),
                    mode: TransferMode::ClipboardPaste,
                    top_level_names: top_level_names.clone(),
                    entries: entries.clone(),
                    files_by_rel,
                    total_bytes,
                    peer_cert_fingerprint: Some(peer_fp),
                    expires_at: Instant::now() + offer_ttl(TransferMode::ClipboardPaste),
                })
                .await;
            let sent = send_clipboard_files_offer(
                &tx,
                &transfer_id,
                token,
                self.config.transfer_port,
                &top_level_names,
                &entries,
                total_bytes,
            );
            if !sent {
                self.registry.remove_offer(&transfer_id).await;
                self.push_log("warn", "发送剪贴板文件邀请失败".to_string());
                return;
            }
            self.push_clip_history(
                "发送",
                "文件引用",
                format!("{} ({file_count} 个文件)", top_level_names.join(", ")),
            );
        }
    }

    async fn accept_incoming_offer(
        &mut self,
        transfer_id: String,
        save_dir: PathBuf,
        conflict_policy: FileConflictPolicy,
    ) {
        // 接受时复查：会话须仍处于已配对状态，transfer_id 须合法
        if !self.session_paired() || validate_transfer_id(&transfer_id).is_err() {
            self.incoming_offers.remove(&transfer_id);
            let _ = self
                .event_tx
                .push(EngineEvent::OfferCleared { transfer_id });
            self.toast("error", "对端未配对或传输标识非法，已拒绝接收");
            return;
        }
        let Some(ctx) = self.incoming_offers.remove(&transfer_id) else {
            return;
        };
        if ctx.is_expired() {
            let _ = self
                .event_tx
                .push(EngineEvent::OfferCleared { transfer_id });
            self.toast("error", "文件邀请已过期，请让对端重新发送");
            return;
        }
        self.send_control(ControlMessage::FileAccept {
            transfer_id: transfer_id.clone(),
        });
        let _ = self.event_tx.push(EngineEvent::OfferCleared {
            transfer_id: transfer_id.clone(),
        });

        let cancel = self.registry.register_cancel(transfer_id.clone()).await;
        let registry = self.registry.clone();
        let itx = self.int_tx.clone();
        let file_count = ctx.entries.iter().filter(|e| !e.is_dir).count();

        let params = PullTransferParams {
            peer_ip: ctx.peer_ip,
            peer_name: ctx.peer_name,
            transfer_port: ctx.transfer_port,
            cert_fingerprint: ctx.cert_fingerprint,
            client_identity: self.identity.clone(),
            transfer_id: transfer_id.clone(),
            token: ctx.token,
            mode: ctx.mode,
            dest_dir: save_dir,
            conflict_policy,
            top_level_names: ctx.top_level_names,
            expected_entries: ctx.entries,
            file_count,
            total_bytes: ctx.total_bytes,
            cancel,
        };

        tokio::spawn(async move {
            let itx_prog = itx.clone();
            let res = pull_transfer(params, move |ev| {
                let _ = itx_prog.push_evicting(
                    InternalEvent::TransferProgress(ev),
                    internal_event_droppable,
                );
            })
            .await;
            registry.finish_cancel(&transfer_id).await;
            if let Err(e) = res {
                tracing::warn!("接收文件失败 ({transfer_id}): {e:#}");
            }
        });
    }

    fn start_paste_pull(&mut self) {
        let Some(ctx) = self.pending_remote_paste.take() else {
            return;
        };
        let _ = self
            .event_tx
            .push(EngineEvent::RemoteClipboardFilesReady(None));
        if !self.session_paired() {
            self.capture.set_intercept_paste(false);
            self.toast("error", "对端未配对，已取消跨机粘贴");
            return;
        }
        if ctx.is_expired() {
            self.capture.set_intercept_paste(false);
            self.toast("error", "剪贴板文件邀请已过期，请让对端重新复制");
            return;
        }
        // 必须原样使用发送端登记的 transfer_id：发送端按该 id 查 offer，
        // 本地新生成一个 id 必然对不上、拉取必失败。
        let transfer_id = ctx.transfer_id.clone();
        let dest_dir = match join_transfer_id(&self.paste_cache_dir, &transfer_id) {
            Ok(dir) => dir,
            Err(e) => {
                self.capture.set_intercept_paste(false);
                self.toast("error", format!("跨机粘贴标识非法，已取消: {e}"));
                return;
            }
        };
        let file_count = ctx.entries.iter().filter(|e| !e.is_dir).count();
        let registry = self.registry.clone();
        let itx = self.int_tx.clone();
        let client_identity = self.identity.clone();

        self.toast("info", "正在从对端拉取剪贴板文件...");
        tokio::spawn(async move {
            let cancel = registry.register_cancel(transfer_id.clone()).await;
            let params = PullTransferParams {
                peer_ip: ctx.peer_ip,
                peer_name: ctx.peer_name,
                transfer_port: ctx.transfer_port,
                cert_fingerprint: ctx.cert_fingerprint,
                client_identity,
                transfer_id: transfer_id.clone(),
                token: ctx.token,
                mode: TransferMode::ClipboardPaste,
                dest_dir,
                conflict_policy: FileConflictPolicy::Rename,
                top_level_names: ctx.top_level_names,
                expected_entries: ctx.entries,
                file_count,
                total_bytes: ctx.total_bytes,
                cancel,
            };
            let itx_prog = itx.clone();
            let res = pull_transfer(params, move |ev| {
                let _ = itx_prog.push_evicting(
                    InternalEvent::TransferProgress(ev),
                    internal_event_droppable,
                );
            })
            .await;
            registry.finish_cancel(&transfer_id).await;
            let _ = itx
                .push_wait(
                    InternalEvent::PastePullDone {
                        transfer_id,
                        result: res,
                    },
                    internal_event_droppable,
                )
                .await;
        });
    }

    async fn accept_app_update(&mut self, transfer_id: String) {
        // 写任何文件之前先净化 transfer_id 并确认会话仍已配对；
        // 非法 id（如 ../ 穿越）直接拒绝，绝不拼路径。
        if !self.session_paired() || validate_transfer_id(&transfer_id).is_err() {
            self.incoming_offers.remove(&transfer_id);
            self.send_control(ControlMessage::FileReject {
                transfer_id: transfer_id.clone(),
            });
            let _ = self
                .event_tx
                .push(EngineEvent::OfferCleared { transfer_id });
            self.push_log(
                "warn",
                "已拒绝应用更新：对端未配对或 transfer_id 非法".to_string(),
            );
            self.toast("error", "应用更新请求非法，已拒绝");
            return;
        }
        // 去管理员后单独处理提权场景：程序装在 Program Files 等
        // 不可写目录时，普通权限无法替换 exe。下载前先探活可写性，
        // 不可写就明确报错并保留邀请（用户以管理员身份重开本程序后
        // 可在邀请过期前重试），不白下载、不静默失败。
        if let Ok(current_exe) = std::env::current_exe() {
            if let Some(exe_dir) = current_exe.parent() {
                if !dir_is_writable(exe_dir) {
                    self.push_log(
                        "error",
                        format!(
                            "应用更新无法进行：程序目录 {} 不可写（普通权限）",
                            exe_dir.display()
                        ),
                    );
                    self.toast(
                        "error",
                        "程序所在目录不可写，无法自更新：请右键以管理员身份运行本程序后重试，或将程序移到用户目录（如桌面/文档）再更新",
                    );
                    return;
                }
            }
        }
        let Some(ctx) = self.incoming_offers.remove(&transfer_id) else {
            return;
        };
        if ctx.mode != TransferMode::AppUpdate {
            self.incoming_offers.insert(transfer_id, ctx);
            return;
        }
        if ctx.is_expired() {
            let _ = self
                .event_tx
                .push(EngineEvent::OfferCleared { transfer_id });
            self.toast("error", "应用更新邀请已过期，请让对端重新推送");
            return;
        }
        let Some(update_meta) = ctx.update_meta.clone() else {
            self.toast("error", "应用更新缺少版本/SHA-256 元数据，已拒绝");
            return;
        };
        if let Err(e) = validate_update_offer_meta(&update_meta) {
            self.toast("error", format!("应用更新校验失败，已拒绝: {e}"));
            return;
        }
        let current_exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                self.toast("error", format!("无法定位当前程序路径: {e}"));
                return;
            }
        };
        let Some(exe_dir) = current_exe.parent() else {
            self.toast("error", "无法定位当前程序所在目录");
            return;
        };
        // join 后再确认仍是更新临时目录的直接子项（双重防穿越）
        let tmp_root = match join_transfer_id(&exe_dir.join(".lanbridge_update_tmp"), &transfer_id)
        {
            Ok(dir) => dir,
            Err(e) => {
                self.toast("error", format!("应用更新标识非法，已拒绝: {e}"));
                return;
            }
        };

        self.send_control(ControlMessage::FileAccept {
            transfer_id: transfer_id.clone(),
        });
        let _ = self.event_tx.push(EngineEvent::OfferCleared {
            transfer_id: transfer_id.clone(),
        });
        self.toast("info", "正在下载更新包，完成后将自动重启...");

        let cancel = self.registry.register_cancel(transfer_id.clone()).await;
        let registry = self.registry.clone();
        let itx = self.int_tx.clone();
        let file_count = ctx.entries.iter().filter(|e| !e.is_dir).count();
        let dest_dir = tmp_root.clone();

        let params = PullTransferParams {
            peer_ip: ctx.peer_ip,
            peer_name: ctx.peer_name,
            transfer_port: ctx.transfer_port,
            cert_fingerprint: ctx.cert_fingerprint,
            client_identity: self.identity.clone(),
            transfer_id: transfer_id.clone(),
            token: ctx.token,
            mode: TransferMode::AppUpdate,
            dest_dir,
            conflict_policy: FileConflictPolicy::Overwrite,
            top_level_names: ctx.top_level_names,
            expected_entries: ctx.entries,
            file_count,
            total_bytes: ctx.total_bytes,
            cancel,
        };

        tokio::spawn(async move {
            let itx_prog = itx.clone();
            let res = pull_transfer(params, move |ev| {
                let _ = itx_prog.push_evicting(
                    InternalEvent::TransferProgress(ev),
                    internal_event_droppable,
                );
            })
            .await;
            registry.finish_cancel(&transfer_id).await;
            let _ = itx
                .push_wait(
                    InternalEvent::AppUpdatePulled {
                        transfer_id,
                        tmp_root,
                        update_meta,
                        result: res,
                    },
                    internal_event_droppable,
                )
                .await;
        });
    }

    async fn finish_app_update_pull(
        &mut self,
        _transfer_id: String,
        tmp_root: PathBuf,
        update_meta: UpdateOfferMeta,
        result: Result<Vec<PathBuf>>,
    ) -> bool {
        let pulled = match result {
            Ok(paths) if !paths.is_empty() => paths[0].clone(),
            Ok(_) => {
                let _ = std::fs::remove_dir_all(&tmp_root);
                self.toast("error", "更新包内容为空");
                return false;
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(&tmp_root);
                self.toast("error", format!("下载更新失败: {e}"));
                return false;
            }
        };

        // 替换前完整校验：PE 格式 + SHA-256 与 offer 一致 + 版本禁降级
        // + PE 版本资源与声明一致。任一失败都不动当前程序。
        if let Err(e) = verify_update_package(&pulled, &update_meta) {
            let _ = std::fs::remove_dir_all(&tmp_root);
            self.push_log("error", format!("更新包校验失败，已取消更新: {e}"));
            self.toast("error", format!("更新包校验失败，已取消更新: {e}"));
            return false;
        }

        let current_exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&tmp_root);
                self.toast("error", format!("无法获取当前程序路径: {e}"));
                return false;
            }
        };
        let new_exe = sibling_with_suffix(&current_exe, ".new");
        if new_exe.exists() {
            let _ = std::fs::remove_file(&new_exe);
        }
        if let Err(e) = std::fs::rename(&pulled, &new_exe) {
            let _ = std::fs::remove_dir_all(&tmp_root);
            self.toast(
                "error",
                format!("准备更新文件失败（目录可能无写权限）: {e}"),
            );
            return false;
        }
        let _ = std::fs::remove_dir_all(&tmp_root);

        // 先停止 Hook、剪贴板监听与 TCP 监听端口，确保新版拉起后端口立即可用
        self.teardown_session("正在安装更新并重启", None);
        self.capture.stop();
        self.clipboard.stop();
        self.shutdown_token.cancel();
        tokio::time::sleep(Duration::from_millis(200)).await;

        if let Err(e) = swap_executable(&current_exe, &new_exe) {
            let _ = std::fs::remove_file(&new_exe);
            self.push_log("error", format!("热替换程序失败: {e:#}"));
            self.toast("error", format!("替换失败: {e}"));
            return false;
        }

        if let Err(e) = spawn_restarted_exe(&current_exe) {
            self.push_log(
                "error",
                format!("新版已替换但自动重启失败，请手动启动: {e:#}"),
            );
            self.toast("warn", "新版已就绪，请手动重新打开程序");
        }
        let _ = self.event_tx.push(EngineEvent::ExitForUpdate);
        true
    }

    fn finish_paste_pull(&mut self, _transfer_id: String, result: Result<Vec<PathBuf>>) {
        match result {
            Ok(paths) if !paths.is_empty() => {
                // 写入剪贴板走工作线程，完成后由 finish_clipboard_write
                // 延时触发粘贴（不在引擎线程 sleep/解码）。
                self.queue_clipboard_write(ClipboardWriteJob {
                    content: ClipboardContent::Files(paths),
                    kind: "文件",
                    preview: String::new(),
                    skip_if_hash: None,
                    purpose: ClipboardWritePurpose::PasteFiles,
                });
            }
            Ok(_) => {}
            Err(e) => {
                self.toast("error", format!("跨机粘贴拉取失败: {e}"));
            }
        }
    }

    fn handle_tick(&mut self) {
        self.heartbeat_seq += 1;
        let seq = self.heartbeat_seq;
        let mut timed_out = false;
        let mut was_paired = false;
        if let Some(sess) = &self.session {
            let _ = push_control(&sess.tx, ControlMessage::Heartbeat { seq });
            was_paired = sess.info.paired;
            if sess.last_heartbeat.elapsed() > HEARTBEAT_TIMEOUT {
                timed_out = true;
            }
        }
        if timed_out {
            // 半开连接（拔网线/休眠唤醒）：清会话、关流、释放光标与
            // 全部键/鼠标键状态，退避后自动重连已配对设备。
            // 旧实现只释放本地键鼠、会话留着，UI 显示仍连接、输入发进黑洞。
            self.teardown_session("心跳超时（>6s），已断开半开连接", None);
            if was_paired {
                self.schedule_reconnect_backoff();
                self.toast_rate_limited(
                    "heartbeat_timeout",
                    "warn",
                    "与对端连接已中断（心跳超时），将自动重连",
                );
            }
        }
        // 配对防疲劳记账清理：陌生指纹可被轮换伪造，冷却/弹窗历史
        // 若只增不减会被刷成无界增长；过期项每 Tick 清掉。
        prune_pairing_fatigue_state(
            &mut self.pairing_cooldown_until,
            &mut self.pairing_prompt_history,
            Instant::now(),
        );
        // 过期 offer/令牌周期清理：incoming 邀请过期清弹窗，
        // pending 粘贴过期关拦截，outgoing 令牌过期作废，
        // 分片组装超时作废并通知对端。
        let expired_ids: Vec<String> = self
            .incoming_offers
            .iter()
            .filter(|(_, ctx)| ctx.is_expired())
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired_ids {
            self.incoming_offers.remove(&id);
            let _ = self
                .event_tx
                .push(EngineEvent::OfferCleared { transfer_id: id });
        }
        let expired_assemblies: Vec<String> = self
            .pending_assemblies
            .iter()
            .filter(|(_, pending)| pending.assembly.is_expired())
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired_assemblies {
            self.pending_assemblies.remove(&id);
            self.push_log("warn", format!("offer 分片组装超时，已作废: {id}"));
            self.send_control(ControlMessage::FileReject { transfer_id: id });
        }
        if self
            .pending_remote_paste
            .as_ref()
            .map(|ctx| ctx.is_expired())
            .unwrap_or(false)
        {
            self.pending_remote_paste = None;
            self.capture.set_intercept_paste(false);
            let _ = self
                .event_tx
                .push(EngineEvent::RemoteClipboardFilesReady(None));
        }
        {
            let registry = self.registry.clone();
            tokio::spawn(async move {
                registry.purge_expired().await;
            });
        }
        if self.session.is_none() {
            self.maybe_auto_connect_secondary();
        }
    }
}

/// 向出站队列投递一条控制消息，返回是否入队。
/// 策略：移动/滚轮满时只淘汰旧移动/滚轮，挤不进就丢本次（保最新位置
/// 靠后续移动）；离散输入与控制消息淘汰最旧可丢输入，队列全是控制
/// 消息时拒绝（调用方感知失败，写任务超时最终断开收敛，不静默积压）。
fn push_control(queue: &Arc<OutboundQueue>, msg: ControlMessage) -> bool {
    let is_move_or_wheel = matches!(
        msg,
        ControlMessage::Input(InputEvent::MouseMoveRelative { .. } | InputEvent::MouseWheel { .. })
    );
    let outcome = if is_move_or_wheel {
        queue.push_evicting((Instant::now(), msg), |(_, m)| {
            matches!(
                m,
                ControlMessage::Input(
                    InputEvent::MouseMoveRelative { .. } | InputEvent::MouseWheel { .. }
                )
            )
        })
    } else {
        queue.push_evicting((Instant::now(), msg), |(_, m)| {
            matches!(
                m,
                ControlMessage::Input(
                    InputEvent::MouseMoveRelative { .. }
                        | InputEvent::MouseWheel { .. }
                        | InputEvent::KeyDown { .. }
                        | InputEvent::MouseButtonDown { .. }
                )
            )
        })
    };
    matches!(outcome, PushOutcome::Queued | PushOutcome::EvictedOldest(_))
}

/// 发送文件邀请：清单过大时分片（FileOfferStart + OfferEntriesChunk），
/// 单帧永不逼近 32MiB 上限。返回是否全部入队。
#[allow(clippy::too_many_arguments)]
fn send_file_offer(
    tx: &Arc<OutboundQueue>,
    transfer_id: &str,
    token: String,
    transfer_port: u16,
    mode: TransferMode,
    top_level_names: &[String],
    entries: &[lan_bridge_protocol::FileEntryMeta],
    total_bytes: u64,
    update_meta: Option<UpdateOfferMeta>,
) -> bool {
    if !offer_needs_chunking(entries) {
        return push_control(
            tx,
            ControlMessage::FileOffer {
                transfer_id: transfer_id.to_string(),
                token,
                transfer_port,
                mode,
                top_level_names: top_level_names.to_vec(),
                entries: entries.to_vec(),
                total_bytes,
                update_meta,
            },
        );
    }
    if !push_control(
        tx,
        ControlMessage::FileOfferStart {
            transfer_id: transfer_id.to_string(),
            token,
            transfer_port,
            mode,
            top_level_names: top_level_names.to_vec(),
            total_entries: entries.len() as u32,
            total_bytes,
            update_meta,
        },
    ) {
        return false;
    }
    send_offer_chunks(tx, transfer_id, entries)
}

/// 发送剪贴板文件邀请（大目录同样分片）。
fn send_clipboard_files_offer(
    tx: &Arc<OutboundQueue>,
    transfer_id: &str,
    token: String,
    transfer_port: u16,
    top_level_names: &[String],
    entries: &[lan_bridge_protocol::FileEntryMeta],
    total_bytes: u64,
) -> bool {
    if !offer_needs_chunking(entries) {
        return push_control(
            tx,
            ControlMessage::ClipboardSync(ClipboardSyncPayload::FilesOffer {
                transfer_id: transfer_id.to_string(),
                token,
                transfer_port,
                top_level_names: top_level_names.to_vec(),
                entries: entries.to_vec(),
                total_bytes,
            }),
        );
    }
    if !push_control(
        tx,
        ControlMessage::ClipboardFilesOfferStart {
            transfer_id: transfer_id.to_string(),
            token,
            transfer_port,
            top_level_names: top_level_names.to_vec(),
            total_entries: entries.len() as u32,
            total_bytes,
        },
    ) {
        return false;
    }
    send_offer_chunks(tx, transfer_id, entries)
}

fn send_offer_chunks(
    tx: &Arc<OutboundQueue>,
    transfer_id: &str,
    entries: &[lan_bridge_protocol::FileEntryMeta],
) -> bool {
    let ranges = offer_chunk_ranges(entries);
    let total_chunks = ranges.len() as u32;
    for (index, (start, end)) in ranges.into_iter().enumerate() {
        if !push_control(
            tx,
            ControlMessage::OfferEntriesChunk {
                transfer_id: transfer_id.to_string(),
                index: index as u32,
                total_chunks,
                entries: entries[start..end].to_vec(),
            },
        ) {
            // 分片中途入队失败：尽力通知对端作废半成品组装，
            // 不让它占组装槽位等 120s TTL（队列已满时此条也可能
            // 入队失败，TTL 仍是兜底）。
            let _ = push_control(
                tx,
                ControlMessage::FileCancel {
                    transfer_id: transfer_id.to_string(),
                },
            );
            return false;
        }
    }
    true
}

async fn push_peer_disconnected(itx: &Arc<InternalQueue>, session_id: u64, reason: String) {
    let _ = itx
        .push_wait_timeout(
            InternalEvent::Peer(PeerWireEvent::Disconnected { session_id, reason }),
            internal_event_droppable,
            Duration::from_secs(5),
        )
        .await;
}

/// 输入事件是否已过期应丢弃：移动/滚轮/按下积压超过阈值丢弃，
/// 抬起永不过期。received_at 为入队/到达时刻。
fn input_event_stale(ev: &InputEvent, received_at: Instant, now: Instant) -> bool {
    match ev {
        InputEvent::KeyUp { .. } | InputEvent::MouseButtonUp { .. } => false,
        _ => now.duration_since(received_at) > INPUT_STALE_AFTER,
    }
}

/// 自动重连退避：2s -> 5s -> 10s -> 20s -> 40s -> 60s 封顶。
/// 配对成功或用户手动连接时清零。
#[derive(Debug, Clone, Default)]
struct ReconnectBackoff {
    failures: u32,
}

impl ReconnectBackoff {
    fn new() -> Self {
        Self { failures: 0 }
    }

    fn record_failure(&mut self) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let secs = match self.failures {
            1 => 2,
            2 => 5,
            3 => 10,
            4 => 20,
            5 => 40,
            _ => 60,
        };
        Duration::from_secs(secs)
    }

    fn reset(&mut self) {
        self.failures = 0;
    }
}

/// 合并主循环同批已排队的紧邻相对鼠标移动（零附加延迟，严格保序）：
/// - 紧邻的同会话 `Peer(Message(Input(MouseMoveRelative)))` 合并增量并保留最新 `received_at`；
/// - 紧邻的 `Capture(Input(MouseMoveRelative))` 合并增量；
/// - 其余所有事件原样按序输出。
fn coalesce_internal_events(batch: Vec<InternalEvent>) -> Vec<InternalEvent> {
    let mut out: Vec<InternalEvent> = Vec::with_capacity(batch.len());
    for ev in batch {
        match ev {
            InternalEvent::Peer(PeerWireEvent::Message {
                session_id,
                msg: ControlMessage::Input(InputEvent::MouseMoveRelative { dx, dy }),
                received_at,
            }) => {
                if let Some(InternalEvent::Peer(PeerWireEvent::Message {
                    session_id: prev_sid,
                    msg:
                        ControlMessage::Input(InputEvent::MouseMoveRelative {
                            dx: prev_dx,
                            dy: prev_dy,
                        }),
                    received_at: prev_at,
                })) = out.last_mut()
                {
                    if *prev_sid == session_id {
                        *prev_dx = prev_dx.saturating_add(dx);
                        *prev_dy = prev_dy.saturating_add(dy);
                        *prev_at = received_at;
                        continue;
                    }
                }
                out.push(InternalEvent::Peer(PeerWireEvent::Message {
                    session_id,
                    msg: ControlMessage::Input(InputEvent::MouseMoveRelative { dx, dy }),
                    received_at,
                }));
            }
            InternalEvent::Capture(CaptureEvent::Input(InputEvent::MouseMoveRelative {
                dx,
                dy,
            })) => {
                if let Some(InternalEvent::Capture(CaptureEvent::Input(
                    InputEvent::MouseMoveRelative {
                        dx: prev_dx,
                        dy: prev_dy,
                    },
                ))) = out.last_mut()
                {
                    *prev_dx = prev_dx.saturating_add(dx);
                    *prev_dy = prev_dy.saturating_add(dy);
                    continue;
                }
                out.push(InternalEvent::Capture(CaptureEvent::Input(
                    InputEvent::MouseMoveRelative { dx, dy },
                )));
            }
            other => out.push(other),
        }
    }
    out
}

/// 合并积压的捕获事件：连续鼠标移动合并增量，滚轮合并，
/// 离散事件保持顺序不合并。
fn coalesce_capture_events(batch: Vec<CaptureEvent>) -> Vec<CaptureEvent> {
    let mut out: Vec<CaptureEvent> = Vec::with_capacity(batch.len());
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

async fn run_peer_stream(
    session_id: u64,
    tls: tokio_rustls::TlsStream<TcpStream>,
    remote_ip: String,
    remote_port: u16,
    observed_fp: Option<String>,
    local_hello: ControlMessage,
    itx: Arc<InternalQueue>,
) {
    // 统一关流令牌：引擎 teardown/拒绝、心跳超时、读写异常任一触发，
    // 读写两半部都关闭，TCP 真正断开，不堆积僵尸流。
    let close = CancellationToken::new();
    let (mut reader, mut writer) = tokio::io::split(tls);

    let hello_write = tokio::select! {
        _ = close.cancelled() => None,
        r = tokio::time::timeout(HANDSHAKE_TIMEOUT, write_frame(&mut writer, &local_hello)) => Some(r),
    };
    match hello_write {
        Some(Ok(Ok(()))) => {}
        Some(Ok(Err(e))) => {
            push_peer_disconnected(&itx, session_id, format!("发送 Hello 失败: {e}")).await;
            return;
        }
        _ => {
            push_peer_disconnected(&itx, session_id, "发送 Hello 超时".to_string()).await;
            return;
        }
    }

    // Hello 交换超时：连上后不发 Hello 的连接不能长期占名额
    let hello_read = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        read_frame::<_, ControlMessage>(&mut reader),
    )
    .await;
    let remote_hello: ControlMessage = match hello_read {
        Ok(Ok(Some(msg))) => msg,
        Ok(Ok(None)) => {
            push_peer_disconnected(&itx, session_id, "对端在握手期间关闭连接".to_string()).await;
            return;
        }
        Ok(Err(e)) => {
            push_peer_disconnected(&itx, session_id, format!("读取 Hello 失败: {e}")).await;
            return;
        }
        Err(_) => {
            push_peer_disconnected(&itx, session_id, "等待对端 Hello 超时".to_string()).await;
            return;
        }
    };
    if !matches!(remote_hello, ControlMessage::Hello { .. }) {
        push_peer_disconnected(&itx, session_id, "对端首帧不是 Hello，已断开".to_string()).await;
        return;
    }

    let outbound = Arc::new(BoundedQueue::new(
        OUTBOUND_QUEUE_CAP,
        OverflowPolicy::Reject,
    ));
    let connected_outcome = itx
        .push_wait_timeout(
            InternalEvent::Peer(PeerWireEvent::Connected {
                session_id,
                remote_ip,
                remote_port,
                observed_fp,
                hello: remote_hello,
                tx: outbound.clone(),
                close: close.clone(),
            }),
            internal_event_droppable,
            Duration::from_secs(5),
        )
        .await;
    if !matches!(
        connected_outcome,
        PushOutcome::Queued | PushOutcome::EvictedOldest(_)
    ) {
        // 引擎已关闭或长时间 wedged：直接关流，不留僵尸连接
        close.cancel();
        outbound.close();
        return;
    }

    // 写任务：有界队列批量合并发送；写入超时断开；关流时尽力
    // flush 已排队控制消息（如拒绝原因）后 shutdown 写半部。
    let writer_close = close.clone();
    let writer_queue = outbound.clone();
    let writer_task = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        loop {
            let first = tokio::select! {
                _ = writer_close.cancelled() => break,
                item = writer_queue.pop_async() => match item {
                    Some(item) => item,
                    None => break,
                },
            };
            let mut batch = vec![first];
            batch.extend(writer_queue.drain_batch(255));
            // 丢弃积压过期的移动/按下，抬起与控制消息保留
            let now = Instant::now();
            let msgs: Vec<ControlMessage> = batch
                .into_iter()
                .filter(|(queued_at, msg)| match msg {
                    ControlMessage::Input(ev) => !input_event_stale(ev, *queued_at, now),
                    _ => true,
                })
                .map(|(_, msg)| msg)
                .collect();
            let merged = coalesce_control_messages(msgs);
            let mut failed = false;
            for msg in &merged {
                let write = tokio::time::timeout(
                    CONTROL_WRITE_TIMEOUT,
                    write_frame_no_flush(&mut writer, msg),
                )
                .await;
                if !matches!(write, Ok(Ok(()))) {
                    failed = true;
                    break;
                }
            }
            if !failed && !merged.is_empty() {
                let flush = tokio::time::timeout(CONTROL_WRITE_TIMEOUT, writer.flush()).await;
                if !matches!(flush, Ok(Ok(()))) {
                    failed = true;
                }
            }
            if failed {
                writer_close.cancel();
                break;
            }
        }
        // 关流前尽力发出已排队的控制消息（拒绝原因/切回通知），
        // 输入事件不再发送；整体宽限 2 秒后 shutdown。
        let pending = writer_queue.drain_batch(OUTBOUND_QUEUE_CAP);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        for (_, msg) in pending {
            if matches!(msg, ControlMessage::Input(_)) {
                continue;
            }
            if tokio::time::timeout_at(deadline, write_frame(&mut writer, &msg))
                .await
                .map(|r| r.is_err())
                .unwrap_or(true)
            {
                break;
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
    });

    // 消息速率限制：键鼠 Input 允许高频，非 Input 消息严格限频；
    // 超限直接断开（正常客户端远达不到上限）。
    // 读空闲超时：心跳正常时永不触发，半开连接 15s 内断开。
    let mut rate_limiter = MessageRateLimiter::new();
    let reason = loop {
        let read = tokio::select! {
            _ = close.cancelled() => break "连接已关闭".to_string(),
            r = tokio::time::timeout(
                CONTROL_READ_IDLE_TIMEOUT,
                read_frame::<_, ControlMessage>(&mut reader),
            ) => r,
        };
        match read {
            Ok(Ok(Some(msg))) => {
                let is_input = matches!(msg, ControlMessage::Input(_));
                if !rate_limiter.allow(is_input, Instant::now()) {
                    break "对端消息速率超限，已断开".to_string();
                }
                let droppable = matches!(
                    msg,
                    ControlMessage::Input(
                        InputEvent::MouseMoveRelative { .. } | InputEvent::MouseWheel { .. }
                    )
                );
                let event = InternalEvent::Peer(PeerWireEvent::Message {
                    session_id,
                    msg,
                    received_at: Instant::now(),
                });
                if droppable {
                    match itx.push_evicting(event, internal_event_droppable) {
                        PushOutcome::Closed(_) => break "核心引擎已关闭".to_string(),
                        _ => {}
                    }
                } else {
                    // 控制/离散输入不丢：背压等待，超时断开（引擎 wedged）
                    let outcome = itx
                        .push_wait_timeout(event, internal_event_droppable, Duration::from_secs(5))
                        .await;
                    match outcome {
                        PushOutcome::Queued | PushOutcome::EvictedOldest(_) => {}
                        _ => break "核心引擎处理积压，已断开".to_string(),
                    }
                }
            }
            Ok(Ok(None)) => break "对端关闭了控制连接".to_string(),
            Ok(Err(e)) => break format!("控制连接读取异常: {e}"),
            Err(_) => break "控制连接长时间无数据（半开连接），已断开".to_string(),
        }
    };

    // 统一关流：取消令牌 -> 写任务 flush 后 shutdown；读半部随 drop 关闭。
    close.cancel();
    outbound.close();
    let _ = tokio::time::timeout(Duration::from_secs(3), writer_task).await;
    drop(reader);
    push_peer_disconnected(&itx, session_id, reason).await;
}

async fn bind_with_retry(addr: &str) -> std::io::Result<TcpListener> {
    let mut last_err = None;
    for attempt in 0..10 {
        match TcpListener::bind(addr).await {
            Ok(listener) => return Ok(listener),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && attempt < 9 => {
                last_err = Some(e);
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err
        .unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::AddrInUse, "端口仍被占用")))
}

fn random_token() -> String {
    // 256-bit 随机令牌，一次性 + 过期 + 绑定接收设备指纹
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

/// 身份判定（双向 mTLS 根治核心）：
/// - 身份 = TLS 握手证书指纹 `observed_fp`，无证书直接拒绝；
/// - Hello 自报 device_id 若对应一条信任记录，其指纹必须与握手指纹一致，
///   否则是冒充已信任设备（自报 id + 自己的证书），拒绝；
/// - 握手指纹若对应一条信任记录，device_id 必须与记录一致，
///   否则同样拒绝（防记录被串话）；
/// - 都对不上任何信任记录 = 陌生设备，走配对流程（返回其握手指纹）。
/// 返回值是权威指纹，后续信任/配对/令牌绑定一律用它。
/// 身份校验失败类别：指纹不符需要暂停自动重连等用户处理，
/// 其余走退避重试。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentityError {
    NoCert,
    FingerprintMismatch,
    IdMismatch,
}

impl IdentityError {
    fn reason(self) -> &'static str {
        match self {
            IdentityError::NoCert => "对端未出示有效的客户端证书",
            IdentityError::FingerprintMismatch => {
                "自报设备与已信任记录的证书指纹不一致（疑似冒充已信任设备）"
            }
            IdentityError::IdMismatch => "证书指纹与自报设备不一致",
        }
    }
}

fn evaluate_peer_identity(
    observed_fp: Option<&str>,
    hello_device_id: &str,
    trusted_peers: &HashMap<String, TrustedPeer>,
) -> Result<String, IdentityError> {
    let fp = observed_fp
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .ok_or(IdentityError::NoCert)?;
    if let Some(record) = trusted_peers.get(hello_device_id) {
        if !record.cert_fingerprint.eq_ignore_ascii_case(&fp) {
            return Err(IdentityError::FingerprintMismatch);
        }
    }
    if let Some(record) = trusted_peers
        .values()
        .find(|p| p.cert_fingerprint.eq_ignore_ascii_case(&fp))
    {
        if record.device_id != hello_device_id {
            return Err(IdentityError::IdMismatch);
        }
    }
    Ok(fp)
}

/// 剪贴板接收限额：文本/图片分别限额，FilesOffer 清单另行校验。
/// 超限返回 Err，调用方必须拒绝且不触碰本地剪贴板。
fn clipboard_payload_within_limits(payload: &ClipboardSyncPayload) -> Result<(), String> {
    match payload {
        ClipboardSyncPayload::Text { text } if text.len() > MAX_CLIPBOARD_TEXT_BYTES => {
            Err(format!(
                "文本剪贴板 {} 字节超过上限 {MAX_CLIPBOARD_TEXT_BYTES}",
                text.len()
            ))
        }
        ClipboardSyncPayload::ImagePng { png_bytes }
            if png_bytes.len() > MAX_CLIPBOARD_IMAGE_BYTES =>
        {
            Err(format!(
                "图片剪贴板 {} 字节超过上限 {MAX_CLIPBOARD_IMAGE_BYTES}",
                png_bytes.len()
            ))
        }
        _ => Ok(()),
    }
}

/// 控制通道消息速率限制（1 秒滑动窗口计数）：
/// 总量 20000/s（高频鼠标移动的余量），非 Input 消息 300/s
/// （心跳/剪贴板/邀请正常远低于此）。超限断开连接。
struct MessageRateLimiter {
    window_start: Instant,
    total: u32,
    non_input: u32,
}

impl MessageRateLimiter {
    const MAX_TOTAL_PER_SEC: u32 = 20000;
    const MAX_NON_INPUT_PER_SEC: u32 = 300;

    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            total: 0,
            non_input: 0,
        }
    }

    fn allow(&mut self, is_input: bool, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.total = 0;
            self.non_input = 0;
        }
        self.total += 1;
        if !is_input {
            self.non_input += 1;
        }
        self.total <= Self::MAX_TOTAL_PER_SEC && self.non_input <= Self::MAX_NON_INPUT_PER_SEC
    }
}

/// 未配对时允许处理的消息：握手、配对请求/响应与心跳。
/// 其余（键鼠注入、切换控制、剪贴板、文件/更新邀请与确认）一律拒绝。
fn unpaired_message_allowed(msg: &ControlMessage) -> bool {
    matches!(
        msg,
        ControlMessage::Hello { .. }
            | ControlMessage::PairRequest { .. }
            | ControlMessage::PairResponse { .. }
            | ControlMessage::Heartbeat { .. }
            | ControlMessage::HeartbeatAck { .. }
    )
}

fn control_message_kind(msg: &ControlMessage) -> &'static str {
    match msg {
        ControlMessage::Hello { .. } => "Hello",
        ControlMessage::PairRequest { .. } => "PairRequest",
        ControlMessage::PairResponse { .. } => "PairResponse",
        ControlMessage::Heartbeat { .. } => "Heartbeat",
        ControlMessage::HeartbeatAck { .. } => "HeartbeatAck",
        ControlMessage::SwitchToRemote { .. } => "SwitchToRemote",
        ControlMessage::SwitchBackLocal { .. } => "SwitchBackLocal",
        ControlMessage::Input(_) => "Input",
        ControlMessage::ClipboardSync(_) => "ClipboardSync",
        ControlMessage::FileOffer { .. } => "FileOffer",
        ControlMessage::FileAccept { .. } => "FileAccept",
        ControlMessage::FileReject { .. } => "FileReject",
        ControlMessage::FileCancel { .. } => "FileCancel",
        ControlMessage::ReleaseAllInputs => "ReleaseAllInputs",
        ControlMessage::InputStateSync { .. } => "InputStateSync",
        ControlMessage::FileOfferStart { .. } => "FileOfferStart",
        ControlMessage::ClipboardFilesOfferStart { .. } => "ClipboardFilesOfferStart",
        ControlMessage::OfferEntriesChunk { .. } => "OfferEntriesChunk",
    }
}

struct ExistingSession<'a> {
    paired: bool,
    device_id: &'a str,
    cert_fingerprint: &'a str,
}

/// 新连接准入：返回 Some(原因) 表示拒绝该连接、保留现有会话。
/// - 同一设备（device_id 与证书指纹都一致）重连放行；
/// - 已有已配对会话时，其他设备一律不得顶替（无论其是否自称已配对）；
/// - 已有待用户确认的配对请求时，其他设备不得覆盖该请求；
/// - 现有会话未配对且无待确认请求时，允许新连接替换（避免僵死会话占位）。
fn new_session_reject_reason(
    existing: Option<ExistingSession<'_>>,
    has_pending_pairing: bool,
    new_device_id: &str,
    new_cert_fingerprint: &str,
) -> Option<&'static str> {
    let existing = existing?;
    let same_device = existing.device_id == new_device_id
        && existing
            .cert_fingerprint
            .eq_ignore_ascii_case(new_cert_fingerprint);
    if same_device {
        return None;
    }
    if existing.paired {
        return Some("本机已有已配对会话，请先断开后再连接");
    }
    if has_pending_pairing {
        return Some("本机正等待用户确认另一台设备的配对请求");
    }
    None
}

/// 用户在 UI 上的配对确认必须与待确认槽位绑定的设备、配对码，
/// 以及当前会话设备三者一致才生效。
/// 自动连接目标选择（纯函数，可测）：仅当 mDNS 发现的副设备同时满足
/// device_id 与信任记录一致、广播的指纹前缀与信任记录指纹一致、
/// 地址为局域网 IP、端口非特权时才自动连接。指纹前缀只是筛选条件，
/// 真正身份仍在 TLS 握手时按完整指纹校验（evaluate_peer_identity），
/// 前缀碰撞/伪造广播最多导致一次握手失败，不会建立信任。
fn select_auto_connect_target(
    discovered: &[DiscoveredPeer],
    trusted_peers: &HashMap<String, TrustedPeer>,
) -> Option<(String, u16)> {
    discovered.iter().find_map(|peer| {
        if peer.role != "Secondary" || peer.control_port < MIN_CONNECT_PORT {
            return None;
        }
        let trusted = trusted_peers.get(&peer.device_id)?;
        let fp_prefix = peer.cert_fingerprint_short.trim().to_ascii_lowercase();
        if fp_prefix.len() < 16
            || !fp_prefix.chars().all(|c| c.is_ascii_hexdigit())
            || !trusted
                .cert_fingerprint
                .to_ascii_lowercase()
                .starts_with(&fp_prefix)
        {
            return None;
        }
        let ip: std::net::IpAddr = peer.ip.parse().ok()?;
        if !is_lan_ip(&ip) {
            return None;
        }
        Some((peer.ip.clone(), peer.control_port))
    })
}

/// 清理过期的配对冷却与弹窗历史（窗口外/已到期项删除，空队列删键）。
fn prune_pairing_fatigue_state(
    cooldown_until: &mut HashMap<String, Instant>,
    prompt_history: &mut HashMap<String, VecDeque<Instant>>,
    now: Instant,
) {
    cooldown_until.retain(|_, until| *until > now);
    prompt_history.retain(|_, history| {
        while history
            .front()
            .map(|t| now.duration_since(*t) > PAIRING_PROMPT_WINDOW)
            .unwrap_or(false)
        {
            history.pop_front();
        }
        !history.is_empty()
    });
}

fn pairing_confirmation_matches(
    pending: Option<&PairingPrompt>,
    session_device_id: Option<&str>,
    device_id: &str,
    pairing_code: &str,
) -> bool {
    let Some(pending) = pending else {
        return false;
    };
    pending.device_id == device_id
        && pending.pairing_code == pairing_code
        && session_device_id == Some(device_id)
}

fn coalesce_control_messages(batch: Vec<ControlMessage>) -> Vec<ControlMessage> {
    use lan_bridge_protocol::KeyCode;

    let mut out = Vec::with_capacity(batch.len());
    let mut pending_move: Option<(i32, i32)> = None;
    let mut pending_wheel: Option<(i32, i32)> = None;
    let mut last_keydown: Option<KeyCode> = None;

    for msg in batch {
        match msg {
            ControlMessage::Input(InputEvent::MouseMoveRelative { dx, dy }) => {
                let (px, py) = pending_move.unwrap_or((0, 0));
                pending_move = Some((px.saturating_add(dx), py.saturating_add(dy)));
            }
            ControlMessage::Input(InputEvent::MouseWheel { delta_x, delta_y }) => {
                let (px, py) = pending_wheel.unwrap_or((0, 0));
                pending_wheel = Some((px.saturating_add(delta_x), py.saturating_add(delta_y)));
            }
            ControlMessage::Input(InputEvent::KeyDown { code }) => {
                if let Some((dx, dy)) = pending_move.take() {
                    if dx != 0 || dy != 0 {
                        out.push(ControlMessage::Input(InputEvent::MouseMoveRelative {
                            dx,
                            dy,
                        }));
                    }
                }
                if let Some((dx, dy)) = pending_wheel.take() {
                    if dx != 0 || dy != 0 {
                        out.push(ControlMessage::Input(InputEvent::MouseWheel {
                            delta_x: dx,
                            delta_y: dy,
                        }));
                    }
                }
                // 同一批次网络积压中连续重复的相同 KeyDown 只保留 1 次，防止抖动后连吐多字
                if last_keydown == Some(code) {
                    continue;
                }
                last_keydown = Some(code);
                out.push(ControlMessage::Input(InputEvent::KeyDown { code }));
            }
            other => {
                if let Some((dx, dy)) = pending_move.take() {
                    if dx != 0 || dy != 0 {
                        out.push(ControlMessage::Input(InputEvent::MouseMoveRelative {
                            dx,
                            dy,
                        }));
                    }
                }
                if let Some((dx, dy)) = pending_wheel.take() {
                    if dx != 0 || dy != 0 {
                        out.push(ControlMessage::Input(InputEvent::MouseWheel {
                            delta_x: dx,
                            delta_y: dy,
                        }));
                    }
                }
                last_keydown = None;
                out.push(other);
            }
        }
    }

    if let Some((dx, dy)) = pending_move {
        if dx != 0 || dy != 0 {
            out.push(ControlMessage::Input(InputEvent::MouseMoveRelative {
                dx,
                dy,
            }));
        }
    }
    if let Some((dx, dy)) = pending_wheel {
        if dx != 0 || dy != 0 {
            out.push(ControlMessage::Input(InputEvent::MouseWheel {
                delta_x: dx,
                delta_y: dy,
            }));
        }
    }
    out
}

fn format_clock_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use lan_bridge_protocol::MouseButton;

    fn discovered(id: &str, role: &str, ip: &str, fp_short: &str) -> DiscoveredPeer {
        DiscoveredPeer {
            device_id: id.to_string(),
            device_name: "对端".to_string(),
            os: "Windows".to_string(),
            role: role.to_string(),
            ip: ip.to_string(),
            control_port: 34567,
            transfer_port: 34568,
            cert_fingerprint_short: fp_short.to_string(),
            last_seen_ms: 0,
        }
    }

    #[test]
    fn auto_connect_only_trusted_fingerprint_secondary() {
        let fp = "0123456789abcdef".repeat(4);
        let mut trusted = HashMap::new();
        trusted.insert(
            "dev-1".to_string(),
            TrustedPeer {
                device_id: "dev-1".to_string(),
                device_name: "副设备".to_string(),
                cert_fingerprint: fp.clone(),
            },
        );
        // 已信任副设备（id + 指纹前缀都对得上）：自动连接
        let peers = vec![discovered("dev-1", "Secondary", "192.168.1.25", &fp[..16])];
        assert_eq!(
            select_auto_connect_target(&peers, &trusted),
            Some(("192.168.1.25".to_string(), 34567))
        );
        // 陌生唯一副设备：绝不盲连（旧实现会连）
        let peers = vec![discovered(
            "stranger",
            "Secondary",
            "192.168.1.99",
            &fp[..16],
        )];
        assert_eq!(select_auto_connect_target(&peers, &trusted), None);
        // 冒充已信任 id 但指纹前缀不符（伪造 mDNS）：不连
        let peers = vec![discovered(
            "dev-1",
            "Secondary",
            "192.168.1.99",
            "ffffffffffffffff",
        )];
        assert_eq!(select_auto_connect_target(&peers, &trusted), None);
        // 已信任但角色是主设备 / 公网 IP / 无发现记录（只剩记住的 IP）：不连
        let peers = vec![discovered("dev-1", "Primary", "192.168.1.25", &fp[..16])];
        assert_eq!(select_auto_connect_target(&peers, &trusted), None);
        let peers = vec![discovered("dev-1", "Secondary", "8.8.8.8", &fp[..16])];
        assert_eq!(select_auto_connect_target(&peers, &trusted), None);
        assert_eq!(select_auto_connect_target(&[], &trusted), None);
        // 无任何信任记录时，局域网里唯一的副设备也不自动连
        let peers = vec![discovered("dev-1", "Secondary", "192.168.1.25", &fp[..16])];
        assert_eq!(select_auto_connect_target(&peers, &HashMap::new()), None);
    }

    #[test]
    fn unpaired_gate_only_allows_handshake_pairing_and_heartbeat() {
        // 放行：握手 / 配对 / 心跳
        assert!(unpaired_message_allowed(&ControlMessage::PairRequest {
            pairing_code: "123456".into(),
        }));
        assert!(unpaired_message_allowed(&ControlMessage::PairResponse {
            accepted: true,
            reason: None,
        }));
        assert!(unpaired_message_allowed(&ControlMessage::Heartbeat {
            seq: 1
        }));
        assert!(unpaired_message_allowed(&ControlMessage::HeartbeatAck {
            seq: 1
        }));

        // 拒绝：未配对注入键鼠、切换控制、覆写剪贴板、文件/更新邀请等
        let rejected = vec![
            ControlMessage::Input(InputEvent::KeyDown {
                code: lan_bridge_protocol::KeyCode::KeyA,
            }),
            ControlMessage::Input(InputEvent::MouseButtonDown {
                button: MouseButton::Left,
            }),
            ControlMessage::SwitchToRemote {
                entry_edge: Edge::Left,
                ratio: 0.5,
            },
            ControlMessage::SwitchBackLocal {
                exit_edge: Edge::Left,
                ratio: 0.5,
            },
            ControlMessage::ClipboardSync(ClipboardSyncPayload::Text {
                text: "evil".into(),
            }),
            ControlMessage::FileOffer {
                transfer_id: "tx-1".into(),
                token: "tok".into(),
                transfer_port: 34568,
                mode: TransferMode::AppUpdate,
                top_level_names: vec!["evil.exe".into()],
                entries: vec![],
                total_bytes: 0,
                update_meta: None,
            },
            ControlMessage::FileAccept {
                transfer_id: "tx-1".into(),
            },
            ControlMessage::FileReject {
                transfer_id: "tx-1".into(),
            },
            ControlMessage::FileCancel {
                transfer_id: "tx-1".into(),
            },
            ControlMessage::ReleaseAllInputs,
            ControlMessage::InputStateSync {
                modifiers: Default::default(),
                locks: Default::default(),
            },
            ControlMessage::FileOfferStart {
                transfer_id: "tx-1".into(),
                token: "tok".into(),
                transfer_port: 34568,
                mode: TransferMode::ExplicitSend,
                top_level_names: vec!["a.txt".into()],
                total_entries: 1,
                total_bytes: 1,
                update_meta: None,
            },
            ControlMessage::ClipboardFilesOfferStart {
                transfer_id: "tx-1".into(),
                token: "tok".into(),
                transfer_port: 34568,
                top_level_names: vec!["a.txt".into()],
                total_entries: 1,
                total_bytes: 1,
            },
            ControlMessage::OfferEntriesChunk {
                transfer_id: "tx-1".into(),
                index: 0,
                total_chunks: 1,
                entries: vec![],
            },
        ];
        for msg in &rejected {
            assert!(
                !unpaired_message_allowed(msg),
                "未配对时应拒绝 {}",
                control_message_kind(msg)
            );
        }
    }

    #[test]
    fn new_connection_cannot_replace_paired_session_or_pending_pairing() {
        let paired_existing = || {
            Some(ExistingSession {
                paired: true,
                device_id: "dev-a",
                cert_fingerprint: "fp-a",
            })
        };
        // 已配对会话活跃：其他设备（未配对或自称已配对）都不得顶替
        assert!(new_session_reject_reason(paired_existing(), false, "dev-b", "fp-b").is_some());
        // 同设备同指纹重连放行
        assert!(new_session_reject_reason(paired_existing(), false, "dev-a", "FP-A").is_none());
        // 同 device_id 但指纹不同：不算同设备，拒绝
        assert!(new_session_reject_reason(paired_existing(), false, "dev-a", "fp-x").is_some());

        let unpaired_existing = || {
            Some(ExistingSession {
                paired: false,
                device_id: "dev-a",
                cert_fingerprint: "fp-a",
            })
        };
        // 有待确认配对请求：其他设备不得覆盖
        assert!(new_session_reject_reason(unpaired_existing(), true, "dev-b", "fp-b").is_some());
        // 未配对且无待确认请求：允许替换，避免僵死会话占位
        assert!(new_session_reject_reason(unpaired_existing(), false, "dev-b", "fp-b").is_none());
        // 无现有会话：放行
        assert!(new_session_reject_reason(None, false, "dev-b", "fp-b").is_none());
    }

    #[test]
    fn pairing_confirmation_must_match_bound_device_and_code() {
        let pending = PairingPrompt {
            device_id: "dev-a".into(),
            device_name: "PC-A".into(),
            fingerprint_short: "fp".into(),
            cert_fingerprint: "fp-a".into(),
            pairing_code: "123456".into(),
            peer_addr: "192.168.1.2:34567".into(),
        };
        assert!(pairing_confirmation_matches(
            Some(&pending),
            Some("dev-a"),
            "dev-a",
            "123456"
        ));
        // 设备对不上 / 配对码对不上 / 会话已换设备 / 无待确认请求：一律不生效
        assert!(!pairing_confirmation_matches(
            Some(&pending),
            Some("dev-a"),
            "dev-b",
            "123456"
        ));
        assert!(!pairing_confirmation_matches(
            Some(&pending),
            Some("dev-a"),
            "dev-a",
            "999999"
        ));
        assert!(!pairing_confirmation_matches(
            Some(&pending),
            Some("dev-b"),
            "dev-a",
            "123456"
        ));
        assert!(!pairing_confirmation_matches(
            None,
            Some("dev-a"),
            "dev-a",
            "123456"
        ));
    }

    #[test]
    fn impersonating_trusted_device_is_rejected_by_handshake_fingerprint() {
        let trusted_fp = "a".repeat(64);
        let attacker_fp = "b".repeat(64);
        let mut trusted = HashMap::new();
        trusted.insert(
            "dev-trusted".to_string(),
            TrustedPeer {
                device_id: "dev-trusted".to_string(),
                device_name: "My PC".to_string(),
                cert_fingerprint: trusted_fp.clone(),
            },
        );
        // 冒充：自报已信任 device_id，但握手证书是攻击者自己的 -> 拒绝
        assert!(evaluate_peer_identity(Some(&attacker_fp), "dev-trusted", &trusted).is_err());
        // 无证书 -> 拒绝
        assert!(evaluate_peer_identity(None, "dev-trusted", &trusted).is_err());
        assert!(evaluate_peer_identity(Some(""), "dev-trusted", &trusted).is_err());
        // 真设备：握手指纹与信任记录一致 -> 通过，返回权威指纹
        assert_eq!(
            evaluate_peer_identity(Some(&trusted_fp.to_uppercase()), "dev-trusted", &trusted)
                .unwrap(),
            trusted_fp
        );
        // 陌生设备（自报新 id + 自己证书）-> 走配对流程，不冒充任何人
        assert_eq!(
            evaluate_peer_identity(Some(&attacker_fp), "dev-new", &trusted).unwrap(),
            attacker_fp
        );
        // 握手指纹是已信任设备的、却自报别的 id -> 拒绝串话
        assert!(evaluate_peer_identity(Some(&trusted_fp), "dev-other", &trusted).is_err());
    }

    #[test]
    fn clipboard_receive_limits_reject_oversized() {
        let ok_text = ClipboardSyncPayload::Text {
            text: "x".repeat(MAX_CLIPBOARD_TEXT_BYTES),
        };
        assert!(clipboard_payload_within_limits(&ok_text).is_ok());
        let big_text = ClipboardSyncPayload::Text {
            text: "x".repeat(MAX_CLIPBOARD_TEXT_BYTES + 1),
        };
        assert!(clipboard_payload_within_limits(&big_text).is_err());
        let big_img = ClipboardSyncPayload::ImagePng {
            png_bytes: vec![0u8; MAX_CLIPBOARD_IMAGE_BYTES + 1],
        };
        assert!(clipboard_payload_within_limits(&big_img).is_err());
        let ok_img = ClipboardSyncPayload::ImagePng {
            png_bytes: vec![0u8; 1024],
        };
        assert!(clipboard_payload_within_limits(&ok_img).is_ok());
    }

    #[test]
    fn heartbeat_timeout_tolerates_weak_network_jitter() {
        // 1s 心跳下 6s 阈值容忍约 5 次丢失（Wi-Fi 漫游/短暂卡顿），
        // 不再像原 3s 那样轻易误断已配对会话；半开连接仍由
        // 读空闲超时（15s）兜底。
        assert!(HEARTBEAT_TIMEOUT >= Duration::from_secs(6));
        assert!(CONTROL_READ_IDLE_TIMEOUT > HEARTBEAT_TIMEOUT);
    }

    #[test]
    fn pairing_fatigue_state_prunes_expired_entries() {
        // 轮换伪造指纹刷连接时，冷却/弹窗历史不得无界增长
        let now = Instant::now();
        let mut cooldown: HashMap<String, Instant> = HashMap::new();
        cooldown.insert("expired".into(), now - Duration::from_secs(1));
        cooldown.insert("active".into(), now + Duration::from_secs(60));
        let mut history: HashMap<String, VecDeque<Instant>> = HashMap::new();
        history.insert(
            "old".into(),
            VecDeque::from([now - PAIRING_PROMPT_WINDOW - Duration::from_secs(1)]),
        );
        history.insert(
            "mixed".into(),
            VecDeque::from([now - PAIRING_PROMPT_WINDOW - Duration::from_secs(1), now]),
        );
        prune_pairing_fatigue_state(&mut cooldown, &mut history, now);
        assert!(!cooldown.contains_key("expired"));
        assert!(cooldown.contains_key("active"));
        assert!(!history.contains_key("old"));
        assert_eq!(history["mixed"].len(), 1);
    }

    #[test]
    fn message_rate_limiter_caps_non_input_flood() {
        let mut limiter = MessageRateLimiter::new();
        let now = Instant::now();
        // 非 Input 洪泛：第 301 条被拒
        for i in 0..MessageRateLimiter::MAX_NON_INPUT_PER_SEC {
            assert!(limiter.allow(false, now), "第 {i} 条非 Input 应放行");
        }
        assert!(!limiter.allow(false, now));
        // Input 高频在总量内放行
        let mut limiter2 = MessageRateLimiter::new();
        for _ in 0..1000 {
            assert!(limiter2.allow(true, now));
        }
        // 窗口滚动后恢复
        assert!(limiter.allow(false, now + Duration::from_secs(2)));
    }

    #[test]
    fn coalesce_merges_moves_and_preserves_order() {
        let batch = vec![
            ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 3, dy: -2 }),
            ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 5, dy: 4 }),
            ControlMessage::Input(InputEvent::MouseButtonDown {
                button: MouseButton::Left,
            }),
            ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 2, dy: -1 }),
            ControlMessage::Input(InputEvent::MouseMoveRelative { dx: -2, dy: 1 }),
            ControlMessage::Input(InputEvent::MouseButtonUp {
                button: MouseButton::Left,
            }),
            ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 10, dy: 20 }),
        ];

        let merged = coalesce_control_messages(batch);
        assert_eq!(merged.len(), 4);
        assert!(matches!(
            &merged[0],
            ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 8, dy: 2 })
        ));
        assert!(matches!(
            &merged[1],
            ControlMessage::Input(InputEvent::MouseButtonDown {
                button: MouseButton::Left
            })
        ));
        assert!(matches!(
            &merged[2],
            ControlMessage::Input(InputEvent::MouseButtonUp {
                button: MouseButton::Left
            })
        ));
        assert!(matches!(
            &merged[3],
            ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 10, dy: 20 })
        ));
    }

    #[test]
    fn coalesce_deduplicates_consecutive_keydown_only_without_keyup() {
        use lan_bridge_protocol::KeyCode;

        let batch = vec![
            ControlMessage::Input(InputEvent::KeyDown {
                code: KeyCode::KeyA,
            }),
            ControlMessage::Input(InputEvent::KeyDown {
                code: KeyCode::KeyA,
            }),
            ControlMessage::Input(InputEvent::KeyUp {
                code: KeyCode::KeyA,
            }),
            ControlMessage::Input(InputEvent::KeyDown {
                code: KeyCode::KeyA,
            }),
        ];

        let merged = coalesce_control_messages(batch);
        assert_eq!(merged.len(), 3);
        assert!(matches!(
            &merged[0],
            ControlMessage::Input(InputEvent::KeyDown {
                code: KeyCode::KeyA
            })
        ));
        assert!(matches!(
            &merged[1],
            ControlMessage::Input(InputEvent::KeyUp {
                code: KeyCode::KeyA
            })
        ));
        assert!(matches!(
            &merged[2],
            ControlMessage::Input(InputEvent::KeyDown {
                code: KeyCode::KeyA
            })
        ));
    }

    #[test]
    fn reconnect_backoff_grows_and_resets() {
        let mut backoff = ReconnectBackoff::new();
        let delays: Vec<u64> = (0..7).map(|_| backoff.record_failure().as_secs()).collect();
        assert_eq!(delays, vec![2, 5, 10, 20, 40, 60, 60]);
        backoff.reset();
        assert_eq!(backoff.record_failure().as_secs(), 2);
    }

    #[test]
    fn stale_input_drops_moves_and_presses_but_never_releases() {
        let now = Instant::now();
        let old = now - Duration::from_secs(2);
        assert!(input_event_stale(
            &InputEvent::MouseMoveRelative { dx: 1, dy: 1 },
            old,
            now
        ));
        assert!(input_event_stale(
            &InputEvent::KeyDown {
                code: lan_bridge_protocol::KeyCode::KeyA
            },
            old,
            now
        ));
        // 抬起永不过期：丢了会卡键
        assert!(!input_event_stale(
            &InputEvent::KeyUp {
                code: lan_bridge_protocol::KeyCode::KeyA
            },
            old,
            now
        ));
        assert!(!input_event_stale(
            &InputEvent::MouseButtonUp {
                button: MouseButton::Left
            },
            old,
            now
        ));
        assert!(!input_event_stale(
            &InputEvent::MouseMoveRelative { dx: 1, dy: 1 },
            now,
            now
        ));
    }

    #[test]
    fn outbound_queue_evicts_input_never_control() {
        let queue = Arc::new(BoundedQueue::new(3, OverflowPolicy::Reject));
        assert!(push_control(&queue, ControlMessage::Heartbeat { seq: 1 }));
        assert!(push_control(
            &queue,
            ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 1, dy: 1 })
        ));
        assert!(push_control(&queue, ControlMessage::Heartbeat { seq: 2 }));
        // 满：KeyUp 入队淘汰旧移动，控制消息不丢
        assert!(push_control(
            &queue,
            ControlMessage::Input(InputEvent::KeyUp {
                code: lan_bridge_protocol::KeyCode::KeyA
            })
        ));
        let msgs: Vec<_> = queue.drain_batch(10).into_iter().map(|(_, m)| m).collect();
        assert_eq!(msgs.len(), 3);
        assert!(matches!(msgs[0], ControlMessage::Heartbeat { seq: 1 }));
        assert!(matches!(msgs[1], ControlMessage::Heartbeat { seq: 2 }));
        assert!(matches!(
            msgs[2],
            ControlMessage::Input(InputEvent::KeyUp { .. })
        ));

        // 全是控制消息时拒绝新消息（不静默丢控制），移动也挤不进去
        let queue2 = Arc::new(BoundedQueue::new(2, OverflowPolicy::Reject));
        assert!(push_control(&queue2, ControlMessage::Heartbeat { seq: 1 }));
        assert!(push_control(&queue2, ControlMessage::Heartbeat { seq: 2 }));
        assert!(!push_control(
            &queue2,
            ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 1, dy: 1 })
        ));
        assert!(!push_control(&queue2, ControlMessage::ReleaseAllInputs));
    }

    #[test]
    fn chunked_offer_send_assembles_back_to_full_manifest() {
        // 5000 条目触发分片：发送端分片 -> 接收端组装 -> 完整清单
        let entries: Vec<lan_bridge_protocol::FileEntryMeta> = (0..5000)
            .map(|i| lan_bridge_protocol::FileEntryMeta {
                rel_path: format!("folder/file-{i:05}.txt"),
                is_dir: false,
                size: 1,
            })
            .collect();
        let queue = Arc::new(BoundedQueue::new(512, OverflowPolicy::Reject));
        assert!(send_file_offer(
            &queue,
            "tx-big",
            "tok".to_string(),
            34568,
            TransferMode::ExplicitSend,
            &["folder".to_string()],
            &entries,
            5000,
            None,
        ));
        let msgs: Vec<_> = queue.drain_batch(512).into_iter().map(|(_, m)| m).collect();
        assert!(matches!(msgs[0], ControlMessage::FileOfferStart { .. }));
        let mut assembly = OfferAssembly::new(entries.len(), Duration::from_secs(60));
        let mut assembled = None;
        for msg in &msgs[1..] {
            match msg {
                ControlMessage::OfferEntriesChunk {
                    index,
                    total_chunks,
                    entries: chunk,
                    ..
                } => {
                    if let Some(full) = assembly
                        .push_chunk(*index, *total_chunks, chunk.clone())
                        .unwrap()
                    {
                        assembled = Some(full);
                    }
                }
                _ => panic!("分片后不应有其他消息"),
            }
        }
        assert_eq!(assembled.unwrap(), entries);

        // 小清单仍单帧发送
        let small = vec![lan_bridge_protocol::FileEntryMeta {
            rel_path: "a.txt".into(),
            is_dir: false,
            size: 1,
        }];
        let queue2 = Arc::new(BoundedQueue::new(16, OverflowPolicy::Reject));
        assert!(send_file_offer(
            &queue2,
            "tx-small",
            "tok".to_string(),
            34568,
            TransferMode::ExplicitSend,
            &["a.txt".to_string()],
            &small,
            1,
            None,
        ));
        let msgs2: Vec<_> = queue2.drain_batch(16).into_iter().map(|(_, m)| m).collect();
        assert_eq!(msgs2.len(), 1);
        assert!(matches!(msgs2[0], ControlMessage::FileOffer { .. }));
    }

    #[test]
    fn coalesce_capture_merges_moves_keeps_discrete_order() {
        let batch = vec![
            CaptureEvent::Input(InputEvent::MouseMoveRelative { dx: 1, dy: 2 }),
            CaptureEvent::Input(InputEvent::MouseMoveRelative { dx: 3, dy: 4 }),
            CaptureEvent::Input(InputEvent::MouseButtonDown {
                button: MouseButton::Left,
            }),
            CaptureEvent::Input(InputEvent::MouseWheel {
                delta_x: 0,
                delta_y: 120,
            }),
            CaptureEvent::Input(InputEvent::MouseWheel {
                delta_x: 0,
                delta_y: 120,
            }),
            CaptureEvent::ToggleHotkey,
        ];
        let merged = coalesce_capture_events(batch);
        assert_eq!(merged.len(), 4);
        assert!(matches!(
            merged[0],
            CaptureEvent::Input(InputEvent::MouseMoveRelative { dx: 4, dy: 6 })
        ));
        assert!(matches!(
            merged[2],
            CaptureEvent::Input(InputEvent::MouseWheel {
                delta_x: 0,
                delta_y: 240
            })
        ));
    }

    struct RecordingInjector {
        release_count: Arc<Mutex<usize>>,
    }

    impl InputInjector for RecordingInjector {
        fn inject(&mut self, _event: &InputEvent) -> lan_bridge_platform_api::PlatformResult<()> {
            Ok(())
        }
        fn move_cursor_to_edge(
            &mut self,
            _entry_edge: Edge,
            _ratio: f32,
        ) -> lan_bridge_platform_api::PlatformResult<()> {
            Ok(())
        }
        fn check_return_edge(&mut self, _return_edge: Edge) -> Option<f32> {
            None
        }
        fn release_all_inputs(&mut self) {
            *self.release_count.lock().unwrap() += 1;
        }
        fn trigger_paste(&mut self) -> lan_bridge_platform_api::PlatformResult<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn heartbeat_timeout_clears_session_and_releases_inputs() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().to_path_buf();
        let config = AppConfig::default_with_dirs();
        let identity = ensure_identity(&data_dir).unwrap();
        let options = EngineStartOptions {
            data_dir: data_dir.clone(),
            enable_hooks: false,
            enable_clipboard: false,
            enable_mdns: false,
        };
        let event_tx = engine_event_queue();
        let int_tx = Arc::new(BoundedQueue::new(
            INTERNAL_QUEUE_CAP,
            OverflowPolicy::Reject,
        ));
        let mut state = EngineState::new(
            data_dir.clone(),
            data_dir.join("paste"),
            config,
            identity,
            options,
            event_tx,
            int_tx,
        )
        .unwrap();

        let release_count = Arc::new(Mutex::new(0usize));
        state.injector = Box::new(RecordingInjector {
            release_count: release_count.clone(),
        });

        let outbound = Arc::new(BoundedQueue::new(
            OUTBOUND_QUEUE_CAP,
            OverflowPolicy::Reject,
        ));
        let close = CancellationToken::new();
        state.session = Some(ActivePeerSession {
            info: ConnectedPeerInfo {
                device_id: "dev-peer".into(),
                device_name: "Peer".into(),
                os: OsKind::Windows,
                addr: "192.168.1.2:34567".into(),
                transfer_port: 34568,
                cert_fingerprint: "a".repeat(64),
                paired: true,
            },
            remote_ip: "192.168.1.2".into(),
            tx: outbound.clone(),
            close: close.clone(),
            local_approved: true,
            remote_approved: true,
            // 心跳已超时（半开连接：拔网线/休眠）
            last_heartbeat: Instant::now() - Duration::from_secs(10),
            session_id: 42,
        });
        state.control_mode = ControlMode::ControlledByRemote;
        state.remote_pressed.apply(&InputEvent::MouseButtonDown {
            button: MouseButton::Left,
        });

        state.handle_tick();

        // 会话清掉、流关闭、出站队列关闭、键鼠全释放、安排退避重连
        assert!(state.session.is_none(), "心跳超时应清会话");
        assert!(close.is_cancelled(), "心跳超时应关流");
        assert!(outbound.is_closed());
        assert_eq!(state.control_mode, ControlMode::Local);
        assert!(*release_count.lock().unwrap() >= 1, "应释放全部键/鼠标键");
        assert!(state.next_auto_connect_at.is_some(), "应安排退避自动重连");
        assert!(state.pending_release_all, "对端残留按键应标记待全释放补救");
    }

    #[test]
    fn coalesce_internal_events_merges_adjacent_moves_preserving_order() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_millis(5);
        let batch = vec![
            InternalEvent::Peer(PeerWireEvent::Message {
                session_id: 1,
                msg: ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 4, dy: -2 }),
                received_at: t0,
            }),
            InternalEvent::Peer(PeerWireEvent::Message {
                session_id: 1,
                msg: ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 6, dy: 5 }),
                received_at: t1,
            }),
            // 不同会话不得合并
            InternalEvent::Peer(PeerWireEvent::Message {
                session_id: 2,
                msg: ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 1, dy: 1 }),
                received_at: t1,
            }),
            InternalEvent::Tick,
            InternalEvent::Capture(CaptureEvent::Input(InputEvent::MouseMoveRelative {
                dx: -3,
                dy: 2,
            })),
            InternalEvent::Capture(CaptureEvent::Input(InputEvent::MouseMoveRelative {
                dx: -7,
                dy: 8,
            })),
        ];
        let merged = coalesce_internal_events(batch);
        assert_eq!(merged.len(), 4);
        assert!(matches!(
            &merged[0],
            InternalEvent::Peer(PeerWireEvent::Message {
                session_id: 1,
                msg: ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 10, dy: 3 }),
                received_at,
            }) if *received_at == t1
        ));
        assert!(matches!(
            &merged[1],
            InternalEvent::Peer(PeerWireEvent::Message {
                session_id: 2,
                msg: ControlMessage::Input(InputEvent::MouseMoveRelative { dx: 1, dy: 1 }),
                ..
            })
        ));
        assert!(matches!(&merged[2], InternalEvent::Tick));
        assert!(matches!(
            &merged[3],
            InternalEvent::Capture(CaptureEvent::Input(InputEvent::MouseMoveRelative {
                dx: -10,
                dy: 10
            }))
        ));
    }
}
