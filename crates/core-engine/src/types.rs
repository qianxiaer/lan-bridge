use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use lan_bridge_protocol::{Edge, FileEntryMeta, OsKind, TransferMode, UpdateOfferMeta};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMode {
    Local,
    ControllingRemote,
    ControlledByRemote,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceRole {
    Primary,
    #[default]
    Secondary,
}

impl DeviceRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "Primary",
            Self::Secondary => "Secondary",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    Send,
    Receive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatus {
    Pending,
    InProgress,
    Completed,
    Failed,
    Cancelled,
    Rejected,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileConflictPolicy {
    #[default]
    Rename,
    Overwrite,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgressEvent {
    pub transfer_id: String,
    pub direction: TransferDirection,
    pub mode: TransferMode,
    pub status: TransferStatus,
    pub peer_name: String,
    pub top_level_names: Vec<String>,
    pub file_count: usize,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub speed_bytes_per_sec: u64,
    pub save_dir: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingFileOffer {
    pub transfer_id: String,
    pub peer_name: String,
    pub peer_ip: String,
    pub transfer_port: u16,
    pub mode: TransferMode,
    pub top_level_names: Vec<String>,
    pub file_count: usize,
    pub total_bytes: u64,
    pub entries_preview: Vec<String>,
    /// AppUpdate 时为更新包版本（供 UI 展示），其余为 None
    pub update_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingPrompt {
    pub device_id: String,
    pub device_name: String,
    pub fingerprint_short: String,
    pub cert_fingerprint: String,
    pub pairing_code: String,
    pub peer_addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteClipboardFileNotice {
    pub transfer_id: String,
    pub top_level_names: Vec<String>,
    pub file_count: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardHistoryItem {
    pub id: String,
    pub timestamp: String,
    pub direction: String,
    pub kind: String,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectedPeerInfo {
    pub device_id: String,
    pub device_name: String,
    pub os: OsKind,
    pub addr: String,
    pub transfer_port: u16,
    pub cert_fingerprint: String,
    pub paired: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeSnapshot {
    /// 快照序号（引擎内单调递增）：前端据此丢弃启动竞态中的旧快照，
    /// 保证先到的新事件不被后返回的旧 get_snapshot 覆盖。
    #[serde(default)]
    pub snapshot_seq: u64,
    pub device_id: String,
    pub device_name: String,
    pub os: OsKind,
    pub lan_ips: Vec<String>,
    pub control_port: u16,
    pub transfer_port: u16,
    pub cert_fingerprint_short: String,
    pub is_elevated: bool,
    pub role: DeviceRole,
    pub auto_connect_secondary: bool,
    pub auto_switch_on_connect: bool,
    pub last_peer_ip: Option<String>,
    pub last_peer_port: Option<u16>,
    pub peer_edge: Edge,
    pub default_save_dir: String,
    pub clipboard_sync_enabled: bool,
    pub auto_paste_files_enabled: bool,
    pub control_mode: ControlMode,
    pub connected_peer: Option<ConnectedPeerInfo>,
    /// 待用户确认的配对请求（进快照，UI 事件被淘汰也能恢复弹窗）
    pub pending_pairing: Option<PairingPrompt>,
    /// 待用户确认的文件邀请（同上）
    pub incoming_offers: Vec<PendingFileOffer>,
    pub discovered_peers: Vec<crate::discovery::DiscoveredPeer>,
    pub trusted_peers: Vec<crate::config::TrustedPeer>,
    pub transfers: Vec<TransferProgressEvent>,
    pub clipboard_history: Vec<ClipboardHistoryItem>,
    pub remote_clipboard_files: Option<RemoteClipboardFileNotice>,
    pub logs: Vec<LogEntry>,
}

/// 推向 UI 层的统一事件流
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum EngineEvent {
    Snapshot(BridgeSnapshot),
    PairingRequest(PairingPrompt),
    PairingCleared,
    IncomingFileOffer(PendingFileOffer),
    OfferCleared { transfer_id: String },
    TransferUpdated(TransferProgressEvent),
    ClipboardUpdated(ClipboardHistoryItem),
    RemoteClipboardFilesReady(Option<RemoteClipboardFileNotice>),
    ControlModeChanged(ControlMode),
    Log(LogEntry),
    Toast { level: String, message: String },
    ExitForUpdate,
}

pub struct IncomingOfferContext {
    pub transfer_id: String,
    pub peer_ip: String,
    pub peer_name: String,
    pub transfer_port: u16,
    pub token: String,
    pub cert_fingerprint: String,
    pub mode: TransferMode,
    pub top_level_names: Vec<String>,
    pub entries: Vec<FileEntryMeta>,
    pub total_bytes: u64,
    /// AppUpdate 的版本 + SHA-256，下载后核对；其余模式 None
    pub update_meta: Option<UpdateOfferMeta>,
    /// offer 过期时刻：过期后接受/拉取一律拒绝，令牌随之失效
    pub expires_at: Instant,
}

impl IncomingOfferContext {
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }
}

/// offer / 令牌有效期：显式发送与应用更新 10 分钟（够用户确认），
/// 剪贴板粘贴 30 分钟（复制后可能过一会儿才粘贴）。过期即失效，不可重放。
pub fn offer_ttl(mode: TransferMode) -> Duration {
    match mode {
        TransferMode::ClipboardPaste => Duration::from_secs(30 * 60),
        TransferMode::ExplicitSend | TransferMode::AppUpdate => Duration::from_secs(10 * 60),
    }
}

pub struct ActiveOfferMeta {
    pub transfer_id: String,
    pub token: String,
    pub mode: TransferMode,
    pub top_level_names: Vec<String>,
    pub entries: Vec<FileEntryMeta>,
    pub files_by_rel: HashMap<String, PathBuf>,
    pub total_bytes: u64,
    /// 令牌绑定的接收设备握手证书指纹：只有该设备（mTLS 证明）能拉取。
    /// None 仅用于本地测试/回环场景，引擎路径必须填 Some。
    pub peer_cert_fingerprint: Option<String>,
    /// 过期时刻：过期后令牌失效并被清理
    pub expires_at: Instant,
}

impl ActiveOfferMeta {
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }
}
