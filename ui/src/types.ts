export type Edge = "Left" | "Right" | "Top" | "Bottom";
export type OsKind = "Windows" | "MacOs" | "Linux";
export type ControlMode = "Local" | "ControllingRemote" | "ControlledByRemote";
export type DeviceRole = "Primary" | "Secondary";
export type TransferDirection = "Send" | "Receive";
export type TransferMode = "ExplicitSend" | "ClipboardPaste" | "AppUpdate";
export type FileConflictPolicy = "Rename" | "Overwrite";
export type TransferStatus =
  | "Pending"
  | "InProgress"
  | "Completed"
  | "Failed"
  | "Cancelled"
  | "Rejected";

export interface DiscoveredPeer {
  device_id: string;
  device_name: string;
  os: string;
  role: string;
  ip: string;
  control_port: number;
  transfer_port: number;
  cert_fingerprint_short: string;
  last_seen_ms: number;
}

export interface TrustedPeer {
  device_id: string;
  device_name: string;
  cert_fingerprint: string;
}

export interface ConnectedPeerInfo {
  device_id: string;
  device_name: string;
  os: OsKind;
  addr: string;
  transfer_port: number;
  cert_fingerprint: string;
  paired: boolean;
}

export interface TransferProgressEvent {
  transfer_id: string;
  direction: TransferDirection;
  mode: TransferMode;
  status: TransferStatus;
  peer_name: string;
  top_level_names: string[];
  file_count: number;
  transferred_bytes: number;
  total_bytes: number;
  speed_bytes_per_sec: number;
  save_dir: string | null;
  error: string | null;
}

export interface PendingFileOffer {
  transfer_id: string;
  peer_name: string;
  peer_ip: string;
  transfer_port: number;
  mode: TransferMode;
  top_level_names: string[];
  file_count: number;
  total_bytes: number;
  entries_preview: string[];
  update_version: string | null;
}

export interface PairingPrompt {
  device_id: string;
  device_name: string;
  fingerprint_short: string;
  cert_fingerprint: string;
  pairing_code: string;
  peer_addr: string;
}

export interface RemoteClipboardFileNotice {
  transfer_id: string;
  top_level_names: string[];
  file_count: number;
  total_bytes: number;
}

export interface ClipboardHistoryItem {
  id: string;
  timestamp: string;
  direction: string;
  kind: string;
  preview: string;
}

export interface LogEntry {
  timestamp: string;
  level: string;
  message: string;
}

export interface BridgeSnapshot {
  /** 引擎快照序号（单调递增）：前端丢弃旧序号快照，防启动竞态覆盖新事件 */
  snapshot_seq: number;
  device_id: string;
  device_name: string;
  os: OsKind;
  lan_ips: string[];
  control_port: number;
  transfer_port: number;
  cert_fingerprint_short: string;
  is_elevated: boolean;
  role: DeviceRole;
  auto_connect_secondary: boolean;
  auto_switch_on_connect: boolean;
  last_peer_ip: string | null;
  last_peer_port: number | null;
  peer_edge: Edge;
  default_save_dir: string;
  clipboard_sync_enabled: boolean;
  auto_paste_files_enabled: boolean;
  control_mode: ControlMode;
  connected_peer: ConnectedPeerInfo | null;
  pending_pairing: PairingPrompt | null;
  incoming_offers: PendingFileOffer[];
  discovered_peers: DiscoveredPeer[];
  trusted_peers: TrustedPeer[];
  transfers: TransferProgressEvent[];
  clipboard_history: ClipboardHistoryItem[];
  remote_clipboard_files: RemoteClipboardFileNotice | null;
  logs: LogEntry[];
}

export type EngineEvent =
  | { type: "Snapshot"; payload: BridgeSnapshot }
  | { type: "PairingRequest"; payload: PairingPrompt }
  | { type: "PairingCleared" }
  | { type: "IncomingFileOffer"; payload: PendingFileOffer }
  | { type: "OfferCleared"; payload: { transfer_id: string } }
  | { type: "TransferUpdated"; payload: TransferProgressEvent }
  | { type: "ClipboardUpdated"; payload: ClipboardHistoryItem }
  | { type: "RemoteClipboardFilesReady"; payload: RemoteClipboardFileNotice | null }
  | { type: "ControlModeChanged"; payload: ControlMode }
  | { type: "Log"; payload: LogEntry }
  | { type: "Toast"; payload: { level: string; message: string } }
  | { type: "ExitForUpdate" };

/** Release 更新检查结果（后端 check_update 返回，免令牌只读检查） */
export interface UpdateCheckResult {
  status: "up_to_date" | "update_available" | "no_release";
  current_version: string;
  latest_version: string | null;
  release_name: string | null;
  release_notes: string | null;
  html_url: string | null;
  asset_name: string | null;
  asset_size: number | null;
  asset_kind: "bare_exe" | "installer" | null;
  /** 命中的更新来源：github 主源 / gitea 兜底源 */
  source: "github" | "gitea" | null;
  can_auto_install: boolean;
  reason: string | null;
}

export interface UpdateStatus {
  current_version: string;
  phase: "idle" | "checking" | "downloading" | "ready" | "error" | "applying";
  check: UpdateCheckResult | null;
  downloaded_bytes: number;
  total_bytes: number;
  error: string | null;
}

export interface UpdateProgress {
  downloaded_bytes: number;
  total_bytes: number;
  percent: number;
}
