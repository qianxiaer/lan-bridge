use std::collections::HashMap;
use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};

use anyhow::Result;
use lan_bridge_protocol::Edge;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::types::DeviceRole;

pub const DEFAULT_CONTROL_PORT: u16 = 34567;
pub const DEFAULT_TRANSFER_PORT: u16 = 34568;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPeer {
    pub device_id: String,
    pub device_name: String,
    pub cert_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub device_id: String,
    pub device_name: String,
    pub control_port: u16,
    pub transfer_port: u16,
    #[serde(default)]
    pub role: DeviceRole,
    #[serde(default = "default_true")]
    pub auto_connect_secondary: bool,
    #[serde(default)]
    pub auto_switch_on_connect: bool,
    #[serde(default)]
    pub last_peer_ip: Option<String>,
    #[serde(default)]
    pub last_peer_port: Option<u16>,
    /// 对端位于本机的哪个方位（鼠标移到该边缘切入对端）
    pub peer_edge: Edge,
    pub default_save_dir: PathBuf,
    pub clipboard_sync_enabled: bool,
    pub auto_paste_files_enabled: bool,
    pub trusted_peers: HashMap<String, TrustedPeer>,
}

impl AppConfig {
    pub fn default_with_dirs() -> Self {
        let downloads = default_downloads_dir();
        Self {
            device_id: Uuid::new_v4().to_string(),
            device_name: local_hostname(),
            control_port: DEFAULT_CONTROL_PORT,
            transfer_port: DEFAULT_TRANSFER_PORT,
            role: DeviceRole::Secondary,
            auto_connect_secondary: true,
            auto_switch_on_connect: false,
            last_peer_ip: None,
            last_peer_port: None,
            peer_edge: Edge::Right,
            default_save_dir: downloads,
            clipboard_sync_enabled: true,
            auto_paste_files_enabled: true,
            trusted_peers: HashMap::new(),
        }
    }

    pub fn load_or_create(data_dir: &Path) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        let path = data_dir.join("config.json");
        if path.exists() {
            let text = fs::read_to_string(&path)?;
            if let Ok(cfg) = serde_json::from_str::<Self>(&text) {
                return Ok(cfg);
            }
        }
        let cfg = Self::default_with_dirs();
        cfg.save(data_dir)?;
        Ok(cfg)
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        fs::create_dir_all(data_dir)?;
        let path = data_dir.join("config.json");
        let tmp = data_dir.join("config.json.tmp");
        let json = serde_json::to_string_pretty(self)?;
        fs::write(&tmp, json)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn is_trusted(&self, device_id: &str, fingerprint: &str) -> bool {
        self.trusted_peers
            .get(device_id)
            .map(|p| p.cert_fingerprint.eq_ignore_ascii_case(fingerprint))
            .unwrap_or(false)
    }

    /// 按握手证书指纹查信任记录——身份判定只认指纹，device_id 只是标签。
    pub fn trusted_by_fingerprint(&self, fingerprint: &str) -> Option<&TrustedPeer> {
        self.trusted_peers
            .values()
            .find(|p| p.cert_fingerprint.eq_ignore_ascii_case(fingerprint))
    }

    pub fn trust_peer(&mut self, device_id: String, device_name: String, cert_fingerprint: String) {
        self.trusted_peers.insert(
            device_id.clone(),
            TrustedPeer {
                device_id,
                device_name,
                cert_fingerprint,
            },
        );
    }
}

/// 优先读取 `LAN_BRIDGE_DATA_DIR`（方便单机双实例联调与测试隔离）
pub fn default_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("LAN_BRIDGE_DATA_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("LanBridge");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("LanBridge");
    }
    PathBuf::from(".lan-bridge-data")
}

pub fn default_downloads_dir() -> PathBuf {
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let p = PathBuf::from(profile).join("Downloads");
        if p.exists() {
            return p;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join("Downloads");
        if p.exists() {
            return p;
        }
    }
    default_data_dir().join("Downloads")
}

pub fn local_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "LanBridge-PC".to_string())
}

/// 获取本机首选局域网 IPv4（无需发送任何网络数据包）
pub fn local_lan_ips() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("10.255.255.255:1").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip();
                if !ip.is_unspecified() {
                    ips.push(ip.to_string());
                }
            }
        }
    }
    if ips.is_empty() {
        ips.push("127.0.0.1".to_string());
    }
    ips
}
