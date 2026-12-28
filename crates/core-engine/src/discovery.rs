use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use lan_bridge_protocol::OsKind;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::Sender;

use crate::ipc_validation::{is_lan_ip, sanitize_peer_name, validate_id, MIN_CONNECT_PORT};
use crate::types::DeviceRole;

/// mDNS 发现列表上限：广播可伪造，防刷爆 UI 与内存。
pub const MAX_DISCOVERED_PEERS: usize = 64;

/// 净化一条 mDNS 广播记录。广播内容完全不可信（同网段任何人可伪造）：
/// 字段逐个校验/截断，非法整条丢弃。注意净化只保证「能安全展示」，
/// 不保证身份真实——身份只认连接时 TLS 握手证书指纹，广播里的
/// 指纹前缀仅作自动连接筛选与 UI 提示。
#[allow(clippy::too_many_arguments)]
pub fn sanitize_discovered_peer(
    device_id: &str,
    device_name: &str,
    os: &str,
    role: &str,
    ip: &str,
    control_port: u16,
    transfer_port: u16,
    cert_fingerprint_short: &str,
    last_seen_ms: u64,
) -> Option<DiscoveredPeer> {
    let device_id = validate_id(device_id, "设备标识").ok()?;
    let parsed_ip: std::net::IpAddr = ip.trim().parse().ok()?;
    if !is_lan_ip(&parsed_ip) {
        return None;
    }
    if control_port < MIN_CONNECT_PORT || transfer_port < MIN_CONNECT_PORT {
        return None;
    }
    let role = match role {
        "Primary" => "Primary",
        "Secondary" => "Secondary",
        _ => return None,
    };
    let fp: String = cert_fingerprint_short
        .trim()
        .to_ascii_lowercase()
        .chars()
        .take(16)
        .collect();
    if fp.len() != 16 || !fp.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(DiscoveredPeer {
        device_id,
        device_name: sanitize_peer_name(device_name, 64),
        os: sanitize_peer_name(os, 32),
        role: role.to_string(),
        ip: parsed_ip.to_string(),
        control_port,
        transfer_port,
        cert_fingerprint_short: fp,
        last_seen_ms,
    })
}

pub const SERVICE_TYPE: &str = "_lanbridge._tcp.local.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub device_name: String,
    pub os: String,
    pub role: String,
    pub ip: String,
    pub control_port: u16,
    pub transfer_port: u16,
    pub cert_fingerprint_short: String,
    pub last_seen_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub struct DiscoveryService {
    daemon: Option<ServiceDaemon>,
    fullname: Option<String>,
}

impl DiscoveryService {
    pub fn start(
        device_id: String,
        device_name: String,
        os: OsKind,
        role: DeviceRole,
        control_port: u16,
        transfer_port: u16,
        fingerprint: String,
        tx: Sender<Vec<DiscoveredPeer>>,
    ) -> Option<Self> {
        let daemon = ServiceDaemon::new().ok()?;
        let short_id = device_id.chars().take(8).collect::<String>();
        let instance_name = format!("{device_name}-{short_id}");
        let host_name = format!("lanbridge-{short_id}.local.");
        let fp_short: String = fingerprint.chars().take(16).collect();

        let mut props = HashMap::new();
        props.insert("device_id".to_string(), device_id.clone());
        props.insert("device_name".to_string(), device_name);
        props.insert("os".to_string(), os.display_name().to_string());
        props.insert("role".to_string(), role.as_str().to_string());
        props.insert("tport".to_string(), transfer_port.to_string());
        props.insert("fp".to_string(), fp_short);

        let info = ServiceInfo::new(
            SERVICE_TYPE,
            &instance_name,
            &host_name,
            "",
            control_port,
            props,
        )
        .ok()?
        .enable_addr_auto();

        let fullname = info.get_fullname().to_string();
        if daemon.register(info).is_err() {
            tracing::warn!("mDNS 服务注册失败，仍可通过手动 IP 连接");
        }

        let receiver = daemon.browse(SERVICE_TYPE).ok()?;

        tokio::spawn(async move {
            let mut peers: HashMap<String, DiscoveredPeer> = HashMap::new();
            while let Ok(event) = receiver.recv_async().await {
                match event {
                    ServiceEvent::ServiceResolved(info) => {
                        let txt = info.get_properties();
                        let peer_id = txt
                            .get_property_val_str("device_id")
                            .unwrap_or_default()
                            .to_string();
                        if peer_id.is_empty() || peer_id == device_id {
                            continue;
                        }
                        let ip = info
                            .get_addresses_v4()
                            .into_iter()
                            .next()
                            .map(|a| a.to_string())
                            .or_else(|| info.get_addresses().iter().next().map(|a| a.to_string()));
                        let Some(ip) = ip else { continue };

                        let peer_name = txt
                            .get_property_val_str("device_name")
                            .unwrap_or("未命名设备")
                            .to_string();
                        let os = txt
                            .get_property_val_str("os")
                            .unwrap_or("Unknown")
                            .to_string();
                        let role = txt
                            .get_property_val_str("role")
                            .unwrap_or("Secondary")
                            .to_string();
                        let transfer_port = txt
                            .get_property_val_str("tport")
                            .and_then(|s| s.parse::<u16>().ok())
                            .unwrap_or(info.get_port().saturating_add(1));
                        let fp_short = txt
                            .get_property_val_str("fp")
                            .unwrap_or_default()
                            .to_string();

                        // 广播不可信：净化/校验后才入表，非法整条丢弃；
                        // 表满时不再接受新设备（防伪造广播刷爆）。
                        let Some(peer) = sanitize_discovered_peer(
                            &peer_id,
                            &peer_name,
                            &os,
                            &role,
                            &ip,
                            info.get_port(),
                            transfer_port,
                            &fp_short,
                            now_ms(),
                        ) else {
                            continue;
                        };
                        if !peers.contains_key(&peer.device_id)
                            && peers.len() >= MAX_DISCOVERED_PEERS
                        {
                            continue;
                        }
                        peers.insert(peer.device_id.clone(), peer);
                        let mut list: Vec<_> = peers.values().cloned().collect();
                        list.sort_by(|a, b| a.device_name.cmp(&b.device_name));
                        let _ = tx.try_send(list);
                    }
                    ServiceEvent::ServiceRemoved(_, removed_fullname) => {
                        // 简单清理：如果有设备下线，按名称前缀尝试移除
                        peers.retain(|id, p| {
                            let short = id.chars().take(8).collect::<String>();
                            !(removed_fullname.contains(&short)
                                && removed_fullname.contains(&p.device_name))
                        });
                        let mut list: Vec<_> = peers.values().cloned().collect();
                        list.sort_by(|a, b| a.device_name.cmp(&b.device_name));
                        let _ = tx.try_send(list);
                    }
                    _ => {}
                }
            }
        });

        Some(Self {
            daemon: Some(daemon),
            fullname: Some(fullname),
        })
    }
}

impl Drop for DiscoveryService {
    fn drop(&mut self) {
        if let (Some(daemon), Some(fullname)) = (self.daemon.take(), self.fullname.take()) {
            let _ = daemon.unregister(&fullname);
            let _ = daemon.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_peer() -> Option<DiscoveredPeer> {
        sanitize_discovered_peer(
            "550e8400-e29b-41d4-a716-446655440000",
            "书房电脑",
            "Windows",
            "Secondary",
            "192.168.1.25",
            34567,
            34568,
            "0123456789abcdef",
            1,
        )
    }

    #[test]
    fn valid_broadcast_accepted_and_name_truncated() {
        assert!(ok_peer().is_some());
        let long_name = "设".repeat(500);
        let peer = sanitize_discovered_peer(
            "550e8400-e29b-41d4-a716-446655440000",
            &long_name,
            "Windows",
            "Secondary",
            "192.168.1.25",
            34567,
            34568,
            "0123456789ABCDEF",
            1,
        )
        .unwrap();
        assert!(peer.device_name.chars().count() <= 65);
        assert_eq!(peer.cert_fingerprint_short, "0123456789abcdef");
    }

    #[test]
    fn forged_or_malformed_broadcasts_rejected() {
        let base = |id: &str, role: &str, ip: &str, cport: u16, tport: u16, fp: &str| {
            sanitize_discovered_peer(id, "x", "Windows", role, ip, cport, tport, fp, 1)
        };
        let id = "550e8400-e29b-41d4-a716-446655440000";
        let fp = "0123456789abcdef";
        // 公网 IP / 特权端口 / 非法角色 / 指纹非 hex 或过短 / id 含路径字符
        assert!(base(id, "Secondary", "8.8.8.8", 34567, 34568, fp).is_none());
        assert!(base(id, "Secondary", "192.168.1.25", 22, 34568, fp).is_none());
        assert!(base(id, "Secondary", "192.168.1.25", 34567, 80, fp).is_none());
        assert!(base(id, "Admin", "192.168.1.25", 34567, 34568, fp).is_none());
        assert!(base(id, "Secondary", "192.168.1.25", 34567, 34568, "zzzz").is_none());
        assert!(base(id, "Secondary", "192.168.1.25", 34567, 34568, "0123").is_none());
        assert!(base("../evil", "Secondary", "192.168.1.25", 34567, 34568, fp).is_none());
        assert!(base("", "Secondary", "192.168.1.25", 34567, 34568, fp).is_none());
    }
}
