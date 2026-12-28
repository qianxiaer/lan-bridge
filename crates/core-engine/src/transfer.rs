use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{anyhow, Context, Result};
use lan_bridge_protocol::{
    peer_cert_fingerprint, read_frame, sanitize_relative_path, unique_destination_path,
    validate_transfer_id, write_frame, FileEntryMeta, TlsIdentity, TransferMode,
    TransferWireMessage, MAX_OFFER_CHUNK_ENTRIES, TRANSFER_CHUNK_SIZE,
};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::types::{
    ActiveOfferMeta, FileConflictPolicy, TransferDirection, TransferProgressEvent, TransferStatus,
};

const CHUNK_SIZE: usize = TRANSFER_CHUNK_SIZE;
/// 文件通道并发连接上限（防连接洪泛占满任务/文件句柄）
const MAX_TRANSFER_CONNECTIONS: usize = 8;
/// TLS 握手与首帧（PullRequest）超时
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 拉取/发送单帧空闲超时：大文件分块频繁，120s 无帧视为对端卡死
const FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// 单帧写入超时：对端停止读取（取消/卡死）时写入不能无限阻塞，
/// 超时即断开流，双方状态收敛到失败/取消而不是一端挂死。
const FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// 取消/出错后给对端发最后一帧并关流的宽限时间
const CLOSE_GRACE_TIMEOUT: Duration = Duration::from_secs(2);
/// offer 清单条目上限（防超大清单耗内存/刷爆弹窗与落盘循环）
pub const MAX_OFFER_ENTRIES: usize = 100_000;
/// offer 总大小 sanity 上限（1 TiB）：正常局域网传输远低于此
pub const MAX_OFFER_TOTAL_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
/// 应用更新包单文件上限（512 MiB）
pub const MAX_UPDATE_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;

/// 常量时间字符串比较（令牌校验不泄露前缀匹配长度）
fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 可取消的帧写入：取消或写入超时立即返回错误，调用方随后关流。
/// 这是「取消能中断卡住的流」的关键——旧实现只在分块循环顶部查
/// 取消标志，对端不读时 write_frame 可无限阻塞，取消形同虚设。
async fn write_frame_cancelable<W: tokio::io::AsyncWrite + Unpin>(
    tls: &mut W,
    msg: &TransferWireMessage,
    cancel: &CancellationToken,
) -> Result<()> {
    tokio::select! {
        _ = cancel.cancelled() => Err(anyhow!("传输已被取消")),
        res = tokio::time::timeout(FRAME_WRITE_TIMEOUT, write_frame(tls, msg)) => {
            match res {
                Ok(r) => r.map_err(|e| anyhow!("写入文件通道失败: {e}")),
                Err(_) => Err(anyhow!("写入文件通道超时，对端可能已停止读取")),
            }
        }
    }
}

/// 尽力而为地关闭 TLS 流：短超时 shutdown 后由 drop 释放 TCP，
/// 对端能立即感知关闭而不是等半开超时。
async fn close_tls_stream<W: tokio::io::AsyncWrite + Unpin>(tls: &mut W) {
    let _ = tokio::time::timeout(CLOSE_GRACE_TIMEOUT, tls.shutdown()).await;
}

/// 大目录 offer 清单分片组装器：FileOfferStart/ClipboardFilesOfferStart
/// 之后逐片收集 OfferEntriesChunk，组装完整才交回完整清单做校验
/// （校验口径与单帧 offer 完全一致，见 validate_offer_manifest）。
/// 任一分片乱序/超量/总数对不上即整体拒绝，不留半成品状态。
pub struct OfferAssembly {
    total_entries: usize,
    total_chunks: Option<u32>,
    next_index: u32,
    entries: Vec<FileEntryMeta>,
    expires_at: Instant,
}

impl OfferAssembly {
    pub fn new(total_entries: usize, ttl: Duration) -> Self {
        Self {
            total_entries,
            total_chunks: None,
            next_index: 0,
            entries: Vec::with_capacity(total_entries.min(MAX_OFFER_ENTRIES)),
            expires_at: Instant::now() + ttl,
        }
    }

    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }

    pub fn received_entries(&self) -> usize {
        self.entries.len()
    }

    /// 喂入一片；组装完整返回 Ok(Some(完整清单))，未完整 Ok(None)。
    pub fn push_chunk(
        &mut self,
        index: u32,
        total_chunks: u32,
        chunk: Vec<FileEntryMeta>,
    ) -> Result<Option<Vec<FileEntryMeta>>> {
        if self.is_expired() {
            return Err(anyhow!("offer 分片组装已超时"));
        }
        if total_chunks == 0 || total_chunks as usize > MAX_OFFER_ENTRIES {
            return Err(anyhow!("offer 分片总数非法: {total_chunks}"));
        }
        match self.total_chunks {
            None => self.total_chunks = Some(total_chunks),
            Some(expected) if expected != total_chunks => {
                return Err(anyhow!(
                    "offer 分片总数前后不一致（{expected} vs {total_chunks}）"
                ));
            }
            _ => {}
        }
        if index != self.next_index {
            return Err(anyhow!(
                "offer 分片乱序（期望第 {} 片，收到第 {index} 片）",
                self.next_index
            ));
        }
        if chunk.len() > MAX_OFFER_CHUNK_ENTRIES {
            return Err(anyhow!(
                "offer 单片条目数 {} 超过上限 {MAX_OFFER_CHUNK_ENTRIES}",
                chunk.len()
            ));
        }
        if self.entries.len() + chunk.len() > self.total_entries {
            return Err(anyhow!("offer 分片条目累计超过声明总数"));
        }
        self.entries.extend(chunk);
        self.next_index += 1;
        if self.next_index == total_chunks {
            if self.entries.len() != self.total_entries {
                return Err(anyhow!(
                    "offer 组装条目数 {} 与声明总数 {} 不一致",
                    self.entries.len(),
                    self.total_entries
                ));
            }
            return Ok(Some(std::mem::take(&mut self.entries)));
        }
        if self.next_index > total_chunks {
            return Err(anyhow!("offer 分片数超过声明总数"));
        }
        Ok(None)
    }
}

#[derive(Clone, Default)]
pub struct TransferRegistry {
    offers: Arc<RwLock<HashMap<String, Arc<ActiveOfferMeta>>>>,
    cancels: Arc<RwLock<HashMap<String, CancellationToken>>>,
}

impl TransferRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn insert_offer(&self, offer: ActiveOfferMeta) {
        let mut map = self.offers.write().await;
        map.insert(offer.transfer_id.clone(), Arc::new(offer));
    }

    pub async fn remove_offer(&self, transfer_id: &str) {
        self.offers.write().await.remove(transfer_id);
    }

    /// 一次性领取 offer：校验过期、令牌（常量时间比较）与接收设备
    /// 握手证书指纹绑定，全部通过才移除并返回——同一令牌第二次领取
    /// 必然失败（不可重放）。校验失败不移除（防猜 id 删别人 offer），
    /// 但过期 offer 直接清理。
    pub async fn claim_offer(
        &self,
        transfer_id: &str,
        token: &str,
        peer_cert_fingerprint: Option<&str>,
    ) -> Result<Arc<ActiveOfferMeta>, String> {
        let mut map = self.offers.write().await;
        let Some(offer) = map.get(transfer_id).cloned() else {
            return Err("传输任务不存在、已过期或已被领取".to_string());
        };
        if offer.is_expired() {
            map.remove(transfer_id);
            return Err("传输任务已过期，请让对端重新发送".to_string());
        }
        if !constant_time_eq(&offer.token, token) {
            return Err("传输令牌校验失败".to_string());
        }
        if let Some(expected_fp) = &offer.peer_cert_fingerprint {
            match peer_cert_fingerprint {
                Some(actual) if expected_fp.eq_ignore_ascii_case(actual) => {}
                _ => return Err("拉取设备证书与令牌绑定的接收设备不一致，已拒绝".to_string()),
            }
        }
        map.remove(transfer_id);
        Ok(offer)
    }

    /// 断开/取消信任时立即失效绑定该设备指纹的全部 offer（令牌作废）。
    pub async fn remove_offers_for_peer(&self, peer_cert_fingerprint: &str) -> usize {
        let mut map = self.offers.write().await;
        let before = map.len();
        map.retain(|_, offer| {
            offer
                .peer_cert_fingerprint
                .as_deref()
                .map(|fp| !fp.eq_ignore_ascii_case(peer_cert_fingerprint))
                .unwrap_or(true)
        });
        before - map.len()
    }

    /// 清理过期 offer，返回清理数量（引擎 Tick 周期调用）。
    pub async fn purge_expired(&self) -> usize {
        let mut map = self.offers.write().await;
        let before = map.len();
        map.retain(|_, offer| !offer.is_expired());
        before - map.len()
    }

    /// 登记取消令牌：已存在则复用（取消可能先于登记到达，
    /// 如用户在对端拉取前就取消——复用已取消的令牌，任务一启动即中止）。
    pub async fn register_cancel(&self, transfer_id: String) -> CancellationToken {
        let mut map = self.cancels.write().await;
        map.entry(transfer_id)
            .or_insert_with(CancellationToken::new)
            .clone()
    }

    /// 取消传输：令牌不存在时先创建再取消，保证「先取消、后启动」
    /// 的任务也能感知（transfer_id 为 UUID，不会与后续任务串话；
    /// 任务结束 finish_cancel 清理）。
    pub async fn cancel(&self, transfer_id: &str) -> bool {
        let token = {
            let mut map = self.cancels.write().await;
            map.entry(transfer_id.to_string())
                .or_insert_with(CancellationToken::new)
                .clone()
        };
        token.cancel();
        true
    }

    pub async fn finish_cancel(&self, transfer_id: &str) {
        self.cancels.write().await.remove(transfer_id);
    }
}

/// 扫描用户选择的路径列表（支持单文件、多文件、递归文件夹）
pub fn scan_paths_to_entries(
    paths: &[PathBuf],
) -> Result<(
    Vec<String>,
    Vec<FileEntryMeta>,
    HashMap<String, PathBuf>,
    u64,
)> {
    scan_paths_to_entries_with_limit(paths, MAX_OFFER_ENTRIES)
}

/// 带条目上限的扫描：超限立即中止并给出可操作错误，不把几十万
/// 文件的目录（node_modules 等）全扫完才在清单校验时被拒。
fn scan_paths_to_entries_with_limit(
    paths: &[PathBuf],
    max_entries: usize,
) -> Result<(
    Vec<String>,
    Vec<FileEntryMeta>,
    HashMap<String, PathBuf>,
    u64,
)> {
    let mut top_level_names = Vec::new();
    let mut entries = Vec::new();
    let mut files_by_rel = HashMap::new();
    let mut total_bytes = 0u64;

    for raw in paths {
        if !raw.exists() {
            continue;
        }
        let base_name = raw
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow!("无法读取文件名: {}", raw.display()))?
            .to_string();

        // 处理来自不同目录的同名顶层项
        let mut root_rel = base_name.clone();
        let mut idx = 1u32;
        while top_level_names.contains(&root_rel) {
            let p = Path::new(&base_name);
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or(&base_name);
            let ext = p.extension().and_then(|s| s.to_str());
            root_rel = match ext {
                Some(e) if !e.is_empty() && raw.is_file() => format!("{stem} ({idx}).{e}"),
                _ => format!("{base_name} ({idx})"),
            };
            idx += 1;
        }
        top_level_names.push(root_rel.clone());

        if raw.is_file() {
            let size = fs::metadata(raw)?.len();
            total_bytes = total_bytes.saturating_add(size);
            entries.push(FileEntryMeta {
                rel_path: root_rel.clone(),
                is_dir: false,
                size,
            });
            files_by_rel.insert(root_rel, raw.clone());
        } else if raw.is_dir() {
            scan_dir_recursive(
                raw,
                &root_rel,
                &mut entries,
                &mut files_by_rel,
                &mut total_bytes,
                max_entries,
            )?;
        }
    }

    if entries.len() > max_entries {
        return Err(anyhow!(
            "文件条目数超过单次传输上限 {max_entries}，请分批发送或排除缓存目录"
        ));
    }
    if top_level_names.is_empty() {
        return Err(anyhow!("未找到可发送的有效文件或文件夹"));
    }

    Ok((top_level_names, entries, files_by_rel, total_bytes))
}

fn scan_dir_recursive(
    dir: &Path,
    rel_prefix: &str,
    entries: &mut Vec<FileEntryMeta>,
    files_by_rel: &mut HashMap<String, PathBuf>,
    total_bytes: &mut u64,
    max_entries: usize,
) -> Result<()> {
    if entries.len() > max_entries {
        return Err(anyhow!(
            "文件条目数超过单次传输上限 {max_entries}，请分批发送或排除缓存目录"
        ));
    }
    entries.push(FileEntryMeta {
        rel_path: rel_prefix.to_string(),
        is_dir: true,
        size: 0,
    });

    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        let meta = fs::symlink_metadata(&path)?;
        // 跳过符号链接，避免循环引用与越界读取
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = item.file_name().to_string_lossy().to_string();
        let rel = format!("{rel_prefix}/{name}");
        if meta.is_dir() {
            scan_dir_recursive(&path, &rel, entries, files_by_rel, total_bytes, max_entries)?;
        } else if meta.is_file() {
            let size = meta.len();
            *total_bytes = total_bytes.saturating_add(size);
            entries.push(FileEntryMeta {
                rel_path: rel.clone(),
                is_dir: false,
                size,
            });
            files_by_rel.insert(rel, path);
        }
    }
    Ok(())
}

/// 校验来自对端的 offer 清单是否自洽且在限额内（收到邀请时、弹窗前调用；
/// 拉取时接收端还会逐文件与清单绑定核对，见 pull_transfer）。
/// 任一不满足直接拒绝整个 offer：
/// - 条目数 1..=MAX_OFFER_ENTRIES、总大小 <= MAX_OFFER_TOTAL_BYTES；
/// - 每条 rel_path 过路径安全校验、无重复（归一化后比较）；
/// - 目录条目 size 必须为 0，文件 size 求和必须恰好等于 total_bytes；
/// - 每个条目的顶层组件必须在 top_level_names 里；
/// - AppUpdate 必须是单个 .exe 文件且 <= MAX_UPDATE_PACKAGE_BYTES。
pub fn validate_offer_manifest(
    mode: TransferMode,
    top_level_names: &[String],
    entries: &[FileEntryMeta],
    total_bytes: u64,
) -> Result<()> {
    if entries.is_empty() || entries.len() > MAX_OFFER_ENTRIES {
        return Err(anyhow!(
            "文件清单条目数 {} 超出允许范围 (1..={MAX_OFFER_ENTRIES})",
            entries.len()
        ));
    }
    if total_bytes > MAX_OFFER_TOTAL_BYTES {
        return Err(anyhow!("传输总大小 {total_bytes} 超过上限"));
    }
    if top_level_names.is_empty() || top_level_names.len() > 1000 {
        return Err(anyhow!("顶层文件列表为空或过长"));
    }
    let mut top_set = std::collections::HashSet::new();
    for name in top_level_names {
        let safe = sanitize_relative_path(name).map_err(|e| anyhow!("顶层文件名非法: {e}"))?;
        if safe.components().count() != 1 {
            return Err(anyhow!("顶层文件名必须是单层名称: {name}"));
        }
        top_set.insert(safe.to_string_lossy().replace('\\', "/"));
    }

    let mut seen = std::collections::HashSet::new();
    let mut sum: u64 = 0;
    let mut file_count = 0usize;
    for entry in entries {
        let safe =
            sanitize_relative_path(&entry.rel_path).map_err(|e| anyhow!("清单路径非法: {e}"))?;
        let key = safe.to_string_lossy().replace('\\', "/");
        if !seen.insert(key.clone()) {
            return Err(anyhow!("清单包含重复路径: {}", entry.rel_path));
        }
        let top = key.split('/').next().unwrap_or_default();
        if !top_set.contains(top) {
            return Err(anyhow!("清单条目 {} 不在声明的顶层列表内", entry.rel_path));
        }
        if entry.is_dir {
            if entry.size != 0 {
                return Err(anyhow!("目录条目大小必须为 0: {}", entry.rel_path));
            }
        } else {
            file_count += 1;
            sum = sum
                .checked_add(entry.size)
                .ok_or_else(|| anyhow!("清单总大小溢出"))?;
        }
    }
    if file_count == 0 {
        return Err(anyhow!("清单中没有文件"));
    }
    if sum != total_bytes {
        return Err(anyhow!(
            "清单文件大小之和 {sum} 与声明总大小 {total_bytes} 不一致"
        ));
    }
    if mode == TransferMode::AppUpdate {
        if entries.len() != 1 || entries[0].is_dir {
            return Err(anyhow!("应用更新必须是单个文件"));
        }
        if total_bytes > MAX_UPDATE_PACKAGE_BYTES {
            return Err(anyhow!("应用更新包超过大小上限"));
        }
        if !entries[0].rel_path.to_ascii_lowercase().ends_with(".exe") {
            return Err(anyhow!("应用更新包必须是 .exe 文件"));
        }
    }
    Ok(())
}

/// 归一化清单键：与 validate_offer_manifest / pull_transfer 共用同一口径。
fn manifest_key(rel_path: &str) -> Result<String> {
    let safe = sanitize_relative_path(rel_path).map_err(|e| anyhow!("非法文件路径: {e}"))?;
    Ok(safe.to_string_lossy().replace('\\', "/"))
}

/// 启动发送端 TLS 文件数据通道服务
pub async fn run_transfer_server(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    registry: TransferRegistry,
    shutdown: CancellationToken,
    on_progress: impl Fn(TransferProgressEvent) + Send + Sync + 'static,
) {
    let on_progress = Arc::new(on_progress);
    // 并发连接上限：超限的新连接直接丢弃，不排队占资源
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_TRANSFER_CONNECTIONS));
    loop {
        let accepted = tokio::select! {
            _ = shutdown.cancelled() => break,
            res = listener.accept() => res,
        };
        let Ok((stream, _peer_addr)) = accepted else {
            break;
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            tracing::warn!("文件通道连接数已达上限，拒绝新连接");
            drop(stream);
            continue;
        };
        let acceptor = acceptor.clone();
        let registry = registry.clone();
        let on_progress = on_progress.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_transfer_client(stream, acceptor, registry, on_progress).await {
                tracing::warn!("文件发送通道异常: {e:#}");
            }
        });
    }
}

async fn handle_transfer_client(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    registry: TransferRegistry,
    on_progress: Arc<dyn Fn(TransferProgressEvent) + Send + Sync>,
) -> Result<()> {
    // 握手超时：慢速/半开连接不能长期占住并发名额
    let mut tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| anyhow!("文件通道 TLS 握手超时"))??;
    // 拉取方身份 = 握手客户端证书指纹（双向 mTLS），无证书直接断开
    let peer_fp = peer_cert_fingerprint(tls.get_ref().1.peer_certificates());
    if peer_fp.is_none() {
        let _ = write_frame(
            &mut tls,
            &TransferWireMessage::TransferError {
                message: "未出示客户端证书，已拒绝".to_string(),
            },
        )
        .await;
        return Ok(());
    }
    let req: Option<TransferWireMessage> =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(&mut tls))
            .await
            .map_err(|_| anyhow!("等待拉取请求超时"))??;
    let Some(TransferWireMessage::PullRequest { transfer_id, token }) = req else {
        let _ = write_frame(
            &mut tls,
            &TransferWireMessage::TransferError {
                message: "无效的拉取请求".to_string(),
            },
        )
        .await;
        return Ok(());
    };

    if validate_transfer_id(&transfer_id).is_err() {
        let _ = write_frame(
            &mut tls,
            &TransferWireMessage::TransferError {
                message: "非法 transfer_id".to_string(),
            },
        )
        .await;
        return Ok(());
    }

    // 一次性领取：过期/令牌错误/拉取设备指纹与绑定不一致都拒绝，
    // 成功领取即作废令牌，重放同一 PullRequest 必然失败。
    let offer = match registry
        .claim_offer(&transfer_id, &token, peer_fp.as_deref())
        .await
    {
        Ok(offer) => offer,
        Err(message) => {
            let _ = write_frame(&mut tls, &TransferWireMessage::TransferError { message }).await;
            return Ok(());
        }
    };

    let cancel = registry.register_cancel(transfer_id.clone()).await;
    let file_count = offer.entries.iter().filter(|e| !e.is_dir).count();
    let mut sent_bytes = 0u64;
    let started = Instant::now();
    let mut last_emit = Instant::now() - Duration::from_secs(1);

    let result: Result<()> = async {
        for entry in &offer.entries {
            if cancel.is_cancelled() {
                return Err(anyhow!("发送已被取消"));
            }
            write_frame_cancelable(
                &mut tls,
                &TransferWireMessage::FileStart {
                    rel_path: entry.rel_path.clone(),
                    is_dir: entry.is_dir,
                    size: entry.size,
                },
                &cancel,
            )
            .await?;

            if entry.is_dir {
                continue;
            }

            let abs_path = offer
                .files_by_rel
                .get(&entry.rel_path)
                .ok_or_else(|| anyhow!("找不到本地文件: {}", entry.rel_path))?;

            let mut file = tokio::fs::File::open(abs_path)
                .await
                .with_context(|| format!("无法打开文件: {}", abs_path.display()))?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; CHUNK_SIZE];
            let mut file_sent: u64 = 0;

            loop {
                if cancel.is_cancelled() {
                    return Err(anyhow!("发送已被取消"));
                }
                let n = tokio::select! {
                    _ = cancel.cancelled() => return Err(anyhow!("发送已被取消")),
                    r = file.read(&mut buf) => r?,
                };
                if n == 0 {
                    break;
                }
                file_sent = file_sent.saturating_add(n as u64);
                if file_sent > entry.size {
                    return Err(anyhow!(
                        "本地文件在扫描后变大，与清单不一致，已中止: {}",
                        entry.rel_path
                    ));
                }
                hasher.update(&buf[..n]);
                write_frame_cancelable(
                    &mut tls,
                    &TransferWireMessage::FileChunk {
                        data: buf[..n].to_vec(),
                    },
                    &cancel,
                )
                .await?;
                sent_bytes = sent_bytes.saturating_add(n as u64);

                if last_emit.elapsed() >= Duration::from_millis(100) {
                    let secs = started.elapsed().as_secs_f64().max(0.001);
                    on_progress(TransferProgressEvent {
                        transfer_id: transfer_id.clone(),
                        direction: TransferDirection::Send,
                        mode: offer.mode,
                        status: TransferStatus::InProgress,
                        peer_name: "对端设备".to_string(),
                        top_level_names: offer.top_level_names.clone(),
                        file_count,
                        transferred_bytes: sent_bytes,
                        total_bytes: offer.total_bytes,
                        speed_bytes_per_sec: (sent_bytes as f64 / secs) as u64,
                        save_dir: None,
                        error: None,
                    });
                    last_emit = Instant::now();
                }
            }

            if file_sent != entry.size {
                return Err(anyhow!(
                    "本地文件大小与清单不一致（清单 {}，实际 {file_sent}），已中止: {}",
                    entry.size,
                    entry.rel_path
                ));
            }
            let sha256: [u8; 32] = hasher.finalize().into();
            write_frame_cancelable(&mut tls, &TransferWireMessage::FileEnd { sha256 }, &cancel)
                .await?;
        }

        write_frame_cancelable(&mut tls, &TransferWireMessage::TransferComplete, &cancel).await?;
        Ok(())
    }
    .await;

    registry.finish_cancel(&transfer_id).await;
    // offer 已在领取时一次性作废（所有模式），无需再移除

    let secs = started.elapsed().as_secs_f64().max(0.001);
    match result {
        Ok(()) => {
            close_tls_stream(&mut tls).await;
            on_progress(TransferProgressEvent {
                transfer_id,
                direction: TransferDirection::Send,
                mode: offer.mode,
                status: TransferStatus::Completed,
                peer_name: "对端设备".to_string(),
                top_level_names: offer.top_level_names.clone(),
                file_count,
                transferred_bytes: sent_bytes,
                total_bytes: offer.total_bytes,
                speed_bytes_per_sec: (sent_bytes as f64 / secs) as u64,
                save_dir: None,
                error: None,
            });
            Ok(())
        }
        Err(e) => {
            let status = if cancel.is_cancelled() {
                TransferStatus::Cancelled
            } else {
                TransferStatus::Failed
            };
            // 尽力通知对端后立即关流：取消/失败时对端不应等空闲超时
            let _ = tokio::time::timeout(
                CLOSE_GRACE_TIMEOUT,
                write_frame(
                    &mut tls,
                    &TransferWireMessage::TransferError {
                        message: e.to_string(),
                    },
                ),
            )
            .await;
            close_tls_stream(&mut tls).await;
            on_progress(TransferProgressEvent {
                transfer_id,
                direction: TransferDirection::Send,
                mode: offer.mode,
                status,
                peer_name: "对端设备".to_string(),
                top_level_names: offer.top_level_names.clone(),
                file_count,
                transferred_bytes: sent_bytes,
                total_bytes: offer.total_bytes,
                speed_bytes_per_sec: (sent_bytes as f64 / secs) as u64,
                save_dir: None,
                error: Some(e.to_string()),
            });
            Ok(())
        }
    }
}

/// 检查目标目录中已存在的同名顶层文件或文件夹（经路径安全校验）
pub fn find_name_conflicts(dest_dir: &Path, top_level_names: &[String]) -> Vec<String> {
    let mut conflicts = Vec::new();
    for name in top_level_names {
        if let Ok(safe) = sanitize_relative_path(name) {
            if dest_dir.join(&safe).exists() {
                conflicts.push(name.clone());
            }
        }
    }
    conflicts
}

pub struct PullTransferParams {
    pub peer_ip: String,
    pub peer_name: String,
    pub transfer_port: u16,
    pub cert_fingerprint: String,
    /// 本机身份：拉取时出示客户端证书，发送端按指纹核对令牌绑定
    pub client_identity: TlsIdentity,
    pub transfer_id: String,
    pub token: String,
    pub mode: TransferMode,
    pub dest_dir: PathBuf,
    pub conflict_policy: FileConflictPolicy,
    pub top_level_names: Vec<String>,
    /// offer 清单（接收端逐文件绑定核对的依据，清单外/超量一律拒绝断开）
    pub expected_entries: Vec<FileEntryMeta>,
    pub file_count: usize,
    pub total_bytes: u64,
    pub cancel: CancellationToken,
}

/// 保存目录 junction/符号链接预置防护（写入前调用）：
/// final_path 相对 dest_dir 的每一级已存在组件若是符号链接/junction
/// 直接拒绝——否则预置一个指向系统目录的 junction 就能把文件写出去。
fn reject_symlink_components(dest_dir: &Path, final_path: &Path) -> Result<()> {
    let rel = final_path
        .strip_prefix(dest_dir)
        .map_err(|_| anyhow!("目标路径不在保存目录内: {}", final_path.display()))?;
    let mut cur = dest_dir.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(anyhow!(
                    "保存路径包含符号链接/junction，已拒绝写入: {}",
                    cur.display()
                ));
            }
        }
    }
    Ok(())
}

/// 目录创建后 canonicalize 复核仍在保存目录内（防 junction 在检查后被换入）。
fn ensure_canonical_within(dest_canonical: &Path, path: &Path) -> Result<()> {
    let canonical =
        fs::canonicalize(path).with_context(|| format!("无法解析目标目录: {}", path.display()))?;
    if !canonical.starts_with(dest_canonical) {
        return Err(anyhow!(
            "目标目录解析后不在保存目录内，已拒绝写入: {}",
            path.display()
        ));
    }
    Ok(())
}

struct CurrentPartFile {
    part_path: PathBuf,
    final_path: PathBuf,
    file: tokio::fs::File,
    hasher: Sha256,
    expected_size: u64,
    received: u64,
}

/// 接收端通过独立 TLS 文件通道拉取文件到本地目录，返回最终落盘的顶层路径列表。
/// 清单绑定：发送的每个条目必须与 offer 清单的路径集合/类型/单文件大小
/// 完全一致，总量与文件总数不得超出；清单外文件、重复条目、超量数据块
/// 一律拒绝并断开，已落盘的完整文件保留、未完成的 .part 清理。
pub async fn pull_transfer(
    params: PullTransferParams,
    on_progress: impl Fn(TransferProgressEvent) + Send + Sync,
) -> Result<Vec<PathBuf>> {
    // 连接与写文件之前先校验 transfer_id 与清单，非法直接报错
    validate_transfer_id(&params.transfer_id)
        .map_err(|e| anyhow!("非法 transfer_id，已取消拉取: {e}"))?;
    validate_offer_manifest(
        params.mode,
        &params.top_level_names,
        &params.expected_entries,
        params.total_bytes,
    )
    .map_err(|e| anyhow!("文件清单校验失败，已取消拉取: {e}"))?;

    let mut manifest: HashMap<String, (bool, u64)> = HashMap::new();
    for entry in &params.expected_entries {
        manifest.insert(manifest_key(&entry.rel_path)?, (entry.is_dir, entry.size));
    }
    let manifest_file_count = manifest.values().filter(|(is_dir, _)| !is_dir).count();

    tokio::fs::create_dir_all(&params.dest_dir).await?;
    let dest_canonical = fs::canonicalize(&params.dest_dir)
        .with_context(|| format!("无法解析保存目录: {}", params.dest_dir.display()))?;

    let observed = Arc::new(Mutex::new(None));
    let client_cfg = params
        .client_identity
        .client_config(Some(params.cert_fingerprint.clone()), observed);
    let connector = TlsConnector::from(client_cfg);
    let addr = format!("{}:{}", params.peer_ip, params.transfer_port);
    // 连接/握手同样可被取消中断，不等满握手超时
    let tcp = tokio::select! {
        _ = params.cancel.cancelled() => return Err(anyhow!("接收已被取消")),
        r = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&addr)) => {
            r.map_err(|_| anyhow!("连接文件通道超时: {addr}"))?
                .with_context(|| format!("连接文件通道失败: {addr}"))?
        }
    };
    let server_name = ServerName::try_from("lan-bridge.local")
        .map_err(|e| anyhow!("ServerName 无效: {e}"))?
        .to_owned();
    let mut tls = tokio::select! {
        _ = params.cancel.cancelled() => return Err(anyhow!("接收已被取消")),
        r = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp)) => {
            r.map_err(|_| anyhow!("文件通道 TLS 握手超时"))??
        }
    };
    // 握手后复核对端证书指纹与已配对设备一致（Pinning 之外的双保险）
    match peer_cert_fingerprint(tls.get_ref().1.peer_certificates()) {
        Some(fp) if fp.eq_ignore_ascii_case(&params.cert_fingerprint) => {}
        _ => return Err(anyhow!("文件通道对端证书指纹与已配对设备不一致，已断开")),
    }

    write_frame_cancelable(
        &mut tls,
        &TransferWireMessage::PullRequest {
            transfer_id: params.transfer_id.clone(),
            token: params.token.clone(),
        },
        &params.cancel,
    )
    .await?;

    let mut top_level_map: HashMap<String, String> = HashMap::new();
    let mut top_level_paths: Vec<PathBuf> = Vec::new();
    let mut received_bytes = 0u64;
    let mut received_entries: std::collections::HashSet<String> = std::collections::HashSet::new();
    let started = Instant::now();
    let mut last_emit = Instant::now() - Duration::from_secs(1);

    let mut current_part: Option<CurrentPartFile> = None;

    let result: Result<()> = async {
        loop {
            // 取消直接中断阻塞中的读（旧实现只在循环顶部查标志，
            // 对端卡住不发数据时取消要等 120s 空闲超时才生效）
            let msg: Option<TransferWireMessage> = tokio::select! {
                _ = params.cancel.cancelled() => {
                    return Err(anyhow!("接收已被取消"));
                }
                r = tokio::time::timeout(FRAME_IDLE_TIMEOUT, read_frame(&mut tls)) => {
                    r.map_err(|_| anyhow!("文件通道长时间无数据，已断开"))??
                }
            };
            let Some(msg) = msg else {
                return Err(anyhow!("发送端意外关闭了文件通道"));
            };

            match msg {
                TransferWireMessage::FileStart {
                    rel_path,
                    is_dir,
                    size,
                } => {
                    if current_part.is_some() {
                        return Err(anyhow!("协议异常：上一个文件未结束就开始新文件"));
                    }
                    // 清单绑定：路径必须在 offer 清单内、类型与大小完全一致、不重复
                    let key = manifest_key(&rel_path)?;
                    let Some(&(expected_is_dir, expected_size)) = manifest.get(&key) else {
                        return Err(anyhow!(
                            "发送端发送了清单外文件，已拒绝并断开: {rel_path}"
                        ));
                    };
                    if expected_is_dir != is_dir || expected_size != size {
                        return Err(anyhow!(
                            "文件 {rel_path} 与清单不一致（清单 is_dir={expected_is_dir} size={expected_size}，实际 is_dir={is_dir} size={size}），已断开"
                        ));
                    }
                    if !received_entries.insert(key) {
                        return Err(anyhow!("发送端重复发送清单条目，已断开: {rel_path}"));
                    }
                    if received_entries.len() > manifest.len() {
                        return Err(anyhow!("发送条目数超过清单总数，已断开"));
                    }

                    let safe_rel = sanitize_relative_path(&rel_path)
                        .map_err(|e| anyhow!("非法文件路径: {e}"))?;
                    let mut comps = safe_rel.components();
                    let first = comps
                        .next()
                        .ok_or_else(|| anyhow!("路径缺少顶层组件"))?
                        .as_os_str()
                        .to_string_lossy()
                        .to_string();
                    let rest: PathBuf = comps.collect();

                    let mapped_first = if let Some(existing) = top_level_map.get(&first) {
                        existing.clone()
                    } else {
                        let chosen = match params.conflict_policy {
                            FileConflictPolicy::Overwrite => params.dest_dir.join(&first),
                            FileConflictPolicy::Rename => {
                                unique_destination_path(&params.dest_dir, Path::new(&first))
                            }
                        };
                        let name = chosen
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&first)
                            .to_string();
                        top_level_map.insert(first.clone(), name.clone());
                        top_level_paths.push(chosen);
                        name
                    };

                    let final_path = if rest.as_os_str().is_empty() {
                        params.dest_dir.join(&mapped_first)
                    } else {
                        params.dest_dir.join(&mapped_first).join(rest)
                    };

                    // junction/符号链接预置防护：任一级已存在组件是链接就拒绝
                    reject_symlink_components(&params.dest_dir, &final_path)?;

                    if is_dir {
                        tokio::fs::create_dir_all(&final_path).await?;
                        ensure_canonical_within(&dest_canonical, &final_path)?;
                    } else {
                        if let Some(parent) = final_path.parent() {
                            reject_symlink_components(&params.dest_dir, parent)?;
                            tokio::fs::create_dir_all(parent).await?;
                            ensure_canonical_within(&dest_canonical, parent)?;
                        }
                        let part_name = format!(
                            "{}.lanbridge.part",
                            final_path
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("file")
                        );
                        let part_path = final_path.with_file_name(part_name);
                        // 预置的 .part 若是符号链接，File::create 会跟随写出目录外：
                        // 先删掉已存在的 .part（链接本身或残留文件），再新建。
                        if let Ok(meta) = fs::symlink_metadata(&part_path) {
                            if meta.is_dir() && !meta.file_type().is_symlink() {
                                return Err(anyhow!(
                                    "临时文件路径被目录占用: {}",
                                    part_path.display()
                                ));
                            }
                            tokio::fs::remove_file(&part_path).await?;
                        }
                        let file = tokio::fs::File::create(&part_path).await?;
                        current_part = Some(CurrentPartFile {
                            part_path,
                            final_path,
                            file,
                            hasher: Sha256::new(),
                            expected_size,
                            received: 0,
                        });
                    }
                }
                TransferWireMessage::FileChunk { data } => {
                    if data.len() > CHUNK_SIZE {
                        return Err(anyhow!(
                            "数据块大小 {} 超过上限 {CHUNK_SIZE}，已断开",
                            data.len()
                        ));
                    }
                    let Some(cur) = current_part.as_mut() else {
                        return Err(anyhow!("收到未配对的文件数据块"));
                    };
                    // 单文件与总量双重限额：超量立即拒绝，不写盘
                    if cur.received.saturating_add(data.len() as u64) > cur.expected_size {
                        return Err(anyhow!(
                            "文件数据超过清单声明大小 {}，已断开: {}",
                            cur.expected_size,
                            cur.final_path.display()
                        ));
                    }
                    if received_bytes.saturating_add(data.len() as u64) > params.total_bytes {
                        return Err(anyhow!("接收总量超过清单总大小，已断开"));
                    }
                    cur.file.write_all(&data).await?;
                    cur.hasher.update(&data);
                    cur.received += data.len() as u64;
                    received_bytes += data.len() as u64;

                    if last_emit.elapsed() >= Duration::from_millis(100) {
                        let secs = started.elapsed().as_secs_f64().max(0.001);
                        on_progress(TransferProgressEvent {
                            transfer_id: params.transfer_id.clone(),
                            direction: TransferDirection::Receive,
                            mode: params.mode,
                            status: TransferStatus::InProgress,
                            peer_name: params.peer_name.clone(),
                            top_level_names: params.top_level_names.clone(),
                            file_count: manifest_file_count,
                            transferred_bytes: received_bytes,
                            total_bytes: params.total_bytes,
                            speed_bytes_per_sec: (received_bytes as f64 / secs) as u64,
                            save_dir: Some(params.dest_dir.to_string_lossy().to_string()),
                            error: None,
                        });
                        last_emit = Instant::now();
                    }
                }
                TransferWireMessage::FileEnd { sha256 } => {
                    let Some(mut cur) = current_part.take() else {
                        return Err(anyhow!("收到未配对的文件结束标记"));
                    };
                    cur.file.flush().await?;
                    drop(cur.file);
                    if cur.received != cur.expected_size {
                        let _ = tokio::fs::remove_file(&cur.part_path).await;
                        return Err(anyhow!(
                            "文件大小与清单不一致（清单 {}，实际 {}）: {}",
                            cur.expected_size,
                            cur.received,
                            cur.final_path.display()
                        ));
                    }
                    let actual: [u8; 32] = cur.hasher.finalize().into();
                    if actual != sha256 {
                        let _ = tokio::fs::remove_file(&cur.part_path).await;
                        return Err(anyhow!(
                            "文件 SHA-256 校验失败: {}",
                            cur.final_path.display()
                        ));
                    }
                    // 落盘前再复核父目录仍在保存目录内（TOCTOU 缓解）
                    if let Some(parent) = cur.final_path.parent() {
                        ensure_canonical_within(&dest_canonical, parent)?;
                    }
                    reject_symlink_components(&params.dest_dir, &cur.final_path)?;
                    if params.conflict_policy == FileConflictPolicy::Overwrite
                        && cur.final_path.exists()
                    {
                        let meta = tokio::fs::symlink_metadata(&cur.final_path).await?;
                        if meta.is_dir() {
                            let _ = tokio::fs::remove_file(&cur.part_path).await;
                            return Err(anyhow!(
                                "无法用文件覆盖同名文件夹: {}",
                                cur.final_path.display()
                            ));
                        }
                        let mut perms = meta.permissions();
                        if perms.readonly() {
                            perms.set_readonly(false);
                            let _ = tokio::fs::set_permissions(&cur.final_path, perms).await;
                        }
                        tokio::fs::remove_file(&cur.final_path).await?;
                    }
                    tokio::fs::rename(&cur.part_path, &cur.final_path).await?;
                }
                TransferWireMessage::TransferComplete => {
                    if current_part.is_some() {
                        return Err(anyhow!("协议异常：文件未结束就宣告传输完成"));
                    }
                    if received_entries.len() != manifest.len()
                        || received_bytes != params.total_bytes
                    {
                        return Err(anyhow!(
                            "传输不完整：清单 {} 个条目/{} 字节，实际收到 {} 个条目/{} 字节",
                            manifest.len(),
                            params.total_bytes,
                            received_entries.len(),
                            received_bytes
                        ));
                    }
                    break;
                }
                TransferWireMessage::TransferError { message } => {
                    return Err(anyhow!("发送端报错: {message}"));
                }
                TransferWireMessage::PullRequest { .. } => {
                    return Err(anyhow!("协议状态异常：收到意外的 PullRequest"));
                }
            }
        }
        Ok(())
    }
    .await;

    // 无论完成/失败/取消都主动关流，发送端立即感知，不等空闲超时
    close_tls_stream(&mut tls).await;

    // 清理未完成的 .part 文件
    if let Some(cur) = current_part.take() {
        drop(cur.file);
        let _ = tokio::fs::remove_file(&cur.part_path).await;
    }

    let secs = started.elapsed().as_secs_f64().max(0.001);
    match result {
        Ok(()) => {
            on_progress(TransferProgressEvent {
                transfer_id: params.transfer_id,
                direction: TransferDirection::Receive,
                mode: params.mode,
                status: TransferStatus::Completed,
                peer_name: params.peer_name,
                top_level_names: params.top_level_names,
                file_count: manifest_file_count,
                transferred_bytes: received_bytes,
                total_bytes: params.total_bytes,
                speed_bytes_per_sec: (received_bytes as f64 / secs) as u64,
                save_dir: Some(params.dest_dir.to_string_lossy().to_string()),
                error: None,
            });
            Ok(top_level_paths)
        }
        Err(e) => {
            let status = if params.cancel.is_cancelled() {
                TransferStatus::Cancelled
            } else {
                TransferStatus::Failed
            };
            on_progress(TransferProgressEvent {
                transfer_id: params.transfer_id,
                direction: TransferDirection::Receive,
                mode: params.mode,
                status,
                peer_name: params.peer_name,
                top_level_names: params.top_level_names,
                file_count: manifest_file_count,
                transferred_bytes: received_bytes,
                total_bytes: params.total_bytes,
                speed_bytes_per_sec: (received_bytes as f64 / secs) as u64,
                save_dir: Some(params.dest_dir.to_string_lossy().to_string()),
                error: Some(e.to_string()),
            });
            Err(e)
        }
    }
}

/// 清理超过指定小时数的粘贴缓存子目录
pub fn cleanup_old_paste_cache(cache_root: &Path, max_age_hours: u64) {
    let Ok(entries) = fs::read_dir(cache_root) else {
        return;
    };
    let cutoff = Duration::from_secs(max_age_hours * 3600);
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if now.duration_since(modified).unwrap_or_default() > cutoff {
                    let _ = if path.is_dir() {
                        fs::remove_dir_all(&path)
                    } else {
                        fs::remove_file(&path)
                    };
                }
            }
        }
    }
}

/// 清空整个目录内容并保留目录本身，返回释放的字节数
pub fn clear_dir_contents(dir: &Path) -> u64 {
    let mut freed = 0u64;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        freed = freed.saturating_add(dir_size(&path));
        let _ = if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
    }
    freed
}

fn dir_size(path: &Path) -> u64 {
    if path.is_file() {
        return fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    }
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            total = total.saturating_add(dir_size(&entry.path()));
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use lan_bridge_protocol::ensure_identity;

    fn entry(rel: &str, is_dir: bool, size: u64) -> FileEntryMeta {
        FileEntryMeta {
            rel_path: rel.to_string(),
            is_dir,
            size,
        }
    }

    #[tokio::test]
    async fn pull_transfer_rejects_traversal_transfer_id_before_connecting() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let identity = ensure_identity(&tmp.path().join("id")).unwrap();
        let err = pull_transfer(
            PullTransferParams {
                peer_ip: "127.0.0.1".to_string(),
                peer_name: "Peer".to_string(),
                transfer_port: 1,
                cert_fingerprint: "fp".to_string(),
                client_identity: identity,
                transfer_id: "../../evil".to_string(),
                token: "tok".to_string(),
                mode: TransferMode::AppUpdate,
                dest_dir: dest.clone(),
                conflict_policy: FileConflictPolicy::Overwrite,
                top_level_names: vec!["evil.exe".to_string()],
                expected_entries: vec![entry("evil.exe", false, 0)],
                file_count: 1,
                total_bytes: 0,
                cancel: CancellationToken::new(),
            },
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("transfer_id"), "实际错误: {err}");
        // 校验在建目录/写文件之前，目标目录不应被创建
        assert!(!dest.exists());
    }

    #[test]
    fn scan_aborts_early_when_entry_limit_exceeded() {
        // 超大目录扫描时即中止（不等全扫完才校验被拒），错误可操作
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("big");
        fs::create_dir_all(dir.join("sub")).unwrap();
        for i in 0..20 {
            fs::write(dir.join("sub").join(format!("f{i}.txt")), b"x").unwrap();
        }
        let err = scan_paths_to_entries_with_limit(&[dir.clone()], 10).unwrap_err();
        assert!(err.to_string().contains("上限"), "实际错误: {err}");
        // 上限内正常扫描不受影响
        let (_, entries, _, total) = scan_paths_to_entries_with_limit(&[dir], 100).unwrap();
        assert_eq!(entries.iter().filter(|e| !e.is_dir).count(), 20);
        assert_eq!(total, 20);
    }

    #[test]
    fn offer_manifest_validation_rejects_inconsistent_and_oversized() {
        let tops = vec!["folder".to_string()];
        let good = vec![
            entry("folder", true, 0),
            entry("folder/a.txt", false, 3),
            entry("folder/b.txt", false, 4),
        ];
        assert!(validate_offer_manifest(TransferMode::ExplicitSend, &tops, &good, 7).is_ok());

        // 总大小与清单求和不一致
        assert!(validate_offer_manifest(TransferMode::ExplicitSend, &tops, &good, 8).is_err());
        // 清单外顶层
        let outside = vec![entry("other/a.txt", false, 3)];
        assert!(validate_offer_manifest(TransferMode::ExplicitSend, &tops, &outside, 3).is_err());
        // 重复路径
        let dup = vec![
            entry("folder/a.txt", false, 3),
            entry("folder/a.txt", false, 3),
        ];
        assert!(validate_offer_manifest(TransferMode::ExplicitSend, &tops, &dup, 6).is_err());
        // 穿越路径
        let trav = vec![entry("folder/../evil.txt", false, 3)];
        assert!(validate_offer_manifest(TransferMode::ExplicitSend, &tops, &trav, 3).is_err());
        // 目录带大小
        let dir_size = vec![entry("folder", true, 5), entry("folder/a.txt", false, 3)];
        assert!(validate_offer_manifest(TransferMode::ExplicitSend, &tops, &dir_size, 3).is_err());
        // 条目数超限
        let many: Vec<_> = (0..=MAX_OFFER_ENTRIES)
            .map(|i| entry(&format!("folder/f{i}.txt"), false, 0))
            .collect();
        assert!(validate_offer_manifest(TransferMode::ExplicitSend, &tops, &many, 0).is_err());
        // AppUpdate 必须是单个 exe
        let exe_tops = vec!["app.exe".to_string()];
        assert!(validate_offer_manifest(
            TransferMode::AppUpdate,
            &exe_tops,
            &[entry("app.exe", false, 100)],
            100
        )
        .is_ok());
        assert!(validate_offer_manifest(
            TransferMode::AppUpdate,
            &exe_tops,
            &[entry("app.exe", false, 100), entry("extra.dll", false, 1)],
            101
        )
        .is_err());
        assert!(validate_offer_manifest(
            TransferMode::AppUpdate,
            &vec!["app.zip".to_string()],
            &[entry("app.zip", false, 100)],
            100
        )
        .is_err());
    }

    #[tokio::test]
    async fn offer_claim_is_one_time_bound_and_expiring() {
        let registry = TransferRegistry::new();
        let make_offer = |id: &str, token: &str, fp: Option<&str>, ttl: Duration| ActiveOfferMeta {
            transfer_id: id.to_string(),
            token: token.to_string(),
            mode: TransferMode::ExplicitSend,
            top_level_names: vec!["a.txt".to_string()],
            entries: vec![entry("a.txt", false, 1)],
            files_by_rel: HashMap::new(),
            total_bytes: 1,
            peer_cert_fingerprint: fp.map(|s| s.to_string()),
            expires_at: Instant::now() + ttl,
        };

        registry
            .insert_offer(make_offer(
                "tx-1",
                "secret-token",
                Some("fp-peer"),
                Duration::from_secs(60),
            ))
            .await;
        // 错误令牌 / 错误设备指纹都领不走，且不消耗 offer
        assert!(registry
            .claim_offer("tx-1", "wrong", Some("fp-peer"))
            .await
            .is_err());
        assert!(registry
            .claim_offer("tx-1", "secret-token", Some("fp-attacker"))
            .await
            .is_err());
        assert!(registry
            .claim_offer("tx-1", "secret-token", None)
            .await
            .is_err());
        // 正确领取成功；重放同一令牌必须失败
        assert!(registry
            .claim_offer("tx-1", "secret-token", Some("FP-PEER"))
            .await
            .is_ok());
        assert!(registry
            .claim_offer("tx-1", "secret-token", Some("fp-peer"))
            .await
            .is_err());

        // 过期 offer 领取失败并被清理
        registry
            .insert_offer(make_offer("tx-2", "tok2", None, Duration::from_millis(0)))
            .await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(registry.claim_offer("tx-2", "tok2", None).await.is_err());

        // 取消信任/断开：按指纹批量失效
        registry
            .insert_offer(make_offer(
                "tx-3",
                "tok3",
                Some("fp-peer"),
                Duration::from_secs(60),
            ))
            .await;
        assert_eq!(registry.remove_offers_for_peer("fp-peer").await, 1);
        assert!(registry
            .claim_offer("tx-3", "tok3", Some("fp-peer"))
            .await
            .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_components_in_dest_are_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&dest).unwrap();
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("linkdir")).unwrap();
        // 预置 junction/符号链接指向保存目录外：写入必须被拒
        assert!(reject_symlink_components(&dest, &dest.join("linkdir").join("evil.txt")).is_err());
        assert!(reject_symlink_components(&dest, &dest.join("normal.txt")).is_ok());
        let dest_canonical = fs::canonicalize(&dest).unwrap();
        assert!(ensure_canonical_within(&dest_canonical, &dest.join("linkdir")).is_err());
        assert!(ensure_canonical_within(&dest_canonical, &dest).is_ok());
    }

    #[test]
    fn offer_assembly_collects_chunks_in_order() {
        let mut asm = OfferAssembly::new(5, Duration::from_secs(60));
        assert!(asm
            .push_chunk(
                0,
                2,
                vec![
                    entry("f/a", true, 0),
                    entry("f/a/1.txt", false, 1),
                    entry("f/a/2.txt", false, 2)
                ]
            )
            .unwrap()
            .is_none());
        let full = asm
            .push_chunk(
                1,
                2,
                vec![entry("f/b.txt", false, 3), entry("f/c.txt", false, 4)],
            )
            .unwrap()
            .unwrap();
        assert_eq!(full.len(), 5);
        // 组装后清单校验口径不变
        assert!(validate_offer_manifest(
            TransferMode::ExplicitSend,
            &vec!["f".to_string()],
            &full,
            10
        )
        .is_ok());
    }

    #[test]
    fn offer_assembly_rejects_disorder_overflow_and_mismatch() {
        // 乱序
        let mut asm = OfferAssembly::new(2, Duration::from_secs(60));
        assert!(asm
            .push_chunk(1, 2, vec![entry("f/a.txt", false, 1)])
            .is_err());
        // 累计超过声明总数
        let mut asm = OfferAssembly::new(1, Duration::from_secs(60));
        assert!(asm
            .push_chunk(
                0,
                1,
                vec![entry("f/a.txt", false, 1), entry("f/b.txt", false, 1)]
            )
            .is_err());
        // 总片数前后不一致
        let mut asm = OfferAssembly::new(2, Duration::from_secs(60));
        assert!(asm
            .push_chunk(0, 2, vec![entry("f/a.txt", false, 1)])
            .unwrap()
            .is_none());
        assert!(asm
            .push_chunk(1, 3, vec![entry("f/b.txt", false, 1)])
            .is_err());
        // 组装完成但条目数与声明不符
        let mut asm = OfferAssembly::new(3, Duration::from_secs(60));
        assert!(asm
            .push_chunk(0, 1, vec![entry("f/a.txt", false, 1)])
            .is_err());
        // 单片超量
        let mut asm = OfferAssembly::new(MAX_OFFER_CHUNK_ENTRIES + 1, Duration::from_secs(60));
        let big: Vec<_> = (0..=MAX_OFFER_CHUNK_ENTRIES)
            .map(|i| entry(&format!("f/{i}.txt"), false, 0))
            .collect();
        assert!(asm.push_chunk(0, 2, big).is_err());
    }

    #[tokio::test]
    async fn cancel_before_register_is_observed_by_task() {
        let registry = TransferRegistry::new();
        // 先取消（任务尚未登记令牌），后登记应拿到已取消的令牌
        assert!(registry.cancel("tx-early").await);
        let token = registry.register_cancel("tx-early".to_string()).await;
        assert!(token.is_cancelled());
        registry.finish_cancel("tx-early").await;
        // 清理后重新登记是新令牌
        let token2 = registry.register_cancel("tx-early".to_string()).await;
        assert!(!token2.is_cancelled());
    }
}
