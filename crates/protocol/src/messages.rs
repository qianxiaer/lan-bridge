use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::keycode::{Edge, KeyCode, MouseButton, OsKind};

/// 协议版本 3：在 v2（双向 mTLS，身份只认握手证书指纹）基础上新增
/// ReleaseAllInputs / InputStateSync / 大目录 offer 分片消息。旧版对端
/// 无法解码新消息，双方都需升级——与 v2 一样是有意的断代，不做降级
/// 兼容（降级会回到无全释放/无分片的旧行为，稳定性修复失效）。
/// 注意：跨版本无法互连，应用自更新也跨不过版本断代，需两端手动升级。
pub const PROTOCOL_VERSION: u16 = 3;
/// offer 分片单片条目数上限（接收端逐片校验，超限拒绝整个 offer）
pub const MAX_OFFER_CHUNK_ENTRIES: usize = 4096;
/// offer 分片单片估算字节预算：远低于 32MiB 帧上限，给路径长度留余量
pub const OFFER_CHUNK_BYTE_BUDGET: usize = 4 * 1024 * 1024;
/// 清单估算字节超过此值（或条目过多）时改走分片，避免单帧逼近上限
pub const OFFER_CHUNK_THRESHOLD_BYTES: usize = 8 * 1024 * 1024;
/// 单帧最大长度（32 MiB），防止恶意/损坏帧导致 OOM
pub const MAX_FRAME_SIZE: usize = 32 * 1024 * 1024;
/// 文件流式传输分块大小（256 KiB）
pub const TRANSFER_CHUNK_SIZE: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("帧序列化错误: {0}")]
    Encode(#[from] bincode::error::EncodeError),
    #[error("帧反序列化错误: {0}")]
    Decode(#[from] bincode::error::DecodeError),
    #[error("帧包含多余尾随字节")]
    TrailingBytes,
    #[error("帧过大: {size} bytes (上限 {max} bytes)")]
    FrameTooLarge { size: usize, max: usize },
}

/// 跨平台键鼠输入事件
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum InputEvent {
    MouseMoveRelative { dx: i32, dy: i32 },
    MouseButtonDown { button: MouseButton },
    MouseButtonUp { button: MouseButton },
    MouseWheel { delta_x: i32, delta_y: i32 },
    KeyDown { code: KeyCode },
    KeyUp { code: KeyCode },
}

/// 单个文件或目录条目元数据（rel_path 统一使用 `/` 分隔）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntryMeta {
    pub rel_path: String,
    pub is_dir: bool,
    pub size: u64,
}

/// 传输模式
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum TransferMode {
    /// 拖拽或选择文件显式发送（接收端选择保存目录）
    ExplicitSend,
    /// Ctrl+C / Ctrl+V 跨机粘贴文件（按需拉取到缓存后自动粘贴）
    ClipboardPaste,
    /// 局域网应用自更新（接收端确认后校验、热重命名替换并自动重启）
    AppUpdate,
}

/// 剪贴板同步载荷
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ClipboardSyncPayload {
    Text {
        text: String,
    },
    ImagePng {
        png_bytes: Vec<u8>,
    },
    /// 仅携带轻量元数据，实际文件内容在目标机按 Ctrl+V 时走独立文件通道拉取
    FilesOffer {
        transfer_id: String,
        token: String,
        transfer_port: u16,
        top_level_names: Vec<String>,
        entries: Vec<FileEntryMeta>,
        total_bytes: u64,
    },
}

/// 应用更新包的真实性元数据，随 FileOffer 一起传递。
/// `sha256_hex` 是更新包文件的 SHA-256（小写 hex，64 字符），接收端下载后
/// 必须核对一致才允许替换；`version` 是更新包版本，接收端拒绝降级。
/// 注意：这不是代码签名——项目目前没有签名密钥体系（见 core-engine
/// self_update 模块注释），真实性来自「已配对设备的 mTLS 通道 + 哈希绑定」。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateOfferMeta {
    pub version: String,
    pub sha256_hex: String,
}

/// 主控端当前修饰键按下状态（切入被控端时同步，避免修饰键状态不一致）
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModifierState {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub meta: bool,
}

/// 主控端锁定键状态（CapsLock/NumLock/ScrollLock，切入时同步到被控端）
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockState {
    pub caps_lock: bool,
    pub num_lock: bool,
    pub scroll_lock: bool,
}

/// 控制与输入通道消息（高优先级，TCP_NODELAY）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlMessage {
    /// 握手自报信息。注意：device_id/device_name 只是展示用标签，
    /// **不是身份**——身份只认 TLS 握手出示的客户端证书指纹（双向 mTLS）。
    /// v1 的 cert_fingerprint / trusted_me 自报字段已删除，冒充者无从伪造。
    Hello {
        protocol_version: u16,
        device_id: String,
        device_name: String,
        os: OsKind,
        transfer_port: u16,
    },
    PairRequest {
        pairing_code: String,
    },
    PairResponse {
        accepted: bool,
        reason: Option<String>,
    },
    Heartbeat {
        seq: u64,
    },
    HeartbeatAck {
        seq: u64,
    },
    /// 通知对端进入受控状态，光标从 entry_edge 的 ratio 位置进入
    SwitchToRemote {
        entry_edge: Edge,
        ratio: f32,
    },
    /// 通知主控端收回键鼠控制权
    SwitchBackLocal {
        exit_edge: Edge,
        ratio: f32,
    },
    Input(InputEvent),
    ClipboardSync(ClipboardSyncPayload),
    /// 显式拖拽/选择发送文件邀请
    FileOffer {
        transfer_id: String,
        token: String,
        transfer_port: u16,
        mode: TransferMode,
        top_level_names: Vec<String>,
        entries: Vec<FileEntryMeta>,
        total_bytes: u64,
        /// mode == AppUpdate 时必须为 Some（版本 + SHA-256），其余模式为 None。
        /// 接收端对缺失元数据的 AppUpdate 邀请直接拒绝。
        update_meta: Option<UpdateOfferMeta>,
    },
    FileAccept {
        transfer_id: String,
    },
    FileReject {
        transfer_id: String,
    },
    FileCancel {
        transfer_id: String,
    },
    /// 释放被控端全部仍按下的键与鼠标键（断线/切换/KeyUp 丢失补救）。
    /// 接收端无条件执行，不依赖本地跟踪是否完整。
    ReleaseAllInputs,
    /// 切入被控端时同步主控端修饰键与锁定键状态。
    InputStateSync {
        modifiers: ModifierState,
        locks: LockState,
    },
    /// 大目录显式发送邀请头：entries 随后经 OfferEntriesChunk 分片到达，
    /// 组装完整后接收端才做清单校验与弹窗（校验口径与单帧 FileOffer 一致）。
    FileOfferStart {
        transfer_id: String,
        token: String,
        transfer_port: u16,
        mode: TransferMode,
        top_level_names: Vec<String>,
        total_entries: u32,
        total_bytes: u64,
        update_meta: Option<UpdateOfferMeta>,
    },
    /// 大目录剪贴板文件邀请头（组装完成后等同 ClipboardSync FilesOffer）。
    ClipboardFilesOfferStart {
        transfer_id: String,
        token: String,
        transfer_port: u16,
        top_level_names: Vec<String>,
        total_entries: u32,
        total_bytes: u64,
    },
    /// offer 清单分片：index 从 0 递增，total_chunks 为总片数；
    /// 同一 transfer_id 的分片必须按序到达（TCP 有序，乱序视为协议异常）。
    OfferEntriesChunk {
        transfer_id: String,
        index: u32,
        total_chunks: u32,
        entries: Vec<FileEntryMeta>,
    },
}

/// 单条清单条目的序列化字节估算（路径 + 固定开销），分片预算用。
pub fn estimate_entry_bytes(entry: &FileEntryMeta) -> usize {
    entry.rel_path.len() + 32
}

/// 整个清单的估算字节数。
pub fn estimate_entries_bytes(entries: &[FileEntryMeta]) -> usize {
    entries.iter().map(estimate_entry_bytes).sum()
}

/// 清单是否需要分片传输（条目过多或估算字节过大，单帧有逼近上限风险）。
pub fn offer_needs_chunking(entries: &[FileEntryMeta]) -> bool {
    entries.len() > MAX_OFFER_CHUNK_ENTRIES
        || estimate_entries_bytes(entries) > OFFER_CHUNK_THRESHOLD_BYTES
}

/// 把清单切成若干片的下标区间 `[start, end)`：每片条目数与估算字节
/// 都不超预算（单条路径本身超预算时独占一片，仍远低于帧上限——
/// 路径长度受清单校验约束）。空清单返回空 vec。
pub fn offer_chunk_ranges(entries: &[FileEntryMeta]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0usize;
    let mut bytes = 0usize;
    for (i, entry) in entries.iter().enumerate() {
        let est = estimate_entry_bytes(entry);
        let count = i - start;
        if count > 0 && (count >= MAX_OFFER_CHUNK_ENTRIES || bytes + est > OFFER_CHUNK_BYTE_BUDGET)
        {
            ranges.push((start, i));
            start = i;
            bytes = 0;
        }
        bytes += est;
    }
    if start < entries.len() {
        ranges.push((start, entries.len()));
    }
    ranges
}

/// 文件数据通道消息（独立 TLS 连接，流式分块）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransferWireMessage {
    PullRequest {
        transfer_id: String,
        token: String,
    },
    FileStart {
        rel_path: String,
        is_dir: bool,
        size: u64,
    },
    FileChunk {
        data: Vec<u8>,
    },
    FileEnd {
        sha256: [u8; 32],
    },
    TransferComplete,
    TransferError {
        message: String,
    },
}

/// 写入一帧但不立即 flush：`[4-byte BE length][bincode payload]`（合并为单次 write_all 减少 TLS 封包）
pub async fn write_frame_no_flush<W, T>(writer: &mut W, msg: &T) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    // bincode 2 + legacy 配置：与 bincode 1 默认格式（小端、定长整数）
    // 逐字节兼容，协议 v3 线格式不变，两端可一新一旧混跑；
    // 金标测试 wire_format_matches_bincode1_legacy 锁定此兼容性。
    let payload = bincode::serde::encode_to_vec(msg, bincode::config::legacy())?;
    if payload.len() > MAX_FRAME_SIZE {
        return Err(FrameError::FrameTooLarge {
            size: payload.len(),
            max: MAX_FRAME_SIZE,
        });
    }
    let len = payload.len() as u32;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    writer.write_all(&frame).await?;
    Ok(())
}

/// 写入一帧并立即 flush
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    write_frame_no_flush(writer, msg).await?;
    writer.flush().await?;
    Ok(())
}

/// 读取一帧；如果对端正常关闭返回 `Ok(None)`
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(FrameError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_SIZE {
        return Err(FrameError::FrameTooLarge {
            size: len,
            max: MAX_FRAME_SIZE,
        });
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let (msg, read) = bincode::serde::decode_from_slice(&buf, bincode::config::legacy())?;
    if read != buf.len() {
        return Err(FrameError::TrailingBytes);
    }
    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn wire_format_matches_bincode1_legacy() {
        // 金标：bincode 1 默认格式下 Heartbeat{seq:1} 的字节序列
        // （变体下标 u32 小端 = 3，seq u64 小端 = 1）。
        // bincode 2 legacy 配置必须逐字节一致，否则协议 v3 混跑即断。
        let msg = ControlMessage::Heartbeat { seq: 1 };
        let payload = bincode::serde::encode_to_vec(&msg, bincode::config::legacy()).unwrap();
        assert_eq!(
            payload,
            vec![3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
            "线格式与 bincode 1 不一致"
        );
        let (decoded, read): (ControlMessage, usize) =
            bincode::serde::decode_from_slice(&payload, bincode::config::legacy()).unwrap();
        assert_eq!(read, payload.len());
        assert!(matches!(decoded, ControlMessage::Heartbeat { seq: 1 }));
    }

    #[tokio::test]
    async fn read_frame_rejects_trailing_bytes_and_garbage() {
        // 合法帧后拼接尾随字节：拒绝（防帧内藏第二条消息）
        let (mut client, mut server) = duplex(1024);
        let mut payload = bincode::serde::encode_to_vec(
            &ControlMessage::Heartbeat { seq: 7 },
            bincode::config::legacy(),
        )
        .unwrap();
        payload.extend_from_slice(&[0xde, 0xad]);
        let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&payload);
        client.write_all(&frame).await.unwrap();
        let res: Result<Option<ControlMessage>, _> = read_frame(&mut server).await;
        assert!(matches!(res, Err(FrameError::TrailingBytes)));

        // 垃圾字节帧：解码错误而非 panic
        let (mut client, mut server) = duplex(1024);
        let garbage = [0xffu8; 16];
        let mut frame = (garbage.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&garbage);
        client.write_all(&frame).await.unwrap();
        let res: Result<Option<ControlMessage>, _> = read_frame(&mut server).await;
        assert!(res.is_err());

        // 零长度帧与超大帧头：拒绝且不分配巨型缓冲
        let (mut client, mut server) = duplex(1024);
        client.write_all(&0u32.to_be_bytes()).await.unwrap();
        let res: Result<Option<ControlMessage>, _> = read_frame(&mut server).await;
        assert!(matches!(res, Err(FrameError::FrameTooLarge { .. })));
        let (mut client, mut server) = duplex(1024);
        client
            .write_all(&((MAX_FRAME_SIZE as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        let res: Result<Option<ControlMessage>, _> = read_frame(&mut server).await;
        assert!(matches!(res, Err(FrameError::FrameTooLarge { .. })));
    }

    #[tokio::test]
    async fn control_frame_roundtrip() {
        let (mut client, mut server) = duplex(1024 * 64);
        let msg = ControlMessage::Input(InputEvent::KeyDown {
            code: KeyCode::KeyA,
        });
        write_frame(&mut client, &msg).await.unwrap();
        let decoded: ControlMessage = read_frame(&mut server).await.unwrap().unwrap();
        match decoded {
            ControlMessage::Input(InputEvent::KeyDown { code }) => assert_eq!(code, KeyCode::KeyA),
            _ => panic!("unexpected decoded message"),
        }
    }

    #[tokio::test]
    async fn transfer_frame_roundtrip_and_eof() {
        let (mut client, mut server) = duplex(1024 * 64);
        let msg = TransferWireMessage::FileChunk {
            data: vec![1, 2, 3, 4, 5],
        };
        write_frame(&mut client, &msg).await.unwrap();
        drop(client);
        let decoded: TransferWireMessage = read_frame(&mut server).await.unwrap().unwrap();
        match decoded {
            TransferWireMessage::FileChunk { data } => assert_eq!(data, vec![1, 2, 3, 4, 5]),
            _ => panic!("unexpected decoded message"),
        }
        let eof: Option<TransferWireMessage> = read_frame(&mut server).await.unwrap();
        assert!(eof.is_none());
    }

    fn entry(rel: &str, size: u64) -> FileEntryMeta {
        FileEntryMeta {
            rel_path: rel.to_string(),
            is_dir: false,
            size,
        }
    }

    #[test]
    fn offer_chunking_splits_large_manifest_under_frame_limit() {
        // 10 万条目、长路径：单帧估算远超分片阈值，必须分片且每片在预算内
        let entries: Vec<FileEntryMeta> = (0..100_000)
            .map(|i| entry(&format!("folder/subdir-{}/file-{:06}.txt", i % 100, i), 1))
            .collect();
        assert!(offer_needs_chunking(&entries));
        let ranges = offer_chunk_ranges(&entries);
        assert!(ranges.len() > 1);
        let mut covered = 0usize;
        for (start, end) in &ranges {
            assert_eq!(*start, covered, "分片必须连续无缝");
            assert!(end - start <= MAX_OFFER_CHUNK_ENTRIES);
            assert!(
                estimate_entries_bytes(&entries[*start..*end]) <= OFFER_CHUNK_BYTE_BUDGET,
                "单片估算字节超预算"
            );
            covered = *end;
        }
        assert_eq!(covered, entries.len());
        // 每片真实 bincode 序列化远低于 32MiB 帧上限
        for (start, end) in &ranges {
            let msg = ControlMessage::OfferEntriesChunk {
                transfer_id: "tx".into(),
                index: 0,
                total_chunks: ranges.len() as u32,
                entries: entries[*start..*end].to_vec(),
            };
            let payload = bincode::serde::encode_to_vec(&msg, bincode::config::legacy()).unwrap();
            assert!(
                payload.len() < MAX_FRAME_SIZE / 4,
                "单片帧过大: {}",
                payload.len()
            );
        }
    }

    #[test]
    fn offer_chunking_small_manifest_single_range() {
        let entries = vec![entry("a.txt", 1), entry("b.txt", 2)];
        assert!(!offer_needs_chunking(&entries));
        assert_eq!(offer_chunk_ranges(&entries), vec![(0, 2)]);
        assert!(offer_chunk_ranges(&[]).is_empty());
    }

    #[tokio::test]
    async fn new_control_messages_roundtrip() {
        let (mut client, mut server) = duplex(1024 * 64);
        let msgs = vec![
            ControlMessage::ReleaseAllInputs,
            ControlMessage::InputStateSync {
                modifiers: ModifierState {
                    ctrl: true,
                    alt: false,
                    shift: true,
                    meta: false,
                },
                locks: LockState {
                    caps_lock: true,
                    num_lock: false,
                    scroll_lock: false,
                },
            },
            ControlMessage::FileOfferStart {
                transfer_id: "tx-1".into(),
                token: "tok".into(),
                transfer_port: 34568,
                mode: TransferMode::ExplicitSend,
                top_level_names: vec!["folder".into()],
                total_entries: 3,
                total_bytes: 10,
                update_meta: None,
            },
            ControlMessage::OfferEntriesChunk {
                transfer_id: "tx-1".into(),
                index: 0,
                total_chunks: 1,
                entries: vec![entry("folder/a.txt", 10)],
            },
        ];
        for msg in &msgs {
            write_frame(&mut client, msg).await.unwrap();
        }
        let mut kinds = Vec::new();
        for _ in &msgs {
            let decoded: ControlMessage = read_frame(&mut server).await.unwrap().unwrap();
            kinds.push(match decoded {
                ControlMessage::ReleaseAllInputs => "release",
                ControlMessage::InputStateSync { modifiers, locks } => {
                    assert!(modifiers.ctrl && modifiers.shift && !modifiers.alt);
                    assert!(locks.caps_lock && !locks.num_lock);
                    "sync"
                }
                ControlMessage::FileOfferStart { total_entries, .. } => {
                    assert_eq!(total_entries, 3);
                    "offer_start"
                }
                ControlMessage::OfferEntriesChunk { entries, .. } => {
                    assert_eq!(entries.len(), 1);
                    "chunk"
                }
                _ => panic!("unexpected decoded message"),
            });
        }
        assert_eq!(kinds, vec!["release", "sync", "offer_start", "chunk"]);
    }
}
