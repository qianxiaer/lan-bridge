//! 接收端清单绑定负例：恶意/被攻陷的发送端发送清单外文件、超量数据、
//! 与清单不一致的大小时，接收端必须拒绝并断开，不落盘清单外内容。

use std::fs;

use lan_bridge_core_engine::transfer::{pull_transfer, PullTransferParams};
use lan_bridge_core_engine::types::FileConflictPolicy;
use lan_bridge_protocol::{
    ensure_identity, read_frame, write_frame, FileEntryMeta, TlsIdentity, TransferMode,
    TransferWireMessage,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

/// 启动一个「流氓发送端」：接受 mTLS 连接、读 PullRequest，
/// 然后按脚本发送帧（不管清单）。
async fn spawn_rogue_sender(identity: TlsIdentity, script: Vec<TransferWireMessage>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(identity.server_config.clone());
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let _req: Option<TransferWireMessage> = read_frame(&mut tls).await.unwrap();
        for msg in &script {
            if write_frame(&mut tls, msg).await.is_err() {
                break;
            }
        }
        // 保持连接片刻，让接收端读到帧后再断开
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    });
    port
}

fn sha(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

async fn pull_from_rogue(
    tmp: &tempfile::TempDir,
    script: Vec<TransferWireMessage>,
    entries: Vec<FileEntryMeta>,
    total_bytes: u64,
) -> (anyhow::Result<Vec<std::path::PathBuf>>, std::path::PathBuf) {
    let sender = ensure_identity(&tmp.path().join("sender")).unwrap();
    let receiver = ensure_identity(&tmp.path().join("receiver")).unwrap();
    let port = spawn_rogue_sender(sender.clone(), script).await;
    let dest = tmp.path().join("dest");
    let top_names: Vec<String> = entries
        .iter()
        .filter_map(|e| e.rel_path.split('/').next().map(|s| s.to_string()))
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    let file_count = entries.iter().filter(|e| !e.is_dir).count();
    let result = pull_transfer(
        PullTransferParams {
            peer_ip: "127.0.0.1".to_string(),
            peer_name: "Rogue".to_string(),
            transfer_port: port,
            cert_fingerprint: sender.fingerprint.clone(),
            client_identity: receiver,
            transfer_id: "tx-rogue".to_string(),
            token: "tok".to_string(),
            mode: TransferMode::ExplicitSend,
            dest_dir: dest.clone(),
            conflict_policy: FileConflictPolicy::Rename,
            top_level_names: top_names,
            expected_entries: entries,
            file_count,
            total_bytes,
            cancel: CancellationToken::new(),
        },
        |_| {},
    )
    .await;
    (result, dest)
}

fn entry(rel: &str, size: u64) -> FileEntryMeta {
    FileEntryMeta {
        rel_path: rel.to_string(),
        is_dir: false,
        size,
    }
}

#[tokio::test]
async fn receiver_rejects_file_outside_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    // 清单只有 good.txt(3)，发送端却先发清单外的 evil.exe
    let script = vec![
        TransferWireMessage::FileStart {
            rel_path: "evil.exe".to_string(),
            is_dir: false,
            size: 4,
        },
        TransferWireMessage::FileChunk {
            data: b"evil".to_vec(),
        },
        TransferWireMessage::FileEnd {
            sha256: sha(b"evil"),
        },
        TransferWireMessage::TransferComplete,
    ];
    let (result, dest) = pull_from_rogue(&tmp, script, vec![entry("good.txt", 3)], 3).await;
    assert!(result.is_err(), "清单外文件应被拒绝");
    assert!(!dest.join("evil.exe").exists(), "清单外文件不得落盘");
}

#[tokio::test]
async fn receiver_rejects_oversized_chunk_beyond_declared_size() {
    let tmp = tempfile::tempdir().unwrap();
    // 清单声明 4 字节，发送端塞 100 字节
    let script = vec![
        TransferWireMessage::FileStart {
            rel_path: "a.txt".to_string(),
            is_dir: false,
            size: 4,
        },
        TransferWireMessage::FileChunk {
            data: vec![b'x'; 100],
        },
        TransferWireMessage::FileEnd {
            sha256: sha(&vec![b'x'; 100]),
        },
        TransferWireMessage::TransferComplete,
    ];
    let (result, dest) = pull_from_rogue(&tmp, script, vec![entry("a.txt", 4)], 4).await;
    assert!(result.is_err(), "超量数据应被拒绝");
    assert!(!dest.join("a.txt").exists(), "超量文件不得落盘");
}

#[tokio::test]
async fn receiver_rejects_size_mismatch_and_incomplete_transfer() {
    // FileStart 大小与清单不一致
    let tmp = tempfile::tempdir().unwrap();
    let script = vec![TransferWireMessage::FileStart {
        rel_path: "a.txt".to_string(),
        is_dir: false,
        size: 999,
    }];
    let (result, _) = pull_from_rogue(&tmp, script, vec![entry("a.txt", 4)], 4).await;
    assert!(result.is_err(), "大小与清单不一致应被拒绝");

    // 少发一个文件就宣告完成
    let tmp2 = tempfile::tempdir().unwrap();
    let script2 = vec![
        TransferWireMessage::FileStart {
            rel_path: "a.txt".to_string(),
            is_dir: false,
            size: 3,
        },
        TransferWireMessage::FileChunk {
            data: b"abc".to_vec(),
        },
        TransferWireMessage::FileEnd {
            sha256: sha(b"abc"),
        },
        TransferWireMessage::TransferComplete,
    ];
    let (result2, _) = pull_from_rogue(
        &tmp2,
        script2,
        vec![entry("a.txt", 3), entry("b.txt", 3)],
        6,
    )
    .await;
    assert!(result2.is_err(), "清单未发全就完成应被拒绝");
}

#[cfg(unix)]
#[tokio::test]
async fn receiver_rejects_preplanted_symlink_in_dest() {
    let tmp = tempfile::tempdir().unwrap();
    let sender = ensure_identity(&tmp.path().join("sender")).unwrap();
    let receiver = ensure_identity(&tmp.path().join("receiver")).unwrap();
    // 保存目录里预置一个指向外部的符号链接目录 folder -> outside
    let dest = tmp.path().join("dest");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, dest.join("folder")).unwrap();

    let script = vec![
        TransferWireMessage::FileStart {
            rel_path: "folder".to_string(),
            is_dir: true,
            size: 0,
        },
        TransferWireMessage::FileStart {
            rel_path: "folder/evil.txt".to_string(),
            is_dir: false,
            size: 4,
        },
        TransferWireMessage::FileChunk {
            data: b"evil".to_vec(),
        },
        TransferWireMessage::FileEnd {
            sha256: sha(b"evil"),
        },
        TransferWireMessage::TransferComplete,
    ];
    let port = spawn_rogue_sender(sender.clone(), script).await;
    let entries = vec![
        FileEntryMeta {
            rel_path: "folder".to_string(),
            is_dir: true,
            size: 0,
        },
        entry("folder/evil.txt", 4),
    ];
    let result = pull_transfer(
        PullTransferParams {
            peer_ip: "127.0.0.1".to_string(),
            peer_name: "Rogue".to_string(),
            transfer_port: port,
            cert_fingerprint: sender.fingerprint.clone(),
            client_identity: receiver,
            transfer_id: "tx-link".to_string(),
            token: "tok".to_string(),
            mode: TransferMode::ExplicitSend,
            dest_dir: dest,
            conflict_policy: FileConflictPolicy::Overwrite,
            top_level_names: vec!["folder".to_string()],
            expected_entries: entries,
            file_count: 1,
            total_bytes: 4,
            cancel: CancellationToken::new(),
        },
        |_| {},
    )
    .await;
    assert!(result.is_err(), "预置符号链接应被拒绝");
    assert!(
        !outside.join("evil.txt").exists(),
        "文件不得经符号链接写到保存目录外"
    );
}

#[tokio::test]
async fn cancel_interrupts_stalled_pull_promptly() {
    // 发送端发完 FileStart 后卡住不发数据（模拟拔网线/对端挂死）：
    // 取消必须立即中断阻塞中的读，而不是等 120s 空闲超时。
    let tmp = tempfile::tempdir().unwrap();
    let sender = ensure_identity(&tmp.path().join("sender")).unwrap();
    let receiver = ensure_identity(&tmp.path().join("receiver")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(sender.server_config.clone());
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let _req: Option<TransferWireMessage> = read_frame(&mut tls).await.unwrap();
        let _ = write_frame(
            &mut tls,
            &TransferWireMessage::FileStart {
                rel_path: "a.txt".to_string(),
                is_dir: false,
                size: 100,
            },
        )
        .await;
        // 卡住：不发数据也不关连接
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    });

    let cancel = CancellationToken::new();
    let cancel_clone = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        cancel_clone.cancel();
    });

    let started = std::time::Instant::now();
    let statuses = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let statuses_clone = statuses.clone();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        pull_transfer(
            PullTransferParams {
                peer_ip: "127.0.0.1".to_string(),
                peer_name: "Stalled".to_string(),
                transfer_port: port,
                cert_fingerprint: sender.fingerprint.clone(),
                client_identity: receiver,
                transfer_id: "tx-stall".to_string(),
                token: "tok".to_string(),
                mode: TransferMode::ExplicitSend,
                dest_dir: tmp.path().join("dest"),
                conflict_policy: FileConflictPolicy::Rename,
                top_level_names: vec!["a.txt".to_string()],
                expected_entries: vec![entry("a.txt", 100)],
                file_count: 1,
                total_bytes: 100,
                cancel,
            },
            move |ev| statuses_clone.lock().unwrap().push(ev.status),
        ),
    )
    .await
    .expect("取消后拉取应在 5 秒内返回，而不是等空闲超时");
    assert!(result.is_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert!(
        statuses
            .lock()
            .unwrap()
            .contains(&lan_bridge_core_engine::types::TransferStatus::Cancelled),
        "状态应收敛为 Cancelled"
    );
}
