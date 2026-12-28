use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lan_bridge_core_engine::transfer::{
    find_name_conflicts, pull_transfer, run_transfer_server, scan_paths_to_entries,
    PullTransferParams, TransferRegistry,
};
use lan_bridge_core_engine::types::{ActiveOfferMeta, FileConflictPolicy, TransferStatus};
use lan_bridge_protocol::{ensure_identity, FileEntryMeta, TlsIdentity, TransferMode};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

struct Fixture {
    registry: TransferRegistry,
    sender: TlsIdentity,
    receiver: TlsIdentity,
    port: u16,
    top_names: Vec<String>,
    entries: Vec<FileEntryMeta>,
    files_by_rel: HashMap<String, PathBuf>,
    total_bytes: u64,
    file_count: usize,
}

impl Fixture {
    /// 令牌一次性：每次拉取前都要登记一份新 offer（新令牌），
    /// 模拟发送端重新发邀请。绑定接收方握手指纹。
    async fn insert_fresh_offer(&self, token: &str) {
        self.registry
            .insert_offer(ActiveOfferMeta {
                transfer_id: "tx-1".to_string(),
                token: token.to_string(),
                mode: TransferMode::ExplicitSend,
                top_level_names: self.top_names.clone(),
                entries: self.entries.clone(),
                files_by_rel: self.files_by_rel.clone(),
                total_bytes: self.total_bytes,
                peer_cert_fingerprint: Some(self.receiver.fingerprint.clone()),
                expires_at: Instant::now() + Duration::from_secs(600),
            })
            .await;
    }

    fn pull_params(
        &self,
        token: &str,
        dest_dir: PathBuf,
        conflict_policy: FileConflictPolicy,
    ) -> PullTransferParams {
        PullTransferParams {
            peer_ip: "127.0.0.1".to_string(),
            peer_name: "Sender".to_string(),
            transfer_port: self.port,
            cert_fingerprint: self.sender.fingerprint.clone(),
            client_identity: self.receiver.clone(),
            transfer_id: "tx-1".to_string(),
            token: token.to_string(),
            mode: TransferMode::ExplicitSend,
            dest_dir,
            conflict_policy,
            top_level_names: self.top_names.clone(),
            expected_entries: self.entries.clone(),
            file_count: self.file_count,
            total_bytes: self.total_bytes,
            cancel: CancellationToken::new(),
        }
    }
}

#[tokio::test]
async fn tls_loopback_folder_transfer_with_sha256_and_collision_rename() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_folder");
    let nested = src_dir.join("sub");
    fs::create_dir_all(&nested).unwrap();

    // 生成大于单块 (256KB) 的二进制文件以覆盖分块流式传输
    let big_bytes: Vec<u8> = (0..(320 * 1024)).map(|i| (i % 251) as u8).collect();
    fs::write(src_dir.join("big.bin"), &big_bytes).unwrap();
    fs::write(nested.join("hello.txt"), "你好，LanBridge!").unwrap();

    let sender = ensure_identity(&tmp.path().join("sender_data")).unwrap();
    let receiver = ensure_identity(&tmp.path().join("receiver_data")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let registry = TransferRegistry::new();

    let (top_names, entries, files_by_rel, total_bytes) =
        scan_paths_to_entries(&[src_dir.clone()]).unwrap();
    let file_count = entries.iter().filter(|e| !e.is_dir).count();
    assert_eq!(file_count, 2);

    let fx = Fixture {
        registry: registry.clone(),
        sender: sender.clone(),
        receiver,
        port,
        top_names: top_names.clone(),
        entries,
        files_by_rel,
        total_bytes,
        file_count,
    };

    let acceptor = TlsAcceptor::from(sender.server_config.clone());
    let server_shutdown = CancellationToken::new();
    let server_task = tokio::spawn(run_transfer_server(
        listener,
        acceptor,
        registry,
        server_shutdown.clone(),
        |_| {},
    ));

    let dest_root = tmp.path().join("dest");
    let done_statuses = Arc::new(std::sync::Mutex::new(Vec::new()));
    let done_clone = done_statuses.clone();

    fx.insert_fresh_offer("tok-1").await;
    let first_paths = pull_transfer(
        fx.pull_params("tok-1", dest_root.clone(), FileConflictPolicy::Rename),
        move |ev| {
            done_clone.lock().unwrap().push(ev.status);
        },
    )
    .await
    .unwrap();

    assert_eq!(first_paths.len(), 1);
    let recv_dir = &first_paths[0];
    assert_eq!(fs::read(recv_dir.join("big.bin")).unwrap(), big_bytes);
    assert_eq!(
        fs::read_to_string(recv_dir.join("sub").join("hello.txt")).unwrap(),
        "你好，LanBridge!"
    );
    assert!(done_statuses
        .lock()
        .unwrap()
        .contains(&TransferStatus::Completed));

    // 令牌重放：同一令牌第二次拉取必须被拒（一次性）
    let replay = pull_transfer(
        fx.pull_params("tok-1", dest_root.clone(), FileConflictPolicy::Rename),
        |_| {},
    )
    .await;
    assert!(replay.is_err(), "令牌重放应被拒绝");

    // 新令牌二次拉取到同目录，应自动重命名顶层目录为 `src_folder (1)`
    fx.insert_fresh_offer("tok-2").await;
    let second_paths = pull_transfer(
        fx.pull_params("tok-2", dest_root.clone(), FileConflictPolicy::Rename),
        |_| {},
    )
    .await
    .unwrap();

    assert_ne!(first_paths[0], second_paths[0]);
    assert!(second_paths[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .contains("(1)"));

    // 冲突检测应能识别同名目录
    let conflicts = find_name_conflicts(&dest_root, &top_names);
    assert_eq!(conflicts, top_names);

    // 修改旧文件内容后，以 Overwrite 策略传输应直接覆盖且不产生新副本
    let overwritten_target = first_paths[0].join("sub").join("hello.txt");
    fs::write(&overwritten_target, "旧内容会被覆盖").unwrap();
    fx.insert_fresh_offer("tok-3").await;
    let third_paths = pull_transfer(
        fx.pull_params("tok-3", dest_root, FileConflictPolicy::Overwrite),
        |_| {},
    )
    .await
    .unwrap();

    assert_eq!(third_paths[0], first_paths[0]);
    assert_eq!(
        fs::read_to_string(&overwritten_target).unwrap(),
        "你好，LanBridge!"
    );

    server_task.abort();
}
