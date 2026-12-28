use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rcgen::generate_simple_self_signed;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as RustlsError,
    ServerConfig, SignatureScheme,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("证书生成错误: {0}")]
    CertGen(#[from] rcgen::Error),
    #[error("TLS 配置错误: {0}")]
    Rustls(#[from] RustlsError),
    #[error("未找到私钥")]
    MissingPrivateKey,
    #[error("未找到证书")]
    MissingCert,
}

/// 本机 TLS 身份：自签名证书 + 私钥。
///
/// 双向 mTLS 模型（第二批根治）：
/// - 服务端**强制**要求客户端出示证书（`client_auth_mandatory`），握手接受
///   任意自签名证书，但连接的身份就是该证书的 SHA-256 指纹；
/// - 首次配对时用户核对配对码后，把对端握手证书指纹存入信任记录；
/// - 后续连接只有握手指纹与信任记录一致才算已配对。Hello 里自报的
///   device_id 等字段只是标签，不能冒充已信任设备——冒充者拿不到
///   已信任设备的私钥，握手签名验证过不了，指纹也对不上。
pub struct TlsIdentity {
    pub fingerprint: String,
    pub cert_der: CertificateDer<'static>,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    pub server_config: Arc<ServerConfig>,
}

impl Clone for TlsIdentity {
    fn clone(&self) -> Self {
        Self {
            fingerprint: self.fingerprint.clone(),
            cert_der: self.cert_der.clone(),
            cert_chain: self.cert_chain.clone(),
            key: self.key.clone_key(),
            server_config: self.server_config.clone(),
        }
    }
}

impl TlsIdentity {
    /// 构建出示本机证书的客户端配置（连接对端时证明自己是谁）。
    /// `expected_fingerprint` 为 Some 时严格 Pinning 对端服务端证书。
    pub fn client_config(
        &self,
        expected_fingerprint: Option<String>,
        observed_fp_out: Arc<Mutex<Option<String>>>,
    ) -> Arc<ClientConfig> {
        build_client_config(self, expected_fingerprint, observed_fp_out)
    }
}

/// 确保 rustls 0.23 默认加密后端已安装（幂等）
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// 计算证书 DER 的 SHA-256 指纹（小写 hex）
pub fn compute_cert_fingerprint(cert_der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(cert_der);
    hex::encode(hasher.finalize())
}

/// 从 TLS 握手结果里提取对端证书指纹——这是连接的**唯一身份来源**。
/// 调用方传 `tls.get_ref().1.peer_certificates()`；无证书返回 None，
/// 上层必须拒绝该连接（mTLS 下正常连接必然有证书）。
pub fn peer_cert_fingerprint(certs: Option<&[CertificateDer<'_>]>) -> Option<String> {
    certs
        .and_then(|list| list.first())
        .map(|cert| compute_cert_fingerprint(cert.as_ref()))
}

/// 基于双方证书指纹生成相同的 6 位数字配对码（与连接方向无关）
pub fn derive_pairing_code(fp_a: &str, fp_b: &str) -> String {
    let (first, second) = if fp_a <= fp_b {
        (fp_a, fp_b)
    } else {
        (fp_b, fp_a)
    };
    let mut hasher = Sha256::new();
    hasher.update(b"lan-bridge-pair-v1:");
    hasher.update(first.as_bytes());
    hasher.update(b":");
    hasher.update(second.as_bytes());
    let digest = hasher.finalize();
    let val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{val:06}")
}

/// 以收紧的权限写入私钥文件：
/// - Unix：创建时即 0600（不给其他用户任何权限），不留宽松窗口；
/// - Windows：写入后用 icacls 去掉继承、只授权当前用户完全控制
///   （尽力而为，失败只警告不阻断启动；无 windows ACL crate 依赖）。
fn write_private_key_file(path: &Path, contents: &str) -> Result<(), TlsError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut file = opts.open(path)?;
        file.write_all(contents.as_bytes())?;
        // 文件已存在时 mode() 不生效（只对新建有效），显式再收紧一次
        tighten_private_key_permissions(path);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)?;
        tighten_private_key_permissions(path);
        Ok(())
    }
}

/// 收紧已存在的私钥文件权限（旧版本以默认宽松权限写过的文件在此修复）。
/// 失败不阻断启动，但打警告——私钥可读等于身份可被冒充，用户应知情。
pub fn tighten_private_key_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
                    eprintln!(
                        "警告：私钥文件 {} 权限过宽（{mode:o}）且收紧失败: {e}",
                        path.display()
                    );
                }
            }
        }
    }
    #[cfg(windows)]
    {
        // 去掉继承的 ACL，只给当前用户完全控制。USERNAME 缺失时跳过。
        if let Ok(user) = std::env::var("USERNAME") {
            if !user.trim().is_empty() {
                let status = std::process::Command::new("icacls")
                    .arg(path)
                    .args(["/inheritance:r", "/grant:r"])
                    .arg(format!("{}:F", user.trim()))
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
                match status {
                    Ok(s) if s.success() => {}
                    Ok(s) => eprintln!(
                        "警告：私钥文件 {} ACL 收紧未成功（icacls 退出码 {:?}），请手动限制其访问权限",
                        path.display(),
                        s.code()
                    ),
                    Err(e) => eprintln!(
                        "警告：无法运行 icacls 收紧私钥文件 {} 的 ACL: {e}",
                        path.display()
                    ),
                }
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
}

/// 加载或生成本机持久化自签名 TLS 证书
pub fn ensure_identity(data_dir: &Path) -> Result<TlsIdentity, TlsError> {
    ensure_crypto_provider();
    fs::create_dir_all(data_dir)?;

    let cert_path = data_dir.join("cert.pem");
    let key_path = data_dir.join("key.pem");

    let (cert_pem, key_pem) = if cert_path.exists() && key_path.exists() {
        // 旧版本可能以默认权限写了私钥，每次加载都修复一次
        tighten_private_key_permissions(&key_path);
        (
            fs::read_to_string(&cert_path)?,
            fs::read_to_string(&key_path)?,
        )
    } else {
        let sans = vec!["lan-bridge.local".to_string(), "localhost".to_string()];
        let certified = generate_simple_self_signed(sans)?;
        let cert_pem = certified.cert.pem();
        let key_pem = certified.signing_key.serialize_pem();
        fs::write(&cert_path, &cert_pem)?;
        write_private_key_file(&key_path, &key_pem)?;
        (cert_pem, key_pem)
    };

    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut Cursor::new(cert_pem.as_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
    let cert_der = certs.first().cloned().ok_or(TlsError::MissingCert)?;
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut Cursor::new(key_pem.as_bytes()))?
            .ok_or(TlsError::MissingPrivateKey)?;

    let fingerprint = compute_cert_fingerprint(cert_der.as_ref());
    // 双向 mTLS：强制客户端证书。接受自签名陌生证书（首次配对需要），
    // 但身份 = 握手证书指纹，是否已配对由上层拿指纹查信任记录决定。
    let server_config = ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(AcceptAnyClientCertVerifier::default()))
        .with_single_cert(certs.clone(), key.clone_key())?;

    Ok(TlsIdentity {
        fingerprint,
        cert_der,
        cert_chain: certs,
        key,
        server_config: Arc::new(server_config),
    })
}

/// 服务端客户端证书校验器：要求出示证书并验证握手签名（证明持有私钥），
/// 但不要求 CA 链——自签名即可，信任判定在应用层按指纹做（TOFU 配对）。
#[derive(Debug, Default)]
struct AcceptAnyClientCertVerifier {
    root_hints: Vec<DistinguishedName>,
}

impl ClientCertVerifier for AcceptAnyClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.root_hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        if end_entity.as_ref().is_empty() {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }
        // 不校验 CA 链/有效期：身份是证书指纹本身，配对时由用户核对后钉住。
        // 私钥持有证明由下面的握手签名校验完成，冒充者无法伪造。
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 自定义证书校验器：支持严格指纹 Pinning 与首次配对时记录指纹
#[derive(Debug)]
struct FingerprintVerifier {
    expected_fingerprint: Option<String>,
    observed_fingerprint: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual_fp = compute_cert_fingerprint(end_entity.as_ref());
        if let Ok(mut guard) = self.observed_fingerprint.lock() {
            *guard = Some(actual_fp.clone());
        }
        match &self.expected_fingerprint {
            Some(expected) if expected.eq_ignore_ascii_case(&actual_fp) => {
                Ok(ServerCertVerified::assertion())
            }
            Some(_) => Err(RustlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            )),
            None => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 构建带证书指纹 Pinning 的 TLS 客户端配置，并出示本机证书（双向 mTLS）。
/// 没有本机身份就连不上任何对端——这是有意的，不提供无证书的后门配置。
pub fn build_client_config(
    identity: &TlsIdentity,
    expected_fingerprint: Option<String>,
    observed_fp_out: Arc<Mutex<Option<String>>>,
) -> Arc<ClientConfig> {
    ensure_crypto_provider();
    let verifier = Arc::new(FingerprintVerifier {
        expected_fingerprint,
        observed_fingerprint: observed_fp_out,
    });
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(identity.cert_chain.clone(), identity.key.clone_key())
        .expect("本机证书与私钥应匹配（ensure_identity 已校验）");
    Arc::new(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_code_is_symmetric() {
        let a = "abcd1234";
        let b = "ffff9999";
        assert_eq!(derive_pairing_code(a, b), derive_pairing_code(b, a));
        assert_eq!(derive_pairing_code(a, b).len(), 6);
    }

    #[test]
    fn identity_persists_across_loads() {
        let tmp = tempfile::tempdir().unwrap();
        let id1 = ensure_identity(tmp.path()).unwrap();
        let id2 = ensure_identity(tmp.path()).unwrap();
        assert_eq!(id1.fingerprint, id2.fingerprint);
        assert_eq!(id1.fingerprint.len(), 64);
    }

    #[cfg(unix)]
    #[test]
    fn private_key_written_0600_and_loose_permissions_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        ensure_identity(tmp.path()).unwrap();
        let key_path = tmp.path().join("key.pem");
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "新建私钥必须是 0600，实际 {mode:o}");

        // 模拟旧版本写出的宽松权限，重新加载应被修复
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        ensure_identity(tmp.path()).unwrap();
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "宽松私钥权限应被收紧，实际 {mode:o}");
    }

    /// 双向 mTLS：出示证书的客户端能连，服务端从握手拿到其真实指纹；
    /// 不出示证书的客户端在握手阶段就被拒。
    #[tokio::test]
    async fn mtls_requires_client_cert_and_exposes_handshake_fingerprint() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        let tmp = tempfile::tempdir().unwrap();
        let server_id = ensure_identity(&tmp.path().join("server")).unwrap();
        let client_id = ensure_identity(&tmp.path().join("client")).unwrap();
        assert_ne!(server_id.fingerprint, client_id.fingerprint);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(server_id.server_config.clone());
        let server_task = tokio::spawn(async move {
            let mut fps = Vec::new();
            // 第一条：带证书的正常客户端；第二条：无证书客户端（应握手失败）
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                match acceptor.accept(tcp).await {
                    Ok(mut tls) => {
                        fps.push(peer_cert_fingerprint(tls.get_ref().1.peer_certificates()));
                        let mut buf = [0u8; 4];
                        let _ = tls.read_exact(&mut buf).await;
                        let _ = tls.write_all(b"pong").await;
                        let _ = tls.shutdown().await;
                    }
                    Err(_) => fps.push(None),
                }
            }
            fps
        });

        // 1) 带本机证书 + Pinning 服务端指纹：成功
        let observed = Arc::new(Mutex::new(None));
        let cfg = client_id.client_config(Some(server_id.fingerprint.clone()), observed);
        let connector = TlsConnector::from(cfg);
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let name = ServerName::try_from("lan-bridge.local").unwrap().to_owned();
        let mut tls = connector.connect(name.clone(), tcp).await.unwrap();
        assert_eq!(
            peer_cert_fingerprint(tls.get_ref().1.peer_certificates()).as_deref(),
            Some(server_id.fingerprint.as_str())
        );
        tls.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        drop(tls);

        // 2) 无客户端证书：握手必须失败（冒充者连门都进不了）
        let no_auth_cfg = {
            let verifier = Arc::new(FingerprintVerifier {
                expected_fingerprint: None,
                observed_fingerprint: Arc::new(Mutex::new(None)),
            });
            Arc::new(
                ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth(),
            )
        };
        let connector = TlsConnector::from(no_auth_cfg);
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        // TLS 1.3 下客户端可能先以为握手完成，服务端校验无证书后随即断开；
        // 以「无法完成一次往返」为被拒标准。
        let rejected = match connector.connect(name, tcp).await {
            Err(_) => true,
            Ok(mut tls) => {
                let write_ok = tls.write_all(b"ping").await.is_ok();
                let mut buf = [0u8; 4];
                let read_ok = write_ok && tls.read_exact(&mut buf).await.is_ok();
                !read_ok
            }
        };
        assert!(rejected, "无客户端证书不应能与 mTLS 服务端通信");

        let fps = server_task.await.unwrap();
        assert_eq!(
            fps[0].as_deref(),
            Some(client_id.fingerprint.as_str()),
            "服务端身份判定必须来自握手证书"
        );
        assert_eq!(fps[1], None);
    }
}
