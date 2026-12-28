use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use lan_bridge_protocol::UpdateOfferMeta;
use sha2::{Digest, Sha256};

/// 本机应用版本（workspace 版本，发送/接收两端同源）
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// 自更新重启时传递给新进程的旧进程 PID 环境变量名
pub const WAIT_PID_ENV: &str = "LAN_BRIDGE_WAIT_PID";

/// 校验文件为 Windows PE 可执行文件格式（`MZ` + `PE\0\0` 标识）。
/// 注意：这只是格式检查，**不是**代码签名校验。只读文件头，不整文件载入。
pub fn validate_windows_exe(path: &Path) -> Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file =
        fs::File::open(path).with_context(|| format!("无法读取更新文件: {}", path.display()))?;
    let file_len = file.metadata()?.len();
    if file_len < 64 {
        return Err(anyhow!("更新文件过小，不是有效的可执行文件"));
    }
    let mut header = [0u8; 64];
    file.read_exact(&mut header)?;
    if header[0] != b'M' || header[1] != b'Z' {
        return Err(anyhow!("更新文件缺少 MZ 头标识，不是有效的 Windows 程序"));
    }
    let pe_offset =
        u32::from_le_bytes([header[0x3C], header[0x3D], header[0x3E], header[0x3F]]) as u64;
    if pe_offset + 4 > file_len {
        return Err(anyhow!("更新文件 PE 头偏移无效"));
    }
    file.seek(SeekFrom::Start(pe_offset))?;
    let mut pe_magic = [0u8; 4];
    file.read_exact(&mut pe_magic)?;
    if &pe_magic != b"PE\0\0" {
        return Err(anyhow!("更新文件缺少 PE 标识，不是有效的可执行文件"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 更新包真实性校验（第二批根治）
//
// Authenticode 评估结论：项目目前**没有**代码签名证书/密钥体系，发布的
// exe 未做 Authenticode 签名。此时在接收端做 WinVerifyTrust 校验只会
// 拒绝所有正常更新包，且没有可钉住的发布者身份，做了也是假校验。
// 因此当前真实性模型是：
//   1. 来源限已配对设备——FileOffer 只在配对会话内处理，拉取走双向 mTLS
//      且令牌绑定接收方证书指纹、一次性、带过期（见 transfer/engine）；
//   2. SHA-256 随 offer 传递，下载后逐字节核对，防传输中被替换/损坏；
//   3. 版本比较禁降级，防旧版（可能含已知漏洞）被重放推送；
//   4. PE 版本资源（若存在）必须与 offer 声明版本一致，防声明与实物不符。
// 将来若引入签名证书，应在此处增加 Authenticode 发布者钉扎校验，
// 并把 UI 文案同步改为「校验代码签名」——在那之前文案不得声称验签。
// ---------------------------------------------------------------------------

/// 解析 "1.2.3" / "1.2.3.4" 形式的版本号为可比较的四元组（缺位补 0）。
/// 允许前导 v 与后缀（如 1.2.3-beta 只取数字段）；无法解析返回 None。
pub fn parse_version(raw: &str) -> Option<(u64, u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = [0u64; 4];
    for (i, seg) in trimmed.split('.').enumerate() {
        if i >= 4 {
            return None;
        }
        let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return None;
        }
        parts[i] = digits.parse().ok()?;
    }
    Some((parts[0], parts[1], parts[2], parts[3]))
}

/// 禁降级检查：offer 版本必须 >= 当前版本（同版本重装允许，方便修复损坏安装）。
pub fn ensure_not_downgrade(current: &str, offered: &str) -> Result<()> {
    let cur = parse_version(current).ok_or_else(|| anyhow!("无法解析当前版本: {current}"))?;
    let off = parse_version(offered).ok_or_else(|| anyhow!("无法解析更新包版本: {offered}"))?;
    if off < cur {
        return Err(anyhow!(
            "拒绝降级更新：更新包版本 {offered} 低于当前版本 {current}"
        ));
    }
    Ok(())
}

/// 计算文件 SHA-256（小写 hex，流式读取不整文件载入内存）
pub fn sha256_file_hex(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut file = fs::File::open(path)
        .with_context(|| format!("无法读取文件计算 SHA-256: {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// 从 PE 版本资源提取 FileVersion（VS_FIXEDFILEINFO）。
/// 扫描 dwSignature=0xFEEF04BD，其后依次是 dwStrucVersion、
/// dwFileVersionMS、dwFileVersionLS。无版本资源返回 None。
pub fn extract_pe_file_version(path: &Path) -> Option<(u64, u64, u64, u64)> {
    // 超大文件不整载入扫描（更新包上限 512 MiB，留余量到 600 MiB）
    if fs::metadata(path).map(|m| m.len()).unwrap_or(0) > 600 * 1024 * 1024 {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    extract_pe_file_version_from_bytes(&bytes)
}

pub fn extract_pe_file_version_from_bytes(bytes: &[u8]) -> Option<(u64, u64, u64, u64)> {
    const SIGNATURE: [u8; 4] = [0xBD, 0x04, 0xEF, 0xFE]; // 0xFEEF04BD 小端
    if bytes.len() < 20 {
        return None;
    }
    for i in 0..=bytes.len() - 20 {
        if bytes[i..i + 4] != SIGNATURE {
            continue;
        }
        let u32_at = |off: usize| {
            u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
        };
        let struc_version = u32_at(i + 4);
        // dwStrucVersion 形如 0x00010000，高字为 1 左右；过滤代码段里的偶然命中
        if struc_version >> 16 == 0 || struc_version >> 16 > 16 {
            continue;
        }
        let ms = u32_at(i + 8);
        let ls = u32_at(i + 12);
        if ms == 0 && ls == 0 {
            continue;
        }
        return Some((
            (ms >> 16) as u64,
            (ms & 0xFFFF) as u64,
            (ls >> 16) as u64,
            (ls & 0xFFFF) as u64,
        ));
    }
    None
}

/// 发送端为更新包生成 offer 元数据：版本优先取 PE 版本资源，
/// 无版本资源时用本机应用版本；SHA-256 按文件实算。
pub fn build_update_offer_meta(exe_path: &Path) -> Result<UpdateOfferMeta> {
    validate_windows_exe(exe_path)?;
    let version = match extract_pe_file_version(exe_path) {
        Some((a, b, c, d)) => format!("{a}.{b}.{c}.{d}"),
        None => APP_VERSION.to_string(),
    };
    Ok(UpdateOfferMeta {
        version,
        sha256_hex: sha256_file_hex(exe_path)?,
    })
}

/// 校验 offer 元数据本身格式（收到邀请时先查，不合格不弹窗）。
pub fn validate_update_offer_meta(meta: &UpdateOfferMeta) -> Result<()> {
    parse_version(&meta.version).ok_or_else(|| anyhow!("更新包版本号无效: {}", meta.version))?;
    let sha = meta.sha256_hex.trim();
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(anyhow!("更新包 SHA-256 校验值无效"));
    }
    ensure_not_downgrade(APP_VERSION, &meta.version)
}

/// 下载完成后、替换运行中程序之前的完整校验：
/// PE 格式 + SHA-256 与 offer 一致 + 版本不降级 + PE 版本资源与声明一致。
pub fn verify_update_package(path: &Path, meta: &UpdateOfferMeta) -> Result<()> {
    validate_update_offer_meta(meta)?;
    validate_windows_exe(path)?;
    let actual_sha = sha256_file_hex(path)?;
    if !actual_sha.eq_ignore_ascii_case(meta.sha256_hex.trim()) {
        return Err(anyhow!(
            "更新包 SHA-256 校验失败（期望 {}，实际 {}），已取消更新",
            meta.sha256_hex,
            actual_sha
        ));
    }
    if let Some(pe_version) = extract_pe_file_version(path) {
        let declared = parse_version(&meta.version).unwrap_or((0, 0, 0, 0));
        if pe_version != declared {
            return Err(anyhow!(
                "更新包实际版本 {}.{}.{}.{} 与声明版本 {} 不一致，已取消更新",
                pe_version.0,
                pe_version.1,
                pe_version.2,
                pe_version.3,
                meta.version
            ));
        }
        let current = parse_version(APP_VERSION).unwrap_or((0, 0, 0, 0));
        if pe_version < current {
            return Err(anyhow!(
                "拒绝降级更新：更新包实际版本低于当前版本 {APP_VERSION}"
            ));
        }
    }
    Ok(())
}

/// 目录可写探活：在目录内创建并删除一个临时探针文件。
/// 去管理员（asInvoker）后，自更新替换 exe 前用它判断是否需要
/// 提示用户以管理员身份运行一次（Program Files 等目录普通权限不可写）。
/// 只探活不留文件；目录不存在/只读/权限不足都返回 false。
pub fn dir_is_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let probe = dir.join(format!(".lanbridge_write_probe_{}", std::process::id()));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// 生成同目录旁路文件名（例如 `lan-bridge-app.exe` -> `lan-bridge-app.exe.old`）
pub fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "lan-bridge-app.exe".to_string());
    path.with_file_name(format!("{file_name}{suffix}"))
}

/// Windows 热重命名替换：将运行中的 `current_exe` 改名为 `.old`，再把 `new_exe` 原子改名为 `current_exe`。
/// 若第二步失败会自动回滚 `.old` -> `current_exe`，保证旧版本不被破坏。
pub fn swap_executable(current_exe: &Path, new_exe: &Path) -> Result<PathBuf> {
    if !new_exe.exists() {
        return Err(anyhow!("待替换的新版文件不存在: {}", new_exe.display()));
    }
    let old_exe = sibling_with_suffix(current_exe, ".old");
    if old_exe.exists() {
        let _ = fs::remove_file(&old_exe);
    }

    fs::rename(current_exe, &old_exe).with_context(|| {
        format!(
            "无法重命名当前程序 {} -> {}",
            current_exe.display(),
            old_exe.display()
        )
    })?;

    if let Err(err) = fs::rename(new_exe, current_exe) {
        // 回滚原程序，防止应用丢失
        let _ = fs::rename(&old_exe, current_exe);
        return Err(anyhow!("替换为新版程序失败（已自动回滚旧版）: {err}"));
    }

    Ok(old_exe)
}

/// 拉起更新后的可执行文件（Windows 下自动继承当前进程管理员权限令牌，不弹 UAC、不弹黑框）
pub fn spawn_restarted_exe(exe_path: &Path) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let mut cmd = std::process::Command::new(exe_path);
        if let Some(dir) = exe_path.parent() {
            cmd.current_dir(dir);
        }
        cmd.env(WAIT_PID_ENV, std::process::id().to_string());
        cmd.spawn()
            .with_context(|| format!("启动新版程序失败: {}", exe_path.display()))?;
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = exe_path;
        Err(anyhow!("当前平台暂不支持一键热重命名重启更新"))
    }
}

/// 从命令行参数解析 `--wait-pid <PID>` 或 `--wait-pid=<PID>`（用于跨 UAC 重启等待旧进程退出）。
pub fn parse_wait_pid_from_args<I, S>(args: I) -> Option<u32>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let s = arg.as_ref();
        if s == "--wait-pid" {
            let next = iter.next()?;
            return next.as_ref().trim().parse::<u32>().ok().filter(|p| *p > 0);
        }
        if let Some(rest) = s.strip_prefix("--wait-pid=") {
            return rest.trim().parse::<u32>().ok().filter(|p| *p > 0);
        }
    }
    None
}

/// 弹出 Windows UAC 确认框以管理员身份重新启动当前程序，并传递当前 PID 供新进程等待释放单实例锁。
pub fn relaunch_current_as_admin(exe_path: &Path) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        lan_bridge_platform_win::relaunch_as_admin(exe_path, std::process::id())
            .map_err(|e| anyhow!(e))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = exe_path;
        Err(anyhow!("仅 Windows 支持以管理员身份重启"))
    }
}

/// 若本次启动是由旧版一键自更新或「以管理员身份重启」拉起，则等待旧进程完全退出释放单实例互斥锁与端口后再继续初始化。
pub fn wait_for_previous_instance_if_updating() {
    let env_pid = std::env::var(WAIT_PID_ENV).ok().and_then(|raw| {
        // 立刻移除环境变量，防止后续子进程继承
        std::env::remove_var(WAIT_PID_ENV);
        raw.trim().parse::<u32>().ok().filter(|p| *p > 0)
    });
    let Some(pid) = env_pid.or_else(|| parse_wait_pid_from_args(std::env::args().skip(1))) else {
        return;
    };
    if pid == 0 || pid == std::process::id() {
        return;
    }
    #[cfg(target_os = "windows")]
    {
        if !lan_bridge_platform_win::wait_for_process_exit(pid, 8_000) {
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// 启动后异步清理上次更新遗留的 `.old` / `.new` 与临时目录（重试等待旧进程退出释放句柄）
pub fn cleanup_old_executable_async(current_exe: PathBuf) {
    tokio::spawn(async move {
        let old_exe = sibling_with_suffix(&current_exe, ".old");
        let new_exe = sibling_with_suffix(&current_exe, ".new");
        let tmp_dir = current_exe
            .parent()
            .map(|p| p.join(".lanbridge_update_tmp"));

        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(800)).await;
            let mut remaining = false;

            if old_exe.exists() && fs::remove_file(&old_exe).is_err() {
                remaining = true;
            }
            if new_exe.exists() && fs::remove_file(&new_exe).is_err() {
                remaining = true;
            }
            if let Some(dir) = &tmp_dir {
                if dir.exists() && fs::remove_dir_all(dir).is_err() {
                    remaining = true;
                }
            }
            if !remaining {
                break;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_pe_bytes(tag: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 128];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3C] = 0x40;
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        let end = (0x50 + tag.len()).min(buf.len());
        buf[0x50..end].copy_from_slice(&tag[..end - 0x50]);
        buf
    }

    #[test]
    fn validate_windows_exe_checks_pe_signature() {
        let tmp = tempfile::tempdir().unwrap();
        let bad = tmp.path().join("bad.exe");
        fs::write(&bad, b"not an executable at all").unwrap();
        assert!(validate_windows_exe(&bad).is_err());

        let bad_pe = tmp.path().join("bad_pe.exe");
        let mut bytes = vec![0u8; 128];
        bytes[0] = b'M';
        bytes[1] = b'Z';
        bytes[0x3C] = 0x40;
        bytes[0x40..0x44].copy_from_slice(b"NOPE");
        fs::write(&bad_pe, &bytes).unwrap();
        assert!(validate_windows_exe(&bad_pe).is_err());

        let good = tmp.path().join("good.exe");
        fs::write(&good, fake_pe_bytes(b"v2")).unwrap();
        assert!(validate_windows_exe(&good).is_ok());
    }

    #[test]
    fn swap_executable_replaces_and_rolls_back_on_error() {
        let tmp = tempfile::tempdir().unwrap();
        let current = tmp.path().join("app.exe");
        let new_file = tmp.path().join("app.exe.new");
        fs::write(&current, fake_pe_bytes(b"old-ver")).unwrap();
        fs::write(&new_file, fake_pe_bytes(b"new-ver")).unwrap();

        let old_path = swap_executable(&current, &new_file).unwrap();
        assert!(old_path.exists());
        assert_eq!(fs::read(&current).unwrap(), fake_pe_bytes(b"new-ver"));
        assert_eq!(fs::read(&old_path).unwrap(), fake_pe_bytes(b"old-ver"));
        assert!(!new_file.exists());

        // 传入不存在的新文件，当前文件必须保持完好
        let missing = tmp.path().join("missing.exe.new");
        assert!(swap_executable(&current, &missing).is_err());
        assert_eq!(fs::read(&current).unwrap(), fake_pe_bytes(b"new-ver"));
    }

    #[test]
    fn version_parse_and_downgrade_rejected() {
        assert_eq!(parse_version("1.2.3"), Some((1, 2, 3, 0)));
        assert_eq!(parse_version("v2.0.0.1"), Some((2, 0, 0, 1)));
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("abc"), None);
        assert!(ensure_not_downgrade("1.2.0", "1.2.0").is_ok());
        assert!(ensure_not_downgrade("1.2.0", "1.3.0").is_ok());
        assert!(ensure_not_downgrade("1.2.0", "1.1.9").is_err());
        assert!(ensure_not_downgrade("2.0.0", "1.9.9.9").is_err());
    }

    #[test]
    fn verify_update_package_checks_hash_and_version() {
        let tmp = tempfile::tempdir().unwrap();
        let exe = tmp.path().join("app.exe");
        fs::write(&exe, fake_pe_bytes(b"new-ver")).unwrap();
        let meta = build_update_offer_meta(&exe).unwrap();
        assert_eq!(meta.sha256_hex.len(), 64);
        assert!(verify_update_package(&exe, &meta).is_ok());

        // 哈希被篡改/文件被替换：拒绝
        let mut bad = meta.clone();
        bad.sha256_hex = "0".repeat(64);
        assert!(verify_update_package(&exe, &bad).is_err());

        // 降级版本：拒绝（当前版本为 workspace 版本，0.0.0 必然更低，
        // 除非当前版本本身是 0.0.0——此时跳过该断言）
        if parse_version(APP_VERSION) != Some((0, 0, 0, 0)) {
            let mut old = meta.clone();
            old.version = "0.0.0".to_string();
            assert!(verify_update_package(&exe, &old).is_err());
            assert!(validate_update_offer_meta(&old).is_err());
        }

        // 元数据格式非法：拒绝
        let mut malformed = meta.clone();
        malformed.sha256_hex = "xyz".to_string();
        assert!(validate_update_offer_meta(&malformed).is_err());
    }

    #[test]
    fn pe_file_version_extracted_from_fixed_file_info() {
        let mut buf = fake_pe_bytes(b"");
        buf.resize(256, 0);
        // VS_FIXEDFILEINFO: signature, strucVersion=1.0, fileVersionMS=2.3, LS=4.5
        let off = 0x80usize;
        buf[off..off + 4].copy_from_slice(&0xFEEF04BDu32.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&0x00010000u32.to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&((2u32 << 16) | 3).to_le_bytes());
        buf[off + 12..off + 16].copy_from_slice(&((4u32 << 16) | 5).to_le_bytes());
        assert_eq!(extract_pe_file_version_from_bytes(&buf), Some((2, 3, 4, 5)));
        assert_eq!(
            extract_pe_file_version_from_bytes(&fake_pe_bytes(b"x")),
            None
        );
    }

    #[test]
    fn dir_is_writable_probes_without_leaving_files() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(dir_is_writable(tmp.path()));
        // 探活不留残留文件
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
        assert!(!dir_is_writable(&tmp.path().join("no-such-dir")));
        let file = tmp.path().join("a.txt");
        std::fs::write(&file, b"x").unwrap();
        assert!(!dir_is_writable(&file));
    }

    #[test]
    fn wait_for_previous_instance_handles_invalid_and_self_pid() {
        std::env::remove_var(WAIT_PID_ENV);
        wait_for_previous_instance_if_updating();
        assert!(std::env::var(WAIT_PID_ENV).is_err());

        for val in ["not-a-pid", "0", &std::process::id().to_string()] {
            std::env::set_var(WAIT_PID_ENV, val);
            wait_for_previous_instance_if_updating();
            assert!(
                std::env::var(WAIT_PID_ENV).is_err(),
                "环境变量 {WAIT_PID_ENV} 应被清除（原值: {val}）"
            );
        }
    }

    #[test]
    fn parse_wait_pid_from_args_handles_valid_and_invalid() {
        assert_eq!(parse_wait_pid_from_args(["--wait-pid", "1234"]), Some(1234));
        assert_eq!(parse_wait_pid_from_args(["--foo", "--wait-pid=5678"]), Some(5678));
        assert_eq!(parse_wait_pid_from_args(["--wait-pid", "0"]), None);
        assert_eq!(parse_wait_pid_from_args(["--wait-pid"]), None);
        assert_eq!(parse_wait_pid_from_args(["--wait-pid=abc"]), None);
        assert_eq!(parse_wait_pid_from_args::<[&str; 0], &str>([]), None);
    }
}
