//! IPC 命令参数校验与 ACL（第四批）。
//!
//! 前端 WebView 是不可信输入面：即使 CSP 收紧，任何能调用
//! `invoke` 的代码（XSS、被注入脚本、误用）都不应能凭任意参数
//! 驱动引擎做危险动作。因此每个 Tauri 命令在 app 层先过这里的
//! 纯函数校验，再进引擎；引擎侧对关键项（配对绑定、offer 过期、
//! transfer_id 合法性）仍有第二道检查。
//!
//! 校验口径：
//! - 字符串一律有长度上限且拒绝控制字符（防日志/弹窗注入与内存放大）；
//! - 连接目标只允许局域网地址（私网/回环/链路本地）+ 非特权端口，
//!   本工具定位局域网，不给前端拿它探测公网/系统服务；
//! - 路径拒绝 UNC/设备路径、文件系统根目录与系统目录；
//! - 保存目录实行白名单 ACL：只能是当前默认保存目录，或用户刚在
//!   Rust 侧原生目录选择框（`pick_directory`）里亲自选过的目录。
//!   前端凭空传任意目录（哪怕存在）一律拒绝——选择动作发生在
//!   Rust 侧并登记，前端无法伪造登记记录。

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

/// 通用字符串上限（字符数）。
pub const MAX_ID_CHARS: usize = 128;
pub const MAX_DEVICE_NAME_CHARS: usize = 64;
pub const MAX_PATH_CHARS: usize = 4096;
pub const MAX_SEND_PATHS: usize = 256;
pub const MAX_CONFLICT_NAMES: usize = 1000;
pub const MAX_FILE_NAME_CHARS: usize = 255;
/// 连接端口下限：避开系统特权端口（控制通道默认 34567）。
pub const MIN_CONNECT_PORT: u16 = 1024;

fn reject_control_chars(raw: &str, what: &str) -> Result<(), String> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(format!("{what}包含非法控制字符"));
    }
    Ok(())
}

fn check_len(raw: &str, max_chars: usize, what: &str) -> Result<(), String> {
    if raw.chars().count() > max_chars {
        return Err(format!("{what}过长（上限 {max_chars} 字符）"));
    }
    Ok(())
}

/// transfer_id / device_id 等标识：非空、长度受限、仅安全字符集。
/// 与 protocol 的 transfer_id 白名单口径一致（UUID 形态可通过）。
pub fn validate_id(raw: &str, what: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{what}不能为空"));
    }
    check_len(trimmed, MAX_ID_CHARS, what)?;
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!("{what}包含非法字符"));
    }
    Ok(trimmed.to_string())
}

/// 配对码：恰好 6 位数字（与 derive_pairing_code 输出一致）。
pub fn validate_pairing_code(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err("配对码必须是 6 位数字".to_string());
    }
    Ok(trimmed.to_string())
}

/// 本机设备名：1..=64 字符、无控制字符（会广播到 mDNS 与对端弹窗）。
pub fn validate_device_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("设备名不能为空".to_string());
    }
    check_len(trimmed, MAX_DEVICE_NAME_CHARS, "设备名")?;
    reject_control_chars(trimmed, "设备名")?;
    Ok(trimmed.to_string())
}

/// 是否局域网地址：私网 / 回环 / 链路本地 / ULA。
/// 公网、组播、未指定地址一律不连。
pub fn is_lan_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unicast_link_local() || (v6.segments()[0] & 0xfe00) == 0xfc00
            // fc00::/7 ULA
        }
    }
}

/// connect_peer 目标校验：IP 必须是字面局域网地址（不做 DNS 解析，
/// 防域名重绑定到公网），端口在非特权范围内。
pub fn validate_connect_target(ip: &str, port: u16) -> Result<(String, u16), String> {
    let trimmed = ip.trim();
    if trimmed.is_empty() {
        return Err("请输入对端 IP 地址".to_string());
    }
    check_len(trimmed, 64, "IP 地址")?;
    let parsed: IpAddr = trimmed
        .parse()
        .map_err(|_| "IP 地址格式无效（请输入局域网 IP，如 192.168.1.25）".to_string())?;
    if !is_lan_ip(&parsed) {
        return Err("只允许连接局域网地址（私网/回环/链路本地），不连接公网地址".to_string());
    }
    if port < MIN_CONNECT_PORT {
        return Err(format!(
            "端口无效（需在 {MIN_CONNECT_PORT}..=65535 之间，默认 34567）"
        ));
    }
    Ok((parsed.to_string(), port))
}

/// UNC / 设备路径判定（与 folder_access 同口径，此处供路径类命令复用）。
pub fn is_unc_or_device_path(raw: &str) -> bool {
    let normalized = raw.replace('/', "\\");
    if normalized.starts_with("\\\\") && !normalized.starts_with("\\\\?\\") {
        return true;
    }
    let upper = normalized.to_ascii_uppercase();
    upper.starts_with("\\\\?\\UNC\\") || upper.starts_with("\\\\.\\")
}

/// 路径字符串基础校验：长度、控制字符、UNC。返回修剪后的路径。
pub fn validate_path_string(raw: &str, what: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{what}不能为空"));
    }
    check_len(trimmed, MAX_PATH_CHARS, what)?;
    reject_control_chars(trimmed, what)?;
    if is_unc_or_device_path(trimmed) {
        return Err(format!("{what}不允许是网络共享（UNC）或设备路径"));
    }
    Ok(PathBuf::from(trimmed))
}

fn is_filesystem_root(path: &Path) -> bool {
    let mut comps = path.components();
    match (comps.next(), comps.next()) {
        (Some(Component::RootDir), None) => true,
        (Some(Component::Prefix(_)), Some(Component::RootDir)) => comps.next().is_none(),
        (Some(Component::Prefix(_)), None) => true,
        _ => false,
    }
}

/// 系统目录黑名单（保存/默认目录不得落在里面，防覆盖系统文件）。
/// 按路径段匹配，大小写不敏感；仅作纵深防御，白名单 ACL 才是主防线。
fn is_system_dir(path: &Path) -> bool {
    let text = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let segments: Vec<&str> = text.split('/').filter(|s| !s.is_empty()).collect();
    // Windows 系统目录（任意盘符下）
    if segments.windows(1).any(|w| {
        matches!(
            w[0],
            "windows" | "program files" | "program files (x86)" | "programdata"
        )
    }) && segments.len() <= 3
    {
        return true;
    }
    // POSIX 系统目录
    matches!(
        segments.first().copied(),
        Some("etc" | "usr" | "bin" | "sbin" | "system" | "library" | "proc" | "sys" | "dev")
    ) && segments.len() <= 2
}

/// 校验「已存在目录」类参数（默认保存目录 / 接收保存目录 / 冲突检测目录）：
/// 必须是真实存在的目录、非根目录、非系统目录。返回规范化路径。
pub fn validate_existing_dir(raw: &str, what: &str) -> Result<PathBuf, String> {
    let path = validate_path_string(raw, what)?;
    let canonical = path
        .canonicalize()
        .map_err(|_| format!("{what}不存在或无法访问"))?;
    if is_unc_or_device_path(&canonical.to_string_lossy()) {
        return Err(format!("{what}不允许是网络共享（UNC）路径"));
    }
    if !canonical.is_dir() {
        return Err(format!("{what}必须是目录"));
    }
    if is_filesystem_root(&canonical) {
        return Err(format!("{what}不能是磁盘根目录"));
    }
    if is_system_dir(&canonical) {
        return Err(format!("{what}不能是系统目录"));
    }
    Ok(canonical)
}

/// 保存目录 ACL：候选目录（已规范化）必须等于当前默认保存目录，
/// 或在用户经 Rust 侧目录选择框登记过的白名单内。
pub fn check_save_dir_acl(
    canonical_candidate: &Path,
    default_save_dir: Option<&Path>,
    user_picked_dirs: &HashSet<PathBuf>,
) -> Result<(), String> {
    if let Some(default_dir) = default_save_dir {
        if let Ok(default_canonical) = default_dir.canonicalize() {
            if canonical_candidate == default_canonical {
                return Ok(());
            }
        }
    }
    if user_picked_dirs.contains(canonical_candidate) {
        return Ok(());
    }
    Err("保存目录不在允许范围内：请通过「更改目录」亲自选择，或使用默认接收目录".to_string())
}

/// send_files 路径清单校验：数量上限、逐项存在且为文件/目录、
/// 拒绝根目录（整盘发送）与 UNC。符号链接按其指向校验（本地用户
/// 主动拖入的选择），但指向不存在/特殊文件的拒绝。
pub fn validate_send_paths(raw_paths: &[String]) -> Result<Vec<PathBuf>, String> {
    if raw_paths.is_empty() {
        return Err("请先选择或拖入文件/文件夹".to_string());
    }
    if raw_paths.len() > MAX_SEND_PATHS {
        return Err(format!(
            "一次最多发送 {MAX_SEND_PATHS} 项（当前 {} 项）",
            raw_paths.len()
        ));
    }
    let mut out = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        let path = validate_path_string(raw, "发送路径")?;
        let meta = std::fs::metadata(&path)
            .map_err(|_| format!("发送路径不存在或无法访问：{}", path.display()))?;
        if !meta.is_file() && !meta.is_dir() {
            return Err(format!("只能发送文件或文件夹：{}", path.display()));
        }
        if meta.is_dir() {
            if let Ok(canonical) = path.canonicalize() {
                if is_filesystem_root(&canonical) {
                    return Err("不能发送整个磁盘根目录".to_string());
                }
            }
        }
        out.push(path);
    }
    Ok(out)
}

/// push_app_update 所选 EXE 校验：存在、是文件、.exe 后缀、非 UNC。
/// （PE 格式与版本校验仍由引擎 validate_windows_exe 做第二道。）
pub fn validate_update_exe_path(raw: &str) -> Result<PathBuf, String> {
    let path = validate_path_string(raw, "更新包路径")?;
    let meta = std::fs::metadata(&path).map_err(|_| "所选更新包不存在".to_string())?;
    if !meta.is_file() {
        return Err("所选更新包必须是文件".to_string());
    }
    let is_exe = path
        .extension()
        .map(|e| e.eq_ignore_ascii_case("exe"))
        .unwrap_or(false);
    if !is_exe {
        return Err("所选更新包必须是 .exe 文件".to_string());
    }
    Ok(path)
}

/// check_name_conflicts 的文件名清单校验：数量/长度上限、单层名称
/// （无路径分隔符与 ..），防借冲突检测探测任意路径存在性。
pub fn validate_conflict_names(raw_names: &[String]) -> Result<Vec<String>, String> {
    if raw_names.len() > MAX_CONFLICT_NAMES {
        return Err(format!("文件名清单过长（上限 {MAX_CONFLICT_NAMES}）"));
    }
    let mut out = Vec::with_capacity(raw_names.len());
    for raw in raw_names {
        let name = raw.trim();
        if name.is_empty() {
            return Err("文件名不能为空".to_string());
        }
        check_len(name, MAX_FILE_NAME_CHARS, "文件名")?;
        reject_control_chars(name, "文件名")?;
        if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
            return Err(format!("文件名必须是单层名称：{name}"));
        }
        out.push(name.to_string());
    }
    Ok(out)
}

/// 对端字符串渲染/存储前的长度截断（按字符数，防超长设备名/文件名
/// 撑爆弹窗与日志）。返回截断后字符串（超限加省略号）。
pub fn truncate_peer_string(raw: &str, max_chars: usize) -> String {
    let mut chars = raw.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{taken}…")
    } else {
        taken
    }
}

/// 对端展示名净化：去控制字符 + 长度上限；净化后为空给占位名。
pub fn sanitize_peer_name(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "未命名设备".to_string();
    }
    truncate_peer_string(trimmed, max_chars)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn connect_target_only_lan_and_nonprivileged_port() {
        assert!(validate_connect_target("192.168.1.25", 34567).is_ok());
        assert!(validate_connect_target("10.0.0.2", 34567).is_ok());
        assert!(validate_connect_target("172.16.0.9", 34567).is_ok());
        assert!(validate_connect_target("127.0.0.1", 34567).is_ok());
        assert!(validate_connect_target("169.254.1.1", 34567).is_ok());
        assert!(validate_connect_target("::1", 34567).is_ok());
        assert!(validate_connect_target("fd00::1", 34567).is_ok());
        // 公网 / 组播 / 未指定 / 域名 / 空 / 超长一律拒绝
        for bad in [
            "8.8.8.8",
            "1.1.1.1",
            "224.0.0.1",
            "0.0.0.0",
            "example.com",
            "",
            "192.168.1.999",
            "192.168.1.1:34567",
        ] {
            assert!(
                validate_connect_target(bad, 34567).is_err(),
                "应拒绝地址: {bad}"
            );
        }
        // 特权端口与 0 拒绝
        for port in [0u16, 22, 80, 443, 1023] {
            assert!(validate_connect_target("192.168.1.25", port).is_err());
        }
        assert!(validate_connect_target("192.168.1.25", 1024).is_ok());
    }

    #[test]
    fn ids_pairing_code_and_device_name_bounded() {
        assert!(validate_id("550e8400-e29b-41d4-a716-446655440000", "传输标识").is_ok());
        for bad in ["", "  ", "../etc", "a/b", "a b", "a.b", &"x".repeat(129)] {
            assert!(validate_id(bad, "传输标识").is_err(), "应拒绝 id: {bad:?}");
        }
        assert_eq!(validate_pairing_code("012345").unwrap(), "012345");
        for bad in ["", "12345", "1234567", "12a456", "１２３４５６"] {
            assert!(validate_pairing_code(bad).is_err(), "应拒绝配对码: {bad}");
        }
        assert!(validate_device_name("书房电脑").is_ok());
        assert!(validate_device_name("").is_err());
        assert!(validate_device_name(&"名".repeat(65)).is_err());
        assert!(validate_device_name("a\nb").is_err());
    }

    #[test]
    fn send_paths_must_exist_and_be_bounded() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("a.txt");
        fs::write(&file, b"x").unwrap();
        let dir = tmp.path().join("sub");
        fs::create_dir_all(&dir).unwrap();

        assert!(validate_send_paths(&[]).is_err());
        assert!(validate_send_paths(&[file.to_string_lossy().into_owned()]).is_ok());
        assert!(validate_send_paths(&[dir.to_string_lossy().into_owned()]).is_ok());
        // 不存在 / UNC / 超量
        assert!(validate_send_paths(&["/no/such/file-xyz".to_string()]).is_err());
        assert!(validate_send_paths(&[r"\\attacker\share\a.txt".to_string()]).is_err());
        let many: Vec<String> = (0..=MAX_SEND_PATHS)
            .map(|_| file.to_string_lossy().into_owned())
            .collect();
        assert!(validate_send_paths(&many).is_err());
        // 根目录整盘发送拒绝
        assert!(validate_send_paths(&["/".to_string()]).is_err());
    }

    #[test]
    fn save_dir_acl_requires_default_or_user_picked() {
        let tmp = tempfile::tempdir().unwrap();
        let default_dir = tmp.path().join("downloads");
        let picked = tmp.path().join("picked");
        let other = tmp.path().join("other");
        for d in [&default_dir, &picked, &other] {
            fs::create_dir_all(d).unwrap();
        }
        let mut whitelist = HashSet::new();
        whitelist.insert(picked.canonicalize().unwrap());

        let cand_default =
            validate_existing_dir(default_dir.to_str().unwrap(), "保存目录").unwrap();
        assert!(check_save_dir_acl(&cand_default, Some(&default_dir), &whitelist).is_ok());
        let cand_picked = validate_existing_dir(picked.to_str().unwrap(), "保存目录").unwrap();
        assert!(check_save_dir_acl(&cand_picked, Some(&default_dir), &whitelist).is_ok());
        // 存在但未登记、也不是默认目录：拒绝（前端凭空指定任意目录）
        let cand_other = validate_existing_dir(other.to_str().unwrap(), "保存目录").unwrap();
        assert!(check_save_dir_acl(&cand_other, Some(&default_dir), &whitelist).is_err());
        // 不存在 / 文件 / UNC / 根目录
        assert!(validate_existing_dir("/no/such/dir-xyz", "保存目录").is_err());
        let file = tmp.path().join("f.txt");
        fs::write(&file, b"x").unwrap();
        assert!(validate_existing_dir(file.to_str().unwrap(), "保存目录").is_err());
        assert!(validate_existing_dir(r"\\attacker\share", "保存目录").is_err());
        assert!(validate_existing_dir("/", "保存目录").is_err());
    }

    #[test]
    fn conflict_names_single_layer_and_bounded() {
        assert!(validate_conflict_names(&["a.txt".into(), "文件夹".into()]).is_ok());
        for bad in ["../a.txt", "sub/a.txt", r"sub\a.txt", "..", ".", ""] {
            assert!(
                validate_conflict_names(&[bad.to_string()]).is_err(),
                "应拒绝文件名: {bad}"
            );
        }
        assert!(validate_conflict_names(&vec!["a".to_string(); MAX_CONFLICT_NAMES + 1]).is_err());
        assert!(validate_conflict_names(&["x".repeat(256)]).is_err());
    }

    #[test]
    fn update_exe_must_be_existing_exe_file() {
        let tmp = tempfile::tempdir().unwrap();
        let exe = tmp.path().join("new.exe");
        fs::write(&exe, b"MZ").unwrap();
        let txt = tmp.path().join("new.txt");
        fs::write(&txt, b"x").unwrap();
        assert!(validate_update_exe_path(exe.to_str().unwrap()).is_ok());
        assert!(validate_update_exe_path(txt.to_str().unwrap()).is_err());
        assert!(validate_update_exe_path(tmp.path().to_str().unwrap()).is_err());
        assert!(validate_update_exe_path("/no/such.exe").is_err());
    }

    #[test]
    fn peer_strings_truncated_and_sanitized() {
        let long = "设".repeat(500);
        let out = sanitize_peer_name(&long, 64);
        assert_eq!(out.chars().count(), 65); // 64 + 省略号
        assert_eq!(sanitize_peer_name("\n\r\t", 64), "未命名设备");
        assert_eq!(sanitize_peer_name("  书房\n电脑 ", 64), "书房电脑");
        assert_eq!(truncate_peer_string("abc", 10), "abc");
    }
}
