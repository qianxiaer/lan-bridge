use std::path::{Path, PathBuf};

/// 校验前端请求打开的目录是否在白名单内，返回可交给系统文件管理器的规范化路径。
///
/// - `subtree_roots`：应用数据目录、默认保存目录等，允许打开其本身或任意子目录；
/// - `exact_dirs`：传输记录里的保存目录（用户在接收时选定的），只允许打开该目录本身；
/// - UNC / 网络路径（`\\server\share`、`//server/share`、`\\?\UNC\...`）一律拒绝，
///   避免被诱导访问攻击者控制的 SMB 共享；
/// - 候选路径与白名单都先 canonicalize 再比较，`..`、符号链接跳出白名单会被拦下。
pub fn validate_open_folder_path(
    raw: &str,
    subtree_roots: &[PathBuf],
    exact_dirs: &[PathBuf],
) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("目录不能为空".to_string());
    }
    if is_unc_like(trimmed) {
        return Err("不允许打开网络共享（UNC）路径".to_string());
    }

    let candidate = Path::new(trimmed);
    let canonical = candidate
        .canonicalize()
        .map_err(|_| "目录不存在".to_string())?;
    if is_unc_like(&canonical.to_string_lossy()) {
        return Err("不允许打开网络共享（UNC）路径".to_string());
    }
    if !canonical.is_dir() {
        return Err("只能打开目录，不能打开文件".to_string());
    }

    let in_subtree = subtree_roots.iter().any(|root| {
        root.canonicalize()
            .map(|root| canonical == root || canonical.starts_with(&root))
            .unwrap_or(false)
    });
    let in_exact = exact_dirs.iter().any(|dir| {
        dir.canonicalize()
            .map(|dir| canonical == dir)
            .unwrap_or(false)
    });

    if in_subtree || in_exact {
        Ok(strip_verbatim_prefix(canonical))
    } else {
        Err("该目录不在允许打开的范围内（仅限应用数据目录与保存目录）".to_string())
    }
}

fn is_unc_like(path: &str) -> bool {
    let normalized = path.replace('/', "\\");
    // \\server\share 与 //server/share
    if normalized.starts_with("\\\\") && !normalized.starts_with("\\\\?\\") {
        return true;
    }
    // \\?\UNC\server\share
    let upper = normalized.to_ascii_uppercase();
    upper.starts_with("\\\\?\\UNC\\") || upper.starts_with("\\\\.\\")
}

/// Windows canonicalize 会给出 `\\?\C:\...`，explorer.exe 对这种前缀不友好，去掉它。
/// 非 Windows 或非 verbatim 前缀时原样返回。
fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix("\\\\?\\") {
        // 只处理本地盘符形式 \\?\C:\...，UNC 已在上层拒绝
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return PathBuf::from(rest.to_string());
        }
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn allows_subtree_and_exact_save_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let paste = data_dir.join("paste_cache").join("tx-1");
        fs::create_dir_all(&paste).unwrap();
        let save_dir = tmp.path().join("chosen_save");
        fs::create_dir_all(&save_dir).unwrap();

        // 应用数据目录本身及其子目录可打开
        assert!(
            validate_open_folder_path(data_dir.to_str().unwrap(), &[data_dir.clone()], &[]).is_ok()
        );
        assert!(
            validate_open_folder_path(paste.to_str().unwrap(), &[data_dir.clone()], &[]).is_ok()
        );
        // 传输保存目录精确命中可打开
        assert!(validate_open_folder_path(
            save_dir.to_str().unwrap(),
            &[data_dir.clone()],
            &[save_dir.clone()]
        )
        .is_ok());
    }

    #[test]
    fn rejects_outside_unc_traversal_and_files() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let save_dir = tmp.path().join("chosen_save");
        let save_sub = save_dir.join("sub");
        fs::create_dir_all(&save_sub).unwrap();
        let file = data_dir.join("a.txt");
        fs::write(&file, b"x").unwrap();

        let roots = vec![data_dir.clone()];
        let exact = vec![save_dir.clone()];

        // 白名单之外的目录
        assert!(validate_open_folder_path(outside.to_str().unwrap(), &roots, &exact).is_err());
        // 保存目录的子目录不算精确命中（保存目录只放行本身）
        assert!(validate_open_folder_path(save_sub.to_str().unwrap(), &roots, &exact).is_err());
        // .. 跳出白名单
        let escape = data_dir.join("..").join("outside");
        assert!(validate_open_folder_path(escape.to_str().unwrap(), &roots, &exact).is_err());
        // UNC / 网络路径
        for unc in [
            "\\\\attacker\\share",
            "//attacker/share",
            "\\\\?\\UNC\\attacker\\share",
        ] {
            assert!(
                validate_open_folder_path(unc, &roots, &exact).is_err(),
                "应拒绝 UNC: {unc}"
            );
        }
        // 文件与不存在的路径
        assert!(validate_open_folder_path(file.to_str().unwrap(), &roots, &exact).is_err());
        assert!(
            validate_open_folder_path(data_dir.join("nope").to_str().unwrap(), &roots, &exact)
                .is_err()
        );
        assert!(validate_open_folder_path("", &roots, &exact).is_err());
    }
}
