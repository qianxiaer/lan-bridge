use std::path::{Component, Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PathSafetyError {
    #[error("路径为空")]
    Empty,
    #[error("禁止绝对路径或盘符路径: {0}")]
    AbsolutePath(String),
    #[error("禁止路径穿越(..): {0}")]
    Traversal(String),
    #[error("路径包含非法字符: {0}")]
    InvalidChar(String),
    #[error("路径包含 Windows 保留设备名: {0}")]
    ReservedName(String),
    #[error("非法 transfer_id: {0}")]
    InvalidTransferId(String),
}

/// transfer_id 只允许字母、数字、`-`、`_`（本机生成的是 UUID）。
/// 它会被拼进落盘目录（AppUpdate 临时目录、粘贴缓存），来自对端的值
/// 必须先过这道白名单，`../`、路径分隔符、绝对路径一律拒绝。
pub fn validate_transfer_id(transfer_id: &str) -> Result<(), PathSafetyError> {
    let valid = !transfer_id.is_empty()
        && transfer_id.len() <= 128
        && transfer_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if valid {
        Ok(())
    } else {
        Err(PathSafetyError::InvalidTransferId(transfer_id.to_string()))
    }
}

/// 校验 transfer_id 后拼到 `base_dir` 下，并确认结果仍是 base_dir 的直接子项。
/// 校验发生在任何写文件动作之前，调用方不得绕过它直接 `join(transfer_id)`。
pub fn join_transfer_id(base_dir: &Path, transfer_id: &str) -> Result<PathBuf, PathSafetyError> {
    validate_transfer_id(transfer_id)?;
    let joined = base_dir.join(transfer_id);
    if joined.parent() != Some(base_dir) {
        return Err(PathSafetyError::InvalidTransferId(transfer_id.to_string()));
    }
    Ok(joined)
}

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

fn is_windows_reserved(segment: &str) -> bool {
    let base = segment.split('.').next().unwrap_or(segment);
    let upper = base.trim_end_matches([' ', '.']).to_ascii_uppercase();
    WINDOWS_RESERVED.contains(&upper.as_str())
}

/// 严格校验并归一化来自对端的相对路径，防止路径穿越与非法文件名
pub fn sanitize_relative_path(rel: &str) -> Result<PathBuf, PathSafetyError> {
    let trimmed = rel.trim();
    if trimmed.is_empty() {
        return Err(PathSafetyError::Empty);
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(PathSafetyError::AbsolutePath(rel.to_string()));
    }
    // 拦截 Windows 盘符前缀（如 C:foo 或 C:\foo）
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(PathSafetyError::AbsolutePath(rel.to_string()));
    }

    let normalized = trimmed.replace('\\', "/");
    let mut out = PathBuf::new();

    for raw_seg in normalized.split('/') {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        if raw_seg == ".." {
            return Err(PathSafetyError::Traversal(rel.to_string()));
        }
        if raw_seg
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        {
            return Err(PathSafetyError::InvalidChar(rel.to_string()));
        }
        let cleaned = raw_seg.trim_end_matches([' ', '.']);
        if cleaned.is_empty() {
            return Err(PathSafetyError::InvalidChar(rel.to_string()));
        }
        if is_windows_reserved(cleaned) {
            return Err(PathSafetyError::ReservedName(rel.to_string()));
        }
        out.push(cleaned);
    }

    if out.as_os_str().is_empty() {
        return Err(PathSafetyError::Empty);
    }

    // 二次确认不包含 RootDir/ParentDir/Prefix
    for comp in out.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(PathSafetyError::Traversal(rel.to_string()));
        }
    }

    Ok(out)
}

/// 生成不覆盖已有文件的目标路径，如 `report.pdf` -> `report (1).pdf`
pub fn unique_destination_path(base_dir: &Path, rel: &Path) -> PathBuf {
    let candidate = base_dir.join(rel);
    if !candidate.exists() {
        return candidate;
    }

    let parent = candidate.parent().unwrap_or(base_dir);
    let stem = candidate
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = candidate.extension().and_then(|e| e.to_str());

    for idx in 1..10_000u32 {
        let name = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({idx}).{e}"),
            _ => format!("{stem} ({idx})"),
        };
        let next = parent.join(name);
        if !next.exists() {
            return next;
        }
    }

    candidate
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_relative_paths() {
        let p = sanitize_relative_path("docs/sub/report.pdf").unwrap();
        assert_eq!(p, PathBuf::from("docs").join("sub").join("report.pdf"));

        let p2 = sanitize_relative_path("folder\\nested\\a.txt").unwrap();
        assert_eq!(p2, PathBuf::from("folder").join("nested").join("a.txt"));
    }

    #[test]
    fn rejects_traversal_and_absolute_and_reserved() {
        assert!(matches!(
            sanitize_relative_path("../secret.txt"),
            Err(PathSafetyError::Traversal(_))
        ));
        assert!(matches!(
            sanitize_relative_path("a/../../b"),
            Err(PathSafetyError::Traversal(_))
        ));
        assert!(matches!(
            sanitize_relative_path("/etc/passwd"),
            Err(PathSafetyError::AbsolutePath(_))
        ));
        assert!(matches!(
            sanitize_relative_path("C:\\Windows\\system32\\cmd.exe"),
            Err(PathSafetyError::AbsolutePath(_))
        ));
        assert!(matches!(
            sanitize_relative_path("dir/CON.txt"),
            Err(PathSafetyError::ReservedName(_))
        ));
        assert!(matches!(
            sanitize_relative_path("dir/nul"),
            Err(PathSafetyError::ReservedName(_))
        ));
        assert!(matches!(
            sanitize_relative_path("bad<name>.txt"),
            Err(PathSafetyError::InvalidChar(_))
        ));
    }

    #[test]
    fn transfer_id_whitelist_accepts_uuid_and_rejects_traversal() {
        assert!(validate_transfer_id("550e8400-e29b-41d4-a716-446655440000").is_ok());
        assert!(validate_transfer_id("tx-1_ok").is_ok());

        for bad in [
            "",
            "..",
            "../evil",
            "..\\evil",
            "a/b",
            "a\\b",
            "/abs/path",
            "C:\\Windows\\evil",
            "\\\\server\\share",
            ".hidden",
            "has space",
            "semi;colon",
        ] {
            assert!(
                matches!(
                    validate_transfer_id(bad),
                    Err(PathSafetyError::InvalidTransferId(_))
                ),
                "应拒绝 transfer_id: {bad:?}"
            );
        }
        assert!(validate_transfer_id(&"a".repeat(129)).is_err());
    }

    #[test]
    fn join_transfer_id_stays_inside_base_dir() {
        let base = Path::new("/tmp/lanbridge_update_tmp");
        let joined = join_transfer_id(base, "abc-123").unwrap();
        assert_eq!(joined, base.join("abc-123"));
        assert_eq!(joined.parent(), Some(base));

        // 穿越写法在 join 之前就被拒绝，不会拼出 base 之外的路径
        assert!(join_transfer_id(base, "../../etc").is_err());
        assert!(join_transfer_id(base, "..\\..\\evil").is_err());
        assert!(join_transfer_id(base, "/etc/passwd").is_err());
    }

    #[test]
    fn unique_path_appends_counter() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("demo.txt");
        std::fs::write(&file, b"hello").unwrap();
        let next = unique_destination_path(tmp.path(), Path::new("demo.txt"));
        assert_eq!(next, tmp.path().join("demo (1).txt"));
    }
}
