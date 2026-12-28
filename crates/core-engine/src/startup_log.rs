//! 启动失败可见化（第四批）：
//!
//! Windows 下应用是 GUI 子系统（无控制台），旧实现启动失败直接
//! `expect` panic——窗口不出现、用户无感知、也没有日志可查。
//! 现在启动路径的错误与 panic 都先落盘到数据目录
//! `startup-error.log`（追加、带时间戳、限大小），app 层再弹
//! 原生错误对话框告知用户日志位置。

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// 启动错误日志文件名（位于数据目录）。
pub const STARTUP_ERROR_LOG: &str = "startup-error.log";
/// 日志大小上限：超过则截断重写，避免无限增长。
const MAX_LOG_BYTES: u64 = 256 * 1024;

pub fn startup_error_log_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STARTUP_ERROR_LOG)
}

fn timestamp_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // 不引入日期库：记录 Unix 秒 + 本地时分秒近似（UTC），足够定位问题批次。
    let (h, m, s) = ((secs / 3600) % 24, (secs / 60) % 60, secs % 60);
    format!("unix={secs} utc={h:02}:{m:02}:{s:02}")
}

/// 把一条启动错误追加写入日志文件。尽力而为：写失败不 panic、
/// 不掩盖原始错误。返回日志路径（供弹窗文案引用）。
pub fn write_startup_error(data_dir: &Path, context: &str, message: &str) -> PathBuf {
    let path = startup_error_log_path(data_dir);
    let _ = std::fs::create_dir_all(data_dir);
    // 超限先截断，避免历史日志无限膨胀
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > MAX_LOG_BYTES {
            let _ = std::fs::write(&path, b"");
        }
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(file, "[{}] {context}: {message}", timestamp_now());
    }
    path
}

/// 安装 panic 钩子：panic 先落盘再走默认钩子（stderr）。
/// 只装一次（重复调用以最后一次的数据目录为准亦可接受，
/// 这里用 Once 保证不叠加钩子链）。
pub fn install_panic_log_hook(data_dir: PathBuf) {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let location = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                .unwrap_or_else(|| "unknown".to_string());
            let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
                s.to_string()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "（无 panic 消息）".to_string()
            };
            write_startup_error(&data_dir, "panic", &format!("{payload} @ {location}"));
            default_hook(info);
        }));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_error_appended_to_log_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = write_startup_error(tmp.path(), "启动引擎", "端口被占用");
        assert_eq!(path, tmp.path().join(STARTUP_ERROR_LOG));
        write_startup_error(tmp.path(), "启动引擎", "第二次失败");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("端口被占用"));
        assert!(text.contains("第二次失败"));
        assert_eq!(text.lines().count(), 2);
    }

    #[test]
    fn startup_error_log_truncated_when_oversized() {
        let tmp = tempfile::tempdir().unwrap();
        let path = startup_error_log_path(tmp.path());
        std::fs::write(&path, vec![b'x'; (MAX_LOG_BYTES + 1) as usize]).unwrap();
        write_startup_error(tmp.path(), "启动", "新错误");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("新错误"));
        assert!(text.len() < 1024);
    }
}
