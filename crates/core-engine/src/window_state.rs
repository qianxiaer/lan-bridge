use std::fs;
use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

/// 默认窗口逻辑宽度（与 `tauri.conf.json` 保持一致）
pub const DEFAULT_WINDOW_WIDTH: f64 = 1020.0;
/// 默认窗口逻辑高度（与 `tauri.conf.json` 保持一致）
pub const DEFAULT_WINDOW_HEIGHT: f64 = 700.0;
/// 最小窗口逻辑宽度（与 `tauri.conf.json` 保持一致）
pub const MIN_WINDOW_WIDTH: f64 = 820.0;
/// 最小窗口逻辑高度（与 `tauri.conf.json` 保持一致）
pub const MIN_WINDOW_HEIGHT: f64 = 560.0;

const FIT_TOLERANCE_PX: f64 = 1.0;
const WINDOW_STATE_FILE: &str = "window-state.json";

/// 主窗口持久化状态（逻辑像素，跨不同 DPI 显示器保持一致语义）
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WindowState {
    pub width: f64,
    pub height: f64,
    #[serde(default)]
    pub maximized: bool,
}

impl Default for WindowState {
    fn default() -> Self {
        Self {
            width: DEFAULT_WINDOW_WIDTH,
            height: DEFAULT_WINDOW_HEIGHT,
            maximized: false,
        }
    }
}

impl WindowState {
    /// 过滤非有限/非正数尺寸（回退默认值），并将正常尺寸钳制在最小宽高以上
    pub fn sanitized(self) -> Self {
        let width = if self.width.is_finite() && self.width > 0.0 {
            self.width.max(MIN_WINDOW_WIDTH)
        } else {
            DEFAULT_WINDOW_WIDTH
        };
        let height = if self.height.is_finite() && self.height > 0.0 {
            self.height.max(MIN_WINDOW_HEIGHT)
        } else {
            DEFAULT_WINDOW_HEIGHT
        };
        Self {
            width,
            height,
            maximized: self.maximized,
        }
    }
}

/// 根据已保存状态与当前显示器逻辑工作区计算出的恢复计划
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WindowRestorePlan {
    pub normal_width: f64,
    pub normal_height: f64,
    pub should_maximize: bool,
    /// 为 `true` 表示因尺寸超出当前屏幕而临时自动最大化（不覆写已保存的大屏尺寸）
    pub auto_maximized_for_screen: bool,
}

/// 判断给定逻辑宽高是否超出当前显示器可用工作区
pub fn exceeds_work_area(width: f64, height: f64, work_w: f64, work_h: f64) -> bool {
    if !work_w.is_finite() || !work_h.is_finite() || work_w <= 0.0 || work_h <= 0.0 {
        return false;
    }
    width > work_w + FIT_TOLERANCE_PX || height > work_h + FIT_TOLERANCE_PX
}

/// 计算安全的非最大化还原尺寸，避免用户在小屏点击“还原”后窗口溢出屏幕
pub fn clamped_normal_size(width: f64, height: f64, work_w: f64, work_h: f64) -> (f64, f64) {
    let normal_width = if width > work_w + FIT_TOLERANCE_PX {
        DEFAULT_WINDOW_WIDTH
            .min(work_w)
            .max(MIN_WINDOW_WIDTH.min(work_w))
    } else {
        width.min(work_w)
    };
    let normal_height = if height > work_h + FIT_TOLERANCE_PX {
        DEFAULT_WINDOW_HEIGHT
            .min(work_h)
            .max(MIN_WINDOW_HEIGHT.min(work_h))
    } else {
        height.min(work_h)
    };
    (normal_width, normal_height)
}

/// 根据历史窗口状态与当前屏幕可用工作区生成启动恢复计划
pub fn compute_window_restore_plan(
    saved: WindowState,
    work_area_logical: Option<(f64, f64)>,
) -> WindowRestorePlan {
    let s = saved.sanitized();
    if let Some((work_w, work_h)) = work_area_logical {
        if work_w.is_finite() && work_h.is_finite() && work_w > 0.0 && work_h > 0.0 {
            let exceeds = exceeds_work_area(s.width, s.height, work_w, work_h);
            let (normal_width, normal_height) =
                clamped_normal_size(s.width, s.height, work_w, work_h);
            let should_maximize = s.maximized || exceeds;
            let auto_maximized_for_screen = !s.maximized && exceeds;
            return WindowRestorePlan {
                normal_width,
                normal_height,
                should_maximize,
                auto_maximized_for_screen,
            };
        }
    }
    WindowRestorePlan {
        normal_width: s.width,
        normal_height: s.height,
        should_maximize: s.maximized,
        auto_maximized_for_screen: false,
    }
}

/// 从数据目录读取 `window-state.json`；缺失或损坏时回退默认状态
pub fn load_window_state(data_dir: &Path) -> WindowState {
    let path = data_dir.join(WINDOW_STATE_FILE);
    if !path.exists() {
        return WindowState::default();
    }
    fs::read_to_string(&path)
        .ok()
        .and_then(|text| serde_json::from_str::<WindowState>(&text).ok())
        .map(WindowState::sanitized)
        .unwrap_or_default()
}

/// 将窗口状态原子写入 `data_dir/window-state.json`
pub fn save_window_state(data_dir: &Path, state: &WindowState) -> Result<()> {
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join(WINDOW_STATE_FILE);
    let tmp = data_dir.join("window-state.json.tmp");
    let json = serde_json::to_string_pretty(&state.sanitized())?;
    fs::write(&tmp, json)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_plan_keeps_saved_size_when_fits_screen() {
        let saved = WindowState {
            width: 1280.0,
            height: 800.0,
            maximized: false,
        };
        let plan = compute_window_restore_plan(saved, Some((1920.0, 1040.0)));
        assert_eq!(plan.normal_width, 1280.0);
        assert_eq!(plan.normal_height, 800.0);
        assert!(!plan.should_maximize);
        assert!(!plan.auto_maximized_for_screen);
    }

    #[test]
    fn restore_plan_maximizes_when_exceeds_screen_after_hdmi_unplug() {
        // 宽度超出小屏工作区
        let wide = WindowState {
            width: 1600.0,
            height: 680.0,
            maximized: false,
        };
        let plan_wide = compute_window_restore_plan(wide, Some((1280.0, 720.0)));
        assert!(plan_wide.should_maximize);
        assert!(plan_wide.auto_maximized_for_screen);
        assert!(plan_wide.normal_width <= 1280.0);
        assert!(plan_wide.normal_height <= 720.0);

        // 仅高度超出小屏工作区
        let tall = WindowState {
            width: 1100.0,
            height: 900.0,
            maximized: false,
        };
        let plan_tall = compute_window_restore_plan(tall, Some((1280.0, 720.0)));
        assert!(plan_tall.should_maximize);
        assert!(plan_tall.auto_maximized_for_screen);
        assert_eq!(plan_tall.normal_width, 1100.0);
        assert!(plan_tall.normal_height <= 720.0);

        // 极小工作区仍不溢出
        let tiny_plan = compute_window_restore_plan(wide, Some((700.0, 500.0)));
        assert!(tiny_plan.should_maximize);
        assert!(tiny_plan.auto_maximized_for_screen);
        assert!(tiny_plan.normal_width <= 700.0);
        assert!(tiny_plan.normal_height <= 500.0);
    }

    #[test]
    fn restore_plan_preserves_explicit_maximized_state() {
        let saved = WindowState {
            width: 1600.0,
            height: 900.0,
            maximized: true,
        };
        let plan = compute_window_restore_plan(saved, Some((1280.0, 720.0)));
        assert!(plan.should_maximize);
        assert!(!plan.auto_maximized_for_screen);
        assert!(plan.normal_width <= 1280.0);
        assert!(plan.normal_height <= 720.0);

        let big_screen = compute_window_restore_plan(saved, Some((2560.0, 1400.0)));
        assert!(big_screen.should_maximize);
        assert!(!big_screen.auto_maximized_for_screen);
        assert_eq!(big_screen.normal_width, 1600.0);
        assert_eq!(big_screen.normal_height, 900.0);
    }

    #[test]
    fn restore_plan_sanitizes_invalid_or_tiny_dimensions() {
        let invalid = WindowState {
            width: f64::NAN,
            height: -50.0,
            maximized: false,
        };
        let plan_invalid = compute_window_restore_plan(invalid, None);
        assert_eq!(plan_invalid.normal_width, DEFAULT_WINDOW_WIDTH);
        assert_eq!(plan_invalid.normal_height, DEFAULT_WINDOW_HEIGHT);
        assert!(!plan_invalid.should_maximize);

        let inf = WindowState {
            width: f64::INFINITY,
            height: 0.0,
            maximized: false,
        };
        let sanitized_inf = inf.sanitized();
        assert_eq!(sanitized_inf.width, DEFAULT_WINDOW_WIDTH);
        assert_eq!(sanitized_inf.height, DEFAULT_WINDOW_HEIGHT);

        let tiny = WindowState {
            width: 300.0,
            height: 200.0,
            maximized: false,
        };
        let sanitized_tiny = tiny.sanitized();
        assert_eq!(sanitized_tiny.width, MIN_WINDOW_WIDTH);
        assert_eq!(sanitized_tiny.height, MIN_WINDOW_HEIGHT);
    }

    #[test]
    fn save_and_load_window_state_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(load_window_state(tmp.path()), WindowState::default());

        let state = WindowState {
            width: 1366.0,
            height: 820.0,
            maximized: true,
        };
        save_window_state(tmp.path(), &state).unwrap();
        assert_eq!(load_window_state(tmp.path()), state);

        // 损坏文件回退默认值
        fs::write(tmp.path().join(WINDOW_STATE_FILE), "{bad json").unwrap();
        assert_eq!(load_window_state(tmp.path()), WindowState::default());
    }
}
