//! 双源检测/下载更新（与对端推送自更新相互独立）：
//! GitHub Releases 为主源，Gitea 只读静态分发为过渡兜底源。
//!
//! 安全模型（当前无 Authenticode 签名证书，见 self_update.rs 说明）：
//! 1. 只认写死的两个本仓库分发入口（免令牌匿名只读）：
//!    - 主源 `https://github.com/qianxiaer/lan-bridge/releases/latest/download/latest.json`
//!    - 兜底源 `https://git.askzhao.site/dl/personal/lan-bridge/latest.json`
//!    两源都拉取，取版本更高者，同版本优先 GitHub（同版但主源不可自动
//!    安装、兜底源可以时取兜底源）；任一源失败不影响另一源。
//!    老客户端只认 Gitea，过渡版必须双发（见 README「老客户端过渡」）。
//! 2. 只走 HTTPS、端口仅 443、无 userinfo、无查询/锚点（GitHub 签名资产
//!    重定向跳除外）、拒绝路径穿越与编码穿越；资产与 `SHA256SUMS.txt`
//!    必须同源、同 Tag，URL 精确绑定 `<下载前缀><tag>/<文件名>`，
//!    禁止跨源/跨 Tag 拼接；重定向每一跳过白名单（GitHub 源只放行
//!    github.com 本仓库下载前缀或 release-assets/objects.githubusercontent.com
//!    资产域名，Gitea 源只放行本仓库 `/dl/personal/lan-bridge/`）。
//! 3. 版本只升不降：最新 Release 版本 <= 当前版本时不提示更新，
//!    下载与替换前再用 `ensure_not_downgrade` 复检。
//! 4. 自动安装必须有同源同 Tag 的 `SHA256SUMS.txt`：无校验文件、
//!    校验文件里没有该资产、或哈希对不上，一律拒绝自动安装。
//!    裸 exe 与 NSIS 安装包都必须过 PE 格式 + RT_VERSION 版本资源
//!    与目标版本精确一致校验。注意这是哈希校验、**不是**代码签名
//!    校验，UI 文案不得声称验签。
//! 5. 下载大小有上限，流式落盘不整文件载入内存；校验通过前
//!    不动当前运行中的程序。待下载更新只保存在后端（会话制），
//!    前端不能传入任意 URL/版本/路径。

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};

use crate::self_update::{
    ensure_not_downgrade, parse_version, sha256_file_hex, validate_windows_exe, APP_VERSION,
};

/// 写死的主更新源：GitHub Releases latest 入口（免令牌匿名只读）。
pub const UPDATE_API_LATEST: &str =
    "https://github.com/qianxiaer/lan-bridge/releases/latest/download/latest.json";
/// 写死的兜底更新源：Gitea 只读静态分发（过渡期保留，老客户端只认它）。
pub const UPDATE_API_LATEST_GITEA: &str =
    "https://git.askzhao.site/dl/personal/lan-bridge/latest.json";

const GITHUB_HOST: &str = "github.com";
const GITHUB_DL_PREFIX: &str = "/qianxiaer/lan-bridge/releases/download/";
const GITHUB_LATEST_PREFIX: &str = "/qianxiaer/lan-bridge/releases/latest/download/";
const GITHUB_HTML_PREFIX: &str = "/qianxiaer/lan-bridge/releases/tag/";
/// GitHub Release 资产下载会 302 到带签名的资产域名，仅重定向跳允许这两个主机。
const GITHUB_ASSET_HOSTS: [&str; 2] = [
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

const GITEA_HOST: &str = "git.askzhao.site";
const GITEA_DL_PREFIX: &str = "/dl/personal/lan-bridge/";
const GITEA_HTML_PREFIX: &str = "/personal/lan-bridge/";

/// 裸 exe 资产名（热替换重启）与校验清单名，发版 workflow 与此精确对应。
pub const BARE_EXE_ASSET_NAME: &str = "lan-bridge-app.exe";
pub const CHECKSUM_ASSET_NAME: &str = "SHA256SUMS.txt";

/// 更新来源。资产与校验清单必须同源、同 Tag，禁止跨源拼接。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateSource {
    GitHub,
    Gitea,
}

impl UpdateSource {
    pub fn as_str(self) -> &'static str {
        match self {
            UpdateSource::GitHub => "github",
            UpdateSource::Gitea => "gitea",
        }
    }
    fn label(self) -> &'static str {
        match self {
            UpdateSource::GitHub => "GitHub",
            UpdateSource::Gitea => "Gitea 兜底",
        }
    }
    fn host(self) -> &'static str {
        match self {
            UpdateSource::GitHub => GITHUB_HOST,
            UpdateSource::Gitea => GITEA_HOST,
        }
    }
    fn dl_prefix(self) -> &'static str {
        match self {
            UpdateSource::GitHub => GITHUB_DL_PREFIX,
            UpdateSource::Gitea => GITEA_DL_PREFIX,
        }
    }
    fn html_prefix(self) -> &'static str {
        match self {
            UpdateSource::GitHub => GITHUB_HTML_PREFIX,
            UpdateSource::Gitea => GITEA_HTML_PREFIX,
        }
    }
    fn latest_url(self) -> &'static str {
        match self {
            UpdateSource::GitHub => UPDATE_API_LATEST,
            UpdateSource::Gitea => UPDATE_API_LATEST_GITEA,
        }
    }
}

/// 更新资产大小上限（与对端自更新口径一致：512 MiB）
pub const MAX_UPDATE_ASSET_BYTES: u64 = 512 * 1024 * 1024;
/// Release JSON / 校验文件大小上限，防异常响应撑爆内存
const MAX_RELEASE_JSON_BYTES: u64 = 1024 * 1024;
const MAX_CHECKSUM_BYTES: u64 = 64 * 1024;
/// 最多跟随的重定向跳数（每跳都复检主机与分发路径）
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    #[serde(default)]
    pub browser_download_url: String,
    #[serde(default)]
    pub size: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseInfo {
    pub tag_name: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

/// 更新资产类别：裸 exe 可热替换重启；安装包只能拉起安装程序。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateAssetKind {
    BareExe,
    Installer,
}

/// 一次检查的结果（回传前端展示；下载/安装只认后端保存的这一份，
/// 前端不能传入任意 URL/版本，见 app-tauri 命令层）。
#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    /// up_to_date / update_available / no_release
    pub status: String,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub release_name: Option<String>,
    /// Release 说明（截断后，仅展示）
    pub release_notes: Option<String>,
    pub html_url: Option<String>,
    pub asset_name: Option<String>,
    pub asset_size: Option<u64>,
    pub asset_kind: Option<UpdateAssetKind>,
    /// 命中的更新来源：github / gitea（无结果时为 None）
    pub source: Option<String>,
    /// 是否可一键下载并安装（有资产且有校验文件）
    pub can_auto_install: bool,
    /// 不可自动安装/暂无更新包等原因说明
    pub reason: Option<String>,
}

/// 后端保存的待下载更新（不回传前端的内部字段：来源、Tag、下载地址与校验地址）。
/// 下载/安装只认后端保存的这一份，前端不能传入任意 URL/版本/路径。
#[derive(Debug, Clone)]
pub struct PendingReleaseUpdate {
    pub source: UpdateSource,
    pub tag: String,
    pub version: String,
    pub asset: ReleaseAsset,
    pub asset_kind: UpdateAssetKind,
    pub checksum_asset: ReleaseAsset,
}

fn base_result(status: &str) -> UpdateCheckResult {
    UpdateCheckResult {
        status: status.to_string(),
        current_version: APP_VERSION.to_string(),
        latest_version: None,
        release_name: None,
        release_notes: None,
        html_url: None,
        asset_name: None,
        asset_size: None,
        asset_kind: None,
        source: None,
        can_auto_install: false,
        reason: None,
    }
}

struct ParsedHttps {
    host: String,
    path: String,
    has_query: bool,
    has_fragment: bool,
}

/// 严格解析 HTTPS URL：无 userinfo、端口仅 443、主机为合法域名形态、
/// 路径无反斜杠/`.`/`..` 段/编码穿越（%2e/%2f/%5c/%00）。
/// 查询与锚点只记录不拒绝，由各校验函数按场景决定（签名重定向跳除外，
/// 初始与资产 URL 一律不允许）。
fn parse_https(raw: &str) -> Result<ParsedHttps> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c == ' ' || c == '\\') {
        return Err(anyhow!("更新地址含非法字符，已拒绝"));
    }
    let rest = raw
        .strip_prefix("https://")
        .ok_or_else(|| anyhow!("更新地址不是 HTTPS，已拒绝: {raw}"))?;
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err(anyhow!("更新地址含 userinfo，已拒绝"));
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port)) => {
            if port != "443" {
                return Err(anyhow!("更新地址端口不是 443，已拒绝"));
            }
            h
        }
        None => authority,
    };
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(anyhow!("更新地址主机不合法，已拒绝"));
    }
    let has_fragment = tail.contains('#');
    let before_fragment = tail.split('#').next().unwrap_or(tail);
    let has_query = before_fragment.contains('?');
    let path = before_fragment.split('?').next().unwrap_or(before_fragment);
    let path = if path.is_empty() { "/" } else { path };
    let lower = path.to_ascii_lowercase();
    if ["%2e", "%2f", "%5c", "%00"]
        .iter()
        .any(|bad| lower.contains(bad))
        || path.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(anyhow!("更新地址含非法路径段，已拒绝"));
    }
    Ok(ParsedHttps {
        host: host.to_ascii_lowercase(),
        path: path.to_string(),
        has_query,
        has_fragment,
    })
}

fn is_source_download_path(source: UpdateSource, path: &str) -> bool {
    match source {
        UpdateSource::GitHub => {
            (path.starts_with(GITHUB_DL_PREFIX) && path.len() > GITHUB_DL_PREFIX.len())
                || path == format!("{GITHUB_LATEST_PREFIX}latest.json")
        }
        UpdateSource::Gitea => {
            path.starts_with(GITEA_DL_PREFIX) && path.len() > GITEA_DL_PREFIX.len()
        }
    }
}

/// 校验某来源的下载 URL（latest.json、校验文件、exe/安装包初始地址）：
/// HTTPS、主机与来源一致、无查询/锚点/百分号编码、路径在本仓库
/// 下载前缀（或 GitHub latest 入口）内。
pub fn validate_source_download_url(raw: &str, source: UpdateSource) -> Result<()> {
    let parsed = parse_https(raw)?;
    if parsed.host != source.host()
        || parsed.has_query
        || parsed.has_fragment
        || parsed.path.contains('%')
        || !is_source_download_path(source, &parsed.path)
    {
        return Err(anyhow!(
            "更新下载地址不在{}本仓库分发范围内，已拒绝",
            source.label()
        ));
    }
    Ok(())
}

/// 校验更新下载 URL（任一写死来源均可；同源同 Tag 精确绑定见
/// `validate_asset_url`，下载链路按 pending 来源逐跳复检）。
pub fn validate_download_url(raw: &str) -> Result<()> {
    validate_source_download_url(raw, UpdateSource::GitHub)
        .or_else(|_| validate_source_download_url(raw, UpdateSource::Gitea))
}

/// 校验资产/校验清单 URL 精确绑定 `<来源下载前缀><tag>/<文件名>`，
/// 防止拿旧 Tag 或另一源的资产+校验清单拼出降级/跨源包。
pub fn validate_asset_url(
    raw: &str,
    source: UpdateSource,
    tag: &str,
    file_name: &str,
) -> Result<()> {
    let expected = format!(
        "https://{}{}{}/{}",
        source.host(),
        source.dl_prefix(),
        tag,
        file_name
    );
    if raw != expected {
        return Err(anyhow!(
            "更新资产 URL 与来源/目标版本/文件名不绑定，已拒绝（期望 {expected}）"
        ));
    }
    Ok(())
}

/// 校验某来源的展示 URL（如 Release 页 html_url）：只允许该来源
/// 本仓库 Release 页或分发路径，无查询/锚点/百分号编码。
pub fn validate_source_update_url(raw: &str, source: UpdateSource) -> Result<()> {
    let parsed = parse_https(raw)?;
    let in_scope = parsed.path.starts_with(source.html_prefix())
        || is_source_download_path(source, &parsed.path);
    if parsed.host != source.host()
        || parsed.has_query
        || parsed.has_fragment
        || parsed.path.contains('%')
        || !in_scope
    {
        return Err(anyhow!(
            "更新地址不在{}本仓库范围内，已拒绝",
            source.label()
        ));
    }
    Ok(())
}

/// 校验更新展示/跳转相关 URL（任一写死来源均可）。
pub fn validate_update_url(raw: &str) -> Result<()> {
    validate_source_update_url(raw, UpdateSource::GitHub)
        .or_else(|_| validate_source_update_url(raw, UpdateSource::Gitea))
}

/// 每一跳重定向校验（按 pending/检查的来源收窄，禁止跨源跳转）：
/// - GitHub 源：github.com 本仓库下载/latest 前缀（无查询），或
///   release-assets/objects.githubusercontent.com 签名资产域名
///   （HTTPS/443、无 userinfo/锚点、路径无穿越，允许签名查询参数）；
/// - Gitea 源：仅 git.askzhao.site 本仓库 `/dl/personal/lan-bridge/`。
pub fn validate_redirect_url(raw: &str, source: UpdateSource) -> Result<()> {
    let parsed = parse_https(raw)?;
    match source {
        UpdateSource::GitHub if GITHUB_ASSET_HOSTS.contains(&parsed.host.as_str()) => {
            if parsed.has_fragment {
                return Err(anyhow!("更新重定向含锚点，已拒绝"));
            }
            Ok(())
        }
        _ => validate_source_download_url(raw, source),
    }
}

/// tag（如 v0.3.0）归一化为版本号字符串；无法解析返回 None。
pub fn normalize_tag_version(tag: &str) -> Option<String> {
    let (a, b, c, d) = parse_version(tag)?;
    // tag 必须是纯数字段（允许前导 v），带后缀的预发布 tag 不当正式版
    let trimmed = tag.trim().trim_start_matches(['v', 'V']);
    if !trimmed
        .split('.')
        .all(|seg| !seg.is_empty() && seg.chars().all(|ch| ch.is_ascii_digit()))
    {
        return None;
    }
    if d == 0 {
        Some(format!("{a}.{b}.{c}"))
    } else {
        Some(format!("{a}.{b}.{c}.{d}"))
    }
}

/// latest 是否严格高于 current（相等或更低都不算有更新，禁降级）。
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_version(current), parse_version(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// 资产名合法性：单文件名、无路径分隔/穿越、长度有界。
fn validate_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.contains(['/', '\\'])
        && !name.contains("..")
        && !name.chars().any(|c| c.is_control())
}

/// NSIS 安装包资产名（与发版 workflow 精确对应）。
pub fn installer_asset_name(version: &str) -> String {
    format!("LanBridge_{version}_x64-setup.exe")
}

/// 选择更新资产：只认精确资产名——优先裸 exe `lan-bridge-app.exe`，
/// 其次当前版本 NSIS 安装包 `LanBridge_<版本>_x64-setup.exe`；
/// URL 必须同源同 Tag 精确绑定、大小在上限内。其它 exe/msi/旧版
/// 安装包一律不选（防误捡残留产物）。
pub fn select_update_asset<'a>(
    assets: &'a [ReleaseAsset],
    source: UpdateSource,
    tag: &str,
) -> Option<(&'a ReleaseAsset, UpdateAssetKind)> {
    let version = normalize_tag_version(tag)?;
    let installer = installer_asset_name(&version);
    let usable = |a: &ReleaseAsset| {
        validate_asset_name(&a.name)
            && a.size <= MAX_UPDATE_ASSET_BYTES
            && validate_asset_url(&a.browser_download_url, source, tag, &a.name).is_ok()
    };
    assets
        .iter()
        .find(|a| usable(a) && a.name == BARE_EXE_ASSET_NAME)
        .map(|a| (a, UpdateAssetKind::BareExe))
        .or_else(|| {
            assets
                .iter()
                .find(|a| usable(a) && a.name == installer)
                .map(|a| (a, UpdateAssetKind::Installer))
        })
}

/// 选择校验文件资产：只认同源同 Tag 精确绑定的 `SHA256SUMS.txt`。
pub fn select_checksum_asset<'a>(
    assets: &'a [ReleaseAsset],
    source: UpdateSource,
    tag: &str,
) -> Option<&'a ReleaseAsset> {
    assets.iter().find(|a| {
        a.name == CHECKSUM_ASSET_NAME
            && a.size <= MAX_CHECKSUM_BYTES
            && validate_asset_url(&a.browser_download_url, source, tag, CHECKSUM_ASSET_NAME).is_ok()
    })
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// 解析校验文件内容，取指定资产的 SHA-256（小写 hex）。
/// 支持 `sha256sum` 格式（`<hex>  <文件名>` / `<hex> *<文件名>`，
/// 文件名可带路径只比对 basename）与单资产文件（只有一行 hex）。
/// 找不到该资产或格式非法返回 None（调用方据此拒绝自动安装）。
pub fn parse_checksum_for_asset(text: &str, asset_name: &str) -> Option<String> {
    let mut lone_hex: Option<String> = None;
    let mut entries = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hex) = parts.next() else { continue };
        if !is_sha256_hex(hex) {
            continue;
        }
        entries += 1;
        match parts.next() {
            None => lone_hex = Some(hex.to_ascii_lowercase()),
            Some(name) => {
                let name = name.trim_start_matches('*');
                let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
                if base.eq_ignore_ascii_case(asset_name) {
                    return Some(hex.to_ascii_lowercase());
                }
            }
        }
    }
    // 只有一条且不带文件名时，才当作单资产校验文件
    if entries == 1 {
        lone_hex
    } else {
        None
    }
}

/// Tag 必须是正式版本形态 `vX.Y.Z` 或 `vX.Y.Z.W`（纯数字段）。
fn is_release_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('.').collect();
    (parts.len() == 3 || parts.len() == 4)
        && parts
            .iter()
            .all(|seg| !seg.is_empty() && seg.chars().all(|ch| ch.is_ascii_digit()))
}

/// 把某来源的 Release 信息评估为检查结果 + 待下载更新（纯逻辑，可单测）。
/// latest <= 当前版本一律报 up_to_date，绝不提示降级；资产与校验清单
/// 必须同源同 Tag 精确绑定且不重名，否则拒绝自动安装。
pub fn evaluate_release(
    release: &ReleaseInfo,
    current_version: &str,
    source: UpdateSource,
) -> (UpdateCheckResult, Option<PendingReleaseUpdate>) {
    let mut result = base_result("up_to_date");
    result.current_version = current_version.to_string();
    result.source = Some(source.as_str().to_string());
    if release.draft || release.prerelease {
        result.reason = Some("最新 Release 为草稿/预发布，已忽略".to_string());
        return (result, None);
    }
    if !is_release_tag(&release.tag_name) {
        result.status = "no_release".to_string();
        result.reason = Some(format!(
            "最新 Release 标签 {} 不是正式版本号，已忽略",
            release.tag_name
        ));
        return (result, None);
    }
    let Some(latest) = normalize_tag_version(&release.tag_name) else {
        result.status = "no_release".to_string();
        result.reason = Some(format!(
            "最新 Release 标签 {} 不是正式版本号，已忽略",
            release.tag_name
        ));
        return (result, None);
    };
    result.latest_version = Some(latest.clone());
    result.release_name = Some(truncate_chars(
        if release.name.trim().is_empty() {
            &release.tag_name
        } else {
            &release.name
        },
        200,
    ));
    if !release.body.trim().is_empty() {
        result.release_notes = Some(truncate_chars(release.body.trim(), 2000));
    }
    if validate_source_update_url(&release.html_url, source).is_ok() {
        result.html_url = Some(release.html_url.clone());
    }
    if !is_newer_version(current_version, &latest) {
        return (result, None);
    }
    result.status = "update_available".to_string();
    let Some((asset, kind)) = select_update_asset(&release.assets, source, &release.tag_name)
    else {
        result.reason = Some(format!(
            "新版 Release 没有可用的 {BARE_EXE_ASSET_NAME} / {} 资产，请到仓库 Release 页手动下载",
            installer_asset_name(&latest)
        ));
        return (result, None);
    };
    result.asset_name = Some(asset.name.clone());
    result.asset_size = Some(asset.size);
    result.asset_kind = Some(kind);
    let Some(checksum) = select_checksum_asset(&release.assets, source, &release.tag_name) else {
        result.reason = Some(format!(
            "新版 Release 未附带同源同版本的 {CHECKSUM_ASSET_NAME} 校验文件，拒绝自动安装，请手动下载"
        ));
        return (result, None);
    };
    // 同名资产出现多次时无法确定哪份是真品，拒绝自动安装
    let dup = |name: &str| release.assets.iter().filter(|a| a.name == name).count() > 1;
    if dup(&asset.name) || dup(CHECKSUM_ASSET_NAME) {
        result.reason = Some("新版 Release 存在同名重复资产，拒绝自动安装，请手动下载".to_string());
        return (result, None);
    }
    result.can_auto_install = true;
    let pending = PendingReleaseUpdate {
        source,
        tag: release.tag_name.clone(),
        version: latest,
        asset: asset.clone(),
        asset_kind: kind,
        checksum_asset: checksum.clone(),
    };
    (result, Some(pending))
}

fn truncate_chars(raw: &str, max: usize) -> String {
    let mut out: String = raw.chars().take(max).collect();
    if raw.chars().count() > max {
        out.push('…');
    }
    out
}

// ---------------------------------------------------------------------------
// PE 版本资源校验（RT_VERSION / VS_FIXEDFILEINFO，裸 exe 与安装包都查）
// ---------------------------------------------------------------------------

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// 严格校验 PE 文件头及内嵌 RT_VERSION 文件版本号与目标版本精确一致。
/// 无版本资源、资源表损坏、架构非法或版本不符一律拒绝（不做全文件
/// 签名扫描，避免 NSIS 压缩载荷里的偶然命中冒充版本资源）。
pub fn verify_pe_bytes_version(data: &[u8], expected: (u64, u64, u64, u64)) -> Result<()> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return Err(anyhow!("更新包不是有效的 Windows 可执行文件（缺少 MZ 头）"));
    }
    let pe_offset = read_u32_le(data, 0x3C).ok_or_else(|| anyhow!("PE 头偏移无效"))? as usize;
    if pe_offset < 64 || data.get(pe_offset..pe_offset.saturating_add(4)) != Some(b"PE\0\0") {
        return Err(anyhow!("更新包不是有效的 Windows PE 文件（缺少 PE 签名）"));
    }
    let coff = pe_offset + 4;
    let machine = read_u16_le(data, coff).ok_or_else(|| anyhow!("COFF 头不完整"))?;
    if machine != 0x8664 && machine != 0x014C {
        return Err(anyhow!("不支持的 PE 目标架构: 0x{machine:04x}"));
    }
    let num_sections =
        read_u16_le(data, coff + 2).ok_or_else(|| anyhow!("COFF 节数量缺失"))? as usize;
    if num_sections == 0 || num_sections > 96 {
        return Err(anyhow!("PE 节数量异常"));
    }
    let opt_size =
        read_u16_le(data, coff + 16).ok_or_else(|| anyhow!("COFF 可选头大小缺失"))? as usize;
    let opt = coff + 20;
    let opt_end = opt
        .checked_add(opt_size)
        .ok_or_else(|| anyhow!("PE 可选头溢出"))?;
    if opt_end > data.len() {
        return Err(anyhow!("PE 可选头超出文件边界"));
    }
    let magic = read_u16_le(data, opt).ok_or_else(|| anyhow!("PE 可选头魔数缺失"))?;
    let (data_dir_off, num_rva_off) = match magic {
        0x20B => (opt + 112, opt + 108), // PE32+
        0x10B => (opt + 96, opt + 92),   // PE32
        _ => return Err(anyhow!("不支持的 PE Optional Header 魔数: 0x{magic:04x}")),
    };
    if num_rva_off + 4 > opt_end || data_dir_off + 24 > opt_end {
        return Err(anyhow!("PE 数据目录越界"));
    }
    if read_u32_le(data, num_rva_off).unwrap_or(0) <= 2 {
        return Err(anyhow!("PE 文件缺少资源表（无法校验版本号）"));
    }
    let rsrc_rva = read_u32_le(data, data_dir_off + 16).unwrap_or(0);
    let rsrc_size = read_u32_le(data, data_dir_off + 20).unwrap_or(0);
    if rsrc_rva == 0 || rsrc_size == 0 {
        return Err(anyhow!("PE 文件不包含资源表（缺少版本信息）"));
    }
    // 节表：(virtual_address, virtual_size, raw_offset, raw_size)
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s_off = opt_end + i * 40;
        if s_off + 40 > data.len() {
            return Err(anyhow!("PE 节表越界"));
        }
        sections.push((
            read_u32_le(data, s_off + 12).unwrap_or(0),
            read_u32_le(data, s_off + 8).unwrap_or(0),
            read_u32_le(data, s_off + 20).unwrap_or(0),
            read_u32_le(data, s_off + 16).unwrap_or(0),
        ));
    }
    let rva_to_offset = |rva: u32| -> Option<usize> {
        sections.iter().find_map(|&(vaddr, vsize, roff, rsize)| {
            let delta = rva.checked_sub(vaddr)?;
            if delta < vsize.max(rsize) && delta < rsize {
                roff.checked_add(delta).map(|v| v as usize)
            } else {
                None
            }
        })
    };
    let rsrc_base = rva_to_offset(rsrc_rva).ok_or_else(|| anyhow!("无法映射 PE 资源表文件偏移"))?;
    let dir_entries = |rel: usize| -> Result<Vec<(u32, u32)>> {
        let abs = rsrc_base
            .checked_add(rel)
            .ok_or_else(|| anyhow!("资源目录偏移溢出"))?;
        let named = read_u16_le(data, abs + 12).ok_or_else(|| anyhow!("资源目录越界"))? as usize;
        let ids = read_u16_le(data, abs + 14).ok_or_else(|| anyhow!("资源目录越界"))? as usize;
        let total = named.saturating_add(ids).min(256);
        let mut out = Vec::with_capacity(total);
        for i in 0..total {
            let e = abs + 16 + i * 8;
            out.push((
                read_u32_le(data, e).ok_or_else(|| anyhow!("资源项越界"))?,
                read_u32_le(data, e + 4).ok_or_else(|| anyhow!("资源项越界"))?,
            ));
        }
        Ok(out)
    };
    // RT_VERSION(16) -> 第一项 ID -> 第一项语言 -> 数据项
    let ver_sub = dir_entries(0)?
        .into_iter()
        .find(|(id, off)| *id == 16 && off & 0x8000_0000 != 0)
        .map(|(_, off)| (off & 0x7FFF_FFFF) as usize)
        .ok_or_else(|| anyhow!("PE 文件缺少 RT_VERSION 版本资源"))?;
    let lang_sub = dir_entries(ver_sub)?
        .into_iter()
        .find(|(_, off)| off & 0x8000_0000 != 0)
        .map(|(_, off)| (off & 0x7FFF_FFFF) as usize)
        .ok_or_else(|| anyhow!("RT_VERSION 资源条目缺失"))?;
    let data_entry_rel = dir_entries(lang_sub)?
        .into_iter()
        .find(|(_, off)| off & 0x8000_0000 == 0)
        .map(|(_, off)| off as usize)
        .ok_or_else(|| anyhow!("RT_VERSION 语言条目缺失"))?;
    let de = rsrc_base
        .checked_add(data_entry_rel)
        .ok_or_else(|| anyhow!("资源数据项偏移溢出"))?;
    let ver_rva = read_u32_le(data, de).ok_or_else(|| anyhow!("版本资源 RVA 缺失"))?;
    let ver_len = read_u32_le(data, de + 4).ok_or_else(|| anyhow!("版本资源长度缺失"))? as usize;
    if !(52..=1024 * 1024).contains(&ver_len) {
        return Err(anyhow!("版本资源长度异常"));
    }
    let ver_off = rva_to_offset(ver_rva).ok_or_else(|| anyhow!("无法映射版本资源文件偏移"))?;
    let ver_end = ver_off
        .checked_add(ver_len)
        .ok_or_else(|| anyhow!("版本资源范围溢出"))?;
    let blob = data
        .get(ver_off..ver_end)
        .ok_or_else(|| anyhow!("版本资源超出文件边界"))?;
    // VS_VERSION_INFO 块内 4 字节对齐扫描 VS_FIXEDFILEINFO 签名
    let mut actual = None;
    let mut off = 0usize;
    while off + 52 <= blob.len() {
        if read_u32_le(blob, off) == Some(0xFEEF_04BD) {
            let ms = read_u32_le(blob, off + 8).unwrap_or(0);
            let ls = read_u32_le(blob, off + 12).unwrap_or(0);
            actual = Some((
                (ms >> 16) as u64,
                (ms & 0xFFFF) as u64,
                (ls >> 16) as u64,
                (ls & 0xFFFF) as u64,
            ));
            break;
        }
        off += 4;
    }
    let actual = actual.ok_or_else(|| anyhow!("PE 版本资源中未找到 VS_FIXEDFILEINFO"))?;
    if actual != expected {
        return Err(anyhow!(
            "更新包实际版本 {}.{}.{}.{} 与目标版本 {}.{}.{}.{} 不一致，已取消更新",
            actual.0,
            actual.1,
            actual.2,
            actual.3,
            expected.0,
            expected.1,
            expected.2,
            expected.3
        ));
    }
    Ok(())
}

/// 校验已下载文件 PE 格式 + 版本资源与目标版本精确一致（裸 exe 与安装包都查）。
pub fn verify_pe_file_version(path: &Path, expected_version: &str) -> Result<()> {
    validate_windows_exe(path)?;
    let expected = parse_version(expected_version)
        .ok_or_else(|| anyhow!("无法解析目标版本: {expected_version}"))?;
    let len = fs::metadata(path)?.len();
    if len > MAX_UPDATE_ASSET_BYTES {
        return Err(anyhow!("更新文件超出大小上限"));
    }
    let bytes = fs::read(path)?;
    verify_pe_bytes_version(&bytes, expected)
}

// ---------------------------------------------------------------------------
// HTTP（ureq + rustls/ring + webpki 根证书，免令牌匿名只读 HTTPS 请求）
// ---------------------------------------------------------------------------

fn build_agent(global_timeout: Option<Duration>) -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    let config = ureq::Agent::config_builder()
        .tls_config(tls)
        // 状态码与重定向都由本模块处理：重定向逐跳复检主机/分发路径
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(global_timeout)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_recv_response(Some(Duration::from_secs(15)))
        // 下载时单次读停滞上限，防连接挂死；总时长不设限（大文件慢网）
        .timeout_per_read(Some(Duration::from_secs(30)))
        .user_agent(concat!("LanBridge/", env!("CARGO_PKG_VERSION")))
        .build();
    ureq::Agent::new_with_config(config)
}

struct HttpResponse {
    status: u16,
    body: ureq::Body,
}

/// 匿名 GET 并手动跟随重定向：初始地址按来源下载白名单校验，
/// 每一跳重定向按同一来源的逐跳白名单复检（禁止跨源跳转）。
fn http_get(
    agent: &ureq::Agent,
    url: &str,
    accept: &str,
    source: UpdateSource,
) -> Result<HttpResponse> {
    validate_source_download_url(url, source)?;
    let mut current = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let resp = agent
            .get(&current)
            .header("Accept", accept)
            .call()
            .map_err(|e| anyhow!("请求更新服务器失败: {e}"))?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let location = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow!("更新服务器重定向缺少 Location"))?
                .to_string();
            current = resolve_redirect(&current, &location)?;
            validate_redirect_url(&current, source)?;
            continue;
        }
        return Ok(HttpResponse {
            status,
            body: resp.into_body(),
        });
    }
    Err(anyhow!("更新服务器重定向次数过多"))
}

/// 解析重定向目标：只接受绝对 HTTPS 地址或同主机绝对路径
/// （拒绝协议相对 `//host` 与相对路径），解析后仍要过逐跳白名单。
fn resolve_redirect(current: &str, location: &str) -> Result<String> {
    if location.starts_with("https://") {
        return Ok(location.to_string());
    }
    if location.starts_with('/') && !location.starts_with("//") {
        let rest = current
            .strip_prefix("https://")
            .ok_or_else(|| anyhow!("当前更新地址不合法"))?;
        let authority = rest.split('/').next().unwrap_or(rest);
        return Ok(format!("https://{authority}{location}"));
    }
    Err(anyhow!("更新服务器重定向目标不合法，已拒绝"))
}

fn read_body_limited(body: ureq::Body, limit: u64) -> Result<Vec<u8>> {
    let mut reader = body.into_reader().take(limit + 1);
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| anyhow!("读取更新服务器响应失败: {e}"))?;
    if buf.len() as u64 > limit {
        return Err(anyhow!("更新服务器响应过大，已拒绝"));
    }
    Ok(buf)
}

/// 拉取单个来源的 latest.json：Ok(Some)=有清单，Ok(None)=404 暂无发布，
/// Err=网络/解析失败（调用方据此决定是否只用另一源）。
fn fetch_latest_from_source(
    agent: &ureq::Agent,
    source: UpdateSource,
) -> Result<Option<ReleaseInfo>, String> {
    let resp = http_get(agent, source.latest_url(), "application/json", source)
        .map_err(|e| format!("{e:#}"))?;
    match resp.status {
        200 => {
            let bytes = read_body_limited(resp.body, MAX_RELEASE_JSON_BYTES)
                .map_err(|e| format!("{e:#}"))?;
            let release: ReleaseInfo = serde_json::from_slice(&bytes)
                .context("解析 Release 信息失败")
                .map_err(|e| format!("{e:#}"))?;
            Ok(Some(release))
        }
        404 => Ok(None),
        other => Err(format!("服务器返回 HTTP {other}")),
    }
}

/// 在已评估的候选（按 GitHub、Gitea 顺序传入）中选优：版本高者胜，
/// 同版可自动安装者胜，再同则靠前者（GitHub）胜。纯逻辑，可单测。
pub fn choose_evaluated(
    candidates: Vec<(UpdateCheckResult, Option<PendingReleaseUpdate>)>,
) -> Option<(UpdateCheckResult, Option<PendingReleaseUpdate>)> {
    let key = |r: &UpdateCheckResult| {
        (
            r.latest_version
                .as_deref()
                .and_then(parse_version)
                .unwrap_or((0, 0, 0, 0)),
            r.can_auto_install,
        )
    };
    let mut best: Option<(UpdateCheckResult, Option<PendingReleaseUpdate>)> = None;
    for cand in candidates {
        let replace = match &best {
            None => true,
            Some((best_result, _)) => key(&cand.0) > key(best_result),
        };
        if replace {
            best = Some(cand);
        }
    }
    best
}

/// 双源匿名检查最新 Release：GitHub 主源 + Gitea 兜底源都拉取，
/// 取版本更高者（同版优先 GitHub）；一源 404/失败时用另一源，
/// 两源都 404 报 no_release，两源都失败才报错。阻塞调用，
/// 命令层放 spawn_blocking。
pub fn check_latest_release() -> Result<(UpdateCheckResult, Option<PendingReleaseUpdate>)> {
    let agent = build_agent(Some(Duration::from_secs(20)));
    let github = fetch_latest_from_source(&agent, UpdateSource::GitHub);
    let gitea = fetch_latest_from_source(&agent, UpdateSource::Gitea);

    let mut candidates = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    let mut not_found = 0usize;
    for (source, fetched) in [(UpdateSource::GitHub, github), (UpdateSource::Gitea, gitea)] {
        match fetched {
            Ok(Some(release)) => candidates.push(evaluate_release(&release, APP_VERSION, source)),
            Ok(None) => not_found += 1,
            Err(msg) => failures.push(format!("{} 源（{msg}）", source.label())),
        }
    }

    if let Some((mut result, pending)) = choose_evaluated(candidates) {
        if !failures.is_empty() {
            let note = format!(
                "另一更新源暂时不可达（{}），已按可用源判断",
                failures.join("；")
            );
            result.reason = Some(match result.reason {
                Some(existing) => format!("{existing}；{note}"),
                None => note,
            });
        }
        return Ok((result, pending));
    }
    if not_found == 2 {
        let mut result = base_result("no_release");
        result.reason = Some("暂无已发布的公开更新包".to_string());
        return Ok((result, None));
    }
    Err(anyhow!("检查更新失败：{}", failures.join("；")))
}

/// 下载待更新资产到暂存目录并完成全部校验后才返回文件路径：
/// 先下校验文件取期望哈希（无/对不上资产直接拒绝，不下大文件），
/// 再流式下载资产（大小上限 + 进度回调），最后核对 SHA-256，
/// 裸 exe 与安装包都过 PE 版本资源校验。任一失败删除半成品，
/// 调用方可重试。阻塞调用，命令层放 spawn_blocking。
pub fn download_pending_update(
    data_dir: &Path,
    pending: &PendingReleaseUpdate,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<(PathBuf, String)> {
    ensure_not_downgrade(APP_VERSION, &pending.version)?;
    if !is_newer_version(APP_VERSION, &pending.version) {
        return Err(anyhow!(
            "最新版本 {} 不高于当前版本 {APP_VERSION}，无需更新",
            pending.version
        ));
    }
    // 下载前复检同源同 Tag 精确绑定（pending 只存后端，此为纵深防御）
    validate_asset_url(
        &pending.asset.browser_download_url,
        pending.source,
        &pending.tag,
        &pending.asset.name,
    )?;
    validate_asset_url(
        &pending.checksum_asset.browser_download_url,
        pending.source,
        &pending.tag,
        CHECKSUM_ASSET_NAME,
    )?;
    if pending.checksum_asset.name != CHECKSUM_ASSET_NAME {
        return Err(anyhow!("校验文件资产名不合法，已拒绝自动安装"));
    }
    let agent = build_agent(None);

    // 1. 校验文件先行：拿不到期望哈希就拒绝自动安装
    let checksum_resp = http_get(
        &agent,
        &pending.checksum_asset.browser_download_url,
        "application/octet-stream",
        pending.source,
    )?;
    if checksum_resp.status != 200 {
        return Err(anyhow!(
            "下载校验文件失败：服务器返回 HTTP {}，已拒绝自动安装，请手动下载",
            checksum_resp.status
        ));
    }
    let checksum_bytes = read_body_limited(checksum_resp.body, MAX_CHECKSUM_BYTES)?;
    let checksum_text = String::from_utf8_lossy(&checksum_bytes);
    let expected_sha =
        parse_checksum_for_asset(&checksum_text, &pending.asset.name).ok_or_else(|| {
            anyhow!(
                "校验文件中没有资产 {} 的 SHA-256，已拒绝自动安装，请手动下载",
                pending.asset.name
            )
        })?;

    // 2. 流式下载资产到 .part，超限/中断都删半成品
    let staging_dir = data_dir.join("update-staging");
    fs::create_dir_all(&staging_dir)?;
    let final_path = staging_dir.join(&pending.asset.name);
    let part_path = staging_dir.join(format!("{}.part", pending.asset.name));
    let download_result = (|| -> Result<()> {
        let resp = http_get(
            &agent,
            &pending.asset.browser_download_url,
            "application/octet-stream",
            pending.source,
        )?;
        if resp.status != 200 {
            return Err(anyhow!("下载更新失败：服务器返回 HTTP {}", resp.status));
        }
        let total = resp
            .body
            .content_length()
            .filter(|n| *n > 0)
            .unwrap_or(pending.asset.size);
        if total > MAX_UPDATE_ASSET_BYTES {
            return Err(anyhow!("更新资产超过大小上限，已拒绝下载"));
        }
        let mut reader = resp.body.into_reader();
        let mut file = fs::File::create(&part_path)?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut downloaded: u64 = 0;
        on_progress(0, total);
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| anyhow!("下载更新中断: {e}"))?;
            if n == 0 {
                break;
            }
            downloaded += n as u64;
            if downloaded > MAX_UPDATE_ASSET_BYTES {
                return Err(anyhow!("更新资产超过大小上限，已拒绝下载"));
            }
            file.write_all(&buf[..n])?;
            on_progress(downloaded, total);
        }
        file.flush()?;
        if pending.asset.size > 0 && downloaded != pending.asset.size {
            return Err(anyhow!(
                "更新资产大小不完整（期望 {} 字节，实际 {downloaded} 字节），请重试",
                pending.asset.size
            ));
        }
        Ok(())
    })();
    if let Err(e) = download_result {
        let _ = fs::remove_file(&part_path);
        return Err(e);
    }

    // 3. 校验：SHA-256 必须与校验文件一致；裸 exe 再过 PE/版本校验
    let actual_sha = sha256_file_hex(&part_path)?;
    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        let _ = fs::remove_file(&part_path);
        return Err(anyhow!(
            "更新资产 SHA-256 校验失败（期望 {expected_sha}，实际 {actual_sha}），已拒绝自动安装"
        ));
    }
    // 裸 exe 与安装包都必须过 PE 格式 + 版本资源精确一致校验
    if let Err(e) = verify_pe_file_version(&part_path, &pending.version) {
        let _ = fs::remove_file(&part_path);
        return Err(e);
    }

    if final_path.exists() {
        let _ = fs::remove_file(&final_path);
    }
    fs::rename(&part_path, &final_path).context("保存已校验的更新资产失败")?;
    Ok((final_path, expected_sha))
}

/// 安装前复检已下载文件（防下载后文件被替换）：哈希仍须与
/// 校验文件期望值一致——期望值由调用方在下载时保存并传入；
/// 裸 exe 与安装包都另过 PE 格式 + 版本资源精确一致校验。
/// 只认后端保存的 pending（来源/Tag/资产名绑定一并复检）。
pub fn verify_downloaded_update(
    path: &Path,
    pending: &PendingReleaseUpdate,
    expected_sha: &str,
) -> Result<()> {
    ensure_not_downgrade(APP_VERSION, &pending.version)?;
    validate_asset_url(
        &pending.asset.browser_download_url,
        pending.source,
        &pending.tag,
        &pending.asset.name,
    )?;
    validate_asset_url(
        &pending.checksum_asset.browser_download_url,
        pending.source,
        &pending.tag,
        CHECKSUM_ASSET_NAME,
    )?;
    let actual_sha = sha256_file_hex(path)?;
    if !actual_sha.eq_ignore_ascii_case(expected_sha) {
        return Err(anyhow!("已下载更新文件 SHA-256 复检失败，已取消安装"));
    }
    verify_pe_file_version(path, &pending.version)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset_github(name: &str, size: u64, tag: &str) -> ReleaseAsset {
        ReleaseAsset {
            name: name.to_string(),
            browser_download_url: format!(
                "https://github.com/qianxiaer/lan-bridge/releases/download/{tag}/{name}"
            ),
            size,
        }
    }

    fn asset_gitea(name: &str, size: u64, tag: &str) -> ReleaseAsset {
        ReleaseAsset {
            name: name.to_string(),
            browser_download_url: format!(
                "https://git.askzhao.site/dl/personal/lan-bridge/{tag}/{name}"
            ),
            size,
        }
    }

    fn asset(name: &str, size: u64) -> ReleaseAsset {
        asset_gitea(name, size, "v9.9.9")
    }

    fn release(tag: &str, assets: Vec<ReleaseAsset>) -> ReleaseInfo {
        ReleaseInfo {
            tag_name: tag.to_string(),
            name: format!("LanBridge {tag}"),
            body: "说明".to_string(),
            html_url: format!("https://git.askzhao.site/personal/lan-bridge/releases/tag/{tag}"),
            draft: false,
            prerelease: false,
            assets,
        }
    }

    fn release_github(tag: &str, assets: Vec<ReleaseAsset>) -> ReleaseInfo {
        ReleaseInfo {
            html_url: format!("https://github.com/qianxiaer/lan-bridge/releases/tag/{tag}"),
            ..release(tag, assets)
        }
    }

    /// 构造带 RT_VERSION 版本资源的最小 PE32+（版本为 major.minor.patch.build）。
    fn fake_pe_with_version(major: u32, minor: u32, patch: u32, build: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 0x200 + 88 + 64];
        buf[0] = b'M';
        buf[1] = b'Z';
        let pe = 0x80usize;
        buf[0x3C..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
        buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // machine
        buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // num_sections
        buf[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // opt_size
        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // num_rva
                                                                         // 资源表目录项（index 2）：RVA 0x1000，大小 88+64
        buf[opt + 112 + 16..opt + 112 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 112 + 20..opt + 112 + 24].copy_from_slice(&152u32.to_le_bytes());
        // 节表：vsize=152, vaddr=0x1000, rsize=152, roff=0x200
        let sec = opt + 240;
        buf[sec + 8..sec + 12].copy_from_slice(&152u32.to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&152u32.to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        // 资源目录：root(0) -> RT_VERSION -> name dir(24) -> lang dir(48) -> data entry(72)
        let r = 0x200usize;
        let put_entry = |buf: &mut Vec<u8>, dir_rel: usize, id: u32, off: u32| {
            buf[r + dir_rel + 14..r + dir_rel + 16].copy_from_slice(&1u16.to_le_bytes());
            buf[r + dir_rel + 16..r + dir_rel + 20].copy_from_slice(&id.to_le_bytes());
            buf[r + dir_rel + 20..r + dir_rel + 24].copy_from_slice(&off.to_le_bytes());
        };
        put_entry(&mut buf, 0, 16, 0x8000_0000 | 24);
        put_entry(&mut buf, 24, 1, 0x8000_0000 | 48);
        put_entry(&mut buf, 48, 0x409, 72);
        // 数据项：版本 blob 在资源偏移 88，长度 64
        buf[r + 72..r + 76].copy_from_slice(&(0x1000u32 + 88).to_le_bytes());
        buf[r + 76..r + 80].copy_from_slice(&64u32.to_le_bytes());
        // VS_FIXEDFILEINFO：签名 + strucVersion + fileVersionMS/LS
        let blob = r + 88;
        buf[blob..blob + 4].copy_from_slice(&0xFEEF04BDu32.to_le_bytes());
        buf[blob + 4..blob + 8].copy_from_slice(&0x00010000u32.to_le_bytes());
        buf[blob + 8..blob + 12].copy_from_slice(&((major << 16) | minor).to_le_bytes());
        buf[blob + 12..blob + 16].copy_from_slice(&((patch << 16) | build).to_le_bytes());
        buf
    }

    #[test]
    fn tag_normalization_and_newer_check() {
        assert_eq!(normalize_tag_version("v0.3.0").as_deref(), Some("0.3.0"));
        assert_eq!(normalize_tag_version("1.2").as_deref(), Some("1.2.0"));
        assert_eq!(
            normalize_tag_version("v1.2.3.4").as_deref(),
            Some("1.2.3.4")
        );
        assert_eq!(normalize_tag_version("v1.2.3-beta"), None);
        assert_eq!(normalize_tag_version("nightly"), None);
        assert!(is_newer_version("0.2.0", "0.3.0"));
        assert!(!is_newer_version("0.2.0", "0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"), "降级不得算更新");
        assert!(is_release_tag("v0.2.7"));
        assert!(is_release_tag("v1.2.3.4"));
        assert!(!is_release_tag("0.2.7"));
        assert!(!is_release_tag("v0.2"));
        assert!(!is_release_tag("v0.2.7-beta"));
    }

    #[test]
    fn update_url_allowlist_dual_source() {
        // 两源入口与资产
        assert!(validate_download_url(UPDATE_API_LATEST).is_ok());
        assert!(validate_download_url(UPDATE_API_LATEST_GITEA).is_ok());
        assert!(validate_download_url(
            "https://github.com/qianxiaer/lan-bridge/releases/download/v0.2.7/lan-bridge-app.exe"
        )
        .is_ok());
        assert!(validate_download_url(
            "https://git.askzhao.site/dl/personal/lan-bridge/v0.2.7/lan-bridge-app.exe"
        )
        .is_ok());
        assert!(
            validate_update_url("https://github.com/qianxiaer/lan-bridge/releases/tag/v0.2.7")
                .is_ok()
        );
        assert!(validate_update_url(
            "https://git.askzhao.site/personal/lan-bridge/releases/tag/v0.2.7"
        )
        .is_ok());
        for bad in [
            "https://github.com/qianxiaer/other/releases/download/v1/a.exe",
            "https://github.com/other/lan-bridge/releases/download/v1/a.exe",
            "https://github.com/qianxiaer/lan-bridge/releases/latest/download/other.json",
            "https://github.com/qianxiaer/lan-bridge/releases/download/v1/../a.exe",
            "https://github.com/qianxiaer/lan-bridge/releases/download/v1/%2e%2e/a.exe",
            "https://github.com/qianxiaer/lan-bridge/releases/download/v1/a.exe?x=1",
            "http://github.com/qianxiaer/lan-bridge/releases/download/v1/a.exe",
            "https://user@github.com/qianxiaer/lan-bridge/releases/download/v1/a.exe",
            "https://github.com:8443/qianxiaer/lan-bridge/releases/download/v1/a.exe",
            "https://github.com.evil.example/qianxiaer/lan-bridge/releases/download/v1/a.exe",
            "https://git.askzhao.site/api/v1/repos/personal/lan-bridge/releases/latest",
            "https://git.askzhao.site/personal/lan-bridge/releases/download/v1/a.exe",
            "https://git.askzhao.site/dl/other/repo/v1/a.exe",
            "https://evil.example/dl/personal/lan-bridge/v1/a.exe",
        ] {
            assert!(validate_download_url(bad).is_err(), "{bad} 应被拒绝");
        }
        // 来源收窄：GitHub 地址不算 Gitea 源，反之亦然
        assert!(validate_source_download_url(UPDATE_API_LATEST, UpdateSource::Gitea).is_err());
        assert!(
            validate_source_download_url(UPDATE_API_LATEST_GITEA, UpdateSource::GitHub).is_err()
        );
    }

    #[test]
    fn asset_url_exact_binding() {
        let gh =
            "https://github.com/qianxiaer/lan-bridge/releases/download/v0.2.7/lan-bridge-app.exe";
        assert!(
            validate_asset_url(gh, UpdateSource::GitHub, "v0.2.7", BARE_EXE_ASSET_NAME).is_ok()
        );
        // 跨源、跨 Tag、错文件名一律拒绝
        assert!(
            validate_asset_url(gh, UpdateSource::Gitea, "v0.2.7", BARE_EXE_ASSET_NAME).is_err()
        );
        assert!(
            validate_asset_url(gh, UpdateSource::GitHub, "v0.2.6", BARE_EXE_ASSET_NAME).is_err()
        );
        assert!(
            validate_asset_url(gh, UpdateSource::GitHub, "v0.2.7", CHECKSUM_ASSET_NAME).is_err()
        );
        let gt = "https://git.askzhao.site/dl/personal/lan-bridge/v0.2.7/SHA256SUMS.txt";
        assert!(validate_asset_url(gt, UpdateSource::Gitea, "v0.2.7", CHECKSUM_ASSET_NAME).is_ok());
    }

    #[test]
    fn redirect_allowlist_per_source() {
        // GitHub 源：本仓库下载前缀 + 签名资产域名（带查询）放行
        assert!(validate_redirect_url(
            "https://github.com/qianxiaer/lan-bridge/releases/download/v0.2.7/latest.json",
            UpdateSource::GitHub
        )
        .is_ok());
        assert!(validate_redirect_url(
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/abc?sig=xyz%2F123",
            UpdateSource::GitHub
        )
        .is_ok());
        assert!(validate_redirect_url(
            "https://objects.githubusercontent.com/github-production-release-asset/1/abc?sig=xyz",
            UpdateSource::GitHub
        )
        .is_ok());
        // GitHub 源不放行 Gitea/外站/锚点/穿越
        for bad in [
            "https://git.askzhao.site/dl/personal/lan-bridge/v0.2.7/a.exe",
            "https://evil.example/a.exe",
            "https://release-assets.githubusercontent.com.evil.example/a?sig=x",
            "https://release-assets.githubusercontent.com/a#frag",
            "https://release-assets.githubusercontent.com/../a?sig=x",
            "http://objects.githubusercontent.com/a?sig=x",
        ] {
            assert!(
                validate_redirect_url(bad, UpdateSource::GitHub).is_err(),
                "{bad} 应被拒绝"
            );
        }
        // Gitea 源只放行本仓库分发，不放行 GitHub 资产域名
        assert!(validate_redirect_url(
            "https://git.askzhao.site/dl/personal/lan-bridge/v0.2.7/a.exe",
            UpdateSource::Gitea
        )
        .is_ok());
        assert!(validate_redirect_url(
            "https://objects.githubusercontent.com/a?sig=x",
            UpdateSource::Gitea
        )
        .is_err());
        // 重定向解析：协议相对与相对路径拒绝
        assert!(resolve_redirect(UPDATE_API_LATEST, "//evil.example/a").is_err());
        assert!(resolve_redirect(UPDATE_API_LATEST, "relative/a").is_err());
        assert_eq!(
            resolve_redirect(UPDATE_API_LATEST_GITEA, "/dl/personal/lan-bridge/v1/a.exe").unwrap(),
            "https://git.askzhao.site/dl/personal/lan-bridge/v1/a.exe"
        );
    }

    #[test]
    fn asset_selection_exact_names_and_binding() {
        let assets = vec![
            asset_github("LanBridge_9.9.9_x64-setup.exe", 10, "v9.9.9"),
            asset_github("lan-bridge-app.exe", 10, "v9.9.9"),
            asset_github("SHA256SUMS.txt", 100, "v9.9.9"),
        ];
        let (picked, kind) = select_update_asset(&assets, UpdateSource::GitHub, "v9.9.9").unwrap();
        assert_eq!(picked.name, "lan-bridge-app.exe");
        assert_eq!(kind, UpdateAssetKind::BareExe);

        // 只有当前版本安装包时选安装包；旧版安装包/msi/杂 exe 不选
        let installer_only = vec![asset_github("LanBridge_9.9.9_x64-setup.exe", 10, "v9.9.9")];
        let (picked, kind) =
            select_update_asset(&installer_only, UpdateSource::GitHub, "v9.9.9").unwrap();
        assert_eq!(picked.name, "LanBridge_9.9.9_x64-setup.exe");
        assert_eq!(kind, UpdateAssetKind::Installer);
        for stray in [
            "LanBridge_9.9.8_x64-setup.exe",
            "LanBridge_9.9.9_x64.msi",
            "other.exe",
            "setup.exe",
        ] {
            let v = vec![asset_github(stray, 10, "v9.9.9")];
            assert!(
                select_update_asset(&v, UpdateSource::GitHub, "v9.9.9").is_none(),
                "{stray} 不应被选"
            );
        }
        // 跨源/跨 Tag 资产不选
        let cross = vec![asset_gitea("lan-bridge-app.exe", 10, "v9.9.9")];
        assert!(select_update_asset(&cross, UpdateSource::GitHub, "v9.9.9").is_none());
        let old_tag = vec![asset_github("lan-bridge-app.exe", 10, "v9.9.8")];
        assert!(select_update_asset(&old_tag, UpdateSource::GitHub, "v9.9.9").is_none());
        // 超限不选
        let big = vec![asset_github(
            "lan-bridge-app.exe",
            MAX_UPDATE_ASSET_BYTES + 1,
            "v9.9.9",
        )];
        assert!(select_update_asset(&big, UpdateSource::GitHub, "v9.9.9").is_none());
    }

    #[test]
    fn checksum_selection_and_parsing() {
        let assets = vec![
            asset("lan-bridge-app.exe", 10),
            asset("lan-bridge-app.exe.sha256", 100),
            asset("SHA256SUMS.txt", 100),
        ];
        assert_eq!(
            select_checksum_asset(&assets, UpdateSource::Gitea, "v9.9.9")
                .unwrap()
                .name,
            "SHA256SUMS.txt"
        );
        // 只有单资产 .sha256 时不再接受（只认 SHA256SUMS.txt）
        assert!(select_checksum_asset(&assets[..2], UpdateSource::Gitea, "v9.9.9").is_none());
        // 跨 Tag 校验清单不选
        let cross = vec![asset_gitea("SHA256SUMS.txt", 100, "v9.9.8")];
        assert!(select_checksum_asset(&cross, UpdateSource::Gitea, "v9.9.9").is_none());

        let hex_a = "a".repeat(64);
        let hex_b = "B".repeat(64);
        let sums = format!("{hex_a}  other.exe\n{hex_b} *dist/lan-bridge-app.exe\n");
        assert_eq!(
            parse_checksum_for_asset(&sums, "lan-bridge-app.exe").as_deref(),
            Some("b".repeat(64).as_str())
        );
        assert_eq!(parse_checksum_for_asset(&sums, "missing.exe"), None);
        assert_eq!(
            parse_checksum_for_asset(&format!("{hex_a}\n"), "lan-bridge-app.exe").as_deref(),
            Some(hex_a.as_str())
        );
        assert_eq!(
            parse_checksum_for_asset(&format!("{hex_a}\n{hex_b}\n"), "lan-bridge-app.exe"),
            None
        );
        assert_eq!(parse_checksum_for_asset("not a checksum", "a.exe"), None);
    }

    #[test]
    fn evaluate_release_gates() {
        let full_gh = vec![
            asset_github("lan-bridge-app.exe", 10, "v9.9.9"),
            asset_github("SHA256SUMS.txt", 100, "v9.9.9"),
        ];
        // GitHub 源有新版 + 资产 + 校验文件：可自动安装，pending 绑定来源/Tag
        let (r, pending) = evaluate_release(
            &release_github("v9.9.9", full_gh.clone()),
            "0.2.0",
            UpdateSource::GitHub,
        );
        assert_eq!(r.status, "update_available");
        assert!(r.can_auto_install);
        assert_eq!(r.source.as_deref(), Some("github"));
        let pending = pending.unwrap();
        assert_eq!(pending.source, UpdateSource::GitHub);
        assert_eq!(pending.tag, "v9.9.9");
        assert_eq!(pending.version, "9.9.9");

        // Gitea 源同理
        let full_gt = vec![
            asset("lan-bridge-app.exe", 10),
            asset("SHA256SUMS.txt", 100),
        ];
        let (r, pending) =
            evaluate_release(&release("v9.9.9", full_gt), "0.2.0", UpdateSource::Gitea);
        assert!(r.can_auto_install);
        assert_eq!(r.source.as_deref(), Some("gitea"));
        assert_eq!(pending.unwrap().source, UpdateSource::Gitea);

        // 资产在另一源（跨源拼接）：拒绝自动安装
        let cross = vec![
            asset_gitea("lan-bridge-app.exe", 10, "v9.9.9"),
            asset_github("SHA256SUMS.txt", 100, "v9.9.9"),
        ];
        let (r, pending) = evaluate_release(
            &release_github("v9.9.9", cross),
            "0.2.0",
            UpdateSource::GitHub,
        );
        assert!(!r.can_auto_install);
        assert!(pending.is_none());

        // 同名重复资产：拒绝自动安装
        let dup = vec![
            asset_github("lan-bridge-app.exe", 10, "v9.9.9"),
            asset_github("lan-bridge-app.exe", 10, "v9.9.9"),
            asset_github("SHA256SUMS.txt", 100, "v9.9.9"),
        ];
        let (r, pending) = evaluate_release(
            &release_github("v9.9.9", dup),
            "0.2.0",
            UpdateSource::GitHub,
        );
        assert!(!r.can_auto_install);
        assert!(pending.is_none());

        // 同版/旧版：不提示（禁降级）
        for tag in ["v0.2.0", "v0.1.0"] {
            let assets = vec![
                asset_github("lan-bridge-app.exe", 10, tag),
                asset_github("SHA256SUMS.txt", 100, tag),
            ];
            let (r, pending) =
                evaluate_release(&release_github(tag, assets), "0.2.0", UpdateSource::GitHub);
            assert_eq!(r.status, "up_to_date", "{tag}");
            assert!(pending.is_none());
        }

        // 无校验文件：提示更新但拒绝自动安装
        let (r, pending) = evaluate_release(
            &release_github(
                "v9.9.9",
                vec![asset_github("lan-bridge-app.exe", 10, "v9.9.9")],
            ),
            "0.2.0",
            UpdateSource::GitHub,
        );
        assert_eq!(r.status, "update_available");
        assert!(!r.can_auto_install);
        assert!(pending.is_none());
        assert!(r.reason.unwrap().contains("SHA256SUMS"));

        // 无资产：同上
        let (r, pending) = evaluate_release(
            &release_github("v9.9.9", vec![]),
            "0.2.0",
            UpdateSource::GitHub,
        );
        assert!(!r.can_auto_install);
        assert!(pending.is_none());

        // 草稿/预发布/非正式 Tag 忽略
        let mut draft = release_github("v9.9.9", full_gh);
        draft.prerelease = true;
        let (r, pending) = evaluate_release(&draft, "0.2.0", UpdateSource::GitHub);
        assert_eq!(r.status, "up_to_date");
        assert!(pending.is_none());
        let (r, _) = evaluate_release(
            &release_github("nightly", vec![]),
            "0.2.0",
            UpdateSource::GitHub,
        );
        assert_eq!(r.status, "no_release");
    }

    #[test]
    fn choose_evaluated_prefers_higher_then_auto_then_github() {
        let mk = |tag: &str, source: UpdateSource, with_sums: bool| {
            let assets = match (source, with_sums) {
                (UpdateSource::GitHub, true) => vec![
                    asset_github("lan-bridge-app.exe", 10, tag),
                    asset_github("SHA256SUMS.txt", 100, tag),
                ],
                (UpdateSource::GitHub, false) => {
                    vec![asset_github("lan-bridge-app.exe", 10, tag)]
                }
                (UpdateSource::Gitea, true) => vec![
                    asset_gitea("lan-bridge-app.exe", 10, tag),
                    asset_gitea("SHA256SUMS.txt", 100, tag),
                ],
                (UpdateSource::Gitea, false) => vec![asset_gitea("lan-bridge-app.exe", 10, tag)],
            };
            let rel = match source {
                UpdateSource::GitHub => release_github(tag, assets),
                UpdateSource::Gitea => release(tag, assets),
            };
            evaluate_release(&rel, "0.2.0", source)
        };
        // 同版都可自动安装：优先 GitHub
        let (r, _) = choose_evaluated(vec![
            mk("v9.9.9", UpdateSource::GitHub, true),
            mk("v9.9.9", UpdateSource::Gitea, true),
        ])
        .unwrap();
        assert_eq!(r.source.as_deref(), Some("github"));
        // Gitea 版本更高：取 Gitea
        let (r, _) = choose_evaluated(vec![
            mk("v9.9.8", UpdateSource::GitHub, true),
            mk("v9.9.9", UpdateSource::Gitea, true),
        ])
        .unwrap();
        assert_eq!(r.source.as_deref(), Some("gitea"));
        assert_eq!(r.latest_version.as_deref(), Some("9.9.9"));
        // 同版 GitHub 不可自动安装、Gitea 可以：取 Gitea
        let (r, p) = choose_evaluated(vec![
            mk("v9.9.9", UpdateSource::GitHub, false),
            mk("v9.9.9", UpdateSource::Gitea, true),
        ])
        .unwrap();
        assert_eq!(r.source.as_deref(), Some("gitea"));
        assert!(p.is_some());
        // 更高版不可自动安装仍胜过低版可自动安装（不偷偷装低版）
        let (r, _) = choose_evaluated(vec![
            mk("v9.9.9", UpdateSource::GitHub, false),
            mk("v9.9.8", UpdateSource::Gitea, true),
        ])
        .unwrap();
        assert_eq!(r.latest_version.as_deref(), Some("9.9.9"));
        assert!(!r.can_auto_install);
    }

    #[test]
    fn pe_version_resource_strict() {
        let good = fake_pe_with_version(0, 2, 7, 0);
        assert!(verify_pe_bytes_version(&good, (0, 2, 7, 0)).is_ok());
        assert!(
            verify_pe_bytes_version(&good, (0, 2, 8, 0)).is_err(),
            "版本不符拒绝"
        );
        assert!(
            verify_pe_bytes_version(&good, (0, 2, 6, 0)).is_err(),
            "降级版本拒绝"
        );
        // 无资源表的最小 PE 头：拒绝（不再放行无版本资源）
        let mut bare = vec![0u8; 128];
        bare[0] = b'M';
        bare[1] = b'Z';
        bare[0x3C] = 0x40;
        bare[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert!(verify_pe_bytes_version(&bare, (0, 2, 7, 0)).is_err());
        assert!(verify_pe_bytes_version(b"not a pe", (0, 2, 7, 0)).is_err());
    }

    #[test]
    fn verify_downloaded_rejects_tampered_and_downgrade() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("lan-bridge-app.exe");
        fs::write(&file, fake_pe_with_version(9, 9, 9, 0)).unwrap();
        let sha = sha256_file_hex(&file).unwrap();
        let pending = PendingReleaseUpdate {
            source: UpdateSource::GitHub,
            tag: "v9.9.9".to_string(),
            version: "9.9.9".to_string(),
            asset: asset_github("lan-bridge-app.exe", 10, "v9.9.9"),
            asset_kind: UpdateAssetKind::BareExe,
            checksum_asset: asset_github("SHA256SUMS.txt", 100, "v9.9.9"),
        };
        assert!(verify_downloaded_update(&file, &pending, &sha).is_ok());
        // 哈希对不上：拒绝
        assert!(verify_downloaded_update(&file, &pending, &"0".repeat(64)).is_err());
        // PE 版本与目标版本不符：拒绝
        let other = tmp.path().join("other.exe");
        fs::write(&other, fake_pe_with_version(9, 9, 8, 0)).unwrap();
        let other_sha = sha256_file_hex(&other).unwrap();
        assert!(verify_downloaded_update(&other, &pending, &other_sha).is_err());
        // 安装包同样查 PE 版本
        let mut installer = pending.clone();
        installer.asset_kind = UpdateAssetKind::Installer;
        installer.asset = asset_github("LanBridge_9.9.9_x64-setup.exe", 10, "v9.9.9");
        assert!(verify_downloaded_update(&file, &installer, &sha).is_ok());
        assert!(verify_downloaded_update(&other, &installer, &other_sha).is_err());
        // pending 资产 URL 被换成另一源：拒绝
        let mut cross = pending.clone();
        cross.asset = asset_gitea("lan-bridge-app.exe", 10, "v9.9.9");
        assert!(verify_downloaded_update(&file, &cross, &sha).is_err());
        // 降级版本：拒绝
        let mut old = pending.clone();
        old.version = "0.0.1".to_string();
        old.tag = "v0.0.1".to_string();
        old.asset = asset_github("lan-bridge-app.exe", 10, "v0.0.1");
        old.checksum_asset = asset_github("SHA256SUMS.txt", 100, "v0.0.1");
        if parse_version(APP_VERSION) != Some((0, 0, 1, 0)) {
            assert!(verify_downloaded_update(&file, &old, &sha).is_err());
        }
    }
}
