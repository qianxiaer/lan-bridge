//! 从自建只读静态发版中心检测/下载更新（与对端推送自更新相互独立）。
//!
//! 安全模型（当前无 Authenticode 签名证书，见 self_update.rs 说明）：
//! 1. 只认写死的本仓库分发路径 `https://git.askzhao.site/dl/personal/lan-bridge/`，
//!    只走 HTTPS、端口仅 443、无 userinfo、拒绝路径穿越（`..`）；
//!    资产 URL、校验文件 URL 与重定向每一跳均过 `validate_download_url`，
//!    仅展示用 `html_url` 允许指向仓库页面 `/personal/lan-bridge/`。
//! 2. 更新端点为 Nginx 托管的只读成品静态分发（Gitea 保持全站登录与仓库私有），
//!    客户端免令牌开箱即检查与下载，不存储也不发送任何 Gitea 令牌。
//! 3. 版本只升不降：最新 Release 版本 <= 当前版本时不提示更新，
//!    下载与替换前再用 `ensure_not_downgrade` 复检。
//! 4. 自动安装必须有 SHA-256 校验文件（`SHA256SUMS.txt` 或
//!    `<资产名>.sha256`）：无校验文件、校验文件里没有该资产、
//!    或哈希对不上，一律拒绝自动安装并提示手动下载。
//!    注意这是哈希校验、**不是**代码签名校验，UI 文案不得声称验签。
//! 5. 下载大小有上限，流式落盘不整文件载入内存；校验通过前
//!    不动当前运行中的程序。

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use lan_bridge_protocol::UpdateOfferMeta;
use serde::{Deserialize, Serialize};

use crate::self_update::{
    ensure_not_downgrade, parse_version, sha256_file_hex, verify_update_package, APP_VERSION,
};

/// 写死的更新来源：只认本仓库的免令牌 HTTPS 分发地址，不接受前端/配置传入其他仓库或地址。
pub const UPDATE_API_LATEST: &str =
    "https://git.askzhao.site/dl/personal/lan-bridge/latest.json";
const UPDATE_HOST: &str = "git.askzhao.site";
const UPDATE_REPO_DL_PREFIX: &str = "/dl/personal/lan-bridge/";
const UPDATE_REPO_WEB_PREFIX: &str = "/personal/lan-bridge/";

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
    /// 是否可一键下载并安装（有资产且有校验文件）
    pub can_auto_install: bool,
    /// 不可自动安装/暂无更新包等原因说明
    pub reason: Option<String>,
}

/// 后端保存的待下载更新（不回传前端的内部字段：下载地址与校验地址）。
#[derive(Debug, Clone)]
pub struct PendingReleaseUpdate {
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
        can_auto_install: false,
        reason: None,
    }
}

fn parse_https_path_only(raw: &str) -> Result<&str> {
    if raw.chars().any(|c| c.is_control() || c == ' ') {
        return Err(anyhow!("更新地址含非法字符，已拒绝"));
    }
    let rest = raw
        .strip_prefix("https://")
        .ok_or_else(|| anyhow!("更新地址不是 HTTPS，已拒绝: {raw}"))?;
    let (authority, path) = match rest.find('/') {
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
    if !host.eq_ignore_ascii_case(UPDATE_HOST) {
        return Err(anyhow!("更新地址主机不是 {UPDATE_HOST}，已拒绝"));
    }
    let path_only = path.split(['?', '#']).next().unwrap_or(path);
    if path_only.contains('\\') || path_only.split('/').any(|seg| seg == "..") {
        return Err(anyhow!("更新地址含非法路径段，已拒绝"));
    }
    Ok(path_only)
}

/// 校验更新展示/跳转相关 URL（如 Release 页 html_url）：
/// 必须 HTTPS、主机写死、无 userinfo、端口 443、无 `..` 路径穿越，
/// 路径在 `/dl/personal/lan-bridge/` 或 `/personal/lan-bridge/` 范围内。
pub fn validate_update_url(raw: &str) -> Result<()> {
    let path_only = parse_https_path_only(raw)?;
    if !path_only.starts_with(UPDATE_REPO_DL_PREFIX)
        && !path_only.starts_with(UPDATE_REPO_WEB_PREFIX)
    {
        return Err(anyhow!("更新地址不在本仓库范围内，已拒绝"));
    }
    Ok(())
}

/// 校验更新下载 URL（latest.json、校验文件、exe/安装包及重定向每一跳）：
/// 严格限定在 `/dl/personal/lan-bridge/` 下。
pub fn validate_download_url(raw: &str) -> Result<()> {
    let path_only = parse_https_path_only(raw)?;
    if !path_only.starts_with(UPDATE_REPO_DL_PREFIX) {
        return Err(anyhow!("更新下载地址不在本仓库分发范围内，已拒绝"));
    }
    Ok(())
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

fn asset_kind(name: &str) -> Option<UpdateAssetKind> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".msi") {
        return Some(UpdateAssetKind::Installer);
    }
    if lower.ends_with(".exe") {
        // 安装程序（NSIS 等）不能拿来热替换当前 exe，必须按安装包处理
        if lower.contains("setup") || lower.contains("installer") || lower.contains("nsis") {
            return Some(UpdateAssetKind::Installer);
        }
        return Some(UpdateAssetKind::BareExe);
    }
    None
}

/// 资产名合法性：单文件名、无路径分隔/穿越、长度有界。
fn validate_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.contains(['/', '\\'])
        && !name.contains("..")
        && !name.chars().any(|c| c.is_control())
}

/// 选择更新资产：优先裸 exe，其次安装包（setup exe / msi）。
/// 只选 URL 通过本仓库免令牌 HTTPS 下载白名单校验、大小在上限内的资产。
pub fn select_update_asset(assets: &[ReleaseAsset]) -> Option<(&ReleaseAsset, UpdateAssetKind)> {
    let usable = |a: &ReleaseAsset| {
        validate_asset_name(&a.name)
            && a.size <= MAX_UPDATE_ASSET_BYTES
            && validate_download_url(&a.browser_download_url).is_ok()
    };
    assets
        .iter()
        .filter(|a| usable(a) && asset_kind(&a.name) == Some(UpdateAssetKind::BareExe))
        .map(|a| (a, UpdateAssetKind::BareExe))
        .next()
        .or_else(|| {
            assets
                .iter()
                .filter(|a| usable(a) && asset_kind(&a.name) == Some(UpdateAssetKind::Installer))
                .map(|a| (a, UpdateAssetKind::Installer))
                .next()
        })
}

/// 选择校验文件资产：SHA256SUMS.txt / SHA256SUMS 优先，其次 <资产名>.sha256。
pub fn select_checksum_asset<'a>(
    assets: &'a [ReleaseAsset],
    asset_name: &str,
) -> Option<&'a ReleaseAsset> {
    let usable = |a: &ReleaseAsset| {
        validate_asset_name(&a.name)
            && a.size <= MAX_CHECKSUM_BYTES
            && validate_download_url(&a.browser_download_url).is_ok()
    };
    let per_asset = format!("{}.sha256", asset_name.to_ascii_lowercase());
    assets
        .iter()
        .find(|a| {
            usable(a)
                && matches!(
                    a.name.to_ascii_lowercase().as_str(),
                    "sha256sums.txt" | "sha256sums"
                )
        })
        .or_else(|| {
            assets
                .iter()
                .find(|a| usable(a) && a.name.to_ascii_lowercase() == per_asset)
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

/// 把 Release 信息评估为检查结果 + 待下载更新（纯逻辑，可单测）。
/// latest <= 当前版本一律报 up_to_date，绝不提示降级。
pub fn evaluate_release(
    release: &ReleaseInfo,
    current_version: &str,
) -> (UpdateCheckResult, Option<PendingReleaseUpdate>) {
    let mut result = base_result("up_to_date");
    result.current_version = current_version.to_string();
    if release.draft || release.prerelease {
        result.reason = Some("最新 Release 为草稿/预发布，已忽略".to_string());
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
    if validate_update_url(&release.html_url).is_ok() {
        result.html_url = Some(release.html_url.clone());
    }
    if !is_newer_version(current_version, &latest) {
        return (result, None);
    }
    result.status = "update_available".to_string();
    let Some((asset, kind)) = select_update_asset(&release.assets) else {
        result.reason =
            Some("新版 Release 没有可用的 exe/安装包资产，请到仓库 Release 页手动下载".to_string());
        return (result, None);
    };
    result.asset_name = Some(asset.name.clone());
    result.asset_size = Some(asset.size);
    result.asset_kind = Some(kind);
    let Some(checksum) = select_checksum_asset(&release.assets, &asset.name) else {
        result.reason = Some(
            "新版 Release 未附带 SHA256SUMS.txt 校验文件，拒绝自动安装，请手动下载".to_string(),
        );
        return (result, None);
    };
    result.can_auto_install = true;
    let pending = PendingReleaseUpdate {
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

/// 匿名 GET 并手动跟随重定向：每一跳都必须通过本仓库 `/dl/personal/lan-bridge/` HTTPS 校验。
fn http_get(agent: &ureq::Agent, url: &str, accept: &str) -> Result<HttpResponse> {
    let mut current = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        validate_download_url(&current)?;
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
            continue;
        }
        return Ok(HttpResponse {
            status,
            body: resp.into_body(),
        });
    }
    Err(anyhow!("更新服务器重定向次数过多"))
}

/// 解析重定向目标：只接受绝对 HTTPS 地址或同主机绝对路径，
/// 解析后仍要过 validate_download_url（在 http_get 循环里复检）。
fn resolve_redirect(current: &str, location: &str) -> Result<String> {
    if location.starts_with("https://") {
        return Ok(location.to_string());
    }
    if let Some(path) = location.strip_prefix('/') {
        return Ok(format!("https://{UPDATE_HOST}/{path}"));
    }
    let _ = current;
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

/// 匿名检查最新 Release。404（暂无已发布的公开更新包）以结果状态返回而非报错；
/// 网络/解析失败才返回 Err。阻塞调用，命令层放 spawn_blocking。
pub fn check_latest_release() -> Result<(UpdateCheckResult, Option<PendingReleaseUpdate>)> {
    let agent = build_agent(Some(Duration::from_secs(20)));
    let resp = http_get(&agent, UPDATE_API_LATEST, "application/json")?;
    match resp.status {
        200 => {
            let bytes = read_body_limited(resp.body, MAX_RELEASE_JSON_BYTES)?;
            let release: ReleaseInfo =
                serde_json::from_slice(&bytes).context("解析 Release 信息失败")?;
            Ok(evaluate_release(&release, APP_VERSION))
        }
        404 => {
            let mut result = base_result("no_release");
            result.reason = Some("暂无已发布的公开更新包".to_string());
            Ok((result, None))
        }
        other => Err(anyhow!("检查更新失败：服务器返回 HTTP {other}")),
    }
}

/// 下载待更新资产到暂存目录并完成全部校验后才返回文件路径：
/// 先下校验文件取期望哈希（无/对不上资产直接拒绝，不下大文件），
/// 再流式下载资产（大小上限 + 进度回调），最后核对 SHA-256，
/// 裸 exe 另过 PE 格式/版本禁降级校验。任一失败删除半成品，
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
    let agent = build_agent(None);

    // 1. 校验文件先行：拿不到期望哈希就拒绝自动安装
    let checksum_resp = http_get(
        &agent,
        &pending.checksum_asset.browser_download_url,
        "application/octet-stream",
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
    if pending.asset_kind == UpdateAssetKind::BareExe {
        let meta = UpdateOfferMeta {
            version: pending.version.clone(),
            sha256_hex: expected_sha.clone(),
        };
        if let Err(e) = verify_update_package(&part_path, &meta) {
            let _ = fs::remove_file(&part_path);
            return Err(e);
        }
    }

    if final_path.exists() {
        let _ = fs::remove_file(&final_path);
    }
    fs::rename(&part_path, &final_path).context("保存已校验的更新资产失败")?;
    Ok((final_path, expected_sha))
}

/// 安装前复检已下载文件（防下载后文件被替换）：哈希仍须与
/// 校验文件期望值一致——期望值由调用方在下载时保存并传入；
/// 裸 exe 另过 PE/版本校验。
pub fn verify_downloaded_update(
    path: &Path,
    pending: &PendingReleaseUpdate,
    expected_sha: &str,
) -> Result<()> {
    ensure_not_downgrade(APP_VERSION, &pending.version)?;
    let actual_sha = sha256_file_hex(path)?;
    if !actual_sha.eq_ignore_ascii_case(expected_sha) {
        return Err(anyhow!("已下载更新文件 SHA-256 复检失败，已取消安装"));
    }
    if pending.asset_kind == UpdateAssetKind::BareExe {
        verify_update_package(
            path,
            &UpdateOfferMeta {
                version: pending.version.clone(),
                sha256_hex: expected_sha.to_string(),
            },
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset(name: &str, size: u64) -> ReleaseAsset {
        ReleaseAsset {
            name: name.to_string(),
            browser_download_url: format!(
                "https://git.askzhao.site/dl/personal/lan-bridge/v9.9.9/{name}"
            ),
            size,
        }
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
    }

    #[test]
    fn update_url_allowlist() {
        assert!(validate_download_url(UPDATE_API_LATEST).is_ok());
        assert!(validate_download_url(
            "https://git.askzhao.site/dl/personal/lan-bridge/v0.3.0/lan-bridge-app.exe"
        )
        .is_ok());
        assert!(validate_update_url(UPDATE_API_LATEST).is_ok());
        assert!(validate_update_url(
            "https://git.askzhao.site/personal/lan-bridge/releases/tag/v0.3.0"
        )
        .is_ok());
        // 下载地址只放行 /dl/personal/lan-bridge/，不放行 Gitea API/页面/其他仓库
        for bad_dl in [
            "https://git.askzhao.site/api/v1/repos/personal/lan-bridge/releases/latest",
            "https://git.askzhao.site/personal/lan-bridge/releases/download/v0.3.0/a.exe",
            "https://git.askzhao.site/dl/other/repo/v0.3.0/a.exe",
            "https://git.askzhao.site/dl/personal/lan-bridge/../other/a.exe",
            "https://git.askzhao.site/dl/",
            "http://git.askzhao.site/dl/personal/lan-bridge/v0.3.0/a.exe",
            "https://evil.example/dl/personal/lan-bridge/v0.3.0/a.exe",
            "https://git.askzhao.site:8443/dl/personal/lan-bridge/v0.3.0/a.exe",
            "https://user@git.askzhao.site/dl/personal/lan-bridge/v0.3.0/a.exe",
            "https://git.askzhao.site.evil.example/dl/personal/lan-bridge/x",
            "https://git.askzhao.site/user/login",
        ] {
            assert!(validate_download_url(bad_dl).is_err(), "{bad_dl} 应被拒绝");
        }
        // html_url 也不得跳出本仓库或含穿越
        for bad_web in [
            "http://git.askzhao.site/personal/lan-bridge/releases/tag/v1",
            "https://evil.example/personal/lan-bridge/releases/tag/v1",
            "https://git.askzhao.site/other/repo/releases/tag/v1",
            "https://git.askzhao.site/personal/lan-bridge/../other",
        ] {
            assert!(validate_update_url(bad_web).is_err(), "{bad_web} 应被拒绝");
        }
    }

    #[test]
    fn asset_selection_prefers_bare_exe_then_installer() {
        let assets = vec![
            asset("LanBridge_0.3.0_x64-setup.exe", 10),
            asset("LanBridge_0.3.0_x64.msi", 10),
            asset("lan-bridge-app.exe", 10),
            asset("SHA256SUMS.txt", 100),
        ];
        let (picked, kind) = select_update_asset(&assets).unwrap();
        assert_eq!(picked.name, "lan-bridge-app.exe");
        assert_eq!(kind, UpdateAssetKind::BareExe);

        let installer_only = vec![asset("LanBridge_0.3.0_x64.msi", 10)];
        let (picked, kind) = select_update_asset(&installer_only).unwrap();
        assert_eq!(picked.name, "LanBridge_0.3.0_x64.msi");
        assert_eq!(kind, UpdateAssetKind::Installer);

        // 外站资产/超限资产/路径穿越名一律不选
        let mut evil = asset("lan-bridge-app.exe", 10);
        evil.browser_download_url = "https://evil.example/a.exe".to_string();
        assert!(select_update_asset(&[evil]).is_none());
        assert!(select_update_asset(&[asset("a.exe", MAX_UPDATE_ASSET_BYTES + 1)]).is_none());
        assert!(select_update_asset(&[asset("../a.exe", 10)]).is_none());
    }

    #[test]
    fn checksum_selection_and_parsing() {
        let assets = vec![
            asset("lan-bridge-app.exe", 10),
            asset("lan-bridge-app.exe.sha256", 100),
            asset("SHA256SUMS.txt", 100),
        ];
        assert_eq!(
            select_checksum_asset(&assets, "lan-bridge-app.exe")
                .unwrap()
                .name,
            "SHA256SUMS.txt"
        );
        assert_eq!(
            select_checksum_asset(&assets[..2], "lan-bridge-app.exe")
                .unwrap()
                .name,
            "lan-bridge-app.exe.sha256"
        );
        assert!(select_checksum_asset(&assets[..1], "lan-bridge-app.exe").is_none());

        let hex_a = "a".repeat(64);
        let hex_b = "B".repeat(64);
        let sums = format!("{hex_a}  other.exe\n{hex_b} *dist/lan-bridge-app.exe\n");
        assert_eq!(
            parse_checksum_for_asset(&sums, "lan-bridge-app.exe").as_deref(),
            Some("b".repeat(64).as_str())
        );
        assert_eq!(parse_checksum_for_asset(&sums, "missing.exe"), None);
        // 单资产文件：只有一行 hex
        assert_eq!(
            parse_checksum_for_asset(&format!("{hex_a}\n"), "lan-bridge-app.exe").as_deref(),
            Some(hex_a.as_str())
        );
        // 多条无文件名不得猜
        assert_eq!(
            parse_checksum_for_asset(&format!("{hex_a}\n{hex_b}\n"), "lan-bridge-app.exe"),
            None
        );
        assert_eq!(parse_checksum_for_asset("not a checksum", "a.exe"), None);
    }

    #[test]
    fn evaluate_release_gates() {
        let full = vec![
            asset("lan-bridge-app.exe", 10),
            asset("SHA256SUMS.txt", 100),
        ];
        // 有新版 + 资产 + 校验文件：可自动安装
        let (r, pending) = evaluate_release(&release("v9.9.9", full.clone()), "0.2.0");
        assert_eq!(r.status, "update_available");
        assert!(r.can_auto_install);
        assert_eq!(pending.unwrap().version, "9.9.9");

        // 同版/旧版：不提示（禁降级）
        for tag in ["v0.2.0", "v0.1.0"] {
            let (r, pending) = evaluate_release(&release(tag, full.clone()), "0.2.0");
            assert_eq!(r.status, "up_to_date", "{tag}");
            assert!(pending.is_none());
        }

        // 无校验文件：提示更新但拒绝自动安装
        let (r, pending) =
            evaluate_release(&release("v9.9.9", vec![asset("a.exe", 10)]), "0.2.0");
        assert_eq!(r.status, "update_available");
        assert!(!r.can_auto_install);
        assert!(pending.is_none());
        assert!(r.reason.unwrap().contains("SHA256SUMS"));

        // 无资产：同上
        let (r, pending) = evaluate_release(&release("v9.9.9", vec![]), "0.2.0");
        assert!(!r.can_auto_install);
        assert!(pending.is_none());

        // 草稿/预发布忽略
        let mut draft = release("v9.9.9", full);
        draft.prerelease = true;
        let (r, pending) = evaluate_release(&draft, "0.2.0");
        assert_eq!(r.status, "up_to_date");
        assert!(pending.is_none());
    }

    #[test]
    fn verify_downloaded_rejects_tampered_and_downgrade() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("lan-bridge-app.exe");
        // 最小 PE 头（同 self_update 测试口径）
        let mut buf = vec![0u8; 128];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3C] = 0x40;
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        fs::write(&file, &buf).unwrap();
        let sha = sha256_file_hex(&file).unwrap();
        let pending = PendingReleaseUpdate {
            version: "9.9.9".to_string(),
            asset: asset("lan-bridge-app.exe", buf.len() as u64),
            asset_kind: UpdateAssetKind::BareExe,
            checksum_asset: asset("SHA256SUMS.txt", 100),
        };
        assert!(verify_downloaded_update(&file, &pending, &sha).is_ok());
        // 哈希对不上：拒绝
        assert!(verify_downloaded_update(&file, &pending, &"0".repeat(64)).is_err());
        // 降级版本：拒绝
        let mut old = pending.clone();
        old.version = "0.0.1".to_string();
        if parse_version(APP_VERSION) != Some((0, 0, 1, 0)) {
            assert!(verify_downloaded_update(&file, &old, &sha).is_err());
        }
    }
}
