# LanBridge — 局域网键鼠共享与文件互传

基于 **Rust Workspace + Tauri v2** 构建的局域网键鼠共享（Software KVM）、剪贴板同步与文件互传工具。
首版完整支持 **Windows 10/11 ↔ Windows 10/11**，底层通过 `crates/platform-api` Trait 抽象与 `crates/platform-macos` 占位 crate 预留 **macOS** 接入位（macOS 尚不可用，见「限制」）。

## 目录结构

- `crates/protocol`：跨平台统一协议（当前 **协议 v3**）、`KeyCode`、长度前缀帧编解码、双向 mTLS + 证书指纹 Pinning、路径穿越防护
- `crates/platform-api`：跨平台 Trait 接口（`ScreenTopology`、`InputCapture`、`InputInjector`、`ClipboardBackend`）
- `crates/platform-win`：Windows 原生实现（`WH_MOUSE_LL` / `WH_KEYBOARD_LL`、`SendInput`、`AddClipboardFormatListener`、`CF_HDROP`）
- `crates/platform-macos`：macOS 预留占位实现
- `crates/core-engine`：mDNS 发现、6 位码配对、控制/文件双通道 TLS 引擎、KVM 状态机、流式文件传输与按需粘贴拉取、IPC 参数校验与保存目录 ACL
- `crates/app-tauri`：Tauri v2 应用壳、系统托盘与 IPC Commands
- `ui/`：Vite + TypeScript 前端界面（含 `src/logic.ts` 纯逻辑与单元测试）

## 双机联调说明

1. **两端必须同为协议 v3**（同一版本线）：协议版本不一致时连接会被明确拒绝并提示升级，不做降级兼容，应用自更新也跨不过版本断代——跨大版本时两端先手动各升级一次。
2. 在两台处于同一局域网（同一路由器/交换机）的 Windows 电脑上分别运行编译生成的 `lan-bridge-app.exe`（位于 `target\release\` 或 `target\debug\`）。**默认普通权限运行，不需要管理员**（见下「权限与 UIPI」）。
3. 首次启动若弹出 **Windows 防火墙**提示，请勾选 **专用网络** 允许通信（默认端口：控制通道 `34567`，文件通道 `34568`）。
4. 在「设备与键鼠共享」页点击自动发现的对端设备（如内网禁用了 mDNS 组播，可手动输入对端显示的局域网 IP 连接；手动连接只接受局域网 IP 与 1024 以上端口）。发现列表里的名称/指纹来自 mDNS 广播、**未经验证**，仅作提示；身份以连接时的证书指纹为准。
5. 首次连接两端会显示**相同的 6 位配对码**（由双方证书指纹推导），核对一致后各自点击「信任并连接」即可完成配对，后续按证书指纹自动互信。**自动连接只连已信任指纹的副设备**：陌生设备、记住的 IP、局域网里唯一的副设备都不会被盲连，必须手动点击并核对配对码。
6. 设置对端相对本机的方位（左 / 右 / 上 / 下）后：
   - 鼠标滑至该边缘自动切入对端电脑；
   - 快捷键 `Ctrl+Alt+S` 切换控制；
   - 快捷键 `Ctrl+Alt+Esc` 随时强制收回本机键鼠（另有心跳超时自动释放兜底）。
7. 剪贴板与文件互传：
   - 文字与截图自动双向同步；
   - `Ctrl+C` 复制文件/文件夹后，切到另一台电脑按 `Ctrl+V` 即按需拉取并完成粘贴；
   - 或在「拖拽传文件」页拖入文件/文件夹发送，接收端会弹窗选择存放目录（或一键存到默认目录）；多个邀请会排队依次弹出。同名冲突检测失败时不能接收（防误覆盖），需重试检测或换目录；
   - 保存目录只能是默认接收目录或你在目录选择框里亲自选过的目录（ACL 白名单），程序不会把文件写到任意指定位置。

## 权限与 UIPI

应用清单为 `requireAdministrator`，**启动时自动弹出 Windows UAC 确认框请求管理员权限**：

- **键鼠注入与粘贴**：管理员权限下可直接控制任务管理器、管理员终端/IDE 等高权限窗口，并可直接写入 `Program Files` 等目录完成原地自更新。
- **普通权限提示条一键提权**：若因开发环境或特殊启动方式以普通权限运行，界面顶部黄色提示条右侧会提供 **「以管理员身份重启」** 按钮（调用 `ShellExecuteW("runas")` 弹 UAC 提权重启，取消 UAC 时原进程不退出）。
- **传文件说明**：受 Windows UIPI 限制，管理员窗口无法接收来自普通权限资源管理器的直接拖放，请使用「拖拽传文件」页内的 **「选择文件 / 选择文件夹」** 按钮，或直接 `Ctrl+C` / `Ctrl+V` 跨机粘贴文件。
- 防火墙专用网络放行不需要管理员；若公司策略禁止，联系管理员放行 34567/34568。

## 安全口径（当前实现）

- **双向 mTLS**：身份只认 TLS 握手出示的客户端证书指纹，Hello 自报的设备名/ID 只是展示标签；冒充已信任设备（自报 ID + 自己的证书）会被拒绝。
- **未配对门禁**：配对完成前只放行握手/配对/心跳，键鼠、剪贴板、文件、应用更新一律拒绝；配对弹窗有频率限制与拒绝冷却，防配对疲劳。
- **mDNS 不可信**：广播字段逐个校验/截断，非法整条丢弃；自动连接只认已信任指纹（见上）。
- **文件接收**：清单条目/总大小/路径穿越/符号链接逐项校验；传输令牌一次性、限时、绑定接收设备指纹；邀请过期失效。
- **应用自更新**：仅已配对设备可推送，下载后校验 SHA-256、PE 格式与版本（拒绝降级）才替换。注意这**不是代码签名**——真实性来自已配对设备的 mTLS 通道 + 哈希绑定，项目暂无签名密钥体系。
- **Release 更新检查（双源过渡）**：启动时自动 + 「关于与更新」/系统托盘手动检查，主源为 GitHub Releases `https://github.com/qianxiaer/lan-bridge/releases/latest/download/latest.json`，兜底源为 Gitea 只读静态分发 `https://git.askzhao.site/dl/personal/lan-bridge/latest.json`（**免令牌开箱可用**）；两源都拉取、取版本更高者，同版本优先 GitHub，任一源失败不影响另一源。资产与 `SHA256SUMS.txt` 必须同源、同 Tag 且 URL 精确绑定 `<下载前缀><tag>/<文件名>`，只认精确资产名 `lan-bridge-app.exe` 与 `LanBridge_<版本>_x64-setup.exe`；重定向逐跳白名单（GitHub 源只放行 github.com 本仓库下载前缀或 `release-assets`/`objects.githubusercontent.com` 签名资产域名，Gitea 源只放行本仓库 `/dl/personal/lan-bridge/`），拒绝降级。点击「一键下载并重启更新」后自动流式下载并核对同源同 Tag 的 `SHA256SUMS.txt`，裸 exe 与安装包都过 PE 版本资源精确一致校验，校验通过后裸 exe 热替换重启、安装包拉起安装程序；无校验文件或哈希对不上拒绝自动安装。待下载更新只保存在后端，前端不能传入 URL/版本/路径。同样是 SHA-256 校验、**不是** Authenticode 代码签名。
- **前端与 IPC**：严格 CSP（脚本锁定 `'self'`，无 `unsafe-eval`；仅样式属性放行 `unsafe-inline`）、Tauri capabilities 最小权限；32 个 IPC 命令逐个做参数校验（地址/端口、路径存在性与类型、字符串长度、保存目录 ACL 等）。
- **剪贴板历史**：仅在本机内存保留最近 50 条截断预览（明文、每条约 120 字），不落盘、不上传，退出即消失；剪贴板页有「清除同步历史」入口（不影响系统剪贴板当前内容）。
- **启动失败可见**：引擎启动失败/ panic 会落盘到数据目录 `startup-error.log` 并弹原生错误对话框，不再窗口不可见无感知；前端读取初始状态失败会显示错误与重试入口。

仍建议在**可信局域网**使用：配对码核对是首次互信的人工防线，公共/不可信网络里不要随意点「信任并连接」，也不要把端口暴露到公网（程序本身只连局域网地址、只监听本机端口，但防火墙/路由器转发不在其控制范围内）。

## 开发与验证

```bash
# Rust（可移植 crate；app-tauri/platform-win 需 Windows SDK + WebView2）
cargo test --locked -p lan-bridge-protocol -p lan-bridge-core-engine -p lan-bridge-platform-api

# 前端
cd ui && npm ci && npm test && npm run build
```

- CI：GitHub Actions `.github/workflows/ci.yml`（前端 build + 单测、上述三 crate 测试、Windows 上 app-tauri/platform-win 编译检查，均锁文件安装）；`.gitea/workflows/` 为迁移前留档，在 GitHub 上不生效。
- 自动发版：GitHub Actions `.github/workflows/release.yml` 在推送正式版本 Tag（如 `v0.2.7`）时于 windows-latest 构建 `lan-bridge-app.exe` 并打包简体中文/英文 NSIS 安装程序 `LanBridge_X.Y.Z_x64-setup.exe`（默认 `currentUser` 安装到 `%LOCALAPPDATA%\LanBridge`），精确匹配当前版本产物、双产物 PE 版本校验、生成含双产物的 `SHA256SUMS.txt` 与 `latest.json` 并发布 GitHub Release；禁止重跑旧 Tag 把 latest 降级。过渡期同一批产物还须同步发到 Gitea 静态分发（见下「老客户端过渡」），服务器通用工具 `/usr/local/bin/gitea-publish-public-release`（源码留档 `scripts/gitea-publish-public-release.py`）仍可复用。
- 触发发版：先确认版本号在 `Cargo.toml`、`Cargo.lock`、`crates/app-tauri/tauri.conf.json`、`ui/package.json` 四处一致且 `CHANGELOG.md` 有对应版本段，再推送正式版本 Tag 触发 GitHub Actions；`.\scripts\tag-release.ps1` 是 Gitea 时期脚本（同步版本并推 Gitea），双发过渡期如继续用它须改推 GitHub remote 并核对 Tag 只打一次。
- 锁文件：`Cargo.lock` 与 `ui/package-lock.json` 均已提交且不被 `.gitignore` 忽略，CI 用 `--locked` / `npm ci`。
- 依赖：`rand` 0.9、`bincode` 2（legacy 配置与 bincode 1 线格式逐字节兼容，有金标测试锁定，协议 v3 不变）、`rcgen` 0.14、`mdns-sd` 0.23；`windows` crate 因 Windows-only 且 API 变动大、本地无法真机验证，暂缓升级。

## 注意事项与限制

- **单机双实例调试**：可通过设置环境变量 `LAN_BRIDGE_DATA_DIR` 隔离配置目录并修改端口进行本机调试。
- **后台常驻**：关闭窗口默认隐藏到系统托盘，右键托盘图标可退出或触发紧急释放。
- **macOS 未实现**：`platform-macos` 为占位，当前仅 Windows ↔ Windows 可用。
- **无代码签名**：自更新与安装包均无 Authenticode 签名，Windows SmartScreen 可能提示；真实性口径见上。
- **单对端会话**：同时只与一台对端保持配对会话，新连接不会顶替已配对会话或待确认的配对弹窗。

## 迁移说明（2026-12-28）

本仓库由自建 Gitea（`personal/lan-bridge`，main `3838336`，v0.2.6）以代码快照形式迁移到 GitHub，未包含原提交历史（历史保留在 Gitea 备份中）。

- 图标二进制文件（`crates/app-tauri/icons/` 下 32x32.png、128x128.png、icon.png、icon.ico）未随快照迁移，Tauri 打包前需补回（GitHub 发版 workflow 构建前必须先补齐，否则打包失败）。
- `.gitea/workflows/` 在 GitHub 上不生效，仅作迁移前留档；CI 与自动发版走 `.github/workflows/ci.yml` / `release.yml`。
- v0.2.7 起客户端一键更新为双源：GitHub Releases 主源 + Gitea 静态分发兜底源。

## 老客户端过渡（双发要求）

- ≤v0.2.6 的老客户端只认 Gitea 静态分发 `https://git.askzhao.site/dl/personal/lan-bridge/latest.json`，看不到 GitHub Release。
- v0.2.7 是过渡版：发版时同一批产物（`lan-bridge-app.exe`、`LanBridge_0.2.7_x64-setup.exe`、`SHA256SUMS.txt`）必须同时发到 GitHub Release 与 Gitea 静态分发（`/dl/personal/lan-bridge/v0.2.7/` + 更新 `latest.json`），老客户端才能一键升到双源版；两边资产内容与哈希必须一致，不要各构建一份。
- 此后新版以 GitHub 为主源；Gitea 兜底源可冻结在 v0.2.7 不要删，直到确认老客户端都已升级再停分发。只发 GitHub 不发 Gitea = 老客户端永远收不到更新。
