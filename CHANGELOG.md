# 更新日志

## v0.2.7（2026-12-28）

### 更新源切换 GitHub（双源过渡）
- 检查更新改为双源：GitHub Releases 为主源（`https://github.com/qianxiaer/lan-bridge/releases/latest/download/latest.json`），Gitea 只读静态分发为过渡兜底源；两源都拉取、取版本更高者，同版本优先 GitHub，任一源失败不影响另一源
- 资产与 `SHA256SUMS.txt` 必须同源、同 Tag，URL 精确绑定 `<下载前缀><tag>/<文件名>`，禁止跨源/跨 Tag 拼接；只认精确资产名 `lan-bridge-app.exe` 与 `LanBridge_<版本>_x64-setup.exe`，同名重复资产拒绝自动安装
- 重定向逐跳白名单：GitHub 源只放行 github.com 本仓库下载前缀或 `release-assets`/`objects.githubusercontent.com` 签名资产域名，Gitea 源只放行本仓库 `/dl/personal/lan-bridge/`；初始地址拒绝查询/锚点/编码穿越
- 裸 exe 与 NSIS 安装包都必须过 PE 格式 + RT_VERSION 版本资源与目标版本精确一致校验（无版本资源拒绝）；SHA-256 校验、只升不降、后端会话制 apply 口径不变，仍不是 Authenticode 代码签名
- 协议 v3 不变，两端无需因本次更新改协议；老客户端（≤v0.2.6）只认 Gitea，本版发版必须 GitHub 与 Gitea 静态分发双发，老客户端才能升上来（见 README「老客户端过渡」）

## v0.2.6（2026-12-25）

### 穿屏灵敏度与鼠标流畅度根治
- 修复 `edge_hit_ratio` 拒绝 `WH_MOUSE_LL` 未钳制越界坐标及 2px 边带 1px 探针自撞本屏导致「必须使劲挪动/反复蹭边才能穿屏」的问题，保留多屏内边界与 L 形布局防护
- 主控端新增专用异步光标同步线程，消除切屏时 13 次 `CreateCursor`/`SetSystemCursor` 与副端切入时无条件 `SPI_SETCURSORS` 阻塞引擎线程造成的卡顿；`compute_swallowed_mouse_delta` 放宽切入 35ms 内快速甩动放行阈值
- 主控端捕获回调改为零堆分配显示器快照，工作线程回中校准节流至 150ms 并按批合并相邻移动/滚轮增量
- 副设备 `WinInputInjector` 缓存虚拟桌面与显示器矩形（2s 刷新），消除每鼠标帧多次 Win32 系统调用；引擎主循环按批零延迟合并紧邻同会话突发相对移动事件

## v0.2.5（2026-12-25）

### 键鼠控制修复
- 修复 `WH_MOUSE_LL` 吞帧状态下相对位移误用上一帧坐标导致切到副设备后鼠标只能移动一小段的回归 Bug（恢复相对固定锚点计算并增加连续位移累积单测）

## v0.2.4（2026-12-25）

### 权限与提权体验
- 恢复 `app.manifest` 为 `requireAdministrator`（保持纯 ASCII 防回退），启动时自动弹出 Windows UAC 确认框请求管理员权限，可直接控制任务管理器等高权限窗口
- 普通权限运行时，顶部黄色提示条右侧新增「以管理员身份重启」按钮（`ShellExecuteW("runas")` + `--wait-pid` 跨 UAC 等待旧进程退出，取消 UAC 时原进程不退出）

## v0.2.3（2026-12-25）

### 安装包自动打包发版
- `.gitea/workflows/release.yml` 新增 Windows NSIS 安装包交叉打包（`LanBridge_X.Y.Z_x64-setup.exe`），与绿色单文件 `lan-bridge-app.exe` 及 `SHA256SUMS.txt` 同步发布至 Gitea Release 与免令牌静态分发 `/dl/personal/lan-bridge/`
- `tauri.conf.json` 配置 NSIS 默认 `currentUser` 安装模式（支持简体中文/英文，安装后应用内热更新无需提权）
- `scripts/setup-linux-win-cross.sh` 补充 `nsis` 与 `@tauri-apps/cli` 安装步骤

## v0.2.2（2026-12-25）

### 免令牌公开更新与多项目静态分发
- 新增服务器多项目通用只读静态发版发布工具 `/usr/local/bin/gitea-publish-public-release`（留档 `scripts/gitea-publish-public-release.py`），按 `/dl/<owner>/<repo>/` 隔离并原子切换 `latest.json` 与版本化资产，每个项目默认保留最近 5 个版本
- 客户端更新源切换为 `https://git.askzhao.site/dl/personal/lan-bridge/latest.json`，开箱免令牌检查更新与一键下载重启；Gitea 保持全站登录与仓库源码私有
- 收紧下载白名单为仅允许 `/dl/personal/lan-bridge/` 且拒绝 `..` 路径穿越；移除客户端更新令牌配置表单与 `set_update_token` IPC
- `.gitea/workflows/release.yml` 在发布 Gitea Release 后同步发布静态分发并匿名校验 `latest.json`、`SHA256SUMS.txt` 与 `lan-bridge-app.exe`

## v0.2.1（2026-12-25）

### 更新与发版链路
- 优化客户端更新体验：合并为「一键下载并重启更新」主流程（下载并通过 SHA-256 + PE 校验后自动热替换重启，失败保留 `ready` 供重试），顶部提示条补齐直达按钮，系统托盘菜单新增「检查更新」
- 兼容自建 Gitea 附件下载重定向：URL 白名单放行同主机单段 `/attachments/<uuid>`，重定向至 `/user/login` 时返回明确令牌/鉴权提示
- 修复不可写安装目录报错文案中的多余空格
- 修复 `app.manifest` 含中文注释在中文 Windows 编译后触发并行配置错误（`os error 14001`）的问题
- 新增 Gitea 服务器交叉编译发版流水线 `.gitea/workflows/release.yml`（推送 `v*` Tag 自动用 `cargo-xwin` 编译 `lan-bridge-app.exe`、校验 PE 版本号、生成 `SHA256SUMS.txt` 并幂等发布 Release）
- 新增 `scripts/tag-release.ps1`（同步版本并推送 Tag 触发服务器发版）与 `scripts/setup-linux-win-cross.sh`（宿主机交叉编译初始化说明脚本）

## v0.2.0（2026-12-25）

安全审查四批修复与二次审查处理。协议升至 v3，两端必须同升，旧版会被拒绝。

### 止血
- 未配对门禁：未配对只放行配对/心跳，新连接不顶替已配对会话
- transfer_id 净化防路径穿越；跨机粘贴修复；配对绑定设备；open_folder 白名单

### 根治
- 双向 mTLS：指纹只认握手证书，冒充已信任设备被拒
- 自更新 SHA-256 校验+禁降级（暂无 Authenticode 签名证书，已留接入点）
- 文件清单绑定限额、限流、令牌一次性过期、剪贴板限额、私钥权限收紧

### 稳定性
- 统一关流、心跳超时清会话+退避重连、鼠标键防卡死、有界通道
- 剪贴板解码移出引擎线程、钩子自愈、传输取消、offer 分片

### 工程
- 去强制管理员、严格 CSP、IPC 校验、CI、依赖升级
- mDNS 自动连接只认已信任指纹

### 未验证
- Windows 真机打包与双机联调、CI 实跑
