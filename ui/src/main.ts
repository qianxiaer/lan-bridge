import "./styles.css";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import { open } from "@tauri-apps/plugin-dialog";
import {
  BusyGuard,
  canAcceptOffer,
  canOverwrite,
  downloadPercent,
  enqueueOffer,
  esc,
  formatBytes,
  formatSpeed,
  mergeOfferQueue,
  removeOffer,
  shouldApplyPickedDir,
  shouldApplySnapshot,
  trunc,
  updatePrimaryAction,
  validateManualTarget,
  type ConflictState,
} from "./logic";
import type {
  BridgeSnapshot,
  DeviceRole,
  Edge,
  EngineEvent,
  FileConflictPolicy,
  PairingPrompt,
  PendingFileOffer,
  TransferProgressEvent,
  UpdateCheckResult,
  UpdateProgress,
  UpdateStatus,
} from "./types";

type TabKey = "kvm" | "files" | "clipboard";

interface ToastItem {
  id: number;
  level: string;
  message: string;
}

const state = {
  tab: "kvm" as TabKey,
  snapshot: null as BridgeSnapshot | null,
  /** 已应用的最大快照序号：旧快照（启动竞态）不得覆盖新事件 */
  lastSnapshotSeq: 0,
  pairing: null as PairingPrompt | null,
  /** 文件/更新邀请队列：队首为当前弹窗，其余排队展示，不再单槽位互相顶掉 */
  offerQueue: [] as PendingFileOffer[],
  offerSaveDir: "",
  /** 冲突检测状态（fail-closed：未知/检测中/失败都不许接受） */
  offerConflict: { status: "unknown" } as ConflictState,
  conflictCheckToken: 0,
  stagedPaths: [] as string[],
  dragOver: false,
  manualIp: "",
  manualPort: "34567",
  deviceNameDraft: null as string | null,
  isMaximized: false,
  /** 启动失败可见报错（不再无限「正在启动」） */
  startupError: null as string | null,
  toasts: [] as ToastItem[],
  nextToastId: 1,
  /** Release 更新状态（后端为准；启动时自动检查一次） */
  updateStatus: null as UpdateStatus | null,
};

/** 关键按钮防重复提交 */
const busy = new BusyGuard();

function currentOffer(): PendingFileOffer | null {
  return state.offerQueue[0] ?? null;
}

/**
 * 防重复提交包装：同一 key 在途时忽略后续触发；按钮同步禁用，
 * 完成后恢复（元素可能已被局部渲染替换，恢复时判存活）。
 */
async function runBusy(
  key: string,
  btn: HTMLButtonElement | null,
  fn: () => Promise<void>
): Promise<void> {
  if (!busy.tryAcquire(key)) return;
  if (btn) btn.disabled = true;
  try {
    await fn();
  } finally {
    busy.release(key);
    if (btn && btn.isConnected) btn.disabled = false;
  }
}

function busyAttr(key: string): string {
  return busy.isBusy(key) ? "disabled" : "";
}

function edgeLabel(edge: Edge): string {
  const map: Record<Edge, string> = {
    Left: "左侧",
    Right: "右侧",
    Top: "上方",
    Bottom: "下方",
  };
  return map[edge];
}

function statusLabel(tr: TransferProgressEvent): string {
  const map = {
    Pending: "等待接收",
    InProgress: tr.direction === "Send" ? "发送中" : "接收中",
    Completed: "已完成",
    Failed: "失败",
    Cancelled: "已取消",
    Rejected: "已拒绝",
  };
  return map[tr.status];
}

function showToast(level: string, message: string): void {
  const id = state.nextToastId++;
  state.toasts.push({ id, level, message });
  renderToasts();
  window.setTimeout(() => {
    state.toasts = state.toasts.filter((t) => t.id !== id);
    renderToasts();
  }, 3600);
}

function renderToasts(): void {
  let host = document.getElementById("toast-host");
  if (!host) {
    host = document.createElement("div");
    host.id = "toast-host";
    host.className = "toast-container";
    document.body.appendChild(host);
  }
  host.innerHTML = state.toasts
    .map((t) => `<div class="toast ${esc(t.level)}">${esc(t.message)}</div>`)
    .join("");
}

let renderScheduled = false;

/**
 * 渲染调度：同一帧内多次事件合并为一次渲染（传输进度/日志等高频
 * 事件另走局部 DOM 更新，见 updateTransferDom/appendLogDom）。
 */
function render(): void {
  if (renderScheduled) return;
  renderScheduled = true;
  requestAnimationFrame(() => {
    renderScheduled = false;
    renderNow();
  });
}

/**
 * 全量渲染但不打断用户：替换 innerHTML 前保存焦点元素/选区与
 * 主区域、日志区滚动位置，替换后恢复。输入框值由 state 持有
 * （manualIp/manualPort/deviceNameDraft），重渲染不丢输入。
 */
function renderNow(): void {
  const app = document.getElementById("app");
  if (!app) return;

  const active = document.activeElement as HTMLInputElement | null;
  const activeId = active && app.contains(active) ? active.id : "";
  const selStart = activeId ? (active?.selectionStart ?? null) : null;
  const selEnd = activeId ? (active?.selectionEnd ?? null) : null;
  const mainEl = app.querySelector<HTMLElement>(".main");
  const mainScroll = mainEl?.scrollTop ?? 0;
  const logEl = app.querySelector<HTMLElement>(".log-box");
  const logScroll = logEl?.scrollTop ?? 0;
  const logAtBottom = logEl
    ? logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 24
    : true;

  const snap = state.snapshot;
  if (!snap) {
    app.innerHTML = state.startupError
      ? `<div class="main"><div class="container">
           <div class="empty-state">
             <div style="font-weight:600;margin-bottom:8px;">LanBridge 启动失败</div>
             <div style="margin-bottom:12px;">${esc(trunc(state.startupError, 500))}</div>
             <div class="card-desc" style="margin-bottom:12px;">错误详情已记录到数据目录的 startup-error.log，请检查端口占用或数据目录权限。</div>
             <button class="btn btn-primary" id="btn-retry-bootstrap">重试</button>
           </div>
         </div></div>`
      : `<div class="main"><div class="container"><div class="empty-state">正在启动 LanBridge 核心引擎...</div></div></div>`;
    document.getElementById("btn-retry-bootstrap")?.addEventListener("click", () => {
      state.startupError = null;
      render();
      void loadInitialSnapshot();
    });
    return;
  }

  const peer = snap.connected_peer;
  const connBadgeClass = peer?.paired ? "connected" : peer ? "warn" : "";
  const connText = peer?.paired
    ? `已配对: ${trunc(peer.device_name, 64)}`
    : peer
      ? `待配对: ${trunc(peer.device_name, 64)}`
      : "未连接";

  const modeMap = {
    Local: { cls: "", text: "本地操控" },
    ControllingRemote: { cls: "active", text: "正在控制对端 (Ctrl+Alt+Esc 退回)" },
    ControlledByRemote: { cls: "active", text: "正被对端控制" },
  };
  const modeInfo = modeMap[snap.control_mode];

  app.innerHTML = `
    <header class="topbar" id="topbar" data-tauri-drag-region>
      <div class="brand" data-tauri-drag-region>
        <div class="brand-mark" data-tauri-drag-region>LB</div>
        <div data-tauri-drag-region>
          <div class="brand-title" data-tauri-drag-region>
            ${esc(trunc(snap.device_name, 64))} · ${esc(snap.os)}
            <span class="badge ${snap.role === "Primary" ? "active" : ""}" style="margin-left:6px;padding:1px 8px;font-size:11px;" data-tauri-drag-region>${snap.role === "Primary" ? "主设备" : "副设备"}</span>
          </div>
          <div class="brand-sub" data-tauri-drag-region>${esc(snap.lan_ips.join(" / "))}:${snap.control_port} · 指纹 ${esc(snap.cert_fingerprint_short)}</div>
        </div>
      </div>
      <div class="topbar-drag-fill" data-tauri-drag-region></div>
      <div class="topbar-right" data-tauri-drag-region>
        <span class="badge ${connBadgeClass}" data-tauri-drag-region><span class="badge-dot" data-tauri-drag-region></span>${esc(connText)}</span>
        <span class="badge ${modeInfo.cls}" data-tauri-drag-region><span class="badge-dot" data-tauri-drag-region></span>${esc(modeInfo.text)}</span>
        ${
          snap.control_mode !== "Local"
            ? `<button class="btn btn-danger btn-sm" id="btn-emergency">紧急释放</button>`
            : ""
        }
        <div class="win-controls">
          <button class="win-btn" id="btn-win-min" title="最小化" aria-label="最小化">
            <svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.3">
              <path d="M2 6h8" />
            </svg>
          </button>
          <button class="win-btn" id="btn-win-max" title="${state.isMaximized ? "还原" : "最大化"}" aria-label="${state.isMaximized ? "还原" : "最大化"}">
            ${
              state.isMaximized
                ? `<svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.2">
                     <rect x="2" y="3.5" width="6.5" height="6.5" />
                     <path d="M3.5 3.5V2h6.5v6.5H8.5" />
                   </svg>`
                : `<svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.2">
                     <rect x="2" y="2" width="8" height="8" />
                   </svg>`
            }
          </button>
          <button class="win-btn close" id="btn-win-close" title="隐藏到系统托盘" aria-label="隐藏到系统托盘">
            <svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.3">
              <path d="M2.5 2.5l7 7M9.5 2.5l-7 7" />
            </svg>
          </button>
        </div>
      </div>
    </header>

    <nav class="tabs">
      <button class="tab-btn ${state.tab === "kvm" ? "active" : ""}" data-tab="kvm">设备与键鼠共享</button>
      <button class="tab-btn ${state.tab === "files" ? "active" : ""}" data-tab="files">拖拽传文件</button>
      <button class="tab-btn ${state.tab === "clipboard" ? "active" : ""}" data-tab="clipboard">剪贴板与日志</button>
    </nav>

    <main class="main">
      <div class="container">
        ${
          !snap.is_elevated && snap.os === "Windows"
            ? `<div class="notice-bar"><span>提示：当前为普通权限，无法向管理员窗口（如任务管理器）注入键鼠。</span><button class="btn btn-sm" id="btn-restart-admin" ${busy.isBusy("restart-admin") ? "disabled" : ""}>以管理员身份重启</button></div>`
            : ""
        }
        ${
          snap.remote_clipboard_files
            ? `<div class="notice-bar info"><span>对端已复制文件：<strong>${esc(trunc(snap.remote_clipboard_files.top_level_names.join(", "), 200))}</strong>（${snap.remote_clipboard_files.file_count} 个文件，${formatBytes(snap.remote_clipboard_files.total_bytes)}）— 在任意文件夹或桌面按 <strong>Ctrl+V</strong> 即可拉取并粘贴。</span></div>`
            : ""
        }
        ${renderUpdateBanner()}
        ${state.tab === "kvm" ? renderKvmTab(snap) : ""}
        ${state.tab === "files" ? renderFilesTab(snap) : ""}
        ${state.tab === "clipboard" ? renderClipboardTab(snap) : ""}
      </div>
    </main>

    ${state.pairing ? renderPairingModal(state.pairing) : ""}
    ${currentOffer() ? renderOfferModal(currentOffer()!) : ""}
  `;

  bindEvents(snap);

  // 恢复滚动与焦点（不打断输入/阅读）
  const nextMain = app.querySelector<HTMLElement>(".main");
  if (nextMain) nextMain.scrollTop = mainScroll;
  const nextLog = app.querySelector<HTMLElement>(".log-box");
  if (nextLog) {
    nextLog.scrollTop = logAtBottom ? nextLog.scrollHeight : logScroll;
  }
  if (activeId) {
    const nextActive = document.getElementById(activeId) as HTMLInputElement | null;
    if (nextActive && document.activeElement !== nextActive) {
      nextActive.focus();
      if (selStart !== null && selEnd !== null) {
        try {
          nextActive.setSelectionRange(selStart, selEnd);
        } catch {
          // 非文本输入框不支持选区，忽略
        }
      }
    }
  }
}

function renderKvmTab(snap: BridgeSnapshot): string {
  const peer = snap.connected_peer;
  return `
    <div class="grid-2">
      <div style="display:flex;flex-direction:column;gap:16px;">
        <section class="card">
          <div class="card-header" style="margin-bottom:10px;">
            <div>
              <h2 class="card-title">设备角色与自动连接</h2>
              <p class="card-desc">设为主设备后，启动时只自动连接已信任指纹的副设备；陌生设备必须手动点击连接并核对配对码，绝不盲连。</p>
            </div>
          </div>
          <div class="segmented">
            <button class="seg-btn ${snap.role === "Primary" ? "active" : ""}" data-role="Primary">主设备（键鼠端）</button>
            <button class="seg-btn ${snap.role === "Secondary" ? "active" : ""}" data-role="Secondary">副设备（被控端）</button>
          </div>
          ${
            snap.role === "Primary"
              ? `<div class="setting-row">
                   <div>
                     <div style="font-weight:500;">启动时自动连接副设备</div>
                     <div class="card-desc">${snap.last_peer_ip ? `上次配对地址：${esc(snap.last_peer_ip)}:${snap.last_peer_port ?? 34567}（仅提示，自动连接仍只认已信任指纹）` : "仅自动连接已信任设备，未信任设备请在下方手动连接"}</div>
                   </div>
                   <label class="switch"><input type="checkbox" id="chk-auto-connect" ${snap.auto_connect_secondary ? "checked" : ""} /></label>
                 </div>
                 <div class="setting-row">
                   <div>
                     <div style="font-weight:500;">连接后直接切入副设备控制</div>
                     <div class="card-desc">开启则连上即接管副设备；关闭则滑到边缘切换</div>
                   </div>
                   <label class="switch"><input type="checkbox" id="chk-auto-switch" ${snap.auto_switch_on_connect ? "checked" : ""} /></label>
                 </div>`
              : `<div class="card-desc" style="padding-top:2px;">当前为副设备模式：已信任的主设备可自动连接；未信任设备连接时会弹窗要求核对配对码。</div>`
          }
        </section>

        <section class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">当前连接</h2>
              <p class="card-desc">局域网双通道 TLS 加密，首次连接通过 6 位配对码互信。</p>
            </div>
            ${
              peer
                ? `<div style="display:flex;gap:8px;">
                     ${peer.paired ? `<button class="btn btn-primary btn-sm" id="btn-toggle-control" ${snap.control_mode === "ControlledByRemote" ? "disabled title=\"正被对端控制，请在对端切回或按 Ctrl+Alt+Esc\"" : busyAttr("toggle-control")}>${snap.control_mode === "ControllingRemote" ? "切回本机" : snap.control_mode === "ControlledByRemote" ? "正被对端控制" : "控制对端"}</button>` : ""}
                     <button class="btn btn-danger btn-sm" id="btn-disconnect" ${busyAttr("disconnect")}>断开</button>
                   </div>`
                : ""
            }
          </div>
          ${
            peer
              ? `<div class="list-item">
                   <div class="list-item-main">
                     <div class="list-item-title">${esc(trunc(peer.device_name, 64))} (${esc(trunc(String(peer.os), 32))})</div>
                     <div class="list-item-meta">${esc(peer.addr)} · 文件端口 ${peer.transfer_port} · 指纹 ${esc(peer.cert_fingerprint.slice(0, 16))}</div>
                   </div>
                   <span class="badge ${peer.paired ? "connected" : "warn"}">${peer.paired ? "已信任" : "待确认"}</span>
                 </div>
                 ${
                   peer.paired
                     ? `<div class="input-row" style="margin-top:10px;justify-content:flex-end;">
                          <button class="btn btn-sm" id="btn-push-self-update" ${busyAttr("push-update")}>推送本机更新给对端</button>
                          <button class="btn btn-sm" id="btn-push-exe-update" ${busyAttr("push-update")}>选 EXE 推送更新…</button>
                        </div>`
                     : ""
                 }`
              : `<div class="empty-state">尚未连接对端电脑，可在下方选择自动发现的设备或手动输入 IP。</div>`
          }
        </section>

        <section class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">自动发现设备 (mDNS)</h2>
              <p class="card-desc">广播信息未经验证（可伪造），身份以连接时的证书指纹与配对码为准；标「已信任」的设备才会自动连接。</p>
            </div>
          </div>
          <div class="list">
            ${
              snap.discovered_peers.length > 0
                ? snap.discovered_peers
                    .slice(0, 64)
                    .map((p) => {
                      const trusted = snap.trusted_peers.some(
                        (tp) =>
                          tp.device_id === p.device_id &&
                          tp.cert_fingerprint
                            .toLowerCase()
                            .startsWith(p.cert_fingerprint_short.toLowerCase())
                      );
                      const isCurrent = peer?.device_id === p.device_id;
                      return `
                  <div class="list-item">
                    <div class="list-item-main">
                      <div class="list-item-title">${esc(trunc(p.device_name, 64))} (${esc(trunc(p.os, 32))}) · ${p.role === "Primary" ? "主设备" : "副设备"}${trusted ? ' <span class="badge connected">已信任</span>' : ""}</div>
                      <div class="list-item-meta">${esc(p.ip)}:${p.control_port} · 指纹 ${esc(trunc(p.cert_fingerprint_short, 16))}</div>
                    </div>
                    <button class="btn btn-primary btn-sm" data-connect-ip="${esc(p.ip)}" data-connect-port="${p.control_port}" ${isCurrent || busy.isBusy("connect") ? "disabled" : ""}>${isCurrent ? "已连接" : "连接"}</button>
                  </div>`;
                    })
                    .join("")
                : `<div class="empty-state">暂未发现其他 LanBridge 设备（如内网禁用了组播，请用下方手动 IP 直连）。</div>`
            }
          </div>
          <div class="input-row" style="margin-top:12px;">
            <input class="input" id="input-ip" placeholder="对端局域网 IP，例如 192.168.1.25" value="${esc(state.manualIp)}" />
            <input class="input input-port" id="input-port" placeholder="端口" value="${esc(state.manualPort)}" />
            <button class="btn btn-primary" id="btn-manual-connect" ${busyAttr("connect")}>连接 IP</button>
          </div>
        </section>
      </div>

      <div style="display:flex;flex-direction:column;gap:16px;">
        <section class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">屏幕相对位置</h2>
              <p class="card-desc">点击选择对端位于本机哪一侧（当前：<strong>${edgeLabel(snap.peer_edge)}</strong>）。鼠标移至该边缘即自动穿屏。</p>
            </div>
          </div>
          <div class="topology">
            <div class="topo-empty"></div>
            <button class="topo-cell ${snap.peer_edge === "Top" ? "selected" : ""}" data-edge="Top">对端在上方</button>
            <div class="topo-empty"></div>
            <button class="topo-cell ${snap.peer_edge === "Left" ? "selected" : ""}" data-edge="Left">对端在左侧</button>
            <div class="topo-cell topo-center">本机屏幕</div>
            <button class="topo-cell ${snap.peer_edge === "Right" ? "selected" : ""}" data-edge="Right">对端在右侧</button>
            <div class="topo-empty"></div>
            <button class="topo-cell ${snap.peer_edge === "Bottom" ? "selected" : ""}" data-edge="Bottom">对端在下方</button>
            <div class="topo-empty"></div>
          </div>
          <div class="card-desc" style="text-align:center;margin-top:8px;">
            快捷切换：<code>Ctrl+Alt+S</code> · 强制收回本机：<code>Ctrl+Alt+Esc</code>
          </div>
        </section>

        <section class="card">
          <h2 class="card-title" style="margin-bottom:8px;">同步与默认目录</h2>
          <div class="setting-row">
            <div>
              <div style="font-weight:500;">共享剪贴板（文字 / 图片）</div>
              <div class="card-desc">任一端复制文字或截图自动同步</div>
            </div>
            <label class="switch"><input type="checkbox" id="chk-clip" ${snap.clipboard_sync_enabled ? "checked" : ""} /></label>
          </div>
          <div class="setting-row">
            <div>
              <div style="font-weight:500;">Ctrl+C / Ctrl+V 跨机粘贴文件</div>
              <div class="card-desc">按 Ctrl+V 时按需从对端流式拉取文件</div>
            </div>
            <label class="switch"><input type="checkbox" id="chk-paste-file" ${snap.auto_paste_files_enabled ? "checked" : ""} /></label>
          </div>
          <div class="setting-row" style="flex-direction:column;align-items:stretch;">
            <div style="font-weight:500;">本机设备名</div>
            <div class="input-row">
              <input class="input" id="input-device-name" maxlength="64" placeholder="设备名（最多 64 字）" value="${esc(state.deviceNameDraft ?? snap.device_name)}" />
              <button class="btn btn-sm" id="btn-save-device-name" ${busyAttr("device-name")}>保存</button>
            </div>
            <div class="card-desc">会显示在对端发现列表与配对弹窗中。</div>
          </div>
          <div class="setting-row" style="flex-direction:column;align-items:stretch;">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <div style="font-weight:500;">默认接收目录</div>
              <button class="btn btn-sm" id="btn-pick-default-dir">更改目录</button>
            </div>
            <div class="list-item-meta" title="${esc(trunc(snap.default_save_dir, 300))}">${esc(trunc(snap.default_save_dir, 160))}</div>
          </div>
        </section>

        ${renderUpdateCard()}
      </div>
    </div>

    ${
      snap.trusted_peers.length > 0
        ? `<section class="card">
             <h2 class="card-title" style="margin-bottom:10px;">已信任设备</h2>
             <div class="list">
               ${snap.trusted_peers
                 .map(
                   (tp) => `
                 <div class="list-item">
                   <div class="list-item-main">
                     <div class="list-item-title">${esc(trunc(tp.device_name, 64))}</div>
                     <div class="list-item-meta">指纹 ${esc(tp.cert_fingerprint.slice(0, 24))}…</div>
                   </div>
                   <button class="btn btn-sm btn-danger" data-untrust-id="${esc(tp.device_id)}">移除信任</button>
                 </div>`
                 )
                 .join("")}
             </div>
           </section>`
        : ""
    }
  `;
}


/** 有新版时的顶部提示条（所有 tab 可见，支持直接一键下载并重启更新）。 */
function renderUpdateBanner(): string {
  const status = state.updateStatus;
  const check = status?.check;
  if (!check || check.status !== "update_available") return "";
  const phase = status?.phase ?? "idle";
  const busyPhase =
    phase === "checking" ||
    phase === "downloading" ||
    phase === "applying" ||
    busy.isBusy("update-action");
  const action = updatePrimaryAction(status);
  return `<div class="notice-bar info"><span>发现新版本 <strong>v${esc(check.latest_version ?? "")}</strong>（当前 v${esc(check.current_version)}）${check.can_auto_install ? "，可一键下载并重启更新" : "，需手动下载安装"}。</span><div style="display:flex;gap:8px;flex-shrink:0;">${action ? `<button class="btn btn-primary btn-sm" id="btn-banner-update" ${busyPhase ? "disabled" : ""}>${esc(action.label)}</button>` : ""}<button class="btn btn-sm" id="btn-update-banner">查看</button></div></div>`;
}

function updateStatusText(status: UpdateStatus | null): string {
  if (!status) return "尚未检查更新";
  if (status.phase === "checking") return "正在检查更新…";
  if (status.phase === "downloading") return "正在下载更新…";
  if (status.phase === "ready") return "更新已下载并通过 SHA-256 校验，可重启安装";
  if (status.phase === "applying") return "正在安装更新并重启…";
  if (status.error) return status.error;
  const check = status.check;
  if (!check) return "尚未检查更新";
  switch (check.status) {
    case "up_to_date":
      return check.reason ?? `已是最新版本（v${check.current_version}）`;
    case "no_release":
      return check.reason ?? "暂无可用 Release";
    case "update_available":
      return check.can_auto_install
        ? `发现新版本 v${check.latest_version}（${check.asset_name ?? ""}，${formatBytes(check.asset_size ?? 0)}）`
        : `发现新版本 v${check.latest_version}，但${check.reason ?? "无法自动安装"}`;
  }
}

/** 关于与更新卡片：当前版本、检查/下载/重启、令牌配置与校验口径说明。 */
function renderUpdateCard(): string {
  const status = state.updateStatus;
  const check = status?.check ?? null;
  const phase = status?.phase ?? "idle";
  const busyPhase = phase === "checking" || phase === "downloading" || phase === "applying";
  const pct = downloadPercent(status?.downloaded_bytes ?? 0, status?.total_bytes ?? 0);
  const action = updatePrimaryAction(status);
  return `
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">关于与更新</h2>
          <p class="card-desc">当前版本 v${esc(status?.current_version ?? check?.current_version ?? "—")} · 更新来源：GitHub 主源 + Gitea 兜底（免令牌 HTTPS）${check?.source ? ` · 本次命中 ${check.source === "github" ? "GitHub" : "Gitea 兜底"}` : ""}</p>
        </div>
        <button class="btn btn-sm" id="btn-check-update" ${busyPhase ? "disabled" : ""}>检查更新</button>
      </div>
      <div class="card-desc" id="update-status-text">${esc(trunc(updateStatusText(status), 500))}</div>
      ${
        check?.status === "update_available" && check.release_notes
          ? `<div class="update-notes">${esc(trunc(check.release_notes, 1000))}</div>`
          : ""
      }
      ${
        phase === "downloading" || phase === "ready"
          ? `<div class="progress-track" style="margin-top:10px;"><div class="progress-fill ${phase === "ready" ? "done" : ""}" id="update-progress-fill" style="width:${phase === "ready" ? 100 : pct}%"></div></div>
             <div class="card-desc" id="update-progress-text">${phase === "ready" ? "下载完成，校验通过" : `已下载 ${formatBytes(status?.downloaded_bytes ?? 0)} / ${formatBytes(status?.total_bytes ?? 0)}（${pct}%）`}</div>`
          : ""
      }
      <div class="input-row" style="margin-top:10px;justify-content:flex-end;">
        ${
          action
            ? `<button class="btn btn-primary btn-sm" id="${action.kind === "download_and_apply" ? "btn-download-update" : "btn-apply-update"}" ${busyPhase ? "disabled" : ""}>${esc(action.label)}</button>`
            : ""
        }
      </div>
      <div class="card-desc" style="margin-top:8px;">校验口径：下载后核对同源同版本的 SHA256SUMS.txt 与 PE 版本号（无校验文件或哈希对不上拒绝自动安装），并拒绝降级。当前无 Authenticode 代码签名，这不是代码签名校验。</div>
    </section>`;
}

function renderFilesTab(snap: BridgeSnapshot): string {
  const canSend = Boolean(snap.connected_peer?.paired);
  return `
    <section class="card">
      <div class="drop-zone ${state.dragOver ? "drag-over" : ""}" id="drop-zone">
        <div class="drop-title">将文件或文件夹拖放到此处</div>
        <div class="drop-sub">接收端会弹出提示并可自由指定保存路径；支持多文件与大文件夹流式传输。</div>
        <div class="drop-actions">
          <button class="btn" id="btn-pick-files">选择文件</button>
          <button class="btn" id="btn-pick-folder">选择文件夹</button>
        </div>
      </div>

      ${
        state.stagedPaths.length > 0
          ? `<div style="margin-top:14px;">
               <div class="card-header" style="margin-bottom:8px;">
                 <div style="font-weight:600;font-size:13.5px;">待发送清单（${state.stagedPaths.length} 项）</div>
                 <div style="display:flex;gap:8px;">
                   <button class="btn btn-sm" id="btn-clear-staged">清空</button>
                   <button class="btn btn-primary btn-sm" id="btn-send-staged" ${canSend && !busy.isBusy("send-files") ? "" : "disabled"}>
                     ${canSend ? `发送到 ${esc(trunc(snap.connected_peer!.device_name, 64))}` : "请先连接并配对设备"}
                   </button>
                 </div>
               </div>
               <div class="list">
                 ${state.stagedPaths
                   .map(
                     (p, idx) => `
                   <div class="list-item">
                     <div class="list-item-main">
                       <div class="list-item-meta" title="${esc(trunc(p, 300))}">${esc(trunc(p, 160))}</div>
                     </div>
                     <button class="btn btn-sm" data-remove-staged="${idx}">移除</button>
                   </div>`
                   )
                   .join("")}
               </div>
             </div>`
          : ""
      }
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">传输任务与历史</h2>
          <p class="card-desc">独立 TLS 文件通道传输，不阻塞键鼠操控延迟。</p>
        </div>
      </div>
      <div class="list">
        ${
          snap.transfers.length > 0
            ? snap.transfers
                .map((tr) => {
                  const pct =
                    tr.total_bytes > 0
                      ? Math.min(100, Math.round((tr.transferred_bytes / tr.total_bytes) * 100))
                      : tr.status === "Completed"
                        ? 100
                        : 0;
                  const fillCls =
                    tr.status === "Completed"
                      ? "done"
                      : tr.status === "Failed" || tr.status === "Cancelled" || tr.status === "Rejected"
                        ? "fail"
                        : "";
                  const dirTag = tr.direction === "Send" ? "发送" : "接收";
                  const modeTag =
                    tr.mode === "ClipboardPaste"
                      ? "剪贴板粘贴"
                      : tr.mode === "AppUpdate"
                        ? "应用更新"
                        : "拖拽发送";
                  return `
                    <div class="list-item" data-transfer-id="${esc(tr.transfer_id)}" style="flex-direction:column;align-items:stretch;">
                      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;">
                        <div class="list-item-main">
                          <div class="list-item-title">[${dirTag} · ${modeTag}] ${esc(trunc(tr.top_level_names.join(", "), 200))}</div>
                          <div class="list-item-meta" data-transfer-meta>
                            ${statusLabel(tr)} · ${formatBytes(tr.transferred_bytes)} / ${formatBytes(tr.total_bytes)}
                            ${tr.status === "InProgress" ? ` · ${formatSpeed(tr.speed_bytes_per_sec)}` : ""}
                            ${tr.save_dir ? ` · 保存至: ${esc(trunc(tr.save_dir, 160))}` : ""}
                            ${tr.error ? ` · 错误: ${esc(trunc(tr.error, 300))}` : ""}
                          </div>
                        </div>
                        <div style="display:flex;gap:6px;">
                          ${
                            tr.status === "InProgress"
                              ? `<button class="btn btn-danger btn-sm" data-cancel-tx="${esc(tr.transfer_id)}">取消</button>`
                              : ""
                          }
                          ${
                            tr.status === "Completed" && tr.save_dir
                              ? `<button class="btn btn-sm" data-open-dir="${esc(tr.save_dir)}">打开目录</button>`
                              : ""
                          }
                        </div>
                      </div>
                      <div class="progress-track">
                        <div class="progress-fill ${fillCls}" data-transfer-progress style="width:${pct}%"></div>
                      </div>
                    </div>`;
                })
                .join("")
            : `<div class="empty-state">暂无传输记录。</div>`
        }
      </div>
    </section>
  `;
}

function renderClipboardTab(snap: BridgeSnapshot): string {
  return `
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">剪贴板同步记录</h2>
          <p class="card-desc">文字与截图自动同步；Ctrl+C 文件仅传元数据，目标机按 Ctrl+V 时才下载到缓存并自动粘贴。</p>
          <p class="card-desc">历史说明：仅在本机内存保留最近 50 条的截断预览（明文、每条最多约 120 字），不写入磁盘、不上传；退出程序即消失。可用右侧按钮立即清除（不影响系统剪贴板当前内容）。</p>
        </div>
        <div style="display:flex;gap:8px;">
          <button class="btn btn-sm btn-danger" id="btn-clear-clip-history" ${busyAttr("clear-clip-history")}>清除同步历史</button>
          <button class="btn btn-sm" id="btn-clear-cache" ${busyAttr("clear-cache")}>清理粘贴缓存</button>
        </div>
      </div>
      <div class="list" id="clipboard-history-list">
        ${
          snap.clipboard_history.length > 0
            ? [...snap.clipboard_history]
                .reverse()
                .map(
                  (c) => `
                <div class="list-item">
                  <div class="list-item-main">
                    <div class="list-item-title">[${esc(trunc(c.direction, 16))} · ${esc(trunc(c.kind, 16))}] ${esc(trunc(c.preview, 200))}</div>
                    <div class="list-item-meta">${esc(c.timestamp)}</div>
                  </div>
                </div>`
                )
                .join("")
            : `<div class="empty-state">暂无剪贴板同步记录。</div>`
        }
      </div>
    </section>

    <section class="card">
      <h2 class="card-title" style="margin-bottom:10px;">运行日志</h2>
      <div class="log-box">
        ${
          snap.logs.length > 0
            ? snap.logs
                .map(
                  (l) =>
                    `<div class="log-line"><span class="log-ts">[${esc(trunc(l.timestamp, 16))}]</span><span class="log-${esc(trunc(l.level, 16))}">${esc(trunc(l.message, 500))}</span></div>`
                )
                .join("")
            : `<div class="log-ts">暂无日志</div>`
        }
      </div>
    </section>
  `;
}

function renderPairingModal(p: PairingPrompt): string {
  return `
    <div class="modal-backdrop">
      <div class="modal">
        <h3 class="modal-title">设备配对确认</h3>
        <p class="modal-sub">正在与 <strong>${esc(trunc(p.device_name, 64))}</strong> (${esc(trunc(p.peer_addr, 64))}) 建立安全连接。请核对两台电脑显示的是否为同一个 6 位数字；配对码由双方证书指纹推导，指纹不同则配对码必然不同：</p>
        <div class="pair-code">${esc(p.pairing_code)}</div>
        <div class="list-item-meta" style="text-align:center;margin-bottom:16px;word-break:break-all;">对端证书指纹: ${esc(trunc(p.cert_fingerprint || p.fingerprint_short, 128))}</div>
        <div class="modal-actions">
          <button class="btn btn-danger" id="btn-pair-reject" ${busyAttr("pairing")}>拒绝</button>
          <button class="btn btn-primary" id="btn-pair-accept" ${busyAttr("pairing")}>信任并连接</button>
        </div>
      </div>
    </div>
  `;
}

function renderOfferQueueList(): string {
  if (state.offerQueue.length <= 1) return "";
  const queued = state.offerQueue.slice(1);
  return `
    <div class="offer-conflict-box" style="margin-top:12px;">
      <div><strong>队列中还有 ${queued.length} 个待处理邀请</strong>（处理完当前后依次弹出）：</div>
      <div class="offer-conflict-list">
        ${queued
          .map(
            (q, i) =>
              `<div>${i + 2}. ${esc(trunc(q.peer_name, 64))} · ${q.mode === "AppUpdate" ? "应用更新" : `${q.file_count} 个文件`} · ${formatBytes(q.total_bytes)} · ${esc(trunc(q.top_level_names.join(", "), 120))}</div>`
          )
          .join("")}
      </div>
    </div>`;
}

function renderOfferModal(o: PendingFileOffer): string {
  const queueBadge =
    state.offerQueue.length > 1
      ? ` <span class="badge warn">第 1 / 共 ${state.offerQueue.length} 个邀请</span>`
      : "";
  if (o.mode === "AppUpdate") {
    return `
      <div class="modal-backdrop">
        <div class="modal">
          <h3 class="modal-title">收到应用更新推送${queueBadge}</h3>
          <p class="modal-sub">已信任设备 <strong>${esc(trunc(o.peer_name, 64))}</strong> (${esc(trunc(o.peer_ip, 64))}) 向你推送了新版程序${o.update_version ? `（版本 <strong>${esc(trunc(o.update_version, 32))}</strong>，` : "（"}<strong>${formatBytes(o.total_bytes)}</strong>）：</p>
          <div class="offer-files">
            ${o.top_level_names.slice(0, 20).map((name) => `<div>• ${esc(trunc(name, 160))}</div>`).join("")}
          </div>
          <div class="offer-conflict-box">
            确认后将通过已配对设备的加密通道下载，校验 SHA-256 与版本（拒绝降级）后自动替换当前运行中的程序并重启（约 1~2 秒）。若程序装在 Program Files 等不可写目录，普通权限下会明确报错并保留邀请，请以管理员身份运行本程序后重试。
          </div>
          ${renderOfferQueueList()}
          <div class="modal-actions">
            <button class="btn" id="btn-offer-reject" ${busyAttr("offer")}>暂不更新</button>
            <button class="btn btn-primary" id="btn-update-accept" ${busyAttr("offer")}>下载并一键重启更新</button>
          </div>
        </div>
      </div>
    `;
  }
  const dir = state.offerSaveDir || state.snapshot?.default_save_dir || "";
  const conflict = state.offerConflict;
  const conflictNames = conflict.status === "ok" ? conflict.names : [];
  const hasConflicts = canOverwrite(conflict);
  const acceptAllowed =
    canAcceptOffer(conflict) && !busy.isBusy("offer") && !busy.isBusy("offer-dir");
  return `
    <div class="modal-backdrop">
      <div class="modal">
        <h3 class="modal-title">收到文件传输请求${queueBadge}</h3>
        <p class="modal-sub"><strong>${esc(trunc(o.peer_name, 64))}</strong> (${esc(trunc(o.peer_ip, 64))}) 向你发送了 ${o.file_count} 个文件，共 <strong>${formatBytes(o.total_bytes)}</strong>：</p>
        <div class="offer-files">
          ${o.entries_preview.slice(0, 12).map((e) => `<div>• ${esc(trunc(e, 160))}</div>`).join("")}
          ${o.file_count > o.entries_preview.length ? `<div style="margin-top:4px;color:#64748b;">…等更多条目</div>` : ""}
        </div>
        <div class="offer-dir-row">
          <div class="offer-dir-text" title="${esc(trunc(dir, 300))}">保存至：${esc(trunc(dir, 160))}</div>
          <button class="btn btn-sm" id="btn-offer-change-dir" ${busy.isBusy("offer") || busy.isBusy("offer-dir") ? "disabled" : ""}>更改保存目录…</button>
        </div>
        ${
          conflict.status === "checking" || conflict.status === "unknown"
            ? `<div class="offer-conflict-box">正在检测同名文件冲突…检测完成前不能接收（避免误覆盖）。</div>`
            : conflict.status === "error"
              ? `<div class="offer-conflict-box">
                   <div><strong>同名冲突检测失败</strong>：${esc(trunc(conflict.message, 300))}</div>
                   <div>为避免误覆盖，检测成功前不能接收。请重试检测，或更换保存目录。</div>
                   <button class="btn btn-sm" id="btn-offer-retry-conflicts" style="margin-top:8px;">重试检测</button>
                 </div>`
              : hasConflicts
                ? `<div class="offer-conflict-box">
                     <div><strong>检测到 ${conflictNames.length} 个同名文件/文件夹</strong>，请选择处理方式：</div>
                     <div class="offer-conflict-list">${conflictNames.slice(0, 50).map((name) => `<div>• ${esc(trunc(name, 160))}</div>`).join("")}</div>
                   </div>`
                : ""
        }
        ${renderOfferQueueList()}
        <div class="modal-actions">
          <button class="btn btn-danger" id="btn-offer-reject" ${busyAttr("offer")}>拒绝</button>
          ${
            hasConflicts
              ? `<button class="btn" id="btn-offer-rename" ${acceptAllowed ? "" : "disabled"}>自动重命名保留两份</button>
                 <button class="btn btn-primary" id="btn-offer-overwrite" ${acceptAllowed ? "" : "disabled"}>覆盖同名文件</button>`
              : `<button class="btn btn-primary" id="btn-offer-accept" ${acceptAllowed ? "" : "disabled"}>接收并保存到此目录</button>`
          }
        </div>
      </div>
    </div>
  `;
}

function bindEvents(snap: BridgeSnapshot): void {
  const win = getCurrentWebviewWindow();

  document.getElementById("topbar")?.addEventListener("dblclick", async (ev) => {
    const target = ev.target as HTMLElement | null;
    if (target?.closest("button, input, a")) return;
    try {
      await win.toggleMaximize();
      state.isMaximized = await win.isMaximized();
      render();
    } catch (e) {
      showToast("error", String(e));
    }
  });

  document.getElementById("btn-win-min")?.addEventListener("click", () => {
    win.minimize().catch((e) => showToast("error", String(e)));
  });

  document.getElementById("btn-win-max")?.addEventListener("click", async () => {
    try {
      await win.toggleMaximize();
      state.isMaximized = await win.isMaximized();
      render();
    } catch (e) {
      showToast("error", String(e));
    }
  });

  document.getElementById("btn-win-close")?.addEventListener("click", () => {
    win.close().catch((e) => showToast("error", String(e)));
  });

  document.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.tab = btn.dataset.tab as TabKey;
      render();
    });
  });

  document.getElementById("btn-emergency")?.addEventListener("click", () => {
    invoke("emergency_release").catch((e) => showToast("error", String(e)));
  });

  const toggleBtn = document.getElementById("btn-toggle-control") as HTMLButtonElement | null;
  toggleBtn?.addEventListener("click", () => {
    void runBusy("toggle-control", toggleBtn, async () => {
      try {
        await invoke("toggle_control_remote");
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  const disconnectBtn = document.getElementById("btn-disconnect") as HTMLButtonElement | null;
  disconnectBtn?.addEventListener("click", () => {
    void runBusy("disconnect", disconnectBtn, async () => {
      try {
        await invoke("disconnect_peer");
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  const pushSelfBtn = document.getElementById("btn-push-self-update") as HTMLButtonElement | null;
  pushSelfBtn?.addEventListener("click", () => {
    void runBusy("push-update", pushSelfBtn, async () => {
      try {
        await invoke("push_app_update", { exePath: null });
        showToast("info", "已向对端推送更新请求，等待对方确认重启");
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  const pushExeBtn = document.getElementById("btn-push-exe-update") as HTMLButtonElement | null;
  pushExeBtn?.addEventListener("click", () => {
    void runBusy("push-update", pushExeBtn, async () => {
      const selected = await open({
        directory: false,
        multiple: false,
        title: "选择要推送的新版 EXE 程序",
        filters: [{ name: "Windows 可执行文件", extensions: ["exe"] }],
      });
      if (typeof selected === "string" && selected) {
        try {
          await invoke("push_app_update", { exePath: selected });
          showToast("info", "已向对端推送所选 EXE 更新请求，等待对方确认重启");
        } catch (e) {
          showToast("error", String(e));
        }
      }
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-connect-ip]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ip = btn.dataset.connectIp || "";
      const port = Number(btn.dataset.connectPort || "34567");
      void runBusy("connect", btn, async () => {
        try {
          await invoke("connect_peer", { ip, port });
        } catch (e) {
          showToast("error", String(e));
        }
      });
    });
  });

  const ipInput = document.getElementById("input-ip") as HTMLInputElement | null;
  const portInput = document.getElementById("input-port") as HTMLInputElement | null;
  ipInput?.addEventListener("input", () => {
    state.manualIp = ipInput.value;
  });
  portInput?.addEventListener("input", () => {
    state.manualPort = portInput.value;
  });

  const manualBtn = document.getElementById("btn-manual-connect") as HTMLButtonElement | null;
  const doManualConnect = () => {
    const target = validateManualTarget(state.manualIp, state.manualPort);
    if (!target.ok) {
      showToast("error", target.error);
      return;
    }
    void runBusy("connect", manualBtn, async () => {
      try {
        await invoke("connect_peer", { ip: target.ip, port: target.port });
      } catch (e) {
        showToast("error", String(e));
      }
    });
  };
  manualBtn?.addEventListener("click", doManualConnect);
  for (const input of [ipInput, portInput]) {
    input?.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") doManualConnect();
    });
  }

  document.querySelectorAll<HTMLButtonElement>("[data-edge]").forEach((btn) => {
    btn.setAttribute("aria-pressed", String(btn.classList.contains("selected")));
    btn.addEventListener("click", () => {
      const edge = btn.dataset.edge as Edge;
      invoke("set_peer_edge", { edge }).catch((e) => showToast("error", String(e)));
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-role]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const role = btn.dataset.role as DeviceRole;
      void runBusy("role", btn, async () => {
        try {
          await invoke("set_device_role", { role });
        } catch (e) {
          showToast("error", String(e));
        }
      });
    });
  });

  document.getElementById("chk-auto-connect")?.addEventListener("change", (ev) => {
    const checked = (ev.target as HTMLInputElement).checked;
    invoke("set_auto_connect_secondary", { enabled: checked }).catch((e) =>
      showToast("error", String(e))
    );
  });

  document.getElementById("chk-auto-switch")?.addEventListener("change", (ev) => {
    const checked = (ev.target as HTMLInputElement).checked;
    invoke("set_auto_switch_on_connect", { enabled: checked }).catch((e) =>
      showToast("error", String(e))
    );
  });

  document.getElementById("chk-clip")?.addEventListener("change", (ev) => {
    const checked = (ev.target as HTMLInputElement).checked;
    invoke("set_clipboard_sync", { enabled: checked }).catch((e) => showToast("error", String(e)));
  });

  document.getElementById("chk-paste-file")?.addEventListener("change", (ev) => {
    const checked = (ev.target as HTMLInputElement).checked;
    invoke("set_auto_paste_files", { enabled: checked }).catch((e) =>
      showToast("error", String(e))
    );
  });

  const deviceNameInput = document.getElementById(
    "input-device-name"
  ) as HTMLInputElement | null;
  deviceNameInput?.addEventListener("input", () => {
    state.deviceNameDraft = deviceNameInput.value;
  });
  const saveNameBtn = document.getElementById("btn-save-device-name") as HTMLButtonElement | null;
  saveNameBtn?.addEventListener("click", () => {
    const name = (state.deviceNameDraft ?? snap.device_name).trim();
    if (!name || [...name].length > 64) {
      showToast("error", "设备名需为 1..64 字");
      return;
    }
    void runBusy("device-name", saveNameBtn, async () => {
      try {
        await invoke("set_device_name", { name });
        state.deviceNameDraft = null;
        showToast("success", "设备名已保存");
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  const pickDefaultBtn = document.getElementById(
    "btn-pick-default-dir"
  ) as HTMLButtonElement | null;
  pickDefaultBtn?.addEventListener("click", () => {
    void runBusy("pick-dir", pickDefaultBtn, async () => {
      try {
        // Rust 侧选目录并登记白名单（保存目录 ACL）
        const selected = await invoke<string | null>("pick_directory", {
          title: "选择默认接收目录",
          defaultPath: snap.default_save_dir || null,
        });
        if (selected) {
          await invoke("set_default_save_dir", { dir: selected });
        }
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-untrust-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const deviceId = btn.dataset.untrustId || "";
      void runBusy(`untrust-${deviceId}`, btn, async () => {
        try {
          await invoke("remove_trusted_peer", { deviceId });
        } catch (e) {
          showToast("error", String(e));
        }
      });
    });
  });

  document.getElementById("btn-pick-files")?.addEventListener("click", async () => {
    const selected = await open({ directory: false, multiple: true, title: "选择要发送的文件" });
    if (Array.isArray(selected)) {
      appendStagedPaths(selected);
    } else if (typeof selected === "string") {
      appendStagedPaths([selected]);
    }
  });

  document.getElementById("btn-pick-folder")?.addEventListener("click", async () => {
    const selected = await open({ directory: true, multiple: false, title: "选择要发送的文件夹" });
    if (typeof selected === "string") {
      appendStagedPaths([selected]);
    }
  });

  document.getElementById("btn-clear-staged")?.addEventListener("click", () => {
    state.stagedPaths = [];
    render();
  });

  document.querySelectorAll<HTMLButtonElement>("[data-remove-staged]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.removeStaged);
      state.stagedPaths.splice(idx, 1);
      render();
    });
  });

  const sendBtn = document.getElementById("btn-send-staged") as HTMLButtonElement | null;
  sendBtn?.addEventListener("click", () => {
    if (state.stagedPaths.length === 0) return;
    void runBusy("send-files", sendBtn, async () => {
      try {
        await invoke("send_files", { paths: state.stagedPaths });
        state.stagedPaths = [];
        showToast("info", "已向对端发送接收请求，等待对方选择保存位置");
        render();
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-cancel-tx]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const transferId = btn.dataset.cancelTx || "";
      void runBusy(`cancel-${transferId}`, btn, async () => {
        try {
          await invoke("cancel_transfer", { transferId });
        } catch (e) {
          showToast("error", String(e));
        }
      });
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-open-dir]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const path = btn.dataset.openDir || "";
      invoke("open_folder", { path }).catch((e) => showToast("error", String(e)));
    });
  });

  const clearCacheBtn = document.getElementById("btn-clear-cache") as HTMLButtonElement | null;
  clearCacheBtn?.addEventListener("click", () => {
    void runBusy("clear-cache", clearCacheBtn, async () => {
      try {
        const freed = await invoke<number>("clear_paste_cache");
        showToast("success", `已清理粘贴缓存（释放 ${formatBytes(freed)}）`);
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  const clearHistoryBtn = document.getElementById(
    "btn-clear-clip-history"
  ) as HTMLButtonElement | null;
  clearHistoryBtn?.addEventListener("click", () => {
    void runBusy("clear-clip-history", clearHistoryBtn, async () => {
      try {
        await invoke("clear_clipboard_history");
        if (state.snapshot) state.snapshot.clipboard_history = [];
        showToast("success", "已清除剪贴板同步历史");
        render();
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  const pairAcceptBtn = document.getElementById("btn-pair-accept") as HTMLButtonElement | null;
  pairAcceptBtn?.addEventListener("click", () => {
    const pairing = state.pairing;
    if (!pairing) return;
    void runBusy("pairing", pairAcceptBtn, async () => {
      try {
        await invoke("respond_pairing", {
          accept: true,
          deviceId: pairing.device_id,
          pairingCode: pairing.pairing_code,
        });
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  const pairRejectBtn = document.getElementById("btn-pair-reject") as HTMLButtonElement | null;
  pairRejectBtn?.addEventListener("click", () => {
    const pairing = state.pairing;
    if (!pairing) return;
    void runBusy("pairing", pairRejectBtn, async () => {
      try {
        await invoke("respond_pairing", {
          accept: false,
          deviceId: pairing.device_id,
          pairingCode: pairing.pairing_code,
        });
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  const offerRejectBtn = document.getElementById("btn-offer-reject") as HTMLButtonElement | null;
  offerRejectBtn?.addEventListener("click", () => {
    const offer = currentOffer();
    if (!offer) return;
    void runBusy("offer", offerRejectBtn, async () => {
      try {
        await invoke("reject_offer", { transferId: offer.transfer_id });
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  const offerChangeDirBtn = document.getElementById(
    "btn-offer-change-dir"
  ) as HTMLButtonElement | null;
  offerChangeDirBtn?.addEventListener("click", () => {
    const offerAtOpen = currentOffer();
    if (!offerAtOpen) return;
    void runBusy("offer-dir", offerChangeDirBtn, async () => {
      try {
        const currentDir = state.offerSaveDir || snap.default_save_dir;
        const selected = await invoke<string | null>("pick_directory", {
          title: "选择文件保存位置",
          defaultPath: currentDir || null,
        });
        // 选择期间队首已变化则丢弃结果，不套到下一个邀请上
        if (
          selected &&
          shouldApplyPickedDir(
            offerAtOpen.transfer_id,
            currentOffer()?.transfer_id ?? null
          )
        ) {
          state.offerSaveDir = selected;
          await refreshOfferConflicts();
        }
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  document.getElementById("btn-offer-retry-conflicts")?.addEventListener("click", () => {
    void refreshOfferConflicts();
  });

  const acceptWithPolicy = (policy: FileConflictPolicy, btn: HTMLButtonElement | null) => {
    const offer = currentOffer();
    if (!offer) return;
    // fail-closed：冲突检测未成功时前端先拦（后端 ACL/校验仍会复检）
    if (!canAcceptOffer(state.offerConflict)) {
      showToast("error", "同名冲突检测未完成，暂不能接收");
      return;
    }
    if (policy === "Overwrite" && !canOverwrite(state.offerConflict)) {
      showToast("error", "未检测到同名冲突，无需覆盖");
      return;
    }
    const saveDir = state.offerSaveDir || snap.default_save_dir;
    void runBusy("offer", btn, async () => {
      try {
        await invoke("accept_offer", {
          transferId: offer.transfer_id,
          saveDir,
          conflictPolicy: policy,
        });
      } catch (e) {
        showToast("error", String(e));
      }
    });
  };

  const offerAcceptBtn = document.getElementById("btn-offer-accept") as HTMLButtonElement | null;
  offerAcceptBtn?.addEventListener("click", () => acceptWithPolicy("Rename", offerAcceptBtn));
  const offerRenameBtn = document.getElementById("btn-offer-rename") as HTMLButtonElement | null;
  offerRenameBtn?.addEventListener("click", () => acceptWithPolicy("Rename", offerRenameBtn));
  const offerOverwriteBtn = document.getElementById(
    "btn-offer-overwrite"
  ) as HTMLButtonElement | null;
  offerOverwriteBtn?.addEventListener("click", () =>
    acceptWithPolicy("Overwrite", offerOverwriteBtn)
  );

  const updateAcceptBtn = document.getElementById("btn-update-accept") as HTMLButtonElement | null;
  updateAcceptBtn?.addEventListener("click", () => {
    const offer = currentOffer();
    if (!offer) return;
    void runBusy("offer", updateAcceptBtn, async () => {
      try {
        await invoke("accept_app_update", { transferId: offer.transfer_id });
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });
  document.getElementById("btn-update-banner")?.addEventListener("click", () => {
    state.tab = "kvm";
    render();
  });

  const restartAdminBtn = document.getElementById(
    "btn-restart-admin"
  ) as HTMLButtonElement | null;
  restartAdminBtn?.addEventListener("click", () => {
    void runBusy("restart-admin", restartAdminBtn, async () => {
      try {
        await invoke("restart_as_admin");
      } catch (e) {
        showToast("error", String(e));
      }
    });
  });

  const bannerUpdateBtn = document.getElementById(
    "btn-banner-update"
  ) as HTMLButtonElement | null;
  bannerUpdateBtn?.addEventListener("click", () => {
    const action = updatePrimaryAction(state.updateStatus);
    if (!action) return;
    state.tab = "kvm";
    render();
    void runBusy("update-action", bannerUpdateBtn, () =>
      action.kind === "download_and_apply" ? downloadAndApplyUpdate() : applyDownloadedUpdate()
    );
  });

  const checkUpdateBtn = document.getElementById("btn-check-update") as HTMLButtonElement | null;
  checkUpdateBtn?.addEventListener("click", () => {
    void runBusy("check-update", checkUpdateBtn, () => checkForUpdate(true));
  });

  const downloadUpdateBtn = document.getElementById(
    "btn-download-update"
  ) as HTMLButtonElement | null;
  downloadUpdateBtn?.addEventListener("click", () => {
    void runBusy("update-action", downloadUpdateBtn, downloadAndApplyUpdate);
  });

  const applyUpdateBtn = document.getElementById("btn-apply-update") as HTMLButtonElement | null;
  applyUpdateBtn?.addEventListener("click", () => {
    void runBusy("update-action", applyUpdateBtn, applyDownloadedUpdate);
  });
}

/** 下载并自动重启应用更新：校验失败停止，安装失败保留 ready 供直接重试。 */
async function downloadAndApplyUpdate(): Promise<void> {
  try {
    state.updateStatus = await invoke<UpdateStatus>("download_update");
    render();
  } catch (e) {
    showToast("error", String(e));
    await refreshUpdateStatus();
    render();
    return;
  }
  if (state.updateStatus?.phase === "ready") {
    showToast("info", "校验通过，正在重启并应用更新…");
    await applyDownloadedUpdate();
  }
}

/** 应用已下载并通过校验的更新（成功时后端拉起新版并退出本进程）。 */
async function applyDownloadedUpdate(): Promise<void> {
  try {
    await invoke("apply_update");
  } catch (e) {
    showToast("error", String(e));
    await refreshUpdateStatus();
    render();
  }
}

/** 拉取后端更新状态（当前版本/令牌有无/阶段），失败静默保留旧状态。 */
async function refreshUpdateStatus(): Promise<void> {
  try {
    state.updateStatus = await invoke<UpdateStatus>("get_update_status");
  } catch {
    // 引擎未就绪等场景下不打扰用户，卡片保持「尚未检查」
  }
}

/**
 * 检查 Release 更新。启动自动检查（manual=false）只在有新版时提示，
 * 网络失败只更新卡片文案、不弹窗打扰；手动检查则明确反馈。
 */
async function checkForUpdate(manual: boolean): Promise<void> {
  if (state.updateStatus) {
    state.updateStatus = { ...state.updateStatus, phase: "checking", error: null };
    render();
  }
  try {
    const check = await invoke<UpdateCheckResult>("check_update");
    await refreshUpdateStatus();
    if (check.status === "update_available") {
      showToast("info", `发现新版本 v${check.latest_version}，可在「关于与更新」中一键更新`);
    } else if (manual) {
      showToast("success", updateStatusText(state.updateStatus));
    }
  } catch (e) {
    await refreshUpdateStatus();
    if (manual) showToast("error", String(e));
  }
  render();
}

/** 下载进度局部更新：只改进度条与文案，不全量重渲染打断输入。 */
function updateProgressDom(progress: UpdateProgress): boolean {
  const fill = document.getElementById("update-progress-fill");
  const text = document.getElementById("update-progress-text");
  if (!fill || !text) return false;
  fill.style.width = `${progress.percent}%`;
  text.textContent = `已下载 ${formatBytes(progress.downloaded_bytes)} / ${formatBytes(progress.total_bytes)}（${progress.percent}%）`;
  return true;
}

/**
 * 同名冲突检测（fail-closed）：检测中/失败都禁止接受；
 * token 防竞态——目录或队首邀请变化后，旧检测结果直接丢弃。
 */
async function refreshOfferConflicts(): Promise<void> {
  const offer = currentOffer();
  const saveDir = state.offerSaveDir || state.snapshot?.default_save_dir || "";
  const token = ++state.conflictCheckToken;
  if (!offer || offer.mode === "AppUpdate" || !saveDir) {
    state.offerConflict = { status: "unknown" };
    render();
    return;
  }
  state.offerConflict = { status: "checking" };
  render();
  try {
    const names = await invoke<string[]>("check_name_conflicts", {
      saveDir,
      names: offer.top_level_names,
    });
    if (token !== state.conflictCheckToken) return;
    state.offerConflict = { status: "ok", names };
  } catch (e) {
    if (token !== state.conflictCheckToken) return;
    state.offerConflict = { status: "error", message: String(e) };
  }
  render();
}

/** 队首邀请变化时重置保存目录与冲突状态，并触发新一轮检测。 */
function onOfferHeadChanged(): void {
  state.offerSaveDir = state.snapshot?.default_save_dir || "";
  state.offerConflict = { status: "unknown" };
  const head = currentOffer();
  if (head && head.mode !== "AppUpdate") {
    void refreshOfferConflicts();
  } else {
    render();
  }
}

function appendStagedPaths(paths: string[]): void {
  const existing = new Set(state.stagedPaths);
  for (const p of paths) {
    if (p && !existing.has(p)) {
      state.stagedPaths.push(p);
      existing.add(p);
    }
  }
  state.tab = "files";
  render();
}

/** 局部更新：传输进度只改对应条目的状态行与进度条，不全量重渲染。 */
function updateTransferDom(tr: TransferProgressEvent): boolean {
  const item = document.querySelector<HTMLElement>(
    `[data-transfer-id="${CSS.escape(tr.transfer_id)}"]`
  );
  if (!item) return false;
  const meta = item.querySelector<HTMLElement>("[data-transfer-meta]");
  const bar = item.querySelector<HTMLElement>("[data-transfer-progress]");
  if (!meta || !bar) return false;
  const pct =
    tr.total_bytes > 0
      ? Math.min(100, Math.round((tr.transferred_bytes / tr.total_bytes) * 100))
      : tr.status === "Completed"
        ? 100
        : 0;
  bar.style.width = `${pct}%`;
  bar.className = `progress-fill ${
    tr.status === "Completed"
      ? "done"
      : tr.status === "Failed" || tr.status === "Cancelled" || tr.status === "Rejected"
        ? "fail"
        : ""
  }`;
  meta.textContent =
    `${statusLabel(tr)} · ${formatBytes(tr.transferred_bytes)} / ${formatBytes(tr.total_bytes)}` +
    (tr.status === "InProgress" ? ` · ${formatSpeed(tr.speed_bytes_per_sec)}` : "") +
    (tr.save_dir ? ` · 保存至: ${trunc(tr.save_dir, 160)}` : "") +
    (tr.error ? ` · 错误: ${trunc(tr.error, 300)}` : "");
  return true;
}

/** 局部更新：新日志只追加一行；用户不在底部时不抢滚动。 */
function appendLogDom(entry: { timestamp: string; level: string; message: string }): boolean {
  const box = document.querySelector<HTMLElement>(".log-box");
  if (!box) return false;
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 24;
  if (box.querySelector(".log-ts")?.textContent === "暂无日志") box.innerHTML = "";
  const line = document.createElement("div");
  line.className = "log-line";
  const ts = document.createElement("span");
  ts.className = "log-ts";
  ts.textContent = `[${trunc(entry.timestamp, 16)}]`;
  const msg = document.createElement("span");
  msg.className = `log-${trunc(entry.level, 16)}`;
  msg.textContent = trunc(entry.message, 500);
  line.append(ts, msg);
  box.appendChild(line);
  while (box.children.length > 200) box.firstElementChild?.remove();
  if (atBottom) box.scrollTop = box.scrollHeight;
  return true;
}

/** 应用一份快照（序号守卫 + 邀请队列对账），返回是否已应用。 */
function applySnapshot(snap: BridgeSnapshot): boolean {
  if (!shouldApplySnapshot(state.lastSnapshotSeq, snap.snapshot_seq ?? 0)) {
    return false;
  }
  state.lastSnapshotSeq = snap.snapshot_seq ?? 0;
  state.snapshot = snap;
  state.startupError = null;
  // 配对/邀请弹窗状态以快照为准恢复（事件队列有界，事件可能被淘汰）
  state.pairing = snap.pending_pairing;
  const headBefore = currentOffer()?.transfer_id ?? null;
  state.offerQueue = mergeOfferQueue(state.offerQueue, snap.incoming_offers);
  const headAfter = currentOffer()?.transfer_id ?? null;
  if (headBefore !== headAfter) {
    onOfferHeadChanged();
  } else {
    render();
  }
  return true;
}

function applyEvent(ev: EngineEvent): void {
  switch (ev.type) {
    case "Snapshot":
      applySnapshot(ev.payload);
      break;
    case "PairingRequest":
      // 已有待确认弹窗时不被另一台设备的请求覆盖，与引擎侧槽位绑定保持一致
      if (!state.pairing || state.pairing.device_id === ev.payload.device_id) {
        state.pairing = ev.payload;
      }
      render();
      break;
    case "PairingCleared":
      state.pairing = null;
      render();
      break;
    case "IncomingFileOffer": {
      // 入队而非顶掉：正在处理的队首邀请不受新邀请打扰
      const headBefore = currentOffer()?.transfer_id ?? null;
      state.offerQueue = enqueueOffer(state.offerQueue, ev.payload);
      if (headBefore !== (currentOffer()?.transfer_id ?? null)) {
        onOfferHeadChanged();
      } else {
        render();
      }
      break;
    }
    case "OfferCleared": {
      const headBefore = currentOffer()?.transfer_id ?? null;
      state.offerQueue = removeOffer(state.offerQueue, ev.payload.transfer_id);
      if (headBefore !== (currentOffer()?.transfer_id ?? null)) {
        onOfferHeadChanged();
      } else {
        render();
      }
      break;
    }
    case "TransferUpdated":
      if (state.snapshot) {
        const idx = state.snapshot.transfers.findIndex(
          (t) => t.transfer_id === ev.payload.transfer_id
        );
        const isNew = idx < 0;
        if (idx >= 0) {
          state.snapshot.transfers[idx] = ev.payload;
        } else {
          state.snapshot.transfers.unshift(ev.payload);
        }
        // 高频进度走局部更新；新条目/终态（按钮变化）才全量渲染
        const terminal = ["Completed", "Failed", "Cancelled", "Rejected"].includes(
          ev.payload.status
        );
        if (isNew || terminal || state.tab !== "files" || !updateTransferDom(ev.payload)) {
          if (state.tab === "files" || isNew) render();
        }
      }
      break;
    case "ClipboardUpdated":
      if (state.snapshot) {
        state.snapshot.clipboard_history.push(ev.payload);
        if (state.snapshot.clipboard_history.length > 50) {
          state.snapshot.clipboard_history.shift();
        }
        if (state.tab === "clipboard") render();
      }
      break;
    case "RemoteClipboardFilesReady":
      if (state.snapshot) {
        state.snapshot.remote_clipboard_files = ev.payload;
        render();
      }
      break;
    case "ControlModeChanged":
      if (state.snapshot) {
        state.snapshot.control_mode = ev.payload;
        render();
      }
      break;
    case "Log":
      if (state.snapshot) {
        state.snapshot.logs.push(ev.payload);
        if (state.snapshot.logs.length > 200) {
          state.snapshot.logs.shift();
        }
        if (state.tab === "clipboard" && !appendLogDom(ev.payload)) render();
      }
      break;
    case "Toast":
      showToast(ev.payload.level, trunc(ev.payload.message, 500));
      break;
  }
}

/** 读取初始快照：失败时显示可见错误与重试入口，不无限等待。 */
async function loadInitialSnapshot(): Promise<void> {
  try {
    const snap = await invoke<BridgeSnapshot>("get_snapshot");
    // 启动竞态：事件可能已先到并应用了更新的快照，旧结果不得覆盖
    applySnapshot(snap);
  } catch (e) {
    if (!state.snapshot) {
      state.startupError = `读取初始状态失败: ${String(e)}`;
      render();
    } else {
      showToast("error", `读取初始状态失败: ${String(e)}`);
    }
  }
}

async function bootstrap(): Promise<void> {
  render();

  try {
    await listen<EngineEvent>("bridge-event", (event) => {
      applyEvent(event.payload);
    });
    await listen<UpdateProgress>("update-progress", (event) => {
      if (state.updateStatus) {
        state.updateStatus = {
          ...state.updateStatus,
          phase: "downloading",
          downloaded_bytes: event.payload.downloaded_bytes,
          total_bytes: event.payload.total_bytes,
        };
      }
      if (!updateProgressDom(event.payload)) render();
    });
    await listen("tray-check-update", () => {
      state.tab = "kvm";
      render();
      void checkForUpdate(true);
    });
  } catch (e) {
    state.startupError = `订阅引擎事件失败: ${String(e)}`;
    render();
  }

  // Tauri v2 原生文件拖放事件：直接获取本地绝对路径（支持文件与文件夹）
  const win = getCurrentWebviewWindow();
  state.isMaximized = await win.isMaximized().catch(() => false);
  await win.onResized(async () => {
    const next = await win.isMaximized().catch(() => false);
    if (next !== state.isMaximized) {
      state.isMaximized = next;
      render();
    }
  });
  await win.onDragDropEvent((event) => {
    if (event.payload.type === "over") {
      if (!state.dragOver) {
        state.dragOver = true;
        if (state.tab === "files") render();
      }
    } else if (event.payload.type === "leave") {
      if (state.dragOver) {
        state.dragOver = false;
        if (state.tab === "files") render();
      }
    } else if (event.payload.type === "drop") {
      state.dragOver = false;
      if (event.payload.paths.length > 0) {
        appendStagedPaths(event.payload.paths);
        showToast("info", `已添加 ${event.payload.paths.length} 项到待发送清单`);
      } else {
        render();
      }
    }
  });

  await loadInitialSnapshot();

  // 启动自动检查更新（不阻塞启动；有新版才提示，未配置令牌只在卡片说明）
  void refreshUpdateStatus().then(() => checkForUpdate(false));

  // 兜底：WebView2 在前台获焦时会干扰同进程 WH_KEYBOARD_LL；捕获阶段拦截并在远程控制期间主动让出焦点
  window.addEventListener(
    "keydown",
    (ev) => {
      const mode = state.snapshot?.control_mode;
      if (mode === "Local") {
        if (ev.ctrlKey && ev.altKey && ev.code === "KeyS") {
          ev.preventDefault();
          ev.stopPropagation();
          invoke("toggle_control_remote").catch((e) => showToast("error", String(e)));
        }
        return;
      }
      if (mode === "ControllingRemote") {
        ev.preventDefault();
        ev.stopPropagation();
        if (ev.ctrlKey && ev.altKey && ev.code === "Escape") {
          invoke("emergency_release").catch((e) => showToast("error", String(e)));
        } else if (ev.ctrlKey && ev.altKey && ev.code === "KeyS") {
          invoke("toggle_control_remote").catch((e) => showToast("error", String(e)));
        } else {
          invoke("release_focus_for_remote").catch(() => {});
        }
      }
    },
    true
  );

  render();
}

void bootstrap();
