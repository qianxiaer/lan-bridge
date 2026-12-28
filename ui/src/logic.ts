// 前端纯逻辑（无 DOM / 无 Tauri 依赖，可单测）：
// 转义与截断、手动连接校验、邀请队列、快照序号、冲突检测状态、防重复提交。
import type { PendingFileOffer, UpdateStatus } from "./types.js";

/** HTML 转义：所有对端/用户字符串进 innerHTML 前必须过这里。 */
export function esc(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/** 对端字符串渲染长度上限（按字符数截断加省略号），防超长名称撑爆 UI。 */
export function trunc(raw: string, maxChars: number): string {
  const chars = [...raw];
  if (chars.length <= maxChars) return raw;
  return chars.slice(0, maxChars).join("") + "…";
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

export function formatSpeed(bps: number): string {
  return `${formatBytes(bps)}/s`;
}

/** 是否局域网 IPv4（私网/回环/链路本地），与后端 validate_connect_target 同口径。 */
export function isLanIp(ip: string): boolean {
  const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const parts = v4.slice(1).map(Number);
    if (parts.some((n) => n > 255)) return false;
    const [a, b] = parts;
    return (
      a === 10 ||
      a === 127 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254)
    );
  }
  const lower = ip.toLowerCase();
  return lower === "::1" || lower.startsWith("fe80:") || /^f[cd][0-9a-f]{2}:/.test(lower);
}

export type ManualTargetResult =
  | { ok: true; ip: string; port: number }
  | { ok: false; error: string };

/** 手动连接输入校验（前端先行拦截，后端仍会复检）。 */
export function validateManualTarget(ipRaw: string, portRaw: string): ManualTargetResult {
  const ip = ipRaw.trim();
  if (!ip) return { ok: false, error: "请输入对端局域网 IP" };
  if (!isLanIp(ip)) {
    return { ok: false, error: "只允许连接局域网 IP（如 192.168.1.25），不连接公网地址" };
  }
  const port = Number(portRaw.trim() || "34567");
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    return { ok: false, error: "端口需在 1024..65535 之间（默认 34567）" };
  }
  return { ok: true, ip, port };
}

/** 快照序号守卫：只接受更新的快照，启动竞态的旧快照不得覆盖新事件。 */
export function shouldApplySnapshot(lastSeq: number, incomingSeq: number): boolean {
  return incomingSeq > lastSeq;
}

/**
 * 邀请队列与快照对账：保留现有队列顺序（用户正在看的队首不跳动），
 * 已消失的移除、新出现的按快照顺序追加、已存在的用快照数据刷新。
 */
export function mergeOfferQueue(
  current: PendingFileOffer[],
  fromSnapshot: PendingFileOffer[]
): PendingFileOffer[] {
  const byId = new Map(fromSnapshot.map((o) => [o.transfer_id, o]));
  const merged: PendingFileOffer[] = [];
  for (const existing of current) {
    const fresh = byId.get(existing.transfer_id);
    if (fresh) {
      merged.push(fresh);
      byId.delete(existing.transfer_id);
    }
  }
  for (const offer of fromSnapshot) {
    if (byId.has(offer.transfer_id)) merged.push(offer);
  }
  return merged;
}

/** 新邀请入队：已在队列则原地刷新，不重复、不顶掉队首。 */
export function enqueueOffer(
  queue: PendingFileOffer[],
  offer: PendingFileOffer
): PendingFileOffer[] {
  const idx = queue.findIndex((o) => o.transfer_id === offer.transfer_id);
  if (idx >= 0) {
    const next = [...queue];
    next[idx] = offer;
    return next;
  }
  return [...queue, offer];
}

export function removeOffer(queue: PendingFileOffer[], transferId: string): PendingFileOffer[] {
  return queue.filter((o) => o.transfer_id !== transferId);
}

/**
 * 冲突检测状态（fail-closed）：
 * - checking/unknown/error 时一律不允许接受（尤其不允许覆盖），
 *   绝不把「检测失败」当「无冲突」；
 * - 只有 ok 且有冲突时才展示覆盖/重命名二选一；
 * - ok 且无冲突时才展示直接接收。
 */
export type ConflictState =
  | { status: "unknown" }
  | { status: "checking" }
  | { status: "ok"; names: string[] }
  | { status: "error"; message: string };

export function canAcceptOffer(conflict: ConflictState): boolean {
  return conflict.status === "ok";
}

export function canOverwrite(conflict: ConflictState): boolean {
  return conflict.status === "ok" && conflict.names.length > 0;
}

/**
 * 目录选择结果是否仍适用于当前队首邀请：选择框打开期间队首若已
 * 变化（已接受/拒绝/过期，下一个邀请顶上），旧选择不得套到新邀请上。
 */
export function shouldApplyPickedDir(
  offerIdAtOpen: string | null,
  currentHeadId: string | null
): boolean {
  return offerIdAtOpen !== null && offerIdAtOpen === currentHeadId;
}

/** 关键按钮防重复提交：同一 key 在途时再次触发直接忽略。 */
export class BusyGuard {
  private busy = new Set<string>();

  tryAcquire(key: string): boolean {
    if (this.busy.has(key)) return false;
    this.busy.add(key);
    return true;
  }

  release(key: string): void {
    this.busy.delete(key);
  }

  isBusy(key: string): boolean {
    return this.busy.has(key);
  }
}


/** 下载进度百分比（0..100；总量未知时为 0，不假装有进度）。 */
export function downloadPercent(downloaded: number, total: number): number {
  if (!Number.isFinite(downloaded) || !Number.isFinite(total) || total <= 0) return 0;
  return Math.min(100, Math.max(0, Math.floor((downloaded / total) * 100)));
}

/**
 * 是否可开始/重试下载：必须已检查到新版、后端判定可自动安装
 * （有资产且有 SHA-256 校验文件），且当前不在检查/下载/安装中。
 * error 阶段允许重试（后端保留待更新信息）。
 */
export function canStartDownload(status: UpdateStatus | null): boolean {
  if (!status || !status.check) return false;
  if (status.phase !== "idle" && status.phase !== "error") return false;
  return status.check.status === "update_available" && status.check.can_auto_install;
}

/** 是否可一键重启安装：仅下载完成且校验通过（ready）时。 */
export function canApplyUpdate(status: UpdateStatus | null): boolean {
  return status?.phase === "ready" && status.check?.status === "update_available";
}

export interface UpdatePrimaryAction {
  kind: "download_and_apply" | "apply_only";
  label: string;
}

/**
 * 更新主操作按钮（合并为一键下载并重启更新）：
 * - 已下载校验完成（ready，如重启替换曾因目录权限失败）时直接重试安装；
 * - 有可自动安装的新版（idle/error）时一键下载并自动衔接重启安装；
 * - 其他情况无主操作按钮。
 */
export function updatePrimaryAction(status: UpdateStatus | null): UpdatePrimaryAction | null {
  if (canApplyUpdate(status)) {
    return {
      kind: "apply_only",
      label: status?.check?.asset_kind === "installer" ? "运行安装程序更新" : "重试重启更新",
    };
  }
  if (canStartDownload(status)) {
    const isInstaller = status?.check?.asset_kind === "installer";
    return {
      kind: "download_and_apply",
      label:
        status?.phase === "error"
          ? "重试下载并更新"
          : isInstaller
            ? "一键下载并运行安装程序"
            : "一键下载并重启更新",
    };
  }
  return null;
}
