// 前端纯逻辑负例/边界测试（node:test，无 DOM 依赖）。
// 运行：npm test（tsc 编译到 .test-dist 后 node --test）。
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BusyGuard,
  canApplyUpdate,
  canStartDownload,
  downloadPercent,
  canAcceptOffer,
  canOverwrite,
  enqueueOffer,
  esc,
  isLanIp,
  mergeOfferQueue,
  removeOffer,
  shouldApplyPickedDir,
  shouldApplySnapshot,
  trunc,
  updatePrimaryAction,
  validateManualTarget,
} from "../src/logic.js";
import type { PendingFileOffer, UpdateStatus } from "../src/types.js";

function offer(id: string): PendingFileOffer {
  return {
    transfer_id: id,
    peer_name: "对端",
    peer_ip: "192.168.1.25",
    transfer_port: 34568,
    mode: "ExplicitSend",
    top_level_names: ["a.txt"],
    file_count: 1,
    total_bytes: 10,
    entries_preview: ["a.txt"],
    update_version: null,
  };
}

test("esc 转义全部 HTML 危险字符", () => {
  assert.equal(esc(`<script>alert("x")&'</script>`),
    "&lt;script&gt;alert(&quot;x&quot;)&amp;&#39;&lt;/script&gt;");
});

test("trunc 按字符截断对端长字符串", () => {
  assert.equal(trunc("abc", 10), "abc");
  assert.equal(trunc("设".repeat(100), 64).length, 65);
});

test("手动连接只允许局域网 IP 与非特权端口", () => {
  assert.equal(validateManualTarget("192.168.1.25", "34567").ok, true);
  assert.equal(validateManualTarget("10.0.0.2", "").ok, true);
  for (const bad of ["8.8.8.8", "example.com", "", "192.168.1.999", "224.0.0.1"]) {
    assert.equal(validateManualTarget(bad, "34567").ok, false, bad);
  }
  for (const port of ["0", "22", "80", "1023", "65536", "abc"]) {
    assert.equal(validateManualTarget("192.168.1.25", port).ok, false, port);
  }
  assert.equal(isLanIp("172.32.0.1"), false);
  assert.equal(isLanIp("172.31.0.1"), true);
});

test("旧快照不覆盖新事件（序号守卫）", () => {
  assert.equal(shouldApplySnapshot(5, 6), true);
  assert.equal(shouldApplySnapshot(5, 5), false);
  assert.equal(shouldApplySnapshot(5, 3), false);
  assert.equal(shouldApplySnapshot(0, 1), true);
});

test("邀请队列：多 offer 排队、队首不被新邀请顶掉", () => {
  let q = enqueueOffer([], offer("a"));
  q = enqueueOffer(q, offer("b"));
  q = enqueueOffer(q, offer("c"));
  assert.deepEqual(q.map((o) => o.transfer_id), ["a", "b", "c"]);
  // 重复到达同 id 只刷新不重复入队
  q = enqueueOffer(q, offer("b"));
  assert.deepEqual(q.map((o) => o.transfer_id), ["a", "b", "c"]);
  // 处理完队首后下一个顶上
  q = removeOffer(q, "a");
  assert.deepEqual(q.map((o) => o.transfer_id), ["b", "c"]);
});

test("邀请队列与快照对账保留顺序", () => {
  const current = [offer("b"), offer("a")];
  const snapshot = [offer("a"), offer("c")];
  // b 已消失移除，a 保持原位置，c 追加到队尾
  assert.deepEqual(
    mergeOfferQueue(current, snapshot).map((o) => o.transfer_id),
    ["a", "c"]
  );
  assert.deepEqual(mergeOfferQueue(current, []), []);
});

test("冲突检测 fail-closed：未知/检测中/失败都不许接受或覆盖", () => {
  assert.equal(canAcceptOffer({ status: "unknown" }), false);
  assert.equal(canAcceptOffer({ status: "checking" }), false);
  assert.equal(canAcceptOffer({ status: "error", message: "x" }), false);
  assert.equal(canOverwrite({ status: "error", message: "x" }), false);
  assert.equal(canAcceptOffer({ status: "ok", names: [] }), true);
  assert.equal(canOverwrite({ status: "ok", names: [] }), false);
  assert.equal(canOverwrite({ status: "ok", names: ["a.txt"] }), true);
});

test("选目录结果只套到打开选择框时的队首邀请", () => {
  assert.equal(shouldApplyPickedDir("a", "a"), true);
  // 选择期间队首已换成下一个邀请：旧选择丢弃
  assert.equal(shouldApplyPickedDir("a", "b"), false);
  assert.equal(shouldApplyPickedDir("a", null), false);
  assert.equal(shouldApplyPickedDir(null, "a"), false);
});

test("BusyGuard 防重复提交", () => {
  const guard = new BusyGuard();
  assert.equal(guard.tryAcquire("accept"), true);
  assert.equal(guard.tryAcquire("accept"), false);
  assert.equal(guard.isBusy("accept"), true);
  guard.release("accept");
  assert.equal(guard.tryAcquire("accept"), true);
});

function updateStatus(phase: UpdateStatus["phase"], canAuto: boolean): UpdateStatus {
  return {
    current_version: "0.2.0",
    phase,
    check: {
      status: "update_available",
      current_version: "0.2.0",
      latest_version: "0.3.0",
      release_name: "LanBridge v0.3.0",
      release_notes: null,
      html_url: null,
      asset_name: "lan-bridge-app.exe",
      asset_size: 100,
      asset_kind: "bare_exe",
      source: "github",
      can_auto_install: canAuto,
      reason: canAuto ? null : "无校验文件",
    },
    downloaded_bytes: 0,
    total_bytes: 100,
    error: null,
  };
}

test("更新下载/安装门禁：无校验文件不可下载，未 ready 不可安装，失败可重试", () => {
  assert.equal(canStartDownload(updateStatus("idle", true)), true);
  assert.equal(canStartDownload(updateStatus("error", true)), true, "失败应可重试");
  assert.equal(canStartDownload(updateStatus("idle", false)), false, "无校验文件拒绝自动安装");
  assert.equal(canStartDownload(updateStatus("downloading", true)), false);
  assert.equal(canStartDownload(null), false);
  assert.equal(canApplyUpdate(updateStatus("ready", true)), true);
  assert.equal(canApplyUpdate(updateStatus("idle", true)), false);
  assert.equal(canApplyUpdate(null), false);
});

test("下载进度百分比有界", () => {
  assert.equal(downloadPercent(50, 100), 50);
  assert.equal(downloadPercent(150, 100), 100);
  assert.equal(downloadPercent(10, 0), 0);
  assert.equal(downloadPercent(Number.NaN, 100), 0);
});

test("updatePrimaryAction 一键更新主按钮状态映射", () => {
  assert.equal(updatePrimaryAction(null), null);
  assert.equal(updatePrimaryAction(updateStatus("idle", false)), null);
  assert.equal(updatePrimaryAction(updateStatus("downloading", true)), null);
  assert.equal(updatePrimaryAction(updateStatus("checking", true)), null);
  assert.equal(updatePrimaryAction(updateStatus("applying", true)), null);

  assert.deepEqual(updatePrimaryAction(updateStatus("idle", true)), {
    kind: "download_and_apply",
    label: "一键下载并重启更新",
  });
  assert.deepEqual(updatePrimaryAction(updateStatus("error", true)), {
    kind: "download_and_apply",
    label: "重试下载并更新",
  });
  assert.deepEqual(updatePrimaryAction(updateStatus("ready", true)), {
    kind: "apply_only",
    label: "重试重启更新",
  });

  const installerIdle = updateStatus("idle", true);
  installerIdle.check!.asset_kind = "installer";
  assert.deepEqual(updatePrimaryAction(installerIdle), {
    kind: "download_and_apply",
    label: "一键下载并运行安装程序",
  });

  const installerReady = updateStatus("ready", true);
  installerReady.check!.asset_kind = "installer";
  assert.deepEqual(updatePrimaryAction(installerReady), {
    kind: "apply_only",
    label: "运行安装程序更新",
  });
});
