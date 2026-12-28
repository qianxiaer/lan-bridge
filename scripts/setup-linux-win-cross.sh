#!/usr/bin/env bash
# Linux Gitea act_runner 宿主机一次性初始化脚本（用于交叉编译 Windows x64 Tauri EXE）。
# 适用系统：Ubuntu/Debian。可重复执行（幂等）。
set -euo pipefail

RUNNER_USER="${RUNNER_USER:-gitea-runner}"
XWIN_DIR="${XWIN_CACHE_DIR:-/home/${RUNNER_USER}/.cache/cargo-xwin}"

echo "=== 1. 安装 LLVM / Clang / LLD / NSIS / curl 系统依赖 ==="
apt-get update -qq
apt-get install -y --no-install-recommends clang lld llvm nsis curl ca-certificates

for tool in clang-cl lld-link llvm-lib llvm-rc llvm-cvtres makensis; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "错误: 安装后仍未找到 $tool" >&2
    exit 1
  fi
done

echo "=== 1.5 安装全局 @tauri-apps/cli（用于交叉打包 NSIS 安装包） ==="
if ! command -v tauri >/dev/null 2>&1; then
  npm install -g @tauri-apps/cli
  TAURI_BIN="$(command -v tauri || true)"
  if [ -n "$TAURI_BIN" ] && [ "$TAURI_BIN" != "/usr/local/bin/tauri" ] && [ ! -e /usr/local/bin/tauri ]; then
    ln -s "$TAURI_BIN" /usr/local/bin/tauri
  fi
fi
tauri --version

echo "=== 2. 为 ${RUNNER_USER} 安装 Windows MSVC target 与 cargo-xwin ==="
su - "$RUNNER_USER" -s /bin/bash -c '
  set -euo pipefail
  export PATH="$HOME/.cargo/bin:$PATH"
  rustup target add x86_64-pc-windows-msvc
  if ! command -v cargo-xwin >/dev/null 2>&1; then
    cargo install --locked cargo-xwin
  fi
  echo "rustc: $(rustc -V)"
  echo "cargo-xwin: $(cargo-xwin --version)"
  echo "targets:"
  rustup target list --installed
'

echo "=== 3. 检查 XWIN_CACHE_DIR ==="
echo "XWIN_CACHE_DIR=${XWIN_DIR}"
if [ -d "${XWIN_DIR}/xwin" ]; then
  echo "检测到已有 xwin SDK 缓存，跳过下载。"
else
  echo "提示: 尚未预热 ${XWIN_DIR}/xwin，首次执行 cargo xwin build 时会自动拉取 Windows SDK/CRT 缓存。"
fi
echo "完成。"
