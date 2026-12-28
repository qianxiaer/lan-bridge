#!/usr/bin/env python3
"""
通用多项目只读静态发版发布器（供 Gitea Actions host runner 调用）。

将某个项目的正式 Release 成品原子发布到：
  <root>/dl/<owner>/<repo>/<tag>/<asset_name>
  <root>/dl/<owner>/<repo>/latest.json

对应 Nginx 公开只读地址（免令牌）：
  https://git.askzhao.site/dl/<owner>/<repo>/latest.json
  https://git.askzhao.site/dl/<owner>/<repo>/<tag>/<asset_name>

特点：
1. 严格校验 repo / tag / asset 文件名，杜绝路径穿越；
2. 暂存写入 <root>/.staging/（在 /dl/ 之外，Nginx 不可访问），再原子切换目标目录与 latest.json；
3. 按数值 SemVer 倒序保留最近 --keep 个版本（默认 5），始终保护当前发布版本，自动清理旧版；
4. 清理 .staging/ 下超过 1 小时的残留目录；
5. 纯 Python 3 标准库，无第三方依赖。
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
TAG_RE = re.compile(r"^v([0-9]+)\.([0-9]+)\.([0-9]+)(?:\.([0-9]+))?$")
ASSET_NAME_RE = re.compile(r"^[A-Za-z0-9._+-]{1,200}$")
STALE_STAGING_SECONDS = 3600


def parse_semver(tag: str):
    m = TAG_RE.match(tag)
    if not m:
        return None
    parts = [int(m.group(i)) if m.group(i) is not None else 0 for i in range(1, 5)]
    return tuple(parts)


def validate_repo(repo: str) -> tuple[str, str]:
    if not REPO_RE.match(repo):
        raise ValueError(f"非法仓库标识: {repo!r}（期望 owner/repo）")
    owner, name = repo.split("/", 1)
    if owner in (".", "..") or name in (".", "..") or ".." in owner or ".." in name:
        raise ValueError(f"仓库标识含非法路径段: {repo!r}")
    return owner, name


def validate_tag(tag: str) -> tuple[int, int, int, int]:
    ver = parse_semver(tag)
    if ver is None:
        raise ValueError(f"非法正式版本 Tag: {tag!r}（期望形如 v0.2.2）")
    return ver


def validate_asset_name(name: str) -> None:
    if not ASSET_NAME_RE.match(name) or ".." in name or name in (".", ".."):
        raise ValueError(f"非法资产文件名: {name!r}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(256 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def cleanup_stale_staging(staging_root: Path) -> None:
    if not staging_root.is_dir():
        return
    now = time.time()
    for entry in staging_root.iterdir():
        try:
            age = now - entry.stat().st_mtime
            if age >= STALE_STAGING_SECONDS:
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry)
                else:
                    entry.unlink()
        except OSError:
            pass


def ensure_dir(path: Path, mode: int = 0o755) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def publish(args: argparse.Namespace) -> int:
    owner, repo_name = validate_repo(args.repo)
    validate_tag(args.tag)

    asset_dir = Path(args.dir).resolve()
    if not asset_dir.is_dir():
        raise ValueError(f"资产目录不存在: {asset_dir}")

    notes_real = None
    body = ""
    if args.notes_file:
        notes_path = Path(args.notes_file).resolve()
        if notes_path.is_file():
            notes_real = notes_path
            body = notes_path.read_text(encoding="utf-8").strip()

    # 收集常规非隐藏文件（排除子目录、符号链接、latest.json 与说明文件）
    source_files: list[Path] = []
    for entry in sorted(asset_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith(".") or entry.name == "latest.json":
            continue
        if entry.is_symlink() or not entry.is_file():
            continue
        if notes_real is not None and entry.resolve() == notes_real:
            continue
        validate_asset_name(entry.name)
        source_files.append(entry)

    if not source_files:
        raise ValueError(f"资产目录中没有可发布的常规文件: {asset_dir}")

    root = Path(args.root).resolve()
    dl_root = root / "dl"
    staging_root = root / ".staging"
    repo_dl_dir = dl_root / owner / repo_name
    target_tag_dir = repo_dl_dir / args.tag

    ensure_dir(dl_root, 0o755)
    ensure_dir(staging_root, 0o700)
    ensure_dir(dl_root / owner, 0o755)
    ensure_dir(repo_dl_dir, 0o755)

    cleanup_stale_staging(staging_root)

    base_url = args.base_url.rstrip("/")
    slug = f"{owner}_{repo_name}_{args.tag}_{os.getpid()}_{int(time.time())}"
    stage_tag_dir = staging_root / slug
    old_tag_backup = staging_root / f"old_{slug}"
    stage_latest = staging_root / f"latest_{slug}.json"
    stage_tag_dir.mkdir(parents=True, exist_ok=False)
    os.chmod(stage_tag_dir, 0o755)

    assets_meta = []
    try:
        for src in source_files:
            dst = stage_tag_dir / src.name
            shutil.copy2(src, dst)
            os.chmod(dst, 0o644)
            size = dst.stat().st_size
            digest = sha256_file(dst)
            assets_meta.append(
                {
                    "name": src.name,
                    "size": size,
                    "sha256": digest,
                    "browser_download_url": f"{base_url}/dl/{owner}/{repo_name}/{args.tag}/{src.name}",
                }
            )

        # 原子替换目标版本目录（同文件系统 rename，保证零半成品窗口）
        if target_tag_dir.exists():
            os.replace(target_tag_dir, old_tag_backup)
        try:
            os.replace(stage_tag_dir, target_tag_dir)
        except Exception:
            if old_tag_backup.exists() and not target_tag_dir.exists():
                os.replace(old_tag_backup, target_tag_dir)
            raise
        if old_tag_backup.exists():
            shutil.rmtree(old_tag_backup, ignore_errors=True)

        # 生成并原子切换 latest.json
        release_meta = {
            "tag_name": args.tag,
            "name": args.name if args.name else f"{repo_name} {args.tag}",
            "body": body,
            "html_url": f"{base_url}/{owner}/{repo_name}/releases/tag/{args.tag}",
            "draft": False,
            "prerelease": False,
            "published_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "assets": assets_meta,
        }
        stage_latest.write_text(
            json.dumps(release_meta, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        os.chmod(stage_latest, 0o644)
        os.replace(stage_latest, repo_dl_dir / "latest.json")
    finally:
        if stage_tag_dir.exists():
            shutil.rmtree(stage_tag_dir, ignore_errors=True)
        if stage_latest.exists():
            try:
                stage_latest.unlink()
            except OSError:
                pass

    # 按数值 SemVer 倒序清理旧版本目录（永远保护当前版本）
    version_dirs = []
    for entry in repo_dl_dir.iterdir():
        if entry.is_dir() and not entry.is_symlink():
            ver = parse_semver(entry.name)
            if ver is not None:
                version_dirs.append((ver, entry))
    version_dirs.sort(key=lambda item: item[0], reverse=True)

    kept: list[str] = []
    removed: list[str] = []
    if args.keep > 0:
        keep_names = {entry.name for _, entry in version_dirs[: args.keep]}
        keep_names.add(args.tag)
        # 若当前版本不在前 keep 名内，仍保留当前版本并相应裁减最旧的凑齐数量
        if len(keep_names) > args.keep:
            for _, entry in reversed(version_dirs):
                if entry.name != args.tag and entry.name in keep_names:
                    keep_names.remove(entry.name)
                    if len(keep_names) <= args.keep:
                        break
        for _, entry in version_dirs:
            if entry.name in keep_names:
                kept.append(entry.name)
            else:
                shutil.rmtree(entry, ignore_errors=True)
                removed.append(entry.name)
    else:
        kept = [entry.name for _, entry in version_dirs]

    print(f"Published latest.json: {base_url}/dl/{owner}/{repo_name}/latest.json")
    for asset in assets_meta:
        print(
            f"Asset {asset['name']}: {asset['size']} bytes sha256={asset['sha256']} url={asset['browser_download_url']}"
        )
    print(f"Kept versions ({len(kept)}): {', '.join(kept) if kept else '-'}")
    if removed:
        print(f"Removed old versions ({len(removed)}): {', '.join(removed)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="将 Gitea Release 成品原子发布到只读静态分发目录")
    p.add_argument("--repo", required=True, help="仓库标识，形如 personal/lan-bridge")
    p.add_argument("--tag", required=True, help="正式版本 Tag，形如 v0.2.2")
    p.add_argument("--dir", required=True, help="包含待发布资产文件的目录")
    p.add_argument("--name", default="", help="Release 显示标题（默认 <repo> <tag>）")
    p.add_argument("--notes-file", default="", help="可选：Release 更新说明文件路径")
    p.add_argument("--keep", type=int, default=5, help="每个项目保留最近 N 个版本（默认 5，<=0 不清理）")
    p.add_argument("--base-url", default="https://git.askzhao.site", help="对外访问基址")
    p.add_argument("--root", default="/var/www/public-releases", help="静态分发根目录")
    return p


if __name__ == "__main__":
    try:
        sys.exit(publish(build_parser().parse_args()))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
