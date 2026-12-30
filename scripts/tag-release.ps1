<#
.SYNOPSIS
  同步 LanBridge 版本号、创建发布提交与 Annotated Tag 并推送到 GitHub，
  触发 GitHub Actions (.github/workflows/release.yml) 自动编译打包发版（本机不编译）。
.EXAMPLE
  .\scripts\tag-release.ps1 -Version 0.2.1 -DryRun
  .\scripts\tag-release.ps1 -Version 0.2.1
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,

    [switch]$DryRun,

    [switch]$NoPush
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "版本号格式不合法: '$Version'（期望形如 0.2.1）"
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$Tag = "v$Version"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Invoke-Git {
    param([string[]]$GitArgs)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $output = & git -C $RepoRoot @GitArgs 2>&1
    $exitCode = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($exitCode -ne 0) {
        throw "git $($GitArgs -join ' ') 失败 (exit $exitCode): $output"
    }
    return $output
}

$branch = (Invoke-Git @('rev-parse', '--abbrev-ref', 'HEAD')).Trim()
if ($branch -ne 'main') {
    throw "当前分支为 '$branch'，发版必须在 'main' 分支执行"
}

$status = Invoke-Git @('status', '--porcelain')
if ($status) {
    throw "工作区不干净，请先提交或暂存现有改动后再发版:`n$($status -join "`n")"
}

# 检查本地与远端 Tag 是否已存在
$localTag = & git -C $RepoRoot tag -l $Tag
if ($localTag) {
    throw "本地已存在 Tag '$Tag'"
}
$remoteTag = & git -C $RepoRoot ls-remote --tags origin "refs/tags/$Tag"
if ($LASTEXITCODE -ne 0) {
    throw "查询远端 Tag 失败"
}
if ($remoteTag) {
    throw "远端 GitHub 已存在 Tag '$Tag'"
}

$CargoTomlPath = Join-Path $RepoRoot 'Cargo.toml'
$TauriConfPath = Join-Path $RepoRoot 'crates\app-tauri\tauri.conf.json'
$UiPkgPath     = Join-Path $RepoRoot 'ui\package.json'
$CargoLockPath = Join-Path $RepoRoot 'Cargo.lock'

$cargoRaw = [System.IO.File]::ReadAllText($CargoTomlPath)
$tauriRaw = [System.IO.File]::ReadAllText($TauriConfPath)
$uiRaw    = [System.IO.File]::ReadAllText($UiPkgPath)

# 仅替换 [workspace.package] 区块内的 version 字段
$cargoRegex = [regex]'(?ms)(\[workspace\.package\].*?^\s*version\s*=\s*")([^"]+)(")'
if (-not $cargoRegex.IsMatch($cargoRaw)) {
    throw "未在 Cargo.toml 的 [workspace.package] 中找到 version 字段"
}
$oldVersion = $cargoRegex.Match($cargoRaw).Groups[2].Value

$tauriRegex = [regex]'(?m)^(\s*"version"\s*:\s*")([^"]+)(")'
if (-not $tauriRegex.IsMatch($tauriRaw)) {
    throw "未在 tauri.conf.json 中找到 version 字段"
}

$uiRegex = [regex]'(?m)^(\s*"version"\s*:\s*")([^"]+)(")'
if (-not $uiRegex.IsMatch($uiRaw)) {
    throw "未在 ui/package.json 中找到 version 字段"
}

# 禁止降级或同版本发版
function Parse-SemVer([string]$v) {
    $parts = $v.Split('.') | ForEach-Object { [int]$_ }
    return [version]::new($parts[0], $parts[1], $parts[2])
}
if ((Parse-SemVer $Version) -le (Parse-SemVer $oldVersion)) {
    throw "目标版本 $Version 必须高于当前版本 $oldVersion"
}

Write-Host "准备发版: $oldVersion -> $Version (Tag: $Tag)"
if ($DryRun) {
    Write-Host "[DryRun] 将更新 Cargo.toml / crates/app-tauri/tauri.conf.json / ui/package.json / Cargo.lock"
    Write-Host "[DryRun] 将提交 'release: 发布 $Tag' 并创建 Annotated Tag '$Tag'"
    if (-not $NoPush) {
        Write-Host "[DryRun] 将推送 origin main 与 origin $Tag（触发 GitHub Actions 发版）"
    }
    exit 0
}

$cargoUpdated = $cargoRegex.Replace($cargoRaw, "`${1}$Version`${3}", 1)
$tauriUpdated = $tauriRegex.Replace($tauriRaw, "`${1}$Version`${3}", 1)
$uiUpdated    = $uiRegex.Replace($uiRaw, "`${1}$Version`${3}", 1)

[System.IO.File]::WriteAllText($CargoTomlPath, $cargoUpdated, $Utf8NoBom)
[System.IO.File]::WriteAllText($TauriConfPath, $tauriUpdated, $Utf8NoBom)
[System.IO.File]::WriteAllText($UiPkgPath, $uiUpdated, $Utf8NoBom)

# 刷新 Cargo.lock 中 workspace crate 的版本号（离线不联网改第三方依赖）
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& cargo update --manifest-path $CargoTomlPath --workspace --offline
$cargoExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($cargoExit -ne 0) {
    throw "刷新 Cargo.lock 失败（exit $cargoExit）"
}

Invoke-Git @('add', '--', 'Cargo.toml', 'Cargo.lock', 'crates/app-tauri/tauri.conf.json', 'ui/package.json') | Out-Null
Invoke-Git @('commit', '-m', "release: 发布 $Tag") | Out-Null
Invoke-Git @('tag', '-a', $Tag, '-m', "Release $Tag") | Out-Null

Write-Host "已创建提交与标签: $Tag"
if ($NoPush) {
    Write-Host "已指定 -NoPush，请稍后手动执行: git push origin main; git push origin $Tag"
    exit 0
}

Invoke-Git @('push', 'origin', 'main') | Out-Null
Invoke-Git @('push', 'origin', $Tag) | Out-Null
Write-Host "已推送 main 与 $Tag 到 GitHub，请前往 GitHub Actions 查看云端自动编译发版进度。"
