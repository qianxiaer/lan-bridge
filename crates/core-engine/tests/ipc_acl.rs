//! 第四批集成负例：IPC 参数校验与保存目录 ACL（公开 API 层）。
//! 单元测试在 ipc_validation 模块内，这里验证 app 层实际调用的
//! 组合口径：校验 + 白名单判定串起来后，任意目录/公网地址/不存在
//! 路径都进不了引擎。

use std::collections::HashSet;
use std::fs;

use lan_bridge_core_engine::{
    check_save_dir_acl, validate_conflict_names, validate_connect_target, validate_existing_dir,
    validate_send_paths,
};

#[test]
fn arbitrary_save_dir_rejected_until_user_picks_it() {
    let tmp = tempfile::tempdir().unwrap();
    let default_dir = tmp.path().join("Downloads");
    let picked = tmp.path().join("picked");
    let arbitrary = tmp.path().join("arbitrary");
    for d in [&default_dir, &picked, &arbitrary] {
        fs::create_dir_all(d).unwrap();
    }

    // 前端凭空指定任意已存在目录：校验能过存在性，但 ACL 拒绝
    let cand = validate_existing_dir(arbitrary.to_str().unwrap(), "保存目录").unwrap();
    assert!(check_save_dir_acl(&cand, Some(&default_dir), &HashSet::new()).is_err());

    // 用户在 Rust 侧目录选择框选过（登记白名单）后放行
    let mut whitelist = HashSet::new();
    whitelist.insert(picked.canonicalize().unwrap());
    let cand = validate_existing_dir(picked.to_str().unwrap(), "保存目录").unwrap();
    assert!(check_save_dir_acl(&cand, Some(&default_dir), &whitelist).is_ok());

    // 默认保存目录始终放行
    let cand = validate_existing_dir(default_dir.to_str().unwrap(), "保存目录").unwrap();
    assert!(check_save_dir_acl(&cand, Some(&default_dir), &HashSet::new()).is_ok());

    // 符号链接跳到白名单外：规范化后不命中，拒绝
    #[cfg(unix)]
    {
        let link = tmp.path().join("link-to-arbitrary");
        std::os::unix::fs::symlink(&arbitrary, &link).unwrap();
        let cand = validate_existing_dir(link.to_str().unwrap(), "保存目录").unwrap();
        assert!(check_save_dir_acl(&cand, Some(&default_dir), &whitelist).is_err());
    }
}

#[test]
fn connect_and_send_and_conflict_negatives() {
    // 公网地址与特权端口进不了 connect_peer
    assert!(validate_connect_target("8.8.8.8", 34567).is_err());
    assert!(validate_connect_target("192.168.1.25", 22).is_err());
    assert!(validate_connect_target("192.168.1.25", 34567).is_ok());

    // 不存在路径 / UNC 进不了 send_files
    assert!(validate_send_paths(&["/definitely/not/here-xyz".to_string()]).is_err());
    assert!(validate_send_paths(&[r"\\attacker\share\x".to_string()]).is_err());

    // 路径穿越文件名进不了冲突检测（防探测任意路径）
    assert!(validate_conflict_names(&["../../etc/passwd".to_string()]).is_err());
    assert!(validate_conflict_names(&["ok.txt".to_string()]).is_ok());
}
