use crate::model::{FileDiff, FixPlan, TargetFingerprint, VerifyStatus};
use crate::platform::{PathScope, PlatformAdapter, PlatformKind};
#[cfg(windows)]
use crate::probe::readiness::parse_powershell_execution_policy;
use crate::repair::guard::{
    assert_fingerprints_unchanged, compute_text_fingerprint, SafeFixer, SnapshotReceipt,
};
#[cfg(windows)]
use crate::repair::snapshot::{create_snapshot_with_diffs_in, update_snapshot_audit_in};
use crate::repair::snapshot::{
    read_user_path_for_uri, record_after_fingerprints_in, rollback_snapshot_with_platform_force_in,
};
use crate::rules::{app_data_dir, expand_path_vars};
#[cfg(windows)]
use anyhow::Context;
use anyhow::Result;
use std::collections::HashSet;
use std::path::PathBuf;
#[cfg(windows)]
use std::process::{Command, Output, Stdio};
#[cfg(windows)]
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 将缺失的全局 bin 目录安全追加至用户级 PATH（HKCU REG_EXPAND_SZ + WM_SETTINGCHANGE + 快照回滚）
pub struct PathAppendFixer<'a> {
    platform: &'a dyn PlatformAdapter,
    dirs_to_add: Vec<String>,
    snapshots_root: PathBuf,
}

impl<'a> PathAppendFixer<'a> {
    pub fn new(platform: &'a dyn PlatformAdapter, dirs_to_add: Vec<String>) -> Self {
        Self {
            platform,
            dirs_to_add,
            snapshots_root: app_data_dir().join("snapshots"),
        }
    }

    pub fn with_snapshots_root(
        platform: &'a dyn PlatformAdapter,
        dirs_to_add: Vec<String>,
        snapshots_root: PathBuf,
    ) -> Self {
        Self {
            platform,
            dirs_to_add,
            snapshots_root,
        }
    }

    fn target_uri(&self) -> &'static str {
        match self.platform.platform_kind() {
            PlatformKind::Windows => "reg://HKCU/Environment/Path",
            PlatformKind::Linux => "file://~/.profile#envpulse-path",
        }
    }

    fn norm_key(&self, raw_or_expanded: &str) -> String {
        let clean = raw_or_expanded.trim().trim_matches('"').trim();
        let expanded = expand_path_vars(clean);
        let trimmed = expanded
            .to_string_lossy()
            .trim()
            .trim_end_matches(['\\', '/'])
            .to_string();
        if self.platform.platform_kind() == PlatformKind::Windows {
            trimmed.to_ascii_lowercase()
        } else {
            trimmed
        }
    }

    fn read_managed_or_user_entries(&self) -> Result<Vec<String>> {
        read_user_path_for_uri(self.platform, self.target_uri())
    }

    fn compute_entries(&self) -> Result<(Vec<String>, Vec<String>, Vec<String>)> {
        let static_entries = self.platform.read_static_path()?;
        let mut before_entries = Vec::new();
        let mut seen = HashSet::new();
        if self.platform.platform_kind() == PlatformKind::Linux {
            if let Some(managed) = self.platform.read_managed_user_path()? {
                for raw in managed {
                    seen.insert(self.norm_key(&raw));
                    before_entries.push(raw);
                }
                for e in &static_entries {
                    seen.insert(self.norm_key(&e.raw));
                }
            } else {
                for e in &static_entries {
                    seen.insert(self.norm_key(&e.raw));
                    if e.scope == PathScope::User {
                        before_entries.push(e.raw.clone());
                    }
                }
            }
        } else if let Some(raw_user) = self.platform.read_raw_user_path()? {
            if raw_user.contains('\r') || raw_user.contains('\n') {
                anyhow::bail!(
                    "安全拦截：Windows 用户级 PATH 原始值包含换行符（CR/LF），无法通过 Diff 无损预览与回滚，已中止计划"
                );
            }
            for e in &static_entries {
                seen.insert(self.norm_key(&e.raw));
            }
            for seg in raw_user.split(';') {
                let clean = seg.trim().trim_matches('"').trim();
                if !clean.is_empty() {
                    seen.insert(self.norm_key(clean));
                }
                before_entries.push(seg.to_string());
            }
        } else {
            for e in &static_entries {
                seen.insert(self.norm_key(&e.raw));
                if e.scope == PathScope::User {
                    before_entries.push(e.raw.clone());
                }
            }
        }
        let mut after_entries = before_entries.clone();
        let mut added = Vec::new();
        let mut pending = Vec::new();
        for d in &self.dirs_to_add {
            let trimmed = d.trim().trim_matches('"').trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = self.norm_key(trimmed);
            if seen.insert(key) {
                pending.push(trimmed.to_string());
                added.push(trimmed.to_string());
            }
        }
        if !pending.is_empty() {
            if self.platform.platform_kind() == PlatformKind::Windows
                && after_entries.last().is_some_and(|s| s.is_empty())
            {
                if after_entries.len() == 1 {
                    after_entries = pending;
                } else {
                    let trailing = after_entries.pop().unwrap_or_default();
                    after_entries.extend(pending);
                    after_entries.push(trailing);
                }
            } else {
                after_entries.extend(pending);
            }
        }
        Ok((before_entries, after_entries, added))
    }
}

impl<'a> SafeFixer for PathAppendFixer<'a> {
    fn plan(&self) -> Result<(FixPlan, Vec<TargetFingerprint>)> {
        let (before_entries, after_entries, added) = self.compute_entries()?;
        let before_str = before_entries.join("\n");
        let after_str = after_entries.join("\n");
        let target_uri = self.target_uri();
        let fp = compute_text_fingerprint(target_uri, &before_entries.join(";"));

        let diff = FileDiff {
            target_uri: target_uri.to_string(),
            value_kind_hint: match self.platform.platform_kind() {
                PlatformKind::Windows => Some("REG_EXPAND_SZ".to_string()),
                PlatformKind::Linux => Some("Shell 托管块".to_string()),
            },
            before: before_str,
            after: after_str,
            existed: Some(true),
        };

        Ok((
            FixPlan {
                plan_id: format!("plan_path_append_{}", &uuid::Uuid::new_v4().to_string()[..8]),
                finding_id: "READINESS_BIN_NOT_IN_PATH".to_string(),
                summary: if added.is_empty() {
                    "用户级 PATH 已包含全部目标目录，无需修改".to_string()
                } else {
                    format!("追加 {} 个全局工具 bin 目录至用户级 PATH", added.len())
                },
                impact: Some(
                    "保留原 PATH 中的 %VAR% 变量与 REG_EXPAND_SZ 类型，新开终端即可直接调用全局 CLI。"
                        .to_string(),
                ),
                diffs: vec![diff],
                requires_elevation: false,
                can_rollback: !added.is_empty(),
            },
            vec![fp],
        ))
    }

    fn apply_verified(&self, receipt: &SnapshotReceipt) -> Result<VerifyStatus> {
        let (before_entries, after_entries, added) = self.compute_entries()?;
        let target_uri = self.target_uri();
        let current_fp = compute_text_fingerprint(target_uri, &before_entries.join(";"));
        assert_fingerprints_unchanged(receipt.fingerprints(), &[current_fp])?;

        if added.is_empty() {
            return Ok(VerifyStatus::Passed {
                message: "用户级 PATH 已包含目标目录".to_string(),
            });
        }

        if let Err(write_err) = self.platform.write_user_path(&after_entries) {
            let reason = format!("写入用户级 PATH 失败: {write_err}");
            return match rollback_snapshot_with_platform_force_in(
                &self.snapshots_root,
                receipt.snapshot_id(),
                self.platform,
                true,
            ) {
                Ok(rep) if rep.verified && !rep.needs_confirmation => {
                    Ok(VerifyStatus::FailedAndRolledBack { reason })
                }
                Ok(rep) => Ok(VerifyStatus::RollbackFailed {
                    reason: format!("{reason}; 回滚校验未通过: {}", rep.message),
                    snapshot_id: receipt.snapshot_id().to_string(),
                }),
                Err(rb_err) => Ok(VerifyStatus::RollbackFailed {
                    reason: format!("{reason}; 回滚失败: {rb_err}"),
                    snapshot_id: receipt.snapshot_id().to_string(),
                }),
            };
        }

        let post_entries = self.read_managed_or_user_entries()?;
        let post_norms: HashSet<String> = post_entries.iter().map(|s| self.norm_key(s)).collect();
        let all_present = added.iter().all(|d| post_norms.contains(&self.norm_key(d)));
        let expand_sz_ok = self.platform.user_path_is_expand_sz() != Some(false);
        if !all_present || !expand_sz_ok {
            let reason = if !expand_sz_ok {
                "写后检查 REG_EXPAND_SZ 类型受损，已自动回滚".to_string()
            } else {
                "写后回读未发现新追加的 bin 目录".to_string()
            };
            return match rollback_snapshot_with_platform_force_in(
                &self.snapshots_root,
                receipt.snapshot_id(),
                self.platform,
                true,
            ) {
                Ok(rep) if rep.verified && !rep.needs_confirmation => {
                    Ok(VerifyStatus::FailedAndRolledBack { reason })
                }
                Ok(rep) => Ok(VerifyStatus::RollbackFailed {
                    reason: format!("{reason}; 回滚校验未通过: {}", rep.message),
                    snapshot_id: receipt.snapshot_id().to_string(),
                }),
                Err(rb_err) => Ok(VerifyStatus::RollbackFailed {
                    reason: format!("{reason}; 回滚失败: {rb_err}"),
                    snapshot_id: receipt.snapshot_id().to_string(),
                }),
            };
        }

        let after_fp = compute_text_fingerprint(target_uri, &post_entries.join(";"));
        let _ = record_after_fingerprints_in(
            &self.snapshots_root,
            receipt.snapshot_id(),
            vec![after_fp],
        );

        Ok(VerifyStatus::Passed {
            message: format!(
                "已追加 {} 个目录至用户级 PATH 并广播刷新，新开终端生效",
                added.len()
            ),
        })
    }
}

#[cfg(windows)]
fn resolve_system_powershell_exe() -> PathBuf {
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        let p = PathBuf::from(sys_root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if p.is_file() {
            return p;
        }
    }
    which::which("powershell").unwrap_or_else(|_| PathBuf::from("powershell.exe"))
}

#[cfg(windows)]
fn run_powershell_timeout(ps: &PathBuf, script: &str, timeout_secs: u64) -> Result<Output> {
    use std::io::Read;
    let mut cmd = Command::new(ps);
    cmd.args(["-NoProfile", "-Command", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn().context("启动 PowerShell 失败")?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_h = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_h = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break None;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let stdout = out_h.join().unwrap_or_default();
    let stderr = err_h.join().unwrap_or_default();
    if timed_out {
        anyhow::bail!("PowerShell 命令执行超时 ({timeout_secs} 秒)");
    }
    let st = status.context("等待 PowerShell 进程状态失败")?;
    Ok(Output {
        status: st,
        stdout,
        stderr,
    })
}

#[cfg(windows)]
fn validate_ps_policy_token(pol: &str) -> &'static str {
    match pol.trim() {
        "Restricted" => "Restricted",
        "AllSigned" => "AllSigned",
        "RemoteSigned" => "RemoteSigned",
        "Unrestricted" => "Unrestricted",
        "Bypass" => "Bypass",
        _ => "Undefined",
    }
}

/// 免管理员设置 PowerShell CurrentUser 执行策略为 RemoteSigned 并记录审计快照
pub fn apply_ps_execution_policy_fix() -> Result<String> {
    #[cfg(not(windows))]
    {
        anyhow::bail!("PowerShell 执行策略仅适用于 Windows 平台");
    }

    #[cfg(windows)]
    {
        let ps = resolve_system_powershell_exe();
        let before_out = run_powershell_timeout(&ps, "Get-ExecutionPolicy -List", 10)
            .context("读取 PowerShell 执行策略失败")?;
        if !before_out.status.success() {
            let err = String::from_utf8_lossy(&before_out.stderr);
            anyhow::bail!("读取 PowerShell 执行策略失败: {}", err.trim());
        }
        let before_txt = String::from_utf8_lossy(&before_out.stdout).to_string();
        let (before_pol, _, locked) = parse_powershell_execution_policy(&before_txt);
        if locked {
            anyhow::bail!("当前策略由系统组策略（MachinePolicy/UserPolicy）锁定，普通用户无法修改");
        }

        let cu_out = run_powershell_timeout(&ps, "Get-ExecutionPolicy -Scope CurrentUser", 10).ok();
        let prev_cu_token = cu_out
            .as_ref()
            .filter(|o| o.status.success())
            .map(|o| validate_ps_policy_token(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or("Undefined")
            .to_string();

        let snapshots_root = app_data_dir().join("snapshots");
        let pre_fp =
            compute_text_fingerprint("powershell://ExecutionPolicy/CurrentUser", &before_pol);
        let pre_diff = FileDiff {
            target_uri: "powershell://ExecutionPolicy/CurrentUser".to_string(),
            value_kind_hint: Some("PowerShell ExecutionPolicy".to_string()),
            before: before_txt.trim().to_string(),
            after: "CurrentUser: RemoteSigned".to_string(),
            existed: Some(true),
        };
        let pre_receipt = create_snapshot_with_diffs_in(
            &snapshots_root,
            "audit_ps_policy",
            &format!("准备设置 PowerShell CurrentUser 执行策略: {before_pol} -> RemoteSigned"),
            vec![pre_fp],
            &[],
            &[pre_diff],
        )
        .context("写入 PowerShell 执行策略写前审计快照失败，已中止修改")?;
        let snapshot_id = pre_receipt.snapshot_id().to_string();

        let set_out = run_powershell_timeout(
            &ps,
            "Set-ExecutionPolicy -Scope CurrentUser RemoteSigned -Force",
            10,
        )
        .context("执行 Set-ExecutionPolicy 失败")?;
        if !set_out.status.success() {
            let err = String::from_utf8_lossy(&set_out.stderr);
            let _ = update_snapshot_audit_in(
                &snapshots_root,
                &snapshot_id,
                &format!(
                    "设置 PowerShell CurrentUser 执行策略失败（策略未变更）: {}",
                    err.trim()
                ),
                &[FileDiff {
                    target_uri: "powershell://ExecutionPolicy/CurrentUser".to_string(),
                    value_kind_hint: Some("PowerShell ExecutionPolicy（失败）".to_string()),
                    before: before_txt.trim().to_string(),
                    after: format!("执行失败: {}", err.trim()),
                    existed: Some(true),
                }],
            );
            anyhow::bail!("设置执行策略失败: {}", err.trim());
        }

        let rollback_policy = |reason: &str| -> String {
            match run_powershell_timeout(
                &ps,
                &format!("Set-ExecutionPolicy -Scope CurrentUser {prev_cu_token} -Force"),
                10,
            ) {
                Ok(out) if out.status.success() => {
                    format!("{reason}，已自动恢复原 CurrentUser 策略 ({prev_cu_token})")
                }
                Ok(out) => {
                    let rb_err = String::from_utf8_lossy(&out.stderr);
                    format!(
                        "{reason}；且回滚原 CurrentUser 策略 ({prev_cu_token}) 失败: {}",
                        rb_err.trim()
                    )
                }
                Err(rb_err) => {
                    format!("{reason}；且执行回滚命令失败: {rb_err}")
                }
            }
        };

        let verify_cu =
            match run_powershell_timeout(&ps, "Get-ExecutionPolicy -Scope CurrentUser", 10) {
                Ok(v) => v,
                Err(e) => {
                    let msg = rollback_policy(&format!(
                        "设置后回读 PowerShell CurrentUser 策略失败: {e}"
                    ));
                    let _ = update_snapshot_audit_in(
                        &snapshots_root,
                        &snapshot_id,
                        &msg,
                        &[FileDiff {
                            target_uri: "powershell://ExecutionPolicy/CurrentUser".to_string(),
                            value_kind_hint: Some(
                                "PowerShell ExecutionPolicy（已回滚）".to_string(),
                            ),
                            before: before_txt.trim().to_string(),
                            after: msg.clone(),
                            existed: Some(true),
                        }],
                    );
                    anyhow::bail!("{msg}");
                }
            };
        let verify_cu_pol = if verify_cu.status.success() {
            String::from_utf8_lossy(&verify_cu.stdout)
                .trim()
                .to_string()
        } else {
            String::new()
        };
        let list_after = match run_powershell_timeout(&ps, "Get-ExecutionPolicy -List", 10) {
            Ok(v) if v.status.success() => v,
            Ok(v) => {
                let err = String::from_utf8_lossy(&v.stderr);
                let msg = rollback_policy(&format!("写后回读执行策略列表失败: {}", err.trim()));
                let _ = update_snapshot_audit_in(
                    &snapshots_root,
                    &snapshot_id,
                    &msg,
                    &[FileDiff {
                        target_uri: "powershell://ExecutionPolicy/CurrentUser".to_string(),
                        value_kind_hint: Some("PowerShell ExecutionPolicy（已回滚）".to_string()),
                        before: before_txt.trim().to_string(),
                        after: msg.clone(),
                        existed: Some(true),
                    }],
                );
                anyhow::bail!("{msg}");
            }
            Err(e) => {
                let msg =
                    rollback_policy(&format!("设置后读取 Get-ExecutionPolicy -List 失败: {e}"));
                let _ = update_snapshot_audit_in(
                    &snapshots_root,
                    &snapshot_id,
                    &msg,
                    &[FileDiff {
                        target_uri: "powershell://ExecutionPolicy/CurrentUser".to_string(),
                        value_kind_hint: Some("PowerShell ExecutionPolicy（已回滚）".to_string()),
                        before: before_txt.trim().to_string(),
                        after: msg.clone(),
                        existed: Some(true),
                    }],
                );
                anyhow::bail!("{msg}");
            }
        };
        let after_txt = String::from_utf8_lossy(&list_after.stdout).to_string();
        let (after_pol, blocked, _) = parse_powershell_execution_policy(&after_txt);
        if !verify_cu_pol.eq_ignore_ascii_case("RemoteSigned") || blocked {
            let msg = rollback_policy(&format!(
                "策略修改后校验未通过（CurrentUser={verify_cu_pol}, Effective={after_pol}）"
            ));
            let _ = update_snapshot_audit_in(
                &snapshots_root,
                &snapshot_id,
                &msg,
                &[FileDiff {
                    target_uri: "powershell://ExecutionPolicy/CurrentUser".to_string(),
                    value_kind_hint: Some("PowerShell ExecutionPolicy（已回滚）".to_string()),
                    before: before_txt.trim().to_string(),
                    after: msg.clone(),
                    existed: Some(true),
                }],
            );
            anyhow::bail!("{msg}");
        }

        let diff = FileDiff {
            target_uri: "powershell://ExecutionPolicy/CurrentUser".to_string(),
            value_kind_hint: Some("PowerShell ExecutionPolicy".to_string()),
            before: before_txt.trim().to_string(),
            after: after_txt.trim().to_string(),
            existed: Some(true),
        };
        let audit_note = match update_snapshot_audit_in(
            &snapshots_root,
            &snapshot_id,
            &format!("设置 PowerShell CurrentUser 执行策略: {before_pol} -> RemoteSigned"),
            &[diff],
        ) {
            Ok(()) => String::new(),
            Err(e) => format!("；注意：更新写后审计明细失败（写前快照 {snapshot_id} 已保留）: {e}"),
        };

        Ok(format!(
            "PowerShell CurrentUser 执行策略已设为 RemoteSigned（当前生效 {after_pol}），现可正常执行全局 .ps1 脚本{audit_note}"
        ))
    }
}
