use super::{
    InstalledDesktopApp, PathEntry, PathScope, PlatformAdapter, PlatformKind, SystemProxyInfo,
};
use crate::rules::{app_data_dir, expand_path_vars};
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BEGIN_MARK: &str = "# >>> envpulse managed path >>>";
const END_MARK: &str = "# <<< envpulse managed path <<<";

pub struct LinuxAdapter;

fn matches_tun_keyword(iface: &str, keywords: &[String]) -> bool {
    let lower = iface.trim().to_ascii_lowercase();
    if lower.is_empty() || lower == "lo" || lower.starts_with("tunl") {
        return false;
    }
    keywords.iter().any(|kw| {
        let k = kw.trim().to_ascii_lowercase();
        !k.is_empty() && lower.contains(&k)
    })
}

fn parse_path_assignment(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let after_export = if let Some(rest) = trimmed.strip_prefix("export") {
        if rest.chars().next().is_some_and(|c| c.is_whitespace()) {
            rest.trim_start()
        } else {
            return None;
        }
    } else {
        trimmed
    };

    let rhs_raw = after_export.strip_prefix("PATH=")?;
    let rhs_no_comment = strip_shell_trailing(rhs_raw);
    Some(rhs_no_comment.trim().trim_matches('"').trim_matches('\''))
}

fn strip_shell_trailing(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in s.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' | ';' if !in_single && !in_double => return s[..idx].trim_end(),
            _ => {}
        }
    }
    s.trim_end()
}

fn is_valid_unix_path_entry(entry: &str) -> bool {
    !entry.is_empty() && !entry.contains(['\n', '\r', '\0', '"', '`', ';']) && !entry.contains("$(")
}

fn move_across_filesystems(src: &Path, dst: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        std::os::unix::fs::symlink(&target, dst)?;
        fs::remove_file(src)?;
        return Ok(());
    }
    if meta.is_file() {
        fs::copy(src, dst)?;
        let copied_len = fs::metadata(dst)?.len();
        if copied_len != meta.len() {
            anyhow::bail!("跨分区隔离校验失败：文件大小不一致");
        }
        fs::remove_file(src)?;
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry_res in fs::read_dir(src)? {
            let entry = entry_res?;
            move_across_filesystems(&entry.path(), &dst.join(entry.file_name()))?;
        }
        fs::remove_dir(src)?;
        return Ok(());
    }
    anyhow::bail!("不支持隔离的特殊文件类型: {}", src.display())
}

impl PlatformAdapter for LinuxAdapter {
    fn platform_kind(&self) -> PlatformKind {
        PlatformKind::Linux
    }

    fn read_system_proxy(&self) -> Result<SystemProxyInfo> {
        let server = [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()));

        let bypass_raw = std::env::var("NO_PROXY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                std::env::var("no_proxy")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })
            .unwrap_or_default();
        let bypass_list = bypass_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(SystemProxyInfo {
            enabled: server.is_some(),
            server,
            bypass_list,
        })
    }

    fn detect_tun_interface(&self) -> Result<bool> {
        let keywords: Vec<String> = ["utun", "tun", "clash", "mihomo", "sing", "wg"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        self.detect_tun_interface_with_keywords(&keywords)
    }

    fn detect_tun_interface_with_keywords(&self, keywords: &[String]) -> Result<bool> {
        let route = fs::read_to_string("/proc/net/route").unwrap_or_default();
        if route.lines().skip(1).any(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                return false;
            }
            let iface = cols[0];
            let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
            let is_up = (flags & 0x1) != 0;
            is_up && matches_tun_keyword(iface, keywords)
        }) {
            return Ok(true);
        }
        Ok(self
            .network_interface_names()
            .iter()
            .any(|name| matches_tun_keyword(name, keywords)))
    }

    fn read_static_path(&self) -> Result<Vec<PathEntry>> {
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        let candidates = ["~/.profile", "~/.bashrc", "~/.zshrc"];
        for file in candidates {
            let path = expand_path_vars(file);
            if let Ok(content) = fs::read_to_string(&path) {
                for line in content.lines() {
                    if let Some(rhs) = parse_path_assignment(line) {
                        for part in rhs.split(':') {
                            let part = part.trim();
                            if part.is_empty() || part == "$PATH" || part == "${PATH}" {
                                continue;
                            }
                            let expanded = expand_path_vars(part);
                            let norm = expanded.to_string_lossy().trim_end_matches('/').to_string();
                            let is_duplicate = !seen.insert(norm);
                            entries.push(PathEntry {
                                raw: part.to_string(),
                                exists: expanded.exists(),
                                expanded,
                                is_duplicate,
                                scope: PathScope::User,
                            });
                        }
                    }
                }
            }
        }
        Ok(entries)
    }

    fn read_managed_user_path(&self) -> Result<Option<Vec<String>>> {
        let profile = expand_path_vars("~/.profile");
        let Ok(content) = fs::read_to_string(&profile) else {
            return Ok(Some(Vec::new()));
        };
        let mut in_block = false;
        let mut entries = Vec::new();
        for line in content.lines() {
            let t = line.trim();
            if t == BEGIN_MARK {
                in_block = true;
                continue;
            }
            if t == END_MARK {
                break;
            }
            if in_block {
                if let Some(rhs) = parse_path_assignment(line) {
                    for part in rhs.split(':') {
                        let part = part.trim();
                        if part.is_empty() || part == "$PATH" || part == "${PATH}" {
                            continue;
                        }
                        entries.push(part.to_string());
                    }
                }
            }
        }
        Ok(Some(entries))
    }

    fn read_shell_path(&self) -> Result<Vec<String>> {
        const BEGIN: &str = "__ENVPULSE_PATH_BEGIN__";
        const END: &str = "__ENVPULSE_PATH_END__";
        let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
        let is_fish = Path::new(&shell)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("fish"));
        let cmd_str = if is_fish {
            format!("printf '{BEGIN}%s{END}' (string join : $PATH)")
        } else {
            format!("printf '{BEGIN}%s{END}' \"$PATH\"")
        };
        let flag = if is_fish { "-c" } else { "-lc" };
        let mut child = match Command::new(&shell)
            .args([flag, &cmd_str])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                let raw = std::env::var("PATH").unwrap_or_default();
                return Ok(raw
                    .split(':')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect());
            }
        };

        let out_pipe = child.stdout.take();
        let out_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = out_pipe {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        });

        let deadline = Instant::now() + Duration::from_millis(3000);
        let mut ok = false;
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    ok = st.success();
                    break;
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }

        let raw = if ok {
            let bytes = out_handle.join().unwrap_or_default();
            let text = String::from_utf8_lossy(&bytes);
            if let Some(b_idx) = text.find(BEGIN) {
                let after = &text[b_idx + BEGIN.len()..];
                if let Some(e_idx) = after.find(END) {
                    after[..e_idx].trim().to_string()
                } else {
                    std::env::var("PATH").unwrap_or_default()
                }
            } else {
                std::env::var("PATH").unwrap_or_default()
            }
        } else {
            std::env::var("PATH").unwrap_or_default()
        };

        Ok(raw
            .split(':')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect())
    }

    fn write_user_path(&self, entries: &[String]) -> Result<()> {
        for entry in entries {
            if !is_valid_unix_path_entry(entry) {
                anyhow::bail!("PATH 条目包含不安全的 Shell 元字符: {entry:?}");
            }
        }

        let profile = expand_path_vars("~/.profile");
        let existing_mode = fs::metadata(&profile).ok().map(|m| m.permissions().mode());
        let existing = fs::read_to_string(&profile).unwrap_or_default();
        let mut cleaned_lines: Vec<&str> = Vec::new();
        let mut skipping = false;
        for line in existing.lines() {
            if line.trim() == BEGIN_MARK {
                skipping = true;
                continue;
            }
            if line.trim() == END_MARK {
                skipping = false;
                continue;
            }
            if !skipping {
                cleaned_lines.push(line);
            }
        }
        if skipping {
            anyhow::bail!(
                "{} 中存在未闭合的 EnvPulse 托管块标记，拒绝覆盖以防误截断配置",
                profile.display()
            );
        }

        let mut next = cleaned_lines.join("\n");
        if !next.ends_with('\n') && !next.is_empty() {
            next.push('\n');
        }
        if !entries.is_empty() {
            let joined = entries.join(":");
            let block = format!("{BEGIN_MARK}\nexport PATH=\"{joined}:$PATH\"\n{END_MARK}\n");
            next.push_str(&block);
        }

        let parent = profile
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        if let Some(mode) = existing_mode {
            let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(mode));
        }
        tmp.write_all(next.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&profile)
            .map_err(|e| anyhow::anyhow!("原子写入 {} 失败: {}", profile.display(), e.error))?;
        Ok(())
    }

    fn file_unique_id(&self, path: &Path) -> Result<(u64, u64)> {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("读取文件元数据失败: {}", path.display()))?;
        Ok((meta.dev(), meta.ino()))
    }

    fn create_skill_link(&self, target_dir: &Path, link_path: &Path) -> Result<()> {
        if let Some(parent) = link_path.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(target_dir, link_path).with_context(|| {
            format!(
                "创建 Symlink 失败: {} -> {}",
                link_path.display(),
                target_dir.display()
            )
        })
    }

    fn delete_skill_link(&self, link_path: &Path) -> Result<()> {
        let meta = fs::symlink_metadata(link_path)
            .with_context(|| format!("读取符号链接元数据失败: {}", link_path.display()))?;
        if !meta.file_type().is_symlink() {
            anyhow::bail!("安全拦截：{} 不是符号链接，拒绝拆链", link_path.display());
        }
        fs::remove_file(link_path)
            .with_context(|| format!("删除符号链接失败: {}", link_path.display()))
    }

    fn read_skill_link_target(&self, link_path: &Path) -> Option<PathBuf> {
        fs::read_link(link_path).ok()
    }

    fn move_to_safe_trash(&self, path: &Path) -> Result<Option<PathBuf>> {
        if trash::delete(path).is_ok() {
            return Ok(None);
        }
        let quarantine_root = app_data_dir().join("quarantine");
        fs::create_dir_all(&quarantine_root)?;
        let stamp = chrono::Utc::now().format("%Y%m%d_%H%M%S");
        let short_id = &uuid::Uuid::new_v4().to_string()[..8];
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "item".to_string());
        let dest = quarantine_root.join(format!("{stamp}_{short_id}_{name}"));
        match fs::rename(path, &dest) {
            Ok(()) => Ok(Some(dest)),
            Err(e) if e.raw_os_error() == Some(18) => {
                // EXDEV（跨分区）：先完整复制校验至本地隔离区后再移除原位置
                move_across_filesystems(path, &dest).with_context(|| {
                    format!(
                        "跨分区移入隔离区失败: {} -> {}",
                        path.display(),
                        dest.display()
                    )
                })?;
                Ok(Some(dest))
            }
            Err(e) => Err(e).with_context(|| {
                format!("移入隔离区失败: {} -> {}", path.display(), dest.display())
            }),
        }
    }

    fn list_installed_desktop_apps(&self) -> Vec<InstalledDesktopApp> {
        let mut apps = Vec::new();
        let desktop_dirs = [
            PathBuf::from("/usr/share/applications"),
            PathBuf::from("/usr/local/share/applications"),
            expand_path_vars("~/.local/share/applications"),
        ];
        for dir in desktop_dirs {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                    continue;
                }
                let Ok(content) = fs::read_to_string(&path) else {
                    continue;
                };
                let mut name = None;
                let mut exec_path = None;
                let mut in_entry = false;
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.starts_with('[') {
                        in_entry = trimmed == "[Desktop Entry]";
                        continue;
                    }
                    if !in_entry {
                        continue;
                    }
                    if name.is_none() {
                        if let Some(v) = trimmed.strip_prefix("Name=") {
                            let n = v.trim();
                            if !n.is_empty() {
                                name = Some(n.to_string());
                            }
                        }
                    }
                    if exec_path.is_none() {
                        if let Some(v) = trimmed.strip_prefix("Exec=") {
                            let cmd = v
                                .trim()
                                .trim_start_matches('"')
                                .split_whitespace()
                                .next()
                                .unwrap_or("")
                                .trim_matches('"');
                            if !cmd.is_empty() {
                                let p = PathBuf::from(cmd);
                                if p.is_file() {
                                    exec_path = Some(p);
                                }
                            }
                        }
                    }
                }
                if let Some(display_name) = name {
                    let install_location = exec_path
                        .as_ref()
                        .and_then(|p| p.parent().map(Path::to_path_buf));
                    apps.push(InstalledDesktopApp {
                        display_name,
                        install_location,
                        display_icon: None,
                        executable_path: exec_path,
                    });
                }
            }
        }
        apps
    }
}
