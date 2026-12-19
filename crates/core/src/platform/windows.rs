use super::{
    InstalledDesktopApp, PathEntry, PathScope, PlatformAdapter, PlatformKind, SystemProxyInfo,
};
use crate::rules::expand_path_vars;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::io::Read;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use sysproxy::Sysproxy;
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, HANDLE, LPARAM, NO_ERROR, WPARAM};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::AF_UNSPEC;
use windows::Win32::Storage::FileSystem::{
    FileIdBothDirectoryInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_ID_BOTH_DIR_INFO,
};
use windows::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};
use winreg::enums::{RegType, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::{RegKey, RegValue};

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

pub struct WindowsAdapter;

impl PlatformAdapter for WindowsAdapter {
    fn platform_kind(&self) -> PlatformKind {
        PlatformKind::Windows
    }

    fn read_system_proxy(&self) -> Result<SystemProxyInfo> {
        if let Ok(sp) = Sysproxy::get_system_proxy() {
            let host_trim = sp.host.trim();
            let server = if host_trim.is_empty() || sp.port == 0 {
                None
            } else if host_trim.contains(':') && !host_trim.starts_with('[') {
                Some(format!("[{host_trim}]:{}", sp.port))
            } else {
                Some(format!("{host_trim}:{}", sp.port))
            };
            let bypass_list = sp
                .bypass
                .split(';')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            return Ok(SystemProxyInfo {
                enabled: sp.enable,
                server,
                bypass_list,
            });
        }

        // 兜底：处理非标准 IP:Port 字符串（如 http=127.0.0.1:7897 或主机名）
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok(key) = hkcu.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_READ,
        ) else {
            return Ok(SystemProxyInfo::default());
        };

        let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
        let server: Option<String> = key
            .get_value::<String, _>("ProxyServer")
            .ok()
            .and_then(|s| parse_wininet_proxy_server(&s));
        let override_raw: String = key.get_value("ProxyOverride").unwrap_or_default();
        let bypass_list = override_raw
            .split(';')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(SystemProxyInfo {
            enabled: enabled != 0,
            server,
            bypass_list,
        })
    }

    fn detect_tun_interface(&self) -> Result<bool> {
        let default_keywords: Vec<String> =
            ["utun", "wintun", "clash", "mihomo", "sing-box", "tun"]
                .iter()
                .map(|s| s.to_string())
                .collect();
        self.detect_tun_interface_with_keywords(&default_keywords)
    }

    fn detect_tun_interface_with_keywords(&self, keywords: &[String]) -> Result<bool> {
        let names = self.network_interface_names();
        Ok(names.iter().any(|name| {
            let lower = name.to_ascii_lowercase();
            // 排除 Windows 内置伪隧道与常见非 VPN 虚拟网卡，避免宽松关键词误报
            if lower.contains("teredo")
                || lower.contains("isatap")
                || lower.contains("6to4")
                || lower.contains("loopback")
                || lower.contains("vmware")
                || lower.contains("virtualbox")
                || lower.contains("hyper-v")
                || lower.contains("bluetooth")
            {
                return false;
            }
            keywords.iter().any(|kw| {
                let k = kw.trim().to_ascii_lowercase();
                if k.is_empty() {
                    return false;
                }
                if k == "meta" {
                    return lower == "meta" || lower.contains("meta tunnel");
                }
                if k == "tun" {
                    return lower == "tun"
                        || lower.starts_with("tun ")
                        || lower.ends_with(" tun")
                        || lower.contains("tunnel") && !lower.contains("teredo");
                }
                lower.contains(&k)
            })
        }))
    }

    fn network_interface_names(&self) -> Vec<String> {
        if let Some(names) = list_active_win32_adapter_names() {
            return names;
        }
        let networks = sysinfo::Networks::new_with_refreshed_list();
        networks.keys().cloned().collect()
    }

    fn read_static_path(&self) -> Result<Vec<PathEntry>> {
        let mut entries = Vec::new();
        let mut seen = HashSet::new();

        if let Some(raw_user) = read_raw_path_from_reg(HKEY_CURRENT_USER, "Environment") {
            push_path_entries(&raw_user, PathScope::User, &mut seen, &mut entries);
        }

        if let Some(raw_sys) = read_raw_path_from_reg(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ) {
            push_path_entries(&raw_sys, PathScope::System, &mut seen, &mut entries);
        }

        Ok(entries)
    }

    fn read_raw_user_path(&self) -> Result<Option<String>> {
        Ok(read_raw_path_from_reg(HKEY_CURRENT_USER, "Environment"))
    }

    fn read_shell_path(&self) -> Result<Vec<String>> {
        // 若用户与系统均无 PowerShell Profile，启动期不会动态注入新 PATH，直接从注册表展开避免 200ms+ 进程冷启
        if !self.has_powershell_profile() {
            let mut merged = Vec::new();
            if let Some(raw_sys) = read_raw_path_from_reg(
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            ) {
                for p in split_win_path_entries(&raw_sys) {
                    merged.push(expand_path_vars(&p).to_string_lossy().to_string());
                }
            }
            if let Some(raw_user) = read_raw_path_from_reg(HKEY_CURRENT_USER, "Environment") {
                for p in split_win_path_entries(&raw_user) {
                    merged.push(expand_path_vars(&p).to_string_lossy().to_string());
                }
            }
            if !merged.is_empty() {
                return Ok(merged);
            }
        }

        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const BEGIN: &str = "__ENVPULSE_PATH_BEGIN__";
        const END: &str = "__ENVPULSE_PATH_END__";

        let cmd_line = format!(
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Write-Output '{BEGIN}'; Write-Output $env:PATH; Write-Output '{END}'"
        );
        let mut child = match Command::new("powershell")
            .args(["-NonInteractive", "-NoLogo", "-Command", &cmd_line])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                let raw = std::env::var("PATH").unwrap_or_default();
                return Ok(split_win_path_entries(&raw));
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

        Ok(split_win_path_entries(&raw))
    }

    fn write_user_path(&self, entries: &[String]) -> Result<()> {
        let joined = entries.join(";");
        let mut wide: Vec<u16> = joined.encode_utf16().collect();
        wide.push(0);
        let bytes: Vec<u8> = wide.iter().flat_map(|u| u.to_le_bytes()).collect();

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let env_key = hkcu
            .open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE)
            .context("打开 HKCU\\Environment 注册表键失败")?;

        let value = RegValue {
            bytes,
            vtype: RegType::REG_EXPAND_SZ,
        };
        env_key
            .set_raw_value("Path", &value)
            .context("写入 HKCU\\Environment\\Path (REG_EXPAND_SZ) 失败")?;

        broadcast_env_change();
        Ok(())
    }

    fn file_unique_id(&self, path: &Path) -> Result<(u64, u64)> {
        let long_path = to_extended_length_path(path);
        let file = std::fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(&long_path)
            .with_context(|| format!("打开文件句柄读取 FileId 失败: {}", path.display()))?;
        get_file_id_by_handle(file.as_raw_handle())
            .with_context(|| format!("读取文件 FileId 失败: {}", path.display()))
    }

    fn create_skill_link(&self, target_dir: &Path, link_path: &Path) -> Result<()> {
        if let Some(parent) = link_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        junction::create(target_dir, link_path).with_context(|| {
            format!(
                "创建目录联接 Junction 失败: {} -> {}",
                link_path.display(),
                target_dir.display()
            )
        })
    }

    fn delete_skill_link(&self, link_path: &Path) -> Result<()> {
        if junction::exists(link_path).unwrap_or(false) {
            junction::delete(link_path)
                .with_context(|| format!("解除 Junction 联接点失败: {}", link_path.display()))?;
            std::fs::remove_dir(link_path).with_context(|| {
                format!(
                    "清理已解除的空 Junction 占位目录失败: {}",
                    link_path.display()
                )
            })?;
            return Ok(());
        }
        // 兼容断链的 Junction（reparse point 存在但目标已不存在）
        let meta = std::fs::symlink_metadata(link_path)
            .with_context(|| format!("读取链接元数据失败: {}", link_path.display()))?;
        if meta.file_type().is_symlink() {
            std::fs::remove_dir(link_path)
                .with_context(|| format!("移除断链 Junction 失败: {}", link_path.display()))?;
            return Ok(());
        }
        anyhow::bail!(
            "安全拦截：{} 不是 Junction/符号链接，拒绝执行拆链",
            link_path.display()
        )
    }

    fn read_skill_link_target(&self, link_path: &Path) -> Option<PathBuf> {
        junction::get_target(link_path).ok().or_else(|| {
            std::fs::read_link(link_path).ok().map(|p| {
                let s = p.to_string_lossy();
                if let Some(stripped) = s.strip_prefix(r"\\?\") {
                    PathBuf::from(stripped)
                } else {
                    p
                }
            })
        })
    }

    fn move_to_safe_trash(&self, path: &Path) -> Result<Option<PathBuf>> {
        trash::delete(path).with_context(|| format!("移入系统回收站失败: {}", path.display()))?;
        Ok(None)
    }

    fn move_many_to_safe_trash(&self, paths: &[PathBuf]) -> Result<Vec<Option<PathBuf>>> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        trash::delete_all(paths)
            .with_context(|| format!("批量移入回收站失败（{} 项）", paths.len()))?;
        Ok(vec![None; paths.len()])
    }

    fn user_path_is_expand_sz(&self) -> Option<bool> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu.open_subkey_with_flags("Environment", KEY_READ).ok()?;
        let val = key.get_raw_value("Path").ok()?;
        Some(val.vtype == RegType::REG_EXPAND_SZ)
    }

    fn read_long_paths_enabled(&self) -> Option<bool> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let key = hklm
            .open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Control\FileSystem", KEY_READ)
            .ok()?;
        let val: u32 = key.get_value("LongPathsEnabled").ok()?;
        Some(val == 1)
    }

    fn is_cloud_placeholder(&self, path: &Path) -> bool {
        let long_path = to_extended_length_path(path);
        let Ok(meta) = std::fs::symlink_metadata(&long_path) else {
            return false;
        };
        self.is_metadata_cloud_placeholder(&meta)
    }

    fn is_metadata_cloud_placeholder(&self, meta: &std::fs::Metadata) -> bool {
        let attrs = meta.file_attributes();
        (attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0
            || (attrs & FILE_ATTRIBUTE_RECALL_ON_OPEN) != 0
            || (attrs & FILE_ATTRIBUTE_OFFLINE) != 0
    }

    fn read_user_env_vars(&self) -> Vec<(String, String)> {
        read_all_env_from_reg(HKEY_CURRENT_USER, "Environment")
    }

    fn read_system_env_vars(&self) -> Vec<(String, String)> {
        read_all_env_from_reg(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        )
    }

    fn list_installed_desktop_apps(&self) -> Vec<InstalledDesktopApp> {
        let mut apps = Vec::new();
        let hives = [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE];
        let uninstall_subkeys = [
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ];

        for hive in hives {
            let root = RegKey::predef(hive);
            for sub in uninstall_subkeys {
                let Ok(uninstall_root) = root.open_subkey_with_flags(sub, KEY_READ) else {
                    continue;
                };
                for key_name in uninstall_root.enum_keys().flatten() {
                    let Ok(app_key) = uninstall_root.open_subkey_with_flags(&key_name, KEY_READ)
                    else {
                        continue;
                    };
                    let display_name: String = app_key.get_value("DisplayName").unwrap_or_default();
                    let display_name = display_name.trim().to_string();
                    if display_name.is_empty() {
                        continue;
                    }
                    let install_location = app_key
                        .get_value::<String, _>("InstallLocation")
                        .ok()
                        .and_then(|s| parse_reg_dir_path(&s))
                        .or_else(|| {
                            app_key
                                .get_value::<String, _>("UninstallString")
                                .ok()
                                .and_then(|s| parse_reg_exe_path(&s))
                                .and_then(|p| p.parent().map(Path::to_path_buf))
                        });
                    let display_icon = app_key
                        .get_value::<String, _>("DisplayIcon")
                        .ok()
                        .and_then(|s| parse_reg_exe_path(&s));
                    let executable_path = display_icon.as_ref().and_then(|p| {
                        let is_exe = p
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
                        if is_exe {
                            Some(p.clone())
                        } else {
                            None
                        }
                    });
                    apps.push(InstalledDesktopApp {
                        display_name,
                        install_location,
                        display_icon,
                        executable_path,
                    });
                }
            }

            for app_paths_sub in [
                r"Software\Microsoft\Windows\CurrentVersion\App Paths",
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths",
            ] {
                let Ok(ap_root) = root.open_subkey_with_flags(app_paths_sub, KEY_READ) else {
                    continue;
                };
                for exe_key_name in ap_root.enum_keys().flatten() {
                    let Ok(sub_key) = ap_root.open_subkey_with_flags(&exe_key_name, KEY_READ)
                    else {
                        continue;
                    };
                    let raw_exe: String = sub_key.get_value("").unwrap_or_default();
                    let Some(exe_path) = parse_reg_exe_path(&raw_exe) else {
                        continue;
                    };
                    let install_location = sub_key
                        .get_value::<String, _>("Path")
                        .ok()
                        .and_then(|s| parse_reg_dir_path(&s))
                        .or_else(|| exe_path.parent().map(Path::to_path_buf));
                    let display_name = exe_key_name.trim_end_matches(".exe").to_string();
                    apps.push(InstalledDesktopApp {
                        display_name,
                        install_location,
                        display_icon: None,
                        executable_path: Some(exe_path),
                    });
                }
            }
        }
        apps
    }

    fn collect_hardlink_entries_fast(
        &self,
        dir: &Path,
        exclude_norms: &[String],
    ) -> Option<Vec<(u64, u64, u64)>> {
        collect_ntfs_file_ids_dir_tree(dir, exclude_norms)
    }

    fn read_powershell_execution_policy_fast(&self) -> Option<(String, bool, bool)> {
        read_ps_exec_policy_from_registry()
    }

    fn has_powershell_profile(&self) -> bool {
        let candidates = [
            r"%USERPROFILE%\Documents\PowerShell\Microsoft.PowerShell_profile.ps1",
            r"%USERPROFILE%\Documents\PowerShell\profile.ps1",
            r"%USERPROFILE%\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
            r"%USERPROFILE%\Documents\WindowsPowerShell\profile.ps1",
            r"%ProgramFiles%\PowerShell\7\profile.ps1",
            r"%SystemRoot%\System32\WindowsPowerShell\v1.0\profile.ps1",
        ];
        candidates.iter().any(|raw| expand_path_vars(raw).is_file())
    }
}

fn read_ps_exec_policy_from_registry() -> Option<(String, bool, bool)> {
    let read_policy_subkey = |hive: winreg::HKEY, subkey: &str| -> Option<String> {
        let key = RegKey::predef(hive)
            .open_subkey_with_flags(subkey, KEY_READ)
            .ok()?;
        if let Ok(enabled) = key.get_value::<u32, _>("EnableScripts") {
            if enabled == 0 {
                return Some("Restricted".to_string());
            }
        }
        let pol: String = key.get_value("ExecutionPolicy").ok()?;
        let trimmed = pol.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("Undefined") {
            None
        } else {
            Some(trimmed.to_string())
        }
    };

    let machine_pol = read_policy_subkey(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell",
    );
    let user_pol = read_policy_subkey(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell",
    );
    let proc_pol = std::env::var("PSExecutionPolicyPreference")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("Undefined"));
    let current_user = read_policy_subkey(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
    );
    let local_machine = read_policy_subkey(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
    );

    let (effective, locked_by_gpo) = if let Some(p) = machine_pol.or(user_pol) {
        (p, true)
    } else if let Some(p) = proc_pol.or(current_user).or(local_machine) {
        (p, false)
    } else {
        ("Restricted".to_string(), false)
    };

    let blocked = matches!(
        effective.to_ascii_lowercase().as_str(),
        "restricted" | "allsigned" | "default"
    );
    Some((effective, blocked, locked_by_gpo))
}

fn norm_win_dir_for_exclude(p: &Path) -> String {
    let s = p.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn is_excluded_win(dir_norm: &str, exclude_norms: &[String]) -> bool {
    exclude_norms.iter().any(|ex| {
        dir_norm == *ex
            || dir_norm
                .strip_prefix(ex.as_str())
                .is_some_and(|rest| ex.ends_with('\\') || rest.starts_with('\\'))
    })
}

fn collect_ntfs_file_ids_dir_tree(
    dir: &Path,
    exclude_norms: &[String],
) -> Option<Vec<(u64, u64, u64)>> {
    use rayon::prelude::*;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    if !exclude_norms.is_empty() && is_excluded_win(&norm_win_dir_for_exclude(dir), exclude_norms) {
        return Some(Vec::new());
    }

    let long_path = to_extended_length_path(dir);
    let handle_file = std::fs::OpenOptions::new()
        .access_mode(0x8000_0000_u32) // GENERIC_READ for directory enumeration
        .share_mode(0x0000_0007) // FILE_SHARE_READ | WRITE | DELETE
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(&long_path)
        .ok()?;

    let mut dir_info = BY_HANDLE_FILE_INFORMATION::default();
    if get_dir_info_by_handle(handle_file.as_raw_handle(), &mut dir_info).is_err() {
        return None;
    }
    let dir_attrs = dir_info.dwFileAttributes;
    if (dir_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
        || (dir_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (dir_attrs
            & (FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
            != 0
    {
        return Some(Vec::new());
    }
    let vol_serial = dir_info.dwVolumeSerialNumber as u64;

    let mut buf: Vec<u64> = vec![0u64; 8192]; // 64 KB, 8-byte aligned
    let mut files: Vec<(u64, u64, u64)> = Vec::new();
    let mut subdirs: Vec<PathBuf> = Vec::new();

    loop {
        let ok = query_dir_file_id_both(handle_file.as_raw_handle(), &mut buf);
        if !ok {
            break;
        }
        let buf_bytes = buf.len() * std::mem::size_of::<u64>();
        let base_ptr = buf.as_ptr() as *const u8;
        let mut offset = 0usize;
        let min_entry = std::mem::size_of::<FILE_ID_BOTH_DIR_INFO>();
        let name_field_offset = std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);

        loop {
            if offset + min_entry > buf_bytes {
                break;
            }
            let (next_offset, attrs, end_of_file, file_id, name_len_bytes) =
                read_dir_entry_header(base_ptr, offset);
            let name_len_u16 = (name_len_bytes as usize) / 2;
            let name_byte_start = offset + name_field_offset;
            let name_byte_end = name_byte_start + name_len_u16 * 2;
            if name_byte_end > buf_bytes {
                break;
            }

            let name_slice = read_dir_entry_name_u16(base_ptr, name_byte_start, name_len_u16);
            let is_dot = name_slice == [0x002E] || name_slice == [0x002E, 0x002E];

            if !is_dot
                && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0
                && (attrs
                    & (FILE_ATTRIBUTE_OFFLINE
                        | FILE_ATTRIBUTE_RECALL_ON_OPEN
                        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
                    == 0
            {
                if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                    let sub_name = OsString::from_wide(name_slice);
                    let sub_path = dir.join(sub_name);
                    if exclude_norms.is_empty()
                        || !is_excluded_win(&norm_win_dir_for_exclude(&sub_path), exclude_norms)
                    {
                        subdirs.push(sub_path);
                    }
                } else {
                    // FileId == 0 表示不支持唯一 ID 的文件系统，回退常规通道
                    if file_id == 0 {
                        return None;
                    }
                    files.push((vol_serial, file_id as u64, end_of_file.max(0) as u64));
                }
            }

            if next_offset == 0 {
                break;
            }
            offset += next_offset as usize;
        }
    }

    if !subdirs.is_empty() {
        let sub_results: Option<Vec<Vec<(u64, u64, u64)>>> = subdirs
            .par_iter()
            .map(|sd| collect_ntfs_file_ids_dir_tree(sd, exclude_norms))
            .collect();
        let sub_vecs = sub_results?;
        for mut sv in sub_vecs {
            files.append(&mut sv);
        }
    }

    Some(files)
}

#[allow(unsafe_code)]
fn get_dir_info_by_handle(
    raw_handle: std::os::windows::io::RawHandle,
    info: &mut BY_HANDLE_FILE_INFORMATION,
) -> Result<()> {
    // SAFETY: `raw_handle` 为当前打开的目录句柄，`info` 为有效可写栈内存。
    unsafe {
        GetFileInformationByHandle(HANDLE(raw_handle), info)
            .context("GetFileInformationByHandle 失败")
    }
}

#[allow(unsafe_code)]
fn query_dir_file_id_both(raw_handle: std::os::windows::io::RawHandle, buf: &mut [u64]) -> bool {
    let byte_len = std::mem::size_of_val(buf) as u32;
    // SAFETY: `raw_handle` 为有效目录句柄，`buf` 为 8 字节对齐的 64KB 缓冲区且长度精确匹配 `byte_len`。
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(raw_handle),
            FileIdBothDirectoryInfo,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            byte_len,
        )
        .is_ok()
    }
}

#[allow(unsafe_code)]
fn list_active_win32_adapter_names() -> Option<Vec<String>> {
    // 枚举所有处于 Up 状态的 Win32 网卡（包含无 MAC 的 Wintun / Meta Tunnel / sing-box 虚拟网卡，弥补 sysinfo 漏检）
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0; buf_len as usize];
    for _ in 0..4 {
        // SAFETY: `buf` 长度为 `buf_len` 字节，作为输出缓冲区传给 `GetAdaptersAddresses`；
        // 返回 `ERROR_BUFFER_OVERFLOW` 时按 Win32 返回的新 `buf_len` 扩容重试。
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            )
        };
        if ret == NO_ERROR.0 {
            let mut names = Vec::new();
            let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !cur.is_null() {
                // SAFETY: `cur` 指向 `GetAdaptersAddresses` 在 `buf` 内填充的有效 `IP_ADAPTER_ADDRESSES_LH` 链表节点，
                // `FriendlyName` 与 `Description` 为系统写入的以 NUL 结尾的 UTF-16 字符串。
                unsafe {
                    let adapter = &*cur;
                    // 必须同时满足 OperStatus == Up 且已分配单播 IP，过滤掉断开/未绑定的残余虚拟网卡
                    if adapter.OperStatus == IfOperStatusUp
                        && !adapter.FirstUnicastAddress.is_null()
                    {
                        if let Ok(friendly) = adapter.FriendlyName.to_string() {
                            let trimmed = friendly.trim();
                            if !trimmed.is_empty() {
                                names.push(trimmed.to_string());
                            }
                        }
                        if let Ok(desc) = adapter.Description.to_string() {
                            let trimmed = desc.trim();
                            if !trimmed.is_empty() {
                                names.push(trimmed.to_string());
                            }
                        }
                    }
                    cur = adapter.Next;
                }
            }
            return Some(names);
        }
        if ret == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(buf_len as usize, 0);
            continue;
        }
        return None;
    }
    None
}

#[allow(unsafe_code)]
fn read_dir_entry_header(base_ptr: *const u8, offset: usize) -> (u32, u32, i64, i64, u32) {
    // SAFETY: 调用方已校验 `offset + size_of::<FILE_ID_BOTH_DIR_INFO>() <= buf_bytes`，使用 read_unaligned 避免任何对齐隐患。
    unsafe {
        let info = std::ptr::read_unaligned(base_ptr.add(offset) as *const FILE_ID_BOTH_DIR_INFO);
        (
            info.NextEntryOffset,
            info.FileAttributes,
            info.EndOfFile,
            info.FileId,
            info.FileNameLength,
        )
    }
}

#[allow(unsafe_code)]
fn read_dir_entry_name_u16<'a>(
    base_ptr: *const u8,
    byte_start: usize,
    len_u16: usize,
) -> &'a [u16] {
    // SAFETY: 调用方已校验 `byte_start + len_u16 * 2 <= buf_bytes`，`FILE_ID_BOTH_DIR_INFO.FileName` 在 8 字节对齐缓冲区内按 2 字节对齐。
    unsafe { std::slice::from_raw_parts(base_ptr.add(byte_start) as *const u16, len_u16) }
}

fn parse_reg_dir_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(expand_path_vars(trimmed))
}

fn parse_reg_exe_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").trim()
    } else {
        let no_icon = trimmed
            .rsplit_once(',')
            .filter(|(_, idx)| idx.trim().chars().all(|c| c.is_ascii_digit() || c == '-'))
            .map(|(head, _)| head)
            .unwrap_or(trimmed);
        if let Some(pos) = no_icon.to_ascii_lowercase().find(".exe") {
            no_icon[..pos + 4].trim()
        } else {
            no_icon.trim()
        }
    };
    if candidate.is_empty() {
        return None;
    }
    Some(expand_path_vars(candidate))
}

#[allow(unsafe_code)]
fn get_file_id_by_handle(raw_handle: std::os::windows::io::RawHandle) -> Result<(u64, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `raw_handle` 来自当前作用域内已成功打开的 `std::fs::File` 句柄（带 FILE_FLAG_OPEN_REPARSE_POINT），
    // `info` 为有效可写栈内存结构体。
    unsafe {
        GetFileInformationByHandle(HANDLE(raw_handle), &mut info)
            .context("GetFileInformationByHandle 调用失败")?;
    }
    let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    Ok((info.dwVolumeSerialNumber as u64, file_index))
}

fn split_win_path_entries(raw: &str) -> Vec<String> {
    raw.split(';')
        .map(|s| s.trim().trim_matches('"').trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_wininet_proxy_server(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.contains('=') {
        return Some(trimmed.to_string());
    }
    let mut https_val: Option<String> = None;
    let mut http_val: Option<String> = None;
    let mut socks_val: Option<String> = None;
    let mut fallback_val: Option<String> = None;
    for part in trimmed.split(';') {
        let part = part.trim();
        let Some((scheme, target)) = part.split_once('=') else {
            continue;
        };
        let scheme = scheme.trim().to_ascii_lowercase();
        let target = target.trim();
        if target.is_empty() {
            continue;
        }
        if fallback_val.is_none() {
            fallback_val = Some(target.to_string());
        }
        match scheme.as_str() {
            "https" => https_val = Some(target.to_string()),
            "http" => http_val = Some(target.to_string()),
            "socks" | "socks5" | "socks4" => {
                let s = if target.contains("://") {
                    target.to_string()
                } else if scheme == "socks4" {
                    format!("socks4://{target}")
                } else {
                    format!("socks5://{target}")
                };
                socks_val = Some(s);
            }
            _ => {}
        }
    }
    https_val.or(http_val).or(socks_val).or(fallback_val)
}

fn normalize_win_lexical(raw: &str) -> String {
    let swapped = raw.replace('/', "\\");
    let is_unc = swapped.starts_with(r"\\");
    let bytes = swapped.as_bytes();
    let has_drive =
        !is_unc && bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let prefix = if is_unc {
        r"\\"
    } else if has_drive {
        &swapped[..2]
    } else {
        ""
    };
    let rest = &swapped[prefix.len()..];
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if !parts.is_empty() {
                parts.pop();
            }
            continue;
        }
        parts.push(seg);
    }
    if is_unc {
        format!(r"\\{}", parts.join("\\"))
    } else if has_drive {
        if parts.is_empty() {
            format!(r"{prefix}\")
        } else {
            format!(r"{prefix}\{}", parts.join("\\"))
        }
    } else if parts.is_empty() {
        "\\".to_string()
    } else {
        parts.join("\\")
    }
}

pub fn to_extended_length_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return path.to_path_buf();
    }
    let swapped = raw.replace('/', "\\");
    let bytes = swapped.as_bytes();
    let is_unc = swapped.starts_with(r"\\");
    let is_drive_abs =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    if is_unc || is_drive_abs || path.is_absolute() {
        let norm = normalize_win_lexical(&swapped);
        if let Some(unc) = norm.strip_prefix(r"\\") {
            return PathBuf::from(format!(r"\\?\UNC\{unc}"));
        }
        return PathBuf::from(format!(r"\\?\{norm}"));
    }
    path.to_path_buf()
}

fn read_raw_path_from_reg(hive: winreg::HKEY, subkey: &str) -> Option<String> {
    let root = RegKey::predef(hive);
    let key = root.open_subkey_with_flags(subkey, KEY_READ).ok()?;
    let val = key.get_raw_value("Path").ok()?;
    Some(decode_reg_string(&val))
}

fn read_all_env_from_reg(hive: winreg::HKEY, subkey: &str) -> Vec<(String, String)> {
    let root = RegKey::predef(hive);
    let Ok(key) = root.open_subkey_with_flags(subkey, KEY_READ) else {
        return Vec::new();
    };
    key.enum_values()
        .flatten()
        .filter(|(_, v)| matches!(v.vtype, RegType::REG_SZ | RegType::REG_EXPAND_SZ))
        .map(|(k, v)| (k, decode_reg_string(&v)))
        .collect()
}

fn decode_reg_string(val: &RegValue) -> String {
    if val.bytes.len() < 2 {
        return String::new();
    }
    let words: Vec<u16> = val
        .bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&w| w != 0)
        .collect();
    String::from_utf16_lossy(&words)
}

fn push_path_entries(
    raw_path: &str,
    scope: PathScope,
    seen: &mut HashSet<String>,
    out: &mut Vec<PathEntry>,
) {
    for part in raw_path.split(';') {
        let trimmed = part.trim().trim_matches('"').trim();
        if trimmed.is_empty() {
            continue;
        }
        let expanded = expand_path_vars(trimmed);
        let norm = expanded
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        let is_duplicate = !seen.insert(norm);
        let exists = to_extended_length_path(&expanded).exists();
        out.push(PathEntry {
            raw: trimmed.to_string(),
            expanded,
            exists,
            is_duplicate,
            scope,
        });
    }
}

#[allow(unsafe_code)]
fn broadcast_env_change() {
    let mut env_wide: Vec<u16> = "Environment".encode_utf16().collect();
    env_wide.push(0);
    let mut result: usize = 0;

    // SAFETY: 使用 `SendMessageTimeoutW` + `SMTO_ABORTIFHUNG`（5000ms 超时）广播 `WM_SETTINGCHANGE`，
    // `env_wide` 为 NUL 结尾的有效 UTF-16 常量字符串，不会阻塞挂起桌面窗口。
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(env_wide.as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            5000,
            Some(&mut result),
        );
    }
}
