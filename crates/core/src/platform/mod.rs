use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlatformKind {
    Windows,
    Linux,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathScope {
    User,
    System,
    ShellDynamic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathEntry {
    pub raw: String,
    pub expanded: PathBuf,
    pub exists: bool,
    pub is_duplicate: bool,
    pub scope: PathScope,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemProxyInfo {
    pub enabled: bool,
    pub server: Option<String>,
    pub bypass_list: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct InstalledDesktopApp {
    pub display_name: String,
    pub install_location: Option<PathBuf>,
    pub display_icon: Option<PathBuf>,
    pub executable_path: Option<PathBuf>,
}

/// 操作系统差异的唯一抽象边界
/// - Windows 实现负责：WinINET、HKCU REG_EXPAND_SZ 保护、WM_SETTINGCHANGE、FileIndex、Junction、现代回收站
/// - Linux 实现负责：Shell 环境与托管块、/proc/net/route、(dev, ino)、Symlink、回收站/隔离区降级
pub trait PlatformAdapter: Send + Sync {
    fn platform_kind(&self) -> PlatformKind;

    /// 读取系统级代理设置（Windows: WinINET；Linux: 桌面代理或空）
    fn read_system_proxy(&self) -> Result<SystemProxyInfo>;

    /// 检测是否存在活跃的 TUN 虚拟网卡或接管路由（按内置关键词）
    fn detect_tun_interface(&self) -> Result<bool>;

    /// 检测是否存在活跃的 TUN 虚拟网卡或接管路由（按外置规则关键词）
    fn detect_tun_interface_with_keywords(&self, _keywords: &[String]) -> Result<bool> {
        self.detect_tun_interface()
    }

    /// 读取静态持久化 PATH（Windows: HKCU/HKLM 注册表；Linux: Shell 配置文件）
    fn read_static_path(&self) -> Result<Vec<PathEntry>>;

    /// 拉起无交互子 Shell 读取终端真实生效的 PATH
    fn read_shell_path(&self) -> Result<Vec<String>>;

    /// 安全写入用户级 PATH（Windows 必须保留 REG_EXPAND_SZ 并广播生效）
    fn write_user_path(&self, entries: &[String]) -> Result<()>;

    /// 获取文件的底层唯一标识，用于扫盘时硬链接去重
    /// Windows: (volume_serial, file_index)；Linux: (st_dev, st_ino)
    fn file_unique_id(&self, path: &Path) -> Result<(u64, u64)>;

    /// 跨 Agent 复用 Skill：Windows 使用免提权 Junction，Linux 使用原生 Symlink
    fn create_skill_link(&self, target_dir: &Path, link_path: &Path) -> Result<()>;

    /// 安全解除 Skill 链接（严禁 remove_dir_all）：Windows 校验 Junction 后 delete_reparse_point + remove_dir；Linux 校验 is_symlink 后 remove_file
    fn delete_skill_link(&self, link_path: &Path) -> Result<()>;

    /// 读取 Skill 链接指向的目标目录（若非链接则返回 None）
    fn read_skill_link_target(&self, link_path: &Path) -> Option<PathBuf>;

    /// 安全移除：Windows 移入系统回收站；Linux 无头环境自动降级至应用隔离区并返回隔离路径
    fn move_to_safe_trash(&self, path: &Path) -> Result<Option<PathBuf>>;

    /// 读取托管用户级 PATH 条目（Linux 托管块与静态全部条目的区分），默认 None 表示直接回退到 read_static_path
    fn read_managed_user_path(&self) -> Result<Option<Vec<String>>> {
        Ok(None)
    }

    /// 读取用户级 PATH 的原始未展开字符串（Windows: HKCU\Environment\Path 原值，保留尾部分号、空项、引号与原始空白）。
    /// 返回 None 表示当前平台或 Mock 未提供原始文本，回退至 read_static_path。
    fn read_raw_user_path(&self) -> Result<Option<String>> {
        Ok(None)
    }

    /// Windows 额外检查：HKCU\Environment\Path 是否保持 REG_EXPAND_SZ
    fn user_path_is_expand_sz(&self) -> Option<bool> {
        None
    }

    /// Windows 额外检查：是否开启 LongPathsEnabled
    fn read_long_paths_enabled(&self) -> Option<bool> {
        None
    }

    /// 批量安全移除（Windows 优先单次调用回收站批处理）
    fn move_many_to_safe_trash(&self, paths: &[PathBuf]) -> Result<Vec<Option<PathBuf>>> {
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            out.push(self.move_to_safe_trash(p)?);
        }
        Ok(out)
    }

    /// 检查路径是否为云盘占位文件（如 OneDrive 按需文件），扫描时必须跳过防回拉
    fn is_cloud_placeholder(&self, _path: &Path) -> bool {
        false
    }

    /// 复用已读取的 Metadata 判断是否为云盘占位文件，避免扫盘时重复 stat 系统调用
    fn is_metadata_cloud_placeholder(&self, _meta: &std::fs::Metadata) -> bool {
        false
    }

    /// 读取当前活跃网络接口名列表，供规则关键词比对
    fn network_interface_names(&self) -> Vec<String> {
        let networks = sysinfo::Networks::new_with_refreshed_list();
        networks.keys().cloned().collect()
    }

    /// 读取持久化用户级环境变量（Windows: HKCU\Environment）
    fn read_user_env_vars(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// 读取持久化系统级环境变量（Windows: HKLM\...\Environment）
    fn read_system_env_vars(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// 枚举本机已注册的桌面应用（Windows: Uninstall / App Paths；Linux: .desktop 启动项）
    fn list_installed_desktop_apps(&self) -> Vec<InstalledDesktopApp> {
        Vec::new()
    }

    /// Windows 专用极速硬链接目录遍历（基于 NTFS FileIdBothDirectoryInfo，免逐文件打开句柄）；
    /// 返回 None 时由调用方回退到跨平台并行 read_dir
    fn collect_hardlink_entries_fast(
        &self,
        _dir: &Path,
        _exclude_norms: &[String],
    ) -> Option<Vec<(u64, u64, u64)>> {
        None
    }

    /// 直接读取 PowerShell 执行策略（Windows 优先走注册表免拉起进程；返回 None 时回退命令行探测）
    fn read_powershell_execution_policy_fast(&self) -> Option<(String, bool, bool)> {
        None
    }

    /// 检查用户或系统是否存在 PowerShell 启动配置文件（用于判断静态 PATH 是否可能被脚本动态篡改）
    fn has_powershell_profile(&self) -> bool {
        true
    }

    /// 检查本机是否存在活跃的外部非回环路由（用于断网秒判）
    fn has_active_non_loopback_network(&self) -> bool {
        let networks = sysinfo::Networks::new_with_refreshed_list();
        networks.iter().any(|(name, data)| {
            let lower = name.to_ascii_lowercase();
            if lower.contains("loopback") || lower == "lo" {
                return false;
            }
            data.ip_networks().iter().any(|net| match net.addr {
                IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local(),
                IpAddr::V6(v6) => {
                    !v6.is_loopback()
                        && !v6.is_unspecified()
                        && (v6.segments()[0] & 0xffc0) != 0xfe80
                }
            })
        })
    }
}

/// 供并发 walker (`'static` 闭包) 检查路径是否为系统云盘占位符（Windows: OneDrive 属性；其他平台: false）
pub fn is_path_cloud_placeholder_native(path: &Path) -> bool {
    #[cfg(windows)]
    {
        windows::WindowsAdapter.is_cloud_placeholder(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

pub fn current_platform() -> Box<dyn PlatformAdapter> {
    #[cfg(windows)]
    {
        Box::new(windows::WindowsAdapter)
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxAdapter)
    }
}
