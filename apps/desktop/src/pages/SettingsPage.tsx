import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import {
  Check,
  CheckCircle2,
  Copy,
  EyeOff,
  FolderOpen,
  Info,
  KeyRound,
  Lock,
  Network,
  Palette,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import { ToggleSwitch } from "../components/Visuals";
import type {
  AppRuntimeInfo,
  AppSettings,
  ByokTestResult,
  CustomIpProvider,
  ExitIpInfo,
  ThemePreference,
} from "../types";
import { maskPath, maskPublicIp, maskRelayHost } from "../utils";

type SectionId = "general" | "privacy" | "network" | "ai" | "rules" | "about";

export function SettingsPage({
  settings,
  onUpdateSettings,
  onReloadScan,
  isDark,
  cardCls,
  subtleCls,
  dividerCls,
  ghostBtnCls,
  primaryBtnCls,
  textSecondary,
  textMuted,
}: {
  settings: AppSettings;
  onUpdateSettings: (patch: Partial<AppSettings>) => void;
  onReloadScan: () => Promise<void>;
  isDark: boolean;
  cardCls: string;
  subtleCls: string;
  dividerCls: string;
  ghostBtnCls: string;
  primaryBtnCls: string;
  textSecondary: string;
  textMuted: string;
}) {
  const [section, setSection] = useState<SectionId>("general");
  const [dataDir, setDataDir] = useState("");
  const [defaultSkillsDir, setDefaultSkillsDir] = useState("");
  const [runtimeInfo, setRuntimeInfo] = useState<AppRuntimeInfo | null>(null);
  const [copiedEnvInfo, setCopiedEnvInfo] = useState(false);
  const [logActionErr, setLogActionErr] = useState<string | null>(null);
  const [rulesMsg, setRulesMsg] = useState<string | null>(null);

  const [apiKeyInput, setApiKeyInput] = useState("");
  const [hasKey, setHasKey] = useState(false);
  const [byokKeyMsg, setByokKeyMsg] = useState<{
    tone: "ok" | "danger";
    text: string;
  } | null>(null);
  const [byokTesting, setByokTesting] = useState(false);
  const [byokResult, setByokResult] = useState<ByokTestResult | null>(null);

  const [newIpName, setNewIpName] = useState("");
  const [newIpUrl, setNewIpUrl] = useState("");
  const [ipTestMsg, setIpTestMsg] = useState<string | null>(null);
  const [ipTesting, setIpTesting] = useState(false);

  useEffect(() => {
    void invoke<string>("get_app_data_dir_cmd")
      .then(setDataDir)
      .catch(() => {});
    void invoke<string>("get_default_shared_skills_dir_cmd")
      .then(setDefaultSkillsDir)
      .catch(() => {});
    void invoke<AppRuntimeInfo>("get_app_runtime_info_cmd")
      .then(setRuntimeInfo)
      .catch(() => {});
    void invoke<boolean>("has_byok_key_cmd")
      .then(setHasKey)
      .catch(() => {});
  }, []);

  const handleOpenLogsDir = async () => {
    setLogActionErr(null);
    try {
      await invoke("open_logs_dir_cmd");
    } catch (e) {
      setLogActionErr(String(e));
    }
  };

  const handleCopyEnvInfo = async () => {
    const info =
      runtimeInfo ??
      (await invoke<AppRuntimeInfo>("get_app_runtime_info_cmd").catch(
        () => null,
      ));
    const lines = [
      `EnvPulse: v${info?.version ?? "0.1.0"}`,
      `Mode: ${info?.portable_mode ? "Portable (绿色便携模式)" : "Standard (标准安装模式)"}`,
      `OS: ${info?.os_info ?? navigator.platform}`,
      `WebView2: ${info?.webview_version ?? "unknown"}`,
      `Rules: ${maskPath(info?.rules_source ?? "embedded", true)}`,
    ];
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      setCopiedEnvInfo(true);
      setTimeout(() => setCopiedEnvInfo(false), 2000);
    } catch (e) {
      setLogActionErr(`复制环境信息失败：${String(e)}`);
    }
  };

  const handleSaveKey = async () => {
    setByokKeyMsg(null);
    try {
      await invoke("save_byok_key_cmd", { apiKey: apiKeyInput });
      const stored = await invoke<boolean>("has_byok_key_cmd");
      setHasKey(stored);
      setApiKeyInput("");
      setByokKeyMsg({
        tone: "ok",
        text: stored ? "API Key 已安全写入系统凭据库" : "已从系统凭据库清除 API Key",
      });
    } catch (e) {
      setByokKeyMsg({
        tone: "danger",
        text: `保存系统凭据失败：${String(e)}`,
      });
    }
  };

  const handleClearKey = async () => {
    setByokKeyMsg(null);
    try {
      await invoke("save_byok_key_cmd", { apiKey: "" });
      const stored = await invoke<boolean>("has_byok_key_cmd");
      setHasKey(stored);
      setApiKeyInput("");
      setByokKeyMsg({ tone: "ok", text: "已清除系统凭据库中的 API Key" });
    } catch (e) {
      setByokKeyMsg({
        tone: "danger",
        text: `清除系统凭据失败：${String(e)}`,
      });
    }
  };

  const handleTestByok = async () => {
    const base = settings.byokBaseUrl.trim();
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(base);
    } catch {
      setByokResult({
        ok: false,
        message: "Base URL 格式无效：请填写以 http:// 或 https:// 开头的接口地址",
        latency_ms: 0,
      });
      return;
    }
    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      setByokResult({
        ok: false,
        message: "Base URL 协议无效：仅支持 http:// 或 https://",
        latency_ms: 0,
      });
      return;
    }
    const host = parsedUrl.hostname.toLowerCase();
    const isLocal = host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
    if (settings.offline && !isLocal) {
      setByokResult({
        ok: false,
        message:
          "当前处于「仅本地离线扫描」模式，已阻止发起外网 BYOK 请求（本地 127.0.0.1 / localhost 仍可测试）",
        latency_ms: 0,
      });
      return;
    }
    if (!hasKey && !apiKeyInput.trim() && !isLocal) {
      setByokResult({
        ok: false,
        message: "请先输入或保存 API Key（本地模型 127.0.0.1 可留空）",
        latency_ms: 0,
      });
      return;
    }
    setByokTesting(true);
    setByokResult(null);
    const res = await invoke<ByokTestResult>("test_byok_cmd", {
      baseUrl: base,
      model: settings.byokModel,
      unsavedApiKey: apiKeyInput.trim() || null,
    }).catch((e) => ({ ok: false, message: String(e), latency_ms: 0 }));
    setByokResult(res);
    setByokTesting(false);
  };

  const handleExportRules = async () => {
    try {
      const dir = await invoke<string>("init_rules_cmd");
      setRulesMsg(`已导出默认规则至：${dir}`);
    } catch (e) {
      setRulesMsg(`导出失败：${String(e)}`);
    }
  };

  const handleTestAndAddIpProvider = async (onlyTest: boolean) => {
    if (settings.offline) {
      setIpTestMsg("当前处于「仅本地离线扫描」模式，已阻止发起外网 IP 探测请求");
      return;
    }
    const url = newIpUrl.trim();
    if (!url) {
      setIpTestMsg("请输入 JSON 接口 URL");
      return;
    }
    let parsed: URL;
    try {
      parsed = new URL(url.replace("{ip}", "1.1.1.1"));
    } catch {
      setIpTestMsg("URL 格式无效，请输入完整的 http:// 或 https:// 地址");
      return;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      setIpTestMsg("URL 协议无效，仅支持 http:// 或 https://");
      return;
    }
    setIpTesting(true);
    setIpTestMsg(null);
    try {
      const info = await invoke<ExitIpInfo>("test_ip_provider_cmd", { url });
      setIpTestMsg(
        `测试成功：${maskPublicIp(info.ip, settings.privacyMask)} (${info.country_code})`,
      );
      if (!onlyTest) {
        const name = newIpName.trim() || parsed.hostname;
        const nextItem: CustomIpProvider = {
          id: `custom_${Date.now()}`,
          name,
          url,
          enabled: true,
        };
        onUpdateSettings({
          customIpProviders: [...(settings.customIpProviders ?? []), nextItem],
        });
        setNewIpName("");
        setNewIpUrl("");
      }
    } catch (e) {
      setIpTestMsg(`测试失败：${String(e)}`);
    } finally {
      setIpTesting(false);
    }
  };

  const navItems: Array<{ id: SectionId; label: string; icon: typeof Palette }> =
    [
      { id: "general", label: "通用与外观", icon: Palette },
      { id: "privacy", label: "隐私脱敏", icon: EyeOff },
      { id: "network", label: "扫描与网络", icon: Network },
      { id: "ai", label: "AI 急诊室", icon: Sparkles },
      { id: "rules", label: "规则与白名单", icon: ShieldCheck },
      { id: "about", label: "数据与关于", icon: Info },
    ];

  return (
    <div className="flex flex-col gap-4 md:flex-row">
      {/* 左侧分组子导航 */}
      <div className={`${cardCls} w-full shrink-0 p-2 md:w-52`}>
        <div className="space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-[13.5px] transition ${
                  active
                    ? `${subtleCls} font-semibold`
                    : `${textSecondary} hover:opacity-80`
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* 右侧设置面板 */}
      <div className={`${cardCls} flex-1 space-y-4 p-5 text-xs`}>
        {section === "general" && (
          <div className="space-y-5">
            <div>
              <h3 className="text-sm font-semibold">外观主题</h3>
              <p className={`mt-0.5 ${textMuted}`}>
                选择界面配色方案，支持跟随 Windows 系统深浅色切换
              </p>
              <div className="mt-3 grid grid-cols-3 gap-3">
                {(
                  [
                    {
                      id: "dark" as ThemePreference,
                      label: "深色",
                      bg: "#0B0B0D",
                      card: "#131316",
                      bar: "#E4E4E7",
                    },
                    {
                      id: "light" as ThemePreference,
                      label: "浅色",
                      bg: "#FAFAFA",
                      card: "#FFFFFF",
                      bar: "#18181B",
                    },
                    {
                      id: "system" as ThemePreference,
                      label: "跟随系统",
                      bg: "linear-gradient(135deg, #0B0B0D 50%, #FAFAFA 50%)",
                      card: "#71717A",
                      bar: "#A1A1AA",
                    },
                  ] as const
                ).map((opt) => {
                  const selected = settings.theme === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => onUpdateSettings({ theme: opt.id })}
                      className={`rounded-xl border p-2.5 text-left transition ${
                        selected
                          ? isDark
                            ? "border-zinc-100 bg-[#1A1A1F]"
                            : "border-zinc-900 bg-zinc-50"
                          : isDark
                            ? "border-white/[0.07] hover:border-white/[0.16]"
                            : "border-zinc-200/70 hover:border-zinc-400"
                      }`}
                    >
                      {/* 中性极简窗口预览缩略图 */}
                      <div
                        className="mb-2 flex h-14 flex-col justify-between overflow-hidden rounded-lg border border-zinc-500/20 p-2"
                        style={{ background: opt.bg }}
                      >
                        <div className="flex items-center gap-1">
                          <span className="h-1.5 w-1.5 rounded-full bg-zinc-500/50" />
                          <span className="h-1.5 w-1.5 rounded-full bg-zinc-500/50" />
                          <span className="h-1.5 w-1.5 rounded-full bg-zinc-500/50" />
                        </div>
                        <div
                          className="h-5 rounded px-1.5 py-1"
                          style={{ backgroundColor: opt.card }}
                        >
                          <div
                            className="h-1.5 w-8 rounded-full"
                            style={{ backgroundColor: opt.bar }}
                          />
                        </div>
                      </div>
                      <div className="flex items-center justify-between font-semibold">
                        <span>{opt.label}</span>
                        {selected && (
                          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className={`space-y-3 border-t pt-4 ${dividerCls}`}>
              <div className="flex items-center justify-between gap-4">
                <div>
                  <div className="font-semibold">启动时自动体检</div>
                  <div className={`mt-0.5 ${textMuted}`}>
                    打开桌面端后若无缓存结果或超时，自动触发后台并发体检
                  </div>
                </div>
                <ToggleSwitch
                  checked={settings.autoScanOnLaunch}
                  onChange={() =>
                    onUpdateSettings({
                      autoScanOnLaunch: !settings.autoScanOnLaunch,
                    })
                  }
                  isDark={isDark}
                />
              </div>
            </div>
          </div>
        )}

        {section === "privacy" && (
          <div className="space-y-5">
            <div className="flex items-start justify-between gap-4">
              <div>
                <h3 className="text-sm font-semibold">隐私脱敏</h3>
                <p className={`mt-0.5 ${textMuted}`}>
                  借鉴 Magpie 隐私掩码机制，保护本机路径、公网 IP、自定义中转域名与 API 凭证
                </p>
              </div>
              <span
                className={`shrink-0 rounded-full px-2.5 py-0.5 text-xs font-semibold ${
                  settings.privacyMask
                    ? isDark
                      ? "bg-emerald-400/15 text-emerald-300"
                      : "bg-emerald-100 text-emerald-800"
                    : `${subtleCls} ${textSecondary}`
                }`}
              >
                {settings.privacyMask ? "界面掩码已开启" : "界面明文展示"}
              </span>
            </div>

            <div className={`rounded-xl border p-4 ${dividerCls} ${subtleCls}`}>
              <div className="flex items-center justify-between gap-4">
                <div className="space-y-0.5">
                  <div className="text-[13.5px] font-semibold">
                    界面展示脱敏模式
                  </div>
                  <div className={textSecondary}>
                    开启后在界面中自动掩码用户名目录、公网 IPv4 / IPv6、DNS / WebRTC 出口及中转域名中间段（适合截图与录屏分享）
                  </div>
                </div>
                <ToggleSwitch
                  checked={settings.privacyMask}
                  onChange={() =>
                    onUpdateSettings({ privacyMask: !settings.privacyMask })
                  }
                  isDark={isDark}
                />
              </div>
            </div>

            {/* 实时脱敏效果预览 */}
            <div className="space-y-2">
              <div className="font-semibold">实时掩码效果预览</div>
              <div className={`divide-y rounded-xl border ${dividerCls}`}>
                {[
                  {
                    label: "公网 IPv4",
                    sample: maskPublicIp("154.49.152.35", settings.privacyMask),
                  },
                  {
                    label: "公网 IPv6",
                    sample: maskPublicIp(
                      "2408:8207:191c:abcd::1",
                      settings.privacyMask,
                    ),
                  },
                  {
                    label: "本机用户路径",
                    sample: maskPath(
                      "C:\\Users\\Alice\\.claude\\settings.json",
                      settings.privacyMask,
                    ),
                  },
                  {
                    label: "自定义中转域名",
                    sample: maskRelayHost(
                      "api.my-private-relay.com:8443",
                      settings.privacyMask,
                    ),
                  },
                  {
                    label: "凭证与 Diff 预览",
                    sample: "[REDACTED]（写前 Diff 预览与急诊报告强制打码）",
                  },
                ].map((row) => (
                  <div
                    key={row.label}
                    className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 text-xs"
                  >
                    <span className={`font-semibold ${textSecondary}`}>
                      {row.label}
                    </span>
                    <span className="font-mono">{row.sample}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* 强制隐私红线说明 */}
            <div
              className={`flex items-start gap-2.5 rounded-xl border px-3.5 py-3 text-xs ${dividerCls} ${subtleCls}`}
            >
              <Lock className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              <div className={`space-y-1 ${textSecondary}`}>
                <div className="font-semibold">始终生效的隐私保护红线</div>
                <p>
                  无论界面是否开启脱敏，导出的「AI 急诊室」报告、本地日志、以及网络与 Agent 出口探测均严格遵循：
                  <strong>零 API Key / Token / Cookie 携带</strong>、<strong>诊断报告强制自动打码</strong>、<strong>绝不上传任何本地私钥或对话历史</strong>。
                </p>
              </div>
            </div>
          </div>
        )}

        {section === "network" && (
          <div className="space-y-4">
            <h3 className="text-sm font-semibold">扫描与网络探测</h3>

            <div className="flex items-center justify-between gap-4">
              <div>
                <div className="font-semibold">仅本地离线扫描</div>
                <div className={`mt-0.5 ${textMuted}`}>
                  仅需数秒完成全量本地检查（跳过出口 IP、WebRTC 与外部端点延迟探测）
                </div>
              </div>
              <ToggleSwitch
                checked={settings.offline}
                onChange={() =>
                  onUpdateSettings({ offline: !settings.offline })
                }
                isDark={isDark}
              />
            </div>

            <div className={`space-y-4 border-t pt-4 ${dividerCls}`}>
              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="font-semibold">出口 IP 画像数据源（自动多源兜底）</span>
                  <span className={textMuted}>
                    内置 7 源按顺序高可用兜底
                  </span>
                </div>
                <div className="flex flex-wrap gap-2">
                  {[
                    { id: "auto", label: "自动兜底链" },
                    { id: "ipapi_is", label: "ipapi.is" },
                    { id: "ip_api_com", label: "ip-api.com" },
                    { id: "ipwho_is", label: "ipwho.is" },
                    { id: "ip_sb", label: "api.ip.sb" },
                    { id: "ipinfo_io", label: "ipinfo.io" },
                    { id: "ipapi_co", label: "ipapi.co" },
                    { id: "ifconfig_co", label: "ifconfig.co" },
                  ].map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() =>
                        onUpdateSettings({ preferredIpProvider: p.id })
                      }
                      className={`rounded-lg border px-2.5 py-1 text-xs font-semibold transition ${
                        settings.preferredIpProvider === p.id
                          ? primaryBtnCls
                          : ghostBtnCls
                      }`}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
              </div>

              {/* 自定义出口 IP 画像源 */}
              <div className={`space-y-2.5 rounded-xl border p-3.5 ${dividerCls} ${subtleCls}`}>
                <div className="flex items-center justify-between">
                  <span className="font-semibold">自定义出口 IP 画像数据源</span>
                  <span className={textMuted}>
                    支持标准 JSON（含 ip / query 字段，可用 {"{ip}"} 占位）
                  </span>
                </div>

                {(settings.customIpProviders ?? []).length > 0 && (
                  <div className={`divide-y rounded-lg border ${dividerCls} ${isDark ? "bg-[#131316]" : "bg-white"}`}>
                    {(settings.customIpProviders ?? []).map((cp) => (
                      <div
                        key={cp.id}
                        className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
                            <span className="font-semibold">{cp.name}</span>
                            {settings.preferredIpProvider === cp.id && (
                              <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-xs font-semibold text-emerald-400">
                                首选
                              </span>
                            )}
                          </div>
                          <div className={`truncate font-mono ${textMuted}`}>
                            {maskRelayHost(cp.url, settings.privacyMask)}
                          </div>
                        </div>

                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() =>
                              onUpdateSettings({
                                preferredIpProvider:
                                  settings.preferredIpProvider === cp.id
                                    ? "auto"
                                    : cp.id,
                              })
                            }
                            className={`rounded-md px-2 py-1 text-xs font-semibold ${ghostBtnCls}`}
                          >
                            {settings.preferredIpProvider === cp.id
                              ? "取消首选"
                              : "设为首选"}
                          </button>
                          <ToggleSwitch
                            checked={cp.enabled}
                            onChange={() =>
                              onUpdateSettings({
                                customIpProviders: (
                                  settings.customIpProviders ?? []
                                ).map((x) =>
                                  x.id === cp.id
                                    ? { ...x, enabled: !x.enabled }
                                    : x,
                                ),
                              })
                            }
                            isDark={isDark}
                          />
                          <button
                            type="button"
                            onClick={() =>
                              onUpdateSettings({
                                customIpProviders: (
                                  settings.customIpProviders ?? []
                                ).filter((x) => x.id !== cp.id),
                                preferredIpProvider:
                                  settings.preferredIpProvider === cp.id
                                    ? "auto"
                                    : settings.preferredIpProvider,
                              })
                            }
                            className="rounded p-1 text-red-400 hover:bg-red-500/10"
                            title="删除"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                <div className="grid grid-cols-1 gap-2 sm:grid-cols-[150px_1fr_auto_auto]">
                  <input
                    type="text"
                    value={newIpName}
                    onChange={(e) => setNewIpName(e.target.value)}
                    placeholder="名称（如 CF Worker）"
                    className={`rounded-lg border px-2.5 py-1.5 outline-none ${
                      isDark
                        ? "border-white/[0.08] bg-[#131316] text-zinc-100"
                        : "border-zinc-200 bg-white text-zinc-900"
                    }`}
                  />
                  <input
                    type="text"
                    value={newIpUrl}
                    onChange={(e) => setNewIpUrl(e.target.value)}
                    placeholder="https://example.com/ip.json"
                    className={`rounded-lg border px-2.5 py-1.5 font-mono outline-none ${
                      isDark
                        ? "border-white/[0.08] bg-[#131316] text-zinc-100"
                        : "border-zinc-200 bg-white text-zinc-900"
                    }`}
                  />
                  <button
                    type="button"
                    disabled={ipTesting}
                    onClick={() => void handleTestAndAddIpProvider(true)}
                    className={`rounded-lg px-2.5 py-1.5 text-xs font-semibold disabled:opacity-50 ${ghostBtnCls}`}
                  >
                    {ipTesting ? "测试中..." : "测试"}
                  </button>
                  <button
                    type="button"
                    disabled={ipTesting}
                    onClick={() => void handleTestAndAddIpProvider(false)}
                    className={`inline-flex items-center gap-1 rounded-lg px-3 py-1.5 text-xs font-semibold disabled:opacity-50 ${primaryBtnCls}`}
                  >
                    <Plus className="h-3.5 w-3.5" />
                    <span>验证并添加</span>
                  </button>
                </div>

                {ipTestMsg && (
                  <div className={`text-xs ${textSecondary}`}>{ipTestMsg}</div>
                )}
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block font-semibold">
                    自定义优先探测端口
                  </label>
                  <input
                    type="text"
                    value={settings.customProxyPort}
                    onChange={(e) =>
                      onUpdateSettings({ customProxyPort: e.target.value })
                    }
                    placeholder="如 7897"
                    className={`w-full rounded-lg border px-3 py-1.5 font-mono outline-none ${
                      isDark
                        ? "border-white/[0.08] bg-[#1A1A1F] text-zinc-100"
                        : "border-zinc-200 bg-zinc-50 text-zinc-900"
                    }`}
                  />
                </div>

                <div>
                  <label className="mb-1 flex items-center justify-between font-semibold">
                    <span>单端点探测超时</span>
                    <span className="tabular-nums">
                      {settings.probeTimeoutMs} ms
                    </span>
                  </label>
                  <input
                    type="range"
                    min={800}
                    max={5000}
                    step={200}
                    value={settings.probeTimeoutMs}
                    onChange={(e) =>
                      onUpdateSettings({
                        probeTimeoutMs: Number(e.target.value),
                      })
                    }
                    className="mt-2 w-full accent-zinc-400"
                  />
                </div>
              </div>
            </div>
          </div>
        )}

        {section === "ai" && (
          <div className="space-y-4">
            <div>
              <h3 className="text-sm font-semibold">AI 急诊室（可选 BYOK）</h3>
              <p className={`mt-0.5 ${textMuted}`}>
                API Key 强制通过 keyring 写入 Windows 系统凭据管理器，绝不明文落盘
              </p>
            </div>

            <div className="space-y-3">
              <div>
                <label className="mb-1 block font-semibold">
                  OpenAI 兼容 Base URL
                </label>
                <input
                  type="text"
                  value={settings.byokBaseUrl}
                  onChange={(e) =>
                    onUpdateSettings({ byokBaseUrl: e.target.value })
                  }
                  placeholder="https://api.openai.com/v1 或 http://127.0.0.1:11434/v1"
                  className={`w-full rounded-lg border px-3 py-1.5 font-mono outline-none ${
                    isDark
                      ? "border-white/[0.08] bg-[#1A1A1F] text-zinc-100"
                      : "border-zinc-200 bg-zinc-50 text-zinc-900"
                  }`}
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block font-semibold">模型名称</label>
                  <input
                    type="text"
                    value={settings.byokModel}
                    onChange={(e) =>
                      onUpdateSettings({ byokModel: e.target.value })
                    }
                    placeholder="gpt-4o-mini / qwen2.5-coder"
                    className={`w-full rounded-lg border px-3 py-1.5 font-mono outline-none ${
                      isDark
                        ? "border-white/[0.08] bg-[#1A1A1F] text-zinc-100"
                        : "border-zinc-200 bg-zinc-50 text-zinc-900"
                    }`}
                  />
                </div>

                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    void handleSaveKey();
                  }}
                >
                  <label className="mb-1 flex items-center justify-between font-semibold">
                    <span>API Key</span>
                    <span
                      className={`text-[11px] ${
                        hasKey ? "text-emerald-400" : textMuted
                      }`}
                    >
                      {hasKey ? "✓ 已存入系统凭据库" : "未配置"}
                    </span>
                  </label>
                  <div className="flex gap-1.5">
                    <input
                      type="password"
                      autoComplete="off"
                      value={apiKeyInput}
                      onChange={(e) => setApiKeyInput(e.target.value)}
                      placeholder={hasKey ? "输入新 Key 以覆盖..." : "sk-..."}
                      className={`min-w-0 flex-1 rounded-lg border px-3 py-1.5 font-mono outline-none ${
                        isDark
                          ? "border-white/[0.08] bg-[#1A1A1F] text-zinc-100"
                          : "border-zinc-200 bg-zinc-50 text-zinc-900"
                      }`}
                    />
                    <button
                      type="submit"
                      className={`inline-flex shrink-0 items-center gap-1 rounded-lg px-2.5 py-1.5 font-semibold ${ghostBtnCls}`}
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                      <span>保存</span>
                    </button>
                    {hasKey && (
                      <button
                        type="button"
                        onClick={() => void handleClearKey()}
                        title="从系统凭据库清除已保存的 API Key"
                        className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-red-400/25 px-2.5 py-1.5 font-semibold text-red-400 hover:bg-red-500/10"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>清除</span>
                      </button>
                    )}
                  </div>
                  {byokKeyMsg && (
                    <div
                      className={`mt-1 text-[11px] ${
                        byokKeyMsg.tone === "ok" ? "text-emerald-400" : "text-red-400"
                      }`}
                    >
                      {byokKeyMsg.text}
                    </div>
                  )}
                </form>
              </div>

              <div className="flex items-center gap-3 pt-1">
                <button
                  type="button"
                  disabled={byokTesting}
                  onClick={handleTestByok}
                  className={`rounded-lg px-3 py-1.5 font-semibold ${primaryBtnCls}`}
                >
                  {byokTesting ? "测试连通中..." : "测试接口连通"}
                </button>
                {byokResult && (
                  <span
                    className={`tabular-nums ${
                      byokResult.ok ? "text-emerald-400" : "text-amber-400"
                    }`}
                  >
                    {byokResult.message} ({byokResult.latency_ms} ms)
                  </span>
                )}
              </div>
            </div>
          </div>
        )}

        {section === "rules" && (
          <div className="space-y-4">
            <h3 className="text-sm font-semibold">外置规则与白名单</h3>

            <div
              className={`flex items-center justify-between gap-3 rounded-lg p-3.5 ${subtleCls}`}
            >
              <div className="min-w-0 flex-1">
                <div className={textMuted}>本地数据与规则覆盖目录</div>
                <div className="mt-1 select-text truncate font-mono">
                  {maskPath(dataDir, settings.privacyMask)}
                </div>
              </div>
              {dataDir && (
                <button
                  type="button"
                  onClick={() => revealItemInDir(dataDir)}
                  className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold ${ghostBtnCls}`}
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  <span>打开目录</span>
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleExportRules}
                className={`rounded-lg px-3 py-1.5 font-semibold ${primaryBtnCls}`}
              >
                导出默认规则
              </button>
              <button
                type="button"
                onClick={() => void onReloadScan()}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold ${ghostBtnCls}`}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                <span>重载规则并重扫</span>
              </button>
            </div>

            {rulesMsg && (
              <div className="text-emerald-400">
                {maskPath(rulesMsg, settings.privacyMask)}
              </div>
            )}

            <div className={`space-y-1.5 border-t pt-4 ${dividerCls}`}>
              <label className="block font-semibold">
                共享 Skill 源库目录（留空则使用默认路径）
              </label>
              <input
                type="text"
                value={settings.sharedSkillsDir ?? ""}
                onChange={(e) =>
                  onUpdateSettings({ sharedSkillsDir: e.target.value })
                }
                placeholder={`默认: ${maskPath(
                  defaultSkillsDir || "%LOCALAPPDATA%\\envpulse\\skills",
                  settings.privacyMask,
                )}`}
                className={`w-full rounded-lg border px-3 py-1.5 font-mono outline-none ${
                  isDark
                    ? "border-white/[0.08] bg-[#1A1A1F] text-zinc-100"
                    : "border-zinc-200 bg-zinc-50 text-zinc-900"
                }`}
              />
            </div>

            <div className={`border-t pt-4 ${dividerCls}`}>
              <div className="font-semibold">已忽略的病灶规则码</div>
              {settings.ignoredRuleCodes.length === 0 ? (
                <div className={`mt-1.5 ${textMuted}`}>
                  当前暂无忽略项，所有体检项均会正常告警。
                </div>
              ) : (
                <div className="mt-2 flex flex-wrap gap-2">
                  {settings.ignoredRuleCodes.map((code) => (
                    <button
                      key={code}
                      type="button"
                      onClick={() =>
                        onUpdateSettings({
                          ignoredRuleCodes: settings.ignoredRuleCodes.filter(
                            (c) => c !== code,
                          ),
                        })
                      }
                      className={`rounded-md px-2 py-1 font-mono text-[11px] ${subtleCls}`}
                      title="点击恢复告警"
                    >
                      {code} ×
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {section === "about" && (
          <div className="space-y-4">
            <h3 className="text-sm font-semibold">数据与关于</h3>

            <div className={`space-y-2.5 rounded-lg p-3.5 ${subtleCls}`}>
              <div className="flex items-center justify-between gap-3">
                <div>
                  <div className="font-semibold">当前运行模式</div>
                  <div className={`mt-0.5 ${textMuted}`}>
                    {runtimeInfo?.portable_mode
                      ? "检测到同级 portable.flag / .portable，所有数据已重定向至 ./data/"
                      : "标准桌面安装模式，数据存放在系统本地应用数据目录"}
                  </div>
                </div>
                <span
                  className={`shrink-0 rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                    runtimeInfo?.portable_mode
                      ? isDark
                        ? "bg-emerald-400/15 text-emerald-300"
                        : "bg-emerald-50 text-emerald-700"
                      : isDark
                        ? "bg-white/[0.08] text-zinc-200"
                        : "bg-zinc-200 text-zinc-800"
                  }`}
                >
                  {runtimeInfo?.portable_mode ? "绿色便携模式" : "标准安装模式"}
                </span>
              </div>

              <div
                className={`flex items-center justify-between border-t pt-2.5 ${dividerCls}`}
              >
                <div>
                  <div className="font-semibold">快照滚动保留份数</div>
                  <div className={`mt-0.5 ${textMuted}`}>
                    当前固定保留最近 30 份配置快照，超出上限自动清理最旧快照（只读提示）
                  </div>
                </div>
                <span className="font-semibold tabular-nums">
                  {settings.snapshotRetention} 份
                </span>
              </div>
            </div>

            <div className={`space-y-2.5 rounded-lg p-3.5 ${subtleCls}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-semibold">诊断日志与环境信息</div>
                  <div className={`mt-0.5 ${textMuted}`}>
                    日志默认记录 INFO 及以上级别（最多保留 5 份且自动脱敏），提 Issue 时可一键复制环境信息
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleOpenLogsDir()}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold ${ghostBtnCls}`}
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                    <span>打开日志目录</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleCopyEnvInfo()}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold ${primaryBtnCls}`}
                  >
                    {copiedEnvInfo ? (
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    <span>{copiedEnvInfo ? "已复制 ✓" : "复制环境信息"}</span>
                  </button>
                </div>
              </div>

              {logActionErr && (
                <div className="text-red-400">{logActionErr}</div>
              )}

              {runtimeInfo && (
                <div
                  className={`grid grid-cols-1 gap-1.5 border-t pt-2.5 font-mono text-[11px] sm:grid-cols-2 ${dividerCls} ${textMuted}`}
                >
                  <div className="truncate">
                    版本：v{runtimeInfo.version} ·{" "}
                    {runtimeInfo.portable_mode ? "绿色便携" : "标准安装"}
                  </div>
                  <div className="truncate">
                    WebView2：{runtimeInfo.webview_version}
                  </div>
                  <div className="truncate">OS：{runtimeInfo.os_info}</div>
                  <div className="truncate">
                    规则来源：{maskPath(runtimeInfo.rules_source, settings.privacyMask)}
                  </div>
                </div>
              )}
            </div>

            <div className={`space-y-1.5 rounded-lg p-4 ${subtleCls}`}>
              <div className="text-sm font-semibold">
                EnvPulse — Local AI Ecosystem Manager
              </div>
              <div className={textSecondary}>
                AI 环境管家：让 AI 开发环境，一目了然
              </div>
              <div className={`pt-2 tabular-nums ${textMuted}`}>
                版本 v0.1.0 · 开源协议 MIT · 本地优先 · 零遥测（默认体检仅做无 Key 只读探活，可切换离线） · 写前强制快照与 TOCTOU 防覆盖校验
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
