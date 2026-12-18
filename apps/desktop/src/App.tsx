import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { openUrl } from "@tauri-apps/plugin-opener";
import {
  Activity,
  ArrowRight,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  Globe,
  HardDrive,
  History,
  ListChecks,
  Minus,
  Moon,
  Plug,
  Puzzle,
  RefreshCw,
  Search,
  Settings,
  Sparkles,
  Square,
  Sun,
  Terminal,
  X,
} from "lucide-react";
import appIcon from "./assets/icon.png";
import {
  AppModal,
  badgeToneCls,
  NoticeBanner,
  StatusRing,
} from "./components/Visuals";
import { CachesPage } from "./pages/CachesPage";
import { McpSkillsPage } from "./pages/McpSkillsPage";
import { NetworkPage } from "./pages/NetworkPage";
import { PathEnvPage } from "./pages/PathEnvPage";
import { PluginsPage } from "./pages/PluginsPage";
import { ReadinessPage } from "./pages/ReadinessPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SnapshotsPage } from "./pages/SnapshotsPage";
import { ToolsPage } from "./pages/ToolsPage";
import type {
  AppSettings,
  Finding,
  FullScanReport,
  NetworkRefreshPayload,
  WebRtcLeakStatus,
} from "./types";
import {
  formatBytes,
  formatSeconds,
  gatherWebRtcCandidates,
  getFindingImpact,
  getFindingTier,
  maskPath,
  maskPublicIp,
} from "./utils";

type MainPage =
  | "overview"
  | "readiness"
  | "network"
  | "path_env"
  | "tools"
  | "mcp_skills"
  | "plugins"
  | "caches"
  | "snapshots"
  | "settings";

const DEFAULT_SETTINGS: AppSettings = {
  theme: "dark",
  privacyMask: false,
  autoScanOnLaunch: true,
  offline: false,
  preferredIpProvider: "auto",
  customIpProviders: [],
  customProxyPort: "",
  probeTimeoutMs: 1800,
  byokBaseUrl: "https://api.openai.com/v1",
  byokModel: "gpt-4o-mini",
  ignoredRuleCodes: [],
  snapshotRetention: 30,
};

function loadSettings(): AppSettings {
  try {
    const raw = localStorage.getItem("envpulse_settings_v1");
    if (!raw) return DEFAULT_SETTINGS;
    return { ...DEFAULT_SETTINGS, ...JSON.parse(raw) };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export default function App() {
  const [settings, setSettings] = useState<AppSettings>(loadSettings);
  const [systemDark, setSystemDark] = useState<boolean>(() =>
    window.matchMedia("(prefers-color-scheme: dark)").matches,
  );
  const [page, setPage] = useState<MainPage>("overview");
  const [showEmergency, setShowEmergency] = useState(false);

  const [report, setReport] = useState<FullScanReport | null>(null);
  const [scanning, setScanning] = useState(false);
  const [networkRefreshing, setNetworkRefreshing] = useState(false);
  const [webrtcChecking, setWebrtcChecking] = useState(false);
  const scanEpochRef = useRef(0);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");

  const [expandedFindings, setExpandedFindings] = useState<Set<string>>(
    () => new Set(),
  );

  const [userErrorLog, setUserErrorLog] = useState("");
  const [generatedPrompt, setGeneratedPrompt] = useState("");
  const [copiedPrompt, setCopiedPrompt] = useState(false);

  const appWindow = useMemo(() => getCurrentWindow(), []);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener("change", listener);
    return () => mq.removeEventListener("change", listener);
  }, []);

  const updateSettings = useCallback((patch: Partial<AppSettings>) => {
    setSettings((prev) => {
      const next = { ...prev, ...patch };
      try {
        localStorage.setItem("envpulse_settings_v1", JSON.stringify(next));
      } catch {
        // ignore storage quota errors
      }
      if (patch.ignoredRuleCodes !== undefined) {
        void invoke("save_ignored_findings_cmd", {
          codes: next.ignoredRuleCodes,
        }).catch(() => {});
      }
      return next;
    });
  }, []);

  const isDark =
    settings.theme === "dark" ||
    (settings.theme === "system" && systemDark);

  const buildNetworkArgs = useCallback(
    (offlineMode: boolean) => {
      const parsedPort = Number.parseInt(settings.customProxyPort.trim(), 10);
      return {
        offline: offlineMode,
        preferredIpProvider: settings.preferredIpProvider,
        customIpProviders: settings.customIpProviders ?? [],
        customProxyPort:
          Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort <= 65535
            ? parsedPort
            : null,
        probeTimeoutMs: settings.probeTimeoutMs,
      };
    },
    [
      settings.preferredIpProvider,
      settings.customIpProviders,
      settings.customProxyPort,
      settings.probeTimeoutMs,
    ],
  );

  const handleWebRtcEvaluated = useCallback(
    (webrtc: WebRtcLeakStatus, finding: Finding | null) => {
      setReport((prev) => {
        if (!prev) return prev;
        if (prev.offline_mode && webrtc.kind !== "offline") {
          return prev;
        }
        const withoutOld = prev.snapshot.findings.filter(
          (f) => f.rule_code !== "NET_WEBRTC_LEAK",
        );
        const nextFindings = finding ? [finding, ...withoutOld] : withoutOld;
        const prevLeak = prev.snapshot.network.leak_report ?? {
          ipv6: { kind: "ipv6_disabled" as const },
          dns: { kind: "offline" as const },
          webrtc: { kind: "unchecked" as const },
        };
        return {
          ...prev,
          snapshot: {
            ...prev.snapshot,
            findings: nextFindings,
            network: {
              ...prev.snapshot.network,
              leak_report: {
                ...prevLeak,
                webrtc,
              },
            },
          },
        };
      });
    },
    [],
  );

  // 全盘体检与刷新网络后均由 App.tsx 统一调度一次 WebRTC 检测并同步落盘（epoch 门控防竞态）
  const evaluateWebRtcForNetwork = useCallback(
    async (
      net: FullScanReport["snapshot"]["network"],
      offlineMode: boolean,
      epoch: number,
    ) => {
      if (offlineMode || epoch !== scanEpochRef.current) return;
      setWebrtcChecking(true);
      try {
        const candidates = await gatherWebRtcCandidates();
        if (epoch !== scanEpochRef.current) return;
        const effective = net.proxy_ip ?? net.direct_ip;
        const payload = await invoke<{
          webrtc: WebRtcLeakStatus;
          finding: Finding | null;
        }>("evaluate_webrtc_candidates", {
          candidates,
          proxyIpv4: effective?.ip ?? null,
          proxyCountry: effective?.country_code ?? null,
          offline: offlineMode,
        });
        if (epoch !== scanEpochRef.current) return;
        handleWebRtcEvaluated(payload.webrtc, payload.finding);
      } catch {
        // ignore webview stun failures
      } finally {
        if (epoch === scanEpochRef.current) {
          setWebrtcChecking(false);
        }
      }
    },
    [handleWebRtcEvaluated],
  );

  const runScan = useCallback(
    async (offlineMode: boolean) => {
      if (scanning) return;
      const epoch = ++scanEpochRef.current;
      setWebrtcChecking(false);
      setScanning(true);
      setError(null);
      try {
        const res = await invoke<FullScanReport>("scan_environment", {
          ...buildNetworkArgs(offlineMode),
          sharedSkillsDir: settings.sharedSkillsDir?.trim() || null,
        });
        setReport(res);
        void evaluateWebRtcForNetwork(res.snapshot.network, res.offline_mode, epoch);
      } catch (e) {
        setError(String(e));
      } finally {
        setScanning(false);
      }
    },
    [scanning, buildNetworkArgs, settings.sharedSkillsDir, evaluateWebRtcForNetwork],
  );

  const refreshNetworkOnly = useCallback(async () => {
    if (networkRefreshing || scanning) return;
    const epoch = ++scanEpochRef.current;
    setWebrtcChecking(false);
    setNetworkRefreshing(true);
    setError(null);
    try {
      const payload = await invoke<NetworkRefreshPayload>(
        "scan_network_only",
        buildNetworkArgs(settings.offline),
      );
      setReport((prev) => {
        if (!prev) return prev;
        const nonNet = prev.snapshot.findings.filter(
          (f) => !f.rule_code.startsWith("NET_"),
        );
        return {
          ...prev,
          offline_mode: settings.offline,
          egress_lookup_links: payload.egress_lookup_links,
          snapshot: {
            ...prev.snapshot,
            network: payload.network,
            findings: [...payload.findings, ...nonNet],
          },
        };
      });
      await evaluateWebRtcForNetwork(payload.network, settings.offline, epoch);
    } catch (e) {
      setError(String(e));
    } finally {
      setNetworkRefreshing(false);
    }
  }, [
    networkRefreshing,
    scanning,
    settings.offline,
    buildNetworkArgs,
    evaluateWebRtcForNetwork,
  ]);

  useEffect(() => {
    (async () => {
      // 从 data/ignored_findings.json 同步忽略列表（兼容标准模式与 portable.flag 便携模式）
      const diskIgnored = await invoke<string[]>(
        "load_ignored_findings_cmd",
      ).catch(() => []);
      if (diskIgnored.length > 0) {
        setSettings((prev) => {
          const merged = Array.from(
            new Set([...prev.ignoredRuleCodes, ...diskIgnored]),
          );
          if (merged.length === prev.ignoredRuleCodes.length) return prev;
          const next = { ...prev, ignoredRuleCodes: merged };
          try {
            localStorage.setItem("envpulse_settings_v1", JSON.stringify(next));
          } catch {
            // ignore
          }
          return next;
        });
      }

      const cached = await invoke<FullScanReport | null>(
        "load_cached_scan",
      ).catch(() => null);
      if (cached) {
        setReport(cached);
        const ageMs = Date.now() - cached.snapshot.scanned_at_epoch_ms;
        const missingNetwork =
          !settings.offline &&
          (cached.offline_mode ||
            !cached.readiness_report ||
            !cached.snapshot.network.agent_egress ||
            !cached.snapshot.network.leak_report ||
            (!cached.snapshot.network.direct_ip &&
              !cached.snapshot.network.proxy_ip &&
              cached.snapshot.network.endpoints.length === 0));
        if (settings.autoScanOnLaunch && (missingNetwork || ageMs > 5 * 60 * 1000)) {
          await runScan(settings.offline);
        }
      } else if (settings.autoScanOnLaunch) {
        await runScan(settings.offline);
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (
      page === "network" &&
      report &&
      !settings.offline &&
      !scanning &&
      !networkRefreshing &&
      (report.offline_mode ||
        (!report.snapshot.network.direct_ip &&
          !report.snapshot.network.proxy_ip &&
          report.snapshot.network.endpoints.length === 0))
    ) {
      void refreshNetworkOnly();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page]);

  const cardCls = isDark
    ? "bg-[#131316] border border-white/[0.07] rounded-xl"
    : "bg-white border border-zinc-200/70 rounded-xl";
  const subtleCls = isDark ? "bg-[#1A1A1F]" : "bg-zinc-100";
  const dividerCls = isDark
    ? "border-white/[0.06] divide-white/[0.06]"
    : "border-zinc-200/70 divide-zinc-200/70";
  const textPrimary = isDark ? "text-zinc-100" : "text-zinc-950";
  const textSecondary = isDark ? "text-zinc-300" : "text-zinc-700";
  const textMuted = isDark ? "text-zinc-400" : "text-zinc-600";
  const ghostBtnCls = isDark
    ? "border border-white/[0.07] bg-[#131316] text-zinc-200 hover:bg-[#1A1A1F] hover:border-white/[0.16]"
    : "border border-zinc-200/80 bg-white text-zinc-800 hover:bg-zinc-100";
  const primaryBtnCls = isDark
    ? "bg-zinc-50 text-zinc-950 hover:bg-zinc-200"
    : "bg-zinc-900 text-zinc-50 hover:bg-zinc-800";

  const q = search.trim().toLowerCase();

  const activeFindings = useMemo(() => {
    if (!report) return [];
    const ignored = new Set(settings.ignoredRuleCodes);
    return report.snapshot.findings.filter((f) => !ignored.has(f.rule_code));
  }, [report, settings.ignoredRuleCodes]);

  const filteredFindings = useMemo(() => {
    if (!q) return activeFindings;
    return activeFindings.filter(
      (f) =>
        f.title.toLowerCase().includes(q) ||
        f.rule_code.toLowerCase().includes(q) ||
        f.explanation.toLowerCase().includes(q) ||
        f.affected_tools.some((t) => t.toLowerCase().includes(q)),
    );
  }, [activeFindings, q]);

  const filteredTools = useMemo(() => {
    if (!report) return [];
    if (!q) return report.snapshot.tools;
    return report.snapshot.tools.filter(
      (t) =>
        t.display_name.toLowerCase().includes(q) ||
        t.tool_id.toLowerCase().includes(q),
    );
  }, [report, q]);

  const toggleEvidence = (id: string) => {
    setExpandedFindings((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const openEmergency = async () => {
    setShowEmergency(true);
    setCopiedPrompt(false);
    if (report) {
      try {
        const md = await invoke<string>("export_diagnostic_markdown", {
          report,
          userLog: userErrorLog.trim() || null,
        });
        setGeneratedPrompt(md);
      } catch (e) {
        setGeneratedPrompt(`生成诊断报告失败：${String(e)}`);
      }
    } else {
      setGeneratedPrompt("尚无体检数据，请先执行一次体检。");
    }
  };

  const regeneratePrompt = async () => {
    if (!report) return;
    try {
      const md = await invoke<string>("export_diagnostic_markdown", {
        report,
        userLog: userErrorLog.trim() || null,
      });
      setGeneratedPrompt(md);
      setCopiedPrompt(false);
    } catch (e) {
      setError(`刷新诊断报告失败：${String(e)}`);
    }
  };

  const copyPrompt = async () => {
    try {
      await navigator.clipboard.writeText(generatedPrompt);
      setCopiedPrompt(true);
      setTimeout(() => setCopiedPrompt(false), 2000);
    } catch (e) {
      setError(`复制诊断 Prompt 失败：${String(e)}`);
    }
  };

  const snap = report?.snapshot;
  const blockers = activeFindings.filter((f) => f.severity === "Blocker").length;

  const actionRequiredFindings = useMemo(
    () => activeFindings.filter((f) => getFindingTier(f) === "action_required"),
    [activeFindings],
  );
  const optionalFindings = useMemo(
    () => activeFindings.filter((f) => getFindingTier(f) === "optional"),
    [activeFindings],
  );

  const pageTitle: Record<MainPage, string> = {
    overview: "概览",
    readiness: "运行依赖",
    network: "网络诊断",
    path_env: "环境变量",
    tools: "AI 工具",
    mcp_skills: "MCP / Skills",
    plugins: "插件管理",
    caches: "缓存清理",
    snapshots: "快照回滚",
    settings: "设置",
  };

  const navGroups: Array<{
    title: string;
    items: Array<{
      id: MainPage;
      label: string;
      icon: typeof Activity;
    }>;
  }> = [
    {
      title: "运行诊断",
      items: [
        {
          id: "readiness",
          label: "运行依赖",
          icon: ListChecks,
        },
        {
          id: "network",
          label: "网络诊断",
          icon: Globe,
        },
        {
          id: "path_env",
          label: "环境变量",
          icon: Terminal,
        },
      ],
    },
    {
      title: "工具管理",
      items: [
        {
          id: "tools",
          label: "AI 工具",
          icon: Cpu,
        },
        {
          id: "mcp_skills",
          label: "MCP / Skills",
          icon: Plug,
        },
        {
          id: "plugins",
          label: "插件管理",
          icon: Puzzle,
        },
        {
          id: "caches",
          label: "缓存清理",
          icon: HardDrive,
        },
      ],
    },
  ];

  return (
    <div
      className={`flex h-screen select-none overflow-hidden border ${
        isDark
          ? "border-white/[0.07] bg-[#0B0B0D] text-zinc-100"
          : "border-zinc-200/80 bg-[#FAFAFA] text-zinc-950"
      }`}
    >
      {/* 左侧导航栏 */}
      <aside
        className={`flex w-56 shrink-0 flex-col justify-between border-r ${dividerCls} ${
          isDark ? "bg-[#0E0E11]" : "bg-zinc-100/80"
        }`}
      >
        <div>
          <div
            data-tauri-drag-region
            className={`flex h-13 items-center gap-3 border-b px-4 ${dividerCls}`}
          >
            <img
              src={appIcon}
              alt="logo"
              className="pointer-events-none h-8 w-8 rounded-lg"
            />
            <div className="pointer-events-none leading-tight">
              <div className="text-[15px] font-semibold">EnvPulse</div>
              <div className={`text-xs ${textMuted}`}>AI 环境管家 · v0.1.0</div>
            </div>
          </div>

          <div className="space-y-4 px-2.5 py-3">
            {/* 顶部独立一级入口：概览 */}
            <button
              type="button"
              onClick={() => setPage("overview")}
              className={`flex w-full items-center justify-between rounded-lg border px-3 py-2 text-left text-[13.5px] transition ${
                page === "overview"
                  ? isDark
                    ? "border-white/[0.07] bg-[#1A1A1F] font-semibold text-zinc-100"
                    : "border-zinc-200/80 bg-white font-semibold text-zinc-950"
                  : isDark
                    ? "border-transparent font-normal text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200"
                    : "border-transparent font-normal text-zinc-600 hover:bg-zinc-900/[0.04] hover:text-zinc-900"
              }`}
            >
              <span className="flex items-center gap-2.5 truncate">
                <Activity
                  className={`h-[18px] w-[18px] shrink-0 ${
                    page === "overview" ? textPrimary : textMuted
                  }`}
                />
                <span className="truncate">概览</span>
              </span>
            </button>

            {navGroups.map((group) => (
              <div key={group.title} className="space-y-1">
                <div
                  className={`px-2.5 pb-1 text-xs font-semibold ${textMuted}`}
                >
                  {group.title}
                </div>
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active = page === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setPage(item.id)}
                      className={`flex w-full items-center rounded-lg border px-3 py-2 text-left text-[13.5px] transition ${
                        active
                          ? isDark
                            ? "border-white/[0.07] bg-[#1A1A1F] font-semibold text-zinc-100"
                            : "border-zinc-200/80 bg-white font-semibold text-zinc-950"
                          : isDark
                            ? "border-transparent font-normal text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200"
                            : "border-transparent font-normal text-zinc-600 hover:bg-zinc-900/[0.04] hover:text-zinc-900"
                      }`}
                    >
                      <span className="flex items-center gap-2.5 truncate">
                        <Icon
                          className={`h-[18px] w-[18px] shrink-0 ${
                            active ? textPrimary : textMuted
                          }`}
                        />
                        <span className="truncate">{item.label}</span>
                      </span>
                    </button>
                  );
                })}
              </div>
            ))}
          </div>
        </div>

        {/* 左下角：快照回滚 + 设置 */}
        <div className={`space-y-1 border-t p-2.5 ${dividerCls}`}>
          {(
            [
              { id: "snapshots" as MainPage, label: "快照回滚", icon: History },
              { id: "settings" as MainPage, label: "设置", icon: Settings },
            ] as const
          ).map((nav) => {
            const Icon = nav.icon;
            const active = page === nav.id;
            return (
              <button
                key={nav.id}
                type="button"
                onClick={() => setPage(nav.id)}
                className={`flex w-full items-center gap-2.5 rounded-lg border px-3 py-2 text-left text-[13.5px] transition ${
                  active
                    ? isDark
                      ? "border-white/[0.07] bg-[#1A1A1F] font-semibold text-zinc-100"
                      : "border-zinc-200/80 bg-white font-semibold text-zinc-950"
                    : isDark
                      ? "border-transparent text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200"
                      : "border-transparent text-zinc-600 hover:bg-zinc-900/[0.04] hover:text-zinc-900"
                }`}
              >
                <Icon className="h-[18px] w-[18px] shrink-0" />
                <span>{nav.label}</span>
              </button>
            );
          })}
        </div>
      </aside>

      {/* 右侧主区 */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header
          className={`flex h-13 shrink-0 items-center justify-between gap-3 border-b px-5 ${dividerCls}`}
        >
          <div
            data-tauri-drag-region
            className="flex min-w-0 flex-1 items-center gap-2.5 py-2"
          >
            <h1 className="pointer-events-none text-[15px] font-semibold">
              {pageTitle[page]}
            </h1>
            {page === "overview" && snap && (
              <span
                className={`pointer-events-none rounded-full px-2.5 py-0.5 text-xs font-semibold tabular-nums ${
                  isDark
                    ? "bg-white/[0.07] text-zinc-300"
                    : "bg-zinc-900/[0.07] text-zinc-700"
                }`}
              >
                {formatSeconds(snap.duration_ms)}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <div className="relative">
              <Search
                className={`pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 ${textMuted}`}
              />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索工具、MCP、问题..."
                className={`w-48 rounded-lg border py-1.5 pr-2.5 pl-8 text-xs outline-none transition ${
                  isDark
                    ? "border-white/[0.07] bg-[#131316] text-zinc-100 placeholder:text-zinc-500 focus:border-white/[0.20]"
                    : "border-zinc-200/80 bg-white text-zinc-900 placeholder:text-zinc-400 focus:border-zinc-400"
                }`}
              />
            </div>

            <button
              type="button"
              onClick={openEmergency}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-semibold transition ${ghostBtnCls}`}
            >
              <Sparkles className="h-3.5 w-3.5" />
              <span>AI 急诊室</span>
            </button>

            <button
              type="button"
              disabled={scanning || networkRefreshing}
              onClick={() => runScan(settings.offline)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition disabled:opacity-60 ${primaryBtnCls}`}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${scanning ? "animate-spin" : ""}`}
              />
              <span>{scanning ? "体检中..." : "重新体检"}</span>
            </button>

            <button
              type="button"
              onClick={() =>
                updateSettings({ theme: isDark ? "light" : "dark" })
              }
              title={isDark ? "切换浅色外观" : "切换深色外观"}
              className={`rounded-lg p-1.5 transition ${
                isDark
                  ? "text-zinc-400 hover:bg-white/[0.06] hover:text-zinc-100"
                  : "text-zinc-600 hover:bg-zinc-900/[0.06] hover:text-zinc-900"
              }`}
            >
              {isDark ? (
                <Sun className="h-4 w-4" />
              ) : (
                <Moon className="h-4 w-4" />
              )}
            </button>

            <div
              className={`mx-0.5 h-4 w-px ${
                isDark ? "bg-white/[0.07]" : "bg-zinc-200/80"
              }`}
            />

            <div className="flex items-center gap-0.5">
              <button
                type="button"
                onClick={() => appWindow.minimize()}
                className={`rounded-md p-1.5 transition ${
                  isDark
                    ? "text-zinc-400 hover:bg-white/[0.08] hover:text-zinc-100"
                    : "text-zinc-500 hover:bg-zinc-900/[0.06] hover:text-zinc-900"
                }`}
                title="最小化"
              >
                <Minus className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => appWindow.toggleMaximize()}
                className={`rounded-md p-1.5 transition ${
                  isDark
                    ? "text-zinc-400 hover:bg-white/[0.08] hover:text-zinc-100"
                    : "text-zinc-500 hover:bg-zinc-900/[0.06] hover:text-zinc-900"
                }`}
                title="最大化"
              >
                <Square className="h-3 w-3" />
              </button>
              <button
                type="button"
                onClick={() => appWindow.close()}
                className={`rounded-md p-1.5 transition ${
                  isDark
                    ? "text-zinc-400 hover:bg-red-500/90 hover:text-white"
                    : "text-zinc-500 hover:bg-red-600 hover:text-white"
                }`}
                title="关闭"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto p-5">
          <div className="mx-auto w-full max-w-[1200px]">
          {error && (
            <div className="mb-4">
              <NoticeBanner
                tone="danger"
                isDark={isDark}
                onClose={() => setError(null)}
              >
                体检异常：{error}
              </NoticeBanner>
            </div>
          )}

          {page === "snapshots" ? (
            <SnapshotsPage
              privacyMask={settings.privacyMask}
              onAfterRollback={() => runScan(settings.offline)}
              isDark={isDark}
              cardCls={cardCls}
              subtleCls={subtleCls}
              dividerCls={dividerCls}
              ghostBtnCls={ghostBtnCls}
              primaryBtnCls={primaryBtnCls}
              textSecondary={textSecondary}
              textMuted={textMuted}
            />
          ) : page === "settings" ? (
            <SettingsPage
              settings={settings}
              onUpdateSettings={updateSettings}
              onReloadScan={() => runScan(settings.offline)}
              isDark={isDark}
              cardCls={cardCls}
              subtleCls={subtleCls}
              dividerCls={dividerCls}
              ghostBtnCls={ghostBtnCls}
              primaryBtnCls={primaryBtnCls}
              textSecondary={textSecondary}
              textMuted={textMuted}
            />
          ) : !report ? (
            <div className={`${cardCls} flex items-center gap-4 p-7`}>
              <StatusRing
                scanning={scanning}
                blockers={0}
                warnings={0}
                isDark={isDark}
              />
              <div>
                <div className="text-sm font-semibold">
                  {scanning
                    ? "正在并发执行全量环境诊断..."
                    : "点击右上角「重新体检」开始全面诊断"}
                </div>
                <div className={`mt-1 text-xs ${textMuted}`}>
                  涵盖：出口 IP 质量对比 · 开发与 AI 端点延迟 · 本地代理防呆 · PATH
                  遮蔽 · 进程树与硬链接去重缓存
                </div>
              </div>
            </div>
          ) : (
            <>
              {page === "overview" && (
                <div className="space-y-4">
                  {/* 总览顶部单行状态摘要（无 ActionRequired 显平稳绿，有则直接点名最优先 1 项与快捷跳转） */}
                  {(() => {
                    const topAction = actionRequiredFindings[0] ?? null;
                    const topTarget: MainPage = topAction
                      ? topAction.rule_code.startsWith("READINESS_")
                        ? "readiness"
                        : topAction.rule_code.startsWith("NET_")
                          ? "network"
                          : topAction.rule_code.startsWith("PATH_")
                            ? "path_env"
                            : topAction.rule_code.startsWith("PLUGIN_")
                              ? "plugins"
                              : topAction.rule_code.startsWith("MCP_") ||
                                  topAction.rule_code.startsWith("SKILL_")
                                ? "mcp_skills"
                                : topAction.rule_code.startsWith("CACHE_")
                                  ? "caches"
                                  : "tools"
                      : "overview";

                    return (
                      <div
                        className={`${cardCls} flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs`}
                      >
                        {topAction ? (
                          <>
                            <div className="flex min-w-0 flex-1 items-center gap-2.5">
                              <span
                                className={`h-2 w-2 shrink-0 rounded-full ${
                                  topAction.severity === "Blocker"
                                    ? "bg-red-400"
                                    : "bg-amber-400"
                                }`}
                              />
                              <span
                                className={`shrink-0 rounded px-1.5 py-0.5 text-[11px] font-semibold ${badgeToneCls(
                                  topAction.severity === "Blocker" ? "danger" : "warn",
                                  isDark,
                                )}`}
                              >
                                优先处理 ({actionRequiredFindings.length})
                              </span>
                              <span className="truncate font-semibold">
                                {topAction.title}
                              </span>
                              {optionalFindings.length > 0 && (
                                <span className={`hidden shrink-0 sm:inline ${textMuted}`}>
                                  · 另有 {optionalFindings.length} 项可选优化
                                </span>
                              )}
                            </div>
                            <button
                              type="button"
                              onClick={() => setPage(topTarget)}
                              className={`inline-flex shrink-0 items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-semibold transition ${ghostBtnCls}`}
                            >
                              <span>前往处理</span>
                              <ArrowRight className="h-3 w-3" />
                            </button>
                          </>
                        ) : (
                          <>
                            <div className="flex items-center gap-2.5">
                              <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-400" />
                              <span className="font-semibold text-emerald-400">
                                核心环境与网络正常
                              </span>
                              {optionalFindings.length > 0 && (
                                <span className={`tabular-nums ${textMuted}`}>
                                  · 另有 {optionalFindings.length} 项可选优化
                                </span>
                              )}
                            </div>
                            <span className={`tabular-nums ${textMuted}`}>
                              耗时 {formatSeconds(snap!.duration_ms)}
                            </span>
                          </>
                        )}
                      </div>
                    );
                  })()}

                  <div
                    className={`${cardCls} flex items-center justify-between gap-4 px-4 py-3`}
                  >
                    <div className="flex items-center gap-3.5">
                      <StatusRing
                        scanning={scanning}
                        blockers={blockers}
                        warnings={
                          actionRequiredFindings.filter(
                            (f) => f.severity === "Warning",
                          ).length
                        }
                        isDark={isDark}
                      />
                      <div>
                        <div className="text-sm font-semibold">
                          {scanning
                            ? "正在重新体检本地环境与网络链路..."
                            : actionRequiredFindings.length > 0
                              ? `发现 ${actionRequiredFindings.length} 项建议处理的故障/风险`
                              : "当前无须处理的故障或风险"}
                        </div>
                        <div className={`mt-0.5 text-xs tabular-nums ${textMuted}`}>
                          已识别 {snap!.tools.length} 个工具 · 可安全释放缓存{" "}
                          {formatBytes(report.cache_report.total_safe_cache_bytes)} ·
                          耗时 {formatSeconds(snap!.duration_ms)}
                        </div>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-4 text-xs tabular-nums">
                      <span className="flex items-center gap-1.5">
                        <span
                          className={`h-2 w-2 rounded-full ${
                            actionRequiredFindings.length > 0
                              ? "bg-amber-400"
                              : "bg-emerald-400"
                          }`}
                        />
                        <span className={textSecondary}>
                          建议处理 {actionRequiredFindings.length}
                        </span>
                      </span>
                      <span className="flex items-center gap-1.5">
                        <span className="h-2 w-2 rounded-full bg-zinc-400" />
                        <span className={textSecondary}>
                          可选优化 {optionalFindings.length}
                        </span>
                      </span>
                    </div>
                  </div>

                  <OverviewKpiGrid
                    report={report}
                    privacyMask={settings.privacyMask}
                    isDark={isDark}
                    cardCls={cardCls}
                    textMuted={textMuted}
                    textSecondary={textSecondary}
                    onNavigate={setPage}
                  />

                  <div className="space-y-3">
                    <h2 className="text-sm font-semibold">
                      优先关注清单{" "}
                      <span className={`tabular-nums ${textMuted}`}>
                        ({filteredFindings.length})
                      </span>
                    </h2>
                    <div className={`${cardCls} divide-y ${dividerCls}`}>
                      {filteredFindings.length === 0 ? (
                        <div className={`p-6 text-center text-xs ${textMuted}`}>
                          当前筛选条件下未发现异常病灶。
                        </div>
                      ) : (
                        filteredFindings.map((f) => (
                          <FindingRow
                            key={f.id}
                            finding={f}
                            expanded={expandedFindings.has(f.id)}
                            privacyMask={settings.privacyMask}
                            onToggle={() => toggleEvidence(f.id)}
                            onIgnore={() =>
                              updateSettings({
                                ignoredRuleCodes: Array.from(
                                  new Set([
                                    ...settings.ignoredRuleCodes,
                                    f.rule_code,
                                  ]),
                                ),
                              })
                            }
                            onNavigate={setPage}
                            isDark={isDark}
                            subtleCls={subtleCls}
                            ghostBtnCls={ghostBtnCls}
                            textSecondary={textSecondary}
                            textMuted={textMuted}
                          />
                        ))
                      )}
                    </div>
                  </div>
                </div>
              )}

              {page === "readiness" && (
                <ReadinessPage
                  report={report}
                  ignoredRuleCodes={settings.ignoredRuleCodes}
                  onIgnoreRuleCode={(code) =>
                    updateSettings({
                      ignoredRuleCodes: Array.from(
                        new Set([...settings.ignoredRuleCodes, code]),
                      ),
                    })
                  }
                  onNavigatePage={(next) => setPage(next)}
                  onAfterMutate={() => runScan(settings.offline)}
                  privacyMask={settings.privacyMask}
                  isDark={isDark}
                  cardCls={cardCls}
                  subtleCls={subtleCls}
                  dividerCls={dividerCls}
                  ghostBtnCls={ghostBtnCls}
                  primaryBtnCls={primaryBtnCls}
                  textSecondary={textSecondary}
                  textMuted={textMuted}
                />
              )}

              {page === "network" && (
                <NetworkPage
                  report={report}
                  offlineMode={settings.offline}
                  refreshing={networkRefreshing}
                  webrtcChecking={webrtcChecking}
                  onRefreshNetwork={refreshNetworkOnly}
                  privacyMask={settings.privacyMask}
                  isDark={isDark}
                  cardCls={cardCls}
                  subtleCls={subtleCls}
                  dividerCls={dividerCls}
                  ghostBtnCls={ghostBtnCls}
                  textSecondary={textSecondary}
                  textMuted={textMuted}
                  onOpenUrl={(url) => void openUrl(url)}
                />
              )}

              {page === "path_env" && (
                <PathEnvPage
                  report={report}
                  privacyMask={settings.privacyMask}
                  onAfterRepair={() => runScan(settings.offline)}
                  isDark={isDark}
                  cardCls={cardCls}
                  subtleCls={subtleCls}
                  dividerCls={dividerCls}
                  ghostBtnCls={ghostBtnCls}
                  primaryBtnCls={primaryBtnCls}
                  textSecondary={textSecondary}
                  textMuted={textMuted}
                />
              )}

              {page === "tools" && (
                <ToolsPage
                  tools={filteredTools}
                  privacyMask={settings.privacyMask}
                  onAfterTerminate={() => runScan(settings.offline)}
                  onNavigatePage={(next) => setPage(next)}
                  isDark={isDark}
                  cardCls={cardCls}
                  subtleCls={subtleCls}
                  ghostBtnCls={ghostBtnCls}
                  primaryBtnCls={primaryBtnCls}
                  textSecondary={textSecondary}
                  textMuted={textMuted}
                />
              )}

              {page === "mcp_skills" && (
                <McpSkillsPage
                  report={report}
                  sharedSkillsDir={settings.sharedSkillsDir}
                  searchQuery={search}
                  privacyMask={settings.privacyMask}
                  onAfterMutate={() => runScan(settings.offline)}
                  isDark={isDark}
                  cardCls={cardCls}
                  subtleCls={subtleCls}
                  dividerCls={dividerCls}
                  ghostBtnCls={ghostBtnCls}
                  primaryBtnCls={primaryBtnCls}
                  textSecondary={textSecondary}
                  textMuted={textMuted}
                />
              )}

              {page === "plugins" && (
                <PluginsPage
                  report={report}
                  privacyMask={settings.privacyMask}
                  searchQuery={search}
                  onAfterMutate={() => runScan(settings.offline)}
                  isDark={isDark}
                  cardCls={cardCls}
                  subtleCls={subtleCls}
                  dividerCls={dividerCls}
                  ghostBtnCls={ghostBtnCls}
                  primaryBtnCls={primaryBtnCls}
                  textSecondary={textSecondary}
                  textMuted={textMuted}
                />
              )}

              {page === "caches" && (
                <CachesPage
                  report={report}
                  privacyMask={settings.privacyMask}
                  searchQuery={search}
                  onAfterClean={() => runScan(settings.offline)}
                  isDark={isDark}
                  cardCls={cardCls}
                  subtleCls={subtleCls}
                  dividerCls={dividerCls}
                  ghostBtnCls={ghostBtnCls}
                  primaryBtnCls={primaryBtnCls}
                  textSecondary={textSecondary}
                  textMuted={textMuted}
                />
              )}
            </>
          )}
          </div>
        </main>
      </div>

      {/* AI 急诊室弹窗（Radix Dialog） */}
      <AppModal
        open={showEmergency}
        onOpenChange={setShowEmergency}
        isDark={isDark}
        maxWidthClass="max-w-2xl"
      >
        <div className="p-5">
          <div className="mb-3 flex items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold">
                AI 急诊室 · 脱敏排错 Prompt
              </h3>
              <p className={`mt-0.5 text-xs ${textMuted}`}>
                已自动打码用户名、密钥前缀、代理账密、内网 IP 与公网出口末段
              </p>
            </div>
            <button
              type="button"
              onClick={() => setShowEmergency(false)}
              className={`rounded-lg px-2.5 py-1 text-xs font-semibold ${ghostBtnCls}`}
            >
              关闭
            </button>
          </div>
          <div className="flex items-center gap-2">
            <input
              type="text"
              value={userErrorLog}
              onChange={(e) => setUserErrorLog(e.target.value)}
              placeholder="可选：粘贴报错日志片段（刷新后自动脱敏附带）..."
              className={`flex-1 rounded-lg border px-3 py-1.5 text-xs outline-none ${
                isDark
                  ? "border-white/[0.07] bg-[#1A1A1F] text-zinc-100 placeholder:text-zinc-500"
                  : "border-zinc-200 bg-zinc-50 text-zinc-900 placeholder:text-zinc-400"
              }`}
            />
            <button
              type="button"
              onClick={regeneratePrompt}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${ghostBtnCls}`}
            >
              刷新
            </button>
            <button
              type="button"
              onClick={copyPrompt}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold ${primaryBtnCls}`}
            >
              <Copy className="h-3.5 w-3.5" />
              <span>{copiedPrompt ? "已复制 ✓" : "复制 Prompt"}</span>
            </button>
          </div>
          <textarea
            rows={14}
            value={generatedPrompt}
            onChange={(e) => setGeneratedPrompt(e.target.value)}
            className={`mt-3 w-full select-text rounded-lg border p-3 font-mono text-xs leading-relaxed outline-none ${
              isDark
                ? "border-white/[0.07] bg-[#09090B] text-zinc-300"
                : "border-zinc-200 bg-zinc-50 text-zinc-800"
            }`}
          />
        </div>
      </AppModal>
    </div>
  );
}

function OverviewKpiGrid({
  report,
  privacyMask,
  isDark,
  cardCls,
  textMuted,
  textSecondary,
  onNavigate,
}: {
  report: FullScanReport;
  privacyMask: boolean;
  isDark: boolean;
  cardCls: string;
  textMuted: string;
  textSecondary: string;
  onNavigate: (p: MainPage) => void;
}) {
  const net = report.snapshot.network;
  const egress = net.proxy_ip ?? net.direct_ip;
  const egressVal = egress
    ? maskPublicIp(egress.ip, privacyMask)
    : report.offline_mode
      ? "离线模式"
      : "未获取";
  const egressBadge = egress
    ? egress.ip_type === "Residential"
      ? {
          label: "住宅 IP",
          cls: isDark
            ? "bg-emerald-400/15 text-emerald-300"
            : "bg-emerald-50 text-emerald-700",
        }
      : egress.ip_type === "Datacenter"
        ? {
            label: "机房 IP",
            cls: isDark
              ? "bg-amber-400/15 text-amber-300"
              : "bg-amber-50 text-amber-700",
          }
        : {
            label: "代理 IP",
            cls: isDark
              ? "bg-white/[0.07] text-zinc-300"
              : "bg-zinc-100 text-zinc-700",
          }
    : {
        label: "本地",
        cls: isDark
          ? "bg-white/[0.07] text-zinc-400"
          : "bg-zinc-100 text-zinc-600",
      };

  const shadows = report.path_report.command_shadows.filter(
    (s) => s.has_shadowing,
  ).length;
  const pathIssues =
    report.path_report.missing_count + report.path_report.duplicate_count;
  const pathBadge =
    report.path_report.missing_count > 0
      ? {
          label: "含失效路径",
          cls: isDark
            ? "bg-amber-400/15 text-amber-300"
            : "bg-amber-50 text-amber-700",
        }
      : pathIssues > 0 || shadows > 0
        ? {
            label: "可优化",
            cls: isDark
              ? "bg-white/[0.07] text-zinc-300"
              : "bg-zinc-100 text-zinc-700",
          }
        : {
            label: "健康",
            cls: isDark
              ? "bg-emerald-400/15 text-emerald-300"
              : "bg-emerald-50 text-emerald-700",
          };

  const pluginTotal = report.plugin_report?.plugins.length ?? 0;
  const mcpTotal = report.mcp_skill_report.mcp_servers.length;
  const mcpConfigErrors = report.mcp_skill_report.config_errors?.length ?? 0;
  const mcpIssues = report.mcp_skill_report.mcp_servers.filter(
    (m) => m.status !== "Healthy",
  ).length;
  const pluginIssues =
    report.plugin_report?.plugins.filter(
      (p) => p.health === "missing_entry" || p.health === "config_mismatch",
    ).length ?? 0;
  const toolsBadge =
    mcpIssues + mcpConfigErrors + pluginIssues > 0
      ? { label: "需关注", cls: badgeToneCls("warn", isDark) }
      : { label: "正常", cls: badgeToneCls("ok", isDark) };

  const readyToolsCount = report.snapshot.tools.filter(
    (t) => t.run_state !== "OrphanResidue",
  ).length;
  const orphanToolsCount = report.snapshot.tools.filter(
    (t) => t.run_state === "OrphanResidue",
  ).length;

  const safeBytes = report.cache_report.total_safe_cache_bytes;
  const cacheBadge =
    safeBytes >= 512 * 1024 * 1024
      ? { label: "可清理", cls: badgeToneCls("ok", isDark) }
      : { label: "正常", cls: badgeToneCls("neutral", isDark) };

  const items: Array<{
    title: string;
    icon: typeof Globe;
    badge: { label: string; cls: string };
    value: string;
    mono: boolean;
    sub: string;
    target: MainPage;
  }> = [
    {
      title: "网络诊断",
      icon: Globe,
      badge: egressBadge,
      value: egressVal,
      mono: Boolean(egress),
      sub: `${egress?.country_code ?? "-"} · 端口 ${
        net.local_check.active_local_ports.join(",") || "无"
      }`,
      target: "network",
    },
    {
      title: "环境变量",
      icon: Terminal,
      badge: pathBadge,
      value: pathIssues === 0 ? "结构健康" : `${pathIssues} 项冗余或失效`,
      mono: false,
      sub: `命令遮蔽 ${shadows} 项 · 临时注入 ${report.path_report.dynamic_entries.length}`,
      target: "path_env",
    },
    {
      title: "AI 工具",
      icon: Cpu,
      badge: toolsBadge,
      value: `${readyToolsCount} 个已安装`,
      mono: false,
      sub: `${orphanToolsCount > 0 ? `疑似残留 ${orphanToolsCount} · ` : ""}插件 ${pluginTotal} · MCP ${mcpTotal} · Skill ${report.mcp_skill_report.skills.length}`,
      target: "tools",
    },
    {
      title: "缓存清理",
      icon: HardDrive,
      badge: cacheBadge,
      value: formatBytes(safeBytes),
      mono: false,
      sub: `残留 ${formatBytes(
        report.cache_report.total_orphan_bytes,
      )} · 受保护 ${formatBytes(report.cache_report.total_protected_bytes)}`,
      target: "caches",
    },
  ];

  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {items.map((item) => {
        const Icon = item.icon;
        return (
          <button
            key={item.title}
            type="button"
            onClick={() => onNavigate(item.target)}
            className={`${cardCls} px-4 py-3.5 text-left transition ${
              isDark
                ? "hover:border-white/[0.16] hover:bg-[#17171B]"
                : "hover:border-zinc-300"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span
                className={`flex items-center gap-1.5 text-xs ${textSecondary}`}
              >
                <Icon className={`h-4 w-4 ${textMuted}`} />
                <span>{item.title}</span>
              </span>
              <span
                className={`rounded px-2 py-0.5 text-xs font-semibold ${item.badge.cls}`}
              >
                {item.badge.label}
              </span>
            </div>
            <div
              className={`mt-2 truncate text-[17px] font-semibold tabular-nums ${
                item.mono ? "font-mono" : ""
              }`}
            >
              {item.value}
            </div>
            <div className={`mt-1 truncate text-xs tabular-nums ${textMuted}`}>
              {item.sub}
            </div>
          </button>
        );
      })}
    </div>
  );
}

function FindingRow({
  finding,
  expanded,
  privacyMask,
  onToggle,
  onIgnore,
  onNavigate,
  isDark,
  subtleCls,
  ghostBtnCls,
  textSecondary,
  textMuted,
}: {
  finding: Finding;
  expanded: boolean;
  privacyMask: boolean;
  onToggle: () => void;
  onIgnore: () => void;
  onNavigate: (p: MainPage) => void;
  isDark: boolean;
  subtleCls: string;
  ghostBtnCls: string;
  textSecondary: string;
  textMuted: string;
}) {
  const tier = getFindingTier(finding);
  const sev =
    tier === "optional"
      ? { label: "可选优化", cls: badgeToneCls("neutral", isDark) }
      : finding.severity === "Blocker"
        ? { label: "建议处理 · 阻断", cls: badgeToneCls("danger", isDark) }
        : { label: "建议处理", cls: badgeToneCls("warn", isDark) };
  const impactText = getFindingImpact(finding);

  const action = finding.rule_code.startsWith("READINESS_")
    ? { label: "运行依赖", page: "readiness" as MainPage }
    : finding.rule_code.startsWith("NET_")
      ? { label: "网络诊断", page: "network" as MainPage }
      : finding.rule_code.startsWith("PATH_")
        ? { label: "环境变量", page: "path_env" as MainPage }
        : finding.rule_code.startsWith("PLUGIN_")
          ? { label: "插件管理", page: "plugins" as MainPage }
          : finding.rule_code.startsWith("MCP_") ||
              finding.rule_code.startsWith("SKILL_")
            ? { label: "MCP / Skills", page: "mcp_skills" as MainPage }
            : finding.rule_code.startsWith("CACHE_")
              ? { label: "缓存清理", page: "caches" as MainPage }
              : { label: "AI 工具", page: "tools" as MainPage };

  return (
    <div className="px-4 py-3.5">
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span
              className={`shrink-0 rounded px-2 py-0.5 text-xs font-semibold ${sev.cls}`}
            >
              {sev.label}
            </span>
            <span className="truncate text-[13.5px] font-semibold">
              {maskPublicIp(maskPath(finding.title, privacyMask), privacyMask)}
            </span>
          </div>
          <div className={`mt-1 text-xs ${textSecondary}`}>{impactText}</div>
          <div className={`mt-0.5 truncate text-[11px] ${textMuted}`}>
            {finding.affected_tools.length > 0
              ? `涉及：${finding.affected_tools.join(" · ")} · `
              : ""}
            {finding.confidence === "Confirmed" ? "已实测确认" : "建议人工核对"}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            onClick={() => onNavigate(action.page)}
            className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-semibold transition ${ghostBtnCls}`}
          >
            <span>{action.label}</span>
            <ArrowRight className="h-3 w-3" />
          </button>
          <button
            type="button"
            onClick={onToggle}
            className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs transition ${
              isDark
                ? "text-zinc-400 hover:bg-white/[0.06] hover:text-zinc-200"
                : "text-zinc-600 hover:bg-zinc-900/[0.05] hover:text-zinc-900"
            }`}
          >
            {expanded ? (
              <ChevronDown className="h-3.5 w-3.5" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5" />
            )}
            <span>证据</span>
          </button>
        </div>
      </div>

      {expanded && (
        <div className="mt-3 space-y-2 pl-3.5">
          <div className="flex items-start justify-between gap-3">
            <p className={`select-text text-xs leading-relaxed ${textSecondary}`}>
              {maskPublicIp(maskPath(finding.explanation, privacyMask), privacyMask)}
            </p>
            <div className="flex shrink-0 items-center gap-1.5">
              <span
                className={`select-text rounded px-1.5 py-0.5 font-mono text-[11px] ${
                  isDark
                    ? "bg-white/[0.06] text-zinc-400"
                    : "bg-zinc-100 text-zinc-600"
                }`}
              >
                {finding.rule_code}
              </span>
              <button
                type="button"
                onClick={onIgnore}
                className={`rounded px-1.5 py-0.5 text-[11px] transition ${
                  isDark
                    ? "bg-white/[0.04] text-zinc-400 hover:bg-white/[0.08] hover:text-zinc-200"
                    : "bg-zinc-100 text-zinc-600 hover:bg-zinc-200"
                }`}
                title="加入忽略列表（可在设置中恢复）"
              >
                忽略
              </button>
            </div>
          </div>
          {finding.evidences.map((ev, idx) => (
            <div key={idx} className={`rounded-lg p-2.5 text-xs ${subtleCls}`}>
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold">
                  {maskPublicIp(maskPath(ev.summary, privacyMask), privacyMask)}
                </span>
                <span className={`font-mono text-[11px] ${textMuted}`}>
                  {ev.source}
                </span>
              </div>
              {ev.raw_detail && (
                <pre
                  className={`mt-1.5 max-h-40 select-text overflow-auto rounded border p-2 font-mono text-[11px] whitespace-pre-wrap ${
                    isDark
                      ? "border-white/[0.06] bg-[#09090B] text-zinc-300"
                      : "border-zinc-200/70 bg-white text-zinc-800"
                  }`}
                >
                  {maskPublicIp(maskPath(ev.raw_detail, privacyMask), privacyMask)}
                </pre>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
