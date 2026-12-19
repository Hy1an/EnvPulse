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
  Square,
  Stethoscope,
  Sun,
  Terminal,
  X,
} from "lucide-react";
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
  describeSystemProxy,
  formatBytes,
  formatSeconds,
  gatherWebRtcCandidates,
  getFindingImpact,
  getFindingTier,
  isUnknownCountryCode,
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

export const DEFAULT_SETTINGS: AppSettings = {
  theme: "dark",
  privacyMask: false,
  autoScanOnLaunch: true,
  offline: false,
  preferredIpProvider: "auto",
  customIpProviders: [],
  customProxyPort: "",
  probeTimeoutMs: 1800,
  byokProtocol: "openai_chat",
  byokBaseUrl: "https://api.openai.com/v1",
  byokModel: "gpt-4o-mini",
  ignoredRuleCodes: [],
  snapshotRetention: 30,
};

function sortFindings(list: Finding[]): Finding[] {
  const sevRank = (s: Finding["severity"]) =>
    s === "Blocker" ? 0 : s === "Warning" ? 1 : 2;
  return [...list].sort((a, b) => {
    const ta = getFindingTier(a) === "action_required" ? 0 : 1;
    const tb = getFindingTier(b) === "action_required" ? 0 : 1;
    if (ta !== tb) return ta - tb;
    return sevRank(a.severity) - sevRank(b.severity);
  });
}

function loadSettings(): AppSettings {
  try {
    const raw = localStorage.getItem("envpulse_settings_v1");
    if (!raw) return DEFAULT_SETTINGS;
    return { ...DEFAULT_SETTINGS, ...JSON.parse(raw) };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

function EnvPulseBrandMark({ isDark }: { isDark: boolean }) {
  const teal = isDark ? "#30CCA4" : "#22A885";
  const cobalt = isDark ? "#5A84EB" : "#3A62C4";
  const core = isDark ? "#F5F7FA" : "#141926";
  const cursor = isDark ? "#42E0B3" : "#1F9E78";
  return (
    <svg
      viewBox="0 0 120 120"
      fill="none"
      aria-hidden="true"
      className="pointer-events-none h-6 w-6 shrink-0"
    >
      <defs>
        <mask id="envpulse-brand-mask">
          <rect x="0" y="0" width="120" height="120" fill="#FFFFFF" />
          <rect
            x="40"
            y="40"
            width="40"
            height="40"
            rx="11"
            transform="rotate(45 60 60)"
            fill="#000000"
            stroke="#000000"
            strokeWidth="14.4"
          />
        </mask>
        <linearGradient
          id="envpulse-brand-v"
          x1="60"
          y1="13"
          x2="60"
          y2="107"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor={teal} />
          <stop offset="100%" stopColor={cobalt} />
        </linearGradient>
        <linearGradient
          id="envpulse-brand-h"
          x1="13"
          y1="60"
          x2="107"
          y2="60"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor={cobalt} />
          <stop offset="100%" stopColor={teal} />
        </linearGradient>
      </defs>
      <g mask="url(#envpulse-brand-mask)">
        <rect
          x="44"
          y="13"
          width="32"
          height="94"
          rx="16"
          stroke="url(#envpulse-brand-v)"
          strokeWidth="9.2"
        />
        <rect
          x="13"
          y="44"
          width="94"
          height="32"
          rx="16"
          stroke="url(#envpulse-brand-h)"
          strokeWidth="9.2"
        />
      </g>
      <rect
        x="40"
        y="40"
        width="40"
        height="40"
        rx="11"
        transform="rotate(45 60 60)"
        stroke={core}
        strokeWidth="9.2"
      />
      <path
        d="M50.5 53.5L57.5 59.5L50.5 65.5"
        stroke={core}
        strokeWidth="4.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <line
        x1="60.2"
        y1="65.2"
        x2="69"
        y2="65.2"
        stroke={cursor}
        strokeWidth="4.5"
        strokeLinecap="round"
      />
    </svg>
  );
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
  const scanningRef = useRef(false);
  const queuedRescanOfflineRef = useRef<boolean | null>(null);
  const [networkRefreshing, setNetworkRefreshing] = useState(false);
  const [webrtcChecking, setWebrtcChecking] = useState(false);
  const scanEpochRef = useRef(0);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [findingTierFilter, setFindingTierFilter] = useState<
    "all" | "action_required" | "optional"
  >("all");
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const [expandedFindings, setExpandedFindings] = useState<Set<string>>(
    () => new Set(),
  );

  const [userErrorLog, setUserErrorLog] = useState("");
  const [generatedPrompt, setGeneratedPrompt] = useState("");
  const [copiedPrompt, setCopiedPrompt] = useState(false);
  const [isMaximized, setIsMaximized] = useState(false);
  const mainRef = useRef<HTMLElement | null>(null);

  const appWindow = useMemo(() => getCurrentWindow(), []);

  useEffect(() => {
    if (mainRef.current) {
      mainRef.current.scrollTop = 0;
    }
  }, [page]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    const syncMax = () => {
      void appWindow
        .isMaximized()
        .then(setIsMaximized)
        .catch(() => {});
    };
    syncMax();
    void appWindow
      .onResized(() => {
        syncMax();
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
    };
  }, [appWindow]);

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
    (
      webrtc: WebRtcLeakStatus,
      finding: Finding | null,
      binding: { scanId: string; refreshId: string | null },
    ) => {
      setReport((prev) => {
        if (!prev) return prev;
        if (prev.offline_mode && webrtc.kind !== "offline") {
          return prev;
        }
        if (prev.snapshot.scan_id !== binding.scanId) {
          return prev;
        }
        if ((prev.snapshot.network_refresh_id ?? null) !== binding.refreshId) {
          return prev;
        }
        const withoutOld = prev.snapshot.findings.filter(
          (f) => f.rule_code !== "NET_WEBRTC_LEAK",
        );
        const nextFindings = sortFindings(
          finding ? [finding, ...withoutOld] : withoutOld,
        );
        const prevLeak = prev.snapshot.network.leak_report;
        if (!prevLeak) {
          return prev;
        }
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

  // 全盘体检与刷新网络后均由 App.tsx 统一调度一次 WebRTC 检测并绑定发起扫描/刷新（epoch + scan_id + refresh_id 双重门控防竞态）
  const evaluateWebRtcForNetwork = useCallback(
    async (
      net: FullScanReport["snapshot"]["network"],
      offlineMode: boolean,
      epoch: number,
      binding: { scanId: string; refreshId: string | null; patchHistory: boolean },
    ) => {
      if (offlineMode || epoch !== scanEpochRef.current) return;
      setWebrtcChecking(true);
      try {
        const { candidates, outcome } = await gatherWebRtcCandidates();
        if (epoch !== scanEpochRef.current) return;
        const effective = net.proxy_ip ?? net.direct_ip;
        const payload = await invoke<{
          webrtc: WebRtcLeakStatus;
          finding: Finding | null;
          applied?: boolean;
        }>("evaluate_webrtc_candidates", {
          candidates: candidates.filter((candidate) => candidate.candidate_type === "srflx"),
          outcome,
          proxyIpv4: effective?.ip ?? null,
          proxyCountry: effective?.country_code ?? null,
          offline: offlineMode,
          binding: {
            expected_scan_id: binding.scanId,
            expected_refresh_id: binding.refreshId,
            patch_history: binding.patchHistory,
          },
        });
        if (epoch !== scanEpochRef.current || payload.applied === false) return;
        handleWebRtcEvaluated(payload.webrtc, payload.finding, binding);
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
      if (scanningRef.current) {
        // 若已有扫描正在进行（如启动扫描），保留最后一次变更后重扫请求，绝不静默丢弃
        queuedRescanOfflineRef.current = offlineMode;
        return;
      }
      scanningRef.current = true;
      const epoch = ++scanEpochRef.current;
      setWebrtcChecking(false);
      setScanning(true);
      setError(null);
      let nextOffline: boolean | null = offlineMode;
      try {
        while (nextOffline !== null) {
          const curOffline = nextOffline;
          nextOffline = null;
          const res = await invoke<FullScanReport>("scan_environment", {
            ...buildNetworkArgs(curOffline),
            sharedSkillsDir: settings.sharedSkillsDir?.trim() || null,
          });
          setReport(res);
          const pending = queuedRescanOfflineRef.current;
          queuedRescanOfflineRef.current = null;
          if (pending !== null) {
            nextOffline = pending;
          } else {
            void evaluateWebRtcForNetwork(
              res.snapshot.network,
              res.offline_mode,
              epoch,
              {
                scanId: res.snapshot.scan_id,
                refreshId: res.snapshot.network_refresh_id ?? null,
                patchHistory: true,
              },
            );
          }
        }
      } catch (e) {
        queuedRescanOfflineRef.current = null;
        setError(String(e));
      } finally {
        scanningRef.current = false;
        setScanning(false);
      }
    },
    [buildNetworkArgs, settings.sharedSkillsDir, evaluateWebRtcForNetwork],
  );

  const refreshNetworkOnly = useCallback(async () => {
    if (networkRefreshing || scanningRef.current) return;
    const epoch = ++scanEpochRef.current;
    setWebrtcChecking(false);
    setNetworkRefreshing(true);
    setError(null);
    try {
      const payload = await invoke<NetworkRefreshPayload>(
        "scan_network_only",
        buildNetworkArgs(settings.offline),
      );
      if (epoch !== scanEpochRef.current) return;
      if (
        !settings.offline &&
        payload.scan_id &&
        payload.persisted === false
      ) {
        return;
      }
      setReport((prev) => {
        if (!prev) return prev;
        if (payload.scan_id && prev.snapshot.scan_id !== payload.scan_id) {
          return prev;
        }
        const hasReadiness = Array.isArray(payload.readiness_findings);
        const nonNet = prev.snapshot.findings.filter(
          (f) =>
            !f.rule_code.startsWith("NET_") &&
            (!hasReadiness || !f.rule_code.startsWith("READINESS_")),
        );
        const merged = sortFindings([
          ...payload.findings,
          ...(payload.readiness_findings ?? []),
          ...nonNet,
        ]);
        return {
          ...prev,
          offline_mode: settings.offline,
          readiness_report: payload.readiness_report ?? prev.readiness_report,
          egress_lookup_links: payload.egress_lookup_links,
          snapshot: {
            ...prev.snapshot,
            network_refresh_id:
              payload.network_refresh_id ?? prev.snapshot.network_refresh_id,
            network: payload.network,
            findings: merged,
          },
        };
      });
      if (
        !settings.offline &&
        payload.persisted !== false &&
        payload.scan_id &&
        payload.network_refresh_id
      ) {
        await evaluateWebRtcForNetwork(
          payload.network,
          settings.offline,
          epoch,
          {
            scanId: payload.scan_id,
            refreshId: payload.network_refresh_id,
            patchHistory: false,
          },
        );
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setNetworkRefreshing(false);
    }
  }, [
    networkRefreshing,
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
        if (settings.autoScanOnLaunch) {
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
    ? "bg-[#15181E] border border-white/[0.06] rounded-xl"
    : "bg-white border border-zinc-200/65 rounded-xl shadow-[0_1px_2px_rgba(15,23,42,0.04)]";
  const subtleCls = isDark ? "bg-[#1C2028]" : "bg-[#F1F3F6]";
  const dividerCls = isDark
    ? "border-white/[0.06] divide-white/[0.06]"
    : "border-zinc-200/65 divide-zinc-200/65";
  const textSecondary = isDark ? "text-zinc-300" : "text-zinc-700";
  const textMuted = isDark ? "text-zinc-400" : "text-zinc-500";
  const ghostBtnCls = isDark
    ? "border border-white/[0.08] bg-[#15181E] text-zinc-200 hover:bg-[#1C2028] hover:border-white/[0.15]"
    : "border border-zinc-200/80 bg-white text-zinc-700 hover:bg-zinc-50 hover:text-zinc-950";
  const primaryBtnCls = isDark
    ? "bg-zinc-100 text-zinc-950 hover:bg-white shadow-[0_1px_2px_rgba(0,0,0,0.3)]"
    : "bg-zinc-900 text-white hover:bg-zinc-800 shadow-[0_1px_2px_rgba(15,23,42,0.16)]";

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

  const visibleOverviewFindings = useMemo(() => {
    if (findingTierFilter === "all") return filteredFindings;
    return filteredFindings.filter(
      (f) => getFindingTier(f) === findingTierFilter,
    );
  }, [filteredFindings, findingTierFilter]);

  const pageIssueCounts = useMemo(() => {
    const counts: Partial<Record<MainPage, number>> = {};
    for (const f of actionRequiredFindings) {
      const target: MainPage = f.rule_code.startsWith("READINESS_")
        ? "readiness"
        : f.rule_code.startsWith("NET_")
          ? "network"
          : f.rule_code.startsWith("PATH_")
            ? "path_env"
            : f.rule_code.startsWith("PLUGIN_")
              ? "plugins"
              : f.rule_code.startsWith("MCP_") || f.rule_code.startsWith("SKILL_")
                ? "mcp_skills"
                : f.rule_code.startsWith("CACHE_")
                  ? "caches"
                  : "tools";
      counts[target] = (counts[target] ?? 0) + 1;
    }
    return counts;
  }, [actionRequiredFindings]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
      } else if (
        e.key === "F5" ||
        ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "r")
      ) {
        e.preventDefault();
        void runScan(settings.offline);
      } else if (e.key === "Escape" && search.trim().length > 0) {
        setSearch("");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [runScan, settings.offline, search]);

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
          ? "border-white/[0.07] bg-[#0E1014] text-zinc-100"
          : "border-zinc-200/80 bg-[#F6F7F9] text-zinc-950"
      }`}
    >
      {/* 左侧导航栏 */}
      <aside
        className={`flex h-full min-h-0 w-56 shrink-0 flex-col border-r ${dividerCls} ${
          isDark ? "bg-[#111318]" : "bg-[#EFF1F5]"
        }`}
      >
        <div
          data-tauri-drag-region
          className={`flex h-13 shrink-0 items-center gap-2.5 border-b px-4 ${dividerCls}`}
        >
          <EnvPulseBrandMark isDark={isDark} />
          <div className="pointer-events-none leading-tight">
            <div className="text-[15px] font-semibold tracking-[-0.02em]">
              EnvPulse
            </div>
            <div className={`text-xs ${textMuted}`}>AI 环境管家</div>
          </div>
        </div>

        <nav className="min-h-0 flex-1 space-y-4 overflow-y-auto px-2.5 py-3">
            {/* 顶部独立一级入口：概览 */}
            <button
              type="button"
              onClick={() => setPage("overview")}
              className={`relative flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-sm transition ${
                page === "overview"
                  ? isDark
                    ? "bg-white/[0.07] font-semibold text-zinc-100"
                    : "bg-white font-semibold text-zinc-950 shadow-[0_1px_2px_rgba(15,23,42,0.05)]"
                  : isDark
                    ? "font-normal text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200"
                    : "font-normal text-zinc-600 hover:bg-black/[0.035] hover:text-zinc-900"
              }`}
            >
              {page === "overview" && (
                <span
                  aria-hidden="true"
                  className={`absolute top-2 bottom-2 left-0.5 w-[2.5px] rounded-full ${
                    isDark ? "bg-[#5A84EB]" : "bg-[#3A62C4]"
                  }`}
                />
              )}
              <span className="flex items-center gap-2.5 truncate">
                <Activity
                  className={`h-[17px] w-[17px] shrink-0 ${
                    page === "overview"
                      ? isDark
                        ? "text-[#7AA0F5]"
                        : "text-[#3A62C4]"
                      : textMuted
                  }`}
                />
                <span className="truncate">概览</span>
              </span>
              {actionRequiredFindings.length > 0 && (
                <span
                  className={`rounded-full px-1.5 py-0.5 text-[12px] font-semibold tabular-nums ${badgeToneCls(
                    blockers > 0 ? "danger" : "warn",
                    isDark,
                  )}`}
                >
                  {actionRequiredFindings.length}
                </span>
              )}
            </button>

            {navGroups.map((group) => (
              <div key={group.title} className="space-y-0.5">
                <div
                  className={`px-2.5 pb-1 text-xs font-semibold tracking-[0.02em] ${textMuted}`}
                >
                  {group.title}
                </div>
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active = page === item.id;
                  const badgeCount = pageIssueCounts[item.id] ?? 0;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setPage(item.id)}
                      className={`relative flex w-full items-center justify-between gap-2 rounded-lg px-3 py-2 text-left text-sm transition ${
                        active
                          ? isDark
                            ? "bg-white/[0.07] font-semibold text-zinc-100"
                            : "bg-white font-semibold text-zinc-950 shadow-[0_1px_2px_rgba(15,23,42,0.05)]"
                          : isDark
                            ? "font-normal text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200"
                            : "font-normal text-zinc-600 hover:bg-black/[0.035] hover:text-zinc-900"
                      }`}
                    >
                      {active && (
                        <span
                          aria-hidden="true"
                          className={`absolute top-2 bottom-2 left-0.5 w-[2.5px] rounded-full ${
                            isDark ? "bg-[#5A84EB]" : "bg-[#3A62C4]"
                          }`}
                        />
                      )}
                      <span className="flex items-center gap-2.5 truncate">
                        <Icon
                          className={`h-[17px] w-[17px] shrink-0 ${
                            active
                              ? isDark
                                ? "text-[#7AA0F5]"
                                : "text-[#3A62C4]"
                              : textMuted
                          }`}
                        />
                        <span className="truncate">{item.label}</span>
                      </span>
                      {badgeCount > 0 && (
                        <span
                          className={`shrink-0 rounded-full px-1.5 py-0.5 text-[12px] font-semibold tabular-nums ${badgeToneCls(
                            "warn",
                            isDark,
                          )}`}
                        >
                          {badgeCount}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            ))}
        </nav>

        {/* 左下角：快照回滚 + 设置 */}
        <div className={`shrink-0 space-y-0.5 border-t p-2.5 ${dividerCls}`}>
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
                className={`relative flex w-full items-center justify-between gap-2.5 rounded-lg px-3 py-2 text-left text-sm transition ${
                  active
                    ? isDark
                      ? "bg-white/[0.07] font-semibold text-zinc-100"
                      : "bg-white font-semibold text-zinc-950 shadow-[0_1px_2px_rgba(15,23,42,0.05)]"
                    : isDark
                      ? "text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200"
                      : "text-zinc-600 hover:bg-black/[0.035] hover:text-zinc-900"
                }`}
              >
                {active && (
                  <span
                    aria-hidden="true"
                    className={`absolute top-2 bottom-2 left-0.5 w-[2.5px] rounded-full ${
                      isDark ? "bg-[#5A84EB]" : "bg-[#3A62C4]"
                    }`}
                  />
                )}
                <span className="flex items-center gap-2.5">
                  <Icon
                    className={`h-[17px] w-[17px] shrink-0 ${
                      active
                        ? isDark
                          ? "text-[#7AA0F5]"
                          : "text-[#3A62C4]"
                        : textMuted
                    }`}
                  />
                  <span>{nav.label}</span>
                </span>
                {nav.id === "settings" && (
                  <span
                    className={`font-mono text-xs font-normal tabular-nums ${textMuted}`}
                  >
                    v0.1.0
                  </span>
                )}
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
            className="flex min-w-0 flex-1 items-center gap-2.5 overflow-hidden py-2"
          >
            <h1 className="pointer-events-none shrink-0 whitespace-nowrap text-base font-semibold">
              {pageTitle[page]}
            </h1>
            {page === "overview" && snap && (
              <span
                className={`pointer-events-none shrink-0 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-semibold tabular-nums ${
                  isDark
                    ? "bg-white/[0.07] text-zinc-300"
                    : "bg-zinc-900/[0.07] text-zinc-700"
                }`}
              >
                {formatSeconds(snap.duration_ms)}
              </span>
            )}
            {(settings.offline || report?.offline_mode) && (
              <button
                type="button"
                onClick={() => setPage("settings")}
                title={
                  settings.offline
                    ? "当前处于仅本地离线扫描模式，点击前往设置调整"
                    : "当前展示的是离线模式缓存结果，点击重新体检或前往设置调整"
                }
                className={`shrink-0 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-semibold transition ${badgeToneCls(
                  "warn",
                  isDark,
                )}`}
              >
                {settings.offline ? "离线模式" : "离线缓存"}
              </button>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <div className="relative">
              <Search
                className={`pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 ${textMuted}`}
              />
              <input
                ref={searchInputRef}
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索工具、MCP、问题..."
                className={`w-36 rounded-lg border py-1.5 pr-7 pl-8 text-xs outline-none transition md:w-48 lg:w-60 lg:pr-16 xl:w-64 ${
                  isDark
                    ? "border-white/[0.07] bg-[#15181E] text-zinc-100 placeholder:text-zinc-500 focus:border-[#5A84EB]/70"
                    : "border-zinc-200/80 bg-white text-zinc-900 placeholder:text-zinc-400 focus:border-[#3A62C4]/70"
                }`}
              />
              {search.trim().length > 0 ? (
                <button
                  type="button"
                  onClick={() => setSearch("")}
                  className={`absolute top-1/2 right-2 -translate-y-1/2 rounded p-0.5 ${textMuted} hover:opacity-80`}
                  title="清空搜索 (Esc)"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              ) : (
                <span
                  className={`pointer-events-none absolute top-1/2 right-2 hidden -translate-y-1/2 rounded px-1.5 py-0.5 font-mono text-[11px] leading-none lg:inline-block ${
                    isDark ? "bg-white/[0.06] text-zinc-400" : "bg-zinc-100 text-zinc-500"
                  }`}
                >
                  Ctrl+K
                </span>
              )}
            </div>

            <button
              type="button"
              onClick={openEmergency}
              title="AI 急诊室 · 脱敏排错 Prompt"
              className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-1.5 text-xs font-semibold transition ${ghostBtnCls}`}
            >
              <Stethoscope className="h-3.5 w-3.5 shrink-0" />
              <span className="hidden lg:inline">AI 急诊室</span>
            </button>

            <button
              type="button"
              disabled={scanning || networkRefreshing}
              onClick={() => runScan(settings.offline)}
              title={scanning ? "体检中..." : "重新体检 (F5)"}
              className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-semibold transition disabled:opacity-60 ${primaryBtnCls}`}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 shrink-0 ${scanning ? "animate-spin" : ""}`}
              />
              <span className="hidden md:inline">
                {scanning ? "体检中..." : "重新体检"}
              </span>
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
                onClick={async () => {
                  await appWindow.toggleMaximize();
                  const maxState = await appWindow
                    .isMaximized()
                    .catch(() => false);
                  setIsMaximized(maxState);
                }}
                className={`rounded-md p-1.5 transition ${
                  isDark
                    ? "text-zinc-400 hover:bg-white/[0.08] hover:text-zinc-100"
                    : "text-zinc-500 hover:bg-zinc-900/[0.06] hover:text-zinc-900"
                }`}
                title={isMaximized ? "还原" : "最大化"}
              >
                {isMaximized ? (
                  <svg
                    viewBox="0 0 12 12"
                    fill="none"
                    aria-hidden="true"
                    className="h-3 w-3"
                  >
                    <path
                      d="M4 3V1.5H10.5V8H9"
                      stroke="currentColor"
                      strokeWidth="1.2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                    <rect
                      x="1.5"
                      y="3.5"
                      width="7"
                      height="7"
                      rx="0.8"
                      stroke="currentColor"
                      strokeWidth="1.2"
                    />
                  </svg>
                ) : (
                  <Square className="h-3 w-3" />
                )}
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

        <main
          ref={mainRef}
          className="flex-1 overflow-y-auto p-5 [scrollbar-gutter:stable]"
        >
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
              onResetSettings={() => updateSettings(DEFAULT_SETTINGS)}
              onReloadScan={() => runScan(settings.offline)}
              onOpenUrl={(url) => void openUrl(url)}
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
                  {/* 总览统一健康概览卡（合并核心健康度、计数筛选与最优先跳转） */}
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
                      <div className={`${cardCls} overflow-hidden`}>
                        <div className="flex flex-wrap items-center justify-between gap-4 px-4 py-3.5">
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
                                    ? `发现 ${actionRequiredFindings.length} 项建议处理的故障或风险`
                                    : report.offline_mode
                                      ? "本地核心环境正常（离线未测网络）"
                                      : "核心环境与网络正常"}
                              </div>
                              <div
                                className={`mt-0.5 text-xs tabular-nums ${textMuted}`}
                              >
                                已识别 {snap!.tools.length} 个工具 · 可安全释放缓存{" "}
                                {formatBytes(
                                  report.cache_report.total_safe_cache_bytes,
                                )}{" "}
                                · 耗时 {formatSeconds(snap!.duration_ms)} ·
                                更新于{" "}
                                {new Date(
                                  snap!.scanned_at_epoch_ms,
                                ).toLocaleTimeString()}
                              </div>
                            </div>
                          </div>

                          <div className="flex shrink-0 items-center gap-2 text-xs tabular-nums">
                            <button
                              type="button"
                              onClick={() =>
                                setFindingTierFilter((prev) =>
                                  prev === "action_required"
                                    ? "all"
                                    : "action_required",
                                )
                              }
                              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 transition ${
                                findingTierFilter === "action_required"
                                  ? subtleCls
                                  : "hover:opacity-80"
                              }`}
                            >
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
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                setFindingTierFilter((prev) =>
                                  prev === "optional" ? "all" : "optional",
                                )
                              }
                              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 transition ${
                                findingTierFilter === "optional"
                                  ? subtleCls
                                  : "hover:opacity-80"
                              }`}
                            >
                              <span className="h-2 w-2 rounded-full bg-zinc-400" />
                              <span className={textSecondary}>
                                可选优化 {optionalFindings.length}
                              </span>
                            </button>
                          </div>
                        </div>

                        {topAction && (
                          <div
                            className={`flex flex-wrap items-center justify-between gap-3 border-t px-4 py-2 text-xs ${dividerCls} ${subtleCls}`}
                          >
                            <div className="flex min-w-0 flex-1 items-center gap-2">
                              <span
                                className={`shrink-0 rounded px-1.5 py-0.5 text-xs font-semibold ${badgeToneCls(
                                  topAction.severity === "Blocker"
                                    ? "danger"
                                    : "warn",
                                  isDark,
                                )}`}
                              >
                                最优先
                              </span>
                              <span className="truncate font-semibold">
                                {topAction.title}
                              </span>
                            </div>
                            <button
                              type="button"
                              onClick={() => setPage(topTarget)}
                              className={`inline-flex shrink-0 items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-semibold transition ${ghostBtnCls}`}
                            >
                              <span>前往处理</span>
                              <ArrowRight className="h-3 w-3" />
                            </button>
                          </div>
                        )}
                      </div>
                    );
                  })()}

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
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h2 className="text-[15px] font-semibold">
                        优先关注清单{" "}
                        <span className={`tabular-nums ${textMuted}`}>
                          ({visibleOverviewFindings.length})
                        </span>
                      </h2>
                      <div
                        className={`inline-flex items-center gap-1 rounded-lg p-0.5 text-xs ${
                          isDark
                            ? "bg-[#15181E] ring-1 ring-white/[0.06]"
                            : "bg-[#EFF1F5] ring-1 ring-zinc-200/70"
                        }`}
                      >
                        {(
                          [
                            {
                              id: "all" as const,
                              label: `全部 (${filteredFindings.length})`,
                            },
                            {
                              id: "action_required" as const,
                              label: `建议处理 (${
                                filteredFindings.filter(
                                  (f) => getFindingTier(f) === "action_required",
                                ).length
                              })`,
                            },
                            {
                              id: "optional" as const,
                              label: `可选优化 (${
                                filteredFindings.filter(
                                  (f) => getFindingTier(f) === "optional",
                                ).length
                              })`,
                            },
                          ] as const
                        ).map((tab) => {
                          const active = findingTierFilter === tab.id;
                          return (
                            <button
                              key={tab.id}
                              type="button"
                              onClick={() => setFindingTierFilter(tab.id)}
                              className={`rounded-md px-2.5 py-1 text-xs font-semibold tabular-nums transition ${
                                active
                                  ? isDark
                                    ? "bg-[#232834] text-zinc-100"
                                    : "bg-white text-zinc-900 shadow-[0_1px_2px_rgba(15,23,42,0.06)]"
                                  : textMuted
                              }`}
                            >
                              {tab.label}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                    <div className={`${cardCls} divide-y ${dividerCls}`}>
                      {visibleOverviewFindings.length === 0 ? (
                        <div className={`p-6 text-center text-xs ${textMuted}`}>
                          当前筛选条件下未发现异常病灶。
                        </div>
                      ) : (
                        visibleOverviewFindings.map((f) => (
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
              <h3 className="text-[15px] font-semibold">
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
                  ? "border-white/[0.07] bg-[#1C2028] text-zinc-100 placeholder:text-zinc-500"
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
                ? "border-white/[0.07] bg-[#0E1014] text-zinc-300"
                : "border-zinc-200 bg-[#F6F7F9] text-zinc-800"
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
  const isOffline = report.offline_mode;
  const net = report.snapshot.network;
  const egress = net.proxy_ip ?? net.direct_ip;
  const egressVal = egress
    ? maskPublicIp(egress.ip, privacyMask)
    : isOffline
      ? "离线模式"
      : "未获取";
  const lc = net.local_check;
  const sysProxy = describeSystemProxy(lc);
  const modeLabel = sysProxy.overviewModeLabel;
  const egressBadge = isOffline
    ? {
        label: "离线未探测",
        cls: badgeToneCls("neutral", isDark),
      }
    : {
        label: sysProxy.overviewBadgeLabel,
        cls: badgeToneCls(sysProxy.overviewBadgeTone, isDark),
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
          cls: badgeToneCls("warn", isDark),
        }
      : pathIssues > 0 || shadows > 0
        ? {
            label: "可优化",
            cls: badgeToneCls("neutral", isDark),
          }
        : {
            label: "健康",
            cls: badgeToneCls("ok", isDark),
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
      sub: isOffline
        ? `仅本地检测 · ${modeLabel}`
        : egress
          ? `${
              isUnknownCountryCode(egress.country_code)
                ? "地区未知"
                : egress.country_code
            } · ${modeLabel}`
          : `出口未获取 · ${modeLabel}`,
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
          <div className={`mt-0.5 truncate text-xs ${textMuted}`}>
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
            onClick={onIgnore}
            title="加入忽略列表（可在设置 -> 规则管理中恢复）"
            className={`rounded-lg px-2 py-1 text-xs transition ${
              isDark
                ? "text-zinc-400 hover:bg-white/[0.06] hover:text-zinc-200"
                : "text-zinc-600 hover:bg-zinc-900/[0.05] hover:text-zinc-900"
            }`}
          >
            忽略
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
            <span
              className={`shrink-0 select-text rounded px-1.5 py-0.5 font-mono text-xs ${
                isDark
                  ? "bg-white/[0.06] text-zinc-400"
                  : "bg-zinc-100 text-zinc-600"
              }`}
            >
              {finding.rule_code}
            </span>
          </div>
          {finding.evidences.map((ev, idx) => (
            <div key={idx} className={`rounded-lg p-2.5 text-xs ${subtleCls}`}>
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold">
                  {maskPublicIp(maskPath(ev.summary, privacyMask), privacyMask)}
                </span>
                <span className={`font-mono text-xs ${textMuted}`}>
                  {ev.source}
                </span>
              </div>
              {ev.raw_detail && (
                <pre
                  className={`mt-1.5 max-h-40 select-text overflow-auto rounded border p-2 font-mono text-xs whitespace-pre-wrap ${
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
