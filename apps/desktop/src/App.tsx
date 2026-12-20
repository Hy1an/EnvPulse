import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { openUrl } from "@tauri-apps/plugin-opener";
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  Eye,
  EyeOff,
  Globe,
  HardDrive,
  History,
  ListChecks,
  Minus,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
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
import { CommandPalette } from "./components/CommandPalette";
import { ToastViewport, type ToastItem } from "./components/Toast";
import {
  AppModal,
  AppTooltip,
  badgeToneCls,
  NoticeBanner,
  OverviewSkeleton,
  StatusDot,
  StatusRing,
  TopProgressBar,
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
  const [showPalette, setShowPalette] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastTimersRef = useRef<Map<string, number>>(new Map());

  const dismissToast = useCallback((id: string) => {
    const timer = toastTimersRef.current.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      toastTimersRef.current.delete(id);
    }
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback(
    (item: Omit<ToastItem, "id">, durationMs = 3200) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-2), { ...item, id }]);
      const timer = window.setTimeout(() => {
        toastTimersRef.current.delete(id);
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, durationMs);
      toastTimersRef.current.set(id, timer);
    },
    [],
  );

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      for (const timer of timers.values()) {
        window.clearTimeout(timer);
      }
      timers.clear();
    };
  }, []);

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
      if (patch.snapshotRetention !== undefined) {
        void invoke<number>("set_snapshot_retention_cmd", {
          limit: next.snapshotRetention,
        }).catch(() => {});
      }
      return next;
    });
  }, []);

  const isDark =
    settings.theme === "dark" ||
    (settings.theme === "system" && systemDark);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", isDark);
  }, [isDark]);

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
    async (offlineMode: boolean, opts?: { retryOnBusy?: boolean }) => {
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
          let res: FullScanReport | null = null;
          let attempt = 0;
          while (true) {
            try {
              res = await invoke<FullScanReport>("scan_environment", {
                ...buildNetworkArgs(curOffline),
                sharedSkillsDir: settings.sharedSkillsDir?.trim() || null,
              });
              break;
            } catch (err) {
              const msg = String(err);
              if (
                opts?.retryOnBusy &&
                attempt < 3 &&
                msg.includes("当前正在执行另一项")
              ) {
                attempt += 1;
                await new Promise((r) => window.setTimeout(r, 700));
                continue;
              }
              throw err;
            }
          }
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
        const msg = String(e);
        if (!(opts?.retryOnBusy && msg.includes("当前正在执行另一项"))) {
          setError(msg);
        }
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

      const diskRetention = await invoke<number>(
        "get_snapshot_retention_cmd",
      ).catch(() => null);
      if (
        typeof diskRetention === "number" &&
        diskRetention >= 5 &&
        diskRetention <= 200
      ) {
        setSettings((prev) => {
          if (prev.snapshotRetention === diskRetention) return prev;
          const next = { ...prev, snapshotRetention: diskRetention };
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
          await runScan(settings.offline, { retryOnBusy: true });
        }
      } else if (settings.autoScanOnLaunch) {
        await runScan(settings.offline, { retryOnBusy: true });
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
    ? "bg-[#15181F] border border-white/[0.07] rounded-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.035)]"
    : "bg-white border border-zinc-200/75 rounded-xl shadow-[0_1px_2px_rgba(15,23,42,0.04)]";
  const subtleCls = isDark ? "bg-[#1B1F28]" : "bg-[#F3F5F8]";
  const dividerCls = isDark
    ? "border-white/[0.06] divide-white/[0.06]"
    : "border-zinc-200/70 divide-zinc-200/70";
  const textSecondary = isDark ? "text-zinc-200" : "text-zinc-800";
  const textMuted = isDark ? "text-zinc-400" : "text-zinc-600";
  const ghostBtnCls = isDark
    ? "border border-white/[0.09] bg-[#181C24] text-zinc-200 hover:bg-[#202530] hover:border-white/[0.16]"
    : "border border-zinc-200/85 bg-white text-zinc-700 hover:bg-zinc-50 hover:border-zinc-300 hover:text-zinc-950";
  const primaryBtnCls = isDark
    ? "bg-[#5A84EB] text-white hover:bg-[#6D93F0] shadow-[0_1px_2px_rgba(0,0,0,0.35),inset_0_1px_0_rgba(255,255,255,0.16)]"
    : "bg-[#3A62C4] text-white hover:bg-[#2E52AD] shadow-[0_1px_2px_rgba(58,98,196,0.28),inset_0_1px_0_rgba(255,255,255,0.14)]";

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
      pushToast({
        tone: "ok",
        title: "已复制脱敏诊断 Prompt",
        description: "可直接粘贴给任意 AI 助手进行排错分析",
      });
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
    const isEditableTarget = (target: EventTarget | null): boolean => {
      const el =
        target instanceof HTMLElement
          ? target
          : document.activeElement instanceof HTMLElement
            ? document.activeElement
            : null;
      if (!el) return false;
      const tag = el.tagName;
      return (
        tag === "INPUT" ||
        tag === "TEXTAREA" ||
        tag === "SELECT" ||
        el.isContentEditable
      );
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setShowPalette((prev) => !prev);
      } else if (
        e.key === "F5" ||
        ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "r")
      ) {
        if (showPalette || showEmergency || isEditableTarget(e.target)) {
          return;
        }
        e.preventDefault();
        void runScan(settings.offline);
      } else if (
        e.key === "Escape" &&
        !showPalette &&
        !showEmergency &&
        search.trim().length > 0 &&
        !isEditableTarget(e.target)
      ) {
        setSearch("");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [runScan, settings.offline, search, showPalette, showEmergency]);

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

  const togglePrivacyMask = useCallback(() => {
    const nextVal = !settings.privacyMask;
    updateSettings({ privacyMask: nextVal });
    pushToast({
      tone: nextVal ? "ok" : "info",
      title: nextVal ? "已开启隐私脱敏模式" : "已关闭隐私脱敏模式",
      description: nextVal
        ? "公网 IP 末段与用户路径已自动遮蔽"
        : "界面将显示完整 IP 与路径信息",
    });
  }, [settings.privacyMask, updateSettings, pushToast]);

  return (
    <div
      className={`flex h-screen overflow-hidden border ${
        isDark
          ? "border-white/[0.07] bg-[#0D0F13] text-zinc-100"
          : "border-zinc-200/80 bg-[#F7F8FA] text-zinc-950"
      }`}
    >
      {/* 左侧导航栏 */}
      <aside
        className={`flex h-full min-h-0 shrink-0 select-none flex-col border-r transition-[width] duration-200 ${
          sidebarCollapsed ? "w-[60px]" : "w-56"
        } ${dividerCls} ${isDark ? "bg-[#111318]" : "bg-[#F1F3F6]"}`}
      >
        <div
          data-tauri-drag-region
          className={`flex h-13 shrink-0 items-center justify-between gap-2 border-b ${
            sidebarCollapsed ? "justify-center px-2" : "px-4"
          } ${dividerCls}`}
        >
          <div className="pointer-events-none flex min-w-0 items-center gap-2.5">
            <EnvPulseBrandMark isDark={isDark} />
            {!sidebarCollapsed && (
              <div className="min-w-0 leading-tight">
                <div className="truncate text-[15px] font-semibold tracking-[-0.02em]">
                  EnvPulse
                </div>
                <div className={`truncate text-xs ${textMuted}`}>
                  AI 环境管家
                </div>
              </div>
            )}
          </div>
          {!sidebarCollapsed && (
            <button
              type="button"
              onClick={() => setSidebarCollapsed(true)}
              title="收起侧边栏"
              aria-label="收起侧边栏"
              className={`shrink-0 rounded-md p-1 transition ${
                isDark
                  ? "text-zinc-500 hover:bg-white/[0.06] hover:text-zinc-200"
                  : "text-zinc-400 hover:bg-black/[0.05] hover:text-zinc-700"
              }`}
            >
              <PanelLeftClose className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        <nav className="min-h-0 flex-1 space-y-3.5 overflow-y-auto px-2 py-2.5">
          {/* 顶部独立一级入口：概览 */}
          <button
            type="button"
            onClick={() => setPage("overview")}
            title={sidebarCollapsed ? "概览" : undefined}
            className={`relative flex w-full items-center rounded-lg text-left text-sm transition ${
              sidebarCollapsed
                ? "justify-center px-2 py-2"
                : "justify-between px-3 py-2"
            } ${
              page === "overview"
                ? isDark
                  ? "bg-white/[0.08] font-semibold text-zinc-100"
                  : "bg-white font-semibold text-zinc-950 shadow-[0_1px_2px_rgba(15,23,42,0.06)]"
                : isDark
                  ? "font-normal text-zinc-300 hover:bg-white/[0.04] hover:text-zinc-100"
                  : "font-normal text-zinc-700 hover:bg-black/[0.04] hover:text-zinc-950"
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
              {!sidebarCollapsed && <span className="truncate">概览</span>}
            </span>
            {actionRequiredFindings.length > 0 &&
              (sidebarCollapsed ? (
                <span
                  className={`absolute top-1.5 right-1.5 h-1.5 w-1.5 rounded-full ${
                    blockers > 0 ? "bg-rose-500" : "bg-amber-500"
                  }`}
                />
              ) : (
                <span
                  className={`rounded-full px-1.5 py-0.5 text-xs font-semibold leading-none tabular-nums ${badgeToneCls(
                    blockers > 0 ? "danger" : "warn",
                    isDark,
                  )}`}
                >
                  {actionRequiredFindings.length}
                </span>
              ))}
          </button>

          {navGroups.map((group) => (
            <div key={group.title} className="space-y-0.5">
              {!sidebarCollapsed ? (
                <div
                  className={`px-3 pb-1 text-xs font-semibold tracking-[0.02em] ${textMuted}`}
                >
                  {group.title}
                </div>
              ) : (
                <div
                  className={`mx-2 my-1.5 border-t ${
                    isDark ? "border-white/[0.06]" : "border-zinc-300/60"
                  }`}
                />
              )}
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = page === item.id;
                const badgeCount = pageIssueCounts[item.id] ?? 0;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setPage(item.id)}
                    title={sidebarCollapsed ? item.label : undefined}
                    className={`relative flex w-full items-center gap-2 rounded-lg text-left text-sm transition ${
                      sidebarCollapsed
                        ? "justify-center px-2 py-2"
                        : "justify-between px-3 py-2"
                    } ${
                      active
                        ? isDark
                          ? "bg-white/[0.08] font-semibold text-zinc-100"
                          : "bg-white font-semibold text-zinc-950 shadow-[0_1px_2px_rgba(15,23,42,0.06)]"
                        : isDark
                          ? "font-normal text-zinc-300 hover:bg-white/[0.04] hover:text-zinc-100"
                          : "font-normal text-zinc-700 hover:bg-black/[0.04] hover:text-zinc-950"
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
                      {!sidebarCollapsed && (
                        <span className="truncate">{item.label}</span>
                      )}
                    </span>
                    {badgeCount > 0 &&
                      (sidebarCollapsed ? (
                        <span className="absolute top-1.5 right-1.5 h-1.5 w-1.5 rounded-full bg-amber-500" />
                      ) : (
                        <span
                          className={`shrink-0 rounded-full px-1.5 py-0.5 text-xs font-semibold leading-none tabular-nums ${badgeToneCls(
                            "warn",
                            isDark,
                          )}`}
                        >
                          {badgeCount}
                        </span>
                      ))}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        {/* 左下角：隐私脱敏快捷切换 + 快照回滚 + 设置 */}
        <div className={`shrink-0 space-y-0.5 border-t p-2.5 ${dividerCls}`}>
          {sidebarCollapsed && (
            <button
              type="button"
              onClick={() => setSidebarCollapsed(false)}
              title="展开侧边栏"
              aria-label="展开侧边栏"
              className={`flex w-full items-center justify-center rounded-lg px-2 py-2 transition ${
                isDark
                  ? "text-zinc-300 hover:bg-white/[0.05] hover:text-zinc-100"
                  : "text-zinc-600 hover:bg-black/[0.04] hover:text-zinc-950"
              }`}
            >
              <PanelLeftOpen className="h-[17px] w-[17px]" />
            </button>
          )}
          <button
            type="button"
            onClick={togglePrivacyMask}
            title={
              settings.privacyMask
                ? "隐私脱敏已开启（点击关闭）"
                : "开启隐私脱敏模式（截图前自动遮蔽 IP 与路径）"
            }
            className={`flex w-full items-center rounded-lg text-left text-sm transition ${
              sidebarCollapsed
                ? "justify-center px-2 py-2"
                : "justify-between px-3 py-2"
            } ${
              settings.privacyMask
                ? isDark
                  ? "bg-[#30CCA4]/12 font-semibold text-[#73DEC0]"
                  : "bg-[#1F9E78]/[0.09] font-semibold text-[#157558]"
                : isDark
                  ? "text-zinc-300 hover:bg-white/[0.04] hover:text-zinc-100"
                  : "text-zinc-700 hover:bg-black/[0.04] hover:text-zinc-950"
            }`}
          >
            <span className="flex items-center gap-2.5 truncate">
              {settings.privacyMask ? (
                <EyeOff className="h-[17px] w-[17px] shrink-0" />
              ) : (
                <Eye className={`h-[17px] w-[17px] shrink-0 ${textMuted}`} />
              )}
              {!sidebarCollapsed && <span className="truncate">隐私脱敏</span>}
            </span>
            {!sidebarCollapsed && (
              <span
                className={`h-2 w-2 shrink-0 rounded-full ${
                  settings.privacyMask
                    ? isDark
                      ? "bg-[#34D4A7]"
                      : "bg-[#1F9E78]"
                    : isDark
                      ? "bg-zinc-600"
                      : "bg-zinc-300"
                }`}
              />
            )}
          </button>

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
                title={sidebarCollapsed ? nav.label : undefined}
                className={`relative flex w-full items-center gap-2.5 rounded-lg text-left text-sm transition ${
                  sidebarCollapsed
                    ? "justify-center px-2 py-2"
                    : "justify-between px-3 py-2"
                } ${
                  active
                    ? isDark
                      ? "bg-white/[0.08] font-semibold text-zinc-100"
                      : "bg-white font-semibold text-zinc-950 shadow-[0_1px_2px_rgba(15,23,42,0.06)]"
                    : isDark
                      ? "text-zinc-300 hover:bg-white/[0.04] hover:text-zinc-100"
                      : "text-zinc-700 hover:bg-black/[0.04] hover:text-zinc-950"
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
                  {!sidebarCollapsed && <span>{nav.label}</span>}
                </span>
                {!sidebarCollapsed && nav.id === "settings" && (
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
          className={`relative flex h-13 shrink-0 select-none items-center justify-between gap-3 border-b pl-5 ${dividerCls} ${
            isDark ? "bg-[#0D0F13]/95" : "bg-[#F7F8FA]/95"
          }`}
        >
          <TopProgressBar active={scanning || networkRefreshing} />

          <div
            data-tauri-drag-region
            className="flex min-w-0 flex-1 items-center gap-2.5 overflow-hidden py-2"
          >
            <h1 className="pointer-events-none shrink-0 whitespace-nowrap text-base font-semibold tracking-[-0.01em]">
              {pageTitle[page]}
            </h1>
            {search.trim().length > 0 && (
              <span
                className={`inline-flex shrink-0 items-center gap-1 rounded-md px-2 py-0.5 text-xs ${badgeToneCls(
                  "info",
                  isDark,
                )}`}
              >
                <span className="max-w-36 truncate">筛选：{search}</span>
                <button
                  type="button"
                  onClick={() => setSearch("")}
                  title="清空当前页筛选 (Esc)"
                  aria-label="清空当前页筛选"
                  className="rounded hover:opacity-70"
                >
                  <X className="h-3 w-3" />
                </button>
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
                className={`shrink-0 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-semibold transition ${badgeToneCls(
                  "warn",
                  isDark,
                )}`}
              >
                {settings.offline ? "离线模式" : "离线缓存"}
              </button>
            )}
          </div>

          <div className="flex h-full shrink-0 items-center gap-1.5">
            {/* 全局命令面板触发栏 (Ctrl+K) */}
            <button
              type="button"
              onClick={() => setShowPalette(true)}
              className={`flex w-44 items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-xs transition md:w-52 lg:w-64 ${
                isDark
                  ? "border-white/[0.08] bg-[#15181F] text-zinc-400 hover:border-white/[0.15] hover:text-zinc-200"
                  : "border-zinc-200/85 bg-white text-zinc-500 hover:border-zinc-300 hover:text-zinc-800"
              }`}
            >
              <span className="flex min-w-0 items-center gap-2">
                <Search className="h-3.5 w-3.5 shrink-0 opacity-80" />
                <span className="truncate">命令、工具、MCP、问题...</span>
              </span>
              <kbd
                className={`hidden shrink-0 rounded px-1.5 py-0.5 font-mono text-[11px] leading-none lg:inline-block ${
                  isDark
                    ? "bg-white/[0.07] text-zinc-300"
                    : "bg-zinc-100 text-zinc-600"
                }`}
              >
                Ctrl+K
              </kbd>
            </button>

            <button
              type="button"
              onClick={openEmergency}
              title="AI 急诊室 · 脱敏排错 Prompt"
              aria-label="AI 急诊室"
              className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-1.5 text-xs font-semibold transition ${ghostBtnCls}`}
            >
              <Stethoscope className="h-3.5 w-3.5 shrink-0" />
              <span className="hidden lg:inline">AI 急诊室</span>
            </button>

            <AppTooltip
              isDark={isDark}
              content={
                snap
                  ? `上次体检耗时 ${formatSeconds(snap.duration_ms)} · 更新于 ${new Date(
                      snap.scanned_at_epoch_ms,
                    ).toLocaleTimeString()} (F5)`
                  : "重新执行全量体检 (F5)"
              }
            >
              <button
                type="button"
                disabled={scanning || networkRefreshing}
                onClick={() => runScan(settings.offline)}
                aria-label={scanning ? "体检中" : "重新体检"}
                className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-1.5 text-xs font-semibold transition disabled:opacity-60 ${ghostBtnCls}`}
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 shrink-0 ${scanning ? "animate-spin text-[#3A62C4] dark:text-[#5A84EB]" : ""}`}
                />
                <span className="hidden md:inline">
                  {scanning ? "体检中..." : "重新体检"}
                </span>
              </button>
            </AppTooltip>

            <button
              type="button"
              onClick={() =>
                updateSettings({ theme: isDark ? "light" : "dark" })
              }
              title={
                settings.theme === "system"
                  ? isDark
                    ? "当前跟随系统，点击切换浅色外观"
                    : "当前跟随系统，点击切换深色外观"
                  : isDark
                    ? "切换浅色外观"
                    : "切换深色外观"
              }
              aria-label={isDark ? "切换浅色外观" : "切换深色外观"}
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
              className={`ml-1 h-4 w-px ${
                isDark ? "bg-white/[0.08]" : "bg-zinc-200/90"
              }`}
            />

            {/* Windows 11 原生规格贴边窗口控制按钮 */}
            <div className="flex h-full items-stretch">
              <button
                type="button"
                onClick={() => appWindow.minimize()}
                className={`inline-flex h-full w-11 items-center justify-center transition ${
                  isDark
                    ? "text-zinc-400 hover:bg-white/[0.08] hover:text-zinc-100"
                    : "text-zinc-500 hover:bg-zinc-900/[0.06] hover:text-zinc-900"
                }`}
                title="最小化"
                aria-label="最小化"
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
                className={`inline-flex h-full w-11 items-center justify-center transition ${
                  isDark
                    ? "text-zinc-400 hover:bg-white/[0.08] hover:text-zinc-100"
                    : "text-zinc-500 hover:bg-zinc-900/[0.06] hover:text-zinc-900"
                }`}
                title={isMaximized ? "还原" : "最大化"}
                aria-label={isMaximized ? "还原" : "最大化"}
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
                className={`inline-flex h-full w-11 items-center justify-center transition ${
                  isDark
                    ? "text-zinc-400 hover:bg-[#C42B1C] hover:text-white"
                    : "text-zinc-500 hover:bg-[#C42B1C] hover:text-white"
                }`}
                title="关闭"
                aria-label="关闭"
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
            scanning ? (
              <OverviewSkeleton isDark={isDark} />
            ) : (
              <div className={`${cardCls} flex items-center justify-between gap-4 p-6`}>
                <div className="flex items-center gap-4">
                  <StatusRing
                    scanning={false}
                    blockers={0}
                    warnings={0}
                    isDark={isDark}
                  />
                  <div>
                    <div className="text-sm font-semibold">
                      准备就绪，开始全面体检本地 AI 开发环境
                    </div>
                    <div className={`mt-1 text-xs ${textMuted}`}>
                      涵盖：出口 IP 质量对比 · 开发与 AI 端点延迟 · 本地代理防呆 ·
                      PATH 遮蔽 · 进程树与硬链接去重缓存
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => runScan(settings.offline)}
                  className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${primaryBtnCls}`}
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  <span>立即体检</span>
                </button>
              </div>
            )
          ) : (
            <>
              {page === "overview" && (
                <div className="space-y-4">
                  {/* 总览统一健康概览卡：聚焦单一结论与最优先行动，消除与下方清单的筛选重复 */}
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
                          <div className="flex min-w-0 items-center gap-3.5">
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
                            <div className="min-w-0">
                              <div className="text-[15px] font-semibold tracking-[-0.01em]">
                                {scanning
                                  ? "正在重新体检本地环境与网络链路..."
                                  : actionRequiredFindings.length > 0
                                    ? `发现 ${actionRequiredFindings.length} 项建议处理的故障或风险`
                                    : report.offline_mode
                                      ? "本地核心环境正常（离线未测网络）"
                                      : "核心环境与网络运行正常"}
                              </div>
                              <div
                                className={`mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs tabular-nums ${textMuted}`}
                              >
                                <span>已识别 {snap!.tools.length} 个工具</span>
                                <span className="opacity-40">·</span>
                                <span>
                                  可安全释放{" "}
                                  {formatBytes(
                                    report.cache_report.total_safe_cache_bytes,
                                  )}
                                </span>
                                <span className="opacity-40">·</span>
                                <span>
                                  耗时 {formatSeconds(snap!.duration_ms)}
                                </span>
                                <span className="opacity-40">·</span>
                                <span>
                                  更新于{" "}
                                  {new Date(
                                    snap!.scanned_at_epoch_ms,
                                  ).toLocaleTimeString()}
                                </span>
                              </div>
                            </div>
                          </div>

                          {topAction ? (
                            <button
                              type="button"
                              onClick={() => setPage(topTarget)}
                              className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${primaryBtnCls}`}
                            >
                              <span>处理最优先项</span>
                              <ArrowRight className="h-3.5 w-3.5" />
                            </button>
                          ) : (
                            <StatusDot
                              tone="ok"
                              label="全部检查项健康"
                              isDark={isDark}
                            />
                          )}
                        </div>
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
                            ? "bg-[#15181F] ring-1 ring-white/[0.07]"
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
                            onIgnore={() => {
                              updateSettings({
                                ignoredRuleCodes: Array.from(
                                  new Set([
                                    ...settings.ignoredRuleCodes,
                                    f.rule_code,
                                  ]),
                                ),
                              });
                              pushToast({
                                tone: "info",
                                title: "已忽略该检测规则",
                                description: f.rule_code,
                                action: {
                                  label: "在设置中管理",
                                  onClick: () => setPage("settings"),
                                },
                              });
                            }}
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
                ? "border-white/[0.07] bg-[#0D0F13] text-zinc-300"
                : "border-zinc-200 bg-[#F7F8FA] text-zinc-800"
            }`}
          />
        </div>
      </AppModal>

      {/* 全局命令面板 (Ctrl+K) */}
      <CommandPalette
        open={showPalette}
        onOpenChange={setShowPalette}
        isDark={isDark}
        privacyMask={settings.privacyMask}
        report={report}
        activeFindings={activeFindings}
        pageIssueCounts={pageIssueCounts}
        onNavigate={(nextPage) => {
          setSearch("");
          setPage(nextPage);
        }}
        onSearchAndNavigate={(nextPage, qStr) => {
          setSearch(qStr);
          setPage(nextPage);
        }}
        onRescan={() => void runScan(settings.offline)}
        onToggleTheme={() =>
          updateSettings({ theme: isDark ? "light" : "dark" })
        }
        onTogglePrivacy={togglePrivacyMask}
        onOpenEmergency={openEmergency}
      />

      {/* 右下角全局轻提示 Toast */}
      <ToastViewport
        toasts={toasts}
        onDismiss={dismissToast}
        isDark={isDark}
      />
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
  const egressStatus: {
    label: string;
    tone: "ok" | "warn" | "danger" | "info" | "neutral";
    pill?: boolean;
  } = isOffline
    ? { label: "离线未探测", tone: "neutral" }
    : {
        label: sysProxy.overviewBadgeLabel,
        tone: sysProxy.overviewBadgeTone,
        pill: sysProxy.overviewBadgeTone === "warn" || sysProxy.overviewBadgeTone === "danger",
      };

  const shadows = report.path_report.command_shadows.filter(
    (s) => s.has_shadowing,
  ).length;
  const pathIssues =
    report.path_report.missing_count + report.path_report.duplicate_count;
  const pathStatus: {
    label: string;
    tone: "ok" | "warn" | "danger" | "info" | "neutral";
    pill?: boolean;
  } =
    report.path_report.missing_count > 0
      ? { label: "含失效路径", tone: "warn", pill: true }
      : pathIssues > 0 || shadows > 0
        ? { label: "可优化", tone: "neutral" }
        : { label: "健康", tone: "ok" };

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
  const toolsStatus: {
    label: string;
    tone: "ok" | "warn" | "danger" | "info" | "neutral";
    pill?: boolean;
  } =
    mcpIssues + mcpConfigErrors + pluginIssues > 0
      ? { label: "需关注", tone: "warn", pill: true }
      : { label: "正常", tone: "ok" };

  const readyToolsCount = report.snapshot.tools.filter(
    (t) => t.run_state !== "OrphanResidue",
  ).length;
  const orphanToolsCount = report.snapshot.tools.filter(
    (t) => t.run_state === "OrphanResidue",
  ).length;

  const safeBytes = report.cache_report.total_safe_cache_bytes;
  const protectedBytes = report.cache_report.total_protected_bytes;
  const cacheTotalForBar = safeBytes + protectedBytes;
  const safeRatio =
    cacheTotalForBar > 0 ? Math.min(100, Math.round((safeBytes / cacheTotalForBar) * 100)) : 0;
  const cacheStatus: {
    label: string;
    tone: "ok" | "warn" | "danger" | "info" | "neutral";
    pill?: boolean;
  } =
    safeBytes >= 512 * 1024 * 1024
      ? { label: "可清理", tone: "info" }
      : { label: "正常", tone: "ok" };

  const items: Array<{
    title: string;
    icon: typeof Globe;
    status: {
      label: string;
      tone: "ok" | "warn" | "danger" | "info" | "neutral";
      pill?: boolean;
    };
    value: string;
    mono: boolean;
    sub: string;
    target: MainPage;
    barRatio?: number;
  }> = [
    {
      title: "网络诊断",
      icon: Globe,
      status: egressStatus,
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
      status: pathStatus,
      value: pathIssues === 0 ? "结构健康" : `${pathIssues} 项冗余或失效`,
      mono: false,
      sub: `命令遮蔽 ${shadows} 项 · 临时注入 ${report.path_report.dynamic_entries.length}`,
      target: "path_env",
    },
    {
      title: "AI 工具",
      icon: Cpu,
      status: toolsStatus,
      value: `${readyToolsCount} 个已安装`,
      mono: false,
      sub: `${orphanToolsCount > 0 ? `疑似残留 ${orphanToolsCount} · ` : ""}插件 ${pluginTotal} · MCP ${mcpTotal} · Skill ${report.mcp_skill_report.skills.length}`,
      target: "tools",
    },
    {
      title: "缓存清理",
      icon: HardDrive,
      status: cacheStatus,
      value: formatBytes(safeBytes),
      mono: false,
      sub: `残留 ${formatBytes(
        report.cache_report.total_orphan_bytes,
      )} · 受保护 ${formatBytes(protectedBytes)}`,
      target: "caches",
      barRatio: cacheTotalForBar > 0 ? safeRatio : undefined,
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
            className={`group ${cardCls} relative flex flex-col justify-between px-4 py-3.5 text-left transition ${
              isDark
                ? "hover:border-white/[0.15] hover:bg-[#191D26]"
                : "hover:border-zinc-300/90 hover:shadow-[0_3px_10px_-2px_rgba(15,23,42,0.07)]"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span
                className={`flex items-center gap-1.5 text-xs font-semibold ${textSecondary}`}
              >
                <Icon className={`h-4 w-4 ${textMuted}`} />
                <span>{item.title}</span>
              </span>
              <span className="flex items-center gap-1">
                {item.status.pill ? (
                  <span
                    className={`rounded-md px-2 py-0.5 text-xs font-semibold leading-none ${badgeToneCls(
                      item.status.tone,
                      isDark,
                    )}`}
                  >
                    {item.status.label}
                  </span>
                ) : (
                  <StatusDot
                    tone={item.status.tone}
                    label={item.status.label}
                    isDark={isDark}
                  />
                )}
                <ArrowUpRight
                  className={`h-3.5 w-3.5 opacity-0 transition-opacity group-hover:opacity-70 ${textMuted}`}
                />
              </span>
            </div>
            <div
              className={`mt-2.5 truncate text-[19px] font-semibold tracking-[-0.02em] tabular-nums ${
                item.mono ? "font-mono text-[18px]" : ""
              }`}
            >
              {item.value}
            </div>
            <div className={`mt-1 truncate text-xs tabular-nums ${textMuted}`}>
              {item.sub}
            </div>
            {item.barRatio !== undefined && (
              <div
                className={`mt-2.5 h-[3px] w-full overflow-hidden rounded-full ${
                  isDark ? "bg-white/[0.07]" : "bg-zinc-200/75"
                }`}
              >
                <div
                  className={`h-full rounded-full ${
                    isDark ? "bg-[#5A84EB]" : "bg-[#3A62C4]"
                  }`}
                  style={{ width: `${Math.max(6, item.barRatio)}%` }}
                />
              </div>
            )}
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
    <div
      className={`group px-4 py-3.5 transition-colors ${
        isDark ? "hover:bg-white/[0.02]" : "hover:bg-zinc-50/70"
      }`}
    >
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            {tier === "optional" ? (
              <StatusDot
                tone="neutral"
                label="可选优化"
                isDark={isDark}
              />
            ) : (
              <span
                className={`shrink-0 rounded-md px-2 py-0.5 text-xs font-semibold leading-none ${sev.cls}`}
              >
                {sev.label}
              </span>
            )}
            <span className="truncate text-sm font-semibold">
              {maskPublicIp(maskPath(finding.title, privacyMask), privacyMask)}
            </span>
          </div>
          <div className={`mt-1 text-xs leading-relaxed ${textSecondary}`}>
            {impactText}
          </div>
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
            className={`rounded-lg px-2 py-1 text-xs font-medium transition ${
              isDark
                ? "text-zinc-300 hover:bg-white/[0.06] hover:text-zinc-100"
                : "text-zinc-600 hover:bg-zinc-900/[0.05] hover:text-zinc-950"
            }`}
          >
            忽略
          </button>
          <button
            type="button"
            onClick={onToggle}
            className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-medium transition ${
              isDark
                ? "text-zinc-300 hover:bg-white/[0.06] hover:text-zinc-100"
                : "text-zinc-600 hover:bg-zinc-900/[0.05] hover:text-zinc-950"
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
