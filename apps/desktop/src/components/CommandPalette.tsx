import React, { useEffect, useMemo, useRef, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Cpu,
  Eye,
  EyeOff,
  Globe,
  HardDrive,
  History,
  ListChecks,
  Moon,
  Plug,
  Puzzle,
  RefreshCw,
  Search,
  Settings,
  Sparkles,
  Stethoscope,
  Sun,
  Terminal,
} from "lucide-react";
import type { Finding, FullScanReport } from "../types";
import { maskPath, maskPublicIp } from "../utils";

export type PalettePageId =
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

interface PaletteItem {
  id: string;
  group: "快捷操作" | "页面导航" | "待处理与问题" | "AI 工具" | "MCP 与 Skills";
  label: string;
  subtitle?: string;
  keywords?: string;
  shortcut?: string;
  icon: React.ComponentType<{ className?: string }>;
  tone?: "danger" | "warn" | "ok" | "neutral";
  onSelect: () => void;
}

function targetPageForFinding(ruleCode: string): PalettePageId {
  if (ruleCode.startsWith("READINESS_")) return "readiness";
  if (ruleCode.startsWith("NET_")) return "network";
  if (ruleCode.startsWith("PATH_")) return "path_env";
  if (ruleCode.startsWith("PLUGIN_")) return "plugins";
  if (ruleCode.startsWith("MCP_") || ruleCode.startsWith("SKILL_"))
    return "mcp_skills";
  if (ruleCode.startsWith("CACHE_")) return "caches";
  return "tools";
}

export function CommandPalette({
  open,
  onOpenChange,
  isDark,
  privacyMask,
  report,
  activeFindings,
  pageIssueCounts,
  onNavigate,
  onSearchAndNavigate,
  onRescan,
  onToggleTheme,
  onTogglePrivacy,
  onOpenEmergency,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  isDark: boolean;
  privacyMask: boolean;
  report: FullScanReport | null;
  activeFindings: Finding[];
  pageIssueCounts: Partial<Record<PalettePageId, number>>;
  onNavigate: (page: PalettePageId) => void;
  onSearchAndNavigate: (page: PalettePageId, query: string) => void;
  onRescan: () => void;
  onToggleTheme: () => void;
  onTogglePrivacy: () => void;
  onOpenEmergency: () => void;
}) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActiveIndex(0);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  const items = useMemo<PaletteItem[]>(() => {
    const closeAnd = (fn: () => void) => () => {
      onOpenChange(false);
      fn();
    };

    const actions: PaletteItem[] = [
      {
        id: "act-rescan",
        group: "快捷操作",
        label: "重新执行全盘体检",
        subtitle: "刷新本地依赖、网络出口、工具与缓存",
        keywords: "scan refresh rescan 扫描 体检 刷新",
        shortcut: "F5",
        icon: RefreshCw,
        onSelect: closeAnd(onRescan),
      },
      {
        id: "act-emergency",
        group: "快捷操作",
        label: "打开 AI 急诊室",
        subtitle: "生成脱敏排错诊断 Prompt",
        keywords: "ai prompt emergency debug 急诊 排错",
        icon: Stethoscope,
        onSelect: closeAnd(onOpenEmergency),
      },
      {
        id: "act-privacy",
        group: "快捷操作",
        label: privacyMask ? "关闭隐私脱敏模式" : "开启隐私脱敏模式",
        subtitle: "自动遮蔽公网 IP 末段与用户目录路径",
        keywords: "privacy mask ip path 脱敏 隐私 截图",
        icon: privacyMask ? Eye : EyeOff,
        onSelect: closeAnd(onTogglePrivacy),
      },
      {
        id: "act-theme",
        group: "快捷操作",
        label: isDark ? "切换为浅色外观" : "切换为深色外观",
        subtitle: "即时切换工作台明暗主题",
        keywords: "theme dark light 主题 浅色 深色 外观",
        icon: isDark ? Sun : Moon,
        onSelect: closeAnd(onToggleTheme),
      },
    ];

    const navRaw: Array<PaletteItem & { pageId: PalettePageId }> = [
      { id: "nav-overview", pageId: "overview", group: "页面导航", label: "概览", subtitle: "健康状态与优先关注清单", keywords: "overview home 首页", icon: Activity, onSelect: closeAnd(() => onNavigate("overview")) },
      { id: "nav-readiness", pageId: "readiness", group: "页面导航", label: "运行依赖", subtitle: "Agent 就绪状态与运行环境策略", keywords: "readiness node git python powershell", icon: ListChecks, onSelect: closeAnd(() => onNavigate("readiness")) },
      { id: "nav-network", pageId: "network", group: "页面导航", label: "网络诊断", subtitle: "出口对比、防泄露与 Agent 连通实测", keywords: "network proxy tun ip dns webrtc 代理", icon: Globe, onSelect: closeAnd(() => onNavigate("network")) },
      { id: "nav-path", pageId: "path_env", group: "页面导航", label: "环境变量", subtitle: "PATH 去重清理与命令遮蔽雷达", keywords: "path env shadow registry 环境变量", icon: Terminal, onSelect: closeAnd(() => onNavigate("path_env")) },
      { id: "nav-tools", pageId: "tools", group: "页面导航", label: "AI 工具", subtitle: "已安装工具、版本与进程监控", keywords: "tools agents process", icon: Cpu, onSelect: closeAnd(() => onNavigate("tools")) },
      { id: "nav-mcp", pageId: "mcp_skills", group: "页面导航", label: "MCP / Skills", subtitle: "MCP Server 跨端分发与 Skills 共享库", keywords: "mcp skills sync junction", icon: Plug, onSelect: closeAnd(() => onNavigate("mcp_skills")) },
      { id: "nav-plugins", pageId: "plugins", group: "页面导航", label: "插件管理", subtitle: "Agent 扩展插件与配置健康", keywords: "plugins extensions 插件", icon: Puzzle, onSelect: closeAnd(() => onNavigate("plugins")) },
      { id: "nav-caches", pageId: "caches", group: "页面导航", label: "缓存清理", subtitle: "安全释放缓存与回收站清理", keywords: "cache clean storage 空间 清理", icon: HardDrive, onSelect: closeAnd(() => onNavigate("caches")) },
      { id: "nav-snapshots", pageId: "snapshots", group: "页面导航", label: "快照回滚", subtitle: "写前备份历史与一键还原", keywords: "snapshots rollback backup 快照 回滚", icon: History, onSelect: closeAnd(() => onNavigate("snapshots")) },
      { id: "nav-settings", pageId: "settings", group: "页面导航", label: "设置", subtitle: "网络源、规则管理与诊断模型", keywords: "settings config preferences 设置", icon: Settings, onSelect: closeAnd(() => onNavigate("settings")) },
    ];
    const navs: PaletteItem[] = navRaw.map(({ pageId, ...item }) => {
      const cnt = pageIssueCounts[pageId] ?? 0;
      return cnt > 0
        ? { ...item, shortcut: `${cnt} 项待处理`, tone: "warn" }
        : item;
    });

    const findingItems: PaletteItem[] = activeFindings.slice(0, 12).map((f) => ({
      id: `finding-${f.id}`,
      group: "待处理与问题",
      label: maskPublicIp(maskPath(f.title, privacyMask), privacyMask),
      subtitle: `${f.rule_code}${f.affected_tools.length > 0 ? ` · ${f.affected_tools.join(" / ")}` : ""}`,
      keywords: `${f.rule_code} ${f.explanation} ${f.affected_tools.join(" ")}`,
      icon: AlertTriangle,
      tone: f.severity === "Blocker" ? "danger" : f.severity === "Warning" ? "warn" : "neutral",
      onSelect: closeAnd(() => onNavigate(targetPageForFinding(f.rule_code))),
    }));

    const toolItems: PaletteItem[] = (report?.snapshot.tools ?? []).map((t) => ({
      id: `tool-${t.tool_id}`,
      group: "AI 工具",
      label: t.display_name,
      subtitle: [t.version ? `v${t.version}` : null, t.install_source, t.run_state === "Running" ? "运行中" : null]
        .filter(Boolean)
        .join(" · "),
      keywords: `${t.tool_id} ${t.category} ${t.executable_path ?? ""}`,
      icon: Cpu,
      tone: t.run_state === "Running" ? "ok" : "neutral",
      onSelect: closeAnd(() => onSearchAndNavigate("tools", t.display_name)),
    }));

    const mcpSeen = new Set<string>();
    const mcpItems: PaletteItem[] = [];
    for (const m of report?.mcp_skill_report.mcp_servers ?? []) {
      if (mcpSeen.has(m.server_name)) continue;
      mcpSeen.add(m.server_name);
      mcpItems.push({
        id: `mcp-${m.server_name}`,
        group: "MCP 与 Skills",
        label: m.server_name,
        subtitle: `MCP · ${maskPath(m.command_or_url, privacyMask)}`,
        keywords: `mcp ${m.agent_name} ${m.command_or_url}`,
        icon: Plug,
        tone: m.status === "Healthy" ? "ok" : "warn",
        onSelect: closeAnd(() => onSearchAndNavigate("mcp_skills", m.server_name)),
      });
    }

    const skillSeen = new Set<string>();
    const skillItems: PaletteItem[] = [];
    for (const s of report?.mcp_skill_report.skills ?? []) {
      if (skillSeen.has(s.skill_name)) continue;
      skillSeen.add(s.skill_name);
      skillItems.push({
        id: `skill-${s.skill_name}`,
        group: "MCP 与 Skills",
        label: s.skill_name,
        subtitle: `Skill · ${s.agent_name}`,
        keywords: `skill ${s.agent_name} ${s.content_sha256 ?? ""}`,
        icon: Sparkles,
        tone: "neutral",
        onSelect: closeAnd(() => onSearchAndNavigate("mcp_skills", s.skill_name)),
      });
    }

    return [
      ...actions,
      ...navs,
      ...findingItems,
      ...toolItems,
      ...mcpItems,
      ...skillItems,
    ];
  }, [
    activeFindings,
    isDark,
    onNavigate,
    onOpenChange,
    onOpenEmergency,
    onRescan,
    onSearchAndNavigate,
    onTogglePrivacy,
    onToggleTheme,
    pageIssueCounts,
    privacyMask,
    report,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) {
      // 未输入时优先展示快捷操作 + 页面导航 + 最多 4 条问题，避免面板过长
      return items.filter(
        (it) =>
          it.group === "快捷操作" ||
          it.group === "页面导航" ||
          it.group === "待处理与问题",
      );
    }
    return items.filter((it) => {
      const hay = `${it.label} ${it.subtitle ?? ""} ${it.keywords ?? ""} ${it.group}`.toLowerCase();
      return hay.includes(q);
    });
  }, [items, query]);

  const grouped = useMemo(() => {
    const order: PaletteItem["group"][] = [
      "待处理与问题",
      "快捷操作",
      "页面导航",
      "AI 工具",
      "MCP 与 Skills",
    ];
    const map = new Map<PaletteItem["group"], PaletteItem[]>();
    for (const it of filtered) {
      const arr = map.get(it.group) ?? [];
      arr.push(it);
      map.set(it.group, arr);
    }
    // 未输入时把快捷操作和页面导航放前面；输入搜索时优先把问题/工具/MCP 提上来
    const effectiveOrder: PaletteItem["group"][] = query.trim()
      ? order
      : ["快捷操作", "页面导航", "待处理与问题", "AI 工具", "MCP 与 Skills"];
    return effectiveOrder
      .filter((g) => (map.get(g)?.length ?? 0) > 0)
      .map((g) => ({ group: g, items: map.get(g)! }));
  }, [filtered, query]);

  const flatOrdered = useMemo(
    () => grouped.flatMap((g) => g.items),
    [grouped],
  );

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    const el = listRef.current?.querySelector<HTMLElement>(
      `[data-palette-idx="${activeIndex}"]`,
    );
    el?.scrollIntoView({ block: "nearest" });
  }, [activeIndex]);

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIndex((prev) =>
        flatOrdered.length === 0 ? 0 : (prev + 1) % flatOrdered.length,
      );
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIndex((prev) =>
        flatOrdered.length === 0
          ? 0
          : (prev - 1 + flatOrdered.length) % flatOrdered.length,
      );
    } else if (e.key === "Enter") {
      e.preventDefault();
      flatOrdered[activeIndex]?.onSelect();
    }
  };

  let runningIdx = -1;

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="ep-overlay-animate fixed inset-0 z-50 bg-black/45 backdrop-blur-[2px]" />
        <Dialog.Content
          aria-describedby={undefined}
          onKeyDown={handleKeyDown}
          className={`ep-dialog-animate fixed top-[42%] left-1/2 z-50 flex max-h-[70vh] w-[min(600px,calc(100%-2.5rem))] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-xl border outline-none ${
            isDark
              ? "border-white/[0.11] bg-[#15181F] text-zinc-100 shadow-[0_28px_60px_-12px_rgba(0,0,0,0.7),inset_0_1px_0_rgba(255,255,255,0.06)]"
              : "border-zinc-200/90 bg-white text-zinc-950 shadow-[0_24px_56px_-12px_rgba(15,23,42,0.24)]"
          }`}
        >
          <Dialog.Title className="sr-only">全局命令与搜索面板</Dialog.Title>

          {/* 顶部输入区 */}
          <div
            className={`flex items-center gap-2.5 border-b px-4 py-3 ${
              isDark ? "border-white/[0.07]" : "border-zinc-200/80"
            }`}
          >
            <Search
              className={`h-4 w-4 shrink-0 ${
                isDark ? "text-zinc-400" : "text-zinc-500"
              }`}
            />
            <input
              ref={inputRef}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="搜索页面、AI 工具、MCP、Skill、问题，或执行操作..."
              className={`min-w-0 flex-1 bg-transparent text-sm outline-none ${
                isDark
                  ? "text-zinc-100 placeholder:text-zinc-500"
                  : "text-zinc-900 placeholder:text-zinc-400"
              }`}
            />
            {query.trim().length > 0 && (
              <button
                type="button"
                onClick={() => setQuery("")}
                className={`rounded px-1.5 py-0.5 text-xs font-medium ${
                  isDark
                    ? "bg-white/[0.06] text-zinc-400 hover:text-zinc-200"
                    : "bg-zinc-100 text-zinc-500 hover:text-zinc-800"
                }`}
              >
                清空
              </button>
            )}
            <kbd
              className={`rounded px-1.5 py-0.5 font-mono text-xs ${
                isDark
                  ? "bg-white/[0.06] text-zinc-400"
                  : "bg-zinc-100 text-zinc-500"
              }`}
            >
              Esc
            </kbd>
          </div>

          {/* 结果列表 */}
          <div ref={listRef} className="min-h-0 flex-1 overflow-y-auto p-2">
            {grouped.length === 0 ? (
              <div
                className={`py-10 text-center text-xs ${
                  isDark ? "text-zinc-500" : "text-zinc-400"
                }`}
              >
                没有匹配「{query}」的页面、工具或指令
              </div>
            ) : (
              grouped.map((section) => (
                <div key={section.group} className="mb-2 last:mb-0">
                  <div
                    className={`px-2.5 py-1 text-xs font-semibold ${
                      isDark ? "text-zinc-400" : "text-zinc-500"
                    }`}
                  >
                    {section.group}
                  </div>
                  <div className="space-y-0.5">
                    {section.items.map((item) => {
                      runningIdx += 1;
                      const idx = runningIdx;
                      const active = idx === activeIndex;
                      const Icon = item.icon;
                      const iconColor =
                        item.tone === "danger"
                          ? isDark
                            ? "text-rose-400"
                            : "text-rose-600"
                          : item.tone === "warn"
                            ? isDark
                              ? "text-amber-400"
                              : "text-amber-600"
                            : item.tone === "ok"
                              ? isDark
                                ? "text-[#34D4A7]"
                                : "text-[#1F9E78]"
                              : active
                                ? isDark
                                  ? "text-[#7AA0F5]"
                                  : "text-[#3A62C4]"
                                : isDark
                                  ? "text-zinc-400"
                                  : "text-zinc-500";

                      return (
                        <button
                          key={item.id}
                          type="button"
                          data-palette-idx={idx}
                          onMouseEnter={() => setActiveIndex(idx)}
                          onClick={item.onSelect}
                          className={`flex w-full items-center justify-between gap-3 rounded-lg px-2.5 py-2 text-left transition ${
                            active
                              ? isDark
                                ? "bg-white/[0.08] text-zinc-100"
                                : "bg-[#EFF3FB] text-zinc-950"
                              : isDark
                                ? "text-zinc-300"
                                : "text-zinc-700"
                          }`}
                        >
                          <div className="flex min-w-0 flex-1 items-center gap-2.5">
                            <Icon className={`h-4 w-4 shrink-0 ${iconColor}`} />
                            <div className="min-w-0 flex-1">
                              <div className="truncate text-sm font-semibold">
                                {item.label}
                              </div>
                              {item.subtitle && (
                                <div
                                  className={`truncate text-xs ${
                                    isDark ? "text-zinc-400" : "text-zinc-600"
                                  }`}
                                >
                                  {item.subtitle}
                                </div>
                              )}
                            </div>
                          </div>
                          {item.shortcut ? (
                            <span
                              className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-xs ${
                                item.tone === "warn"
                                  ? isDark
                                    ? "bg-amber-400/12 text-amber-300"
                                    : "bg-amber-500/10 text-amber-800"
                                  : isDark
                                    ? "bg-white/[0.06] text-zinc-400"
                                    : "bg-zinc-100 text-zinc-500"
                              }`}
                            >
                              {item.shortcut}
                            </span>
                          ) : active ? (
                            <ArrowRight
                              className={`h-3.5 w-3.5 shrink-0 ${
                                isDark ? "text-zinc-400" : "text-[#3A62C4]"
                              }`}
                            />
                          ) : null}
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))
            )}
          </div>

          {/* 底部键盘引导条 */}
          <div
            className={`flex items-center justify-between border-t px-4 py-2 text-xs ${
              isDark
                ? "border-white/[0.07] bg-[#111318] text-zinc-400"
                : "border-zinc-200/75 bg-[#F7F8FA] text-zinc-600"
            }`}
          >
            <div className="flex items-center gap-3">
              <span>↑↓ 选择</span>
              <span>↵ 执行 / 跳转</span>
              <span>Esc 关闭</span>
            </div>
            <span className="tabular-nums">{flatOrdered.length} 项可用</span>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
