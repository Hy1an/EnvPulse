import { Fragment, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  FolderOpen,
  Layers,
  Link2,
  Package,
  Power,
  Trash2,
} from "lucide-react";
import { BrandIcon } from "../components/BrandIcon";
import {
  AppCollapsible,
  AppModal,
  AppTooltip,
  filterTabCls,
  iconBoxCls,
  NoticeBanner,
  SegmentedBar,
} from "../components/Visuals";
import type {
  ProcessUsage,
  SupportLevel,
  TerminateProcessReport,
  ToolInstance,
  ToolRunState,
} from "../types";
import { formatBytes, maskPath } from "../utils";

type CategoryFilter = "all" | "ai" | "network" | "runtime";

const PALETTE_COLORS = [
  "#10B981",
  "#0EA5E9",
  "#8B5CF6",
  "#F59E0B",
  "#EC4899",
  "#14B8A6",
  "#F97316",
  "#6366F1",
  "#84CC16",
  "#E11D48",
  "#06B6D4",
  "#A855F7",
];

export function ToolsPage({
  tools,
  privacyMask,
  onAfterTerminate,
  onNavigatePage,
  isDark,
  cardCls,
  subtleCls,
  ghostBtnCls,
  primaryBtnCls,
  textSecondary,
  textMuted,
}: {
  tools: ToolInstance[];
  privacyMask: boolean;
  onAfterTerminate: () => Promise<void>;
  onNavigatePage?: (page: "mcp_skills" | "plugins" | "caches") => void;
  isDark: boolean;
  cardCls: string;
  subtleCls: string;
  ghostBtnCls: string;
  primaryBtnCls: string;
  textSecondary: string;
  textMuted: string;
}) {
  const [filter, setFilter] = useState<CategoryFilter>("all");
  const [hoveredToolId, setHoveredToolId] = useState<string | null>(null);
  const [expandedProcs, setExpandedProcs] = useState<Set<string>>(
    () => new Set(),
  );
  const [killTarget, setKillTarget] = useState<{
    pid: number;
    name: string;
    cmd: string;
    startTime: number | null;
    hasChildren: boolean;
  } | null>(null);
  const [includeChildren, setIncludeChildren] = useState(true);
  const [killing, setKilling] = useState(false);
  const [killNotice, setKillNotice] = useState<string | null>(null);

  const handleConfirmKill = async () => {
    if (!killTarget || killing) return;
    setKilling(true);
    setKillNotice(null);
    try {
      const res = await invoke<TerminateProcessReport>("terminate_process_cmd", {
        pid: killTarget.pid,
        expectedName: killTarget.name,
        expectedStartTime: killTarget.startTime,
        includeChildren: killTarget.hasChildren && includeChildren,
      });
      setKillNotice(res.message);
      setKillTarget(null);
      await onAfterTerminate();
    } catch (e) {
      setKillNotice(`终止失败：${String(e)}`);
      setKillTarget(null);
    } finally {
      setKilling(false);
    }
  };

  const toggleProcTree = (toolId: string) => {
    setExpandedProcs((prev) => {
      const next = new Set(prev);
      if (next.has(toolId)) next.delete(toolId);
      else next.add(toolId);
      return next;
    });
  };

  const visibleTools = tools
    .filter((t) => {
      if (filter === "all") return true;
      if (filter === "ai")
        return ["ai_coding", "ai_agent", "local_model", "shared_asset"].includes(
          t.category,
        );
      if (filter === "network")
        return ["ai_gateway", "network_tool"].includes(t.category);
      return t.category === "runtime";
    })
    .sort((a, b) => {
      const rank = (s: ToolRunState) =>
        s === "Running" ? 0 : s === "Installed" ? 1 : 2;
      const ra = rank(a.run_state);
      const rb = rank(b.run_state);
      if (ra !== rb) return ra - rb;
      const memA = a.processes.reduce((s, p) => s + p.memory_bytes, 0);
      const memB = b.processes.reduce((s, p) => s + p.memory_bytes, 0);
      return memB - memA;
    });

  const toolMems = tools
    .map((t, idx) => ({
      tool_id: t.tool_id,
      display_name: t.display_name,
      mem: t.processes.reduce((s, p) => s + p.memory_bytes, 0),
      color: PALETTE_COLORS[idx % PALETTE_COLORS.length],
    }))
    .filter((m) => m.mem > 0)
    .sort((a, b) => b.mem - a.mem);

  const totalGlobalMem = toolMems.reduce((s, m) => s + m.mem, 0);
  const maxMem = Math.max(1, ...toolMems.map((m) => m.mem));

  return (
    <div className="space-y-4">
      {/* 全局内存多色堆叠汇总条（悬停高亮各工具占比） */}
      <div className={`${cardCls} p-4`}>
        <div className="mb-2.5 flex items-center justify-between text-xs">
          <span className="text-[15px] font-semibold">
            全局活跃内存占用分布
          </span>
          <span className="font-semibold tabular-nums">
            总计 {formatBytes(totalGlobalMem)}
          </span>
        </div>
        <SegmentedBar
          isDark={isDark}
          heightClass="h-3"
          hoveredKey={hoveredToolId}
          segments={toolMems.map((m) => ({
            key: m.tool_id,
            value: m.mem,
            color: m.color,
            label: `${m.display_name}: ${formatBytes(m.mem)}`,
          }))}
        />
        <div className="mt-2.5 flex flex-wrap items-center gap-3 text-xs">
          {toolMems.map((m) => {
            const pct =
              totalGlobalMem > 0
                ? Math.round((m.mem / totalGlobalMem) * 100)
                : 0;
            return (
              <span
                key={m.tool_id}
                onMouseEnter={() => setHoveredToolId(m.tool_id)}
                onMouseLeave={() => setHoveredToolId(null)}
                className={`flex cursor-default items-center gap-1.5 rounded px-1.5 py-0.5 tabular-nums transition ${
                  hoveredToolId === m.tool_id
                    ? subtleCls
                    : textSecondary
                }`}
              >
                <span
                  className="h-2.5 w-2.5 shrink-0 rounded-full"
                  style={{ backgroundColor: m.color }}
                />
                <span className="font-semibold">{m.display_name}</span>
                <span className={textMuted}>
                  {formatBytes(m.mem)} ({pct}%)
                </span>
              </span>
            );
          })}
        </div>
      </div>

      {/* 分类筛选标签 */}
      <div className="flex flex-wrap items-center gap-2">
        {(
          [
            { id: "all", label: `全部 (${tools.length})` },
            {
              id: "ai",
              label: `Agent (${
                tools.filter((t) =>
                  ["ai_coding", "ai_agent", "local_model", "shared_asset"].includes(
                    t.category,
                  ),
                ).length
              })`,
            },
            {
              id: "network",
              label: `代理网关 (${
                tools.filter((t) =>
                  ["ai_gateway", "network_tool"].includes(t.category),
                ).length
              })`,
            },
            {
              id: "runtime",
              label: `基础环境 (${
                tools.filter((t) => t.category === "runtime").length
              })`,
            },
          ] as const
        ).map((tab) => {
          const active = filter === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-semibold tabular-nums transition ${filterTabCls(active, isDark)}`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {killNotice && (
        <NoticeBanner
          tone="neutral"
          isDark={isDark}
          onClose={() => setKillNotice(null)}
        >
          {killNotice}
        </NoticeBanner>
      )}

      {/* 工具卡片网格 */}
      {visibleTools.length === 0 ? (
        <div className={`${cardCls} p-8 text-center text-xs ${textMuted}`}>
          当前分类或搜索条件下未找到匹配的工具。
        </div>
      ) : (
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {visibleTools.map((tool) => {
          const catMap: Record<string, { label: string; cls: string }> = {
            ai_coding: {
              label: "AI 编程助手",
              cls: isDark
                ? "bg-[#5A84EB]/15 text-[#9BB8F7]"
                : "bg-[#3A62C4]/10 text-[#2E50A6]",
            },
            ai_agent: {
              label: "AI 智能体",
              cls: isDark
                ? "bg-[#5A84EB]/15 text-[#9BB8F7]"
                : "bg-[#3A62C4]/10 text-[#2E50A6]",
            },
            ai_gateway: {
              label: "模型网关",
              cls: isDark
                ? "bg-[#30CCA4]/14 text-[#73DEC0]"
                : "bg-[#1F9E78]/10 text-[#187A5C]",
            },
            local_model: {
              label: "本地推理",
              cls: `${subtleCls} ${textSecondary}`,
            },
            network_tool: {
              label: "网络代理",
              cls: isDark
                ? "bg-[#30CCA4]/14 text-[#73DEC0]"
                : "bg-[#1F9E78]/10 text-[#187A5C]",
            },
            runtime: {
              label: "基础环境",
              cls: `${subtleCls} ${textMuted}`,
            },
            shared_asset: {
              label: "共享目录",
              cls: `${subtleCls} ${textMuted}`,
            },
          };
          const catInfo = catMap[tool.category] ?? {
            label: tool.category || "工具",
            cls: `${subtleCls} ${textMuted}`,
          };

          const supLabel: Record<SupportLevel, string> = {
            Full: "完整管理",
            Basic: "基础管理",
            Discovery: "只读识别",
          };
          const runDot: Record<ToolRunState, { label: string; color: string }> =
            {
              Running: { label: "运行中", color: "bg-emerald-400" },
              Installed: { label: "已安装", color: "bg-zinc-400" },
              OrphanResidue: { label: "配置残留", color: "bg-amber-400" },
            };

          const cBytes = tool.disk_usage.core_bytes;
          const sBytes = tool.disk_usage.safe_cache_bytes;
          const pBytes = tool.disk_usage.protected_data_bytes;
          const diskTotal = cBytes + sBytes + pBytes;
          const totalMem = tool.processes.reduce(
            (s, p) => s + p.memory_bytes,
            0,
          );
          const memPct =
            totalMem > 0 ? Math.max(4, (totalMem / maxMem) * 100) : 0;

          const pidSet = new Set(tool.processes.map((p) => p.pid));
          const childrenByPpid = new Map<number, ProcessUsage[]>();
          const roots: ProcessUsage[] = [];
          for (const proc of tool.processes) {
            if (proc.ppid && pidSet.has(proc.ppid) && proc.ppid !== proc.pid) {
              const arr = childrenByPpid.get(proc.ppid) ?? [];
              arr.push(proc);
              childrenByPpid.set(proc.ppid, arr);
            } else {
              roots.push(proc);
            }
          }
          const procOpen = expandedProcs.has(tool.tool_id);

          return (
            <div key={tool.tool_id} className={`${cardCls} p-4`}>
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-start gap-3">
                  {/* 40x40 圆角品牌图标徽标 */}
                  <div
                    className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg ${iconBoxCls(isDark)}`}
                  >
                    <BrandIcon
                      id={tool.tool_id}
                      name={tool.display_name}
                      size={22}
                    />
                  </div>

                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <AppTooltip
                        isDark={isDark}
                        content={`兼容级别：${supLabel[tool.support_level]}`}
                      >
                        <span className="cursor-default text-[15px] font-semibold">
                          {tool.display_name}
                        </span>
                      </AppTooltip>
                      <AppTooltip
                        isDark={isDark}
                        content={
                          tool.run_state === "Running"
                            ? "当前检测到活跃进程正在运行中，支持在下方查看进程树或安全终止。"
                            : tool.run_state === "Installed"
                              ? "已检测到可执行程序或软件安装，当前无运行中进程。"
                              : "仅在本地检测到该软件的配置或缓存目录，未在 PATH 或运行进程中发现本体（可能是绿色版、已卸载软件残留，或仅用于跨工具共享配置）。"
                        }
                      >
                        <span
                          className={`flex cursor-help items-center gap-1.5 text-xs ${textSecondary}`}
                        >
                          <span
                            className={`h-2 w-2 rounded-full ${runDot[tool.run_state].color}`}
                          />
                          {runDot[tool.run_state].label}
                        </span>
                      </AppTooltip>
                    </div>
                    <div className={`mt-1 text-xs ${textMuted}`}>
                      {catInfo.label} · 版本：{tool.version ?? "-"} · 来源：
                      {tool.install_source ?? "-"}
                    </div>
                  </div>
                </div>

                {tool.config_dir && (
                  <button
                    type="button"
                    onClick={() => revealItemInDir(tool.config_dir!)}
                    className={`inline-flex shrink-0 items-center gap-1 rounded-lg px-2 py-1 text-xs font-semibold ${ghostBtnCls}`}
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                    <span>目录</span>
                  </button>
                )}
              </div>

              <div className={`mt-3 space-y-2 rounded-lg p-3 text-xs ${subtleCls}`}>
                <div className="flex items-center gap-2.5">
                  <span className={`w-14 shrink-0 text-xs ${textMuted}`}>
                    磁盘占用
                  </span>
                  <div className="flex-1">
                    <SegmentedBar
                      isDark={isDark}
                      heightClass="h-1.5"
                      segments={[
                        { value: cBytes, color: "#A1A1AA", label: "本体/配置" },
                        { value: sBytes, color: "#34D399", label: "可清缓存" },
                        { value: pBytes, color: "#FBBF24", label: "数据/模型" },
                      ]}
                    />
                  </div>
                  <span className="w-16 shrink-0 text-right font-semibold tabular-nums">
                    {formatBytes(diskTotal)}
                  </span>
                </div>

                <div className="flex items-center gap-2.5">
                  <span className={`w-14 shrink-0 text-xs ${textMuted}`}>
                    内存占用
                  </span>
                  <div
                    className={`h-1.5 flex-1 overflow-hidden rounded-full ${
                      isDark ? "bg-[#15181E]" : "bg-zinc-200"
                    }`}
                  >
                    <div
                      className="h-full rounded-full bg-emerald-400"
                      style={{ width: `${memPct}%` }}
                    />
                  </div>
                  <span
                    className={`w-16 shrink-0 text-right font-semibold tabular-nums ${
                      totalMem > 0 ? "" : textMuted
                    }`}
                  >
                    {formatBytes(totalMem)}
                  </span>
                </div>

                <div
                  className={`flex items-center gap-3 text-xs tabular-nums ${textSecondary}`}
                >
                  <span>本体 {formatBytes(cBytes)}</span>
                  <span>缓存 {formatBytes(sBytes)}</span>
                  <span>数据 {formatBytes(pBytes)}</span>
                </div>
              </div>

              {onNavigatePage &&
                (tool.mcp_capable ||
                  tool.skills_capable ||
                  ["claude_code", "opencode", "pi", "deepseek_harness"].includes(
                    tool.tool_id,
                  ) ||
                  sBytes > 0) && (
                  <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                    {tool.mcp_capable && (
                      <button
                        type="button"
                        onClick={() => onNavigatePage("mcp_skills")}
                        className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-semibold transition ${ghostBtnCls}`}
                      >
                        <Link2 className="h-3 w-3" />
                        <span>管理 MCP</span>
                      </button>
                    )}
                    {tool.skills_capable && (
                      <button
                        type="button"
                        onClick={() => onNavigatePage("mcp_skills")}
                        className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-semibold transition ${ghostBtnCls}`}
                      >
                        <Layers className="h-3 w-3" />
                        <span>管理 Skills</span>
                      </button>
                    )}
                    {[
                      "claude_code",
                      "opencode",
                      "pi",
                      "deepseek_harness",
                    ].includes(tool.tool_id) && (
                      <button
                        type="button"
                        onClick={() => onNavigatePage("plugins")}
                        className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-semibold transition ${ghostBtnCls}`}
                      >
                        <Package className="h-3 w-3" />
                        <span>管理插件</span>
                      </button>
                    )}
                    {sBytes > 0 && (
                      <button
                        type="button"
                        onClick={() => onNavigatePage("caches")}
                        className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-semibold transition ${ghostBtnCls}`}
                      >
                        <Trash2 className="h-3 w-3" />
                        <span>清理缓存</span>
                      </button>
                    )}
                  </div>
                )}

              {tool.processes.length > 0 && (
                <div
                  className={`mt-2.5 rounded-lg border text-xs ${
                    isDark
                      ? "border-white/[0.06] bg-[#09090B]"
                      : "border-zinc-200/70 bg-zinc-50"
                  }`}
                >
                  <AppCollapsible
                    open={procOpen}
                    onOpenChange={() => toggleProcTree(tool.tool_id)}
                    trigger={
                      <button
                        type="button"
                        className={`flex w-full items-center justify-between px-3 py-2 text-left transition ${
                          isDark ? "hover:bg-white/[0.03]" : "hover:bg-zinc-100/80"
                        }`}
                      >
                        <span className="flex items-center gap-1.5 font-semibold">
                          {procOpen ? (
                            <ChevronDown className="h-3.5 w-3.5 text-zinc-400" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5 text-zinc-400" />
                          )}
                          <span>活跃进程 ({tool.processes.length})</span>
                        </span>
                        <span className={`tabular-nums ${textSecondary}`}>
                          {formatBytes(totalMem)} · {supLabel[tool.support_level]}
                        </span>
                      </button>
                    }
                  >
                    <div className="space-y-1 border-t border-inherit px-3 py-2">
                      {(() => {
                        const countDescendants = (
                          pid: number,
                          visited: Set<number>,
                        ): number => {
                          if (visited.has(pid)) return 0;
                          const nextVisited = new Set(visited);
                          nextVisited.add(pid);
                          const kids = childrenByPpid.get(pid) ?? [];
                          let total = 0;
                          for (const kid of kids) {
                            if (!nextVisited.has(kid.pid)) {
                              total += 1 + countDescendants(kid.pid, nextVisited);
                            }
                          }
                          return total;
                        };

                        const renderNode = (
                          proc: ProcessUsage,
                          depth: number,
                          ancestors: Set<number>,
                        ) => {
                          if (ancestors.has(proc.pid)) return null;
                          const nextAncestors = new Set(ancestors);
                          nextAncestors.add(proc.pid);
                          const kids = (childrenByPpid.get(proc.pid) ?? []).filter(
                            (k) => !nextAncestors.has(k.pid),
                          );
                          const hasDescendants =
                            countDescendants(proc.pid, ancestors) > 0;
                          return (
                            <Fragment key={proc.pid}>
                              <div
                                className={`group relative flex items-center justify-between gap-2 rounded px-1 py-0.5 ${
                                  isDark
                                    ? "hover:bg-white/[0.04]"
                                    : "hover:bg-zinc-200/60"
                                }`}
                              >
                                {depth > 0 && (
                                  <span
                                    className={`absolute -left-3 top-1/2 h-px w-2.5 ${
                                      isDark ? "bg-zinc-700" : "bg-zinc-300"
                                    }`}
                                  />
                                )}
                                <AppTooltip
                                  isDark={isDark}
                                  content={
                                    proc.cmd
                                      ? `命令行: ${maskPath(proc.cmd, privacyMask)}`
                                      : `${proc.name} (PID ${proc.pid})`
                                  }
                                >
                                  <span className="flex min-w-0 items-center gap-1.5 truncate">
                                    {depth === 0 && (
                                      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" />
                                    )}
                                    <span
                                      className={
                                        depth === 0
                                          ? "font-semibold"
                                          : textSecondary
                                      }
                                    >
                                      {proc.name}
                                    </span>
                                    {proc.is_mcp_child && (
                                      <span
                                        className={`rounded px-1 text-[12px] font-semibold ${
                                          isDark
                                            ? "bg-white/[0.06] text-zinc-300"
                                            : "bg-zinc-200 text-zinc-700"
                                        }`}
                                      >
                                        MCP 子进程
                                      </span>
                                    )}
                                    <span
                                      className={`tabular-nums ${textMuted}`}
                                    >
                                      PID {proc.pid}
                                    </span>
                                  </span>
                                </AppTooltip>
                                <div className="flex shrink-0 items-center gap-2">
                                  <span
                                    className={`tabular-nums ${
                                      depth === 0 ? textSecondary : textMuted
                                    }`}
                                  >
                                    {formatBytes(proc.memory_bytes)}
                                  </span>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setIncludeChildren(hasDescendants);
                                      setKillTarget({
                                        pid: proc.pid,
                                        name: proc.name,
                                        cmd: proc.cmd || "",
                                        startTime: proc.start_time ?? null,
                                        hasChildren: hasDescendants,
                                      });
                                    }}
                                    className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-semibold opacity-70 transition group-hover:opacity-100 ${
                                      isDark
                                        ? "text-rose-300 hover:bg-rose-400/15"
                                        : "text-rose-600 hover:bg-rose-500/10"
                                    }`}
                                    title={`结束进程 ${proc.name} (PID ${proc.pid})`}
                                  >
                                    <Power className="h-3 w-3" />
                                    <span>结束</span>
                                  </button>
                                </div>
                              </div>
                              {kids.length > 0 && (
                                <div
                                  className={`ml-2 mt-0.5 space-y-0.5 border-l pl-3 ${
                                    isDark ? "border-zinc-700" : "border-zinc-300"
                                  }`}
                                >
                                  {kids.map((child) =>
                                    renderNode(child, depth + 1, nextAncestors),
                                  )}
                                </div>
                              )}
                            </Fragment>
                          );
                        };

                        return roots
                          .slice(0, 8)
                          .map((root) => renderNode(root, 0, new Set()));
                      })()}
                      {roots.length > 8 && (
                        <div className={`text-xs ${textMuted}`}>
                          ... 另有 {roots.length - 8} 个主进程实例
                        </div>
                      )}
                    </div>
                  </AppCollapsible>
                </div>
              )}
            </div>
          );
        })}
      </div>
      )}

      {/* 结束进程确认弹窗（Radix Dialog） */}
      <AppModal
        open={Boolean(killTarget)}
        onOpenChange={(open) => {
          if (!open && !killing) setKillTarget(null);
        }}
        isDark={isDark}
        maxWidthClass="max-w-md"
      >
        {killTarget && (
          <div className="space-y-4 p-5">
            <div className="flex items-start gap-3">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-red-400/15 text-red-400">
                <AlertTriangle className="h-4.5 w-4.5" />
              </div>
              <div>
                <h3 className="text-[15px] font-semibold">确认强制终止进程</h3>
                <p className={`mt-1 text-xs leading-relaxed ${textSecondary}`}>
                  将校验 PID 与进程名一致后强制终止：{" "}
                  <span className="font-mono font-semibold">
                    {killTarget.name}
                  </span>{" "}
                  (PID{" "}
                  <span className="font-mono font-semibold">
                    {killTarget.pid}
                  </span>
                  )。强制终止可能导致未保存的工作丢失，请确认该进程已挂死或不再需要。
                </p>
              </div>
            </div>

            {killTarget.cmd && (
              <div
                className={`max-h-24 select-text overflow-y-auto rounded-lg border p-2.5 font-mono text-xs break-all ${
                  isDark
                    ? "border-white/[0.07] bg-[#09090B] text-zinc-300"
                    : "border-zinc-200 bg-zinc-50 text-zinc-800"
                }`}
              >
                {maskPath(killTarget.cmd, privacyMask)}
              </div>
            )}

            {killTarget.hasChildren && (
              <label
                className={`flex cursor-pointer items-center gap-2 rounded-lg px-3 py-2 text-xs ${subtleCls}`}
              >
                <input
                  type="checkbox"
                  checked={includeChildren}
                  onChange={(e) => setIncludeChildren(e.target.checked)}
                />
                <span>同时结束其派生子进程树（如挂死的 MCP 子进程）</span>
              </label>
            )}

            <div className="flex justify-end gap-2 text-xs">
              <button
                type="button"
                disabled={killing}
                onClick={() => setKillTarget(null)}
                className={`rounded-lg px-3 py-1.5 font-semibold disabled:opacity-40 ${ghostBtnCls}`}
              >
                取消
              </button>
              <button
                type="button"
                disabled={killing}
                onClick={handleConfirmKill}
                className={`rounded-lg px-3.5 py-1.5 font-semibold disabled:opacity-60 ${primaryBtnCls}`}
              >
                {killing ? "终止中..." : "确认终止"}
              </button>
            </div>
          </div>
        )}
      </AppModal>
    </div>
  );
}
