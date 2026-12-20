import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  ShieldCheck,
  Terminal,
  Wrench,
} from "lucide-react";
import { BrandIcon } from "../components/BrandIcon";
import { DiffPreviewModal } from "../components/DiffPreviewModal";
import {
  AppCollapsible,
  AppTooltip,
  badgeToneCls,
  GlossaryTerm,
  iconBoxCls,
  NoticeBanner,
  StatusDot,
} from "../components/Visuals";
import type {
  AgentReadinessSummary,
  FixPlan,
  FullScanReport,
  RuntimeStatusKind,
  SystemGuardItem,
  SystemGuardStatus,
  VerifyStatus,
} from "../types";
import { maskPath } from "../utils";

function runtimeBadge(status: RuntimeStatusKind, isDark: boolean) {
  switch (status) {
    case "ready":
      return { label: "就绪", cls: badgeToneCls("ok", isDark) };
    case "version_too_low":
      return { label: "版本过低", cls: badgeToneCls("warn", isDark) };
    case "missing":
      return { label: "必需项缺失", cls: badgeToneCls("danger", isDark) };
    case "optional_missing":
      return {
        label: "未安装（暂无需用）",
        cls: badgeToneCls("neutral", isDark),
      };
  }
}

function guardBadge(status: SystemGuardStatus, isDark: boolean) {
  switch (status) {
    case "ok":
      return { label: "正常", cls: badgeToneCls("ok", isDark) };
    case "action_required":
      return { label: "需处理", cls: badgeToneCls("warn", isDark) };
    case "optional":
      return { label: "可选优化", cls: badgeToneCls("neutral", isDark) };
    case "not_applicable":
      return { label: "不适用", cls: badgeToneCls("neutral", isDark) };
  }
}

export function ReadinessPage({
  report,
  ignoredRuleCodes,
  onIgnoreRuleCode,
  onNavigatePage,
  onAfterMutate,
  privacyMask,
  isDark,
  cardCls,
  subtleCls,
  dividerCls,
  ghostBtnCls,
  primaryBtnCls,
  textSecondary,
  textMuted,
}: {
  report: FullScanReport;
  ignoredRuleCodes: string[];
  onIgnoreRuleCode: (code: string) => void;
  onNavigatePage: (page: "network" | "path_env" | "mcp_skills") => void;
  onAfterMutate: () => Promise<void>;
  privacyMask: boolean;
  isDark: boolean;
  cardCls: string;
  subtleCls: string;
  dividerCls: string;
  ghostBtnCls: string;
  primaryBtnCls: string;
  textSecondary: string;
  textMuted: string;
}) {
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [fixingPs, setFixingPs] = useState(false);
  const [notice, setNotice] = useState<{
    tone: "ok" | "danger";
    text: string;
  } | null>(null);
  const [pendingPathAppend, setPendingPathAppend] = useState<{
    plan: FixPlan;
    dirs: string[];
  } | null>(null);
  const [applyingPlan, setApplyingPlan] = useState(false);
  const [verifyRes, setVerifyRes] = useState<VerifyStatus | null>(null);
  const [applyErr, setApplyErr] = useState<string | null>(null);
  const [mcpExpandedManual, setMcpExpandedManual] = useState<boolean | null>(
    null,
  );

  const rd = report.readiness_report ?? {
    runtimes: [],
    system_guards: [],
    mcp_commands: [],
    agent_summaries: [],
  };
  const ignoredSet = new Set(ignoredRuleCodes);

  const copyCommand = async (key: string, cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      setNotice({ tone: "danger", text: "复制命令失败，请手动复制。" });
    }
  };

  const handleFixPsPolicy = async () => {
    if (fixingPs) return;
    setFixingPs(true);
    setNotice(null);
    try {
      const msg = await invoke<string>("apply_ps_exec_policy_cmd");
      setNotice({ tone: "ok", text: msg });
      await onAfterMutate();
    } catch (e) {
      setNotice({ tone: "danger", text: String(e) });
    } finally {
      setFixingPs(false);
    }
  };

  const handlePlanPathAppend = async (dirs: string[]) => {
    const cleanDirs = dirs.map((d) => d.trim()).filter((d) => d.length > 0);
    if (cleanDirs.length === 0) {
      setNotice({
        tone: "danger",
        text: "暂无可自动追加的有效 bin 目录，请检查各运行时安装状态或手工配置 PATH。",
      });
      return;
    }
    setNotice(null);
    setVerifyRes(null);
    setApplyErr(null);
    try {
      const plan = await invoke<FixPlan>("plan_path_append_cmd", {
        dirs: cleanDirs,
      });
      setPendingPathAppend({ plan, dirs: cleanDirs });
    } catch (e) {
      setNotice({ tone: "danger", text: String(e) });
    }
  };

  const handleApplyPathAppend = async () => {
    if (!pendingPathAppend || applyingPlan) return;
    setApplyingPlan(true);
    setApplyErr(null);
    try {
      const res = await invoke<VerifyStatus>("apply_path_append_cmd", {
        planId: pendingPathAppend.plan.plan_id,
        dirs: pendingPathAppend.dirs,
      });
      setVerifyRes(res);
      await onAfterMutate();
    } catch (e) {
      setApplyErr(String(e));
    } finally {
      setApplyingPlan(false);
    }
  };

  const selectedAgent: AgentReadinessSummary | null =
    rd.agent_summaries.find((a) => a.tool_id === selectedAgentId) ??
    rd.agent_summaries.find((a) => a.status !== "ready") ??
    null;

  const missingMcpCmds = rd.mcp_commands.filter((c) => !c.executable);
  const mcpOpen = mcpExpandedManual ?? missingMcpCmds.length > 0;

  const isHighlightedForAgent = (affectedTools: string[]) => {
    if (!selectedAgent) return false;
    return affectedTools.some(
      (t) =>
        t.toLowerCase() === selectedAgent.display_name.toLowerCase() ||
        selectedAgent.reasons.some((r) => r.includes(t)),
    );
  };

  return (
    <div className="space-y-4">
      {notice && (
        <NoticeBanner
          tone={notice.tone}
          isDark={isDark}
          onClose={() => setNotice(null)}
        >
          {notice.text}
        </NoticeBanner>
      )}

      {/* 1. 顶部：Agent 就绪速览条 */}
      <div className={`${cardCls} p-4`}>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-[15px] font-semibold">Agent 运行就绪速览</h3>
            <p className={`mt-0.5 text-xs ${textMuted}`}>
              综合前置运行时、PowerShell 脚本策略、网络出口与登录凭据存在性（绝不读取密钥明文）；点击异常卡片可高亮关联缺项
            </p>
          </div>
          {selectedAgent && !selectedAgent.network_ok && (
            <button
              type="button"
              onClick={() => onNavigatePage("network")}
              className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-semibold ${ghostBtnCls}`}
            >
              <span>前往网络诊断处理</span>
              <ArrowRight className="h-3 w-3" />
            </button>
          )}
        </div>

        {rd.agent_summaries.length === 0 ? (
          <div className={`rounded-lg p-4 text-center text-xs ${subtleCls} ${textMuted}`}>
            尚未发现已安装的 AI 编程或 Agent 工具。
          </div>
        ) : (
          <>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {rd.agent_summaries.map((ag) => {
              const selected = selectedAgent?.tool_id === ag.tool_id;
              const badge =
                ag.status === "service_stopped"
                  ? { label: "未启动", cls: badgeToneCls("warn", isDark) }
                  : ag.status === "ready"
                    ? report.offline_mode
                      ? {
                          label: "本地就绪 · 离线",
                          cls: badgeToneCls("neutral", isDark),
                        }
                      : { label: "就绪", cls: badgeToneCls("ok", isDark) }
                    : ag.status === "blocked"
                      ? { label: "运行受阻", cls: badgeToneCls("danger", isDark) }
                      : { label: "待登录 / 配密钥", cls: badgeToneCls("neutral", isDark) };

              const subtitleText =
                ag.reasons.length > 0
                  ? ag.reasons.join(" · ")
                  : ag.credential_note;

              return (
                <button
                  key={ag.tool_id}
                  type="button"
                  onClick={() =>
                    setSelectedAgentId(
                      selectedAgentId === ag.tool_id ? null : ag.tool_id,
                    )
                  }
                  className={`flex flex-col gap-1.5 rounded-lg border px-3 py-2.5 text-left text-xs transition ${
                    selected
                      ? isDark
                        ? "border-amber-400/40 bg-amber-400/[0.06]"
                        : "border-amber-500/50 bg-amber-50/70"
                      : isDark
                        ? "border-white/[0.07] bg-[#1C2028]/70 hover:border-white/[0.15]"
                        : "border-zinc-200/80 bg-zinc-50/70 hover:border-zinc-300"
                  }`}
                >
                  <div className="flex w-full items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2.5">
                      <div
                        className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg ${iconBoxCls(isDark)}`}
                      >
                        <BrandIcon
                          id={ag.tool_id}
                          name={ag.display_name}
                          size={16}
                        />
                      </div>
                      <span
                        className="truncate text-sm font-semibold"
                        title={ag.display_name}
                      >
                        {ag.display_name}
                      </span>
                    </div>
                    {ag.status === "ready" && !report.offline_mode ? (
                      <StatusDot
                        tone="ok"
                        label={badge.label}
                        isDark={isDark}
                      />
                    ) : (
                      <span
                        className={`shrink-0 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-semibold ${badge.cls}`}
                      >
                        {badge.label}
                      </span>
                    )}
                  </div>
                  <div
                    className={`truncate text-xs leading-snug ${textMuted}`}
                    title={subtitleText}
                  >
                    {subtitleText}
                  </div>
                </button>
              );
            })}
          </div>

          {selectedAgent &&
            selectedAgent.status !== "ready" &&
            (() => {
            const psGuard = rd.system_guards.find(
              (g) =>
                g.id === "ps_execution_policy" &&
                g.status === "action_required",
            );
            const blockedByLocalSvc = selectedAgent.status === "service_stopped";
            const blockedByPs = selectedAgent.reasons.some((r) =>
              r.includes("PowerShell"),
            );
            const blockedByNode = selectedAgent.reasons.some((r) =>
              r.includes("Node.js"),
            );
            const blockedByGitBash = selectedAgent.reasons.some((r) =>
              r.includes("Git Bash"),
            );
            const nodeRt = rd.runtimes.find((r) => r.id === "node");
            const gitBashRt = rd.runtimes.find((r) => r.id === "git_bash");

            return (
              <div
                className={`mt-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border px-3.5 py-2.5 text-xs ${
                  isDark
                    ? "border-amber-400/25 bg-amber-400/[0.05]"
                    : "border-amber-300/70 bg-amber-50/80"
                }`}
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-400" />
                    <span className="font-semibold">
                      {selectedAgent.display_name} 阻断/异常原因：
                    </span>
                    <span className={textSecondary}>
                      {selectedAgent.reasons.length > 0
                        ? selectedAgent.reasons.join("；")
                        : selectedAgent.credential_note}
                    </span>
                  </div>
                  <div className={`text-xs ${textMuted}`}>
                    {blockedByPs
                      ? "处理方法：npm / pnpm 全局安装的工具依赖 PowerShell 脚本（.ps1），当前系统 ExecutionPolicy 为 Restricted 会拦截执行。设为 CurrentUser 作用域的 RemoteSigned 即可免管理员安全放行。"
                      : blockedByNode || blockedByGitBash
                        ? "处理方法：复制下方官方命令安装缺失运行依赖，安装完成后新开终端或点击「重新体检」。"
                        : blockedByLocalSvc
                          ? "处理方法：Ollama / LM Studio 为本机运行模型，与网络代理无关；启动对应客户端或运行本地服务即可。"
                          : !selectedAgent.network_ok
                            ? "处理方法：当前网关不可达、直连漏网或出口地区受限，请前往「网络诊断」检查代理端口、环境变量或开启 TUN 模式。"
                            : "处理方法：请先启动该工具完成账号登录或配置对应 API Key。"}
                  </div>
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  {blockedByPs && psGuard?.can_auto_fix && (
                    <button
                      type="button"
                      disabled={fixingPs}
                      onClick={() => void handleFixPsPolicy()}
                      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-semibold ${primaryBtnCls}`}
                    >
                      <Wrench className="h-3.5 w-3.5" />
                      <span>
                        {fixingPs ? "设置中..." : "一键设为 RemoteSigned"}
                      </span>
                    </button>
                  )}
                  {blockedByPs && psGuard && !psGuard.can_auto_fix && psGuard.copy_command && (
                    <button
                      type="button"
                      onClick={() =>
                        void copyCommand("agent_ps_cmd", psGuard.copy_command!)
                      }
                      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-semibold ${ghostBtnCls}`}
                    >
                      <Copy className="h-3.5 w-3.5" />
                      <span>
                        {copiedKey === "agent_ps_cmd"
                          ? "已复制命令"
                          : "复制策略命令"}
                      </span>
                    </button>
                  )}
                  {blockedByNode && nodeRt?.install_hint && (
                    <button
                      type="button"
                      onClick={() =>
                        void copyCommand("agent_node_cmd", nodeRt.install_hint!)
                      }
                      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-semibold ${ghostBtnCls}`}
                    >
                      <Copy className="h-3.5 w-3.5" />
                      <span>
                        {copiedKey === "agent_node_cmd"
                          ? "已复制 Node 命令"
                          : "复制 Node.js 安装命令"}
                      </span>
                    </button>
                  )}
                  {blockedByGitBash && gitBashRt?.install_hint && (
                    <button
                      type="button"
                      onClick={() =>
                        void copyCommand(
                          "agent_git_cmd",
                          gitBashRt.install_hint!,
                        )
                      }
                      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-semibold ${ghostBtnCls}`}
                    >
                      <Copy className="h-3.5 w-3.5" />
                      <span>
                        {copiedKey === "agent_git_cmd"
                          ? "已复制 Git 命令"
                          : "复制 Git 安装命令"}
                      </span>
                    </button>
                  )}
                  {!selectedAgent.network_ok && (
                    <button
                      type="button"
                      onClick={() => onNavigatePage("network")}
                      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-semibold ${ghostBtnCls}`}
                    >
                      <span>前往网络诊断</span>
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>
            );
          })()}
          </>
        )}
      </div>

      {/* 2. 中段：核心前置运行时与系统执行限制列表 */}
      <div className={`${cardCls} overflow-hidden`}>
        <div
          className={`flex items-center justify-between border-b px-4 py-3 ${dividerCls}`}
        >
          <h3 className="text-[15px] font-semibold">基础运行环境与系统执行策略</h3>
          <span className={`text-xs tabular-nums ${textMuted}`}>
            {rd.runtimes.length} 项运行时 · {rd.system_guards.length} 项系统检查
          </span>
        </div>

        {/* 定宽列头 */}
        <div
          className={`hidden border-b px-4 py-2.5 text-xs font-semibold lg:grid lg:grid-cols-[minmax(220px,1.25fr)_104px_minmax(150px,0.95fr)_minmax(0,1.2fr)_auto] lg:gap-3 ${dividerCls} ${subtleCls} ${textMuted}`}
        >
          <span>环境 / 策略</span>
          <span>状态</span>
          <span>版本 / 当前值</span>
          <span>影响范围 / 说明</span>
          <span className="text-right">操作</span>
        </div>

        <div className={`divide-y ${dividerCls}`}>
          {rd.runtimes.map((rt) => {
            const rb = runtimeBadge(rt.status, isDark);
            const isHighlighted = isHighlightedForAgent(rt.dependent_agents);
            const depsText =
              rt.dependent_agents.length === 0 && rt.dependent_mcp_count === 0
                ? "当前无已安装工具依赖"
                : [
                    ...rt.dependent_agents,
                    ...(rt.dependent_mcp_count > 0
                      ? [`${rt.dependent_mcp_count} 个 MCP`]
                      : []),
                  ].join(" · ");

            return (
              <div
                key={rt.id}
                className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs transition-colors lg:grid lg:grid-cols-[minmax(220px,1.25fr)_104px_minmax(150px,0.95fr)_minmax(0,1.2fr)_auto] lg:gap-3 ${
                  isHighlighted
                    ? isDark
                      ? "bg-amber-400/[0.06]"
                      : "bg-amber-50/70"
                    : isDark
                      ? "hover:bg-white/[0.02]"
                      : "hover:bg-zinc-50/70"
                }`}
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <Terminal className={`h-4 w-4 shrink-0 ${textMuted}`} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm font-semibold">
                      {rt.id === "git_bash" ? (
                        <>
                          <GlossaryTerm term="Git Bash" isDark={isDark} /> (bash.exe)
                        </>
                      ) : (
                        rt.display_name
                      )}
                    </div>
                    {rt.executable_path && (
                      <div
                        className={`truncate font-mono text-xs ${textMuted}`}
                        title={maskPath(rt.executable_path, privacyMask)}
                      >
                        {maskPath(rt.executable_path, privacyMask)}
                      </div>
                    )}
                  </div>
                </div>

                <div>
                  {rt.status === "ready" ? (
                    <StatusDot tone="ok" label={rb.label} isDark={isDark} />
                  ) : (
                    <span
                      className={`inline-block rounded-md px-2 py-0.5 text-xs font-semibold ${rb.cls}`}
                    >
                      {rb.label}
                    </span>
                  )}
                </div>

                <div
                  className={`min-w-0 truncate font-mono text-xs ${textSecondary}`}
                  title={rt.version ?? "-"}
                >
                  {rt.version || "-"}
                </div>

                <div
                  className={`min-w-0 truncate text-xs ${textMuted}`}
                  title={`影响：${depsText}`}
                >
                  {depsText}
                </div>

                <div className="flex shrink-0 items-center justify-end gap-2">
                  {rt.status !== "ready" && rt.install_hint && (
                    <AppTooltip
                      isDark={isDark}
                      content={`官方安装命令：${rt.install_hint}`}
                    >
                      <button
                        type="button"
                        onClick={() => void copyCommand(`rt_${rt.id}`, rt.install_hint!)}
                        className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-medium ${ghostBtnCls}`}
                      >
                        {copiedKey === `rt_${rt.id}` ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" />
                            <span>已复制命令</span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" />
                            <span>复制安装命令</span>
                          </>
                        )}
                      </button>
                    </AppTooltip>
                  )}
                </div>
              </div>
            );
          })}

          {rd.system_guards.map((g: SystemGuardItem) => {
            const gb = guardBadge(g.status, isDark);
            const ignored = ignoredSet.has(g.rule_code);
            const isHighlighted = isHighlightedForAgent(g.affected_tools);

            return (
              <div
                key={g.id}
                className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs transition-colors lg:grid lg:grid-cols-[minmax(220px,1.25fr)_104px_minmax(150px,0.95fr)_minmax(0,1.2fr)_auto] lg:gap-3 ${
                  isHighlighted
                    ? isDark
                      ? "bg-amber-400/[0.06]"
                      : "bg-amber-50/70"
                    : isDark
                      ? "hover:bg-white/[0.02]"
                      : "hover:bg-zinc-50/70"
                }`}
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <ShieldCheck className={`h-4 w-4 shrink-0 ${textMuted}`} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm font-semibold">
                      {g.id === "ps_execution_policy" ? (
                        <>
                          PowerShell <GlossaryTerm term="ExecutionPolicy" isDark={isDark} />
                        </>
                      ) : g.id === "win_long_paths" ? (
                        <>
                          Windows <GlossaryTerm term="LongPaths" display="长路径支持" isDark={isDark} />
                        </>
                      ) : (
                        g.display_name
                      )}
                    </div>
                  </div>
                </div>

                <div>
                  {g.status === "ok" ? (
                    <StatusDot tone="ok" label={gb.label} isDark={isDark} />
                  ) : (
                    <span
                      className={`inline-block rounded-md px-2 py-0.5 text-xs font-semibold ${gb.cls}`}
                    >
                      {gb.label}
                    </span>
                  )}
                </div>

                <div
                  className={`min-w-0 truncate font-mono text-xs ${textSecondary}`}
                  title={g.current_value}
                >
                  {g.current_value}
                </div>

                <div
                  className={`min-w-0 truncate text-xs ${textSecondary}`}
                  title={maskPath(g.summary, privacyMask)}
                >
                  {maskPath(g.summary, privacyMask)}
                </div>

                <div className="flex shrink-0 items-center justify-end gap-1.5">
                  {g.can_auto_fix && g.fix_kind === "ps_exec_policy" && (
                    <button
                      type="button"
                      disabled={fixingPs}
                      onClick={() => void handleFixPsPolicy()}
                      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-semibold ${primaryBtnCls}`}
                    >
                      <Wrench className="h-3 w-3" />
                      <span>{fixingPs ? "设置中..." : "一键设为 RemoteSigned"}</span>
                    </button>
                  )}

                  {g.can_auto_fix && g.fix_kind === "path_append" && (
                    <button
                      type="button"
                      onClick={() => void handlePlanPathAppend(g.missing_bin_dirs)}
                      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-semibold ${primaryBtnCls}`}
                    >
                      <Wrench className="h-3 w-3" />
                      <span>预览修复</span>
                    </button>
                  )}

                  {!g.can_auto_fix && g.copy_command && (
                    <button
                      type="button"
                      onClick={() => void copyCommand(`guard_${g.id}`, g.copy_command!)}
                      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-semibold ${ghostBtnCls}`}
                      title="需管理员 PowerShell 运行，不自动弹 UAC"
                    >
                      {copiedKey === `guard_${g.id}` ? (
                        <>
                          <Check className="h-3 w-3 text-emerald-400" />
                          <span>已复制命令</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" />
                          <span>复制开启命令</span>
                        </>
                      )}
                    </button>
                  )}

                  {g.status === "optional" && !ignored && (
                    <button
                      type="button"
                      onClick={() => onIgnoreRuleCode(g.rule_code)}
                      className={`rounded px-2 py-1 text-xs ${textMuted} hover:underline`}
                    >
                      忽略
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* 3. 底段：MCP 启动命令可执行性校验（全通过默认单行绿灯折叠，存在缺失自动展开） */}
      <div className={`${cardCls} overflow-hidden`}>
        <AppCollapsible
          open={mcpOpen}
          onOpenChange={(open) => setMcpExpandedManual(open)}
          trigger={
            <button
              type="button"
              className={`flex w-full items-center justify-between px-4 py-3 text-xs transition ${
                isDark ? "hover:bg-white/[0.02]" : "hover:bg-zinc-50"
              }`}
            >
              <div className="flex items-center gap-2.5">
                {missingMcpCmds.length === 0 ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                ) : (
                  <AlertTriangle className="h-4 w-4 text-amber-400" />
                )}
                <span className="font-semibold">
                  {rd.mcp_commands.length === 0
                    ? "当前未配置启用的 stdio MCP 启动命令"
                    : missingMcpCmds.length === 0
                      ? `已校验 ${rd.mcp_commands.length} 个 MCP 启动命令，全部可执行`
                      : `检测到 ${missingMcpCmds.length} 个 MCP 启动命令不可执行（共 ${rd.mcp_commands.length} 项）`}
                </span>
              </div>
              {rd.mcp_commands.length > 0 && (
                <span className={`inline-flex items-center gap-1 ${textMuted}`}>
                  <span>{mcpOpen ? "收起" : "明细"}</span>
                  {mcpOpen ? (
                    <ChevronDown className="h-3.5 w-3.5" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5" />
                  )}
                </span>
              )}
            </button>
          }
        >
          {rd.mcp_commands.length > 0 && (
            <div className={`divide-y border-t ${dividerCls}`}>
              {rd.mcp_commands.map((mc, i) => (
                <div
                  key={`${mc.agent_id}:${mc.server_name}:${i}`}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs"
                >
                  <div className="flex min-w-0 flex-1 items-center gap-2.5">
                    <BrandIcon id={mc.agent_id} name={mc.agent_name} size={15} />
                    <span className="font-semibold">
                      {mc.agent_name} / {mc.server_name}
                    </span>
                    <span
                      className={`truncate font-mono text-xs ${textMuted}`}
                      title={maskPath(mc.command, privacyMask)}
                    >
                      {maskPath(mc.command, privacyMask)}
                    </span>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <span
                      className={`rounded-full px-2 py-0.5 text-xs font-semibold ${badgeToneCls(
                        mc.executable ? "ok" : "danger",
                        isDark,
                      )}`}
                    >
                      {mc.executable ? "可执行" : "命令缺失"}
                    </span>
                    {!mc.executable && (
                      <button
                        type="button"
                        onClick={() => onNavigatePage("mcp_skills")}
                        className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-semibold ${ghostBtnCls}`}
                      >
                        <span>前往处理</span>
                        <ArrowRight className="h-3 w-3" />
                      </button>
                    )}
                    {!mc.executable && mc.install_hint && (
                      <button
                        type="button"
                        onClick={() => void copyCommand(`mcp_${i}`, mc.install_hint!)}
                        className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-semibold ${ghostBtnCls}`}
                      >
                        {copiedKey === `mcp_${i}` ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" />
                            <span>已复制</span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" />
                            <span>复制安装命令</span>
                          </>
                        )}
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </AppCollapsible>
      </div>

      {pendingPathAppend && (
        <DiffPreviewModal
          plan={pendingPathAppend.plan}
          applying={applyingPlan}
          verifyResult={verifyRes}
          applyError={applyErr}
          privacyMask={privacyMask}
          onApply={handleApplyPathAppend}
          onClose={() => {
            if (applyingPlan) return;
            setPendingPathAppend(null);
            setVerifyRes(null);
            setApplyErr(null);
          }}
          isDark={isDark}
          subtleCls={subtleCls}
          ghostBtnCls={ghostBtnCls}
          primaryBtnCls={primaryBtnCls}
          textSecondary={textSecondary}
          textMuted={textMuted}
        />
      )}
    </div>
  );
}
