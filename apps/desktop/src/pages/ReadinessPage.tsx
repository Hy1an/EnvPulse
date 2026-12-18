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
  const [mcpExpandedManual, setMcpExpandedManual] = useState(false);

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
    rd.agent_summaries.find((a) => a.tool_id === selectedAgentId) ?? null;

  const missingMcpCmds = rd.mcp_commands.filter((c) => !c.executable);
  const mcpOpen = missingMcpCmds.length > 0 || mcpExpandedManual;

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
            <h3 className="text-[13px] font-semibold">Agent 运行就绪速览</h3>
            <p className={`mt-0.5 text-[11px] ${textMuted}`}>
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
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {rd.agent_summaries.map((ag) => {
              const selected = selectedAgentId === ag.tool_id;
              const badge =
                ag.status === "ready"
                  ? { label: "就绪", cls: badgeToneCls("ok", isDark) }
                  : ag.status === "blocked"
                    ? { label: "运行受阻", cls: badgeToneCls("danger", isDark) }
                    : { label: "待登录 / 配密钥", cls: badgeToneCls("neutral", isDark) };

              return (
                <button
                  key={ag.tool_id}
                  type="button"
                  onClick={() =>
                    setSelectedAgentId(selected ? null : ag.tool_id)
                  }
                  className={`flex items-start justify-between gap-2.5 rounded-lg border px-3 py-2.5 text-left text-xs transition ${
                    selected
                      ? isDark
                        ? "border-amber-400/40 bg-amber-400/[0.06]"
                        : "border-amber-500/50 bg-amber-50/70"
                      : isDark
                        ? "border-white/[0.07] bg-[#1A1A1F]/70 hover:border-white/[0.15]"
                        : "border-zinc-200/80 bg-zinc-50/70 hover:border-zinc-300"
                  }`}
                >
                  <div className="flex min-w-0 items-start gap-2.5">
                    <div
                      className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${iconBoxCls(isDark)}`}
                    >
                      <BrandIcon
                        id={ag.tool_id}
                        name={ag.display_name}
                        size={17}
                      />
                    </div>
                    <div className="min-w-0">
                      <div className="truncate font-semibold">
                        {ag.display_name}
                      </div>
                      <div className={`mt-0.5 truncate text-[11px] ${textMuted}`}>
                        {ag.reasons.length > 0
                          ? ag.reasons.join(" · ")
                          : ag.credential_note}
                      </div>
                    </div>
                  </div>
                  <span
                    className={`shrink-0 whitespace-nowrap rounded-full px-2 py-0.5 text-[11px] font-semibold ${badge.cls}`}
                  >
                    {badge.label}
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* 2. 中段：核心前置运行时与系统执行限制列表 */}
      <div className={`${cardCls} overflow-hidden`}>
        <div
          className={`flex items-center justify-between border-b px-4 py-3 ${dividerCls}`}
        >
          <h3 className="text-[13px] font-semibold">基础运行环境与系统执行策略</h3>
          <span className={`text-xs tabular-nums ${textMuted}`}>
            {rd.runtimes.length} 项运行时 · {rd.system_guards.length} 项系统检查
          </span>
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
                className={`flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs ${
                  isHighlighted
                    ? isDark
                      ? "bg-amber-400/[0.06]"
                      : "bg-amber-50/70"
                    : ""
                }`}
              >
                <div className="flex min-w-44 items-center gap-2.5">
                  <Terminal className={`h-4 w-4 shrink-0 ${textMuted}`} />
                  <div>
                    <div className="font-semibold">
                      {rt.id === "git_bash" ? (
                        <>
                          <GlossaryTerm term="Git Bash" isDark={isDark} /> (bash.exe)
                        </>
                      ) : (
                        rt.display_name
                      )}
                    </div>
                    {rt.executable_path && (
                      <div className={`max-w-72 truncate font-mono text-[11px] ${textMuted}`}>
                        {maskPath(rt.executable_path, privacyMask)}
                      </div>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <span className={`rounded px-2 py-0.5 text-[11px] font-semibold ${rb.cls}`}>
                    {rb.label}
                  </span>
                  {rt.version && (
                    <span className={`font-mono text-[11px] ${textSecondary}`}>
                      {rt.version}
                    </span>
                  )}
                </div>

                <div className={`min-w-0 flex-1 truncate text-[11px] ${textMuted}`}>
                  影响：{depsText}
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  {rt.status !== "ready" && rt.install_hint && (
                    <AppTooltip
                      isDark={isDark}
                      content={`官方安装命令：${rt.install_hint}`}
                    >
                      <button
                        type="button"
                        onClick={() => void copyCommand(`rt_${rt.id}`, rt.install_hint!)}
                        className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold ${ghostBtnCls}`}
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
                className={`flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs ${
                  isHighlighted
                    ? isDark
                      ? "bg-amber-400/[0.06]"
                      : "bg-amber-50/70"
                    : ""
                }`}
              >
                <div className="flex min-w-44 items-center gap-2.5">
                  <ShieldCheck className={`h-4 w-4 shrink-0 ${textMuted}`} />
                  <div>
                    <div className="font-semibold">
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
                    <div className={`text-[11px] ${textMuted}`}>
                      当前：{g.current_value}
                    </div>
                  </div>
                </div>

                <span className={`rounded px-2 py-0.5 text-[11px] font-semibold ${gb.cls}`}>
                  {gb.label}
                </span>

                <div className={`min-w-0 flex-1 truncate text-[11px] ${textSecondary}`}>
                  {maskPath(g.summary, privacyMask)}
                </div>

                <div className="flex shrink-0 items-center gap-1.5">
                  {g.can_auto_fix && g.fix_kind === "ps_exec_policy" && (
                    <button
                      type="button"
                      disabled={fixingPs}
                      onClick={() => void handleFixPsPolicy()}
                      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold ${primaryBtnCls}`}
                    >
                      <Wrench className="h-3 w-3" />
                      <span>{fixingPs ? "设置中..." : "一键设为 RemoteSigned"}</span>
                    </button>
                  )}

                  {g.can_auto_fix && g.fix_kind === "path_append" && (
                    <button
                      type="button"
                      onClick={() => void handlePlanPathAppend(g.missing_bin_dirs)}
                      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold ${primaryBtnCls}`}
                    >
                      <Wrench className="h-3 w-3" />
                      <span>预览修复</span>
                    </button>
                  )}

                  {!g.can_auto_fix && g.copy_command && (
                    <button
                      type="button"
                      onClick={() => void copyCommand(`guard_${g.id}`, g.copy_command!)}
                      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold ${ghostBtnCls}`}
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
                      className={`rounded px-2 py-1 text-[11px] ${textMuted} hover:underline`}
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
                    <span className={`truncate font-mono text-[11px] ${textMuted}`}>
                      {maskPath(mc.command, privacyMask)}
                    </span>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <span
                      className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${badgeToneCls(
                        mc.executable ? "ok" : "danger",
                        isDark,
                      )}`}
                    >
                      {mc.executable ? "可执行" : "命令缺失"}
                    </span>
                    {!mc.executable && mc.install_hint && (
                      <button
                        type="button"
                        onClick={() => void copyCommand(`mcp_${i}`, mc.install_hint!)}
                        className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-semibold ${ghostBtnCls}`}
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
