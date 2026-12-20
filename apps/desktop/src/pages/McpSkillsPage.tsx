import { useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  FolderOpen,
  FolderSearch,
  KeyRound,
  Layers,
  Link2,
  Lock,
  Minus,
  Plus,
} from "lucide-react";
import { BrandIcon } from "../components/BrandIcon";
import { DiffPreviewModal } from "../components/DiffPreviewModal";
import {
  AppModal,
  AppTooltip,
  EmptySkillsIllustration,
  GlossaryTerm,
  iconBoxCls,
  NoticeBanner,
  StatusDot,
} from "../components/Visuals";
import type {
  CanonicalMcpSpec,
  FixPlan,
  FullScanReport,
  McpHealthStatus,
  McpServerHealth,
  McpSyncOp,
  SkillHealth,
  SupportLevel,
  VerifyStatus,
} from "../types";
import {
  getSkillReadOnlyReason,
  isSkillReadOnly,
  isSkillWritableForLink,
  maskPath,
  resolveAgentSkillSlot,
} from "../utils";

type ViewMode = "library" | "by_agent";

function mcpStatusTip(status: McpHealthStatus, detail?: string): string {
  const base = (() => {
    switch (status) {
      case "Healthy":
        return "可执行命令或远程 URL 已就绪，环境变量完整，Agent 可正常加载此 MCP 服务。";
      case "MissingEnv":
        return "该 MCP 依赖的环境变量（如 API Key / Token）当前为空或未设置，启动后可能鉴权失败；可点击右侧「补全环境变量」安全写入。";
      case "BrokenCommand":
        return "在系统 PATH 中找不到该 MCP 的启动命令（如 npx / uvx / 可执行文件），请确认对应运行时已安装或绝对路径有效。";
      case "LocalProxyRisk":
        return "该 MCP 指向本机回环地址（127.0.0.1 / localhost），但当前缺少 NO_PROXY 回环放行，请求可能被本地代理软件劫持返回 502。";
      case "ParseError":
        return "配置文件存在语法错误或缺少 command / url 字段，宿主无法解析加载此 MCP 服务。";
    }
  })();
  return detail ? `${detail}\n${base}` : base;
}

function mcpStatusMeta(status: McpHealthStatus, isDark: boolean) {
  switch (status) {
    case "Healthy":
      return {
        label: "正常",
        cls: isDark
          ? "bg-emerald-400/15 text-emerald-300"
          : "bg-emerald-50 text-emerald-700",
      };
    case "BrokenCommand":
    case "ParseError":
      return {
        label: status === "BrokenCommand" ? "命令缺失" : "语法错误",
        cls: isDark
          ? "bg-red-400/15 text-red-300"
          : "bg-red-50 text-red-700",
      };
    case "MissingEnv":
    case "LocalProxyRisk":
      return {
        label: status === "MissingEnv" ? "环境变量缺失" : "回环代理风险",
        cls: isDark
          ? "bg-amber-400/15 text-amber-300"
          : "bg-amber-50 text-amber-700",
      };
  }
}

function buildCanonicalSpec(m: McpServerHealth): CanonicalMcpSpec {
  if (m.spec) return m.spec;
  const raw = m.command_or_url.trim();
  if (raw.startsWith("http://") || raw.startsWith("https://")) {
    return {
      name: m.server_name,
      transport: { type: "http", url: raw, headers: {} },
      enabled: true,
    };
  }
  return {
    name: m.server_name,
    transport: { type: "stdio", command: raw, args: [], env: {} },
    enabled: true,
  };
}

type PendingPlanAction =
  | {
      kind: "mcp";
      plan: FixPlan;
      targetAgentId: string;
      op: McpSyncOp;
    }
  | {
      kind: "skill";
      plan: FixPlan;
      opKind: "promote" | "link" | "unlink";
      skillName: string;
      targetAgentId?: string;
      sourceDir?: string;
      targetPath?: string;
    }
  | {
      kind: "unify";
      plan: FixPlan;
      skillName: string;
      baselineSourceDir: string;
      targetAgentIds: string[];
      targetPaths: Record<string, string>;
    };

export function McpSkillsPage({
  report,
  sharedSkillsDir,
  searchQuery = "",
  privacyMask,
  onAfterMutate,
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
  sharedSkillsDir?: string;
  searchQuery?: string;
  privacyMask: boolean;
  onAfterMutate: () => Promise<void>;
  isDark: boolean;
  cardCls: string;
  subtleCls: string;
  dividerCls: string;
  ghostBtnCls: string;
  primaryBtnCls: string;
  textSecondary: string;
  textMuted: string;
}) {
  const [viewMode, setViewMode] = useState<ViewMode>("library");
  const [customDir, setCustomDir] = useState("");
  const [customSkills, setCustomSkills] = useState<SkillHealth[]>([]);
  const [customScanned, setCustomScanned] = useState(false);

  const [pendingAction, setPendingAction] = useState<PendingPlanAction | null>(
    null,
  );
  const [applying, setApplying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<VerifyStatus | null>(null);
  const [modalErr, setModalErr] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);

  // 补全环境变量弹窗
  const [envModal, setEnvModal] = useState<{
    mcp: McpServerHealth;
    keyName: string;
    valueText: string;
  } | null>(null);

  // 统一为共享链接弹窗
  const [unifyModal, setUnifyModal] = useState<{
    skillName: string;
    candidates: SkillHealth[];
    selectedBaselinePath: string;
  } | null>(null);

  const installedAgents = useMemo(() => {
    const mcpCapable = report.snapshot.tools.filter(
      (t) =>
        t.mcp_capable ??
        [
          "claude_code",
          "codex",
          "opencode",
          "antigravity",
          "gemini_cli",
          "cursor",
          "windsurf",
          "qwen_code",
          "copilot_cli",
          "kiro",
          "codebuddy",
        ].includes(t.tool_id),
    );
    const map = new Map<
      string,
      { id: string; name: string; support: SupportLevel }
    >();
    for (const t of mcpCapable) {
      map.set(t.tool_id, {
        id: t.tool_id,
        name: t.display_name,
        support: t.support_level,
      });
    }
    for (const m of report.mcp_skill_report.mcp_servers) {
      if (!map.has(m.agent_id)) {
        map.set(m.agent_id, {
          id: m.agent_id,
          name: m.agent_name,
          support: "Basic",
        });
      }
    }
    return Array.from(map.values());
  }, [report]);

  const skillCapableAgents = useMemo(() => {
    return report.snapshot.tools
      .filter(
        (t) =>
          t.skills_capable ??
          [
            "claude_code",
            "codex",
            "opencode",
            "antigravity",
            "cursor",
            "gemini_cli",
            "windsurf",
            "qwen_code",
            "copilot_cli",
            "kiro",
            "codebuddy",
            "pi",
            "omp",
            "cline_cli",
            "deepseek_harness",
            "droid",
            "kimi_code",
            "trae",
            "trae_cn",
            "qoder",
            "qoder_cn",
            "shared_agents",
          ].includes(t.tool_id),
      )
      .map((t) => ({ id: t.tool_id, name: t.display_name }));
  }, [report]);

  const mergedMcps = useMemo(() => {
    const byName = new Map<
      string,
      {
        server_name: string;
        command_or_url: string;
        worstStatus: McpHealthStatus;
        sample: McpServerHealth;
        byAgent: Map<string, McpServerHealth>;
      }
    >();

    const rank = (s: McpHealthStatus) =>
      s === "Healthy"
        ? 0
        : s === "MissingEnv" || s === "LocalProxyRisk"
          ? 1
          : 2;

    for (const m of report.mcp_skill_report.mcp_servers) {
      const existing = byName.get(m.server_name);
      if (!existing) {
        const agentMap = new Map<string, McpServerHealth>();
        agentMap.set(m.agent_id, m);
        byName.set(m.server_name, {
          server_name: m.server_name,
          command_or_url: m.command_or_url,
          worstStatus: m.status,
          sample: m,
          byAgent: agentMap,
        });
      } else {
        existing.byAgent.set(m.agent_id, m);
        if (rank(m.status) > rank(existing.worstStatus)) {
          existing.worstStatus = m.status;
        }
      }
    }
    return Array.from(byName.values());
  }, [report]);

  const allSkills = useMemo(
    () => [...report.mcp_skill_report.skills, ...customSkills],
    [report.mcp_skill_report.skills, customSkills],
  );
  const sharedSkills = useMemo(
    () => report.shared_skills ?? [],
    [report.shared_skills],
  );
  const sharedSkillNames = useMemo(
    () => new Set(sharedSkills.map((s) => s.name)),
    [sharedSkills],
  );
  const fullSupportAgentIds = useMemo(
    () =>
      new Set(
        installedAgents
          .filter((a) => a.support === "Full")
          .map((a) => a.id),
      ),
    [installedAgents],
  );

  const q = searchQuery.trim().toLowerCase();

  const filteredMergedMcps = useMemo(() => {
    if (!q) return mergedMcps;
    return mergedMcps.filter(
      (entry) =>
        entry.server_name.toLowerCase().includes(q) ||
        entry.command_or_url.toLowerCase().includes(q) ||
        Array.from(entry.byAgent.values()).some(
          (m) =>
            m.agent_name.toLowerCase().includes(q) ||
            m.agent_id.toLowerCase().includes(q) ||
            m.detail.toLowerCase().includes(q),
        ),
    );
  }, [mergedMcps, q]);

  const filteredAgentMcps = useMemo(() => {
    if (!q) return report.mcp_skill_report.mcp_servers;
    return report.mcp_skill_report.mcp_servers.filter(
      (m) =>
        m.server_name.toLowerCase().includes(q) ||
        m.agent_name.toLowerCase().includes(q) ||
        m.agent_id.toLowerCase().includes(q) ||
        m.command_or_url.toLowerCase().includes(q) ||
        m.detail.toLowerCase().includes(q),
    );
  }, [report.mcp_skill_report.mcp_servers, q]);

  // 按 skill_name 聚合 Skills，用于展示跨 Agent 同步与漂移
  const groupedSkills = useMemo(() => {
    const map = new Map<string, SkillHealth[]>();
    for (const sk of allSkills) {
      const arr = map.get(sk.skill_name) ?? [];
      arr.push(sk);
      map.set(sk.skill_name, arr);
    }
    for (const sh of sharedSkills) {
      if (!map.has(sh.name)) {
        map.set(sh.name, []);
      }
    }
    const all = Array.from(map.entries()).sort((a, b) =>
      a[0].localeCompare(b[0]),
    );
    if (!q) return all;
    return all.filter(
      ([name, instances]) =>
        name.toLowerCase().includes(q) ||
        instances.some(
          (sk) =>
            sk.agent_name.toLowerCase().includes(q) ||
            sk.path.toLowerCase().includes(q) ||
            sk.detail.toLowerCase().includes(q),
        ),
    );
  }, [allSkills, sharedSkills, q]);

  const skillsByAgent = useMemo(() => {
    const map = new Map<
      string,
      { agentId: string; agentName: string; skills: SkillHealth[] }
    >();
    for (const ag of skillCapableAgents) {
      map.set(ag.id, { agentId: ag.id, agentName: ag.name, skills: [] });
    }
    for (const sk of allSkills) {
      const existing = map.get(sk.agent_id);
      if (existing) {
        existing.skills.push(sk);
      } else {
        map.set(sk.agent_id, {
          agentId: sk.agent_id,
          agentName: sk.agent_name,
          skills: [sk],
        });
      }
    }
    return Array.from(map.values())
      .map((group) => {
        const sortedSkills = [...group.skills].sort((a, b) =>
          a.skill_name.localeCompare(b.skill_name),
        );
        if (!q) return { ...group, skills: sortedSkills };
        const agentMatches =
          group.agentName.toLowerCase().includes(q) ||
          group.agentId.toLowerCase().includes(q);
        if (agentMatches) return { ...group, skills: sortedSkills };
        return {
          ...group,
          skills: sortedSkills.filter(
            (sk) =>
              sk.skill_name.toLowerCase().includes(q) ||
              sk.path.toLowerCase().includes(q) ||
              sk.detail.toLowerCase().includes(q),
          ),
        };
      })
      .filter((group) =>
        q
          ? group.skills.length > 0 ||
            group.agentName.toLowerCase().includes(q) ||
            group.agentId.toLowerCase().includes(q)
          : true,
      )
      .sort((a, b) => {
        if (b.skills.length !== a.skills.length) {
          return b.skills.length - a.skills.length;
        }
        return a.agentName.localeCompare(b.agentName);
      });
  }, [skillCapableAgents, allSkills, q]);

  const handleScanCustomDir = async () => {
    if (!customDir.trim()) return;
    try {
      const res = await invoke<SkillHealth[]>("scan_custom_skills_cmd", {
        dir: customDir.trim(),
      });
      setCustomSkills(res);
      setCustomScanned(true);
    } catch (e) {
      setActionErr(`扫描自定义目录失败：${String(e)}`);
    }
  };

  const handleOpenSharedDir = async () => {
    try {
      const dir =
        sharedSkillsDir?.trim() ||
        (await invoke<string>("get_default_shared_skills_dir_cmd"));
      if (dir) {
        await revealItemInDir(dir);
      }
    } catch (e) {
      setActionErr(`打开共享库目录失败：${String(e)}`);
    }
  };

  const handleToggleMcpAgent = async (
    entry: (typeof mergedMcps)[number],
    ag: { id: string; name: string; support: SupportLevel },
  ) => {
    if (ag.support !== "Full") return;
    setActionErr(null);
    setModalErr(null);
    setVerifyResult(null);
    const existing = entry.byAgent.get(ag.id);
    const op: McpSyncOp = existing
      ? { op: "disable", mcp_name: entry.server_name }
      : { op: "enable", spec: buildCanonicalSpec(entry.sample) };
    try {
      const plan = await invoke<FixPlan>("plan_mcp_sync_cmd", {
        targetAgentId: ag.id,
        op,
      });
      setPendingAction({ kind: "mcp", plan, targetAgentId: ag.id, op });
    } catch (e) {
      setActionErr(String(e));
    }
  };

  const handleOpenPatchEnv = (m: McpServerHealth) => {
    const matched = m.detail.match(/\$\{([A-Za-z0-9_]+)\}|环境变量\s+([A-Za-z0-9_]+)/);
    const guessKey = matched?.[1] || matched?.[2] || "API_KEY";
    setEnvModal({ mcp: m, keyName: guessKey, valueText: "" });
  };

  const handlePlanPatchEnv = async () => {
    if (!envModal || !envModal.keyName.trim()) return;
    setActionErr(null);
    setModalErr(null);
    setVerifyResult(null);
    const op: McpSyncOp = {
      op: "patch_env",
      mcp_name: envModal.mcp.server_name,
      env_updates: { [envModal.keyName.trim()]: envModal.valueText },
    };
    try {
      const plan = await invoke<FixPlan>("plan_mcp_sync_cmd", {
        targetAgentId: envModal.mcp.agent_id,
        op,
      });
      setEnvModal(null);
      setPendingAction({
        kind: "mcp",
        plan,
        targetAgentId: envModal.mcp.agent_id,
        op,
      });
    } catch (e) {
      setActionErr(String(e));
    }
  };

  const handleSkillAction = async (
    opKind: "promote" | "link" | "unlink",
    skillName: string,
    targetAgentId?: string,
    sourceDir?: string,
    targetPath?: string,
  ) => {
    setActionErr(null);
    setModalErr(null);
    setVerifyResult(null);
    try {
      const plan = await invoke<FixPlan>("plan_skill_sync_cmd", {
        opKind,
        skillName,
        targetAgentId: targetAgentId ?? null,
        sourceDir: sourceDir ?? null,
        targetPath: targetPath ?? null,
        sharedDir: sharedSkillsDir?.trim() || null,
      });
      setPendingAction({
        kind: "skill",
        plan,
        opKind,
        skillName,
        targetAgentId,
        sourceDir,
        targetPath,
      });
    } catch (e) {
      setActionErr(String(e));
    }
  };

  const handlePlanUnify = async () => {
    if (!unifyModal || !unifyModal.selectedBaselinePath) return;
    setActionErr(null);
    setModalErr(null);
    setVerifyResult(null);
    const chosenBaseline = unifyModal.candidates.find(
      (c) => c.path === unifyModal.selectedBaselinePath,
    );
    if (chosenBaseline && isSkillReadOnly(chosenBaseline)) {
      setActionErr(
        `基准目录为只读技能（${getSkillReadOnlyReason(chosenBaseline)}），无法用于统一操作`,
      );
      setUnifyModal(null);
      return;
    }
    const writableCandidates = unifyModal.candidates.filter(
      isSkillWritableForLink,
    );
    const targetPaths: Record<string, string> = {};
    const targetIds: string[] = [];
    for (const c of writableCandidates) {
      if (Object.prototype.hasOwnProperty.call(targetPaths, c.agent_id)) {
        setActionErr(
          `检测到 ${c.agent_name} 存在多个可写的同名 Skill 目录，请先手动整理避免误覆盖`,
        );
        setUnifyModal(null);
        return;
      }
      targetPaths[c.agent_id] = c.path;
      targetIds.push(c.agent_id);
    }
    if (targetIds.length === 0) {
      setActionErr(
        "当前没有可统一的目标 Agent 副本（内置/非默认只读目录不可修改；自定义目录中的 Skill 请直接点击「导入共享库」）",
      );
      setUnifyModal(null);
      return;
    }
    try {
      const plan = await invoke<FixPlan>("plan_unify_skill_cmd", {
        skillName: unifyModal.skillName,
        baselineSourceDir: unifyModal.selectedBaselinePath,
        targetAgentIds: targetIds,
        targetPaths,
        sharedDir: sharedSkillsDir?.trim() || null,
      });
      const baseline = unifyModal.selectedBaselinePath;
      const skillName = unifyModal.skillName;
      setUnifyModal(null);
      setPendingAction({
        kind: "unify",
        plan,
        skillName,
        baselineSourceDir: baseline,
        targetAgentIds: targetIds,
        targetPaths,
      });
    } catch (e) {
      setActionErr(String(e));
    }
  };

  const handleApplyPending = async () => {
    if (!pendingAction || applying) return;
    setApplying(true);
    setModalErr(null);
    try {
      let res: VerifyStatus;
      if (pendingAction.kind === "mcp") {
        res = await invoke<VerifyStatus>("apply_mcp_sync_cmd", {
          planId: pendingAction.plan.plan_id,
          targetAgentId: pendingAction.targetAgentId,
          op: pendingAction.op,
        });
      } else if (pendingAction.kind === "skill") {
        res = await invoke<VerifyStatus>("apply_skill_sync_cmd", {
          planId: pendingAction.plan.plan_id,
          req: {
            op_kind: pendingAction.opKind,
            skill_name: pendingAction.skillName,
            target_agent_id: pendingAction.targetAgentId ?? null,
            source_dir: pendingAction.sourceDir ?? null,
            target_path: pendingAction.targetPath ?? null,
            shared_dir: sharedSkillsDir?.trim() || null,
          },
        });
      } else {
        res = await invoke<VerifyStatus>("apply_unify_skill_cmd", {
          planId: pendingAction.plan.plan_id,
          req: {
            skill_name: pendingAction.skillName,
            baseline_source_dir: pendingAction.baselineSourceDir,
            target_agent_ids: pendingAction.targetAgentIds,
            target_paths: pendingAction.targetPaths,
            shared_dir: sharedSkillsDir?.trim() || null,
          },
        });
      }
      setVerifyResult(res);
      if (res.status === "passed") {
        await onAfterMutate();
      }
    } catch (e) {
      setModalErr(String(e));
    } finally {
      setApplying(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* 顶部 Magpie 风格分段切换器 */}
      <div className="flex items-center justify-between gap-3">
        <div
          className={`inline-flex rounded-lg border p-1 ${
            isDark
              ? "border-white/[0.07] bg-[#15181E]"
              : "border-zinc-200/70 bg-white"
          }`}
        >
          <button
            type="button"
            onClick={() => setViewMode("library")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
              viewMode === "library"
                ? subtleCls
                : `${textMuted} hover:opacity-80`
            }`}
          >
            <Layers className="h-3.5 w-3.5" />
            <span>资源库视图（跨端同步）</span>
          </button>
          <button
            type="button"
            onClick={() => setViewMode("by_agent")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
              viewMode === "by_agent"
                ? subtleCls
                : `${textMuted} hover:opacity-80`
            }`}
          >
            <span>按 Agent 视图</span>
          </button>
        </div>

        <span className={`text-xs tabular-nums ${textMuted}`}>
          MCP {report.mcp_skill_report.mcp_servers.length} · Skills{" "}
          {allSkills.length} · 共享源库 {sharedSkills.length}
        </span>
      </div>

      {actionErr && (
        <NoticeBanner
          tone="danger"
          isDark={isDark}
          onClose={() => setActionErr(null)}
        >
          操作未执行：{actionErr}
        </NoticeBanner>
      )}

      {(report.mcp_skill_report.config_errors?.length ?? 0) > 0 && (
        <NoticeBanner tone="warn" isDark={isDark}>
          <div className="space-y-1">
            <div className="font-semibold">
              检测到 {report.mcp_skill_report.config_errors!.length} 处 MCP 配置文件存在语法错误：
            </div>
            {report.mcp_skill_report.config_errors!.map((ce, i) => (
              <div
                key={i}
                className="flex flex-wrap items-center justify-between gap-2 text-xs"
              >
                <span className="truncate">
                  {ce.agent_name}（{maskPath(ce.config_path, privacyMask)}）：{ce.detail}
                </span>
                <button
                  type="button"
                  onClick={() => revealItemInDir(ce.config_path)}
                  className="shrink-0 underline opacity-85 hover:opacity-100"
                >
                  打开所在位置
                </button>
              </div>
            ))}
          </div>
        </NoticeBanner>
      )}

      {/* MCP 区域 */}
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-[15px] font-semibold">MCP Server 跨端分发</h3>
          <span className={`text-xs ${textMuted}`}>
            点击矩阵单元格即可同步或移除（仅对 Full 支持 Agent 开放写入）
          </span>
        </div>

        {report.mcp_skill_report.mcp_servers.length === 0 ? (
          <div className={`${cardCls} p-6 text-center text-xs ${textMuted}`}>
            未扫描到 MCP Server 配置。
          </div>
        ) : viewMode === "library" ? (
          filteredMergedMcps.length === 0 ? (
            <div className={`${cardCls} p-6 text-center text-xs ${textMuted}`}>
              未找到匹配 “{searchQuery}” 的 MCP Server。
            </div>
          ) : (
            <div className={`${cardCls} overflow-x-auto`}>
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr
                    className={`border-b text-xs font-semibold ${dividerCls} ${subtleCls} ${textMuted}`}
                  >
                    <th className="min-w-[260px] px-4 py-2.5 font-semibold">
                      MCP Server / 入口
                    </th>
                    {installedAgents.map((ag) => (
                      <th
                        key={ag.id}
                        className="w-[96px] px-2 py-2.5 text-center font-semibold"
                      >
                        <AppTooltip
                          isDark={isDark}
                          content={`${ag.name}（${ag.support === "Full" ? "支持双向同步" : "仅只读探测"}）`}
                        >
                          <div className="mx-auto flex max-w-[90px] flex-col items-center gap-1">
                            <BrandIcon id={ag.id} name={ag.name} size={17} />
                            <span className="w-full truncate text-xs">
                              {ag.name}
                            </span>
                          </div>
                        </AppTooltip>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className={`divide-y ${dividerCls}`}>
                  {filteredMergedMcps.map((entry) => {
                    const st = mcpStatusMeta(entry.worstStatus, isDark);
                    const missingEnvMatch = Array.from(
                      entry.byAgent.values(),
                    ).find(
                      (m) =>
                        m.status === "MissingEnv" &&
                        fullSupportAgentIds.has(m.agent_id),
                    );

                    return (
                      <tr
                        key={entry.server_name}
                        className={`transition-colors ${
                          isDark ? "hover:bg-white/[0.02]" : "hover:bg-zinc-50/75"
                        }`}
                      >
                        <td className="px-4 py-3 align-middle">
                          <div className="min-w-0 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-sm font-semibold">
                                {entry.server_name}
                              </span>
                              <AppTooltip
                                isDark={isDark}
                                content={mcpStatusTip(
                                  entry.worstStatus,
                                  entry.sample.detail,
                                )}
                              >
                                {entry.worstStatus === "Healthy" ? (
                                  <span className="cursor-help">
                                    <StatusDot
                                      tone="ok"
                                      label={st.label}
                                      isDark={isDark}
                                    />
                                  </span>
                                ) : (
                                  <span
                                    className={`shrink-0 cursor-help whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-semibold ${st.cls}`}
                                  >
                                    {st.label}
                                  </span>
                                )}
                              </AppTooltip>
                              {missingEnvMatch && (
                                <AppTooltip
                                  isDark={isDark}
                                  content="打开安全填表弹窗并生成 Diff 预览，写入前自动备份快照，支持一键回滚。"
                                >
                                  <button
                                    type="button"
                                    onClick={() =>
                                      handleOpenPatchEnv(missingEnvMatch)
                                    }
                                    className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-semibold ${ghostBtnCls}`}
                                  >
                                    <KeyRound className="h-3.5 w-3.5 shrink-0" />
                                    <span>补全环境变量</span>
                                  </button>
                                </AppTooltip>
                              )}
                              {entry.worstStatus !== "Healthy" && (
                                <AppTooltip
                                  isDark={isDark}
                                  content={`打开配置文件所在位置：${maskPath(entry.sample.config_path, privacyMask)}`}
                                >
                                  <button
                                    type="button"
                                    onClick={() =>
                                      void revealItemInDir(
                                        entry.sample.config_path,
                                      ).catch((e) =>
                                        setActionErr(
                                          `打开配置失败：${String(e)}`,
                                        ),
                                      )
                                    }
                                    className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-semibold ${ghostBtnCls}`}
                                  >
                                    <FolderOpen className="h-3.5 w-3.5 shrink-0" />
                                    <span>打开配置</span>
                                  </button>
                                </AppTooltip>
                              )}
                            </div>
                            <div
                              className={`max-w-[460px] select-text truncate font-mono text-xs ${textMuted}`}
                              title={maskPath(
                                entry.command_or_url || "-",
                                privacyMask,
                              )}
                            >
                              {maskPath(
                                entry.command_or_url || "-",
                                privacyMask,
                              )}
                            </div>
                          </div>
                        </td>

                        {installedAgents.map((ag) => {
                          const match = entry.byAgent.get(ag.id);
                          const isHealthy = match?.status === "Healthy";
                          const isWarn = Boolean(
                            match && match.status !== "Healthy",
                          );
                          const canWrite = ag.support === "Full";

                          const tooltip = match
                            ? `${ag.name} · ${match.detail}\n配置: ${maskPath(
                                match.config_path,
                                privacyMask,
                              )}${canWrite ? "\n点击从该 Agent 移除" : "\n仅只读（非 Full 支持）"}`
                            : `${ag.name} · 未接入此 MCP${
                                canWrite
                                  ? "\n点击一键同步至此 Agent"
                                  : "\n仅只读（非 Full 支持）"
                              }`;

                          return (
                            <td
                              key={ag.id}
                              className="px-2 py-3 text-center align-middle"
                            >
                              <AppTooltip isDark={isDark} content={tooltip}>
                                <button
                                  type="button"
                                  disabled={!canWrite}
                                  onClick={() =>
                                    void handleToggleMcpAgent(entry, ag)
                                  }
                                  className={`mx-auto inline-flex h-7 w-7 items-center justify-center rounded-lg border transition ${
                                    canWrite
                                      ? "cursor-pointer"
                                      : "cursor-not-allowed opacity-60"
                                  } ${
                                    isHealthy
                                      ? isDark
                                        ? "border-[#30CCA4]/30 bg-[#30CCA4]/14 text-[#73DEC0] hover:border-rose-400/40 hover:bg-rose-400/12 hover:text-rose-300"
                                        : "border-[#1F9E78]/25 bg-[#1F9E78]/10 text-[#157558] hover:border-rose-400/40 hover:bg-rose-50 hover:text-rose-600"
                                      : isWarn
                                        ? isDark
                                          ? "border-amber-400/35 bg-amber-400/14 text-amber-300 hover:border-amber-400/60"
                                          : "border-amber-400/50 bg-amber-50 text-amber-700 hover:border-amber-500"
                                        : canWrite
                                          ? isDark
                                            ? "border-dashed border-white/[0.12] bg-transparent text-zinc-500 hover:border-[#5A84EB]/60 hover:bg-[#5A84EB]/10 hover:text-[#9BB8F7]"
                                            : "border-dashed border-zinc-300 bg-transparent text-zinc-400 hover:border-[#3A62C4]/60 hover:bg-[#3A62C4]/[0.06] hover:text-[#3A62C4]"
                                          : isDark
                                            ? "border-transparent bg-transparent text-zinc-600"
                                            : "border-transparent bg-transparent text-zinc-300"
                                  }`}
                                >
                                  {isHealthy ? (
                                    <Check className="h-3.5 w-3.5" />
                                  ) : isWarn ? (
                                    <AlertTriangle className="h-3.5 w-3.5" />
                                  ) : canWrite ? (
                                    <Plus className="h-3.5 w-3.5" />
                                  ) : (
                                    <Minus className="h-3 w-3" />
                                  )}
                                </button>
                              </AppTooltip>
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )
        ) : filteredAgentMcps.length === 0 ? (
          <div className={`${cardCls} p-6 text-center text-xs ${textMuted}`}>
            未找到匹配 “{searchQuery}” 的 MCP Server。
          </div>
        ) : (
          <div className={`${cardCls} divide-y ${dividerCls} px-4`}>
            {filteredAgentMcps.map((m, i) => {
              const st = mcpStatusMeta(m.status, isDark);
              const canWriteEnv = fullSupportAgentIds.has(m.agent_id);
              return (
                <div
                  key={i}
                  className="flex items-center justify-between gap-3 py-3 text-xs"
                >
                  <div className="flex min-w-0 flex-1 items-center gap-3">
                    <div
                      className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${iconBoxCls(isDark)}`}
                    >
                      <BrandIcon id={m.agent_id} name={m.agent_name} size={19} />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold">{m.agent_name}</span>
                        <span className={textMuted}>/</span>
                        <span className="font-semibold">{m.server_name}</span>
                      </div>
                      <div className={`mt-0.5 truncate ${textMuted}`}>
                        <span className="select-text font-mono">
                          {maskPath(m.command_or_url, privacyMask)}
                        </span>{" "}
                        · {m.detail}
                      </div>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    {m.status !== "Healthy" && (
                      <AppTooltip
                        isDark={isDark}
                        content={`打开配置文件所在位置：${maskPath(m.config_path, privacyMask)}`}
                      >
                        <button
                          type="button"
                          onClick={() =>
                            void revealItemInDir(m.config_path).catch((e) =>
                              setActionErr(`打开配置失败：${String(e)}`),
                            )
                          }
                          className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-semibold ${ghostBtnCls}`}
                        >
                          <FolderOpen className="h-3.5 w-3.5" />
                          <span>打开配置</span>
                        </button>
                      </AppTooltip>
                    )}
                    {m.status === "MissingEnv" && (
                      <AppTooltip
                        isDark={isDark}
                        content={
                          canWriteEnv
                            ? "打开安全填表弹窗并生成 Diff 预览，写入前自动备份快照，支持一键回滚。"
                            : "仅支持 Full 兼容级别 Agent 自动写入环境变量（请手动前往配置补全）。"
                        }
                      >
                        <button
                          type="button"
                          disabled={!canWriteEnv}
                          onClick={() => handleOpenPatchEnv(m)}
                          className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-semibold disabled:cursor-not-allowed disabled:opacity-45 ${ghostBtnCls}`}
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                          <span>补全变量</span>
                        </button>
                      </AppTooltip>
                    )}
                    <AppTooltip
                      isDark={isDark}
                      content={mcpStatusTip(m.status, m.detail)}
                    >
                      <span
                        className={`shrink-0 cursor-help whitespace-nowrap rounded px-2 py-0.5 text-xs font-semibold ${st.cls}`}
                      >
                        {st.label}
                      </span>
                    </AppTooltip>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Skills 共享资产库与分发 */}
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-[15px] font-semibold">
            Skills 共享资产库与零拷贝分发
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleOpenSharedDir}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-semibold ${ghostBtnCls}`}
            >
              <FolderOpen className="h-3.5 w-3.5" />
              <span>打开共享库</span>
            </button>
            <input
              type="text"
              value={customDir}
              onChange={(e) => setCustomDir(e.target.value)}
              placeholder="输入自定义 Skills 目录..."
              className={`w-56 rounded-lg border px-2.5 py-1 text-xs outline-none ${
                isDark
                  ? "border-white/[0.07] bg-[#15181E] text-zinc-100 placeholder:text-zinc-500"
                  : "border-zinc-200/70 bg-white text-zinc-900 placeholder:text-zinc-400"
              }`}
            />
            <button
              type="button"
              onClick={handleScanCustomDir}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-semibold ${ghostBtnCls}`}
            >
              <FolderSearch className="h-3.5 w-3.5" />
              <span>扫描自定义目录</span>
            </button>
          </div>
        </div>

        {viewMode === "library" ? (
          groupedSkills.length === 0 ? (
          <div
            className={`${cardCls} flex flex-col items-center justify-center gap-2.5 p-7 text-center`}
          >
            <EmptySkillsIllustration isDark={isDark} />
            <div>
              <div className="text-sm font-semibold">
                {q
                  ? `未找到匹配 “${searchQuery}” 的 Skill`
                  : customScanned
                    ? "指定目录下未发现规范的 Skill（需含 SKILL.md）"
                    : "当前 Agent 目录与共享源库暂未发现 Skill"}
              </div>
              <div className={`mt-1 text-xs ${textMuted}`}>
                可将 Skill 目录放入共享库或通过上方「扫描自定义目录」导入
              </div>
            </div>
          </div>
        ) : (
          <div className={`${cardCls} overflow-hidden`}>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr
                    className={`border-b text-xs font-semibold ${dividerCls} ${subtleCls} ${textMuted}`}
                  >
                    <th className="min-w-[260px] px-4 py-2.5 font-semibold">
                      Skill 名称 · 指纹与共享状态
                    </th>
                    {skillCapableAgents.map((ag) => (
                      <th
                        key={ag.id}
                        className="w-[96px] px-2 py-2.5 text-center font-semibold"
                      >
                        <AppTooltip isDark={isDark} content={ag.name}>
                          <div className="mx-auto flex max-w-[90px] flex-col items-center gap-1">
                            <BrandIcon id={ag.id} name={ag.name} size={17} />
                            <span className="w-full truncate text-xs">
                              {ag.name}
                            </span>
                          </div>
                        </AppTooltip>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className={`divide-y ${dividerCls}`}>
                  {groupedSkills.map(([skillName, instances]) => {
                    const inShared = sharedSkillNames.has(skillName);
                    const sharedEntry = sharedSkills.find(
                      (s) => s.name === skillName,
                    );
                    const hasDrift = instances.some((s) => s.version_drifted);
                    const writableInstances = instances.filter(
                      isSkillWritableForLink,
                    );
                    const writableStandaloneCount = writableInstances.filter(
                      (s) => !s.is_link,
                    ).length;
                    const writableShaSet = new Set(
                      writableInstances
                        .map((s) => s.content_sha256)
                        .filter((sha): sha is string => Boolean(sha)),
                    );
                    const sampleSha =
                      sharedEntry?.content_sha256 ??
                      instances.find((s) => s.content_sha256)?.content_sha256 ??
                      null;
                    const promoteCandidate =
                      instances.find((s) => !isSkillReadOnly(s)) ?? null;
                    const canUnify =
                      writableInstances.length > 0 &&
                      (writableShaSet.size > 1 || writableStandaloneCount > 1);
                    const hasBrokenAny = instances.some((s) => s.broken_link);
                    const linkedCount = instances.filter(
                      (s) => s.is_link && !s.broken_link,
                    ).length;
                    const readOnlyCount = instances.filter(isSkillReadOnly).length;

                    return (
                      <tr
                        key={skillName}
                        className={`transition-colors ${
                          isDark ? "hover:bg-white/[0.02]" : "hover:bg-zinc-50/75"
                        }`}
                      >
                        <td className="px-4 py-2.5 align-middle">
                          <div className="min-w-0 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-sm font-semibold">
                                {skillName}
                              </span>
                              {sampleSha && (
                                <AppTooltip
                                  isDark={isDark}
                                  content="基于目录内全部文件规范化计算的内容 SHA-256 摘要，用于精准比对各 Agent 下副本是否一致。"
                                >
                                  <span
                                    className={`shrink-0 cursor-help font-mono text-xs ${textMuted}`}
                                  >
                                    #{sampleSha.slice(0, 8)}
                                  </span>
                                </AppTooltip>
                              )}
                              {inShared && (
                                <AppTooltip
                                  isDark={isDark}
                                  content="已纳管至共享 Skills 资产库，可通过符号链接 / NTFS 联接同步分发至各 Agent，修改一处全端生效。"
                                >
                                  <span className="cursor-help">
                                    <StatusDot
                                      tone="ok"
                                      label="共享库"
                                      isDark={isDark}
                                    />
                                  </span>
                                </AppTooltip>
                              )}
                              {hasDrift && (
                                <AppTooltip
                                  isDark={isDark}
                                  content="检测到部分 Agent 目录下的同名 Skill 内容哈希不一致（版本分叉），可点击「统一为共享链接」一键对齐。"
                                >
                                  <span
                                    className={`shrink-0 cursor-help whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-semibold ${
                                      isDark
                                        ? "bg-amber-400/15 text-amber-300"
                                        : "bg-amber-100 text-amber-800"
                                    }`}
                                  >
                                    <GlossaryTerm
                                      term="版本漂移"
                                      isDark={isDark}
                                    />
                                  </span>
                                </AppTooltip>
                              )}
                              {!inShared && promoteCandidate && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleSkillAction(
                                      "promote",
                                      skillName,
                                      undefined,
                                      promoteCandidate.path,
                                    )
                                  }
                                  className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-semibold ${ghostBtnCls}`}
                                >
                                  <ArrowUpRight className="h-3.5 w-3.5 shrink-0" />
                                  <span>导入共享库</span>
                                </button>
                              )}
                              {canUnify && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    const baselinePool = instances.filter(
                                      (s) => !isSkillReadOnly(s),
                                    );
                                    setUnifyModal({
                                      skillName,
                                      candidates: baselinePool,
                                      selectedBaselinePath:
                                        sharedEntry?.path ??
                                        baselinePool[0].path,
                                    });
                                  }}
                                  className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-semibold ${primaryBtnCls}`}
                                >
                                  <Link2 className="h-3.5 w-3.5 shrink-0" />
                                  <span>统一链接</span>
                                </button>
                              )}
                            </div>

                            <div
                              className={`flex flex-wrap items-center gap-2 text-xs ${textMuted}`}
                            >
                              <span>
                                已部署 {instances.length} 端
                                {linkedCount > 0
                                  ? ` · 链接复用 ${linkedCount}`
                                  : ""}
                                {readOnlyCount > 0
                                  ? ` · 只读 ${readOnlyCount}`
                                  : ""}
                              </span>
                              {hasBrokenAny && (
                                <span
                                  className={
                                    isDark ? "text-rose-300" : "text-rose-600"
                                  }
                                >
                                  · 存在断链
                                </span>
                              )}
                            </div>
                          </div>
                        </td>

                        {skillCapableAgents.map((ag) => {
                          const slot = resolveAgentSkillSlot(instances, ag.id);
                          const inst = slot.instance;
                          const isInstReadOnly = Boolean(
                            inst && !isSkillWritableForLink(inst),
                          );
                          const isBrokenLink = Boolean(
                            inst?.is_link && inst.broken_link,
                          );
                          const isLinked = Boolean(
                            inst?.is_link && !inst.broken_link,
                          );
                          const isStandalone = Boolean(inst && !inst.is_link);
                          const canClick =
                            !slot.hasAmbiguousWritable &&
                            !isInstReadOnly &&
                            (isLinked ||
                              isBrokenLink ||
                              (inShared && !inst) ||
                              (inShared && isStandalone));

                          const tip = slot.hasAmbiguousWritable
                            ? `${ag.name} · 检测到多个可写同名目录\n请切换至「按 Agent 视图」核对目标路径`
                            : isInstReadOnly && inst
                              ? `${ag.name} · ${getSkillReadOnlyReason(inst)}\n路径：${maskPath(inst.path, privacyMask)}\n（不会修改默认 skills 目录）`
                              : isBrokenLink
                                ? `${ag.name} · 链接已断裂（目标缺失）${
                                    inShared
                                      ? "\n点击重新链接至共享源库（或先拆链清理）"
                                      : "\n点击安全移除失效断链"
                                  }`
                                : isLinked
                                  ? `${ag.name} · 已通过 Junction/Symlink 复用\n点击安全解除链接（共享源库不受影响）`
                                  : isStandalone
                                    ? `${ag.name} · 独立副本${
                                        inShared
                                          ? "\n点击备份旧副本并切换为共享链接"
                                          : "\n请先点击左侧「导入共享库」"
                                      }`
                                    : `${ag.name} · 未安装此 Skill${
                                        inShared
                                          ? "\n点击通过链接零拷贝接入"
                                          : "\n请先导入共享库"
                                      }`;

                          return (
                            <td
                              key={ag.id}
                              className="px-2 py-2.5 text-center align-middle"
                            >
                              <AppTooltip isDark={isDark} content={tip}>
                                <button
                                  type="button"
                                  disabled={!canClick}
                                  onClick={() => {
                                    if (!canClick) return;
                                    if (isBrokenLink) {
                                      void handleSkillAction(
                                        inShared ? "link" : "unlink",
                                        skillName,
                                        ag.id,
                                        undefined,
                                        inst?.path,
                                      );
                                    } else if (isLinked) {
                                      void handleSkillAction(
                                        "unlink",
                                        skillName,
                                        ag.id,
                                        undefined,
                                        inst?.path,
                                      );
                                    } else if (inShared) {
                                      void handleSkillAction(
                                        "link",
                                        skillName,
                                        ag.id,
                                        undefined,
                                        inst?.path,
                                      );
                                    }
                                  }}
                                  className={`mx-auto inline-flex h-7 w-7 items-center justify-center rounded-lg border transition ${
                                    canClick
                                      ? "cursor-pointer"
                                      : "cursor-not-allowed"
                                  } ${
                                    isBrokenLink
                                      ? isDark
                                        ? "border-rose-400/35 bg-rose-400/14 text-rose-300 hover:border-rose-400/60"
                                        : "border-rose-400/45 bg-rose-50 text-rose-600 hover:border-rose-500"
                                      : isInstReadOnly
                                        ? isDark
                                          ? "border-white/[0.08] bg-white/[0.04] text-zinc-400"
                                          : "border-zinc-200/80 bg-zinc-100/80 text-zinc-500"
                                        : isLinked
                                          ? isDark
                                            ? "border-[#5A84EB]/35 bg-[#5A84EB]/15 text-[#9BB8F7] hover:border-rose-400/40 hover:bg-rose-400/12 hover:text-rose-300"
                                            : "border-[#3A62C4]/30 bg-[#3A62C4]/10 text-[#2E50A6] hover:border-rose-400/40 hover:bg-rose-50 hover:text-rose-600"
                                          : isStandalone
                                            ? isDark
                                              ? "border-[#30CCA4]/30 bg-[#30CCA4]/14 text-[#73DEC0] hover:border-[#5A84EB]/50"
                                              : "border-[#1F9E78]/25 bg-[#1F9E78]/10 text-[#157558] hover:border-[#3A62C4]/50"
                                            : canClick
                                              ? isDark
                                                ? "border-dashed border-white/[0.13] bg-transparent text-zinc-500 hover:border-[#5A84EB]/60 hover:bg-[#5A84EB]/10 hover:text-[#9BB8F7]"
                                                : "border-dashed border-zinc-300 bg-transparent text-zinc-400 hover:border-[#3A62C4]/60 hover:bg-[#3A62C4]/[0.06] hover:text-[#3A62C4]"
                                              : isDark
                                                ? "border-transparent bg-transparent text-zinc-700"
                                                : "border-transparent bg-transparent text-zinc-300"
                                  }`}
                                >
                                  {isBrokenLink ? (
                                    <AlertTriangle className="h-3.5 w-3.5" />
                                  ) : isInstReadOnly ? (
                                    <Lock className="h-3 w-3" />
                                  ) : isLinked ? (
                                    <Link2 className="h-3.5 w-3.5" />
                                  ) : isStandalone ? (
                                    <Check className="h-3.5 w-3.5" />
                                  ) : canClick ? (
                                    <Plus className="h-3.5 w-3.5" />
                                  ) : (
                                    <Minus className="h-3 w-3" />
                                  )}
                                </button>
                              </AppTooltip>
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {/* 矩阵图例条 */}
            <div
              className={`flex flex-wrap items-center justify-between gap-2 border-t px-4 py-2.5 text-xs ${dividerCls} ${subtleCls} ${textMuted}`}
            >
              <div className="flex flex-wrap items-center gap-3.5">
                <span className="inline-flex items-center gap-1">
                  <Link2 className="h-3 w-3 text-[#3A62C4] dark:text-[#7AA0F5]" />
                  <span>
                    <GlossaryTerm term="Junction" isDark={isDark} /> 共享链接
                  </span>
                </span>
                <span className="inline-flex items-center gap-1">
                  <Check className="h-3 w-3 text-[#1F9E78] dark:text-[#34D4A7]" />
                  <span>独立副本</span>
                </span>
                <span className="inline-flex items-center gap-1">
                  <Lock className="h-3 w-3 opacity-75" />
                  <span>内置/只读</span>
                </span>
                <span className="inline-flex items-center gap-1">
                  <Plus className="h-3 w-3 opacity-75" />
                  <span>点击零拷贝接入</span>
                </span>
              </div>
              <span className="tabular-nums">
                共 {groupedSkills.length} 项 Skill · {skillCapableAgents.length}{" "}
                个支持端
              </span>
            </div>
          </div>
        )
        ) : (() => {
          const withSkills = skillsByAgent.filter((g) => g.skills.length > 0);
          const emptyAgents = skillsByAgent.filter((g) => g.skills.length === 0);
          if (skillsByAgent.length === 0 || (q && withSkills.length === 0 && emptyAgents.length === 0)) {
            return (
              <div className={`${cardCls} p-6 text-center text-xs ${textMuted}`}>
                {q ? `未找到匹配 “${searchQuery}” 的 Agent 或 Skill。` : "当前 Agent 目录与共享源库暂未发现 Skill。"}
              </div>
            );
          }
          return (
            <div className="space-y-3">
              {withSkills.map((group) => {
                const driftCount = group.skills.filter((s) => s.version_drifted).length;
                const linkedCount = group.skills.filter((s) => s.is_link && !s.broken_link).length;
                return (
                  <div key={group.agentId} className={`${cardCls} overflow-hidden`}>
                    <div
                      className={`flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5 text-xs ${dividerCls}`}
                    >
                      <div className="flex items-center gap-2.5">
                        <div
                          className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg ${iconBoxCls(isDark)}`}
                        >
                          <BrandIcon
                            id={group.agentId}
                            name={group.agentName}
                            size={17}
                          />
                        </div>
                        <span className="text-[13.5px] font-semibold">
                          {group.agentName}
                        </span>
                        <span
                          className={`rounded px-2 py-0.5 text-xs font-semibold tabular-nums ${subtleCls} ${textSecondary}`}
                        >
                          {group.skills.length} 个 Skill
                        </span>
                        {linkedCount > 0 && (
                          <span
                            className={`rounded px-2 py-0.5 text-xs font-semibold tabular-nums ${
                              isDark
                                ? "bg-sky-400/15 text-sky-300"
                                : "bg-sky-50 text-sky-700"
                            }`}
                          >
                            已链 {linkedCount}
                          </span>
                        )}
                        {driftCount > 0 && (
                          <span
                            className={`rounded px-2 py-0.5 text-xs font-semibold tabular-nums ${
                              isDark
                                ? "bg-amber-400/15 text-amber-300"
                                : "bg-amber-100 text-amber-800"
                            }`}
                          >
                            漂移 {driftCount}
                          </span>
                        )}
                      </div>
                    </div>

                    <div className={`divide-y ${dividerCls} px-4`}>
                      {group.skills.map((sk, idx) => {
                        const inShared = sharedSkillNames.has(sk.skill_name);
                        const isReadOnly = isSkillReadOnly(sk);
                        const readOnlyReason = isReadOnly
                          ? getSkillReadOnlyReason(sk)
                          : "";
                        const canLinkAgent = isSkillWritableForLink(sk);
                        return (
                          <div
                            key={`${sk.skill_name}-${idx}`}
                            className="flex flex-wrap items-center justify-between gap-3 py-2.5 text-xs"
                          >
                            <div className="min-w-0 flex-1 space-y-0.5">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="text-[13px] font-semibold">
                                  {sk.skill_name}
                                </span>
                                {isReadOnly && (
                                  <AppTooltip isDark={isDark} content={readOnlyReason}>
                                    <span
                                      className={`shrink-0 cursor-help whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-semibold ${
                                        isDark
                                          ? "bg-white/[0.06] text-zinc-400"
                                          : "bg-zinc-200/80 text-zinc-600"
                                      }`}
                                    >
                                      只读
                                    </span>
                                  </AppTooltip>
                                )}
                                <span
                                  className={`shrink-0 whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-semibold ${
                                    sk.broken_link
                                      ? isDark
                                        ? "bg-red-400/15 text-red-300"
                                        : "bg-red-50 text-red-700"
                                      : sk.is_link
                                        ? isDark
                                          ? "bg-sky-400/15 text-sky-300"
                                          : "bg-sky-50 text-sky-700"
                                        : `${subtleCls} ${textSecondary}`
                                  }`}
                                >
                                  {sk.broken_link
                                    ? "断链"
                                    : sk.is_link
                                      ? "Junction/Symlink"
                                      : "独立副本"}
                                </span>
                                {inShared && (
                                  <span
                                    className={`shrink-0 whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-semibold ${
                                      isDark
                                        ? "bg-emerald-400/15 text-emerald-300"
                                        : "bg-emerald-100 text-emerald-800"
                                    }`}
                                  >
                                    已入共享库
                                  </span>
                                )}
                                {sk.content_sha256 && (
                                  <span
                                    className={`shrink-0 whitespace-nowrap rounded px-1.5 py-0.5 font-mono text-xs ${subtleCls} ${textSecondary}`}
                                  >
                                    #{sk.content_sha256.slice(0, 8)}
                                  </span>
                                )}
                                {sk.version_drifted && (
                                  <span
                                    className={`shrink-0 whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-semibold ${
                                      isDark
                                        ? "bg-amber-400/15 text-amber-300"
                                        : "bg-amber-100 text-amber-800"
                                    }`}
                                  >
                                    版本漂移
                                  </span>
                                )}
                              </div>
                              <div
                                className={`select-text truncate font-mono text-xs ${textMuted}`}
                                title={maskPath(sk.path, privacyMask)}
                              >
                                {maskPath(sk.path, privacyMask)}
                              </div>
                            </div>

                            <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                              {!isReadOnly && !inShared && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleSkillAction(
                                      "promote",
                                      sk.skill_name,
                                      undefined,
                                      sk.path,
                                    )
                                  }
                                  className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded px-2 py-1 text-xs font-semibold ${ghostBtnCls}`}
                                >
                                  <ArrowUpRight className="h-3 w-3 shrink-0" />
                                  <span>导入共享库</span>
                                </button>
                              )}
                              {canLinkAgent && sk.broken_link && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleSkillAction(
                                      inShared ? "link" : "unlink",
                                      sk.skill_name,
                                      group.agentId,
                                      undefined,
                                      sk.path,
                                    )
                                  }
                                  className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded px-2 py-1 text-xs font-semibold ${ghostBtnCls}`}
                                >
                                  <Link2 className="h-3 w-3 shrink-0" />
                                  <span>{inShared ? "修复链接" : "清理断链"}</span>
                                </button>
                              )}
                              {canLinkAgent && !sk.broken_link && sk.is_link && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleSkillAction(
                                      "unlink",
                                      sk.skill_name,
                                      group.agentId,
                                      undefined,
                                      sk.path,
                                    )
                                  }
                                  className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded px-2 py-1 text-xs font-semibold ${ghostBtnCls}`}
                                >
                                  <span>解除链接</span>
                                </button>
                              )}
                              {canLinkAgent && !sk.is_link && inShared && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleSkillAction(
                                      "link",
                                      sk.skill_name,
                                      group.agentId,
                                      undefined,
                                      sk.path,
                                    )
                                  }
                                  className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded px-2 py-1 text-xs font-semibold ${primaryBtnCls}`}
                                >
                                  <Link2 className="h-3 w-3 shrink-0" />
                                  <span>切换为共享链接</span>
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() =>
                                  void revealItemInDir(sk.path).catch((e) =>
                                    setActionErr(`打开目录失败：${String(e)}`),
                                  )
                                }
                                className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded px-2 py-1 text-xs font-semibold ${ghostBtnCls}`}
                              >
                                <FolderOpen className="h-3 w-3 shrink-0" />
                                <span>打开目录</span>
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                );
              })}

              {emptyAgents.length > 0 && (
                <div
                  className={`${cardCls} flex flex-wrap items-center gap-2 px-4 py-3 text-xs ${textMuted}`}
                >
                  <span className="font-semibold">暂未安装 Skill 的 Agent：</span>
                  {emptyAgents.map((g) => (
                    <span
                      key={g.agentId}
                      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 ${
                        isDark
                          ? "border-white/[0.06] bg-white/[0.02]"
                          : "border-zinc-200/70 bg-zinc-50"
                      }`}
                    >
                      <BrandIcon id={g.agentId} name={g.agentName} size={14} />
                      <span>{g.agentName}</span>
                    </span>
                  ))}
                </div>
              )}
            </div>
          );
        })()}
      </div>

      {/* 补全环境变量弹窗 */}
      <AppModal
        open={Boolean(envModal)}
        onOpenChange={(open) => {
          if (!open) setEnvModal(null);
        }}
        isDark={isDark}
        maxWidthClass="max-w-md"
      >
        {envModal && (
          <div className="space-y-4 p-5 text-xs">
            <div>
              <h3 className="text-[15px] font-semibold">
                补全 MCP「{envModal.mcp.server_name}」环境变量
              </h3>
              <p className={`mt-1 ${textMuted}`}>
                写入前将在 Diff 预览中自动打码 KEY/TOKEN/SECRET，真实值仅写入本地配置
              </p>
            </div>
            <div className="space-y-2.5">
              <div>
                <label className="mb-1 block font-semibold">变量名</label>
                <input
                  type="text"
                  value={envModal.keyName}
                  onChange={(e) =>
                    setEnvModal({ ...envModal, keyName: e.target.value })
                  }
                  className={`w-full rounded-lg border px-3 py-1.5 font-mono outline-none ${
                    isDark
                      ? "border-white/[0.08] bg-[#1C2028] text-zinc-100"
                      : "border-zinc-200 bg-zinc-50 text-zinc-900"
                  }`}
                />
              </div>
              <div>
                <label className="mb-1 block font-semibold">变量值</label>
                <input
                  type="password"
                  value={envModal.valueText}
                  onChange={(e) =>
                    setEnvModal({ ...envModal, valueText: e.target.value })
                  }
                  placeholder="输入环境变量值..."
                  className={`w-full rounded-lg border px-3 py-1.5 font-mono outline-none ${
                    isDark
                      ? "border-white/[0.08] bg-[#1C2028] text-zinc-100"
                      : "border-zinc-200 bg-zinc-50 text-zinc-900"
                  }`}
                />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setEnvModal(null)}
                className={`rounded-lg px-3 py-1.5 font-semibold ${ghostBtnCls}`}
              >
                取消
              </button>
              <button
                type="button"
                onClick={handlePlanPatchEnv}
                className={`rounded-lg px-3.5 py-1.5 font-semibold ${primaryBtnCls}`}
              >
                预览 Diff
              </button>
            </div>
          </div>
        )}
      </AppModal>

      {/* 统一为共享链接选定基准版本弹窗 */}
      <AppModal
        open={Boolean(unifyModal)}
        onOpenChange={(open) => {
          if (!open) setUnifyModal(null);
        }}
        isDark={isDark}
        maxWidthClass="max-w-lg"
      >
        {unifyModal && (
          <div className="space-y-4 p-5 text-xs">
            <div>
              <h3 className="text-[15px] font-semibold">
                统一「{unifyModal.skillName}」为共享链接
              </h3>
              <p className={`mt-1 ${textMuted}`}>
                请选择保留为基准源的版本；其余 Agent 下的旧实体副本将自动备份至快照隔离目录后再建链，支持随时无损回滚
              </p>
            </div>
            <div className="space-y-2">
              {unifyModal.candidates.map((c, i) => (
                <label
                  key={i}
                  className={`flex cursor-pointer items-center justify-between gap-3 rounded-lg border p-2.5 ${
                    unifyModal.selectedBaselinePath === c.path
                      ? isDark
                        ? "border-zinc-200 bg-[#1C2028]"
                        : "border-zinc-900 bg-zinc-50"
                      : isDark
                        ? "border-white/[0.07]"
                        : "border-zinc-200/70"
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <input
                      type="radio"
                      name="baseline"
                      checked={unifyModal.selectedBaselinePath === c.path}
                      onChange={() =>
                        setUnifyModal({
                          ...unifyModal,
                          selectedBaselinePath: c.path,
                        })
                      }
                    />
                    <div className="min-w-0">
                      <div className="font-semibold">{c.agent_name}</div>
                      <div className={`truncate font-mono text-xs ${textMuted}`}>
                        {maskPath(c.path, privacyMask)}
                      </div>
                    </div>
                  </div>
                  {c.content_sha256 && (
                    <span className={`font-mono text-xs ${textMuted}`}>
                      #{c.content_sha256.slice(0, 8)}
                    </span>
                  )}
                </label>
              ))}
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setUnifyModal(null)}
                className={`rounded-lg px-3 py-1.5 font-semibold ${ghostBtnCls}`}
              >
                取消
              </button>
              <button
                type="button"
                onClick={handlePlanUnify}
                className={`rounded-lg px-3.5 py-1.5 font-semibold ${primaryBtnCls}`}
              >
                预览备份与建链清单
              </button>
            </div>
          </div>
        )}
      </AppModal>

      {/* Diff 预览确认框 */}
      {pendingAction && (
        <DiffPreviewModal
          plan={pendingAction.plan}
          applying={applying}
          verifyResult={verifyResult}
          applyError={modalErr}
          privacyMask={privacyMask}
          onApply={handleApplyPending}
          onClose={() => {
            if (applying) return;
            setPendingAction(null);
            setModalErr(null);
            setVerifyResult(null);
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
