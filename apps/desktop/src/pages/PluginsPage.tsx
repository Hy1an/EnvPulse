import { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import {
  AlertTriangle,
  FolderOpen,
  PackagePlus,
  Terminal,
  Trash2,
} from "lucide-react";
import { BrandIcon } from "../components/BrandIcon";
import { DiffPreviewModal } from "../components/DiffPreviewModal";
import {
  AppModal,
  AppTooltip,
  filterTabCls,
  GlossaryTerm,
  iconBoxCls,
  NoticeBanner,
  ToggleSwitch,
} from "../components/Visuals";
import type {
  DshCliResult,
  FixPlan,
  FullScanReport,
  PluginAsset,
  PluginHealth,
  PluginHost,
  PluginSourceKind,
  VerifyStatus,
} from "../types";
import { formatBytes, maskPath } from "../utils";

type HostFilter = "all" | PluginHost;

function hostLabel(host: PluginHost): string {
  switch (host) {
    case "dsh":
      return "DSH";
    case "pi":
      return "Pi";
    case "open_code":
      return "OpenCode";
    case "claude_code":
      return "Claude Code";
  }
}

function hostBrandId(host: PluginHost): string {
  switch (host) {
    case "dsh":
      return "deepseek_harness";
    case "pi":
      return "pi";
    case "open_code":
      return "opencode";
    case "claude_code":
      return "claude_code";
  }
}

function sourceLabel(kind: PluginSourceKind): string {
  switch (kind) {
    case "bundle":
      return "Bundle";
    case "user_patch":
      return "Patch";
    case "local_dir":
      return "本地目录";
    case "package_ref":
      return "包引用";
    case "marketplace":
      return "Marketplace";
  }
}

function healthMeta(h: PluginHealth, isDark: boolean) {
  switch (h) {
    case "healthy":
      return {
        label: "正常",
        tip: "插件清单与入口文件完整，宿主可正常加载。",
        cls: isDark
          ? "bg-emerald-400/15 text-emerald-300"
          : "bg-emerald-100 text-emerald-800",
      };
    case "missing_entry":
      return {
        label: "入口缺失",
        tip: "插件配置或目录仍存在，但声明的入口文件（如 package.json main / index.ts / SKILL.md）在磁盘上找不到，启动时无法加载。",
        cls: isDark
          ? "bg-red-400/15 text-red-300"
          : "bg-red-100 text-red-800",
      };
    case "config_mismatch":
      return {
        label: "配置异常",
        tip: "插件配置文件格式解析异常或字段不匹配，建议打开所在目录核对语法。",
        cls: isDark
          ? "bg-amber-400/15 text-amber-300"
          : "bg-amber-100 text-amber-800",
      };
    case "orphan":
      return {
        label: "未注册缓存",
        tip: "本地残留有该插件目录，但未在宿主已启用清单中注册；如确认不再需要可移入回收站。",
        cls: isDark
          ? "bg-amber-400/15 text-amber-300"
          : "bg-amber-100 text-amber-800",
      };
  }
}

function extractPluginKey(plugin: PluginAsset): string {
  if (plugin.toggle_key && plugin.toggle_key.trim().length > 0) {
    return plugin.toggle_key;
  }
  if (plugin.host_agent === "dsh") {
    const parts = plugin.id.split(":");
    return parts[parts.length - 1] || plugin.name;
  }
  return plugin.name;
}

export function PluginsPage({
  report,
  privacyMask,
  searchQuery,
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
  privacyMask: boolean;
  searchQuery: string;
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
  const pluginReport = report.plugin_report ?? {
    plugins: [],
    dsh_profiles: [],
    dsh_cli_available: false,
  };
  const plugins = pluginReport.plugins;

  const [hostFilter, setHostFilter] = useState<HostFilter>("all");
  const [dshProfile, setDshProfile] = useState<string>("all");

  // Toggle Diff 预览状态
  const [pendingToggle, setPendingToggle] = useState<{
    plugin: PluginAsset;
    targetEnable: boolean;
    plan: FixPlan;
  } | null>(null);
  const [applying, setApplying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<VerifyStatus | null>(null);
  const [modalErr, setModalErr] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);

  // 本地目录移入回收站确认
  const [trashTarget, setTrashTarget] = useState<PluginAsset | null>(null);
  const [trashing, setTrashing] = useState(false);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);

  // DSH 原生 CLI 委托安装弹窗
  const [dshModalOpen, setDshModalOpen] = useState(false);
  const [cliProfile, setCliProfile] = useState<string>(
    pluginReport.dsh_profiles[0] || "web",
  );
  const [cliArgsText, setCliArgsText] = useState("");
  const [cliRunning, setCliRunning] = useState(false);
  const [cliOutput, setCliOutput] = useState<DshCliResult | null>(null);

  useEffect(() => {
    if (
      pluginReport.dsh_profiles.length > 0 &&
      !pluginReport.dsh_profiles.includes(cliProfile)
    ) {
      setCliProfile(pluginReport.dsh_profiles[0]);
    }
  }, [pluginReport.dsh_profiles, cliProfile]);

  const counts = useMemo(() => {
    const map: Record<HostFilter, number> = {
      all: plugins.length,
      dsh: 0,
      pi: 0,
      open_code: 0,
      claude_code: 0,
    };
    for (const p of plugins) {
      map[p.host_agent] = (map[p.host_agent] ?? 0) + 1;
    }
    return map;
  }, [plugins]);

  const visiblePlugins = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return plugins.filter((p) => {
      if (hostFilter !== "all" && p.host_agent !== hostFilter) return false;
      if (
        hostFilter === "dsh" &&
        dshProfile !== "all" &&
        p.scope !== dshProfile
      ) {
        return false;
      }
      if (q) {
        return (
          p.name.toLowerCase().includes(q) ||
          p.scope.toLowerCase().includes(q) ||
          p.id.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [plugins, hostFilter, dshProfile, searchQuery]);

  const handleRequestToggle = async (plugin: PluginAsset) => {
    if (!plugin.config_path) return;
    setActionErr(null);
    setModalErr(null);
    setVerifyResult(null);
    const targetEnable = !plugin.enabled;
    try {
      const plan = await invoke<FixPlan>("plan_plugin_toggle_cmd", {
        input: {
          host: plugin.host_agent,
          scope: plugin.scope,
          plugin_key: extractPluginKey(plugin),
          plugin_display: plugin.name,
          config_path: plugin.config_path,
          enable: targetEnable,
        },
      });
      setPendingToggle({ plugin, targetEnable, plan });
    } catch (e) {
      setActionErr(String(e));
    }
  };

  const handleApplyToggle = async () => {
    if (!pendingToggle || applying || !pendingToggle.plugin.config_path) return;
    setApplying(true);
    setModalErr(null);
    try {
      const res = await invoke<VerifyStatus>("apply_plugin_toggle_cmd", {
        planId: pendingToggle.plan.plan_id,
        input: {
          host: pendingToggle.plugin.host_agent,
          scope: pendingToggle.plugin.scope,
          plugin_key: extractPluginKey(pendingToggle.plugin),
          plugin_display: pendingToggle.plugin.name,
          config_path: pendingToggle.plugin.config_path,
          enable: pendingToggle.targetEnable,
        },
      });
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

  const handleConfirmTrash = async () => {
    if (!trashTarget || trashing) return;
    setTrashing(true);
    setActionErr(null);
    try {
      const snapId = await invoke<string>("trash_local_plugin_cmd", {
        pluginName: trashTarget.name,
        path: trashTarget.path,
      });
      setNoticeMsg(
        `已安全将「${trashTarget.name}」移入系统回收站（审计记录：${snapId}）`,
      );
      setTrashTarget(null);
      await onAfterMutate();
    } catch (e) {
      setActionErr(String(e));
      setTrashTarget(null);
    } finally {
      setTrashing(false);
    }
  };

  const handleRunDshCli = async () => {
    const tokens = cliArgsText
      .trim()
      .split(/\s+/)
      .filter((s) => s.length > 0);
    if (tokens.length === 0 || cliRunning) return;
    setCliRunning(true);
    setCliOutput(null);
    try {
      const res = await invoke<DshCliResult>("run_dsh_plugin_cli_cmd", {
        profile: cliProfile,
        args: tokens,
      });
      setCliOutput(res);
      await onAfterMutate();
    } catch (e) {
      setActionErr(String(e));
    } finally {
      setCliRunning(false);
    }
  };

  const filterTabs: Array<{
    id: HostFilter;
    label: string;
    brand?: string;
    count: number;
  }> = [
    { id: "all", label: "全部", count: counts.all },
    { id: "dsh", label: "DSH", brand: "deepseek_harness", count: counts.dsh },
    { id: "pi", label: "Pi", brand: "pi", count: counts.pi },
    {
      id: "open_code",
      label: "OpenCode",
      brand: "opencode",
      count: counts.open_code,
    },
    {
      id: "claude_code",
      label: "Claude Code",
      brand: "claude_code",
      count: counts.claude_code,
    },
  ];

  return (
    <div className="space-y-4">
      {/* 扁平宿主筛选栏 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          {filterTabs.map((tab) => {
            const active = hostFilter === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setHostFilter(tab.id)}
                className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-semibold tabular-nums transition ${filterTabCls(active, isDark)}`}
              >
                {tab.brand && (
                  <BrandIcon id={tab.brand} name={tab.label} size={15} />
                )}
                <span>{tab.label}</span>
                <span
                  className={`rounded-full px-1.5 py-0.5 text-xs ${subtleCls} ${textMuted}`}
                >
                  {tab.count}
                </span>
              </button>
            );
          })}
        </div>

        {pluginReport.dsh_cli_available && (
          <button
            type="button"
            onClick={() => {
              setCliOutput(null);
              setDshModalOpen(true);
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-semibold ${ghostBtnCls}`}
          >
            <PackagePlus className="h-3.5 w-3.5" />
            <span>DSH 插件命令行</span>
          </button>
        )}
      </div>

      {/* DSH Profile 联动胶囊（选中 DSH 时行内平滑展示） */}
      {hostFilter === "dsh" && pluginReport.dsh_profiles.length > 0 && (
        <div
          className={`${cardCls} flex flex-wrap items-center gap-2 px-3.5 py-2.5 text-xs`}
        >
          <span className={`mr-1 font-semibold ${textMuted}`}>
            DSH Profile (<GlossaryTerm term="cordis.patch.yml" isDark={isDark} />)
          </span>
          <button
            type="button"
            onClick={() => setDshProfile("all")}
            className={`rounded-full px-2.5 py-1 font-semibold transition ${
              dshProfile === "all"
                ? primaryBtnCls
                : `${subtleCls} ${textSecondary}`
            }`}
          >
            全部 ({counts.dsh})
          </button>
          {pluginReport.dsh_profiles.map((prof) => (
            <button
              key={prof}
              type="button"
              onClick={() => setDshProfile(prof)}
              className={`rounded-full px-2.5 py-1 font-mono font-semibold transition ${
                dshProfile === prof
                  ? primaryBtnCls
                  : `${subtleCls} ${textSecondary}`
              }`}
            >
              {prof}
            </button>
          ))}
        </div>
      )}

      {noticeMsg && (
        <NoticeBanner tone="ok" isDark={isDark} onClose={() => setNoticeMsg(null)}>
          {noticeMsg}
        </NoticeBanner>
      )}

      {actionErr && (
        <NoticeBanner
          tone="danger"
          isDark={isDark}
          onClose={() => setActionErr(null)}
        >
          操作未执行：{actionErr}
        </NoticeBanner>
      )}

      {/* 高密度插件卡片列表 */}
      {visiblePlugins.length === 0 ? (
        <div className={`${cardCls} p-8 text-center text-xs ${textMuted}`}>
          当前筛选条件下未扫描到插件或扩展。
        </div>
      ) : (
        <div className={`${cardCls} divide-y ${dividerCls}`}>
          {visiblePlugins.map((p) => {
            const hm = healthMeta(p.health, isDark);
            return (
              <div
                key={p.id}
                className="flex flex-wrap items-center justify-between gap-4 px-4 py-3 text-xs"
              >
                {/* 左侧：宿主图标、插件名、来源徽章、状态 */}
                <div className="flex min-w-0 flex-1 items-start gap-3">
                  <div
                    className={`mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${iconBoxCls(isDark)}`}
                  >
                    <BrandIcon
                      id={hostBrandId(p.host_agent)}
                      name={hostLabel(p.host_agent)}
                      size={20}
                    />
                  </div>

                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate text-[14px] font-semibold">
                        {p.name}
                      </span>
                      <span
                        className={`rounded px-2 py-0.5 text-xs font-semibold ${subtleCls} ${textSecondary}`}
                      >
                        {hostLabel(p.host_agent)} · {p.scope}
                      </span>
                      <span
                        className={`rounded px-2 py-0.5 text-xs font-semibold ${subtleCls} ${textSecondary}`}
                      >
                        {sourceLabel(p.source_kind)}
                      </span>
                      <AppTooltip
                        isDark={isDark}
                        content={
                          p.diagnostics.length > 0
                            ? `${p.diagnostics.join(" · ")}\n${hm.tip}`
                            : hm.tip
                        }
                      >
                        <span
                          className={`cursor-help rounded px-2 py-0.5 text-xs font-semibold ${hm.cls}`}
                        >
                          {hm.label}
                        </span>
                      </AppTooltip>
                    </div>

                    <div className={`truncate font-mono text-xs ${textSecondary}`}>
                      {maskPath(p.path, privacyMask)}
                    </div>

                    {p.diagnostics.length > 0 && (
                      <div
                        className={`text-xs ${
                          isDark ? "text-amber-300" : "text-amber-800 font-medium"
                        }`}
                      >
                        {maskPath(p.diagnostics.join(" · "), privacyMask)}
                      </div>
                    )}
                  </div>
                </div>

                {/* 右侧：体积 + 启停开关 + 快捷操作 */}
                <div className="flex shrink-0 items-center gap-3">
                  {p.disk_bytes > 0 && (
                    <span
                      className={`font-semibold tabular-nums ${textSecondary}`}
                    >
                      {formatBytes(p.disk_bytes)}
                    </span>
                  )}

                  {p.can_toggle && p.config_path && (
                    <ToggleSwitch
                      checked={p.enabled}
                      onChange={() => void handleRequestToggle(p)}
                      isDark={isDark}
                    />
                  )}

                  <button
                    type="button"
                    onClick={() => revealItemInDir(p.path)}
                    title="在文件管理器中定位"
                    className={`rounded-lg p-1.5 transition ${ghostBtnCls}`}
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                  </button>

                  {p.can_trash && (
                    <button
                      type="button"
                      onClick={() => setTrashTarget(p)}
                      title="安全移入系统回收站"
                      className={`rounded-lg border border-transparent p-1.5 transition ${
                        isDark
                          ? "text-rose-300 hover:border-rose-400/30 hover:bg-rose-400/12"
                          : "text-rose-600 hover:border-rose-500/25 hover:bg-rose-500/10"
                      }`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* 无损配置 Toggle Diff 预览弹窗 */}
      {pendingToggle && (
        <DiffPreviewModal
          plan={pendingToggle.plan}
          applying={applying}
          verifyResult={verifyResult}
          applyError={modalErr}
          privacyMask={privacyMask}
          onApply={handleApplyToggle}
          onClose={() => {
            if (applying) return;
            setPendingToggle(null);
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

      {/* 本地目录型插件安全移入回收站确认弹窗 */}
      <AppModal
        open={Boolean(trashTarget)}
        onOpenChange={(open) => {
          if (!open && !trashing) setTrashTarget(null);
        }}
        isDark={isDark}
        maxWidthClass="max-w-md"
      >
        {trashTarget && (
          <div className="space-y-4 p-5">
            <div className="flex items-start gap-3">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-amber-400/15 text-amber-400">
                <AlertTriangle className="h-4.5 w-4.5" />
              </div>
              <div>
                <h3 className="text-[15px] font-semibold">
                  确认将本地插件移入系统回收站
                </h3>
                <p className={`mt-1 text-xs leading-relaxed ${textSecondary}`}>
                  将把「{trashTarget.name}」移入系统回收站并记录至操作审计日志（需恢复时请前往系统回收站还原）：
                </p>
                <div className={`mt-1.5 break-all font-mono text-xs ${textMuted}`}>
                  {maskPath(trashTarget.path, privacyMask)}
                </div>
              </div>
            </div>
            <div className="flex justify-end gap-2 text-xs">
              <button
                type="button"
                disabled={trashing}
                onClick={() => setTrashTarget(null)}
                className={`rounded-lg px-3 py-1.5 font-semibold disabled:opacity-40 ${ghostBtnCls}`}
              >
                取消
              </button>
              <button
                type="button"
                disabled={trashing}
                onClick={handleConfirmTrash}
                className={`rounded-lg px-3.5 py-1.5 font-semibold disabled:opacity-60 ${primaryBtnCls}`}
              >
                {trashing ? "移入中..." : "确认移入回收站"}
              </button>
            </div>
          </div>
        )}
      </AppModal>

      {/* DSH 原生 CLI 委托弹窗 */}
      <AppModal
        open={dshModalOpen}
        onOpenChange={(open) => {
          if (!open && !cliRunning) setDshModalOpen(false);
        }}
        isDark={isDark}
        maxWidthClass="max-w-lg"
      >
        <div className="space-y-4 p-5 text-xs">
          <div className="flex items-start gap-3">
            <div
              className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${subtleCls}`}
            >
              <Terminal className="h-4.5 w-4.5" />
            </div>
            <div>
              <h3 className="text-[15px] font-semibold">
                委托原生 `dsh plugin` 管理依赖
              </h3>
              <p className={`mt-0.5 ${textMuted}`}>
                执行前自动备份该 Profile 的 package.json 与{" "}
                <GlossaryTerm term="cordis.patch.yml" isDark={isDark} /> 快照，不自造包管理器
              </p>
            </div>
          </div>

          <div className="space-y-2.5">
            <div>
              <label className="mb-1 block font-semibold">目标 Profile</label>
              <div className="flex flex-wrap gap-1.5">
                {(pluginReport.dsh_profiles.length > 0
                  ? pluginReport.dsh_profiles
                  : ["web", "desktop", "acp"]
                ).map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => setCliProfile(p)}
                    className={`rounded-md px-2.5 py-1 font-mono font-semibold ${
                      cliProfile === p ? primaryBtnCls : ghostBtnCls
                    }`}
                  >
                    {p}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label className="mb-1 block font-semibold">
                命令参数（将透传给 `dsh plugin --profile {cliProfile}`）
              </label>
              <input
                type="text"
                value={cliArgsText}
                onChange={(e) => setCliArgsText(e.target.value)}
                placeholder="例如: add github:dsh-external/xxx#main 或 why pkg-name"
                className={`w-full rounded-lg border px-3 py-1.5 font-mono outline-none ${
                  isDark
                    ? "border-white/[0.08] bg-[#1C2028] text-zinc-100"
                    : "border-zinc-200 bg-zinc-50 text-zinc-900"
                }`}
              />
            </div>

            {cliOutput && (
              <div className="space-y-1">
                <div className="font-semibold">
                  退出码 {cliOutput.exit_code} · 快照 {cliOutput.snapshot_id}
                </div>
                <pre
                  className={`max-h-40 select-text overflow-auto rounded-lg border p-2.5 font-mono text-xs ${
                    isDark
                      ? "border-white/[0.06] bg-[#09090B] text-zinc-300"
                      : "border-zinc-200 bg-zinc-50 text-zinc-800"
                  }`}
                >
                  {maskPath(
                    [cliOutput.stdout, cliOutput.stderr]
                      .filter(Boolean)
                      .join("\n") || "（无输出）",
                    privacyMask,
                  )}
                </pre>
              </div>
            )}
          </div>

          <div className="flex justify-end gap-2">
            <button
              type="button"
              disabled={cliRunning}
              onClick={() => setDshModalOpen(false)}
              className={`rounded-lg px-3 py-1.5 font-semibold disabled:opacity-40 ${ghostBtnCls}`}
            >
              关闭
            </button>
            <button
              type="button"
              disabled={cliRunning || !cliArgsText.trim()}
              onClick={handleRunDshCli}
              className={`rounded-lg px-3.5 py-1.5 font-semibold disabled:opacity-60 ${primaryBtnCls}`}
            >
              {cliRunning ? "执行中..." : "创建快照并执行"}
            </button>
          </div>
        </div>
      </AppModal>
    </div>
  );
}
