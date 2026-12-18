import React, { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { openUrl } from "@tauri-apps/plugin-opener";
import {
  ArrowDown,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Wrench,
} from "lucide-react";
import { DiffPreviewModal } from "../components/DiffPreviewModal";
import { AppTooltip, GlossaryTerm, SegmentedBar } from "../components/Visuals";
import type { FixPlan, FullScanReport, VerifyStatus } from "../types";
import { maskPath } from "../utils";

function normPathKey(raw: string): string {
  return raw.trim().replace(/[\\/]+$/, "").toLowerCase();
}

export function PathEnvPage({
  report,
  privacyMask,
  onAfterRepair,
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
  onAfterRepair: () => Promise<void>;
  isDark: boolean;
  cardCls: string;
  subtleCls: string;
  dividerCls: string;
  ghostBtnCls: string;
  primaryBtnCls: string;
  textSecondary: string;
  textMuted: string;
}) {
  const [showHealthyCommands, setShowHealthyCommands] = useState(false);
  const [plan, setPlan] = useState<FixPlan | null>(null);
  const [planErr, setPlanErr] = useState<string | null>(null);
  const [applying, setApplying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<VerifyStatus | null>(null);
  const [applyError, setApplyError] = useState<string | null>(null);

  const pr = report.path_report;
  const userEntries = pr.static_entries.filter((e) => e.scope === "User");
  const sysEntries = pr.static_entries.filter((e) => e.scope === "System");
  const sysNormSet = new Set(sysEntries.map((e) => normPathKey(e.expanded)));
  const userNormSet = new Set(userEntries.map((e) => normPathKey(e.expanded)));

  const isUserRedundantWithSys = (e: (typeof pr.static_entries)[number]) =>
    e.scope === "User" && sysNormSet.has(normPathKey(e.expanded));
  const isSysCrossDup = (e: (typeof pr.static_entries)[number]) =>
    e.scope === "System" &&
    e.is_duplicate &&
    userNormSet.has(normPathKey(e.expanded));
  const isPureSysDup = (e: (typeof pr.static_entries)[number]) =>
    e.scope === "System" &&
    e.is_duplicate &&
    !userNormSet.has(normPathKey(e.expanded));

  const userFixableCount =
    userEntries.filter(
      (e) => !e.exists || e.is_duplicate || isUserRedundantWithSys(e),
    ).length + (pr.user_path_is_expand_sz === false ? 1 : 0);

  const handleOpenPreview = async () => {
    setPlanErr(null);
    setVerifyResult(null);
    setApplyError(null);
    try {
      const p = await invoke<FixPlan>("plan_path_cleanup_cmd");
      setPlan(p);
    } catch (e) {
      setPlanErr(String(e));
    }
  };

  const handleApplyPlan = async () => {
    if (!plan || applying) return;
    setApplying(true);
    setApplyError(null);
    try {
      const res = await invoke<VerifyStatus>("apply_path_cleanup_cmd", {
        planId: plan.plan_id,
      });
      setVerifyResult(res);
      if (res.status === "passed") {
        await onAfterRepair();
      }
    } catch (e) {
      setApplyError(String(e));
    } finally {
      setApplying(false);
    }
  };

  const userPathLen = userEntries.map((e) => e.raw).join(";").length;
  const maxSafeLen = 2048;
  const lenRatio = Math.min(100, Math.round((userPathLen / maxSafeLen) * 100));
  const lenColor =
    userPathLen >= 1800
      ? "#F87171"
      : userPathLen >= 1400
        ? "#FBBF24"
        : "#34D399";

  const healthyCount = pr.static_entries.filter(
    (e) => e.exists && !e.is_duplicate && !isUserRedundantWithSys(e),
  ).length;

  const conflictedShadows = pr.command_shadows.filter((cs) => cs.has_shadowing);
  const healthyShadows = pr.command_shadows.filter((cs) => !cs.has_shadowing);

  return (
    <div className="space-y-4">
      {/* 可一键修复提示条 */}
      {userFixableCount > 0 && (
        <div
          className={`${cardCls} flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs`}
        >
          <div className="space-y-0.5">
            <div className="text-[13px] font-semibold">
              检测到 {userFixableCount} 项用户级 PATH 可安全自愈的问题
            </div>
            <div className={textMuted}>
              包含失效目录、重复或与系统级冗余的条目（将自动保留 REG_EXPAND_SZ、生成写前快照并支持一键回滚）
            </div>
          </div>
          <button
            type="button"
            onClick={handleOpenPreview}
            className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${primaryBtnCls}`}
          >
            <Wrench className="h-3.5 w-3.5" />
            <span>一键预览并修复</span>
          </button>
        </div>
      )}

      {planErr && (
        <div className="rounded-xl border border-amber-400/30 bg-amber-400/10 px-4 py-2.5 text-xs text-amber-400">
          {planErr}
        </div>
      )}

      {/* 顶部 PATH 长度水位条 + 构成条 */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className={`${cardCls} p-4`}>
          <div className="flex items-center justify-between text-xs">
            <span className="text-[13px] font-semibold">
              用户 PATH 字符长度安全水位
            </span>
            <span className="font-semibold tabular-nums">
              {userPathLen} / {maxSafeLen} 字符 ({lenRatio}%)
            </span>
          </div>
          <div
            className={`mt-2.5 h-2 w-full overflow-hidden rounded-full ${subtleCls}`}
          >
            <div
              className="h-full rounded-full"
              style={{
                width: `${Math.max(3, lenRatio)}%`,
                backgroundColor: lenColor,
              }}
            />
          </div>
            <div className={`mt-2 text-xs ${textMuted}`}>
              Windows 传统 API 与部分终端在接近 2048 字符上限时可能发生 PATH 截断
            </div>
          </div>

          <div className={`${cardCls} p-4`}>
            <div className="flex items-center justify-between text-xs">
              <span className="text-[13px] font-semibold">PATH 条目构成分布</span>
              <span className={`tabular-nums ${textMuted}`}>
                共 {pr.static_entries.length} 条静态条目
              </span>
            </div>
            <div className="mt-2.5">
              <SegmentedBar
                isDark={isDark}
                heightClass="h-2"
                segments={[
                  { value: healthyCount, color: "#34D399", label: "正常" },
                  { value: pr.duplicate_count, color: "#FBBF24", label: "重复" },
                  { value: pr.missing_count, color: "#F87171", label: "失效" },
                ]}
              />
            </div>
            <div
              className={`mt-2 flex flex-wrap items-center gap-3 text-xs tabular-nums ${textSecondary}`}
            >
              <span>User {userEntries.length}</span>
              <span>System {sysEntries.length}</span>
              <span className={isDark ? "text-amber-300" : "text-amber-700 font-semibold"}>
                重复 {pr.duplicate_count}
              </span>
              <span className={isDark ? "text-red-300" : "text-red-700 font-semibold"}>
                失效 {pr.missing_count}
              </span>
            </div>
          </div>
        </div>

      {/* 高频命令遮蔽雷达 */}
      <div className={`${cardCls} p-4`}>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-[13px] font-semibold">高频命令遮蔽雷达</h3>
          {pr.user_path_is_expand_sz !== null && (
            <AppTooltip
              isDark={isDark}
              content={
                pr.user_path_is_expand_sz
                  ? "注册表类型为 REG_EXPAND_SZ：支持自动展开 %USERPROFILE% 等环境变量，属正常健康状态。"
                  : "注册表已降级为 REG_SZ（普通字符串），会导致 %USERPROFILE% 等变量失效；点击「预览并修复」可无损恢复为 REG_EXPAND_SZ。"
              }
            >
              <span
                className={`shrink-0 cursor-help whitespace-nowrap rounded px-2 py-0.5 text-xs font-semibold ${
                  pr.user_path_is_expand_sz
                    ? isDark
                      ? "bg-emerald-400/15 text-emerald-300"
                      : "bg-emerald-100 text-emerald-800"
                    : isDark
                      ? "bg-amber-400/15 text-amber-300"
                      : "bg-amber-100 text-amber-800"
                }`}
              >
                <GlossaryTerm term="HKCU / HKLM" display="HKCU" isDark={isDark} /> Path:{" "}
                <GlossaryTerm
                  term="REG_EXPAND_SZ"
                  display={
                    pr.user_path_is_expand_sz
                      ? "REG_EXPAND_SZ"
                      : "REG_SZ (已降级)"
                  }
                  isDark={isDark}
                />
              </span>
            </AppTooltip>
          )}
        </div>

        <div className={`divide-y ${dividerCls}`}>
          {conflictedShadows.map((cs) => {
            const hasWindowsAppsShadow = cs.hits.some(
              (h) => !h.active && h.path.toLowerCase().includes("\\windowsapps\\"),
            );

            return (
              <div key={cs.command} className="py-3 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[13px] font-semibold">
                    {cs.command}
                  </span>
                  <AppTooltip
                    isDark={isDark}
                    content={`在当前 PATH 中共命中了 ${cs.hits.length} 个同名「${cs.command}」可执行文件。终端默认只会执行排在最前面的「生效」版本，其余版本会被遮蔽忽略。`}
                  >
                    <span
                      className={`shrink-0 cursor-help whitespace-nowrap rounded px-2 py-0.5 text-xs font-semibold ${
                        isDark
                          ? "bg-amber-400/15 text-amber-300"
                          : "bg-amber-100 text-amber-800"
                      }`}
                    >
                      多版本遮蔽 ({cs.hits.length})
                    </span>
                  </AppTooltip>
                </div>

                <div className="mt-2.5 space-y-1">
                  {cs.hits.map((h, idx) => (
                    <React.Fragment key={idx}>
                      <div
                        className={`flex items-center gap-2.5 rounded-lg border px-3 py-1.5 ${
                          h.active
                            ? isDark
                              ? "border-emerald-400/30 bg-emerald-400/10"
                              : "border-emerald-500/35 bg-emerald-50"
                            : isDark
                              ? "border-white/[0.06] bg-[#1A1A1F]"
                              : "border-zinc-200/80 bg-zinc-100"
                        }`}
                      >
                        <span
                          className={`shrink-0 whitespace-nowrap rounded px-2 py-0.5 text-xs font-semibold tabular-nums ${
                            h.active
                              ? isDark
                                ? "bg-emerald-400/20 text-emerald-300"
                                : "bg-emerald-100 text-emerald-900"
                              : `${subtleCls} ${textSecondary}`
                          }`}
                        >
                          {idx + 1}. {h.active ? "生效" : "被遮蔽"}
                        </span>
                        <span
                          className={`min-w-0 flex-1 select-text break-all font-mono text-xs ${textSecondary}`}
                        >
                          {maskPath(h.path, privacyMask)}
                        </span>
                      </div>
                      {idx + 1 < cs.hits.length && (
                        <div
                          className={`flex items-center gap-1 pl-4 text-xs ${textMuted}`}
                        >
                          <ArrowDown className="h-3 w-3" />
                          <span>遮蔽</span>
                        </div>
                      )}
                    </React.Fragment>
                  ))}
                </div>

                {hasWindowsAppsShadow && (
                  <div
                    className={`mt-2 flex flex-wrap items-center justify-between gap-2 rounded-lg px-3 py-2 text-xs ${subtleCls} ${textSecondary}`}
                  >
                    <span>
                      提示：被遮蔽的 WindowsApps 为系统商店应用执行别名，当前正式版本已优先生效；如需关闭商店占位可在系统设置中停用。
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        void openUrl("ms-settings:appsfeatures-app").catch((e) =>
                          setPlanErr(`无法打开系统设置：${String(e)}`),
                        );
                      }}
                      className={`inline-flex shrink-0 items-center gap-1 rounded px-2 py-0.5 text-xs font-semibold ${ghostBtnCls}`}
                    >
                      <ExternalLink className="h-3 w-3" />
                      <span>打开应用执行别名</span>
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {healthyShadows.length > 0 && (
          <div className={conflictedShadows.length > 0 ? "mt-2" : ""}>
            <button
              type="button"
              onClick={() => setShowHealthyCommands((v) => !v)}
              className={`flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-xs transition ${subtleCls}`}
            >
              <span className="flex min-w-0 flex-1 items-center gap-2 overflow-hidden">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                <span className="shrink-0 whitespace-nowrap font-semibold">
                  {healthyShadows.length} 项正常命令（唯一命中）
                </span>
                <span className={`min-w-0 flex-1 truncate text-left font-mono text-xs ${textMuted}`}>
                  {healthyShadows.map((c) => c.command).join(" · ")}
                </span>
              </span>
              <span
                className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap ${textMuted}`}
              >
                <span>{showHealthyCommands ? "收起" : "展开"}</span>
                {showHealthyCommands ? (
                  <ChevronDown className="h-3.5 w-3.5" />
                ) : (
                  <ChevronRight className="h-3.5 w-3.5" />
                )}
              </span>
            </button>

            {showHealthyCommands && (
              <div className={`mt-2 divide-y ${dividerCls}`}>
                {healthyShadows.map((cs) => (
                  <div
                    key={cs.command}
                    className="flex items-center justify-between gap-3 py-2 text-xs"
                  >
                    <span className="font-mono font-semibold">{cs.command}</span>
                    <span
                      className={`min-w-0 flex-1 truncate text-right font-mono text-xs ${textSecondary}`}
                    >
                      {maskPath(cs.hits[0]?.path ?? "-", privacyMask)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* 静态持久化 PATH（置顶高亮重复与失效条目） */}
      <div className={`${cardCls} p-4`}>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-[13px] font-semibold tabular-nums">
            静态持久化 PATH ({pr.static_entries.length} 条 · 失效{" "}
            {pr.missing_count} · 重复 {pr.duplicate_count})
          </h3>
          {userFixableCount > 0 && (
            <button
              type="button"
              onClick={handleOpenPreview}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-semibold transition ${primaryBtnCls}`}
            >
              <Wrench className="h-3.5 w-3.5" />
              <span>预览并修复 ({userFixableCount})</span>
            </button>
          )}
        </div>

        <div className={`divide-y ${dividerCls}`}>
          {[...pr.static_entries]
            .sort((a, b) => {
              const score = (e: typeof a) =>
                !e.exists
                  ? 0
                  : e.is_duplicate || isUserRedundantWithSys(e)
                    ? 1
                    : 2;
              return score(a) - score(b);
            })
            .map((e, i) => {
              const redundantSys = isUserRedundantWithSys(e);
              return (
                <div
                  key={i}
                  className={`flex items-center justify-between gap-4 px-2.5 py-2.5 text-xs ${
                    !e.exists
                      ? isDark
                        ? "bg-red-500/[0.06]"
                        : "bg-red-50/70"
                      : e.is_duplicate || redundantSys
                        ? isDark
                          ? "bg-amber-500/[0.06]"
                          : "bg-amber-50/70"
                        : ""
                  }`}
                >
                  <span
                    title={maskPath(e.raw, privacyMask)}
                    className={`min-w-0 flex-1 select-text break-all font-mono leading-relaxed ${textSecondary}`}
                  >
                    {maskPath(e.raw, privacyMask)}
                  </span>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <AppTooltip
                      isDark={isDark}
                      content={
                        e.scope === "User"
                          ? "当前登录用户的环境变量（HKCU\\Environment\\Path），可安全自动修改与清理。"
                          : "系统级全局环境变量（HKLM），需要管理员权限，EnvPulse 对其保持只读不改动。"
                      }
                    >
                      <span
                        className={`shrink-0 cursor-help whitespace-nowrap rounded px-2 py-0.5 text-xs font-semibold ${subtleCls} ${textSecondary}`}
                      >
                        <GlossaryTerm
                          term="HKCU / HKLM"
                          display={e.scope === "User" ? "HKCU (User)" : "HKLM (System)"}
                          isDark={isDark}
                        />
                      </span>
                    </AppTooltip>
                    {!e.exists && (
                      <AppTooltip
                        isDark={isDark}
                        content={
                          e.scope === "System"
                            ? "该目录在磁盘上已不存在（常见于软件卸载遗留）。因位于系统级 HKLM 中，需管理员权限手动清理。"
                            : "该目录在磁盘上已不存在（常见于软件卸载遗留），会拖慢命令查找并占用 PATH 长度。点击上方「预览并修复」可安全移除。"
                        }
                      >
                        <span
                          className={`shrink-0 cursor-help whitespace-nowrap rounded px-2 py-0.5 text-xs font-semibold ${
                            isDark
                              ? "bg-red-400/15 text-red-300"
                              : "bg-red-100 text-red-800"
                          }`}
                        >
                          失效{e.scope === "System" ? " · 只读" : ""}
                        </span>
                      </AppTooltip>
                    )}
                    {isPureSysDup(e) && (
                      <AppTooltip
                        isDark={isDark}
                        content="该目录在系统级 PATH（HKLM）内部出现了多次重复。因涉及系统级权限，本工具保持只读不自动修改。"
                      >
                        <span
                          className={`shrink-0 cursor-help whitespace-nowrap rounded px-2 py-0.5 text-xs font-semibold ${
                            isDark
                              ? "bg-amber-400/15 text-amber-300"
                              : "bg-amber-100 text-amber-800"
                          }`}
                        >
                          系统级重复 · 只读
                        </span>
                      </AppTooltip>
                    )}
                    {isSysCrossDup(e) && (
                      <AppTooltip
                        isDark={isDark}
                        content="同一目录同时存在于系统级（HKLM）和用户级（HKCU）PATH 中。系统级条目会保留，点击上方「预览并修复」可安全删除用户级那份冗余。"
                      >
                        <span
                          className={`shrink-0 cursor-help whitespace-nowrap rounded px-2 py-0.5 text-xs font-semibold ${
                            isDark
                              ? "bg-white/[0.09] text-zinc-200"
                              : "bg-zinc-200/80 text-zinc-800"
                          }`}
                        >
                          跨层重复 · 用户级可删
                        </span>
                      </AppTooltip>
                    )}
                    {(e.scope === "User" && (e.is_duplicate || redundantSys)) && (
                      <AppTooltip
                        isDark={isDark}
                        content={
                          redundantSys
                            ? "该用户级目录与系统级（HKLM）PATH 完全重复，属于冗余条目。点击上方「预览并修复」可安全移除用户级这份，不影响任何命令使用。"
                            : "该目录在用户级 PATH 中出现了多次重复。点击上方「预览并修复」可自动去重并保留首次出现顺序。"
                        }
                      >
                        <span
                          className={`shrink-0 cursor-help whitespace-nowrap rounded px-2 py-0.5 text-xs font-semibold ${
                            isDark
                              ? "bg-amber-400/15 text-amber-300"
                              : "bg-amber-100 text-amber-800"
                          }`}
                        >
                          {redundantSys ? "跨层重复 · 可安全移除" : "重复"}
                        </span>
                      </AppTooltip>
                    )}
                  </div>
                </div>
              );
            })}
        </div>
      </div>

      {plan && (
        <DiffPreviewModal
          plan={plan}
          applying={applying}
          verifyResult={verifyResult}
          applyError={applyError}
          privacyMask={privacyMask}
          onApply={handleApplyPlan}
          onClose={() => {
            if (applying) return;
            setPlan(null);
            setVerifyResult(null);
            setApplyError(null);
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
