import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  AlertTriangle,
  ExternalLink,
  FileCode2,
  History,
  Link2,
  Plug,
  Power,
  Puzzle,
  RotateCcw,
  Terminal,
  Trash2,
} from "lucide-react";
import { AppModal, NoticeBanner } from "../components/Visuals";
import type {
  RollbackReport,
  SnapshotDiffDetail,
  SnapshotMeta,
} from "../types";
import { formatLocalTimestamp, maskPath } from "../utils";

export function SnapshotsPage({
  privacyMask,
  onAfterRollback,
  isDark,
  cardCls,
  subtleCls,
  dividerCls,
  ghostBtnCls,
  primaryBtnCls,
  textSecondary,
  textMuted,
}: {
  privacyMask: boolean;
  onAfterRollback: () => Promise<void>;
  isDark: boolean;
  cardCls: string;
  subtleCls: string;
  dividerCls: string;
  ghostBtnCls: string;
  primaryBtnCls: string;
  textSecondary: string;
  textMuted: string;
}) {
  const [snapshots, setSnapshots] = useState<SnapshotMeta[]>([]);
  const [diffsById, setDiffsById] = useState<Record<string, SnapshotDiffDetail>>(
    {},
  );
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [confirmTarget, setConfirmTarget] = useState<SnapshotMeta | null>(null);
  const [conflictPrompt, setConflictPrompt] = useState<{
    meta: SnapshotMeta;
    report: RollbackReport;
  } | null>(null);
  const [rollingBack, setRollingBack] = useState(false);
  const [rollbackResult, setRollbackResult] = useState<RollbackReport | null>(
    null,
  );
  const [actionErr, setActionErr] = useState<string | null>(null);

  const refresh = async () => {
    const list = await invoke<SnapshotMeta[]>("list_snapshots_cmd").catch(
      () => [],
    );
    setSnapshots(list);
    const loaded: Record<string, SnapshotDiffDetail> = {};
    const results = await Promise.all(
      list.slice(0, 20).map(async (s) => {
        const diff = await invoke<SnapshotDiffDetail>("read_snapshot_diff_cmd", {
          snapshotId: s.snapshot_id,
        }).catch(() => null);
        return [s.snapshot_id, diff] as const;
      }),
    );
    for (const [id, diff] of results) {
      if (diff) loaded[id] = diff;
    }
    setDiffsById(loaded);
  };

  useEffect(() => {
    void refresh();
  }, []);

  const executeRollback = async (target: SnapshotMeta, force: boolean) => {
    if (rollingBack) return;
    setRollingBack(true);
    setActionErr(null);
    setRollbackResult(null);
    try {
      const res = await invoke<RollbackReport>("rollback_snapshot_cmd", {
        snapshotId: target.snapshot_id,
        force,
      });
      if (res.needs_confirmation) {
        setConfirmTarget(null);
        setConflictPrompt({ meta: target, report: res });
      } else {
        setRollbackResult(res);
        setConfirmTarget(null);
        setConflictPrompt(null);
        await refresh();
        await onAfterRollback();
      }
    } catch (e) {
      setActionErr(String(e));
      setConfirmTarget(null);
      setConflictPrompt(null);
    } finally {
      setRollingBack(false);
    }
  };

  const openRecycleBin = async () => {
    await invoke("open_recycle_bin_cmd").catch((e) => setActionErr(String(e)));
  };

  return (
    <div className="space-y-4">
      <div className={`${cardCls} flex items-center justify-between px-4 py-3`}>
        <div className="flex items-center gap-3">
          <div
            className={`flex h-9 w-9 items-center justify-center rounded-lg ${subtleCls}`}
          >
            <History className="h-4 w-4" />
          </div>
          <div>
            <div className="text-sm font-semibold">快照回滚与操作审计</div>
            <div className={`text-xs ${textMuted}`}>
              区分「配置快照」（支持指纹校验与一键回滚）与「操作审计记录」（缓存清理直达回收站）
            </div>
          </div>
        </div>
        <span className={`text-xs tabular-nums ${textMuted}`}>
          共 {snapshots.length} 条记录
        </span>
      </div>

      {rollbackResult && (
        <NoticeBanner
          tone={rollbackResult.verified ? "ok" : "warn"}
          isDark={isDark}
          onClose={() => setRollbackResult(null)}
        >
          {rollbackResult.message}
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

      {snapshots.length === 0 ? (
        <div className={`${cardCls} p-10 text-center text-xs ${textMuted}`}>
          当前暂无变更快照或操作审计记录。
        </div>
      ) : (
        <div
          className={`relative ml-3 space-y-4 border-l pl-6 ${
            isDark ? "border-white/[0.1]" : "border-zinc-300"
          }`}
        >
          {snapshots.map((s) => {
            const diffDetail = diffsById[s.snapshot_id];
            const added =
              diffDetail?.diffs.reduce((acc, d) => acc + d.added_lines, 0) ?? 0;
            const removed =
              diffDetail?.diffs.reduce((acc, d) => acc + d.removed_lines, 0) ??
              0;

            const isTrashAudit =
              s.kind === "cache_trash" || s.kind === "plugin_trash";
            const isProcAudit = s.kind === "process_terminate";
            const isAudit =
              isTrashAudit ||
              isProcAudit ||
              s.kind === "skill_unlink" ||
              s.kind === "skill_promote";
            const isRegOp =
              s.kind === "path_cleanup" ||
              s.kind === "path_append" ||
              s.fingerprints?.some(
                (f) =>
                  f.target_uri.startsWith("reg://") ||
                  f.target_uri === "file://~/.profile#envpulse-path",
              );
            const isMcpOp = s.kind === "mcp_sync";
            const isSkillOp =
              s.kind === "skill_link" ||
              s.kind === "skill_unlink" ||
              s.kind === "skill_promote";
            const isPluginOp =
              s.kind === "plugin_toggle" || s.kind === "dsh_cli_plugin";

            const canRollback =
              !isAudit &&
              !s.rolled_back_at &&
              ((s.file_backups?.length ?? 0) > 0 ||
                (s.created_files?.length ?? 0) > 0 ||
                (s.dir_backups?.length ?? 0) > 0 ||
                (s.created_links?.length ?? 0) > 0 ||
                (s.diffs?.some(
                  (d) =>
                    d.target_uri === "reg://HKCU/Environment/Path" ||
                    d.target_uri === "file://~/.profile#envpulse-path" ||
                    d.existed === false,
                ) ??
                  false));

            const isOpen = expandedId === s.snapshot_id;

            return (
              <div key={s.snapshot_id} className="relative">
                <span
                  className={`absolute -left-[31px] top-4 flex h-3.5 w-3.5 items-center justify-center rounded-full border-2 ${
                    isAudit || s.rolled_back_at
                      ? isDark
                        ? "border-[#0B0B0D] bg-zinc-500"
                        : "border-[#FAFAFA] bg-zinc-400"
                      : isDark
                        ? "border-[#0B0B0D] bg-zinc-200"
                        : "border-[#FAFAFA] bg-zinc-800"
                  }`}
                />

                <div className={`${cardCls} p-4 text-xs`}>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="flex items-start gap-3">
                      <div
                        className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${subtleCls}`}
                      >
                        {isTrashAudit ? (
                          <Trash2 className="h-4 w-4 text-amber-400" />
                        ) : isProcAudit ? (
                          <Power className="h-4 w-4 text-red-400" />
                        ) : isMcpOp ? (
                          <Plug className="h-4 w-4 text-emerald-400" />
                        ) : isSkillOp ? (
                          <Link2 className="h-4 w-4 text-sky-400" />
                        ) : isPluginOp ? (
                          <Puzzle className="h-4 w-4 text-violet-400" />
                        ) : isRegOp ? (
                          <Terminal className="h-4 w-4 text-sky-400" />
                        ) : (
                          <FileCode2 className="h-4 w-4 text-emerald-400" />
                        )}
                      </div>
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`rounded px-2 py-0.5 text-xs font-semibold ${
                              isAudit
                                ? `${subtleCls} ${textSecondary}`
                                : isDark
                                  ? "bg-sky-400/15 text-sky-300"
                                  : "bg-sky-100 text-sky-800"
                            }`}
                          >
                            {isAudit ? "操作审计记录" : "配置快照"}
                          </span>
                          <span className="text-[13px] font-semibold">
                            {s.description}
                          </span>
                          {!isAudit && (added > 0 || removed > 0) && (
                            <span className="inline-flex items-center gap-1 font-mono text-xs font-semibold tabular-nums">
                              {added > 0 && (
                                <span className="text-emerald-400">
                                  +{added}
                                </span>
                              )}
                              {added > 0 && removed > 0 && (
                                <span className={textMuted}>/</span>
                              )}
                              {removed > 0 && (
                                <span className="text-red-400">-{removed}</span>
                              )}
                            </span>
                          )}
                          {s.rolled_back_at && (
                            <span
                              className={`rounded px-2 py-0.5 text-xs font-semibold ${subtleCls} ${textSecondary}`}
                            >
                              已回滚 ({formatLocalTimestamp(s.rolled_back_at)})
                            </span>
                          )}
                        </div>
                        <div
                          className={`mt-1 flex flex-wrap items-center gap-2 tabular-nums ${textMuted}`}
                        >
                          <span>{formatLocalTimestamp(s.created_at)}</span>
                          <span>·</span>
                          <span className="select-text font-mono">
                            {s.snapshot_id}
                          </span>
                        </div>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedId(isOpen ? null : s.snapshot_id)
                        }
                        className={`rounded-lg px-2.5 py-1 text-xs font-semibold ${ghostBtnCls}`}
                      >
                        {isOpen
                          ? "收起"
                          : isAudit
                            ? "查看明细"
                            : "查看 Diff"}
                      </button>

                      {isTrashAudit && (
                        <button
                          type="button"
                          onClick={openRecycleBin}
                          className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-semibold ${ghostBtnCls}`}
                        >
                          <ExternalLink className="h-3 w-3" />
                          <span>打开系统回收站</span>
                        </button>
                      )}

                      {canRollback && (
                        <button
                          type="button"
                          disabled={rollingBack}
                          onClick={() => setConfirmTarget(s)}
                          className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-semibold disabled:opacity-50 ${primaryBtnCls}`}
                        >
                          <RotateCcw className="h-3 w-3" />
                          <span>一键回滚</span>
                        </button>
                      )}
                    </div>
                  </div>

                  {isOpen && (
                    <div
                      className={`mt-3 space-y-2 border-t pt-3 ${dividerCls}`}
                    >
                      {diffDetail && diffDetail.diffs.length > 0 ? (
                        diffDetail.diffs.map((d, idx) => (
                          <div key={idx} className="space-y-1">
                            <div className="select-text font-mono text-[11px] font-semibold">
                              {maskPath(d.original_path, privacyMask)}
                            </div>
                            <pre
                              className={`max-h-52 select-text overflow-auto rounded-lg border p-2.5 font-mono text-[11px] ${
                                isDark
                                  ? "border-white/[0.06] bg-[#09090B] text-zinc-300"
                                  : "border-zinc-200/70 bg-zinc-50 text-zinc-800"
                              }`}
                            >
                              {maskPath(
                                d.unified_diff || "（与快照记录一致）",
                                privacyMask,
                              )}
                            </pre>
                          </div>
                        ))
                      ) : (
                        <div className={`space-y-1 ${textSecondary}`}>
                          {(s.fingerprints ?? []).map((fp, i) => (
                            <div
                              key={i}
                              className="select-text font-mono text-[11px]"
                            >
                              {maskPath(fp.target_uri, privacyMask)} (sha256:{" "}
                              {fp.content_sha256.slice(0, 12)}…)
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* 初次一键回滚确认弹窗 */}
      <AppModal
        open={Boolean(confirmTarget)}
        onOpenChange={(open) => {
          if (!open && !rollingBack) setConfirmTarget(null);
        }}
        isDark={isDark}
        maxWidthClass="max-w-md"
      >
        {confirmTarget && (
          <div className="space-y-4 p-5">
            <div className="flex items-start gap-3">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-amber-400/15 text-amber-400">
                <AlertTriangle className="h-4.5 w-4.5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold">确认一键回滚快照</h3>
                <p className={`mt-1 text-xs leading-relaxed ${textSecondary}`}>
                  将先校验当前配置未被外部手动修改，再从快照{" "}
                  <span className="font-mono font-semibold">
                    {confirmTarget.snapshot_id}
                  </span>{" "}
                  恢复「{confirmTarget.description}」的原状态，并执行回读校验。
                </p>
              </div>
            </div>

            <div className="flex justify-end gap-2 text-xs">
              <button
                type="button"
                disabled={rollingBack}
                onClick={() => setConfirmTarget(null)}
                className={`rounded-lg px-3 py-1.5 font-semibold disabled:opacity-40 ${ghostBtnCls}`}
              >
                取消
              </button>
              <button
                type="button"
                disabled={rollingBack}
                onClick={() => void executeRollback(confirmTarget, false)}
                className={`rounded-lg px-3.5 py-1.5 font-semibold disabled:opacity-60 ${primaryBtnCls}`}
              >
                {rollingBack ? "正在校验并回滚..." : "确认回滚"}
              </button>
            </div>
          </div>
        )}
      </AppModal>

      {/* 检测到外部修改后的二次强制确认 Diff 弹窗 */}
      <AppModal
        open={Boolean(conflictPrompt)}
        onOpenChange={(open) => {
          if (!open && !rollingBack) setConflictPrompt(null);
        }}
        isDark={isDark}
        maxWidthClass="max-w-2xl"
      >
        {conflictPrompt && (
          <div className="space-y-4 p-5 text-xs">
            <div className="flex items-start gap-3">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-red-400/15 text-red-400">
                <AlertTriangle className="h-4.5 w-4.5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold">
                  检测到外部手动修改，是否强制覆盖回滚？
                </h3>
                <p className={`mt-1 leading-relaxed ${textSecondary}`}>
                  {conflictPrompt.report.message}
                </p>
              </div>
            </div>

            {conflictPrompt.report.conflict_diff?.diffs.map((d, idx) => (
              <div key={idx} className="space-y-1">
                <div className="select-text font-mono text-[11px] font-semibold">
                  {maskPath(d.original_path, privacyMask)}
                </div>
                <pre
                  className={`max-h-56 select-text overflow-auto rounded-lg border p-2.5 font-mono text-[11px] ${
                    isDark
                      ? "border-white/[0.07] bg-[#09090B] text-zinc-300"
                      : "border-zinc-200 bg-zinc-50 text-zinc-800"
                  }`}
                >
                  {maskPath(d.unified_diff, privacyMask)}
                </pre>
              </div>
            ))}

            <div className="flex justify-end gap-2">
              <button
                type="button"
                disabled={rollingBack}
                onClick={() => setConflictPrompt(null)}
                className={`rounded-lg px-3 py-1.5 font-semibold disabled:opacity-40 ${ghostBtnCls}`}
              >
                取消（保留新配置）
              </button>
              <button
                type="button"
                disabled={rollingBack}
                onClick={() => void executeRollback(conflictPrompt.meta, true)}
                className={`rounded-lg px-3.5 py-1.5 font-semibold disabled:opacity-60 ${primaryBtnCls}`}
              >
                {rollingBack ? "正在强制回滚..." : "确认强制覆盖回滚"}
              </button>
            </div>
          </div>
        )}
      </AppModal>
    </div>
  );
}
