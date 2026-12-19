import { AlertTriangle, CheckCircle2, ShieldCheck, X } from "lucide-react";
import { AppModal, GlossaryTerm } from "./Visuals";
import type { FixPlan, VerifyStatus } from "../types";
import { maskPath } from "../utils";
import { computeLineDiff } from "../diff";

export function DiffPreviewModal({
  plan,
  applying,
  verifyResult,
  applyError,
  privacyMask,
  onApply,
  onClose,
  isDark,
  subtleCls,
  ghostBtnCls,
  primaryBtnCls,
  textSecondary,
  textMuted,
}: {
  plan: FixPlan;
  applying: boolean;
  verifyResult: VerifyStatus | null;
  applyError: string | null;
  privacyMask: boolean;
  onApply: () => void;
  onClose: () => void;
  isDark: boolean;
  cardCls?: string;
  subtleCls: string;
  ghostBtnCls: string;
  primaryBtnCls: string;
  textSecondary: string;
  textMuted: string;
}) {
  return (
    <AppModal
      open={true}
      onOpenChange={(open) => {
        if (!open && !applying) onClose();
      }}
      isDark={isDark}
      maxWidthClass="max-w-2xl"
    >
      <div className="flex max-h-[85vh] flex-col overflow-hidden">
        {/* Header */}
        <div
          className={`flex items-start justify-between gap-3 border-b px-5 py-4 ${
            isDark ? "border-white/[0.06]" : "border-zinc-200/70"
          }`}
        >
          <div className="flex items-start gap-3">
            <div
              className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${subtleCls}`}
            >
              <ShieldCheck className="h-4.5 w-4.5 text-emerald-400" />
            </div>
            <div>
              <h3 className="text-[15px] font-semibold">变更 Diff 预览与快照保护</h3>
              <p className={`mt-0.5 text-xs ${textSecondary}`}>{plan.summary}</p>
              {plan.impact && (
                <p className={`mt-1 text-xs ${textMuted}`}>
                  影响说明：{plan.impact}
                </p>
              )}
            </div>
          </div>
          <button
            type="button"
            disabled={applying}
            onClick={onClose}
            className={`rounded-md p-1 transition disabled:opacity-40 ${
              isDark
                ? "text-zinc-400 hover:bg-white/[0.08] hover:text-zinc-100"
                : "text-zinc-500 hover:bg-zinc-100 hover:text-zinc-900"
            }`}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-3 overflow-y-auto p-5 text-xs">
          {plan.diffs.map((d, idx) => {
            const lines = computeLineDiff(d.before, d.after);
            const removedCount = lines.filter((l) => l.kind === "del").length;
            const addedCount = lines.filter((l) => l.kind === "add").length;

            return (
              <div key={idx} className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="select-text font-mono font-semibold">
                      {maskPath(d.target_uri, privacyMask)}
                    </span>
                    {d.value_kind_hint && (
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[12px] font-semibold ${
                          isDark
                            ? "bg-[#5A84EB]/15 text-[#9BB8F7]"
                            : "bg-[#3A62C4]/10 text-[#2E50A6]"
                        }`}
                      >
                        {d.value_kind_hint}
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2 font-mono text-xs font-semibold tabular-nums">
                    {addedCount > 0 && (
                      <span className="text-emerald-400">+{addedCount}</span>
                    )}
                    {removedCount > 0 && (
                      <span className="text-red-400">-{removedCount}</span>
                    )}
                  </div>
                </div>

                <div
                  className={`max-h-72 overflow-y-auto rounded-lg border font-mono text-xs ${
                    isDark
                      ? "border-white/[0.06] bg-[#09090B]"
                      : "border-zinc-200/70 bg-zinc-50"
                  }`}
                >
                  {lines.map((l, li) => (
                    <div
                      key={li}
                      className={`flex gap-2 px-3 py-1 ${
                        l.kind === "del"
                          ? isDark
                            ? "bg-red-500/15 text-red-300"
                            : "bg-red-50 text-red-700"
                          : l.kind === "add"
                            ? isDark
                              ? "bg-emerald-500/15 text-emerald-300"
                              : "bg-emerald-50 text-emerald-700"
                            : textSecondary
                      }`}
                    >
                      <span className="w-3 shrink-0 select-none text-center opacity-80">
                        {l.kind === "del" ? "-" : l.kind === "add" ? "+" : " "}
                      </span>
                      <span className="min-w-0 flex-1 select-text break-all">
                        {maskPath(l.text, privacyMask)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            );
          })}

          {verifyResult && (
            <div
              className={`flex items-start gap-2.5 rounded-lg border p-3 ${
                verifyResult.status === "passed"
                  ? isDark
                    ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300"
                    : "border-emerald-500/30 bg-emerald-50 text-emerald-800"
                  : verifyResult.status === "failed_and_rolled_back"
                    ? isDark
                      ? "border-amber-400/30 bg-amber-400/10 text-amber-300"
                      : "border-amber-500/30 bg-amber-50 text-amber-800"
                    : isDark
                      ? "border-red-400/30 bg-red-400/10 text-red-300"
                      : "border-red-500/30 bg-red-50 text-red-800"
              }`}
            >
              {verifyResult.status === "passed" ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
              ) : (
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              )}
              <div>
                <div className="font-semibold">
                  {verifyResult.status === "passed"
                    ? "写后回读校验通过"
                    : verifyResult.status === "failed_and_rolled_back"
                      ? "校验异常，已自动回滚"
                      : "回滚失败"}
                </div>
                <div className="mt-0.5 opacity-90">
                  {verifyResult.status === "passed"
                    ? verifyResult.message
                    : verifyResult.reason}
                </div>
              </div>
            </div>
          )}

          {applyError && (
            <div
              className={`rounded-lg border p-3 ${
                isDark
                  ? "border-red-400/30 bg-red-400/10 text-red-300"
                  : "border-red-500/30 bg-red-50 text-red-800"
              }`}
            >
              执行已中止：{applyError}
            </div>
          )}
        </div>

        {/* Footer */}
        <div
          className={`flex items-center justify-between gap-3 border-t px-5 py-3.5 text-xs ${
            isDark ? "border-white/[0.06]" : "border-zinc-200/70"
          }`}
        >
          <span className={textMuted}>
            应用前自动创建写前快照并校验{" "}
            <GlossaryTerm term="TOCTOU" isDark={isDark} />{" "}
            指纹防外部修改覆盖
          </span>
          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              disabled={applying}
              onClick={onClose}
              className={`rounded-lg px-3 py-1.5 font-semibold disabled:opacity-40 ${ghostBtnCls}`}
            >
              {verifyResult ? "关闭" : "取消"}
            </button>
            {!verifyResult && (
              <button
                type="button"
                disabled={applying}
                onClick={onApply}
                className={`rounded-lg px-3.5 py-1.5 font-semibold transition disabled:opacity-60 ${primaryBtnCls}`}
              >
                {applying ? "创建快照并应用中..." : "创建快照并应用"}
              </button>
            )}
          </div>
        </div>
      </div>
    </AppModal>
  );
}
