import { AlertTriangle, CheckCircle2, ShieldCheck, X } from "lucide-react";
import { AppModal, GlossaryTerm } from "./Visuals";
import type { FixPlan, VerifyStatus } from "../types";
import { maskPath } from "../utils";

interface DiffLine {
  kind: "keep" | "add" | "del";
  text: string;
}

function computeLineDiff(beforeText: string, afterText: string): DiffLine[] {
  const beforeLines = beforeText ? beforeText.split("\n") : [];
  const afterLines = afterText ? afterText.split("\n") : [];

  let prefix = 0;
  const minLen = Math.min(beforeLines.length, afterLines.length);
  while (prefix < minLen && beforeLines[prefix] === afterLines[prefix]) {
    prefix++;
  }

  let suffix = 0;
  while (
    suffix < minLen - prefix &&
    beforeLines[beforeLines.length - 1 - suffix] ===
      afterLines[afterLines.length - 1 - suffix]
  ) {
    suffix++;
  }

  const out: DiffLine[] = [];
  for (let i = 0; i < prefix; i++) {
    out.push({ kind: "keep", text: beforeLines[i] });
  }

  const midA = beforeLines.slice(prefix, beforeLines.length - suffix);
  const midB = afterLines.slice(prefix, afterLines.length - suffix);
  const m = midA.length;
  const n = midB.length;

  if (m === 0) {
    for (const line of midB) out.push({ kind: "add", text: line });
  } else if (n === 0) {
    for (const line of midA) out.push({ kind: "del", text: line });
  } else if (m <= 800 && n <= 800 && m * n <= 400_000) {
    const dp = new Int32Array((m + 1) * (n + 1));
    const cols = n + 1;
    for (let i = m - 1; i >= 0; i--) {
      for (let j = n - 1; j >= 0; j--) {
        if (midA[i] === midB[j]) {
          dp[i * cols + j] = dp[(i + 1) * cols + (j + 1)] + 1;
        } else {
          const down = dp[(i + 1) * cols + j];
          const right = dp[i * cols + (j + 1)];
          dp[i * cols + j] = down >= right ? down : right;
        }
      }
    }
    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (midA[i] === midB[j]) {
        out.push({ kind: "keep", text: midA[i] });
        i++;
        j++;
      } else if (dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)]) {
        out.push({ kind: "del", text: midA[i] });
        i++;
      } else {
        out.push({ kind: "add", text: midB[j] });
        j++;
      }
    }
    while (i < m) out.push({ kind: "del", text: midA[i++] });
    while (j < n) out.push({ kind: "add", text: midB[j++] });
  } else {
    for (const line of midA) out.push({ kind: "del", text: line });
    for (const line of midB) out.push({ kind: "add", text: line });
  }

  for (let i = beforeLines.length - suffix; i < beforeLines.length; i++) {
    out.push({ kind: "keep", text: beforeLines[i] });
  }

  return out;
}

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
              <h3 className="text-sm font-semibold">变更 Diff 预览与快照保护</h3>
              <p className={`mt-0.5 text-xs ${textSecondary}`}>{plan.summary}</p>
              {plan.impact && (
                <p className={`mt-1 text-[11px] ${textMuted}`}>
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
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                          isDark
                            ? "bg-sky-400/15 text-sky-300"
                            : "bg-sky-50 text-sky-700"
                        }`}
                      >
                        {d.value_kind_hint}
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2 font-mono text-[11px] font-semibold tabular-nums">
                    {addedCount > 0 && (
                      <span className="text-emerald-400">+{addedCount}</span>
                    )}
                    {removedCount > 0 && (
                      <span className="text-red-400">-{removedCount}</span>
                    )}
                  </div>
                </div>

                <div
                  className={`max-h-72 overflow-y-auto rounded-lg border font-mono text-[11px] ${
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
