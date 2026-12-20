import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";

export interface ToastItem {
  id: string;
  tone: "ok" | "warn" | "danger" | "info";
  title: string;
  description?: string;
  action?: {
    label: string;
    onClick: () => void;
  };
}

export function ToastViewport({
  toasts,
  onDismiss,
  isDark,
}: {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
  isDark: boolean;
}) {
  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      className="pointer-events-none fixed right-5 bottom-5 z-[60] flex w-80 max-w-[calc(100vw-2.5rem)] flex-col gap-2"
    >
      {toasts.map((t) => {
        const Icon =
          t.tone === "ok"
            ? CheckCircle2
            : t.tone === "warn" || t.tone === "danger"
              ? AlertTriangle
              : Info;
        const iconCls =
          t.tone === "ok"
            ? isDark
              ? "text-[#34D4A7]"
              : "text-[#1F9E78]"
            : t.tone === "warn"
              ? isDark
                ? "text-amber-300"
                : "text-amber-600"
              : t.tone === "danger"
                ? isDark
                  ? "text-rose-300"
                  : "text-rose-600"
                : isDark
                  ? "text-[#7AA0F5]"
                  : "text-[#3A62C4]";

        return (
          <div
            key={t.id}
            className={`ep-toast-animate pointer-events-auto flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs ${
              isDark
                ? "border-white/[0.1] bg-[#181C24]/95 text-zinc-100 shadow-[0_14px_32px_-8px_rgba(0,0,0,0.65)] backdrop-blur-md"
                : "border-zinc-200/90 bg-white/95 text-zinc-900 shadow-[0_12px_28px_-6px_rgba(15,23,42,0.16)] backdrop-blur-md"
            }`}
          >
            <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconCls}`} />
            <div className="min-w-0 flex-1">
              <div className="font-semibold leading-snug">{t.title}</div>
              {t.description && (
                <div
                  className={`mt-0.5 leading-relaxed ${
                    isDark ? "text-zinc-400" : "text-zinc-600"
                  }`}
                >
                  {t.description}
                </div>
              )}
              {t.action && (
                <button
                  type="button"
                  onClick={() => {
                    t.action?.onClick();
                    onDismiss(t.id);
                  }}
                  className={`mt-1.5 font-semibold underline-offset-2 hover:underline ${
                    isDark ? "text-[#7AA0F5]" : "text-[#3A62C4]"
                  }`}
                >
                  {t.action.label}
                </button>
              )}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(t.id)}
              className={`shrink-0 rounded p-0.5 transition ${
                isDark
                  ? "text-zinc-500 hover:bg-white/[0.08] hover:text-zinc-200"
                  : "text-zinc-400 hover:bg-zinc-100 hover:text-zinc-700"
              }`}
              title="关闭通知"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
