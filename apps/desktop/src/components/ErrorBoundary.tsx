import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, Check, Copy, RefreshCw } from "lucide-react";
import { maskSensitiveText } from "../utils";

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
  errorStack: string;
  copied: boolean;
}

function detectDarkTheme(): boolean {
  try {
    const raw = localStorage.getItem("envpulse_settings_v1");
    if (raw) {
      const parsed = JSON.parse(raw) as { theme?: string };
      if (parsed.theme === "light") return false;
      if (parsed.theme === "dark") return true;
    }
  } catch {
    // 忽略存储读取异常
  }
  return (
    typeof window !== "undefined" &&
    window.matchMedia?.("(prefers-color-scheme: dark)").matches !== false
  );
}

/**
 * 全局前端渲染崩溃兜底边界：防止异常导致桌面端白屏卡死
 */
export class ErrorBoundary extends Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = {
    hasError: false,
    errorMessage: "",
    errorStack: "",
    copied: false,
  };

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    const rawMsg = error.message || String(error);
    const rawStack = error.stack || "";
    return {
      hasError: true,
      errorMessage: maskSensitiveText(rawMsg, true),
      errorStack: maskSensitiveText(rawStack, true),
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    const combined = [
      `Error: ${error.message || String(error)}`,
      error.stack ? `\nStack:\n${error.stack}` : "",
      info.componentStack ? `\nComponent Stack:${info.componentStack}` : "",
    ]
      .filter(Boolean)
      .join("\n");

    this.setState({
      errorMessage: maskSensitiveText(error.message || String(error), true),
      errorStack: maskSensitiveText(combined, true),
    });
  }

  private handleReload = () => {
    window.location.reload();
  };

  private handleCopyStack = async () => {
    const payload = maskSensitiveText(
      this.state.errorStack || this.state.errorMessage,
      true,
    );
    try {
      await navigator.clipboard.writeText(payload);
      this.setState({ copied: true });
      setTimeout(() => this.setState({ copied: false }), 2000);
    } catch {
      // 忽略剪贴板权限异常
    }
  };

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const isDark = detectDarkTheme();

    return (
      <div
        className={`flex h-screen w-screen items-center justify-center p-6 ${
          isDark
            ? "bg-[#0E1014] text-zinc-100"
            : "bg-[#F6F7F9] text-zinc-950"
        }`}
      >
        <div
          className={`w-full max-w-xl rounded-xl border p-6 shadow-[0_16px_40px_-12px_rgba(0,0,0,0.28)] ${
            isDark
              ? "border-white/[0.07] bg-[#15181E]"
              : "border-zinc-200/80 bg-white"
          }`}
        >
          <div className="flex items-start gap-3.5">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-amber-400/15 text-amber-400">
              <AlertTriangle className="h-5 w-5" />
            </div>
            <div className="min-w-0 flex-1">
              <h1 className="text-base font-semibold">
                界面渲染遇到意外异常
              </h1>
              <p
                className={`mt-1 text-xs leading-relaxed ${
                  isDark ? "text-zinc-400" : "text-zinc-600"
                }`}
              >
                EnvPulse 已拦截此次前端渲染错误，不会影响本地配置与快照安全。您可以重新加载界面，或复制脱敏后的错误堆栈以便排查。
              </p>
            </div>
          </div>

          <pre
            className={`mt-4 max-h-56 select-text overflow-auto rounded-xl border p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-all ${
              isDark
                ? "border-white/[0.07] bg-[#09090B] text-zinc-300"
                : "border-zinc-200 bg-zinc-50 text-zinc-800"
            }`}
          >
            {this.state.errorStack || maskSensitiveText(this.state.errorMessage, true)}
          </pre>

          <div className="mt-5 flex items-center justify-end gap-2.5 text-xs">
            <button
              type="button"
              onClick={() => void this.handleCopyStack()}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-semibold transition ${
                isDark
                  ? "border-white/[0.08] bg-[#1C2028] text-zinc-200 hover:border-white/[0.18]"
                  : "border-zinc-200 bg-white text-zinc-800 hover:bg-zinc-100"
              }`}
            >
              {this.state.copied ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              <span>{this.state.copied ? "已复制堆栈" : "复制错误堆栈"}</span>
            </button>
            <button
              type="button"
              onClick={this.handleReload}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 font-semibold transition ${
                isDark
                  ? "bg-zinc-50 text-zinc-950 hover:bg-zinc-200"
                  : "bg-zinc-900 text-zinc-50 hover:bg-zinc-800"
              }`}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>重新加载</span>
            </button>
          </div>
        </div>
      </div>
    );
  }
}
