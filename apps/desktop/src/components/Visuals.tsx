import React from "react";
import * as Collapsible from "@radix-ui/react-collapsible";
import * as Dialog from "@radix-ui/react-dialog";
import * as Switch from "@radix-ui/react-switch";
import * as Tooltip from "@radix-ui/react-tooltip";
import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";

export type BadgeTone = "ok" | "warn" | "danger" | "info" | "neutral";

export function badgeToneCls(tone: BadgeTone, isDark: boolean): string {
  switch (tone) {
    case "ok":
      return isDark
        ? "bg-[#30CCA4]/12 text-[#73DEC0] ring-1 ring-inset ring-[#30CCA4]/20"
        : "bg-[#1F9E78]/[0.08] text-[#157558] ring-1 ring-inset ring-[#1F9E78]/18";
    case "warn":
      return isDark
        ? "bg-amber-400/12 text-amber-200 ring-1 ring-inset ring-amber-400/22"
        : "bg-amber-500/[0.09] text-amber-800 ring-1 ring-inset ring-amber-500/22";
    case "danger":
      return isDark
        ? "bg-rose-400/12 text-rose-200 ring-1 ring-inset ring-rose-400/24"
        : "bg-rose-500/[0.09] text-rose-700 ring-1 ring-inset ring-rose-500/22";
    case "info":
      return isDark
        ? "bg-[#5A84EB]/14 text-[#9BB8F7] ring-1 ring-inset ring-[#5A84EB]/22"
        : "bg-[#3A62C4]/[0.09] text-[#2E50A6] ring-1 ring-inset ring-[#3A62C4]/18";
    case "neutral":
      return isDark
        ? "bg-white/[0.06] text-zinc-300 ring-1 ring-inset ring-white/[0.07]"
        : "bg-zinc-900/[0.045] text-zinc-700 ring-1 ring-inset ring-zinc-900/[0.06]";
  }
}

export function StatusDot({
  tone,
  label,
  isDark,
  mono = false,
  className = "",
}: {
  tone: BadgeTone;
  label: React.ReactNode;
  isDark: boolean;
  mono?: boolean;
  className?: string;
}) {
  const dotCls =
    tone === "ok"
      ? isDark
        ? "bg-[#34D4A7]"
        : "bg-[#1F9E78]"
      : tone === "warn"
        ? isDark
          ? "bg-amber-400"
          : "bg-amber-500"
        : tone === "danger"
          ? isDark
            ? "bg-rose-400"
            : "bg-rose-500"
          : tone === "info"
            ? isDark
              ? "bg-[#5A84EB]"
              : "bg-[#3A62C4]"
            : isDark
              ? "bg-zinc-500"
              : "bg-zinc-400";

  const textCls =
    tone === "danger"
      ? isDark
        ? "text-rose-300"
        : "text-rose-700"
      : tone === "warn"
        ? isDark
          ? "text-amber-300"
          : "text-amber-800"
        : tone === "ok"
          ? isDark
            ? "text-[#73DEC0]"
            : "text-[#157558]"
          : isDark
            ? "text-zinc-200"
            : "text-zinc-800";

  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1.5 text-xs font-semibold tabular-nums ${
        mono ? "font-mono" : ""
      } ${textCls} ${className}`}
    >
      <span className={`h-2 w-2 shrink-0 rounded-full ${dotCls}`} />
      <span>{label}</span>
    </span>
  );
}

export function TopProgressBar({ active }: { active: boolean }) {
  if (!active) return null;
  return (
    <div className="pointer-events-none absolute right-0 bottom-0 left-0 h-[2px] overflow-hidden">
      <div className="ep-progress-bar h-full w-1/2 rounded-full bg-gradient-to-r from-transparent via-[#3A62C4] to-[#22A885]" />
    </div>
  );
}

export function OverviewSkeleton({ isDark }: { isDark: boolean }) {
  const card = isDark
    ? "border border-white/[0.07] bg-[#15181F] rounded-xl"
    : "border border-zinc-200/75 bg-white rounded-xl shadow-[0_1px_2px_rgba(15,23,42,0.035)]";
  const block = isDark
    ? "ep-skeleton rounded-md bg-gradient-to-r from-white/[0.04] via-white/[0.09] to-white/[0.04]"
    : "ep-skeleton rounded-md bg-gradient-to-r from-zinc-200/60 via-zinc-100 to-zinc-200/60";
  return (
    <div className="space-y-4">
      <div className={`${card} flex items-center justify-between gap-4 px-4 py-4`}>
        <div className="flex items-center gap-3.5">
          <div className={`h-11 w-11 rounded-full ${block}`} />
          <div className="space-y-2">
            <div className={`h-4 w-56 ${block}`} />
            <div className={`h-3 w-80 ${block}`} />
          </div>
        </div>
        <div className={`h-8 w-28 rounded-lg ${block}`} />
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {Array.from({ length: 4 }).map((_, i) => (
          <div key={i} className={`${card} space-y-2.5 p-4`}>
            <div className="flex items-center justify-between">
              <div className={`h-3.5 w-16 ${block}`} />
              <div className={`h-3.5 w-12 ${block}`} />
            </div>
            <div className={`h-6 w-28 ${block}`} />
            <div className={`h-3 w-36 ${block}`} />
          </div>
        ))}
      </div>

      <div className="space-y-2.5">
        <div className="flex items-center justify-between">
          <div className={`h-4 w-32 ${block}`} />
          <div className={`h-7 w-48 rounded-lg ${block}`} />
        </div>
        <div className={`${card} divide-y ${isDark ? "divide-white/[0.06]" : "divide-zinc-200/65"}`}>
          {Array.from({ length: 3 }).map((_, i) => (
            <div key={i} className="flex items-center justify-between gap-4 px-4 py-4">
              <div className="space-y-2">
                <div className={`h-4 w-72 ${block}`} />
                <div className={`h-3 w-96 ${block}`} />
              </div>
              <div className={`h-7 w-24 rounded-lg ${block}`} />
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function filterTabCls(active: boolean, isDark: boolean): string {
  if (active) {
    return isDark
      ? "border-white/[0.14] bg-[#1C2028] text-zinc-100"
      : "border-zinc-300/90 bg-white text-zinc-950 shadow-[0_1px_2px_rgba(15,23,42,0.05)]";
  }
  return isDark
    ? "border-white/[0.06] bg-transparent text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200"
    : "border-zinc-200/75 bg-transparent text-zinc-600 hover:bg-black/[0.035] hover:text-zinc-900";
}

export function iconBoxCls(isDark: boolean): string {
  return isDark
    ? "border border-white/[0.07] bg-[#1C2028]"
    : "border border-zinc-200/75 bg-[#F4F6F9]";
}

export function NoticeBanner({
  tone,
  isDark,
  onClose,
  children,
}: {
  tone: "ok" | "warn" | "danger" | "neutral";
  isDark: boolean;
  onClose?: () => void;
  children: React.ReactNode;
}) {
  const toneCls =
    tone === "ok"
      ? isDark
        ? "border-white/[0.07] border-l-[#30CCA4] bg-[#30CCA4]/[0.08] text-[#B7F2E2]"
        : "border-[#1F9E78]/20 border-l-[#1F9E78] bg-[#1F9E78]/[0.06] text-[#115E46]"
      : tone === "warn"
        ? isDark
          ? "border-white/[0.07] border-l-amber-400 bg-amber-400/[0.08] text-amber-100"
          : "border-amber-500/20 border-l-amber-600 bg-amber-500/[0.06] text-amber-900"
        : tone === "danger"
          ? isDark
            ? "border-white/[0.07] border-l-rose-400 bg-rose-400/[0.08] text-rose-100"
            : "border-rose-500/20 border-l-rose-600 bg-rose-500/[0.06] text-rose-900"
          : isDark
            ? "border-white/[0.08] border-l-zinc-400 bg-[#15181F] text-zinc-200"
            : "border-zinc-200/80 border-l-zinc-500 bg-white text-zinc-800";

  const iconTone =
    tone === "ok"
      ? isDark
        ? "text-[#42E0B3]"
        : "text-[#1F9E78]"
      : tone === "warn"
        ? isDark
          ? "text-amber-300"
          : "text-amber-600"
        : tone === "danger"
          ? isDark
            ? "text-rose-300"
            : "text-rose-600"
          : isDark
            ? "text-zinc-400"
            : "text-zinc-500";

  const Icon =
    tone === "ok"
      ? CheckCircle2
      : tone === "warn" || tone === "danger"
        ? AlertTriangle
        : Info;

  return (
    <div
      className={`flex items-start justify-between gap-3 rounded-xl border border-l-[3px] px-4 py-3 text-xs ${toneCls}`}
    >
      <div className="flex min-w-0 flex-1 items-start gap-2.5">
        <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconTone}`} />
        <div className="min-w-0 flex-1 break-all leading-relaxed">
          {children}
        </div>
      </div>
      {onClose && (
        <button
          type="button"
          onClick={onClose}
          title="关闭提示"
          className="shrink-0 rounded p-0.5 opacity-70 transition hover:bg-black/10 hover:opacity-100"
        >
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}

export function StatusRing({
  scanning,
  blockers,
  warnings,
  isDark,
}: {
  scanning: boolean;
  blockers: number;
  warnings: number;
  isDark: boolean;
}) {
  const size = 44;
  const r = 18;
  const c = 2 * Math.PI * r;
  const trackStroke = isDark ? "rgba(255,255,255,0.08)" : "rgba(9,9,11,0.08)";

  if (scanning) {
    const activeStroke = isDark ? "#FAFAFA" : "#18181B";
    return (
      <div className="relative flex h-11 w-11 shrink-0 items-center justify-center">
        <svg className="h-11 w-11 animate-spin" viewBox={`0 0 ${size} ${size}`}>
          <circle
            cx={size / 2}
            cy={size / 2}
            r={r}
            fill="none"
            stroke={trackStroke}
            strokeWidth={3}
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={r}
            fill="none"
            stroke={activeStroke}
            strokeWidth={3}
            strokeLinecap="round"
            strokeDasharray={`${c * 0.35} ${c}`}
          />
        </svg>
      </div>
    );
  }

  const ratio = blockers > 0 ? 0.58 : warnings > 0 ? 0.82 : 1.0;
  const strokeColor =
    blockers > 0
      ? isDark
        ? "#F07178"
        : "#DC3545"
      : warnings > 0
        ? isDark
          ? "#EAB34B"
          : "#D97706"
        : isDark
          ? "#34D4A7"
          : "#1F9E78";

  return (
    <div className="relative flex h-11 w-11 shrink-0 items-center justify-center">
      <svg className="h-11 w-11 -rotate-90" viewBox={`0 0 ${size} ${size}`}>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={trackStroke}
          strokeWidth={3.25}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={strokeColor}
          strokeWidth={3.25}
          strokeLinecap="round"
          strokeDasharray={`${c * ratio} ${c}`}
        />
      </svg>
      <div className="absolute inset-0 flex items-center justify-center">
        {blockers > 0 || warnings > 0 ? (
          <AlertTriangle className="h-4 w-4" style={{ color: strokeColor }} />
        ) : (
          <CheckCircle2 className="h-4 w-4" style={{ color: strokeColor }} />
        )}
      </div>
    </div>
  );
}

export interface TopologyNodeData {
  title: string;
  subtitle: string;
  tone: "ok" | "warn" | "danger" | "muted";
  monoSubtitle?: boolean;
}

export function TopologyDiagram({
  nodes,
  links,
  isDark,
}: {
  nodes: TopologyNodeData[];
  links: Array<{ solid: boolean; tone: "ok" | "warn" | "danger" | "muted" }>;
  isDark: boolean;
}) {
  const toneColor = (t: "ok" | "warn" | "danger" | "muted") => {
    switch (t) {
      case "ok":
        return isDark ? "#34D4A7" : "#1F9E78";
      case "warn":
        return isDark ? "#EAB34B" : "#D97706";
      case "danger":
        return isDark ? "#F07178" : "#DC3545";
      case "muted":
        return isDark ? "#71717A" : "#9CA3AF";
    }
  };

  const nodeBoxCls = (t: "ok" | "warn" | "danger" | "muted") => {
    if (t === "danger") {
      return isDark
        ? "border-rose-400/25 bg-rose-400/[0.06]"
        : "border-rose-500/25 bg-rose-500/[0.04]";
    }
    if (t === "warn") {
      return isDark
        ? "border-amber-400/22 bg-amber-400/[0.05]"
        : "border-amber-500/22 bg-amber-500/[0.04]";
    }
    return isDark
      ? "border-white/[0.06] bg-[#1C2028]"
      : "border-zinc-200/75 bg-[#F4F6F9]";
  };

  return (
    <div className="flex items-center gap-1.5">
      {nodes.map((node, idx) => (
        <React.Fragment key={node.title + idx}>
          <div
            className={`min-w-0 flex-1 rounded-lg border px-3 py-2.5 transition-colors ${nodeBoxCls(
              node.tone,
            )}`}
          >
            <div className="flex items-center gap-2">
              <span
                className="h-2 w-2 shrink-0 rounded-full"
                style={{ backgroundColor: toneColor(node.tone) }}
              />
              <span className="truncate text-sm font-semibold tracking-[-0.01em]">
                {node.title}
              </span>
            </div>
            <div
              className={`mt-1 truncate text-xs tabular-nums ${
                node.monoSubtitle ? "font-mono" : ""
              } ${isDark ? "text-zinc-400" : "text-zinc-600"}`}
              title={node.subtitle}
            >
              {node.subtitle}
            </div>
          </div>

          {idx < links.length && (
            <svg className="h-5 w-8 shrink-0" viewBox="0 0 32 20" fill="none">
              <circle
                cx="3.5"
                cy="10"
                r="2"
                fill={toneColor(links[idx].tone)}
                fillOpacity="0.65"
              />
              <line
                x1="6"
                y1="10"
                x2="26"
                y2="10"
                stroke={toneColor(links[idx].tone)}
                strokeWidth="1.6"
                strokeDasharray={links[idx].solid ? undefined : "3 3"}
              />
              <path
                d="M22.5 6.5L27 10L22.5 13.5"
                stroke={toneColor(links[idx].tone)}
                strokeWidth="1.6"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          )}
        </React.Fragment>
      ))}
    </div>
  );
}

export function SegmentedBar({
  segments,
  isDark,
  heightClass = "h-2.5",
  hoveredKey,
}: {
  segments: Array<{
    key?: string;
    value: number;
    color: string;
    label?: string;
  }>;
  isDark: boolean;
  heightClass?: string;
  hoveredKey?: string | null;
}) {
  const total = segments.reduce((acc, s) => acc + Math.max(0, s.value), 0);
  const nonZero = segments.filter((s) => s.value > 0);

  return (
    <div
      className={`flex w-full gap-[1.5px] overflow-hidden rounded-full ${heightClass} ${
        isDark ? "bg-[#1C2028]" : "bg-zinc-200/70"
      }`}
    >
      {total > 0 &&
        nonZero.map((seg, i) => {
          const dimmed = hoveredKey && seg.key && hoveredKey !== seg.key;
          return (
            <div
              key={seg.key ?? i}
              title={seg.label}
              style={{
                flexGrow: seg.value,
                flexBasis: 0,
                minWidth: "4px",
                backgroundColor: seg.color,
                opacity: dimmed ? 0.28 : 1,
              }}
              className="transition-opacity duration-150 first:rounded-l-full last:rounded-r-full"
            />
          );
        })}
    </div>
  );
}

export function DonutStorageChart({
  segments,
  centerValue,
  centerLabel,
  isDark,
}: {
  segments: Array<{ value: number; color: string }>;
  centerValue: string;
  centerLabel: string;
  isDark: boolean;
}) {
  const size = 128;
  const strokeWidth = 13;
  const r = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * r;
  const total = Math.max(
    1,
    segments.reduce((acc, s) => acc + Math.max(0, s.value), 0),
  );
  const trackStroke = isDark ? "rgba(255,255,255,0.06)" : "rgba(15,23,42,0.06)";

  let offset = 0;

  return (
    <div className="relative flex h-32 w-32 shrink-0 items-center justify-center">
      <svg className="h-32 w-32 -rotate-90" viewBox={`0 0 ${size} ${size}`}>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={trackStroke}
          strokeWidth={strokeWidth}
        />
        {(() => {
          const activeSegments = segments.filter((s) => s.value > 0);
          return activeSegments.map((seg, i) => {
            const len = (seg.value / total) * circumference;
            const curOffset = offset;
            offset += len;
            const dashLen =
              activeSegments.length === 1 ? len : Math.max(2.5, len - 2.5);
            return (
              <circle
                key={i}
                cx={size / 2}
                cy={size / 2}
                r={r}
                fill="none"
                stroke={seg.color}
                strokeWidth={strokeWidth}
                strokeDasharray={`${dashLen} ${circumference}`}
                strokeDashoffset={-curOffset}
              />
            );
          });
        })()}
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <div className="text-[15px] font-semibold tracking-[-0.02em] tabular-nums">
          {centerValue}
        </div>
        <div
          className={`mt-0.5 text-[12px] ${
            isDark ? "text-zinc-400" : "text-zinc-500"
          }`}
        >
          {centerLabel}
        </div>
      </div>
    </div>
  );
}

export function ToggleSwitch({
  checked,
  onChange,
  isDark,
}: {
  checked: boolean;
  onChange: () => void;
  isDark: boolean;
}) {
  return (
    <Switch.Root
      checked={checked}
      onCheckedChange={() => onChange()}
      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full transition-colors outline-none focus-visible:ring-2 focus-visible:ring-[#5A84EB]/60 ${
        checked
          ? isDark
            ? "bg-[#30CCA4]"
            : "bg-[#1F9E78]"
          : isDark
            ? "bg-white/[0.12]"
            : "bg-zinc-300"
      }`}
    >
      <Switch.Thumb
        className={`block h-3.5 w-3.5 rounded-full bg-white shadow-[0_1px_2px_rgba(0,0,0,0.25)] transition-transform ${
          checked ? "translate-x-4.5" : "translate-x-0.5"
        }`}
      />
    </Switch.Root>
  );
}

export function AppModal({
  open,
  onOpenChange,
  isDark,
  maxWidthClass = "max-w-md",
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  isDark: boolean;
  maxWidthClass?: string;
  children: React.ReactNode;
}) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="ep-overlay-animate fixed inset-0 z-50 bg-black/50 backdrop-blur-[2px]" />
        <Dialog.Content
          aria-describedby={undefined}
          className={`ep-dialog-animate fixed top-1/2 left-1/2 z-50 w-[calc(100%-3rem)] -translate-x-1/2 -translate-y-1/2 rounded-xl border outline-none ${maxWidthClass} ${
            isDark
              ? "border-white/[0.10] bg-[#15181F] text-zinc-100 shadow-[0_28px_56px_-12px_rgba(0,0,0,0.65),inset_0_1px_0_rgba(255,255,255,0.06)]"
              : "border-zinc-200/90 bg-white text-zinc-950 shadow-[0_24px_52px_-12px_rgba(15,23,42,0.24)]"
          }`}
        >
          <Dialog.Title className="sr-only">EnvPulse 对话框</Dialog.Title>
          {children}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function AppTooltip({
  content,
  isDark,
  delayDuration,
  children,
}: {
  content: React.ReactNode;
  isDark: boolean;
  delayDuration?: number;
  children: React.ReactNode;
}) {
  return (
    <Tooltip.Root delayDuration={delayDuration}>
      <Tooltip.Trigger asChild>{children}</Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content
          sideOffset={6}
          className={`z-50 max-w-sm rounded-lg border px-3 py-2 text-xs leading-relaxed whitespace-pre-line ${
            isDark
              ? "border-white/[0.10] bg-[#1C2028] text-zinc-100 shadow-[0_10px_24px_-6px_rgba(0,0,0,0.5)]"
              : "border-zinc-200/90 bg-white text-zinc-800 shadow-[0_8px_20px_-4px_rgba(15,23,42,0.14)]"
          }`}
        >
          {content}
          <Tooltip.Arrow
            className={isDark ? "fill-[#1C2028]" : "fill-white"}
            width={10}
            height={5}
          />
        </Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}

export const GLOSSARY_DICT: Record<string, string> = {
  "Fake-IP":
    "代理客户端分配的虚拟内网段（如 198.18.0.x），由代理本地接管 DNS 解析，从根源避免域名解析泄露。",
  "WebRTC / UDP":
    "浏览器与桌面端实时音视频/点对点协议；若代理未接管 UDP，可能穿透暴露真实公网 IP。",
  "IPv6 泄露":
    "当代理仅转发 IPv4 时，系统 IPv6 请求会直接出网，导致远端服务识别出真实所在地区。",
  "TUN 接管":
    "虚拟网卡级全局接管；开启后可捕获终端命令行等不读取系统代理的流量。",
  Junction:
    "Windows 免管理员权限的目录联接，让多个 Agent 共用同一份 Skill 源文件，改一处全端同步。",
  版本漂移:
    "同一 Skill 在多个工具目录中出现内容差异，容易导致不同工具表现不一致。",
  "HKCU / HKLM":
    "分别指 Windows 当前用户（安全可写）与系统全局（需管理员）注册表区域；EnvPulse 仅修改 HKCU。",
  REG_EXPAND_SZ:
    "支持自动展开 %USERPROFILE% 等变量引用；若被误改写为普通文本 REG_SZ，相关路径将失效。",
  "cordis.patch.yml":
    "DeepSeek Harness (DSH) Profile 的插件清单配置文件，用于控制插件启停与路径覆写。",
  TOCTOU:
    "写前防并发篡改校验：确保从你点击「预览」到真正写入磁盘之间，目标文件未被外部程序改动。",
  ExecutionPolicy:
    "Windows PowerShell 的脚本执行权限策略；默认 Restricted 会阻止运行 npm/pnpm 安装的 .ps1 命令脚本。",
  LongPaths:
    "Windows 系统长路径支持（LongPathsEnabled）；开启后可解除单路径 260 字符限制，避免深层依赖报错。",
  "Git Bash":
    "随 Git 一同安装的 bash.exe 终端环境，Windows 版 Claude Code 依赖它执行本地 Shell 命令。",
};

export function GlossaryTerm({
  term,
  display,
  isDark,
}: {
  term: keyof typeof GLOSSARY_DICT | string;
  display?: React.ReactNode;
  isDark: boolean;
}) {
  const tip = GLOSSARY_DICT[term];
  if (!tip) return <>{display ?? term}</>;
  return (
    <AppTooltip isDark={isDark} delayDuration={250} content={tip}>
      <span
        tabIndex={0}
        className={`cursor-help border-b border-dotted ${
          isDark
            ? "border-zinc-500/80 hover:border-zinc-300"
            : "border-zinc-400 hover:border-zinc-700"
        }`}
      >
        {display ?? term}
      </span>
    </AppTooltip>
  );
}

export function AppCollapsible({
  open,
  onOpenChange,
  trigger,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  trigger: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <Collapsible.Root open={open} onOpenChange={onOpenChange}>
      <Collapsible.Trigger asChild>{trigger}</Collapsible.Trigger>
      <Collapsible.Content>{children}</Collapsible.Content>
    </Collapsible.Root>
  );
}

export function EmptySkillsIllustration({ isDark }: { isDark: boolean }) {
  const stroke = isDark ? "#52525B" : "#A1A1AA";
  const accent = isDark ? "#34D399" : "#059669";
  return (
    <svg width="88" height="64" viewBox="0 0 88 64" fill="none">
      <rect
        x="10"
        y="12"
        width="68"
        height="42"
        rx="8"
        stroke={stroke}
        strokeWidth="1.5"
        strokeDasharray="4 3"
      />
      <rect
        x="22"
        y="22"
        width="20"
        height="22"
        rx="4"
        stroke={stroke}
        strokeWidth="1.5"
      />
      <path
        d="M27 29h10M27 34h6"
        stroke={stroke}
        strokeWidth="1.5"
        strokeLinecap="round"
      />
      <circle cx="58" cy="33" r="9" stroke={accent} strokeWidth="1.5" />
      <path
        d="M58 29v8M54 33h8"
        stroke={accent}
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </svg>
  );
}
