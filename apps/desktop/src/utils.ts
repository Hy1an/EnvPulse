import type {
  DnsLeakStatus,
  EndpointStatus,
  Finding,
  IssueTier,
  SkillHealth,
  WebRtcGatherOutcome,
  WebRtcLeakStatus,
} from "./types";

const ACTION_REQUIRED_RULE_CODES = new Set([
  "READINESS_RUNTIME_MISSING",
  "READINESS_POWERSHELL_POLICY",
  "READINESS_BIN_NOT_IN_PATH",
  "READINESS_MCP_COMMAND_MISSING",
  "NET_DEAD_SYSTEM_PROXY",
  "NET_PORT_DEAD_OR_MISMATCH",
  "NET_IPV6_LEAK",
  "NET_DNS_LEAK",
  "NET_WEBRTC_LEAK",
  "NET_AGENT_GEO_BLOCKED",
  "NET_AGENT_DIRECT_LEAK",
  "NET_MISSING_NO_PROXY_LOOPBACK",
  "NET_NO_PROXY_MISSING_LOOPBACK",
  "NET_SYS_ENV_DRIFT",
  "NET_ENV_CASE_CONFLICT",
  "NET_TOOL_OVERRIDE_CONFLICT",
  "NET_TOOL_PROXY_CONFLICT",
  "PATH_REG_TYPE_DOWNGRADED",
  "MCP_HEALTH_ISSUES",
  "MCP_CONFIG_PARSE_ERROR",
  "PLUGIN_HEALTH_ISSUES",
]);

export function getFindingTier(f: Finding): IssueTier {
  if (f.issue_tier === "action_required" || f.issue_tier === "optional") {
    return f.issue_tier;
  }
  return ACTION_REQUIRED_RULE_CODES.has(f.rule_code)
    ? "action_required"
    : "optional";
}

export function getFindingImpact(f: Finding): string {
  if (f.impact && f.impact.trim()) return f.impact;
  switch (f.rule_code) {
    case "READINESS_RUNTIME_MISSING":
      return "依赖该运行时的 Agent 或 MCP 服务将无法启动；请前往「运行依赖」复制官方命令安装。";
    case "READINESS_POWERSHELL_POLICY":
      return "通过 npm / pnpm 全局安装的命令行工具（如 claude、codex）在 PowerShell 中将被拦截；建议一键设为 RemoteSigned。";
    case "READINESS_BIN_NOT_IN_PATH":
      return "终端输入相关 CLI 命令会提示“无法识别命令”；建议前往「运行依赖」将其一键追加到用户级 PATH。";
    case "READINESS_MCP_COMMAND_MISSING":
      return "对应 Agent 启动时将无法拉起该 MCP 服务；请核对命令是否已安装或桌面端内置路径是否已更新。";
    case "READINESS_WIN_LONG_PATHS":
      return "日常使用不受影响；仅在安装超深层依赖（超过 260 字符）时可能报路径错，可按需开启。";
    case "NET_DEAD_SYSTEM_PROXY":
    case "NET_PORT_DEAD_OR_MISMATCH":
      return "系统代理指向了未启动的端口，网页、终端与 AI 客户端可能直接断网；请启动代理或关闭系统代理。";
    case "NET_IPV6_LEAK":
    case "NET_DNS_LEAK":
    case "NET_WEBRTC_LEAK":
      return "部分流量绕过代理直连出网，可能暴露真实网络归属并触发接口风控；建议开启代理 TUN / Fake-IP 模式。";
    case "NET_AGENT_GEO_BLOCKED":
    case "NET_AGENT_DIRECT_LEAK":
      return "对应工具连接官方网关受阻（直连漏网或出口地区受限）；建议开启 TUN 接管、配置终端代理或切换至可用节点 / 中转。";
    case "NET_MISSING_NO_PROXY_LOOPBACK":
    case "NET_NO_PROXY_MISSING_LOOPBACK":
      return "访问本地 Ollama、LM Studio 或本地 MCP 服务时可能误走代理导致连接失败；建议补齐 localhost / 127.0.0.1 放行。";
    case "NET_SYS_ENV_DRIFT":
    case "NET_ENV_CASE_CONFLICT":
    case "NET_TOOL_OVERRIDE_CONFLICT":
    case "NET_TOOL_PROXY_CONFLICT":
      return "终端、Git 或包管理器可能使用了与当前代理不一致的端口；建议统一代理环境变量或清理过期配置文件。";
    case "PATH_REG_TYPE_DOWNGRADED":
      return "会导致 %USERPROFILE% 等系统变量无法自动展开，引发部分命令失效；建议前往「环境变量」一键恢复 REG_EXPAND_SZ。";
    case "MCP_HEALTH_ISSUES":
    case "MCP_CONFIG_PARSE_ERROR":
      return "受影响的 MCP 服务将无法正常加载或鉴权报错；请根据明细补齐环境变量、修正语法或调整启动命令。";
    case "PLUGIN_HEALTH_ISSUES":
      return "受影响的插件在运行时会被静默跳过或功能失效；建议前往「插件管理」检查入口路径并修复。";
    case "PATH_BROKEN_OR_DUPLICATE":
      return "通常不影响当前运行，仅存在失效目录或冗余条目；可前往「环境变量」一键预览并清理用户级 PATH。";
    case "PATH_COMMAND_SHADOWING":
      return "通常不影响当前运行，仅存在同名命令多版本优先级覆盖；可前往「环境变量」核对生效顺序或停用商店执行别名。";
    case "CACHE_SAFE_RECLAIMABLE":
      return "不影响任何功能、模型权重或历史会话，仅占用磁盘空间；可前往「缓存清理」按需安全移入回收站。";
    case "SKILL_HEALTH_OR_DRIFT":
      return "各工具仍可独立运行，但同一 Skill 在不同目录内容可能不一致；可在「MCP / Skills」通过共享目录统一复用。";
    case "AGENT_ORPHAN_CONFIG_RESIDUE":
      return "可能是已卸载工具留下的历史目录，也可能是未加入 PATH 的桌面客户端；不影响当前使用，核对后可按需清理。";
    case "NET_EGRESS_RESTRICTED_REGION":
    case "NET_EGRESS_PROBE_FAILED":
      return "仅作参考提示；若当前已使用自定义中转 API 或无需直连海外官方服务，可直接忽略。";
    default:
      return "不影响核心功能，可根据实际使用需要选择处理或忽略。";
  }
}

export function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${bytes} B`;
}

export function formatSeconds(ms: number): string {
  return `${(ms / 1000).toFixed(1)}s`;
}

export function formatLocalTimestamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function isPrivateOrLoopbackIpv4(ip: string): boolean {
  const parts = ip.split(".").map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 127 || a === 10 || a === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function isPrivateOrLoopbackIpv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower === "::1" || lower === "::" || lower === "::ffff:127.0.0.1") {
    return true;
  }
  if (lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")) {
    return true;
  }
  return false;
}

export function maskPublicIp(ip: string, privacyMode: boolean): string {
  if (!privacyMode) return ip;
  const v4 = ip.replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, (full, a, b) => {
    if (isPrivateOrLoopbackIpv4(full)) return full;
    return `${a}.${b}.***.***`;
  });
  return v4.replace(
    /(?<![A-Za-z0-9:*])(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?|:(?::[0-9a-fA-F]{1,4}){1,7})(?![A-Za-z0-9:*])/g,
    (full) => {
      if (!full.includes(":")) return full;
      if (!full.includes("::") && full.endsWith(":")) return full;
      if (isPrivateOrLoopbackIpv6(full)) return full;
      const beforeDoubleColon = full.split("::")[0] ?? full;
      const prefixSegs = beforeDoubleColon.split(":").filter((s) => s.length > 0);
      if (prefixSegs.length >= 2) {
        return `${prefixSegs[0]}:${prefixSegs[1]}:****:****`;
      }
      if (prefixSegs.length === 1) {
        return `${prefixSegs[0]}:****:****`;
      }
      return full;
    },
  );
}

function firstProxyEntry(raw?: string | null): string {
  if (!raw) return "";
  const trimmed = raw.trim();
  if (!trimmed) return "";
  // Windows WinINET 可能返回 "http=127.0.0.1:7890;https=127.0.0.1:7890"
  if (trimmed.includes("=") && trimmed.includes(";")) {
    const parts = trimmed
      .split(";")
      .map((s) => s.trim())
      .filter(Boolean);
    const httpsEntry = parts.find((p) => p.toLowerCase().startsWith("https="));
    const httpEntry = parts.find((p) => p.toLowerCase().startsWith("http="));
    const chosen = httpsEntry ?? httpEntry ?? parts[0];
    return chosen.includes("=") ? chosen.slice(chosen.indexOf("=") + 1).trim() : chosen;
  }
  if (trimmed.includes("=") && !trimmed.includes("://")) {
    return trimmed.slice(trimmed.indexOf("=") + 1).trim();
  }
  return trimmed;
}

function extractProxyHostAndPort(raw?: string | null): {
  host: string | null;
  port: number | null;
} {
  const entry = firstProxyEntry(raw);
  if (!entry) return { host: null, port: null };
  const afterScheme = entry.includes("://")
    ? entry.slice(entry.indexOf("://") + 3)
    : entry;
  const authority = afterScheme.split(/[/?#]/)[0] ?? "";
  const hostPort = authority.includes("@")
    ? authority.slice(authority.lastIndexOf("@") + 1)
    : authority;
  if (!hostPort) return { host: null, port: null };

  if (hostPort.startsWith("[")) {
    const closeIdx = hostPort.indexOf("]");
    if (closeIdx < 0) return { host: null, port: null };
    const host = hostPort.slice(1, closeIdx).toLowerCase();
    const rest = hostPort.slice(closeIdx + 1);
    const portMatch = rest.match(/^:(\d{1,5})$/);
    const port = portMatch ? Number.parseInt(portMatch[1], 10) : null;
    return {
      host,
      port:
        port !== null && Number.isInteger(port) && port > 0 && port <= 65535
          ? port
          : null,
    };
  }

  const colonIdx = hostPort.lastIndexOf(":");
  if (colonIdx > 0 && hostPort.indexOf(":") === colonIdx) {
    const host = hostPort.slice(0, colonIdx).toLowerCase();
    const portStr = hostPort.slice(colonIdx + 1);
    const port = /^\d{1,5}$/.test(portStr) ? Number.parseInt(portStr, 10) : null;
    return {
      host,
      port:
        port !== null && Number.isInteger(port) && port > 0 && port <= 65535
          ? port
          : null,
    };
  }

  return { host: hostPort.toLowerCase(), port: null };
}

export function extractProxyPort(raw?: string | null): number | null {
  return extractProxyHostAndPort(raw).port;
}

export function isLoopbackProxyAddress(raw?: string | null): boolean {
  const { host } = extractProxyHostAndPort(raw);
  if (!host) return false;
  return (
    host === "localhost" ||
    host === "::1" ||
    host === "0.0.0.0" ||
    /^127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(
      host,
    )
  );
}

/**
 * `probe_local_ports` 仅探测 `127.0.0.1:<port>`，不得据此确认 `127.0.0.2` / `[::1]` / `0.0.0.0` 等地址的端口状态。
 */
export function isProbedLoopback127001(raw?: string | null): boolean {
  const { host } = extractProxyHostAndPort(raw);
  return host === "127.0.0.1";
}

export type SystemProxyPortStatus = "disabled" | "confirmed" | "dead" | "unknown";

export interface ResolvedSystemProxyPort {
  alive: boolean;
  status: SystemProxyPortStatus;
  port: number | null;
}

/**
 * 判断系统代理实际指向的本地端口是否正在监听（区分已确认 / 失效 / 未知，绝不误用无关端口或无验证标存活）
 */
export function resolveActiveSystemProxyPort(lc: {
  system_proxy_enabled: boolean;
  system_proxy_server: string | null;
  active_local_ports: number[];
}): ResolvedSystemProxyPort {
  if (!lc.system_proxy_enabled) {
    return {
      alive: false,
      status: "disabled",
      port: lc.active_local_ports[0] ?? null,
    };
  }
  const srv = lc.system_proxy_server?.trim() || "";
  if (!srv) {
    return { alive: false, status: "unknown", port: null };
  }
  if (isProbedLoopback127001(srv)) {
    const cfgPort = extractProxyPort(srv);
    if (cfgPort === null) {
      return { alive: false, status: "unknown", port: null };
    }
    const listening = lc.active_local_ports.includes(cfgPort);
    return {
      alive: listening,
      status: listening ? "confirmed" : "dead",
      port: cfgPort,
    };
  }
  // 非 127.0.0.1（如 127.0.0.2 / [::1] / 局域网 / 远程）代理未经本机探活，不得直接标为 confirmed 或 dead
  return {
    alive: false,
    status: "unknown",
    port: extractProxyPort(srv),
  };
}

/**
 * 概览与网络诊断页共享的系统代理状态文案与色调，确保口径严格一致
 */
export function describeSystemProxy(lc: {
  tun_detected: boolean;
  system_proxy_enabled: boolean;
  system_proxy_server: string | null;
  active_local_ports: number[];
}): {
  state: ResolvedSystemProxyPort;
  overviewModeLabel: string;
  overviewBadgeLabel: string;
  overviewBadgeTone: "ok" | "info" | "warn" | "danger" | "neutral";
  networkTitle: string;
  networkSub: string;
  networkTone: "ok" | "warn" | "danger" | "muted";
} {
  const state = resolveActiveSystemProxyPort(lc);
  const hasPort = lc.active_local_ports.length > 0;
  const portSuffix = state.port ? ` :${state.port}` : "";

  if (lc.tun_detected && lc.system_proxy_enabled) {
    const sysTag =
      state.status === "dead"
        ? `（系统代理${portSuffix} 未监听）`
        : state.status === "unknown"
          ? `（系统代理${portSuffix} 待核验）`
          : portSuffix
            ? ` (:${state.port})`
            : "";
    return {
      state,
      overviewModeLabel: `TUN + 系统代理${portSuffix}${
        state.status === "dead"
          ? "（未监听）"
          : state.status === "unknown"
            ? "（待核验）"
            : ""
      }`,
      overviewBadgeLabel: "TUN + 系统代理",
      overviewBadgeTone: "ok",
      networkTitle: "TUN + 系统代理",
      networkSub: `双通道接管${sysTag}`,
      networkTone: "ok",
    };
  }
  if (lc.tun_detected) {
    return {
      state,
      overviewModeLabel: "仅 TUN 接管（系统代理未开）",
      overviewBadgeLabel: "仅 TUN 接管",
      overviewBadgeTone: "ok",
      networkTitle: "仅 TUN 虚拟网卡",
      networkSub: "全局接管 · 系统代理未开",
      networkTone: "ok",
    };
  }
  if (lc.system_proxy_enabled) {
    if (state.status === "confirmed") {
      return {
        state,
        overviewModeLabel: `系统代理${portSuffix}`,
        overviewBadgeLabel: "系统代理",
        overviewBadgeTone: "info",
        networkTitle: `系统代理${portSuffix}`,
        networkSub: "WinINET 已开启 · 未开 TUN",
        networkTone: "ok",
      };
    }
    if (state.status === "dead") {
      return {
        state,
        overviewModeLabel: `系统代理${portSuffix}（未监听）`,
        overviewBadgeLabel: "系统代理异常",
        overviewBadgeTone: "danger",
        networkTitle: `系统代理${portSuffix} 未监听`,
        networkSub: "WinINET 指向死端口",
        networkTone: "danger",
      };
    }
    return {
      state,
      overviewModeLabel: state.port
        ? `系统代理${portSuffix}（待核验）`
        : "系统代理（状态未知）",
      overviewBadgeLabel: "系统代理待核验",
      overviewBadgeTone: "neutral",
      networkTitle: `系统代理${portSuffix} 待核验`,
      networkSub: lc.system_proxy_server?.trim()
        ? "非回环或未解析端口，未本机探活"
        : "WinINET 未提供代理地址",
      networkTone: "muted",
    };
  }
  if (hasPort) {
    return {
      state,
      overviewModeLabel: `端口 :${lc.active_local_ports[0]}（系统代理未开）`,
      overviewBadgeLabel: "本地端口未接管",
      overviewBadgeTone: "warn",
      networkTitle: `本地端口 :${lc.active_local_ports[0]}`,
      networkSub: "系统代理与 TUN 均未开",
      networkTone: "warn",
    };
  }
  return {
    state,
    overviewModeLabel: "直连无代理",
    overviewBadgeLabel: "直连",
    overviewBadgeTone: "neutral",
    networkTitle: "直连无代理",
    networkSub: "直连/未监听",
    networkTone: "muted",
  };
}

export function isUnknownCountryCode(code?: string | null): boolean {
  if (!code) return true;
  const norm = code.trim().toUpperCase();
  return (
    norm === "" ||
    norm === "UNKNOWN" ||
    norm === "ZZ" ||
    norm === "XX" ||
    norm === "N/A"
  );
}

/**
 * 普通端点状态显示文案与语义（不将 HTTP 403/401 等一刀切归因为地区受限）。
 */
export function describeEndpointStatus(
  name: string,
  url: string,
  status: EndpointStatus,
): {
  label: string;
  tone: "fast" | "medium" | "slow" | "blocked" | "error";
  tooltip: string;
  latencyMs: number | null;
  isDirect: boolean;
} {
  if (status.kind === "direct_ok" || status.kind === "proxy_ok") {
    const ms = status.latency_ms;
    return {
      label: `${ms} ms`,
      tone: ms < 300 ? "fast" : ms <= 800 ? "medium" : "slow",
      tooltip: `${name}\n${url}`,
      latencyMs: ms,
      isDirect: status.kind === "direct_ok",
    };
  }
  if (status.kind === "blocked_or_forbidden") {
    return {
      label: `HTTP ${status.status_code}`,
      tone: "blocked",
      tooltip: `${name}\n${url}\n返回 HTTP ${status.status_code}（请求被拒或触发站点限制，仅凭状态码无法归因地区）`,
      latencyMs: null,
      isDirect: false,
    };
  }
  return {
    label: status.reason || "超时/失败",
    tone: "error",
    tooltip: `${name}\n${url}`,
    latencyMs: null,
    isDirect: false,
  };
}

/**
 * DNS 防泄露胶囊状态（无出口 IP 或地区 UNKNOWN 时保持中性未确认；Fake-IP 文案仅限定本次解析）。
 */
export function describeDnsLeakStatus(
  st: DnsLeakStatus | undefined,
  isOffline: boolean,
  privacyMask: boolean,
): { label: string; isFakeIp: boolean; tone: "ok" | "warn" | "danger" | "muted"; tip: string } {
  if (!st) {
    return isOffline
      ? { label: "DNS 离线", isFakeIp: false, tone: "muted", tip: "仅本地离线模式，未发起 DNS 探测。" }
      : { label: "DNS 待测", isFakeIp: false, tone: "muted", tip: "尚未完成 DNS 泄露探测，点击右上角「刷新网络」执行检测。" };
  }
  if (st.kind === "offline") {
    return { label: "DNS 离线", isFakeIp: false, tone: "muted", tip: "仅本地离线模式，未发起 DNS 探测。" };
  }
  if (st.kind === "fake_ip_taken_over") {
    return {
      label: "Fake-IP",
      isFakeIp: true,
      tone: "ok",
      tip: `本次解析 api.openai.com 返回 ${st.resolved_ip} (198.18.0.0/15)，已落入 Fake-IP 网段（仅反映本次解析结果）。`,
    };
  }
  if (st.kind === "safe") {
    const hasIp = Boolean(st.dns_exit_ip?.trim());
    const hasKnownCountry = !isUnknownCountryCode(st.country_code);
    if (!hasIp || !hasKnownCountry) {
      return {
        label: "DNS 未确认",
        isFakeIp: false,
        tone: "muted",
        tip: !hasIp
          ? "未获取到递归 DNS 出口地址，无法确认是否存在 DNS 泄露。"
          : `递归 DNS 出口 IP: ${maskPublicIp(st.dns_exit_ip!, privacyMask)}（归属地区未知，无法确认是否与代理地区一致）。`,
      };
    }
    return {
      label: `DNS 未发现泄露 (${st.country_code})`,
      isFakeIp: false,
      tone: "ok",
      tip: `本次探测递归 DNS 出口 IP: ${maskPublicIp(st.dns_exit_ip!, privacyMask)} (${st.country_code})，未发现归属异常。`,
    };
  }
  if (st.kind === "dns_leak") {
    return {
      label: `DNS 泄露 (${st.dns_country})`,
      isFakeIp: false,
      tone: "danger",
      tip: `递归 DNS 出口 ${maskPublicIp(st.dns_exit_ip, privacyMask)} 落入 ${st.dns_country}，代理出口为 ${st.proxy_country ?? "-"}！建议开启 TUN / Fake-IP 模式。`,
    };
  }
  return { label: "DNS 未识别", isFakeIp: false, tone: "warn", tip: st.reason };
}

/**
 * WebRTC 防泄露胶囊状态（srflx_ips 为空时中性未知；非空未泄露时使用「未发现泄露」而非绝对安全）。
 */
export function describeWebRtcLeakStatus(
  st: WebRtcLeakStatus | undefined,
  webrtcChecking: boolean,
  privacyMask: boolean,
): {
  label: string;
  glossaryPrefix: boolean;
  tone: "ok" | "danger" | "muted";
  tip: string;
} {
  if (webrtcChecking) {
    return {
      label: "WebRTC 探测中...",
      glossaryPrefix: false,
      tone: "muted",
      tip: "正在通过 WebView2 原生 RTCPeerConnection 探测 STUN 反射地址...",
    };
  }
  if (!st || st.kind === "unchecked") {
    return {
      label: "WebRTC 待测",
      glossaryPrefix: false,
      tone: "muted",
      tip: "点击右上角刷新按钮可执行 WebRTC STUN 泄露探测。",
    };
  }
  if (st.kind === "offline") {
    return {
      label: "WebRTC 离线",
      glossaryPrefix: false,
      tone: "muted",
      tip: "仅本地离线模式，未发起 STUN 请求。",
    };
  }
  if (st.kind === "check_failed") {
    const labels: Record<WebRtcGatherOutcome, string> = {
      complete: "未获反射地址",
      timeout: "采集超时",
      stun_error: "STUN 报错",
      unavailable: "当前环境不支持",
      setup_failed: "启动失败",
    };
    return {
      label: labels[st.reason],
      glossaryPrefix: true,
      tone: "muted",
      tip: `${labels[st.reason]}。本次未获得公网反射地址，无法判断是否存在 UDP 泄露。`,
    };
  }
  if (st.kind === "safe") {
    if (st.srflx_ips.length === 0) {
      return {
        label: "未获反射地址",
        glossaryPrefix: true,
        tone: "muted",
        tip: "未获取到 srflx 公网反射候选，无法据此确认是否存在 UDP 泄露（可能无 STUN 响应或已启用 mDNS 保护）。",
      };
    }
    return {
      label: "未发现泄露",
      glossaryPrefix: true,
      tone: "ok",
      tip: `本次探测 srflx 反射地址 ${st.srflx_ips.map((ip) => maskPublicIp(ip, privacyMask)).join(", ")} 未发现归属异常（不等同绝对无泄露）。`,
    };
  }
  return {
    label: `泄露 (${st.exposed_country})`,
    glossaryPrefix: true,
    tone: "danger",
    tip: `WebRTC STUN 暴露真实公网 IP: ${maskPublicIp(st.exposed_ip, privacyMask)} (${st.exposed_country})，与代理出口 (${st.proxy_country ?? "-"}) 不一致！说明 UDP 流量存在直连穿透。`,
  };
}

export function getEgressRegionStatus(info: {
  country_code?: string | null;
  is_restricted_region: boolean;
}): {
  label: string;
  tone: "ok" | "warn" | "neutral";
  isUnknown: boolean;
} {
  if (isUnknownCountryCode(info.country_code)) {
    return { label: "地区未知", tone: "neutral", isUnknown: true };
  }
  if (info.is_restricted_region) {
    return { label: "AI 受限区", tone: "warn", isUnknown: false };
  }
  return { label: "常规可用", tone: "ok", isUnknown: false };
}

export function isBuiltinSystemSkillPath(path: string): boolean {
  return /(?:^|[\\/])\.system(?:[\\/]|$)/i.test(path);
}

export function isNonDefaultAntigravityGlobalSkill(sk: {
  agent_id: string;
  path: string;
}): boolean {
  return (
    sk.agent_id === "antigravity" &&
    /(?:^|[\\/])global_skills(?:[\\/]|$)/i.test(sk.path)
  );
}

export function isSkillReadOnly(
  sk: Pick<SkillHealth, "agent_id" | "path" | "read_only">,
): boolean {
  return (
    Boolean(sk.read_only) ||
    isBuiltinSystemSkillPath(sk.path) ||
    isNonDefaultAntigravityGlobalSkill(sk)
  );
}

export function getSkillReadOnlyReason(
  sk: Pick<SkillHealth, "agent_id" | "path" | "read_only" | "read_only_reason">,
): string {
  if (sk.read_only_reason?.trim()) return sk.read_only_reason.trim();
  if (isBuiltinSystemSkillPath(sk.path)) return "内置技能（.system），仅只读展示";
  if (isNonDefaultAntigravityGlobalSkill(sk)) {
    return "非默认技能目录（global_skills），暂仅只读展示";
  }
  return "只读技能目录，不支持自动链接或修改";
}

export function isSkillWritableForLink(
  sk: Pick<SkillHealth, "agent_id" | "path" | "read_only">,
): boolean {
  return (
    !isSkillReadOnly(sk) &&
    sk.agent_id !== "custom_dir" &&
    sk.agent_id !== "shared_agents_skills"
  );
}

/**
 * 为聚合视图中的某个 Agent 槽位无歧义地解析对应 Skill 实例：
 * - 优先选用默认可写实例；
 * - 若不存在可写实例但存在只读实例（如 .system 或 global_skills），则明确标记为只读并禁止误按默认路径操作；
 * - 若两者都不存在则返回空槽位（允许从共享库新建默认链接）。
 */
export function resolveAgentSkillSlot(
  instances: SkillHealth[],
  agentId: string,
): {
  instance: SkillHealth | null;
  readOnlyInstance: SkillHealth | null;
  hasAmbiguousWritable: boolean;
} {
  const matched = instances.filter((s) => s.agent_id === agentId);
  const writable = matched.filter(isSkillWritableForLink);
  const readOnly = matched.filter((s) => !isSkillWritableForLink(s));
  return {
    instance: writable[0] ?? readOnly[0] ?? null,
    readOnlyInstance: readOnly[0] ?? null,
    hasAmbiguousWritable: writable.length > 1,
  };
}

const OFFICIAL_RELAY_HOSTS = new Set([
  "api.openai.com",
  "api.anthropic.com",
  "generativelanguage.googleapis.com",
  "api.github.com",
  "huggingface.co",
  "api.deepseek.com",
  "openrouter.ai",
]);

export function maskRelayHost(host: string, privacyMode: boolean): string {
  const sanitizedAuth = host.replace(
    /((?:https?|socks4a?|socks5h?):\/\/)([^/@\s:]+):([^/@\s]+)@/gi,
    "$1***:***@",
  );
  if (!privacyMode) return sanitizedAuth;
  const trimmed = sanitizedAuth.trim();
  if (!trimmed) return trimmed;

  const schemeMatch = trimmed.match(/^([A-Za-z][A-Za-z0-9+.-]*:\/\/(?:[^/@\s]+@)?)(.+)$/);
  const schemePrefix = schemeMatch ? schemeMatch[1] : "";
  const body = schemeMatch ? schemeMatch[2] : trimmed;

  const slashIdx = body.indexOf("/");
  const authority = slashIdx >= 0 ? body.slice(0, slashIdx) : body;
  const pathSuffix = slashIdx >= 0 ? body.slice(slashIdx) : "";

  let h = authority;
  let port = "";
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    if (closeIdx > 0) {
      h = authority.slice(0, closeIdx + 1);
      port = authority.slice(closeIdx + 1);
    }
  } else {
    const colonIdx = authority.lastIndexOf(":");
    if (colonIdx > 0 && /^\d+$/.test(authority.slice(colonIdx + 1))) {
      h = authority.slice(0, colonIdx);
      port = authority.slice(colonIdx);
    }
  }

  const unbracketed = h.replace(/^\[|\]$/g, "").toLowerCase();
  if (
    !unbracketed ||
    unbracketed === "127.0.0.1" ||
    unbracketed === "localhost" ||
    unbracketed === "::1" ||
    OFFICIAL_RELAY_HOSTS.has(unbracketed)
  ) {
    return trimmed;
  }
  if (unbracketed.includes(":")) {
    const maskedV6 = maskPublicIp(unbracketed, true);
    return `${schemePrefix}[${maskedV6}]${port}${pathSuffix}`;
  }
  const parts = h.split(".");
  if (parts.length >= 3) {
    return `${schemePrefix}${parts[0]}.***.${parts[parts.length - 1]}${port}${pathSuffix}`;
  }
  if (parts.length === 2) {
    return `${schemePrefix}***.${parts[1]}${port}${pathSuffix}`;
  }
  return `${schemePrefix}***${port}${pathSuffix}`;
}

export function maskPath(raw: string, privacyMode: boolean): string {
  if (!privacyMode) return raw;
  return raw
    .replace(/[A-Za-z]:\\Users\\[^\\\s/]+/gi, "%USERPROFILE%")
    .replace(/[A-Za-z]:\/Users\/[^/\s\\]+/gi, "%USERPROFILE%")
    .replace(/\/mnt\/([a-zA-Z])\/Users\/[^/\s]+/g, "/mnt/$1/Users/***")
    .replace(/\/Users\/[^/\s]+/g, "/Users/***")
    .replace(/\/home\/[^/\s]+/g, "~");
}

export function maskSensitiveText(raw: string, privacyMode = true): string {
  let out = maskPublicIp(maskPath(raw, privacyMode), privacyMode);
  out = out
    .replace(/((?:https?|socks4a?|socks5h?):\/\/)([^/@\s:]+):([^/@\s]+)@/gi, "$1***:***@")
    .replace(/(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}/gi, "$1***")
    .replace(/\b(sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16})\b/g, "***");
  return out;
}

export interface ParsedIceCandidate {
  candidate_type: string;
  ip: string;
  protocol: string;
}

export interface IceCandidateLike {
  candidate?: string;
  type?: string | null;
  address?: string | null;
  protocol?: string | null;
}

/**
 * 优先解析 RTCIceCandidate 结构化字段（address/type/protocol），缺失时回退解析 SDP 行。
 */
export function parseIceCandidate(
  candidate: IceCandidateLike,
): ParsedIceCandidate | null {
  const raw = candidate.candidate ?? "";
  const parts = raw ? raw.trim().split(/\s+/) : [];
  const typIdx = parts.indexOf("typ");
  const sdpIp = parts[4] ?? "";
  const sdpProtocol = parts[2] ?? "udp";
  const sdpType = typIdx !== -1 ? (parts[typIdx + 1] ?? "") : "";

  const ip = (candidate.address?.trim() || sdpIp.trim()).replace(/^\[|\]$/g, "");
  const candidate_type = (candidate.type?.trim() || sdpType.trim()).toLowerCase();
  const protocol = (candidate.protocol?.trim() || sdpProtocol.trim() || "udp").toLowerCase();
  if (!ip || !candidate_type) return null;
  return { candidate_type, ip, protocol };
}

export interface PeerConnectionLike {
  onicecandidate: ((ev: { candidate: IceCandidateLike | null }) => void) | null;
  onicecandidateerror?: ((ev: unknown) => void) | null;
  onicegatheringstatechange: (() => void) | null;
  iceGatheringState: string;
  createDataChannel: (label: string) => unknown;
  createOffer: () => Promise<unknown>;
  setLocalDescription: (offer: unknown) => Promise<void>;
  close: () => void;
}

export const DEFAULT_WEBRTC_STUN_SERVERS: Array<{ urls: string }> = [
  { urls: "stun:stun.cloudflare.com:3478" },
  { urls: "stun:stun.l.google.com:19302" },
  { urls: "stun:stun1.l.google.com:19302" },
];

export async function gatherWebRtcCandidates(options?: {
  createPeerConnection?: () => PeerConnectionLike | null;
  timeoutMs?: number;
  srflxGraceMs?: number;
}): Promise<{ candidates: ParsedIceCandidate[]; outcome: WebRtcGatherOutcome }> {
  const factory =
    options?.createPeerConnection ??
    (() =>
      typeof RTCPeerConnection === "undefined"
        ? null
        : (new RTCPeerConnection({
            iceServers: DEFAULT_WEBRTC_STUN_SERVERS,
            iceTransportPolicy: "all",
          }) as unknown as PeerConnectionLike));

  let connection: PeerConnectionLike | null;
  try {
    connection = factory();
  } catch {
    return { candidates: [], outcome: "setup_failed" };
  }
  if (!connection) {
    return { candidates: [], outcome: "unavailable" };
  }
  const pc = connection;

  const timeoutMs = options?.timeoutMs ?? 4000;
  const srflxGraceMs = options?.srflxGraceMs ?? 700;
  const collected: ParsedIceCandidate[] = [];
  const seen = new Set<string>();

  return new Promise((resolve) => {
    let settled = false;
    let stunError = false;
    let graceTimer: ReturnType<typeof setTimeout> | null = null;
    let mainTimer: ReturnType<typeof setTimeout> | null = null;

    const cleanupTimers = () => {
      if (mainTimer !== null) {
        clearTimeout(mainTimer);
        mainTimer = null;
      }
      if (graceTimer !== null) {
        clearTimeout(graceTimer);
        graceTimer = null;
      }
    };

    const finish = (outcome: WebRtcGatherOutcome) => {
      if (settled) return;
      settled = true;
      cleanupTimers();
      try {
        pc.close();
      } catch {
        // ignore close errors
      }
      resolve({ candidates: collected, outcome: stunError && outcome !== "setup_failed" ? "stun_error" : outcome });
    };

    mainTimer = setTimeout(() => finish("timeout"), timeoutMs);

    pc.onicecandidate = (ev) => {
      if (settled) return;
      if (!ev.candidate) {
        finish("complete");
        return;
      }
      const parsed = parseIceCandidate(ev.candidate);
      if (!parsed) return;
      const key = `${parsed.candidate_type}:${parsed.ip}`;
      if (!seen.has(key)) {
        seen.add(key);
        collected.push(parsed);
        if (
          parsed.candidate_type === "srflx" &&
          !parsed.ip.toLowerCase().endsWith(".local") &&
          graceTimer === null
        ) {
          graceTimer = setTimeout(() => finish("complete"), srflxGraceMs);
        }
      }
    };

    pc.onicecandidateerror = () => {
      stunError = true;
    };

    pc.onicegatheringstatechange = () => {
      if (pc.iceGatheringState === "complete") {
        finish("complete");
      }
    };

    try {
      pc.createDataChannel("envpulse");
      void pc
        .createOffer()
        .then((offer) => settled ? undefined : pc.setLocalDescription(offer))
        .catch(() => finish("setup_failed"));
    } catch {
      finish("setup_failed");
    }
  });
}
