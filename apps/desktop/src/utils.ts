import type { Finding, IssueTier } from "./types";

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
    case "PATH_COMMAND_SHADOWING":
      return "通常不影响当前运行，仅存在失效目录、冗余条目或版本优先级风险；可前往「环境变量」一键精简或核对顺序。";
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
    /(?<![A-Za-z0-9:*])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![A-Za-z0-9:*])/g,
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

export async function gatherWebRtcCandidates(): Promise<
  Array<{ candidate_type: string; ip: string; protocol: string }>
> {
  if (typeof RTCPeerConnection === "undefined") {
    return [];
  }
  const pc = new RTCPeerConnection({
    iceServers: [
      { urls: "stun:stun.cloudflare.com:3478" },
      { urls: "stun:stun.l.google.com:19302" },
    ],
  });
  const collected: Array<{ candidate_type: string; ip: string; protocol: string }> =
    [];
  const seen = new Set<string>();

  return new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      try {
        pc.close();
      } catch {
        // ignore close errors
      }
      resolve(collected);
    };

    const timer = setTimeout(finish, 2500);

    pc.onicecandidate = (ev) => {
      if (!ev.candidate) {
        clearTimeout(timer);
        finish();
        return;
      }
      const raw = ev.candidate.candidate;
      const parts = raw.split(/\s+/);
      const typIdx = parts.indexOf("typ");
      const ip = parts[4] ?? "";
      const protocol = parts[2] ?? "udp";
      const ctype = typIdx !== -1 ? (parts[typIdx + 1] ?? "") : "";
      if (ip && ctype) {
        const k = `${ctype}:${ip}`;
        if (!seen.has(k)) {
          seen.add(k);
          collected.push({ candidate_type: ctype, ip, protocol });
        }
      }
    };

    pc.onicegatheringstatechange = () => {
      if (pc.iceGatheringState === "complete") {
        clearTimeout(timer);
        finish();
      }
    };

    try {
      pc.createDataChannel("envpulse");
      void pc
        .createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => {
          clearTimeout(timer);
          finish();
        });
    } catch {
      clearTimeout(timer);
      finish();
    }
  });
}
