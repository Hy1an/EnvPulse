import { useState } from "react";
import {
  ArrowLeftRight,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Equal,
  ExternalLink,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { BrandIcon } from "../components/BrandIcon";
import {
  AppTooltip,
  GlossaryTerm,
  iconBoxCls,
  StatusDot,
  TopologyDiagram,
} from "../components/Visuals";
import type {
  AgentEgressVerdict,
  AgentRouteKind,
  EndpointStatus,
  ExitIpInfo,
  FullScanReport,
  IpType,
} from "../types";
import {
  describeDnsLeakStatus,
  describeEndpointStatus,
  describeSystemProxy,
  describeWebRtcLeakStatus,
  getEgressRegionStatus,
  isUnknownCountryCode,
  maskPath,
  maskPublicIp,
  maskRelayHost,
} from "../utils";

function countryTagText(code: string): string {
  if (isUnknownCountryCode(code)) return "地区未知";
  const c = code.toUpperCase();
  const names: Record<string, string> = {
    US: "美国",
    HK: "中国香港",
    TW: "中国台湾",
    JP: "日本",
    SG: "新加坡",
    KR: "韩国",
    GB: "英国",
    DE: "德国",
    CN: "中国大陆",
    CA: "加拿大",
    AU: "澳大利亚",
  };
  return names[c] ? `${c} · ${names[c]}` : c;
}

function ipTypeBadge(ipType: IpType, isDark: boolean) {
  switch (ipType) {
    case "Residential":
      return {
        label: "住宅 ISP",
        cls: isDark
          ? "bg-emerald-400/15 text-emerald-300"
          : "bg-emerald-50 text-emerald-700",
      };
    case "Datacenter":
      return {
        label: "商业机房",
        cls: isDark
          ? "bg-amber-400/15 text-amber-300"
          : "bg-amber-50 text-amber-700",
      };
    case "ProxyOrVpn":
      return {
        label: "高危 / 代理",
        cls: isDark
          ? "bg-orange-400/15 text-orange-300"
          : "bg-orange-50 text-orange-700",
      };
    case "Unknown":
      return null;
  }
}

function routeBadgeMeta(kind: AgentRouteKind, isDark: boolean) {
  switch (kind) {
    case "agent_proxy":
      return {
        label: "Agent 专属代理",
        cls: isDark
          ? "bg-sky-400/15 text-sky-300"
          : "bg-sky-50 text-sky-700",
      };
    case "env_proxy":
      return {
        label: "环境变量代理",
        cls: isDark
          ? "bg-sky-400/15 text-sky-300"
          : "bg-sky-50 text-sky-700",
      };
    case "tun_takeover":
      return {
        label: "TUN 接管",
        cls: isDark
          ? "bg-emerald-400/15 text-emerald-300"
          : "bg-emerald-50 text-emerald-700",
      };
    case "custom_relay":
      return {
        label: "自定义中转",
        cls: isDark
          ? "bg-[#5A84EB]/15 text-[#9BB8F7]"
          : "bg-[#3A62C4]/10 text-[#2E50A6]",
      };
    case "local_model":
      return {
        label: "本机网关/模型",
        cls: isDark
          ? "bg-white/[0.07] text-zinc-300"
          : "bg-zinc-100 text-zinc-700",
      };
    case "direct":
      return {
        label: "直连",
        cls: isDark
          ? "bg-emerald-400/15 text-emerald-300"
          : "bg-emerald-50 text-emerald-700",
      };
    case "direct_leak":
      return {
        label: "直连 (未走代理)",
        cls: isDark
          ? "bg-red-400/15 text-red-300"
          : "bg-red-50 text-red-700",
        tip: "多数 CLI 工具在非 TUN 模式下默认忽略 Windows 系统代理，导致请求直接出网。",
      };
  }
}

function verdictMeta(
  verdict: AgentEgressVerdict,
  ms: number | null,
  statusCode: number | null,
  isDark: boolean,
) {
  const latencySuffix = ms !== null ? ` · ${ms}ms` : "";
  switch (verdict) {
    case "allowed":
      return {
        label: `可达${latencySuffix}`,
        subCode: statusCode ? `HTTP ${statusCode}` : null,
        tip: "无 Key 探测返回 401/400 表示网关与出口地区正常放行。",
        cls: isDark
          ? "bg-emerald-400/15 text-emerald-300"
          : "bg-emerald-50 text-emerald-700",
      };
    case "custom_reachable":
      return {
        label: `可达${latencySuffix}`,
        subCode: statusCode ? `中转 ${statusCode}` : "自定义中转",
        tip: "自定义中转网关连通正常。",
        cls: isDark
          ? "bg-emerald-400/15 text-emerald-300"
          : "bg-emerald-50 text-emerald-700",
      };
    case "local_reachable":
      return {
        label: `可达${latencySuffix}`,
        subCode: "本机服务",
        tip: "本机模型或本地统一网关端口响应正常。",
        cls: isDark
          ? "bg-emerald-400/15 text-emerald-300"
          : "bg-emerald-50 text-emerald-700",
      };
    case "geo_blocked403":
      return {
        label: `地区受限${latencySuffix}`,
        subCode: `HTTP ${statusCode ?? 403}`,
        tip: "当前出口 IP 被官方网关以地区限制拒绝访问。",
        cls: isDark
          ? "bg-orange-400/15 text-orange-300"
          : "bg-orange-50 text-orange-700",
      };
    case "waf_blocked":
      return {
        label: `WAF 拦截${latencySuffix}`,
        subCode: statusCode ? `HTTP ${statusCode}` : null,
        tip: "命中 Cloudflare 等人机质询或 WAF 拦截。",
        cls: isDark
          ? "bg-red-400/15 text-red-300"
          : "bg-red-50 text-red-700",
      };
    case "timeout_or_failed":
      return {
        label: "超时/失败",
        subCode: null,
        tip: "探测请求超时或无法建立连接。",
        cls: isDark
          ? "bg-red-400/15 text-red-300"
          : "bg-red-50 text-red-700",
      };
    case "offline":
      return {
        label: "离线",
        subCode: null,
        tip: "仅本地离线模式，未发起外网探测。",
        cls: isDark
          ? "bg-white/[0.07] text-zinc-400"
          : "bg-zinc-100 text-zinc-500",
      };
  }
}

export function NetworkPage({
  report,
  offlineMode,
  refreshing,
  webrtcChecking,
  onRefreshNetwork,
  privacyMask,
  isDark,
  cardCls,
  subtleCls,
  dividerCls,
  ghostBtnCls,
  textSecondary,
  textMuted,
  onOpenUrl,
}: {
  report: FullScanReport;
  offlineMode: boolean;
  refreshing: boolean;
  webrtcChecking: boolean;
  onRefreshNetwork: () => Promise<void>;
  privacyMask: boolean;
  isDark: boolean;
  cardCls: string;
  subtleCls: string;
  dividerCls: string;
  ghostBtnCls: string;
  textSecondary: string;
  textMuted: string;
  onOpenUrl: (url: string) => void;
}) {
  const [expandSplitEgress, setExpandSplitEgress] = useState(false);
  const [expandedAgentId, setExpandedAgentId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const isOffline = offlineMode || report.offline_mode;
  const net = report.snapshot.network;
  const lc = net.local_check;
  const effectiveEgress = net.proxy_ip ?? net.direct_ip;
  const bothIpsPresent = Boolean(net.direct_ip && net.proxy_ip);
  const ipsSame = bothIpsPresent && net.direct_ip!.ip === net.proxy_ip!.ip;

  const handleCopyText = (key: string, text: string) => {
    void navigator.clipboard.writeText(text).then(() => {
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1500);
    });
  };

  const handleRefreshAll = async () => {
    await onRefreshNetwork();
  };

  // 三重防泄露胶囊计算
  const leak = net.leak_report;
  const ipv6Pill = (() => {
    const st = leak?.ipv6;
    if (!st) {
      return isOffline
        ? {
            label: "IPv6 离线",
            tone: "muted" as const,
            tip: "仅本地离线模式，未发起探测。",
          }
        : {
            label: "IPv6 待测",
            tone: "muted" as const,
            tip: "尚未完成 IPv6 泄露探测，点击右上角「刷新网络」执行检测。",
          };
    }
    if (st.kind === "ipv6_disabled") {
      return {
        label: "IPv6 未启用",
        tone: "muted" as const,
        tip: "该次扫描未检测到可用的 IPv6 出口。",
      };
    }
    if (st.kind === "safe") {
      const known = st.direct_ipv6 && !isUnknownCountryCode(st.country_code);
      return {
        label: known ? `IPv6 未发现泄露 (${st.country_code})` : "IPv6 未确认",
        tone: known ? "ok" as const : "muted" as const,
        tip: st.direct_ipv6
          ? `本次 IPv6 出口 ${maskPublicIp(st.direct_ipv6, privacyMask)}，${known ? `归属 ${st.country_code}` : "归属地区未知"}。`
          : "未获得可供比较的 IPv6 出口。",
      };
    }
    if (st.kind === "ipv6_leak") {
      return {
        label: (
          <span>
            <GlossaryTerm term="IPv6 泄露" isDark={isDark} /> ({st.direct_country})
          </span>
        ),
        tone: "danger" as const,
        tip: `直连 IPv6 ${maskPublicIp(st.direct_ipv6, privacyMask)} 归属 ${st.direct_country}，与代理区 (${st.proxy_country ?? "-"}) 不一致！建议关闭系统 IPv6 或开启代理客户端 IPv6 接管。`,
      };
    }
    if (st.kind === "check_failed") {
      return {
        label: st.reason.startsWith("IPv6 探测超时") ? "IPv6 探测超时" : "IPv6 未确认",
        tone: "warn" as const,
        tip: st.reason || "IPv6 探测超时或失败，无法确认是否启用或存在泄露。",
      };
    }
    return {
      label: "IPv6 离线",
      tone: "muted" as const,
      tip: "仅本地离线模式，未发起探测。",
    };
  })();

  const dnsPill = (() => {
    const d = describeDnsLeakStatus(leak?.dns, isOffline, privacyMask);
    return {
      label: d.isFakeIp ? (
        <span>
          DNS <GlossaryTerm term="Fake-IP" isDark={isDark} /> 接管
        </span>
      ) : (
        d.label
      ),
      tone: d.tone,
      tip: d.tip,
    };
  })();

  const webrtcPill = (() => {
    const w = describeWebRtcLeakStatus(
      leak?.webrtc,
      webrtcChecking,
      privacyMask,
    );
    return {
      label: w.glossaryPrefix ? (
        <span>
          <GlossaryTerm term="WebRTC / UDP" display="WebRTC" isDark={isDark} />{" "}
          {w.label}
        </span>
      ) : (
        w.label
      ),
      tone: w.tone,
      tip: w.tip,
    };
  })();

  const agentEgress = net.agent_egress ?? [];
  const devEndpoints = net.endpoints;
  const devOkCount = devEndpoints.filter(
    (e) => e.status.kind === "direct_ok" || e.status.kind === "proxy_ok",
  ).length;

  // 网络请求路径 4 节点状态计算
  const envTone = lc.env_aligned && lc.no_proxy_has_loopback ? "ok" : "warn";
  const envSub = !lc.env_aligned
    ? "变量未注入"
    : !lc.no_proxy_has_loopback
      ? "缺回环放行"
      : "变量与回环正常";

  const hasPort = lc.active_local_ports.length > 0;
  const sysProxy = describeSystemProxy(lc);
  const sysProxyState = sysProxy.state;
  const proxyTitle = sysProxy.networkTitle;
  const proxySub = sysProxy.networkSub;
  const proxyTone = sysProxy.networkTone;

  const modePill =
    lc.tun_detected && lc.system_proxy_enabled
      ? {
          label: "TUN + 系统代理",
          tip: "TUN 虚拟网卡（接管全局/CLI 流量）与系统代理（WinINET）均已开启。",
          cls: isDark
            ? "bg-emerald-400/15 text-emerald-300"
            : "bg-emerald-50 text-emerald-700",
        }
      : lc.tun_detected
        ? {
            label: "仅 TUN 模式",
            tip: "当前仅开启 TUN 虚拟网卡接管全机流量，系统代理开关处于关闭状态。",
            cls: isDark
              ? "bg-emerald-400/15 text-emerald-300"
              : "bg-emerald-50 text-emerald-700",
          }
        : lc.system_proxy_enabled
          ? {
              label:
                sysProxyState.status === "confirmed"
                  ? "仅系统代理模式"
                  : sysProxyState.status === "dead"
                    ? "系统代理异常"
                    : "系统代理（待核验）",
              tip:
                sysProxyState.status === "confirmed"
                  ? "仅开启系统代理（WinINET，主要对浏览器/桌面应用生效）；终端 CLI 未开 TUN 时需注入代理环境变量。"
                  : sysProxyState.status === "dead"
                    ? "系统代理已开启但指向的本机端口未监听。"
                    : "系统代理已开启，但目标为非回环地址或未解析出端口，未在本机执行端口探活。",
              cls:
                sysProxyState.status === "dead"
                  ? isDark
                    ? "bg-red-400/15 text-red-300"
                    : "bg-red-50 text-red-700"
                  : sysProxyState.status === "confirmed"
                    ? isDark
                      ? "bg-sky-400/15 text-sky-300"
                      : "bg-sky-50 text-sky-700"
                    : `${subtleCls} ${textSecondary}`,
            }
          : hasPort
            ? {
                label: "本地端口未接管",
                tip: "检测到代理端口正在监听，但系统代理和 TUN 模式均未开启，应用默认仍直连出网。",
                cls: isDark
                  ? "bg-amber-400/15 text-amber-300"
                  : "bg-amber-50 text-amber-700",
              }
            : {
                label: "直连无代理",
                tip: "未检测到活跃代理端口或 TUN 虚拟网卡。",
                cls: `${subtleCls} ${textSecondary}`,
              };

  const effectiveRegion = effectiveEgress
    ? getEgressRegionStatus(effectiveEgress)
    : null;
  const egressTitle = effectiveEgress
    ? `${effectiveRegion?.isUnknown ? "地区未知" : effectiveEgress.country_code}${
        effectiveEgress.ip_type === "Residential"
          ? " · 住宅"
          : effectiveEgress.ip_type === "Datacenter"
            ? " · 机房"
            : effectiveEgress.ip_type === "ProxyOrVpn"
              ? " · 代理"
              : ""
      }`
    : "出口未探测";
  const egressSub = effectiveEgress
    ? maskPublicIp(effectiveEgress.ip, privacyMask)
    : isOffline
      ? "仅本地模式"
      : "无公网响应";
  const egressTone = effectiveEgress
    ? effectiveRegion?.tone === "warn"
      ? "warn"
      : effectiveRegion?.tone === "ok"
        ? "ok"
        : "muted"
    : "muted";

  const targetTotal = devEndpoints.length;
  const targetTone =
    targetTotal === 0
      ? "muted"
      : devOkCount === targetTotal
        ? "ok"
        : devOkCount > 0
          ? "warn"
          : "danger";
  const targetSub =
    targetTotal === 0 ? "未探测" : `${devOkCount}/${targetTotal} 服务连通`;

  return (
    <div className="space-y-4">
      {/* 顶部网络请求路径图 */}
      <div className={`${cardCls} p-4`}>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-[15px] font-semibold">网络请求路径</h3>
          <div className="flex items-center gap-4">
            <div className={`flex items-center gap-3 text-xs ${textMuted}`}>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-emerald-400" />
                畅通
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-amber-400" />
                异常/受限
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-red-400" />
                阻断
              </span>
            </div>
            <button
              type="button"
              disabled={refreshing || webrtcChecking}
              onClick={() => void handleRefreshAll()}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-semibold transition disabled:opacity-50 ${ghostBtnCls}`}
              title="仅重测出口、防泄露与 Agent 真实路由"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${
                  refreshing || webrtcChecking ? "animate-spin" : ""
                }`}
              />
              <span>{refreshing ? "检测中..." : "刷新网络"}</span>
            </button>
          </div>
        </div>
        <TopologyDiagram
          isDark={isDark}
          nodes={[
            { title: "本机终端", subtitle: envSub, tone: envTone },
            {
              title: proxyTitle,
              subtitle: proxySub,
              tone: proxyTone,
            },
            {
              title: egressTitle,
              subtitle: egressSub,
              tone: egressTone,
              monoSubtitle: Boolean(effectiveEgress),
            },
            { title: "外部服务", subtitle: targetSub, tone: targetTone },
          ]}
          links={[
            { solid: lc.env_aligned, tone: envTone },
            { solid: Boolean(effectiveEgress), tone: egressTone },
            { solid: devOkCount > 0, tone: targetTone },
          ]}
        />
      </div>

      {/* 出口对比标题行：接管模式 + 分流状态 + 外链复核 */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2.5">
          <h3 className="text-[15px] font-semibold">出口对比与网络画像</h3>
          <AppTooltip isDark={isDark} content={modePill.tip}>
            <span
              className={`inline-flex cursor-help items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-semibold ${modePill.cls}`}
            >
              {modePill.label}
            </span>
          </AppTooltip>
          {bothIpsPresent && (
            <span
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-semibold ${
                ipsSame
                  ? isDark
                    ? "bg-[#5A84EB]/15 text-[#9BB8F7]"
                    : "bg-[#3A62C4]/10 text-[#2E50A6]"
                  : isDark
                    ? "bg-[#30CCA4]/14 text-[#73DEC0]"
                    : "bg-[#1F9E78]/10 text-[#157558]"
              }`}
            >
              {ipsSame ? (
                <>
                  <Equal className="h-3 w-3" />
                  <span>出口一致 / 透明接管</span>
                </>
              ) : (
                <>
                  <ArrowLeftRight className="h-3 w-3" />
                  <span>已走代理分流</span>
                </>
              )}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {report.egress_lookup_links.map((l) => (
            <button
              key={l.id}
              type="button"
              onClick={() => onOpenUrl(l.url)}
              className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-semibold transition ${ghostBtnCls}`}
            >
              <ExternalLink className="h-3 w-3" />
              <span>{l.name}</span>
            </button>
          ))}
        </div>
      </div>

      {/* 1. 出口对比与网络画像：出口一致时默认折叠为精炼主卡，分流或手动展开时呈双列对比 */}
      {(() => {
        const unifiedIp =
          bothIpsPresent && ipsSame && !expandSplitEgress
            ? net.proxy_ip
            : null;
        if (unifiedIp) {
          return (
        <div className={`${cardCls} p-4`}>
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`text-xs font-medium ${textMuted}`}>
                  统一出口 IP
                </span>
                <StatusDot
                  tone={
                    getEgressRegionStatus(unifiedIp).tone === "warn"
                      ? "warn"
                      : "ok"
                  }
                  label={getEgressRegionStatus(unifiedIp).label}
                  isDark={isDark}
                />
                {ipTypeBadge(unifiedIp.ip_type, isDark) && (
                  <span className={`text-xs ${textMuted}`}>
                    · {ipTypeBadge(unifiedIp.ip_type, isDark)?.label}
                  </span>
                )}
              </div>
              <div className="mt-1.5 flex flex-wrap items-baseline gap-x-3 gap-y-1">
                <span className="select-text font-mono text-[20px] font-semibold tracking-[-0.02em] tabular-nums">
                  {maskPublicIp(unifiedIp.ip, privacyMask)}
                </span>
                <span className={`text-xs font-medium ${textSecondary}`}>
                  {countryTagText(unifiedIp.country_code)}
                </span>
                <span className={`truncate text-xs ${textMuted}`}>
                  {[unifiedIp.asn, unifiedIp.isp]
                    .filter(Boolean)
                    .join(" ") || "-"}
                </span>
              </div>
            </div>

            <div className="flex shrink-0 flex-col items-end gap-1.5">
              <div className="flex items-center gap-2">
                <span className={`text-xs ${textMuted}`}>
                  源: {unifiedIp.provider}
                </span>
                <button
                  type="button"
                  onClick={() => setExpandSplitEgress(true)}
                  className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-medium transition ${ghostBtnCls}`}
                >
                  <span>展开双通道对比</span>
                  <ChevronDown className="h-3.5 w-3.5" />
                </button>
              </div>
              <div className={`text-xs ${textMuted}`}>
                {lc.tun_detected ? "TUN 虚拟网卡透明接管" : "直连"} 与{" "}
                {lc.system_proxy_server
                  ? `系统代理 ${maskRelayHost(lc.system_proxy_server, privacyMask)}`
                  : "代理通道"}{" "}
                出口完全一致
              </div>
            </div>
          </div>
        </div>
          );
        }
        return (
        <div className="space-y-2">
          {bothIpsPresent && ipsSame && (
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => setExpandSplitEgress(false)}
                className={`inline-flex items-center gap-1 text-xs font-medium ${textMuted} hover:underline`}
              >
                <span>收起为统一出口卡片</span>
              </button>
            </div>
          )}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <EgressChannelCard
              title={lc.tun_detected ? "绕过系统代理通道" : "本机直连出口"}
              subtitle={
                lc.tun_detected
                  ? "未走 HTTP 系统代理（当前受 TUN 虚拟网卡接管）"
                  : "强制绕过系统代理直接探测"
              }
              info={net.direct_ip}
              tun={lc.tun_detected}
              offline={isOffline}
              privacyMask={privacyMask}
              isDark={isDark}
              cardCls={cardCls}
              subtleCls={subtleCls}
              textMuted={textMuted}
            />
            <EgressChannelCard
              title={
                lc.system_proxy_enabled
                  ? "系统代理出口"
                  : hasPort
                    ? "本地代理端口出口"
                    : "代理通道出口"
              }
              subtitle={
                lc.system_proxy_enabled
                  ? lc.system_proxy_server
                    ? sysProxyState.status === "confirmed"
                      ? `经系统代理 ${maskRelayHost(lc.system_proxy_server, privacyMask)}`
                      : sysProxyState.status === "dead"
                        ? `系统代理 ${maskRelayHost(lc.system_proxy_server, privacyMask)}（端口未监听）`
                        : `系统代理 ${maskRelayHost(lc.system_proxy_server, privacyMask)}（未本机探活）`
                    : "系统代理已开启（未提供地址，状态未知）"
                  : hasPort
                    ? `系统代理未开 · 经本地端口 :${lc.active_local_ports[0]} 探测`
                    : "未开启系统代理且无本地监听端口"
              }
              info={net.proxy_ip}
              tun={false}
              offline={isOffline}
              emptyHint={
                (lc.system_proxy_enabled || hasPort) && devOkCount > 0
                  ? "代理通道连通（当前 IP 查询源受限或超时，可在设置中切换数据源）"
                  : undefined
              }
              privacyMask={privacyMask}
              isDark={isDark}
              cardCls={cardCls}
              subtleCls={subtleCls}
              textMuted={textMuted}
            />
          </div>
        </div>
        );
      })()}

      {/* 2. 单行合并状态条：三重防泄露（IPv6 / DNS / WebRTC） + 本地代理核心参数 */}
      <div
        className={`${cardCls} flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs`}
      >
        <div className="flex flex-wrap items-center gap-2">
          <span className={`mr-0.5 text-xs font-semibold ${textMuted}`}>
            防泄露
          </span>
          {[ipv6Pill, dnsPill, webrtcPill].map((pill, idx) => (
            <AppTooltip key={idx} isDark={isDark} content={pill.tip}>
              <span
                className={`inline-flex cursor-default items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold ${
                  pill.tone === "danger"
                    ? isDark
                      ? "bg-red-400/15 text-red-300"
                      : "bg-red-50 text-red-700"
                    : pill.tone === "warn"
                      ? isDark
                        ? "bg-amber-400/15 text-amber-300"
                        : "bg-amber-50 text-amber-700"
                      : `${subtleCls} ${textSecondary}`
                }`}
              >
                {pill.tone === "danger" ? (
                  <ShieldAlert className="h-3.5 w-3.5 text-red-400" />
                ) : pill.tone === "warn" ? (
                  <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
                ) : pill.tone === "ok" ? (
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                ) : (
                  <ShieldCheck className={`h-3.5 w-3.5 ${textMuted}`} />
                )}
                <span>{pill.label}</span>
              </span>
            </AppTooltip>
          ))}
        </div>

        <div className={`flex flex-wrap items-center gap-2.5 text-xs ${textMuted}`}>
          <span className="tabular-nums">
            存活端口：
            <strong className={textSecondary}>
              {lc.active_local_ports.join(", ") || "无"}
            </strong>
          </span>
          <span>·</span>
          <span>
            NO_PROXY 回环：
            <strong
              className={
                lc.no_proxy_has_loopback ? "text-emerald-400" : "text-amber-400"
              }
            >
              {lc.no_proxy_has_loopback ? "已放行" : "缺失"}
            </strong>
          </span>
        </div>
      </div>

      {/* 3. 主列表区：本地 Agent 真实出口实测（列对齐网格） */}
      <div className={`${cardCls} overflow-hidden`}>
        <div
          className={`flex items-center justify-between border-b px-4 py-3 ${dividerCls}`}
        >
          <div>
            <h3 className="text-[15px] font-semibold">
              本地 Agent 真实出口实测
            </h3>
            <p className={`mt-0.5 text-xs ${textMuted}`}>
              按真实运行时优先级（专属代理 &gt; 环境变量 &gt;{" "}
              <GlossaryTerm term="TUN 接管" isDark={isDark} /> &gt; 系统代理）还原并无 Key 实测可达性
            </p>
          </div>
          <span className={`text-xs tabular-nums ${textMuted}`}>
            {agentEgress.length} 个已识别 Agent
          </span>
        </div>

        {agentEgress.length === 0 ? (
          <div className={`p-6 text-center text-xs ${textMuted}`}>
            尚未识别到需要外网出口探测的 AI Agent。
          </div>
        ) : (
          <div>
            {/* 轻量表头（大厂表格秩序感） */}
            <div
              className={`hidden border-b px-4 py-2 text-xs font-semibold xl:grid xl:grid-cols-[minmax(150px,1.05fr)_minmax(185px,1.15fr)_minmax(0,1.2fr)_minmax(145px,0.9fr)_150px] xl:gap-3 ${dividerCls} ${subtleCls} ${textMuted}`}
            >
              <span>Agent</span>
              <span>路由通道</span>
              <span>探测目标</span>
              <span>实际出口</span>
              <span className="text-right">连通与延迟</span>
            </div>
            <div className={`divide-y ${dividerCls}`}>
              {agentEgress.map((ag) => {
                const rb = routeBadgeMeta(ag.route_kind, isDark);
                const vm = verdictMeta(
                  ag.verdict,
                  ag.latency_ms,
                  ag.status_code,
                  isDark,
                );
                const isHealthyVerdict =
                  ag.verdict === "allowed" ||
                  ag.verdict === "custom_reachable" ||
                  ag.verdict === "local_reachable";
                const hasWarning =
                  ag.route_kind === "direct_leak" ||
                  ag.verdict === "geo_blocked403" ||
                  ag.verdict === "waf_blocked";
                const isExpanded = expandedAgentId === ag.tool_id;

                const targetText = maskRelayHost(ag.target_host, privacyMask);
                const exitText = ag.exit_ip
                  ? `${maskPublicIp(ag.exit_ip, privacyMask)} · ${
                      ag.exit_country ?? "-"
                    }`
                  : ag.route_kind === "local_model"
                    ? "本机回环"
                    : "-";
                const maskedDetail = maskPublicIp(
                  maskPath(ag.detail, privacyMask),
                  privacyMask,
                );

                return (
                  <div
                    key={ag.tool_id}
                    className={
                      hasWarning
                        ? isDark
                          ? "bg-amber-500/[0.04]"
                          : "bg-amber-50/50"
                        : ""
                    }
                  >
                    <div
                      role="button"
                      tabIndex={0}
                      onClick={() =>
                        setExpandedAgentId((prev) =>
                          prev === ag.tool_id ? null : ag.tool_id,
                        )
                      }
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setExpandedAgentId((prev) =>
                            prev === ag.tool_id ? null : ag.tool_id,
                          );
                        }
                      }}
                      className={`flex cursor-pointer flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-2.5 text-xs transition-colors xl:grid xl:grid-cols-[minmax(150px,1.05fr)_minmax(185px,1.15fr)_minmax(0,1.2fr)_minmax(145px,0.9fr)_150px] xl:gap-3 ${
                        isDark ? "hover:bg-white/[0.025]" : "hover:bg-zinc-50/80"
                      }`}
                    >
                      {/* Agent 图标 + 名称 */}
                      <div className="flex min-w-0 items-center gap-2.5">
                        {isExpanded ? (
                          <ChevronDown className={`h-3.5 w-3.5 shrink-0 ${textMuted}`} />
                        ) : (
                          <ChevronRight className={`h-3.5 w-3.5 shrink-0 opacity-60 ${textMuted}`} />
                        )}
                        <div
                          className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${iconBoxCls(isDark)}`}
                        >
                          <BrandIcon
                            id={ag.tool_id}
                            name={ag.display_name}
                            size={18}
                          />
                        </div>
                        <span
                          className="truncate text-sm font-semibold"
                          title={ag.display_name}
                        >
                          {ag.display_name}
                        </span>
                      </div>

                      {/* 路由方式 + Clash/Mihomo 命中规则组/节点 */}
                      <div
                        className="flex flex-wrap items-center gap-1.5"
                        onClick={(e) => e.stopPropagation()}
                      >
                        {ag.route_kind === "tun_takeover" ? (
                          <span
                            className={`inline-block rounded-md px-2 py-0.5 text-xs font-semibold ${rb.cls}`}
                          >
                            <GlossaryTerm term="TUN 接管" isDark={isDark} />
                          </span>
                        ) : ag.route_kind === "direct_leak" ? (
                          <AppTooltip
                            isDark={isDark}
                            content="多数 CLI 工具在非 TUN 模式下默认忽略 Windows 系统代理，导致请求直接出网。"
                          >
                            <span
                              className={`inline-block cursor-help rounded-md px-2 py-0.5 text-xs font-semibold ${rb.cls}`}
                            >
                              {rb.label}
                            </span>
                          </AppTooltip>
                        ) : (
                          <span
                            className={`inline-block rounded-md px-2 py-0.5 text-xs font-semibold ${rb.cls}`}
                          >
                            {rb.label}
                          </span>
                        )}
                        {ag.policy_group && ag.route_kind !== "local_model" && (
                          <span
                            className={`inline-block max-w-[140px] truncate rounded-md px-2 py-0.5 text-xs font-semibold ${subtleCls} ${textSecondary}`}
                            title={
                              ag.proxy_node
                                ? `策略组 ${ag.policy_group} → ${ag.proxy_node}`
                                : `策略组 ${ag.policy_group}`
                            }
                          >
                            {ag.proxy_node
                              ? `${ag.policy_group} · ${ag.proxy_node}`
                              : ag.policy_group}
                          </span>
                        )}
                      </div>

                      {/* 目标端点 */}
                      <div
                        className={`min-w-0 truncate font-mono text-xs ${textSecondary}`}
                        title={targetText}
                      >
                        {targetText}
                      </div>

                      {/* 实际出口 IP · 地区 */}
                      <div
                        className={`min-w-0 truncate text-xs tabular-nums ${
                          ag.exit_ip ? "font-mono" : ""
                        } ${textSecondary}`}
                        title={exitText}
                      >
                        {exitText}
                      </div>

                      {/* 状态与延迟（健康态用清爽 StatusDot，异常态保留警示胶囊） */}
                      <div className="flex min-w-0 items-center justify-end gap-2 whitespace-nowrap">
                        {vm.subCode && (
                          <AppTooltip isDark={isDark} content={vm.tip}>
                            <span
                              className={`hidden cursor-help font-mono text-xs tabular-nums sm:inline ${textMuted}`}
                            >
                              {vm.subCode}
                            </span>
                          </AppTooltip>
                        )}
                        <AppTooltip isDark={isDark} content={vm.tip}>
                          {isHealthyVerdict ? (
                            <span>
                              <StatusDot
                                tone="ok"
                                label={vm.label}
                                isDark={isDark}
                                mono
                              />
                            </span>
                          ) : (
                            <span
                              className={`shrink-0 cursor-help whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-semibold tabular-nums ${vm.cls}`}
                            >
                              {vm.label}
                            </span>
                          )}
                        </AppTooltip>
                      </div>
                    </div>

                    {isExpanded && (
                      <div
                        className={`border-t px-4 py-2.5 text-xs ${dividerCls} ${subtleCls}`}
                      >
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className={textMuted}>完整探测目标：</span>
                              <span className="select-text break-all font-mono text-xs">
                                {maskRelayHost(ag.target_url || ag.target_host, privacyMask)}
                              </span>
                            </div>
                            <div className={`select-text leading-relaxed ${textSecondary}`}>
                              {maskedDetail}
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() =>
                              handleCopyText(
                                ag.tool_id,
                                `${ag.display_name} | ${targetText} | ${exitText} | ${maskedDetail}`,
                              )
                            }
                            className={`inline-flex shrink-0 items-center gap-1 rounded-md px-2.5 py-1 text-xs font-semibold transition ${ghostBtnCls}`}
                          >
                            {copiedKey === ag.tool_id ? (
                              <>
                                <Check className="h-3 w-3 text-emerald-500" />
                                <span>已复制</span>
                              </>
                            ) : (
                              <>
                                <Copy className="h-3 w-3" />
                                <span>复制诊断</span>
                              </>
                            )}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* 4. 常用 AI 与开发服务（直接展示紧凑卡片网格，无需点击展开） */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between">
          <h3 className="text-[15px] font-semibold">常用 AI 与开发服务</h3>
          <span className={`text-xs tabular-nums ${textMuted}`}>
            {devEndpoints.length > 0
              ? `${devOkCount}/${devEndpoints.length} 连通`
              : "离线未探测"}
          </span>
        </div>

        {devEndpoints.length === 0 ? (
          <div className={`${cardCls} p-4 text-center text-xs ${textMuted}`}>
            当前为离线模式或无活跃外网连接，未探测外部服务。
          </div>
        ) : (
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-4">
            {devEndpoints.map((ep) => {
              const info = describeEndpointStatus(
                ep.name,
                ep.url,
                ep.status as EndpointStatus,
              );
              const { isDirect, latencyMs: ms, label: statusText } = info;
              const pillCls =
                info.tone === "fast"
                  ? isDark
                    ? "bg-emerald-400/15 text-emerald-300"
                    : "bg-emerald-50 text-emerald-700"
                  : info.tone === "medium"
                    ? isDark
                      ? "bg-amber-400/15 text-amber-300"
                      : "bg-amber-50 text-amber-700"
                    : info.tone === "slow" || info.tone === "blocked"
                      ? isDark
                        ? "bg-orange-400/15 text-orange-300"
                        : "bg-orange-50 text-orange-700"
                      : isDark
                        ? "bg-red-400/15 text-red-300"
                        : "bg-red-50 text-red-700";

              return (
                <AppTooltip key={ep.url} isDark={isDark} content={info.tooltip}>
                  <div
                    className={`${cardCls} flex items-center justify-between gap-2 px-3 py-2.5 text-xs`}
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <div
                        className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${iconBoxCls(isDark)}`}
                      >
                        <BrandIcon id={ep.name} size={18} />
                      </div>
                      <div className="min-w-0">
                        <div
                          className="truncate text-[13px] font-semibold"
                          title={ep.name}
                        >
                          {ep.name}
                        </div>
                        <div className={`text-xs ${textMuted}`}>
                          {ms !== null ? (isDirect ? "直连" : "代理") : "探测"}
                        </div>
                      </div>
                    </div>
                    {info.tone === "fast" ? (
                      <StatusDot
                        tone="ok"
                        label={statusText}
                        isDark={isDark}
                        mono
                      />
                    ) : (
                      <span
                        className={`shrink-0 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-semibold tabular-nums ${pillCls}`}
                      >
                        {statusText}
                      </span>
                    )}
                  </div>
                </AppTooltip>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}

function EgressChannelCard({
  title,
  subtitle,
  info,
  tun,
  offline,
  emptyHint,
  privacyMask,
  isDark,
  cardCls,
  subtleCls,
  textMuted,
}: {
  title: string;
  subtitle: string;
  info: ExitIpInfo | null;
  tun: boolean;
  offline: boolean;
  emptyHint?: string;
  privacyMask: boolean;
  isDark: boolean;
  cardCls: string;
  subtleCls: string;
  textMuted: string;
}) {
  const tb = info ? ipTypeBadge(info.ip_type, isDark) : null;

  return (
    <div className={`${cardCls} p-4`}>
      <div className="flex items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <span className="text-[13px] font-semibold">{title}</span>
            {tun && (
              <span
                className={`rounded px-1.5 py-0.5 text-[12px] font-semibold ${
                  isDark
                    ? "bg-emerald-400/15 text-emerald-300"
                    : "bg-emerald-50 text-emerald-700"
                }`}
              >
                TUN
              </span>
            )}
          </div>
          <div className={`mt-0.5 text-xs ${textMuted}`}>{subtitle}</div>
        </div>
        {tb && (
          <span
            className={`shrink-0 rounded px-2 py-0.5 text-xs font-semibold ${tb.cls}`}
          >
            {tb.label}
          </span>
        )}
      </div>

      {!info ? (
        <div
          className={`mt-3 rounded-lg p-3.5 text-center text-xs ${subtleCls} ${textMuted}`}
        >
          {offline
            ? "仅本地离线模式，未发起外网探测"
            : (emptyHint ?? "未获取到该通道出口 IP（可能未配置代理或请求超时）")}
        </div>
      ) : (
        <div className="mt-3 space-y-2.5 text-xs">
          <div
            className={`flex items-center justify-between gap-3 rounded-lg px-3 py-2.5 ${subtleCls}`}
          >
            <div className="min-w-0">
              <div className={`text-xs ${textMuted}`}>出口 IP</div>
              <div
                className="mt-0.5 select-text truncate font-mono text-base font-semibold tabular-nums"
                title={maskPublicIp(info.ip, privacyMask)}
              >
                {maskPublicIp(info.ip, privacyMask)}
              </div>
            </div>

            <div className="shrink-0 text-right">
              <div className={`text-xs ${textMuted}`}>国家 / 地区</div>
              <div className="mt-0.5 flex items-center justify-end gap-1.5 font-semibold">
                <span
                  className={`rounded px-1.5 py-0.5 text-xs font-semibold ${
                    isDark
                      ? "bg-white/[0.07] text-zinc-200"
                      : "bg-white text-zinc-800"
                  }`}
                >
                  {countryTagText(info.country_code)}
                </span>
                {(() => {
                  const reg = getEgressRegionStatus(info);
                  if (reg.tone === "ok") {
                    return (
                      <StatusDot tone="ok" label={reg.label} isDark={isDark} />
                    );
                  }
                  return (
                    <span
                      className={`rounded-md px-2 py-0.5 text-xs font-semibold ${
                        reg.tone === "warn"
                          ? isDark
                            ? "bg-amber-400/15 text-amber-300"
                            : "bg-amber-100 text-amber-800"
                          : isDark
                            ? "bg-white/[0.07] text-zinc-300"
                            : "bg-zinc-200/80 text-zinc-600"
                      }`}
                    >
                      {reg.label}
                    </span>
                  );
                })()}
              </div>
            </div>
          </div>

          <div className="flex items-center justify-between gap-2 px-0.5 text-xs">
            <span
              className={`truncate ${textMuted}`}
              title={[info.asn, info.isp].filter(Boolean).join(" ") || "-"}
            >
              {[info.asn, info.isp].filter(Boolean).join(" ") || "-"}
            </span>
            <span className={`shrink-0 ${textMuted}`}>源: {info.provider}</span>
          </div>
        </div>
      )}
    </div>
  );
}
