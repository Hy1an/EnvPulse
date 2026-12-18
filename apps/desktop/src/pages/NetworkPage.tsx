import {
  ArrowLeftRight,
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
  maskPath,
  maskPublicIp,
  maskRelayHost,
} from "../utils";

function countryTagText(code: string): string {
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
          ? "bg-violet-400/15 text-violet-300"
          : "bg-violet-50 text-violet-700",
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
  const isOffline = offlineMode || report.offline_mode;
  const net = report.snapshot.network;
  const lc = net.local_check;
  const effectiveEgress = net.proxy_ip ?? net.direct_ip;
  const bothIpsPresent = Boolean(net.direct_ip && net.proxy_ip);
  const ipsSame = bothIpsPresent && net.direct_ip!.ip === net.proxy_ip!.ip;

  const handleRefreshAll = async () => {
    await onRefreshNetwork();
  };

  // 三重防泄露胶囊计算
  const leak = net.leak_report;
  const ipv6Pill = (() => {
    const st = leak?.ipv6;
    if (!st || st.kind === "ipv6_disabled") {
      return {
        label: "IPv6 未启用",
        leaking: false,
        tip: "本机 IPv6 不可达或已禁用，不存在 IPv6 直连泄露风险。",
      };
    }
    if (st.kind === "safe") {
      const ctry =
        st.country_code && st.country_code !== "UNKNOWN"
          ? ` (${st.country_code})`
          : "";
      return {
        label: `IPv6 安全${ctry}`,
        leaking: false,
        tip: st.direct_ipv6
          ? `直连 IPv6 ${maskPublicIp(st.direct_ipv6, privacyMask)} 与当前出口归属一致。`
          : "IPv6 链路安全。",
      };
    }
    if (st.kind === "ipv6_leak") {
      return {
        label: (
          <span>
            <GlossaryTerm term="IPv6 泄露" isDark={isDark} /> ({st.direct_country})
          </span>
        ),
        leaking: true,
        tip: `直连 IPv6 ${maskPublicIp(st.direct_ipv6, privacyMask)} 归属 ${st.direct_country}，与代理区 (${st.proxy_country ?? "-"}) 不一致！建议关闭系统 IPv6 或开启代理客户端 IPv6 接管。`,
      };
    }
    return {
      label: "IPv6 离线",
      leaking: false,
      tip: "仅本地离线模式，未发起探测。",
    };
  })();

  const dnsPill = (() => {
    const st = leak?.dns;
    if (!st || st.kind === "offline") {
      return {
        label: "DNS 离线",
        leaking: false,
        tip: "仅本地离线模式，未发起 DNS 探测。",
      };
    }
    if (st.kind === "fake_ip_taken_over") {
      return {
        label: (
          <span>
            DNS <GlossaryTerm term="Fake-IP" isDark={isDark} /> 接管
          </span>
        ),
        leaking: false,
        tip: `api.openai.com 解析至 ${st.resolved_ip} (198.18.0.0/15)，已由代理 Fake-IP 接管，无本地 DNS 泄露。`,
      };
    }
    if (st.kind === "safe") {
      const ctry =
        st.country_code && st.country_code !== "UNKNOWN"
          ? ` (${st.country_code})`
          : "";
      return {
        label: `DNS 安全${ctry}`,
        leaking: false,
        tip: st.dns_exit_ip
          ? `递归 DNS 出口 IP: ${maskPublicIp(st.dns_exit_ip, privacyMask)} (${st.country_code ?? "-"})`
          : "递归 DNS 探测安全。",
      };
    }
    if (st.kind === "dns_leak") {
      return {
        label: `DNS 泄露 (${st.dns_country})`,
        leaking: true,
        tip: `递归 DNS 出口 ${maskPublicIp(st.dns_exit_ip, privacyMask)} 落入 ${st.dns_country}，代理出口为 ${st.proxy_country ?? "-"}！建议开启 TUN / Fake-IP 模式。`,
      };
    }
    return {
      label: "DNS 未识别",
      leaking: false,
      tip: st.reason,
    };
  })();

  const webrtcPill = (() => {
    if (webrtcChecking) {
      return {
        label: "WebRTC 探测中...",
        leaking: false,
        tip: "正在通过 WebView2 原生 RTCPeerConnection 探测 STUN 反射地址...",
      };
    }
    const st = leak?.webrtc;
    if (!st || st.kind === "unchecked") {
      return {
        label: "WebRTC 待测",
        leaking: false,
        tip: "点击右上角刷新按钮可执行 WebRTC STUN 泄露探测。",
      };
    }
    if (st.kind === "offline") {
      return {
        label: "WebRTC 离线",
        leaking: false,
        tip: "仅本地离线模式，未发起 STUN 请求。",
      };
    }
    if (st.kind === "safe") {
      return {
        label: (
          <span>
            <GlossaryTerm term="WebRTC / UDP" display="WebRTC" isDark={isDark} /> 安全
          </span>
        ),
        leaking: false,
        tip:
          st.srflx_ips.length > 0
            ? `srflx 反射地址 ${st.srflx_ips.map((ip) => maskPublicIp(ip, privacyMask)).join(", ")} 未暴露真实归属。`
            : "未检测到暴露真实公网 IP 的 srflx 候选（安全或已启用 mDNS 保护）。",
      };
    }
    return {
      label: (
        <span>
          <GlossaryTerm term="WebRTC / UDP" display="WebRTC" isDark={isDark} /> 泄露 ({st.exposed_country})
        </span>
      ),
      leaking: true,
      tip: `WebRTC STUN 暴露真实公网 IP: ${maskPublicIp(st.exposed_ip, privacyMask)} (${st.exposed_country})，与代理出口 (${st.proxy_country ?? "-"}) 不一致！说明 UDP 流量存在直连穿透。`,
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

  const proxyAlive = lc.tun_detected || lc.active_local_ports.length > 0;
  const proxyTitle = lc.tun_detected
    ? "TUN 虚拟网卡"
    : lc.active_local_ports.length > 0
      ? `本地代理 :${lc.active_local_ports[0]}`
      : "直连无代理";
  const proxyTone =
    lc.system_proxy_enabled &&
    lc.active_local_ports.length === 0 &&
    !lc.tun_detected
      ? "danger"
      : proxyAlive
        ? "ok"
        : "muted";

  const egressTitle = effectiveEgress
    ? `${effectiveEgress.country_code}${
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
    : report.offline_mode
      ? "仅本地模式"
      : "无公网响应";
  const egressTone = effectiveEgress
    ? effectiveEgress.is_restricted_region
      ? "warn"
      : "ok"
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
          <h3 className="text-sm font-semibold">网络请求路径</h3>
          <div className="flex items-center gap-4">
            <div className={`flex items-center gap-3 text-[11px] ${textMuted}`}>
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
              subtitle: proxyAlive ? "通道就绪" : "直连/未监听",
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

      {/* 出口对比标题行：分流状态 + 外链复核 */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2.5">
          <h3 className="text-sm font-semibold">出口对比与网络画像</h3>
          {bothIpsPresent && (
            <span
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                ipsSame
                  ? isDark
                    ? "bg-amber-400/15 text-amber-300"
                    : "bg-amber-50 text-amber-700"
                  : isDark
                    ? "bg-emerald-400/15 text-emerald-300"
                    : "bg-emerald-50 text-emerald-700"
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

      {/* 1. 双列对比主卡：本机直连出口 vs 当前代理出口 */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <EgressChannelCard
          title="本机直连出口"
          subtitle="强制绕过系统代理直接探测"
          info={net.direct_ip}
          tun={false}
          offline={isOffline}
          privacyMask={privacyMask}
          isDark={isDark}
          cardCls={cardCls}
          subtleCls={subtleCls}
          textMuted={textMuted}
        />
        <EgressChannelCard
          title="当前代理出口"
          subtitle={
            lc.system_proxy_server
              ? `经代理 ${maskRelayHost(lc.system_proxy_server, privacyMask)}`
              : "经当前生效代理链路"
          }
          info={net.proxy_ip}
          tun={lc.tun_detected}
          offline={isOffline}
          privacyMask={privacyMask}
          isDark={isDark}
          cardCls={cardCls}
          subtleCls={subtleCls}
          textMuted={textMuted}
        />
      </div>

      {/* 2. 单行合并状态条：三重防泄露（IPv6 / DNS / WebRTC） + 本地代理核心参数 */}
      <div
        className={`${cardCls} flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs`}
      >
        <div className="flex flex-wrap items-center gap-2">
          <span className={`mr-0.5 text-[11px] font-semibold ${textMuted}`}>
            防泄露
          </span>
          {[ipv6Pill, dnsPill, webrtcPill].map((pill, idx) => (
            <AppTooltip key={idx} isDark={isDark} content={pill.tip}>
              <span
                className={`inline-flex cursor-default items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-semibold ${
                  pill.leaking
                    ? isDark
                      ? "bg-red-400/15 text-red-300"
                      : "bg-red-50 text-red-700"
                    : `${subtleCls} ${textSecondary}`
                }`}
              >
                {pill.leaking ? (
                  <ShieldAlert className="h-3.5 w-3.5 text-red-400" />
                ) : (
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                )}
                <span>{pill.label}</span>
              </span>
            </AppTooltip>
          ))}
        </div>

        <div className={`flex flex-wrap items-center gap-2.5 text-[11px] ${textMuted}`}>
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
            <h3 className="text-sm font-semibold">
              本地 Agent 真实出口实测
            </h3>
            <p className={`mt-0.5 text-[11px] ${textMuted}`}>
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
          <div className={`divide-y ${dividerCls}`}>
            {agentEgress.map((ag) => {
              const rb = routeBadgeMeta(ag.route_kind, isDark);
              const vm = verdictMeta(ag.verdict, ag.latency_ms, ag.status_code, isDark);
              const hasWarning =
                ag.route_kind === "direct_leak" ||
                ag.verdict === "geo_blocked403" ||
                ag.verdict === "waf_blocked";

              return (
                <AppTooltip
                  key={ag.tool_id}
                  isDark={isDark}
                  content={maskPublicIp(maskPath(ag.detail, privacyMask), privacyMask)}
                >
                  <div
                    className={`grid grid-cols-1 items-center gap-2 px-4 py-2.5 text-xs md:grid-cols-[1.05fr_205px_1.05fr_1fr_auto] ${
                      hasWarning
                        ? isDark
                          ? "bg-amber-500/[0.04]"
                          : "bg-amber-50/50"
                        : ""
                    }`}
                  >
                    {/* Agent 图标 + 名称 */}
                    <div className="flex min-w-0 items-center gap-3">
                      <div
                        className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${iconBoxCls(isDark)}`}
                      >
                        <BrandIcon
                          id={ag.tool_id}
                          name={ag.display_name}
                          size={18}
                        />
                      </div>
                      <span className="truncate text-[13.5px] font-semibold">
                        {ag.display_name}
                      </span>
                    </div>

                    {/* 路由方式 + Clash/Mihomo 命中规则组/节点 */}
                    <div className="flex flex-wrap items-center gap-1.5">
                      {ag.route_kind === "tun_takeover" ? (
                        <span
                          className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ${rb.cls}`}
                        >
                          <GlossaryTerm term="TUN 接管" isDark={isDark} />
                        </span>
                      ) : ag.route_kind === "direct_leak" ? (
                        <AppTooltip
                          isDark={isDark}
                          content="多数 CLI 工具在非 TUN 模式下默认忽略 Windows 系统代理，导致请求直接出网。"
                        >
                          <span
                            className={`inline-block cursor-help rounded px-2 py-0.5 text-xs font-semibold ${rb.cls}`}
                          >
                            {rb.label}
                          </span>
                        </AppTooltip>
                      ) : (
                        <span
                          className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ${rb.cls}`}
                        >
                          {rb.label}
                        </span>
                      )}
                      {ag.policy_group && ag.route_kind !== "local_model" && (
                        <span
                          className={`inline-block max-w-[140px] truncate rounded px-2 py-0.5 text-xs font-semibold ${subtleCls} ${textSecondary}`}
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
                    >
                      {maskRelayHost(ag.target_host, privacyMask)}
                    </div>

                    {/* 实际出口 IP · 地区 */}
                    <div
                      className={`truncate text-xs tabular-nums ${
                        ag.exit_ip ? "font-mono" : ""
                      } ${textSecondary}`}
                    >
                      {ag.exit_ip
                        ? `${maskPublicIp(ag.exit_ip, privacyMask)} · ${
                            ag.exit_country ?? "-"
                          }`
                        : ag.route_kind === "local_model"
                          ? "本机回环"
                          : "-"}
                    </div>

                    {/* 状态与延迟（主状态「可达 / 地区受限」，HTTP 状态码弱化作次级灰字） */}
                    <div className="flex items-center justify-end gap-1.5">
                      {vm.subCode && (
                        <AppTooltip isDark={isDark} content={vm.tip}>
                          <span
                            className={`hidden cursor-help font-mono text-[11px] tabular-nums sm:inline ${textMuted}`}
                          >
                            {vm.subCode}
                          </span>
                        </AppTooltip>
                      )}
                      <AppTooltip isDark={isDark} content={vm.tip}>
                        <span
                          className={`shrink-0 cursor-help whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-semibold tabular-nums ${vm.cls}`}
                        >
                          {vm.label}
                        </span>
                      </AppTooltip>
                    </div>
                  </div>
                </AppTooltip>
              );
            })}
          </div>
        )}
      </div>

      {/* 4. 常用 AI 与开发服务（直接展示紧凑卡片网格，无需点击展开） */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold">常用 AI 与开发服务</h3>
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
              const st = ep.status as EndpointStatus;
              const isDirect = st.kind === "direct_ok";
              const ms =
                st.kind === "direct_ok" || st.kind === "proxy_ok"
                  ? st.latency_ms
                  : null;

              let pillCls = isDark
                ? "bg-red-400/15 text-red-300"
                : "bg-red-50 text-red-700";
              let statusText = "超时/失败";

              if (ms !== null) {
                if (ms < 300) {
                  pillCls = isDark
                    ? "bg-emerald-400/15 text-emerald-300"
                    : "bg-emerald-50 text-emerald-700";
                } else if (ms <= 800) {
                  pillCls = isDark
                    ? "bg-amber-400/15 text-amber-300"
                    : "bg-amber-50 text-amber-700";
                } else {
                  pillCls = isDark
                    ? "bg-orange-400/15 text-orange-300"
                    : "bg-orange-50 text-orange-700";
                }
                statusText = `${ms} ms`;
              } else if (st.kind === "blocked_or_forbidden") {
                pillCls = isDark
                  ? "bg-orange-400/15 text-orange-300"
                  : "bg-orange-50 text-orange-700";
                statusText = "地区受限";
              } else if (st.kind === "timeout_or_failed") {
                statusText = st.reason;
              }

              return (
                <AppTooltip
                  key={ep.url}
                  isDark={isDark}
                  content={
                    st.kind === "blocked_or_forbidden"
                      ? `${ep.url}\n返回 HTTP ${st.status_code}（当前出口地区受限或触发服务商风控）`
                      : ep.url
                  }
                >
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
                        <div className="truncate text-[13px] font-semibold">
                          {ep.name}
                        </div>
                        <div className={`text-xs ${textMuted}`}>
                          {ms !== null ? (isDirect ? "直连" : "代理") : "探测"}
                        </div>
                      </div>
                    </div>
                    <span
                      className={`shrink-0 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-semibold tabular-nums ${pillCls}`}
                    >
                      {statusText}
                    </span>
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
                className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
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
            className={`shrink-0 rounded px-2 py-0.5 text-[11px] font-semibold ${tb.cls}`}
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
            : "未获取到该通道出口 IP（可能未配置代理或请求超时）"}
        </div>
      ) : (
        <div className="mt-3 space-y-2.5 text-xs">
          <div
            className={`flex items-center justify-between gap-3 rounded-lg px-3 py-2.5 ${subtleCls}`}
          >
            <div className="min-w-0">
              <div className={`text-[11px] ${textMuted}`}>出口 IP</div>
              <div className="mt-0.5 select-text truncate font-mono text-base font-semibold tabular-nums">
                {maskPublicIp(info.ip, privacyMask)}
              </div>
            </div>

            <div className="shrink-0 text-right">
              <div className={`text-[11px] ${textMuted}`}>国家 / 地区</div>
              <div className="mt-0.5 flex items-center justify-end gap-1.5 font-semibold">
                <span
                  className={`rounded px-1.5 py-0.5 text-[11px] font-semibold ${
                    isDark
                      ? "bg-white/[0.07] text-zinc-200"
                      : "bg-white text-zinc-800"
                  }`}
                >
                  {countryTagText(info.country_code)}
                </span>
                <span
                  className={`rounded px-2 py-0.5 text-xs font-semibold ${
                    info.is_restricted_region
                      ? isDark
                        ? "bg-amber-400/15 text-amber-300"
                        : "bg-amber-100 text-amber-800"
                      : isDark
                        ? "bg-emerald-400/15 text-emerald-300"
                        : "bg-emerald-100 text-emerald-800"
                  }`}
                >
                  {info.is_restricted_region ? "AI 受限区" : "常规可用"}
                </span>
              </div>
            </div>
          </div>

          <div className="flex items-center justify-between gap-2 px-0.5 text-[11px]">
            <span className={`truncate ${textMuted}`}>
              {[info.asn, info.isp].filter(Boolean).join(" ") || "-"}
            </span>
            <span className={`shrink-0 ${textMuted}`}>源: {info.provider}</span>
          </div>
        </div>
      )}
    </div>
  );
}
