import test from "node:test";
import assert from "node:assert/strict";
import * as fc from "fast-check";
import { computeLineDiff } from "../src/diff.ts";
import {
  describeDnsLeakStatus,
  describeEndpointStatus,
  describeSystemProxy,
  describeWebRtcLeakStatus,
  gatherWebRtcCandidates,
  getEgressRegionStatus,
  getFindingImpact,
  getFindingTier,
  isSkillReadOnly,
  isSkillWritableForLink,
  isUnknownCountryCode,
  maskPath,
  maskPublicIp,
  maskRelayHost,
  maskSensitiveText,
  parseIceCandidate,
  resolveActiveSystemProxyPort,
  resolveAgentSkillSlot,
  type PeerConnectionLike,
} from "../src/utils.ts";
import type { Finding, SkillHealth } from "../src/types.ts";

function lcsLength(a: string[], b: string[]): number {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }
  return dp[0][0];
}

// ----------------------------------------------------------------------------
// 1. DiffPreviewModal `computeLineDiff` properties
// Bug fixed: bag-of-lines Set diff dropped duplicate lines and scrambled order
// ----------------------------------------------------------------------------

test("prop: computeLineDiff reconstructs exact before/after with duplicates & reordering", async () => {
  await fc.assert(
    fc.property(
      fc.array(fc.constantFrom("a", "b", "c", "  # comment", "x=1", "dup"), {
        minLength: 0,
        maxLength: 30,
      }),
      fc.array(fc.constantFrom("a", "b", "c", "  # comment", "x=2", "dup"), {
        minLength: 0,
        maxLength: 30,
      }),
      (beforeArr, afterArr) => {
        const beforeText = beforeArr.join("\n");
        const afterText = afterArr.join("\n");
        const diff = computeLineDiff(beforeText, afterText);

        const reconstructedBefore = diff
          .filter((l) => l.kind === "keep" || l.kind === "del")
          .map((l) => l.text);
        const reconstructedAfter = diff
          .filter((l) => l.kind === "keep" || l.kind === "add")
          .map((l) => l.text);

        const expBefore = beforeText ? beforeText.split("\n") : [];
        const expAfter = afterText ? afterText.split("\n") : [];
        assert.deepEqual(reconstructedBefore, expBefore);
        assert.deepEqual(reconstructedAfter, expAfter);

        // Identity check
        const idDiff = computeLineDiff(beforeText, beforeText);
        assert.equal(
          idDiff.every((l) => l.kind === "keep"),
          true,
        );

        // Exact LCS optimality when small (DP window)
        const keptCount = diff.filter((l) => l.kind === "keep").length;
        assert.equal(keptCount, lcsLength(expBefore, expAfter));
      },
    ),
    { numRuns: 200 },
  );
});

test("prop: computeLineDiff large-input (>800 lines) fallback reconstructs exact before/after", async () => {
  await fc.assert(
    fc.property(
      fc.integer({ min: 820, max: 900 }),
      fc.integer({ min: 0, max: 400 }),
      (totalLines, editAt) => {
        const lines = Array.from({ length: totalLines }, (_, i) => `line_${i}`);
        const edited = [...lines];
        edited[editAt] = "changed_start";
        edited[Math.min(totalLines - 1, editAt + 805)] = "changed_end";
        const bText = lines.join("\n");
        const aText = edited.join("\n");

        const diff = computeLineDiff(bText, aText);
        const rb = diff
          .filter((l) => l.kind === "keep" || l.kind === "del")
          .map((l) => l.text);
        const ra = diff
          .filter((l) => l.kind === "keep" || l.kind === "add")
          .map((l) => l.text);
        assert.deepEqual(rb, lines);
        assert.deepEqual(ra, edited);
      },
    ),
    { numRuns: 40 },
  );
});

// ----------------------------------------------------------------------------
// 2. Frontend privacy masking (`maskPublicIp`, `maskRelayHost`, `maskPath`, `maskSensitiveText`)
// Bugs fixed: private IPs masked on toggle, compressed IPv6 unmasked,
// proxy creds & custom relay domains exposed, forward-slash / macOS / WSL paths unmasked
// ----------------------------------------------------------------------------

const publicIpv4Arb = fc
  .tuple(
    fc.integer({ min: 1, max: 223 }),
    fc.integer({ min: 0, max: 255 }),
    fc.integer({ min: 0, max: 255 }),
    fc.integer({ min: 1, max: 254 }),
  )
  .filter(
    ([a, b]) =>
      a !== 10 &&
      a !== 127 &&
      !(a === 100 && b >= 64 && b <= 127) &&
      !(a === 169 && b === 254) &&
      !(a === 172 && b >= 16 && b <= 31) &&
      !(a === 192 && b === 168),
  );

test("prop: maskPublicIp masks public IPv4/IPv6, preserves loopback/private, and is idempotent", async () => {
  await fc.assert(
    fc.property(
      publicIpv4Arb,
      fc.integer({ min: 1, max: 254 }),
      fc.integer({ min: 0x2001, max: 0x2fff }),
      fc.integer({ min: 0x100, max: 0xfff }),
      ([a, b, c, d], loopD, v6Seg0, v6Seg1) => {
        const pubV4 = `${a}.${b}.${c}.${d}`;
        const privV4 = `192.168.1.${loopD}`;
        const loopV4 = `127.0.0.${loopD}`;
        const pubV6 = `${v6Seg0.toString(16)}:${v6Seg1.toString(16)}::1`;
        const linkV6 = `fe80::${v6Seg1.toString(16)}`;

        assert.equal(maskPublicIp(pubV4, false), pubV4);

        const maskedV4 = maskPublicIp(pubV4, true);
        assert.equal(maskedV4, `${a}.${b}.***.***`);
        assert.equal(maskPublicIp(privV4, true), privV4);
        assert.equal(maskPublicIp(loopV4, true), loopV4);

        const maskedV6 = maskPublicIp(pubV6, true);
        assert.equal(maskedV6.includes("****:****"), true);
        assert.equal(maskedV6.includes("::1"), false);
        assert.equal(maskPublicIp("::1", true), "::1");
        assert.equal(maskPublicIp(linkV6, true), linkV6);

        const combined = `pub=${pubV4} priv=${privV4} v6=${pubV6}`;
        const once = maskPublicIp(combined, true);
        const twice = maskPublicIp(once, true);
        assert.equal(twice, once);
      },
    ),
    { numRuns: 200 },
  );
});

test("prop: maskRelayHost strips credentials even with privacyMode=false and hides custom domains", async () => {
  await fc.assert(
    fc.property(
      fc.constantFrom("http", "https", "socks4", "socks4a", "socks5", "socks5h"),
      fc.stringMatching(/^u[a-z0-9]{4,8}$/),
      fc.stringMatching(/^p[a-z0-9]{5,9}$/),
      fc.stringMatching(/^[a-z]{4,7}$/),
      fc.stringMatching(/^[a-z]{5,8}$/),
      fc.constantFrom("com", "net", "io"),
      fc.integer({ min: 1025, max: 65000 }),
      fc.constantFrom("api.openai.com", "api.deepseek.com", "openrouter.ai", "127.0.0.1"),
      (scheme, user, pass, sub, mid, tld, port, official) => {
        fc.pre(sub !== mid && !sub.includes(mid) && !mid.includes(sub));
        const customUrl = `${scheme}://${user}:${pass}@${sub}.${mid}.${tld}:${port}/v1`;
        const offMasked = maskRelayHost(customUrl, false);
        assert.equal(offMasked.includes(user), false);
        assert.equal(offMasked.includes(pass), false);

        const onMasked = maskRelayHost(customUrl, true);
        assert.equal(onMasked.includes(user), false);
        assert.equal(onMasked.includes(pass), false);
        assert.equal(onMasked.includes(mid), false);
        assert.equal(onMasked.includes(`:${port}/v1`), true);

        const officialUrl = `https://${user}:${pass}@${official}:${port}/v1`;
        const offAuthMasked = maskRelayHost(officialUrl, true);
        assert.equal(offAuthMasked.includes(user), false);
        assert.equal(offAuthMasked.includes(official), true);
      },
    ),
    { numRuns: 200 },
  );
});

test("prop: maskPath and maskSensitiveText hide multi-OS usernames, tokens, and proxy auth", async () => {
  await fc.assert(
    fc.property(
      fc.stringMatching(/^usr[a-z0-9]{7,12}$/),
      fc.stringMatching(/^[A-Za-z0-9]{14,20}$/),
      fc.stringMatching(/^pu[0-9]{4}$/),
      fc.stringMatching(/^pp[0-9]{4}$/),
      (uname, tokTail, pu, pp) => {
        const paths = [
          `C:\\Users\\${uname}\\.claude\\settings.json`,
          `C:/Users/${uname}/.codex/config.toml`,
          `/Users/${uname}/proj`,
          `/home/${uname}/.config`,
          `/mnt/c/Users/${uname}/work`,
        ];
        for (const p of paths) {
          assert.equal(maskPath(p, false), p);
          assert.equal(maskPath(p, true).includes(uname), false);
        }

        const sample = `Authorization: Bearer eyJ${tokTail} key=sk-${tokTail} gh=ghp_${tokTail} pat=github_pat_${tokTail} p=socks4://${pu}:${pp}@127.0.0.1:7897 path=/Users/${uname}/x`;
        const redacted = maskSensitiveText(sample, true);
        assert.equal(redacted.includes(uname), false);
        assert.equal(redacted.includes(tokTail), false);
        assert.equal(redacted.includes(pu), false);
        assert.equal(redacted.includes(pp), false);
        assert.equal(redacted.includes("127.0.0.1"), true);
      },
    ),
    { numRuns: 200 },
  );
});

// ----------------------------------------------------------------------------
// 3. `getFindingTier` / `getFindingImpact` rule alignment
// Bug fixed: mismatch between backend `NET_TOOL_OVERRIDE_CONFLICT` and frontend impact switch
// ----------------------------------------------------------------------------

test("prop: getFindingTier and getFindingImpact align proxy/override conflict rules and always degrade safely", async () => {
  const baseFinding: Finding = {
    id: "id",
    rule_code: "UNKNOWN",
    severity: "Warning",
    confidence: "Confirmed",
    title: "title",
    explanation: "exp",
    affected_tools: [],
    evidences: [],
  };

  assert.equal(
    getFindingTier({ ...baseFinding, rule_code: "NET_TOOL_OVERRIDE_CONFLICT" }),
    "action_required",
  );
  assert.equal(
    getFindingTier({ ...baseFinding, rule_code: "NET_TOOL_PROXY_CONFLICT" }),
    "action_required",
  );
  assert.equal(
    getFindingImpact({ ...baseFinding, rule_code: "NET_TOOL_OVERRIDE_CONFLICT" }),
    getFindingImpact({ ...baseFinding, rule_code: "NET_TOOL_PROXY_CONFLICT" }),
  );
  assert.equal(
    getFindingImpact({ ...baseFinding, rule_code: "PATH_COMMAND_SHADOWING" }).includes("一键精简"),
    false,
  );
  assert.equal(
    getFindingImpact({ ...baseFinding, rule_code: "PATH_COMMAND_SHADOWING" }).includes("核对生效顺序"),
    true,
  );
  assert.equal(
    getFindingImpact({ ...baseFinding, rule_code: "PATH_BROKEN_OR_DUPLICATE" }).includes("清理用户级 PATH"),
    true,
  );

  await fc.assert(
    fc.property(
      fc.string({ minLength: 1, maxLength: 40 }),
      fc.option(fc.constantFrom("action_required" as const, "optional" as const), { nil: undefined }),
      fc.option(fc.string({ minLength: 0, maxLength: 30 }), { nil: undefined }),
      (ruleCode, issueTier, impact) => {
        const f: Finding = {
          ...baseFinding,
          rule_code: ruleCode,
          issue_tier: issueTier,
          impact,
        };
        const tier = getFindingTier(f);
        assert.equal(tier === "action_required" || tier === "optional", true);
        const resolvedImpact = getFindingImpact(f);
        assert.equal(resolvedImpact.length > 0, true);
      },
    ),
    { numRuns: 200 },
  );
});

test("regression: maskPublicIp preserves timestamps and resolveActiveSystemProxyPort rejects unrelated alive ports", () => {
  assert.equal(maskPublicIp("2026-12-19 12:34:56", true), "2026-12-19 12:34:56");
  assert.equal(maskPublicIp("08:05:59", true), "08:05:59");
  assert.equal(
    maskPublicIp("2408:8207:191c:abcd::1", true),
    "2408:8207:****:****",
  );

  // 系统代理指向死端口 7890，即使 10808 在监听也必须报 alive: false, status: "dead" 且 port: 7890
  const dead = resolveActiveSystemProxyPort({
    system_proxy_enabled: true,
    system_proxy_server: "127.0.0.1:7890",
    active_local_ports: [10808],
  });
  assert.deepEqual(dead, { alive: false, status: "dead", port: 7890 });

  const alive = resolveActiveSystemProxyPort({
    system_proxy_enabled: true,
    system_proxy_server: "http://127.0.0.1:7897",
    active_local_ports: [7897, 10808],
  });
  assert.deepEqual(alive, { alive: true, status: "confirmed", port: 7897 });

  // 多协议 WinINET 字符串
  const multiProto = resolveActiveSystemProxyPort({
    system_proxy_enabled: true,
    system_proxy_server: "http=127.0.0.1:7890;https=127.0.0.1:7897",
    active_local_ports: [7897],
  });
  assert.deepEqual(multiProto, { alive: true, status: "confirmed", port: 7897 });

  // 非回环远程代理未经本机探活，不得直接标为 alive=true，且不得借用无关本地端口
  const remote = resolveActiveSystemProxyPort({
    system_proxy_enabled: true,
    system_proxy_server: "http://proxy.corp.internal:8080",
    active_local_ports: [7897],
  });
  assert.deepEqual(remote, { alive: false, status: "unknown", port: 8080 });

  // 伪造回环前缀域名同样不得误判为 loopback
  const lookalike = resolveActiveSystemProxyPort({
    system_proxy_enabled: true,
    system_proxy_server: "http://127.0.0.1.evil.example:7897",
    active_local_ports: [7897],
  });
  assert.deepEqual(lookalike, { alive: false, status: "unknown", port: 7897 });

  // 本地端口仅探测 127.0.0.1，不可据此确认 127.0.0.2 / [::1] / 0.0.0.0 / localhost 端口
  for (const unprobed of [
    "http://127.0.0.2:7897",
    "http://[::1]:7897",
    "http://0.0.0.0:7897",
    "http://localhost:7897",
  ]) {
    assert.deepEqual(
      resolveActiveSystemProxyPort({
        system_proxy_enabled: true,
        system_proxy_server: unprobed,
        active_local_ports: [7897],
      }),
      { alive: false, status: "unknown", port: 7897 },
    );
  }

  // 空 server 或回环缺少端口，均不得误用无关存活端口
  const emptySrv = resolveActiveSystemProxyPort({
    system_proxy_enabled: true,
    system_proxy_server: "",
    active_local_ports: [7897],
  });
  assert.deepEqual(emptySrv, { alive: false, status: "unknown", port: null });

  const noPort = resolveActiveSystemProxyPort({
    system_proxy_enabled: true,
    system_proxy_server: "http://127.0.0.1",
    active_local_ports: [7897],
  });
  assert.deepEqual(noPort, { alive: false, status: "unknown", port: null });

  // 概览与网络页共享状态描述保持口径一致
  const remoteDesc = describeSystemProxy({
    tun_detected: false,
    system_proxy_enabled: true,
    system_proxy_server: "http://proxy.corp.internal:8080",
    active_local_ports: [7897],
  });
  assert.equal(remoteDesc.overviewBadgeTone, "neutral");
  assert.equal(remoteDesc.networkTone, "muted");
  assert.equal(remoteDesc.overviewModeLabel.includes("待核验"), true);
  assert.equal(remoteDesc.networkTitle.includes("待核验"), true);
});

test("regression: UNKNOWN egress country is neutral unknown rather than green conventional", () => {
  assert.equal(isUnknownCountryCode("UNKNOWN"), true);
  assert.equal(isUnknownCountryCode(""), true);
  assert.equal(isUnknownCountryCode(null), true);
  assert.equal(isUnknownCountryCode("US"), false);

  const ipify = getEgressRegionStatus({
    country_code: "UNKNOWN",
    is_restricted_region: false,
  });
  assert.deepEqual(ipify, { label: "地区未知", tone: "neutral", isUnknown: true });

  const restricted = getEgressRegionStatus({
    country_code: "CN",
    is_restricted_region: true,
  });
  assert.deepEqual(restricted, {
    label: "AI 受限区",
    tone: "warn",
    isUnknown: false,
  });

  const ok = getEgressRegionStatus({
    country_code: "US",
    is_restricted_region: false,
  });
  assert.deepEqual(ok, { label: "常规可用", tone: "ok", isUnknown: false });
});

test("regression: .system and Antigravity global_skills are strictly read-only and unambiguous", () => {
  const mkSkill = (overrides: Partial<SkillHealth>): SkillHealth => ({
    agent_id: "antigravity",
    agent_name: "Antigravity",
    skill_name: "demo",
    path: "C:\\Users\\alice\\.gemini\\antigravity\\skills\\demo",
    is_link: false,
    broken_link: false,
    frontmatter_valid: true,
    content_sha256: "abc",
    version_drifted: false,
    detail: "ok",
    ...overrides,
  });

  const sysSkill = mkSkill({
    agent_id: "codex",
    agent_name: "Codex",
    path: "C:\\Users\\alice\\.codex\\skills\\.system\\demo",
  });
  const globalSkill = mkSkill({
    path: "C:\\Users\\alice\\.gemini\\antigravity\\global_skills\\demo",
  });
  const defaultSkill = mkSkill({});

  assert.equal(isSkillReadOnly(sysSkill), true);
  assert.equal(isSkillWritableForLink(sysSkill), false);
  assert.equal(isSkillReadOnly(globalSkill), true);
  assert.equal(isSkillWritableForLink(globalSkill), false);
  assert.equal(isSkillReadOnly(defaultSkill), false);
  assert.equal(isSkillWritableForLink(defaultSkill), true);

  // 仅存在 global_skills/demo 时，聚合槽位必须标记为只读实例，避免误操作默认 skills/demo
  const onlyGlobal = resolveAgentSkillSlot([globalSkill], "antigravity");
  assert.equal(onlyGlobal.instance?.path, globalSkill.path);
  assert.equal(isSkillWritableForLink(onlyGlobal.instance!), false);

  // 同时存在 global_skills/demo 与默认 skills/demo 时，优先指向默认可写实例
  const both = resolveAgentSkillSlot([globalSkill, defaultSkill], "antigravity");
  assert.equal(both.instance?.path, defaultSkill.path);
  assert.equal(isSkillWritableForLink(both.instance!), true);
  assert.equal(both.readOnlyInstance?.path, globalSkill.path);
});

test("regression: endpoint HTTP 403 avoids region attribution and empty WebRTC/DNS stays neutral", () => {
  const blocked = describeEndpointStatus("Example API", "https://example.com/v1", {
    kind: "blocked_or_forbidden",
    status_code: 403,
  });
  assert.equal(blocked.label, "HTTP 403");
  assert.equal(blocked.tone, "blocked");
  assert.equal(blocked.label.includes("地区受限"), false);
  assert.equal(blocked.tooltip.includes("无法归因地区"), true);

  const webrtcEmpty = describeWebRtcLeakStatus(
    { kind: "safe", srflx_ips: [] },
    false,
    true,
  );
  assert.equal(webrtcEmpty.tone, "muted");
  assert.equal(webrtcEmpty.label, "未获反射地址");

  const webrtcNonEmpty = describeWebRtcLeakStatus(
    { kind: "safe", srflx_ips: ["198.51.100.12"] },
    false,
    true,
  );
  assert.equal(webrtcNonEmpty.tone, "ok");
  assert.equal(webrtcNonEmpty.label, "未发现泄露");
  assert.equal(webrtcNonEmpty.tip.includes("198.51.***.***"), true);
  assert.equal(webrtcNonEmpty.tip.includes("绝对"), true);

  const dnsNoIp = describeDnsLeakStatus(
    { kind: "safe", dns_exit_ip: null, country_code: null },
    false,
    true,
  );
  assert.equal(dnsNoIp.tone, "muted");
  assert.equal(dnsNoIp.label, "DNS 未确认");

  const dnsUnknownCountry = describeDnsLeakStatus(
    { kind: "safe", dns_exit_ip: "203.0.113.8", country_code: "UNKNOWN" },
    false,
    true,
  );
  assert.equal(dnsUnknownCountry.tone, "muted");
  assert.equal(dnsUnknownCountry.label, "DNS 未确认");

  const dnsKnown = describeDnsLeakStatus(
    { kind: "safe", dns_exit_ip: "203.0.113.8", country_code: "US" },
    false,
    true,
  );
  assert.equal(dnsKnown.tone, "ok");
  assert.equal(dnsKnown.label, "DNS 未发现泄露 (US)");

  const fakeIp = describeDnsLeakStatus(
    { kind: "fake_ip_taken_over", resolved_ip: "198.18.0.5" },
    false,
    true,
  );
  assert.equal(fakeIp.tone, "ok");
  assert.equal(fakeIp.tip.includes("本次解析"), true);
  assert.equal(fakeIp.tip.includes("无本地 DNS 泄露"), false);
});

test("regression: WebRTC candidate parsing and gathering handle errors, grace window, dedup, and cleanup", async () => {
  assert.deepEqual(
    parseIceCandidate({
      type: "srflx",
      address: "198.51.100.7",
      protocol: "udp",
    }),
    { candidate_type: "srflx", ip: "198.51.100.7", protocol: "udp" },
  );
  assert.deepEqual(
    parseIceCandidate({
      candidate:
        "candidate:1 1 UDP 2122260223 2001:db8::9 54321 typ srflx raddr :: rport 0",
    }),
    { candidate_type: "srflx", ip: "2001:db8::9", protocol: "udp" },
  );
  assert.equal(parseIceCandidate({ candidate: "" }), null);

  let closeCalls = 0;
  const mockPc: PeerConnectionLike = {
    onicecandidate: null,
    onicecandidateerror: null,
    onicegatheringstatechange: null,
    iceGatheringState: "gathering",
    createDataChannel: () => ({}),
    createOffer: async () => ({ type: "offer", sdp: "" }),
    setLocalDescription: async () => {
      // 模拟一个 STUN 失败不应提前中断后续候选返回
      mockPc.onicecandidateerror?.({ errorCode: 701 });
      setTimeout(() => {
        mockPc.onicecandidate?.({
          candidate: {
            type: "srflx",
            address: "198.51.100.12",
            protocol: "udp",
          },
        });
        mockPc.onicecandidate?.({
          candidate: {
            candidate:
              "candidate:2 1 udp 1686052607 198.51.100.12 50000 typ srflx",
          },
        });
      }, 20);
    },
    close: () => {
      closeCalls += 1;
    },
  };

  const { candidates } = await gatherWebRtcCandidates({
    createPeerConnection: () => mockPc,
    timeoutMs: 500,
    srflxGraceMs: 40,
  });
  assert.equal(candidates.length, 1);
  assert.deepEqual(candidates[0], {
    candidate_type: "srflx",
    ip: "198.51.100.12",
    protocol: "udp",
  });
  assert.equal(closeCalls, 1);

  const emptyWhenMissing = await gatherWebRtcCandidates({
    createPeerConnection: () => null,
  });
  assert.deepEqual(emptyWhenMissing, { candidates: [], outcome: "unavailable" });

  const emptyWhenThrows = await gatherWebRtcCandidates({
    createPeerConnection: () => {
      throw new Error("RTCPeerConnection unavailable");
    },
  });
  assert.deepEqual(emptyWhenThrows, { candidates: [], outcome: "setup_failed" });
});

test("regression: WebRTC timeout, STUN error and no candidates stay distinct and neutral", async () => {
  for (const outcome of ["timeout", "stun_error", "complete"] as const) {
    const peer: PeerConnectionLike = {
      onicecandidate: null,
      onicegatheringstatechange: null,
      iceGatheringState: "gathering",
      createDataChannel: () => ({}),
      createOffer: async () => ({}),
      setLocalDescription: async () => {
        if (outcome === "stun_error") peer.onicecandidateerror?.({ errorCode: 701 });
        if (outcome !== "timeout") peer.onicecandidate?.({ candidate: null });
      },
      close: () => {},
    };
    const result = await gatherWebRtcCandidates({ createPeerConnection: () => peer, timeoutMs: 20 });
    peer.onicecandidate?.({ candidate: { type: "srflx", address: "203.0.113.77" } });
    assert.deepEqual(result, { candidates: [], outcome });
    const display = describeWebRtcLeakStatus({ kind: "check_failed", reason: outcome }, false, true);
    assert.equal(display.tone, "muted");
    assert.match(display.tip, /无法判断/);
  }
});
