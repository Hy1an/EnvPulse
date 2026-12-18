import type { ReactNode } from "react";
import ampColorSvg from "@lobehub/icons-static-svg/icons/amp-color.svg?raw";
import antigravityColorSvg from "@lobehub/icons-static-svg/icons/antigravity-color.svg?raw";
import cherrystudioColorSvg from "@lobehub/icons-static-svg/icons/cherrystudio-color.svg?raw";
import claudeColorSvg from "@lobehub/icons-static-svg/icons/claude-color.svg?raw";
import claudeCodeColorSvg from "@lobehub/icons-static-svg/icons/claudecode-color.svg?raw";
import clineSvg from "@lobehub/icons-static-svg/icons/cline.svg?raw";
import codebuddyColorSvg from "@lobehub/icons-static-svg/icons/codebuddy-color.svg?raw";
import codexColorSvg from "@lobehub/icons-static-svg/icons/codex-color.svg?raw";
import commandcodeSvg from "@lobehub/icons-static-svg/icons/commandcode.svg?raw";
import copilotColorSvg from "@lobehub/icons-static-svg/icons/copilot-color.svg?raw";
import cursorSvg from "@lobehub/icons-static-svg/icons/cursor.svg?raw";
import deepseekColorSvg from "@lobehub/icons-static-svg/icons/deepseek-color.svg?raw";
import devinColorSvg from "@lobehub/icons-static-svg/icons/devin-color.svg?raw";
import geminiColorSvg from "@lobehub/icons-static-svg/icons/gemini-color.svg?raw";
import geminiCliColorSvg from "@lobehub/icons-static-svg/icons/geminicli-color.svg?raw";
import gooseSvg from "@lobehub/icons-static-svg/icons/goose.svg?raw";
import grokSvg from "@lobehub/icons-static-svg/icons/grok.svg?raw";
import hermesSvg from "@lobehub/icons-static-svg/icons/hermesagent.svg?raw";
import huaweiColorSvg from "@lobehub/icons-static-svg/icons/huawei-color.svg?raw";
import huggingfaceColorSvg from "@lobehub/icons-static-svg/icons/huggingface-color.svg?raw";
import kimiColorSvg from "@lobehub/icons-static-svg/icons/kimi-color.svg?raw";
import kiroColorSvg from "@lobehub/icons-static-svg/icons/kiro-color.svg?raw";
import llmgatewaySvg from "@lobehub/icons-static-svg/icons/llmgateway.svg?raw";
import lmstudioSvg from "@lobehub/icons-static-svg/icons/lmstudio.svg?raw";
import magpieSvg from "@lobehub/icons-static-svg/icons/magpie.svg?raw";
import minimaxColorSvg from "@lobehub/icons-static-svg/icons/minimax-color.svg?raw";
import newapiColorSvg from "@lobehub/icons-static-svg/icons/newapi-color.svg?raw";
import ollamaSvg from "@lobehub/icons-static-svg/icons/ollama.svg?raw";
import openaiSvg from "@lobehub/icons-static-svg/icons/openai.svg?raw";
import openclawColorSvg from "@lobehub/icons-static-svg/icons/openclaw-color.svg?raw";
import opencodeSvg from "@lobehub/icons-static-svg/icons/opencode.svg?raw";
import openrouterColorSvg from "@lobehub/icons-static-svg/icons/openrouter-color.svg?raw";
import openwebuiSvg from "@lobehub/icons-static-svg/icons/openwebui.svg?raw";
import perplexityColorSvg from "@lobehub/icons-static-svg/icons/perplexity-color.svg?raw";
import piSvg from "@lobehub/icons-static-svg/icons/pi.svg?raw";
import qoderColorSvg from "@lobehub/icons-static-svg/icons/qoder-color.svg?raw";
import qwenColorSvg from "@lobehub/icons-static-svg/icons/qwen-color.svg?raw";
import snowflakeColorSvg from "@lobehub/icons-static-svg/icons/snowflake-color.svg?raw";
import stepfunColorSvg from "@lobehub/icons-static-svg/icons/stepfun-color.svg?raw";
import traeColorSvg from "@lobehub/icons-static-svg/icons/trae-color.svg?raw";
import windsurfSvg from "@lobehub/icons-static-svg/icons/windsurf.svg?raw";
import workbuddyColorSvg from "@lobehub/icons-static-svg/icons/workbuddy-color.svg?raw";
import xiaomimimoSvg from "@lobehub/icons-static-svg/icons/xiaomimimo.svg?raw";
import zhipuColorSvg from "@lobehub/icons-static-svg/icons/zhipu-color.svg?raw";
import {
  ArrowLeftRight,
  Atom,
  Bot,
  Boxes,
  Bug,
  Code2,
  Cpu,
  Flower2,
  FolderGit2,
  GitPullRequest,
  Layers,
  MessageCircle,
  MessageSquare,
  Network,
  Radar,
  Shield,
  Sparkles,
  Terminal,
  TerminalSquare,
  Trees,
  Waypoints,
  Workflow,
  Wrench,
  Zap,
} from "lucide-react";
import {
  siAnaconda,
  siBun,
  siCloudflare,
  siCmake,
  siDeno,
  siDocker,
  siDotnet,
  siGit,
  siGithub,
  siGnubash,
  siGo,
  siKubernetes,
  siLlvm,
  siNodedotjs,
  siNpm,
  siNvm,
  siOpenjdk,
  siPnpm,
  siPoetry,
  siPypi,
  siPython,
  siRuff,
  siRust,
  siTailscale,
  siUv,
  siWireguard,
  siYarn,
  siZedindustries,
  type SimpleIcon,
} from "simple-icons";

// 支持 src/assets/brands/{id}.svg 与 {id}.png 本地自定义图标文件（完全离线打包）
const customBrandSvgs = import.meta.glob<string>("../assets/brands/*.svg", {
  query: "?raw",
  import: "default",
  eager: true,
});

const customBrandPngs = import.meta.glob<string>("../assets/brands/*.png", {
  import: "default",
  eager: true,
});

function lookupCustomSvg(key: string): string | null {
  for (const [path, raw] of Object.entries(customBrandSvgs)) {
    const file = path.split("/").pop()?.replace(/\.svg$/i, "").toLowerCase();
    if (file === key) return raw;
  }
  return null;
}

function lookupCustomPng(key: string): string | null {
  for (const [path, url] of Object.entries(customBrandPngs)) {
    const file = path.split("/").pop()?.replace(/\.png$/i, "").toLowerCase();
    if (file === key) return url;
  }
  return null;
}

const LOBE_SVG_MAP: Record<string, string> = {
  openai: openaiSvg,
  openai_api: openaiSvg,
  codex: codexColorSvg,
  claude: claudeColorSvg,
  claude_api: claudeColorSvg,
  anthropic: claudeColorSvg,
  claude_code: claudeCodeColorSvg,
  gemini: geminiColorSvg,
  gemini_cli: geminiCliColorSvg,
  huggingface: huggingfaceColorSvg,
  hf_mirror: huggingfaceColorSvg,
  cursor: cursorSvg,
  windsurf: windsurfSvg,
  ollama: ollamaSvg,
  lm_studio: lmstudioSvg,
  deepseek_harness: deepseekColorSvg,
  dsh: deepseekColorSvg,
  opencode: opencodeSvg,
  trae: traeColorSvg,
  qoder: qoderColorSvg,
  codebuddy: codebuddyColorSvg,
  hermes: hermesSvg,
  openclaw: openclawColorSvg,
  openrouter: openrouterColorSvg,
  grok: grokSvg,
  perplexity: perplexityColorSvg,
  antigravity: antigravityColorSvg,
  qwen_code: qwenColorSvg,
  copilot_cli: copilotColorSvg,
  goose: gooseSvg,
  kimi_code: kimiColorSvg,
  kiro: kiroColorSvg,
  amp: ampColorSvg,
  workbuddy: workbuddyColorSvg,
  zcode: zhipuColorSvg,
  mimo_code: xiaomimimoSvg,
  minimax_code: minimaxColorSvg,
  cline_cli: clineSvg,
  claude_desktop: claudeColorSvg,
  qwenpaw: qwenColorSvg,
  cherry_studio: cherrystudioColorSvg,
  open_webui: openwebuiSvg,
  magpie: magpieSvg,
  one_api: newapiColorSvg,
  litellm: llmgatewaySvg,
  devin: devinColorSvg,
  stepcode: stepfunColorSvg,
  deveco_code: huaweiColorSvg,
  command_code: commandcodeSvg,
  pi: piSvg,
  omp: piSvg,
  snow_cli: snowflakeColorSvg,
  reasonix: deepseekColorSvg,
  omo: opencodeSvg,
};

const SIMPLE_ICON_MAP: Record<string, SimpleIcon> = {
  github: siGithub,
  github_api: siGithub,
  gh_cli: siGithub,
  npm: siNpm,
  npm_registry: siNpm,
  pypi: siPypi,
  pypi_official: siPypi,
  pip: siPypi,
  python: siPython,
  node: siNodedotjs,
  nodejs: siNodedotjs,
  pnpm: siPnpm,
  yarn: siYarn,
  bun: siBun,
  deno: siDeno,
  nvm: siNvm,
  git: siGit,
  git_bash: siGnubash,
  uv: siUv,
  conda: siAnaconda,
  poetry: siPoetry,
  ruff: siRuff,
  rust: siRust,
  go: siGo,
  java: siOpenjdk,
  dotnet: siDotnet,
  cmake: siCmake,
  llvm: siLlvm,
  docker: siDocker,
  kubectl: siKubernetes,
  tailscale: siTailscale,
  wireguard: siWireguard,
  cloudflared: siCloudflare,
  zed: siZedindustries,
};

// 深色近似纯黑的 SimpleIcon 自动跟随 currentColor，确保暗黑模式下可读
const MONOCHROME_HEX = new Set(["000000", "181717", "111111", "0d1117"]);

function normalizeBrandKey(rawId: string): string {
  const s = rawId.trim().toLowerCase();
  if (
    s.includes("antigravity_tools") ||
    s.includes("antigravity tools") ||
    s.includes("antigravity-manager")
  )
    return "antigravity_tools";
  if (s.includes("antigravity") || s === "agy" || s.includes("反重力"))
    return "antigravity";
  if (s.includes("hugging") || s.includes("hf_mirror")) return "huggingface";
  if (s.includes("openai") || s.includes("chatgpt")) return "openai";
  if (s.includes("codex")) return "codex";
  if (s.includes("claude code") || s === "claude_code") return "claude_code";
  if (s.includes("claude desktop") || s === "claude_desktop")
    return "claude_desktop";
  if (s.includes("claude") || s.includes("anthropic")) return "claude";
  if (s.includes("cline")) return "cline_cli";
  if (s.includes("qwenpaw")) return "qwenpaw";
  if (s.includes("gemini cli") || s === "gemini_cli") return "gemini_cli";
  if (s.includes("gemini")) return "gemini";
  if (s.includes("reasonix")) return "reasonix";
  if (s.includes("deepseek") || s === "dsh") return "deepseek_harness";
  if (s.includes("openrouter")) return "openrouter";
  if (s.includes("grok") || s.includes("xai")) return "grok";
  if (s.includes("perplexity")) return "perplexity";
  if (s.includes("qwen")) return "qwen_code";
  if (s.includes("copilot")) return "copilot_cli";
  if (s.includes("goose")) return "goose";
  if (s.includes("kimi")) return "kimi_code";
  if (s.includes("kiro")) return "kiro";
  if (s === "amp") return "amp";
  if (s === "zed") return "zed";
  if (s === "pi") return "pi";
  if (s === "omp" || s.includes("oh my pi")) return "omp";
  if (s === "omo" || s.includes("oh my opencode")) return "omo";
  if (s.includes("workbuddy")) return "workbuddy";
  if (s.includes("zcode")) return "zcode";
  if (s.includes("mimo")) return "mimo_code";
  if (s.includes("minimax")) return "minimax_code";
  if (s.includes("trae")) return "trae";
  if (s.includes("qoder")) return "qoder";
  if (s.includes("iflow")) return "iflow";
  if (s.includes("opencode")) return "opencode";
  if (s.includes("openchamber")) return "openchamber";
  if (s.includes("cursor")) return "cursor";
  if (s.includes("windsurf")) return "windsurf";
  if (s.includes("ollama")) return "ollama";
  if (s.includes("lm_studio") || s.includes("lm studio")) return "lm_studio";
  if (s.includes("codebuddy")) return "codebuddy";
  if (s.includes("hermes")) return "hermes";
  if (s.includes("openclaw")) return "openclaw";
  if (s.includes("cherry")) return "cherry_studio";
  if (s.includes("open_webui") || s.includes("open webui")) return "open_webui";
  if (s.includes("magpie")) return "magpie";
  if (s.includes("one_api") || s.includes("new api") || s.includes("one api"))
    return "one_api";
  if (s.includes("litellm")) return "litellm";
  if (s.includes("devin")) return "devin";
  if (s.includes("stepcode")) return "stepcode";
  if (s.includes("deveco")) return "deveco_code";
  if (s.includes("command_code") || s.includes("command code"))
    return "command_code";
  if (s.includes("cc_switch") || s.includes("cc switch")) return "cc_switch";
  if (s.includes("t3_code") || s.includes("t3 code")) return "t3_code";
  if (s.includes("vscode") || s.includes("vs code")) return "vscode";
  if (s.includes("chatbox")) return "chatbox";
  if (s === "jan") return "jan";
  if (s.includes("anythingllm")) return "anythingllm";
  if (s === "crush") return "crush";
  if (s === "droid" || s.includes("factory droid")) return "droid";
  if (s === "alma") return "alma";
  if (s.includes("snow")) return "snow_cli";
  if (s === "mise") return "mise";
  if (s === "volta") return "volta";
  if (s.includes("flclash")) return "flclash";
  if (s.includes("mihomo_party") || s.includes("mihomo party"))
    return "mihomo_party";
  if (s.includes("nyanpasu")) return "clash_nyanpasu";
  if (s.includes("clash")) return "clash-verge";
  if (s.includes("mihomo")) return "mihomo";
  if (s.includes("v2ray")) return "v2rayn";
  if (s.includes("sing_box") || s.includes("sing-box")) return "sing_box";
  if (s === "gh_cli") return "gh_cli";
  if (s.includes("github")) return "github";
  if (s.includes("pypi")) return "pypi";
  if (s.includes("python")) return "python";
  if (s.includes("pnpm")) return "pnpm";
  if (s.includes("npm")) return "npm";
  if (s.includes("node")) return "nodejs";
  if (s === "bun") return "bun";
  if (s === "git_bash" || s.includes("git bash")) return "git_bash";
  if (s === "git") return "git";
  if (s === "uv") return "uv";
  if (s === "rust" || s === "cargo") return "rust";
  if (s === "go") return "go";
  if (s === "java") return "java";
  if (s === "dotnet") return "dotnet";
  if (s === "cmake") return "cmake";
  if (s === "llvm" || s === "clang") return "llvm";
  if (s === "docker") return "docker";
  if (s === "kubectl") return "kubectl";
  if (s === "yarn") return "yarn";
  if (s === "deno") return "deno";
  if (s === "nvm") return "nvm";
  if (s === "pip") return "pip";
  if (s === "conda") return "conda";
  if (s === "poetry") return "poetry";
  if (s === "ruff") return "ruff";
  if (s === "tailscale") return "tailscale";
  if (s === "wireguard") return "wireguard";
  if (s === "cloudflared") return "cloudflared";
  return s;
}

function renderLucideFallback(key: string, size: number): ReactNode {
  const cls = "shrink-0";
  const st = { width: size, height: size };

  // 代理内核与分流客户端
  if (key === "clash-verge" || key === "clash_nyanpasu") {
    return <Waypoints style={st} className={`${cls} text-sky-400`} />;
  }
  if (key === "flclash") {
    return <Waypoints style={st} className={`${cls} text-emerald-400`} />;
  }
  if (key === "mihomo" || key === "mihomo_party") {
    return <Radar style={st} className={`${cls} text-cyan-400`} />;
  }
  if (key === "v2rayn") {
    return <Network style={st} className={`${cls} text-indigo-400`} />;
  }
  if (key === "sing_box") {
    return <Shield style={st} className={`${cls} text-violet-400`} />;
  }

  // 配置网关与中转切换器
  if (key === "cc_switch") {
    return <ArrowLeftRight style={st} className={`${cls} text-sky-400`} />;
  }
  if (key === "t3_code") {
    return <TerminalSquare style={st} className={`${cls} text-emerald-400`} />;
  }
  if (key === "vscode") {
    return <Code2 style={st} className={`${cls} text-sky-500`} />;
  }

  // 共享技能库与工作流
  if (key === "shared_agents_skills" || key === "custom_dir") {
    return <FolderGit2 style={st} className={`${cls} text-amber-400`} />;
  }
  if (key === "iflow") {
    return <Workflow style={st} className={`${cls} text-indigo-400`} />;
  }
  if (key === "chatbox" || key === "jan" || key === "anythingllm") {
    return <MessageSquare style={st} className={`${cls} text-violet-400`} />;
  }
  if (key === "pi" || key === "omp" || key === "crush" || key === "droid" || key === "omo") {
    return <Bot style={st} className={`${cls} text-emerald-400`} />;
  }
  if (key === "fnm") {
    return <Zap style={st} className={`${cls} text-amber-400`} />;
  }
  if (key === "volta" || key === "mise") {
    return <Layers style={st} className={`${cls} text-amber-400`} />;
  }
  if (key === "atomcode") {
    return <Atom style={st} className={`${cls} text-cyan-400`} />;
  }
  if (key === "open_code_review") {
    return <GitPullRequest style={st} className={`${cls} text-emerald-400`} />;
  }
  if (key === "openhanako") {
    return <Flower2 style={st} className={`${cls} text-pink-400`} />;
  }
  if (key === "kigi") {
    return <Trees style={st} className={`${cls} text-emerald-400`} />;
  }
  if (key === "bub") {
    return <MessageCircle style={st} className={`${cls} text-sky-400`} />;
  }
  if (key === "oi") {
    return <Terminal style={st} className={`${cls} text-indigo-400`} />;
  }
  if (key === "mothx") {
    return <Bug style={st} className={`${cls} text-violet-400`} />;
  }
  if (
    [
      "reasonix",
      "snow_cli",
      "alma",
      "openchamber",
    ].includes(key)
  ) {
    return <Sparkles style={st} className={`${cls} text-sky-400`} />;
  }

  if (key.includes("proxy") || key.includes("clash") || key.includes("vpn")) {
    return <Waypoints style={st} className={`${cls} text-sky-400`} />;
  }
  if (key.includes("sdk") || key.includes("env")) {
    return <Cpu style={st} className={`${cls} text-zinc-400`} />;
  }
  if (key.includes("mcp") || key.includes("skill")) {
    return <Boxes style={st} className={`${cls} text-amber-400`} />;
  }
  return <Wrench style={st} className={`${cls} text-zinc-400`} />;
}

export function BrandIcon({
  id,
  name: _name,
  size = 18,
  className = "",
}: {
  id: string;
  name?: string;
  size?: number;
  className?: string;
}) {
  const key = normalizeBrandKey(id);

  // 1. 优先读取 src/assets/brands/{id}.svg 本地自定义矢量文件
  const customRaw = lookupCustomSvg(key);
  if (customRaw) {
    return (
      <span
        aria-hidden="true"
        className={`inline-flex shrink-0 items-center justify-center [&>svg]:h-full [&>svg]:w-full ${className}`}
        style={{ width: size, height: size, fontSize: size, lineHeight: 1 }}
        dangerouslySetInnerHTML={{ __html: customRaw }}
      />
    );
  }

  // 2. 读取 src/assets/brands/{id}.png 官方高清位图文件（完全离线打包）
  const customPng = lookupCustomPng(key);
  if (customPng) {
    return (
      <img
        src={customPng}
        alt=""
        aria-hidden="true"
        width={size}
        height={size}
        style={{ width: size, height: size }}
        className={`shrink-0 rounded-[4px] object-contain ${className}`}
      />
    );
  }

  // 2. @lobehub/icons-static-svg 官方纯矢量图标
  const lobeRaw = LOBE_SVG_MAP[key];
  if (lobeRaw) {
    return (
      <span
        aria-hidden="true"
        className={`inline-flex shrink-0 items-center justify-center [&>svg]:h-full [&>svg]:w-full ${className}`}
        style={{ width: size, height: size, fontSize: size, lineHeight: 1 }}
        dangerouslySetInnerHTML={{ __html: lobeRaw }}
      />
    );
  }

  // 3. simple-icons 官方生态矢量图标
  const simple = SIMPLE_ICON_MAP[key];
  if (simple) {
    const fill = MONOCHROME_HEX.has(simple.hex.toLowerCase())
      ? "currentColor"
      : `#${simple.hex}`;
    return (
      <svg
        aria-hidden="true"
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill={fill}
        className={`shrink-0 ${className}`}
      >
        <path d={simple.path} />
      </svg>
    );
  }

  // 4. lucide-react 语义化矢量图标兜底（告别纯字母文本占位）
  return (
    <span
      aria-hidden="true"
      className={`inline-flex shrink-0 items-center justify-center ${className}`}
      style={{ width: size, height: size }}
    >
      {renderLucideFallback(key, Math.max(13, Math.round(size * 0.86)))}
    </span>
  );
}
