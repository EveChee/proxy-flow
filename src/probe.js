const fs = require("node:fs");
const path = require("node:path");
const {
  buildProxyCandidates,
  detectProxyClients,
} = require("./discovery");
const {
  execFileSafe,
  getProcesses,
  getSystemProxy,
  getTunAdapters,
  isAdmin,
  powershell,
} = require("./platform");

const ROUTE_NAMES = {
  "5265673423240906688": "Bypass China (v2rayN V3)",
  "5537076897077828357": "Global proxy (v2rayN V3)",
  "5746045811531763191": "Blacklist rules (v2rayN V3)",
  "5506494356501405703": "Bypass China (v2rayN V4)",
  "4709499126861653667": "Global proxy (v2rayN V4)",
  "4654017391422503254": "Blacklist rules (v2rayN V4)",
};

const TARGETS = [
  { id: "openai", label: "OpenAI API", url: "https://api.openai.com", expected: "proxy", group: "AI" },
  { id: "claude", label: "Claude", url: "https://claude.ai", expected: "proxy", group: "AI" },
  { id: "github", label: "GitHub", url: "https://github.com", expected: "proxy", group: "Dev" },
  { id: "cursor", label: "Cursor", url: "https://cursor.com", expected: "proxy", group: "Dev" },
  { id: "bilibili", label: "Bilibili", url: "https://www.bilibili.com", expected: "direct", group: "CN" },
  { id: "qq", label: "Tencent", url: "https://www.qq.com", expected: "direct", group: "CN" },
  { id: "iqiyi", label: "iQiyi", url: "https://www.iqiyi.com", expected: "direct", group: "CN" },
];

const DIRECT_HOST_SUFFIXES = [
  "bilibili.com",
  "qq.com",
  "iqiyi.com",
  "baidu.com",
  "taobao.com",
  "tmall.com",
  "jd.com",
  "weibo.com",
  "zhihu.com",
  "douyin.com",
  "alicdn.com",
  "gtimg.com",
];

const PROXY_HOST_SUFFIXES = [
  "openai.com",
  "chatgpt.com",
  "anthropic.com",
  "claude.ai",
  "github.com",
  "githubusercontent.com",
  "cursor.com",
  "cursor.sh",
  "cursorapi.com",
  "google.com",
  "youtube.com",
  "x.com",
  "twitter.com",
];

const CURL_BIN = process.platform === "win32" ? "curl.exe" : "curl";

function parseJsonContent(content) {
  return JSON.parse(String(content || "").replace(/^\uFEFF/, ""));
}

function readJson(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  return parseJsonContent(fs.readFileSync(filePath, "utf8"));
}

function hostnameFromUrl(value) {
  try {
    return new URL(value).hostname.toLowerCase();
  } catch {
    return String(value || "").toLowerCase();
  }
}

function matchesSuffix(host, suffixes) {
  return suffixes.some((suffix) => host === suffix || host.endsWith(`.${suffix}`));
}

function normalizeRule(rule) {
  return {
    outboundTag: rule.outboundTag || rule.OutboundTag || "",
    domain: rule.domain || rule.Domain || [],
    ip: rule.ip || rule.Ip || [],
    port: rule.port || rule.Port || "",
    network: rule.network || rule.Network || "",
    protocol: rule.protocol || rule.Protocol || [],
    remarks: rule.remarks || rule.Remarks || "",
  };
}

function getRules(config) {
  return (config?.routing?.rules || []).map(normalizeRule);
}

function hasCnRouting(config) {
  const rules = getRules(config);
  return rules.some((rule) => rule.outboundTag === "direct" && rule.domain.includes("geosite:cn"))
    || rules.some((rule) => rule.outboundTag === "direct" && rule.ip.includes("geoip:cn"));
}

function domainRuleMatches(rule, host) {
  for (const entry of rule.domain || []) {
    if (entry === "geosite:cn" && matchesSuffix(host, DIRECT_HOST_SUFFIXES)) return true;
    if (entry === "geosite:google" && matchesSuffix(host, ["google.com", "googleapis.com", "gstatic.com"])) return true;
    if (entry === "geosite:gfw" && matchesSuffix(host, PROXY_HOST_SUFFIXES)) return true;
    if (entry.startsWith("domain:") && matchesSuffix(host, [entry.slice("domain:".length).toLowerCase()])) return true;
    if (entry.startsWith("full:") && host === entry.slice("full:".length).toLowerCase()) return true;
    if (!entry.includes(":") && matchesSuffix(host, [entry.toLowerCase()])) return true;
  }
  return false;
}

function classifyTarget(url, config = {}) {
  const host = hostnameFromUrl(url);
  const rules = getRules(config);

  for (const rule of rules) {
    if (domainRuleMatches(rule, host)) {
      return {
        host,
        path: rule.outboundTag === "direct" ? "direct" : "proxy",
        source: rule.remarks || rule.domain.join(", "),
        confidence: "rule",
      };
    }
  }

  if (hasCnRouting(config) && matchesSuffix(host, DIRECT_HOST_SUFFIXES)) {
    return { host, path: "direct", source: "geosite:cn / geoip:cn", confidence: "known-cn" };
  }

  if (matchesSuffix(host, DIRECT_HOST_SUFFIXES)) {
    return { host, path: "direct", source: "known China target", confidence: "heuristic" };
  }

  if (matchesSuffix(host, PROXY_HOST_SUFFIXES)) {
    return { host, path: "proxy", source: "known overseas target", confidence: "heuristic" };
  }

  const defaultOutboundTag = config?.outbounds?.[0]?.tag || "proxy";
  return {
    host,
    path: defaultOutboundTag === "direct" ? "direct" : "proxy",
    source: `default outbound: ${defaultOutboundTag}`,
    confidence: "default",
  };
}

function summarizeRuntimeConfig(config) {
  const rules = getRules(config);
  return {
    domainStrategy: config?.routing?.domainStrategy || "",
    defaultOutboundTag: config?.outbounds?.[0]?.tag || "",
    outboundTags: (config?.outbounds || []).map((outbound) => outbound.tag).filter(Boolean),
    ruleCount: rules.length,
    hasCnDomainRule: rules.some((rule) => rule.outboundTag === "direct" && rule.domain.includes("geosite:cn")),
    hasCnIpRule: rules.some((rule) => rule.outboundTag === "direct" && rule.ip.includes("geoip:cn")),
    blocksUdp443: rules.some((rule) => rule.outboundTag === "block" && rule.port === "443" && rule.network === "udp"),
  };
}

function sanitizeConfigForClient(config) {
  return {
    routing: {
      domainStrategy: config?.routing?.domainStrategy || "",
      rules: getRules(config).map((rule) => ({
        outboundTag: rule.outboundTag,
        domain: rule.domain,
        ip: rule.ip,
        port: rule.port,
        network: rule.network,
        remarks: rule.remarks,
      })),
    },
    outbounds: (config?.outbounds || []).map((outbound) => ({
      tag: outbound.tag,
      protocol: outbound.protocol,
    })),
  };
}

function inferRoute(guiConfig, runtimeSummary) {
  const routingIndexId = guiConfig?.RoutingBasicItem?.RoutingIndexId || "";
  if (ROUTE_NAMES[routingIndexId]) {
    return {
      routingIndexId,
      routeName: ROUTE_NAMES[routingIndexId],
      expectedRoute: ROUTE_NAMES[routingIndexId].includes("Bypass China"),
    };
  }

  if (
    runtimeSummary?.defaultOutboundTag === "proxy"
    && runtimeSummary.hasCnDomainRule
    && runtimeSummary.hasCnIpRule
  ) {
    return {
      routingIndexId,
      routeName: "Bypass China (runtime rules)",
      expectedRoute: true,
    };
  }

  if (runtimeSummary?.defaultOutboundTag === "proxy") {
    return {
      routingIndexId,
      routeName: "Global proxy (runtime rules)",
      expectedRoute: false,
    };
  }

  return {
    routingIndexId,
    routeName: routingIndexId ? `Route ${routingIndexId}` : "Heuristic split check",
    expectedRoute: !routingIndexId,
  };
}

async function discoverRoot(processes = []) {
  if (process.env.V2RAYN_ROOT && fs.existsSync(process.env.V2RAYN_ROOT)) return process.env.V2RAYN_ROOT;

  const v2rayN = processes.find((item) => item.name === "v2rayN" && item.path);
  if (v2rayN?.path) return path.dirname(v2rayN.path);

  if (process.platform !== "win32") return "";

  const result = await powershell("(Get-Process v2rayN -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Path) | ConvertTo-Json -Compress");
  const exePath = typeof result.json === "string" ? result.json : "";
  return exePath ? path.dirname(exePath) : "";
}

function parseCurlWriteOut(output) {
  const parts = String(output || "").trim().split("|");
  const httpCode = Number(parts[0]) || 0;
  return {
    httpCode,
    timeTotal: Number(parts[1]) || 0,
    remoteIp: parts[2] || "",
    ok: httpCode > 0 && httpCode < 600,
  };
}

async function curlHead(url, proxyUrl) {
  const args = [
    "--location",
    "--silent",
    "--show-error",
    "--output",
    process.platform === "win32" ? "NUL" : "/dev/null",
    "--write-out",
    "%{http_code}|%{time_total}|%{remote_ip}",
    "--connect-timeout",
    "8",
    "--max-time",
    "18",
    "-I",
  ];

  if (proxyUrl === null) {
    args.push("--noproxy", "*");
  } else if (proxyUrl) {
    args.push("-x", proxyUrl);
  }
  args.push(url);

  const result = await execFileSafe(CURL_BIN, args, { timeout: 22000 });
  const parsed = parseCurlWriteOut(result.stdout);
  return {
    ...parsed,
    ok: result.ok && parsed.ok,
    error: result.ok ? "" : result.stderr || result.error,
  };
}

async function curlHeadWithRetry(url, proxyUrl) {
  const first = await curlHead(url, proxyUrl);
  if (first.ok) return first;
  const second = await curlHead(url, proxyUrl);
  return second.ok ? { ...second, retried: true } : { ...first, retried: true };
}

async function curlText(url, proxyUrl) {
  const args = [
    "--location",
    "--silent",
    "--show-error",
    "--connect-timeout",
    "8",
    "--max-time",
    "18",
  ];
  if (proxyUrl === null) {
    args.push("--noproxy", "*");
  } else if (proxyUrl) {
    args.push("-x", proxyUrl);
  }
  args.push(url);

  const result = await execFileSafe(CURL_BIN, args, { timeout: 22000 });
  return {
    ok: result.ok,
    text: result.stdout,
    error: result.ok ? "" : result.stderr || result.error,
  };
}

async function probeProxyCandidates(candidates) {
  const results = [];
  for (const candidate of candidates) {
    const result = await curlText("https://ipinfo.io/country", candidate.url);
    const country = result.text.trim();
    results.push({
      ...candidate,
      ok: result.ok && Boolean(country),
      country,
      error: result.error,
    });
    if (result.ok && country) break;
  }

  return {
    candidates: results,
    best: results.find((candidate) => candidate.ok) || null,
  };
}

async function probeTargets(config, proxyUrl) {
  const checks = TARGETS.map(async (target) => {
    const decision = classifyTarget(target.url, config);
    const viaMixed = await curlHeadWithRetry(target.url, proxyUrl || null);
    const routeMatches = decision.path === target.expected;
    return {
      ...target,
      host: decision.host,
      decision,
      viaMixed,
      status: viaMixed.ok && routeMatches ? "ok" : viaMixed.ok ? "warn" : "fail",
    };
  });
  return Promise.all(checks);
}

async function runDiagnostics() {
  const [processes, tunAdapters, systemProxy, serverAdmin] = await Promise.all([
    getProcesses(),
    getTunAdapters(),
    getSystemProxy(),
    isAdmin(),
  ]);

  const proxyCandidates = buildProxyCandidates({ systemProxy });
  const proxyProbe = await probeProxyCandidates(proxyCandidates);
  const proxyUrl = process.env.PROXY_FLOW_PROXY || process.env.V2RAYN_MIXED_PROXY || proxyProbe.best?.url || null;

  const root = await discoverRoot(processes);
  const guiConfigPath = root ? path.join(root, "guiConfigs", "guiNConfig.json") : "";
  const runtimeConfigPath = root ? path.join(root, "binConfigs", "config.json") : "";
  const guiConfig = readJson(guiConfigPath);
  const runtimeConfig = readJson(runtimeConfigPath) || {};
  const runtimeSummary = summarizeRuntimeConfig(runtimeConfig);
  const route = inferRoute(guiConfig, runtimeSummary);

  const [proxyCountry, noProxyCountry, targets] = await Promise.all([
    proxyUrl ? curlText("https://ipinfo.io/country", proxyUrl) : Promise.resolve({ ok: false, text: "", error: "no proxy" }),
    curlText("https://ipinfo.io/country", null),
    probeTargets(runtimeConfig, proxyUrl),
  ]);

  const v2rayNProcess = processes.find((item) => item.name === "v2rayN");
  const xrayProcess = processes.find((item) => item.name === "xray");
  const singBoxProcess = processes.find((item) => item.name === "sing-box");
  const v2rayNNonAdmin = Boolean(v2rayNProcess?.title && v2rayNProcess.title.includes("\u975e\u7ba1\u7406\u5458"));
  const tunConfigured = Boolean(guiConfig?.TunModeItem?.EnableTun);
  const tunAdapterUp = tunAdapters.some((adapter) => String(adapter.status || "").toLowerCase() === "up");
  const clients = detectProxyClients(processes);

  return {
    timestamp: new Date().toISOString(),
    root,
    mixedProxy: proxyUrl || "",
    proxyDiscovery: {
      ...proxyProbe,
      best: proxyProbe.best || (proxyUrl ? { url: proxyUrl, ok: proxyCountry.ok, country: proxyCountry.text.trim(), source: "override" } : null),
      clients,
    },
    processes: {
      v2rayN: Boolean(v2rayNProcess),
      xray: Boolean(xrayProcess),
      singBox: Boolean(singBoxProcess),
      items: processes,
    },
    systemProxy,
    tun: {
      configured: tunConfigured,
      serverAdmin,
      v2rayNNonAdmin,
      adapterUp: tunAdapterUp,
      adapters: tunAdapters,
      likelyActive: tunConfigured && !v2rayNNonAdmin && (tunAdapterUp || Boolean(singBoxProcess)),
    },
    route,
    runtime: runtimeSummary,
    safeConfig: sanitizeConfigForClient(runtimeConfig),
    egress: {
      viaMixedProxyCountry: proxyCountry.text.trim(),
      viaMixedProxyOk: proxyCountry.ok,
      noProxyCountry: noProxyCountry.text.trim(),
      noProxyOk: noProxyCountry.ok,
    },
    targets,
  };
}

module.exports = {
  TARGETS,
  classifyTarget,
  inferRoute,
  parseJsonContent,
  parseCurlWriteOut,
  summarizeRuntimeConfig,
  sanitizeConfigForClient,
  runDiagnostics,
};
