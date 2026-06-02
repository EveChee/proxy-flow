const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  red: "\x1b[31m",
  blue: "\x1b[34m",
  cyan: "\x1b[36m",
};

const COMMON_PROXY_CANDIDATES = [
  { url: "http://127.0.0.1:7890", source: "common:clash-mixed" },
  { url: "socks5h://127.0.0.1:7891", source: "common:clash-socks" },
  { url: "http://127.0.0.1:7897", source: "common:clash-verge" },
  { url: "socks5h://127.0.0.1:1080", source: "common:socks" },
  { url: "http://127.0.0.1:10809", source: "common:v2rayn-http" },
  { url: "socks5h://127.0.0.1:10808", source: "common:v2rayn-mixed" },
  { url: "http://127.0.0.1:10808", source: "common:v2rayn-mixed" },
  { url: "socks5h://127.0.0.1:1086", source: "common:mac-socks" },
  { url: "http://127.0.0.1:1087", source: "common:mac-http" },
  { url: "http://127.0.0.1:20171", source: "common:sing-box" },
  { url: "socks5h://127.0.0.1:20170", source: "common:sing-box" },
];

const CLIENT_PATTERNS = [
  { family: "v2rayN", pattern: /^(v2rayn|xray|v2ray)$/i },
  { family: "Clash/Mihomo", pattern: /(clash|mihomo|clash-verge|clash\.meta|clashx|stash)/i },
  { family: "Shadowsocks", pattern: /(shadowsocks|ss-local|ssserver|shadowsocksr|ssr)/i },
  { family: "sing-box", pattern: /^sing-box$/i },
  { family: "Surge", pattern: /^surge/i },
  { family: "Quantumult", pattern: /^quantumult/i },
  { family: "Shadowrocket", pattern: /shadowrocket/i },
  { family: "V2Ray/V2RayU", pattern: /(v2rayu|v2ray-core)/i },
];

function colorize(text, color, enabled) {
  if (!enabled || !ANSI[color]) return text;
  return `${ANSI[color]}${text}${ANSI.reset}`;
}

function normalizeProxyUrl(value, fallbackScheme = "http") {
  const trimmed = String(value || "").trim();
  if (!trimmed) return "";
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) return trimmed;
  return `${fallbackScheme}://${trimmed}`;
}

function parseProxyServer(server, source = "system-proxy") {
  const value = String(server || "").trim();
  if (!value) return [];

  if (value.includes("=")) {
    return value
      .split(";")
      .map((part) => part.trim())
      .filter(Boolean)
      .flatMap((part) => {
        const [rawKey, ...rest] = part.split("=");
        const key = String(rawKey || "").trim().toLowerCase();
        const endpoint = rest.join("=").trim();
        if (!endpoint) return [];
        const scheme = key === "socks" ? "socks5h" : "http";
        return [{ url: normalizeProxyUrl(endpoint, scheme), source: `${source}:${key}` }];
      });
  }

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
    return [{ url: value, source }];
  }

  return [
    { url: normalizeProxyUrl(value, "http"), source },
    { url: normalizeProxyUrl(value, "socks5h"), source },
  ];
}

function addCandidate(candidates, seen, candidate) {
  if (!candidate?.url || seen.has(candidate.url)) return;
  seen.add(candidate.url);
  candidates.push(candidate);
}

function buildProxyCandidates({ env = process.env, systemProxy = null, includeCommonPorts = true } = {}) {
  const candidates = [];
  const seen = new Set();
  const envKeys = ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"];

  for (const key of envKeys) {
    if (env[key]) addCandidate(candidates, seen, { url: normalizeProxyUrl(env[key]), source: `env:${key}` });
  }

  if (systemProxy?.enabled && systemProxy.server) {
    for (const candidate of parseProxyServer(systemProxy.server, "system-proxy")) {
      addCandidate(candidates, seen, candidate);
    }
  }

  if (includeCommonPorts) {
    for (const candidate of COMMON_PROXY_CANDIDATES) {
      addCandidate(candidates, seen, candidate);
    }
  }

  return candidates;
}

function detectProxyClients(processes = []) {
  const clients = [];
  const seen = new Set();

  for (const proc of processes) {
    const name = proc?.name || proc?.ProcessName || "";
    for (const client of CLIENT_PATTERNS) {
      const key = client.family;
      if (name && client.pattern.test(name) && !seen.has(key)) {
        seen.add(key);
        clients.push({ family: client.family, name, id: proc.id || proc.Id || null });
        break;
      }
    }
  }

  return clients;
}

function pad(value, length) {
  return String(value ?? "").padEnd(length, " ");
}

function statusWord(status) {
  if (status === "ok" || status === true) return "OK";
  if (status === "warn") return "WARN";
  return "FAIL";
}

function statusColor(status) {
  if (status === "ok" || status === true) return "green";
  if (status === "warn") return "yellow";
  return "red";
}

function formatCliReport(data, options = {}) {
  const color = options.color !== false;
  const lines = [];
  const best = data.proxyDiscovery?.best || null;
  const targetRows = data.targets || [];
  const proxyCount = targetRows.filter((target) => target.decision?.path === "proxy").length;
  const directCount = targetRows.filter((target) => target.decision?.path === "direct").length;
  const tunStatus = data.tun?.likelyActive ? "ok" : data.tun?.v2rayNNonAdmin ? "warn" : "fail";
  const routeStatus = data.route?.expectedRoute ? "ok" : "warn";
  const proxyStatus = best?.ok ? "ok" : "fail";

  lines.push(colorize("Proxy Flow", "bold", color));
  lines.push("");

  if (!best) {
    lines.push(`${colorize("FAIL", "red", color)} No local proxy was detected.`);
    lines.push("Start your proxy client, then run this command again.");
    lines.push("");
  }

  const summary = [
    ["Route", statusWord(routeStatus), data.route?.routeName || "Unknown"],
    ["TUN", statusWord(tunStatus), data.tun?.likelyActive ? "active" : data.tun?.v2rayNNonAdmin ? "v2rayN is not running as administrator" : "not detected"],
    ["Proxy", statusWord(proxyStatus), best ? `${best.country || "--"} via ${best.url}` : "none"],
    ["Egress", "INFO", `direct=${data.egress?.noProxyCountry || "--"} proxy=${data.egress?.viaMixedProxyCountry || best?.country || "--"}`],
  ];

  for (const [name, state, detail] of summary) {
    const colorName = state === "OK" ? "green" : state === "WARN" ? "yellow" : state === "FAIL" ? "red" : "cyan";
    lines.push(`${pad(name, 8)} ${colorize(pad(state, 5), colorName, color)} ${detail}`);
  }

  lines.push("");
  lines.push(`${colorize("Routes", "bold", color)} ${colorize(`PROXY ${proxyCount}`, "blue", color)}  ${colorize(`DIRECT ${directCount}`, "green", color)}`);

  for (const target of targetRows) {
    const route = String(target.decision?.path || "unknown").toUpperCase();
    const status = target.status || "fail";
    const http = target.viaMixed?.httpCode || "--";
    const ms = target.viaMixed?.timeTotal ? `${Math.round(target.viaMixed.timeTotal * 1000)}ms` : "--";
    const routeColor = route === "PROXY" ? "blue" : "green";
    lines.push(`${colorize(pad(route, 7), routeColor, color)} ${pad(target.label, 14)} ${colorize(pad(status, 5), statusColor(status), color)} HTTP ${http} ${ms}`);
  }

  const clients = data.proxyDiscovery?.clients || [];
  if (clients.length) {
    lines.push("");
    lines.push(`${colorize("Detected clients", "bold", color)} ${clients.map((client) => client.family).join(", ")}`);
  }

  return lines.join("\n");
}

module.exports = {
  COMMON_PROXY_CANDIDATES,
  buildProxyCandidates,
  detectProxyClients,
  formatCliReport,
  parseProxyServer,
};
