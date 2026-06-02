const assert = require("node:assert/strict");
const test = require("node:test");

const {
  buildProxyCandidates,
  detectProxyClients,
  formatCliReport,
  parseProxyServer,
} = require("../src/discovery");

test("parses plain and WinINET protocol-specific proxy server values", () => {
  assert.deepEqual(parseProxyServer("127.0.0.1:10808"), [
    { url: "http://127.0.0.1:10808", source: "system-proxy" },
    { url: "socks5h://127.0.0.1:10808", source: "system-proxy" },
  ]);

  assert.deepEqual(parseProxyServer("http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891"), [
    { url: "http://127.0.0.1:7890", source: "system-proxy:http" },
    { url: "http://127.0.0.1:7890", source: "system-proxy:https" },
    { url: "socks5h://127.0.0.1:7891", source: "system-proxy:socks" },
  ]);
});

test("builds zero-config proxy candidates from env, system proxy, and common ports", () => {
  const candidates = buildProxyCandidates({
    env: { HTTPS_PROXY: "http://127.0.0.1:7890", ALL_PROXY: "socks5h://127.0.0.1:1080" },
    systemProxy: { enabled: true, server: "127.0.0.1:10808" },
    includeCommonPorts: true,
  });

  const urls = candidates.map((candidate) => candidate.url);
  assert.equal(urls[0], "http://127.0.0.1:7890");
  assert(urls.includes("socks5h://127.0.0.1:1080"));
  assert(urls.includes("http://127.0.0.1:10808"));
  assert(urls.includes("http://127.0.0.1:7890"));
  assert.equal(new Set(urls).size, urls.length);
});

test("detects common proxy clients from running process names", () => {
  const clients = detectProxyClients([
    { name: "v2rayN" },
    { name: "clash-verge" },
    { name: "Shadowsocks" },
    { name: "sing-box" },
  ]);

  assert.deepEqual(clients.map((client) => client.family), ["v2rayN", "Clash/Mihomo", "Shadowsocks", "sing-box"]);
});

test("formats a useful terminal report for successful and missing proxy states", () => {
  const okReport = formatCliReport({
    route: { routeName: "Bypass China (runtime rules)", expectedRoute: true },
    tun: { likelyActive: false, v2rayNNonAdmin: true },
    egress: { viaMixedProxyCountry: "NL", noProxyCountry: "CN" },
    proxyDiscovery: {
      best: { url: "socks5h://127.0.0.1:10808", country: "NL", ok: true },
      candidates: [{ url: "socks5h://127.0.0.1:10808", ok: true }],
      clients: [{ family: "v2rayN", name: "v2rayN" }],
    },
    targets: [
      { label: "OpenAI API", decision: { path: "proxy" }, status: "ok", viaMixed: { httpCode: 421, timeTotal: 0.5 } },
      { label: "Bilibili", decision: { path: "direct" }, status: "ok", viaMixed: { httpCode: 200, timeTotal: 0.1 } },
    ],
  }, { color: false });

  assert.match(okReport, /Proxy Flow/);
  assert.match(okReport, /PROXY\s+OpenAI API\s+ok/);
  assert.match(okReport, /DIRECT\s+Bilibili\s+ok/);
  assert.match(okReport, /TUN\s+WARN/);

  const missingReport = formatCliReport({
    route: { routeName: "Unknown", expectedRoute: false },
    tun: { likelyActive: false, v2rayNNonAdmin: false },
    egress: { viaMixedProxyCountry: "", noProxyCountry: "CN" },
    proxyDiscovery: { best: null, candidates: [], clients: [] },
    targets: [],
  }, { color: false });

  assert.match(missingReport, /No local proxy was detected/);
});
