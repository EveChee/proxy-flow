const assert = require("node:assert/strict");
const test = require("node:test");

const {
  classifyTarget,
  inferRoute,
  parseJsonContent,
  parseCurlWriteOut,
  summarizeRuntimeConfig,
  sanitizeConfigForClient,
} = require("../src/probe");

test("classifies common China targets as direct when CN routing exists", () => {
  const config = {
    routing: {
      rules: [
        { outboundTag: "direct", domain: ["geosite:cn"] },
        { outboundTag: "direct", ip: ["geoip:cn"] },
      ],
    },
    outbounds: [{ tag: "proxy" }, { tag: "direct" }],
  };

  assert.equal(classifyTarget("https://www.bilibili.com", config).path, "direct");
  assert.equal(classifyTarget("https://www.qq.com", config).path, "direct");
  assert.equal(classifyTarget("https://www.iqiyi.com", config).path, "direct");
});

test("classifies AI and overseas targets as proxy by default", () => {
  const config = {
    routing: {
      rules: [
        { outboundTag: "direct", domain: ["geosite:cn"] },
        { outboundTag: "direct", ip: ["geoip:cn"] },
      ],
    },
    outbounds: [{ tag: "proxy" }, { tag: "direct" }],
  };

  assert.equal(classifyTarget("https://api.openai.com", config).path, "proxy");
  assert.equal(classifyTarget("https://claude.ai", config).path, "proxy");
  assert.equal(classifyTarget("https://github.com", config).path, "proxy");
});

test("summarizes runtime routing without leaking proxy credentials", () => {
  const config = {
    outbounds: [
      {
        tag: "proxy",
        protocol: "vmess",
        settings: {
          vnext: [
            {
              address: "proxy.example.com",
              users: [{ id: "secret-user-id" }],
            },
          ],
        },
      },
      { tag: "direct", protocol: "freedom" },
    ],
    routing: {
      domainStrategy: "AsIs",
      rules: [
        { outboundTag: "direct", domain: ["geosite:cn"] },
        { outboundTag: "direct", ip: ["geoip:cn"] },
      ],
    },
  };

  const summary = summarizeRuntimeConfig(config);
  const safeConfig = sanitizeConfigForClient(config);
  const serialized = JSON.stringify({ summary, safeConfig });

  assert.equal(summary.defaultOutboundTag, "proxy");
  assert.deepEqual(summary.outboundTags, ["proxy", "direct"]);
  assert.match(serialized, /geosite:cn/);
  assert.doesNotMatch(serialized, /secret-user-id/);
  assert.doesNotMatch(serialized, /proxy\.example\.com/);
});

test("parses JSON files that start with a UTF-8 BOM", () => {
  assert.deepEqual(parseJsonContent("\uFEFF{\"ok\":true}"), { ok: true });
});

test("treats server HTTP responses as reachable route probes", () => {
  assert.equal(parseCurlWriteOut("501|0.120|1.2.3.4").ok, true);
  assert.equal(parseCurlWriteOut("000|0.000|").ok, false);
});

test("infers whitelist route from runtime rules when GUI route id is empty", () => {
  const route = inferRoute(
    { RoutingBasicItem: { RoutingIndexId: "" } },
    {
      defaultOutboundTag: "proxy",
      hasCnDomainRule: true,
      hasCnIpRule: true,
    }
  );

  assert.equal(route.routeName, "Bypass China (runtime rules)");
  assert.equal(route.expectedRoute, true);
});

test("falls back to heuristic split check when no rule-aware config is available", () => {
  const route = inferRoute({}, {
    defaultOutboundTag: "",
    hasCnDomainRule: false,
    hasCnIpRule: false,
  });

  assert.equal(route.routeName, "Heuristic split check");
  assert.equal(route.expectedRoute, true);
});
