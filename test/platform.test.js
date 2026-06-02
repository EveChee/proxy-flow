const assert = require("node:assert/strict");
const test = require("node:test");

const {
  parseLinuxIpLink,
  parsePsProcesses,
  parseScutilProxy,
} = require("../src/platform");

test("parses macOS scutil proxy output into system proxy settings", () => {
  const proxy = parseScutilProxy(`
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : 127.0.0.1
}
`);

  assert.equal(proxy.enabled, true);
  assert.equal(proxy.server, "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891");
});

test("parses ps output on macOS/Linux and finds common proxy clients", () => {
  const processes = parsePsProcesses(`
  101 v2rayN.exe D:\\tools\\v2rayN\\v2rayN.exe
  202 clash-verge /Applications/Clash Verge.app/Contents/MacOS/clash-verge
  303 sing-box /usr/local/bin/sing-box run -c config.json
`);

  assert.deepEqual(processes.map((item) => item.name), ["v2rayN.exe", "clash-verge", "sing-box"]);
  assert.equal(processes[1].id, 202);
});

test("parses Linux TUN-like adapters from ip link output", () => {
  const adapters = parseLinuxIpLink(`
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000
9: tun0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 9000 qdisc fq_codel state UNKNOWN mode DEFAULT group default qlen 500
`);

  assert.deepEqual(adapters, [
    { name: "tun0", description: "linux network interface", status: "Up", linkSpeed: "" },
  ]);
});
