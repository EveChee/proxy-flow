const { execFile } = require("node:child_process");

function execFileSafe(file, args, options = {}) {
  return new Promise((resolve) => {
    execFile(file, args, { timeout: options.timeout || 15000, windowsHide: true, encoding: "utf8" }, (error, stdout, stderr) => {
      resolve({
        ok: !error,
        code: error?.code ?? 0,
        stdout: String(stdout || "").trim(),
        stderr: String(stderr || "").trim(),
        error: error ? String(error.message || error) : "",
      });
    });
  });
}

async function powershell(script, timeout = 12000) {
  const wrapped = `$OutputEncoding=[Text.Encoding]::UTF8; [Console]::OutputEncoding=[Text.Encoding]::UTF8; ${script}`;
  const result = await execFileSafe("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", wrapped], { timeout });
  if (!result.stdout) return result;
  try {
    return { ...result, json: JSON.parse(result.stdout) };
  } catch {
    return result;
  }
}

function normalizeArray(value) {
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}

function parseScutilProxy(output) {
  const values = {};
  for (const line of String(output || "").split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Za-z]+)\s*:\s*(.+?)\s*$/);
    if (match) values[match[1]] = match[2];
  }

  const entries = [];
  if (values.HTTPEnable === "1" && values.HTTPProxy && values.HTTPPort) {
    entries.push(`http=${values.HTTPProxy}:${values.HTTPPort}`);
  }
  if (values.HTTPSEnable === "1" && values.HTTPSProxy && values.HTTPSPort) {
    entries.push(`https=${values.HTTPSProxy}:${values.HTTPSPort}`);
  }
  if (values.SOCKSEnable === "1" && values.SOCKSProxy && values.SOCKSPort) {
    entries.push(`socks=${values.SOCKSProxy}:${values.SOCKSPort}`);
  }

  return {
    enabled: entries.length > 0,
    server: entries.join(";"),
    override: values.ExceptionsList || "",
  };
}

function parsePsProcesses(output) {
  return String(output || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const match = line.match(/^(\d+)\s+(\S+)\s*(.*)$/);
      if (!match) return null;
      const id = Number(match[1]);
      const command = match[2];
      const args = match[3] || "";
      const name = command.split(/[\\/]/).pop();
      return { name, id, path: args || command, title: "" };
    })
    .filter(Boolean);
}

function parseLinuxIpLink(output) {
  return String(output || "")
    .split(/\r?\n/)
    .map((line) => line.match(/^\d+:\s+([^:@]+)[^:]*:\s+<([^>]*)>/))
    .filter(Boolean)
    .filter((match) => /tun|tap|utun|wg|clash|mihomo|sing/i.test(match[1]))
    .map((match) => ({
      name: match[1],
      description: "linux network interface",
      status: match[2].split(",").includes("UP") ? "Up" : "Down",
      linkSpeed: "",
    }));
}

async function getWindowsProcesses() {
  const script = `
    Get-Process -ErrorAction SilentlyContinue |
      Where-Object { $_.ProcessName -match 'v2rayN|xray|v2ray|sing-box|clash|mihomo|shadowsocks|ss-local|surge|quantumult|shadowrocket|stash' } |
      ForEach-Object {
        [pscustomobject]@{
          name=$_.ProcessName
          id=$_.Id
          path=$_.Path
          title=$_.MainWindowTitle
        }
      } | ConvertTo-Json -Compress
  `;
  const result = await powershell(script);
  return normalizeArray(result.json);
}

async function getUnixProcesses() {
  const result = await execFileSafe("ps", ["-axo", "pid=,comm=,args="], { timeout: 12000 });
  if (!result.ok) return [];
  return parsePsProcesses(result.stdout)
    .filter((proc) => /v2ray|xray|sing-box|clash|mihomo|shadowsocks|ss-local|surge|quantumult|shadowrocket|stash/i.test(`${proc.name} ${proc.path}`));
}

async function getProcesses() {
  if (process.platform === "win32") return getWindowsProcesses();
  return getUnixProcesses();
}

async function getWindowsTunAdapters() {
  const script = `
    Get-NetAdapter -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -match 'tun|wintun|sing|v2ray|mihomo|clash' -or $_.InterfaceDescription -match 'tun|wintun|sing|v2ray|mihomo|clash' } |
      ForEach-Object {
        [pscustomobject]@{
          name=$_.Name
          description=$_.InterfaceDescription
          status=$_.Status
          linkSpeed=$_.LinkSpeed
        }
      } | ConvertTo-Json -Compress
  `;
  const result = await powershell(script);
  return normalizeArray(result.json);
}

async function getUnixTunAdapters() {
  if (process.platform === "darwin") {
    const result = await execFileSafe("ifconfig", [], { timeout: 12000 });
    if (!result.ok) return [];
    return String(result.stdout)
      .split(/\n(?=\S)/)
      .map((block) => block.match(/^([^:]+):/))
      .filter(Boolean)
      .filter((match) => /tun|tap|utun|wg|clash|mihomo|sing/i.test(match[1]))
      .map((match) => ({ name: match[1], description: "macOS network interface", status: "Up", linkSpeed: "" }));
  }

  const result = await execFileSafe("ip", ["link"], { timeout: 12000 });
  if (!result.ok) return [];
  return parseLinuxIpLink(result.stdout);
}

async function getTunAdapters() {
  if (process.platform === "win32") return getWindowsTunAdapters();
  return getUnixTunAdapters();
}

async function getSystemProxy() {
  if (process.platform === "win32") {
    const script = `
      $p = Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
      [pscustomobject]@{
        enabled=[bool]$p.ProxyEnable
        server=$p.ProxyServer
        override=$p.ProxyOverride
      } | ConvertTo-Json -Compress
    `;
    const result = await powershell(script);
    return result.json || { enabled: false, server: "", override: "" };
  }

  if (process.platform === "darwin") {
    const result = await execFileSafe("scutil", ["--proxy"], { timeout: 12000 });
    if (result.ok) return parseScutilProxy(result.stdout);
  }

  return {
    enabled: Boolean(process.env.HTTP_PROXY || process.env.HTTPS_PROXY || process.env.ALL_PROXY || process.env.http_proxy || process.env.https_proxy || process.env.all_proxy),
    server: process.env.HTTPS_PROXY || process.env.HTTP_PROXY || process.env.ALL_PROXY || process.env.https_proxy || process.env.http_proxy || process.env.all_proxy || "",
    override: process.env.NO_PROXY || process.env.no_proxy || "",
  };
}

async function isAdmin() {
  if (process.platform === "win32") {
    const script = "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) | ConvertTo-Json -Compress";
    const result = await powershell(script);
    return Boolean(result.json);
  }
  return typeof process.getuid === "function" ? process.getuid() === 0 : false;
}

module.exports = {
  execFileSafe,
  getProcesses,
  getSystemProxy,
  getTunAdapters,
  isAdmin,
  parseLinuxIpLink,
  parsePsProcesses,
  parseScutilProxy,
  powershell,
};
