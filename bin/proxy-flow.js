#!/usr/bin/env node

const { runDiagnostics } = require("../src/probe");
const { formatCliReport } = require("../src/discovery");

function parseArgs(argv) {
  const args = [...argv];
  if (args.includes("--help") || args.includes("-h")) {
    return { command: "help", json: false, color: true, interval: 5 };
  }
  const command = args.find((arg) => !arg.startsWith("-")) || "check";
  return {
    command,
    json: args.includes("--json"),
    color: !args.includes("--no-color") && !process.env.NO_COLOR,
    interval: Number(args.find((arg) => arg.startsWith("--interval="))?.split("=")[1] || 5),
  };
}

function usage() {
  return [
    "Proxy Flow",
    "",
    "Usage:",
    "  proxy-flow              Run one proxy route check",
    "  proxy-flow check        Run one proxy route check",
    "  proxy-flow watch        Refresh in the terminal",
    "  proxy-flow web          Start the local dashboard",
    "",
    "Options:",
    "  --json                  Print raw JSON",
    "  --no-color              Disable ANSI colors",
    "  --interval=5            Watch refresh interval in seconds",
    "",
    "Environment:",
    "  PROXY_FLOW_PROXY        Force a proxy URL, e.g. socks5h://127.0.0.1:10808",
    "  V2RAYN_ROOT             Optional v2rayN portable directory",
  ].join("\n");
}

function stringifyJson(value) {
  return JSON.stringify(value, null, 2).replace(/[^\x00-\x7F]/g, (char) => {
    return `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`;
  });
}

async function printCheck(options) {
  const data = await runDiagnostics();
  if (options.json) {
    process.stdout.write(`${stringifyJson(data)}\n`);
    return;
  }
  process.stdout.write(`${formatCliReport(data, { color: options.color })}\n`);
}

async function watch(options) {
  // eslint-disable-next-line no-constant-condition
  while (true) {
    process.stdout.write("\x1b[2J\x1b[H");
    await printCheck(options);
    process.stdout.write(`\nRefreshing every ${options.interval}s. Press Ctrl+C to stop.\n`);
    await new Promise((resolve) => setTimeout(resolve, Math.max(1, options.interval) * 1000));
  }
}

async function main() {
  const options = parseArgs(process.argv.slice(2));

  if (options.command === "help" || options.command === "--help" || options.command === "-h") {
    process.stdout.write(`${usage()}\n`);
    return;
  }

  if (options.command === "web") {
    require("../server");
    return;
  }

  if (options.command === "watch") {
    await watch(options);
    return;
  }

  if (options.command !== "check") {
    process.stderr.write(`Unknown command: ${options.command}\n\n${usage()}\n`);
    process.exitCode = 2;
    return;
  }

  await printCheck(options);
}

main().catch((error) => {
  process.stderr.write(`proxy-flow failed: ${error?.message || error}\n`);
  process.exitCode = 1;
});
