const els = {
  refreshButton: document.querySelector("#refreshButton"),
  metricRoute: document.querySelector("#metricRoute"),
  metricTun: document.querySelector("#metricTun"),
  metricProxy: document.querySelector("#metricProxy"),
  metricSystem: document.querySelector("#metricSystem"),
  appCount: document.querySelector("#appCount"),
  captureState: document.querySelector("#captureState"),
  routeState: document.querySelector("#routeState"),
  directCount: document.querySelector("#directCount"),
  proxyCount: document.querySelector("#proxyCount"),
  targetGrid: document.querySelector("#targetGrid"),
  processList: document.querySelector("#processList"),
  ruleList: document.querySelector("#ruleList"),
  lastUpdated: document.querySelector("#lastUpdated"),
};

function pathLabel(path) {
  return path === "direct" ? "DIRECT" : "PROXY";
}

function setMetric(el, state, title, detail) {
  el.classList.remove("ok", "warn", "fail");
  el.classList.add(state);
  el.querySelector("strong").textContent = title;
  el.querySelector("small").textContent = detail;
}

function formatMs(seconds) {
  if (!seconds) return "--";
  return `${Math.round(seconds * 1000)} ms`;
}

function renderMetrics(data) {
  setMetric(
    els.metricRoute,
    data.route.expectedRoute ? "ok" : "warn",
    data.route.routeName,
    `默认出站 ${data.runtime.defaultOutboundTag || "--"}`
  );

  const tunState = data.tun.likelyActive ? "ok" : data.tun.configured ? "warn" : "fail";
  const tunTitle = data.tun.likelyActive ? "已接管" : data.tun.configured ? "待授权" : "未开启";
  const tunDetail = data.tun.v2rayNNonAdmin ? "v2rayN 非管理员运行" : `${data.tun.adapters.length} 个 TUN 适配器`;
  setMetric(els.metricTun, tunState, tunTitle, tunDetail);

  const proxyCountry = data.egress.viaMixedProxyCountry || "--";
  setMetric(
    els.metricProxy,
    data.egress.viaMixedProxyOk ? "ok" : "fail",
    proxyCountry,
    data.mixedProxy
  );

  const systemTitle = data.systemProxy.enabled ? "已开启" : "未开启";
  const systemDetail = data.systemProxy.server || "WinINET";
  setMetric(els.metricSystem, data.systemProxy.enabled ? "ok" : "warn", systemTitle, systemDetail);
}

function renderFlow(data) {
  const directCount = data.targets.filter((target) => target.decision.path === "direct").length;
  const proxyCount = data.targets.filter((target) => target.decision.path === "proxy").length;

  els.appCount.textContent = `${data.targets.length}`;
  els.captureState.textContent = data.tun.likelyActive ? "TUN" : "Proxy";
  els.routeState.textContent = data.route.expectedRoute ? "Rule" : "检查";
  els.directCount.textContent = directCount;
  els.proxyCount.textContent = proxyCount;
}

function renderTargets(data) {
  els.targetGrid.innerHTML = data.targets.map((target) => {
    const statusText = target.status === "ok" ? "符合预期" : target.status === "warn" ? "规则偏差" : "连接失败";
    const code = target.viaMixed.httpCode || "--";
    const latency = formatMs(target.viaMixed.timeTotal);
    const route = target.decision.path;
    const source = target.decision.source || "--";
    return `
      <article class="target ${target.status}">
        <div class="target-head">
          <h3>${target.label}</h3>
          <span class="badge ${route}">${pathLabel(route)}</span>
        </div>
        <div class="target-body">
          <div class="target-meta">${target.host}</div>
          <div class="target-status"><span class="dot"></span>${statusText}</div>
          <div class="latency">HTTP ${code} · ${latency}</div>
          <div class="target-meta">${source}</div>
        </div>
      </article>
    `;
  }).join("");
}

function renderProcesses(data) {
  const rows = data.processes.items.length ? data.processes.items : [{ name: "未检测到进程", id: "--", title: "" }];
  els.processList.innerHTML = rows.map((item) => `
    <div class="process-row">
      <strong>${item.name} <span class="muted">#${item.id}</span></strong>
      <small>${item.title || item.path || "--"}</small>
    </div>
  `).join("");
}

function renderRules(data) {
  const rules = data.safeConfig.routing.rules.slice(0, 8);
  els.ruleList.innerHTML = rules.map((rule) => {
    const parts = [
      rule.domain?.length ? rule.domain.join(", ") : "",
      rule.ip?.length ? rule.ip.join(", ") : "",
      rule.port ? `port ${rule.port}` : "",
    ].filter(Boolean).join(" · ");
    return `
      <div class="rule-row">
        <strong>${rule.outboundTag || "--"} <span class="muted">${rule.remarks || ""}</span></strong>
        <small>${parts || "--"}</small>
      </div>
    `;
  }).join("");
}

function render(data) {
  renderMetrics(data);
  renderFlow(data);
  renderTargets(data);
  renderProcesses(data);
  renderRules(data);
  els.lastUpdated.textContent = new Date(data.timestamp).toLocaleString();
}

async function loadStatus() {
  els.refreshButton.disabled = true;
  try {
    const response = await fetch("/api/status", { cache: "no-store" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "status request failed");
    render(data);
  } catch (error) {
    setMetric(els.metricRoute, "fail", "检测失败", String(error.message || error));
  } finally {
    els.refreshButton.disabled = false;
  }
}

els.refreshButton.addEventListener("click", loadStatus);
loadStatus();
