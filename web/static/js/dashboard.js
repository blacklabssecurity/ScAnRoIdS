/*
Project: ScAnRoIdS Red Team Orchestrator
Module: web/static/js/dashboard.js
Purpose: Offline viewer updates with persistent filters, sorting, evidence and topology.
*/
"use strict";
const $ = (id) => document.getElementById(id);
const key = "scanroids:" + document.body.dataset.session;
let settings = {
  sort: "ip",
  direction: 1,
  hostSort: "ip",
  hostDirection: 1,
  hostStatus: "",
  hostOs: "",
  hostDistance: "",
  search: "",
  protocol: "",
  portState: "",
  interesting: false,
  page: 0,
  tab: "results",
};
try {
  Object.assign(settings, JSON.parse(localStorage.getItem(key) || "{}"));
} catch (_) {}
let state = null,
  scrollLogs = true,
  cursor = 0;
const pageSize = 25;
function save() {
  try {
    localStorage.setItem(key, JSON.stringify(settings));
  } catch (_) {}
}
function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}
function fileLink(path, label) {
  const link = el("a", label || path);
  link.href = "/files/" + path.split("/").map(encodeURIComponent).join("/");
  return link;
}
async function copy(text) {
  try {
    if (navigator.clipboard && window.isSecureContext)
      await navigator.clipboard.writeText(text);
    else {
      const area = el("textarea", text);
      document.body.append(area);
      area.select();
      if (!document.execCommand("copy")) throw Error("copy");
      area.remove();
    }
    $("copy-feedback").textContent = "Copied to clipboard.";
  } catch (_) {
    $("copy-feedback").textContent =
      "Copy unavailable. Select the command text to copy it.";
  }
}
function showTab(tab) {
  if (
    ![
      "results",
      "hosts",
      "topology",
      "artifacts",
      "history",
      "analysis",
      "zombies",
      "firewalk",
    ].includes(tab)
  )
    tab = "results";
  settings.tab = tab;
  save();
  document
    .querySelectorAll(".tab-content")
    .forEach((n) => (n.hidden = n.id !== tab));
  document
    .querySelectorAll("[data-tab]")
    .forEach((n) => n.classList.toggle("selected", n.dataset.tab === tab));
  if (tab === "topology") loadTopology();
}
function emptyBody(body, columns, message) {
  const tr = el("tr"),
    td = el("td", message, "empty");
  td.colSpan = columns;
  tr.append(td);
  body.replaceChildren(tr);
}
function ipKey(ip) {
  if (!ip.includes(":"))
    return (
      "4:" +
      ip
        .split(".")
        .map((x) => x.padStart(3, "0"))
        .join(".")
    );
  // IPv6 imports may retain a dotted IPv4 tail.
  if (ip.includes(".")) {
    const split = ip.lastIndexOf(":");
    const [a, b, c, d] = ip.slice(split + 1).split(".").map(Number);
    ip = ip.slice(0, split + 1) + ((a << 8) + b).toString(16) + ":" + ((c << 8) + d).toString(16);
  }
  const halves = ip.split("::"),
    left = halves[0] ? halves[0].split(":") : [],
    right = halves[1] ? halves[1].split(":") : [];
  const parts =
    halves.length === 2
      ? [
          ...left,
          ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"),
          ...right,
        ]
      : left;
  return "6:" + parts.map((x) => x.padStart(4, "0")).join(":");
}
function services() {
  if (!state) return;
  const terms = settings.search
    .toLowerCase()
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  const rows = state.results.filter(
    (row) =>
      (!settings.protocol || row.protocol === settings.protocol) &&
      (!settings.portState ||
        (settings.portState === "uncertain"
          ? row.state !== "open"
          : row.state === settings.portState)) &&
      (!settings.interesting || row.is_interesting) &&
      terms.every((term) =>
        [
          row.ip,
          row.os_guess,
          row.port,
          row.service,
          row.product,
          row.version,
          row.protocol,
          row.state,
          row.reason,
        ]
          .join(" ")
          .toLowerCase()
          .includes(term),
      ),
  );
  rows.sort((a, b) => {
    let x = a[settings.sort],
      y = b[settings.sort];
    if (settings.sort === "ip") {
      x = ipKey(x);
      y = ipKey(y);
    }
    const result =
      typeof x === "number"
        ? x - y
        : String(x || "").localeCompare(String(y || ""));
    return (
      settings.direction * result ||
      a.port - b.port ||
      a.protocol.localeCompare(b.protocol)
    );
  });
  settings.page = Math.max(
    0,
    Math.min(
      Number(settings.page) || 0,
      Math.max(0, Math.ceil(rows.length / pageSize) - 1),
    ),
  );
  const body = $("service-rows");
  body.replaceChildren();
  for (const row of rows.slice(
    settings.page * pageSize,
    (settings.page + 1) * pageSize,
  )) {
    const tr = el("tr");
    tr.classList.toggle("interesting", !!row.is_interesting);
    tr.classList.toggle("dc", !!row.is_dc);
    tr.classList.toggle("uncertain", row.state !== "open");
    tr.append(el("td", row.ip), el("td", row.os_guess || "Unknown"));
    const port = el("td", `${row.port}/${row.protocol}`);
    if (row.suggestion) {
      const bolt = el("button", "⚡", "bolt");
      bolt.title = "Copy service-specific Nmap command";
      bolt.setAttribute(
        "aria-label",
        `Copy suggested command for ${row.port}/${row.protocol}`,
      );
      bolt.onclick = () => copy(row.suggestion);
      port.append(bolt);
    }
    const service = el("td", row.service);
    service.append(
      el("small", [row.product, row.version].filter(Boolean).join(" ")),
    );
    const distance = el("td", row.ttl ? String(row.ttl) : "Unknown TTL");
    distance.append(
      el(
        "small",
        row.hops === null ? "Distance unknown" : `${row.hops} measured hops`,
      ),
    );
    const shared = el("td");
    if (row.state === "open")
      shared.append(fileLink("targets/" + row.service_link, "Host list ↗"));
    else shared.append(el("span", "Unconfirmed", "muted"));
    const evidence = el("td"),
      button = el("button", "Inspect");
    button.onclick = () => {
      $("evidence-title").textContent =
        `${row.ip} · ${row.port}/${row.protocol}`;
      let scripts = [];
      try {
        scripts = JSON.parse(row.scripts || "[]");
      } catch (_) {}
      $("evidence-text").textContent = [
        `${row.service} ${row.product || ""} ${row.version || ""}`,
        `State: ${row.state} · Reason: ${row.reason || "not recorded"}`,
        ...scripts.map((s) => `${s.id}\n${s.output}`),
      ].join("\n\n");
      $("evidence-dialog").showModal();
    };
    evidence.append(button);
    tr.append(
      port,
      service,
      el(
        "td",
        row.state,
        row.state === "open" ? "confirmed-state" : "uncertain-state",
      ),
      el("td", row.reason || "—"),
      distance,
      shared,
      evidence,
    );
    body.append(tr);
  }
  if (!rows.length)
    emptyBody(
      body,
      9,
      state.results.length
        ? "No services match these filters."
        : "No open or uncertain port observations yet. Discovery-only hosts appear in Hosts.",
    );
  $("result-total").textContent = `(${rows.length})`;
  $("pagination").textContent =
    `${settings.page + 1} / ${Math.max(1, Math.ceil(rows.length / pageSize))}`;
  $("prev").disabled = settings.page === 0;
  $("next").disabled = (settings.page + 1) * pageSize >= rows.length;
  document
    .querySelectorAll("[data-sort]")
    .forEach((n) =>
      n.parentElement.setAttribute(
        "aria-sort",
        n.dataset.sort === settings.sort
          ? settings.direction === 1
            ? "ascending"
            : "descending"
          : "none",
      ),
    );
  save();
}
function zombieTable(id, rows) {
  const body = $(id);
  body.replaceChildren();
  rows.forEach((row) => {
    const tr = el("tr"),
      evidence = el("td");
    if (row.artifact)
      evidence.append(fileLink(row.artifact, "Raw evidence ↗"));
    else evidence.textContent = "—";
    tr.append(
      el("td", row.ip + ":" + (row.probe_port ?? "?")),
      el("td", row.status),
      el("td", row.classification || "No classification"),
      el("td", row.method),
      el("td", new Date(row.checked).toLocaleString()),
      el("td", row.reason),
      evidence,
    );
    body.append(tr);
  });
  if (!rows.length)
    emptyBody(
      body,
      7,
      "No candidate observations yet. Use Scan 60 in the instructor terminal.",
    );
}
function renderSpecialized(data) {
  zombieTable("zombie-rows", data.zombie_candidates || []);
  zombieTable("zombie-history", data.zombie_history || []);
  const container = $("firewalk-reports");
  const expanded = new Set(
    [...container.querySelectorAll("details[open]")].map(
      (node) => node.dataset.key,
    ),
  );
  container.replaceChildren();
  (data.firewalk_reports || []).forEach((report) => {
    const card = el("article", undefined, "firewalk-card");
    card.append(
      el("h2", report.target + " · " + report.status),
      el("p", report.summary || ""),
      el(
        "p",
        "Gateway focus: " +
          (report.selected_gateway || "Not selected") +
          " · " +
          (report.settings?.protocol || "unknown") +
          " · " +
          new Date(report.started).toLocaleString(),
        "muted small",
      ),
    );
    if (report.gateway_selection)
      card.append(el("p", report.gateway_selection, "muted small"));
    const route = el("details");
    route.dataset.key = report.id + ":route";
    route.open = expanded.has(route.dataset.key);
    route.append(el("summary", "Measured path and probe settings"));
    const settings = report.settings || {};
    route.append(
      el(
        "p",
        "TCP: " +
          (settings.tcp_ports || []).join(", ") +
          " · UDP: " +
          (settings.udp_ports || []).join(", "),
      ),
    );
    route.append(
      el(
        "p",
        "Max eligible ports: " +
          settings.max_ports +
          " · Retries: " +
          settings.retries +
          " · Parallel: " +
          settings.parallel +
          " · Timeouts: " +
          settings.probe_ms +
          "/" +
          settings.recv_ms +
          " ms",
      ),
    );
    (report.final_trace || report.trace || []).forEach((hop) =>
      route.append(
        el(
          "p",
          "Hop " +
            hop.ttl +
            ": " +
            (hop.ip || "Unknown") +
            (hop.rtt ? " · " + hop.rtt + " ms" : ""),
        ),
      ),
    );
    (report.artifacts || []).forEach((path) =>
      route.append(fileLink(path, "Nmap XML evidence ↗")),
    );
    card.append(route);
    (report.warnings || []).forEach((w) => card.append(el("p", w, "error")));
    const table = el("table"),
      head = el("thead"),
      tr = el("tr");
    ["Hop", "Gateway", "Protocol", "Inferred blocked ports"].forEach((label) =>
      tr.append(el("th", label)),
    );
    head.append(tr);
    table.append(head);
    const body = el("tbody");
    (report.rows || []).forEach((row) => {
      const tr = el("tr");
      if (row.host === report.selected_gateway) tr.className = "dc";
      tr.append(
        el("td", String(row.hop)),
        el("td", row.host),
        el("td", row.protocol),
        el(
          "td",
          row.ports.slice(0, 50).join(", ") +
            (row.ports.length > 50
              ? " … (" + row.ports.length + " ports)"
              : ""),
        ),
      );
      body.append(tr);
    });
    if (!(report.rows || []).length)
      emptyBody(
        body,
        4,
        "No blocking-point rows. See the status and prerequisite explanation above.",
      );
    table.append(body);
    const wrap = el("div", undefined, "table-wrap");
    wrap.append(table);
    card.append(wrap);
    const raw = el("details");
    raw.dataset.key = report.id + ":raw";
    raw.open = expanded.has(raw.dataset.key);
    raw.append(el("summary", "Raw Nmap Firewalk output"));
    raw.append(el("pre", report.raw_output || "No Firewalk script output."));
    card.append(raw);
    if (report.artifact)
      card.append(fileLink(report.artifact, "Download structured report ↗"));

    container.append(card);
  });
  if (!(data.firewalk_reports || []).length)
    container.append(
      el(
        "p",
        "No Firewalk exercises yet. Use Scan 61 in the instructor terminal.",
        "muted",
      ),
    );
}
function renderHosts(hosts) {
  const body = $("host-rows");
  const sort = settings.hostSort;
  const direction = settings.hostDirection;
  const matchesEvidence = (filter, known) => !filter || (filter === "known") === known;
  const rows = hosts.filter((host) =>
    (!settings.hostStatus || (host.state || "unknown") === settings.hostStatus) &&
    matchesEvidence(settings.hostOs, Boolean(host.os && host.os !== "Unknown")) &&
    matchesEvidence(settings.hostDistance, host.hops != null)
  ).map((host) => {
    let hostnames = "";
    try {
      hostnames = JSON.parse(host.hostnames).join(", ");
    } catch (_) {}
    return { ...host, hostnames };
  });
  rows.sort((a, b) => {
    const x = sort === "ip" ? ipKey(a.ip) : a[sort];
    const y = sort === "ip" ? ipKey(b.ip) : b[sort];
    if (x == null && y != null) return 1;
    if (y == null && x != null) return -1;
    const cmp = sort === "hops"
      ? (x ?? 0) - (y ?? 0)
      : String(x ?? "").localeCompare(String(y ?? ""));
    return direction * cmp || ipKey(a.ip).localeCompare(ipKey(b.ip));
  });
  body.replaceChildren();
  for (const host of rows) {
    const tr = el("tr");
    tr.append(
      el("td", host.ip),
      el("td", host.state),
      el("td", host.os || "Unknown"),
      el("td", host.hostnames || "—"),
      el("td", host.hops === null ? "Unknown" : `${host.hops} hops`),
    );
    body.append(tr);
  }
  if (!rows.length) emptyBody(body, 5, hosts.length ? "No hosts match the filters." : "No hosts recorded yet.");
  document.querySelectorAll("[data-host-sort]").forEach((button) => {
    const cell = button.closest("th");
    if (button.dataset.hostSort === sort)
      cell.setAttribute("aria-sort", direction === 1 ? "ascending" : "descending");
    else cell.removeAttribute("aria-sort");
  });
}
document.querySelectorAll("[data-host-sort]").forEach((button) => {
  button.addEventListener("click", () => {
    const sort = button.dataset.hostSort;
    settings.hostDirection = settings.hostSort === sort ? -settings.hostDirection : 1;
    settings.hostSort = sort;
    save();
    if (state) renderHosts(state.hosts);
  });
});
for (const [id, field] of [
  ["host-status", "hostStatus"],
  ["host-os", "hostOs"],
  ["host-distance", "hostDistance"],
]) {
  const filter = $(id);
  filter.value = settings[field];
  filter.addEventListener("change", () => {
    settings[field] = filter.value;
    save();
    if (state) renderHosts(state.hosts);
  });
}
function render(data) {
  state = data;
  const meta = data.meta;
  $("connection").textContent = "● Viewer connected";
  $("activity").textContent = data.active
    ? "● Scan / tool running"
    : data.jobs.length
      ? "● Scan idle / finished"
      : "● Ready";
  $("activity").className =
    "activity " +
    (data.active ? "running" : data.jobs.length ? "finished" : "");
  $("host-count").textContent = data.hosts.filter(
    (h) => h.state === "up",
  ).length;
  $("service-count").textContent = data.confirmed_open;
  $("uncertain-count").textContent = data.uncertain;
  renderAnalysis(data.analysis);
  const counts = new Map();
  data.results
    .filter((r) => r.state === "open")
    .forEach((r) => counts.set(r.ip, (counts.get(r.ip) || 0) + 1));
  $("juicy").textContent =
    [...counts].sort((a, b) => b[1] - a[1])[0]?.[0] || "—";
  $("phase").textContent = meta.scan_phase;
  $("scan-label").textContent = meta.scan_label || "";
  $("scan-label").hidden = !meta.scan_label;
  $("status").textContent = meta.status;
  $("operator").textContent = meta.operator;
  $("started").textContent = new Date(meta.start_time).toLocaleString();
  $("command").textContent = meta.nmap_syntax;
  services();
  renderSpecialized(data);
  renderHosts(data.hosts);
  renderArtifacts(data.artifacts);
  const jobs = $("job-rows");
  jobs.replaceChildren();
  data.jobs.forEach((job) => {
    const tr = el("tr"),
      link = el("td");
    const evidence = el("a", "Run evidence ↗");
    evidence.href = "/evidence/" + encodeURIComponent(job.id);
    link.append(evidence);
    tr.append(
      el("td", new Date(job.started).toLocaleString()),
      el("td", `${job.tool} / ${job.phase}`),
      el("td", job.status),
      el("td", job.returncode === null ? "—" : String(job.returncode)),
      link,
    );
    jobs.append(tr);
  });
  if (!data.jobs.length)
    emptyBody(jobs, 5, "No tool executions in this session.");
  $("import-list").replaceChildren(
    ...data.imports.map((i) =>
      el(
        "p",
        `${i.source} · ${new Date(i.imported).toLocaleString()} · ${i.digest.slice(0, 12)}`,
        "small muted",
      ),
    ),
  );
}
let artifacts = [];
function artifactType(path) {
  return path.match(/\.[^./]+$/)?.[0].toLowerCase() || "";
}
function renderArtifacts(files) {
  artifacts = files;
  const select = $("artifact-type");
  const selected = select.value;
  const types = [...new Set(files.map((f) => artifactType(f.path)))].filter(Boolean).sort();
  select.replaceChildren(new Option("All types", ""), ...types.map((type) => new Option(type, type)));
  select.value = types.includes(selected) ? selected : "";
  const list = $("artifact-list");
  list.replaceChildren();
  const visible = files.filter((f) => !select.value || artifactType(f.path) === select.value);
  visible.forEach((f) => {
    const div = el("div", undefined, "file-row");
    div.append(fileLink(f.path), el("span", `${(f.size / 1024).toFixed(1)} KB`, "muted small"));
    list.append(div);
  });
  if (!visible.length) list.append(el("p", "No artifacts yet.", "muted"));
}
$("artifact-type").addEventListener("change", () => renderArtifacts(artifacts));
async function refresh() {
  try {
    const response = await fetch("/api/state");
    if (response.status === 401) {
      location.href = "/login";
      return;
    }
    if (!response.ok) throw Error(response.status);
    render(await response.json());
  } catch (_) {
    $("connection").textContent = "● Connection lost — retrying";
    $("activity").textContent = "● Process status unavailable";
    $("activity").className = "activity";
  }
}
async function loadTopology() {
  try {
    const response = await fetch("/api/topology");
    if (!response.ok) throw Error("topology");
    const data = await response.json(),
      view = $("topology-view");
    view.replaceChildren();
    if (!data.nodes.length) {
      view.append(el("p", "No route or target observations yet.", "muted"));
      return;
    }
    const linkedAddresses = new Set(data.edges.flatMap((edge) => [edge.source, edge.target]));
    const linked = data.nodes.filter((node) => linkedAddresses.has(node.id));
    const unlinked = data.nodes.filter((node) => !linkedAddresses.has(node.id));
    if (!linked.length) {
      view.append(el("p", "No measured route links in this session.", "muted"));
    }
    if (linked.length) renderTopologyGraph(view, linked, data.edges);
    if (data.routes?.length) renderRecordedRoutes(view, data.routes);
    if (unlinked.length) {
      view.append(el("h3", "Hosts without measured route links"));
      const list = el("ul", undefined, "topology-hosts");
      for (const node of unlinked.sort((a, b) => ipKey(a.id).localeCompare(ipKey(b.id)))) {
        const entry = el("li");
        const distance = node.hops === null ? "No measured distance" : `Hop ${node.hops}`;
        entry.append(el("strong", node.id), el("small", distance, "muted"));
        list.append(entry);
      }
      view.append(list);
    }
  } catch (_) {
    $("topology-view").replaceChildren(
      el("p", "Topology unavailable. Use Refresh topology to retry.", "muted"),
    );
  }
}
function renderRecordedRoutes(view, routes) {
  view.append(el("h3", "Recorded scanner routes"));
  view.append(el("p", "Dashed connectors show the scanner’s recorded next hop. Target paths beyond it require traceroute evidence.", "muted"));
  for (const route of routes) {
    const card = el("details", undefined, "topology-route");
    card.append(el("summary", `${route.sampled ? "Subnet sample" : "Host route"} · ${route.scope} · ${route.targets.length} live target${route.targets.length === 1 ? "" : "s"}`));
    const path = el("div", undefined, "topology-route-path");
    path.append(el("strong", `Scanner ${route.source}`));
    if (route.gateway) path.append(el("strong", `Gateway ${route.gateway}`));
    else path.append(el("span", "On-link route", "muted"));
    card.append(path);
    if (route.interface) card.append(el("p", `Interface ${route.interface}`, "small muted"));
    const targets = el("ul", undefined, "topology-hosts");
    for (const target of route.targets) targets.append(el("li", target));
    card.append(
      el("p", route.sampled ? "Live hosts in the sampled subnet" : "Live target", "muted"),
      targets,
      el("p", `Recorded ${new Date(route.recorded_at).toLocaleString()}`, "small muted"),
      fileLink(route.artifact, "Capture report ↗"),
    );
    view.append(card);
  }
}
function renderTopologyGraph(view, nodes, edges) {
  const groups = new Map();
  nodes.forEach((n) => {
    const layer = n.hops === null ? "unknown" : n.hops;
    if (!groups.has(layer)) groups.set(layer, []);
    groups.get(layer).push(n);
  });
  const layers = [...groups.keys()].sort((a, b) =>
      a === "unknown" ? 1 : b === "unknown" ? -1 : a - b,
    ),
    positions = new Map();
  const width = Math.max(
      800,
      ...[...groups.values()].map((v) => v.length * 180 + 160),
    ),
    height = layers.length * 110 + 70;
  const ns = "http://www.w3.org/2000/svg",
    svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("width", width);
  svg.setAttribute("height", height);
  svg.setAttribute("role", "img");
  svg.setAttribute(
    "aria-label",
    "Measured traceroute hops and discovered targets",
  );
  layers.forEach((layer, i) => {
    const label = document.createElementNS(ns, "text");
    label.setAttribute("x", "15");
    label.setAttribute("y", String(60 + i * 110));
    label.textContent = layer === "unknown" ? "No distance" : `Hop ${layer}`;
    svg.append(label);
    groups
      .get(layer)
      .forEach((n, j) =>
        positions.set(n.id, { x: 160 + j * 180, y: 55 + i * 110 }),
      );
  });
  edges.forEach((edge) => {
    const a = positions.get(edge.source),
      b = positions.get(edge.target);
    if (!a || !b) return;
    const line = document.createElementNS(ns, "line");
    line.setAttribute("x1", a.x);
    line.setAttribute("y1", a.y);
    line.setAttribute("x2", b.x);
    line.setAttribute("y2", b.y);
    svg.append(line);
  });
  nodes.forEach((n) => {
    const p = positions.get(n.id),
      circle = document.createElementNS(ns, "circle");
    circle.setAttribute("cx", p.x);
    circle.setAttribute("cy", p.y);
    circle.setAttribute("r", "8");
    circle.setAttribute("class", n.kind);
    const title = document.createElementNS(ns, "title");
    title.textContent = `${n.id} · ${n.os}`;
    circle.append(title);
    svg.append(circle);
    const label = document.createElementNS(ns, "text");
    label.setAttribute("x", p.x - 48);
    label.setAttribute("y", p.y + 27);
    label.textContent = n.id;
    svg.append(label);
  });
  const scroll = el("div", undefined, "topology-scroll");
  scroll.tabIndex = 0;
  scroll.setAttribute("role", "region");
  scroll.setAttribute("aria-label", "Scrollable traceroute topology");
  scroll.append(svg);
  view.append(scroll);
}
$("search").value = settings.search;
$("protocol").value = settings.protocol;
$("port-state").value = settings.portState || "";
$("port-state").onchange = (e) => {
  settings.portState = e.target.value;
  settings.page = 0;
  services();
};
$("interesting").checked = settings.interesting;
$("search").oninput = (e) => {
  settings.search = e.target.value;
  settings.page = 0;
  services();
};
$("protocol").onchange = (e) => {
  settings.protocol = e.target.value;
  settings.page = 0;
  services();
};
$("interesting").onchange = (e) => {
  settings.interesting = e.target.checked;
  settings.page = 0;
  services();
};
document.querySelectorAll("[data-sort]").forEach(
  (n) =>
    (n.onclick = () => {
      settings.direction =
        settings.sort === n.dataset.sort ? -settings.direction : 1;
      settings.sort = n.dataset.sort;
      services();
    }),
);
document
  .querySelectorAll("[data-tab]")
  .forEach((n) => (n.onclick = () => showTab(n.dataset.tab)));
$("prev").onclick = () => {
  settings.page--;
  services();
};
$("next").onclick = () => {
  settings.page++;
  services();
};
$("copy-command").onclick = () => copy($("command").textContent);
$("close-evidence").onclick = () => $("evidence-dialog").close();
$("refresh-topology").onclick = loadTopology;
$("pause-log").onclick = () => {
  scrollLogs = !scrollLogs;
  $("pause-log").textContent = scrollLogs ? "Pause scroll" : "Resume scroll";
};
let analysisSignature = "";
function renderAnalysis(health) {
  if (!health) return;
  const signature = JSON.stringify(health);
  if (signature === analysisSignature) return;
  analysisSignature = signature;
  const ready = health.tshark === "ready";
  $("analysis-status").textContent = ready
    ? "Tshark analysis is available on the instructor host."
    : "Tshark analysis unavailable: " +
      health.detail +
      " Live dumpcap capture is independent. Repair the plugin/library installation before using Tshark filters.";
  const recipes = [];
  if (health.capinfos)
    recipes.push(["Capture summary", "capinfos '<capture>'"]);
  if (health.tcpdump)
    recipes.push([
      "Packet preview without Tshark plugins",
      "tcpdump -nn -r '<capture>' -c 200",
    ]);
  if (ready)
    recipes.push(
      ["Protocol hierarchy", "tshark -r '<capture>' -n -q -z io,phs"],
      ["IP conversations", "tshark -r '<capture>' -n -q -z conv,ip"],
      [
        "DNS questions",
        "tshark -r '<capture>' -n -Y dns.qry.name -T fields -e frame.time -e ip.src -e dns.qry.name",
      ],
      [
        "HTTP requests",
        "tshark -r '<capture>' -n -Y http.request -T fields -e ip.src -e http.host -e http.request.method -e http.request.uri",
      ],
      [
        "TLS handshakes / SNI",
        "tshark -r '<capture>' -n -Y tls.handshake -T fields -e ip.dst -e tls.handshake.type -e tls.handshake.extensions_server_name",
      ],
      ["SMB / RPC", "tshark -r '<capture>' -n -Y 'smb || smb2 || dcerpc'"],
      [
        "ARP discovery",
        "tshark -r '<capture>' -n -Y arp -T fields -e arp.src.proto_ipv4 -e arp.src.hw_mac",
      ],
    );
  const container = $("analysis-recipes");
  container.replaceChildren();
  recipes.forEach(([title, command]) => {
    const div = el("div", undefined, "recipe"),
      button = el("button", "Copy");
    button.onclick = () => copy(command);
    div.append(el("h2", title), el("pre", command), button);
    container.append(div);
  });
}
let source;
let lastSignal = 0;
const streamStatus = $("stream-status");
function openEventStream() {
  lastSignal = Date.now();
  source = new EventSource(`/api/events?after=${cursor}`);
  source.onopen = streamAlive;
  source.addEventListener("heartbeat", streamAlive);
  source.onerror = () => {
    streamStatus.textContent = "Live output reconnecting…";
  };
  source.onmessage = (message) => {
    streamAlive();
    const record = JSON.parse(message.data);
    if (record.id <= cursor) return;
    const logs = $("logs");
    const previous = cursor ? logs.textContent : "";
    cursor = record.id;
    $("last-event").textContent = `Last terminal output: ${new Date(record.timestamp).toLocaleTimeString()}`;
    const text = record.message.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "");
    logs.textContent = (previous + text + (text.endsWith("\n") ? "" : "\n")).slice(-100000);
    if (scrollLogs) logs.scrollTop = logs.scrollHeight;
  };
}
function streamAlive() {
  lastSignal = Date.now();
  streamStatus.textContent = "Live output connected";
}
openEventStream();
setInterval(() => {
  if (Date.now() - lastSignal < 8000) return;
  streamStatus.textContent = "Live output stalled — reconnecting…";
  source.close();
  openEventStream();
}, 2000);
showTab(settings.tab);
refresh();
setInterval(refresh, 3000);
/* INPUT: Authenticated state/event APIs. OUTPUT: Persistent, viewing-only dashboard updates. */
