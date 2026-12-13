"use strict";

const byId = (id) => document.getElementById(id);
const make = (tag, text, style) => {
  const el = document.createElement(tag);
  if (text !== undefined && text !== null) el.textContent = String(text);
  if (style) el.className = style;
  return el;
};
const svgEl = (tag, attrs = {}) => {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, val] of Object.entries(attrs)) {
    if (val !== undefined && val !== null) el.setAttribute(key, String(val));
  }
  return el;
};
const short = (id) => String(id || "").split(":").at(-1);
const links = Object.fromEntries(Array.from(byId("nav").querySelectorAll("a")).map((a) => [a.hash.slice(1), a]));
const titles = {
  repository: "Repository scanner",
  analysis: "Scan output",
  history: "Scan history",
  graph: "Knowledge graph",
  scenario: "Scenario workbench",
  prevent: "Preventive change assurance",
  portfolio: "Defensive options",
  admission: "Evidence admission",
  analyst: "Analyst query",
  engineering: "Engineering ledger",
  profile: "Profile & integrations",
};

let catalogue;
let generation = 0;
let signedInUser = null;
let authMode = "login";
let repositoryAnalysis = null;
let repositoryRunId = 0;
let activeScanTimer = null;

function clearScanTimer() {
  if (activeScanTimer !== null) {
    clearInterval(activeScanTimer);
    activeScanTimer = null;
  }
}

function badge(value) {
  const t = String(value || "No result");
  const color = /^(?:Affected|\d+\s+AFFECTED|BLOCK|REVIEW_REQUIRED|PARTIAL)/i.test(t)
    ? "review"
    : /^(?:Needs review|INSUFFICIENT|HELD|CONFLICT|NO_FEASIBLE|SEMANTIC_REVIEW|STALE|OFFLINE|UNAVAILABLE|REVIEW|UNRESOLVED)/i.test(t)
      ? "uncertain"
      : /^(?:No matching advisory|NO KNOWN OSV|PASS|SUPPORTED_UNDER_POLICY|MITIGATED|RETIRED|ADMITTED|READY|COMPLETE|RESOLVED)/i.test(t)
        ? "supported"
        : "neutral";
  return make("span", t, "status-pill " + color);
}

function panel(title, ...children) {
  const el = make("article", null, "panel");
  if (title) el.append(make("h2", title));
  el.append(...children.filter(Boolean));
  return el;
}

function details(title, data, startOpen = false) {
  const el = make("details");
  el.open = startOpen;
  el.append(make("summary", title), make("pre", JSON.stringify(data, null, 2)));
  return el;
}

function table(cols, rows) {
  const box = make("div", null, "table-wrap");
  const t = make("table");
  const header = make("tr");
  for (const col of cols) {
    const heading = make("th", col);
    heading.scope = "col";
    header.append(heading);
  }
  const head = make("thead");
  const body = make("tbody");
  head.append(header);
  for (const row of rows) {
    const tr = make("tr");
    for (const value of row) {
      const cell = make("td");
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value ?? "";
      tr.append(cell);
    }
    body.append(tr);
  }
  t.append(head, body);
  box.append(t);
  return box;
}

function field(text, node) {
  const label = make("label", text);
  label.append(node);
  return label;
}

function select(options) {
  const el = make("select");
  for (const [value, text] of options) {
    const option = make("option", text);
    option.value = value;
    el.append(option);
  }
  return el;
}

function buttons(text, run, style = "liquid-button") {
  const el = make("button", text, style);
  el.type = "button";
  el.onclick = async () => {
    el.disabled = true;
    try {
      await run();
    } catch (e) {
      byId("status").textContent = e.message;
    } finally {
      el.disabled = false;
    }
  };
  return el;
}

function stat(label, value, foot = "", tone = "") {
  const el = make("article", null, "kpi-card" + (tone ? " " + tone : ""));
  el.append(make("div", label, "kpi-label"), make("div", String(value), "kpi-value"));
  if (foot) el.append(make("div", foot, "kpi-foot"));
  return el;
}

async function fetchJSON(path, body) {
  const res = await fetch(
    path,
    body === undefined
      ? undefined
      : {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }
  );
  const result = await res.json();
  if (!res.ok || result.error) throw new Error(result.message || result.error || "Request failed");
  return result;
}

const current = () => Number(byId("cutoff").value);
const request = (action, extra = {}, cutoff = current()) => fetchJSON("/api/run", { action, cutoff, ...extra });
async function core(action, extra, cutoff) {
  const wire = await request(action, extra, cutoff);
  if (wire.response.error) throw new Error(wire.response.message || wire.response.error);
  return wire.response;
}
const viewName = () => (location.hash.slice(1) in titles ? location.hash.slice(1) : "repository");
const mainId = "synthetic:veritas:nexus-combined-main";
const assuranceChange = "synthetic:veritas:nexus-simulate-removing-shared-review";

function safeLink(label, href, style = "") {
  try {
    const u = new URL(href);
    if (u.protocol !== "https:") return make("span", label);
    const a = make("a", label, style);
    a.href = u.href;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    return a;
  } catch {
    return make("span", label);
  }
}

function copyPill(displayText, fullValue) {
  const btn = make("button", displayText, "mono-pill");
  btn.type = "button";
  btn.title = "Click to copy: " + fullValue;
  btn.onclick = async () => {
    try {
      await navigator.clipboard.writeText(fullValue);
      btn.textContent = "Copied ✓";
      setTimeout(() => {
        btn.textContent = displayText;
      }, 1400);
    } catch {
      btn.textContent = fullValue.slice(0, 12);
    }
  };
  return btn;
}

async function startRepositoryAssessment(repositoryUrl) {
  if (repositoryAnalysis?.status === "running") {
    if (location.hash !== "#analysis") location.hash = "#analysis";
    return;
  }
  const runId = ++repositoryRunId;
  repositoryAnalysis = {
    id: runId,
    url: repositoryUrl,
    status: "running",
    startedAt: Date.now(),
    report: null,
    error: null,
  };
  if (location.hash !== "#analysis") location.hash = "#analysis";
  else render();
  try {
    const report = await request("repository_assessment", { repository_url: repositoryUrl });
    if (repositoryAnalysis?.id !== runId) return;
    repositoryAnalysis = {
      ...repositoryAnalysis,
      status: "complete",
      report,
      finishedAt: Date.now(),
      error: null,
    };
  } catch (error) {
    if (repositoryAnalysis?.id !== runId) return;
    repositoryAnalysis = {
      ...repositoryAnalysis,
      status: "failed",
      error: error.message,
      finishedAt: Date.now(),
      report: null,
    };
  }
  if (viewName() === "analysis") render();
}

function buildScannerRadarSVG() {
  const svg = svgEl("svg", { viewBox: "0 0 140 140", role: "presentation" });
  svg.append(
    svgEl("circle", { cx: 70, cy: 70, r: 62, fill: "rgba(10, 9, 7, 0.85)", stroke: "rgba(196, 163, 90, 0.34)", "stroke-width": 1.2 }),
    svgEl("circle", { cx: 70, cy: 70, r: 42, fill: "none", stroke: "rgba(196, 163, 90, 0.22)", "stroke-dasharray": "4 4" }),
    svgEl("circle", { cx: 70, cy: 70, r: 22, fill: "none", stroke: "rgba(212, 185, 120, 0.35)" }),
    svgEl("line", { x1: 8, y1: 70, x2: 132, y2: 70, stroke: "rgba(196, 163, 90, 0.2)" }),
    svgEl("line", { x1: 70, y1: 8, x2: 70, y2: 132, stroke: "rgba(196, 163, 90, 0.2)" })
  );
  const sweep = svgEl("g", { class: "scanner-sweep" });
  sweep.append(
    svgEl("path", { d: "M70 70 L70 8 A62 62 0 0 1 124 39 Z", fill: "rgba(196, 163, 90, 0.2)" }),
    svgEl("line", { x1: 70, y1: 70, x2: 70, y2: 8, stroke: "#d4b978", "stroke-width": 2 })
  );
  svg.append(
    sweep,
    svgEl("circle", { cx: 70, cy: 70, r: 4.5, fill: "#d4b978" }),
    svgEl("circle", { cx: 96, cy: 44, r: 3.2, fill: "#c99a49", class: "node" }),
    svgEl("circle", { cx: 46, cy: 92, r: 3.2, fill: "#7fb68d", class: "node" })
  );
  return svg;
}

function analysisRunView() {
  clearScanTimer();
  const state = repositoryAnalysis;
  if (!state) {
    const link = make("a", "Open repository scanner ↗", "liquid-button button-link");
    link.href = "#repository";
    return [
      panel(
        "No active repository scan",
        make("p", "Enter any public GitHub repository URL in the scanner to launch a commit-pinned SBOM, OSV, source heuristic, and Neo4j graph analysis."),
        link
      ),
    ];
  }

  const repoLine = make("p", state.url, "analysis-url");
  if (state.status === "running") {
    const radar = make("div", null, "scanner-radar");
    radar.append(buildScannerRadarSVG());

    const timerEl = make("span", "Elapsed: 0.0s", "scanner-timer");
    const header = make("div", null, "scanner-header");
    header.append(make("strong", "ACTIVE REPOSITORY SCAN // ZERO-CLONE SANDBOX"), timerEl);

    const stepDefs = [
      "01 // Resolving immutable HEAD commit via Git read protocol",
      "02 // Streaming bounded commit-pinned ZIP archive",
      "03 // Parsing manifests, lockfiles & sanitized CBOM",
      "04 // Batch-querying OSV exact-version advisory feed",
      "05 // Running prioritized heuristic source audit",
      "06 // Validating ontology & persisting Neo4j graph",
    ];
    const stepsWrap = make("div", null, "scanner-steps");
    const stepNodes = stepDefs.map((label, idx) => {
      const node = make("div", label, "scanner-step" + (idx === 0 ? " is-active" : ""));
      stepsWrap.append(node);
      return node;
    });

    const meta = make("div", null, "scanner-meta");
    meta.append(header, stepsWrap);

    const hud = make("div", null, "scanner-hud");
    hud.setAttribute("role", "status");
    hud.setAttribute("aria-live", "polite");
    hud.setAttribute("aria-busy", "true");
    hud.append(radar, meta);

    activeScanTimer = setInterval(() => {
      if (!document.body.contains(timerEl) || repositoryAnalysis?.id !== state.id || repositoryAnalysis?.status !== "running") {
        clearScanTimer();
        return;
      }
      const sec = (Date.now() - state.startedAt) / 1000;
      timerEl.textContent = "Elapsed: " + sec.toFixed(1) + "s";
      const activeIdx = Math.min(stepNodes.length - 1, Math.floor(sec / 1.4));
      stepNodes.forEach((node, idx) => {
        node.classList.toggle("is-done", idx < activeIdx);
        node.classList.toggle("is-active", idx === activeIdx);
      });
    }, 200);

    return [panel("Scanning repository", repoLine, hud, make("p", "AION is analyzing the repository without cloning or executing any code. Results appear automatically once verification completes."))];
  }

  if (state.status === "failed") {
    const actions = make("div", null, "inline-actions");
    const retry = buttons("Retry scan", () => startRepositoryAssessment(state.url));
    const back = make("a", "Scan another URL", "cyber-ghost-button");
    back.href = "#repository";
    actions.append(retry, back);
    return [
      panel(
        "Scan could not complete",
        repoLine,
        make("p", state.error, "analysis-error"),
        make("p", "Ensure the repository exists, is set to Public on GitHub, and uses a valid URL like https://github.com/owner/project."),
        actions
      ),
    ];
  }

  return repositoryResultSections(state.report);
}

const LANG_COLORS = ["#c4a35a", "#d4b978", "#7fb68d", "#c99a49", "#9a8251", "#d97772", "#a792bd", "#8a9f87"];

function buildLanguageVisual(detectedLanguages) {
  const entries = Object.entries(detectedLanguages || {}).sort((a, b) => b[1] - a[1]);
  if (!entries.length) return make("p", "No recognized source or config files detected.");
  const total = entries.reduce((sum, [, count]) => sum + count, 0) || 1;
  const wrap = make("div");
  const track = make("div", null, "lang-bar-track");
  const legend = make("div", null, "lang-legend");
  entries.forEach(([lang, count], idx) => {
    const color = LANG_COLORS[idx % LANG_COLORS.length];
    const pct = Math.max(1, Math.round((count / total) * 100));
    const seg = make("div", null, "lang-bar-segment");
    seg.style.width = ((count / total) * 100).toFixed(2) + "%";
    seg.style.backgroundColor = color;
    seg.title = `${lang}: ${count} files (${pct}%)`;
    track.append(seg);

    const chip = make("span", null, "lang-chip");
    const swatch = make("span", null, "lang-swatch");
    swatch.style.backgroundColor = color;
    chip.append(swatch, document.createTextNode(`${lang} · ${count} (${pct}%)`));
    legend.append(chip);
  });
  wrap.append(track, legend);
  return wrap;
}

function renderGraphFigureCanvas(pickedNodes, connectedEdges, layerMeta, affectedPkgLabels = new Set()) {
  const typePalette = {
    Repository: "#d4b978",
    Assessment: "#c4a35a",
    ManifestSnapshot: "#b59b6d",
    Dependency: "#7fb68d",
    DependencyOccurrence: "#8fa88b",
    AdvisoryQuery: "#9c8759",
    AdvisoryRevision: "#d97772",
    Advisory: "#d97772",
    Evidence: "#c99a49",
    SourceFileSnapshot: "#948c7a",
    SourceReviewSignal: "#c99a49",
    CryptographicAsset: "#b89cc8",
    Core: "#d4b978",
    Decision: "#c99a49",
    Guardrail: "#7fb68d",
    Claim: "#b59b6d",
  };

  const stage = make("div", null, "kg-stage");
  const canvasWrap = make("div", null, "kg-canvas-wrap");
  const inspector = make("aside", null, "kg-inspector");
  const inspTitle = make("h3", "Graph Node Inspector");
  const inspBody = make("div");
  inspBody.append(make("p", "Click any box in the figure to highlight its connected graph paths and inspect its Neo4j/ontology attributes."));
  inspector.append(inspTitle, inspBody);

  if (!pickedNodes.length) {
    canvasWrap.append(make("p", "No nodes match this filter view."));
    stage.append(canvasWrap, inspector);
    return stage;
  }

  // Group into active ordered columns
  const colsMap = new Map();
  for (const n of pickedNodes) {
    const colIdx = layerMeta.getCol(n);
    if (!colsMap.has(colIdx)) colsMap.set(colIdx, []);
    colsMap.get(colIdx).push(n);
  }
  const activeCols = Array.from(colsMap.keys()).sort((a, b) => a - b);
  const maxRows = Math.max(1, ...activeCols.map((c) => colsMap.get(c).length));

  const nodeW = 166;
  const nodeH = 40;
  const colGap = 72;
  const padX = 28;
  const padTop = 44;
  const rowStep = 56;
  const width = Math.max(780, padX * 2 + activeCols.length * nodeW + Math.max(0, activeCols.length - 1) * colGap);
  const height = Math.max(360, padTop + maxRows * rowStep + 26);

  const svg = svgEl("svg", {
    viewBox: `0 0 ${width} ${height}`,
    class: "kg-svg",
    role: "img",
    "aria-label": "Interactive connected knowledge graph figure",
  });

  const defs = svgEl("defs");
  const makeMarker = (id, color) => {
    const m = svgEl("marker", { id, viewBox: "0 0 10 10", refX: 8.5, refY: 5, markerWidth: 6, markerHeight: 6, orient: "auto-start-reverse" });
    m.append(svgEl("path", { d: "M 0 1.5 L 9 5 L 0 8.5 z", fill: color }));
    return m;
  };
  defs.append(
    makeMarker("kg-arrow-gold", "rgba(196, 163, 90, 0.72)"),
    makeMarker("kg-arrow-alert", "rgba(217, 119, 114, 0.85)"),
    makeMarker("kg-arrow-bright", "#d4b978")
  );
  svg.append(defs);

  const pos = new Map();
  activeCols.forEach((colKey, idx) => {
    const colNodes = colsMap.get(colKey);
    const x = padX + idx * (nodeW + colGap);
    const colTitle = layerMeta.colTitle(colKey);
    const headerTxt = svgEl("text", { x: (x + nodeW / 2).toFixed(1), y: 22, "text-anchor": "middle", class: "kg-col-title" });
    headerTxt.textContent = colTitle;
    svg.append(headerTxt);

    const spanH = (colNodes.length - 1) * rowStep + nodeH;
    const startY = padTop + Math.max(0, ((maxRows - 1) * rowStep + nodeH - spanH) / 2);
    colNodes.forEach((n, rIdx) => {
      const y = startY + rIdx * rowStep;
      pos.set(n.id, { x, y, cx: x + nodeW / 2, cy: y + nodeH / 2, col: idx });
    });
  });

  const nodeById = new Map(pickedNodes.map((n) => [n.id, n]));
  const edgeEls = [];
  const nodeGroups = new Map();

  for (const edge of connectedEdges) {
    const a = pos.get(edge.source);
    const b = pos.get(edge.target);
    if (!a || !b) continue;
    const forward = a.col <= b.col;
    const x1 = forward ? a.x + nodeW : a.x;
    const y1 = a.cy;
    const x2 = forward ? b.x : b.x + nodeW;
    const y2 = b.cy;
    const dx = Math.max(36, Math.abs(x2 - x1) * 0.45);
    const c1x = forward ? x1 + dx : x1 - dx;
    const c2x = forward ? x2 - dx : x2 + dx;
    const d = `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${c1x.toFixed(1)} ${y1.toFixed(1)}, ${c2x.toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;

    const isAlert = edge.relation === "returnsAdvisory" || edge.relation === "supportedBy";
    const isSignal = edge.relation === "flagsSourceSignal";
    const path = svgEl("path", {
      d,
      class: "kg-edge-path" + (isAlert ? " is-alert" : isSignal ? " is-signal" : ""),
      "marker-end": isAlert ? "url(#kg-arrow-alert)" : "url(#kg-arrow-gold)",
    });
    const title = svgEl("title");
    const srcLabel = nodeById.get(edge.source)?.label || edge.source;
    const dstLabel = nodeById.get(edge.target)?.label || edge.target;
    title.textContent = `${srcLabel} —[${edge.relation}]→ ${dstLabel}`;
    path.append(title);

    const mx = (x1 + x2) / 2;
    const my = (y1 + y2) / 2 - 4;
    const lbl = svgEl("text", { x: mx.toFixed(1), y: my.toFixed(1), "text-anchor": "middle", class: "kg-edge-label" });
    lbl.textContent = edge.relation.replace(/^assesses/, "assesses ").slice(0, 18);

    svg.append(path, lbl);
    edgeEls.push({ edge, path, lbl, isAlert });
  }

  let selectedId = null;
  for (const node of pickedNodes) {
    const p = pos.get(node.id);
    const isAffectedDep = node.type === "Dependency" && affectedPkgLabels.has(node.label);
    const isAlertNode = isAffectedDep || node.type === "Advisory" || node.type === "AdvisoryRevision";
    const fill = isAffectedDep ? "#d97772" : typePalette[node.type] || "#c4a35a";

    const g = svgEl("g", {
      class: "kg-node-group" + (isAlertNode ? " is-alert" : ""),
      tabindex: "0",
      role: "button",
      "aria-label": `${node.type}: ${node.label}`,
    });
    const titleEl = svgEl("title");
    titleEl.textContent = `${node.type}: ${node.label}`;

    const box = svgEl("rect", {
      x: p.x.toFixed(1),
      y: p.y.toFixed(1),
      width: nodeW,
      height: nodeH,
      rx: 8,
      class: "kg-node-box",
    });
    const dot = svgEl("circle", {
      cx: (p.x + 13).toFixed(1),
      cy: (p.y + nodeH / 2).toFixed(1),
      r: 4.5,
      fill,
    });
    const txt = svgEl("text", {
      x: (p.x + 24).toFixed(1),
      y: (p.y + 17).toFixed(1),
      class: "kg-node-label",
    });
    const rawLabel = String(node.label || node.id);
    txt.textContent = rawLabel.length > 18 ? rawLabel.slice(0, 17) + "…" : rawLabel;

    const sub = svgEl("text", {
      x: (p.x + 24).toFixed(1),
      y: (p.y + 30).toFixed(1),
      class: "kg-node-sub",
    });
    sub.textContent = isAffectedDep ? "AFFECTED" : String(node.type || "Node").slice(0, 21);

    g.append(titleEl, box, dot, txt, sub);
    nodeGroups.set(node.id, g);

    const selectNode = () => {
      selectedId = node.id;
      const neighbors = new Set([node.id]);
      for (const item of edgeEls) {
        const hit = item.edge.source === node.id || item.edge.target === node.id;
        if (hit) {
          neighbors.add(item.edge.source);
          neighbors.add(item.edge.target);
        }
        item.path.classList.toggle("is-highlighted", hit);
        item.path.classList.toggle("is-dimmed", !hit);
        item.lbl.classList.toggle("is-highlighted", hit);
        item.lbl.classList.toggle("is-dimmed", !hit);
        if (hit) item.path.setAttribute("marker-end", "url(#kg-arrow-bright)");
        else item.path.setAttribute("marker-end", item.isAlert ? "url(#kg-arrow-alert)" : "url(#kg-arrow-gold)");
      }
      for (const [id, ng] of nodeGroups.entries()) {
        ng.classList.toggle("is-selected", id === selectedId);
        ng.classList.toggle("is-dimmed", !neighbors.has(id));
      }

      const relBox = make("div", null, "kg-rel-list");
      const linked = connectedEdges.filter((e) => e.source === node.id || e.target === node.id);
      for (const e of linked.slice(0, 14)) {
        const otherId = e.source === node.id ? e.target : e.source;
        const other = nodeById.get(otherId)?.label || otherId;
        const dir = e.source === node.id ? `→ [${e.relation}] → ${other}` : `← [${e.relation}] ← ${other}`;
        relBox.append(make("div", dir, "kg-rel-item"));
      }
      inspBody.replaceChildren(
        badge(isAffectedDep ? "Affected " + node.type : node.type),
        make("h4", node.label || node.id),
        make("div", node.id, "mono-pill"),
        linked.length ? make("strong", `Connected relationships (${linked.length})`) : null,
        linked.length ? relBox : null,
        make("pre", JSON.stringify(node.properties || {}, null, 2))
      );
    };

    g.addEventListener("click", selectNode);
    g.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        selectNode();
      }
    });
    svg.append(g);
  }

  const legend = make("div", null, "kg-legend");
  for (const [label, color] of [
    ["Repository / Assessment", "#d4b978"],
    ["Manifest / File", "#b59b6d"],
    ["Clean Dependency", "#7fb68d"],
    ["Affected / Advisory", "#d97772"],
    ["Source Signal / Evidence", "#c99a49"],
    ["Crypto Asset", "#b89cc8"],
  ]) {
    const item = make("span", null, "kg-legend-item");
    const dot = make("span", null, "kg-legend-dot");
    dot.style.backgroundColor = color;
    item.append(dot, document.createTextNode(label));
    legend.append(item);
  }

  canvasWrap.append(svg, legend);
  stage.append(canvasWrap, inspector);
  return stage;
}

function buildKnowledgeGraphWidget(kg, findings) {
  const nodes = kg?.nodes || [];
  const edges = kg?.edges || [];
  if (!nodes.length) return make("p", "No knowledge graph nodes returned.");

  const affectedPkgLabels = new Set(
    (findings || []).filter((f) => f.assessment === "Affected").map((f) => `${f.package} ${f.version}`)
  );
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const outMap = new Map();
  for (const e of edges) {
    if (!outMap.has(e.source)) outMap.set(e.source, []);
    outMap.get(e.source).push(e);
  }

  const layerOrder = {
    Repository: 0,
    Assessment: 0,
    ManifestSnapshot: 1,
    SourceFileSnapshot: 1,
    Dependency: 2,
    CryptographicAsset: 2,
    SourceReviewSignal: 2,
    AdvisoryQuery: 3,
    AdvisoryRevision: 4,
    Advisory: 4,
    Evidence: 5,
  };
  const colTitles = {
    0: "01 // ROOT SNAPSHOT",
    1: "02 // FILES & MANIFESTS",
    2: "03 // DEPS & SIGNALS",
    3: "04 // OSV QUERIES",
    4: "05 // ADVISORIES",
    5: "06 // EVIDENCE",
  };

  const selectConnectedSubgraph = (mode) => {
    const pickedIds = new Set();
    const add = (id) => {
      if (byId.has(id)) pickedIds.add(id);
    };
    const roots = nodes.filter((n) => n.type === "Repository" || n.type === "Assessment");
    roots.forEach((n) => add(n.id));

    if (mode === "all" || mode === "vulns") {
      nodes.filter((n) => n.type === "ManifestSnapshot").slice(0, 4).forEach((n) => add(n.id));
      const deps = nodes
        .filter((n) => n.type === "Dependency")
        .sort((a, b) => (affectedPkgLabels.has(b.label) ? 1 : 0) - (affectedPkgLabels.has(a.label) ? 1 : 0));
      const chosenDeps = mode === "vulns" ? deps.filter((d) => affectedPkgLabels.has(d.label)).slice(0, 8) : deps.slice(0, 7);
      for (const dep of chosenDeps) {
        add(dep.id);
        for (const e1 of outMap.get(dep.id) || []) {
          add(e1.target); // AdvisoryQuery
          for (const e2 of outMap.get(e1.target) || []) {
            add(e2.target); // AdvisoryRevision
            for (const e3 of outMap.get(e2.target) || []) {
              if (e3.relation === "revisionOf" || (mode === "vulns" && e3.relation === "supportedBy")) {
                add(e3.target); // Advisory / Evidence
              }
            }
          }
        }
      }
      if (mode === "all") {
        nodes.filter((n) => n.type === "CryptographicAsset").slice(0, 4).forEach((n) => add(n.id));
      }
    }

    if (mode === "all" || mode === "signals") {
      const filesWithSignals = nodes.filter(
        (n) => n.type === "SourceFileSnapshot" && (outMap.get(n.id) || []).some((e) => e.relation === "flagsSourceSignal")
      );
      const fileLimit = mode === "signals" ? 7 : 4;
      const sigPerFile = mode === "signals" ? 3 : 2;
      for (const sf of filesWithSignals.slice(0, fileLimit)) {
        add(sf.id);
        let count = 0;
        for (const e of outMap.get(sf.id) || []) {
          if (e.relation === "flagsSourceSignal" && count < sigPerFile) {
            add(e.target);
            count++;
          }
        }
      }
    }

    const pickedNodes = Array.from(pickedIds).map((id) => byId.get(id));
    const connectedEdges = edges.filter((e) => pickedIds.has(e.source) && pickedIds.has(e.target) && e.relation !== "identifiesOccurrence");
    return renderGraphFigureCanvas(
      pickedNodes,
      connectedEdges,
      { getCol: (n) => layerOrder[n.type] ?? 2, colTitle: (c) => colTitles[c] || "GRAPH LAYER" },
      affectedPkgLabels
    );
  };

  const wrap = make("div");
  const filterRow = make("div", null, "filter-bar");
  const stageSlot = make("div");
  const modes = [
    ["all", "Connected Overview"],
    ["vulns", "Vulnerability & OSV Chains"],
    ["signals", "Source Audit Signal Chains"],
  ];
  const btns = [];
  modes.forEach(([mode, label], idx) => {
    const btn = make("button", label, "chip-button" + (idx === 0 ? " active" : ""));
    btn.type = "button";
    btn.onclick = () => {
      btns.forEach((b) => b.classList.toggle("active", b === btn));
      stageSlot.replaceChildren(selectConnectedSubgraph(mode));
    };
    btns.push(btn);
    filterRow.append(btn);
  });
  stageSlot.replaceChildren(selectConnectedSubgraph("all"));
  wrap.append(filterRow, stageSlot);
  return wrap;
}

function buildGenericProjectionFigure(rawNodes, rawEdges) {
  const byId = new Map();
  for (const n of rawNodes || []) {
    const id = n.record_id || n.id;
    const display = short(id || n.key || n.label || "Node");
    byId.set(id, {
      id,
      type: n.kind || n.type || "Record",
      label: display,
      properties: n,
    });
  }
  const pickedIds = new Set();
  const edges = [];
  for (const e of rawEdges || []) {
    if (!byId.has(e.source) || !byId.has(e.target)) continue;
    if (pickedIds.size >= 26 && (!pickedIds.has(e.source) || !pickedIds.has(e.target))) continue;
    pickedIds.add(e.source);
    pickedIds.add(e.target);
    edges.push(e);
    if (edges.length >= 36) break;
  }
  if (!pickedIds.size) {
    for (const id of Array.from(byId.keys()).slice(0, 16)) pickedIds.add(id);
  }
  const nodes = Array.from(pickedIds).map((id) => byId.get(id));

  // Assign layered columns via BFS depth from source nodes
  const inDegree = new Map(nodes.map((n) => [n.id, 0]));
  const adj = new Map(nodes.map((n) => [n.id, []]));
  for (const e of edges) {
    inDegree.set(e.target, (inDegree.get(e.target) || 0) + 1);
    adj.get(e.source)?.push(e.target);
  }
  const depth = new Map();
  const queue = nodes.filter((n) => (inDegree.get(n.id) || 0) === 0).map((n) => n.id);
  if (!queue.length && nodes.length) queue.push(nodes[0].id);
  queue.forEach((id) => depth.set(id, 0));
  while (queue.length) {
    const cur = queue.shift();
    const d = depth.get(cur) || 0;
    for (const nxt of adj.get(cur) || []) {
      if (!depth.has(nxt) && d < 5) {
        depth.set(nxt, d + 1);
        queue.push(nxt);
      }
    }
  }
  return renderGraphFigureCanvas(nodes, edges, {
    getCol: (n) => depth.get(n.id) ?? 1,
    colTitle: (c) => `LAYER 0${c + 1}`,
  });
}

function repositoryResultSections(r) {
  const dependenciesAssessed =
    r.dependencies_assessed === true ||
    (r.dependencies_assessed == null && Boolean((r.manifests || []).length) && r.analysis_status !== "INCOMPLETE_NO_SUPPORTED_MANIFESTS");

  const affectedCount = r.counts?.Affected ?? 0;
  const needsReviewCount = r.counts?.["Needs review"] ?? 0;
  const cleanCount = r.counts?.["No matching advisory"] ?? 0;
  const sourceReview = r.source_review || {};
  const signals = sourceReview.signals || [];
  const kg = r.knowledge_graph || { nodes: [], edges: [], counts: { nodes: 0, edges: 0 } };

  // 1. Executive Header + Verdict Banner
  const commitSha = r.repository?.commit_sha || "";
  const headerMeta = make("div", null, "finding-meta-row");
  headerMeta.append(
    badge(
      !dependenciesAssessed
        ? "PARTIAL · SOURCE AUDIT ONLY"
        : affectedCount > 0
          ? `${affectedCount} AFFECTED PACKAGE(S)`
          : "NO KNOWN OSV ADVISORIES"
    ),
    make("span", "Branch: " + (r.repository?.default_branch || "HEAD"), "mono-pill"),
    commitSha ? copyPill("Commit: " + commitSha.slice(0, 12), commitSha) : null,
    make("span", "Assessed: " + (r.repository?.assessed_at || "unknown"), "mono-pill")
  );

  const headerActions = make("div", null, "inline-actions");
  const newScanLink = make("a", "Scan another repository ↗", "liquid-button");
  newScanLink.href = "#repository";
  const downloadBtn = make("button", "Export JSON report ↓", "cyber-ghost-button");
  downloadBtn.type = "button";
  downloadBtn.onclick = () => {
    const blob = new Blob([JSON.stringify(r, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${(r.repository?.full_name || "aion-report").replaceAll("/", "-")}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  headerActions.append(newScanLink, downloadBtn);

  const header = make("article", null, "panel panel-hero");
  header.append(
    make("p", "VERIFIED READ-ONLY SNAPSHOT", "eyebrow"),
    make("h2", r.repository?.full_name || "Repository scan result"),
    headerMeta,
    make("p", r.coverage || "Assessment completed without cloning or executing repository code."),
    headerActions
  );

  // Optional warnings banner
  const warningsBlock =
    r.warnings && r.warnings.length
      ? make("div", "Scan notes: " + r.warnings.join(" · "), "warning-banner")
      : null;

  // 2. KPI Telemetry Grid
  const kpiGrid = make("section", null, "kpi-grid");
  kpiGrid.append(
    stat(
      "Affected releases",
      dependenciesAssessed ? affectedCount : "—",
      dependenciesAssessed ? (affectedCount > 0 ? "Requires remediation review" : "Zero OSV matches") : "No dependency manifest",
      dependenciesAssessed ? (affectedCount > 0 ? "is-danger" : "is-ok") : "is-warn"
    ),
    stat(
      "Exact releases queried",
      dependenciesAssessed ? (r.dependencies_examined ?? 0) : "0",
      `${r.dependency_occurrences ?? 0} total occurrences (${cleanCount} clean, ${needsReviewCount} review)`
    ),
    stat(
      "Source review signals",
      signals.length,
      `${sourceReview.files_scanned ?? 0} of ${sourceReview.eligible_files_in_repository ?? 0} files scanned`,
      signals.length > 0 ? "is-warn" : ""
    ),
    stat(
      "Detected languages",
      Object.keys(sourceReview.detected_languages || {}).length,
      Object.keys(sourceReview.detected_languages || {}).slice(0, 3).join(", ") || "None detected"
    ),
    stat(
      "Knowledge graph",
      kg.counts?.nodes ?? kg.nodes?.length ?? 0,
      `${kg.counts?.edges ?? kg.edges?.length ?? 0} edges · ${kg.backend || "Validated"}`,
      "is-ok"
    ),
    stat(
      "CBOM crypto assets",
      dependenciesAssessed ? (r.crypto_summary?.assets_inventoried ?? 0) : "—",
      `${r.crypto_summary?.sensitive_fields_omitted ?? 0} sensitive fields sanitized`
    )
  );

  // 3. Findings Cards (Affected first!) + Searchable Clean Dependencies Table
  const sortedFindings = [...(r.findings || [])].sort((a, b) => {
    const rank = { Affected: 0, "Needs review": 1, "No matching advisory": 2 };
    return (rank[a.assessment] ?? 3) - (rank[b.assessment] ?? 3);
  });
  const priorityFindings = sortedFindings.filter((f) => f.assessment !== "No matching advisory");
  const cleanFindings = sortedFindings.filter((f) => f.assessment === "No matching advisory");

  const priorityCards = make("div", null, "finding-grid");
  for (const f of priorityFindings) {
    const card = make(
      "article",
      null,
      "finding-card " + (f.assessment === "Affected" ? "is-affected" : "is-review")
    );
    const top = make("div", null, "finding-top");
    top.append(
      make("h3", `${f.package || "Dependency"} ${f.version || ""}`, "finding-title"),
      badge(f.assessment)
    );
    const metaRow = make("div", null, "finding-meta-row");
    const fixedVersions = Array.from(
      new Set((f.advisories || []).flatMap((a) => a.fixed_versions || []))
    );
    metaRow.append(
      make("span", f.ecosystem || "Package", "mono-pill"),
      make("span", `Occurrences: ${f.occurrence_count ?? 1}`, "mono-pill"),
      make("span", `Manifests: ${(f.manifests || []).join(", ") || "—"}`, "mono-pill")
    );
    if (fixedVersions.length) {
      metaRow.append(make("span", "Fix candidate: " + fixedVersions.join(", "), "fix-pill"));
    }
    card.append(top, metaRow, make("p", f.why || ""), make("p", "Recommendation: " + (f.recommendation || "")));

    for (const a of f.advisories || []) {
      const adv = make("section", null, "advisory-entry");
      adv.append(make("h4", `${a.id || "Advisory"} · ${a.title || ""}`));
      if (a.details) adv.append(make("p", a.details.slice(0, 600) + (a.details.length > 600 ? "…" : "")));
      if (a.affected_ranges?.length) adv.append(make("p", "Affected range: " + a.affected_ranges.join("; ")));
      if (a.fixed_versions?.length) adv.append(make("p", "Fixed in: " + a.fixed_versions.join(", ")));
      const linksRow = make("div", null, "inline-actions");
      if (a.record_url) linksRow.append(safeLink("Open OSV record ↗", a.record_url, "chip-button"));
      for (const refUrl of (a.references || []).slice(0, 3)) {
        linksRow.append(safeLink(refUrl, refUrl));
      }
      adv.append(linksRow);
      card.append(adv);
    }
    priorityCards.append(card);
  }

  const cleanTableWrap = make("div");
  let cleanPanelContent = null;
  if (cleanFindings.length) {
    const cleanFilter = make("input", null, "search-input");
    cleanFilter.placeholder = "Filter clean dependencies…";
    const renderClean = (q = "") => {
      const term = q.trim().toLowerCase();
      const rows = cleanFindings
        .filter((f) => !term || `${f.package} ${f.ecosystem} ${(f.manifests || []).join(" ")}`.toLowerCase().includes(term))
        .map((f) => [
          `${f.ecosystem || ""} · ${f.package || ""} ${f.version || ""}`,
          badge(f.assessment),
          f.occurrence_count ?? 0,
          (f.manifests || []).join(", ") || "—",
        ]);
      cleanTableWrap.replaceChildren(table(["Package release", "Status", "Occurrences", "Manifests"], rows));
    };
    cleanFilter.addEventListener("input", () => renderClean(cleanFilter.value));
    renderClean();
    const cleanSection = make("div");
    cleanSection.append(make("h3", `Clean exact-version checks (${cleanFindings.length})`), cleanFilter, cleanTableWrap);
    cleanPanelContent = cleanSection;
  }

  const vulnSection = panel(
    "Vulnerability & dependency findings",
    !dependenciesAssessed
      ? make("p", "No supported dependency manifest was found in this repository. Supported formats: requirements*.txt, pyproject.toml, poetry.lock, uv.lock, Pipfile.lock, package.json, package-lock.json, yarn.lock, pnpm-lock.yaml, SPDX JSON, CycloneDX JSON.")
      : priorityFindings.length
        ? make("p", `${priorityFindings.length} package release(s) matched OSV advisories or require review.`)
        : make("p", "Zero OSV advisories matched the exact package versions found in supported manifests. (Remember: a missing advisory match or unpinned range is not a guarantee of safety.)"),
    priorityFindings.length ? priorityCards : null,
    cleanPanelContent
  );

  // 4. LLM / Deterministic Remediation Brief
  const llm = r.llm || {};
  const llmHeader = make("div", null, "finding-meta-row");
  llmHeader.append(
    make("span", `MODEL: ${llm.model || "Local"}`, "mono-pill"),
    badge(llm.status || "OFFLINE")
  );
  const llmNodes = [
    llmHeader,
    make("p", llm.overview || llm.explanation || "No remediation overview generated."),
    make("p", llm.role || "OSV supplies fixed-version candidates; AION never edits repository files automatically."),
  ];
  for (const item of llm.items || []) {
    const proposal = make("section", null, "suggestion-entry");
    proposal.append(
      make("h3", `${item.package || "Package"} ${item.version || ""}`),
      make("p", "Suggestion: " + item.suggestion),
      make("p", "Rationale: " + item.why),
      make("p", "Advisories: " + ((item.advisory_ids || []).join(", ") || "—"))
    );
    if ((item.target_versions || []).length) {
      const fixChips = make("div", null, "finding-meta-row");
      for (const tv of item.target_versions) {
        fixChips.append(make("span", `${tv.advisory_id}: ${(tv.versions || []).join(", ")}`, "fix-pill"));
      }
      proposal.append(fixChips);
    }
    proposal.append(...(item.review_steps || []).map((step, i) => make("p", `${i + 1}. ${step}`)));
    llmNodes.push(proposal);
  }
  const llmSection = panel("Review-only remediation brief", ...llmNodes);

  // 5. Source Review & Language Telemetry
  const categories = Array.from(new Set(signals.map((s) => s.category || "Review")));
  const signalTableHolder = make("div");
  const filterRow = make("div", null, "filter-bar");
  let activeCategory = "ALL";
  let signalSearch = "";
  const renderSignals = () => {
    const filtered = signals.filter((s) => {
      const catOk = activeCategory === "ALL" || (s.category || "Review") === activeCategory;
      const textOk = !signalSearch || `${s.path} ${s.title} ${s.rule_id} ${s.rationale}`.toLowerCase().includes(signalSearch);
      return catOk && textOk;
    });
    if (!filtered.length) {
      signalTableHolder.replaceChildren(make("p", "No source review signals match the current filter."));
      return;
    }
    signalTableHolder.replaceChildren(
      table(
        ["Location", "Category", "Potential signal", "Reviewer guidance", "Status"],
        filtered.map((s) => [
          make("span", `${s.path}:${s.line_number}`, "mono-pill"),
          badge(s.category || "Review"),
          s.title,
          s.rationale,
          badge("REVIEW"),
        ])
      )
    );
  };
  if (signals.length) {
    const allChip = make("button", `All (${signals.length})`, "chip-button active");
    allChip.type = "button";
    const chipButtons = [allChip];
    allChip.onclick = () => {
      activeCategory = "ALL";
      chipButtons.forEach((b) => b.classList.toggle("active", b === allChip));
      renderSignals();
    };
    filterRow.append(allChip);
    for (const cat of categories) {
      const count = signals.filter((s) => (s.category || "Review") === cat).length;
      const btn = make("button", `${cat} (${count})`, "chip-button");
      btn.type = "button";
      btn.onclick = () => {
        activeCategory = cat;
        chipButtons.forEach((b) => b.classList.toggle("active", b === btn));
        renderSignals();
      };
      chipButtons.push(btn);
      filterRow.append(btn);
    }
    const qInput = make("input", null, "search-input");
    qInput.placeholder = "Filter by file path or rule…";
    qInput.addEventListener("input", () => {
      signalSearch = qInput.value.trim().toLowerCase();
      renderSignals();
    });
    filterRow.append(qInput);
  }
  renderSignals();

  const sourceFileRows = (sourceReview.files || []).map((file) => [
    file.path,
    file.language,
    file.line_count,
    file.git_blob_sha ? file.git_blob_sha.slice(0, 12) : "—",
    file.sha256 ? file.sha256.slice(0, 16) + "…" : "—",
  ]);
  const sourceFilesDisclosure = make("details");
  sourceFilesDisclosure.open = false;
  sourceFilesDisclosure.append(
    make("summary", `Sampled source files inspected (${sourceFileRows.length})`),
    table(["File path", "Language", "Lines", "Git blob", "SHA-256"], sourceFileRows)
  );

  const sourceReviewSection = panel(
    "Source code review & language inventory",
    make("p", sourceReview.coverage || "Language-agnostic heuristic review over prioritized source files."),
    make("p", `${sourceReview.files_scanned ?? 0} text files reviewed out of ${sourceReview.eligible_files_in_repository ?? 0} eligible files (${sourceReview.bytes_scanned ?? 0} bytes read).`),
    buildLanguageVisual(sourceReview.detected_languages),
    signals.length ? filterRow : null,
    signalTableHolder,
    sourceFilesDisclosure
  );

  // 6. Interactive Knowledge Graph Section
  const labelById = new Map((kg.nodes || []).map((n) => [n.id, n.label]));
  const graphEdgesTable = details(
    `Graph relationships table (${(kg.edges || []).length} edges)`,
    (kg.edges || []).slice(0, 200).map((e) => ({
      source: labelById.get(e.source) || e.source,
      relation: e.relation,
      target: labelById.get(e.target) || e.target,
    })),
    false
  );
  const graphSection = panel(
    "Ontology-verified knowledge graph",
    make("p", `${kg.counts?.nodes ?? kg.nodes?.length ?? 0} nodes · ${kg.counts?.edges ?? kg.edges?.length ?? 0} relationships · Backend: ${kg.backend || "Validated"}`),
    buildKnowledgeGraphWidget(kg, r.findings),
    graphEdgesTable,
    details("Full ontology & Neo4j JSON payload", kg, false)
  );

  // 7. Occurrences, Manifests, CBOM & Raw JSON
  const occurrenceRows = (r.occurrences || []).slice(0, 300).map((o) => [
    o.manifest,
    `${o.ecosystem} · ${o.package}${o.version ? " " + o.version : ""}`,
    o.direct ? "Direct" : "Transitive",
    o.resolution_status,
    badge(o.assessment),
  ]);
  const occurrencesSection = panel(
    "Dependency occurrences & manifest provenance",
    make("p", `Showing ${occurrenceRows.length} of ${(r.occurrences || []).length} dependency occurrence(s) · ${(r.unresolved || []).length} unresolved/unpinned occurrence(s).`),
    occurrenceRows.length ? table(["Manifest", "Package", "Kind", "Resolution", "Assessment"], occurrenceRows) : make("p", "No dependency occurrences recorded."),
    table(
      ["Manifest", "Format", "Git blob", "SHA-256", "Bytes", "Occurrences"],
      (r.manifests || []).map((m) => [m.path, m.format, (m.git_blob_sha || "—").slice(0, 12), (m.sha256 || "—").slice(0, 16) + "…", m.bytes, m.occurrence_count])
    ),
    details("Unresolved occurrences & parser warnings", { unresolved: r.unresolved || [], manifests: r.manifests || [] }, false)
  );

  const cryptoRows = (r.crypto_assets || []).map((a) => [a.asset_type, a.label, a.manifest, JSON.stringify(a.properties)]);
  const cbomSection = panel(
    "CBOM cryptographic inventory",
    make("p", r.crypto_summary?.message || "Sanitized cryptographic inventory without raw key bytes or safety verdict."),
    cryptoRows.length ? table(["Asset type", "Asset", "Manifest", "Sanitized properties"], cryptoRows) : make("p", "No CycloneDX cryptographic-asset entries detected in this repository."),
    make("p", `${r.crypto_summary?.sensitive_fields_omitted ?? 0} sensitive field(s) omitted by sanitizer.`)
  );

  const rawSection = panel("Raw assessment record", details("Complete JSON response", r, false));

  // Tabbed Section Switcher for effortless exploration!
  const tabDefs = [
    ["all", "Full report", [vulnSection, llmSection, sourceReviewSection, graphSection, occurrencesSection, cbomSection, rawSection]],
    ["vulns", `Vulnerabilities (${priorityFindings.length})`, [vulnSection, llmSection]],
    ["source", `Source audit (${signals.length})`, [sourceReviewSection]],
    ["graph", `Knowledge graph (${kg.counts?.nodes ?? kg.nodes?.length ?? 0})`, [graphSection]],
    ["deps", `Dependencies (${(r.occurrences || []).length})`, [occurrencesSection, cbomSection]],
    ["raw", "Raw JSON", [rawSection]],
  ];

  const tabsBar = make("div", null, "report-nav-tabs");
  const bodySlot = make("div");
  bodySlot.style.display = "grid";
  bodySlot.style.gap = "18px";

  const tabBtns = [];
  const selectTab = (key, sections, activeBtn) => {
    tabBtns.forEach((b) => b.classList.toggle("active", b === activeBtn));
    bodySlot.replaceChildren(...sections);
  };

  tabDefs.forEach(([key, label, sections], idx) => {
    const btn = make("button", label, "chip-button" + (idx === 0 ? " active" : ""));
    btn.type = "button";
    btn.onclick = () => selectTab(key, sections, btn);
    tabBtns.push(btn);
    tabsBar.append(btn);
  });
  bodySlot.replaceChildren(...tabDefs[0][2]);

  return [header, warningsBlock, kpiGrid, tabsBar, bodySlot].filter(Boolean);
}

function projectView() {
  const go = make("a", "Launch repository scanner ↗", "liquid-button button-link");
  go.href = "#repository";
  const intro = make("article", null, "panel panel-hero");
  intro.append(
    make("p", "AION // SECURITY COMMAND CENTER", "eyebrow"),
    make("h2", "Trace every vulnerability and code signal back to source proof."),
    make("p", "Enter any public GitHub repository URL to execute a commit-pinned scan: multi-manifest dependency extraction, batch OSV vulnerability matching, prioritized heuristic source audit, and ontology-verified Neo4j graph persistence."),
    go
  );

  const kpis = make("section", null, "kpi-grid");
  kpis.append(
    stat("Ingest Engine", "Git Archive", "Zero GitHub REST API rate-limit consumption", "is-ok"),
    stat("Manifest Formats", "11+", "requirements, pyproject, uv, poetry, Pipfile, npm, yarn, pnpm, SPDX, CDX"),
    stat("Source Heuristics", "10 Rules", "Secrets, TLS, shell exec, XSS, SQLi, deserialization, weak crypto"),
    stat("Graph Store", "Neo4j + RDF", "Ontology-validated entities & edges per scan")
  );

  const scope = panel(
    "Workspace modules",
    table(
      ["Capability", "How it operates"],
      [
        ["Repository scanner", "Resolves public HEAD via Git read protocol, downloads a bounded commit ZIP archive, and analyzes without cloning or executing code."],
        ["Dependency & OSV intel", "Batch-queries exact PyPI and npm releases against live OSV feeds and surfaces fixed-version candidates."],
        ["Heuristic source audit", "Prioritizes core source files up to 80 files / 8 MB and emits line-level review signals without retaining secrets."],
        ["Knowledge graph", "Validates graph nodes and edges against ontology/aion.ttl and persists them into local Neo4j."],
        ["Core scenario workbench", "Interactive D004-A / SENTINEL / VERITAS deterministic temporal reasoning, guardrails, counterfactuals, and P4 analyst queries."],
      ]
    )
  );
  return [intro, kpis, scope];
}

function repositoryView() {
  const url = make("input");
  url.type = "url";
  url.placeholder = "https://github.com/owner/repository";
  url.autocomplete = "url";
  url.maxLength = 500;

  const urlMessage = make("p", "", "form-message");
  urlMessage.setAttribute("role", "status");
  urlMessage.setAttribute("aria-live", "polite");

  async function runAssessment(repositoryUrl) {
    urlMessage.classList.remove("is-error");
    urlMessage.textContent = "Launching commit-pinned repository scan…";
    await startRepositoryAssessment(repositoryUrl);
  }

  const runBtn = buttons("Scan repository ↗", async () => {
    const val = url.value.trim();
    if (!val) {
      urlMessage.classList.add("is-error");
      urlMessage.textContent = "Enter a public GitHub repository URL to start scanning.";
      url.focus();
      return;
    }
    await runAssessment(val);
  });

  url.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      runBtn.click();
    }
  });

  const sampleWrap = make("div", null, "inline-actions");
  sampleWrap.append(make("span", "Quick samples:", "eyebrow"));
  for (const sampleRepo of [
    "https://github.com/pallets/flask",
    "https://github.com/expressjs/express",
    "https://github.com/psf/requests",
    "https://github.com/octocat/Hello-World",
  ]) {
    const chip = make("button", sampleRepo.replace("https://github.com/", ""), "chip-button");
    chip.type = "button";
    chip.onclick = () => {
      url.value = sampleRepo;
      runAssessment(sampleRepo);
    };
    sampleWrap.append(chip);
  }

  const model = make("div", null, "model-status");
  fetchJSON("/api/llm-status")
    .then((s) =>
      model.replaceChildren(
        make("span", "LOCAL LLM ENGINE", "eyebrow"),
        make("strong", s.model),
        badge(s.status),
        make("span", s.available ? "Ready for review-only remediation summaries" : "Offline · Deterministic OSV fixed-version guidance remains active")
      )
    )
    .catch(() => {
      model.textContent = "Local model status unavailable";
    });

  const scanRow = make("div", null, "form-row");
  scanRow.append(field("Public GitHub Repository URL", url), runBtn);

  const directSection = make("article", null, "panel panel-hero");
  directSection.append(
    make("p", "COMMIT-PINNED PUBLIC REPOSITORY SCANNER", "eyebrow"),
    make("h2", "Scan a GitHub repository"),
    make("p", "Uses Git read-protocol + archive snapshots (zero GitHub REST API rate-limit errors). Parses Python & Node manifests/lockfiles, SPDX/CycloneDX SBOM/CBOM, queries OSV in batch, audits source heuristics, and saves the Neo4j graph."),
    scanRow,
    urlMessage,
    sampleWrap,
    model
  );

  // Optional GitHub Account Linking (cleanly secondary)
  const repoSelect = make("select");
  repoSelect.append(new Option("Select one of your connected public repositories", ""));
  const githubMessage = make("p", "Checking GitHub connection…", "form-message");
  const connect = buttons(
    "Connect GitHub account ↗",
    async () => {
      const state = await fetchJSON("/api/github/status");
      if (!state.configured) {
        githubMessage.textContent = "GitHub OAuth is optional and not configured on this local server. You can scan any public repository URL directly above.";
        return;
      }
      window.location.assign("/auth/github/start");
    },
    "cyber-ghost-button"
  );
  const loadRepos = buttons(
    "Refresh public list",
    async () => {
      const snapshot = await fetchJSON("/api/github/repos");
      repoSelect.replaceChildren(new Option("Select a public repository", ""));
      for (const repo of snapshot.repositories) repoSelect.append(new Option(repo.full_name, repo.html_url));
      if (!snapshot.repositories.length) {
        githubMessage.textContent = `No public repositories found for @${snapshot.login}. Make a repository public on GitHub to list it here.`;
      } else {
        githubMessage.textContent = `${snapshot.repositories.length} public repositories loaded for @${snapshot.login} · refreshed ${snapshot.refreshed_at}`;
      }
    },
    "cyber-ghost-button"
  );
  const analyzeSelected = buttons("Scan selected ↗", async () => {
    if (!repoSelect.value) {
      githubMessage.textContent = "Choose a public repository first.";
      return;
    }
    url.value = repoSelect.value;
    await runAssessment(repoSelect.value);
  });

  const githubActions = make("div", null, "inline-actions");
  githubActions.append(connect, loadRepos, analyzeSelected);

  fetchJSON("/api/github/status")
    .then((state) => {
      if (!state.configured) {
        githubMessage.textContent = "Optional: GitHub OAuth is not configured on this server. Direct public repository scanning above works with zero setup.";
      } else if (state.connected) {
        githubMessage.textContent = `Connected as @${state.github.login}. Choose one of your public repositories below.`;
      } else {
        githubMessage.textContent = "Optional: Connect your GitHub account to pick from a dropdown of your public repositories.";
      }
      connect.textContent = state.connected ? "Refresh GitHub connection ↗" : "Connect GitHub account ↗";
      loadRepos.hidden = !state.connected;
      analyzeSelected.hidden = !state.connected;
      repoSelect.hidden = !state.connected;
      if (state.connected) loadRepos.click();
    })
    .catch((err) => {
      githubMessage.textContent = err.message;
    });

  const githubSection = panel(
    "Optional · Linked GitHub account",
    githubMessage,
    githubActions,
    field("Connected public repositories", repoSelect)
  );

  return [directSection, githubSection];
}

function analysisHistoryView() {
  const list = make("div");
  const output = make("div");
  output.style.display = "grid";
  output.style.gap = "18px";
  const message = make("p", "Loading saved scan history…", "form-message");

  async function loadHistory() {
    const response = await fetchJSON("/api/history");
    if (!response.assessments.length) {
      message.textContent = "No repository scans saved yet. Run a scan in Repository scanner to record your first report.";
      list.replaceChildren();
      return;
    }
    message.textContent = `${response.assessments.length} saved scan record(s) stored in your local account vault.`;
    const rows = response.assessments.map((item) => {
      const open = buttons("Open report ↗", async () => {
        const report = await fetchJSON("/api/history/" + encodeURIComponent(item.assessment_id));
        output.replaceChildren(...repositoryResultSections(report));
        output.scrollIntoView({ behavior: "smooth", block: "start" });
      });
      const coverage =
        item.status === "COMPLETE"
          ? "Complete"
          : item.status?.startsWith("PARTIAL")
            ? "Partial (source only)"
            : item.status || "Complete";
      return [
        item.repository_name,
        item.analyzed_at,
        item.commit_sha.slice(0, 12),
        badge(coverage),
        item.source_files_reviewed ?? 0,
        item.source_review_signals ?? 0,
        item.counts == null ? "Not assessed" : JSON.stringify(item.counts),
        open,
      ];
    });
    list.replaceChildren(
      table(["Repository", "Assessed at", "Commit", "Coverage", "Files", "Signals", "Findings", "Action"], rows)
    );
  }

  const refresh = buttons("Refresh history", loadHistory, "cyber-ghost-button");
  loadHistory().catch((err) => {
    message.textContent = err.message;
  });
  return [panel("Repository scan history", message, refresh, list), output];
}

function overview(response, currentGuard) {
  const rows = response.combined_assessments;
  const note = make("p", "Deterministic synthetic Core fixture workbench (separate from live GitHub repository scanning).", "scope-note");
  const combined = panel(
    "Combined assessments · synthetic fixture",
    table(
      ["Assessment", "Modeled status", "Proof IDs"],
      rows.map((a) => [short(a.combined_id), badge(a.status), a.proof_ids.length])
    ),
    details("Authoritative assessment and evidence", response, false)
  );
  const decisions = rows.flatMap((a) => a.dependent_decisions);
  const risks = panel(
    "Risk decisions in scope",
    table(
      ["Decision", "Current status"],
      decisions.map((a) => [short(a.decision_id), badge(a.current_decision_status)])
    )
  );
  const gate = panel("Preventive guardrails", make("p", "Evaluate the shared protection change and inspect active guardrails at this snapshot."));
  const scoped = make("div");
  if (currentGuard) scoped.append(badge(currentGuard.status), make("p", currentGuard.guardrail?.reason || currentGuard.hypothetical?.reason));
  gate.append(
    buttons("Check shared protection", async () => {
      const res = await core("gate", { key: assuranceChange });
      scoped.replaceChildren(
        badge(res.gate.status),
        make("p", res.gate.guardrail?.reason || "Core returned no active guardrail for this change at the selected snapshot.")
      );
    }),
    scoped
  );
  return [note, combined, risks, gate];
}

function prevention() {
  const choice = select(catalogue.changes.map((id) => [id, short(id)]));
  if (catalogue.changes.includes(assuranceChange)) choice.value = assuranceChange;
  const output = make("div");
  const history = make("div");
  const controls = make("div", null, "form-row");
  controls.append(
    field("Approved hypothetical change", choice),
    buttons("Evaluate change", async () => {
      const r = (await core("gate", { key: choice.value })).gate;
      output.replaceChildren(
        badge(r.status),
        make("p", r.guardrail?.reason || r.hypothetical?.reason),
        details("Core verdict and supporting proof", r, true)
      );
    }),
    buttons(
      "Load guardrail history",
      async () => {
        const r = (await core("guardrails")).guardrails;
        const matches = r.filter((item) => item.guardrail.change_id === choice.value);
        history.replaceChildren(
          table(
            ["Cutoff", "Guardrail status", "Invariant", "Retirement condition"],
            matches.map((item) => [
              item.guardrail.before.context.scope.through_sequence,
              badge(item.guardrail.status),
              item.invariant,
              item.retirement_condition,
            ])
          ),
          details("Guardrail records", matches, false)
        );
      },
      "cyber-ghost-button"
    )
  );
  return [panel("Approved change catalog", controls, output), panel("Guardrail lifecycle", history)];
}

function graphView() {
  const repoGraphSlot = make("div");
  const repoSelect = select([["", "Loading saved repository graphs…"]]);
  const repoStatus = make("p", "Showing interactive graph figure for your scanned repositories (stored in Neo4j).", "form-message");

  const renderRepoGraph = (report) => {
    const kg = report?.knowledge_graph;
    if (!kg?.nodes?.length) {
      repoGraphSlot.replaceChildren(make("p", "No repository graph nodes found."));
      return;
    }
    repoStatus.textContent = `${report.repository?.full_name || "Repository"} · ${kg.counts?.nodes ?? kg.nodes.length} nodes · ${kg.counts?.edges ?? kg.edges.length} edges · Backend: ${kg.backend || "Neo4j"}`;
    repoGraphSlot.replaceChildren(buildKnowledgeGraphWidget(kg, report.findings));
  };

  if (repositoryAnalysis?.status === "complete" && repositoryAnalysis.report?.knowledge_graph) {
    const r = repositoryAnalysis.report;
    repoSelect.replaceChildren(new Option(`${r.repository?.full_name || "Current scan"} (live)`, "__current__"));
    renderRepoGraph(r);
  }

  fetchJSON("/api/history")
    .then(async (hist) => {
      const items = hist.assessments || [];
      if (!items.length && !repositoryAnalysis?.report) {
        repoSelect.replaceChildren(new Option("No scanned repositories saved yet", ""));
        repoStatus.textContent = "Scan a public GitHub repository to generate and explore its interactive Knowledge Graph figure.";
        const go = make("a", "Open Repository Scanner ↗", "liquid-button button-link");
        go.href = "#repository";
        repoGraphSlot.replaceChildren(go);
        return;
      }
      if (items.length) {
        repoSelect.replaceChildren();
        if (repositoryAnalysis?.report) {
          repoSelect.append(new Option(`${repositoryAnalysis.report.repository?.full_name} (latest session)`, "__current__"));
        }
        for (const item of items) {
          repoSelect.append(new Option(`${item.repository_name} · ${item.commit_sha.slice(0, 8)} (${item.analyzed_at})`, item.assessment_id));
        }
        if (!repositoryAnalysis?.report) {
          const first = await fetchJSON("/api/history/" + encodeURIComponent(items[0].assessment_id));
          renderRepoGraph(first);
        }
        repoSelect.onchange = async () => {
          if (repoSelect.value === "__current__" && repositoryAnalysis?.report) {
            renderRepoGraph(repositoryAnalysis.report);
            return;
          }
          if (!repoSelect.value) return;
          repoStatus.textContent = "Loading graph from local Neo4j / vault…";
          const report = await fetchJSON("/api/history/" + encodeURIComponent(repoSelect.value));
          renderRepoGraph(report);
        };
      }
    })
    .catch((err) => {
      if (!repositoryAnalysis?.report) repoStatus.textContent = err.message;
    });

  const repoGraphPanel = panel(
    "Repository knowledge graph figure",
    repoStatus,
    field("Scanned repository snapshot", repoSelect),
    repoGraphSlot
  );

  const output = make("div");
  const proof = make("div");
  const assessment = select([
    [mainId, "Main assessment"],
    ["synthetic:veritas:nexus-combined-unapproved", "Second assessment"],
  ]);
  const row = make("div", null, "form-row");
  row.append(
    field("Selected assessment", assessment),
    buttons("Read Neo4j projection", async () => {
      const r = await request("graph", { key: assessment.value });
      byId("graph-connect").textContent = r.graph_status === "LIVE_NEO4J" ? "Neo4j connected" : "Graph unavailable";
      if (r.graph_status !== "LIVE_NEO4J") {
        output.replaceChildren(badge(r.graph_status), make("p", r.message));
        return;
      }
      output.replaceChildren(
        make("p", `${r.counts.nodes} accepted records · ${r.counts.edges} scoped relationships`),
        buildGenericProjectionFigure(r.nodes, r.edges),
        table(["Source", "Relationship", "Target"], r.edges.map((e) => [short(e.source), e.relation, short(e.target)])),
        details("Graph scope, accepted evidence and edge references", r, false)
      );
    }),
    buttons(
      "Inspect Core proof",
      async () => {
        const r = await core("proof", { key: assessment.value });
        proof.replaceChildren(make("p", `${r.proofs.length} supported combined conclusion(s)`), details("Derivations and evidence", r.proofs, true));
      },
      "cyber-ghost-button"
    )
  );

  const legacyCutoff = select(Array.from({ length: 11 }, (_, i) => [i + 3, i + 3]));
  const legacyRows = make("div");
  const legacyControls = make("div", null, "form-row");
  legacyControls.append(
    field("D004-B cutoff", legacyCutoff),
    buttons(
      "Read D004-B history",
      async () => {
        const value = await request("nexus-graph", {}, Number(legacyCutoff.value));
        if (value.graph_status !== "LIVE_NEO4J_D004B") {
          legacyRows.replaceChildren(badge(value.graph_status), make("p", value.message));
          return;
        }
        legacyRows.replaceChildren(
          table(["D004-B cutoff", "Core status"], value.history.map((r) => [r.recorded_sequence, badge(r.core_status)])),
          details("Person 3 proof provenance and guardrail dependencies", value, false)
        );
      },
      "cyber-ghost-button"
    )
  );
  return [
    repoGraphPanel,
    panel("Scoped accepted projection (SENTINEL Neo4j)", row, output),
    panel("Authoritative proof", proof),
    panel("D004-B projection history", legacyControls, legacyRows),
  ];
}

function scenarioTimelineView() {
  const output = make("div");
  const eventOutput = make("div");
  const decision = select(["checkout", "payments", "processor"].map((n) => ["synthetic:veritas:decision-" + n, n]));
  const next = catalogue.events[current() + 1];
  const replay = buttons("Replay next accepted event", async () => {
    const before = (await core("history", { key: decision.value })).decision;
    const res = await core("replay", { key: next });
    const afterCutoff = res.replay.to_scope.through_sequence;
    const after = (await core("history", { key: decision.value }, afterCutoff)).decision;
    byId("cutoff").value = String(afterCutoff);
    updateHeader("scenario");
    eventOutput.replaceChildren(
      table(["Before", "After", "Accepted event"], [[badge(before.status), badge(after.status), res.replay.accepted_commit.request_id]]),
      details("Evidence transaction and before/after decisions", { transaction: res.replay, before, after }, false)
    );
    replay.disabled = true;
    replay.remove();
  });
  if (!next) replay.disabled = true;
  const controls = make("div", null, "form-row");
  controls.append(
    field("Decision", decision),
    buttons("Reconstruct selected decision", async () => {
      const r = (await core("history", { key: decision.value })).decision;
      output.replaceChildren(badge(r.status), details("Decision assumptions and proof citations", r, true));
    })
  );
  return [
    panel("Accepted fixture timeline", table(["Cutoff", "Accepted commit"], Object.entries(catalogue.events)), replay, eventOutput),
    panel("Historical decision", controls, output),
  ];
}

function portfolioView() {
  const output = make("div");
  const cost = make("input");
  const minutes = make("input");
  for (const [input, value] of [
    [cost, catalogue.constraints.max_cost_units],
    [minutes, catalogue.constraints.max_downtime_minutes],
  ]) {
    input.type = "number";
    input.min = "0";
    input.step = "1";
    input.value = value;
  }
  const row = make("div", null, "form-row");
  row.append(
    field("Maximum synthetic cost units", cost),
    field("Maximum modeled downtime minutes", minutes),
    buttons("Compare options", async () => {
      if (!cost.value || !minutes.value) throw new Error("Enter both constraints.");
      const r = await core("portfolio", { max_cost: Number(cost.value), max_minutes: Number(minutes.value) });
      const opt = r.optimization;
      const pick = opt.recommended;
      output.replaceChildren(
        badge(opt.status),
        make("p", pick ? `${pick.cost_units} synthetic units and ${pick.downtime_minutes} modeled minutes` : "No portfolio satisfies the selected constraints."),
        table(
          ["Option set", "Cost units", "Minutes", "Constraint or unresolved target"],
          opt.alternatives.map((a) => [
            a.options.map(short).join(", ") || "None",
            a.cost_units,
            a.downtime_minutes,
            [...a.violations, ...a.unresolved_targets.map(short)].join(", ") || "Within constraints",
          ])
        ),
        details("Core alternatives and unresolved targets", opt, false)
      );
    })
  );
  return [panel("Business constraints", make("p", "Allowed options · " + catalogue.options.map(short).join(", ")), row, output)];
}

function admissionView() {
  const output = make("div");
  const quarantine = make("div");
  return [
    panel(
      "Recorded fixture proposals",
      make("p", "The Core runs the deterministic review fixture."),
      buttons("Inspect admission and review receipts", async () => {
        const r = await request("admissions");
        const state = (await core("combined")).combined_assessments.find((a) => a.combined_id.endsWith("combined-unapproved"));
        output.replaceChildren(
          make("p", "Current combined proof after review or withdrawal"),
          badge(state?.status),
          table(
            ["Cutoff", "Candidate", "Admission status", "Review"],
            r.audit.map((a) => [a.input_sequence, a.candidate?.candidate_id || "Malformed fixture", badge(a.status), a.receipt?.review_id || ""])
          ),
          details("Candidate source passages and reviewed receipts", r, false)
        );
      }),
      output
    ),
    panel(
      "Quarantined inputs",
      buttons("Inspect quarantine", async () => {
        const r = await core("quarantine");
        quarantine.replaceChildren(
          table(["State", "Reason"], r.quarantine.map((a) => [badge(a.status), a.reason])),
          details("Quarantined candidates", r.quarantine, false)
        );
      }),
      quarantine
    ),
  ];
}

function analystView() {
  const input = make("textarea");
  const result = make("div");
  const row = make("div", null, "form-row");
  input.rows = 4;
  input.maxLength = 2000;
  input.value = catalogue.sample_question;
  const scenario = select([
    ["veritas", "D004-A VERITAS"],
    ["prevent", "D004-A PREVENT"],
  ]);
  const cutoff = make("input");
  cutoff.type = "number";
  cutoff.min = "2";
  cutoff.max = "10";
  cutoff.value = 3;
  scenario.onchange = () => {
    cutoff.max = scenario.value === "prevent" ? "6" : "10";
  };
  row.append(
    field("Analyst scenario", scenario),
    field("Analyst accepted cutoff", cutoff),
    buttons("Resolve and execute", async () => {
      const r = await request("analyst", { question: input.value, scenario: scenario.value }, Number(cutoff.value));
      const engine = r.dispatch?.response;
      const verdict = engine?.decision?.status || engine?.assessment?.status || engine?.status;
      result.replaceChildren(
        badge(r.resolution_status),
        make("p", r.reason),
        verdict ? panel("Core outcome", badge(verdict)) : make("p", r.dispatch?.message || "No verdict was dispatched."),
        details("Resolver's structured task and clarifications", r.transcript, false),
        details("P5 dispatch and authoritative response", r.dispatch, false),
        details("Local latency measurements", r.timings, false)
      );
    })
  );
  return [
    panel(
      "Deterministic analyst query",
      make("p", "Choose a D004-A context for natural-language resolution."),
      field("Question", input),
      row,
      result
    ),
  ];
}

function profileView() {
  const currentCard = make("div");
  const message = make("p", "", "form-message");
  const displayName = make("input");
  const email = make("input");
  displayName.value = signedInUser.display_name;
  displayName.maxLength = 80;
  displayName.autocomplete = "name";
  email.value = signedInUser.email;
  email.type = "email";
  email.maxLength = 320;
  email.autocomplete = "email";
  const save = buttons("Save profile", async () => {
    const response = await fetchJSON("/api/auth/profile", { display_name: displayName.value, email: email.value });
    signedInUser = response.user;
    updateSidebar();
    message.textContent = "Profile saved to the local account database.";
    currentCard.replaceChildren(profileSummary());
  });
  const profileForm = panel(
    "Profile details",
    make("p", "Updates your local AION profile."),
    field("Display name", displayName),
    field("Email address", email),
    save,
    message
  );

  const oldPassword = make("input");
  const newPassword = make("input");
  const passwordMessage = make("p", "", "form-message");
  oldPassword.type = "password";
  oldPassword.autocomplete = "current-password";
  newPassword.type = "password";
  newPassword.autocomplete = "new-password";
  newPassword.minLength = 12;
  newPassword.maxLength = 256;
  const changePassword = buttons("Change password", async () => {
    const response = await fetchJSON("/api/auth/profile", {
      display_name: displayName.value,
      email: email.value,
      current_password: oldPassword.value,
      new_password: newPassword.value,
    });
    signedInUser = response.user;
    oldPassword.value = "";
    newPassword.value = "";
    passwordMessage.textContent = "Password changed.";
  });
  const passwordForm = panel(
    "Password",
    field("Current password", oldPassword),
    field("New password (at least 12 characters)", newPassword),
    changePassword,
    passwordMessage
  );

  const githubMessage = make("p", "Loading GitHub connection…", "form-message");
  const githubActions = make("div", null, "inline-actions");
  const connect = buttons("Connect or refresh GitHub ↗", async () => {
    const status = await fetchJSON("/api/github/status");
    if (!status.configured) {
      githubMessage.textContent = "GitHub OAuth is not configured on this server. Direct public repository URL scanning works without OAuth.";
      return;
    }
    window.location.assign("/auth/github/start");
  });
  const disconnect = buttons(
    "Disconnect GitHub",
    async () => {
      if (!window.confirm("Remove the GitHub connection and saved public repository list from this local account?")) return;
      await fetchJSON("/api/github/disconnect", {});
      signedInUser.github = null;
      githubMessage.textContent = "GitHub account disconnected.";
    },
    "cyber-ghost-button"
  );
  githubActions.append(connect, disconnect);
  fetchJSON("/api/github/status")
    .then((status) => {
      if (!status.configured) githubMessage.textContent = "GitHub OAuth is not configured. Direct public repository scanning works without OAuth.";
      else if (status.connected) githubMessage.textContent = `Connected as @${status.github.login} · ${status.github.public_repository_count} public repositories.`;
      else githubMessage.textContent = "No GitHub account is connected.";
      disconnect.hidden = !status.connected;
    })
    .catch((err) => {
      githubMessage.textContent = err.message;
    });
  const github = panel("GitHub connection", githubMessage, githubActions);
  const historyLink = make("a", "Open scan history ↗", "underlined-link");
  historyLink.href = "#history";
  currentCard.replaceChildren(profileSummary());
  return [
    currentCard,
    profileForm,
    passwordForm,
    github,
    panel("Saved work", make("p", "Up to 50 repository scan outputs are retained per local account."), historyLink),
  ];
}

function profileSummary() {
  const github = signedInUser.github;
  return panel(
    null,
    make("p", "SIGNED-IN ACCOUNT", "eyebrow"),
    make("h2", signedInUser.display_name),
    make("p", signedInUser.email),
    make("p", "Created " + signedInUser.created_at),
    make("p", github ? "GitHub · @" + github.login : "GitHub · not connected")
  );
}

function engineering(data) {
  const rows = Object.entries(data.p2.inventories).map(([scope, v]) => [scope, v.entities, v.evidence, v.claims]);
  return [
    panel(
      "Source-grounded handoff",
      make("p", "P2's lightweight source-grounded data uses a separate accepted history."),
      table(["Batch", "Entities", "Evidence", "Claims"], rows),
      table(["Upstream pipeline statistic", "Reported normalized records"], Object.entries(data.p2.reported_pipeline_counts)),
      details("Data validation, transaction replay and freshness", data.p2, false)
    ),
    panel(
      "Integration verification",
      table(["Check", "Status"], Object.entries(data.verification.acceptance || {}).map(([k, v]) => [k, badge(v.status)])),
      details("Measured timing boundaries and results", data.benchmark, false),
      details("Release validation", data.verification, false)
    ),
  ];
}

function updateSidebar() {
  byId("sidebar-name").textContent = signedInUser.display_name;
  byId("sidebar-email").textContent = signedInUser.email;
  byId("avatar-mark").textContent = (signedInUser.display_name.trim()[0] || "A").toUpperCase();
}

function activateMotion() {
  if (!("IntersectionObserver" in window) || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  document.body.classList.add("motion-enabled");
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        }
      }
    },
    { threshold: 0.14, rootMargin: "0px 0px -5% 0px" }
  );
  document.querySelectorAll(".editorial-section").forEach((section) => observer.observe(section));
}

function updateHeader(view) {
  byId("title").textContent = titles[view];
  const usesFixture = ["scenario", "prevent", "graph", "portfolio", "admission"].includes(view);
  byId("scenario-controls").hidden = !usesFixture;
  byId("scenario").textContent = usesFixture ? catalogue.scenario.replaceAll("-", " ") : "AION // LOCAL WORKSPACE";
  byId("context").textContent = usesFixture
    ? `Synthetic scenario · accepted cutoff ${current()} · ${catalogue.valid_at} · engine ${catalogue.engine.slice(0, 7)}`
    : {
        repository: "Zero-rate-limit Git archive scanner · Multi-manifest · OSV live · Neo4j.",
        analysis: "Live scanner telemetry and structured security report.",
        history: "Account-scoped saved repository assessments.",
        profile: "Local account settings and optional GitHub connection.",
        engineering: "Recorded P2–P5 verification and latency benchmarks.",
        analyst: "Structured natural-language query over the synthetic scenario.",
      }[view] || "";

  for (const [name, node] of Object.entries(links)) {
    node.classList.toggle("active", name === view);
    if (name === view) node.setAttribute("aria-current", "page");
    else node.removeAttribute("aria-current");
  }
}

async function render(resetResponse) {
  clearScanTimer();
  const token = ++generation;
  const view = viewName();
  const container = byId("content");
  updateHeader(view);
  byId("status").textContent = "";
  container.replaceChildren();
  try {
    let items;
    if (view === "scenario") {
      byId("status").textContent = "Reading accepted Core snapshot…";
      const responses = await Promise.all([resetResponse || core("combined"), core("gate", { key: assuranceChange })]);
      items = [...overview(responses[0], responses[1].gate), ...scenarioTimelineView()];
    } else if (view === "history") {
      items = analysisHistoryView();
    } else if (view === "analysis") {
      items = analysisRunView();
    } else if (view === "profile") {
      items = profileView();
    } else if (view === "engineering") {
      items = engineering(await fetchJSON("/api/engineering"));
    } else if (view === "repository") {
      items = repositoryView();
    } else {
      items = {
        prevent: prevention,
        graph: graphView,
        portfolio: portfolioView,
        admission: admissionView,
        analyst: analystView,
      }[view]();
    }
    if (token !== generation) return;
    container.replaceChildren(...items);
    byId("status").textContent = "";
  } catch (e) {
    if (token === generation) byId("status").textContent = e.message;
  }
}

function setAuthMode(mode) {
  authMode = mode;
  const registering = mode === "register";
  byId("tab-login").classList.toggle("active", !registering);
  byId("tab-register").classList.toggle("active", registering);
  byId("tab-login").setAttribute("aria-selected", String(!registering));
  byId("tab-register").setAttribute("aria-selected", String(registering));
  byId("name-field").hidden = !registering;
  byId("auth-title").textContent = registering ? "Create your workspace." : "Welcome back.";
  byId("auth-intro-copy").textContent = registering
    ? "Create a local account to save repository scans and inspect evidence graphs."
    : "Sign in to launch repository scans, inspect vulnerability graphs, and review decision assurance.";
  byId("auth-submit").replaceChildren(document.createTextNode(registering ? "Create account " : "Sign in "), make("span", "↗"));
  byId("auth-message").textContent = "";
  const password = byId("auth-form").elements.password;
  password.autocomplete = registering ? "new-password" : "current-password";
  password.minLength = registering ? 12 : 0;
  byId("password-hint").textContent = registering
    ? "At least 12 characters. Stored as a salted scrypt hash."
    : "Use your AION local account password.";
}

function showAuth(mode = "login", message = "") {
  byId("public-home").hidden = true;
  byId("workspace").hidden = true;
  byId("auth-screen").hidden = false;
  setAuthMode(mode);
  byId("auth-message").textContent = message;
  byId("auth-form").elements.email.focus();
}

function showPublic() {
  byId("workspace").hidden = true;
  byId("auth-screen").hidden = true;
  byId("public-home").hidden = false;
}

async function enterWorkspace(user) {
  signedInUser = user;
  updateSidebar();
  byId("public-home").hidden = true;
  byId("auth-screen").hidden = true;
  byId("workspace").hidden = false;
  catalogue = await fetchJSON("/api/catalogue");
  const selector = byId("cutoff");
  selector.replaceChildren();
  for (const [name, seq] of Object.entries(catalogue.cutoffs).sort((a, b) => a[1] - b[1])) {
    const option = make("option", `${seq} · ${name.replaceAll("-", " ")}`);
    option.value = seq;
    selector.append(option);
  }
  selector.value = catalogue.start;
  selector.onchange = () => render();
  byId("reset").onclick = async () => {
    try {
      const result = await core("reset");
      selector.value = result.context.scope.through_sequence;
      history.replaceState(null, "", "#scenario");
      await render(result);
    } catch (error) {
      byId("status").textContent = error.message;
    }
  };
  byId("sign-out").onclick = async () => {
    try {
      await fetchJSON("/api/auth/logout", {});
    } finally {
      signedInUser = null;
      showPublic();
      history.replaceState(null, "", location.pathname);
    }
  };
  byId("connect").textContent = "Core & Vault active";
  fetchJSON("/api/llm-status")
    .then((s) => {
      const pill = byId("llm-pill");
      if (pill) pill.textContent = s.available ? "LLM READY" : "LLM STANDBY";
    })
    .catch(() => {});
  if (!titles[location.hash.slice(1)]) history.replaceState(null, "", "#repository");
  await render();
}

async function start() {
  activateMotion();
  for (const button of document.querySelectorAll("[data-open-auth]")) {
    button.addEventListener("click", () => showAuth(button.dataset.openAuth));
  }
  for (const button of document.querySelectorAll("[data-return-home]")) {
    button.addEventListener("click", (event) => {
      event.preventDefault();
      showPublic();
    });
  }
  for (const button of document.querySelectorAll("[data-auth-mode]")) {
    button.addEventListener("click", () => setAuthMode(button.dataset.authMode));
  }
  byId("auth-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const body = { email: form.get("email"), password: form.get("password") };
    const path = authMode === "register" ? "/api/auth/register" : "/api/auth/login";
    if (authMode === "register") body.display_name = form.get("display_name");
    byId("auth-submit").disabled = true;
    byId("auth-message").textContent = "Connecting to the local account vault…";
    try {
      const response = await fetchJSON(path, body);
      await enterWorkspace(response.user);
    } catch (error) {
      byId("auth-message").textContent = error.message;
    } finally {
      byId("auth-submit").disabled = false;
    }
  });
  addEventListener("hashchange", () => {
    if (signedInUser) render();
  });
  const params = new URLSearchParams(location.search);
  try {
    const session = await fetchJSON("/api/auth/me");
    if (!session.authenticated) {
      showPublic();
      if (params.get("auth") === "required") showAuth("login", "Sign in to enter the workspace.");
      else if (params.has("github")) showAuth("login", "Sign in again, then retry the GitHub connection.");
      return;
    }
    await enterWorkspace(session.user);
    const githubResult = params.get("github");
    if (githubResult) {
      const messages = {
        connected: "GitHub is connected. Your public repository list is available.",
        "not-configured": "GitHub OAuth is not configured. Direct public repository URL scanning works without OAuth.",
        denied: "GitHub authorization was cancelled.",
        failed: "GitHub could not complete the connection.",
        "state-failed": "GitHub authorization expired or failed its security check.",
      };
      byId("status").textContent = messages[githubResult] || "GitHub connection status updated.";
      history.replaceState(null, "", location.pathname + location.hash);
    }
  } catch (error) {
    showPublic();
    showAuth("login", error.message);
  }
}
start();
