// The Diagram page: the stages as a graph, drawn in SVG from /api/diagram (diagram.py),
// in Streamhouse's diagram language: solid boxes, a green box and moving dashed edges for
// a running job, amber for starting, red for failing, dashed for off. Polls every 10 s
// and redraws only when something changed, so hovering is not interrupted.
(() => {
  const CFG = window.DIAGRAM;
  const SVGNS = "http://www.w3.org/2000/svg";
  const W = 196, JOB_H = 62, STORE_H = 46, VGAP = 12, COL_GAP = 72, LEFT = 16;
  const HEAD_H = 30, BAND_LABEL = 28, BAND_PAD = 12, BAND_GAP = 14;
  const COL_TITLES = { inputs: "Inputs", ingest: "Ingest jobs", stores: "Topics and tables",
                       profile: "Profile and dashboard jobs", outputs: "Outputs" };
  const KIND_LABEL = { pipeline: "PIPELINE", archive: "ARCHIVE", profile: "PROFILE",
                       "ti-ingest": "THREAT INTEL INGEST", xprofile: "CROSS-SOURCE PROFILE",
                       kafka: "KAFKA TOPIC", iceberg: "ICEBERG TABLE", hbase: "HBASE TABLE",
                       dashboards: "DASHBOARDS", postgres: "POSTGRES SCHEMA" };
  const STATE_LABEL = { running: "running", starting: "starting", failing: "failing",
                        stopped: "stopped", "not-deployed": "not deployed", off: "switched off" };
  // A removed profile still running reads "removed" rather than its state's label.
  const stateLabel = n => n.orphan ? "removed: stop it" : STATE_LABEL[n.state];
  const TYPE_RANK = { kafka: 0, hbase: 1, job: 2, iceberg: 3, postgres: 4 };
  const STAGE_RANK = { pipeline: 0, archive: 1, "ti-ingest": 2, profile: 3, xprofile: 4, dashboards: 5 };
  const TECH = { kafka: "kafka", hbase: "hbase", iceberg: "iceberg", job: "flink", postgres: "postgres" };

  const box = document.getElementById("diagram");
  const status = document.getElementById("dstatus");
  const flash = document.getElementById("dflash");
  const showOff = document.getElementById("showOff");
  const pick = document.getElementById("sourcePick");
  let last = null, lastKey = "";

  function el(tag, attrs, parent, text) {
    const e = document.createElementNS(SVGNS, tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v !== undefined && v !== null) e.setAttribute(k, v);
    if (text !== undefined) e.textContent = text;
    if (parent) parent.appendChild(e);
    return e;
  }
  const trunc = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
  const edgeState = st => (st === "running" || st === "starting" || st === "failing") ? st : "idle";

  function nodeLink(n, data) {
    if (n.type === "job") return CFG.sql.replace("JOB", encodeURIComponent(n.job_name));
    if (n.type === "iceberg") return `${CFG.explore}?sql=${encodeURIComponent(`SELECT * FROM ${n.name} LIMIT 50`)}`;
    if (n.type === "hbase") return CFG.intel;
    if (n.type === "postgres" && data.links.Grafana) return data.links.Grafana;
    if (n.type === "kafka" && data.links.Kafka) return `${data.links.Kafka}/topics/${encodeURIComponent(n.name)}`;
    return null;
  }
  function nodeTitle(n) {
    if (n.type !== "job") return `${KIND_LABEL[n.type].toLowerCase()} ${n.name}`;
    return [n.job_name, `state: ${STATE_LABEL[n.state]}${n.flink_state ? ` (Flink: ${n.flink_state})` : ""}`,
            n.summary ? n.summary : null, n.version ? `config: ${n.version}` : null, n.stale ? "configuration changed since deploy" : null,
            n.jid ? `job id: ${n.jid}` : null, "Click for its SQL"].filter(Boolean).join("\n");
  }

  // ── Layout: columns left to right, one band per source, the shared band last ──
  function layout(data) {
    const pos = {}, bands = [];
    const colIndex = Object.fromEntries(data.columns.map((c, i) => [c, i]));
    let y = HEAD_H;
    for (const g of data.groups) {
      const cols = data.columns.map(c => data.nodes.filter(n => n.group === g && n.col === c).sort((a, b) =>
        (TYPE_RANK[a.type] - TYPE_RANK[b.type]) || ((STAGE_RANK[a.stage] ?? 0) - (STAGE_RANK[b.stage] ?? 0)) ||
        ((a.rank ?? 0) - (b.rank ?? 0)) || a.name.localeCompare(b.name)));
      const stackH = list => list.reduce((h, n) => h + (n.type === "job" ? JOB_H : STORE_H), 0) + Math.max(0, list.length - 1) * VGAP;
      const inner = Math.max(...cols.map(stackH), STORE_H);
      const top = y + BAND_LABEL;
      cols.forEach((list, ci) => {
        let cy = top + (inner - stackH(list)) / 2;
        for (const n of list) {
          const h = n.type === "job" ? JOB_H : STORE_H;
          pos[n.id] = { x: LEFT + ci * (W + COL_GAP), y: cy, h, col: colIndex[n.col] };
          cy += h + VGAP;
        }
      });
      const height = BAND_LABEL + inner + BAND_PAD;
      bands.push({ group: g, y, height });
      y += height + BAND_GAP;
    }
    return { pos, bands, width: LEFT * 2 + data.columns.length * W + (data.columns.length - 1) * COL_GAP, height: y };
  }

  function edgePath(a, b) {
    const ya = a.y + a.h / 2, yb = b.y + b.h / 2;
    if (b.col > a.col) {                         // forward: right side to left side
      const x1 = a.x + W, x2 = b.x - 3, k = Math.max(36, (x2 - x1) / 2);
      return `M${x1},${ya} C${x1 + k},${ya} ${x2 - k},${yb} ${x2},${yb}`;
    }
    if (b.col < a.col) {                         // backward (ti-ingest writes HBase): left to right
      const x1 = a.x, x2 = b.x + W + 3, k = Math.max(36, (x1 - x2) / 2);
      return `M${x1},${ya} C${x1 - k},${ya} ${x2 + k},${yb} ${x2},${yb}`;
    }
    const x = a.x + W, k = 40;                   // same column: a loop on the right
    return `M${x},${ya} C${x + k},${ya} ${x + k},${yb} ${x + 3},${yb}`;
  }

  function render(data) {
    const { pos, bands, width, height } = layout(data);
    const svg = el("svg", { viewBox: `0 0 ${width} ${height}`, role: "img",
                            "aria-label": "Pipeline diagram: Flink jobs and the topics and tables they read and write" });
    const defs = el("defs", {}, svg);
    for (const st of ["idle", "running", "starting", "failing"]) {
      const m = el("marker", { id: `arrow-${st}`, viewBox: "0 0 10 10", refX: 9, refY: 5,
                               markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, defs);
      el("path", { d: "M0,0 L10,5 L0,10 z", class: `head ${st}` }, m);
    }
    // Bands, then column titles, then edges under the nodes.
    for (const b of bands) {
      el("rect", { x: 4, y: b.y, width: width - 8, height: b.height, rx: 12,
                   class: `band ${b.group === "shared" ? "shared" : ""}` }, svg);
      if (b.group === "shared") {
        el("text", { x: LEFT, y: b.y + 19, class: "band-label" }, svg, "SHARED");
      } else {
        const a = el("a", { href: CFG.source.replace("SRC", encodeURIComponent(b.group)) }, svg);
        el("title", {}, a, `Source ${b.group}: open its settings`);
        el("text", { x: LEFT, y: b.y + 19, class: "band-label" }, a, `SOURCE ${b.group.toUpperCase()}`);
      }
    }
    data.columns.forEach((c, i) => el("text", { x: LEFT + i * (W + COL_GAP) + W / 2, y: 18, class: "col-title",
                                                "text-anchor": "middle" }, svg, COL_TITLES[c] || c));
    const byId = Object.fromEntries(data.nodes.map(n => [n.id, n]));
    const edgeLayer = el("g", { class: "edges" }, svg);
    data.edges.forEach((e, i) => {
      const a = pos[e.from], b = pos[e.to];
      if (!a || !b) return;
      const st = edgeState((byId[e.job] || {}).state);
      el("path", { d: edgePath(a, b), class: `edge ${e.kind} ${st}`, "data-from": e.from, "data-to": e.to,
                   "marker-end": `url(#arrow-${st})` }, edgeLayer);
      if (e.kind === "lookup" && i === data.edges.findIndex(x => x.kind === "lookup" && x.to === e.to)) {
        // A small label once per pipeline, near its end.
        el("text", { x: b.x - 10, y: b.y + b.h / 2 + 14, class: "edge-label", "text-anchor": "end" }, edgeLayer, "lookup");
      }
    });
    // Nodes.
    for (const n of data.nodes) {
      const p = pos[n.id]; if (!p) continue;
      const href = nodeLink(n, data);
      const g = el(href ? "a" : "g", { class: `node ${n.type} ${n.type === "job" ? `st-${n.state}` : ""}`,
                                       "data-id": n.id, href, target: n.type === "kafka" ? "_blank" : null,
                                       rel: n.type === "kafka" ? "noopener" : null }, svg);
      el("title", {}, g, nodeTitle(n));
      el("rect", { x: p.x, y: p.y, width: W, height: p.h, rx: 8, class: "box" }, g);
      el("rect", { x: p.x + 1, y: p.y + 1, width: 4, height: p.h - 2, rx: 2, class: `strip ${TECH[n.type]}` }, g);
      const tx = p.x + 14;
      // An Iceberg table shows its lakehouse stage in the label and its name in the box:
      // "ICEBERG · SCORED" over "proxy" (the full key, scored.proxy, is in the tooltip).
      const kind = n.type === "job" ? KIND_LABEL[n.stage]
        : n.type === "iceberg" ? `ICEBERG · ${(n.layer || "").toUpperCase()}` : KIND_LABEL[n.type];
      el("text", { x: tx, y: p.y + 17, class: `kind ${TECH[n.type]}` }, g, kind);
      const title = n.type === "job" ? (n.stage === "ti-ingest" ? "threat intel" : n.stage === "profile" ? n.profile : n.name)
        : n.type === "iceberg" ? n.name.split(".").slice(1).join(".") : n.name;
      el("text", { x: tx, y: p.y + 35, class: `name ${n.type === "job" ? "" : "mono"}` }, g, trunc(title || "", n.type === "job" ? 24 : 23));
      if (n.type === "job") {
        el("circle", { cx: tx + 4, cy: p.y + 50, r: 4, class: "dot" }, g);
        const s = el("text", { x: tx + 13, y: p.y + 54, class: "state" }, g, stateLabel(n));
        if (n.stale) el("tspan", { class: "stale", dx: 6 }, s, "· changed since deploy");
        // Single-source view: a cross-source profile also reads sources not drawn here.
        else if (n.others) el("tspan", { class: "others", dx: 6 }, s, `· +${n.others} other source${n.others > 1 ? "s" : ""}`);
      }
    }
    // Hover or focus a node: highlight it, its edges and its neighbours.
    svg.addEventListener("pointerover", e => focusNode(svg, e.target.closest(".node")));
    svg.addEventListener("pointerleave", () => focusNode(svg, null));
    svg.addEventListener("focusin", e => focusNode(svg, e.target.closest(".node")));
    svg.addEventListener("focusout", () => focusNode(svg, null));
    box.replaceChildren(svg);
    size(svg, width);
  }

  function focusNode(svg, node) {
    svg.querySelectorAll(".hl").forEach(x => x.classList.remove("hl"));
    svg.classList.toggle("focus", !!node);
    if (!node) return;
    const id = node.dataset.id, near = new Set([id]);
    svg.querySelectorAll(".edge").forEach(p => {
      if (p.dataset.from === id || p.dataset.to === id) {
        p.classList.add("hl"); near.add(p.dataset.from); near.add(p.dataset.to);
      }
    });
    svg.querySelectorAll(".node").forEach(n => { if (near.has(n.dataset.id)) n.classList.add("hl"); });
  }

  // As wide as the page allows, down to 75 % of full size; below that it scrolls.
  function size(svg, width) {
    svg.style.width = `${Math.max(width * 0.75, Math.min(width, box.clientWidth))}px`;
  }
  addEventListener("resize", () => { const s = box.querySelector("svg"); if (s && last) size(s, layout(last).width); });

  async function load() {
    try {
      const q = new URLSearchParams();
      if (pick.value) q.set("source", pick.value);
      if (showOff.checked) q.set("off", "1");
      const r = await fetch(`${CFG.api}?${q}`);
      if (!r.ok) throw new Error(`the console answered ${r.status}`);
      const data = await r.json();
      const { updated, ...rest } = data;
      const key = JSON.stringify(rest);
      if (key !== lastKey) {
        lastKey = key; last = data;
        if (data.nodes.length) render(data);
        else {
          const p = document.createElement("p"); p.className = "muted empty-diagram";
          p.textContent = data.source
            ? `No stage of source ${data.source} is switched on. Tick "Show switched-off stages", or turn them on in the source's settings.`
            : "No stage is switched on. Turn stages on from a source's settings, then deploy them on the Pipelines page.";
          box.replaceChildren(p);
        }
      }
      const jobs = data.nodes.filter(n => n.type === "job");
      const running = jobs.filter(n => n.state === "running").length;
      status.textContent = `${data.source ? `Source ${data.source}: ` : ""}${running} of ${jobs.length} jobs running · updated ${updated}`;
      flash.innerHTML = "";
      if (data.flink_error) {
        const d = document.createElement("div"); d.className = "flash error";
        d.textContent = `Cannot reach the Flink JobManager, so job states are unknown: ${data.flink_error}`;
        flash.appendChild(d);
      }
    } catch (err) {
      status.textContent = `Could not refresh: ${err.message}`;
    }
  }
  showOff.addEventListener("change", load);
  // The view is in the URL (?source=dns), so it can be bookmarked, shared or linked to.
  pick.addEventListener("change", () => {
    const url = new URL(location.href);
    if (pick.value) url.searchParams.set("source", pick.value); else url.searchParams.delete("source");
    history.replaceState(null, "", url);
    load();
  });
  load();
  setInterval(() => { if (!document.hidden) load(); }, 10000);
})();
