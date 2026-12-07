/* Smart home page: energy from the smart plug + internet per device.
   Reads /api/home/*; every value from the server is put on the page as text
   (textContent / SVG attributes), never as HTML. */
(function () {
  "use strict";

  const $ = function (s) { return document.querySelector(s); };
  const el = NS.el;
  const SVG = "http://www.w3.org/2000/svg";
  const HOME = window.HOME || {};
  let summary = null, range = "24h", tables = false, busy = false;

  // ─── formatting ────────────────────────────────────────────────
  function css(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }
  function num(v, d) { return Number(v).toLocaleString("en", { minimumFractionDigits: d, maximumFractionDigits: d }); }
  function kwh(wh) { const k = (wh || 0) / 1000; return k >= 100 ? num(k, 0) : num(k, 2); }
  function w(v) { return v == null ? "—" : (v >= 10 ? num(v, 0) : num(v, 1)); }
  function money(amount) { return (summary ? summary.currency : "€") + num(amount || 0, 2); }
  function cost(wh) { return money((wh || 0) / 1000 * (summary ? summary.price : 0)); }
  function dur(s) {
    s = Math.max(0, Math.floor(s || 0));
    if (s < 60) { return s + " s"; }
    if (s < 3600) { return Math.floor(s / 60) + " min"; }
    if (s < 86400) { const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60); return h + " h" + (m ? " " + m + " m" : ""); }
    return NS.plural(Math.floor(s / 86400), "day", "days");
  }
  function hhmm(ts) { const d = new Date(ts * 1000); return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0"); }
  function dayLabel(iso) { const p = iso.split("-"); return new Date(+p[0], +p[1] - 1, +p[2]); }
  const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  function shortDay(d) { return d.getDate() + " " + MON[d.getMonth()]; }

  function svgEl(tag, attrs, text) {
    const n = document.createElementNS(SVG, tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    if (text != null) { n.textContent = String(text); }
    return n;
  }
  function niceMax(v) { if (v <= 0) { return 1; } const p = Math.pow(10, Math.floor(Math.log10(v))); return Math.ceil(v / p) * p; }
  function tipAt(tt, box, x, y, lines) {
    tt.replaceChildren();
    lines.forEach(function (ln, i) {
      if (i) { tt.appendChild(document.createElement("br")); }
      tt.appendChild(ln.bold ? el("b", null, ln.text) : el("span", ln.cls || null, ln.text));
    });
    tt.style.display = "block";
    tt.style.left = Math.max(0, Math.min(x + 12, box.width - tt.offsetWidth - 4)) + "px";
    tt.style.top = Math.max(0, y) + "px";
  }

  // ─── tiles ─────────────────────────────────────────────────────
  function tile(k, v, unit, d) {
    const t = el("div", "hm-tile");
    t.appendChild(el("div", "k", k));
    const val = el("div", "v", v);
    if (unit) { val.appendChild(el("small", null, unit)); }
    t.appendChild(val);
    t.appendChild(el("div", "d", d || ""));
    return t;
  }
  function renderTiles(s) {
    const r = s.reading || {};
    const vt = s.volts_today || [];
    const list = [
      tile("Power now", w(r.watts), "W", r.on === false ? "output off" : (s.online ? "live" : "last reading")),
      tile("Voltage", r.volts == null ? "—" : num(r.volts, 1), "V", vt[0] != null ? num(vt[0], 0) + "–" + num(vt[1], 0) + " V today" : ""),
      tile("Current", r.amps == null ? "—" : num(r.amps, 2), "A", r.temp_c == null ? "" : "plug at " + num(r.temp_c, 0) + " °C"),
      tile("Today", kwh(s.today_wh), "kWh", cost(s.today_wh) + " so far"),
      tile("This month", kwh(s.month_wh), "kWh", cost(s.month_wh) + (s.month_projection_wh ? " · ≈ " + cost(s.month_projection_wh) + " by month end" : "")),
      tile("Last 12 months", kwh(s.year_wh), "kWh", cost(s.year_wh)),
    ];
    $("#tiles").replaceChildren.apply($("#tiles"), list);
    const pill = $("#plugPill"), state = $("#plugState");
    if (!s.configured) { state.textContent = "No smart plug configured"; pill.className = "pill pill--warn"; }
    else if (s.online) {
      state.textContent = "Online · output " + (r.on ? "on" : "off") + (r.temp_c != null ? " · " + num(r.temp_c, 0) + " °C" : "");
      pill.className = "pill pill--secure";
    } else { state.textContent = "Not answering" + (s.error ? " — " + s.error : ""); pill.className = "pill pill--danger"; }
    const note = $("#energyNote");
    note.hidden = s.configured;
    note.textContent = s.configured ? "" : "Energy needs the smart plug set up under power → isp_plug in config.yaml (docs/ENERGY.md).";
  }

  // ─── power chart ───────────────────────────────────────────────
  const W = 760, H = 260, M = { l: 46, r: 12, t: 12, b: 28 };
  function fmtT(ts) { const d = new Date(ts * 1000); return range === "7d" ? WD[d.getDay()] + " " + hhmm(ts) : hhmm(ts); }
  function drawPower(points) {
    const box = $("#cPower");
    $("#pwSub").textContent = { "1h": "last hour · watts", "24h": "last 24 hours · watts", "7d": "last 7 days · watts" }[range];
    if (!points.length) { box.replaceChildren(el("div", "hm-empty", "No readings in this period yet.")); renderPowerTable(points); return; }
    const ymax = niceMax(Math.max.apply(null, points.map(function (p) { return p[1]; })));
    const t0 = points[0][0], t1 = points[points.length - 1][0] || t0 + 1;
    const x = function (t) { return M.l + (t1 > t0 ? (t - t0) / (t1 - t0) : 0) * (W - M.l - M.r); };
    const y = function (v) { return H - M.b - v / ymax * (H - M.t - M.b); };
    const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Power over time" });
    for (let k = 0; k <= 4; k++) {
      const v = ymax * k / 4;
      svg.appendChild(svgEl("line", { x1: M.l, x2: W - M.r, y1: y(v), y2: y(v), stroke: css("--grid") }));
      svg.appendChild(svgEl("text", { x: M.l - 8, y: y(v) + 4, "text-anchor": "end", "font-size": 11, fill: css("--muted") }, v >= 1000 ? (v / 1000) + "k" : v));
    }
    for (let k = 0; k <= 6; k++) {
      const t = t0 + (t1 - t0) * k / 6;
      svg.appendChild(svgEl("text", { x: x(t), y: H - 8, "text-anchor": "middle", "font-size": 11, fill: css("--muted") }, fmtT(t)));
    }
    const path = points.map(function (p, i) { return (i ? "L" : "M") + x(p[0]).toFixed(1) + "," + y(p[1]).toFixed(1); }).join("");
    svg.appendChild(svgEl("path", { d: path + "L" + x(t1) + "," + y(0) + "L" + x(t0) + "," + y(0) + "Z", fill: css("--series-1"), opacity: ".12" }));
    svg.appendChild(svgEl("path", { d: path, fill: "none", stroke: css("--series-1"), "stroke-width": 2, "stroke-linejoin": "round" }));
    const xh = svgEl("line", { y1: M.t, y2: H - M.b, stroke: css("--axis"), "stroke-dasharray": "3 3", visibility: "hidden" });
    const xp = svgEl("circle", { r: 5, fill: css("--series-1"), stroke: css("--surface"), "stroke-width": 2, visibility: "hidden" });
    const hit = svgEl("rect", { x: M.l, y: M.t, width: W - M.l - M.r, height: H - M.t - M.b, fill: "transparent" });
    svg.appendChild(xh); svg.appendChild(xp); svg.appendChild(hit);
    const tt = el("div", "tt");
    box.replaceChildren(svg, tt);
    function move(ev) {
      const r = svg.getBoundingClientRect();
      const px = ((ev.touches ? ev.touches[0].clientX : ev.clientX) - r.left) * W / r.width;
      const t = t0 + (px - M.l) / (W - M.l - M.r) * (t1 - t0);
      let best = 0;
      for (let i = 1; i < points.length; i++) { if (Math.abs(points[i][0] - t) < Math.abs(points[best][0] - t)) { best = i; } }
      const p = points[best];
      [xh, xp].forEach(function (n) { n.setAttribute("visibility", "visible"); });
      xh.setAttribute("x1", x(p[0])); xh.setAttribute("x2", x(p[0]));
      xp.setAttribute("cx", x(p[0])); xp.setAttribute("cy", y(p[1]));
      tipAt(tt, r, x(p[0]) * r.width / W, 8, [{ text: fmtT(p[0]) }, { text: w(p[1]) + " W", bold: true }]);
    }
    function leave() { tt.style.display = "none"; [xh, xp].forEach(function (n) { n.setAttribute("visibility", "hidden"); }); }
    hit.addEventListener("mousemove", move); hit.addEventListener("touchmove", move, { passive: true });
    hit.addEventListener("mouseleave", leave); hit.addEventListener("touchend", leave);
    renderPowerTable(points);
  }
  function renderPowerTable(points) {
    const step = Math.max(1, Math.ceil(points.length / 24));
    const tb = el("tbody");
    points.filter(function (_, i) { return i % step === 0; }).forEach(function (p) {
      const tr = el("tr"); tr.appendChild(el("td", null, fmtT(p[0]))); tr.appendChild(el("td", "n", w(p[1]))); tb.appendChild(tr);
    });
    $("#tPower").replaceChildren(table(["Time", "Watts"], tb));
  }
  function table(heads, tbody) {
    const t = el("table", "tbl"), tr = el("tr");
    heads.forEach(function (h, i) { tr.appendChild(el("th", i ? "n" : null, h)); });
    const th = el("thead"); th.appendChild(tr); t.appendChild(th); t.appendChild(tbody);
    return t;
  }

  // ─── energy per day ────────────────────────────────────────────
  function drawDays(s) {
    const box = $("#cDays");
    const days = s.days || [];
    if (!days.length) { box.replaceChildren(el("div", "hm-empty", "No full day recorded yet.")); $("#tDays").replaceChildren(); return; }
    const Wd = 560, Hd = 240;
    const vals = days.map(function (d) { return d.wh / 1000; });
    const med = s.median_wh != null ? s.median_wh / 1000 : null;
    const ymax = niceMax(Math.max.apply(null, vals.concat(med || 0)));
    const bw = (Wd - M.l - M.r) / Math.max(days.length, 7);
    const y = function (v) { return Hd - M.b - v / ymax * (Hd - M.t - M.b); };
    const svg = svgEl("svg", { viewBox: "0 0 " + Wd + " " + Hd, role: "img", "aria-label": "Energy per day" });
    for (let k = 0; k <= 4; k++) {
      const v = ymax * k / 4;
      svg.appendChild(svgEl("line", { x1: M.l, x2: Wd - M.r, y1: y(v), y2: y(v), stroke: css("--grid") }));
      svg.appendChild(svgEl("text", { x: M.l - 8, y: y(v) + 4, "text-anchor": "end", "font-size": 11, fill: css("--muted") }, +v.toFixed(2)));
    }
    const tt = el("div", "tt");
    days.forEach(function (d, i) {
      const v = vals[i], x0 = M.l + i * bw + 1, bwid = Math.max(2, bw - 2), h = y(0) - y(v);
      const high = med != null && med > 0 && v > 2 * med;
      const r = Math.min(4, h, bwid / 2);
      const bar = svgEl("path", {
        d: "M" + x0 + "," + y(0) + "V" + (y(v) + r) + "q0,-" + r + " " + r + ",-" + r + "h" + Math.max(0, bwid - 2 * r) + "q" + r + ",0 " + r + "," + r + "V" + y(0) + "Z",
        fill: high ? css("--series-2") : css("--series-1"),
      });
      const date = dayLabel(d.date);
      bar.addEventListener("mousemove", function (ev) {
        const r2 = box.getBoundingClientRect();
        const lines = [{ text: WD[date.getDay()] + " " + shortDay(date) }, { text: kwh(d.wh) + " kWh · " + cost(d.wh), bold: true }];
        if (high) { lines.push({ text: "▲ above 2× median", cls: "hm-warn-text" }); }
        tipAt(tt, r2, ev.clientX - r2.left, ev.clientY - r2.top - 54, lines);
        bar.style.opacity = 0.8;
      });
      bar.addEventListener("mouseleave", function () { tt.style.display = "none"; bar.style.opacity = 1; });
      svg.appendChild(bar);
      if (i % 5 === 0) { svg.appendChild(svgEl("text", { x: x0 + bwid / 2, y: Hd - 8, "text-anchor": "middle", "font-size": 11, fill: css("--muted") }, shortDay(date))); }
    });
    if (med != null) {
      svg.appendChild(svgEl("line", { x1: M.l, x2: Wd - M.r, y1: y(med), y2: y(med), stroke: css("--muted"), "stroke-dasharray": "4 3" }));
      svg.appendChild(svgEl("text", { x: Wd - M.r, y: y(med) - 5, "text-anchor": "end", "font-size": 11, fill: css("--muted") }, "median " + med.toFixed(2) + " kWh"));
    }
    box.replaceChildren(svg, tt);
    const tb = el("tbody");
    days.slice().reverse().forEach(function (d) {
      const tr = el("tr"); tr.appendChild(el("td", null, d.date)); tr.appendChild(el("td", "n", kwh(d.wh))); tr.appendChild(el("td", "n", cost(d.wh))); tb.appendChild(tr);
    });
    $("#tDays").replaceChildren(table(["Day", "kWh", "Cost"], tb));
  }

  // ─── measuring ─────────────────────────────────────────────────
  function measBox(k, v) { const d = el("div"); d.appendChild(el("div", "k", k)); d.appendChild(el("div", "v", v)); return d; }
  function renderMeasure(s) {
    const m = s.measuring, btn = $("#mBtn"), name = $("#mName"), body = $("#mBody");
    btn.textContent = m ? "Stop" : "Start";
    btn.className = "btn btn--sm" + (m ? " btn--primary" : "");
    name.disabled = !!m;
    if (m && document.activeElement !== name) { name.value = m.name; }
    $("#mSub").textContent = (m ? "Running since " + NS.absolute(m.started) + " · " : "Plug the device in, name it, start. ")
      + "Standby below " + w(s.standby_w) + " W · a cycle = above it for at least " + dur(s.min_cycle_s) + ".";
    body.replaceChildren();
    if (!m) { return; }
    const grid = el("div", "hm-meas");
    [["Elapsed", dur(m.elapsed_s)], ["Energy", kwh(m.wh) + " kWh"], ["Cost", money(m.cost)], ["Peak", w(m.peak_w) + " W"]]
      .forEach(function (p) { grid.appendChild(measBox(p[0], p[1])); });
    body.appendChild(grid);
    const legend = el("div", "hm-legend");
    const run = el("span"), stb = el("span");
    const i1 = el("i"); i1.style.background = "var(--series-1)"; run.appendChild(i1);
    run.appendChild(document.createTextNode("Running " + dur(m.run_s) + " · " + kwh(m.run_wh) + " kWh"));
    const i2 = el("i"); i2.style.background = "var(--series-2)"; stb.appendChild(i2);
    stb.appendChild(document.createTextNode("Standby " + dur(m.standby_s) + " · " + kwh(m.standby_wh) + " kWh"
      + (m.standby_avg_w != null ? " (" + w(m.standby_avg_w) + " W avg)" : "")));
    legend.appendChild(run); legend.appendChild(stb); body.appendChild(legend);
    const split = el("div", "hm-split"), a = el("span"), b = el("span");
    a.style.flex = String(Math.max(m.run_s, 1)); a.style.background = "var(--series-1)";
    b.style.flex = String(Math.max(m.standby_s, 1)); b.style.background = "var(--series-2)";
    split.appendChild(a); split.appendChild(b); body.appendChild(split);
    if (m.cycles.length || m.cycle_running_s) {
      const tb = el("tbody");
      m.cycles.forEach(function (c, i) {
        const tr = el("tr");
        [String(i + 1), hhmm(c.started), hhmm(c.ended)].forEach(function (v) { tr.appendChild(el("td", null, v)); });
        [dur(c.seconds), kwh(c.wh), money(c.cost)].forEach(function (v) { tr.appendChild(el("td", "n", v)); });
        tb.appendChild(tr);
      });
      if (m.cycle_running_s) {
        const tr = el("tr");
        tr.appendChild(el("td", null, String(m.cycles.length + 1))); tr.appendChild(el("td", null, "running"));
        tr.appendChild(el("td", null, "—")); tr.appendChild(el("td", "n", dur(m.cycle_running_s)));
        tr.appendChild(el("td", "n", "—")); tr.appendChild(el("td", "n", "—")); tb.appendChild(tr);
      }
      const t = table(["Cycle", "Start", "End", "Duration", "kWh", "Cost"], tb);
      t.querySelectorAll("th")[1].className = ""; t.querySelectorAll("th")[2].className = "";
      const wrap = el("div", "tbl-wrap hm-cycles"); wrap.appendChild(t); body.appendChild(wrap);
    }
  }
  function renderPast(s) {
    const tb = $("#past"); tb.replaceChildren();
    const past = s.past || [];
    if (!past.length) {
      const tr = el("tr"), td = el("td", "muted", "None yet. Start one above, or with /energy in Telegram.");
      td.colSpan = 6; tr.appendChild(td); tb.appendChild(tr);
    }
    let flagged = null;
    past.forEach(function (m) {
      const a = new Date(m.started * 1000), b = new Date((m.ended || m.started) * 1000);
      const when = shortDay(a) === shortDay(b) ? shortDay(a) : shortDay(a) + " – " + shortDay(b);
      const tr = el("tr");
      tr.appendChild(el("td", null, m.name)); tr.appendChild(el("td", null, when));
      tr.appendChild(el("td", "n", String(m.cycles.length)));
      tr.appendChild(el("td", "n", m.avg_cycle_wh != null ? kwh(m.avg_cycle_wh) + " kWh" : "—"));
      tr.appendChild(el("td", "n", m.standby_avg_w != null ? w(m.standby_avg_w) + " W" : "—"));
      tr.appendChild(el("td", "n", m.per_month_kwh ? money(m.per_month_cost) : "—"));
      tb.appendChild(tr);
      if (!flagged && m.standby_avg_w != null && m.standby_avg_w > s.standby_w) { flagged = m; }
    });
    let note = "* projected from the measured time at " + money(s.price) + "/kWh.";
    if (flagged) {
      const monthWh = flagged.standby_avg_w * 24 * 30.44;
      note += " " + flagged.name + " idles at " + w(flagged.standby_avg_w) + " W ≈ " + cost(monthWh) + "/month for nothing.";
    }
    $("#pastNote").textContent = note;
  }

  // ─── alerts and rules ──────────────────────────────────────────
  const LEVEL = { crit: ["!", "var(--danger)", "Critical"], warn: ["!", "var(--warn)", "Warning"], ok: ["✓", "var(--secure)", "Resolved"] };
  function renderAlerts(s) {
    const box = $("#alerts"); box.replaceChildren();
    const list = s.alerts || [];
    if (!list.length) { box.appendChild(el("p", "muted small", "Nothing in the last 7 days.")); return; }
    list.forEach(function (a) {
      const lv = LEVEL[a.level] || LEVEL.warn;
      const row = el("div", "hm-alert"), ic = el("div", "ic", lv[0]);
      ic.style.background = lv[1]; row.appendChild(ic);
      const txt = el("div"), t = el("div", "t", a.title + " ");
      const tag = el("span", "pill", lv[2]); tag.style.color = lv[1]; t.appendChild(tag);
      txt.appendChild(t); txt.appendChild(el("div", "m", a.detail + " · " + NS.when(a.ts)));
      row.appendChild(txt); box.appendChild(row);
    });
  }
  function renderRules(rules) {
    const box = $("#rules"); box.replaceChildren();
    rules.forEach(function (r) {
      const row = el("div", "hm-rule");
      const sw = el("button", "sw" + (r.on ? " on" : ""));
      sw.type = "button"; sw.setAttribute("role", "switch"); sw.setAttribute("aria-checked", r.on ? "true" : "false");
      sw.setAttribute("aria-label", r.label);
      sw.addEventListener("click", async function () {
        sw.disabled = true;
        try { const res = await NS.postJSON("/api/home/rule", { key: r.key, on: !r.on }); renderRules(res.rules); }
        catch (e) { sw.disabled = false; }
      });
      const txt = el("div"); txt.appendChild(el("div", null, r.label)); txt.appendChild(el("div", "m", r.detail));
      row.appendChild(sw); row.appendChild(txt); box.appendChild(row);
    });
  }

  // ─── loading ───────────────────────────────────────────────────
  async function loadEnergy() {
    let s;
    try { s = await NS.getJSON("/api/home/energy"); }
    catch (e) { NS.status.offline(); return; }
    summary = s;
    NS.status.updated(s.ts);
    renderTiles(s); drawDays(s); renderMeasure(s); renderPast(s); renderAlerts(s); renderRules(s.rules || []);
    const price = $("#price");
    if (document.activeElement !== price) { price.value = s.price; }
  }
  async function loadPower() {
    try { drawPower((await NS.getJSON("/api/home/power?range=" + encodeURIComponent(range))).points || []); }
    catch (e) { /* the next round tries again */ }
  }

  // ─── internet per device ───────────────────────────────────────
  const MODES = [["home", "🏠 Home only"], ["filtered", "🎯 Filtered"], ["quarantine", "🚫 Quarantine"],
                 ["online", "🌐 Online"], ["1h", "🌐 1 h"], ["1d", "🌐 1 day"]];
  const ICON = { online: "🌐", home: "🏠", filtered: "🎯", quarantine: "🚫" };
  const openGroups = new Set();                 // stays open across the refresh
  function groupBoxes(d, box) {                 // group key -> where its devices go
    const all = d.devices || [], into = {};
    if (!d.groups || all.length < (d.group_from || 0)) { return into; }
    d.groups.forEach(function (g) {
      const inside = all.filter(function (x) { return x.group === g[0]; });
      if (!inside.length) { return; }
      const limited = inside.filter(function (x) { return x.mode !== "online"; }).length;
      const det = el("details", "hm-group");
      det.open = openGroups.has(g[0]);
      det.addEventListener("toggle", function () { openGroups[det.open ? "add" : "delete"](g[0]); });
      det.appendChild(el("summary", null, g[1] + " (" + inside.length + ")" + (limited ? " · " + limited + " limited" : "")));
      box.appendChild(det); into[g[0]] = det;
    });
    return into;
  }
  async function loadInternet() {
    let d;
    try { d = await NS.getJSON("/api/home/internet"); }
    catch (e) { return; }
    const labels = d.labels || {};
    $("#inSub").textContent = "— " + NS.plural((d.devices || []).length, "device", "devices")
      + " · new devices " + (d.quarantine_new ? "kept offline until allowed" : "get full internet");
    const box = $("#inList"); box.replaceChildren();
    if (!(d.devices || []).length) { box.appendChild(el("p", "muted small", "No devices to show (set device_modes.networks).")); }
    const groups = groupBoxes(d, box);
    (d.devices || []).forEach(function (dev) {
      const row = el("div", "hm-dev"), who = el("div", "who");
      const timed = dev.online_until ? "⏱ online until " + NS.absolute(dev.online_until) + ", then " : "";
      who.appendChild(el("b", null, (dev.online_until ? "⏱" : (ICON[dev.mode] || "❔")) + " " + dev.name));
      who.appendChild(el("span", "muted small", timed + (labels[dev.mode] || dev.mode) + (dev.ip ? " · " + dev.ip : " · not connected now") + " · " + dev.mac));
      row.appendChild(who);
      const modes = el("div", "hm-modes");
      MODES.forEach(function (m) {
        const timedMode = m[0] === "1h" || m[0] === "1d";
        if (timedMode && dev.mode === "online") { return; }       // already online
        const b = el("button", "btn" + (m[0] === dev.mode ? " btn--on" : ""), m[1]);
        b.type = "button";
        b.addEventListener("click", function () { setMode(dev, m[0]); });
        modes.appendChild(b);
      });
      row.appendChild(modes); (groups[dev.group] || box).appendChild(row);
    });
  }
  async function setMode(dev, mode) {
    if (busy) { return; }
    busy = true;
    const msg = $("#inMsg");
    msg.hidden = false; msg.textContent = "Changing " + dev.name + "…";
    try {
      const res = await NS.postJSON("/api/home/internet", { mac: dev.mac, mode: mode });
      msg.textContent = res.message;
    } catch (e) { msg.textContent = "Could not reach NetSentry. Nothing changed."; }
    busy = false;
    loadInternet();
  }

  // ─── controls ──────────────────────────────────────────────────
  function toggleTheme() {
    const r = document.documentElement;
    const next = r.dataset.theme === "light" ? "dark" : "light";
    r.dataset.theme = next;
    try { localStorage.setItem("ns-theme", next); } catch (e) { /* private mode */ }
    if (summary) { drawDays(summary); loadPower(); }
  }
  $("#tTheme").addEventListener("click", toggleTheme);

  if (HOME.energy) {
    document.querySelectorAll("#range button").forEach(function (b) {
      b.addEventListener("click", function () {
        document.querySelectorAll("#range button").forEach(function (x) { x.classList.toggle("on", x === b); });
        range = b.dataset.r; loadPower();
      });
    });
    $("#tTables").addEventListener("click", function () {
      tables = !tables;
      $("#cPower").hidden = $("#cDays").hidden = tables;
      $("#tPower").hidden = $("#tDays").hidden = !tables;
    });
    $("#mBtn").addEventListener("click", async function () {
      const measuring = summary && summary.measuring;
      const name = $("#mName").value.trim();
      if (!measuring && !name) { $("#mName").focus(); return; }
      try {
        const res = await NS.postJSON("/api/home/measure", measuring ? { action: "stop" } : { action: "start", name: name });
        $("#mSub").textContent = res.message;
      } catch (e) { $("#mSub").textContent = "Could not reach NetSentry."; }
      loadEnergy();
    });
    $("#priceSave").addEventListener("click", async function () {
      const v = parseFloat(String($("#price").value).replace(",", "."));
      let res;
      try { res = await NS.postJSON("/api/home/price", { price: v }); }
      catch (e) { $("#priceMsg").textContent = "Could not reach NetSentry."; return; }
      $("#priceMsg").textContent = res.ok ? "Saved." : "Not a price between 0 and 5 — nothing changed.";
      loadEnergy();
    });
    loadEnergy(); loadPower();
    setInterval(loadEnergy, 15000);
    setInterval(function () { if (range === "1h") { loadPower(); } }, 15000);
    setInterval(function () { if (range !== "1h") { loadPower(); } }, 120000);
  } else {
    NS.status.updated();
  }
  if (HOME.internet) { loadInternet(); setInterval(loadInternet, 60000); }
})();
