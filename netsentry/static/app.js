/* NetSentry dashboard - vanilla JS, no external dependencies, CSP-safe (no inline handlers). */
"use strict";
const TOKEN = document.querySelector('meta[name="ns-token"]').content;
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtB = (n) => { n = +n || 0; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (Math.abs(n) >= 1024 && i < u.length - 1) { n /= 1024; i++; } return (i ? n.toFixed(1) : Math.round(n)) + " " + u[i]; };
const fmtRate = (n) => fmtB(n) + "/s";
const fmtT = (t) => new Date(t * 1000).toLocaleTimeString();
const fmtDT = (t) => t ? new Date(t * 1000).toLocaleString() : "–";
const ago = (t) => { if (!t) return "never"; const s = Date.now() / 1000 - t; if (s < 60) return "just now"; if (s < 3600) return Math.floor(s / 60) + " min ago"; if (s < 86400) return Math.floor(s / 3600) + " h ago"; return Math.floor(s / 86400) + " d ago"; };
const flag = (cc) => (!cc || cc.length !== 2 || cc === "??") ? (cc === "LAN" ? "🏠" : "🌐") : String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 127397 + c.charCodeAt(0)));
const until = (t) => t ? "until " + new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";

async function api(path, opts = {}) {
  const headers = { "X-NS-Token": TOKEN, ...(opts.headers || {}) };
  if (opts.json !== undefined) { headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.json); }
  let r;
  try { r = await fetch(path, { ...opts, headers }); }
  catch (e) {   // the browser's bare "Failed to fetch": no answer at all from NetSentry
    throw new Error("NetSentry didn't answer. It may have stopped or been busy with a large job. Check the tray icon (restart NetSentry if it's gone), then try again.");
  }
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.blob();
  if (!r.ok) throw new Error((data && (data.error || data.msg)) || r.statusText);
  return data;
}
const post = (path, json) => api(path, { method: "POST", json });
function toast(msg, ms = 4500) { const t = $("#toast"); t.textContent = msg; t.classList.remove("hidden"); clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.add("hidden"), ms); }
function modal(html) { $("#modal-body").innerHTML = html; $("#modal").classList.remove("hidden"); }
const closeModal = () => $("#modal").classList.add("hidden");
$("#modal-x").onclick = closeModal;
$("#modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeModal(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });
const dlUrl = (p) => p + (p.includes("?") ? "&" : "?") + "t=" + encodeURIComponent(TOKEN);

/* ---------------- theme: auto (follows Windows) / light / dark ---------------- */
const mq = matchMedia("(prefers-color-scheme: dark)");
let themePref = "auto";
try { themePref = localStorage.getItem("ns-theme") || "auto"; } catch (e) {}
function applyTheme() {
  document.documentElement.dataset.theme = themePref === "auto" ? (mq.matches ? "dark" : "light") : themePref;
  $("#theme").textContent = { auto: "🌓", light: "☀️", dark: "🌙" }[themePref];
  $("#theme").title = "Theme: " + themePref + " (click to change)";
}
applyTheme();
mq.addEventListener("change", () => { if (themePref === "auto") { applyTheme(); refresh(); } });
$("#theme").onclick = () => { themePref = { auto: "light", light: "dark", dark: "auto" }[themePref]; try { localStorage.setItem("ns-theme", themePref); } catch (e) {} applyTheme(); refresh(); };

/* ---------------- tabs ---------------- */
let tab = "graph";
function showTab(name) {
  $$("#tabs button").forEach((x) => x.classList.toggle("active", x.dataset.tab === name));
  $$(".tab").forEach((s) => s.classList.toggle("active", s.id === "tab-" + name));
  tab = name; refresh();
}
$("#tabs").addEventListener("click", (e) => { const b = e.target.closest("button[data-tab]"); if (b) showTab(b.dataset.tab); });

/* ---------------- charts ---------------- */
const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
function prep(canvas) {
  const dpr = window.devicePixelRatio || 1, w = canvas.clientWidth, h = canvas.clientHeight;
  if (canvas.width !== w * dpr || canvas.height !== h * dpr) { canvas.width = w * dpr; canvas.height = h * dpr; }
  const ctx = canvas.getContext("2d"); ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, w, h);
  return { ctx, w, h };
}
function niceMax(v) { if (v <= 0) return 1024; const p = Math.pow(10, Math.floor(Math.log10(v))); for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p; return v; }
/* Shared line chart used by Resources and Speed Test history - same style as the Graph tab:
   labelled y gridlines, round time ticks, 2px lines (light wash when there is one series),
   a legend when there are 2+ series, and a crosshair + tooltip listing every series.
   keys: [{k, label, color}], opts: {max, fmt, t0, t1, dots, gap (s; break the line across longer gaps), empty} */
function areaChart(canvas, series, keys, opts = {}) {
  canvas._lc = { series, keys, opts };
  if (!canvas._lcBound) {
    canvas._lcBound = true;
    canvas.style.cursor = "crosshair";
    canvas.addEventListener("pointermove", (e) => { const st = canvas._lc; if (!st || !st.geo) return; st.hoverX = e.clientX - canvas.getBoundingClientRect().left; drawLineChart(canvas); });
    canvas.addEventListener("pointerleave", () => { if (canvas._lc) { canvas._lc.hoverX = null; drawLineChart(canvas); } });
  }
  drawLineChart(canvas);
  return {};
}
function lcTip(canvas) {
  let tip = canvas._tip;
  if (!tip) {
    const par = canvas.parentElement;
    if (getComputedStyle(par).position === "static") par.style.position = "relative";
    tip = canvas._tip = document.createElement("div"); tip.className = "g-tip hidden"; tip.setAttribute("role", "status"); par.append(tip);
  }
  return tip;
}
function drawLineChart(canvas) {
  const st = canvas._lc, { series, keys, opts } = st, fmt = opts.fmt || fmtB;
  const { ctx, w, h } = prep(canvas);
  const ink = css("--text"), muted = css("--muted"), line = css("--line"), surface = css("--panel");
  ctx.font = "11px Segoe UI, system-ui";
  const vals = series.flatMap((s) => keys.map((k) => s[k.k]).filter((v) => v != null && isFinite(v)));
  const vmax = opts.max || Math.max(...vals, 0) || 1;
  let step = opts.step, div = 1;
  if (!step && opts.byteRate) {             // round ticks in the displayed unit (KB/s, MB/s), not in raw bytes
    const u = [1, 1024, 1048576, 1073741824]; div = u.filter((x) => vmax >= x).pop() || 1;
    step = niceStep(vmax / div, 3) * div;
  }
  step = step || niceStep(vmax, 3);
  const ymax = opts.max || step * Math.max(1, Math.ceil(vmax / step - 1e-9));
  const ticks = []; for (let v = 0; v <= ymax + 1e-9; v += step) ticks.push(v);
  const padL = Math.ceil(Math.max(...ticks.map((v) => ctx.measureText(fmt(v)).width))) + 14, padR = 12, padT = keys.length > 1 ? 26 : 12, padB = 22;
  const cw = Math.max(10, w - padL - padR), ch = Math.max(10, h - padT - padB);
  const now = Date.now() / 1000;
  const t0 = opts.t0 ?? (series[0] ? series[0].t : now - 60), t1 = opts.t1 ?? (series.length ? series[series.length - 1].t : now);
  const span = Math.max(1, t1 - t0), X = (t) => padL + cw * (t - t0) / span, Y = (v) => padT + ch - ch * Math.min(1, Math.max(0, v) / ymax);
  // grid + y labels
  ctx.textAlign = "right"; ctx.lineWidth = 1;
  for (const v of ticks) {
    const y = Math.round(Y(v)) + 0.5;
    ctx.strokeStyle = line; ctx.globalAlpha = v === 0 ? 1 : 0.55; ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(padL + cw, y); ctx.stroke(); ctx.globalAlpha = 1;
    ctx.fillStyle = muted; ctx.fillText(fmt(v), padL - 6, y + 4);
  }
  // time ticks
  ctx.textAlign = "center";
  for (const [t, lbl] of timeTicks(t0, t1, cw)) { const x = X(t); if (x < padL + 24 || x > padL + cw - 24) continue; ctx.fillStyle = muted; ctx.fillText(lbl, x, h - 6); }
  // legend (2+ series): swatch + label in ink
  if (keys.length > 1) {
    let lx = padL; ctx.textAlign = "left";
    for (const k of keys) { ctx.fillStyle = k.color; ctx.fillRect(lx, 9, 12, 3); ctx.fillStyle = ink; ctx.fillText(k.label || k.k, lx + 17, 14); lx += 30 + ctx.measureText(k.label || k.k).width; }
  }
  st.geo = { padL, cw, X, t0, span };
  if (!vals.length) { ctx.fillStyle = muted; ctx.textAlign = "center"; ctx.fillText(opts.empty || "Waiting for data…", padL + cw / 2, padT + ch / 2); lcTip(canvas).classList.add("hidden"); return; }
  const diffs = series.slice(1).map((s, i) => s.t - series[i].t).sort((a, b) => a - b);
  const gap = opts.gap ?? (diffs.length ? diffs[Math.floor(diffs.length / 2)] * 4 : Infinity);
  for (const k of keys) {
    const segs = []; let cur = [], prevT = null;
    for (const s of series) {
      const v = s[k.k];
      if (v == null || !isFinite(v) || (prevT != null && s.t - prevT > gap)) { if (cur.length) segs.push(cur); cur = []; }
      if (v != null && isFinite(v)) cur.push([X(s.t), Y(v)]);
      prevT = s.t;
    }
    if (cur.length) segs.push(cur);
    for (const sg of segs) {
      if (keys.length === 1 && opts.wash !== false) {
        ctx.beginPath(); ctx.moveTo(sg[0][0], padT + ch); sg.forEach(([x, y]) => ctx.lineTo(x, y)); ctx.lineTo(sg[sg.length - 1][0], padT + ch); ctx.closePath();
        ctx.globalAlpha = 0.12; ctx.fillStyle = k.color; ctx.fill(); ctx.globalAlpha = 1;
      }
      ctx.beginPath(); sg.forEach(([x, y], i) => i ? ctx.lineTo(x, y) : ctx.moveTo(x, y));
      ctx.strokeStyle = k.color; ctx.lineWidth = 2; ctx.lineJoin = "round"; ctx.stroke();
      if (opts.dots || sg.length === 1) for (const [x, y] of sg) { ctx.beginPath(); ctx.arc(x, y, 4, 0, 7); ctx.fillStyle = k.color; ctx.fill(); ctx.lineWidth = 2; ctx.strokeStyle = surface; ctx.stroke(); }
    }
  }
  // crosshair + tooltip
  const tip = lcTip(canvas);
  if (st.hoverX == null || st.hoverX < padL - 4 || st.hoverX > padL + cw + 4) { tip.classList.add("hidden"); return; }
  const tt = t0 + (st.hoverX - padL) / cw * span;
  let best = null; for (const s of series) if (keys.some((k) => s[k.k] != null) && (!best || Math.abs(s.t - tt) < Math.abs(best.t - tt))) best = s;
  if (!best) return;
  const x = Math.round(X(best.t)) + 0.5;
  ctx.strokeStyle = muted; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(x, padT); ctx.lineTo(x, padT + ch); ctx.stroke();
  for (const k of keys) if (best[k.k] != null) { ctx.beginPath(); ctx.arc(x, Y(best[k.k]), 4, 0, 7); ctx.fillStyle = surface; ctx.fill(); ctx.strokeStyle = k.color; ctx.lineWidth = 2; ctx.stroke(); }
  tip.replaceChildren();
  const t = document.createElement("div"); t.className = "t";
  t.textContent = opts.dateOnly ? new Date(best.t * 1000).toLocaleDateString([], { weekday: "short", month: "short", day: "numeric" })
    : span > 86400 ? new Date(best.t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : new Date(best.t * 1000).toLocaleTimeString();
  tip.append(t);
  for (const k of keys) {
    if (best[k.k] == null) continue;
    const r = document.createElement("div"); r.className = "r";
    const key = document.createElement("span"); key.className = "key"; key.style.background = k.color;
    const b = document.createElement("b"); b.textContent = (opts.tipFmt || fmt)(best[k.k]);
    const l = document.createElement("span"); l.className = "muted"; l.textContent = k.label || k.k;
    r.append(key, b, l); tip.append(r);
  }
  if (opts.tipExtra) { const ex = opts.tipExtra(best); if (ex) { const e = document.createElement("div"); e.className = "muted small"; e.textContent = ex; tip.append(e); } }
  tip.classList.remove("hidden");
  const pw = canvas.parentElement.clientWidth, off = canvas.offsetLeft;
  tip.style.left = (off + x + 14 + tip.offsetWidth > pw ? off + x - tip.offsetWidth - 14 : off + x + 14) + "px";
  tip.style.top = (canvas.offsetTop + 8) + "px";
}

/* ---------------- GRAPH tab ----------------
   Two small multiples on one time axis: Download (top) and Upload (bottom), each with its own
   labelled y-scale (they differ by orders of magnitude, so one shared scale would flatten upload,
   and overlapping fills would hide it). Thin 2px lines over a light wash, recessive grid,
   round time ticks, a direct label on each panel's peak, a crosshair + one tooltip for both series. */
let gRange = { s: 300 }, gApp = "", gUnits = "bytes", gData = null, gHover = null;
try { gUnits = localStorage.getItem("ns-g-units") || "bytes"; } catch (e) {}
const segPick = (sel, attr, val) => $$(sel + " button").forEach((x) => x.classList.toggle("on", x.dataset[attr] === val));
segPick("#g-units", "u", gUnits);
$("#g-range").addEventListener("click", (e) => {
  const b = e.target.closest("button"); if (!b) return;
  $$("#g-range button").forEach((x) => x.classList.toggle("on", x === b));
  gRange = b.dataset.h ? { h: +b.dataset.h } : { s: +b.dataset.s }; loadGraph();
});
$("#g-units").addEventListener("click", (e) => {
  const b = e.target.closest("button"); if (!b) return;
  gUnits = b.dataset.u; segPick("#g-units", "u", gUnits);
  try { localStorage.setItem("ns-g-units", gUnits); } catch (err) {}
  drawTraffic(); renderGraphStats(); renderGraphTable();
});
$("#g-app").onchange = (e) => { gApp = e.target.value; loadGraph(); };
$("#g-smooth").onchange = () => { drawTraffic(); renderGraphTable(); };
$("#g-tablebtn").onclick = () => { $("#g-table").classList.toggle("hidden"); $("#g-tablebtn").classList.toggle("on"); renderGraphTable(); };

/* units: bytes/s (1024-based) or bits/s (1000-based, like speed tests) */
function rateUnit(maxBps) {
  if (gUnits === "bits") {
    const v = maxBps * 8, u = [["bps", 1], ["Kbps", 1e3], ["Mbps", 1e6], ["Gbps", 1e9]];
    let i = 0; while (i < u.length - 1 && v >= u[i + 1][1]) i++;
    return { label: u[i][0], div: u[i][1] / 8 };
  }
  const u = [["B/s", 1], ["KB/s", 1024], ["MB/s", 1048576], ["GB/s", 1073741824]];
  let i = 0; while (i < u.length - 1 && maxBps >= u[i + 1][1]) i++;
  return { label: u[i][0], div: u[i][1] };
}
function fmtRateU(bps) {
  const u = rateUnit(bps), v = bps / u.div;
  return (v >= 100 || v === 0 ? Math.round(v) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + " " + u.label;
}
function niceStep(max, ticks = 4) {
  const raw = max / ticks, p = Math.pow(10, Math.floor(Math.log10(raw || 1)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= raw) return m * p;
  return 10 * p;
}
/* round, readable time ticks */
const T_STEPS = [5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800];
function timeTicks(t0, t1, widthPx) {
  const span = t1 - t0, want = Math.max(2, Math.floor(widthPx / 110));
  const step = T_STEPS.find((s) => span / s <= want) || T_STEPS[T_STEPS.length - 1];
  const tzOff = new Date().getTimezoneOffset() * 60;         // align day/hour ticks to local time
  let t = Math.ceil((t0 - tzOff) / step) * step + tzOff;
  const out = [];
  for (; t <= t1; t += step) out.push(t);
  const fmt = step >= 86400 ? (x) => new Date(x * 1000).toLocaleDateString([], { weekday: "short", month: "short", day: "numeric" })
    : span > 86400 ? (x) => new Date(x * 1000).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" })
    : step < 60 ? (x) => new Date(x * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
    : (x) => new Date(x * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return out.map((x) => [x, fmt(x)]);
}
/* bucket raw samples into ~3px columns (average rate per bucket, keep the bucket peak; gaps stay gaps) */
function bucketize(points, t0, t1, n, sampleSec) {
  const w = (t1 - t0) / n, b = Array.from({ length: n }, () => ({ d: 0, u: 0, pd: 0, pu: 0, c: 0, top: null }));
  for (const p of points) {
    const i = Math.min(n - 1, Math.max(0, Math.floor((p.t - t0) / w)));
    const x = b[i], d = p.down / sampleSec, u = p.up / sampleSec;
    x.d += d; x.u += u; x.c++; x.pd = Math.max(x.pd, d); x.pu = Math.max(x.pu, u);
    if (p.top && (!x.top || (p.down + p.up) > x.topv)) { x.top = p.top; x.topv = p.down + p.up; }
  }
  return b.map((x, i) => x.c ? { t: t0 + (i + 0.5) * w, down: x.d / x.c, up: x.u / x.c, pdown: x.pd, pup: x.pu, top: x.top, n: x.c } : { t: t0 + (i + 0.5) * w, gap: true });
}
function seriesForDraw(plotW) {
  if (!gData) return [];
  const { points, t0, t1, sampleSec } = gData;
  if (!$("#g-smooth").checked) {
    // raw: one column per sample, capped at one per pixel
    const n = Math.max(10, Math.min(Math.floor(plotW), Math.round((t1 - t0) / sampleSec)));
    return bucketize(points, t0, t1, n, sampleSec).map((x) => x.gap ? x : { ...x, down: x.pdown, up: x.pup });
  }
  return bucketize(points, t0, t1, Math.max(10, Math.min(Math.floor(plotW / 4), Math.round((t1 - t0) / sampleSec))), sampleSec);
}
function drawTraffic() {
  const cv = $("#g-chart"); if (!cv || tab !== "graph") return;
  const { ctx, w, h } = prep(cv);
  const L = 70, R = 18, T = 10, B = 28, gap = 34;
  const pw = w - L - R, ph = (h - T - B - gap) / 2;
  const data = seriesForDraw(pw);
  cv._g = { L, R, T, pw, ph, gap, data, h };
  const ink = css("--text"), muted = css("--muted"), line = css("--line");
  ctx.font = "12px Segoe UI, system-ui";
  const t0 = gData ? gData.t0 : 0, t1 = gData ? gData.t1 : 1, X = (t) => L + pw * (t - t0) / Math.max(1, t1 - t0);
  const panels = [{ k: "down", title: "Download", color: css("--ser-down"), top: T }, { k: "up", title: "Upload", color: css("--ser-up"), top: T + ph + gap }];
  for (const P of panels) {
    const vals = data.filter((d) => !d.gap).map((d) => d[P.k]);
    const vmax = Math.max(gUnits === "bits" ? 1250 : 1024, ...vals);   // floor of ~1 KB/s / 10 Kbps so an idle link reads as idle, not as a "full" chart
    const u = rateUnit(vmax), step = niceStep(vmax / u.div), ymax = step * Math.max(1, Math.ceil((vmax / u.div) / step));
    const Y = (v) => P.top + ph - ph * Math.min(1, (v / u.div) / ymax);
    P.Y = Y;
    // grid + y labels (recessive)
    ctx.strokeStyle = line; ctx.lineWidth = 1; ctx.fillStyle = muted; ctx.textAlign = "right";
    for (let v = 0; v <= ymax + 1e-9; v += step) {
      const y = Math.round(Y(v * u.div)) + 0.5;
      ctx.globalAlpha = v === 0 ? 1 : 0.55; ctx.beginPath(); ctx.moveTo(L, y); ctx.lineTo(L + pw, y); ctx.stroke(); ctx.globalAlpha = 1;
      ctx.fillText((step < 1 ? v.toFixed(step < 0.1 ? 2 : 1) : String(Math.round(v * 100) / 100)) + " " + u.label, L - 8, y + 4);
    }
    // title (names the series - one series per panel, so no legend box)
    ctx.textAlign = "left"; ctx.fillStyle = ink; ctx.font = "600 12px Segoe UI, system-ui";
    ctx.fillStyle = P.color; ctx.fillRect(L + 6, P.top + 7, 14, 3);
    ctx.fillStyle = ink; ctx.fillText(P.title + (gApp ? " · " + appName(gApp) : ""), L + 26, P.top + 13);
    ctx.font = "12px Segoe UI, system-ui";
    if (!vals.length) { ctx.fillStyle = muted; ctx.textAlign = "center"; ctx.fillText("Waiting for data…", L + pw / 2, P.top + ph / 2); continue; }
    // segments split at gaps (no line drawn across periods NetSentry wasn't running)
    const segs = []; let cur = [];
    for (const d of data) { if (d.gap) { if (cur.length) segs.push(cur); cur = []; } else cur.push([X(d.t), Y(d[P.k])]); }
    if (cur.length) segs.push(cur);
    for (const sg of segs) {
      ctx.beginPath(); ctx.moveTo(sg[0][0], P.top + ph); sg.forEach(([x, y]) => ctx.lineTo(x, y)); ctx.lineTo(sg[sg.length - 1][0], P.top + ph); ctx.closePath();
      ctx.globalAlpha = 0.12; ctx.fillStyle = P.color; ctx.fill(); ctx.globalAlpha = 1;
      ctx.beginPath(); sg.forEach(([x, y], i) => i ? ctx.lineTo(x, y) : ctx.moveTo(x, y));
      ctx.strokeStyle = P.color; ctx.lineWidth = 2; ctx.lineJoin = "round"; ctx.stroke();
      if (sg.length === 1) { ctx.fillStyle = P.color; ctx.beginPath(); ctx.arc(sg[0][0], sg[0][1], 3, 0, 7); ctx.fill(); }
    }
    // direct label on the peak (selective labelling: one per panel)
    // label the true per-sample peak (matches the stat tile), placed on the column that contains it
    const pkOf = (d) => d["p" + P.k] ?? d[P.k];
    let pk = null; for (const d of data) if (!d.gap && (!pk || pkOf(d) > pkOf(pk))) pk = d;
    if (pk && pkOf(pk) > 0) {
      const px = X(pk.t), py = Y(pk[P.k]);
      ctx.fillStyle = css("--panel"); ctx.strokeStyle = P.color; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(px, py, 4, 0, 7); ctx.fill(); ctx.stroke();
      const lbl = "peak " + fmtRateU(pkOf(pk)); ctx.font = "600 11px Segoe UI, system-ui";
      const tw = ctx.measureText(lbl).width, lx = Math.min(Math.max(px - tw / 2, L + 4), L + pw - tw - 4), ly = Math.max(py - 12, P.top + 28);
      ctx.fillStyle = css("--panel"); ctx.globalAlpha = 0.85; ctx.fillRect(lx - 3, ly - 11, tw + 6, 14); ctx.globalAlpha = 1;
      ctx.fillStyle = ink; ctx.textAlign = "left"; ctx.fillText(lbl, lx, ly); ctx.font = "12px Segoe UI, system-ui";
    }
  }
  // shared time axis
  ctx.fillStyle = muted; ctx.textAlign = "center";
  for (const [t, lbl] of timeTicks(t0, t1, pw)) {
    const x = X(t); if (x < L + 20 || x > L + pw - 20) continue;
    ctx.strokeStyle = line; ctx.globalAlpha = 0.35; ctx.beginPath(); ctx.moveTo(Math.round(x) + 0.5, T); ctx.lineTo(Math.round(x) + 0.5, h - B); ctx.stroke(); ctx.globalAlpha = 1;
    ctx.fillText(lbl, x, h - 8);
  }
  // crosshair (snaps to the nearest column)
  if (gHover != null && data[gHover] && !data[gHover].gap) {
    const d = data[gHover], x = Math.round(X(d.t)) + 0.5;
    ctx.strokeStyle = muted; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(x, T); ctx.lineTo(x, h - B); ctx.stroke();
    for (const P of panels) { ctx.fillStyle = css("--panel"); ctx.strokeStyle = P.color; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(x, P.Y(d[P.k]), 4, 0, 7); ctx.fill(); ctx.stroke(); }
  }
  ctx.textAlign = "left";
}
function showGraphTip(d, px) {
  const tip = $("#g-tip"); tip.replaceChildren();
  const add = (cls, text) => { const e = document.createElement("div"); e.className = cls; e.textContent = text; tip.append(e); return e; };
  const span = gData.t1 - gData.t0;
  add("t", span > 86400 ? new Date(d.t * 1000).toLocaleString([], { weekday: "short", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })
    : new Date(d.t * 1000).toLocaleTimeString());
  for (const [k, name, cls] of [["down", "download", "k-down"], ["up", "upload", "k-up"]]) {
    const r = document.createElement("div"); r.className = "r";
    const key = document.createElement("span"); key.className = "key " + cls;
    const v = document.createElement("b"); v.textContent = fmtRateU(d[k]);
    const l = document.createElement("span"); l.className = "muted"; l.textContent = name + ($("#g-smooth").checked && d.n > 1 ? " (avg)" : "");
    r.append(key, v, l); tip.append(r);
  }
  if ($("#g-smooth").checked && d.n > 1) add("muted small", `peak ${fmtRateU(d.pdown)} ↓ · ${fmtRateU(d.pup)} ↑`);
  if (d.top && d.top.length) {
    const box = add("apps", ""); const h = document.createElement("div"); h.textContent = "Busiest apps"; box.append(h);
    d.top.forEach(([name, dn, up]) => { const r = document.createElement("div"); const a = document.createElement("span"); a.textContent = name;
      const v = document.createElement("span"); v.textContent = fmtRateU((dn + up) / gData.sampleSec); r.append(a, v); box.append(r); });
  }
  tip.classList.remove("hidden");
  const wrap = $(".g-chartwrap").getBoundingClientRect();
  tip.style.left = (px + 16 + tip.offsetWidth > wrap.width ? px - tip.offsetWidth - 16 : px + 16) + "px";
  tip.style.top = "36px";
}
$("#g-chart").addEventListener("pointermove", (e) => {
  const cv = $("#g-chart"), g = cv._g; if (!g || !gData || !g.data.length) return;
  const x = e.clientX - cv.getBoundingClientRect().left;
  if (x < g.L || x > g.L + g.pw) { gHover = null; $("#g-tip").classList.add("hidden"); drawTraffic(); return; }
  const t = gData.t0 + (x - g.L) / g.pw * (gData.t1 - gData.t0);
  let best = -1, bd = Infinity;
  g.data.forEach((d, i) => { if (!d.gap && Math.abs(d.t - t) < bd) { bd = Math.abs(d.t - t); best = i; } });
  gHover = best >= 0 ? best : null; drawTraffic();
  if (gHover != null) showGraphTip(g.data[gHover], x); else $("#g-tip").classList.add("hidden");
});
$("#g-chart").addEventListener("pointerleave", () => { gHover = null; $("#g-tip").classList.add("hidden"); drawTraffic(); });

function renderGraphStats() {
  if (!gData) return;
  const { points, t0, t1, sampleSec } = gData;
  let td = 0, tu = 0, pd = 0, pu = 0;
  for (const p of points) { td += p.down; tu += p.up; pd = Math.max(pd, p.down / sampleSec); pu = Math.max(pu, p.up / sampleSec); }
  const secs = Math.max(1, Math.min(t1 - t0, points.length * sampleSec));
  $("#g-dtot").textContent = fmtB(td); $("#g-utot").textContent = fmtB(tu);
  $("#g-davg").textContent = fmtRateU(td / secs); $("#g-uavg").textContent = fmtRateU(tu / secs);
  $("#g-dpeak").textContent = fmtRateU(pd); $("#g-upeak").textContent = fmtRateU(pu);
  const rl = gRange.h ? (gRange.h >= 48 ? gRange.h / 24 + " days" : gRange.h + " h") : (gRange.s >= 3600 ? "1 h" : gRange.s / 60 + " min");
  $$(".g-rng").forEach((e) => e.textContent = "· last " + rl);
  $("#g-range-label").textContent = gRange.h ? "1-minute resolution" : "1-second resolution";
}
function renderGraphTable() {
  const box = $("#g-table"); if (box.classList.contains("hidden") || !gData) return;
  const rows = ($("#g-chart")._g?.data || []).filter((d) => !d.gap).slice(-300).reverse();
  const tbl = document.createElement("table"); tbl.className = "tbl";
  const withTop = rows.some((d) => d.top && d.top.length);
  tbl.innerHTML = '<thead><tr><th>Time</th><th class="r">Download</th><th class="r">Upload</th>' + (withTop ? '<th>Busiest app</th>' : '') + '</tr></thead>';
  const tb = document.createElement("tbody");
  for (const d of rows) {
    const tr = document.createElement("tr");
    [[new Date(d.t * 1000).toLocaleString(), ""], [fmtRateU(d.down), "r"], [fmtRateU(d.up), "r"], ...(withTop ? [[d.top && d.top[0] ? d.top[0][0] : "", ""]] : [])]
      .forEach(([v, c]) => { const td = document.createElement("td"); td.textContent = v; if (c) td.className = c; tr.append(td); });
    tb.append(tr);
  }
  tbl.append(tb); box.replaceChildren(tbl);
}

function hbars(el, rows, labelFn, valFn, fmt = fmtB) {
  const max = Math.max(1, ...rows.map(valFn));
  el.innerHTML = rows.length ? rows.map((r) => `<div class="hbar"><span class="lbl" title="${esc(labelFn(r))}">${labelFn(r, true)}</span><span class="track"><span class="fill" style="width:${(100 * valFn(r) / max).toFixed(1)}%"></span></span><span class="val">${esc(fmt(valFn(r)))}</span></div>`).join("") : '<p class="muted">No data yet.</p>';
}
let lastApps = [];
const appName = (key) => (lastApps.find((a) => a.key === key) || {}).name || String(key).split(/[\\/]/).pop();
let guLast = 0;
async function loadUsage() {
  if (Date.now() - guLast < 30000) return; guLast = Date.now();
  const u = await api("/api/usage"), gb = (b) => (b / 1e9 >= 100 ? Math.round(b / 1e9) : (b / 1e9).toFixed(b / 1e9 >= 10 ? 1 : 2)) + " GB";
  const fmtD = (iso) => new Date(iso + "T00:00").toLocaleDateString([], { month: "short", day: "numeric" });
  $("#gu-range").textContent = `${fmtD(u.start)} – ${fmtD(new Date(new Date(u.next + "T00:00") - 864e5).toISOString().slice(0, 10))} · ${u.days_left} day${u.days_left === 1 ? "" : "s"} left`;
  const fill = $("#gu-fill"), proj = $("#gu-proj");
  if (u.cap) {
    const pct = Math.min(100, u.pct), ppct = Math.min(100, 100 * u.projected / u.cap);
    fill.style.width = pct + "%"; fill.className = u.pct >= 100 ? "crit" : u.pct >= 80 ? "warn" : "";
    proj.style.left = ppct + "%"; proj.classList.remove("hidden");
    $("#gu-text").textContent = `${gb(u.used)} of ${gb(u.cap)} (${Math.round(u.pct)}%) · on track for ${gb(u.projected)}`;
  } else {
    fill.style.width = "0"; proj.classList.add("hidden");
    $("#gu-text").textContent = `${gb(u.used)} so far · on track for ${gb(u.projected)}`;
  }
  $(".gu-bar").classList.toggle("hidden", !u.cap);
  const max = Math.max(1, ...u.days.map((d) => d.bytes || 0)), box = $("#gu-days"); box.replaceChildren();
  box.setAttribute("aria-label", "Data used per day this month");
  for (const d of u.days) {
    const col = document.createElement("div"); col.className = "gu-col" + (d.bytes == null ? " future" : "");
    const bar = document.createElement("span"); bar.style.height = d.bytes ? Math.max(2, 100 * d.bytes / max) + "%" : "0";
    col.title = `${new Date(d.day + "T00:00").toLocaleDateString([], { weekday: "short", month: "short", day: "numeric" })}: ${d.bytes == null ? "–" : fmtB(d.bytes)}`;
    col.append(bar); box.append(col);
  }
  $("#gu-note").textContent = (u.count === "wan" ? (u.capture ? "Internet traffic only." : "Packet capture is off, so all traffic is counted.") : "All traffic on this PC.")
    + (u.cap ? "" : " Set a monthly limit in Settings to get warnings at 80% and 100%.");
}
async function loadGraph() {
  loadUsage().catch(() => {});
  const now = Date.now() / 1000;
  const sv = await api("/api/services");
  if (gRange.h) {
    const d = await api(`/api/history?hours=${gRange.h}&app=${encodeURIComponent(gApp)}`);
    gData = { points: d.series, t0: now - gRange.h * 3600, t1: now, sampleSec: 60 };
    $("#g-top2title").textContent = `Top apps (last ${gRange.h >= 24 ? gRange.h / 24 + " d" : gRange.h + " h"})`;
    hbars($("#g-services"), d.top_apps.slice(0, 10), (r, h) => h ? esc(appName(r.app)) : appName(r.app), (r) => r.down + r.up);
  } else {
    const d = await api(`/api/timeline?seconds=${gRange.s}&app=${encodeURIComponent(gApp)}&top=${gApp ? 0 : 1}`);
    gData = { points: d, t0: now - gRange.s, t1: now, sampleSec: 1 };
    const last = d[d.length - 1] || { down: 0, up: 0 };
    $("#s-down").textContent = fmtRateU(last.down); $("#s-up").textContent = fmtRateU(last.up);
    $("#g-top2title").textContent = "Top services";
    hbars($("#g-services"), sv.services.slice(0, 10).map(([s, b]) => ({ s, b })), (r, h) => h ? esc(r.s) : r.s, (r) => r.b);
  }
  drawTraffic(); renderGraphStats(); renderGraphTable();
  if (gHover != null && $("#g-chart")._g?.data[gHover]) {} // keep crosshair position while live data scrolls
  hbars($("#g-protos"), sv.protocols.slice(0, 10).map(([s, b]) => ({ s, b })), (r, h) => h ? esc(r.s) : r.s, (r) => r.b);
  if (!status.sniffing) $("#g-protos").innerHTML = '<p class="muted">Needs packet capture.</p>';
  lastApps = await api("/api/apps");
  const sel = $("#g-app"), cur = sel.value;
  sel.innerHTML = '<option value="">All traffic</option>' + lastApps.filter((a) => a.down + a.up > 0).map((a) => `<option value="${esc(a.key)}">${esc(a.name)}</option>`).join("");
  sel.value = cur;
  if (!status.sniffing) { $("#g-topapps").innerHTML = '<p class="muted">Per-app bandwidth needs packet capture: install Npcap and run NetSentry as Administrator. Live connections per app are still listed under Apps.</p>'; }
  else hbars($("#g-topapps"), lastApps.filter((a) => a.down + a.up > 0).sort((a, b) => (b.down + b.up) - (a.down + a.up)).slice(0, 10),
    (a, h) => h ? `${riskTag(a)} ${esc(a.name)}` : a.name, (a) => a.down + a.up);
}

/* ---------------- status, banner, lockdown bar, away summary ---------------- */
let status = {};
async function loadStatus() {
  status = await api("/api/status");
  $("#ver").textContent = "v" + status.version;
  $("#s-tdown").textContent = fmtB(status.total_down); $("#s-tup").textContent = fmtB(status.total_up);
  const tot = status.wan_bytes + status.lan_bytes;
  $("#s-wanbar").style.width = tot ? (100 * status.wan_bytes / tot).toFixed(1) + "%" : "0";
  if (status.sniffing) {
    const k = (cls, txt) => { const sp = document.createElement("span"); sp.className = "wl"; const sw = document.createElement("i"); sw.className = cls; sp.append(sw, txt); return sp; };
    $("#s-wanlan").replaceChildren(k("w", `Internet ${fmtB(status.wan_bytes)}`), k("l", `Local ${fmtB(status.lan_bytes)}`));
  } else $("#s-wanlan").textContent = "Needs packet capture (run as Administrator with Npcap)";
  const b = $("#badge"); b.textContent = status.unread; b.classList.toggle("hidden", !status.unread);
  const msgs = [];
  if (!status.admin) msgs.push("Running without Administrator rights: packet capture, ARP scanning and firewall control are off.");
  if (status.sniff_error && status.admin && !status.paused) msgs.push(status.sniff_error);
  if (status.paused) msgs.push("Packet capture is paused (Capture tab or tray icon to resume).");
  if (!status.geo) msgs.push("Country/ASN lookups are off until the free GeoIP database downloads (automatic when online; restart NetSentry if this stays).");
  $("#banner").innerHTML = msgs.map(esc).join("<br>"); $("#banner").classList.toggle("hidden", !msgs.length);
  const lb = $("#lockbar");
  if (status.lockdown) {
    lb.innerHTML = `🔒 LOCKDOWN is on — only trusted apps can reach the internet ${esc(until(status.lockdown_until))} <button id="lb-off">Turn off</button>`;
    lb.classList.remove("hidden");
    $("#lb-off").onclick = async () => { const r = await post("/api/firewall", { action: "lockdown", on: false }); toast(r.msg); refresh(); };
  } else lb.classList.add("hidden");
  if (status.away) showAway(status.away);
}
function showAway(a) {
  const li = (arr, f) => arr.length ? `<ul class="awaylist">${arr.map((x) => `<li>${f(x)}</li>`).join("")}</ul>` : '<p class="muted">None.</p>';
  modal(`<h2>While you were away</h2><p class="muted">Since ${esc(fmtDT(a.since))} · ↓ ${fmtB(a.down)} ↑ ${fmtB(a.up)}</p>
    <h3>Important alerts (${a.alerts.length})</h3>${li(a.alerts, (x) => `<span class="tag ${x.severity === "critical" ? "high" : "medium"}">${esc(x.severity)}</span> ${esc(x.title)} <span class="muted small">${esc(fmtDT(x.ts))}</span>`)}
    <h3>New devices (${a.devices.length})</h3>${li(a.devices, (d) => `${esc(d.custom_name || d.friendly || d.hostname || d.vendor || "Unknown")} <span class="mono small">${esc(d.ip)}</span>`)}
    <h3>Apps online for the first time (${a.apps.length})</h3>${li(a.apps, (x) => `<b>${esc(x.name)}</b> <span class="muted small mono">${esc(x.exe)}</span>`)}
    <div class="row"><button class="primary" id="aw-alerts">Open alerts</button></div>`);
  $("#aw-alerts").onclick = () => { closeModal(); showTab("alerts"); };
}

/* ---------------- APPS tab ---------------- */
const riskTag = (a) => a.exe ? `<span class="tag ${a.risk_level}" title="${esc(a.risk_reasons.join("\n"))}">${a.risk_level === "low" ? "OK" : a.risk_level.toUpperCase()}</span>` : '<span class="tag gray">SYS</span>';
const sigTxt = (s) => !s ? "–" : s.status === "Valid" ? `<span class="tag low" title="${esc(s.signer || "")}">Signed</span>` : s.status === "Pending" ? '<span class="muted">checking…</span>' : s.status === "N/A" ? "–" : `<span class="tag high">${esc(s.status)}</span>`;
const vtTxt = (a) => { const v = a.vt; if (!a.sha256) return '<span class="muted">–</span>'; if (!v) return '<span class="muted small">not checked</span>'; if (!v.found) return '<span class="muted small">unknown to VT</span>'; return v.malicious ? `<span class="tag high">${v.malicious} / ${v.malicious + v.suspicious + v.harmless + v.undetected}</span>` : '<span class="tag low">clean</span>'; };
/* ---------- app actions dropdown (shared by Apps and Firewall tabs) ---------- */
function appStatus(a) {
  if (a.blocked) {
    const t = a.blocked.expires ? new Date(a.blocked.expires * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";
    return { cls: "danger", text: (a.blocked.scope === "internet" ? "Internet blocked" : "Blocked") + (t ? " ⏱" + t : ""),
             title: (a.blocked.scope === "internet" ? "Internet blocked, local network allowed" : "All network access blocked") + (t ? " until " + t : " permanently") };
  }
  return { cls: "okb", text: "Allowed", title: "Normal network access" };
}
const mi = (act, key, label, extra = "", cls = "") => `<button data-aa="${act}" data-key="${esc(key)}" ${extra} class="${cls}">${label}</button>`;
function appMenu(a) {
  if (!a.exe) return '<span class="muted small">system</span>';
  const st = appStatus(a), k = a.key, b = a.blocked;
  const items = [
    '<div class="pop-h">Network access</div>',
    b ? mi("allow", k, "✅ Allow (remove block)") : "",
    !b || b.expires || b.scope === "internet" ? mi("block", k, "⛔ Block permanently", "", "dz") : "",
    mi("block", k, "⏱ Block for 1 hour", 'data-min="60"', "dz"), mi("block", k, "⏱ Block for 24 hours", 'data-min="1440"', "dz"),
    b && b.scope === "internet" ? "" : mi("block", k, "🌐 Block internet only (allow local network)", 'data-scope="internet"', "dz"),
    b && b.expires ? mi("extend", k, "➕ Extend block by 1 hour", `data-rule="${esc(b.id)}" data-min="60"`) + mi("extend", k, "📌 Make block permanent", `data-rule="${esc(b.id)}"`) : "",
    '<div class="pop-h">Monitoring</div>',
    mi("trust", k, a.trusted ? "☆ Remove from trusted" : "★ Trust (allowed during Lockdown)", `data-on="${a.trusted ? 0 : 1}"`),
    mi("ignore", k, a.ignored ? "🔔 Stop ignoring (alerts back on)" : "🔕 Ignore (mute alerts for this app)", `data-on="${a.ignored ? 0 : 1}"`),
    mi("watch", k, a.watched ? "👁 Stop watching" : "👁 Watch (alert on every new host)", `data-on="${a.watched ? 0 : 1}"`),
    '<div class="pop-h">Investigate</div>',
    a.sha256 ? mi("vt", k, "🧪 Check on VirusTotal") : "",
    status.windows ? mi("reveal", k, "📂 Show file in Explorer") : "",
    mi("copy-path", k, "📋 Copy file path"), a.sha256 ? mi("copy-hash", k, "📋 Copy SHA-256") : "",
    mi("details", k, "ℹ Details…"),
    mi("kill", k, "✖ End process", "", "dz"),
  ].join("");
  return `<span class="menu"><button class="${st.cls} menu-btn" data-menu title="${esc(st.title)} - click for actions">${esc(st.text)} ▾</button><span class="pop hidden">${items}</span></span>`;
}
const appBadges = (a) => (a.beacons.length ? '<span class="flagtag">beaconing</span>' : "") + (a.doh ? '<span class="flagtag">DoH</span>' : "") +
  (a.upload_heavy ? '<span class="flagtag">heavy upload</span>' : "") + (a.blacklisted ? '<span class="flagtag">known-bad host</span>' : "") +
  (a.trusted ? '<span class="tag low">trusted</span>' : "") + (a.ignored ? '<span class="tag gray" title="Alerts muted">ignored</span>' : "") +
  (a.watched ? '<span class="tag cat-Routing" title="Alerts on every new host">watched</span>' : "");
async function loadApps() {
  const apps = await api("/api/apps");
  lastApps = apps;
  const q = $("#a-search").value.toLowerCase(), act = $("#a-active").checked, risky = $("#a-risky").checked;
  const rows = apps.filter((a) => (!act || a.active) && (!risky || (a.risk_level !== "low" && !a.ignored)) && (!q || (a.name + a.exe + a.hosts.map((h) => h.name + h.ip).join(" ")).toLowerCase().includes(q)));
  $("#a-table tbody").innerHTML = rows.map((a) => {
    const h = a.hosts[0], ver = a.version || {};
    const host = h ? `${flag(h.cc)} ${esc(h.name || h.ip)}${a.host_count > 1 ? `<span class="more">+${a.host_count - 1} more</span>` : ""}` : "";
    return `<tr class="clk risk-${a.ignored ? "low" : a.risk_level}" data-key="${esc(a.key)}"><td>${riskTag(a)}</td><td title="${esc(a.exe)}"><b>${esc(a.name)}</b> ${appBadges(a)}</td>
      <td>${a.in_conns}</td><td>${a.out_conns}</td><td>${esc(ver.CompanyName || "")} ${esc(ver.FileVersion || "")}</td><td>${sigTxt(a.signature)}</td><td>${vtTxt(a)}</td>
      <td>${host}</td><td class="r">${fmtB(a.down)}</td><td class="r">${fmtB(a.up)}</td><td class="actions">${appMenu(a)}</td></tr>`;
  }).join("") || '<tr><td colspan="11" class="muted">No apps seen yet.</td></tr>';
}
async function copyText(t) {
  try { await navigator.clipboard.writeText(t); }
  catch (e) { const ta = document.createElement("textarea"); ta.value = t; document.body.append(ta); ta.select(); document.execCommand("copy"); ta.remove(); }
  toast("Copied: " + t.slice(0, 80));
}
async function runAppAction(btn) {
  const a = lastApps.find((x) => x.key === btn.dataset.key); if (!a) return;
  const act = btn.dataset.aa, name = a.name, min = btn.dataset.min ? +btn.dataset.min : null;
  const send = async (body) => { try { const r = await post("/api/firewall", { exe: a.exe, ...body }); toast(r.msg); } catch (err) { toast(err.message); } };
  switch (act) {
    case "block": {
      const what = btn.dataset.scope === "internet" ? "internet access (local network stays allowed)" : "all network access";
      if (!confirm(`Block ${what} for ${name}${min ? ` for ${min / 60} hour(s)` : ""}?\n\n${a.exe}`)) return;
      await send({ action: "block", minutes: min, scope: btn.dataset.scope || "all" }); break;
    }
    case "allow": await send({ action: "allow" }); break;
    case "extend": try { const r = await post("/api/firewall", { action: "extend", id: btn.dataset.rule, minutes: min }); toast(r.msg); } catch (err) { toast(err.message); } break;
    case "trust": case "ignore": case "watch": await send({ action: act, on: btn.dataset.on === "1" }); break;
    case "kill":
      if (!confirm(`End every running ${name} process now?\n\nUnsaved work in that program will be lost. It may start again later unless you block or remove it.`)) return;
      await send({ action: "kill" }); break;
    case "reveal": await send({ action: "reveal" }); break;
    case "vt": try { const r = await post("/api/vt", { sha256: a.sha256, name }); toast(r.msg); } catch (err) { toast(err.message); } break;
    case "copy-path": return copyText(a.exe);
    case "copy-hash": return copyText(a.sha256);
    case "details": return appModal(a);
  }
  if (tab === "apps") loadApps(); else if (tab === "firewall") loadFirewall();
}
$("#a-table").addEventListener("click", (e) => {
  if (e.target.closest(".menu")) return;          // handled by the global menu handler
  const tr = e.target.closest("tr[data-key]"); if (!tr) return;
  const a = lastApps.find((x) => x.key === tr.dataset.key); if (a) appModal(a);
});
// global: open/close dropdowns, run menu actions
document.addEventListener("click", (e) => {
  const toggle = e.target.closest("[data-menu]");
  if (toggle) {
    e.stopPropagation();
    const pop = toggle.nextElementSibling, wasHidden = pop.classList.contains("hidden");
    $$(".menu .pop").forEach((p) => p.classList.add("hidden"));
    if (wasHidden) placePop(toggle, pop);
    return;
  }
  const item = e.target.closest("[data-aa]");
  if (item) { e.stopPropagation(); $$(".menu .pop").forEach((p) => p.classList.add("hidden")); runAppAction(item); return; }
  const ritem = e.target.closest("[data-ra]");
  if (ritem) { e.stopPropagation(); $$(".menu .pop").forEach((p) => p.classList.add("hidden")); runRuleAction(ritem); return; }
  if (!e.target.closest(".menu")) $$(".menu .pop").forEach((p) => p.classList.add("hidden"));
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape") $$(".menu .pop").forEach((p) => p.classList.add("hidden")); });
// Dropdowns are positioned against the window (position:fixed), so tables with rounded/clipped corners can't cut them off.
function placePop(btn, pop) {
  pop.classList.remove("hidden");
  pop.style.position = "fixed"; pop.style.right = "auto"; pop.style.bottom = "auto";
  pop.style.maxHeight = "";
  const b = btn.getBoundingClientRect(), ph = pop.offsetHeight, pw = pop.offsetWidth;
  const below = innerHeight - b.bottom - 8, above = b.top - 8;
  let top;
  if (ph <= below || below >= above) { top = b.bottom + 4; pop.style.maxHeight = Math.max(160, below - 4) + "px"; }
  else { const h = Math.min(ph, above - 4); top = b.top - h - 4; pop.style.maxHeight = h + "px"; }
  pop.style.top = Math.max(8, top) + "px";
  pop.style.left = Math.max(8, Math.min(b.right - pw, innerWidth - pw - 8)) + "px";
}
const closePops = () => $$(".menu .pop").forEach((p) => p.classList.add("hidden"));
window.addEventListener("scroll", closePops, true);
window.addEventListener("resize", closePops);
function appModal(a) {
  const v = a.version || {}, vt = a.vt;
  const vtLine = !a.sha256 ? "computing hash…" : !vt ? "not checked yet" : !vt.found ? "unknown to VirusTotal (never uploaded there)" :
    `${vt.malicious} malicious · ${vt.suspicious} suspicious · ${vt.harmless + vt.undetected} clean${vt.label ? " · " + vt.label : ""} (checked ${fmtDT(vt.ts)})`;
  modal(`<h2>${esc(a.name)} ${riskTag(a)}</h2>
    ${a.risk_reasons.length ? `<div class="reasons"><b>Why this is flagged</b><ul>${a.risk_reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
      <span class="small">Heuristics, not a verdict. Confirm with VirusTotal and Microsoft Defender before deciding.</span></div>` : ""}
    <div class="kv"><div>Path</div><div class="mono">${esc(a.exe || "–")}</div><div>PIDs</div><div>${esc(a.pids.join(", "))}</div>
    <div>User</div><div>${esc(a.user || "–")}</div><div>Parent process</div><div>${esc(a.parent || "–")}</div>
    <div>Publisher</div><div>${esc(v.CompanyName || "–")}</div><div>Product</div><div>${esc(v.ProductName || v.FileDescription || "–")}</div>
    <div>Version</div><div>${esc(v.FileVersion || "–")}</div><div>Signature</div><div>${a.signature ? esc(a.signature.status + (a.signature.signer ? " · " + a.signature.signer : "")) : "–"}</div>
    <div>SHA-256</div><div class="mono">${esc(a.sha256 || "computing…")}</div>
    <div>VirusTotal</div><div>${esc(vtLine)} ${a.sha256 ? `· <a href="https://www.virustotal.com/gui/file/${esc(a.sha256)}" target="_blank" rel="noopener noreferrer">open ↗</a>` : ""}</div>
    <div>Traffic</div><div>↓ ${fmtB(a.down)} · ↑ ${fmtB(a.up)}${a.upload_heavy ? " · ⚠ " + esc(a.upload_heavy) : ""}</div>
    <div>DNS-over-HTTPS</div><div>${a.doh ? "yes — resolves names via an encrypted DNS provider" : "no"}</div>
    <div>First seen</div><div>${fmtDT(a.first_seen)}</div></div>
    <div class="row">${a.exe ? `<button id="am-trust" class="${a.trusted ? "" : "okb"}">${a.trusted ? "Remove from trusted" : "Mark as trusted"}</button>` : ""}
      ${a.sha256 ? '<button id="am-vt">Check on VirusTotal now</button>' : ""}</div>
    ${a.beacons.length ? `<h3>Beaconing (regular check-ins)</h3><table class="tbl"><thead><tr><th>Host</th><th>Every</th><th>Times</th><th>Regularity</th><th>Last</th></tr></thead><tbody>
      ${a.beacons.map((b) => `<tr><td>${esc(b.name || b.ip)}</td><td>${esc(b.period)} s</td><td>${b.count}</td><td>${Math.round(b.consistency * 100)}%</td><td>${esc(ago(b.last))}</td></tr>`).join("")}</tbody></table>` : ""}
    <h3>Hosts (${a.host_count})</h3>
    <table class="tbl"><thead><tr><th>Host</th><th>IP</th><th>Country</th><th>ASN</th><th class="r">Bytes</th></tr></thead><tbody>
    ${a.hosts.map((h) => `<tr><td>${esc(h.name || "")}</td><td class="mono">${esc(h.ip)}</td><td>${flag(h.cc)} ${esc(h.country || "")}</td><td>${esc(h.org || "")}</td><td class="r">${fmtB(h.bytes)}</td></tr>`).join("")}
    </tbody></table>`);
  const t = $("#am-trust"); if (t) t.onclick = async () => { const r = await post("/api/firewall", { action: "trust", exe: a.exe, on: !a.trusted }).catch((e) => ({ msg: e.message })); toast(r.msg); closeModal(); loadApps(); };
  const vb = $("#am-vt"); if (vb) vb.onclick = async () => { try { const r = await post("/api/vt", { sha256: a.sha256, name: a.name }); toast(r.msg); } catch (e) { toast(e.message); } };
}
["#a-search", "#a-active", "#a-risky"].forEach((s) => $(s).addEventListener("input", loadApps));

/* ---------------- FIREWALL tab ---------------- */
async function loadFirewall() {
  const fw = await api("/api/firewall");
  $("#fw-mode").value = fw.mode;
  $("#fw-status").textContent = !fw.supported ? "Firewall control is Windows-only." : !fw.admin ? "Run NetSentry as Administrator to change firewall rules." :
    "Windows Defender Firewall: " + Object.entries(fw.profiles).map(([k, v]) => `${k} ${v}`).join(", ");
  const lk = fw.lockdown || {};
  $("#fw-lock").textContent = lk.on ? "Turn lockdown OFF" : "Turn lockdown ON";
  $("#fw-lock").className = lk.on ? "okb" : "danger";
  $("#fw-lkstate").textContent = lk.on ? `Active since ${fmtDT(lk.since)} ${until(lk.until)}` : "";
  $("#fw-trusted").innerHTML = fw.trusted.length ? fw.trusted.map((t) => `<div class="feedrow"><span class="mono">${esc(t)}</span><button data-untrust="${esc(t)}">Remove</button></div>`).join("")
    : '<span class="muted">No trusted apps yet. Open an app in the Apps tab and press “Mark as trusted”. Your browser and essentials (e.g. 1Password, Signal) are good candidates.</span>';
  const ruleMenu = (r) => {
    const its = [`<button data-ra="remove" data-id="${esc(r.id)}" class="okb">✅ Remove block${r.type === "app" ? " (allow app)" : ""}</button>`,
      `<button data-ra="extend" data-id="${esc(r.id)}" data-min="60">➕ ${r.expires ? "Extend by" : "Expire in"} 1 hour</button>`,
      `<button data-ra="extend" data-id="${esc(r.id)}" data-min="1440">➕ ${r.expires ? "Extend by" : "Expire in"} 24 hours</button>`,
      r.expires ? `<button data-ra="extend" data-id="${esc(r.id)}">📌 Make permanent</button>` : "",
      r.type !== "app" ? `<button data-ra="copy" data-id="${esc(r.id)}" data-val="${esc(r.target)}">📋 Copy target</button>` : ""].join("");
    return `<span class="menu"><button class="danger menu-btn" data-menu>${r.expires ? "Temporary" : "Blocked"} ▾</button><span class="pop hidden">${its}</span></span>`;
  };
  const kind = (r) => r.type === "app" ? (r.scope === "internet" ? "app · internet only" : "app") : r.type;
  $("#fw-rules tbody").innerHTML = fw.rules.map((r) => `<tr><td>${esc(kind(r))}</td><td class="mono" title="${esc(r.target)}">${esc(r.type === "app" ? r.target.split(/[\\/]/).pop() : r.target)}${r.count ? ` <span class="muted">(${r.count} ranges)</span>` : ""}${r.ips ? ` <span class="muted">(${r.ips.length} IPs)</span>` : ""}</td>
    <td>${esc(fmtDT(r.created))}</td><td>${r.expires ? esc(fmtDT(r.expires)) : "never"}</td><td class="actions">${ruleMenu(r)}</td></tr>`).join("") || '<tr><td colspan="5" class="muted">No NetSentry rules.</td></tr>';
  // every app NetSentry has seen, with the same actions menu as the Apps tab
  lastApps = await api("/api/apps");
  const q = ($("#fw-asearch").value || "").toLowerCase(), only = $("#fw-aonly").checked;
  const rows = lastApps.filter((a) => a.exe && (!only || a.blocked || a.trusted || a.ignored || a.watched) && (!q || (a.name + a.exe).toLowerCase().includes(q)));
  $("#fw-apps tbody").innerHTML = rows.map((a) => `<tr data-key="${esc(a.key)}"><td title="${esc(a.exe)}"><b>${esc(a.name)}</b> ${appBadges(a)}<div class="muted small mono">${esc(a.exe)}</div></td>
    <td>${riskTag(a)}</td><td class="r">${fmtB(a.down + a.up)}</td><td>${esc(ago(a.last_seen))}</td><td class="actions">${appMenu(a)}</td></tr>`).join("")
    || `<tr><td colspan="5" class="muted">${only ? "No apps have a rule or policy yet." : "No apps seen yet."}</td></tr>`;
}
$("#fw-lock").onclick = async () => {
  const on = $("#fw-lock").textContent.includes("ON");
  if (on && !confirm("Lockdown blocks ALL outbound traffic except trusted apps and Windows networking. Browsers and other apps lose internet access unless trusted. Continue?")) return;
  try { const r = await post("/api/firewall", { action: "lockdown", on, minutes: +$("#fw-lkdur").value || null }); toast(r.msg); } catch (e) { toast(e.message); }
  refresh();
};
$("#fw-removeall").onclick = async () => {
  if (!confirm("Remove ALL NetSentry firewall rules?\n\nThis turns Lockdown off, unblocks every app, domain, IP and country NetSentry blocked, and deletes leftover NetSentry rules in Windows Firewall. Your trusted, ignored and watched lists are kept.")) return;
  try { const r = await post("/api/firewall", { action: "remove_all", confirm: "REMOVE" }); toast(r.msg, 8000); } catch (e) { toast(e.message); }
  loadFirewall(); refresh();
};
$("#fw-mode").onchange = async (e) => {
  if (e.target.value === "block_new" && !confirm("Every app that makes its FIRST internet connection from now on will be blocked until you unblock it (trusted apps excepted). Continue?")) { e.target.value = "off"; return; }
  await post("/api/firewall", { action: "mode", mode: e.target.value }); toast("Policy saved");
};
$("#fw-add").onclick = async () => {
  const target = $("#fw-target").value.trim(); if (!target) return toast("Enter a domain, IP or country code");
  try { const r = await post("/api/firewall", { action: $("#fw-kind").value, target, minutes: +$("#fw-dur").value || null }); toast(r.msg); if (r.ok) $("#fw-target").value = ""; } catch (e) { toast(e.message); }
  loadFirewall();
};
$("#tab-firewall").addEventListener("click", async (e) => {
  const ut = e.target.closest("[data-untrust]");
  if (ut) { const r = await post("/api/firewall", { action: "trust", exe: ut.dataset.untrust, on: false }).catch((x) => ({ msg: x.message })); toast(r.msg); loadFirewall(); }
});
["#fw-asearch", "#fw-aonly"].forEach((sel) => $(sel).addEventListener("input", loadFirewall));
async function runRuleAction(btn) {
  const id = btn.dataset.id, act = btn.dataset.ra;
  if (act === "copy") return copyText(btn.dataset.val);
  try {
    const r = act === "remove" ? await post("/api/firewall", { action: "remove", id })
      : await post("/api/firewall", { action: "extend", id, minutes: btn.dataset.min ? +btn.dataset.min : null });
    toast(r.msg);
  } catch (err) { toast(err.message); }
  loadFirewall();
}

/* ---------------- HOSTS tab ---------------- */
async function loadHosts() {
  const [hosts, countries] = await Promise.all([api("/api/hosts"), api("/api/countries")]);
  const q = $("#h-search").value.toLowerCase(), wan = $("#h-wan").checked, fav = $("#h-fav").checked, bad = $("#h-bad").checked;
  const rows = hosts.filter((h) => (!wan || !h.local) && (!fav || h.favorite) && (!bad || h.blacklisted || h.flags.length) &&
    (!q || [h.ip, h.name, h.country, h.org, h.asn, h.apps.join(" ")].join(" ").toLowerCase().includes(q))).slice(0, 500);
  $("#h-table tbody").innerHTML = rows.map((h) => `<tr class="${h.blacklisted ? "risk-high" : h.flags.length ? "risk-medium" : ""}"><td><span class="star ${h.favorite ? "on" : ""}" data-ip="${esc(h.ip)}">★</span></td>
    <td title="${esc(h.ip)}">${h.blacklisted ? `<span class="tag high" title="${esc(h.blacklisted)}">KNOWN BAD</span> ` : ""}${esc(h.name || h.ip)}${h.flags.map((f) => `<span class="flagtag">${esc(f)}</span>`).join("")}<div class="muted small mono">${esc(h.name ? h.ip : "")}</div></td>
    <td>${flag(h.cc)} ${esc(h.country || "")}</td><td>${h.asn ? "AS" + esc(h.asn) + " " : ""}${esc(h.org || "")}</td>
    <td title="${esc(h.apps.join(", "))}">${esc(h.apps.slice(0, 2).join(", "))}${h.apps.length > 2 ? ` <span class="more">+${h.apps.length - 2}</span>` : ""}</td>
    <td>${esc(h.services.join(", "))}</td><td class="r">${fmtB(h.down)}</td><td class="r">${fmtB(h.up)}</td>
    <td>${h.local ? "" : h.blocked ? `<button class="okb" data-rm="${esc(h.blocked)}">Unblock</button>` : `<button class="danger" data-block="${esc(h.name || h.ip)}" data-kind="${h.name ? "block_domain" : "block_ip"}">Block</button>`}</td></tr>`).join("") || '<tr><td colspan="9" class="muted">No hosts yet.</td></tr>';
  hbars($("#h-countries"), countries.filter((c) => c.cc !== "LAN").slice(0, 25), (c, h) => h ? `${flag(c.cc)} ${esc(c.country)} <span class="muted small">(${c.hosts})</span>` : c.country, (c) => c.bytes);
  $("#geo-note").textContent = status.geo ? "" : "Countries appear once the free GeoIP database has downloaded (automatic when online).";
}
$("#h-table").addEventListener("click", async (e) => {
  const s = e.target.closest(".star"), bl = e.target.closest("[data-block]"), rm = e.target.closest("[data-rm]");
  if (s) { await post("/api/favorite", { kind: "host", value: s.dataset.ip, on: !s.classList.contains("on") }); loadHosts(); }
  if (bl) {
    if (!confirm(`Block ${bl.dataset.block} for all apps?`)) return;
    const r = await post("/api/firewall", { action: bl.dataset.kind, target: bl.dataset.block }).catch((x) => ({ msg: x.message })); toast(r.msg); loadHosts();
  }
  if (rm) { const r = await post("/api/firewall", { action: "remove", id: rm.dataset.rm }).catch((x) => ({ msg: x.message })); toast(r.msg); loadHosts(); }
});
["#h-search", "#h-wan", "#h-fav", "#h-bad"].forEach((s) => $(s).addEventListener("input", loadHosts));

/* ---------------- DNS tab ---------------- */
let dnView = "domains", dnSrc = "pc";
try { dnSrc = localStorage.getItem("ns-dn-src") || "pc"; } catch (e) {}
$("#dn-view").addEventListener("click", (e) => { const b = e.target.closest("button"); if (!b) return; dnView = b.dataset.v; $$("#dn-view button").forEach((x) => x.classList.toggle("on", x === b)); loadDns(); });
$("#dn-src").addEventListener("click", (e) => {
  const b = e.target.closest("button"); if (!b) return; dnSrc = b.dataset.s;
  try { localStorage.setItem("ns-dn-src", dnSrc); } catch (err) {}
  if (dnSrc === "pc" && dnView === "devices") dnView = "domains";
  loadDns();
});
["#dn-search", "#dn-flag", "#dn-client"].forEach((s) => $(s).addEventListener("input", loadDns));
async function loadDns() {
  $$("#dn-src button").forEach((x) => x.classList.toggle("on", x.dataset.s === dnSrc));
  $$("#dn-view .netonly").forEach((x) => x.classList.toggle("hidden", dnSrc !== "net"));
  $$("#dn-view button").forEach((x) => x.classList.toggle("on", x.dataset.v === dnView));
  $("#dn-client").classList.toggle("hidden", dnSrc !== "net");
  $("#dn-foot").classList.toggle("hidden", dnSrc === "net");
  $("#dn-netnote").classList.add("hidden");
  return dnSrc === "net" ? loadDnsNet() : loadDnsPc();
}
async function loadDnsNet() {
  const d = await api("/api/netdns?client=" + encodeURIComponent($("#dn-client").value)), q = $("#dn-search").value.toLowerCase(), fl = $("#dn-flag").checked;
  const note = $("#dn-netnote");
  if (d.source === "none" || !d.source) {
    note.innerHTML = 'Whole-network DNS needs <b>Pi-hole</b> or <b>AdGuard Home</b> on your network. Connect it in <a href="#" data-goto="settings">Settings → Network-wide DNS</a> (<a href="#" class="help-link" data-help="h-netdns">how to set it up</a>).';
    note.classList.remove("hidden"); $("#dn-table tbody").innerHTML = ""; $("#dn-table thead").innerHTML = ""; $("#dn-count").textContent = ""; return;
  }
  if (d.error) { note.textContent = `Can't read ${d.url}: ${d.error}`; note.classList.remove("hidden"); }
  const sel = $("#dn-client"), cur = sel.value;
  sel.innerHTML = '<option value="">All devices</option>' + d.clients.map((c) => `<option value="${esc(c.ip)}">${esc(c.name || c.ip)} (${esc(c.ip)})</option>`).join("");
  sel.value = cur;
  $("#dn-count").textContent = `${d.clients.length} devices · ${d.flavor === "adguard" ? "AdGuard Home" : "Pi-hole"}${d.last_ok ? " · updated " + ago(d.last_ok) : ""}`;
  if (dnView === "devices") {
    $("#dn-table").className = "tbl fixed";
    $("#dn-table colgroup").innerHTML = '<col style="width:24%"><col style="width:14%"><col style="width:10%"><col style="width:10%"><col><col style="width:11%">';
    $("#dn-table thead").innerHTML = "<tr><th>Device</th><th>IP</th><th class='r'>Lookups</th><th class='r'>Blocked</th><th>Most looked-up</th><th>Last</th></tr>";
    $("#dn-table tbody").innerHTML = d.clients.filter((c) => !q || [c.name, c.ip, c.top.map((t) => t[0]).join(" ")].join(" ").toLowerCase().includes(q)).map((c) =>
      `<tr class="clk" data-client="${esc(c.ip)}"><td><b>${esc(c.name || c.ip)}</b></td><td class="mono">${esc(c.ip)}</td><td class="r">${c.queries.toLocaleString()}</td><td class="r">${c.blocked.toLocaleString()}</td>
       <td class="small" title="${esc(c.top.map((t) => t[0]).join(", "))}">${esc(c.top.slice(0, 4).map((t) => t[0]).join(" · "))}</td><td>${esc(ago(c.last))}</td></tr>`).join("") || '<tr><td colspan="6" class="muted">No queries read yet.</td></tr>';
  } else if (dnView === "domains") {
    $("#dn-table").className = "tbl fixed domains";
    $("#dn-table colgroup").innerHTML = '<col class="w-dom"><col class="w-flags"><col class="w-n">';
    $("#dn-table thead").innerHTML = "<tr><th>Domain</th><th>Flags</th><th class='r'>Lookups</th></tr>";
    const rows = d.domains.filter((x) => (!fl || x.flags.length || x.threat) && (!q || x.name.includes(q)));
    $("#dn-table tbody").innerHTML = rows.map((x) => `<tr class="${x.threat ? "risk-high" : x.flags.length ? "risk-medium" : ""}"><td title="${esc(x.name)}"><b>${esc(x.name)}</b></td>
      <td class="wrap">${x.threat ? `<span class="tag high" title="${esc(x.threat)}">KNOWN BAD</span>` : ""}${x.flags.map((f) => `<span class="flagtag">${esc(f)}</span>`).join("")}</td><td class="r">${x.count.toLocaleString()}</td></tr>`).join("") || '<tr><td colspan="3" class="muted">Nothing yet.</td></tr>';
  } else {
    $("#dn-table").className = "tbl fixed log";
    $("#dn-table colgroup").innerHTML = '<col class="w-time"><col style="width:22%"><col class="w-dom"><col class="w-type"><col style="width:12%">';
    $("#dn-table thead").innerHTML = "<tr><th>Time</th><th>Device</th><th>Domain</th><th>Type</th><th>Result</th></tr>";
    $("#dn-table tbody").innerHTML = d.recent.filter((x) => !q || [x.domain, x.device, x.ip].join(" ").toLowerCase().includes(q)).slice(0, 500).map((x) =>
      `<tr><td>${esc(fmtT(x.t))}</td><td title="${esc(x.ip)}">${esc(x.device)}</td><td title="${esc(x.domain)}">${esc(x.domain)}</td><td>${esc(x.type)}</td><td>${x.blocked ? '<span class="tag gray">blocked</span>' : "allowed"}</td></tr>`).join("") || '<tr><td colspan="5" class="muted">No queries read yet.</td></tr>';
  }
}
$("#dn-table").addEventListener("click", (e) => { const tr = e.target.closest("tr[data-client]"); if (!tr) return; $("#dn-client").value = tr.dataset.client; dnView = "domains"; loadDns(); });
document.addEventListener("click", (e) => { const g = e.target.closest("[data-goto]"); if (!g) return; e.preventDefault(); const b = $(`#tabs button[data-tab="${g.dataset.goto}"]`); if (b) b.click(); });
async function loadDnsPc() {
  const d = await api("/api/dns"), q = $("#dn-search").value.toLowerCase(), fl = $("#dn-flag").checked;
  $("#dn-count").textContent = `${d.total} domains seen this session`;
  if (dnView === "domains") {
    $("#dn-table").className = "tbl fixed domains";
    $("#dn-table colgroup").innerHTML = '<col class="w-dom"><col class="w-flags"><col class="w-apps"><col class="w-n"><col class="w-ans"><col class="w-last">';
    $("#dn-table thead").innerHTML = "<tr><th>Domain</th><th>Flags</th><th>Apps</th><th class='r'>Lookups</th><th>Resolves to</th><th>Last</th></tr>";
    const rows = d.domains.filter((x) => (!fl || x.flags.length || x.threat) && (!q || [x.name, x.apps.join(" "), x.answers.join(" ")].join(" ").toLowerCase().includes(q))).slice(0, 600);
    $("#dn-table tbody").innerHTML = rows.map((x) => `<tr class="${x.threat ? "risk-high" : x.flags.length ? "risk-medium" : ""}"><td title="${esc(x.name)}"><b>${esc(x.name)}</b></td>
      <td class="wrap">${x.threat ? `<span class="tag high" title="${esc(x.threat)}">KNOWN BAD</span>` : ""}${x.flags.map((f) => `<span class="flagtag">${esc(f)}</span>`).join("")}</td>
      <td title="${esc(x.apps.join(", "))}">${esc(x.apps.join(", "))}</td><td class="r">${x.count}</td><td class="mono small" title="${esc(x.answers.join(", "))}">${esc(x.answers.slice(0, 3).join(", "))}${x.answers.length > 3 ? " …" : ""}</td><td>${esc(ago(x.last))}</td></tr>`).join("") || '<tr><td colspan="6" class="muted">No DNS activity yet.</td></tr>';
  } else {
    $("#dn-table").className = "tbl fixed log";
    $("#dn-table colgroup").innerHTML = '<col class="w-time"><col class="w-dom"><col class="w-type"><col class="w-src"><col class="w-ans">';
    $("#dn-table thead").innerHTML = "<tr><th>Time</th><th>Domain</th><th>Type</th><th>Source</th><th>Answers</th></tr>";
    const rows = d.recent.filter((x) => !q || [x.name, x.answers.join(" ")].join(" ").toLowerCase().includes(q)).slice(0, 500);
    $("#dn-table tbody").innerHTML = rows.map((x) => `<tr><td>${esc(fmtT(x.t))}</td><td>${esc(x.name)}</td><td>${esc(x.type)}</td><td>${esc(x.source)}</td><td class="mono small">${esc(x.answers.join(", "))}</td></tr>`).join("") || '<tr><td colspan="5" class="muted">Live log needs packet capture.</td></tr>';
  }
}

/* ---------------- CONNECTIONS tab ---------------- */
let cSort = { key: null, dir: 1 };
try { cSort = JSON.parse(localStorage.getItem("ns-conn-sort")) || cSort; } catch (e) {}
const ipSortKey = (ip) => {
  if (!ip || ip === "*") return "~";
  if (ip.includes(":")) return "1" + ip.toLowerCase();             // IPv6 after IPv4
  return "0" + ip.split(".").map((o) => o.padStart(3, "0")).join(".");
};
const CONN_SORT = {
  app: (c) => (c.app || "").toLowerCase(), proto: (c) => c.proto, service: (c) => (c.service || "").toLowerCase(),
  local: (c) => ipSortKey(c.laddr) + ":" + String(c.lport || 0).padStart(5, "0"),
  remote: (c) => ipSortKey(c.raddr) + ":" + String(c.rport || 0).padStart(5, "0"),
  domain: (c) => c.rname ? c.rname.split(".").slice(-2).join(".") + " " + c.rname : "~", country: (c) => c.country || "~",
  state: (c) => c.status || "", dir: (c) => c.listening ? 2 : c.inbound ? 1 : 0,
  traffic: (c) => (c.bytes_down || 0) + (c.bytes_up || 0),
};
function matchType(c, t) {
  if (!t) return true;
  if (t === "TCP" || t === "UDP" || t === "SCTP" || t === "DCCP") return c.proto === t;
  if (t === "QUIC") return (c.service || "").startsWith("QUIC");
  if (t === "WebSocket") return (c.service || "").startsWith("WebSocket");
  if (t === "ICMP") return c.proto === "ICMP" || c.proto === "ICMPv6";
  return c.category === t;
}
function paintSortHeaders() {
  $$("#c-table th[data-sort]").forEach((th) => { th.classList.toggle("asc", th.dataset.sort === cSort.key && cSort.dir === 1); th.classList.toggle("desc", th.dataset.sort === cSort.key && cSort.dir === -1); });
}
async function loadConns() {
  const listen = $("#c-listen").checked;
  const d = await api("/api/connections" + (listen ? "?listening=1" : ""));
  const conns = d.connections, type = $("#c-proto").value;
  const q = $("#c-search").value.toLowerCase(), est = $("#c-est").checked;
  let rows = conns.filter((c) => matchType(c, type) &&
    (!est || c.listening || c.status === "ESTABLISHED" || c.proto !== "TCP") &&
    (!q || [c.app, c.raddr, c.rname, c.country, c.rport, c.lport, c.service, c.proto, c.category].join(" ").toLowerCase().includes(q)));
  if (cSort.key && CONN_SORT[cSort.key]) {
    const f = CONN_SORT[cSort.key];
    rows = rows.map((c, i) => [f(c), i, c]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] - b[1]) * (a[0] === b[0] ? 1 : cSort.dir)).map((x) => x[2]);
  }
  paintSortHeaders();
  const counts = {};
  conns.filter((c) => !c.listening).forEach((c) => { const k = ["TCP", "UDP"].includes(c.proto) ? c.proto : (c.proto === "ICMPv6" ? "ICMP" : c.proto); counts[k] = (counts[k] || 0) + 1; });
  const nl = conns.filter((c) => c.listening).length;
  $("#c-count").textContent = Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`).join(" · ") + (listen ? ` · listening ${nl}` : "");
  const note = $("#c-note");
  if (!d.sniffing) {
    note.innerHTML = "<b>Why only TCP?</b> UDP, ICMP, tunnels (GRE/IPsec), SCTP, DCCP and routing protocols have no entry in Windows' connection list — NetSentry sees them only through <b>packet capture</b>, which is off right now" +
      (status.sniff_error ? ": " + esc(status.sniff_error) : ".") + " Tick <b>Show listening ports</b> to see the UDP ports apps have open.";
    note.classList.remove("hidden");
  } else note.classList.add("hidden");
  const traffic = (c) => c.bytes_down == null ? '<span class="muted">–</span>' : `${fmtB(c.bytes_down)} / ${fmtB(c.bytes_up)}`;
  const ep = (ip, port) => `${esc(ip)}${port ? ":" + esc(port) : ""}`;
  const remote = (c) => c.listening ? `<span class="muted">any</span>${c.exposed ? ' <span class="flagtag" title="Listening on all network interfaces - reachable from your LAN unless the firewall blocks it">all interfaces</span>' : ""}` : ep(c.raddr, c.rport);
  const protoTag = (c) => `<span class="tag ${c.proto === "TCP" ? "gray" : c.proto === "UDP" ? "medium" : "cat-" + esc(c.category)}" title="${esc(c.category || "")}">${esc(c.proto)}</span>`;
  $("#c-table tbody").innerHTML = rows.map((c) => `<tr class="${c.threat ? "risk-high" : c.suspicious_port ? "risk-medium" : ""}"><td>${esc(c.app)} <span class="muted small">${esc(c.pid ?? "")}</span></td>
    <td>${protoTag(c)}</td><td class="wrap">${esc(c.service || "")}${c.category === "Tunnel" || c.category === "Routing" ? ` <span class="muted small">${esc(c.category.toLowerCase())}</span>` : ""}${c.suspicious_port ? ` <span class="tag medium" title="Suspicious port - see Help">⚠ ${esc(c.suspicious_port)}</span>` : ""}</td>
    <td class="mono">${ep(c.laddr, c.lport)}</td><td class="mono">${remote(c)}${c.threat ? ` <span class="tag high" title="Listed by ${esc(c.threat)}">KNOWN BAD</span>` : ""}</td>
    <td>${esc(c.rname || "")}</td><td>${c.listening ? "" : flag(c.cc) + " " + esc(c.country || "")}</td><td>${esc(c.status)}</td>
    <td>${c.listening ? "listening" : c.inbound ? "⬇ in" : "⬆ out"}</td><td class="r small">${traffic(c)}</td></tr>`).join("")
    || '<tr><td colspan="10" class="muted">No connections match.</td></tr>';
}
$("#c-table thead").addEventListener("click", (e) => {
  const th = e.target.closest("th[data-sort]"); if (!th) return;
  const k = th.dataset.sort;
  if (cSort.key === k) { if (cSort.dir === -1) cSort = { key: null, dir: 1 }; else cSort.dir = -1; }   // asc -> desc -> off
  else cSort = { key: k, dir: k === "traffic" ? -1 : 1 };                                          // traffic starts biggest-first
  try { localStorage.setItem("ns-conn-sort", JSON.stringify(cSort)); } catch (err) {}
  loadConns();
});
["#c-search", "#c-est", "#c-listen", "#c-proto"].forEach((s) => $(s).addEventListener("input", loadConns));

/* ---------------- DEVICES tab ---------------- */
const dIcon = (t) => ({ "Router / gateway": "📡", "This computer": "💻", "Computer": "💻", "Raspberry Pi": "🍓", "TV / media": "📺", "Streaming box": "📺", "Printer": "🖨️", "Phone / tablet": "📱", "Phone / laptop (private MAC)": "📱", "Smart-home / IoT": "💡", "Smart appliance": "🍳", "Apple device": "🍎", "Google / Nest device": "🔊", "Amazon device (Echo/Fire/Ring)": "🔊", "Sonos speaker": "🔊", "Nintendo console": "🎮", "Router / network gear": "📡", "Ring camera/doorbell": "📷" }[t] || "❔");
let devices = [];
const ipNum = (ip) => (ip || "0.0.0.0").split(".").reduce((a, b) => a * 256 + (+b || 0), 0);
async function loadDevices() {
  const d = await api("/api/devices"); devices = d.devices;
  const n = d.net || {};
  $("#d-net").textContent = `${d.wifi && d.wifi.ssid ? "📶 " + d.wifi.ssid + " · " : ""}${n.cidr || "no network"} · gateway ${n.gateway || "?"}`;
  $("#d-when").textContent = d.scanning ? "Scanning…" : "Scanned " + ago(d.last_scan) + ` · ${devices.filter((x) => x.online).length} online / ${devices.length} known`;
  $("#d-auto").value = String(d.autoscan_minutes); if (d.offline_minutes) $("#d-offline").value = String(d.offline_minutes);
  const q = $("#d-search").value.toLowerCase();
  const rows = devices.filter((x) => !q || [x.display_name, x.hostname, x.vendor, x.model, x.ip, x.mac, x.dtype].join(" ").toLowerCase().includes(q))
    .sort((a, b) => (b.online - a.online) || ipNum(a.ip) - ipNum(b.ip));
  $("#d-table tbody").innerHTML = rows.map((x) => `<tr class="clk" data-mac="${esc(x.mac)}"><td><span class="dot ${x.online ? "on" : ""}"></span></td>
    <td title="${esc(x.dtype)}">${dIcon(x.dtype)} <span class="small">${esc(x.dtype)}</span></td>
    <td><b>${esc(x.display_name || "Unnamed")}</b>${x.trusted ? ' <span class="tag low">trusted</span>' : ' <span class="tag gray">unreviewed</span>'}${x.services ? `<div class="muted small">${esc(x.services.split(",").slice(0, 4).join(" · "))}</div>` : ""}</td>
    <td>${esc(x.model || x.vendor || (x.randomized ? "Private (randomized) MAC" : "Unknown"))}${x.model && x.vendor ? `<div class="muted small">${esc(x.vendor)}</div>` : ""}</td><td class="mono">${esc(x.ip)}</td><td class="mono">${esc(x.mac)}</td>
    <td>${esc(ago(x.last_seen))}</td><td>${esc(fmtDT(x.first_seen))}</td><td><button data-edit="${esc(x.mac)}">Edit</button></td></tr>`).join("") || '<tr><td colspan="9" class="muted">Press Scan.</td></tr>';
  if (!loadDevices._wifi) { loadDevices._wifi = true; loadWifi(); }
}
async function loadWifi() {
  const w = await api("/api/wifi");
  if (!w.networks.length) { $("#d-wifi").textContent = status.windows ? "No Wi-Fi networks visible (wired connection?)." : "Wi-Fi survey is Windows-only."; return; }
  $("#d-wifi").innerHTML = `<table class="tbl"><thead><tr><th>SSID</th><th>Security</th><th>Access points (BSSID · signal · channel)</th></tr></thead><tbody>${w.networks.map((n) =>
    `<tr class="${n.ssid === w.current.ssid ? "risk-medium" : ""}"><td>${esc(n.ssid || "(hidden)")}${n.ssid === w.current.ssid ? ' <span class="tag low">connected</span>' : ""}</td><td>${esc(n.auth)} / ${esc(n.encryption)}</td>
    <td class="mono small">${n.bssids.map((b) => esc(`${b.bssid} · ${b.signal} · ch ${b.channel}`)).join("<br>")}</td></tr>`).join("")}</tbody></table>`;
}
$("#d-scan").onclick = async () => { await post("/api/scan", {}); toast("Scanning your network (ARP + mDNS + UPnP + NetBIOS)…"); setTimeout(loadDevices, 800); };
$("#d-search").oninput = loadDevices;
$("#d-offline").onchange = async (e) => { await post("/api/settings", { offline_minutes: +e.target.value }); toast("Offline alert time saved"); };
$("#d-auto").onchange = async (e) => { await post("/api/settings", { autoscan_minutes: +e.target.value }); toast("Auto-scan updated"); };
$("#d-table").addEventListener("click", (e) => {
  const tr = e.target.closest("tr[data-mac]"); if (!tr) return;
  const x = devices.find((d) => d.mac === tr.dataset.mac); if (!x) return;
  modal(`<h2>${dIcon(x.dtype)} ${esc(x.display_name || "Unnamed device")}</h2>
    <div class="kv"><div>IP</div><div class="mono">${esc(x.ip)}</div><div>MAC</div><div class="mono">${esc(x.mac)}${x.randomized ? " (randomized / private address)" : ""}</div>
    <div>Vendor</div><div>${esc(x.vendor || "Unknown")}</div><div>Model</div><div>${esc(x.model || "–")}</div>
    <div>Names seen</div><div>${esc([x.friendly && "UPnP/Cast: " + x.friendly, x.mdns_name && "Bonjour: " + x.mdns_name, x.netbios && "NetBIOS: " + x.netbios, x.dhcp_hostname && "DHCP: " + x.dhcp_hostname, x.hostname && "DNS: " + x.hostname].filter(Boolean).join(" · ") || "–")}</div>
    <div>Services</div><div>${esc(x.services || "–")}</div><div>Software</div><div>${esc(x.ssdp_server || x.dhcp_vendor || "–")}</div>
    <div>Type (guess)</div><div>${esc(x.dtype)}</div><div>First seen</div><div>${esc(fmtDT(x.first_seen))}</div><div>Last seen</div><div>${esc(fmtDT(x.last_seen))}</div></div>
    <label class="block">Custom name <input id="dv-name" value="${esc(x.custom_name || "")}"></label>
    <label class="block">Notes <input id="dv-notes" value="${esc(x.notes || "")}"></label>
    <label class="chk"><input type="checkbox" id="dv-trust" ${x.trusted ? "checked" : ""}> I recognise this device (trusted)</label>
    <label class="chk"><input type="checkbox" id="dv-imp" ${x.important ? "checked" : ""}> Important: alert me when it goes offline <span class="muted small">(best for always-on devices: cameras, NAS, printers, smart hubs; phones often sleep)</span></label>
    <h3>When it was online</h3><div id="dv-presence" class="presence"><span class="muted small">Loading…</span></div>
    <div id="dv-dns"></div>
    <div class="row"><button class="primary" id="dv-save">Save</button><button id="dv-probe">Check open ports</button><button class="danger" id="dv-del">Forget device</button></div>
    <div id="dv-ports" class="small"></div>`);
  $("#dv-save").onclick = async () => { await post("/api/device", { mac: x.mac, custom_name: $("#dv-name").value, notes: $("#dv-notes").value, trusted: $("#dv-trust").checked, important: $("#dv-imp").checked }); closeModal(); loadDevices(); };
  loadPresence(x);
  $("#dv-del").onclick = async () => { if (!confirm("Forget this device? It will reappear (and alert) if seen again.")) return; await post("/api/device", { mac: x.mac, delete: true }); closeModal(); loadDevices(); };
  $("#dv-probe").onclick = async () => { $("#dv-ports").textContent = "Checking common ports…"; try { const r = await api("/api/device/probe?ip=" + encodeURIComponent(x.ip)); $("#dv-ports").innerHTML = r.ports.length ? "Open: " + r.ports.map((p) => `<span class="tag gray">${esc(p.port)} ${esc(p.service)}</span>`).join(" ") : "No common ports open."; } catch (err) { $("#dv-ports").textContent = err.message; } };
});

async function loadPresence(x) {
  const d = await api(`/api/device/presence?mac=${encodeURIComponent(x.mac)}&days=7`);
  const box = $("#dv-presence"); box.replaceChildren();
  const strip = (label, days) => {
    const t1 = d.now, t0 = t1 - days * 86400;
    const row = document.createElement("div"); row.className = "pr-row";
    const l = document.createElement("span"); l.className = "pr-l muted small"; l.textContent = label;
    const track = document.createElement("div"); track.className = "pr-track";
    let on = 0;
    for (const iv of d.intervals) {
      const a = Math.max(iv.start, t0), b = Math.min(Math.max(iv.end, iv.start + 300), t1); if (b <= a) continue;
      on += b - a;
      const seg = document.createElement("span"); seg.className = "pr-on";
      seg.style.left = (100 * (a - t0) / (t1 - t0)) + "%"; seg.style.width = Math.max(0.3, 100 * (b - a) / (t1 - t0)) + "%";
      seg.title = `Online ${fmtDT(iv.start)} – ${fmtDT(iv.end)}`; track.append(seg);
    }
    const pct = document.createElement("span"); pct.className = "pr-pct small"; pct.textContent = Math.round(100 * on / (t1 - t0)) + "% online";
    row.append(l, track, pct); box.append(row);
    const ax = document.createElement("div"); ax.className = "pr-axis muted small";
    const a1 = document.createElement("span"); a1.textContent = days > 1 ? new Date(t0 * 1000).toLocaleDateString([], { weekday: "short", day: "numeric" }) : new Date(t0 * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const a2 = document.createElement("span"); a2.textContent = "now"; ax.append(a1, a2); box.append(ax);
  };
  strip("Last 24 h", 1); strip("Last 7 days", 7);
  const n = document.createElement("p"); n.className = "muted small";
  n.textContent = d.intervals.length ? "Based on network scans (every few minutes), so short visits may be missed." : "No online history yet - it builds up with each scan.";
  box.append(n);
  if (d.dns) {
    $("#dv-dns").innerHTML = `<h3>What it looked up <small class="muted">(from your DNS filter)</small></h3><p class="small">${d.dns.queries.toLocaleString()} lookups, ${d.dns.blocked.toLocaleString()} blocked · last ${esc(ago(d.dns.last))}</p>`
      + `<div class="small">${d.dns.top.map(([dom, c]) => `<span class="tag gray" title="${c} lookups">${esc(dom)}</span>`).join(" ")}</div>`;
  }
}

/* ---------------- SPEED TEST tab ---------------- */
const GTICKS = [0, 5, 10, 50, 100, 250, 500, 750, 1000];
function gaugeFrac(v) {
  if (v <= 0) return 0; if (v >= GTICKS[GTICKS.length - 1]) return 1;
  for (let i = 1; i < GTICKS.length; i++) if (v <= GTICKS[i]) return (i - 1 + (v - GTICKS[i - 1]) / (GTICKS[i] - GTICKS[i - 1])) / (GTICKS.length - 1);
  return 1;
}
/* gauge: one animation loop eases the needle toward gauge.target (also sweeps back to 0 after a test) */
const gauge = { shown: 0, target: 0, phase: "download", raf: 0 };
function setGauge(target, phase) {
  gauge.target = Math.max(0, +target || 0); if (phase) gauge.phase = phase;
  if (!gauge.raf) gauge.raf = requestAnimationFrame(stepGauge);
}
function stepGauge() {
  gauge.raf = 0;
  const diff = gauge.target - gauge.shown;
  gauge.shown = Math.abs(diff) < 0.05 ? gauge.target : gauge.shown + diff * 0.12;
  drawGauge();
  if (gauge.shown !== gauge.target && tab === "speed") gauge.raf = requestAnimationFrame(stepGauge);
}
function drawGauge() {
  const v = gauge.shown, phase = gauge.phase;
  const cv = $("#sp-gauge"), { ctx, w, h } = prep(cv), cx = w / 2, cy = h * 0.5, r = Math.min(w / 2 - 20, h * 0.42);
  const a0 = Math.PI * 0.75, a1 = Math.PI * 2.25, f = gaugeFrac(v), up = phase === "upload";
  ctx.lineCap = "round"; ctx.lineWidth = 16;
  ctx.strokeStyle = css("--panel2"); ctx.beginPath(); ctx.arc(cx, cy, r, a0, a1); ctx.stroke();
  const g = ctx.createLinearGradient(cx - r, 0, cx + r, 0);
  g.addColorStop(0, up ? "#b06ad9" : "#3bc7ff"); g.addColorStop(1, up ? "#ef8fbf" : "#3b7ddd");
  if (f > 0.001) { ctx.strokeStyle = g; ctx.beginPath(); ctx.arc(cx, cy, r, a0, a0 + (a1 - a0) * f); ctx.stroke(); }
  ctx.fillStyle = css("--muted"); ctx.font = "12px Segoe UI, system-ui"; ctx.textAlign = "center";
  GTICKS.forEach((t, i) => { const a = a0 + (a1 - a0) * i / (GTICKS.length - 1); ctx.fillText(String(t), cx + Math.cos(a) * (r - 30), cy + Math.sin(a) * (r - 30) + 4); });
  const na = a0 + (a1 - a0) * f;
  ctx.strokeStyle = css("--text"); ctx.lineWidth = 3; ctx.beginPath(); ctx.moveTo(cx + Math.cos(na) * 10, cy + Math.sin(na) * 10); ctx.lineTo(cx + Math.cos(na) * (r - 46), cy + Math.sin(na) * (r - 46)); ctx.stroke();
  ctx.fillStyle = css("--text"); ctx.beginPath(); ctx.arc(cx, cy, 6, 0, 7); ctx.fill();
  ctx.font = "600 36px Segoe UI, system-ui"; ctx.fillText(v.toFixed(v < 10 ? 1 : 0), cx, cy + r * 0.78);
  ctx.font = "13px Segoe UI, system-ui"; ctx.fillStyle = css("--muted");
  ctx.fillText(phase === "idle" ? "Mbps — press GO" : up ? "Mbps ⬆ upload" : "Mbps ⬇ download", cx, cy + r * 0.78 + 20);
  ctx.textAlign = "left";
}
const SP_FIELDS = ["#sp-down", "#sp-up", "#sp-ping", "#sp-jit", "#sp-load", "#sp-grade"];
function setDown(v, note) {
  const nm = v == null;
  $("#sp-down").textContent = nm ? (note ? "Not measured" : "–") : v;
  $("#sp-down").classList.toggle("nm", nm && !!note);
  $("#sp-downunit").classList.toggle("hidden", nm && !!note);
  $("#sp-downnote").textContent = nm && note ? note : "";
  $("#sp-downnote").classList.toggle("hidden", !(nm && note));
}
function clearResult() {
  SP_FIELDS.forEach((s) => $(s).textContent = "–"); setDown(null, "");
  $("#sp-grade").className = ""; $("#sp-gradetxt").textContent = ""; $("#sp-isp").textContent = "";
}
function showResult(r, note) {
  if (!r) return;
  setDown(r.down ?? null, r.down == null ? (note || "The server refused the download part of this test.") : ""); $("#sp-up").textContent = r.up ?? "–";
  $("#sp-ping").textContent = r.ping ?? "–"; $("#sp-jit").textContent = r.jitter ?? "–";
  $("#sp-load").textContent = r.loaded_down != null ? `${r.loaded_down} / ${r.loaded_up}` : "–";
  $("#sp-grade").textContent = r.grade || "–"; $("#sp-grade").className = "grade-" + (r.grade || "");
  $("#sp-gradetxt").textContent = { "A+": "excellent", A: "very good", B: "ok for most", C: "video calls may stutter", D: "poor under load", F: "very poor" }[r.grade] || "";
  $("#sp-isp").textContent = [r.isp && "ISP: " + r.isp, r.ip && "Public IP: " + r.ip, r.server && "Server: " + r.server].filter(Boolean).join(" · ");
}
const SP_HOLD = 4;            // seconds the finished result stays on the dial before it resets
let spTimer = null, spShownRun = null, spHistKey = "";
let pvLast = 0, pvKey = "";
async function loadPassive() {
  if (Date.now() - pvLast < 5000) return; pvLast = Date.now();
  const d = await api("/api/passive"); if (!d.today) return;
  const t = d.today, lt = d.last_test, tm = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  const pct = (v, ref) => ref ? ` · ${Math.round(100 * v / ref)}% of your last full test (${Math.round(ref)} Mbps)` : "";
  const num = (v) => !v ? "0" : v >= 100 ? Math.round(v) : v >= 10 ? v.toFixed(1) : v.toFixed(2);
  $("#pv-down").textContent = t.best_down ? num(t.best_down) : "–";
  $("#pv-downsub").textContent = t.best_down ? `at ${tm(t.best_down_ts)}${pct(t.best_down, lt && lt.down)}` : "Nothing busy enough yet today";
  $("#pv-up").textContent = t.best_up ? num(t.best_up) : "–";
  $("#pv-upsub").textContent = t.best_up ? `at ${tm(t.best_up_ts)}${pct(t.best_up, lt && lt.up)}` : "Nothing busy enough yet today";
  const p = d.ping_hour;
  $("#pv-ping").textContent = p.median != null ? p.median : "–";
  $("#pv-pingsub").textContent = !d.capture ? "Needs packet capture (Npcap + Administrator)"
    : p.n ? `typically ${p.p10}–${p.p90} ms · from ${p.n.toLocaleString()} connection${p.n === 1 ? "" : "s"}` : "No new connections in the last hour";
  $("#pv-now").textContent = d.testing ? "Paused while a speed test runs" : `Right now: ${num(d.now.down)} ↓ / ${num(d.now.up)} ↑ Mbps (10-second average)${d.capture ? "" : " · all traffic (capture off)"}`;
  const key = JSON.stringify(d.days) + document.documentElement.dataset.theme + innerWidth;
  if (key === pvKey) return; pvKey = key;
  const ser = d.days.map((x) => ({ t: new Date(x.day + "T12:00").getTime() / 1000, down: x.best_down || null, up: x.best_up || null, ping: x.ping_med }));
  const now = Date.now() / 1000, o = { dots: true, dateOnly: true, gap: 1.6 * 86400, t0: now - 30 * 86400, t1: now + 43200 };
  const mbps = (v) => (v >= 100 ? Math.round(v) : +v.toFixed(1)) + " Mbps";
  areaChart($("#pv-cd"), ser, [{ k: "down", label: "Fastest download", color: css("--ser-down") }], { ...o, fmt: mbps, empty: "Builds up as you use the internet" });
  areaChart($("#pv-cu"), ser, [{ k: "up", label: "Fastest upload", color: css("--ser-up") }], { ...o, fmt: mbps, empty: "Builds up as you use the internet" });
  areaChart($("#pv-cp"), ser, [{ k: "ping", label: "Median ping", color: css("--ser-down") }], { ...o, fmt: (v) => Math.round(v) + " ms", empty: d.capture ? "Builds up as you browse" : "Needs packet capture" });
}
async function loadSpeed() {
  loadPassive().catch(() => {});
  const d = await api("/api/speedtest"), st = d.state, now = Date.now() / 1000;
  const running = !!st.running;
  const justFinished = !running && st.finished_at && now - st.finished_at < SP_HOLD;
  $("#sp-go").disabled = running;
  $("#sp-go").textContent = running ? "…" : "GO";
  $("#sp-go").title = running ? "Test running" : "Run a speed test";
  // a new run started (from here, the tray or the schedule): wipe the previous result once
  if (running && spShownRun !== st.started_at) { spShownRun = st.started_at; clearResult(); }
  const warn = (st.warnings || []).join(" · ");
  const last = st.result || d.history[0];
  if (running) {
    $("#sp-phase").textContent = (st.phase || "running") + "…";
    $("#sp-prog").style.width = Math.round((st.progress || 0) * 100) + "%";
    setGauge((st.phase === "download" || st.phase === "upload") ? st.live_mbps : 0, st.phase === "upload" ? "upload" : "download");
    if (st.ping != null) { $("#sp-ping").textContent = st.ping.toFixed(1); $("#sp-jit").textContent = st.jitter.toFixed(1); }
    if (st.down_result !== undefined && st.down_result !== null) setDown(st.down_result);
    else if (st.down_note && st.phase !== "download") setDown(null, st.down_note);
    if (st.up_result !== undefined && st.up_result !== null) $("#sp-up").textContent = st.up_result;
  } else if (justFinished) {
    $("#sp-phase").textContent = st.error ? "Error: " + st.error : warn ? "Done — " + warn : "Done";
    $("#sp-prog").style.width = st.error ? "0%" : "100%";
    if (st.result) { showResult(st.result, st.down_note); setGauge(st.result.down || 0, "download"); }
  } else {
    // idle: dial back to 0, empty bar, results stay on the cards
    $("#sp-phase").textContent = st.error && st.finished_at && now - st.finished_at < 60 ? "Error: " + st.error
      : last && last.down != null ? `Ready — last test ${last.down} ↓ / ${last.up ?? "–"} ↑ Mbps` : "Ready";
    $("#sp-prog").style.width = "0%";
    setGauge(0, "idle");
    if (last && $("#sp-down").textContent === "–" && $("#sp-up").textContent === "–")
      showResult(last, st.down_note || (d.limited_until ? "Cloudflare is limiting downloads from your connection right now." : ""));
  }
  $("#sp-server").textContent = running || justFinished ? (st.server || "") : "";
  const lim = $("#sp-limit");
  if (d.limited_until && !running) {
    const t = new Date(d.limited_until * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    lim.innerHTML = `<b>Download test paused until ${esc(t)}.</b> Cloudflare limits how often apps (not browsers) can run large download tests, and asked NetSentry to wait. Upload and ping still work. `
      + (d.ookla && d.ookla_accepted ? "NetSentry will use the <b>Ookla</b> engine until then." : `For a download number now, use the <b>Ookla</b> engine (<a href="#" class="help-link" data-help="h-speed">how to install it</a>), or try again after ${esc(t)}.`);
    lim.classList.remove("hidden");
  } else lim.classList.add("hidden");
  $("#sp-engine").querySelector('option[value="ookla"]').disabled = !d.ookla;
  const histKey = d.history.map((x) => x.id).join(",") + document.documentElement.dataset.theme + innerWidth;
  if (histKey !== spHistKey) {   // redraw history only when it changes
    spHistKey = histKey;
    const hist = d.history.slice().reverse().filter((x) => x.down != null || x.up != null).map((x) => ({ t: x.ts, down: x.down, up: x.up, ping: x.ping, loaded: x.loaded_down != null ? Math.max(x.loaded_down, x.loaded_up || 0) : null }));
    const so = { dots: true, gap: Infinity, empty: "No speed tests yet - press GO" };
    if (hist.length) { const pad = Math.max(3600, (hist[hist.length - 1].t - hist[0].t) * 0.04); so.t0 = hist[0].t - pad; so.t1 = hist[hist.length - 1].t + pad; }
    const mbps = (v) => (v >= 100 ? Math.round(v) : +v.toFixed(1)) + " Mbps";
    areaChart($("#sp-hist"), hist, [{ k: "down", label: "Download", color: css("--ser-down") }], { ...so, fmt: mbps });
    areaChart($("#sp-histu"), hist, [{ k: "up", label: "Upload", color: css("--ser-up") }], { ...so, fmt: mbps });
    areaChart($("#sp-histp"), hist, [{ k: "ping", label: "Ping", color: css("--ser-down") }, { k: "loaded", label: "Under load", color: css("--ser-up") }], { ...so, fmt: (v) => Math.round(v) + " ms" });
    $("#sp-table tbody").innerHTML = d.history.slice(0, 50).map((x) => `<tr><td>${esc(fmtDT(x.ts))}</td><td>${esc(x.engine)}</td><td class="r">${x.down == null ? '<span class="muted" title="not measured">–</span>' : esc(x.down)}</td><td class="r">${x.up == null ? '<span class="muted" title="not measured">–</span>' : esc(x.up)}</td>
      <td class="r">${esc(x.ping)}</td><td class="r">${esc(x.jitter)}</td><td class="c grade-${esc(x.grade)}">${esc(x.grade || "")}</td><td class="small" title="${esc(x.server || "")}">${esc(x.server || "")}</td></tr>`).join("") || '<tr><td colspan="8" class="muted">No tests yet.</td></tr>';
  }
  clearTimeout(spTimer);
  if (tab === "speed" && (running || justFinished)) spTimer = setTimeout(loadSpeed, running ? 300 : (SP_HOLD - (now - st.finished_at)) * 1000 + 50);
}
$("#sp-go").onclick = async () => {
  const engine = $("#sp-engine").value;
  clearResult(); $("#sp-prog").style.width = "0%"; $("#sp-phase").textContent = "starting…"; setGauge(0, "download");
  try { const r = await post("/api/speedtest", { engine }); if (!r.ok) toast("A test is already running"); } catch (e) { toast(e.message); }
  loadSpeed();
};

/* ---------------- Diagnostics (Settings) ---------------- */
let dgReport = "";
function saveText(name, text, type = "text/plain") {
  const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name;
  document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
}
$("#dg-run").onclick = async () => {
  $("#dg-run").disabled = true; $("#dg-run").textContent = "Checking…";
  try {
    const d = await api("/api/diagnostics"); dgReport = d.report;
    const ICON = { ok: "✅", warn: "⚠️", fail: "❌", info: "ℹ️", skip: "➖" };
    $("#dg-list").replaceChildren(...d.checks.map((c) => {
      const li = document.createElement("li"); li.className = "dg-" + c.status;
      const i = document.createElement("span"); i.className = "ic"; i.textContent = ICON[c.status] || "•";
      const b = document.createElement("b"); b.textContent = c.name;
      const p = document.createElement("div"); p.className = "muted small"; p.textContent = c.detail;
      const box = document.createElement("div"); box.append(b, p); li.append(i, box); return li;
    }));
    $("#dg-save").disabled = $("#dg-copy").disabled = false;
    const bad = d.checks.filter((c) => c.status === "fail").length, warn = d.checks.filter((c) => c.status === "warn").length;
    toast(bad || warn ? `${bad} problem(s), ${warn} warning(s) - see the list` : "Everything checks out");
  } catch (e) { toast(e.message); }
  $("#dg-run").disabled = false; $("#dg-run").textContent = "Run diagnostics";
};
$("#dg-save").onclick = () => saveText(`netsentry-diagnostics-${new Date().toISOString().slice(0, 10)}.txt`, dgReport);
$("#dg-copy").onclick = async () => { try { await navigator.clipboard.writeText(dgReport); toast("Report copied"); } catch (e) { toast("Copy failed - use Save report"); } };

/* ---------------- ALERTS tab ---------------- */
const MON_LABELS = { first_activity: "First network activity of an app", new_device: "New device on network", system_file: "hosts / lmhosts file changes", dns_settings: "DNS server changes", proxy_settings: "Proxy setting changes", autostart: "New startup programs", rdp: "Inbound Remote Desktop", arp_spoof: "ARP spoofing detection", evil_twin: "Evil-twin Wi-Fi detection", suspicious_app: "Suspicious app heuristics", blacklist: "Known-bad hosts (threat feeds)", beaconing: "Beaconing (C2 check-ins)", upload_heavy: "Heavy uploads", suspicious_port: "Suspicious ports", watched_app: "Watched apps: new hosts", virustotal: "VirusTotal detections", speedtest: "Internet slower than usual", firewall: "Firewall events", report: "Weekly report reminder", device_offline: "Important device offline / back", data_cap: "Monthly data limit", lan_dns: "Network device looked up a known-bad domain" };
async function loadAlerts() {
  const d = await api("/api/alerts"), sev = $("#al-sev").value;
  const list = d.alerts.filter((a) => !sev || a.severity === sev);
  $("#al-list").innerHTML = list.map((a) => `<div class="alert ${esc(a.severity)} ${a.read ? "" : "unread"}"><div><div class="t">${esc(a.title)}</div><div class="d">${esc(a.detail)}</div>${MON_LABELS[a.kind] ? `<a href="#" class="help-link" data-help="a-${esc(a.kind)}">What should I do?</a>` : ""}</div><div class="when">${esc(fmtDT(a.ts))}</div></div>`).join("") || '<p class="muted">No alerts. 🎉</p>';
  $("#al-mon").innerHTML = Object.entries(d.monitors).map(([k, v]) => `<label class="chk"><input type="checkbox" data-mon="${esc(k)}" ${v ? "checked" : ""}> ${esc(MON_LABELS[k] || k)}</label>`).join("");
  $("#al-desktop").checked = d.desktop_notify;
  const auto = Object.entries(d.autostart || {});
  $("#al-auto").innerHTML = auto.length ? auto.map(([k, v]) => `<div title="${esc(k)}"><b>${esc(k.split("\\").pop())}</b> → ${esc(v)}</div>`).join("") : '<span class="muted">Windows only.</span>';
}
$("#al-mon").addEventListener("change", async (e) => { const c = e.target.closest("[data-mon]"); if (c) await post("/api/monitors", { [c.dataset.mon]: c.checked }); });
$("#al-desktop").onchange = (e) => post("/api/settings", { desktop_notify: e.target.checked });
$("#al-read").onclick = async () => { await post("/api/alerts/read", {}); loadAlerts(); loadStatus(); };
$("#al-sev").onchange = loadAlerts;

/* ---------------- RESOURCES tab ---------------- */
async function loadResources() {
  const d = await api("/api/resources?seconds=300"), s = d.samples, last = s[s.length - 1] || {};
  const now = Date.now() / 1000, o = { t0: now - 300, t1: now };
  const c1 = css("--ser-down"), c2 = css("--ser-up"), pct = (v) => Math.round(v) + "%";
  const pctO = { ...o, max: 100, step: 25, fmt: pct, tipFmt: (v) => v.toFixed(1) + "%" };
  areaChart($("#r-cpuc"), s, [{ k: "cpu", label: "CPU", color: c1 }], pctO);
  areaChart($("#r-memc"), s, [{ k: "mem", label: "Memory", color: c1 }], pctO);
  areaChart($("#r-diskc"), s, [{ k: "disk_read", label: "Read", color: c1 }, { k: "disk_write", label: "Write", color: c2 }], { ...o, fmt: fmtRate, byteRate: true });
  areaChart($("#r-gpuc"), s.filter((x) => x.gpu != null), [{ k: "gpu", label: "GPU", color: c1 }], { ...pctO, empty: "GPU counters unavailable" });
  $("#r-cpu").textContent = (last.cpu ?? 0).toFixed(0) + "% of " + d.cpu_count + " cores";
  $("#r-mem").textContent = `${fmtB(last.mem_used)} / ${fmtB(last.mem_total)}`;
  $("#r-disk").textContent = `read ${fmtRate(last.disk_read || 0)} · write ${fmtRate(last.disk_write || 0)}`;
  $("#r-gpu").textContent = d.gpu && d.gpu.util != null ? `${d.gpu.util}% · ${d.gpu.mem_used_mb}${d.gpu.mem_total_mb ? " / " + d.gpu.mem_total_mb : ""} MB GPU memory` : "unavailable";
  $("#r-top tbody").innerHTML = d.top.map((p) => `<tr><td>${esc(p.name)}</td><td>${esc(p.pid)}</td><td class="r">${(+p.cpu).toFixed(1)}</td><td class="r">${fmtB(p.mem)}</td></tr>`).join("");
}

/* ---------------- CAPTURE tab ---------------- */
async function loadCapture() {
  const d = await api("/api/capture");
  $("#cap-state").textContent = d.sniffing ? `Capturing on ${d.iface || "default adapter"}${d.bpf ? " · filter: " + d.bpf : ""} · ${d.buffered} packets buffered` : (d.error || "Not capturing.");
  $("#cap-stop").textContent = d.paused ? "Resume" : "Pause";
  // Rebuild the list whenever an adapter appears, disappears or connects (e.g. Proton VPN turning on)
  const sel = $("#cap-iface"), key = JSON.stringify(d.interfaces.map((i) => [i.name, i.up, i.ips.length]));
  if (!sel.options.length || loadCapture._n !== key) {
    loadCapture._n = key;
    const label = (i) => `${i.name}${i.vpn ? " (VPN)" : ""}${i.desc && i.desc !== i.name ? " — " + i.desc : ""}${i.up ? (i.ips.length ? " · " + i.ips.slice(0, 2).join(", ") : "") : " · not connected"}`;
    const ups = d.interfaces.filter((i) => i.up), downs = d.interfaces.filter((i) => !i.up);
    sel.innerHTML = '<option value="">Automatic (default route)</option>'
      + ups.map((i) => `<option value="${esc(i.name)}">${esc(label(i))}</option>`).join("")
      + (downs.length ? `<optgroup label="Not connected right now">${downs.map((i) => `<option value="${esc(i.name)}">${esc(label(i))}</option>`).join("")}</optgroup>` : "");
    if (document.activeElement !== sel) sel.value = d.iface || "";
    if (document.activeElement !== $("#cap-bpf")) $("#cap-bpf").value = d.bpf || "";
  }
  const v = $("#cap-vpn");
  if (d.vpn_hint) {
    v.innerHTML = `<b>${esc(d.vpn_hint.name)} (VPN) is connected.</b> On ${esc(d.iface || "the automatic adapter")} NetSentry only sees the encrypted VPN tunnel, so websites, DNS and per-app hosts are hidden. To see them, choose <b>${esc(d.vpn_hint.name)}</b> above and press Start / restart.`;
    v.classList.remove("hidden");
  } else v.classList.add("hidden");
}
$("#cap-start").onclick = async () => {
  const b = $("#cap-start"); b.disabled = true;
  try {
    const r = await post("/api/capture", { iface: $("#cap-iface").value, bpf: $("#cap-bpf").value.trim() });
    toast(r.ok ? "Capture running" + (r.note ? ` · ${r.note}` : "") : r.error, r.ok ? 5000 : 12000);
    if (r.ok) $("#cap-bpf").value = r.bpf || "";
  }
  catch (e) { toast(e.message, 9000); }
  b.disabled = false; loadCapture._n = -1; loadCapture();
};
$("#cap-stop").onclick = async () => {
  try { const r = await post("/api/capture", { action: $("#cap-stop").textContent === "Resume" ? "resume" : "stop" }); if (r.error && r.error !== "Capture paused.") toast(r.error, 9000); }
  catch (e) { toast(e.message, 9000); }
  loadCapture();
};
$("#cap-export").onclick = async () => {
  try { const blob = await api("/api/pcap/export"); const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `netsentry-${Date.now()}.pcap`; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); }
  catch (e) { toast(e.message); }
};
$("#cap-import").onclick = async () => {
  const f = $("#cap-file").files[0]; if (!f) return toast("Choose a .pcap file first");
  const MAX_MB = 300;
  if (f.size > MAX_MB * 1048576) {
    $("#cap-report").textContent = `${f.name} is ${Math.round(f.size / 1048576)} MB; NetSentry analyses files up to ${MAX_MB} MB. Split it in Wireshark (File → Export Specified Packets) or with editcap, then analyse a part.`;
    return;
  }
  const fd = new FormData(); fd.append("file", f);
  $("#cap-report").textContent = f.size > 20 * 1048576 ? `Analyzing ${Math.round(f.size / 1048576)} MB… this can take a minute or two.` : "Analyzing…";
  $("#cap-import").disabled = true;
  try {
    const r = await api("/api/pcap/import", { method: "POST", body: fd });
    $("#cap-report").innerHTML = `<p><b>${r.packets.toLocaleString()}</b> packets · ${fmtB(r.bytes)} · ${r.start ? esc(fmtDT(r.start)) + " → " + esc(fmtDT(r.end)) : ""}</p>${r.partial ? `<p class="muted small">${esc(r.partial)} The report covers that part of the file.</p>` : ""}
      <h3>Protocols</h3><div id="cr-p"></div><h3>Services</h3><div id="cr-s"></div><h3>Top hosts</h3>
      <table class="tbl"><thead><tr><th>Host</th><th>Country</th><th>Org</th><th>Services</th><th class="r">Bytes</th></tr></thead><tbody>
      ${r.hosts.slice(0, 100).map((h) => `<tr class="${h.blacklisted ? "risk-high" : ""}"><td>${esc(h.name || h.ip)}<div class="muted small mono">${esc(h.name ? h.ip : "")}</div></td><td>${flag(h.cc)} ${esc(h.country || "")}</td><td>${esc(h.org || "")}</td><td>${esc(h.services.join(", "))}</td><td class="r">${fmtB(h.bytes)}</td></tr>`).join("")}</tbody></table>`;
    hbars($("#cr-p"), r.protocols.map(([p, b]) => ({ p, b })), (x, h) => h ? esc(x.p) : x.p, (x) => x.b);
    hbars($("#cr-s"), r.services.slice(0, 12).map(([p, b]) => ({ p, b })), (x, h) => h ? esc(x.p) : x.p, (x) => x.b);
  } catch (e) { $("#cap-report").textContent = e.message; }
  $("#cap-import").disabled = false;
};

/* ---------------- SETTINGS tab ---------------- */
let settingsLoaded = false;
async function loadSettings() {
  const s = status;
  $("#st-status").innerHTML = `<div class="kv"><div>Version</div><div>${esc(s.version)}</div><div>Administrator</div><div>${s.admin ? "yes" : "no"}</div>
    <div>Packet capture</div><div>${s.sniffing ? "active" : esc(s.sniff_error || "off")}</div><div>Scapy</div><div>${s.scapy ? "installed" : "missing"}</div>
    <div>GeoIP database</div><div>${s.geo ? "loaded" : "missing"}</div><div>Threat intel</div><div>${(s.intel_entries || 0).toLocaleString()} entries</div>
    <div>Data folder</div><div class="mono">${esc(s.data_dir)}</div>
    <div>Local IP</div><div>${esc((s.net || {}).local_ip || "?")}</div><div>Gateway</div><div>${esc((s.net || {}).gateway || "?")}</div></div>`;
  const [f] = await Promise.all([api("/api/feeds")]);
  $("#st-feeds").innerHTML = f.feeds.map((x) => `<div class="feedrow"><label class="chk">${x.id === "manual" ? "" : `<input type="checkbox" data-feed="${esc(x.id)}" ${x.enabled ? "checked" : ""}>`} ${esc(x.name)}</label>
    <span class="muted small">${x.error ? `<span class="tag high" title="${esc(x.error)}">error</span> ` : ""}${x.entries != null ? esc((+x.entries).toLocaleString()) + " entries" : "not downloaded"}${x.updated ? " · " + esc(ago(x.updated)) : ""}</span></div>`).join("")
    + `<p class="muted small">${(f.total || 0).toLocaleString()} indicators loaded. ThreatFox key: ${esc(f.threatfox_key || "not set")}</p>`;
  if (!settingsLoaded) {
    settingsLoaded = true;
    const st = await api("/api/settings");
    $("#st-startup").checked = st.startup; $(st.ui_mode === "browser" ? "#st-ui-browser" : "#st-ui-window").checked = true; $("#st-hist").value = String(st.history_days);
    $("#st-sphours").value = String(st.speedtest_hours); $("#st-spengine").value = st.speedtest_engine; $("#st-ookla").checked = st.ookla_license_accepted;
    $("#st-upmb").value = st.upload_alert_mb; $("#st-upallow").value = st.upload_allow; $("#st-watch").value = st.watch_ports || "";
    $("#st-vtstate").textContent = (st.vt_key ? "key: " + st.vt_key : "no key") + (st.vt_error ? " · " + st.vt_error : "");
    $("#st-ooklanote").textContent = "Optional: install Ookla's official Speedtest CLI (speedtest.net/apps/cli) and put speedtest.exe on your PATH to use Ookla servers.";
    const b = await api("/api/blacklist"); $("#st-bl").value = (b.entries || []).join("\n"); $("#st-blcount").textContent = (b.entries || []).length + " entries";
    // phone alerts, network DNS, data cap
    $("#nt-on").checked = st.notify_enabled; $("#nt-sev").value = st.notify_min_sev; $("#nt-details").checked = st.notify_details;
    $("#nt-ntfy-on").checked = st.notify_ntfy_on; $("#nt-ntfy-server").value = st.notify_ntfy_server || "https://ntfy.sh"; $("#nt-ntfy-topic").value = st.notify_ntfy_topic || "";
    $("#nt-po-on").checked = st.notify_pushover_on; $("#nt-em-on").checked = st.notify_email_on;
    $("#nt-em-host").value = st.notify_smtp_host || ""; $("#nt-em-port").value = st.notify_smtp_port || 587; $("#nt-em-sec").value = st.notify_smtp_security || "starttls";
    $("#nt-em-user").value = st.notify_smtp_user || ""; $("#nt-em-to").value = st.notify_email_to || "";
    const ph = (id, has) => { $(id).value = ""; $(id).placeholder = has ? "saved (leave empty to keep)" : ""; };
    ph("#nt-ntfy-token", st.has_notify_ntfy_token); ph("#nt-po-user", st.has_notify_pushover_user); ph("#nt-po-token", st.has_notify_pushover_token); ph("#nt-em-pass", st.has_notify_smtp_password);
    $("#nd-src").value = st.dns_source || "none"; $("#nd-url").value = st.dns_url || ""; $("#nd-user").value = st.dns_user || "";
    ph("#nd-pass", st.dns_source === "adguard" ? st.has_adguard_password : st.has_pihole_password); ndToggle();
    $("#cap-gb").value = st.cap_gb || 0; $("#cap-day").value = st.cap_reset_day || 1; $("#cap-count").value = st.cap_count || "wan";
    $("#rp-7").href = dlUrl("/report?days=7"); $("#rp-30").href = dlUrl("/report?days=30");
    $("#ex-links").innerHTML = ["apps", "hosts", "devices", "dns", "connections", "alerts", "speedtests"].map((k) => `<a class="btn" href="${esc(dlUrl("/api/export/" + k + ".csv"))}">${esc(k)}.csv</a>`).join("");
  }
}
const saveSetting = async (obj, msg = "Saved") => { try { const r = await post("/api/settings", obj); toast(r.msg || msg); } catch (e) { toast(e.message); } };
$("#st-startup").onchange = (e) => saveSetting({ startup: e.target.checked });
$$("input[name=st-ui]").forEach((r) => r.addEventListener("change", async (e) => {
  try { await post("/api/settings", { ui_mode: e.target.value });
    toast(e.target.value === "window" ? "NetSentry will open in its own window next time" : "NetSentry will open in your web browser next time"); }
  catch (err) { toast(err.message); }
}));
$("#st-hist").onchange = (e) => saveSetting({ history_days: +e.target.value });
$("#st-sphours").onchange = (e) => saveSetting({ speedtest_hours: +e.target.value });
$("#st-spengine").onchange = (e) => saveSetting({ speedtest_engine: e.target.value });
$("#st-ookla").onchange = (e) => saveSetting({ ookla_license_accepted: e.target.checked });
$("#st-watchsave").onclick = () => saveSetting({ watch_ports: $("#st-watch").value }, "Watched ports saved");
$("#st-upsave").onclick = () => saveSetting({ upload_alert_mb: +$("#st-upmb").value, upload_allow: $("#st-upallow").value });
$("#st-vtsave").onclick = async () => { await post("/api/vt", { key: $("#st-vtkey").value }); $("#st-vtkey").value = ""; settingsLoaded = false; toast("VirusTotal key saved"); loadSettings(); };
$("#st-tfsave").onclick = async () => { await post("/api/feeds", { threatfox_key: $("#st-tfkey").value, update: true }); $("#st-tfkey").value = ""; toast("Key saved - downloading ThreatFox…"); };
$("#st-fupd").onclick = async () => { await post("/api/feeds", { update: true }); toast("Updating feeds in the background…"); };
$("#st-feeds").addEventListener("change", async (e) => { const c = e.target.closest("[data-feed]"); if (c) { await post("/api/feeds", { enabled: { [c.dataset.feed]: c.checked } }); toast("Feed setting saved"); } });
$("#st-blfile").onchange = async (e) => { const f = e.target.files[0]; if (f) $("#st-bl").value += (($("#st-bl").value ? "\n" : "") + await f.text()); };
$("#st-blsave").onclick = async () => { const r = await post("/api/blacklist", { text: $("#st-bl").value }); $("#st-blcount").textContent = r.count + " entries"; toast("Blacklist saved"); };

function ndToggle() { $$(".nd-ag").forEach((e) => e.classList.toggle("hidden", $("#nd-src").value !== "adguard")); }
$("#nd-src").onchange = ndToggle;
const ntPayload = () => ({
  notify_enabled: $("#nt-on").checked, notify_min_sev: $("#nt-sev").value, notify_details: $("#nt-details").checked,
  notify_ntfy_on: $("#nt-ntfy-on").checked, notify_ntfy_server: $("#nt-ntfy-server").value.trim(), notify_ntfy_topic: $("#nt-ntfy-topic").value.trim(), notify_ntfy_token: $("#nt-ntfy-token").value,
  notify_pushover_on: $("#nt-po-on").checked, notify_pushover_user: $("#nt-po-user").value, notify_pushover_token: $("#nt-po-token").value,
  notify_email_on: $("#nt-em-on").checked, notify_smtp_host: $("#nt-em-host").value.trim(), notify_smtp_port: +$("#nt-em-port").value || 587,
  notify_smtp_security: $("#nt-em-sec").value, notify_smtp_user: $("#nt-em-user").value.trim(), notify_smtp_password: $("#nt-em-pass").value, notify_email_to: $("#nt-em-to").value.trim(),
});
$$("#nt-ntfy-on, #nt-po-on, #nt-em-on").forEach((c) => c.addEventListener("click", (e) => e.stopPropagation()));
$("#nt-save").onclick = async () => { await saveSetting(ntPayload(), "Alert settings saved"); settingsLoaded = false; loadSettings(); };
$("#nt-test").onclick = async () => {
  try { await post("/api/settings", ntPayload()); const r = await post("/api/notify/test", {}); $("#nt-state").textContent = r.msg; toast(r.msg); } catch (e) { toast(e.message); }
  settingsLoaded = false; loadSettings();
};
$("#nd-save").onclick = async () => {
  const src = $("#nd-src").value, pw = $("#nd-pass").value;
  try {
    await post("/api/settings", { dns_source: src, dns_url: $("#nd-url").value.trim(), dns_user: $("#nd-user").value.trim(), [src === "adguard" ? "adguard_password" : "pihole_password"]: pw });
    if (src === "none") { $("#nd-state").textContent = "Off"; return toast("Network-wide DNS turned off"); }
    $("#nd-state").textContent = "Connecting…";
    const r = await post("/api/netdns/test", {}); $("#nd-state").textContent = r.msg; toast(r.msg, 7000);
  } catch (e) { $("#nd-state").textContent = e.message; toast(e.message); }
  settingsLoaded = false; loadSettings();
};
$("#cap-save").onclick = async () => { await saveSetting({ cap_gb: +$("#cap-gb").value || 0, cap_reset_day: +$("#cap-day").value || 1, cap_count: $("#cap-count").value }, "Data limit saved"); guLast = 0; };
$("#bk-export").onclick = async () => {
  try {
    const d = await api("/api/backup" + ($("#bk-secrets").checked ? "?secrets=1" : ""));
    saveText(`netsentry-backup-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(d, null, 2), "application/json");
    $("#bk-state").textContent = `Saved: ${Object.keys(d.settings).length} settings, ${d.rules.length} firewall blocks, ${d.devices.length} devices${d.includes_secrets ? " (includes keys - keep it private)" : ""}.`;
  } catch (e) { toast(e.message); }
};
$("#bk-file").onchange = async (e) => {
  const f = e.target.files[0]; e.target.value = ""; if (!f) return;
  let data; try { data = JSON.parse(await f.text()); } catch (err) { return toast("That file isn't valid JSON."); }
  if (!confirm(`Restore settings from ${f.name}?\n\nYour current settings are replaced by the ones in the file, and its firewall blocks are re-created.`)) return;
  try { const r = await post("/api/backup", { data }); $("#bk-state").textContent = r.msg; toast(r.msg, 9000); } catch (err) { toast(err.message); }
  settingsLoaded = false; loadSettings();
};

/* ---------------- HELP tab ---------------- */
const HELP_FOR_TAB = { graph: "h-graph", apps: "h-apps", firewall: "h-firewall", hosts: "h-hosts", dns: "h-dns", conns: "h-conns", devices: "h-devices",
  speed: "h-speed", alerts: "h-alerts", resources: "h-resources", capture: "h-capture", settings: "h-settings", help: "h-start" };
let helpLoaded = null;
function ensureHelp() {
  if (!helpLoaded) helpLoaded = fetch("/static/help.html").then((r) => r.text()).then((html) => { $("#help-body").innerHTML = html; })
    .catch(() => { helpLoaded = null; $("#help-body").innerHTML = '<p class="muted">Could not load help.</p>'; });
  return helpLoaded;
}
async function renderChecklist() {
  const el = $("#help-checklist"); if (!el) return;
  let st = {}, fw = { trusted: [] };
  try { [st, fw] = await Promise.all([api("/api/settings"), api("/api/firewall")]); } catch (e) {}
  const s = status, items = [
    [s.admin, true, "Running as Administrator", "Close NetSentry and start it with run_netsentry.bat (it asks for Administrator rights)."],
    [s.sniffing, true, "Packet capture working", s.paused ? "Capture is paused — resume it in the Capture tab." : (s.sniff_error || "") + " Install Npcap from npcap.com, reboot, then restart NetSentry."],
    [s.geo, true, "GeoIP database (countries & ASNs)", "Downloads automatically when online. If it stays red, restart NetSentry or run --update-geoip."],
    [(s.intel_entries || 0) > 1000, true, `Threat-intelligence feeds (${(s.intel_entries || 0).toLocaleString()} indicators)`, "Settings → Threat intelligence feeds → Update feeds now."],
    [(fw.trusted || []).length > 0, false, "At least one trusted app (needed for Lockdown)", "Apps tab → click your browser → Mark as trusted."],
    [!!st.startup, false, "Starts with Windows (background monitoring)", "Settings → tick “Start NetSentry when I sign in”."],
    [!!st.vt_key, false, "VirusTotal key (automatic file checks)", "Settings → VirusTotal → paste a free API key."],
  ];
  el.innerHTML = items.map(([ok, req, label, fix]) => `<div class="check"><span class="ic">${ok ? "✅" : req ? "❌" : "⚪"}</span><div><div>${esc(label)}${req ? "" : ' <span class="muted small">(optional)</span>'}</div>${ok ? "" : `<div class="fix">${esc(fix)}</div>`}</div></div>`).join("");
  $("#help-version").textContent = "NetSentry " + (s.version || "");
}
async function loadHelp() { await ensureHelp(); await renderChecklist(); }
async function showHelp(id) {
  if (tab !== "help") showTab("help");
  await ensureHelp();
  if ($("#help-search").value) { $("#help-search").value = ""; filterHelp(); }
  const el = document.getElementById(id); if (!el) return;
  if (el.tagName === "DETAILS") el.open = true;
  el.scrollIntoView({ behavior: "smooth", block: "start" });
  el.classList.remove("flash"); void el.offsetWidth; el.classList.add("flash");
  $$(".help-toc a").forEach((a) => a.classList.toggle("on", a.dataset.help === id || (id.startsWith("a-") && a.dataset.help === "h-alerts")));
}
function filterHelp() {
  const q = $("#help-search").value.trim().toLowerCase();
  $$("#help-body mark").forEach((m) => m.replaceWith(document.createTextNode(m.textContent)));
  $$("#help-body .help-sec").forEach((sec) => {
    if (!q) { sec.classList.remove("hidden"); sec.querySelectorAll("details").forEach((d) => { d.classList.remove("hidden"); }); return; }
    const dets = [...sec.querySelectorAll("details")];
    let any = false;
    dets.forEach((d) => { const hit = d.textContent.toLowerCase().includes(q); d.classList.toggle("hidden", !hit); if (hit) { d.open = true; any = true; } });
    const own = [...sec.childNodes].filter((n) => n.nodeName !== "DETAILS").map((n) => n.textContent).join(" ").toLowerCase().includes(q);
    sec.classList.toggle("hidden", !(own || any));
    if (own && !any) dets.forEach((d) => d.classList.remove("hidden"));
  });
  if (q.length >= 2) highlight($("#help-body"), q);
}
function highlight(root, q) {
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, { acceptNode: (n) => n.parentElement.closest(".hidden, #help-checklist") ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT });
  const hits = [];
  while (walker.nextNode()) if (walker.currentNode.textContent.toLowerCase().includes(q)) hits.push(walker.currentNode);
  hits.slice(0, 300).forEach((node) => {
    const t = node.textContent, i = t.toLowerCase().indexOf(q);
    const frag = document.createDocumentFragment();
    frag.append(t.slice(0, i)); const m = document.createElement("mark"); m.textContent = t.slice(i, i + q.length); frag.append(m, t.slice(i + q.length));
    node.replaceWith(frag);
  });
}
$("#help-search").addEventListener("input", filterHelp);
document.addEventListener("click", (e) => { const a = e.target.closest("[data-help]"); if (!a) return; e.preventDefault(); closeModal(); showHelp(a.dataset.help); });
$("#helpbtn").onclick = () => showHelp(HELP_FOR_TAB[tab] || "h-start");
document.addEventListener("keydown", (e) => {
  const typing = /INPUT|TEXTAREA|SELECT/.test((e.target.tagName || ""));
  if (e.key === "F1" || (e.key === "?" && !typing)) { e.preventDefault(); showHelp(HELP_FOR_TAB[tab] || "h-start"); }
});

/* ---------------- refresh loop ---------------- */
const loaders = { graph: loadGraph, apps: loadApps, firewall: loadFirewall, hosts: loadHosts, dns: loadDns, conns: loadConns, devices: loadDevices, speed: loadSpeed, alerts: loadAlerts, resources: loadResources, capture: loadCapture, settings: loadSettings, help: loadHelp };
let busy = false;
async function refresh() {
  if (busy) return; busy = true;
  try { await loadStatus(); await loaders[tab](); }
  catch (e) { console.error(e); if (String(e.message).includes("UNAUTHORIZED") || String(e.message).includes("401")) toast("Session expired - reload the page"); }
  finally { busy = false; }
}
const slowTabs = new Set(["help", "apps", "firewall", "hosts", "dns", "devices", "alerts", "settings", "capture", "speed"]);
let n = 0;
setInterval(() => {
  n++; if (document.hidden) return;
  if (!$("#modal").classList.contains("hidden")) return;
  if ($$(".menu .pop").some((p) => !p.classList.contains("hidden"))) return;
  if (slowTabs.has(tab) && n % 4) return;
  if (tab === "settings" && n % 20) return;
  if (gRange.h && tab === "graph" && n % 30) return;
  refresh();
}, 1000);
window.addEventListener("resize", refresh);
let firstRun = false;
try { firstRun = !localStorage.getItem("ns-help-seen"); localStorage.setItem("ns-help-seen", "1"); } catch (e) {}
if (firstRun) showHelp("h-start"); else refresh();
