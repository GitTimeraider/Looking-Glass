/* Looking Glass shared front-end helpers */
"use strict";

const LG = {
  async api(path, opts = {}) {
    const init = { headers: { "Accept": "application/json", "X-Looking-Glass": "1" }, ...opts };
    if (opts.body && typeof opts.body !== "string") {
      init.body = JSON.stringify(opts.body);
      init.headers["Content-Type"] = "application/json";
    }
    const r = await fetch(path, init);
    if (r.status === 401) { location.href = "/login"; throw new Error("not authenticated"); }
    const ct = r.headers.get("content-type") || "";
    const data = ct.includes("json") ? await r.json() : await r.text();
    // a proxy in front (nginx 504 ...) answers with an HTML page and, over HTTP/2, an empty status text
    if (!r.ok) throw new Error((data && data.detail) || `HTTP ${r.status} ${r.statusText}`.trim());
    return data;
  },
  /** An abort signal for the newest request of ``key``: the previous one of that key is aborted. Picking another
   *  period while one is still loading so drops the old request, and the server stops its queries. */
  latest(key) {
    const c = LG._ctl || (LG._ctl = {});
    if (c[key]) c[key].abort();
    return (c[key] = new AbortController()).signal;
  },
  aborted(e) { return e && e.name === "AbortError"; },
  /** "updated 14:05:09" for a dashboard answer: the time it was counted (``as_of``). A ``stale`` answer (a period
   *  shown again not long after: answered at once, counted anew in the background) calls ``reload`` a few seconds
   *  later to pick up the new numbers. */
  updated(el, d, reload, view) {
    clearTimeout(LG._staleTimer);
    if (d && d.long) return LG.longUpdated(el, d, reload, view);
    const at = d && d.as_of ? new Date(d.as_of * 1000) : new Date();
    if (el) el.textContent = "updated " + LG.clock(at) + (d && d.stale ? " · refreshing…" : "");
    if (d && d.stale && reload) LG._staleTimer = setTimeout(reload, 4000);
  },
  /** 7 / 30 day views are counted on the server on a schedule (periods.py), not when picked: "counted 14:05 ·
   *  next ~15:05" with a refresh button that counts it again now (in the background, at low priority). While it is
   *  being counted the page asks again every 10 s and shows the new numbers when they are there.
   *  ``view`` = {kind: "overview" | "dash", name, tab, hours}. Returns true while it is counted for the first time. */
  longUpdated(el, d, reload, view) {
    const short = t => new Date(t * 1000).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", ...LG.hc() });
    let text;
    if (d.pending) text = "first count of this period - can take a few minutes, the page fills in by itself";
    else {
      text = "counted " + short(d.as_of);
      if (!d.refreshing && d.next_refresh) text += " · next ~" + short(d.next_refresh);
      if (d.refresh_error) text += " · last count failed: " + d.refresh_error;
    }
    if (el) {
      el.innerHTML = "";
      el.title = "7 and 30 days are counted in the background on a schedule (Settings › Data & detection) and shown " +
                 "from the last count, so switching periods costs nothing.";
      el.append(text);
      if (view) {  // always there, so it can be found: greyed out while this period is being counted
        const b = document.createElement("button");
        const busy = d.pending || d.refreshing;
        b.type = "button"; b.className = "small refresh-period"; b.textContent = busy ? "↻ Counting…" : "↻ Refresh";
        b.disabled = busy;
        b.title = busy ? "Being counted now - the page shows the new numbers when done"
                       : "Count this period again now (in the background; the page shows the new numbers when done)";
        b.onclick = async () => {
          b.disabled = true;
          try { await LG.api("/api/periods/refresh", { method: "POST", body: view }); }
          catch (e) { alert("Refresh failed: " + e.message); b.disabled = false; return; }
          if (reload) reload();
        };
        el.append(" ", b);
      }
    }
    if ((d.pending || d.refreshing) && reload) LG._staleTimer = setTimeout(reload, 10000);
    return !!d.pending;
  },
  esc(v) {
    if (v === null || v === undefined) return "";
    return String(v).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  },
  num(v) { return v === null || v === undefined ? "–" : Number(v).toLocaleString(); },
  /** 24 / 12 hour clock from Settings › Display (browser = the browser's language decides) */
  hc() {
    const f = window.LG_TIME_FORMAT;
    return f === "24h" ? { hourCycle: "h23" } : f === "12h" ? { hour12: true } : {};
  },
  time(iso) {
    if (iso === null || iso === undefined || iso === "") return "";
    const d = new Date(iso);
    return d.toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", ...LG.hc() });
  },
  /** current clock time, e.g. for "updated 14:05:09" */
  /** Run ``fn`` every ``every`` ms (a number, or a function returning one) - but only while the tab is visible: a tab
   *  in the background refreshes nothing, and refreshes right away when it is shown again if a refresh was due.
   *  Returns { touch() }: call it after loading by hand (e.g. another period was picked) to restart the wait. */
  /** Redraw ``el`` with ``fn`` without moving what you are looking at: the page's scroll position and that of every
   *  scroll box inside ``el`` (a long table, an alert's details) are put back afterwards. */
  keepScroll(el, fn) {
    if (!el) return fn();
    const boxes = el2 => [...el2.querySelectorAll(".table-wrap, pre, .msg, .logview, [data-keep-scroll]")];
    const key = (b, i) => b.id || b.dataset.keepScroll || i;
    const before = new Map(boxes(el).map((b, i) => [key(b, i), [b.scrollTop, b.scrollLeft]]).filter(([, v]) => v[0] || v[1]));
    if (el.matches && el.matches(".table-wrap") && (el.scrollTop || el.scrollLeft)) before.set("_self", [el.scrollTop, el.scrollLeft]);
    const x = window.scrollX, y = window.scrollY;
    const out = fn();
    boxes(el).forEach((b, i) => { const v = before.get(key(b, i)); if (v) { b.scrollTop = v[0]; b.scrollLeft = v[1]; } });
    if (before.has("_self")) [el.scrollTop, el.scrollLeft] = before.get("_self");
    if (window.scrollX !== x || window.scrollY !== y) window.scrollTo(x, y);
    return out;
  },
  autoRefresh(fn, every) {
    let last = Date.now(), active = 0;
    // not while you are scrolling, typing or clicking: a redraw then would move things under your hand
    for (const ev of ["scroll", "wheel", "touchmove", "keydown", "pointerdown"])
      window.addEventListener(ev, () => { active = Date.now(); }, { passive: true, capture: true });
    const ms = () => (typeof every === "function" ? every() : every);
    const due = () => !document.hidden && Date.now() - last >= ms() - 1000 && Date.now() - active > 4000;
    const run = () => { last = Date.now(); fn(); };
    setInterval(() => { if (due()) run(); }, 5000);
    document.addEventListener("visibilitychange", () => { if (due()) run(); });
    return { touch() { last = Date.now(); } };
  },
  /** How often a page showing ``hours`` of data refreshes: every minute up to a day, 5 minutes up to a week, 15 beyond
   *  (a 30-day chart hardly changes from one minute to the next). */
  refreshMs(hours) { return hours <= 24 ? 60000 : hours <= 168 ? 300000 : 900000; },
  clock(d) { return (d || new Date()).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", ...LG.hc() }); },
  ago(iso) {
    if (!iso) return "never";
    const s = (Date.now() - (typeof iso === "number" ? iso * 1000 : new Date(iso).getTime())) / 1000;
    if (isNaN(s)) return "–";
    if (s < 5) return "just now";  // also small clock differences between browser and server
    if (s < 60) return Math.round(s) + "s ago";
    if (s < 3600) return Math.round(s / 60) + "m ago";
    if (s < 86400) return Math.round(s / 3600) + "h ago";
    return Math.round(s / 86400) + "d ago";
  },
  /** time until a moment in the future: "in 3h", "in 2d" ("ended" once it has passed) */
  left(iso) {
    if (!iso) return "";
    const s = (new Date(iso).getTime() - Date.now()) / 1000;
    if (isNaN(s)) return "–";
    if (s <= 0) return "ended";
    if (s < 3600) return "in " + Math.max(1, Math.round(s / 60)) + "m";
    if (s < 86400) return "in " + (s < 36000 ? Math.round(s / 360) / 10 : Math.round(s / 3600)) + "h";
    return "in " + Math.round(s / 8640) / 10 + "d";
  },
  bytes(v) {
    if (v === null || v === undefined || isNaN(v)) return "–";
    const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; v = Number(v);
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return v.toFixed(i ? 1 : 0) + " " + u[i];
  },
  // units of 1000: Unraid storage (as Unraid shows it) and device traffic (as its limits are entered); backups and memory: bytes
  size(v) {
    if (v === null || v === undefined || isNaN(v)) return "–";
    const u = ["B", "KB", "MB", "GB", "TB", "PB"]; let i = 0; v = Number(v);
    while (v >= 999.95 && i < u.length - 1) { v /= 1000; i++; }
    return Math.round(v * 10) / 10 + " " + u[i];
  },
  bps(v) {
    if (v === null || v === undefined) return "–";
    const u = ["bps", "Kbps", "Mbps", "Gbps"]; let i = 0;
    while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
    return v.toFixed(1) + " " + u[i];
  },
  sev(s) { return `<span class="badge ${LG.esc(s)}">${LG.esc(s)}</span>`; },
  syslogSev(n) { return ["emerg", "alert", "crit", "err", "warn", "notice", "info", "debug"][n] || n; },
  ip(ip) { return ip ? `<a class="mono${String(ip).includes(":") ? "" : " whole"}" href="/events?ip=${encodeURIComponent(ip)}&hours=168" title="show events">${LG.esc(ip)}</a>` : ""; },
  mac(m) { return m ? `<span class="mono small whole">${LG.esc(m)}</span>` : ""; },
  src(s) { return `<span class="badge src">${LG.esc(s)}</span>`; },
  flag(cc) {
    if (!cc || cc.length !== 2) return "";
    return String.fromCodePoint(...[...cc.toUpperCase()].map(c => 0x1F1A5 + c.charCodeAt(0))) + " " + LG.esc(cc);
  },
  /** Render a table. cols: [{k, l, f?: (v,row)=>html, num?: bool}] */
  /** onRow(row): makes rows clickable (e.g. open the matching events) */
  // Sortable columns: c.s = function(row) or true (the cell value); opts.sortAll makes every labelled column sortable.
  // Clicking a header sorts (numbers / c.desc: biggest or newest first), clicking again reverses.
  // opts.order = {k, dir}: the order the rows already arrive in (server side), marked on its header.
  sortKey(v) {
    if (v === null || v === undefined || v === "") return null;
    if (typeof v === "number" || typeof v === "boolean") return Number(v);
    if (Array.isArray(v)) return v.join(", ").toLowerCase() || null;
    if (typeof v === "object") return null;
    const t = String(v).trim();
    if (/^-?\d+(\.\d+)?$/.test(t)) return Number(t);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) return t.split(".").map(x => x.padStart(3, "0")).join(".");  // IPv4 in numeric order
    return t.toLowerCase();
  },
  table(el, cols, rows, empty = "No data", onRow, opts = {}) {
    if (typeof el === "string") el = document.querySelector(el);
    if (!rows || !rows.length) { el.innerHTML = `<div class="empty">${LG.esc(empty)}</div>`; return; }
    if (!opts._kept) return LG.keepScroll(el, () => LG.table(el, cols, rows, empty, onRow, { ...opts, _kept: true }));
    cols = cols.map(c => c.s || !opts.sortAll || !c.l || c.raw ? c : { ...c, s: true });  // raw: c.l is HTML (a checkbox)
    const all = rows, st = el._sort, sc = st && cols[st.i];
    if (sc && sc.s) {
      const val = r => LG.sortKey(sc.s === true ? r[sc.k] : sc.s(r));
      rows = [...rows].sort((a, b) => {
        const x = val(a), y = val(b);
        if (x === null) return y === null ? 0 : 1;  // empty values last, both directions
        if (y === null) return -1;
        if (typeof x !== typeof y) return (typeof x === "number" ? -1 : 1) * st.dir;
        return (x < y ? -1 : x > y ? 1 : 0) * st.dir;
      });
    }
    const mark = st ? st : opts.order ? { i: cols.findIndex(c => c.k === opts.order.k && c.s), dir: opts.order.dir } : null;
    const head = cols.map((c, i) => c.s
      ? `<th class="${c.num ? "num " : ""}sortable" data-sort="${i}" title="Sort by ${LG.esc(c.l)}">${LG.esc(c.l)}<span class="arrow">${mark && mark.i === i ? (mark.dir > 0 ? "▲" : "▼") : ""}</span></th>`
      : `<th class="${c.num ? "num" : ""}">${c.raw ? c.l : LG.esc(c.l)}</th>`).join("");
    const body = rows.map((r, i) => `<tr${onRow ? ` class="clickable" data-row="${i}" title="Show matching events"` : ""}>` + cols.map(c => {
      const v = r[c.k];
      const html = c.f ? c.f(v, r) : (c.num ? LG.num(v) : LG.esc(Array.isArray(v) ? v.join(", ") : v));
      return `<td class="${c.num ? "num" : ""}" data-label="${c.raw ? "" : LG.esc(c.l || "")}">${html}</td>`;
    }).join("") + "</tr>").join("");
    el.innerHTML = `<div class="table-wrap"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
    LG.fit(el.querySelector(".table-wrap"));
    el.querySelectorAll("th[data-sort]").forEach(th => th.onclick = () => {
      const i = Number(th.dataset.sort), c = cols[i];
      el._sort = { i, dir: mark && mark.i === i ? -mark.dir : (c.num || c.desc ? -1 : 1) };
      LG.table(el, cols, all, empty, onRow, opts);
    });
    if (onRow) el.querySelectorAll("tr[data-row]").forEach(tr => tr.onclick = e => {
      if (e.target.closest("a, button")) return;
      onRow(rows[Number(tr.dataset.row)]);
    });
  },
  /** Never scroll sideways: a table that does not fit its box (narrow card, phone) gets tighter cells, and if that is
   *  not enough it is shown as stacked "label: value" rows instead. Checked again whenever the box changes size. Cells need data-label (LG.table sets it). */
  fit(wrap) {
    if (!wrap) return;
    // hand-built tables: take the stacked labels from the header
    const heads = [...wrap.querySelectorAll("thead th")].map(th => th.textContent.trim());
    wrap.querySelectorAll("tbody > tr").forEach(tr => [...tr.children].forEach((td, i) => {
      if (!td.hasAttribute("data-label") && !td.hasAttribute("colspan")) td.setAttribute("data-label", heads[i] || "");
    }));
    const check = () => {
      // first try tighter cells; stack only if that still does not fit
      wrap.classList.remove("stacked", "compact");
      const t = wrap.querySelector("table"), over = () => t && t.scrollWidth > wrap.clientWidth;
      if (over()) wrap.classList.add("compact");
      if (over()) { wrap.classList.remove("compact"); wrap.classList.add("stacked"); }
    };
    check();
    if (!wrap._fitObs && window.ResizeObserver) {
      let w = wrap.clientWidth;
      wrap._fitObs = new ResizeObserver(() => { if (Math.abs(wrap.clientWidth - w) > 1) { w = wrap.clientWidth; check(); } });
      wrap._fitObs.observe(wrap);
    }
  },
  // Bar / pie order: "desc" (largest first, as the server sends them), "asc" or "name"
  sortRows(rows, mode) {
    if (!mode || mode === "desc") return rows;
    const r = [...rows];
    if (mode === "asc") return r.sort((a, b) => Number(a.v) - Number(b.v));
    return r.sort((a, b) => String(a.label ?? "").localeCompare(String(b.label ?? ""), undefined, { numeric: true, sensitivity: "base" }));
  },
  sortToggle(key, onChange) {
    // small button for a card title: cycles largest first -> smallest first -> A-Z, remembered per chart
    const modes = { desc: "↓ most", asc: "↑ fewest", name: "A–Z" }, next = { desc: "asc", asc: "name", name: "desc" };
    let mode = "desc";
    try { mode = localStorage.getItem("lg-sort-" + key) || "desc"; } catch (e) {}
    const b = document.createElement("button");
    b.className = "sort-toggle"; b.type = "button"; b.title = "Change the order";
    const show = () => { b.textContent = modes[mode] || modes.desc; };
    b.onclick = e => {
      e.stopPropagation(); mode = next[mode] || "desc"; show();
      try { localStorage.setItem("lg-sort-" + key, mode); } catch (err) {}
      onChange(mode);
    };
    show();
    return { el: b, mode: () => mode };
  },
  md(text) {
    if (window.marked && window.DOMPurify) return DOMPurify.sanitize(marked.parse(text || ""));
    return `<pre>${LG.esc(text)}</pre>`;
  },
  palette: ["#3b82f6", "#ef4444", "#22c55e", "#f59e0b", "#a855f7", "#14b8a6", "#ec4899", "#eab308", "#64748b", "#06b6d4", "#f97316", "#84cc16"],
  sourceColors: { firewall: "#3b82f6", nginx: "#22c55e", unbound: "#14b8a6", crowdsec: "#f97316", suricata: "#ef4444",
                  qfeeds: "#ec4899", auth: "#eab308", vpn: "#06b6d4", dhcp: "#84cc16", system: "#64748b",
                  unraid: "#f43f5e", docker: "#0ea5e9" },
  charts: {},
  /* theme (Settings › Display): <html data-theme> is the setting, data-mode the light / dark actually shown */
  theme(mode, accent) {
    const r = document.documentElement;
    if (mode) r.dataset.theme = mode;
    if (accent) r.dataset.accent = accent;
    r.dataset.mode = r.dataset.theme === "auto" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")
      : r.dataset.theme === "light" ? "light" : "dark";
    LG.chartColors();
    Object.values(LG.charts).forEach(c => c.update("none"));
  },
  /* menu bar position (Settings › Display): <html data-nav>; in a top / bottom bar the section names open menus, so
     they take keyboard focus there */
  nav(pos) {
    const r = document.documentElement;
    if (pos) r.dataset.nav = pos;
    const bar = r.dataset.nav === "top" || r.dataset.nav === "bottom";
    document.querySelectorAll("#side .grp").forEach(g => g.tabIndex = bar ? 0 : -1);
  },
  chartColors() {  // axis text and grid lines follow the theme
    if (!window.Chart) return;
    const css = getComputedStyle(document.documentElement);
    Chart.defaults.color = css.getPropertyValue("--muted").trim() || "#8b98a9";
    Chart.defaults.borderColor = css.getPropertyValue("--border").trim() || "#263241";
    // Settings › Display › Corners: chart tooltips are drawn on the canvas, out of reach of the CSS rule
    Chart.defaults.plugins.tooltip.cornerRadius = document.documentElement.dataset.corners === "square" ? 0 : 6;
  },
  chart(id, config) {
    if (LG.charts[id]) LG.charts[id].destroy();
    const el = document.getElementById(id);
    if (!el || !window.Chart) return null;
    const box = el.parentElement, ds = config.data.datasets || [];
    const empty = !ds.length || ds.every(d => !(d.data || []).length);
    box.classList.toggle("nodata", empty);
    if (empty) { delete LG.charts[id]; return null; }
    LG.chartColors();
    LG.charts[id] = new Chart(el, config);
    return LG.charts[id];
  },
  qs() { return Object.fromEntries(new URLSearchParams(location.search)); },
  /** Tabs: <div class="tabs" id=...><button data-t="x">, sections <section data-s="x">. The tab is kept in the URL hash. */
  tabs(id, onShow) {
    const bar = document.getElementById(id), btns = [...bar.querySelectorAll("button[data-t]")];
    const show = t => {
      if (!btns.some(b => b.dataset.t === t)) t = btns[0].dataset.t;
      btns.forEach(b => b.classList.toggle("on", b.dataset.t === t));
      document.querySelectorAll("section[data-s]").forEach(x => { x.hidden = x.dataset.s !== t; });
      history.replaceState(null, "", location.pathname + location.search + "#" + t);
      if (onShow) onShow(t);
    };
    btns.forEach(b => b.onclick = () => show(b.dataset.t));
    show(location.hash.slice(1));
    return show;
  },
  /** "Run now" of a periodic check (checks.py), then reload after a moment. */
  async runCheck(name, btn, reload) {
    if (btn) btn.disabled = true;
    try { await LG.api(`/api/checks/${name}/run`, { method: "POST" }); } catch (e) { alert(e.message); }
    setTimeout(() => { if (btn) btn.disabled = false; if (reload) reload(); }, 15000);
  },
  kpi(l, v, c = "") { return `<div class="card kpi ${c}"><div class="v">${v}</div><div class="l">${LG.esc(l)}</div></div>`; },
  /** Command palette (Ctrl+K, or "/" outside a text field): /api/search groups, arrow keys + Enter. */
  palette_init() {
    const dlg = document.getElementById("pal"), inp = document.getElementById("pal-q"), list = document.getElementById("pal-list");
    if (!dlg) return;
    let items = [], at = 0, seq = 0, timer = null;
    const draw = groups => {
      items = []; at = 0;
      list.innerHTML = groups.map(g => `<div class="pal-g">${LG.esc(g.label)}</div>` + g.items.map(i => {
        items.push(i);
        return `<a class="pal-i" href="${LG.esc(i.href)}" data-i="${items.length - 1}"><span>${LG.esc(i.title)}</span>${i.sub ? `<span class="muted small">${LG.esc(i.sub)}</span>` : ""}</a>`;
      }).join("")).join("") || `<div class="empty">Nothing found.</div>`;
      mark();
    };
    const mark = () => list.querySelectorAll(".pal-i").forEach(a => { const on = Number(a.dataset.i) === at; a.classList.toggle("on", on); if (on) a.scrollIntoView({ block: "nearest" }); });
    const ask = async () => {
      const my = ++seq;
      try { const r = await LG.api("/api/search?q=" + encodeURIComponent(inp.value)); if (my === seq) draw(r.groups); }
      catch (e) { if (my === seq) list.innerHTML = `<div class="empty">${LG.esc(e.message)}</div>`; }
    };
    const open = () => { if (dlg.open) return; inp.value = ""; dlg.showModal(); ask(); inp.focus(); };
    inp.oninput = () => { clearTimeout(timer); timer = setTimeout(ask, 120); };
    inp.onkeydown = e => {
      if (e.key === "ArrowDown") { at = Math.min(items.length - 1, at + 1); mark(); e.preventDefault(); }
      else if (e.key === "ArrowUp") { at = Math.max(0, at - 1); mark(); e.preventDefault(); }
      else if (e.key === "Enter" && items[at]) { location.href = items[at].href; e.preventDefault(); }
    };
    dlg.addEventListener("click", e => { if (e.target === dlg) dlg.close(); });
    const btn = document.getElementById("pal-open"); if (btn) btn.onclick = open;
    document.addEventListener("keydown", e => {
      const typing = /^(INPUT|TEXTAREA|SELECT)$/.test((e.target || {}).tagName || "") || (e.target && e.target.isContentEditable);
      if ((e.key === "k" || e.key === "K") && (e.ctrlKey || e.metaKey)) { e.preventDefault(); open(); }
      else if (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) { e.preventDefault(); open(); }
    });
  },
  seg(el, value, onChange) {
    el.querySelectorAll("button").forEach(b => {
      b.classList.toggle("on", b.dataset.v === String(value));
      b.onclick = () => { el.querySelectorAll("button").forEach(x => x.classList.remove("on")); b.classList.add("on"); onChange(b.dataset.v); };
    });
  },
  /** A popup with buttons instead of the browser's own prompt: resolves with the value of the button pressed, or null
   *  (Cancel, Esc). options: [{v, label, hint, primary}]; ``html`` is shown above them (escape it yourself). */
  choose(title, html, options) {
    let dlg = document.getElementById("lg-choose");
    if (!dlg) {
      dlg = document.createElement("dialog");
      dlg.id = "lg-choose"; dlg.className = "dlg"; dlg.style.width = "min(560px, calc(100vw - 32px))";
      dlg.innerHTML = `<div class="dlg-head"><h3></h3></div><div class="small lg-choose-body" style="margin:10px 0 16px"></div><div class="lg-choose-btns" style="display:flex;flex-direction:column;gap:8px"></div>`;
      document.body.appendChild(dlg);
    }
    dlg.querySelector("h3").textContent = title;
    dlg.querySelector(".lg-choose-body").innerHTML = html || "";
    dlg.querySelector(".lg-choose-btns").innerHTML = options.map((o, i) =>
      `<button type="button" data-i="${i}" class="${o.primary ? "" : "secondary"}" style="text-align:left;padding:10px 12px"><b>${LG.esc(o.label)}</b>${o.hint ? `<div class="small" style="font-weight:400;opacity:.85;margin-top:2px">${LG.esc(o.hint)}</div>` : ""}</button>`).join("") +
      `<button type="button" class="secondary" data-i="-1" style="align-self:flex-end;margin-top:6px">Cancel</button>`;
    return new Promise(done => {
      let out = null;
      dlg.querySelectorAll(".lg-choose-btns button").forEach(b => b.onclick = () => { out = Number(b.dataset.i) < 0 ? null : options[Number(b.dataset.i)].v; dlg.close(); });
      dlg.onclose = () => done(out);
      dlg.showModal();
    });
  },
  /* ---- WebAuthn (passkeys): JSON <-> ArrayBuffer conversion ---- */
  webauthn: {
    b64uToBuf(s) { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return Uint8Array.from(atob(s), c => c.charCodeAt(0)).buffer; },
    bufToB64u(b) { return btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); },
    creationOptions(o) {
      return { ...o, challenge: this.b64uToBuf(o.challenge), user: { ...o.user, id: this.b64uToBuf(o.user.id) },
               excludeCredentials: (o.excludeCredentials || []).map(c => ({ ...c, id: this.b64uToBuf(c.id) })) };
    },
    requestOptions(o) {
      return { ...o, challenge: this.b64uToBuf(o.challenge), allowCredentials: (o.allowCredentials || []).map(c => ({ ...c, id: this.b64uToBuf(c.id) })) };
    },
    credentialJSON(c) {
      const r = c.response, out = { id: c.id, rawId: this.bufToB64u(c.rawId), type: c.type, clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {}, response: {} };
      out.response.clientDataJSON = this.bufToB64u(r.clientDataJSON);
      if (r.attestationObject) { out.response.attestationObject = this.bufToB64u(r.attestationObject); if (r.getTransports) out.response.transports = r.getTransports(); }
      if (r.authenticatorData) { out.response.authenticatorData = this.bufToB64u(r.authenticatorData); out.response.signature = this.bufToB64u(r.signature);
                                 out.response.userHandle = r.userHandle ? this.bufToB64u(r.userHandle) : null; }
      if (c.authenticatorAttachment) out.authenticatorAttachment = c.authenticatorAttachment;
      return out;
    },
  },
  /* ---- click-through to event search ---- */
  drillUrl(params) {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(params || {})) if (v !== undefined && v !== null && v !== "") p.set(k, v);
    return "/events?" + p.toString();
  },
  /** Chart.js options that call fn(index, datasetIndex) on click and show a pointer over clickable elements */
  clickOpts(fn) {
    if (!fn) return {};
    return { onClick: (e, els) => { if (els.length) fn(els[0].index, els[0].datasetIndex); },
             onHover: (e, els) => { e.native.target.style.cursor = els.length ? "pointer" : "default"; } };
  },
  /** "Format & categories" popup of the recurring mute windows (Alerts › Filters). Clicking a category adds a
   *  line for it to ``target`` (a textarea), ready to fill in the days and times. */
  async muteHelp(target) {
    let dlg = document.getElementById("mute-help");
    if (!dlg) {
      dlg = document.createElement("dialog");
      dlg.id = "mute-help"; dlg.className = "dlg";
      dlg.innerHTML = `<div class="dlg-head"><h3>Recurring mute windows: format &amp; categories</h3><button type="button" class="secondary" data-close>Close</button></div><div class="mh-body"><span class="spinner"></span></div>`;
      document.body.appendChild(dlg);
      dlg.querySelector("[data-close]").onclick = () => dlg.close();
      dlg.addEventListener("click", e => { if (e.target === dlg) dlg.close(); });
    }
    dlg.showModal();
    const body = dlg.querySelector(".mh-body");
    let r;
    try { r = await LG.api("/api/mute-schedule/reference"); } catch (e) { body.innerHTML = `<div class="err">${LG.esc(e.message)}</div>`; return; }
    const code = t => `<span class="mono">${LG.esc(t)}</span>`;
    const add = (t, label) => target ? `<button type="button" class="secondary small" data-add="${LG.esc(t)}" title="Add a line for ${LG.esc(label)}">${LG.esc(t)}</button>` : code(t);
    body.innerHTML = `
      <p>One window per line: ${code(r.format)}. Times are local time (Settings › Display › Time zone); the end time itself is not included.</p>
      <table class="small"><tbody>
        <tr><td><b>category</b></td><td>a single rule (${code("unraid_container_errors")}), a whole group (${code("unraid")}, ${code("backups")} …) or ${code("*")} for every alert - all listed below</td></tr>
        <tr><td><b>days</b></td><td>weekdays ${r.days.map(code).join(" ")}, ranges ${code("mon-fri")}, ${code("fri-mon")};
          days of the month ${code("1st")}, ${code("15th")}, ${code("last")} (the last day);
          a weekday of the month ${code("1st-tue")}, ${code("3rd-sat")}, ${code("last-fri")}.
          Several joined with ${code("+")}: ${code("sat+sun")}, ${code("1st+15th")}, ${code("1st-mon+3rd-mon")}. Left out = every day.</td></tr>
        <tr><td><b>from-to</b></td><td>${code("01:30-04:00")}, whole hours ${code("01-04")}, past midnight ${code("22:00-06:00")} (belongs to the day it starts on), until midnight ${code("20:00-24:00")}. Left out = the whole day.</td></tr>
        <tr><td><b>every N weeks</b></td><td>optional, at the end: ${code("every 2 weeks from 2026-11-10")} - only in the week of that date and every 2 weeks after it (weeks start on Monday). Without days it is on the weekday of that date.</td></tr>
      </tbody></table>
      <p class="small muted">At least days or a time is needed - to mute something for good, use an alert filter. Inside a window
        new alerts are stored silently (Alerts › Closed, marked “snoozed”): not shown as open and not mailed, but still counted for
        attack chains and the risk score. Alerts that were already open are not mailed while the window lasts.</p>
      <h4>Examples</h4>
      <table class="small"><tbody>${r.examples.map(([t, d]) => `<tr><td>${code(t)}</td><td>${LG.esc(d)}</td></tr>`).join("")}</tbody></table>
      <h4>Categories</h4>${target ? `<p class="small muted">Click one to add a line for it below the existing ones.</p>` : ""}
      <p>${add("*", "every alert")} <span class="small muted">every alert</span></p>
      ${r.groups.map(g => `<details><summary>${add(g.key, g.name)} <b>${LG.esc(g.name)}</b> <span class="small muted">(${g.rules.length} rules)</span></summary>
        <table class="small"><tbody>${g.rules.map(x => `<tr><td>${add(x.rule, x.label)}</td><td>${LG.esc(x.label)}</td></tr>`).join("")}</tbody></table></details>`).join("")}`;
    body.querySelectorAll("[data-add]").forEach(b => b.onclick = e => {
      e.preventDefault();
      const lines = target.value.split("\n").filter(l => l.trim());
      lines.push(b.dataset.add + " tue 01:00-04:00");
      target.value = lines.join("\n");
      target.dispatchEvent(new Event("input"));
      dlg.close(); target.focus();
      const at = target.value.length; target.setSelectionRange(at - " tue 01:00-04:00".length + 1, at);
    });
  },
  /* ---- chart helpers ---- */
  color(i) { return LG.palette[i % LG.palette.length]; },
  timeLabel(t, hours) {
    const d = new Date(t);
    if (hours > 48) {
      const h = window.LG_TIME_FORMAT === "12h" ? d.toLocaleTimeString([], { hour: "numeric", hour12: true })
              : String(d.getHours()).padStart(2, "0") + "h";
      return d.toLocaleDateString(undefined, { month: "short", day: "2-digit" }) + " " + h;
    }
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", ...LG.hc() });
  },
  /** rows [{t, series, v}] -> stacked bar (or line) chart */
  seriesChart(id, rows, opts = {}) {
    const buckets = [...new Set(rows.map(r => r.t))].sort();
    const series = [...new Set(rows.map(r => r.series))];
    const idx = Object.fromEntries(buckets.map((b, i) => [b, i]));
    const datasets = series.map((s, i) => {
      const data = new Array(buckets.length).fill(0);
      rows.filter(r => r.series === s).forEach(r => data[idx[r.t]] = Number(r.v));
      const c = (opts.colors && opts.colors[s]) || LG.sourceColors[s] || LG.color(i);
      return opts.line ? { label: s ?? "?", data, borderColor: c, backgroundColor: c + "33", fill: !!opts.fill, pointRadius: 0, tension: .25, borderWidth: 1.5 }
                       : { label: s ?? "?", data, backgroundColor: c, stack: "s" };
    });
    const click = opts.onClick ? LG.clickOpts((i, ds) => opts.onClick(buckets[i], series[ds])) : {};
    return LG.chart(id, { type: opts.line ? "line" : "bar", data: { labels: buckets.map(b => LG.timeLabel(b, opts.hours || 24)), datasets },
      options: { ...click, maintainAspectRatio: false, animation: false, interaction: { mode: opts.onClick ? "nearest" : "index", intersect: !!opts.onClick },
        scales: { x: { stacked: !opts.line, ticks: { maxTicksLimit: 10, maxRotation: 0 } }, y: { stacked: !opts.line, beginAtZero: true, ticks: { callback: opts.fmt || (v => v) } } },
        plugins: { legend: { position: "bottom", labels: { boxWidth: 10 } } } } });
  },
  /* lines hidden through a chart's "Lines" menu, by label - kept across refreshes (the chart is drawn anew each time)
     and, where the browser allows, across visits (per page and chart) */
  legendKey: id => `lg-legend:${location.pathname}:${id}`,
  legendHidden(id) {
    LG._legend = LG._legend || {};
    if (!LG._legend[id]) {
      let saved = [];
      try { saved = JSON.parse(localStorage.getItem(LG.legendKey(id)) || "[]"); } catch (e) { saved = []; }
      LG._legend[id] = new Set(Array.isArray(saved) ? saved : []);
    }
    return LG._legend[id];
  },
  /** A chart with many lines: instead of a legend block under the chart (which can push the chart out of its card), a
      small "Lines n/m" menu in the card's heading with a checkbox per line. chart = null removes the menu. */
  legendMenu(id, chart) {
    const canvas = document.getElementById(id), card = canvas && canvas.closest(".card, .widget");
    if (!card) return;
    let menu = card.querySelector(`details.legend-menu[data-for="${id}"]`);
    if (!chart) { if (menu) menu.remove(); return; }
    if (!menu) {
      menu = document.createElement("details");
      menu.className = "legend-menu"; menu.dataset.for = id;
      const head = card.querySelector("h3");
      if (head) head.appendChild(menu); else canvas.parentElement.before(menu);
      document.addEventListener("click", e => { if (menu.open && !menu.contains(e.target)) menu.open = false; });
      document.addEventListener("keydown", e => { if (e.key === "Escape" && menu.open) { menu.open = false; menu.querySelector("summary").focus(); } });
    }
    const hidden = LG.legendHidden(id), ds = chart.data.datasets, wasOpen = menu.open;
    const count = () => `Lines ${ds.filter((_, i) => chart.isDatasetVisible(i)).length}/${ds.length}`;
    menu.innerHTML = `<summary title="Show or hide lines">${count()}</summary><div class="legend-pop" role="group" aria-label="Lines shown">
      <div class="legend-act"><button type="button" class="small secondary" data-all="1">All</button><button type="button" class="small secondary" data-all="0">None</button></div>` +
      ds.map((d, i) => `<label><input type="checkbox" data-i="${i}" ${chart.isDatasetVisible(i) ? "checked" : ""}><span class="legend-sw" style="background:${d.borderColor}"></span><span>${LG.esc(d.label)}</span></label>`).join("") + `</div>`;
    menu.open = wasOpen;
    const save = () => {
      ds.forEach((d, i) => chart.isDatasetVisible(i) ? hidden.delete(d.label) : hidden.add(d.label));
      try { localStorage.setItem(LG.legendKey(id), JSON.stringify([...hidden])); } catch (e) { /* private mode: this visit only */ }
      chart.update(); menu.querySelector("summary").textContent = count();
    };
    menu.querySelectorAll("input[data-i]").forEach(cb => cb.onchange = () => { chart.setDatasetVisibility(+cb.dataset.i, cb.checked); save(); });
    menu.querySelectorAll("button[data-all]").forEach(b => b.onclick = () => {
      const on = b.dataset.all === "1";
      ds.forEach((_, i) => chart.setDatasetVisibility(i, on));
      menu.querySelectorAll("input[data-i]").forEach(cb => { cb.checked = on; });
      save();
    });
  },
  /** metric series {label: [[t, v], ...]} -> line chart. opts.legendMenu: true / false; default: a menu instead of the
      legend from 7 lines on (LG.legendMenu) */
  lineChart(id, series, opts = {}) {
    const hidden = LG.legendHidden(id);
    const datasets = Object.entries(series || {}).map(([label, pts], i) => ({
      label: (opts.rename ? opts.rename(label) : label) || id, borderColor: LG.color(i), backgroundColor: LG.color(i) + "22", fill: !!opts.fill,
      data: pts.map(p => ({ x: new Date(p[0]).getTime(), y: opts.neg && opts.neg(label) ? -p[1] : p[1] })), pointRadius: 0, borderWidth: 1.5, tension: opts.step ? 0 : .2, stepped: opts.step ? "before" : false }));
    const menu = opts.legendMenu ?? datasets.length > 6;
    if (menu) datasets.forEach(d => { d.hidden = hidden.has(d.label); });
    const fmt = opts.fmt || (v => Math.round(v * 100) / 100);
    const chart = LG.chart(id, { type: "line", data: { datasets }, options: { maintainAspectRatio: false, animation: false, parsing: false,
      interaction: { mode: "nearest", intersect: false },
      scales: { x: { type: "linear", ticks: { callback: v => LG.timeLabel(v, opts.hours || 24), maxTicksLimit: 7, maxRotation: 0 } },
                y: { min: opts.min, max: opts.max, ticks: { callback: v => fmt(Math.abs(v)) } } },
      plugins: { legend: { display: !menu && datasets.length > 1, position: "bottom", labels: { boxWidth: 10 } },
                 tooltip: { callbacks: { title: i => LG.time(i[0].parsed.x), label: c => `${c.dataset.label}: ${fmt(Math.abs(c.parsed.y))}` } } } } });
    LG.legendMenu(id, menu && datasets.length > 1 ? chart : null);
    return chart;
  },
  pieChart(id, rows, onClick) {
    return LG.chart(id, { type: "doughnut", data: { labels: rows.map(r => r.label ?? "?"),
      datasets: [{ data: rows.map(r => Number(r.v)), backgroundColor: rows.map((r, i) => LG.sourceColors[r.label] || LG.color(i)), borderWidth: 0 }] },
      options: { ...LG.clickOpts(onClick && (i => onClick(rows[i]))), maintainAspectRatio: false, animation: false,
                 plugins: { legend: { position: "right", labels: { boxWidth: 10 },
                                      onClick: onClick ? (e, item) => onClick(rows[item.index]) : undefined } } } });
  },
  barChart(id, rows, horizontal, onClick) {
    return LG.chart(id, { type: "bar", data: { labels: rows.map(r => r.label ?? "?"),
      datasets: [{ data: rows.map(r => Number(r.v)), backgroundColor: rows.map((r, i) => LG.color(horizontal ? 0 : i)) }] },
      options: { ...LG.clickOpts(onClick && (i => onClick(rows[i]))), indexAxis: horizontal ? "y" : "x", maintainAspectRatio: false, animation: false, plugins: { legend: { display: false } },
                 scales: { y: { ticks: { autoSkip: false, font: { size: 11 } } } } } });
  },
  gauge(pct, label, sub) {
    const p = Math.max(0, Math.min(100, Number(pct) || 0)), cls = p > 90 ? "bad" : p > 75 ? "warn" : "";
    return `<div class="gauge"><div class="gv">${pct === null || pct === undefined ? "–" : Math.round(p) + "%"}</div><div class="bar ${cls}"><i style="width:${p}%"></i></div><div class="l">${LG.esc(label)}</div>${sub ? `<div class="small muted">${sub}</div>` : ""}</div>`;
  },
};
// Every table on every page - also the ones a page builds itself - gets the no-sideways-scrolling check (LG.fit).
if (window.MutationObserver) {
  const fitAll = () => document.querySelectorAll(".table-wrap").forEach(w => { if (!w._fitObs) LG.fit(w); });
  let queued = false;
  new MutationObserver(() => { if (!queued) { queued = true; requestAnimationFrame(() => { queued = false; fitAll(); }); } })
    .observe(document.documentElement, { childList: true, subtree: true });
  document.addEventListener("DOMContentLoaded", fitAll);
}

LG.theme();  // resolve data-theme="auto" before the page is painted (this script loads in <head>)
matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => LG.theme());
