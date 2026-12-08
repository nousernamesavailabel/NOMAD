// The NOMAD Dashboard: each page's data comes from /api/page/<page>, and the page is drawn again whenever the server
// says the data changed (Server-Sent Events). Everything shown is set as text, never as HTML.
"use strict";
(function () {
  const main = document.getElementById("main");
  const state = {page: "", params: {}, sort: {}, filters: {}, picks: {}, picker: null, map: null, mapKeep: {}, refreshTimer: null,
    kiosk: null, loading: false, selected: null, selectedLink: null, mapFull: false, browserFull: false, selectTouched: 0,
    detailsHidden: readPref("map-details-hidden") === "1", detailsCache: null};

  // This browser's own choices (whether the map's details are hidden): may be refused, so never relied on
  function readPref(name) { try { return localStorage.getItem(name); } catch (error) { return null; } }
  function writePref(name, value) { try { localStorage.setItem(name, value); } catch (error) { /* Not kept */ } }

  // ----------------------------------------------------------------- Helpers

  function h(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs || {})) {
      if (value === undefined || value === null || value === false) continue;
      if (name === "class") node.className = value;
      else if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
      else node.setAttribute(name, value === true ? "" : String(value));
    }
    for (const child of children.flat(Infinity)) {  // Lists of lists too, such as the details' [dt, dd] pairs
      if (child === null || child === undefined || child === false) continue;
      node.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  async function api(path) {
    const reply = await fetch(path, {credentials: "same-origin", headers: {"Accept": "application/json"}});
    if (reply.status === 401) {
      location.replace("/login" + location.hash);
      throw new Error("Signed out");
    }
    const data = await reply.json().catch(() => ({}));
    if (!reply.ok) throw new Error(data.error || `The dashboard said ${reply.status}`);
    return data;
  }

  function pad(n) { return String(n).padStart(2, "0"); }
  function fmtTime(seconds) {
    if (!seconds) return "";
    const d = new Date(seconds * 1000), now = new Date();
    const time = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
    if (d.toDateString() === now.toDateString()) return time;
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${time}`;
  }
  function fmtAgo(seconds) {
    if (!seconds) return "";
    let s = Math.max(0, Date.now() / 1000 - seconds);
    if (s < 60) return `${Math.round(s)} s`;
    s /= 60;
    if (s < 60) return `${Math.round(s)} min`;
    s /= 60;
    if (s < 48) return `${Math.round(s)} h`;
    return `${Math.round(s / 24)} days`;
  }
  function fmtBits(bps) {
    if (bps === null || bps === undefined) return "";
    const units = ["b/s", "kb/s", "Mb/s", "Gb/s", "Tb/s"];
    let i = 0;
    while (bps >= 1000 && i < units.length - 1) { bps /= 1000; i++; }
    return `${bps.toFixed(bps < 10 && i ? 1 : 0)} ${units[i]}`;
  }
  function fmtBytes(bytes) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    bytes = bytes || 0;
    while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
    return `${bytes.toFixed(bytes < 10 && i ? 1 : 0)} ${units[i]}`;
  }
  function fmtPercent(value) { return value === null || value === undefined ? "" : `${value}%`; }
  function status(code, text) { return h("span", {class: `status ${code}`}, text || code); }
  function bar(percent) {
    const value = Math.max(0, Math.min(100, percent || 0));
    const span = h("span");
    span.style.width = `${value}%`;
    return h("div", {class: "bar-cell"}, h("div", {class: `bar ${value >= 90 ? "full" : value >= 70 ? "hot" : ""}`},
      span), h("span", {class: "number small"}, fmtPercent(percent)));
  }
  function stat(label, value, tone, href) {
    return h(href ? "a" : "div", {class: `stat ${tone || ""}`, href}, h("div", {class: "value"}, value),
      h("div", {class: "label"}, label));
  }
  function hostCount(total, macOnly) {
    return `${total} host${total === 1 ? "" : "s"}` + (macOnly ? ` (and ${macOnly} with no address)` : "");
  }
  function panel(title, ...body) { return h("section", {class: "panel"}, title ? h("h2", {}, title) : null, ...body); }
  // Panels in two columns, each column stacked on its own so a short panel doesn't leave a gap under it.
  // Given in reading order (left, right, left, ...); one column on a narrow screen keeps that order.
  function stacks(...panels) {
    return h("div", {class: "grid two"}, [0, 1].map((side) =>
      h("div", {class: "stack"}, panels.filter((_, index) => index % 2 === side))));
  }
  function empty(text) { return h("p", {class: "empty"}, text); }
  function head(title, subtitle, ...tools) {
    return h("div", {class: "page-head"}, h("div", {}, h("h1", {}, title), subtitle ? h("div", {class: "muted"},
      subtitle) : null), h("div", {class: "tools"}, ...tools));
  }
  function csvLink(name, params) {
    const query = new URLSearchParams(params || {}).toString();
    return h("a", {class: "plain-link", href: `/export/${name}.csv${query ? "?" + query : ""}`, download: ""},
      "Download CSV");
  }
  function notices(freshness) {
    const items = [];
    if (freshness && freshness.watcher && !freshness.watcher.ok) items.push(freshness.watcher.text);
    if (freshness && freshness.tribe && !freshness.tribe.ok) items.push(freshness.tribe.text);
    return items.map((text) => h("div", {class: "notice"}, text));
  }

  // A table as NOMAD's: click a header to sort, click its funnel (or right-click the header) for an Excel-style list
  // of the column's values to tick, and type in the box above to show only rows with every word. Filters on several
  // columns combine, and are kept by the values ticked, so they carry over when the page is drawn again.
  // columns: [{key, label, number, render(row), value(row)}]: value sorts, the text shown filters.
  const BLANK = "(Blanks)";
  const PLAIN_CHOICES = 30;  // The Overlay list shows this many VLANs, VRFs or subnets; more get a picker (as NOMAD's menu)
  function compareValues(x, y) {
    if (x === y) return 0;
    if (x === null || x === undefined || x === "") return 1;
    if (y === null || y === undefined || y === "") return -1;
    return typeof x === "number" && typeof y === "number" ? x - y :
      String(x).localeCompare(String(y), undefined, {numeric: true, sensitivity: "base"});
  }
  function funnelIcon() {
    const SVG = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", "0 0 10 10");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(SVG, "path");
    path.setAttribute("d", "M0.5 1h9L6 5.2V9L4 8V5.2z");
    svg.appendChild(path);
    return svg;
  }
  function table(id, columns, rows, options) {
    options = options || {};
    const sort = state.sort[id] || options.sort || null;
    const picks = state.picks[id] || (state.picks[id] = {});  // Column key -> Set of the texts shown
    for (const key of Object.keys(picks)) if (!columns.some((column) => column.key === key)) delete picks[key];
    const words = (state.filters[id] || "").toLowerCase().split(/\s+/).filter(Boolean);
    // Each cell drawn once: its node to show and its text to filter on
    const cells = rows.map((row) => columns.map((column) => {
      const shown = column.render ? column.render(row) : (row[column.key] ?? "");
      return {shown, text: shown instanceof Node ? shown.textContent.trim() : String(shown ?? "").trim()};
    }));
    const passes = (index, skip) => {
      for (const [place, column] of columns.entries()) {
        const allowed = picks[column.key];
        if (allowed && column.key !== skip && !allowed.has(cells[index][place].text)) return false;
      }
      if (!words.length) return true;
      const line = cells[index].map((cell) => cell.text).concat(columns.map((column) => {
        const value = column.value ? column.value(rows[index]) : rows[index][column.key];
        return value === null || value === undefined || typeof value === "object" ? "" : String(value);
      })).join(" ").toLowerCase();
      return words.every((word) => line.includes(word));
    };
    let order = rows.map((_, index) => index).filter((index) => passes(index));
    if (sort) {
      const column = columns.find((item) => item.key === sort.key);
      if (column) {
        const value = (index) => column.value ? column.value(rows[index]) : rows[index][column.key];
        order = order.map((index) => [index, value(index)]).sort((a, b) => {
          const result = compareValues(a[1], b[1]);
          return sort.down ? -result : result;
        }).map((pair) => pair[0]);
      }
    }
    const filtered = Object.keys(picks).length > 0;
    const header = h("tr", {}, columns.map((column) => {
      const open = (event) => {
        event.preventDefault();
        event.stopPropagation();
        openPicker(id, columns, column, cells, passes, event.currentTarget.closest("th"));
      };
      return h("th", {
        class: `${column.number ? "number" : ""} ${sort && sort.key === column.key ? (sort.down ? "sorted-down" :
          "sorted-up") : ""}`,
        oncontextmenu: open,
        onclick: () => {
          const now = state.sort[id];
          state.sort[id] = {key: column.key, down: now && now.key === column.key ? !now.down : !!column.number};
          render(state.data);
        }},
      h("button", {type: "button", class: `funnel ${picks[column.key] ? "active" : ""}`, onclick: open,
        title: picks[column.key] ? `Filtered: choose which ${column.label} to show` : `Filter by ${column.label}`,
        "aria-label": `Filter by ${column.label}`}, funnelIcon()),
      column.label);
    }));
    const body = order.map((index) => h("tr", {class: options.rowClass ? options.rowClass(rows[index]) : ""},
      columns.map((column, place) => h("td", {class: column.number ? "number" : ""}, cells[index][place].shown))));
    if (!body.length && rows.length) {
      body.push(h("tr", {}, h("td", {class: "muted", colspan: columns.length}, "No rows match the filters.")));
    }
    const countText = order.length === rows.length ? `${rows.length} row${rows.length === 1 ? "" : "s"}` :
      `${order.length} of ${rows.length} rows`;
    const wrap = h("div", {class: "table-wrap", id: `table-${id}`},
      rows.length ? h("table", {}, h("thead", {}, header), h("tbody", {}, body)) :
        empty(options.empty || "Nothing to show."));
    if (options.filterOnly) {
      const count = document.getElementById(`count-${id}`);
      if (count) count.textContent = countText;
      return wrap;
    }
    const parts = [];
    if (rows.length > 8 || words.length || filtered) {
      const input = h("input", {class: "filter", id: `filter-${id}`, type: "search", placeholder: "Filter",
        value: state.filters[id] || "", "aria-label": "Filter the table"});
      input.addEventListener("input", () => {
        state.filters[id] = input.value;
        document.getElementById(`table-${id}`).replaceWith(table(id, columns, rows, {...options, filterOnly: true}));
      });
      parts.push(h("div", {class: "page-head table-tools"}, input,
        h("span", {class: "muted small", id: `count-${id}`}, countText),
        filtered ? h("button", {type: "button", class: "plain small", onclick: () => {
          state.picks[id] = {};
          render(state.data);
        }}, "Clear Column Filters") : null));
    }
    return h("div", {}, ...parts, wrap);
  }

  // The funnel's drop-down: the column's values (over the rows the other columns' filters let through, as Excel
  // does) to tick, a search box that ticks what it matches, and sorting
  function closePicker() {
    if (!state.picker) return;
    state.picker.remove();
    state.picker = null;
    document.removeEventListener("mousedown", pickerOutside, true);
    document.removeEventListener("keydown", pickerKey, true);
  }
  function pickerOutside(event) { if (state.picker && !state.picker.contains(event.target)) closePicker(); }
  function pickerKey(event) {
    if (event.key !== "Escape") return;
    event.stopPropagation();  // Esc closes just the picker, not the overlay or full screen too
    closePicker();
  }
  // Show a picker under anchor (above it if there's no room below), kept on the screen, then focus focus
  function placePicker(popup, anchor, focus) {
    document.body.appendChild(popup);
    state.picker = popup;
    const rect = anchor.getBoundingClientRect();
    const width = popup.offsetWidth, height = popup.offsetHeight;
    const left = Math.max(8, Math.min(rect.left, window.innerWidth - width - 8));
    const top = rect.bottom + height + 8 > window.innerHeight && rect.top - height - 4 > 0 ?
      rect.top - height - 4 : rect.bottom + 2;
    popup.style.left = `${left + window.scrollX}px`;
    popup.style.top = `${top + window.scrollY}px`;
    document.addEventListener("mousedown", pickerOutside, true);
    document.addEventListener("keydown", pickerKey, true);
    focus.focus();
  }
  function openPicker(id, columns, column, cells, passes, anchor) {
    closePicker();
    const place = columns.indexOf(column);
    const counts = new Map();
    cells.forEach((row, index) => {
      if (passes(index, column.key)) counts.set(row[place].text, (counts.get(row[place].text) || 0) + 1);
    });
    const values = [...counts.keys()].sort(compareValues);
    const picks = state.picks[id];
    const allowed = picks[column.key];
    const items = values.map((text) => {
      const box = h("input", {type: "checkbox"});
      box.checked = !allowed || allowed.has(text);
      const label = h("label", {}, box, h("span", {class: text ? "" : "muted"}, text || BLANK),
        h("span", {class: "count"}, counts.get(text)));
      return {text, box, label};
    });
    const all = h("input", {type: "checkbox"});
    const updateAll = () => {
      const shown = items.filter((item) => !item.label.hidden);
      const ticked = shown.filter((item) => item.box.checked).length;
      all.checked = shown.length > 0 && ticked === shown.length;
      all.indeterminate = ticked > 0 && ticked < shown.length;
    };
    all.addEventListener("change", () => {
      for (const item of items) if (!item.label.hidden) item.box.checked = all.checked;
      updateAll();
    });
    for (const item of items) item.box.addEventListener("change", updateAll);
    const search = h("input", {type: "search", placeholder: "Search", "aria-label": "Search the values"});
    search.addEventListener("input", () => {
      const text = search.value.trim().toLowerCase();
      for (const item of items) {
        item.label.hidden = !!text && !(item.text || BLANK).toLowerCase().includes(text);
        if (text) item.box.checked = !item.label.hidden;  // As in Excel: searching ticks what matches
      }
      updateAll();
    });
    const apply = () => {
      const chosen = new Set(items.filter((item) => item.box.checked && !item.label.hidden).map((item) => item.text));
      if (chosen.size === items.length) delete picks[column.key];  // Everything ticked: no filter, as in NOMAD
      else picks[column.key] = chosen;
      closePicker();
      render(state.data);
    };
    search.addEventListener("keydown", (event) => { if (event.key === "Enter") { event.preventDefault(); apply(); } });
    const act = (text, action) => h("button", {type: "button", class: "plain", onclick: () => {
      closePicker();
      action();
      render(state.data);
    }}, text);
    const others = Object.keys(picks).some((key) => key !== column.key);
    const popup = h("div", {class: "picker", role: "dialog", "aria-label": `Filter by ${column.label}`},
      h("div", {class: "picker-title"}, `Show rows where ${column.label} is:`),
      search,
      h("div", {class: "picker-list"}, h("label", {}, all, h("span", {}, "(Select All)")),
        items.map((item) => item.label)),
      h("div", {class: "picker-buttons"},
        h("button", {type: "button", onclick: apply}, "OK"),
        h("button", {type: "button", class: "plain", onclick: closePicker}, "Cancel")),
      h("div", {class: "picker-menu"},
        allowed ? act(`Clear Filter from "${column.label}"`, () => { delete picks[column.key]; }) : null,
        others ? act("Clear All Filters", () => { state.picks[id] = {}; }) : null,
        act(column.number ? "Sort Smallest to Largest" : "Sort A to Z", () => {
          state.sort[id] = {key: column.key, down: false};
        }),
        act(column.number ? "Sort Largest to Smallest" : "Sort Z to A", () => {
          state.sort[id] = {key: column.key, down: true};
        })));
    updateAll();
    placePicker(popup, anchor, search);  // Under the header cell
  }

  // One to choose from a long list (the Overlay list's VLANs, VRFs or subnets past the first few, as NOMAD's menu
  // does): a search box over a list that scrolls. A click or Enter chooses; Esc or a click elsewhere changes nothing.
  // items: [{value, text}]
  function openChoicePicker(title, noun, items, current, onPick, anchor) {
    closePicker();
    const search = h("input", {type: "search", placeholder: `Search ${items.length} ${noun}`, "aria-label": `Search the ${noun}`});
    const choose = (item) => { closePicker(); onPick(item.value); };
    const rows = items.map((item) => ({item, button: h("button", {type: "button", title: item.text,
      class: `choice${item.value === current ? " current" : ""}`, onclick: () => choose(item)}, item.text)}));
    const shown = () => rows.filter((row) => !row.button.hidden).map((row) => row.button);
    search.addEventListener("input", () => {
      const words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
      for (const row of rows) row.button.hidden = !words.every((word) => row.item.text.toLowerCase().includes(word));
    });
    search.addEventListener("keydown", (event) => {
      const first = shown()[0];
      if (event.key === "Enter") {
        event.preventDefault();
        if (first) first.click();
      } else if (event.key === "ArrowDown" && first) {
        event.preventDefault();
        first.focus();
      }
    });
    const list = h("div", {class: "picker-list choices", role: "listbox"}, rows.map((row) => row.button));
    list.addEventListener("keydown", (event) => {  // Up and down move through the choices shown, as in a menu
      if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
      event.preventDefault();
      const buttons = shown(), at = buttons.indexOf(document.activeElement);
      const next = at + (event.key === "ArrowDown" ? 1 : -1);
      if (next < 0) search.focus();
      else if (next < buttons.length) buttons[next].focus();
    });
    const popup = h("div", {class: "picker wide", role: "dialog", "aria-label": title},
      h("div", {class: "picker-title"}, title), search, list,
      h("div", {class: "picker-buttons"}, h("button", {type: "button", class: "plain", onclick: closePicker}, "Cancel")));
    placePicker(popup, anchor, search);
    const ticked = rows.find((row) => row.item.value === current);
    if (ticked) list.scrollTop = ticked.button.offsetTop - list.clientHeight / 2;  // The one showing, in sight
  }

  // A line chart: points [[time, a, b, peakA, peakB]]
  function chart(points, options) {
    const SVG = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("class", "chart");
    const width = 900, height = 260, left = 64, right = 12, top = 10, bottom = 28;
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const add = (tag, attrs, text) => {
      const node = document.createElementNS(SVG, tag);
      for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, String(value));
      if (text !== undefined) node.textContent = text;
      svg.appendChild(node);
      return node;
    };
    if (!points.length) {
      add("text", {x: width / 2, y: height / 2, class: "tick", "text-anchor": "middle"}, "No samples in this time yet");
      return svg;
    }
    let t0 = points[0][0], t1 = points[points.length - 1][0];
    if (t1 - t0 < 60) { t0 -= 1800; t1 += 1800; }  // One sample: a span round it
    const series = options.series;
    let max = 0;
    for (const point of points) for (const index of series) max = Math.max(max, point[index] || 0);
    max = options.max || max || 1;
    // options.range: [bottom, top] of the axis, for values below zero (light in dBm)
    const min = options.range ? options.range[0] : 0;
    if (options.range) max = options.range[1];
    const x = (t) => left + (t - t0) / Math.max(1, t1 - t0) * (width - left - right);
    const y = (v) => top + (1 - (v - min) / Math.max(1e-9, max - min)) * (height - top - bottom);
    for (let i = 0; i <= 4; i++) {
      const v = min + (max - min) * i / 4;
      add("line", {x1: left, x2: width - right, y1: y(v), y2: y(v), class: "grid-line"});
      add("text", {x: left - 6, y: y(v) + 4, class: "tick", "text-anchor": "end"}, options.format(v));
    }
    for (let i = 0; i <= 5; i++) {
      const t = t0 + (t1 - t0) * i / 5;
      add("text", {x: x(t), y: height - 8, class: "tick", "text-anchor": i === 0 ? "start" : i === 5 ? "end" : "middle"},
        fmtTime(t));
    }
    const classes = options.classes || [];
    series.forEach((index, n) => {
      // A point a series has no value at (null: another series was read then) breaks its line
      let move = true;
      const d = points.map((point) => {
        if (point[index] === null || point[index] === undefined) { move = true; return ""; }
        const step = `${move ? "M" : "L"}${x(point[0]).toFixed(1)},${y(point[index] || 0).toFixed(1)}`;
        move = false;
        return step;
      }).filter(Boolean).join(" ");
      const look = options.colors ? {class: "series-line", style: `stroke: ${options.colors[n]}`} : {class: classes[n]};
      add("path", {d, ...look});
      if (points.length < 40) {  // Few samples: mark each one
        for (const point of points) {
          if (point[index] === null || point[index] === undefined) continue;
          add("circle", {cx: x(point[0]), cy: y(point[index] || 0), r: 3, ...look,
            ...(options.colors ? {style: `stroke: ${options.colors[n]}; fill: ${options.colors[n]}`} : {})});
        }
      }
    });
    return svg;
  }

  // ----------------------------------------------------------------- Pages

  const DEVICE_STATUS_ORDER = {down: 0, cant: 1, unknown: 2, up: 3, unmonitored: 4};
  const CHECKING = "unknown,cant";  // The Devices filter for the Overview's Checking / can't check count
  const deviceColumns = [
    {key: "status", label: "Status", render: (r) => status(r.status, r.status_text), value: (r) => DEVICE_STATUS_ORDER[r.status]},
    {key: "name", label: "Name"},
    {key: "address", label: "Address", render: (r) => h("span", {class: "mono"}, r.address)},
    {key: "kind", label: "Kind"},
    {key: "map", label: "Map"},
    {key: "site", label: "Site"},
    {key: "building", label: "Building"},
    {key: "room", label: "Room"},
    {key: "since", label: "For", render: (r) => r.stale_text ? r.stale_text : r.since ? fmtAgo(r.since) + (r.exact === false ? "+" : "") : "",
     value: (r) => r.since ? -r.since : null},
    {key: "rtt", label: "Response", number: true, render: (r) => r.rtt === null || r.rtt === undefined ? "" : `${r.rtt} ms`},
    // A router (IP SLA) or how it's checked when it isn't pinged ("TCP 443"), with why it's down or can't be
    // checked, or an up web server's warning (HTTP 5xx) in amber
    {key: "via", label: "Checked from", value: (r) => [r.via, r.check, r.problem].filter(Boolean).join(" "),
     render: (r) => h("span", {}, [r.via, r.check].filter(Boolean).join(" · "),
       r.problem ? h("span", {class: r.status === "up" ? "warn-text" : "muted"},
         (r.via || r.check ? " · " : "") + r.problem) : "")},
    {key: "uptime_24h", label: "Up 24 h", number: true, render: (r) => fmtPercent(r.uptime_24h)},
    {key: "uptime_7d", label: "Up 7 d", number: true, render: (r) => fmtPercent(r.uptime_7d)},
    {key: "uptime_30d", label: "Up 30 d", number: true, render: (r) => fmtPercent(r.uptime_30d)},
    {key: "errdisabled", label: "Err-disabled", number: true,
     render: (r) => r.errdisabled ? h("a", {class: "cause", href: "#errdisabled", title: "Its err-disabled ports"},
       String(r.errdisabled)) : ""},
  ];
  // A port the Map Watcher reads, as the Trends page names it in its address (#trends?port=map|device|port)
  function portParam(row) { return `${row.map_id}|${row.device}|${row.port}`; }
  function trendsPortLink(row) {
    return h("a", {href: `#trends?${new URLSearchParams({port: portParam(row)})}`, title: "Graph this port's traffic"},
      row.port);
  }

  // Trends' port, as NOMAD's Traffic Graphs page chooses one: a Device dropdown (by map when there's more than one)
  // and a Port dropdown of that device's ports. Choosing a device graphs its first port.
  // ports: as views.trends sends them, by map, then device, then port in order
  function portDropdowns(ports, portKey) {
    const [mapId, deviceKey, portName] = portKey ? portKey.split("|") : [];
    const deviceValue = (row) => `${row.map_id}|${row.device}`;
    const chosenDevice = portKey ? `${mapId}|${deviceKey}` : "";
    const devices = new Map();  // "map|device" -> its ports
    for (const row of ports) {
      const key = deviceValue(row);
      if (!devices.has(key)) devices.set(key, []);
      devices.get(key).push(row);
    }
    const maps = new Map();  // Map name -> its devices' first rows, by name
    for (const [key, rows] of devices) {
      const name = rows[0].map;
      if (!maps.has(name)) maps.set(name, []);
      maps.get(name).push([key, rows[0]]);
    }
    for (const list of maps.values()) list.sort((a, b) => compareValues(a[1].name, b[1].name));
    const deviceOption = ([key, row]) => h("option", {value: key, selected: key === chosenDevice},
      row.address ? `${row.name} (${row.address})` : row.name);
    const deviceSelect = h("select", {"aria-label": "Device", title: "The devices with ports the Map Watcher reads",
      onchange: () => {
        const rows = devices.get(deviceSelect.value);
        setParam("port", rows ? portParam(rows[0]) : "");
      }},
      h("option", {value: ""}, "Choose a device..."),
      maps.size > 1 ? [...maps].map(([name, list]) => h("optgroup", {label: name}, list.map(deviceOption))) :
        [...maps.values()].flat().map(deviceOption),
      // A device graphed whose ports the Map Watcher no longer reads: still named
      portKey && !devices.has(chosenDevice) ? h("option", {value: chosenDevice, selected: true}, deviceKey) : null);
    const own = devices.get(chosenDevice) || [];
    const portSelect = h("select", {"aria-label": "Port", title: "Its ports the Map Watcher reads: links, and ports ticked to graph",
      disabled: !portKey, onchange: () => setParam("port", portSelect.value)},
      portKey ? null : h("option", {value: ""}, "Choose a device first"),
      own.map((row) => h("option", {value: portParam(row), selected: portParam(row) === portKey},
        row.to ? `${row.port} to ${row.to}` : row.port)),
      portKey && !own.some((row) => portParam(row) === portKey) ?
        h("option", {value: portKey, selected: true}, portName) : null);
    return h("div", {class: "port-pick"}, h("label", {}, "Device ", deviceSelect), h("label", {}, "Port ", portSelect));
  }

  // The Overview's narrow Down now panel: the place in one column
  const downColumns = [...deviceColumns.slice(0, 5), {key: "group", label: "Site / Building / Room"},
    deviceColumns.find((column) => column.key === "since")];

  const pages = {
    overview(data) {
      const c = data.counts;
      return [
        ...notices(data.freshness),
        head("Overview", `${data.total} devices on ${data.maps.length} tribe map${data.maps.length === 1 ? "" : "s"}`),
        h("div", {class: "stats"},
          stat("Down", c.down, c.down ? "down" : "up", "#devices?status=down"),
          stat("Up", c.up, "up", "#devices?status=up"),
          stat("Checking / can't check", c.unknown + c.cant, c.unknown + c.cant ? "warn" : "",
            `#devices?status=${CHECKING}`),
          stat("Not monitored", c.unmonitored, "", "#devices?status=unmonitored"),
          stat(`Hosts seen (last ${data.hosts.window})`, data.hosts.total, "accent", `#hosts?window=${data.hosts.window}`),
          stat("Syslog errors (24 h)", data.syslog_severe, data.syslog_severe ? "warn" : "", "#syslog?level=error"),
          data.hardware ? stat("Hardware problems", data.hardware.critical + data.hardware.warning,
            data.hardware.critical ? "down" : data.hardware.warning ? "warn" : "up", "#hardware") : null,
          data.errdisabled ? stat("Err-disabled ports", data.errdisabled.ports, data.errdisabled.ports ? "down" : "up",
            "#errdisabled") : null,
          stat("NetFlow (last hour)", data.flows.available ? fmtBytes(data.flows.bytes) : "–", "accent",
            "#traffic?at=netflow"),
          data.reviews && data.reviews.available ? stat("Config changes to review",
            data.reviews.to_review + data.reviews.raised, data.reviews.raised ? "down" :
              data.reviews.to_review ? "warn" : "up", "#reviews?show=attention") : null),
        stacks(
          panel("Down now", data.down.length ? table("ov-down", downColumns, data.down) :
            empty("Nothing is down.")),
          panel("Recent events", data.events.length ? h("div", {}, data.events.map((event) => h("div", {class: "event"},
            h("span", {class: `pill ${event.kind}`}, event.kind), " ", h("span", {class: "muted small"}, fmtTime(event.at)),
            " ", event.text))) : empty("Nothing has happened in the last day.")),
          panel("Maps", table("ov-maps", [
            {key: "name", label: "Map", render: (r) => h("a", {href: `#map?id=${r.id}`}, r.name)},
            {key: "total", label: "Devices", number: true},
            {key: "down", label: "Down", number: true, value: (r) => r.counts.down,
              render: (r) => r.counts.down ? status("down", String(r.counts.down)) : "0"},
            {key: "up", label: "Up", number: true, value: (r) => r.counts.up, render: (r) => r.counts.up},
            {key: "hosts", label: `Hosts (${data.hosts.window})`, number: true},
            {key: "monitored", label: "Monitored", render: (r) => r.monitored ? "Yes" : h("span", {class: "muted"}, "No")},
          ], data.maps, {empty: "No tribe maps yet."})),
          panel(`Hosts per subnet on the maps (last ${data.hosts.window})`, data.map_subnets.length ? table("ov-subnets", [
            {key: "map", label: "Map"},
            {key: "subnet", label: "Subnet", render: (r) => h("a", {class: "mono",
              href: `#trends?${new URLSearchParams({subnet: r.subnet, network: r.network})}`}, r.subnet)},
            {key: "name", label: "Name"},
            {key: "total", label: "Hosts", number: true},
            {key: "percent", label: "Of the subnet", number: true, render: (r) => bar(r.percent)},
          ], data.map_subnets) : empty("No subnets on the maps yet: they come from the devices' interface addresses.")),
          panel("Busiest links", data.busiest.length ? table("ov-busy", [
            {key: "name", label: "Device"}, {key: "port", label: "Port"}, {key: "to", label: "To"},
            {key: "percent", label: "Use", number: true, render: (r) => bar(r.percent)},
          ], data.busiest) : empty("No link traffic read yet.")),
          panel("Fullest subnets", data.fullest.length ? table("ov-full", [
            {key: "subnet", label: "Subnet", render: (r) => h("span", {class: "mono"}, r.subnet)},
            {key: "name", label: "Name"}, {key: "network", label: "Network"},
            {key: "percent", label: "Used", number: true, render: (r) => bar(r.percent)},
          ], data.fullest) : empty("No IPAM subnets yet."))),
      ];
    },

    sites(data) {
      return [
        ...notices(data.freshness),
        head("Sites", "Each site's devices: click one to open its map"),
        data.sites.length ? h("div", {class: "tiles"}, data.sites.map((tile) => h("div", {
          class: `tile ${tile.state}`, tabindex: 0, role: "link",
          onclick: () => { location.hash = `#map?id=${tile.map_id}`; },
          onkeydown: (event) => { if (event.key === "Enter") location.hash = `#map?id=${tile.map_id}`; }},
        h("div", {class: "site"}, tile.site), h("div", {class: "muted small"}, tile.map),
        h("div", {class: "counts"}, status("up", `${tile.counts.up} up`),
          tile.counts.down ? status("down", `${tile.counts.down} down`) : null,
          tile.counts.unknown + tile.counts.cant ? status("unknown", `${tile.counts.unknown + tile.counts.cant} checking`) : null,
          tile.counts.unmonitored ? status("unmonitored", `${tile.counts.unmonitored} not monitored`) : null),
        tile.down.length ? h("div", {class: "down-list"}, "Down: " + tile.down.join(", ") +
          (tile.down_count > tile.down.length ? ` and ${tile.down_count - tile.down.length} more` : "")) : null)))
          : empty("No tribe maps yet: share a map with the tribe from NOMAD's Network Map page."),
      ];
    },

    map(data) {
      const maps = data.maps || [];
      const id = Number(state.params.id || (maps[0] && maps[0].id) || 0);
      if (!state.params.id && id) {
        // Not in kiosk mode: its address has to stay #kiosk... so the wall screen comes back to it after a reload
        if (!document.body.classList.contains("kiosk")) {
          history.replaceState(null, "", `#map?id=${id}&view=${state.params.view || "l2"}`);
        }
        state.params.id = String(id);
        load();
        return [h("p", {class: "muted"}, "Loading...")];
      }
      if (!maps.length) return [head("Map"), empty("No tribe maps yet.")];
      const select = h("select", {"aria-label": "Map", onchange: () => { location.hash = `#map?id=${select.value}&view=${state.params.view || "l2"}`; }},
        maps.map((item) => h("option", {value: item.id, selected: item.id === id}, item.name)));
      const view = state.params.view || "l2";
      const viewButton = (code, label) => h("button", {class: `plain ${view === code ? "active" : ""}`,
        onclick: () => { location.hash = `#map?id=${id}&view=${code}`; }}, label);
      const box = h("div", {class: "map-box"});
      const details = h("div", {class: "panel details"}, h("h2", {}, "Details"),
        h("p", {class: "muted"}, "Click a device or link to see its details."));
      const controls = h("div", {class: "map-controls"},
        overlaySelect(data),
        h("span", {class: "gap"}),
        h("button", {class: "plain", title: "Zoom in", onclick: () => state.map && state.map.zoom(1 / 1.3)}, "+"),
        h("button", {class: "plain", title: "Zoom out", onclick: () => state.map && state.map.zoom(1.3)}, "−"),
        h("button", {class: "plain", title: "Fit the map", onclick: () => state.map && state.map.fit()}, "Fit"),
        h("span", {class: "gap"}),
        h("button", {class: "plain", title: "Show or hide the device details beside the map",
          onclick: () => setDetailsHidden(!state.detailsHidden)}, state.detailsHidden ? "Show Details" : "Hide Details"),
        h("button", {class: "plain", title: state.mapFull ? "Back to the page (Esc)" : "Give the map the whole screen (Esc to come back)",
          onclick: () => setMapFull(!state.mapFull)}, state.mapFull ? "Exit Full Screen" : "Full Screen"));
      const title = h("div", {class: "map-title"}, `${data.map ? data.map.name : "Map"} – ${view === "l3" ? "Logical (L3)" : "Physical (L2)"}`);
      const legend = h("div", {class: "map-legend"},
        h("span", {}, status("up", "Up")), h("span", {}, status("down", "Down")),
        h("span", {}, status("unknown", "Checking")), h("span", {}, status("unmonitored", "Not monitored")),
        h("span", {class: "muted"}, "Boxes: up or down for how long (+: at least) · uptime over 24 h"),
        view === "l2" && !data.overlay ? h("span", {class: "muted"}, "Links: green < 50%, amber < 80%, red busier; faint: not seen lately; dashed: tunnels") : null);
      const wrapper = h("div", {class: `map-layout ${state.detailsHidden ? "no-details" : ""}`}, h("div", {}, box), details);
      setTimeout(() => {
        const keepKey = `${id}:${view}`;
        state.map = window.NomadMap.draw(box, data, (node) => showDetails(details, node), state.mapKeep[keepKey],
          state.selected, (index) => showLink(details, data, index));
        state.mapKeepKey = keepKey;
        box.appendChild(h("div", {class: "map-top"}, h("div", {class: "map-top-row"}, title, controls), overlayBar(data)));
        box.appendChild(legend);
        const link = state.selectedLink;
        if (state.selected) {
          const node = data.nodes.find((item) => item.key === state.selected);
          if (node) showDetails(details, node);
        } else if (link && link.map === String(id) && link.view === view && data.links[link.index]) {
          showLink(details, data, link.index);
        }
      });
      return [...notices(data.freshness),
        head(data.map ? data.map.name : "Map", data.nodes.length ? `${data.nodes.length} ${view === "l3" ? "nodes" : "devices"}` : "",
          select, viewButton("l2", "Physical (L2)"), viewButton("l3", "Logical (L3)")), wrapper];
    },

    devices(data) {
      const filter = state.params.status || "";
      const wanted = filter.split(",");
      const rows = filter ? data.devices.filter((row) => wanted.includes(row.status)) : data.devices;
      const choose = h("select", {"aria-label": "Status", onchange: () => {
        location.hash = choose.value ? `#devices?status=${choose.value}` : "#devices";
      }}, [["", "Every status"], ["down", "Down"], ["up", "Up"], [CHECKING, "Checking or can't check"],
        ["unknown", "Checking"], ["cant", "Can't check"], ["unmonitored", "Not monitored"]]
        .map(([value, label]) => h("option", {value, selected: value === filter}, label)));
      return [...notices(data.freshness),
        head("Devices", `${rows.length} of ${data.devices.length}`, choose, csvLink("devices")),
        table("devices", deviceColumns, rows, {rowClass: (r) => r.status === "down" ? "row-down" : ""})];
    },

    events(data) {
      return [...notices(data.freshness),
        head("Events", "The last day: devices up and down, new devices and hosts, links gone quiet, ports err-disabled, "
             + "failed backups, and when the Map Watcher wasn't monitoring",
          csvLink("events")),
        table("events", [
          {key: "at", label: "When", render: (r) => fmtTime(r.at), value: (r) => -(r.at || 0)},
          {key: "kind", label: "Kind", render: (r) => h("span", {class: `pill ${r.kind}`}, r.kind)},
          {key: "map", label: "Map"},
          {key: "text", label: "What happened"},
        ], data.events, {empty: "Nothing has happened in the last day."})];
    },

    syslog(data) {
      const levels = [["", "Every sender"], ["warning", "Warning or worse"], ["error", "Error or worse"]];
      const choose = h("select", {"aria-label": "Severity", onchange: () => {
        location.hash = choose.value ? `#syslog?level=${choose.value}` : "#syslog";
      }}, levels.map(([value, label]) => h("option", {value, selected: value === data.level}, label)));
      const senders = `${data.senders.length} sender${data.senders.length === 1 ? "" : "s"}`;
      return [...notices(data.freshness),
        head("Syslog", `How many messages each device sent in the last day, by severity (counts only): ${senders}, `
             + `${data.severe} message${data.severe === 1 ? "" : "s"} from Emergency to Error`,
          choose, csvLink("syslog", data.level ? {level: data.level} : {})),
        data.available ? table("syslog", [
          {key: "source", label: "Sender", render: (r) => h("span", {class: "mono"}, r.source)},
          {key: "name", label: "Device"},
          {key: "emergency", label: "Emerg", number: true}, {key: "alert", label: "Alert", number: true},
          {key: "critical", label: "Crit", number: true}, {key: "error", label: "Error", number: true},
          {key: "warning", label: "Warn", number: true}, {key: "notice", label: "Notice", number: true},
          {key: "info", label: "Info", number: true}, {key: "debug", label: "Debug", number: true},
          {key: "total", label: "Total", number: true},
        ], data.senders, {empty: data.level ? "No sender has sent a message that bad in the last day." :
          "No syslog in the last day."}) :
          empty("The Syslog Collector isn't answering on the dashboard's computer.")];
    },

    reviews(data) {
      if (!data.available) {
        return [...notices(data.freshness), head("Config reviews"),
          empty("The tribe server doesn't keep config reviews yet: update it to the newest NOMAD.")];
      }
      const shows = [["", "Every change"], ["attention", "To review or raised"], ["raised", "Raised"],
        ["flagged", "Self-reviewed or quick"]];
      const choose = h("select", {"aria-label": "Show", onchange: () => {
        location.hash = choose.value ? `#reviews?show=${choose.value}` : "#reviews";
      }}, shows.map(([value, label]) => h("option", {value, selected: value === data.show}, label)));
      const c = data.counts;
      const pillClass = {approved: "up", explained: "up", reverted: "up", raised: "down", to_review: "backup",
        seen: "", acknowledged: ""};
      const flags = (r) => [r.self_review ? "self-reviewed" : "", r.quick ? "quick" : ""].filter(Boolean).join(", ");
      return [...notices(data.freshness),
        head("Config reviews", `Changes to the devices' configurations and how each was reviewed: every block of a `
             + `change gets a verdict in NOMAD's Editor. ${c.to_review} to review, ${c.raised} raised`
             + (data.allow_acknowledge ? ". Acknowledging without a review is allowed." : "."),
          choose, csvLink("reviews", data.show ? {show: data.show} : {})),
        h("div", {class: "stats"},
          stat("To review", c.to_review, c.to_review ? "warn" : "up", "#reviews?show=attention"),
          stat("Raised", c.raised, c.raised ? "down" : "up", "#reviews?show=raised")),
        table("review-changes", [
          {key: "pulled_at", label: "Pulled", render: (r) => fmtTime(r.pulled_at), value: (r) => -(r.pulled_at || 0)},
          {key: "device", label: "Device"},
          {key: "which", label: "Config"},
          {key: "change", label: "Change", render: (r) => h("span", {class: "mono"}, r.change)},
          {key: "changed_by", label: "Changed by"},
          {key: "state_text", label: "Review", render: (r) => h("span", {class: `pill ${pillClass[r.state] || ""}`}, r.state_text)},
          {key: "reviewed_by", label: "By"},
          {key: "reviewed_at", label: "When", render: (r) => r.reviewed_at ? fmtTime(r.reviewed_at) : "",
           value: (r) => -(r.reviewed_at || 0)},
          {key: "reason", label: "Reason"},
          {key: "blocks", label: "Blocks", number: true, render: (r) => r.blocks === null || r.blocks === undefined ? "" :
            `${r.blocks}` + (r.unexpected ? ` (${r.unexpected} unexpected)` : "")},
          {key: "flags", label: "Flags", value: flags, render: (r) => flags(r) ? h("span", {class: "pill backup"}, flags(r)) : ""},
        ], data.changes, {empty: data.show ? "No change like that." : "No config changes yet.",
          rowClass: (r) => r.state === "raised" ? "row-down" : ""}),
        h("h2", {class: "section"}, "Review log"),
        h("div", {class: "tools"}, csvLink("review-log")),
        table("review-log", [
          {key: "at", label: "When", render: (r) => fmtTime(r.at), value: (r) => -(r.at || 0)},
          {key: "device", label: "Device"},
          {key: "change", label: "Change", render: (r) => h("span", {class: "mono"}, r.change)},
          {key: "changed_by", label: "Changed by"},
          {key: "kind_text", label: "What"},
          {key: "outcome_text", label: "Outcome"},
          {key: "user", label: "Who"},
          {key: "reason", label: "Reason"},
          {key: "seconds", label: "Time", number: true, render: (r) => r.seconds === null || r.seconds === undefined ? "" :
            `${Math.round(r.seconds)} s`},
          {key: "flags", label: "Flags", value: flags, render: (r) => flags(r) ? h("span", {class: "pill backup"}, flags(r)) : ""},
          {key: "notes", label: "Block notes"},
        ], data.log, {empty: "Nobody has reviewed a change yet."})];
    },

    // NOMAD's Help > What's New: **bold** and `code` in a line are drawn as text in <b> and <code>, never as HTML
    whatsnew(data) {
      const months = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
        "November", "December"];
      const when = (iso) => {
        if (!iso) return "Not released yet";
        const [year, month, day] = iso.split("-").map(Number);
        return `${months[month - 1]} ${day}, ${year}`;
      };
      const rich = (line) => line.split(/(\*\*.+?\*\*|`.+?`)/).filter(Boolean).map((part) =>
        part.startsWith("**") && part.endsWith("**") && part.length > 4 ? h("b", {}, part.slice(2, -2)) :
        part.startsWith("`") && part.endsWith("`") && part.length > 2 ? h("code", {}, part.slice(1, -1)) : part);
      return [...notices(data.freshness),
        head("What's New", `This dashboard runs NOMAD ${data.version}. New features and fixes in each version, newest first`),
        data.entries.length ? h("div", {class: "releases"}, data.entries.map((entry) =>
          h("section", {class: "panel release"},
            h("h2", {}, entry.version, entry.version === data.version ?
              h("span", {class: "pill new"}, "This dashboard") : null),
            h("div", {class: "muted small"}, when(entry.date)),
            h("ul", {}, entry.lines.map((line) => h("li", {}, rich(line))))))) :
          empty("No release notes were found.")];
    },

    traffic(data) {
      const flows = data.flows;
      const top = (id, title, rows, label) => panel(title, rows.length ? table(id, [
        {key: "0", label, render: (r) => h("span", {class: "mono"}, r[0]), value: (r) => r[0]},
        {key: "1", label: "Bytes", number: true, render: (r) => fmtBytes(r[1]), value: (r) => r[1]},
        {key: "3", label: "Flows", number: true, value: (r) => r[3], render: (r) => r[3]},
      ], rows) : empty("None."));
      return [...notices(data.freshness),
        head("Traffic", "Links and graphed ports, as the Map Watcher last read them", csvLink("traffic")),
        table("links", [
          {key: "name", label: "Device"}, {key: "port", label: "Port", render: trendsPortLink},
          {key: "to", label: "Linked to"},
          {key: "map", label: "Map"},
          {key: "in_bps", label: "In", number: true, render: (r) => fmtBits(r.in_bps)},
          {key: "out_bps", label: "Out", number: true, render: (r) => fmtBits(r.out_bps)},
          {key: "speed", label: "Speed", number: true, render: (r) => r.speed ? fmtBits(r.speed * 1e6) : ""},
          {key: "percent", label: "Use", number: true, render: (r) => bar(r.percent)},
          {key: "peak_percent", label: "Peak today", number: true, render: (r) => fmtPercent(r.peak_percent)},
          {key: "at", label: "Read", render: (r) => fmtTime(r.at)},
        ], data.links, {empty: "No traffic read yet: the Map Watcher reads the ports at the ends of links every few minutes."}),
        h("h2", {class: "section", id: "at-netflow"}, `NetFlow, last ${Math.round((flows.span || 3600) / 60)} min`),
        flows.available ? h("div", {class: "grid two"},
          top("f-src", "Top sources", flows.sources, "Source"), top("f-dst", "Top destinations", flows.destinations, "Destination"),
          top("f-app", "Top applications", flows.applications, "Application"),
          top("f-conv", "Top conversations", flows.conversations, "Conversation")) :
          empty("The Flow Collector isn't answering on the dashboard's computer.")];
    },

    vpns(data) {
      return [...notices(data.freshness), head("VPNs and probes", "", csvLink("vpns")),
        table("tunnels", [
          {key: "state", label: "State", render: (r) => status(r.state, r.state_text)},
          {key: "a", label: "End A", render: (r) => `${r.a} ${r.a_port}`},
          {key: "b", label: "End B", render: (r) => `${r.b} ${r.b_port}`},
          {key: "kind", label: "Kind"}, {key: "ipsec", label: "IPsec", render: (r) => r.ipsec ? "Yes" : "No"},
          {key: "map", label: "Map"},
        ], data.tunnels, {empty: "No tunnels on the tribe maps."}),
        h("h2", {class: "section"}, "Devices checked from routers (IP SLA)"),
        table("probes", [
          {key: "status", label: "Status", render: (r) => status(r.status, r.status_text)},
          {key: "name", label: "Device"}, {key: "address", label: "Address"},
          {key: "via", label: "Checked from"},
          {key: "rtt", label: "Response", number: true, render: (r) => r.rtt === null ? "" : `${r.rtt} ms`},
          {key: "problem", label: "Problem"}, {key: "map", label: "Map"},
        ], data.probes, {empty: "No device is checked from a router."})];
    },

    ipam(data) {
      return [...notices(data.freshness), head("IPAM", "How full each subnet is", csvLink("ipam")),
        table("ipam", [
          {key: "network", label: "Network"},
          {key: "subnet", label: "Subnet", render: (r) => h("span", {class: "mono"}, r.subnet)},
          {key: "name", label: "Name"},
          {key: "used", label: "Used", number: true}, {key: "size", label: "Size", number: true},
          {key: "percent", label: "Full", number: true, render: (r) => bar(r.percent)},
          {key: "swept", label: "Last swept", render: (r) => r.swept ? fmtTime(r.swept) : "", value: (r) => r.swept || 0},
        ], data.subnets, {empty: "No IPAM subnets in the tribe yet."})];
    },

    hosts(data) {
      const windowButtons = data.windows.map((code) => h("button", {class: `plain ${data.window === code ? "active" : ""}`,
        onclick: () => { location.hash = `#hosts?window=${code}`; }}, `Last ${code}`));
      return [...notices(data.freshness),
        head("Hosts per subnet", `${hostCount(data.total, data.mac_only_total)} seen in the last ${data.window}: on the `
             + "maps' switch tables, in sweeps or in NetFlow, network devices left out",
          ...windowButtons, csvLink("hosts", {window: data.window})),
        table("hosts", [
          {key: "network_name", label: "Network"},
          {key: "subnet", label: "Subnet", render: (r) => h("a", {class: "mono",
            href: `#trends?${new URLSearchParams({subnet: r.subnet, network: r.network})}`}, r.subnet)},
          {key: "name", label: "Name"},
          {key: "total", label: "Hosts", number: true},
          {key: "map", label: "On the map", number: true}, {key: "sweep", label: "Sweeps", number: true},
          {key: "flow", label: "NetFlow", number: true},
          {key: "percent", label: "Of the subnet", number: true, render: (r) => bar(r.percent)},
        ], data.subnets, {empty: "No hosts seen in this time."}),
        data.mac_only.length ? h("div", {}, h("h2", {class: "section"}, "Hosts on the maps with no address, by VLAN"),
          table("mac-only", [{key: "map", label: "Map"}, {key: "vlan", label: "VLAN", number: true},
            {key: "count", label: "Hosts", number: true}], data.mac_only)) : null];
    },

    // NOMAD's Hardware tab: each device's CPU, memory, temperatures, fans, power supplies and transceivers as the Map
    // Watcher last read them, a device's parts and transceivers (#hardware?device=map|key) and its graphs (a
    // transceiver's light with &port=), and the hardware changes of the last week
    hardware(data) {
      const tone = (value) => value === "critical" ? "hw-critical" : value === "warning" ? "hw-warning" : "";
      const marked = (value, text) => tone(value) ? h("span", {class: tone(value)}, text) : text;
      const pill = (value, text) => h("span", {class: `pill ${value === "critical" ? "down" : value === "warning" ?
        "unknown" : value === "ok" ? "up" : ""}`}, text);
      const ORDER = {critical: 0, warning: 1, unknown: 2, ok: 3, absent: 4};
      const chosen = state.params.device || "";
      const deviceKey = (r) => `${r.map_id}|${r.key}`;
      const c = data.counts;
      const limits = data.limits;
      const rows = data.devices;
      const detail = data.detail;
      let detailPanel = null;
      if (chosen) {
        if (!detail) detailPanel = panel("", empty("That device isn't on a map any more."));
        else {
          const graph = state.params.graph || "load";
          const span = state.params.span || "24h";
          const port = graph === "light" ? state.params.port || "" : "";
          const graphSelect = h("select", {"aria-label": "Graph", onchange: () => setParam("graph", graphSelect.value)},
            detail.graphs.map((item) => h("option", {value: item.value, selected: item.value === graph}, item.text)));
          const spanButtons = data.spans.map((code) => h("button", {class: `plain ${span === code ? "active" : ""}`,
            onclick: () => setParam("span", code)}, code));
          const graphBox = h("div", {});
          const COLORS = ["#3b82f6", "#f59e0b", "#35f28b", "#c792ea", "#ff6b6b", "#4ecdc4", "#ff9f43", "#f78fb3"];
          const [mapId, key] = chosen.split("|");
          api(`/api/series/hardware?${new URLSearchParams({map: mapId, device: key, graph, span, port})}`).then((answer) => {
            if (!answer.series.length) {
              graphBox.replaceChildren(empty({temp: "No temperature readings from this device.",
                fan: "This device doesn't say how fast its fans spin (most Cisco IOS gear only says whether each works).",
                power: "This device doesn't say how much power it draws.",
                light: "This device doesn't say how much light its transceivers send and receive."}[graph] ||
                "Nothing read yet."));
              return;
            }
            // One row per time, a column per series (null where a series has nothing then)
            const times = [...new Set(answer.series.flatMap((item) => item.points.map((point) => point[0])))].sort((a, b) => a - b);
            const at = answer.series.map((item) => new Map(item.points.map((point) => [point[0], point[1]])));
            const points = times.map((time) => [time, ...at.map((values) => values.has(time) ? values.get(time) : null)]);
            const unit = answer.unit;
            const format = (value) => unit === "%" ? `${Math.round(value)}%` : unit === "dBm" ? `${value.toFixed(1)} dBm` :
              `${Math.round(value).toLocaleString()} ${unit}`;
            // Light is below zero: the axis runs between the 5s round its lowest and highest
            let range = null;
            if (unit === "dBm") {
              const values = points.flatMap((point) => point.slice(1)).filter((value) => value !== null);
              const high = Math.ceil(Math.max(...values) / 5) * 5;
              range = [Math.min(Math.floor(Math.min(...values) / 5) * 5, high - 10), high];
            }
            graphBox.replaceChildren(chart(points, {series: answer.series.map((_, index) => index + 1),
              colors: answer.series.map((_, index) => COLORS[index % COLORS.length]),
              max: unit === "%" ? 100 : 0, range, format}),
              h("div", {class: "chart-legend"}, answer.series.map((item, index) => h("span", {class: "swatch",
                style: `--swatch: ${COLORS[index % COLORS.length]}`}, item.name))),
              answer.port ? h("p", {class: "muted small"}, `${answer.port}'s receive (Rx) and transmit (Tx) power.`) :
                graph === "light" ? h("p", {class: "muted small"}, "Every transceiver's receive power. Choose a port " +
                  "below to graph its Rx and Tx.") : null,
              answer.hourly ? h("p", {class: "muted small"}, "Each hour's average.") : null);
          }).catch((error) => graphBox.replaceChildren(empty(error.message)));
          detailPanel = panel(`${detail.name}${detail.at ? " · read " + fmtAgo(detail.at) + " ago" : " · not read yet"}`,
            h("div", {class: "grid two"},
              h("div", {}, table("hw-parts", [
                {key: "name", label: "Part"}, {key: "what", label: "What"},
                {key: "value", label: "Reading"},
                {key: "state_text", label: "State", render: (r) => marked(r.state, r.state_text), value: (r) => ORDER[r.state]},
                {key: "note", label: "Limits or why"},
              ], detail.parts, {empty: "Nothing read from this device yet."})),
              h("div", {}, h("div", {class: "page-head"}, graphSelect, ...spanButtons), graphBox)),
            detail.optics.length ? h("div", {},
              h("h2", {class: "section"}, `Transceivers (${detail.optics.length})`),
              table("hw-optics", [
                {key: "port", label: "Port", value: (r) => r.port.replace(/\d+/g, (digits) => digits.padStart(6, "0")),
                 render: (r) => h("a", {href: "#", title: "Graph its light",
                   class: r.port === port ? "active" : "",
                   onclick: (event) => { event.preventDefault(); setParams({graph: "light", port: r.port}); }}, r.port)},
                {key: "state_text", label: "State", value: (r) => ORDER[r.state] * 2 + (r.dark ? 1 : 0),
                 render: (r) => r.dark && !tone(r.state) ? h("span", {class: "muted"}, r.state_text) :
                   marked(r.state, r.state_text)},
                ...[["rx", "Rx"], ["tx", "Tx"], ["temp", "Temperature"], ["voltage", "Voltage"], ["bias", "Bias"]].map(
                  ([measure, label]) => ({key: measure, label, number: true,
                    value: (r) => r.values[measure] ? r.values[measure].value : null,
                    render: (r) => {
                      const item = r.values[measure];
                      if (!item) return "";
                      const look = tone(item.state) || (item.state === "absent" ? "muted" : "");
                      return h("span", {class: look, title: item.note || "The device gives no limits for it."}, item.text);
                    }})),
                {key: "description", label: "Description"},
                {key: "connects", label: "Connects to"},
              ], detail.optics),
              h("p", {class: "muted small"}, "Judged by the device's own thresholds (hover over a reading for them). " +
                "A port with no light coming in, or its laser off, isn't judged on those.")) : null,
            h("p", {}, h("a", {href: "#hardware", onclick: (event) => { event.preventDefault(); setParams({device: "", port: ""}); }},
              "Close")));
        }
      }
      return [...notices(data.freshness),
        head("Hardware", "CPU, memory, temperatures, fans, power supplies and transceivers, as the Map Watcher last read them",
          csvLink("hardware")),
        data.unmonitored.length ? h("div", {class: "notice"}, `The Map Watcher doesn't monitor ${data.unmonitored.join(", ")}, ` +
          "so those devices' hardware isn't read.") : null,
        h("div", {class: "stats"},
          stat("Critical", c.critical || 0, c.critical ? "down" : "up"),
          stat("Warnings", c.warning || 0, c.warning ? "warn" : "up"),
          stat("OK", c.ok || 0, "up"),
          stat("Not read", (c.unread || 0) + (c.unknown || 0), "")),
        detailPanel,
        table("hardware", [
          {key: "state", label: "Health", render: (r) => r.state ? pill(r.state, r.state_text) : h("span", {class: "muted"}, r.state_text),
           value: (r) => r.state ? ORDER[r.state] : 9},
          {key: "name", label: "Device", render: (r) => h("a", {href: "#", title: "Its parts, transceivers and graphs",
            onclick: (event) => { event.preventDefault(); setParams({device: deviceKey(r), port: ""}); }}, r.name)},
          {key: "address", label: "Address", render: (r) => h("span", {class: "mono"}, r.address)},
          {key: "kind", label: "Kind"}, {key: "map", label: "Map"},
          {key: "site", label: "Site"}, {key: "building", label: "Building"}, {key: "room", label: "Room"},
          {key: "cpu", label: "CPU", number: true, render: (r) => r.cpu === null ? "" : marked(r.states.cpu, `${Math.round(r.cpu)}%`)},
          {key: "memory", label: "Memory", number: true,
           render: (r) => r.memory === null ? "" : marked(r.states.memory, `${Math.round(r.memory)}%`)},
          {key: "hottest", label: "Hottest", number: true, render: (r) => marked(r.states.hottest, r.hottest_text)},
          {key: "fans", label: "Fans", render: (r) => marked(r.states.fans, r.fans)},
          {key: "power", label: "Power", render: (r) => marked(r.states.power, r.power)},
          {key: "optics", label: "Transceivers", render: (r) => marked(r.states.optics, r.optics)},
          {key: "at", label: "Read", render: (r) => r.at ? fmtAgo(r.at) + " ago" : "", value: (r) => -(r.at || 0)},
          {key: "problems", label: "Problems", value: (r) => r.problems.join("; "), render: (r) => r.problems.join("; ")},
        ], rows, {empty: "No switch, router or firewall on the maps answers SNMP.",
          rowClass: (r) => r.state === "critical" ? "row-down" : r.state === "warning" ? "row-warn" : ""}),
        h("p", {class: "muted small"}, `CPU: the 5-minute average where the device gives one (Cisco), else the last ` +
          `minute's; amber from ${limits.cpu[0]}%, red from ${limits.cpu[1]}%. Memory: amber from ${limits.memory[0]}%, ` +
          `red from ${limits.memory[1]}%. Temperatures, fans, power supplies and transceivers: as the device itself judges them.`),
        h("div", {class: "page-head"}, h("h2", {}, "Hardware changes, last 7 days"), csvLink("hardware-events")),
        table("hardware-events", [
          {key: "at", label: "When", render: (r) => fmtTime(r.at), value: (r) => -(r.at || 0)},
          {key: "state_text", label: "State", render: (r) => pill(r.state, r.state_text), value: (r) => ORDER[r.state]},
          {key: "map", label: "Map"}, {key: "text", label: "What happened"},
        ], data.events, {empty: "No hardware changes in the last week."})];
    },

    // Every err-disabled port on the maps, as NOMAD's Err-disabled tab lists them, and the switches whose SNMP can't
    // say (NOMAD's Check over SSH reads those)
    errdisabled(data) {
      const switches = new Set(data.ports.map((r) => `${r.map_id}|${r.key}`)).size;
      return [...notices(data.freshness),
        head("Err-disabled Ports", data.ports.length ? `${data.ports.length} port${data.ports.length === 1 ? "" : "s"} ` +
          `on ${switches} switch${switches === 1 ? "" : "es"}, as the maps last read them` :
          "Ports the switches shut down themselves (BPDU guard, port security, link flap...)", csvLink("errdisabled")),
        table("errdisabled", [
          {key: "name", label: "Switch", render: (r) => h("a", {href: `#map?id=${r.map_id}&view=l2`,
            title: "Show its map"}, r.name)},
          {key: "port", label: "Port", render: (r) => h("span", {class: "mono"}, r.port)},
          {key: "cause", label: "Cause", render: (r) => h("span", {class: "cause", title: r.note || ""}, r.cause || "not known")},
          {key: "since", label: "Since", render: (r) => r.since ? `${fmtTime(r.since)} (${r.since_text})` : "",
           value: (r) => -(r.since || 0)},
          {key: "recovery", label: "Auto-recovery"},
          {key: "linked_to", label: "Linked to"},
          {key: "hosts", label: "Last seen on it", value: (r) => r.hosts.join(", "), render: (r) => r.hosts.join(", ")},
          {key: "map", label: "Map"},
          {key: "site", label: "Site"}, {key: "building", label: "Building"}, {key: "room", label: "Room"},
          {key: "by", label: "Found by"},
        ], data.ports, {empty: "No err-disabled ports on the maps."}),
        h("p", {class: "muted small"}, "Recover a port from NOMAD: right-click it on the Network Map (or its " +
          "Err-disabled tab) > Recover Port. Hover over a cause for what it usually means."),
        data.unknown.length ? panel(`Switches whose SNMP can't say (${data.unknown.length})`,
          h("p", {class: "muted small"}, "They don't answer CISCO-ERR-DISABLE-MIB, so their err-disabled ports show " +
            "only from their syslog or from NOMAD's Check over SSH."),
          table("errdisabled-unknown", [
            {key: "name", label: "Switch"}, {key: "address", label: "Address", render: (r) => h("span", {class: "mono"}, r.address)},
            {key: "map", label: "Map"},
          ], data.unknown)) : null];
    },

    trends(data) {
      const span = state.params.span || "24h";
      const spanButtons = data.spans.map((code) => h("button", {class: `plain ${span === code ? "active" : ""}`,
        onclick: () => setParam("span", code)}, code));
      const portKey = state.params.port || "";
      const portPick = portDropdowns(data.ports, portKey);
      const subnet = state.params.subnet || "";
      const network = state.params.network || (data.subnets.find((item) => item.subnet === subnet) || {}).network || "";
      const subnetSelect = h("select", {"aria-label": "Subnet", onchange: () => {
        const [chosenNetwork, chosen] = subnetSelect.value ? JSON.parse(subnetSelect.value) : ["", ""];
        const params = {...state.params, subnet: chosen, network: chosenNetwork};
        for (const name of ["subnet", "network"]) if (!params[name]) delete params[name];
        location.hash = `#trends?${new URLSearchParams(params)}`;
      }},
        h("option", {value: ""}, "Choose a subnet..."),
        data.subnets.map((item) => h("option", {value: JSON.stringify([item.network, item.subnet]),
          selected: item.subnet === subnet && item.network === network},
          `${item.subnet}${item.name ? " " + item.name : ""} (${item.network_name})`)));
      const portBox = h("div", {}), subnetBox = h("div", {});
      if (portKey) {
        const [map, device, port] = portKey.split("|");
        api(`/api/series/port?${new URLSearchParams({map, device, port, span})}`).then((series) => {
          portBox.replaceChildren(chart(series.points, {series: [1, 2, 3], classes: ["series-a", "series-b", "series-peak"],
            format: fmtBits}), h("div", {class: "chart-legend"}, h("span", {class: "a"}, "In"), h("span", {class: "b"}, "Out"),
            h("span", {class: "p"}, "Peak in (hourly)")));
        }).catch((error) => portBox.replaceChildren(empty(error.message)));
      } else portBox.appendChild(empty("Choose a port to see its traffic."));
      if (subnet) {
        api(`/api/series/subnet?${new URLSearchParams({subnet, network, span})}`).then((series) => {
          subnetBox.replaceChildren(chart(series.points, {series: [1, 2], classes: ["series-a", "series-peak"],
            format: (v) => String(Math.round(v))}), h("div", {class: "chart-legend"}, h("span", {class: "a"},
            "Hosts seen in the hour"), h("span", {class: "p"}, "Peak")));
        }).catch((error) => subnetBox.replaceChildren(empty(error.message)));
      } else subnetBox.appendChild(empty("Choose a subnet to see how many hosts it has had."));
      return [...notices(data.freshness), head("Trends", "", ...spanButtons),
        h("div", {class: "grid two"},
          panel("Port traffic", h("div", {class: "page-head"}, portPick), portBox),
          panel("Hosts in a subnet", h("div", {class: "page-head"}, subnetSelect), subnetBox)),
        h("div", {class: "page-head"}, h("h2", {}, "Uptime (from the Map Watcher's checks)"), csvLink("uptime")),
        table("uptime", [
          {key: "name", label: "Device"}, {key: "map", label: "Map"},
          {key: "status", label: "Now", render: (r) => status(r.status, r.status)},
          {key: "uptime_24h", label: "24 h", number: true, render: (r) => fmtPercent(r.uptime_24h)},
          {key: "uptime_7d", label: "7 days", number: true, render: (r) => fmtPercent(r.uptime_7d)},
          {key: "uptime_30d", label: "30 days", number: true, render: (r) => fmtPercent(r.uptime_30d)},
        ], data.uptime, {empty: "No device has been checked yet."})];
    },
  };

  function showDetails(box, node) {
    if (!node) {
      state.selected = state.selectedLink = null;
      box.replaceChildren(h("h2", {}, "Details"), h("p", {class: "muted"}, "Click a device or link to see its details."));
      return;
    }
    state.selected = node.key;
    state.selectedLink = null;
    if (node.node === "hop" || node.node === "star") {  // Traceroute hops: just what the map says of them
      box.replaceChildren(h("h2", {}, node.label), node.detail ? h("p", {class: "muted"}, node.detail) : null);
      return;
    }
    // What NOMAD's details pane shows (netmap/details.py), asked for when picked and again each time the page is
    // drawn; the last answer shows meanwhile so it doesn't flicker
    const mapId = state.params.id;
    const cacheKey = `${mapId}:${node.key}`;
    if (state.detailsCache && state.detailsCache.key === cacheKey) drawDetails(box, node, state.detailsCache.data);
    else box.replaceChildren(h("h2", {}, node.label), h("p", {class: "muted"}, "Loading..."));
    api(`/api/details?${new URLSearchParams({map: mapId, key: node.key})}`).then((data) => {
      state.detailsCache = {key: cacheKey, data};
      if (state.selected === node.key && box.isConnected) drawDetails(box, node, data);
    }).catch((error) => {
      if (state.selected === node.key && box.isConnected) {
        box.replaceChildren(h("h2", {}, node.label), h("p", {class: "muted"}, `Couldn't get its details: ${error.message}`));
      }
    });
  }

  // A device's details as sections of paragraphs, bold lines and two-column tables, as the app draws them
  function drawDetails(box, node, data, mapId = state.params.id) {
    const parts = [h("h2", {}, data.title)];
    if (node.node === "device") {  // As the right-click on NOMAD's map offers it
      parts.push(h("div", {class: "actions"}, h("button", {class: "plain",
        title: "Show what would be cut off if this device failed (Overlay)",
        onclick: () => goMap({overlay: "impact", arg: node.key, link: "", view: "l2"})}, "What If It Fails?")));
    }
    for (const section of data.sections) {
      if (section.title) parts.push(h("h3", {}, section.title));
      for (const block of section.blocks) {
        if (block.p !== undefined) parts.push(h("p", {class: "detail-text"}, block.p));
        else if (block.label !== undefined) parts.push(h("p", {class: "detail-label"}, block.label));
        else {
          // A port the Map Watcher reads: a link to its graph on the Trends page, as NOMAD's Graph opens its own
          const graphs = block.graph || [];
          parts.push(h("table", {class: `detail-rows ${block.bold ? "labels" : ""}`},
            block.rows.map(([left, right], index) => h("tr", {},
              h("td", {}, left),
              h("td", {}, block.bold && left === "Status" && node.status ? status(node.status, right) : right,
                graphs[index] ? [" ", h("a", {href: `#trends?${new URLSearchParams({port: `${mapId}|${node.key}|${graphs[index]}`})}`},
                  "Graph")] : null)))));
        }
      }
    }
    box.replaceChildren(...parts);
  }

  // A link's details (what the map and the Map Watcher know of it, and what the overlay says), with What If It
  // Fails? for it and the links beside it, as NOMAD's right-click on a line offers it
  function showLink(box, data, index) {
    const link = data.links[index];
    const nodes = new Map(data.nodes.map((node) => [node.key, node]));
    const a = nodes.get(link.a), b = nodes.get(link.b);
    if (!a || !b) return;
    state.selected = null;
    state.selectedLink = {map: String(state.params.id), view: data.view || "l2", index};
    const rows = [[a.label, link.a_port || ""], [b.label, link.b_port || ""]];
    if (link.percent !== null && link.percent !== undefined) rows.push(["Used", `${link.percent}%`]);
    if (link.in_bps !== null && link.in_bps !== undefined) rows.push(["In / out", `${fmtBits(link.in_bps)} / ${fmtBits(link.out_bps)}`]);
    if ((link.errdisabled || []).length) rows.push(["Err-disabled", link.errdisabled_text]);
    else if (link.unseen) rows.push(["Seen", "Not on the last read"]);
    if (link.manual) rows.push(["Added", "By hand"]);
    const mark = data.overlay && (data.overlay.links || {})[String(index)];
    const parallel = data.links.filter((other) => (other.a === link.a && other.b === link.b) || (other.a === link.b && other.b === link.a)).length;
    const parts = [h("h2", {}, `${a.label} – ${b.label}`)];
    if (data.view !== "l3") {
      parts.push(h("div", {class: "actions"}, h("button", {class: "plain",
        title: "Show what would be cut off if this connection failed (Overlay)",
        onclick: () => goMap({overlay: "impact", arg: "", link: String(index), view: "l2"})},
      parallel > 1 ? `What If All ${parallel} Links Fail?` : "What If It Fails?")));
    }
    parts.push(h("table", {class: "detail-rows labels"}, rows.map(([left, right]) => h("tr", {}, h("td", {}, left), h("td", {}, right)))));
    if (mark && mark.note) parts.push(h("h3", {}, data.overlay.title), h("p", {class: "detail-text"}, mark.note));
    box.replaceChildren(...parts);
  }

  // ----------------------------------------------------------------- Map: overlays

  // Go to another map, view or overlay. On a kiosk the address stays #kiosk... (so the wall screen comes back to it
  // after a reload): the page just loads with them
  function goMap(changes) {
    const params = {...state.params, ...changes};
    for (const [name, value] of Object.entries(params)) if (value === "" || value === null || value === undefined) delete params[name];
    if (document.body.classList.contains("kiosk")) {
      state.params = params;
      load();
      return;
    }
    location.hash = `#map?${new URLSearchParams(params)}`;
  }

  function clearOverlay() { goMap({overlay: "", arg: "", link: ""}); }

  // The Overlay list: what NOMAD's Overlay menu offers that the dashboard can show (everything but Spanning Tree,
  // which reads the switches when it's chosen)
  function overlaySelect(data) {
    const choices = data.choices || {};
    const kind = state.params.overlay || "", arg = state.params.arg || "";
    const current = kind ? JSON.stringify([kind, arg]) : "";
    const option = (value, argument, text, tip) => {
      const code = JSON.stringify([value, argument]);
      return h("option", {value: code, selected: code === current, title: tip}, text);
    };
    const group = (label, items) => items.length ? h("optgroup", {label}, items) : null;
    // A VLAN, VRF or subnet group: each one, or past PLAIN_CHOICES just the one showing and "Choose from N..."
    // (a picker with a search box and a list that scrolls, so the list stays short and none is left out)
    const long = {};
    const choiceOptions = (value, items, noun, extra) => {
      const shown = kind === value && arg ? items.find((item) => item.value === arg) || {value: arg, text: arg} : null;
      if (items.length <= PLAIN_CHOICES) {
        const options = items.map((item) => option(value, item.value, item.text));
        if (shown && !items.includes(shown)) options.unshift(option(value, shown.value, shown.text));
        return options;
      }
      long[value] = {items, noun};
      return [shown ? option(value, shown.value, shown.text) : null,
        option(value, "*", `Choose from ${items.length} ${noun}${extra ? ` (${extra} more not listed)` : ""}...`)]
        .filter(Boolean);
    };
    const vlans = choiceOptions("vlan", choices.vlans || [], "VLANs", choices.more_vlans);
    const vrfs = choiceOptions("vrf", choices.vrfs || [], "VRFs");
    const subnets = choiceOptions("subnet", choices.subnets || [], "subnets");
    subnets.push(option("subnet", "?", "Other Subnet or Address..."));
    const select = h("select", {"aria-label": "Overlay", title: "Show an overlay on the physical view, as NOMAD's Overlay menu does",
      onchange: () => {
        if (!select.value) { clearOverlay(); return; }
        const [value, argument] = JSON.parse(select.value);
        if (argument === "*" && long[value]) {
          select.value = current;  // Back to what's showing until one is chosen
          const {items, noun} = long[value];
          const title = {vlan: "Highlight VLAN", vrf: "Highlight VRF", subnet: "Highlight Subnet"}[value];
          openChoicePicker(title, noun, items, kind === value ? arg : null,
            (chosen) => goMap({overlay: value, arg: chosen, link: "", view: "l2"}), select);
          return;
        }
        if (value === "subnet" && argument === "?") {
          const typed = window.prompt("Subnet or address to show (10.1.2.0/24, or 10.1.2.5):", "");
          if (typed && typed.trim()) goMap({overlay: "subnet", arg: typed.trim(), link: "", view: "l2"});
          else render(state.data);  // Back to what's showing
          return;
        }
        goMap({overlay: value, arg: argument, link: "", view: "l2"});
      }},
      h("option", {value: ""}, kind ? "Show All (no overlay)" : "Overlay..."),
      kind === "impact" && data.overlay ? h("option", {value: current, selected: true, disabled: true}, data.overlay.title) : null,
      group("Checks", (choices.checks || []).map((item) => option(item.value, "", item.text, item.tip))),
      group("Highlight VLAN", vlans),
      group("VRF", vrfs),
      group("Subnet", subnets),
      group("Color By", (choices.color_by || []).map((item) => option("color", item.value, item.text))));
    return select;
  }

  // The bar over the map while an overlay shows: what it is, what it found, its key, and Show All (as NOMAD's bar)
  function overlayBar(data) {
    if (!state.params.overlay) return null;
    const close = h("button", {class: "plain", title: "Take the overlay off (Esc)", onclick: clearOverlay}, "Show All");
    const shown = data.overlay;
    if (!shown) {
      return h("div", {class: "map-overlay"}, h("span", {class: "overlay-title warning"},
        data.view === "l3" ? "Overlays show on the physical (L2) view" : "That overlay can't be shown on this map"), close);
    }
    return h("div", {class: "map-overlay", role: "status"},
      h("span", {}, h("span", {class: `overlay-title ${shown.tone || ""}`}, shown.title),
        shown.summary.length ? `: ${shown.summary.join(" · ")}` : ""),
      close,
      shown.legend.length ? h("div", {class: "overlay-key"}, shown.legend.map(([color, text, pattern]) =>
        h("span", {}, window.NomadMap.swatch(color, pattern || ""), text))) : null);
  }

  // ----------------------------------------------------------------- Map: details and full screen

  function setDetailsHidden(hidden) {
    state.detailsHidden = hidden;
    writePref("map-details-hidden", hidden ? "1" : "0");
    if (state.page === "map" && state.data) render(state.data);
  }

  // Full screen: the map covers the page (body.map-full), and the browser goes full screen too when it lets us.
  // Esc, or leaving the browser's full screen, comes back.
  function setMapFull(full, redraw = true) {
    state.mapFull = full;
    document.body.classList.toggle("map-full", full);
    if (full && document.documentElement.requestFullscreen && !document.fullscreenElement) {
      document.documentElement.requestFullscreen().then(() => { state.browserFull = true; }).catch(() => {});
    } else if (!full && state.browserFull) {
      state.browserFull = false;
      if (document.fullscreenElement && document.exitFullscreen) document.exitFullscreen().catch(() => {});
    }
    if (redraw && state.page === "map" && state.data) render(state.data);
  }

  document.addEventListener("fullscreenchange", () => {
    if (!document.fullscreenElement && state.browserFull) {
      state.browserFull = false;
      if (state.mapFull) setMapFull(false);
    }
  });
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    if (state.mapFull && !document.fullscreenElement) setMapFull(false);
    else if (state.page === "map" && state.params.overlay && !state.picker && !selectBusy()) clearOverlay();
  });

  // ----------------------------------------------------------------- Routing and refreshing

  function parseHash() {
    const [page, query] = (location.hash.replace(/^#/, "") || "overview").split("?");
    return {page: page || "overview", params: Object.fromEntries(new URLSearchParams(query || ""))};
  }

  function setParam(name, value) {
    setParams({[name]: value});
  }

  // Several of the page's parameters at once ("" or null: left out)
  function setParams(changes) {
    const params = {...state.params, ...changes};
    for (const [name, value] of Object.entries(params)) if (!value) delete params[name];
    const query = new URLSearchParams(params).toString();
    location.hash = `#${state.page}${query ? "?" + query : ""}`;
  }

  function render(data) {
    state.data = data;
    const builder = pages[state.page];
    if (!builder) return;
    if (state.mapFull && state.page !== "map") setMapFull(false, false);
    const scroll = window.scrollY;
    const active = document.activeElement;
    const focused = active && active.classList.contains("filter") ? active.id : "";
    if (state.map && state.mapKeepKey) state.mapKeep[state.mapKeepKey] = state.map.state();
    closePicker();
    main.replaceChildren(...builder(data));
    window.scrollTo(0, scroll);
    if (state.jump) {  // Opened at a section (#traffic?at=netflow): once, so updates don't pull the page back there
      const target = document.getElementById(`at-${state.jump}`);
      state.jump = "";
      // Just below the sticky header; only the window scrolls
      const header = document.querySelector("header.top");
      if (target) window.scrollTo(0, target.getBoundingClientRect().top + window.scrollY - (header ? header.offsetHeight : 0) - 12);
    }
    if (focused) {
      const input = document.getElementById(focused);
      if (input) { input.focus(); input.setSelectionRange(input.value.length, input.value.length); }
    }
    showSources(data.freshness);
    document.getElementById("print-footer").textContent =
      `NOMAD Dashboard – ${document.title} – printed ${new Date().toLocaleString()}`;
  }

  function showSources(freshness) {
    const box = document.getElementById("sources");
    if (!freshness) return;
    box.replaceChildren(...["watcher", "tribe", "syslog", "flows"].map((name) => {
      const item = freshness[name];
      return h("span", {class: `source-dot ${item && item.ok ? "ok" : "bad"}`, title: item ? item.text : name});
    }));
    document.getElementById("updated").textContent = `Updated ${fmtTime(freshness.now)}`;
  }

  async function load() {
    const {page, params} = state;
    const query = new URLSearchParams(params);
    if (page === "trends") { query.delete("port"); query.delete("subnet"); query.delete("span"); }
    try {
      state.loading = true;
      const data = await api(`/api/page/${page}${query.toString() ? "?" + query : ""}`);
      if (page !== state.page) return;
      render(data);
    } catch (error) {
      if (error.message !== "Signed out") main.replaceChildren(h("div", {class: "notice"}, `Couldn't load this page: ${error.message}`));
    } finally {
      state.loading = false;
    }
  }

  function route() {
    const {page, params} = parseHash();
    if (page === "kiosk") { startKiosk(params); return; }
    const changed = page !== state.page;
    state.page = pages[page] ? page : "overview";
    state.params = params;
    state.jump = params.at || "";
    if (changed) { state.selected = state.selectedLink = null; main.replaceChildren(h("p", {class: "muted"}, "Loading...")); }
    for (const link of document.querySelectorAll("#nav a")) {
      link.classList.toggle("current", link.dataset.page === state.page);
    }
    const current = document.querySelector(`#nav a[data-page="${state.page}"]`);
    document.title = `NOMAD Dashboard – ${current ? current.textContent : state.page}`;
    load();
  }

  // Someone is choosing from a dropdown (Port, Subnet, Map...): drawing the page again would replace it and the
  // browser would close its list. Whether a native list is open can't be read, so it counts as in use while it has
  // the focus and was touched in the last minute (choosing one draws the page afresh without it focused anyway)
  function selectBusy() {
    const active = document.activeElement;
    return Boolean(active && active.tagName === "SELECT" && main.contains(active) && Date.now() - state.selectTouched < 60000);
  }
  function touchSelect(event) { if (event.target && event.target.tagName === "SELECT") state.selectTouched = Date.now(); }

  function refreshSoon() {
    clearTimeout(state.refreshTimer);
    state.refreshTimer = setTimeout(() => {
      // Not while a column's filter list is open (its counts would go stale), nor while a dropdown is in use
      if (state.picker || selectBusy()) refreshSoon();
      else if (!state.loading && !document.hidden) load();
    }, 1200);
  }

  function listen() {
    let source = null;
    const open = () => {
      source = new EventSource("/api/stream");
      source.addEventListener("revision", refreshSoon);
      source.onerror = () => {
        // Signed out, or the service restarted: the browser retries by itself; check we're still signed in
        api("/api/me").catch(() => {});
      };
    };
    open();
    document.addEventListener("visibilitychange", () => { if (!document.hidden) refreshSoon(); });
  }

  // ----------------------------------------------------------------- Kiosk mode: #kiosk?pages=overview,sites,map&every=30

  function startKiosk(params) {
    document.body.classList.add("kiosk");
    const list = (params.pages || "overview,sites,devices").split(",").filter((name) => pages[name]);
    // every=0 (or off, or a single page) stays on the first page: it still updates itself, without being drawn
    // afresh on a timer, so a device clicked on the map stays selected
    const still = list.length < 2 || ["0", "off", "no"].includes(String(params.every || "").toLowerCase());
    const every = Math.max(10, Number(params.every) || 30) * 1000;
    let index = 0;
    const show = () => {
      if (state.picker || selectBusy()) return;  // Someone is choosing a filter or from a dropdown: stay until they're done
      state.page = list[index % list.length];
      state.params = {};
      if (state.page === "map" && params.map) {
        state.params.id = params.map;
        for (const name of ["view", "overlay", "arg"]) if (params[name]) state.params[name] = params[name];
      }
      state.selected = state.selectedLink = null;
      load();
      index++;
    };
    clearInterval(state.kiosk);
    state.kiosk = still ? null : setInterval(show, every);
    show();
  }

  // ----------------------------------------------------------------- Start

  document.getElementById("print").addEventListener("click", () => window.print());
  document.getElementById("sign-out").addEventListener("click", async () => {
    await fetch("/api/logout", {method: "POST", credentials: "same-origin",
      headers: {"Content-Type": "application/json", "X-NOMAD-Dashboard": "1"}, body: "{}"}).catch(() => {});
    location.replace("/login");
  });
  api("/api/me").then((me) => {
    document.getElementById("who").textContent = me.user;
    if (me.kiosk && !location.hash.startsWith("#kiosk")) document.getElementById("sign-out").hidden = true;
  }).catch(() => {});
  window.addEventListener("hashchange", route);
  for (const name of ["focusin", "pointerdown", "keydown"]) document.addEventListener(name, touchSelect, true);
  route();
  listen();
})();
