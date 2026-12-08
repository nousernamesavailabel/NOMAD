// The NOMAD Dashboard's map: the tribe map drawn in SVG as NOMAD lays it out and paints it (app.css has the colors),
// with each device's status, links colored by how busy they are, tunnels, full meshes as hubs, and the site / building
// / room boxes, and the overlay chosen (NOMAD's Overlay menu's, worked out by the server: dashboard/map_overlays.py) over it.
// Drag to pan, wheel to zoom.
"use strict";
window.NomadMap = (function () {
  const SVG = "http://www.w3.org/2000/svg";
  const W = 170, H = 58, STRIP = 34, R = 7;
  const KIND_TAGS = {switch: "SW", router: "RTR", firewall: "FW", wlc: "WLC", ap: "AP", server: "SRV", web: "WEB"};
  const GROUP_KINDS = {site: "Site", building: "Building", room: "Room"};
  const MONITORED = new Set(["up", "down", "unknown", "cant"]);
  const FADED = 0.22;  // What an overlay that fades leaves unmarked, as NOMAD fades it
  // An overlay's colors: NOMAD's theme colors by name, else "#rrggbb" as it is
  const THEME = {error: "var(--down)", warning: "var(--warn)", success: "var(--up)", accent: "var(--accent)",
    link: "var(--link)", muted: "var(--muted)"};
  const STATUS_COLORS = {up: "var(--up)", down: "var(--down)", cant: "var(--warn)", unknown: "var(--muted)"};
  const DASHES = {dash: "8 5", dot: "2 4"};
  // The strip down a device's left side: its rounded corners on the left only
  const STRIP_PATH = `M${R},0 H${STRIP} V${H} H${R} A${R},${R} 0 0 1 0,${H - R} V${R} A${R},${R} 0 0 1 ${R},0 Z`;
  const HUB = 15;  // Half a mesh hub's diamond
  // Full meshes opened to draw every link (data.meshes' keys), kept while the map is drawn again
  const openMeshes = new Set();

  function el(tag, attrs, text) {
    const node = document.createElementNS(SVG, tag);
    for (const [name, value] of Object.entries(attrs || {})) {
      if (value === undefined || value === null) continue;
      // Styles through the CSSOM: the page's Content-Security-Policy refuses style attributes
      if (name === "style") node.style.cssText = String(value);
      else node.setAttribute(name, String(value));
    }
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function colorOf(name) {
    return THEME[name] || name || "";
  }

  // An overlay's pattern (netmap.overlays.PATTERNS) as an SVG <pattern>, drawn in a color: what tells two values of
  // the same color apart, as NOMAD's map draws them
  function patternDef(id, pattern, color) {
    const ink = `stroke: ${colorOf(color)}`, fill = `fill: ${colorOf(color)}`;
    const make = (size, transform) => el("pattern", {id, patternUnits: "userSpaceOnUse", width: size, height: size,
      patternTransform: transform});
    let node = null;
    if (pattern === "stripes") {
      node = make(5, "rotate(45)");
      node.appendChild(el("line", {x1: 0, y1: 0, x2: 0, y2: 5, style: `${ink}; stroke-width: 2.6`}));
    } else if (pattern === "cross") {
      node = make(6, "rotate(45)");
      node.appendChild(el("line", {x1: 0, y1: 0, x2: 0, y2: 6, style: `${ink}; stroke-width: 1.6`}));
      node.appendChild(el("line", {x1: 0, y1: 0, x2: 6, y2: 0, style: `${ink}; stroke-width: 1.6`}));
    } else if (pattern === "lines" || pattern === "bars") {
      node = make(6);
      node.appendChild(pattern === "lines" ? el("line", {x1: 0, y1: 3, x2: 6, y2: 3, style: `${ink}; stroke-width: 2.2`})
        : el("line", {x1: 3, y1: 0, x2: 3, y2: 6, style: `${ink}; stroke-width: 2.2`}));
    } else if (pattern === "dots") {
      node = make(12);
      for (const [cx, cy] of [[3, 3], [9, 3], [0, 9], [6, 9], [12, 9]]) node.appendChild(el("circle", {cx, cy, r: 1.9, style: fill}));
    } else if (pattern === "checks") {
      node = make(10);
      node.appendChild(el("rect", {x: 0, y: 0, width: 5, height: 5, style: fill}));
      node.appendChild(el("rect", {x: 5, y: 5, width: 5, height: 5, style: fill}));
    }
    return node;
  }

  // A key's square for an overlay's legend entry [color, text, pattern?]: the color plain, or its pattern over a
  // fainter fill
  let swatches = 0;
  function swatch(color, pattern) {
    const svg = el("svg", {class: "swatch", width: 12, height: 12, viewBox: "0 0 12 12", "aria-hidden": "true"});
    if (!pattern) {
      svg.appendChild(el("rect", {x: 1, y: 1, width: 10, height: 10, style: `fill: ${colorOf(color)}`}));
      return svg;
    }
    const id = `swatch-${++swatches}`;
    const def = patternDef(id, pattern, color);
    if (def) svg.appendChild(el("defs")).appendChild(def);
    svg.appendChild(el("rect", {x: 0, y: 0, width: 12, height: 12, style: "fill: var(--panel)"}));
    svg.appendChild(el("rect", {x: 0, y: 0, width: 12, height: 12, style: `fill: ${colorOf(color)}; fill-opacity: .3`}));
    if (def) svg.appendChild(el("rect", {x: 0, y: 0, width: 12, height: 12, fill: `url(#${id})`}));
    svg.appendChild(el("rect", {x: 0.75, y: 0.75, width: 10.5, height: 10.5,
      style: `fill: none; stroke: ${colorOf(color)}; stroke-width: 1.5`}));
    return svg;
  }

  function utilClass(percent) {
    if (percent === null || percent === undefined) return "";
    if (percent >= 80) return "util-high";
    if (percent >= 50) return "util-mid";
    return "util-low";
  }

  function trim(text, length) {
    text = String(text || "");
    return text.length > length ? text.slice(0, length - 1) + "…" : text;
  }

  // How long, in a few letters, never rounded up (as NOMAD's boxes say it): 40 s, 12 min, 5 h 12 min, 3 d 5 h
  function shortFor(since) {
    const s = Math.max(0, Math.floor(Date.now() / 1000 - since));
    if (s < 60) return `${s} s`;
    if (s < 3600) return `${Math.floor(s / 60)} min`;
    if (s < 86400) {
      const hours = Math.floor(s / 3600), minutes = Math.floor(s / 60) % 60;
      return minutes ? `${hours} h ${minutes} min` : `${hours} h`;
    }
    const days = Math.floor(s / 86400), hours = Math.floor(s / 3600) % 24;
    return hours ? `${days} d ${hours} h` : `${days} d`;
  }

  // "R5" from "R5 (vrf MGMT-B)": the router a device is checked from, without the VRF (as NOMAD's boxes say it)
  // "HTTP 503" from "HTTP 503 Service Unavailable": a web server's warning, short enough for its box
  function shortWarning(text) {
    const words = String(text || "").split(/\s+/);
    return words[0] === "HTTP" ? words.slice(0, 2).join(" ") : String(text || "");
  }

  function viaRouter(via) {
    return String(via || "").split(" (vrf ")[0];
  }

  // The two lines under a device's name, as NOMAD's boxes have them, with its uptime: [[text, class], ...]
  function detailLines(node) {
    let address = node.address || "";
    if (node.status === "up" && node.rtt !== null && node.rtt !== undefined) {
      if (!node.stale_text) address = [address, `${node.rtt < 1 ? "<1" : node.rtt} ms`].filter(Boolean).join(" · ");
    }
    const uptime = node.uptime !== null && node.uptime !== undefined ? `${node.uptime}%` : "";
    // "+": monitoring started again after it last changed, and knows only that it's been so at least this long
    const plus = node.exact === false ? "+" : "";
    const lasted = (word) => [node.since ? `${word} ${shortFor(node.since)}${plus}` : word, uptime].filter(Boolean).join(" · ");
    let second;
    if (node.stale_text) second = [node.stale_text, ""];  // The Map Watcher stopped: grayed, as it was then
    else if (node.status === "down") second = [lasted("Down"), "bad"];
    else if (node.status === "cant") second = [`Can't check: ${node.problem || ""}`, "warn"];
    else if (node.status === "up" && node.problem) second = [`Warning: ${shortWarning(node.problem)}`, "warn"];
    else if (node.via) second = [[`Via ${viaRouter(node.via)}`, uptime].filter(Boolean).join(" · "), ""];
    else if (node.status === "up") second = [lasted("Up"), "good"];
    else if (node.status === "unknown") second = ["Being checked", ""];
    else second = [node.platform || "", ""];
    return [[address, ""], second];
  }

  // onSelect(node or null) when a device is clicked (or the map, to let go of it); onLink(index of the link in
  // data.links) when a link is
  function draw(box, data, onSelect, keep, selectedKey, onLink) {
    box.textContent = "";
    const svg = el("svg", {"aria-label": "Network map", role: "img"});
    const defs = el("defs");
    svg.appendChild(defs);
    const world = el("g");
    svg.appendChild(world);
    const nodes = new Map(data.nodes.map((node) => [node.key, node]));
    const overlay = data.overlay || null;
    const fades = Boolean(overlay && overlay.fade);
    const deviceMarks = overlay ? overlay.devices || {} : {};
    const linkMarks = overlay ? overlay.links || {} : {};
    const patterns = new Map();  // "color pattern" -> the id of its <pattern> ("" when there's none)
    const patternFill = (color, pattern) => {
      const name = `${color} ${pattern}`;
      if (!patterns.has(name)) {
        const id = `overlay-pattern-${patterns.size}`;
        const def = patternDef(id, pattern, color);
        if (def) defs.appendChild(def);
        patterns.set(name, def ? id : "");
      }
      return patterns.get(name) ? `url(#${patterns.get(name)})` : "";
    };

    for (const group of data.groups || []) {
      const g = el("g", {class: `group ${group.kind || "site"}`});
      g.appendChild(el("rect", {class: "group-box", x: group.x, y: group.y, width: group.w, height: group.h, rx: 10}));
      const {x, y, w} = group, band = 30;
      g.appendChild(el("path", {class: "group-band",
        d: `M${x + 10},${y} H${x + w - 10} A10,10 0 0 1 ${x + w},${y + 10} V${y + band} H${x} V${y + 10} A10,10 0 0 1 ${x + 10},${y} Z`}));
      const inside = data.nodes.filter((n) => n.x >= x && n.x <= x + w && n.y >= y && n.y <= y + group.h);
      const down = inside.filter((n) => n.status === "down").length;
      if (fades && !inside.some((n) => deviceMarks[n.key])) g.setAttribute("opacity", FADED);
      const name = el("text", {class: "group-name", x: x + 12, y: y + 20}, `▾ ${group.name}`);
      name.appendChild(el("tspan", {class: "group-kind", dx: 10},
        `${GROUP_KINDS[group.kind] || ""}  ·  ${inside.length} device${inside.length === 1 ? "" : "s"}`));
      g.appendChild(name);
      if (down) g.appendChild(el("text", {class: "group-down", x: x + w - 12, y: y + 20, "text-anchor": "end"}, `${down} down`));
      world.appendChild(g);
    }
    const linkLayer = el("g");
    world.appendChild(linkLayer);
    const curve = (a, b) => {
      const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2 - Math.max(40, Math.hypot(b.x - a.x, b.y - a.y) / 6);
      return `M${a.x},${a.y} Q${mx},${my} ${b.x},${b.y}`;
    };
    // A line as an overlay marks it: its color, width and dashes, as NOMAD's map draws it
    const styleLine = (line, mark, width) => {
      line.style.cssText = (`stroke: ${colorOf(mark.color)}; stroke-width: ${mark.width || width}px;` +
        (DASHES[mark.style] ? ` stroke-dasharray: ${DASHES[mark.style]};` : "") + " opacity: 1");
    };
    // Full meshes (dashboard/views.mesh_rows): drawn as a hub with a spoke to each device, as NOMAD draws them, and
    // the real lines only for an opened mesh, a device selected or whose spoke is hovered, or what the overlay marks
    const meshes = data.meshes || [];
    const meshLinks = new Map();  // Link index -> [mesh, member, member]
    const relayMesh = new Map();  // An L3 subnet folded into a mesh -> the mesh
    for (const mesh of meshes) {
      for (const [index, a, b] of mesh.links) meshLinks.set(index, [mesh, a, b]);
      for (const key of mesh.relays) relayMesh.set(key, mesh);
    }
    const linkParts = new Map();  // Link index -> its SVG elements
    const relayParts = new Map();  // Folded subnet key -> its <g>
    const hubParts = [];  // [mesh, hub's <g>, [spokes' elements]]
    let focusKey = selectedKey || null, hoverKey = null;
    const applyFolds = () => {
      const litRelays = new Set();
      for (const [index, [mesh, a, b]] of meshLinks) {
        const link = data.links[index];
        const relay = relayMesh.get(link.a) === mesh ? link.a : relayMesh.get(link.b) === mesh ? link.b : null;
        const lit = openMeshes.has(mesh.key) || Boolean(linkMarks[String(index)]) ||
          [a, b, relay].some((key) => key && (key === focusKey || key === hoverKey));
        for (const part of linkParts.get(index) || []) part.classList.toggle("folded", !lit);
        if (lit && relay) litRelays.add(relay);
      }
      for (const [key, g] of relayParts) g.classList.toggle("folded", !litRelays.has(key));
      for (const [mesh, g, spokes, gaps] of hubParts) {
        g.classList.toggle("open", openMeshes.has(mesh.key));
        for (const part of spokes) part.classList.toggle("folded", openMeshes.has(mesh.key));
        for (const part of gaps) part.classList.toggle("folded", !openMeshes.has(mesh.key));
      }
    };
    // A line between two of a mesh's devices in a row: bowed out toward its hub, further the longer it is, so the
    // lines nest as arcs instead of lying on top of each other behind the devices (as NOMAD draws them)
    const bowOf = (index, a, b) => {
      const entry = meshLinks.get(index);
      const mesh = entry && entry[0];
      if (!mesh || !mesh.bow || !mesh.members.includes(a.key) || !mesh.members.includes(b.key)) return null;
      return bowFor(mesh, a, b);
    };
    const bowFor = (mesh, a, b) => {
      const length = Math.hypot(b.x - a.x, b.y - a.y);
      if (length < 1) return null;
      let nx = -(b.y - a.y) / length, ny = (b.x - a.x) / length;
      const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
      if (nx * (mesh.x - mx) + ny * (mesh.y - my) < 0) { nx = -nx; ny = -ny; }
      const rise = length * 0.35 + H;
      return `M${a.x},${a.y} Q${mx + nx * rise},${my + ny * rise} ${b.x},${b.y}`;
    };
    const drawn = (bow, attrs, a, b) => bow ? el("path", {...attrs, d: bow}) : el("line", {...attrs, x1: a.x, y1: a.y, x2: b.x, y2: b.y});
    data.links.forEach((link, index) => {
      const a = nodes.get(link.a), b = nodes.get(link.b);
      if (!a || !b) return;
      const parts = [];
      linkParts.set(index, parts);
      const bow = bowOf(index, a, b);
      const mark = linkMarks[String(index)];
      // A port at an end err-disabled: red and dashed, with ⊘ by that end (as NOMAD draws it)
      const shut = (link.errdisabled || []).length > 0;
      const line = drawn(bow, {class: `link ${link.unseen && !shut ? "unseen" : ""} ` +
        `${overlay || shut ? "" : utilClass(link.percent)} ${shut && !mark ? "errdisabled" : ""}`}, a, b);
      if (mark) styleLine(line, mark, 3);
      else if (fades) line.setAttribute("opacity", FADED);
      const tip = `${a.label} ${link.a_port || ""} – ${b.label} ${link.b_port || ""}` +
        (link.percent !== null && link.percent !== undefined ? `\n${link.percent}% used` : "") +
        (link.unseen && !shut ? "\nNot seen on the last read" : "") +
        (shut ? `\n${link.errdisabled_text}` : "") + (mark && mark.note ? `\n${mark.note}` : "");
      linkLayer.appendChild(line);
      parts.push(line);
      for (const side of link.errdisabled || []) {
        const [near, far] = side === "a" ? [a, b] : [b, a];
        const length = Math.hypot(far.x - near.x, far.y - near.y) || 1;
        const along = Math.min(W / 2 + 22, length / 2);
        const marker = el("text", {class: "errdis-mark", x: near.x + (far.x - near.x) / length * along,
          y: near.y + (far.y - near.y) / length * along, opacity: fades && !mark ? FADED : null}, "⊘");
        marker.appendChild(el("title", {}, link.errdisabled_text));
        linkLayer.appendChild(marker);
        parts.push(marker);
      }
      // Wider than the line and unseen, so a link is easy to click
      const hit = drawn(bow, {class: "link-hit"}, a, b);
      hit.appendChild(el("title", {}, tip));
      hit.addEventListener("click", (event) => {
        event.stopPropagation();
        if (selected) selected.classList.remove("selected");
        selected = null;
        focusKey = null;
        if (onLink) onLink(index);
      });
      linkLayer.appendChild(hit);
      parts.push(hit);
    });
    // Each mesh's spokes and hub: the hub in the middle of its devices
    const hubLayer = el("g");
    for (const mesh of meshes) {
      const members = mesh.members.map((key) => nodes.get(key)).filter(Boolean);
      if (members.length < 2) continue;
      // Where the server put it (netmap.mesh.hub_point): in the middle of them, or beside them when in a row
      const hx = mesh.x ?? members.reduce((sum, node) => sum + node.x, 0) / members.length;
      const hy = mesh.y ?? members.reduce((sum, node) => sum + node.y, 0) / members.length;
      const spokes = [];
      for (const member of members) {
        // Its own links in the mesh (on the L3 view, to the subnets it shares with the others)
        const mine = mesh.links.map(([index]) => data.links[index]).filter((link) => link.a === member.key || link.b === member.key);
        const shut = mine.some((link) => (link.errdisabled || []).includes(link.a === member.key ? "a" : "b"));
        const unseen = mine.some((link) => link.unseen);
        const spoke = el("line", {class: `link spoke ${shut ? "errdisabled" : unseen ? "unseen" : ""}`,
          x1: hx, y1: hy, x2: member.x, y2: member.y, opacity: fades ? FADED : null});
        linkLayer.appendChild(spoke);
        const tip = `${member.label}: ${mine.length} link${mine.length === 1 ? "" : "s"} in the mesh\n` +
          mine.map((link) => `${nodes.get(link.a).label} ${link.a_port || ""} – ${nodes.get(link.b).label} ${link.b_port || ""}`).join("\n") +
          (shut ? `\n${mine.map((link) => link.errdisabled_text).filter(Boolean).join("; ")}` : "") +
          "\nHover to draw them; click the hub to draw every link of the mesh.";
        const hit = el("line", {class: "link-hit", x1: hx, y1: hy, x2: member.x, y2: member.y});
        hit.appendChild(el("title", {}, tip));
        hit.addEventListener("pointerenter", () => { hoverKey = member.key; applyFolds(); });
        hit.addEventListener("pointerleave", () => { hoverKey = null; applyFolds(); });
        hit.addEventListener("click", (event) => event.stopPropagation());
        linkLayer.appendChild(hit);
        spokes.push(spoke, hit);
      }
      // A near-full mesh's missing links, while it's open: red dashed, "no link"
      const gaps = [];
      for (const [one, other] of mesh.missing) {
        const a = nodes.get(one), b = nodes.get(other);
        if (!a || !b) continue;
        const gap = drawn(mesh.bow ? bowFor(mesh, a, b) : null, {class: "mesh-gap"}, a, b);
        gap.appendChild(el("title", {}, `No link between ${a.label} and ${b.label}: the rest of the mesh has every link`));
        linkLayer.appendChild(gap);
        gaps.push(gap);
      }
      const warn = mesh.missing.length > 0;
      const g = el("g", {class: `mesh-hub${warn ? " warn" : ""}`, transform: `translate(${hx},${hy})`, tabindex: 0,
        opacity: fades ? FADED : null});
      g.appendChild(el("polygon", {class: "diamond", points: `0,${-HUB} ${HUB},0 0,${HUB} ${-HUB},0`}));
      g.appendChild(el("text", {class: "count", x: 0, y: 0}, String(mesh.members.length)));
      const label = (warn ? "Near-full mesh" : "Mesh") + (warn ? ` · ${mesh.missing.length} missing` : "");
      g.appendChild(el("text", {class: "hub-label", x: 0, y: HUB + 13}, label));
      const names = members.map((node) => node.label).join(", ");
      g.appendChild(el("title", {}, [mesh.summary, names, mesh.missing_text,
        "Click to draw every link (and again to fold them back). Select a device, or hover its spoke, to draw just its links."]
        .filter(Boolean).join("\n")));
      const toggle = (event) => {
        event.stopPropagation();
        if (openMeshes.has(mesh.key)) openMeshes.delete(mesh.key); else openMeshes.add(mesh.key);
        applyFolds();
      };
      g.addEventListener("click", toggle);
      g.addEventListener("keydown", (event) => { if (event.key === "Enter") toggle(event); });
      hubLayer.appendChild(g);
      hubParts.push([mesh, g, spokes, gaps]);
    }
    world.appendChild(hubLayer);
    // The map's tunnels; while VPN Tunnels shows, its own lines stand for them
    const vpnOverlay = Boolean(overlay && overlay.kind === "vpns");
    for (const tunnel of vpnOverlay ? [] : data.tunnels || []) {
      const a = nodes.get(tunnel.a), b = nodes.get(tunnel.b);
      if (!a || !b) continue;
      const path = el("path", {class: `tunnel ${tunnel.state}`, d: curve(a, b), opacity: fades ? FADED : null});
      path.appendChild(el("title", {}, tunnel.text));
      linkLayer.appendChild(path);
    }
    // Lines an overlay draws that aren't links: VPN tunnels (curved, as tunnels are) and APs to their controllers
    for (const extra of overlay ? overlay.lines || [] : []) {
      const a = nodes.get(extra.a), b = nodes.get(extra.b);
      if (!a || !b) continue;
      const line = vpnOverlay ? el("path", {class: "overlay-line", d: curve(a, b)})
        : el("line", {class: "overlay-line", x1: a.x, y1: a.y, x2: b.x, y2: b.y});
      styleLine(line, extra, 2.5);
      if (extra.note) line.appendChild(el("title", {}, extra.note));
      linkLayer.appendChild(line);
    }
    const nodeLayer = el("g");
    world.appendChild(nodeLayer);
    let selected = null;
    for (const node of data.nodes) {
      const isSubnet = node.node === "subnet" || node.node === "hop" || node.node === "star";
      const monitored = !isSubnet && MONITORED.has(node.status);
      const classes = isSubnet ? "subnet" : `kind-${node.kind || "unknown"} ${node.status || "unmonitored"}` +
        (monitored ? " monitored" : "") + (node.stale_text ? " stale" : "");
      // An overlay's mark: its color outranks the kind's and the status's (the status dot still says up or down)
      const mark = isSubnet ? null : deviceMarks[node.key];
      const marked = Boolean(mark && mark.color);
      const g = el("g", {class: `node ${classes}${marked ? " marked" : ""}${mark && mark.pattern ? " patterned" : ""}`,
        transform: `translate(${node.x - W / 2},${node.y - H / 2})`, tabindex: 0,
        opacity: fades && !mark ? FADED : null, style: marked ? `color: ${colorOf(mark.color)}` : null});
      g.appendChild(el("rect", {class: "box", width: W, height: H, rx: R}));
      if (isSubnet) {
        g.appendChild(el("text", {class: "name", x: 10, y: 22}, trim(node.label, 22)));
        g.appendChild(el("text", {class: "sub", x: 10, y: 42}, trim(node.detail, 26)));
      } else {
        g.appendChild(el("path", {class: "strip", d: STRIP_PATH}));
        const tag = KIND_TAGS[node.kind] || "?";
        if (mark && mark.pattern) {  // Its pattern over the strip, and a backing so the tag reads over it
          const fill = patternFill(mark.color, mark.pattern);
          if (fill) g.appendChild(el("path", {class: "strip-pattern", d: STRIP_PATH, fill}));
          const width = tag.length * 7 + 6;
          g.appendChild(el("rect", {class: "tag-backing", x: (STRIP - width) / 2, y: H / 2 - 8, width, height: 16, rx: 3}));
        }
        g.appendChild(el("text", {class: "tag", x: STRIP / 2, y: H / 2 + 4}, tag));
        g.appendChild(el("rect", {class: "tint", width: W, height: H, rx: R}));
        g.appendChild(el("text", {class: "name", x: STRIP + 6, y: 18}, trim(node.label, monitored ? 16 : 18)));
        const lines = detailLines(node);
        if (mark && mark.label) lines[1] = [mark.label, ""];  // Make and Model: what it is, under its address
        lines.forEach(([text, tone], row) => {
          g.appendChild(el("text", {class: `sub ${tone}`, x: STRIP + 6, y: 34 + row * 15}, trim(text, 22)));
        });
        if (node.errdisabled) {  // A red tag on the top edge: how many of its ports are err-disabled
          const text = `⚠ ${node.errdisabled} err-disabled`;
          g.appendChild(el("rect", {class: "errdis-tag", x: 10, y: -12, width: text.length * 6 + 10, height: 15, rx: 7.5}));
          g.appendChild(el("text", {class: "errdis-text", x: 15, y: -1.5}, text));
        }
        if (monitored) {
          g.appendChild(el("circle", {class: `dot${node.status === "up" && node.problem ? " warn" : ""}`,
            cx: W - 10, cy: 10, r: 5.5, style: marked ? `color: ${STATUS_COLORS[node.status] || "var(--muted)"}` : null}));
        }
      }
      const uptimeTip = node.uptime !== null && node.uptime !== undefined ? `\nUp ${node.uptime}% of the last 24 hours` : "";
      const shutTip = node.errdisabled ? `\n${node.errdisabled} err-disabled port${node.errdisabled === 1 ? "" : "s"}` : "";
      g.appendChild(el("title", {}, node.label + (node.status_text ? ` – ${node.status_text}` : "") + uptimeTip + shutTip +
        (mark && mark.note ? `\n${mark.note}` : "")));
      if (selectedKey && node.key === selectedKey) {
        g.classList.add("selected");
        selected = g;
      }
      if (relayMesh.has(node.key)) relayParts.set(node.key, g);
      g.addEventListener("click", (event) => {
        event.stopPropagation();
        if (selected) selected.classList.remove("selected");
        g.classList.add("selected");
        selected = g;
        focusKey = node.key;
        applyFolds();
        onSelect(node);
      });
      g.addEventListener("keydown", (event) => {
        if (event.key === "Enter") g.dispatchEvent(new MouseEvent("click"));
      });
      nodeLayer.appendChild(g);
    }
    box.appendChild(svg);
    applyFolds();

    // Fit, pan and zoom (by changing the viewBox)
    const xs = data.nodes.map((n) => n.x), ys = data.nodes.map((n) => n.y);
    for (const group of data.groups || []) { xs.push(group.x, group.x + group.w); ys.push(group.y, group.y + group.h); }
    const bounds = xs.length ? {x: Math.min(...xs) - W, y: Math.min(...ys) - H, w: Math.max(...xs) - Math.min(...xs) + 2 * W,
      h: Math.max(...ys) - Math.min(...ys) + 2 * H} : {x: 0, y: 0, w: 800, h: 600};
    let view = keep && keep.view ? {...keep.view} : {...bounds};
    const apply = () => svg.setAttribute("viewBox", `${view.x} ${view.y} ${view.w} ${view.h}`);
    apply();
    let drag = null;
    svg.addEventListener("pointerdown", (event) => {
      if (event.target.closest && event.target.closest(".node, .link-hit, .mesh-hub")) return;
      drag = {x: event.clientX, y: event.clientY, view: {...view}};
      svg.classList.add("dragging");
      svg.setPointerCapture(event.pointerId);
    });
    svg.addEventListener("pointermove", (event) => {
      if (!drag) return;
      const scale = view.w / svg.clientWidth;
      view.x = drag.view.x - (event.clientX - drag.x) * scale;
      view.y = drag.view.y - (event.clientY - drag.y) * scale;
      apply();
    });
    const end = () => { drag = null; svg.classList.remove("dragging"); };
    svg.addEventListener("pointerup", end);
    svg.addEventListener("pointercancel", end);
    svg.addEventListener("wheel", (event) => {
      event.preventDefault();
      const factor = event.deltaY > 0 ? 1.15 : 1 / 1.15;
      const rect = svg.getBoundingClientRect();
      const px = view.x + (event.clientX - rect.left) / rect.width * view.w;
      const py = view.y + (event.clientY - rect.top) / rect.height * view.h;
      view = {x: px - (px - view.x) * factor, y: py - (py - view.y) * factor, w: view.w * factor, h: view.h * factor};
      apply();
    }, {passive: false});
    svg.addEventListener("click", () => {
      if (selected) selected.classList.remove("selected");
      selected = null;
      focusKey = null;
      applyFolds();
      onSelect(null);
    });
    return {
      fit() { view = {...bounds}; apply(); },
      zoom(factor) {
        const cx = view.x + view.w / 2, cy = view.y + view.h / 2;
        view = {x: cx - view.w * factor / 2, y: cy - view.h * factor / 2, w: view.w * factor, h: view.h * factor};
        apply();
      },
      state() { return {view: {...view}}; },
    };
  }

  return {draw, swatch, colorOf};
})();
