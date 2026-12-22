"""The Network Map's overlays on the NOMAD Dashboard's map: the same overlays NOMAD's Overlay menu shows (netmap.overlays,
worked out by the same code), sent as JSON for map.js to draw, and what the dashboard's Overlay list offers.

Everything comes from the tribe map and what the Map Watcher has read: the dashboard never asks the network, so
Spanning Tree (read from the switches when it's chosen) isn't offered.
"""
from ..netmap import overlays, tunnels as tunnel_module, vlans as vlan_info
from ..netmap.counters import Rate
from ..netmap.model import port_key

VLAN = "vlan"  # Highlight VLAN: in NOMAD it's beside the overlays, here one of them
NO_DOMAIN = "(no VTP domain)"  # As NOMAD's VLANs tab says it
# The Overlay list offers up to this many VLANs, VRFs or subnets (a safety cap far past any real map: past its first
# few, app.js offers them in a picker with a search box, as NOMAD's menu does)
LIST_ITEMS = 5000
# The overlays that need nothing chosen, in the order NOMAD's Overlay menu has them, with its tooltips
CHECKS = [
    (overlays.SPOF, "Single Points of Failure", "The devices and links that are the only way to part of the network."),
    (overlays.TRUNKS, "Trunk and Port Problems", "Links whose two ends are set up differently (trunk and access, "
                                                 "native VLANs, VLANs allowed), and ports in VLANs their switch "
                                                 "doesn't have."),
    (overlays.SPEED, "Link Speed and Status", "Each link's speed as color and thickness, and links down at an end or "
                                              "whose ends' speed or duplex differ."),
    (overlays.UTIL, "Utilization and Errors", "How busy each link is and whether it's seeing errors, from the "
                                              "counters the Map Watcher reads."),
    (overlays.HEALTH, "Hardware Health", "Each device colored by its hardware's health: red when a fan or power "
                                         "supply has failed or it's too hot, amber for a warning (CPU or memory "
                                         "high...), with its CPU, memory and hottest temperature on its box."),
    (overlays.SOFTWARE, "Software Targets", "Each device colored by whether it runs its model's software target: on "
                                            "it, behind it, ahead of it, or other software."),
    (overlays.VPNS, "VPN Tunnels", "The tunnels between this map's routers, colored by whether they're up."),
    (overlays.WIRELESS, "Wireless", "The wireless controllers and their access points: each AP green when its "
                                    "controller has it up, red when it's down, with a dashed line to its controller."),
    (overlays.MAKE, "Make and Model", "Each device colored by who makes it, with its make and model on its box."),
    (overlays.ERRDISABLED, "Err-disabled Ports", "The switches with err-disabled ports in red (how many on their box), "
                                                 "the links on those ports dashed red, switches with none green, and "
                                                 "switches whose SNMP can't say gray."),
]
VLAN_LINKS = {vlan_info.TAGGED: ("link", overlays.SOLID), vlan_info.NATIVE: ("link", overlays.DASH),
              vlan_info.ACCESS: ("accent", overlays.SOLID), vlan_info.ONE_END: ("warning", overlays.DASH)}
VLAN_LINK_TEXT = {vlan_info.TAGGED: "tagged", vlan_info.NATIVE: "native (untagged)", vlan_info.ACCESS: "access ports",
                  vlan_info.ONE_END: "allowed at one end only"}


def domain_text(domain):
    return domain or NO_DOMAIN


def choices(network_map):
    """What the Overlay list offers for a map: {"vlans": [{"value", "text"}], "vrfs", "subnets", "checks",
    "color_by"}, as NOMAD's Overlay menu lists them."""
    items = vlan_info.map_vlans(network_map)
    several = len({item.domain for item in items}) > 1
    vlans = [{"value": f"{item.vlan}|{item.domain}" if several else str(item.vlan),
              "text": f"{item.vlan} {item.name}".strip() + (f"  ({domain_text(item.domain)})" if several else "")}
             for item in items[:LIST_ITEMS]]
    vrfs = [{"value": name, "text": f"{name}  ({overlays.count_text(count, 'device')})"}
            for name, count in list(overlays.map_vrfs(network_map).items())[:LIST_ITEMS]]
    subnets = [{"value": text, "text": text} for text in overlays.map_subnets(network_map)[:LIST_ITEMS]]
    return {"vlans": vlans, "more_vlans": max(0, len(items) - LIST_ITEMS), "vrfs": vrfs, "subnets": subnets,
            "checks": [{"value": kind, "text": text, "tip": tip} for kind, text, tip in CHECKS],
            "color_by": [{"value": value, "text": text} for value, text in overlays.COLOR_BY]}


def vlan_highlight(network_map, text, records=None):
    """Highlight VLAN as an Overlay: what carries the VLAN stays bright (devices keep their own colors), links colored
    by how they carry it, the rest fades. text: "10", or "10|domain" for one VTP domain. records: the VLANs'
    recorded gateways (netmap.vlans.GatewayRecords), or None: then it has none."""
    number, _, domain = str(text).partition("|")
    vlan = int(number)
    domain = domain if "|" in str(text) else None
    focus = vlan_info.focus(network_map, vlan, domain, records)
    item = next((item for item in vlan_info.map_vlans(network_map, records)
                 if item.vlan == vlan and (domain is None or item.domain == domain)), None)
    name = f" {item.name}" if item is not None and item.name else ""
    where = f" in {domain_text(domain)}" if domain is not None and vlan_info.domains(network_map)[1:] else ""
    overlay = overlays.Overlay(VLAN, f"Highlighting VLAN {vlan}{name}{where}")
    for key, role in focus.devices.items():
        overlay.devices[key] = overlays.Mark("", f"VLAN {vlan}: {role}")  # "": bright, in its own color
    for link in network_map.links:
        kind = focus.links.get(id(link))
        if kind is not None:
            color, style = VLAN_LINKS[kind]
            overlay.links[id(link)] = overlays.Mark(color, f"VLAN {vlan}: {VLAN_LINK_TEXT[kind]}", style)
    kinds = list(focus.links.values())
    overlay.summary.append(f"{overlays.count_text(len(focus.devices), 'device')}, "
                           f"{overlays.count_text(len(kinds), 'link')} carrying it")
    if item is not None and item.gateways:  # Only a gateway recorded in IPAM (none: nothing said)
        overlay.summary.append("gateway " + ", ".join(list(dict.fromkeys(f"{gateway.address}/{gateway.prefix}"
                                                                         for gateway in item.gateways))[:3]))
    if vlan_info.ONE_END in kinds:
        overlay.summary.append(f"{overlays.count_text(kinds.count(vlan_info.ONE_END), 'trunk')} with it allowed at "
                               "one end only")
        overlay.tone = "warning"
    overlay.legend = [("link", "tagged on trunks (dashed: native)"), ("accent", "between access ports"),
                      ("warning", "allowed at one end only (dashed)")]
    return overlay


def link_rates(snapshot, map_id, network_map):
    """{(device key, port_key): Rate} of the map's ports, from what the Map Watcher read last (the Utilization
    overlay's rates, as NOMAD's own monitoring gives them)."""
    seconds = float(snapshot.watcher.get("counter_interval") or 300)
    found = {}
    for (mine, key, port), row in snapshot.rates.items():
        if mine == map_id and key in network_map.devices:
            found[(key, port_key(port))] = Rate(float(row.get("in_bps") or 0), float(row.get("out_bps") or 0),
                                                int(row.get("speed") or 0), int(row.get("errors") or 0),
                                                int(row.get("discards") or 0), seconds)
    return found


def impact_links(network_map, index):
    """The keys of the links a failed link takes down with it: every link between the same two devices (as NOMAD's
    map draws them as one line), or None for a link that isn't there."""
    try:
        link = network_map.links[int(index)]
    except (ValueError, IndexError, TypeError):
        return None
    pair = {link.a, link.b}
    return [other.key for other in network_map.links if {other.a, other.b} == pair]


def build(snapshot, entry, kind, argument="", link=""):
    """The overlay of a kind for a tribe map (a sources.MapEntry), or None if it can't be made: as NOMAD's Overlay
    menu would show it, from what the dashboard has."""
    network_map = entry.network_map
    if kind == VLAN:
        try:
            return vlan_highlight(network_map, argument, entry.gateways)
        except ValueError:
            return None
    if kind == overlays.STP:
        return None  # Read from the switches when chosen: the dashboard never asks the network
    if kind == overlays.IMPACT:
        argument = impact_links(network_map, link) if link != "" else argument
        if not argument:
            return None
    if kind == overlays.VPNS:
        argument = tunnel_module.lines(network_map, {key: row["data"] for (mine, key), row in snapshot.tunnels.items()
                                                     if mine == entry.id})
    if kind == overlays.SOFTWARE:
        argument = list(snapshot.tribe.targets)
    if kind == overlays.HEALTH:
        watcher = snapshot.watcher or {}
        monitoring = bool(watcher.get("available")) and entry.id in (watcher.get("maps") or [])
        readings = {key: reading for (mine, key), reading in snapshot.hardware.items()
                    if mine == entry.id and key in network_map.devices}
        argument = (readings, "the Map Watcher isn't monitoring this map, so its devices' hardware isn't read"
                    if not monitoring else "nothing read yet: the Map Watcher reads the hardware every few minutes")
    if kind == overlays.UTIL:
        watcher = snapshot.watcher or {}
        monitoring = bool(watcher.get("available")) and entry.id in (watcher.get("maps") or [])
        rates = link_rates(snapshot, entry.id, network_map)
        overlay = overlays.build(network_map, kind, rates=rates, monitoring=True)
        if overlay is not None and not rates:  # NOMAD's wording is about its own Monitor tick box
            overlay.summary = ["the Map Watcher isn't monitoring this map, so its links' counters aren't read"
                               if not monitoring else
                               "no counters read yet: the Map Watcher reads the linked ports every few minutes"]
            overlay.tone = "warning" if not monitoring else ""
        return overlay
    overlay = overlays.build(network_map, kind, argument or None)
    if overlay is not None and kind == overlays.SPOF:  # NOMAD's right-click menu is a click here
        overlay.summary = [part if not part.startswith("right-click") else
                           "click a link, or a device's What If It Fails?, for one" for part in overlay.summary]
    return overlay


def mark_json(mark):
    found = {"color": mark.color, "note": mark.note}
    if mark.style != overlays.SOLID:
        found["style"] = mark.style
    for name in ("width", "label", "pattern"):
        if getattr(mark, name):
            found[name] = getattr(mark, name)
    return found


def to_json(overlay, network_map):
    """An Overlay for map.js: links by their place in the map's links (as topology lists them)."""
    places = {id(link): index for index, link in enumerate(network_map.links)}
    return {"kind": overlay.kind, "title": overlay.title, "summary": list(overlay.summary), "tone": overlay.tone,
            "fade": overlay.fade, "legend": [list(entry) for entry in overlay.legend],
            "devices": {key: mark_json(mark) for key, mark in overlay.devices.items()},
            "links": {str(places[link_id]): mark_json(mark) for link_id, mark in overlay.links.items()
                      if link_id in places},
            "lines": [{"a": a, "b": b, **mark_json(mark)} for a, b, mark in overlay.extra_lines]}
