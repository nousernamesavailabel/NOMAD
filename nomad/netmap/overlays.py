"""Overlays on the network map's physical view, beside Highlight VLAN: what one failure would cut off (and the
single points of failure), links whose two ends are set up differently, a VRF, a subnet, coloring devices by what
they run or where they are, whether they run their model's software target (the Assets page's), and the wireless
controllers with their access points, each device's make and model, which devices have addresses their map's IPAM
network doesn't (Not in IPAM), and each device's hardware health (CPU, memory, temperatures, fans, power supplies).

Each is an Overlay worked out from the map alone: marks for devices (by key) and links (by id(Link), as the view
draws the map's own Link objects), the rest fading when it fades, and a legend.
"""
import colorsys
import ipaddress
import re
from dataclasses import dataclass, field

from . import errdisable, vlans as vlan_info
from .collect import BLOCKING, DISABLED, FORWARDING
from .model import AP, AP_DOWN, AP_UP, FIREWALL, KIND_NAMES, NETWORK_KINDS, ROUTER, SOURCE_NAMES, SWITCH, WLC, \
    port_key

# Kinds of overlay
IMPACT, SPOF, TRUNKS, VRF, SUBNET, COLOR = "impact", "spof", "trunks", "vrf", "subnet", "color"
SPEED, STP, UTIL = "speed", "stp", "util"  # From what's read over SNMP: ports' status, a VLAN's tree, counters
VPNS = "vpns"  # The tunnels between the map's routers: the crawl's, and the VPNs page's
SOFTWARE = "software"  # Each device against its model's software target (ipam.targets)
WIRELESS = "wireless"  # Wireless controllers, their access points (up or down) and the line from each AP to its own
MAKE = "make"  # Each device colored by who makes it, with its make and model on its box
NOT_IN_IPAM = "ipam"  # Each device by whether its map's IPAM network has its addresses (ipam.map_subnets)
HEALTH = "health"  # Each device by its hardware's health (netmap.health), as monitoring last read it
ERRDISABLED = "errdisabled"  # The switches with err-disabled ports, and the links on them (netmap.errdisable)
# How a link's drawn
SOLID, DASH, DOT = "solid", "dash", "dot"
# Color By: what devices can be colored by, and what each is called
COLOR_BY = [("kind", "Kind"), ("platform", "Model"), ("version", "Software Version"), ("site", "Site"),
             ("vtp_domain", "VTP Domain"), ("vtp_mode", "VTP Mode"), ("stp_mode", "Spanning Tree"),
             ("ap_group", "AP Group"), ("source", "How It Was Found")]
COLOR_NAMES = dict(COLOR_BY)
# Distinct colors for Color By's values, most devices first; past these, value_styles adds patterns
PALETTE = ["#58a6ff", "#35f28b", "#f0b429", "#c792ea", "#ff6b6b", "#4ecdc4", "#ff9f43", "#f78fb3", "#a3e635",
           "#e6edf3"]
OTHER = "muted"
NONE_TEXT = "(not known)"
VERSION_PATTERNS = [re.compile(pattern, re.IGNORECASE) for pattern in (
    r"\bVersion\s+([\w.()\-]+[\w)])",  # Cisco IOS, IOS XE, NX-OS: "Version 15.2(4)E10, RELEASE SOFTWARE"
    r"\bPAN-OS\s+([\d.\-\w]+)",
    r"\bsw[_ ]?version[:=\s]+([\w.\-]+)",
    r"\b(?:firmware|software)[:\s]+v?(\d[\w.\-]+)",
)]
# Link Speed: (fastest speed in Mb/s, color, what it's called, line width), slowest first. The key shows every tier,
# used on the map or not
SPEED_TIERS = [(10, "#ff79c6", "10 Mb/s or less", 1.5), (100, "#ff9f43", "100 Mb/s", 2), (1000, "#58a6ff", "1 Gb/s", 3),
               (10000, "#4ecdc4", "2.5 to 10 Gb/s", 4.5), (40000, "#c792ea", "25 to 40 Gb/s", 5.5),
               (float("inf"), "#e6edf3", "100 Gb/s and up", 6.5)]
BUSY, FULL = 0.3, 0.7  # Utilization: a link this busy is amber, this busy red


@dataclass
class Mark:
    """How one device or link is shown: a color (a theme color's name, such as "error", or "#rrggbb"), what the
    tooltip says, and for a link how its line is drawn."""
    color: str
    note: str = ""
    style: str = SOLID
    width: float = 0  # A link's line width (0: as usual for an overlay)
    label: str = ""  # A device's: what its box says under its address while the overlay shows ("": as usual)
    pattern: str = ""  # A device's: what its colored strip is drawn with over its color (PATTERNS; "": plain)


@dataclass
class Overlay:
    kind: str
    title: str  # What the bar over the map says first, such as "If SW1 fails"
    devices: dict = field(default_factory=dict)  # Device key -> Mark
    links: dict = field(default_factory=dict)  # id(Link) -> Mark
    fade: bool = True  # What isn't marked fades
    summary: list = field(default_factory=list)  # Parts of what the bar says after the title
    legend: list = field(default_factory=list)  # [(color, what it means)]
    tone: str = ""  # "warning" or "error" when the overlay found something wrong ("" otherwise)
    extra_lines: list = field(default_factory=list)  # [(device key, device key, Mark)]: lines that aren't links


def count_text(count, noun):
    return f"{count} {noun}{'' if count == 1 else 's'}"


# ----------------------------------------------------------------- Failures

def adjacency(network_map, skip=()):
    """{device key: set of the device keys it's linked to}, leaving out the links in skip (ids of Links)."""
    devices = network_map.devices
    found = {key: set() for key in devices}
    for link in network_map.links:
        if id(link) in skip or link.a == link.b or link.a not in devices or link.b not in devices:
            continue
        found[link.a].add(link.b)
        found[link.b].add(link.a)
    return found


def reachable(graph, start, removed=frozenset()):
    """The devices start can reach in graph without going through any in removed."""
    if start in removed or start not in graph:
        return set()
    seen, todo = {start}, [start]
    while todo:
        for other in graph[todo.pop()]:
            if other not in seen and other not in removed:
                seen.add(other)
                todo.append(other)
    return seen


def pieces(graph, keys, removed=frozenset()):
    """keys split into the groups that can still reach each other, without the devices in removed."""
    left, found = set(keys) - set(removed), []
    while left:
        piece = reachable(graph, min(left), removed) & left
        found.append(piece)
        left -= piece
    return found


def anchors(network_map):
    """Where "cut off" is measured from, best first: the device put at the top, then the ones the map was started
    from."""
    found = [network_map.root] if network_map.root in network_map.devices else []
    seeds = set(network_map.seeds)
    for key, device in network_map.devices.items():
        if key not in found and seeds & ({device.mgmt_ip} | set(device.addresses)):
            found.append(key)
    return found


def main_piece(network_map, split, preferred=()):
    """Of the pieces a network is split into, the one still "connected": the one with the first of preferred (the
    anchors) in it, else the biggest (the one with the most network devices, if as big)."""
    for key in preferred:
        for piece in split:
            if key in piece:
                return piece
    devices = network_map.devices

    def size(piece):
        return (len(piece), sum(1 for key in piece if devices[key].kind in NETWORK_KINDS), -len(min(piece)))
    return max(split, key=size, default=set())


def cut_off(network_map, graph=None, device=None, links=(), anchor_keys=None):
    """The devices that would be cut off if a device (a key) or some links failed: those that could reach the main
    part of their network before and can't after. Returns (set of device keys, the key of the device the main part is
    known by, or "")."""
    skip = {id(link) for link in links}
    before = graph if graph is not None else adjacency(network_map)
    after = adjacency(network_map, skip) if skip else before
    removed = {device} if device is not None else set()
    start = device if device is not None else next((link.a for link in links if link.a in before), None)
    if start is None:
        return set(), ""
    whole = reachable(before, start)
    split = pieces(after, whole, removed)
    if len(split) <= 1:
        return set(), ""
    anchor_keys = anchors(network_map) if anchor_keys is None else anchor_keys
    usable = [key for key in anchor_keys if key in whole and key not in removed]
    main = main_piece(network_map, split, usable)
    known_by = next((key for key in usable if key in main), "")
    return set().union(*(piece for piece in split if piece is not main)), known_by


def host_counts(network_map):
    counts = {}
    for host in network_map.hosts:
        counts[host.device] = counts.get(host.device, 0) + 1
    return counts


def impact(network_map, device=None, links=()):
    """If a device (key) or a connection (the links between two devices) fails: what's cut off."""
    devices = network_map.devices
    lost, known_by = cut_off(network_map, device=device, links=links)
    hosts = host_counts(network_map)
    if device is not None:
        title = f"If {devices[device].label} fails"
        failed_links = {id(link) for link in network_map.links_of(device)}
    else:
        ends = sorted({end for link in links for end in (link.a, link.b) if end in devices})
        names = " and ".join(devices[key].label for key in ends)
        title = (f"If the link between {names} fails" if len(links) == 1
                 else f"If the {len(links)} links between {names} fail")
        failed_links = {id(link) for link in links}
    overlay = Overlay(IMPACT, title)
    if device is not None:
        overlay.devices[device] = Mark("error", "Fails")
    for link in network_map.links:
        if id(link) in failed_links:
            overlay.links[id(link)] = Mark("error", "Fails" if device is None else "Goes down with it", DASH)
            for end in (link.a, link.b):
                if end in devices and end != device and end not in lost:
                    overlay.devices.setdefault(end, Mark("muted", "Still connected"))
        elif link.a in lost or link.b in lost:
            overlay.links[id(link)] = Mark("error", "Cut off from the rest")
    for key in lost:
        overlay.devices[key] = Mark("error", f"Cut off{f' ({count_text(hosts[key], 'host')})' if key in hosts else ''}")
    if known_by and known_by not in lost:
        overlay.devices[known_by] = Mark("success", "Still connected: where the rest of the network is measured from")
    lost_hosts = sum(hosts.get(key, 0) for key in lost) + (hosts.get(device, 0) if device is not None else 0)
    if lost:
        kinds = sorted({devices[key].kind for key in lost}, key=lambda kind: (kind not in NETWORK_KINDS, kind))
        overlay.summary.append(f"{count_text(len(lost), 'device')} cut off "
                               f"({', '.join(KIND_NAMES.get(kind, kind).lower() for kind in kinds)})")
        overlay.tone = "error"
    else:
        overlay.summary.append("nothing else is cut off: every other device still has a way round")
    if lost_hosts:
        overlay.summary.append(f"{count_text(lost_hosts, 'host')} lose{'s' if lost_hosts == 1 else ''} the network")
    if lost and known_by:
        overlay.summary.append(f"measured from {devices[known_by].label}")
    overlay.summary.append("on the links the map knows (CDP, LLDP, drawn by hand)")
    overlay.legend = [("error", "fails, or is cut off"), ("success", "where the rest is measured from")]
    return overlay


def single_points(network_map):
    """Every device and connection whose failure alone would cut other devices off. Returns ({device key: [cut off
    keys]}, {(a, b) sorted pair: ([Link], [cut off keys])})."""
    graph = adjacency(network_map)
    anchor_keys = anchors(network_map)
    found_devices, found_links = {}, {}
    for key in network_map.devices:
        if len(graph[key]) < 2:
            continue  # At the edge: nothing hangs off it
        lost, _ = cut_off(network_map, graph, device=key, anchor_keys=anchor_keys)
        if lost:
            found_devices[key] = sorted(lost)
    pairs = {}
    for link in network_map.links:
        if link.a in graph and link.b in graph and link.a != link.b:
            pairs.setdefault(tuple(sorted((link.a, link.b))), []).append(link)
    for pair, links in pairs.items():
        lost, _ = cut_off(network_map, graph, links=links, anchor_keys=anchor_keys)
        if lost:
            found_links[pair] = (links, sorted(lost))
    return found_devices, found_links


def spof(network_map):
    """Single points of failure: the devices and connections that are the only way to part of the network."""
    devices = network_map.devices
    found_devices, found_links = single_points(network_map)
    hosts = host_counts(network_map)
    overlay = Overlay(SPOF, "Single points of failure")
    for key, lost in found_devices.items():
        lost_hosts = sum(hosts.get(other, 0) for other in lost)
        note = f"If it fails, {count_text(len(lost), 'device')} {'is' if len(lost) == 1 else 'are'} cut off"
        overlay.devices[key] = Mark("error" if any(devices[other].kind in NETWORK_KINDS for other in lost)
                                    else "warning", note + (f" ({count_text(lost_hosts, 'host')})" if lost_hosts
                                                            else ""))
    for (a, b), (links, lost) in found_links.items():
        bundle = f"all {len(links)} links of it, " if len(links) > 1 else ""
        note = f"The only way to {count_text(len(lost), 'device')} ({bundle}one path)"
        for link in links:
            overlay.links[id(link)] = Mark("warning", note)
        for end in (a, b):
            overlay.devices.setdefault(end, Mark("muted", "At the end of a single link"))
    network_devices = [key for key in found_devices if devices[key].kind in NETWORK_KINDS]
    if found_devices or found_links:
        overlay.summary.append(f"{count_text(len(found_devices), 'device')} "
                               f"({len(network_devices)} switches, routers or firewalls) and "
                               f"{count_text(len(found_links), 'connection')} "
                               f"{'is' if len(found_devices) + len(found_links) == 1 else 'are'} the only way to part "
                               "of the network")
        overlay.tone = "warning"
    else:
        overlay.summary.append("none: every device has more than one way to the rest of the network")
    anchor_keys = anchors(network_map)
    if anchor_keys:
        overlay.summary.append(f"measured from {devices[anchor_keys[0]].label}")
    overlay.summary.append("right-click a device or link > What If It Fails? for one")
    overlay.legend = [("error", "cuts off switches, routers or firewalls"), ("warning", "cuts off other devices, or "
                                                                                       "the only link")]
    return overlay


# ----------------------------------------------------------------- Trunks

def find_link(network_map, a, a_port, b, b_port):
    wanted = {(a, port_key(a_port)), (b, port_key(b_port))}
    return next((link for link in network_map.links if link.key == frozenset(wanted)), None)


def trunk_problems(network_map):
    """Links whose ends are set up differently (trunk at one end and access at the other, native VLANs or access
    VLANs that differ, VLANs allowed at one end only), and ports in VLANs their switch doesn't have."""
    overlay = Overlay(TRUNKS, "Trunk and port problems")
    findings = vlan_info.check_map(network_map)
    errors = warnings = 0
    for finding in findings:
        if finding.severity == vlan_info.INFO:
            continue
        color = "error" if finding.severity == vlan_info.ERROR else "warning"
        errors += color == "error"
        warnings += color == "warning"
        link = find_link(network_map, finding.device, finding.port, finding.other, finding.other_port) \
            if finding.other else None
        if link is not None:
            mark = overlay.links.get(id(link))
            if mark is None or (mark.color == "warning" and color == "error"):
                overlay.links[id(link)] = Mark(color, finding.text, DASH if color == "warning" else SOLID)
            elif finding.text not in mark.note:
                mark.note += "\n" + finding.text
            ends = (finding.device, finding.other)
        else:
            ends = (finding.device,)
        for key in ends:
            if key not in network_map.devices:
                continue
            mark = overlay.devices.get(key)
            if mark is None:
                overlay.devices[key] = Mark(color, finding.text)
            else:
                if color == "error":
                    mark.color = "error"
                if finding.text not in mark.note:
                    mark.note += "\n" + finding.text
    if errors or warnings:
        overlay.summary.append(", ".join(part for part in (count_text(errors, "problem") if errors else "",
                                                           count_text(warnings, "warning") if warnings else "")
                                         if part))
        overlay.summary.append("hover over a link or switch for what's wrong (all are on the VLANs tab)")
        overlay.tone = "error" if errors else "warning"
    else:
        known = sum(1 for device in network_map.devices.values() if device.port_vlans)
        overlay.summary.append("none found" if known else
                               "none found, but no switch's ports have been read (VLANs tab > Read VLANs Again)")
    overlay.legend = [("error", "trunk/access, native VLAN mismatch"), ("warning", "VLANs at one end only, others")]
    return overlay


# ----------------------------------------------------------------- VRFs and subnets

def map_vrfs(network_map):
    """The VRFs on the map: {name: number of devices with it}, by name."""
    found = {}
    for device in network_map.devices.values():
        for name in set(device.port_vrfs.values()) | set(device.vrf_routes):
            if name:
                found[name] = found.get(name, 0) + 1
    return dict(sorted(found.items(), key=lambda item: item[0].lower()))


def vrf(network_map, name):
    """A VRF: the devices with ports in it (or routes in it), and the links whose ports are in it."""
    overlay = Overlay(VRF, f"VRF {name}")
    devices = network_map.devices
    for key, device in devices.items():
        ports = sorted(port for port, vrf_name in device.port_vrfs.items() if vrf_name == name)
        routes = len(device.vrf_routes.get(name, []))
        if ports or name in device.vrf_routes:
            parts = [f"{count_text(len(ports), 'port')} in VRF {name}" + (f": {', '.join(ports[:8])}"
                                                                          f"{'...' if len(ports) > 8 else ''}"
                                                                          if ports else "")]
            if routes:
                parts.append(count_text(routes, "route"))
            overlay.devices[key] = Mark("accent", "; ".join(parts))
    in_vrf = {(key, port_key(port)) for key, device in devices.items()
              for port, vrf_name in device.port_vrfs.items() if vrf_name == name}
    for link in network_map.links:
        ends = [(link.a, port_key(link.a_port)) in in_vrf, (link.b, port_key(link.b_port)) in in_vrf]
        if all(ends):
            overlay.links[id(link)] = Mark("accent", f"In VRF {name} at both ends")
        elif any(ends):
            overlay.links[id(link)] = Mark("warning", f"In VRF {name} at one end only", DASH)
    addresses = sum(1 for device in devices.values() for _, _, port in device.interfaces_l3
                    if device.port_vrfs.get(port) == name)
    overlay.summary.append(f"{count_text(len(overlay.devices), 'device')}, {count_text(addresses, 'address')}"
                           f", {count_text(len(overlay.links), 'link')} in it")
    if any(mark.color == "warning" for mark in overlay.links.values()):
        overlay.tone = "warning"
    overlay.legend = [("accent", "in the VRF"), ("warning", "in it at one end only (dashed)")]
    return overlay


def map_subnets(network_map):
    """The subnets of the devices' interfaces on the map, in order."""
    found = set()
    for device in network_map.devices.values():
        for address, prefix, _ in device.interfaces_l3:
            try:
                network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
            except ValueError:
                continue
            if network.prefixlen < network.max_prefixlen:
                found.add(network)
    return [str(network) for network in sorted(found, key=lambda network: (network.version, network))]


def parse_network(text):
    """A subnet typed (10.1.2.0/24, or an address alone: its /32). Raises ValueError."""
    return ipaddress.ip_network(text.strip(), strict=False)


def in_network(address, network):
    try:
        return ipaddress.ip_address(address) in network
    except ValueError:
        return False


def subnet(network_map, text):
    """A subnet: its gateways (the interfaces with an address in it), the switches carrying their VLANs, the devices
    managed from it, and the switches with hosts in it."""
    network = parse_network(text)
    overlay = Overlay(SUBNET, f"Subnet {network}")
    devices = network_map.devices
    vlans_found = set()
    gateways = 0
    for key, device in devices.items():
        notes = []
        for address, prefix, port in device.interfaces_l3:
            if in_network(address, network):
                gateways += 1
                notes.append(f"{address}/{prefix} on {port}")
                number = vlan_info.svi_vlan(port) or vlan_info.bdi_vlan(port) or vlan_info.subinterface_vlan(port)
                if number:
                    vlans_found.add((number, vlan_info.domain_of(device) if device.vlans else None))
        if notes:
            overlay.devices[key] = Mark("accent", "Has an address in it: " + "; ".join(notes))
        elif in_network(device.mgmt_ip, network):
            overlay.devices[key] = Mark("link", f"Managed at {device.mgmt_ip}")
    host_counts_in = {}
    for host in network_map.hosts:
        if host.ip and in_network(host.ip, network) and host.device in devices:
            host_counts_in[host.device] = host_counts_in.get(host.device, 0) + 1
            if host.vlan:
                device = devices[host.device]
                vlans_found.add((host.vlan, vlan_info.domain_of(device) if device.vlans else None))
    for number, domain in sorted(vlans_found, key=lambda item: (item[0], item[1] or "")):
        focus = vlan_info.focus(network_map, number, domain)
        for link_id in focus.links:
            if focus.links[link_id] == vlan_info.ONE_END:
                overlay.links.setdefault(link_id, Mark("warning", f"VLAN {number} allowed at one end only", DASH))
            else:
                overlay.links[link_id] = Mark("link", f"Carries VLAN {number}")
        for key, role in focus.devices.items():
            overlay.devices.setdefault(key, Mark("link", f"VLAN {number}: {role}"))
    for key, count in host_counts_in.items():
        mark = overlay.devices.setdefault(key, Mark("link", ""))
        mark.note = "; ".join(part for part in (mark.note, f"{count_text(count, 'host')} in it") if part)
    hosts = sum(host_counts_in.values())
    numbers = sorted({number for number, _ in vlans_found})
    overlay.summary.append(f"{count_text(gateways, 'address')} on the devices' interfaces"
                           if gateways else "no device on the map has an interface in it")
    if numbers:
        overlay.summary.append(f"VLAN{'s' if len(numbers) > 1 else ''} {vlan_info.vlan_text(numbers)} "
                               f"({count_text(len(overlay.links), 'link')} carrying it)")
    if hosts:
        overlay.summary.append(f"{count_text(hosts, 'host')} in it")
    if not overlay.devices:
        overlay.tone = "warning"
    overlay.legend = [("accent", "address in it (gateway)"), ("link", "carries its VLAN, managed from it or has "
                                                                      "hosts in it")]
    return overlay


# ----------------------------------------------------------------- Color By

# Patterns drawn over a color, so a key can tell apart more values than there are colors: the first PALETTE's values
# plain, the next as many striped, and so on (the map's view draws them)
PLAIN, STRIPES, CROSS, DOTS, LINES, BARS, CHECKS = "", "stripes", "cross", "dots", "lines", "bars", "checks"
PATTERNS = [PLAIN, STRIPES, CROSS, DOTS, LINES, BARS, CHECKS]
GOLDEN_ANGLE = 0.381966  # Of a turn: each new hue lands in the widest gap left between the hues before it


def value_styles(values):
    """{value: (color, pattern)}, a look of its own for each value (in order): PALETTE's colors plain, then the same
    colors with each pattern in turn (PATTERNS), then, past those, hues spread round the wheel with the patterns."""
    styles = {}
    for position, value in enumerate(values):
        tier, place = divmod(position, len(PALETTE))
        if tier < len(PATTERNS):
            styles[value] = (PALETTE[place], PATTERNS[tier])
            continue
        extra = position - len(PALETTE) * len(PATTERNS)
        hue = (0.07 + extra * GOLDEN_ANGLE) % 1
        red, green, blue = colorsys.hls_to_rgb(hue, (0.62, 0.74, 0.52)[extra % 3], 0.75)
        styles[value] = ("#" + "".join(f"{round(part * 255):02x}" for part in (red, green, blue)),
                         PATTERNS[extra % len(PATTERNS)])
    return styles


def legend_entry(style, text):
    """A key's entry for a value's (color, pattern): (color, text), or (color, text, pattern) when it has one."""
    color, pattern = style
    return (color, text, pattern) if pattern else (color, text)


def software_version(device):
    """The software version a device runs: as its crawl read it, else the one in its description (sysDescr), or
    ""."""
    if getattr(device, "software", ""):
        return device.software
    for pattern in VERSION_PATTERNS:
        match = pattern.search(device.sys_descr or "")
        if match:
            return match.group(1).rstrip(".,")
    return ""


def attribute_value(network_map, device, attribute):
    """What a device is, for Color By (attribute from COLOR_BY), as text ("" when not known)."""
    if attribute == "kind":
        return KIND_NAMES.get(device.kind, device.kind)
    if attribute == "platform":
        return device.platform
    if attribute == "version":
        return software_version(device)
    if attribute == "site":
        path = network_map.group_path(device.key)
        return path[0].name if path else ""
    if attribute == "source":
        return SOURCE_NAMES.get(device.source, device.source)
    if attribute == "vtp_domain":
        return vlan_info.domain_of(device) or ("(none)" if device.vtp_mode else "")
    return str(getattr(device, attribute, "") or "")


def color_by(network_map, attribute):
    """Color each device by what it is (COLOR_BY), one color per value (the most common first)."""
    name = COLOR_NAMES.get(attribute, attribute)
    overlay = Overlay(COLOR, f"Color by {name.lower()}", fade=False)
    values = {key: attribute_value(network_map, device, attribute) for key, device in network_map.devices.items()}
    if attribute in ("vtp_domain", "vtp_mode", "stp_mode", "version"):  # Only means something for switches etc.
        values = {key: value for key, value in values.items()
                  if value or network_map.devices[key].kind in (SWITCH, ROUTER, FIREWALL, WLC, AP)}
    elif attribute == "ap_group":
        values = {key: value for key, value in values.items() if network_map.devices[key].kind == AP}
    counts = {}
    for value in values.values():
        if value:
            counts[value] = counts.get(value, 0) + 1
    ordered = sorted(counts, key=lambda value: (-counts[value], value.lower()))
    styles = value_styles(ordered)
    for key, value in values.items():
        color, pattern = styles.get(value, (OTHER, PLAIN))
        overlay.devices[key] = Mark(color, f"{name}: {value or NONE_TEXT}", pattern=pattern)
    overlay.legend = [legend_entry(styles[value], f"{value} ({counts[value]})") for value in ordered]
    unknown = sum(1 for value in values.values() if not value)
    if unknown:
        overlay.legend.append((OTHER, f"{NONE_TEXT} ({unknown})"))
    overlay.summary.append(f"{count_text(len(counts), 'value')} across {count_text(len(values), 'device')}"
                           if counts else f"not known for any device{' (read over SNMP)' if values else ''}")
    return overlay


# ----------------------------------------------------------------- Software targets

SOFTWARE_COLORS = {"on target": "success", "behind": "warning", "ahead": "link", "other": "#c792ea",
                   "no software": OTHER, "no target": OTHER}
# Which state a device shows when its stack members' differ: the one most worth seeing
SOFTWARE_ORDER = ["behind", "other", "ahead", "no software", "on target", "no target"]


def device_models(device):
    """The models a device is: its chassis' (a stack's members'), else its platform."""
    from .hardware import chassis
    models = [part.get("model") for part in chassis(device.parts) if part.get("model")]
    return list(dict.fromkeys(models)) or ([device.platform] if device.platform else [])


def software_state(device, targets):
    """(state, target) of a device against its models' software targets (ipam.targets' states), the stack member
    most worth seeing when they differ."""
    from ..ipam.targets import NO_TARGET, state_of, target_for
    found = [(state_of(device.software, target), target)
             for target in (target_for(targets, model) for model in device_models(device))]
    if not found:
        return NO_TARGET, None
    return min(found, key=lambda pair: SOFTWARE_ORDER.index(pair[0]))


def software_targets(network_map, targets):
    """Color each device by whether it runs its model's software target: on it, behind it, ahead of it, other
    software (another train), or no target (or software not known). targets: SoftwareTargets."""
    from ..ipam.targets import BEHIND, NO_SOFTWARE, NO_TARGET, OTHER as OTHER_SOFTWARE, STATE_NAMES
    overlay = Overlay(SOFTWARE, "Software targets", fade=False)
    tally = {}
    for key, device in network_map.devices.items():
        if device.kind not in NETWORK_KINDS and not device.software:
            continue
        state, target = software_state(device, targets)
        tally[state] = tally.get(state, 0) + 1
        if target is None:
            note = f"No software target for {', '.join(device_models(device)) or 'its model'}"
        elif state == NO_SOFTWARE:
            note = f"Software not known (the target for {target.model} is {target.target})"
        else:
            note = f"Runs {device.software}: {STATE_NAMES[state].lower()} (the target for {target.model} is " \
                   f"{target.target})"
        overlay.devices[key] = Mark(SOFTWARE_COLORS[state], note)
    for state in SOFTWARE_ORDER:
        if tally.get(state):
            overlay.legend.append((SOFTWARE_COLORS[state], f"{STATE_NAMES[state]} ({tally[state]})"))
    if not targets:
        overlay.summary.append("no software targets set yet (Assets > Software Targets...)")
        return overlay
    with_target = sum(count for state, count in tally.items() if state != NO_TARGET)
    off = tally.get(BEHIND, 0) + tally.get(OTHER_SOFTWARE, 0)
    overlay.summary.append(f"{tally.get('on target', 0)} of {count_text(with_target, 'device')} with a target on it")
    if tally.get(BEHIND):
        overlay.summary.append(f"{tally[BEHIND]} behind")
    if off:
        overlay.tone = "warning"
    return overlay


# ----------------------------------------------------------------- Not in IPAM

def not_in_ipam(network_map, states):
    """Each device with addresses by whether the map's IPAM network has them: an address in a subnet it doesn't
    have (red), addresses it doesn't have (amber), all of them (green), or none in its subnets (gray); how many it
    lacks on the device's box. states: ipam.map_subnets.device_states, or None when the map isn't of a network."""
    from ..ipam.map_subnets import IN_IPAM, NOT_JUDGED, SOME_MISSING, SUBNET_MISSING
    marks = {SUBNET_MISSING: ("error", "In a subnet IPAM doesn't have"), SOME_MISSING: ("warning", "Not all in IPAM"),
             IN_IPAM: ("success", "All in IPAM"), NOT_JUDGED: (OTHER, "Outside the network's subnets")}
    overlay = Overlay(NOT_IN_IPAM, "Not in IPAM")
    if states is None:
        overlay.summary.append("the map isn't tied to an IPAM network (IPAM Network...)")
        return overlay
    tally = {}
    for key, (state, lacking, notes) in states.items():
        if key not in network_map.devices:
            continue
        color, meaning = marks[state]
        tally[state] = tally.get(state, 0) + 1
        note = "\n".join(notes[:12]) + (f"\n...and {len(notes) - 12} more" if len(notes) > 12 else "")
        overlay.devices[key] = Mark(color, note or meaning,
                                    label=f"{lacking} not in IPAM" if lacking else "")
    for state in (SUBNET_MISSING, SOME_MISSING, IN_IPAM, NOT_JUDGED):
        if tally.get(state):
            overlay.legend.append((marks[state][0], f"{marks[state][1]} ({tally[state]})"))
    lacking = tally.get(SUBNET_MISSING, 0) + tally.get(SOME_MISSING, 0)
    overlay.summary.append(f"{count_text(lacking, 'device')} with addresses IPAM doesn't have" if lacking else
                           "IPAM has every device's addresses in its subnets")
    if lacking:
        overlay.summary.append("Record in IPAM... to add them")
        overlay.tone = "warning"
    return overlay


# ----------------------------------------------------------------- Link speed and status

def speed_text(mbps):
    """Mb/s as people say it: "100 Mb/s", "1 Gb/s", "2.5 Gb/s"."""
    if not mbps:
        return "speed not known"
    if mbps >= 1000:
        value = mbps / 1000
        return f"{value:g} Gb/s"
    return f"{mbps:g} Mb/s"


def port_state(device, port):
    """A device's Device.port_status entry for a port (written any way), or {}."""
    if not device.port_status or not port:
        return {}
    entry = device.port_status.get(port)
    if entry is not None:
        return entry
    wanted = port_key(port)
    return next((entry for name, entry in device.port_status.items() if port_key(name) == wanted), {})


def state_text(device, port, state):
    parts = [state.get("oper", "unknown"), speed_text(state.get("speed"))]
    if state.get("duplex"):
        parts.append(f"{state['duplex']} duplex")
    return f"{device.label} {port}: {', '.join(parts)}"


def speed_tier(mbps):
    return next(tier for tier in SPEED_TIERS if mbps <= tier[0])


def link_speed(network_map):
    """Each link's speed (the slower end's), as color and thickness; links down at an end, whose ends' speeds or
    duplex differ, or running half duplex, marked as problems."""
    overlay = Overlay(SPEED, "Link speed and status", fade=False)
    devices = network_map.devices
    tiers, down, mismatched, unknown = {}, 0, 0, 0
    for link in network_map.links:
        a, b = devices.get(link.a), devices.get(link.b)
        if a is None or b is None:
            continue
        ends = [(device, port, port_state(device, port)) for device, port in ((a, link.a_port), (b, link.b_port))]
        known = [(device, port, state) for device, port, state in ends if state]
        if not known:
            unknown += 1
            continue
        note = "\n".join(state_text(*end) for end in known)
        speeds = {state["speed"] for _, _, state in known if state.get("speed")}
        duplexes = {state["duplex"] for _, _, state in known if state.get("duplex")}
        if any(state.get("oper") != "up" for _, _, state in known):
            overlay.links[id(link)] = Mark("error", "Down at an end\n" + note, DASH, 3)
            down += 1
        elif len(speeds) > 1:
            overlay.links[id(link)] = Mark("warning", "The ends' speeds differ\n" + note, SOLID, 4)
            mismatched += 1
        elif len(duplexes) > 1 or "half" in duplexes:
            what = "Duplex mismatch" if len(duplexes) > 1 else "Half duplex"
            overlay.links[id(link)] = Mark("error", f"{what} (expect errors and slowness)\n" + note, SOLID, 4)
            mismatched += 1
        elif speeds:
            limit, color, name, width = speed_tier(min(speeds))
            overlay.links[id(link)] = Mark(color, note, SOLID, width)
            tiers[name] = tiers.get(name, 0) + 1
        else:
            unknown += 1
    names = [name for _, _, name, _ in SPEED_TIERS]
    parts = [f"{tiers[name]} at {name}" for name in names if name in tiers]
    if down:
        parts.append(f"{count_text(down, 'link')} down at an end")
    if mismatched:
        parts.append(f"{count_text(mismatched, 'link')} whose ends' speed or duplex differ (or half duplex)")
    if unknown:
        parts.append(f"{unknown} not read")
    if not tiers and not down and not mismatched:
        parts = ["ports' speed and status not read yet: map again, or VLANs tab > Read VLANs Again (it reads "
                 "them too)"]
    overlay.summary = [", ".join(parts)]
    overlay.tone = "error" if down or mismatched else ""
    overlay.legend = [(color, name) for _, color, name, _ in SPEED_TIERS]
    overlay.legend += [("error", "down (dashed), duplex mismatch"), ("warning", "speeds differ")]
    return overlay


# ----------------------------------------------------------------- Spanning tree

def spanning_tree(network_map, vlan, views, unread=()):
    """One VLAN's spanning tree as read from its switches (views: {device key: vlan_path.StpView}): which links
    block (the redundant ones STP keeps shut), which forward, and the root bridge. unread: device keys that didn't
    answer."""
    overlay = Overlay(STP, f"Spanning tree of VLAN {vlan}")
    devices = network_map.devices
    focus = vlan_info.focus(network_map, vlan)
    roots = [key for key, view in views.items() if key in devices and view.root]
    for key in set(focus.devices) | set(views):
        if key not in devices:
            continue
        view = views.get(key)
        if view is None:
            note = "Didn't answer" if key in unread else "Spanning tree not read (not a switch read over SNMP)"
            overlay.devices[key] = Mark("muted", note)
            continue
        mode = view.mode or "spanning tree"
        instance = f", MST instance {view.instance}" if view.mode == "mst" and view.instance >= 0 else ""
        if view.root:
            overlay.devices[key] = Mark("accent", f"Root bridge of VLAN {vlan} ({mode}{instance})")
        else:
            blocked = sorted(port for port, (state, _) in view.ports.items() if state == BLOCKING)
            note = f"{mode}{instance}" + (f"; blocking on {', '.join(blocked[:6])}" if blocked else "")
            overlay.devices[key] = Mark("link", note[0].upper() + note[1:])
    blocking = forwarding = 0
    for link in network_map.links:
        a, b = devices.get(link.a), devices.get(link.b)
        if a is None or b is None:
            continue
        ends = []
        for device, port in ((a, link.a_port), (b, link.b_port)):
            view = views.get(device.key)
            if view is not None:
                state, role = view.state(port)
                if state:
                    ends.append((device, port, state, role))
        notes = [f"{device.label} {port}: {role or state}" for device, port, state, role in ends]
        if any(state == BLOCKING for _, _, state, _ in ends):
            overlay.links[id(link)] = Mark("error", f"Blocked by spanning tree in VLAN {vlan}\n" + "\n".join(notes),
                                           DASH, 4)
            blocking += 1
        elif ends and all(state == FORWARDING for _, _, state, _ in ends):
            overlay.links[id(link)] = Mark("link", f"Forwarding in VLAN {vlan}\n" + "\n".join(notes))
            forwarding += 1
        elif any(state == DISABLED for _, _, state, _ in ends):
            overlay.links[id(link)] = Mark("muted", "\n".join(notes), DOT)
        elif id(link) in focus.links:
            overlay.links[id(link)] = Mark("link", f"Carries VLAN {vlan} (spanning tree not read at its ends)")
    root_text = (f"root bridge {', '.join(devices[key].label for key in roots)}" if roots
                 else "the root bridge isn't one of the switches read")
    overlay.summary = [root_text, f"{count_text(blocking, 'link')} blocking, {forwarding} forwarding",
                       f"{len(views)} switch{'' if len(views) == 1 else 'es'} read"]
    if unread:
        overlay.summary.append(f"{len(unread)} didn't answer")
    if not views:
        overlay.tone = "warning"
    overlay.legend = [("accent", "root bridge"), ("link", "forwarding"), ("error", "blocking (dashed)")]
    return overlay


# ----------------------------------------------------------------- Utilization and errors

def bps_text(bps):
    for limit, unit in ((1e9, "Gb/s"), (1e6, "Mb/s"), (1e3, "kb/s")):
        if bps >= limit:
            return f"{bps / limit:.3g} {unit}"
    return f"{bps:.0f} b/s"


def utilization(network_map, rates, monitoring=True):
    """How busy each link is (the busier direction at the busier end, as a share of its speed) and whether it's
    seeing errors, from the counters monitoring polls: rates {(device key, port_key): netmap.counters.Rate}."""
    overlay = Overlay(UTIL, "Utilization and errors", fade=False)
    devices = network_map.devices
    busy = full = with_errors = measured = 0
    for link in network_map.links:
        a, b = devices.get(link.a), devices.get(link.b)
        if a is None or b is None:
            continue
        ends = [(device, port, rates.get((device.key, port_key(port))))
                for device, port in ((a, link.a_port), (b, link.b_port))]
        ends = [end for end in ends if end[2] is not None]
        if not ends:
            continue
        measured += 1
        shares, notes, errors, discards = [], [], 0, 0
        for device, port, rate in ends:
            share = max(rate.in_bps, rate.out_bps) / (rate.speed * 1e6) if rate.speed else None
            if share is not None:
                shares.append(share)
            of = f" ({share:.0%} of {speed_text(rate.speed)})" if share is not None else ""
            notes.append(f"{device.label} {port}: in {bps_text(rate.in_bps)}, out {bps_text(rate.out_bps)}{of}; "
                         f"{rate.errors} errors, {rate.discards} discards in the last {rate.seconds:.0f} s"
                         + (f" ({rate.total_errors} errors since monitoring started)" if rate.total_errors else ""))
            errors += rate.errors
            discards += rate.discards
        peak = max(shares, default=0.0)
        note = "\n".join(notes)
        if errors:
            overlay.links[id(link)] = Mark("error", f"Errors\n{note}", DASH, 5)
            with_errors += 1
        elif peak >= FULL:
            overlay.links[id(link)] = Mark("error", f"{peak:.0%} busy\n{note}", SOLID, 6)
            full += 1
        elif peak >= BUSY or discards:
            overlay.links[id(link)] = Mark("warning", f"{peak:.0%} busy" + (", discarding" if discards else "")
                                           + f"\n{note}", SOLID, 4.5)
            busy += 1
        else:
            overlay.links[id(link)] = Mark("success", f"{peak:.0%} busy\n{note}", SOLID, 3)
    if not monitoring:
        overlay.summary = ["turn Monitor on: each poll also reads the counters of the switches' and routers' "
                           "linked ports"]
        overlay.tone = "warning"
    elif not measured:
        overlay.summary = ["measuring: rates show from Monitor's second poll (on devices that answer SNMP)"]
    else:
        overlay.summary = [f"{count_text(measured, 'link')} measured",
                           f"{full} over {FULL:.0%} busy, {busy} over {BUSY:.0%} (or discarding)",
                           f"{count_text(with_errors, 'link')} with errors"]
        overlay.tone = "error" if with_errors or full else "warning" if busy else ""
    overlay.legend = [("success", f"under {BUSY:.0%}"), ("warning", f"{BUSY:.0%} to {FULL:.0%}, or discards"),
                      ("error", f"over {FULL:.0%}, or errors (dashed)")]
    return overlay


# ----------------------------------------------------------------- Hardware health

def health_label(reading):
    """What a device's box says under its address: its CPU and memory, and its hottest temperature."""
    parts = []
    if reading.cpu is not None:
        parts.append(f"CPU {reading.cpu:.0f}%")
    if reading.memory is not None:
        parts.append(f"mem {reading.memory:.0f}%")
    hottest = reading.hottest()
    if hottest is not None:
        parts.append(hottest.value_text())
    return " · ".join(parts)


def health_note(label, reading):
    """A device's tooltip: its health, what's wrong, and a line for each part."""
    from .health import FAN, POWER, STATE_TEXT, TEMPERATURE
    lines = [f"{label}: hardware {STATE_TEXT[reading.state()].lower()}"]
    lines += [f"  {text}" for _, text in reading.problems()]
    if reading.cpu is not None:
        lines.append(f"CPU {reading.cpu:.0f}%" + "".join(f", {cpu.name} {cpu.figure:.0f}%" for cpu in reading.cpus
                                                          if len(reading.cpus) > 1 and cpu.figure is not None))
    if reading.memory is not None:
        lines.append(f"Memory {reading.memory:.0f}% used")
    hottest = reading.hottest()
    if hottest is not None:
        lines.append(f"Hottest: {hottest.name} {hottest.value_text()}")
    for kind, name in ((FAN, "Fans"), (POWER, "Power supplies"), (TEMPERATURE, "Temperatures")):
        summary = reading.kind_summary(kind)
        if summary:
            lines.append(f"{name}: {summary}")
    return "\n".join(lines)


def hardware_health(network_map, readings, note=""):
    """Each device colored by its hardware's health (netmap.health): red when something's critical, amber for a
    warning, green when all's well, with its CPU, memory and hottest temperature on its box. readings {device key:
    health.Reading}, as monitoring (NOMAD's or the Map Watcher's) last read them; note: what to say when there are
    none."""
    from .health import CRITICAL, STATE_COLORS, UNKNOWN, WARNING
    overlay = Overlay(HEALTH, "Hardware health")
    counts = {}
    for key, device in network_map.devices.items():
        reading = readings.get(key)
        if reading is None:
            continue
        state = reading.state()
        counts[state] = counts.get(state, 0) + 1
        overlay.devices[key] = Mark(STATE_COLORS.get(state, "muted"), health_note(device.label, reading),
                                    label=health_label(reading))
    read = sum(counts.values())
    if not read:
        overlay.summary = [note or "nothing read yet: turn Monitor on (or Read Now on the Hardware tab)"]
        overlay.tone = "warning"
    else:
        overlay.summary = [f"{count_text(read, 'device')} read",
                           f"{counts.get(CRITICAL, 0)} critical, {counts.get(WARNING, 0)} with warnings"]
        if counts.get(UNKNOWN):
            overlay.summary.append(f"{counts[UNKNOWN]} unknown")
        overlay.tone = "error" if counts.get(CRITICAL) else "warning" if counts.get(WARNING) else ""
    overlay.legend = [("success", "all OK"), ("warning", "a warning (CPU, memory, a temperature...)"),
                      ("error", "critical (a fan or power supply failed, too hot...)"), ("muted", "unknown")]
    return overlay


# ----------------------------------------------------------------- VPN tunnels

TUNNEL_COLORS = {"up": "success", "negotiating": "warning", "down": "error", "unknown": "muted"}
TUNNEL_ORDER = ["down", "negotiating", "unknown", "up"]


def vpn_tunnels(network_map, lines):
    """The tunnels between the map's routers (the crawl's, and the VPNs page's) as dashed lines, colored by whether
    they're up: lines [(device key, device key, state (vpnstatus UP...), what to say)]."""
    overlay = Overlay(VPNS, "VPN tunnels")
    states = {}
    for a, b, state, text in lines:
        if a not in network_map.devices or b not in network_map.devices or a == b:
            continue
        overlay.extra_lines.append((a, b, Mark(TUNNEL_COLORS.get(state, "muted"), text, DASH, 2.5)))
        for key in (a, b):
            states.setdefault(key, []).append((state, text))
    for key, items in states.items():
        worst = min((state for state, _ in items), key=lambda state: TUNNEL_ORDER.index(state)
                    if state in TUNNEL_ORDER else 9)
        overlay.devices[key] = Mark(TUNNEL_COLORS.get(worst, "muted"),
                                    "\n".join(dict.fromkeys(text for _, text in items)))
    count = len(overlay.extra_lines)
    down = sum(1 for _, _, mark in overlay.extra_lines if mark.color == "error")
    if count:
        overlay.summary = [count_text(count, "tunnel")] + ([f"{down} down"] if down else [])
    else:
        overlay.summary = ["none found between routers on this map (crawl again, or read them on the VPNs "
                           "page)"]
    overlay.tone = "error" if down else ""
    overlay.legend = [("success", "up"), ("warning", "partly up"), ("error", "down"), ("muted", "not read")]
    return overlay


# ----------------------------------------------------------------- Wireless

AP_COLORS = {AP_UP: "success", AP_DOWN: "error", "": "muted"}


def wireless(network_map):
    """The wireless controllers and their access points: each AP green when its controller has it up, red when down
    (gray when no controller lists it), with a dashed line to its controller; what's not wireless fades."""
    overlay = Overlay(WIRELESS, "Wireless")
    devices = network_map.devices
    clients = {}
    for host in network_map.hosts:
        if host.wireless:
            clients[host.device] = clients.get(host.device, 0) + 1
    aps = {key: device for key, device in devices.items() if device.kind == AP}
    for key, device in devices.items():
        if device.kind != WLC:
            continue
        listed = [other for other, ap in aps.items() if ap.controller == key]
        down = sum(1 for other in listed if aps[other].ap_status == AP_DOWN)
        overlay.devices[key] = Mark("accent", f"{count_text(len(listed), 'access point')}"
                                              + (f", {down} down" if down else ""))
    for key, device in aps.items():
        state = device.ap_status if device.controller in devices else ""
        parts = [{AP_UP: "Up", AP_DOWN: "Down"}.get(state, "Not listed by a controller on this map")]
        if device.ap_group:
            parts.append(f"AP group {device.ap_group}")
        if clients.get(key):
            parts.append(count_text(clients[key], "Wi-Fi client"))
        mark = Mark(AP_COLORS[state], ", ".join(parts))
        overlay.devices[key] = mark
        if state:
            overlay.extra_lines.append((key, device.controller, Mark(mark.color, f"{device.label}: controller "
                                                                                 f"{devices[device.controller].label}",
                                                                     DASH, 1.5)))
    controllers = sum(1 for device in devices.values() if device.kind == WLC)
    down = sum(1 for device in aps.values() if device.ap_status == AP_DOWN and device.controller in devices)
    if aps or controllers:
        overlay.summary = [count_text(controllers, "controller"), count_text(len(aps), "access point")]
        if down:
            overlay.summary.append(f"{down} down")
        if clients:
            overlay.summary.append(count_text(sum(clients.values()), "Wi-Fi client"))
    else:
        overlay.summary = ["no wireless controllers or access points on this map"]
    overlay.tone = "error" if down else ""
    overlay.legend = [("accent", "wireless controller"), ("success", "AP up"), ("error", "AP down"),
                      ("muted", "AP no controller lists")]
    return overlay


# ----------------------------------------------------------------- Make and model

# Who makes a device, by its sysObjectID's enterprise number (1.3.6.1.4.1.<number>); "" for one any maker's box uses
ENTERPRISE_MAKERS = {"9": "Cisco", "29671": "Cisco Meraki", "25461": "Palo Alto", "14823": "Aruba", "47196": "Aruba",
                     "12356": "Fortinet", "2636": "Juniper", "3224": "Juniper", "30065": "Arista", "11": "HPE",
                     "25506": "HPE", "14988": "MikroTik", "41112": "Ubiquiti", "674": "Dell", "6027": "Dell",
                     "1916": "Extreme", "5624": "Extreme", "4526": "Netgear", "11863": "TP-Link", "6876": "VMware",
                     "311": "Microsoft", "2011": "Huawei", "8691": "Moxa", "6486": "Alcatel-Lucent", "3375": "F5",
                     "2620": "Check Point", "8741": "SonicWall", "1588": "Brocade", "171": "D-Link", "890": "Zyxel",
                     "6889": "Avaya", "7779": "Infoblox", "2604": "Sophos",
                     "8072": "", "2021": "", "12325": ""}  # Net-SNMP, UCD, bsnmpd: any Linux or BSD box (pfSense)
# Who makes a device, by a word in its maker's name, platform, description or MAC vendor (the first found wins)
MAKER_WORDS = [("meraki", "Cisco Meraki"), ("cisco", "Cisco"), ("palo alto", "Palo Alto"), ("pan-os", "Palo Alto"),
               ("aruba", "Aruba"), ("fortinet", "Fortinet"), ("fortigate", "Fortinet"), ("fortios", "Fortinet"),
               ("juniper", "Juniper"), ("junos", "Juniper"), ("arista", "Arista"), ("hewlett", "HPE"),
               ("procurve", "HPE"), (" hpe ", "HPE"), ("mikrotik", "MikroTik"), ("routeros", "MikroTik"),
               ("ubiquiti", "Ubiquiti"), ("unifi", "Ubiquiti"), ("edgeos", "Ubiquiti"), ("pfsense", "pfSense"),
               ("netgate", "Netgate"), (" dell ", "Dell"), ("extreme networks", "Extreme"), ("netgear", "Netgear"),
               ("tp-link", "TP-Link"), ("vmware", "VMware"), ("huawei", "Huawei"), ("sonicwall", "SonicWall"),
               ("check point", "Check Point"), ("brocade", "Brocade"), ("polycom", "Poly"),
               ("yealink", "Yealink"), ("axis comm", "Axis"), ("hikvision", "Hikvision"),
               ("microsoft", "Microsoft"), ("windows", "Microsoft"), (" apple ", "Apple"), ("lenovo", "Lenovo"),
               ("supermicro", "Supermicro"), ("xerox", "Xerox"), ("ricoh", "Ricoh"), ("lexmark", "Lexmark")]
# What a maker's registered name ends with that the map needn't say
MAKER_SUFFIXES = re.compile(r"[,.\s]+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|gmbh|ag|sa|bv|"
                            r"plc|systems|networks|technologies|technology|communications)\.?$", re.IGNORECASE)
# A platform that describes the software, not the model ("Cisco IOS Software, C2960 Software ..., Version ...")
NOT_A_MODEL = re.compile(r"\b(software|version|release|kernel|linux|copyright)\b|,", re.IGNORECASE)


def known_maker(text):
    """The maker a word in text names (MAKER_WORDS), or ""."""
    words = " " + re.sub(r"[^\w\-]+", " ", (text or "").lower()) + " "
    return next((maker for word, maker in MAKER_WORDS if word in words), "")


def short_maker(name):
    """A registered maker's name as the map says it: "Cisco Systems, Inc" -> "Cisco", "Acme Widgets Ltd." -> "Acme
    Widgets"."""
    name = (name or "").strip()
    found = known_maker(name)
    if found:
        return found
    while True:
        shorter = MAKER_SUFFIXES.sub("", name).strip(" ,.")
        if shorter == name or not shorter:
            return name
        name = shorter


def enterprise_maker(object_id):
    """The maker of a sysObjectID's enterprise number ("" for a box any maker uses), or None when it's one the map
    doesn't know."""
    prefix = "1.3.6.1.4.1."
    if not (object_id or "").startswith(prefix):
        return None
    return ENTERPRISE_MAKERS.get(object_id[len(prefix):].split(".")[0])


def device_maker(device):
    """Who makes a device: what its chassis says (ENTITY-MIB), its sysObjectID, a maker its platform or description
    names, or its MAC address's vendor ("" when none of them says)."""
    from ..oui import RANDOMIZED_VENDOR, vendor
    from .hardware import chassis
    for part in chassis(device.parts):
        if part.get("maker"):
            return short_maker(part["maker"])
    found = enterprise_maker(device.sys_object_id) or known_maker(device.platform) or known_maker(device.sys_descr)
    if found:
        return found
    registered = vendor(device.mac) if device.mac else ""
    return short_maker(registered) if registered and registered != RANDOMIZED_VENDOR else ""


def model_text(model, maker=""):
    """A model as the map says it, without its maker's name in front ("cisco WS-C2960" -> "WS-C2960")."""
    model = (model or "").strip()
    for name in {maker, maker.split()[0] if maker else "", known_maker(model)} - {""}:
        if model.lower().startswith(name.lower() + " "):
            model = model[len(name):].strip()
    return model


def model_counts(device, maker=""):
    """{model: how many} a device is: its chassis' (a stack's members'), else its platform when that's a model and
    not a description of its software ({} when not known)."""
    from .hardware import chassis
    counts = {}
    for part in chassis(device.parts):
        if part.get("model"):
            model = model_text(part["model"], maker)
            counts[model] = counts.get(model, 0) + 1
    if counts:
        return counts
    platform = model_text(device.platform, maker)
    return {} if not platform or NOT_A_MODEL.search(platform) or len(platform) > 40 else {platform: 1}


def model_label(counts):
    """A device's models as its box says them: "C9300-48P x2 + C9300-24T" for a stack."""
    return " + ".join(model if count == 1 else f"{model} x{count}" for model, count in counts.items())


def make_and_model(network_map):
    """Each device colored by who makes it (a color per maker, the most common first) with its make and model on its
    box, and how many devices and models each maker has."""
    overlay = Overlay(MAKE, "Make and model", fade=False)
    makers, kinds, models = {}, {}, {}
    for key, device in network_map.devices.items():
        makers[key] = device_maker(device)
        kinds[key] = model_counts(device, makers[key])
        models[key] = model_label(kinds[key])
    counts = {}
    for maker in makers.values():
        if maker:
            counts[maker] = counts.get(maker, 0) + 1
    ordered = sorted(counts, key=lambda maker: (-counts[maker], maker.lower()))
    styles = value_styles(ordered)
    for key, maker in makers.items():
        model = models[key]
        note = f"Make: {maker or NONE_TEXT}\nModel: {model or NONE_TEXT}"
        color, pattern = styles.get(maker, (OTHER, PLAIN))
        overlay.devices[key] = Mark(color, note, pattern=pattern,
                                    label=" ".join(part for part in (maker, model) if part) or NONE_TEXT)
    for maker in ordered:
        made = {model for key, value in makers.items() if value == maker for model in kinds[key]}
        overlay.legend.append(legend_entry(styles[maker], f"{maker} ({counts[maker]}"
                                           + (f", {count_text(len(made), 'model')})" if made else ")")))
    unknown = sum(1 for maker in makers.values() if not maker)
    if unknown:
        overlay.legend.append((OTHER, f"{NONE_TEXT} ({unknown})"))
    distinct = {model for found in kinds.values() for model in found}
    overlay.summary = ([count_text(len(counts), "maker"), count_text(len(distinct), "model"),
                        f"across {count_text(len(makers), 'device')}"] if counts or distinct
                       else ["not known for any device (read over SNMP)"])
    return overlay


# ----------------------------------------------------------------- Err-disabled ports

def errdisabled_ports(network_map, now=None):
    """The switches with err-disabled ports in red (how many on their box) and the links on those ports dashed red;
    switches read that have none green, and switches whose SNMP can't say gray; the rest fades."""
    overlay = Overlay(ERRDISABLED, "Err-disabled ports")
    devices = network_map.devices
    items = errdisable.map_ports(network_map)
    by_device = {}
    for item in items:
        by_device.setdefault(item.device, []).append(item)
    for key, mine in by_device.items():
        device = devices[key]
        notes = [errdisable.port_text(device, item.port, device.port_status.get(item.port, {}), now)
                 + (f", linked to {item.linked_to}" if item.linked_to else "") for item in mine]
        overlay.devices[key] = Mark("error", "\n".join(notes), label=f"{count_text(len(mine), 'port')} err-disabled")
    unknown = 0
    for key, device in devices.items():
        if key in by_device or device.kind != SWITCH or device.source != "snmp":
            continue
        if device.errdisable:
            overlay.devices[key] = Mark("success", "No err-disabled ports when last read")
        else:
            unknown += 1
            overlay.devices[key] = Mark("muted", "Its SNMP can't say which ports are err-disabled (no "
                                                 "CISCO-ERR-DISABLE-MIB): right-click > Check Err-disabled Ports "
                                                 "over SSH")
    for link in network_map.links:
        ends = errdisable.link_ends(network_map, link)
        if ends:
            overlay.links[id(link)] = Mark("error", "\n".join(
                f"{devices[key].label} {errdisable.port_text(devices[key], port, entry, now)}"
                for key, port, entry in ends), DASH, 3)
    causes = {}
    for item in items:
        causes[item.cause or "cause not known"] = causes.get(item.cause or "cause not known", 0) + 1
    if items:
        overlay.summary = [f"{count_text(len(items), 'port')} err-disabled on {count_text(len(by_device), 'switch')}"
                           .replace("switchs", "switches"),
                           ", ".join(f"{number} {cause}" for cause, number in sorted(causes.items(),
                                                                                     key=lambda item: -item[1]))]
    else:
        overlay.summary = ["no err-disabled ports"]
    if unknown:
        overlay.summary.append(f"{unknown} switch{'' if unknown == 1 else 'es'} can't say over SNMP (gray)")
    overlay.tone = "error" if items else ""
    overlay.legend = [("error", "err-disabled ports (dashed: links on them)"), ("success", "none err-disabled"),
                      ("muted", "can't say over SNMP: check over SSH")]
    return overlay


# ----------------------------------------------------------------- What a menu offers

def build(network_map, kind, argument=None, rates=None, monitoring=False):
    """The overlay of a kind for the map, or None if it can't be made (a VRF or device no longer there, a subnet
    that isn't one). argument: the device key, or the Link.keys of the links, for IMPACT; the VRF, the subnet, or the
    attribute; for STP (VLAN, {device key: StpView}, [keys that didn't answer]); for HEALTH ({device key:
    health.Reading}, what to say when there are none). rates and monitoring: UTIL's."""
    if network_map is None:
        return None
    try:
        if kind == SPEED:
            return link_speed(network_map)
        if kind == VPNS:
            return vpn_tunnels(network_map, argument or [])
        if kind == SOFTWARE:
            return software_targets(network_map, argument or [])
        if kind == WIRELESS:
            return wireless(network_map)
        if kind == MAKE:
            return make_and_model(network_map)
        if kind == ERRDISABLED:
            return errdisabled_ports(network_map)
        if kind == NOT_IN_IPAM:
            return not_in_ipam(network_map, argument)
        if kind == HEALTH:
            readings, note = argument if isinstance(argument, tuple) else (argument or {}, "")
            return hardware_health(network_map, readings, note)
        if kind == STP:
            vlan, views, unread = argument
            return spanning_tree(network_map, vlan, views, unread)
        if kind == UTIL:
            return utilization(network_map, rates or {}, monitoring)
        if kind == IMPACT:
            if isinstance(argument, str):
                return impact(network_map, device=argument) if argument in network_map.devices else None
            wanted = set(argument or [])
            links = [link for link in network_map.links if link.key in wanted]
            return impact(network_map, links=links) if links else None
        if kind == SPOF:
            return spof(network_map)
        if kind == TRUNKS:
            return trunk_problems(network_map)
        if kind == VRF:
            return vrf(network_map, argument) if argument in map_vrfs(network_map) else None
        if kind == SUBNET:
            return subnet(network_map, argument)
        if kind == COLOR:
            return color_by(network_map, argument) if argument in COLOR_NAMES else None
    except ValueError:
        return None
    return None

