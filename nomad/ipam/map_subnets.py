"""The subnets a network map has that its IPAM network doesn't, as they'd be added: a suggested name (the VLAN's
name, or the device and port they're on: "r1 Gi0/0 - r2 Gi0/0" for a link), a gateway (the one address the map has
in a LAN or routed subnet; none for a link, tunnel or loopback, or when several devices have one, as with HSRP),
the role worked out from the map, and the VLAN to link it to on the VLANs page (the VLAN the map has it in, in the
network's VLAN domain).

Single addresses (a loopback's /32) aren't offered: they belong in a loopback subnet holding them. A subnet that
would hold subnets IPAM already has is offered unticked, with why (the map's mask may be wrong, or IPAM's plan).

And how each device on the map stands with IPAM, for the map's Not in IPAM overlay and the count on its bar. Those
go by quick_missing, which only compares the map's interface subnets with IPAM's (no Subnet Placement analysis, which
is too slow to run on each redraw of a large map).
"""
import ipaddress
from dataclasses import dataclass, field

from .map_compare import DEVICE, short_name
from .reconcile import MAC_DIFFERS, NOT_RECORDED
from .roles import POINT_TO_POINT, ROLE_NAMES, ROUTED, VLAN, single_address

# How a device stands with its map's IPAM network (Not in IPAM overlay)
IN_IPAM, SOME_MISSING, SUBNET_MISSING, NOT_JUDGED = "in", "some", "subnet", "none"


@dataclass
class NewSubnet:
    cidr: str
    role: str  # roles.VLAN, POINT_TO_POINT... (what the map shows)
    name: str
    gateway: str = ""
    where: str = ""  # "sw1 Vlan50, sw2 Vlan50"
    devices: list = field(default_factory=list)  # The map's device keys with an address in it
    vlan: int = 0  # The VLAN the map has it in, or 0
    # The VLANs page's VLAN to link it to: (domain id, VLAN, its name, whether it's to be made), or None
    link: tuple = None
    link_text: str = ""  # "VLAN 50 USERS (Lab switches)" or "New VLAN 50 in Lab switches"
    problem: str = ""  # Why it isn't ticked at first ("" when it is)

    @property
    def network(self):
        return ipaddress.ip_network(self.cidr)

    @property
    def role_name(self):
        return ROLE_NAMES.get(self.role, self.role)


def missing_rows(facts):
    """Subnet Placement's rows (integration.Facts) of the subnets the map has and IPAM doesn't, each CIDR once."""
    if facts is None:
        return []
    found = {}
    for row in facts.rows:
        if row.found is not None and row.subnet is None and row.pool is None:
            found.setdefault(row.cidr, []).append(row)
    return list(found.values())


def lone_loopbacks(facts):
    """The single addresses (a loopback's /32) on the map no IPAM subnet holds: [cidr]."""
    return [rows[0].cidr for rows in missing_rows(facts) if single_address(rows[0].network)]


def vlan_names(network_map, number):
    """The names the map's switches give a VLAN, most common first."""
    names = {}
    for device in network_map.devices.values():
        for vlan, name in device.vlans or []:
            if vlan == number and name:
                names[name] = names.get(name, 0) + 1
    return sorted(names, key=lambda name: -names[name])


def suggest_link(number, name, domains, vlan_store):
    """(link, text) for a VLAN subnet: the network's domain's VLAN with that number, else that VLAN made in the
    network's only domain, else (None, "")."""
    for domain in domains:
        vlan = vlan_store.vlan(domain.id, number)
        if vlan is not None:
            return (domain.id, number, vlan.name, False), f"VLAN {number} {vlan.name} ({domain.name})".replace("  ", " ")
    if len(domains) == 1:
        domain = domains[0]
        return (domain.id, number, name, True), f"New VLAN {number} {name} in {domain.name}".replace("  ", " ")
    return None, ""


def missing_subnets(facts, network_map, ipam_subnets=(), vlan_store=None, network_id=""):
    """[NewSubnet] for the subnets the map has that IPAM doesn't (not single addresses), by address.

    ipam_subnets: the network's IPAM Subnets (to find ones a new subnet would hold); vlan_store: the VLANs page's,
    to suggest the VLAN to link each to (in the domains of network_id)."""
    domains = [domain for domain in vlan_store.domains() if domain.network_id == network_id] \
        if vlan_store is not None else []
    blocks = [ipaddress.ip_network(subnet.cidr) for subnet in ipam_subnets]
    found = []
    for rows in missing_rows(facts):
        row = rows[0]
        network = row.network
        if single_address(network):
            continue
        places = [place for item in rows for place in item.places]
        role = row.role.role if row.role is not None else ""
        labels = {}
        for place in places:
            device = network_map.devices.get(place.device)
            labels.setdefault(place.device, short_name(device.label) if device is not None else place.device)
        ends = [f"{labels[place.device]} {place.port}" for place in places]
        item = NewSubnet(row.cidr, role, ends[0] if ends else "", where=", ".join(ends[:4]) + (
            f" and {len(ends) - 4} more" if len(ends) > 4 else ""), devices=list(labels))
        numbers = sorted({place.vlan for place in places if place.vlan})
        if role == VLAN and len(numbers) == 1:
            item.vlan = numbers[0]
            names = vlan_names(network_map, item.vlan)
            item.name = names[0] if names else f"VLAN {item.vlan}"
            if not any(item_row.planned for item_row in rows) and vlan_store is not None:
                item.link, item.link_text = suggest_link(item.vlan, names[0] if names else "", domains, vlan_store)
        elif role == POINT_TO_POINT and len(ends) == 2:
            item.name = " - ".join(ends)
        if role in (VLAN, ROUTED):
            addresses = sorted({place.address for place in places})
            if len(addresses) == 1:  # Several: an HSRP or VRRP pair, whose shared address the map doesn't know
                item.gateway = addresses[0]
        inner = [block for block in blocks if block != network and block.version == network.version
                 and block.subnet_of(network)]
        if inner:
            item.problem = (f"IPAM has {', '.join(str(block) for block in inner[:3])}"
                            + (f" and {len(inner) - 3} more" if len(inner) > 3 else "") + " inside it: is the "
                            "mask on the map right?")
        found.append(item)
    return sorted(found, key=lambda item: (item.network.version, item.network))


def add_subnet(store, network_id, item, name, gateway, vlan_store=None):
    """Add a NewSubnet to IPAM as named, and link it to its VLAN (making the VLAN if it's new). The subnet's role
    is left automatic: it's worked out from the map as before. Returns (Subnet, problem with the VLAN or "")."""
    from .store import IpamError
    from .vlans import ACTIVE
    subnet = store.add_subnet(network_id, item.cidr, name, gateway, loopbacks=False)
    if item.link is None or vlan_store is None:
        return subnet, ""
    domain_id, number, vlan_name, new = item.link
    try:
        vlan = vlan_store.vlan(domain_id, number)
        if vlan is None:
            vlan_store.set_vlan(domain_id, number, vlan_name, ACTIVE, [item.cidr])
        elif item.cidr not in vlan.subnets:
            vlan_store.set_vlan(domain_id, number, vlan.name, vlan.status, vlan.subnets + [item.cidr],
                                vlan.description, vlan.fields)
    except IpamError as error:
        return subnet, f"{item.cidr} was added, but not linked to VLAN {number}: {error}"
    return subnet, ""


def quick_missing(network_map, ipam_subnets):
    """[ip_network] of the subnets on the map's interfaces IPAM doesn't have (single addresses left out), quickly:
    no routes or VLANs looked at."""
    from ..netmap.placement import places
    have = {subnet.cidr for subnet in ipam_subnets}
    found = set()
    for _, cidr in places(network_map):
        network = ipaddress.ip_network(cidr)
        if cidr not in have and not single_address(network):
            found.add(network)
    return sorted(found, key=lambda network: (network.version, network))


def device_states(addresses, missing):
    """{device key: (state, how many of its addresses IPAM lacks, [why, for each])} for the map's devices with
    addresses: SUBNET_MISSING when one is in a subnet IPAM lacks, else SOME_MISSING when IPAM lacks one (or has it
    with another MAC), else IN_IPAM, or NOT_JUDGED when none is in the network's subnets.

    addresses: map_compare.compare_map's (judged against the network); missing: quick_missing's."""
    blocks = list(missing)
    mine = {}
    for item in addresses:
        if item.kind == DEVICE:
            mine.setdefault(item.device, []).append(item)
    states = {}
    for key, items in mine.items():
        outside = [item for item in items if item.finding is None and
                   any(ipaddress.ip_address(item.ip) in block for block in blocks)]
        lacking = [item for item in items if item.finding is not None and
                   item.finding.state in (NOT_RECORDED, MAC_DIFFERS)]
        notes = [f"{item.ip} ({item.where}): its subnet isn't in IPAM" for item in outside] +             [f"{item.ip} ({item.where}): {item.finding.text}" for item in lacking]
        state = SUBNET_MISSING if outside else SOME_MISSING if lacking else             IN_IPAM if any(item.finding is not None for item in items) else NOT_JUDGED
        states[key] = (state, len(outside) + len(lacking), notes)
    return states


def counts(addresses, missing):
    """(device addresses IPAM lacks in its subnets, subnets it lacks), for the map's bar."""
    lacking = sum(1 for item in addresses if item.kind == DEVICE and item.finding is not None
                  and item.finding.state == NOT_RECORDED)
    return lacking, len(missing)

