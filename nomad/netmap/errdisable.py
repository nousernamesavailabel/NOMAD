"""Err-disabled ports: switch ports a Cisco switch shut down itself because something went wrong on them (BPDU guard
saw a switch on an edge port, port security saw a MAC it doesn't allow, the link flapped...).

An err-disabled port is up as far as its configuration goes (ifAdminStatus up) but down (ifOperStatus down), so IF-MIB
alone can't tell it from a port with nothing plugged in. Three ways to know:
- CISCO-ERR-DISABLE-MIB (Catalyst IOS and IOS-XE): cErrDisableIfStatusTable has a row for each err-disabled port, with
  the cause and how long until auto-recovery brings it back. Read by every crawl of a Cisco device.
- At the switch's command line: show interfaces status err-disabled, and show errdisable recovery (IOL and other
  images without the MIB).
- Its syslog: %PM-4-ERR_DISABLE names the cause and the port. The Map Watcher marks the port from it on a switch
  whose SNMP doesn't say.

A port that's err-disabled has its Device.port_status entry's "oper" set to ERR_DISABLED, with "cause", when it was first
seen so ("since"), how it was found ("by": snmp, ssh or syslog), and while auto-recovery is on, "recover_in" seconds
counted from "at" (when it was read). Device.errdisable says what its switch can tell: {"mib": True} when it answers the
MIB (with "interval", the auto-recovery seconds, and "recovery", the causes auto-recovery is on for), {"ssh": when}
after reading it at the command line.

Qt-free: NOMAD, the Map Watcher service and the dashboard all use it.
"""
import datetime
import re
from dataclasses import dataclass, field

from .model import port_key, port_sort_key, short_port

ERR_DISABLED = "err-disabled"
# CISCO-ERR-DISABLE-MIB (ciscoMgmt 548)
ERRDISABLE_MIB = "1.3.6.1.4.1.9.9.548"
RECOVERY_INTERVAL = "1.3.6.1.4.1.9.9.548.1.1.1.0"  # cErrDisableRecoveryInterval (seconds)
FEATURE_RECOVERY = "1.3.6.1.4.1.9.9.548.1.2.1.1.4"  # cErrDisableFeatureRecoveryEnable, by cause (TruthValue)
STATUS_CAUSE = "1.3.6.1.4.1.9.9.548.1.3.1.1.2"  # cErrDisableIfStatusCause, by ifIndex.vlan (0: the whole port)
STATUS_RECOVER = "1.3.6.1.4.1.9.9.548.1.3.1.1.3"  # cErrDisableIfStatusTimeToRecover (seconds)
TRAP_EVENT = (1, 3, 6, 1, 4, 1, 9, 9, 548, 0, 1, 1)  # cErrDisableInterfaceEvent (deprecated)
TRAP_EVENT_REV1 = (1, 3, 6, 1, 4, 1, 9, 9, 548, 0, 2)  # cErrDisableInterfaceEventRev1
TRAPS = (TRAP_EVENT, TRAP_EVENT_REV1)
CISCO = "1.3.6.1.4.1.9."
TRUE = 1
# CErrDisableFeatureID -> the name IOS gives the cause (show interfaces status err-disabled, errdisable recovery cause)
CAUSES = {1: "udld", 2: "bpduguard", 3: "channel-misconfig", 4: "pagp-flap", 5: "dtp-flap", 6: "link-flap",
          7: "l2ptguard", 8: "security-violation", 9: "psecure-violation", 10: "gbic-invalid", 11: "dhcp-rate-limit",
          12: "unicast-flood", 13: "vmps", 14: "storm-control", 15: "inline-power", 16: "arp-inspection",
          17: "loopback", 18: "psp", 19: "mac-limit", 20: "link-monitor-failure", 21: "oam-remote-failure",
          22: "dot1ad-incomp-etype", 23: "dot1ad-incomp-tunnel", 24: "sfp-config-mismatch", 25: "community-limit",
          26: "invalid-policy", 27: "lsgroup", 28: "ekey", 29: "port-mode-failure", 30: "pppoe-ia-rate-limit",
          31: "oam-remote-critical-event", 32: "oam-remote-dying-gasp", 33: "oam-remote-link-fault", 34: "mvrp",
          35: "transceiver-incomp", 36: "other", 37: "port-reinit-limit", 47: "udld-unidirectional",
          48: "udld-tx-rx-loop", 49: "udld-neighbor-mismatch", 50: "udld-empty-echo", 51: "udld-aggressive",
          52: "excessive-port-interrupts", 53: "channel-err-disabled", 58: "ip-conflict", 62: "loop-detect"}
# What each cause usually means, and whether recovering it is likely to stick
CAUSE_NOTES = {
    "bpduguard": "BPDU guard saw spanning-tree BPDUs on this edge port: a switch (or something bridging) is plugged "
                 "into it, or there's a loop. It shuts again straight away unless that's been unplugged.",
    "psecure-violation": "Port security saw a MAC address it doesn't allow, or more than it allows. It shuts again "
                         "unless that device is moved off it, or its sticky MAC addresses are cleared.",
    "security-violation": "802.1X saw a second device it didn't authenticate. It shuts again while that device is "
                          "still there.",
    "link-flap": "The link went down and up too often: check the cable, the patch panel, the SFP and the far end's "
                 "network card.",
    "udld": "UDLD saw traffic going one way only: usually a fiber pair swapped or broken, or a bad SFP.",
    "loopback": "The port saw its own keepalives come back: a loop through a hub, an unmanaged switch or the far "
                "end.",
    "loop-detect": "The switch saw a loop through this port. It shuts again while the loop is there.",
    "channel-misconfig": "The port-channel's two ends are set up differently (EtherChannel guard): check both ends' "
                         "channel-group mode and members.",
    "storm-control": "More broadcast or multicast traffic than storm control allows: something is flooding, often a "
                     "loop.",
    "dhcp-rate-limit": "More DHCP packets than DHCP snooping's limit: a rogue DHCP server or a flood (or the limit is "
                       "too low).",
    "arp-inspection": "More ARP packets than dynamic ARP inspection's limit: an ARP flood or spoofing (or the limit is "
                      "too low).",
    "inline-power": "A PoE fault: the powered device drew too much or shorted.",
    "gbic-invalid": "The SFP isn't one the switch accepts (or it's faulty).",
    "sfp-config-mismatch": "The SFP doesn't match how the port is set up (its speed or type).",
    "pagp-flap": "PAgP negotiation kept flapping on this port-channel member.",
    "dtp-flap": "Trunk negotiation (DTP) kept flapping: check both ends' switchport mode.",
    "l2ptguard": "Layer 2 protocol tunneling saw more protocol packets than its limit.",
    "mac-limit": "More MAC addresses than the port's limit.",
}
STICKY_CAUSES = ("psecure-violation",)  # Recovering can clear the sticky MAC addresses too
SHUTS_AGAIN = ("bpduguard", "loopback", "loop-detect", "security-violation")  # Unless what caused it is gone
# Syslog: "%PM-4-ERR_DISABLE: bpduguard error detected on Gi1/0/3, putting Gi1/0/3 in err-disable state"
SYSLOG_DISABLED = re.compile(r"%PM-\d-ERR_DISABLE:\s*(\S+) error detected on ([^,\s]+)", re.IGNORECASE)
SYSLOG_RECOVER = re.compile(r"%PM-\d-ERR_RECOVER:.*?err-disable state on ([^,\s]+)", re.IGNORECASE)
# show interfaces status: the Status column's words (the Name column before it may have spaces in it)
STATUS_WORDS = {"connected", "notconnect", ERR_DISABLED, "disabled", "inactive", "monitoring", "suspended",
                "sfpabsent", "xcvrabsent", "faulty", "notpresent", "nosfp"}
SSH_COMMANDS = ("show interfaces status err-disabled", "show errdisable recovery")
RECOVERED, NO_LINK, AGAIN, STILL, GONE = "up", "no link", "again", "still", "gone"
RESULT_TEXT = {RECOVERED: "Up: recovered", NO_LINK: "Recovered, but nothing's linked (down)",
               AGAIN: "Err-disabled again", STILL: "Still err-disabled", GONE: "Not err-disabled any more"}


def now_text(now=None):
    return (now or datetime.datetime.now()).isoformat(timespec="seconds")


def is_cisco(object_id):
    return (object_id or "").startswith(CISCO) or (object_id or "") == CISCO[:-1]


def cause_name(number):
    """The IOS name of a CErrDisableFeatureID."""
    return CAUSES.get(number, f"cause {number}")


def cause_note(cause):
    return CAUSE_NOTES.get((cause or "").lower(), "")


def shuts_again(cause):
    return (cause or "").lower() in SHUTS_AGAIN


# --------------------------------------------------------------------- Reading it

def parse_status(cause_rows, recover_rows=()):
    """{ifIndex: {"cause", "recover_in" (seconds, when auto-recovery is on)}} from walks of cErrDisableIfStatusCause and
    TimeToRecover ([(oid tuple, Value)]). A port err-disabled in only some VLANs (per-VLAN errdisable) has "vlans"."""
    cause_root, recover_root = _oid(STATUS_CAUSE), _oid(STATUS_RECOVER)
    found = {}
    for oid, value in cause_rows:
        index = tuple(oid[len(cause_root):]) if tuple(oid[:len(cause_root)]) == cause_root else ()
        if len(index) != 2 or not isinstance(value.value, int):
            continue
        if_index, vlan = index
        entry = found.setdefault(if_index, {"cause": cause_name(value.value)})
        if vlan:
            entry.setdefault("vlans", []).append(vlan)
    for oid, value in recover_rows:
        index = tuple(oid[len(recover_root):]) if tuple(oid[:len(recover_root)]) == recover_root else ()
        if len(index) != 2 or index[0] not in found or not isinstance(value.value, int) or value.value <= 0:
            continue
        found[index[0]]["recover_in"] = value.value
    return found


def parse_recovery(feature_rows, interval_value=None):
    """Device.errdisable for a switch that answers the MIB, from a walk of cErrDisableFeatureRecoveryEnable and the
    value of cErrDisableRecoveryInterval (or None)."""
    root = _oid(FEATURE_RECOVERY)
    causes = []
    for oid, value in feature_rows:
        index = tuple(oid[len(root):]) if tuple(oid[:len(root)]) == root else ()
        if len(index) == 1 and value.value == TRUE:
            causes.append(cause_name(index[0]))
    setup = {"mib": True, "recovery": sorted(causes)}
    if isinstance(interval_value, int) and interval_value > 0:
        setup["interval"] = interval_value
    return setup


def mark_ports(port_status, found, at):
    """Mark the err-disabled ports (parse_status's, by ifIndex) in a DeviceTables.port_status (by ifIndex)."""
    for if_index, info in found.items():
        entry = port_status.setdefault(if_index, {})
        entry["oper"] = ERR_DISABLED
        entry.update(errdisabled_entry(info.get("cause", ""), "snmp", at, info.get("recover_in")))
        if info.get("vlans"):
            entry["vlans"] = list(info["vlans"])


def errdisabled_entry(cause, by, at, recover_in=None):
    entry = {"cause": cause or "", "by": by, "at": at, "since": at}
    if recover_in:
        entry["recover_in"] = int(recover_in)
    return entry


def parse_show_status(text):
    """{port (short name): (status, reason)} from show interfaces status (err-disabled or not): status is the Status
    column's word (connected, notconnect, err-disabled...), reason the Reason column (err-disabled ports)."""
    found = {}
    for line in (text or "").splitlines():
        words = line.split()
        if len(words) < 2 or words[0].lower() in ("port", "----"):
            continue
        place = next((index for index, word in enumerate(words[1:], 1) if word.lower() in STATUS_WORDS), None)
        if place is None or not re.match(r"^[A-Za-z][A-Za-z-]*\d", words[0]):
            continue
        status = words[place].lower()
        reason = words[place + 1] if status == ERR_DISABLED and place + 1 < len(words) else ""
        if reason and re.match(r"^(\d+|trunk|routed|a-|auto|full|half)", reason, re.IGNORECASE):
            reason = ""  # (show interfaces status's Vlan column, when it isn't the err-disabled listing)
        found[short_port(words[0])] = (status, reason)
    return found


def parse_show_recovery(text):
    """From show errdisable recovery: (the interval in seconds or None, [causes auto-recovery is on for],
    {port: seconds left})."""
    interval, causes, left = None, [], {}
    for line in (text or "").splitlines():
        match = re.search(r"Timer interval:\s*(\d+)", line, re.IGNORECASE)
        if match:
            interval = int(match.group(1))
            continue
        match = re.match(r"^\s*([a-z][\w-]*)\b.*?\s(Enabled|Disabled)\s*$", line, re.IGNORECASE)
        if match:
            if match.group(2).lower() == "enabled":
                causes.append(match.group(1).lower())
            continue
        match = re.match(r"^\s*([A-Za-z][A-Za-z-]*\d\S*)\s+(\S+)\s+(\d+)\s*$", line)
        if match:
            left[short_port(match.group(1))] = int(match.group(3))
    return interval, sorted(causes), left


def apply_ssh(device, status_text, recovery_text="", now=None):
    """Put what show interfaces status err-disabled (and show errdisable recovery) said on a device: the ports it
    lists are err-disabled, ones marked before that it doesn't list aren't any more. Returns [(port, what changed)]:
    "now" (newly err-disabled) or "cleared"."""
    at = now_text(now)
    listed = {port: reason for port, (status, reason) in parse_show_status(status_text).items()
              if status == ERR_DISABLED}
    interval, causes, left = parse_show_recovery(recovery_text)
    changes = []
    status = dict(device.port_status)
    for port, entry in list(status.items()):
        if entry.get("oper") == ERR_DISABLED and not any(port_key(port) == port_key(other) for other in listed):
            status[port] = {name: value for name, value in entry.items() if name not in ERR_FIELDS}
            status[port]["oper"] = "down"
            changes.append((port, "cleared"))
    for port, reason in listed.items():
        name = next((known for known in status if port_key(known) == port_key(port)), port)
        before = status.get(name, {})
        entry = {name_: value for name_, value in before.items() if name_ not in ERR_FIELDS}
        entry["oper"] = ERR_DISABLED
        entry.update(errdisabled_entry(reason.lower(), "ssh", at, left.get(port)))
        if before.get("oper") == ERR_DISABLED:
            entry["since"] = before.get("since", at)
        else:
            changes.append((name, "now"))
        status[name] = entry
    device.port_status = dict(sorted(status.items(), key=lambda item: port_sort_key(item[0])))
    setup = dict(device.errdisable or {})
    setup["ssh"] = at
    if interval:
        setup["interval"] = interval
    if recovery_text:
        setup["recovery"] = causes
    device.errdisable = setup
    return changes


ERR_FIELDS = ("cause", "by", "at", "since", "recover_in", "vlans")


# --------------------------------------------------------------------- Keeping it over reads

def carry(device, old, now=None):
    """After a device was read again (device, with old its Device from before, or None): a port still err-disabled
    keeps when it was first seen so; and on a switch whose SNMP can't say (no MIB), a port marked from its command
    line or syslog stays marked while it's still down."""
    if old is None or not old.port_status:
        return
    mib = bool((device.errdisable or {}).get("mib"))
    if not mib and old.errdisable and not device.errdisable:
        device.errdisable = dict(old.errdisable)  # What its command line said of auto-recovery
    for port, before in old.port_status.items():
        if before.get("oper") != ERR_DISABLED:
            continue
        name = next((known for known in device.port_status if port_key(known) == port_key(port)), None)
        if name is None:
            continue  # Shut down now, or not read
        entry = device.port_status[name]
        if entry.get("oper") == ERR_DISABLED:
            if before.get("since"):
                entry["since"] = min(before["since"], entry.get("since") or before["since"])
            if not entry.get("cause") and before.get("cause"):
                entry["cause"] = before["cause"]
        elif not mib and entry.get("oper") not in ("up", "dormant"):
            device.port_status[name] = dict(entry, **{key: value for key, value in before.items()
                                                      if key in ERR_FIELDS}, oper=ERR_DISABLED)


def apply_events(network_map, events, find_device):
    """Syslog's err-disabled messages ([(sender address, port, cause, ISO time)]) put on the map's switches whose SNMP
    can't say (no MIB): find_device(map, address) gives the device's key. Returns [(device key, port, cause)] marked."""
    marked = []
    for address, port, cause, when in events:
        key = find_device(network_map, address)
        device = network_map.devices.get(key) if key is not None else None
        if device is None or (device.errdisable or {}).get("mib"):
            continue  # Its own read says (the message has it read again)
        name = next((known for known in device.port_status if port_key(known) == port_key(port)), short_port(port))
        before = device.port_status.get(name, {})
        if before.get("oper") == ERR_DISABLED:
            continue
        entry = {key_: value for key_, value in before.items() if key_ not in ERR_FIELDS}
        entry["oper"] = ERR_DISABLED
        entry.update(errdisabled_entry(cause, "syslog", when))
        device.port_status = dict(sorted({**device.port_status, name: entry}.items(),
                                         key=lambda item: port_sort_key(item[0])))
        marked.append((key, name, cause))
    return marked


def syslog_event(text):
    """(port, cause) from a %PM-4-ERR_DISABLE message, or None."""
    match = SYSLOG_DISABLED.search(text or "")
    if match:
        return short_port(match.group(2)), match.group(1).lower()
    return None


# --------------------------------------------------------------------- What's err-disabled

@dataclass
class ErrPort:
    """An err-disabled port on a map."""
    device: str  # Its switch's key
    port: str
    cause: str = ""
    since: str = ""  # When it was first seen err-disabled (ISO time)
    by: str = ""  # How it was found: snmp, ssh, syslog
    recover_at: object = None  # When auto-recovery brings it back (datetime), if it's on
    vlans: list = field(default_factory=list)
    linked_to: str = ""  # "SW4 Gi1/0/48": the far end of a link on it
    hosts: list = field(default_factory=list)  # Hosts last seen on it (names, addresses or MACs)


def is_errdisabled(device, port):
    return bool(device is not None and port and errdisabled_entry_of(device, port))


def errdisabled_entry_of(device, port):
    """A device's port_status entry for a port, if it's err-disabled, else None."""
    if device is None or not device.port_status or not port:
        return None
    entry = device.port_status.get(port)
    if entry is None:
        wanted = port_key(port)
        entry = next((value for name, value in device.port_status.items() if port_key(name) == wanted), None)
    return entry if entry is not None and entry.get("oper") == ERR_DISABLED else None


def ports_of(device):
    """[(port, its port_status entry)] of a device's err-disabled ports, in port order."""
    if device is None:
        return []
    return [(port, entry) for port, entry in device.port_status.items() if entry.get("oper") == ERR_DISABLED]


def count(device):
    return len(ports_of(device))


def recover_at(entry):
    """When auto-recovery brings a port back (datetime), or None."""
    if not entry.get("recover_in") or not entry.get("at"):
        return None
    try:
        return datetime.datetime.fromisoformat(entry["at"]) + datetime.timedelta(seconds=int(entry["recover_in"]))
    except (TypeError, ValueError):
        return None


def map_ports(network_map):
    """Every err-disabled port on a map, as ErrPorts, by switch name and port."""
    found = []
    devices = network_map.devices
    for key, device in devices.items():
        mine = ports_of(device)
        if not mine:
            continue
        hosts = network_map.hosts_by_port(key)
        for port, entry in mine:
            item = ErrPort(key, port, entry.get("cause", ""), entry.get("since", ""), entry.get("by", ""),
                           recover_at(entry), list(entry.get("vlans", [])))
            for link in network_map.links_of(key):
                if port_key(link.port_on(key)) == port_key(port) and link.other(key) in devices:
                    other = link.other(key)
                    item.linked_to = f"{devices[other].label} {link.port_on(other)}".strip()
                    break
            on_port = next((items for name, items in hosts.items() if port_key(name) == port_key(port)), [])
            item.hosts = [host.name or host.ip or host.mac for host in on_port]
            found.append(item)
    found.sort(key=lambda item: (devices[item.device].label.lower(), port_sort_key(item.port)))
    return found


def link_ends(network_map, link):
    """[(device key, port, entry)] for the ends of a link whose port is err-disabled."""
    ends = []
    for key, port in ((link.a, link.a_port), (link.b, link.b_port)):
        entry = errdisabled_entry_of(network_map.devices.get(key), port)
        if entry is not None:
            ends.append((key, port, entry))
    return ends


def snapshot(network_map):
    """{(device key, port key): (port, cause)} of the err-disabled ports, for changes()."""
    return {(key, port_key(port)): (port, entry.get("cause", ""))
            for key, device in network_map.devices.items() for port, entry in ports_of(device)}


def changes(network_map, before, after=None):
    """Lines for a log of what became err-disabled, and what isn't any more, since snapshot() gave before."""
    after = snapshot(network_map) if after is None else after
    lines = []
    devices = network_map.devices
    for ref in sorted(set(after) - set(before), key=lambda ref: (ref[0], port_sort_key(ref[1]))):
        port, cause = after[ref]
        label = devices[ref[0]].label if ref[0] in devices else ref[0]
        lines.append(f"Port err-disabled: {label} {port}" + (f" ({cause})" if cause else ""))
    for ref in sorted(set(before) - set(after), key=lambda ref: (ref[0], port_sort_key(ref[1]))):
        if ref[0] not in devices:
            continue
        port, cause = before[ref]
        state = state_word(devices[ref[0]], port)
        lines.append(f"Port no longer err-disabled: {devices[ref[0]].label} {port}"
                     + (f" ({cause})" if cause else "") + (f", now {state}" if state else ""))
    return lines


def state_word(device, port):
    entry = device.port_status.get(port) or next(
        (value for name, value in device.port_status.items() if port_key(name) == port_key(port)), None)
    if entry is None:
        return "shut down" if device.port_status else ""
    return entry.get("oper", "")


def since_text(since, now=None):
    """"12 min ago", "3 h ago", "2 d 4 h ago" from an ISO time."""
    try:
        then = datetime.datetime.fromisoformat(since)
    except (TypeError, ValueError):
        return ""
    seconds = max(0, int(((now or datetime.datetime.now()) - then).total_seconds()))
    if seconds < 60:
        return "just now"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min ago"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} h {minutes} min ago" if minutes else f"{hours} h ago"
    days, hours = divmod(hours, 24)
    return f"{days} d {hours} h ago" if hours else f"{days} d ago"


def recovery_text(device, entry, now=None):
    """What auto-recovery will do for an err-disabled port, in a few words."""
    when = recover_at(entry)
    if when is not None:
        left = int((when - (now or datetime.datetime.now())).total_seconds())
        return f"in {left // 60} min {left % 60} s" if left > 0 else "due now"
    setup = device.errdisable or {}
    cause = (entry.get("cause") or "").lower()
    if "recovery" in setup:
        if cause and cause in setup["recovery"]:
            return f"on, every {setup.get('interval', 300)} s"
        return "off"
    return ""


def port_text(device, port, entry, now=None):
    """"Gi1/0/3 err-disabled (bpduguard), 12 min ago, auto-recovery off": for tooltips and the details."""
    parts = [f"{port} err-disabled" + (f" ({entry['cause']})" if entry.get("cause") else "")]
    if entry.get("since"):
        parts.append(since_text(entry["since"], now))
    recovery = recovery_text(device, entry, now)
    if recovery:
        parts.append(f"auto-recovery {recovery}")
    return ", ".join(parts)


def details_rows(network_map, key, now=None):
    """[(port, what to say)] for a device's details: its err-disabled ports."""
    device = network_map.devices.get(key)
    rows = []
    for item in (item for item in map_ports(network_map) if item.device == key):
        entry = device.port_status.get(item.port, {})
        parts = [item.cause or "cause not known"]
        if item.since:
            parts.append(f"since {item.since[:16].replace('T', ' ')} ({since_text(item.since, now)})")
        recovery = recovery_text(device, entry, now)
        if recovery:
            parts.append(f"auto-recovery {recovery}")
        if item.linked_to:
            parts.append(f"linked to {item.linked_to}")
        if item.hosts:
            parts.append("last host " + ", ".join(item.hosts[:3]) + (" ..." if len(item.hosts) > 3 else ""))
        if item.by and item.by != "snmp":
            parts.append({"ssh": "read at its command line", "syslog": "from its syslog"}.get(item.by, item.by))
        rows.append((item.port, "; ".join(parts)))
    return rows


# --------------------------------------------------------------------- Recovering

def recover_text(ports):
    """The lines that bring err-disabled ports back: shutdown then no shutdown on each, from the enable prompt."""
    lines = ["configure terminal"]
    for port in ports:
        lines += [f"interface {port}", " shutdown", " no shutdown"]
    lines.append("end")
    return "\n".join(lines)


def sticky_commands(ports):
    """Exec commands that clear port security's sticky MAC addresses on ports (so the same device can come back)."""
    return [f"clear port-security sticky interface {port}" for port in ports]


def judge(port, before_cause, status_by_port):
    """How recovering a port went, from what it said after (parse_show_status's, or the SNMP read made into the same
    {port: (status, reason)}): (RECOVERED, NO_LINK or AGAIN, what to say)."""
    found = next(((status, reason) for name, (status, reason) in status_by_port.items()
                  if port_key(name) == port_key(port)), None)
    if found is None:
        return NO_LINK, "Not listed after: down"
    status, reason = found
    if status == ERR_DISABLED:
        cause = reason or before_cause
        return AGAIN, f"Err-disabled again ({cause})" if cause else "Err-disabled again"
    if status in ("connected", "up"):
        return RECOVERED, "Up: recovered"
    return NO_LINK, f"Recovered, but no link ({status})"


def status_from_entries(port_status):
    """{port: (status, reason)} like parse_show_status's, from a Device.port_status."""
    found = {}
    for port, entry in port_status.items():
        oper = entry.get("oper", "")
        if oper == ERR_DISABLED:
            found[port] = (ERR_DISABLED, entry.get("cause", ""))
        else:
            found[port] = ("connected" if oper == "up" else "notconnect", "")
    return found


RECOVER_WAIT = 15  # Seconds after shutdown / no shutdown before looking again (a link takes a few to come up)


@dataclass
class Job:
    """One switch's err-disabled ports to recover (or, with no ports, to check at its command line)."""
    key: str
    address: str
    names: list = field(default_factory=list)  # Its names, for finding its saved SSH session
    ports: list = field(default_factory=list)  # [(port, cause)]
    mib: bool = False  # Its SNMP says which ports are err-disabled: look before and after over SNMP
    clear_sticky: bool = False  # Clear port security's sticky MACs on its psecure-violation ports first


@dataclass
class Outcome:
    """How one switch's Job went."""
    results: list = field(default_factory=list)  # [(port, RECOVERED, NO_LINK, AGAIN, GONE... , what to say)]
    port_status: object = None  # Device.port_status read over SNMP after, to put on the map (or None)
    errdisable_setup: object = None  # Device.errdisable read with it
    status_text: str = ""  # show interfaces status err-disabled, read after (switches without the MIB)
    recovery_text: str = ""  # show errdisable recovery
    sent: bool = False  # shutdown / no shutdown went in
    problem: str = ""  # Couldn't log in, or it refused the lines


def run_text(pusher, address, names, command):
    """What a show command said, or raises RuntimeError with why it couldn't be run."""
    (_, answer, ok), = pusher.run_commands(address, [command], names)
    if not ok:
        lines = [line.strip() for line in (answer or "").splitlines() if line.strip()]
        if answer.startswith("Couldn't"):
            raise RuntimeError(answer)
        raise RuntimeError(f"{command}: {lines[-1] if lines else 'refused'}")
    return answer


def check_device(job, pusher):
    """Read a switch's err-disabled ports at its command line: Outcome with status_text and recovery_text (or
    problem)."""
    outcome = Outcome()
    try:
        outcome.status_text = run_text(pusher, job.address, job.names, SSH_COMMANDS[0])
    except RuntimeError as error:
        outcome.problem = str(error)
        return outcome
    try:
        outcome.recovery_text = run_text(pusher, job.address, job.names, SSH_COMMANDS[1])
    except RuntimeError:
        outcome.recovery_text = ""  # (Older images word it differently, or lack it: the ports are what matters)
    return outcome


def recover_device(job, pusher, snmp_read, wait=RECOVER_WAIT, should_stop=lambda: False, sleep=None):
    """Recover a switch's err-disabled ports: look whether each still is (over SNMP for a switch with the MIB, else
    at its command line), clear sticky MACs if asked, send shutdown / no shutdown to those that are, wait, and look
    again. snmp_read(address) gives (Device.port_status, Device.errdisable) or (None, None). Returns an Outcome."""
    import time
    sleep = sleep or time.sleep
    outcome = Outcome()
    causes = dict(job.ports)

    def look():
        """{port: (status, reason)} now, or None (and outcome.problem)."""
        if job.mib:
            status, setup = snmp_read(job.address)
            if status is not None:
                outcome.port_status, outcome.errdisable_setup = status, setup
                return status_from_entries(status)
        try:
            text = run_text(pusher, job.address, job.names, "show interfaces status")
        except RuntimeError as error:
            outcome.problem = str(error)
            return None
        return parse_show_status(text)

    before = look()
    if before is None:
        outcome.results = [(port, STILL, f"Couldn't look: {outcome.problem}") for port, _ in job.ports]
        return outcome
    todo = []
    for port, cause in job.ports:
        found = next((value for name, value in before.items() if port_key(name) == port_key(port)), None)
        if found is not None and found[0] == ERR_DISABLED:
            todo.append(port)
        else:
            state = found[0] if found is not None else "shut down or gone"
            outcome.results.append((port, GONE, f"Not err-disabled any more ({state}): nothing sent"))
    if todo and not should_stop():
        sticky = [port for port in todo if job.clear_sticky and causes.get(port, "").lower() in STICKY_CAUSES]
        if sticky:
            pusher.run_commands(job.address, sticky_commands(sticky), job.names)
        sent = pusher.set_up(job.address, recover_text(todo), names=job.names)
        if not sent.ok:
            outcome.problem = sent.problem or "It refused the lines."
            outcome.results += [(port, STILL, outcome.problem) for port in todo]
            return outcome
        outcome.sent = True
        waited = 0.0
        while waited < wait and not should_stop():
            sleep(0.5)
            waited += 0.5
        after = look()
        for port in todo:
            if after is None:
                outcome.results.append((port, STILL, f"Sent, but couldn't look again: {outcome.problem}"))
            else:
                code, text = judge(port, causes.get(port, ""), after)
                outcome.results.append((port, code, text))
    elif todo:
        outcome.results += [(port, STILL, "Stopped: nothing sent") for port in todo]
    if not job.mib:  # What its command line says now, for the map
        checked = check_device(job, pusher)
        outcome.status_text, outcome.recovery_text = checked.status_text, checked.recovery_text
    order = {port_key(port): index for index, (port, _) in enumerate(job.ports)}
    outcome.results.sort(key=lambda item: order.get(port_key(item[0]), 0))
    return outcome


def apply_outcome(device, outcome, now=None):
    """Put what a Job's look after found on the map's device."""
    if outcome.port_status is not None:
        from dataclasses import replace
        before = replace(device, port_status=dict(device.port_status), errdisable=dict(device.errdisable))
        device.port_status = dict(outcome.port_status)
        device.errdisable = dict(outcome.errdisable_setup or device.errdisable)
        carry(device, before, now)
    elif outcome.status_text:
        apply_ssh(device, outcome.status_text, outcome.recovery_text, now)


def _oid(text):
    return tuple(int(part) for part in text.split("."))
