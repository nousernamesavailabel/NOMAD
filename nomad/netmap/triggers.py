"""What tells the Map Watcher to read a switch straight away: syslog messages and SNMP traps the switches send.

Switches are set up to send to the computer watching (logging host / snmp-server host). A port coming up, a new
CDP neighbor or a MAC address learned means something may have been plugged in, so that switch is read again a short
while later (TRIGGER_DELAY, so CDP has time to see the new neighbor). Several messages from one switch in that time
are one reading.
"""
import logging
import re
import socket
import threading
import time
from dataclasses import dataclass, field

from ..snmp import SNMP_TRAPS, TRAP_PORT, inform_response, oid_text, parse_trap
from . import errdisable
from .watch import TRIGGER_DELAY

log = logging.getLogger(__name__)

LINK_UP = SNMP_TRAPS + (4,)
COLD_START, WARM_START = SNMP_TRAPS + (1,), SNMP_TRAPS + (2,)
CISCO_MAC_CHANGED = (1, 3, 6, 1, 4, 1, 9, 9, 215, 2, 0, 1)  # cmnMacChangedNotification
CISCO_MAC_MOVE = (1, 3, 6, 1, 4, 1, 9, 9, 215, 2, 0, 3)  # cmnMacMoveNotification
LLDP_REM_TABLES_CHANGE = (1, 0, 8802, 1, 1, 2, 0, 0, 1)
TRAP_REASONS = {LINK_UP: "port up (trap)", COLD_START: "restarted (trap)", WARM_START: "restarted (trap)",
                CISCO_MAC_CHANGED: "MAC address learned (trap)", CISCO_MAC_MOVE: "MAC address moved (trap)",
                LLDP_REM_TABLES_CHANGE: "LLDP neighbors changed (trap)",
                errdisable.TRAP_EVENT: "port err-disabled (trap)", errdisable.TRAP_EVENT_REV1: "port err-disabled (trap)"}

# Cisco syslog mnemonics worth reading the switch for
SYSLOG_PATTERNS = [
    (re.compile(r"%LINK-\d-UPDOWN: Interface ([^,]+), changed state to up", re.I), "port {0} up"),
    (re.compile(r"%LINEPROTO-\d-UPDOWN: Line protocol on Interface ([^,]+), changed state to up", re.I),
     "port {0} up"),
    (re.compile(r"%CDP-\d-\w+", re.I), "CDP message"),
    (re.compile(r"%LLDP-\d-\w+", re.I), "LLDP message"),
    (re.compile(r"%SW_MATM-\d-MACFLAP_NOTIF:.*?Host (\S+)", re.I), "MAC {0} moving"),
    (re.compile(r"%ILPOWER-\d-POWER_GRANTED: Interface (\S+)", re.I), "PoE granted on {0}"),
    (re.compile(r"%SYS-5-RESTART", re.I), "restarted"),
    (errdisable.SYSLOG_DISABLED, "port {1} err-disabled ({0})"),
    (errdisable.SYSLOG_RECOVER, "port {0} recovering from err-disabled"),
]


def syslog_reason(text):
    """Why a syslog message (its text) means the switch is worth reading, or "" if it doesn't."""
    for pattern, reason in SYSLOG_PATTERNS:
        match = pattern.search(text)
        if match:
            return reason.format(*[group.strip() for group in match.groups()])
    return ""


def trap_reason(trap):
    """Why a trap means the switch is worth reading, or "" if it doesn't."""
    return TRAP_REASONS.get(tuple(trap.trap_oid), "")


def trap_text(trap):
    return TRAP_REASONS.get(tuple(trap.trap_oid)) or f"trap {oid_text(trap.trap_oid)}"


@dataclass
class Pending:
    first: float
    reasons: list = field(default_factory=list)


class TriggerQueue:
    """Switch addresses to read soon, each once however many messages it sends meanwhile. Thread-safe: receivers
    add from their threads, the watcher takes due ones from its own. It also keeps the err-disabled ports syslog
    named (note_errdisabled), for switches whose SNMP can't say (errdisable.apply_events)."""

    def __init__(self, delay=TRIGGER_DELAY, clock=time.monotonic):
        self.delay, self.clock = delay, clock
        self.pending = {}  # Address -> Pending
        self.errdisabled = {}  # Address -> [(sender address, port, cause, ISO time)], until its reading is due
        self.ready = []  # Those of addresses due (taken by take_errdisabled)
        self.lock = threading.Lock()

    def note_errdisabled(self, address, text):
        """Keep the port a %PM-4-ERR_DISABLE message names, for when its switch is read. Returns whether it was
        one."""
        found = errdisable.syslog_event(text)
        if found is None:
            return False
        with self.lock:
            events = self.errdisabled.setdefault(address, [])
            if len(events) < 100:
                events.append((address, found[0], found[1], errdisable.now_text()))
        return True

    def take_errdisabled(self):
        """The err-disabled ports syslog named, of the switches due() has handed out since last taken."""
        with self.lock:
            taken, self.ready = self.ready, []
        return taken

    def add(self, address, reason):
        with self.lock:
            item = self.pending.setdefault(address, Pending(self.clock()))
            if reason and reason not in item.reasons and len(item.reasons) < 10:
                item.reasons.append(reason)

    def due(self):
        """[(address, [reasons])] whose wait is over, taken off the queue."""
        now = self.clock()
        with self.lock:
            ready = [address for address, item in self.pending.items() if now - item.first >= self.delay]
            for address in ready:
                self.ready += self.errdisabled.pop(address, [])
            return [(address, self.pending.pop(address).reasons) for address in ready]

    def __len__(self):
        return len(self.pending)


class TrapReceiver:
    """Listens for SNMP traps on UDP 162 and calls on_trap(Trap, sender address) from its thread. Informs are
    answered so the switch stops resending them. v3_users: a callable giving the V3Users whose v3 traps to take
    (asked for each one, so changing them doesn't need a restart); other v3 traps are left out."""

    def __init__(self, on_trap, address="0.0.0.0", port=TRAP_PORT, v3_users=lambda: ()):
        self.on_trap, self.address, self.port, self.v3_users = on_trap, address, port, v3_users
        self.stopping = threading.Event()
        self.sock, self.thread = None, None
        self.refused = set()  # Senders whose v3 traps couldn't be checked (logged once each)

    def start(self):
        """Raises OSError if the port can't be used."""
        self.stopping.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((self.address, self.port))
        except OSError:
            sock.close()
            raise
        sock.settimeout(0.5)
        self.sock = sock
        self.thread = threading.Thread(target=self.receive, name="SNMP traps", daemon=True)
        self.thread.start()

    def stop(self):
        self.stopping.set()
        if self.thread is not None:
            self.thread.join(2)
        if self.sock is not None:
            self.sock.close()
        self.sock, self.thread = None, None

    @property
    def listening(self):
        return self.sock is not None

    def receive(self):
        while not self.stopping.is_set():
            try:
                data, sender = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if self.stopping.is_set():
                    return
                continue
            try:
                trap = parse_trap(data, list(self.v3_users()))
            except ValueError as error:
                if "SNMPv3" in str(error) and sender[0] not in self.refused:
                    self.refused.add(sender[0])
                    log.info("Left out a trap from %s: %s", sender[0], error)
                else:
                    log.debug("Not a trap from %s: %s", sender[0], error)
                continue
            if trap.inform:
                try:
                    self.sock.sendto(inform_response(data), sender)
                except (OSError, ValueError, IndexError):
                    pass
            try:
                self.on_trap(trap, sender[0])
            except Exception:  # A bug handling one trap shouldn't stop the listener
                log.exception("Handling a trap from %s failed", sender[0])


def device_for_address(network_map, address):
    """The key of the map device that has address, or None."""
    for key, device in network_map.devices.items():
        if device.owns(address):
            return key
    return None
