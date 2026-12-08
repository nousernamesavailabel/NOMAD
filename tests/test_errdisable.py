"""Err-disabled ports: read by the crawl (CISCO-ERR-DISABLE-MIB), at the command line, from syslog; kept over reads;
shown by the overlay and the details; recovered over SSH."""
import datetime

from netmap_fakes import build_network, number

from nomad.netmap import collect, errdisable, overlays, triggers, watch
from nomad.netmap.configpush import Outcome as PushOutcome
from nomad.netmap.crawl import CrawlSettings, Crawler, read_port_status_of
from nomad.netmap.details import device_details
from nomad.netmap.model import SNMP, SWITCH, Device, Host, Link, NetworkMap

T1, T2 = "2026-12-07T09:00:00", "2026-12-07T10:00:00"
SHOW_ERRDISABLED = """
Port      Name               Status       Reason               Err-disabled Vlans
Gi1/0/3   Office printer     err-disabled bpduguard
Gi1/0/9                      err-disabled psecure-violation
"""
SHOW_RECOVERY = """
ErrDisable Reason            Timer Status
-----------------            --------------
arp-inspection               Disabled
bpduguard                    Enabled
psecure-violation            Disabled

Timer interval: 300 seconds

Interfaces that will be enabled at the next timeout:

Interface       Errdisable reason       Time left(sec)
---------       -----------------       --------------
Gi1/0/3                 bpduguard          273
"""


def shut(cause="bpduguard", since=T1, by="snmp", **more):
    return {"oper": errdisable.ERR_DISABLED, "cause": cause, "since": since, "at": since, "by": by, **more}


ADDRESSES = {"a": "10.0.0.1", "b": "10.0.0.2", "c": "10.0.0.3", "d": "10.0.0.4", "sw": "10.0.0.9"}


def switch(key, port_status=None, mib=True):
    return Device(key, name=key.upper(), mgmt_ip=ADDRESSES[key], kind=SWITCH, source=SNMP,
                  port_status=dict(port_status or {}), errdisable={"mib": True} if mib else {})


def two_switch_map(a_status=None, mib=True):
    network_map = NetworkMap()
    network_map.devices = {"a": switch("a", a_status, mib), "b": switch("b")}
    network_map.links = [Link("a", "Gi1/0/1", "b", "Gi0/1", ["cdp"])]
    network_map.hosts = [Host("00-11-22-33-44-55", "a", "Gi1/0/5", ip="10.0.5.20", name="printer")]
    return network_map


# --------------------------------------------------------------------- Reading it

def add_errdisable_mib(device, causes, recovery=(2,), recover_in=None):
    """causes: {ifIndex: cause number}. recovery: the causes auto-recovery is on for."""
    for feature in (1, 2, 6, 9):
        device.set(errdisable.FEATURE_RECOVERY, feature, number(1 if feature in recovery else 2))
    device.set(errdisable.RECOVERY_INTERVAL, number(300))
    for if_index, cause in causes.items():
        device.set(errdisable.STATUS_CAUSE, if_index, 0, number(cause))
        if recover_in:
            device.set(errdisable.STATUS_RECOVER, if_index, 0, number(recover_in))


def port_states(device, states):
    for if_index, (admin, oper) in states.items():
        device.set(collect.IF_ADMIN_STATUS, if_index, number(admin))
        device.set(collect.IF_OPER_STATUS, if_index, number(oper))


def test_crawl_reads_err_disabled_ports_from_the_mib():
    network = build_network()
    acc1 = network.devices["10.0.0.11"]
    port_states(acc1, {1: (1, 1), 5: (1, 1), 7: (1, 2)})
    add_errdisable_mib(acc1, {7: 2}, recover_in=120)
    core = network.devices["10.0.0.1"]
    port_states(core, {1: (1, 1), 4: (1, 2)})  # Down, but no MIB: can't say why
    settings = CrawlSettings(seeds=["10.0.0.1"], overrides=[("10.0.0.12/32", "secret")])
    network_map = Crawler(settings, client_factory=network.client, pinger=network.ping, echo=network.echo).run()
    acc = network_map.devices["acc1"]
    entry = acc.port_status["Gi1/0/7"]
    assert entry["oper"] == errdisable.ERR_DISABLED and entry["cause"] == "bpduguard" and entry["recover_in"] == 120
    assert entry["by"] == "snmp" and entry["since"]
    assert acc.port_status["Gi1/0/5"]["oper"] == "up"
    assert acc.errdisable == {"mib": True, "recovery": ["bpduguard"], "interval": 300}
    assert network_map.devices["core"].port_status["Gi1/0/48"]["oper"] == "down"
    assert network_map.devices["core"].errdisable == {}
    # Recover Port's look: just the ports
    status, setup = read_port_status_of(settings, "10.0.0.11", client_factory=network.client)
    assert status["Gi1/0/7"]["cause"] == "bpduguard" and setup["mib"]
    assert read_port_status_of(settings, "10.9.9.9", client_factory=network.client) == (None, None)


def test_parse_status_keeps_per_vlan_ports_and_leaves_out_odd_rows():
    root = errdisable._oid(errdisable.STATUS_CAUSE)
    rows = [(root + (10101, 0), number(9)), (root + (10102, 20), number(2)), (root + (10102, 30), number(2)),
            (root + (5,), number(2)), (root + (10103, 0), number(77))]
    found = errdisable.parse_status(rows)
    assert found == {10101: {"cause": "psecure-violation"}, 10102: {"cause": "bpduguard", "vlans": [20, 30]},
                     10103: {"cause": "cause 77"}}


def test_show_commands_are_read():
    assert errdisable.parse_show_status(SHOW_ERRDISABLED) == {"Gi1/0/3": ("err-disabled", "bpduguard"),
                                                              "Gi1/0/9": ("err-disabled", "psecure-violation")}
    status = errdisable.parse_show_status(
        "Port      Name     Status       Vlan       Duplex  Speed Type\n"
        "Et0/0              connected    trunk        auto   auto unknown\n"
        "Et0/1     to r2s2  err-disabled 1            auto   auto unknown\n"
        "Et0/2              notconnect   1            auto   auto unknown\n")
    assert status == {"Et0/0": ("connected", ""), "Et0/1": ("err-disabled", ""), "Et0/2": ("notconnect", "")}
    assert errdisable.parse_show_recovery(SHOW_RECOVERY) == (300, ["bpduguard"], {"Gi1/0/3": 273})


def test_command_line_marks_and_clears_ports():
    device = switch("sw", {"Gi1/0/3": {"oper": "down", "speed": 1000}, "Gi1/0/4": shut("link-flap", by="ssh"),
                           "Gi1/0/9": {"oper": "down"}}, mib=False)
    now = datetime.datetime(2026, 12, 7, 11, 0, 0)
    changes = errdisable.apply_ssh(device, SHOW_ERRDISABLED, SHOW_RECOVERY, now)
    assert sorted(changes) == [("Gi1/0/3", "now"), ("Gi1/0/4", "cleared"), ("Gi1/0/9", "now")]
    assert device.port_status["Gi1/0/3"] == {"oper": "err-disabled", "speed": 1000, "cause": "bpduguard", "by": "ssh",
                                             "at": "2026-12-07T11:00:00", "since": "2026-12-07T11:00:00",
                                             "recover_in": 273}
    assert device.port_status["Gi1/0/4"] == {"oper": "down"}
    assert device.errdisable == {"ssh": "2026-12-07T11:00:00", "interval": 300, "recovery": ["bpduguard"]}
    assert errdisable.recovery_text(device, device.port_status["Gi1/0/3"], now) == "in 4 min 33 s"
    assert errdisable.recovery_text(device, device.port_status["Gi1/0/9"], now) == "off"
    # Read again later: still err-disabled keeps when it was first seen
    errdisable.apply_ssh(device, SHOW_ERRDISABLED, "", datetime.datetime(2026, 12, 7, 12, 0, 0))
    assert device.port_status["Gi1/0/3"]["since"] == "2026-12-07T11:00:00"


# --------------------------------------------------------------------- Kept over reads

def test_merge_keeps_since_and_the_link_and_host_on_the_port():
    network_map = two_switch_map({"Gi1/0/1": shut(since=T1), "Gi1/0/5": {"oper": "up"}})
    newer = NetworkMap(finished=T2)
    newer.devices = {"a": switch("a", {"Gi1/0/1": shut(since=T2), "Gi1/0/5": shut("psecure-violation", since=T2)}),
                     "b": switch("b", {"Gi0/1": {"oper": "down"}})}
    network_map.merge_crawl(newer)
    assert network_map.devices["a"].port_status["Gi1/0/1"]["since"] == T1  # First seen so then
    assert network_map.devices["a"].port_status["Gi1/0/5"]["since"] == T2
    assert [(link.a, link.b, link.unseen_by) for link in network_map.links] == [("a", "b", "")]  # Kept, not faint
    assert [host.name for host in network_map.hosts] == ["printer"]  # What was plugged in there


def test_link_goes_once_the_port_is_no_longer_err_disabled():
    network_map = two_switch_map({"Gi1/0/1": shut()})
    newer = NetworkMap(finished=T2)
    newer.devices = {"a": switch("a", {"Gi1/0/1": {"oper": "down"}}), "b": switch("b", {"Gi0/1": {"oper": "down"}})}
    network_map.merge_crawl(newer)
    assert network_map.links == [] and network_map.hosts == []


def test_switch_without_the_mib_keeps_marks_while_the_port_is_down():
    old = switch("a", {"Gi1/0/1": shut(by="ssh"), "Gi1/0/2": shut(by="syslog")}, mib=False)
    old.errdisable = {"ssh": T1, "recovery": []}
    device = switch("a", {"Gi1/0/1": {"oper": "down"}, "Gi1/0/2": {"oper": "up"}}, mib=False)
    errdisable.carry(device, old)
    assert device.port_status["Gi1/0/1"]["oper"] == errdisable.ERR_DISABLED
    assert device.port_status["Gi1/0/1"]["since"] == T1
    assert device.port_status["Gi1/0/2"] == {"oper": "up"}  # Came back
    assert device.errdisable == {"ssh": T1, "recovery": []}
    # A switch whose SNMP says trusts it
    with_mib = switch("a", {"Gi1/0/1": {"oper": "down"}})
    errdisable.carry(with_mib, old)
    assert with_mib.port_status["Gi1/0/1"] == {"oper": "down"}


def test_mapping_again_carries_the_links_and_hosts_on_err_disabled_ports():
    older = two_switch_map({"Gi1/0/1": shut(since=T1), "Gi1/0/5": shut("psecure-violation", since=T1)})
    newer = NetworkMap()
    newer.devices = {"a": switch("a", {"Gi1/0/1": shut(since=T2), "Gi1/0/5": shut("psecure-violation", since=T2)}),
                     "b": switch("b")}
    newer.carry_errdisabled(older)
    assert [(link.a, link.a_port, link.b) for link in newer.links] == [("a", "Gi1/0/1", "b")]
    assert [host.name for host in newer.hosts] == ["printer"]
    assert newer.devices["a"].port_status["Gi1/0/1"]["since"] == T1


# --------------------------------------------------------------------- Watching

def test_syslog_names_the_port_and_waits_for_its_switch():
    clock = [0.0]
    queue = triggers.TriggerQueue(delay=45, clock=lambda: clock[0])
    message = "<188>12: %PM-4-ERR_DISABLE: bpduguard error detected on Gi1/0/3, putting Gi1/0/3 in err-disable state"
    assert triggers.syslog_reason(message) == "port Gi1/0/3 err-disabled (bpduguard)"
    assert triggers.syslog_reason("%PM-4-ERR_RECOVER: Attempting to recover from bpduguard err-disable state on "
                                  "Gi1/0/3") == "port Gi1/0/3 recovering from err-disabled"
    assert queue.note_errdisabled("10.0.0.1", message)
    assert not queue.note_errdisabled("10.0.0.1", "%LINK-3-UPDOWN: Interface Gi1/0/3, changed state to up")
    queue.add("10.0.0.1", "port Gi1/0/3 err-disabled (bpduguard)")
    assert queue.due() == [] and queue.take_errdisabled() == []  # Not due yet
    clock[0] = 50
    assert queue.due() == [("10.0.0.1", ["port Gi1/0/3 err-disabled (bpduguard)"])]
    taken = queue.take_errdisabled()
    assert [(address, port, cause) for address, port, cause, _ in taken] == [("10.0.0.1", "Gi1/0/3", "bpduguard")]
    assert queue.take_errdisabled() == []


def test_err_disabled_trap_reads_the_switch():
    reasons = triggers.TRAP_REASONS
    assert reasons[errdisable.TRAP_EVENT_REV1] == reasons[errdisable.TRAP_EVENT] == "port err-disabled (trap)"


def test_watch_puts_syslog_ports_on_switches_without_the_mib_and_logs_changes():
    network_map = two_switch_map({"Gi1/0/1": {"oper": "down"}}, mib=False)
    network_map.devices["b"].port_status = {"Gi0/7": shut("link-flap")}
    newer = NetworkMap(finished=T2)  # The trigger's read: b's port came back
    newer.devices = {"b": switch("b", {"Gi0/7": {"oper": "up"}})}
    events = [("10.0.0.1", "Gi1/0/1", "bpduguard", T2), ("10.0.0.2", "Gi0/2", "udld", T2)]
    result = watch.apply_refresh(network_map, newer, errdisabled=events)
    a = network_map.devices["a"]
    assert a.port_status["Gi1/0/1"]["oper"] == errdisable.ERR_DISABLED and a.port_status["Gi1/0/1"]["by"] == "syslog"
    assert "Gi0/2" not in network_map.devices["b"].port_status  # b answers the MIB: its own read says
    assert result.ports == ["Port err-disabled: A Gi1/0/1 (bpduguard)",
                            "Port no longer err-disabled: B Gi0/7 (link-flap), now up"]
    assert result and all(line in result.lines for line in result.ports)


# --------------------------------------------------------------------- Showing it

def test_overlay_and_details():
    network_map = two_switch_map({"Gi1/0/1": shut(recover_in=600, at=T1), "Gi1/0/5": shut("psecure-violation")})
    network_map.devices["c"] = switch("c", mib=False)
    network_map.devices["d"] = switch("d")
    overlay = overlays.build(network_map, overlays.ERRDISABLED)
    assert overlay.devices["a"].color == "error" and overlay.devices["a"].label == "2 ports err-disabled"
    assert overlay.devices["c"].color == "muted" and overlay.devices["d"].color == "success"
    assert overlay.links[id(network_map.links[0])].style == overlays.DASH
    assert overlay.summary[0] == "2 ports err-disabled on 1 switch"
    assert overlay.summary[1] == "1 bpduguard, 1 psecure-violation" and overlay.tone == "error"
    details = device_details(network_map, "a")
    section = next(item for item in details["sections"] if item["title"].startswith("Err-disabled"))
    assert section["title"] == "Err-disabled Ports (2)"
    rows = dict(section["blocks"][0]["rows"])
    assert rows["Gi1/0/1"].startswith("bpduguard; since 2026-12-07 09:00") and "linked to B Gi0/1" in rows["Gi1/0/1"]
    assert "last host printer" in rows["Gi1/0/5"]
    links = next(item for item in details["sections"] if item["title"] == "Links")
    assert links["blocks"][0]["rows"][0][1].endswith("· err-disabled")
    items = errdisable.map_ports(network_map)
    assert [(item.port, item.linked_to, item.hosts) for item in items] == [("Gi1/0/1", "B Gi0/1", []),
                                                                           ("Gi1/0/5", "", ["printer"])]


def test_since_text():
    now = datetime.datetime(2026, 12, 7, 12, 0, 0)
    assert errdisable.since_text("2026-12-07T11:59:30", now) == "just now"
    assert errdisable.since_text("2026-12-07T11:48:00", now) == "12 min ago"
    assert errdisable.since_text("2026-12-07T09:00:00", now) == "3 h ago"
    assert errdisable.since_text("2026-12-05T08:00:00", now) == "2 d 4 h ago"
    assert errdisable.since_text("", now) == ""


# --------------------------------------------------------------------- Recovering

class FakePusher:
    """configpush.Pusher's run_commands and set_up, on a switch whose ports change as told."""

    def __init__(self, before, after, refuse=False):
        self.before, self.after, self.refuse = before, after, refuse
        self.sent, self.commands, self.recovered = [], [], False

    def status_text(self):
        rows = self.after if self.recovered else self.before
        return "Port Name Status Vlan\n" + "\n".join(f"{port}  {status} {reason or '1'}"
                                                     for port, (status, reason) in rows.items())

    def run_commands(self, address, commands, names=()):
        self.commands += commands
        results = []
        for command in commands:
            if command == "show interfaces status":
                results.append((command, self.status_text(), True))
            elif command == errdisable.SSH_COMMANDS[0]:
                rows = self.after if self.recovered else self.before
                results.append((command, "\n".join(f"{port}   err-disabled {reason}" for port, (status, reason)
                                                   in rows.items() if status == errdisable.ERR_DISABLED), True))
            else:
                results.append((command, "", True))
        return results

    def set_up(self, address, text, applet="", names=()):
        self.sent.append(text)
        if self.refuse:
            return PushOutcome(problem="It refused shutdown: % Invalid input")
        self.recovered = True
        return PushOutcome(ok=True)


def test_recover_over_the_command_line():
    pusher = FakePusher({"Gi1/0/1": ("err-disabled", "bpduguard"), "Gi1/0/2": ("err-disabled", "link-flap"),
                         "Gi1/0/3": ("err-disabled", "psecure-violation"), "Gi1/0/4": ("notconnect", "")},
                        {"Gi1/0/1": ("err-disabled", "bpduguard"), "Gi1/0/2": ("connected", ""),
                         "Gi1/0/3": ("notconnect", ""), "Gi1/0/4": ("notconnect", "")})
    job = errdisable.Job("a", "10.0.0.1", ["A"], [("Gi1/0/1", "bpduguard"), ("Gi1/0/2", "link-flap"),
                                                 ("Gi1/0/3", "psecure-violation"), ("Gi1/0/4", "udld")],
                         clear_sticky=True)
    outcome = errdisable.recover_device(job, pusher, lambda address: (None, None), wait=1, sleep=lambda _: None)
    assert pusher.sent == [errdisable.recover_text(["Gi1/0/1", "Gi1/0/2", "Gi1/0/3"])]
    assert "clear port-security sticky interface Gi1/0/3" in pusher.commands
    assert "clear port-security sticky interface Gi1/0/1" not in pusher.commands
    assert [(port, code) for port, code, _ in outcome.results] == [
        ("Gi1/0/1", errdisable.AGAIN), ("Gi1/0/2", errdisable.RECOVERED), ("Gi1/0/3", errdisable.NO_LINK),
        ("Gi1/0/4", errdisable.GONE)]
    assert outcome.results[0][2] == "Err-disabled again (bpduguard)" and outcome.sent
    device = switch("a", {port: shut(cause) for port, cause in job.ports[:3]}, mib=False)
    errdisable.apply_outcome(device, outcome)
    assert [port for port, _ in errdisable.ports_of(device)] == ["Gi1/0/1"]


def test_recover_over_snmp_and_refused():
    reads = iter([({"Gi1/0/1": shut()}, {"mib": True}), ({"Gi1/0/1": {"oper": "up"}}, {"mib": True})])
    pusher = FakePusher({}, {})
    job = errdisable.Job("a", "10.0.0.1", ["A"], [("Gi1/0/1", "bpduguard")], mib=True)
    outcome = errdisable.recover_device(job, pusher, lambda address: next(reads), wait=0)
    assert outcome.results == [("Gi1/0/1", errdisable.RECOVERED, "Up: recovered")]
    assert outcome.port_status == {"Gi1/0/1": {"oper": "up"}} and "show interfaces status" not in pusher.commands
    refusing = FakePusher({"Gi1/0/1": ("err-disabled", "bpduguard")}, {}, refuse=True)
    outcome = errdisable.recover_device(errdisable.Job("a", "10.0.0.1", ports=[("Gi1/0/1", "bpduguard")]), refusing,
                                        lambda address: (None, None), wait=0)
    assert outcome.problem.startswith("It refused") and outcome.results[0][1] == errdisable.STILL


def test_check_over_the_command_line():
    pusher = FakePusher({"Gi1/0/3": ("err-disabled", "bpduguard")}, {})
    outcome = errdisable.check_device(errdisable.Job("a", "10.0.0.1"), pusher)
    assert outcome.status_text.strip() == "Gi1/0/3   err-disabled bpduguard" and not outcome.problem
    assert pusher.commands == list(errdisable.SSH_COMMANDS)


def test_changes_lines():
    network_map = two_switch_map({"Gi1/0/1": shut()})
    before = errdisable.snapshot(network_map)
    network_map.devices["a"].port_status = {"Gi1/0/2": shut("udld")}
    assert errdisable.changes(network_map, before) == ["Port err-disabled: A Gi1/0/2 (udld)",
                                                       "Port no longer err-disabled: A Gi1/0/1 (bpduguard), now shut "
                                                       "down"]
