from nomad.netmap import monitor
from nomad.netmap.model import NetworkMap
from nomad.netmap.monitor import DOWN, UNKNOWN, UP, StatusTracker


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_down_only_after_two_missed_polls_and_up_at_once():
    clock = Clock()
    tracker = StatusTracker(clock=clock)
    assert [(change.key, change.status) for change in tracker.update({"a": 3, "b": None})] == [("a", UP)]
    assert tracker.get("b").status == UNKNOWN  # One miss: not down yet
    clock.now += 30
    changes = tracker.update({"a": None, "b": None})
    assert [(change.key, change.status, change.lasted) for change in changes] == [("b", DOWN, None)]
    assert tracker.get("a").status == UP  # One lost ping doesn't flap it
    clock.now += 30
    changes = tracker.update({"a": None, "b": 7})
    assert [(change.key, change.status, change.lasted) for change in changes] == [("a", DOWN, 60), ("b", UP, 30)]
    assert tracker.get("b").rtt == 7
    assert tracker.counts() == {UP: 1, DOWN: 1, UNKNOWN: 0}
    tracker.forget_others({"a"})
    assert set(tracker.devices) == {"a"}


def test_poll_pings_everything():
    seen = []

    def pinger(address):
        seen.append(address)
        return 2 if address.endswith(".1") else None
    assert monitor.poll({"core": "10.0.0.1", "rtr": "10.0.0.254"}, pinger) == {"core": 2, "rtr": None}
    assert sorted(seen) == ["10.0.0.1", "10.0.0.254"]
    assert monitor.poll({}, pinger) == {}


def test_log_text():
    down = monitor.Change("rtr1", DOWN, 0, 3725)
    assert monitor.change_text(down, "rtr1", "10.0.0.254") == \
        "rtr1 (10.0.0.254) is down: no answer to ping (it had been up for 1 h 2 min)"
    up = monitor.Change("rtr1", UP, 0, 192, 4)
    assert monitor.change_text(up, "rtr1", "10.0.0.254") == \
        "rtr1 (10.0.0.254) is up again, after being down for 3 min 12 s (4 ms)"
    assert monitor.duration_text(45) == "45 s" and monitor.duration_text(2 * 86400 + 3600) == "2 days 1 h"


def test_history_is_saved_with_the_map():
    network_map = NetworkMap()
    network_map.status_log = [["2026-09-30T14:02:11", "rtr1", "rtr1", DOWN, "rtr1 is down"]]
    assert NetworkMap.from_json(network_map.to_json()).status_log == network_map.status_log


def test_a_stale_watcher_copy_doesnt_hide_this_computers_monitoring():
    """Offline from the tribe, a tribe map has only the Map Watcher's last copy (every device "Not checked since"):
    with Monitor on, the map shows this computer's own checks instead."""
    import os
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt5.QtWidgets import QApplication
    from nomad.netmap.model import SWITCH, Device
    from nomad.ui import netmap_monitor
    app = QApplication.instance() or QApplication([])  # noqa: F841
    network_map = NetworkMap(devices={"s1": Device("s1", "S1", "10.0.0.2", kind=SWITCH),
                                      "s2": Device("s2", "S2", "10.0.0.3", kind=SWITCH)})
    page_monitor = netmap_monitor.NetworkMonitor(pinger=lambda address: 1)
    page_monitor.set_map(network_map)
    stale = {key: monitor.DeviceStatus(DOWN, None, 500.0, 0, 500.0, source="the Map Watcher on PC1", stale_at=500.0)
             for key in ("s1", "s2")}
    page_monitor.set_watcher(stale, "the Map Watcher on PC1")
    assert page_monitor.status("s1").stale_at  # Not monitoring here: the old copy is all there is (grayed)
    page_monitor.timer.start(60000)  # Running, without a poll of its own
    page_monitor.on_results({"s1": 3, "s2": 4}, {}, {})
    assert page_monitor.status("s1").status == UP and not page_monitor.status("s1").stale_at
    assert page_monitor.status_text("s2") == "Up"
    assert page_monitor.watcher_status("s1").stale_at  # The details pane still has the Watcher's to show
    assert "shows this computer's monitoring" in page_monitor.summary_label.text()
    current = {key: monitor.DeviceStatus(DOWN, None, 900.0, 0, 900.0, exact=False) for key in ("s1", "s2")}
    page_monitor.set_watcher(current, "the Map Watcher on PC1")
    assert page_monitor.status("s1") is current["s1"]  # A current Watcher is shown again, as before
    page_monitor.shutdown()
