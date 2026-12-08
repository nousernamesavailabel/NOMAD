"""Err-disabled ports on the Network Map page: the Err-disabled tab, the tags and red links on the map (and turning
them off), the Monitor log's lines, the right-click entries, and Recover Port with a fake switch."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PyQt5.QtCore import QPoint, pyqtSignal  # noqa: E402
from PyQt5.QtWidgets import QApplication, QMenu, QWidget  # noqa: E402

from nomad.netmap import errdisable, overlays, store  # noqa: E402
from nomad.netmap.configpush import Outcome as PushOutcome  # noqa: E402
from nomad.netmap.model import SNMP, SWITCH, Device, Host, Link, NetworkMap  # noqa: E402
from nomad.ui import netmap_tab  # noqa: E402
from nomad.ui.netmap_errdisabled import RECOVER  # noqa: E402
from nomad.ui.netmap_view import HostPortItem, LinkItem  # noqa: E402

SINCE = "2026-12-07T09:00:00"


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


class Window(QWidget):
    adapter_changed = pyqtSignal(object)
    snapshot_changed = pyqtSignal(object)
    session_store = None
    settings = None

    def current_adapter(self):
        return None

    def __getattr__(self, name):
        return lambda *args, **kwargs: None


def shut(cause):
    return {"oper": errdisable.ERR_DISABLED, "cause": cause, "since": SINCE, "at": SINCE, "by": "ssh"}


def a_map():
    network_map = NetworkMap()
    network_map.devices = {
        "a": Device("a", "SW-A", "10.0.0.1", kind=SWITCH, source=SNMP, errdisable={"ssh": SINCE},
                    port_status={"Gi1/0/1": shut("bpduguard"), "Gi1/0/5": shut("psecure-violation"),
                                 "Gi1/0/6": {"oper": "up"}}),
        "b": Device("b", "SW-B", "10.0.0.2", kind=SWITCH, source=SNMP, errdisable={"mib": True},
                    port_status={"Gi0/1": {"oper": "down"}})}
    network_map.links = [Link("a", "Gi1/0/1", "b", "Gi0/1", ["cdp"])]
    network_map.hosts = [Host("00-11-22-33-44-55", "a", "Gi1/0/5", ip="10.0.5.20", name="printer"),
                         Host("00-11-22-33-44-66", "a", "Gi1/0/6", ip="10.0.5.21", name="pc")]
    return network_map


@pytest.fixture
def tab(app, tmp_path, monkeypatch):
    monkeypatch.setattr(store, "maps_dir", lambda: tmp_path)
    page = netmap_tab.NetworkMapTab(Window())
    page.resize(1200, 800)
    page.show_map(a_map(), None)
    yield page
    page.shutdown()


def menu_texts(monkeypatch, open_menu):
    """The entries (submenus' too) of a right-click menu opened by open_menu()."""
    shown = []

    def capture(menu, *args):
        def walk(item):
            for action in item.actions():
                shown.append(action.text())
                if action.menu() is not None:
                    walk(action.menu())
        walk(menu)
        return None
    monkeypatch.setattr(QMenu, "exec_", capture)
    open_menu()
    return shown


def test_tab_tags_links_and_port_boxes(tab):
    index = tab.tabs.indexOf(tab.errdisabled_panel)
    assert tab.tabs.tabText(index) == "Err-disabled (2)"
    table = tab.errdisabled_panel.table
    assert table.rowCount() == 2
    rows = [[table.item(row, column).text() for column in (0, 1, 2, 5, 6, 7)] for row in range(2)]
    assert rows == [["SW-A", "Gi1/0/1", "bpduguard", "SW-B Gi0/1", "", "Command line"],
                    ["SW-A", "Gi1/0/5", "psecure-violation", "", "printer", "Command line"]]
    item = tab.view.items_by_key["a"]
    assert item.errdisabled_count == 2 and "Err-disabled (2):" in item.toolTip()
    assert tab.view.items_by_key["b"].errdisabled_count == 0
    link = next(entry for entry in tab.view.scene().items() if isinstance(entry, LinkItem))
    assert link.shut and "bpduguard" in link.toolTip()
    tab.view.set_all_hosts_shown(True)
    boxes = {entry.port: entry for entry in tab.view.scene().items() if isinstance(entry, HostPortItem)}
    assert boxes["Gi1/0/5"].errdisabled is not None and boxes["Gi1/0/6"].errdisabled is None
    assert "Port security" in boxes["Gi1/0/5"].toolTip()
    tab.set_errdisabled_tags(False)  # Overlay > Show Err-disabled Ports, unticked
    assert item.errdisabled_count == 0 and not link.shut
    tab.set_errdisabled_tags(True)
    assert item.errdisabled_count == 2


def test_overlay_and_monitor_log(tab):
    tab.show_errdisabled_overlay()
    assert tab.view.overlay.kind == overlays.ERRDISABLED and tab.view.items_by_key["a"].mark.color == "error"
    tab.clear_vlan()
    tab.network_map.devices["a"].port_status["Gi1/0/1"] = {"oper": "up"}
    tab.network_map.devices["b"].port_status["Gi0/2"] = shut("udld")
    tab.map_changed()
    lines = tab.monitor.lines[-2:]
    assert lines[0].endswith("Port err-disabled: SW-B Gi0/2 (udld)")
    assert lines[1].endswith("Port no longer err-disabled: SW-A Gi1/0/1 (bpduguard), now up")
    assert tab.tabs.tabText(tab.tabs.indexOf(tab.errdisabled_panel)) == "Err-disabled (2)"


def test_right_click_entries(tab, monkeypatch):
    pages = type("Page", (), {"saved_matches": lambda self, *args: []})()
    tab.window.terminal_tab = tab.window.scp_tab = pages
    device = menu_texts(monkeypatch, lambda: tab.show_device_menu("a", QPoint()))
    assert "Recover 2 Err-disabled Ports..." in device and "Check Err-disabled Ports over SSH..." in device
    assert "Recover Err-disabled Port..." not in menu_texts(monkeypatch, lambda: tab.show_device_menu("b", QPoint()))
    assert menu_texts(monkeypatch, lambda: tab.show_port_menu("a", "Gi1/0/5", QPoint()))[0] == "Recover Port..."
    assert "Recover Port..." not in menu_texts(monkeypatch, lambda: tab.show_port_menu("a", "Gi1/0/6", QPoint()))
    assert menu_texts(monkeypatch, lambda: tab.show_link_menu(tab.network_map.links, QPoint()))[0] == \
        "Recover Port..."
    overlay = menu_texts(monkeypatch, lambda: (tab.fill_overlay_menu(), tab.overlay_menu.exec_()))
    assert "Err-disabled Ports" in overlay and "Show Err-disabled Ports" in overlay


class FakePusher:
    """A switch where shutdown / no shutdown brings Gi1/0/5 up, while bpduguard shuts Gi1/0/1 again."""

    def __init__(self, _should_stop=None):
        self.recovered = False
        self.sent = []

    def status(self):
        lines = ["Port Name Status Vlan"]
        lines.append("Gi1/0/1  err-disabled bpduguard")
        lines.append("Gi1/0/5  connected 1" if self.recovered else "Gi1/0/5  err-disabled psecure-violation")
        return "\n".join(lines)

    def run_commands(self, address, commands, names=()):
        answers = []
        for command in commands:
            if command == "show interfaces status":
                answers.append((command, self.status(), True))
            elif command == errdisable.SSH_COMMANDS[0]:
                answers.append((command, "\n".join(line for line in self.status().splitlines()
                                                   if "err-disabled" in line), True))
            else:
                answers.append((command, "", True))
        return answers

    def set_up(self, address, text, applet="", names=()):
        self.sent.append(text)
        self.recovered = True
        return PushOutcome(ok=True)

    def close(self):
        pass


def test_recover_port_window(tab):
    tab.recover_errdisabled([("a", "Gi1/0/1"), ("a", "Gi1/0/5")])
    dialog = tab.errdisable_dialog
    assert dialog is not None and dialog.mode == RECOVER and dialog.table.rowCount() == 2
    assert dialog.sticky_check.isVisibleTo(dialog) and dialog.warning.isVisibleTo(dialog)  # bpduguard shuts again
    assert dialog.table.item(0, 3).text().startswith("BPDU guard saw")
    pusher = FakePusher()
    dialog.login_row.logins = lambda *args, **kwargs: ("logins", "")
    dialog.login_row.pusher_maker = lambda logins: lambda should_stop: pusher
    dialog.wait = 0
    dialog.go()
    dialog.thread.wait(5000)
    for _ in range(3):
        QApplication.processEvents()
    assert pusher.sent == [errdisable.recover_text(["Gi1/0/1", "Gi1/0/5"])]
    assert dialog.table.item(0, 4).text() == "Err-disabled again (bpduguard)"
    assert dialog.table.item(1, 4).text() == "Up: recovered"
    device = tab.network_map.devices["a"]
    assert [port for port, _ in errdisable.ports_of(device)] == ["Gi1/0/1"]
    assert any("Recover Port by " in line and "SW-A Gi1/0/5: Up: recovered" in line for line in tab.monitor.lines)
    assert tab.tabs.tabText(tab.tabs.indexOf(tab.errdisabled_panel)) == "Err-disabled (1)"
    dialog.close()
    assert tab.errdisable_dialog is None


def test_check_over_ssh_window(tab):
    tab.check_errdisabled()
    dialog = tab.errdisable_dialog
    assert [dialog.table.item(row, 0).text() for row in range(dialog.table.rowCount())] == ["SW-A", "SW-B"]
    pusher = FakePusher()
    dialog.login_row.logins = lambda *args, **kwargs: ("logins", "")
    dialog.login_row.pusher_maker = lambda logins: lambda should_stop: pusher
    dialog.go()
    dialog.thread.wait(5000)
    for _ in range(3):
        QApplication.processEvents()
    assert dialog.table.item(0, 2).text() == "2 ports err-disabled"
    assert dialog.table.item(1, 2).text().startswith("2 ports err-disabled")  # The fake says the same of B
    assert errdisable.count(tab.network_map.devices["b"]) == 2
    dialog.close()
