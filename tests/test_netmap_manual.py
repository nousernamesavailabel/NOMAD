"""Devices and links added by hand on the Network Map: kept when mapping again, folded into what a crawl finds,
asked over SNMP like the crawl's devices, monitored, and drawn by hand on the map. And devices the crawl found,
corrected by hand."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from netmap_fakes import build_network  # noqa: E402
from PyQt5.QtCore import QEvent, QPoint, QPointF, QSettings, Qt, pyqtSignal  # noqa: E402
from PyQt5.QtGui import QKeySequence, QMouseEvent  # noqa: E402
from PyQt5.QtTest import QTest  # noqa: E402
from PyQt5.QtWidgets import QApplication, QDialog, QMenu, QMessageBox, QShortcut, QWidget  # noqa: E402

from nomad.netmap import export, store  # noqa: E402
from nomad.netmap.crawl import CrawlSettings, Crawler, check_device  # noqa: E402
from nomad.netmap.model import NEIGHBOR, NO_SNMP, ROUTER, SERVER, SNMP, SWITCH, UNCHECKED, UNKNOWN, UNREACHABLE, \
    Device, Host, Link, NetworkMap  # noqa: E402
from nomad.snmp import V1  # noqa: E402
from nomad.ui import netmap_tab  # noqa: E402
from nomad.ui.netmap_dialogs import DeviceDialog, LinkDialog  # noqa: E402
from nomad.ui.netmap_view import LinkItem  # noqa: E402
from nomad.ui.snmp_tab import SnmpTab  # noqa: E402

SETTINGS = dict(seeds=["10.0.0.1"], overrides=[("10.0.0.12/32", "secret")])


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


class Window(QWidget):
    adapter_changed = pyqtSignal(object)
    snapshot_changed = pyqtSignal(object)

    def current_adapter(self):
        return None

    def __getattr__(self, name):
        return lambda *args, **kwargs: None


def crawl(**options):
    network = build_network()
    return Crawler(CrawlSettings(**{**SETTINGS, **options}), client_factory=network.client, pinger=network.ping,
                   echo=network.echo).run()


def closet(key="manual:1", **details):
    """An unmanaged switch added by hand, off acc1."""
    return Device(key=key, **{"name": "closet-sw", "kind": SWITCH, "manual": True, "source": UNCHECKED, **details})


def with_closet(network_map, **details):
    device = closet(**details)
    network_map.devices[device.key] = device
    network_map.add_link(Link("acc1", "Gi1/0/24", device.key, "Port 1", manual=True))
    network_map.hosts.append(Host(mac="", device=device.key, port="Port 3", name="label-printer", manual=True))
    network_map.positions[device.key] = (900.0, 900.0)
    return device


@pytest.fixture
def tab(app, tmp_path, monkeypatch):
    monkeypatch.setattr(store, "maps_dir", lambda: tmp_path)
    page = netmap_tab.NetworkMapTab(Window())
    page.resize(1200, 800)
    network = build_network()
    page.check_device = lambda settings, address: check_device(settings, address, client_factory=network.client,
                                                               pinger=network.ping)
    yield page
    page.shutdown()


def finish_checks(tab):
    for thread in list(tab.check_threads):
        thread.wait(5000)
    QApplication.processEvents()  # The answers arrive as queued signals
    QApplication.processEvents()


# ----------------------------------------------------------------- The model

def test_hand_added_devices_links_and_hosts_carry_over():
    older = crawl()
    with_closet(older)
    newer = crawl()
    folded, left_out = newer.carry_manual(older)
    newer.carry_manual_hosts(older)
    assert (folded, left_out) == ([], 0)
    assert newer.devices["manual:1"].manual and newer.devices["manual:1"] is not older.devices["manual:1"]
    link = next(link for link in newer.links if link.manual)
    assert (link.a, link.a_port, link.b, link.b_port) == ("acc1", "Gi1/0/24", "manual:1", "Port 1")
    assert [host.name for host in newer.hosts if host.device == "manual:1"] == ["label-printer"]  # Just once

    again = NetworkMap.from_json(newer.to_json())  # Saved and opened again
    assert again.devices["manual:1"].manual and next(link for link in again.links if link.manual)


def test_links_to_devices_gone_are_left_out():
    older = crawl()
    with_closet(older)
    older.add_link(Link("pa-fw1", "ethernet1/2", "manual:1", "Port 2", manual=True))
    newer = crawl(scope=["10.0.0.0/30"])  # Only the core read; the firewall isn't there
    del newer.devices["pa-fw1"]
    newer.links = [link for link in newer.links if "pa-fw1" not in (link.a, link.b)]
    _, left_out = newer.carry_manual(older)
    assert left_out == 1


def test_a_device_the_crawl_finds_takes_over_from_the_hand_added_one():
    older = crawl()
    # Added by hand with acc2's address before the crawl could read it: links, hosts, place and group move over
    del older.devices["acc2"]
    older.links = [link for link in older.links if "acc2" not in (link.a, link.b)]
    older.hosts = [host for host in older.hosts if host.device != "acc2"]
    hand = with_closet(older, mgmt_ip="10.0.0.12", name="", note="In the closet")
    older.add_link(Link("pa-fw1", "ethernet1/9", hand.key, "Eth1/2", manual=True))
    group = older.new_group("Head Office")
    older.set_group([hand.key], group.key)
    newer = crawl()
    folded, _ = newer.carry_manual(older)
    newer.carry_groups(older, folded)
    assert [(manual.key, found.key) for manual, found in folded] == [("manual:1", "acc2")]
    assert "manual:1" not in newer.devices
    acc2 = newer.devices["acc2"]
    assert (acc2.manual, acc2.note, acc2.kind) == (False, "In the closet", SWITCH)
    assert any(host.name == "label-printer" and host.device == "acc2" for host in newer.hosts)
    pairs = {frozenset((link.a, link.b)): link for link in newer.links}
    assert pairs[frozenset(("acc1", "acc2"))].manual  # No crawled link between them: kept
    assert pairs[frozenset(("pa-fw1", "acc2"))].manual
    assert newer.group_of["acc2"] == group.key


def test_a_link_drawn_by_hand_goes_when_the_crawl_finds_one():
    network_map = crawl()
    with_closet(network_map, name="acc2")  # The same name as a switch the crawl found
    network_map.add_link(Link("core", "Te1/1/9", "manual:1", "", manual=True))
    folded = network_map.fold_manual_devices()
    assert [found.key for _, found in folded] == ["acc2"]
    core_acc2 = [link for link in network_map.links if {link.a, link.b} == {"core", "acc2"}]
    assert len(core_acc2) == 1 and not core_acc2[0].manual  # The crawl's, not the one drawn by hand

    same = Link("core", "Te1/0/1", "acc1", "Te1/1/1", manual=True)  # The very link the crawl found
    assert not network_map.add_link(same).manual


def test_crawl_from_here_reads_a_hand_added_device_that_answers_snmp():
    first = crawl(scope=["10.0.0.0/30"])
    del first.devices["acc2"]
    first.links = [link for link in first.links if "acc2" not in (link.a, link.b)]
    hand = with_closet(first, mgmt_ip="10.0.0.12", name="", source=SNMP)  # Checked: it answers
    network = build_network()
    newer = Crawler(CrawlSettings(seeds=["10.0.0.12"], overrides=[("10.0.0.12/32", "secret")], trace=False),
                    client_factory=network.client, pinger=network.ping, echo=network.echo, known=first).run()
    assert newer.devices["acc2"].source == SNMP  # Read, not taken for the hand-added one already read
    preview = first.preview_with(newer, {**first.positions, "manual:1": (500.0, 600.0)})  # Dragged while crawling
    assert "manual:1" not in preview.devices and preview.positions["acc2"] == (500.0, 600.0)  # Drawn in its place
    assert "manual:1" not in preview.positions  # So a later snapshot leaves acc2 where it's drawn
    assert "manual:1" in first.devices and "acc2" not in first.devices  # The map open is left as it was
    assert first.hosts[-1].device == "manual:1" and preview.devices["acc2"] is not newer.devices["acc2"]
    first.positions["acc2"] = (0.0, 2000.0)  # Where the live map drew it while crawling (at the bottom)
    added, _ = first.merge_crawl(newer)
    folded = first.fold_manual_devices(new=set(added))
    assert [manual.key for manual, _ in folded] == [hand.key] and "manual:1" not in first.devices
    assert first.positions["acc2"] == (900.0, 900.0)  # Stays where the hand-added one was


# ----------------------------------------------------------------- Asking over SNMP

def test_check_device_says_what_a_crawl_would():
    network = build_network()
    settings = CrawlSettings(**SETTINGS)
    answered = check_device(settings, "10.0.0.12", client_factory=network.client, pinger=network.ping)
    assert answered.source == SNMP and answered.info.name == "acc2"
    no_override = check_device(CrawlSettings(seeds=["10.0.0.12"]), "10.0.0.12", client_factory=network.client,
                               pinger=network.ping)
    assert no_override.source == NO_SNMP and "community string" in no_override.error  # Wrong community
    assert check_device(settings, "10.0.0.254", client_factory=network.client,
                        pinger=network.ping).source == NO_SNMP
    gone = check_device(settings, "10.0.0.99", client_factory=network.client, pinger=network.ping)
    assert gone.source == UNREACHABLE

    device = Device(key="manual:1", mgmt_ip="10.0.0.12", kind=UNKNOWN, manual=True)
    answered.apply(device)
    assert (device.source, device.name, device.kind) == (SNMP, "acc2", SWITCH)
    assert device.found_by == "Added by hand, answers SNMP"
    no_override.apply(device)
    assert device.found_by == "Added by hand, pings, no SNMP" and device.error


# ----------------------------------------------------------------- The dialogs

def test_device_dialog_checks_what_is_entered(app):
    network_map = crawl()
    dialog = DeviceDialog(network_map, linked_to="acc1")
    dialog.name_input.setText("closet-sw")
    dialog.there_port.setEditText("GigabitEthernet1/0/24")
    dialog.here_port.setEditText("Port 1")
    device, link = dialog.values()
    assert (device.key, device.name, device.kind, device.manual, device.source) == ("", "closet-sw", SWITCH, True,
                                                                                    UNCHECKED)
    assert (link.a, link.a_port, link.b, link.b_port, link.manual) == ("acc1", "Gi1/0/24", "", "Port 1", True)
    dialog.ip_input.setText("10.0.0.11")
    with pytest.raises(ValueError, match="acc1"):
        dialog.values()
    dialog.ip_input.setText("10.0.0.300")
    with pytest.raises(ValueError, match="isn't an IP"):
        dialog.values()
    dialog.ip_input.setText("")
    dialog.name_input.setText("ACC2.corp.example")
    with pytest.raises(ValueError, match="already a device called"):
        dialog.values()
    dialog.name_input.setText("")
    with pytest.raises(ValueError, match="name or an IP"):
        dialog.values()

    hand = with_closet(network_map, mgmt_ip="10.0.0.40", source=NO_SNMP, error="Answers ping but not SNMP")
    edit = DeviceDialog(network_map, device=hand)
    assert edit.link_combo is None  # Links are drawn separately once it's on the map
    edit.note_input.setText("Under the desk")
    edited, _ = edit.values()
    assert (edited.key, edited.source, edited.note) == ("manual:1", NO_SNMP, "Under the desk")  # Same address
    edit.ip_input.setText("10.0.0.41")
    assert edit.values()[0].source == UNCHECKED  # A new address: to be asked again


def test_link_dialog_checks_what_is_entered(app):
    network_map = crawl()
    dialog = LinkDialog(network_map, "core", "acc1")
    dialog.a_port.setEditText("Te1/0/1")
    dialog.b_port.setEditText("TenGigabitEthernet1/1/1")
    with pytest.raises(ValueError, match="already on the map"):
        dialog.values()  # The crawl found that one
    dialog.b_port.setEditText("Te1/0/2")
    link = dialog.values()
    assert (link.a, link.b, link.b_port, link.manual) == ("core", "acc1", "Te1/0/2", True)
    dialog.b_combo.setCurrentIndex(dialog.b_combo.findData("core"))
    with pytest.raises(ValueError, match="two different"):
        dialog.values()


# ----------------------------------------------------------------- The page

def accept_with(monkeypatch, dialog_class, fill):
    """Make the page's dialog fill itself in and say OK."""
    class Filled(dialog_class):
        def exec_(self):
            fill(self)
            return QDialog.Accepted
    monkeypatch.setattr(netmap_tab, dialog_class.__name__, Filled)


def test_adding_a_device_checks_it_monitors_it_and_keeps_it(tab, monkeypatch):
    tab.on_crawled(crawl())

    def fill(dialog):
        dialog.name_input.setText("closet-sw")
        dialog.ip_input.setText("10.0.0.253")  # Pings, no SNMP
        dialog.link_combo.setCurrentIndex(dialog.link_combo.findData("acc1"))
        dialog.there_port.setEditText("Gi1/0/24")
    accept_with(monkeypatch, DeviceDialog, fill)
    tab.add_device(linked_to="acc1")
    device = tab.network_map.devices["manual:1"]
    assert "manual:1" in tab.view.items_by_key and tab.view.items_by_key["manual:1"].isSelected()
    assert any(link.manual and {link.a, link.b} == {"acc1", "manual:1"} for link in tab.network_map.links)
    assert "manual:1" in tab.monitor.targets  # Pinged while monitoring, like the rest
    assert "Checking whether it answers SNMP" in tab.status_label.text()

    finish_checks(tab)
    assert device.source == NO_SNMP and "community string" in device.error
    assert "community string" in tab.status_label.text()
    row = next(row for row in export.device_rows(tab.network_map) if row[0] == "closet-sw")
    assert row[export.DEVICE_COLUMNS.index("Found by")] == "Added by hand, pings, no SNMP"
    assert "Added by hand, pings, no SNMP" in netmap_tab.device_html(tab.network_map, "manual:1")
    saved = store.load(tab.map_path)
    assert saved.devices["manual:1"].manual and saved.devices["manual:1"].source == NO_SNMP

    tab.on_crawled(crawl())  # Mapping again: still there, linked, and asked again
    assert tab.network_map.devices["manual:1"].manual
    assert any(link.manual for link in tab.network_map.links)
    assert "manual:1" in tab.checking or tab.check_threads
    finish_checks(tab)
    assert tab.network_map.devices["manual:1"].source == NO_SNMP


def test_an_unreachable_device_monitoring_has_up_is_asked_again_once(tab):
    """Marked unreachable by a check from somewhere it couldn't be reached (another computer of a tribe map), but it
    answers this computer's pings: asked again, once, and the map says it pings."""
    tab.on_crawled(crawl())
    finish_checks(tab)
    asked = []
    checker = tab.check_device
    tab.check_device = lambda settings, address: asked.append(address) or checker(settings, address)
    with_closet(tab.network_map, mgmt_ip="10.0.0.253", source=UNREACHABLE, error="No answer to SNMP or ping.")
    tab.map_changed()
    tab.monitor_check.setChecked(True)
    assert "manual:1" in tab.monitor.targets

    def poll():
        tab.monitor.on_results({key: 2 for key in tab.monitor.targets})
    poll()
    finish_checks(tab)
    assert asked == ["10.0.0.253"] and tab.network_map.devices["manual:1"].source == NO_SNMP
    poll()
    finish_checks(tab)
    assert asked == ["10.0.0.253"]  # Once
    tab.monitor_check.setChecked(False)


def test_adding_a_device_with_no_map_open_starts_one(tab, monkeypatch):
    accept_with(monkeypatch, DeviceDialog, lambda dialog: dialog.name_input.setText("lonely-sw"))
    tab.add_device(place=(10.0, 20.0))
    assert list(tab.network_map.devices) == ["manual:1"]
    assert tab.view.positions()["manual:1"] == (10.0, 20.0)
    # On screen: the redraw keeps the empty view's scroll, which would leave it off in a corner
    shown = tab.view.mapToScene(tab.view.viewport().rect()).boundingRect()
    assert shown.contains(tab.view.items_by_key["manual:1"].sceneBoundingRect())
    assert tab.map_path is not None and store.load(tab.map_path).devices["manual:1"].name == "lonely-sw"
    assert "IP address" in tab.status_label.text()


def test_editing_and_deleting_a_device_added_by_hand(tab, monkeypatch):
    network_map = crawl()
    del network_map.devices["acc2"]  # Not read yet, so its address is free to give the one added by hand
    network_map.links = [link for link in network_map.links if "acc2" not in (link.a, link.b)]
    network_map.hosts = [host for host in network_map.hosts if host.device != "acc2"]
    with_closet(network_map)
    tab.on_crawled(network_map)
    hand = tab.network_map.devices["manual:1"]

    accept_with(monkeypatch, DeviceDialog, lambda dialog: dialog.ip_input.setText("10.0.0.12"))
    tab.edit_device("manual:1")
    finish_checks(tab)
    assert tab.network_map.devices["manual:1"].source == NO_SNMP  # Its community isn't one the page has
    tab.overrides = [("10.0.0.12/32", "secret")]
    tab.check_devices(["manual:1"], announce=True)
    finish_checks(tab)
    assert tab.network_map.devices["manual:1"].source == SNMP  # The page's community override worked
    assert "Crawl from Here" in tab.status_label.text()

    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.Yes)
    tab.delete_devices(["manual:1"])
    assert "manual:1" not in tab.network_map.devices and "manual:1" not in tab.view.items_by_key
    assert not any(link.manual for link in tab.network_map.links)
    assert not any(host.name == "label-printer" for host in tab.network_map.hosts)
    assert hand.key not in store.load(tab.map_path).devices


def test_drawing_a_link_on_the_map(tab, monkeypatch):
    tab.on_crawled(crawl())
    tab.tabs.setCurrentWidget(tab.view)
    tab.show()
    QApplication.processEvents()
    ports = {}

    def fill(dialog):
        ports["ends"] = (dialog.a_combo.currentData(), dialog.b_combo.currentData())
        dialog.a_port.setEditText("Gi1/0/48")
    accept_with(monkeypatch, LinkDialog, fill)
    tab.draw_link_from("acc1")
    assert tab.view.drawing is not None
    target = tab.view.mapFromScene(tab.view.items_by_key["acc2"].pos())
    QApplication.sendEvent(tab.view.viewport(), QMouseEvent(QEvent.MouseMove, QPointF(target), Qt.NoButton,
                                                            Qt.NoButton, Qt.NoModifier))
    # The line now ends under the mouse, on top of acc2: the click still finds acc2 beneath it
    assert tab.view.drawing[1].line().p2() == tab.view.mapToScene(target)
    QTest.mouseClick(tab.view.viewport(), Qt.LeftButton, Qt.NoModifier, target)
    assert tab.view.drawing is None and ports["ends"] == ("acc1", "acc2")
    drawn = next(link for link in tab.network_map.links if link.manual)
    assert (drawn.a, drawn.a_port, drawn.b) == ("acc1", "Gi1/0/48", "acc2")
    line = next(item for item in tab.view.link_items if drawn in item.links)
    assert isinstance(line, LinkItem) and line.manual
    row = next(row for row in range(tab.links_table.rowCount())
               if tab.links_table.item(row, 0).data_object.link is drawn)
    assert tab.links_table.item(row, export.LINK_COLUMNS.index("Seen by")).text() == "Drawn by hand"

    tab.draw_link_from("core")  # A click on the background stops
    QTest.mouseClick(tab.view.viewport(), Qt.LeftButton, Qt.NoModifier, QPoint(2, 2))
    assert tab.view.drawing is None and sum(link.manual for link in tab.network_map.links) == 1

    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.Yes)
    tab.delete_links([drawn])
    assert drawn not in tab.network_map.links
    tab.hide()


def test_links_not_seen_are_faint_and_can_be_removed(tab, monkeypatch):
    network_map = crawl()
    unseen = next(link for link in network_map.links if {link.a, link.b} == {"core", "acc2"})
    unseen.unseen_by, unseen.unseen_since = "core", "2026-10-28T09:30:00"
    tab.on_crawled(network_map)
    line = next(item for item in tab.view.link_items if unseen in item.links)
    assert line.unseen and "Not seen by core.corp.example since 2026-10-28 09:30" in line.toolTip()
    row = next(row for row in range(tab.links_table.rowCount())
               if tab.links_table.item(row, 0).data_object.link is unseen)
    assert tab.links_table.item(row, export.LINK_COLUMNS.index("Seen by")).text() == \
        "CDP (not seen by core.corp.example since 2026-10-28)"
    menu, actions = QMenu(), {}
    tab.add_link_actions(menu, actions, line.links)
    assert "Remove Link Not Seen" in [action.text() for action in actions]

    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.Yes)
    tab.remove_unseen_links(tab.network_map.unseen_links())
    assert unseen not in tab.network_map.links and not tab.network_map.unseen_links()
    assert not any(unseen in item.links for item in tab.view.link_items)


def by_hand_menu(tab, key, keys):
    menu, actions = QMenu(), {}
    tab.add_by_hand_actions(menu, actions, key, keys)
    return {action.text(): handler for action, handler in actions.items()}


def test_add_link_links_the_devices_selected(tab, monkeypatch):
    tab.on_crawled(crawl())
    ends = []

    class Asked(LinkDialog):  # Note the ends it's opened with, and cancel
        def exec_(self):
            ends.append((self.a_combo.currentData(), self.b_combo.currentData()))
            return QDialog.Rejected
    monkeypatch.setattr(netmap_tab, "LinkDialog", Asked)
    by_hand_menu(tab, "acc1", ["acc1", "acc2"])["Add Link..."]()  # Two selected: the link between them
    assert ends == [("acc1", "acc2")]
    by_hand_menu(tab, "acc1", ["acc1"])["Add Link..."]()  # Only this one: choose the other end
    assert ends[-1][0] == "acc1" and len(ends) == 2

    tab.view.items_by_key["core"].setSelected(True)
    tab.view.items_by_key["rtr1"].setSelected(True)
    monkeypatch.setattr(QMenu, "exec_", lambda menu, *args: next(action for action in menu.actions()
                                                                  if action.text() == "Add Link..."))
    tab.show_background_menu(tab.view.mapToScene(QPoint(2, 2)), QPoint(2, 2))
    assert set(ends[-1]) == {"core", "rtr1"}  # The background's Add Link: between the two selected


def test_link_to_each_of_the_others_selected(tab, monkeypatch):
    tab.on_crawled(crawl())
    network_map = tab.network_map
    others = [key for key in network_map.devices if key != "acc1"]
    linked = {link.other("acc1") for link in network_map.links if "acc1" in (link.a, link.b)}
    assert linked and set(others) - linked
    menu = by_hand_menu(tab, "acc1", ["acc1"] + others)
    assert "Add Link..." not in menu
    asked = []
    monkeypatch.setattr(QMessageBox, "question", lambda *args: asked.append(args[2]) or QMessageBox.Yes)
    before = len(network_map.links)
    menu[f"Link to the {len(others)} Others Selected..."]()
    new = [link for link in tab.network_map.links if link.manual]
    assert len(tab.network_map.links) == before + len(set(others) - linked)
    assert {link.b for link in new} == set(others) - linked and all(link.a == "acc1" for link in new)
    assert "already linked" in asked[0]
    asked.clear()
    tab.link_to_each("acc1", others)  # All linked now: nothing to ask
    assert not asked and "already linked to all" in tab.status_label.text()


# ----------------------------------------------------------------- Devices the crawl found, corrected by hand

def test_a_correction_remembers_what_the_crawl_found():
    device = Device(key="rtr1", name="rtr1", mgmt_ip="10.0.0.254", kind=ROUTER)
    device.correct("mgmt_ip", "10.0.0.253")
    device.correct("mgmt_ip", "10.0.0.252")  # Corrected again: still what the crawl found underneath
    device.correct("kind", SWITCH)
    assert device.corrected == {"mgmt_ip": ["10.0.0.254", "10.0.0.252"], "kind": [ROUTER, SWITCH]}
    assert device.corrections() == {"mgmt_ip": "10.0.0.252", "kind": SWITCH}
    device.correct("kind", ROUTER)  # Back to what was found: no longer a correction
    assert list(device.corrected) == ["mgmt_ip"]
    again = NetworkMap.from_json(NetworkMap(devices={"rtr1": device}).to_json()).devices["rtr1"]
    assert again.corrected == {"mgmt_ip": ["10.0.0.254", "10.0.0.252"]}
    again.forget_corrections()
    assert (again.mgmt_ip, again.corrected) == ("10.0.0.254", {})


def test_the_crawl_asks_a_device_where_it_was_corrected_to_and_keeps_the_corrections():
    corrections = {"rtr1": {"mgmt_ip": "10.0.0.99"},  # CDP's address was wrong: asked here (nothing answers)
                   "acc2": {"kind": SERVER, "name": "esx-host"},  # Not a network device: shown, not asked
                   "pa-fw1": {"note": "Rack 4"}}
    network_map = crawl(corrections=corrections)
    rtr1, acc2, firewall = (network_map.devices[key] for key in ("rtr1", "acc2", "pa-fw1"))
    assert (rtr1.mgmt_ip, rtr1.source) == ("10.0.0.99", UNREACHABLE)  # Not 10.0.0.254, which pings
    assert rtr1.corrected == {"mgmt_ip": ["10.0.0.254", "10.0.0.99"]}
    assert (acc2.kind, acc2.name, acc2.source) == (SERVER, "esx-host", NEIGHBOR)
    assert acc2.corrected == {"kind": [SWITCH, SERVER], "name": ["acc2", "esx-host"]}
    assert firewall.source == SNMP and firewall.note == "Rack 4"


def test_crawl_from_here_keeps_corrections_on_devices_it_reads_again():
    first = crawl()
    first.devices["pa-fw1"].correct("name", "edge-fw")
    newer = crawl(seeds=["10.0.0.5"])  # Started without the corrections
    first.merge_crawl(newer)
    assert first.devices["pa-fw1"].name == "edge-fw" and first.devices["pa-fw1"].corrected


def test_correcting_a_device_the_crawl_found(tab, monkeypatch):
    tab.on_crawled(crawl())
    assert tab.network_map.devices["rtr1"].mgmt_ip == "10.0.0.254"

    def fill(dialog):
        assert "Found by the crawl" in dialog.findChildren(netmap_tab.QLabel)[0].text()
        dialog.ip_input.setText("10.0.0.253")
        dialog.kind_combo.setCurrentIndex(dialog.kind_combo.findData(SERVER))
    accept_with(monkeypatch, DeviceDialog, fill)
    tab.edit_device("rtr1")
    rtr1 = tab.network_map.devices["rtr1"]
    assert not rtr1.manual and (rtr1.mgmt_ip, rtr1.kind) == ("10.0.0.253", SERVER)
    assert any("rtr1" in (link.a, link.b) for link in tab.network_map.links)  # Its links stay
    assert "answers SNMP at 10.0.0.253" in tab.status_label.text()
    finish_checks(tab)
    assert tab.network_map.devices["rtr1"].source == NO_SNMP  # Asked at the corrected address
    assert "IP address (the crawl found 10.0.0.254)" in netmap_tab.device_html(tab.network_map, "rtr1")
    assert tab.crawl_settings([]).corrections == {"rtr1": {"mgmt_ip": "10.0.0.253", "kind": SERVER}}
    assert store.load(tab.map_path).devices["rtr1"].corrected["kind"] == [ROUTER, SERVER]

    tab.on_crawled(crawl(corrections=tab.crawl_settings([]).corrections))  # Mapping again: still corrected
    assert tab.network_map.devices["rtr1"].mgmt_ip == "10.0.0.253"

    tab.forget_corrections("rtr1")
    rtr1 = tab.network_map.devices["rtr1"]
    assert (rtr1.mgmt_ip, rtr1.kind, rtr1.corrected) == ("10.0.0.254", ROUTER, {})


def test_snmp_details_get_the_community_the_device_answered_to(tab, monkeypatch):
    network = build_network()
    events = []
    Crawler(CrawlSettings(**SETTINGS), client_factory=network.client, pinger=network.ping, echo=network.echo,
            events=lambda kind, *details: events.append((kind, details))).run()
    assert ("community", ("10.0.0.12", "secret")) in events  # Its subnet's community, not public
    assert check_device(CrawlSettings(**SETTINGS), "10.0.0.12", client_factory=network.client,
                        pinger=network.ping).community == "secret"

    tab.communities, tab.overrides, tab.version = ["first", "second"], [("10.9.0.0/16", "branch")], V1
    assert tab.snmp_access("10.0.0.5") == ("first", V1)  # Not read yet: the first the map would try
    assert tab.snmp_access("10.9.1.1") == ("branch", V1)
    tab.on_crawl_event("community", ("10.0.0.5", "second"))
    assert tab.snmp_access("10.0.0.5") == ("second", V1)

    asked = []
    monkeypatch.setattr(tab.host_actions, "snmp", lambda *args: asked.append(args))
    pages = type("Page", (), {"saved_matches": lambda self, *args: []})()
    tab.window.terminal_tab = tab.window.scp_tab = pages
    menu = QMenu()
    actions = tab.host_actions.add_to(menu, "10.0.0.5", snmp=tab.snmp_access("10.0.0.5"))
    next(run for action, run in actions.items() if action.text() == "SNMP Details")()
    assert asked == [("10.0.0.5", "second", V1)]


def test_the_snmp_page_takes_the_community_and_version(app):
    page = SnmpTab(Window())
    page.start = lambda mode: None  # Not reading anything here
    page.query_host("10.0.0.5", "secret", V1)
    assert (page.host_input.text(), page.community_input.text(), page.version_combo.currentText()) == \
        ("10.0.0.5", "secret", "v1")
    page.query_host("10.0.0.6")  # From the Sweep page: keeps what's typed
    assert page.community_input.text() == "secret"


def test_the_snmp_page_takes_a_v3_user(app):
    from nomad.snmpv3 import V3User
    user = V3User("nomad", "sha256", "authpass1", "aes256", "privpass1")
    page = SnmpTab(Window())
    page.start = lambda mode: None
    assert page.v3_row.isHidden() and not page.community_input.isHidden()
    page.query_host("10.0.0.5", user, None)
    assert page.version_combo.currentText() == "v3" and page.v3_user() == user
    assert not page.v3_row.isHidden() and page.community_input.isHidden()
    page.auth_combo.setCurrentIndex(page.auth_combo.findData("none"))
    assert not page.priv_combo.isEnabled() and page.v3_user().level == "noAuthNoPriv"


def test_the_credentials_dialog_takes_v3_users_and_subnet_users(app):
    from nomad.snmpv3 import V3User
    from nomad.ui.netmap_dialogs import CommunitiesDialog
    user = V3User("nomad", "sha", "authpass1", "aes128", "privpass1")
    dialog = CommunitiesDialog(["public"], [("10.1.0.0/16", user)], V1, 2000, v3_users=[user], v3_first=False)
    assert dialog.table.item(0, 1).text() == "v3:nomad"
    communities, overrides, version, _, users, v3_first = dialog.values()
    assert (communities, overrides, version, users, v3_first) == (["public"], [("10.1.0.0/16", user)], V1, [user],
                                                                 False)
    dialog.table.item(0, 1).setText("v3:ghost")
    with pytest.raises(ValueError, match="ghost"):
        dialog.values()
    dialog.table.item(0, 1).setText("branch")
    dialog.users_table.add_user()
    dialog.users_table.cellWidget(1, 0).setText("second")
    dialog.users_table.cellWidget(1, 2).setText("short")
    with pytest.raises(ValueError, match="at least 8"):
        dialog.values()
    dialog.users_table.removeRow(1)
    dialog.communities_table.removeRow(0)
    assert dialog.values()[0] == [] and dialog.values()[4] == [user]  # Users alone are enough


def test_the_credentials_dialog_says_which_maps_use_each(app):
    from nomad.netmap.credlib import ALL, ALL_TRIBE, CHOSEN, UseOn
    from nomad.snmpv3 import V3User
    from nomad.ui.netmap_dialogs import CommunitiesDialog, V3UsersTable
    user = V3User("nomad", "sha", "authpass1", "aes128", "privpass1")
    here, other = "local:open", "local:other"
    picked = []

    def choose(use):
        picked.append(use)
        return frozenset([here, other, "tribe:4"])
    dialog = CommunitiesDialog(["public", "lab"], [], V1, 2000, v3_users=[user],
                               uses={"c:lab": UseOn(CHOSEN, frozenset([other])), "u:nomad": UseOn(ALL_TRIBE)},
                               here=here, choose_maps=choose, tribe_available=True)
    table = dialog.communities_table
    lab = table.cellWidget(1, 1)
    assert table.cellWidget(0, 1).currentText() == "All maps" and lab.currentText() == "1 chosen map"
    assert table.item(1, 0).toolTip() == "Not tried on this map."  # Grayed: only on the other map
    lab.on_activated(lab.findData("this"))
    assert lab.use == UseOn(CHOSEN, frozenset([here])) and table.item(1, 0).toolTip() == ""
    lab.on_activated(lab.findData("choose"))
    assert lab.use.maps == frozenset([here, other, "tribe:4"]) and lab.currentText() == "3 chosen maps"
    dialog.add_new_community()
    table.item(2, 0).setText("new")
    assert table.cellWidget(2, 1).currentText() == "This map"  # One added here is for this map
    table.setCurrentCell(2, 0)
    dialog.move_up()
    rows = dialog.rows()
    assert [(row.origin, row.credential) for row in rows] == [("c:public", "public"), (None, "new"),
                                                               ("c:lab", "lab"), ("u:nomad", user)]
    assert rows[0].use == UseOn(ALL) and rows[2].use.maps == frozenset([here, other, "tribe:4"])
    assert dialog.users_table.cellWidget(0, len(V3UsersTable.COLUMNS)).currentText() == "All maps + tribe maps"
    table.item(1, 0).setText("public")
    with pytest.raises(ValueError, match="twice"):
        dialog.values()


def test_the_credentials_dialog_can_go_on_to_the_switch_config(app, monkeypatch):
    from nomad.ui.netmap_dialogs import CommunitiesDialog
    dialog = CommunitiesDialog(["corp-ro"], [], V1, 2000)
    dialog.accept_and_build()
    assert dialog.build_config and dialog.result() == QDialog.Accepted
    dialog = CommunitiesDialog([], [], V1, 2000)
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: None)
    dialog.accept_and_build()  # Nothing to try: it stays open, and OK later doesn't build
    assert not dialog.build_config and dialog.result() != QDialog.Accepted


def test_deleting_a_device_the_crawl_found_keeps_it_off_the_map(tab, monkeypatch):
    tab.on_crawled(crawl())
    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.Yes)
    tab.delete_devices(["acc2"])
    assert "acc2" not in tab.network_map.devices and "acc2" not in tab.view.items_by_key
    assert tab.network_map.deleted == {"acc2": ["acc2", ["10.0.0.12"]]}
    assert store.load(tab.map_path).deleted == tab.network_map.deleted

    settings = tab.crawl_settings(["10.0.0.1"])  # Mapping again
    assert settings.deleted == {"acc2": ["10.0.0.12"]}
    network = build_network()
    tab.on_crawled(Crawler(settings, client_factory=network.client, pinger=network.ping, echo=network.echo).run())
    assert "acc2" not in tab.network_map.devices and "acc2" in tab.network_map.deleted

    menu_texts = []
    monkeypatch.setattr(QMenu, "exec_", lambda menu, *args: menu_texts.extend(a.text() for a in menu.actions()))
    tab.show_background_menu(tab.view.mapToScene(0, 0), QPoint(0, 0))
    assert "Deleted Devices (1)..." in menu_texts

    def choose(dialog):
        dialog.table.selectRow(0)
    accept_with(monkeypatch, netmap_tab.DeletedDevicesDialog, choose)
    tab.show_deleted_devices()
    assert not tab.network_map.deleted
    tab.on_crawled(crawl())
    assert "acc2" in tab.network_map.devices


def test_delete_key_deletes_the_devices_selected(tab, monkeypatch):
    tab.on_crawled(crawl())
    monkeypatch.setattr(QMessageBox, "question", lambda *args: QMessageBox.Yes)
    tab.tabs.setCurrentWidget(tab.devices_table)
    row = tab.table_rows(tab.devices_table, "rtr1")[0]
    tab.devices_table.selectRow(row)
    shortcut = next(item for item in tab.devices_table.findChildren(QShortcut)
                    if item.key() == QKeySequence(QKeySequence.Delete))
    shortcut.activated.emit()  # Offscreen windows aren't active, so a key press doesn't reach shortcuts
    assert "rtr1" not in tab.network_map.devices and "rtr1" in tab.network_map.deleted


def test_check_snmp_again_on_a_device_the_crawl_found(tab, monkeypatch):
    from netmap_fakes import CISCO_ROUTER, Device
    tab.on_crawled(crawl())
    network = build_network()
    read = []
    monkeypatch.setattr(tab, "crawl_from", read.append)
    tab.check_device = lambda settings, address: check_device(settings, address, client_factory=network.client,
                                                              pinger=network.ping)
    tab.check_devices(["rtr1"], announce=True)
    finish_checks(tab)
    assert read == [] and "still doesn't answer SNMP" in tab.status_label.text()
    network.add("10.0.0.254", Device("rtr1.corp.example", "Cisco IOS Software, ISR", CISCO_ROUTER))
    tab.check_devices(["rtr1"], announce=True)
    finish_checks(tab)
    assert read == ["10.0.0.254"] and "answers SNMP now: reading it" in tab.status_label.text()
