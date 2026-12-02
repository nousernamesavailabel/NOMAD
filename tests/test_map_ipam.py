"""The network map and IPAM: what the map has that its IPAM network lacks, recording it (after review), the Hosts
tab's IPAM column, IPAM names on the logical view, and the Watch log noting new hosts and subnets IPAM lacks."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PyQt5.QtCore import Qt  # noqa: E402
from test_integration import Navigator, Window, app, key, pages  # noqa: E402,F401 (fixtures)
from test_ipam_server import offline_store, plan, server, team_store  # noqa: E402,F401 (fixture)
from test_placement import lab  # noqa: E402

from nomad.ipam.map_compare import DEVICE, HOST, compare_map, map_addresses, short_name  # noqa: E402
from nomad.ipam.reconcile import MAC_DIFFERS, NOT_RECORDED, RECORDED  # noqa: E402
from nomad.ipam.server import ADMIN  # noqa: E402
from nomad.ipam.store import IpamStore  # noqa: E402
from nomad.netmap import l3  # noqa: E402
from nomad.netmap.model import Host  # noqa: E402
from nomad.netmap.watch import WatchResult  # noqa: E402
from nomad.ui import netmap_tab  # noqa: E402
from nomad.ui.map_ipam_dialog import COL_DESCRIPTION, COL_NAME, COL_TICK, RecordDialog  # noqa: E402


def lab_with_hosts():
    network_map = lab()
    network_map.devices["sw1"].mgmt_ip = "10.50.0.2"
    network_map.devices["sw1"].name = "sw1.home.lab"
    network_map.hosts = [Host("aa-aa-aa-aa-aa-01", "sw1", "Gi1/0/5", "10.50.0.20", name="printer"),
                         Host("aa-aa-aa-aa-aa-02", "sw1", "Gi1/0/6", "10.50.0.21"),
                         Host("aa-aa-aa-aa-aa-03", "sw1", "Gi1/0/7", "172.31.0.9"),  # Outside the network
                         Host("aa-aa-aa-aa-aa-04", "sw1", "Gi1/0/8", "0.0.0.0")]
    return network_map


@pytest.fixture
def local(tmp_path):
    store = IpamStore(str(tmp_path / "ipam.db"), user="tester")
    yield store
    store.close()


def lab_network(store):
    network = store.add_network("Lab")
    for cidr in ("10.50.0.0/24", "10.0.12.0/30"):
        store.add_subnet(network.id, cidr)
    return network


def test_map_addresses_and_their_names():
    found = {item.ip: item for item in map_addresses(lab_with_hosts())}
    assert short_name("R1S1.home.lab") == "R1S1" and short_name("10.0.0.1") == "10.0.0.1"
    assert (found["10.50.0.2"].kind, found["10.50.0.2"].name) == (DEVICE, "sw1")  # How it's managed: its name
    assert found["10.50.0.2"].where == "sw1 Vlan50"
    assert found["10.0.12.1"].name == "r1 Gi0/0" and found["10.50.0.3"].name == "sw2 Vlan50"
    assert (found["10.50.0.20"].kind, found["10.50.0.20"].name, found["10.50.0.20"].mac) == \
        (HOST, "printer", "aa-aa-aa-aa-aa-01")
    assert found["10.50.0.20"].where == "sw1 Gi1/0/5"
    assert "0.0.0.0" not in found  # Not worth recording
    assert list(found).count("192.168.1.1") == 1  # On r1 and r2: listed once


def test_device_addresses_are_described_by_kind_and_model():
    network_map = lab_with_hosts()
    sw1 = network_map.devices["sw1"]
    sw1.kind, sw1.platform, sw1.addresses = "switch", "C9300-48P", ["10.50.0.4"]
    found = {item.ip: item for item in map_addresses(network_map)}
    assert found["10.50.0.2"].description == "Switch C9300-48P" == found["10.50.0.4"].description
    assert (found["10.50.0.4"].name, found["10.50.0.4"].device) == ("sw1", "sw1")  # Another address it answers on
    assert found["10.0.12.1"].description == ""  # Kind and model unknown
    assert found["10.50.0.20"].description == ""  # A host's


def test_compared_with_an_ipam_network(local):
    network = lab_network(local)
    local.set_address(network.id, "10.50.0.20", name="printer", mac="AA:AA:AA:AA:AA:01")
    local.set_address(network.id, "10.50.0.21", name="pc", mac="bb-bb-bb-bb-bb-bb")
    found = {item.ip: item for item in compare_map(lab_with_hosts(), local, network.id)}
    assert found["10.50.0.20"].finding.state == RECORDED  # The same MAC, written another way
    assert found["10.50.0.21"].finding.state == MAC_DIFFERS
    assert found["10.50.0.2"].finding.state == NOT_RECORDED
    assert found["172.31.0.9"].finding is None  # Outside the network's subnets: not judged


def test_record_dialog_writes_only_what_is_ticked(app, local):
    network = lab_network(local)
    local.set_address(network.id, "10.50.0.21", name="pc", mac="bb-bb-bb-bb-bb-bb")
    before = {address.ip for address in local.addresses(network.id)}
    dialog = RecordDialog(None, local, network.id, "Lab", compare_map(lab_with_hosts(), local, network.id))
    rows = {dialog.table.item(row, 1).text(): row for row in range(dialog.table.rowCount())}
    assert set(rows) == {"10.0.12.1", "10.0.12.2", "10.50.0.2", "10.50.0.3"}  # The network devices' only
    assert "4 to record" in dialog.status_label.text()
    dialog.hosts_box.setChecked(True)  # And the hosts the switches see
    rows = {dialog.table.item(row, 1).text(): row for row in range(dialog.table.rowCount())}
    assert set(rows) == {"10.0.12.1", "10.0.12.2", "10.50.0.2", "10.50.0.3", "10.50.0.20", "10.50.0.21"}
    assert dialog.table.item(rows["10.50.0.21"], COL_TICK).checkState() == Qt.Unchecked  # MAC differs: you decide
    assert dialog.table.item(rows["10.50.0.20"], COL_TICK).checkState() == Qt.Checked
    assert "Not in IPAM" in dialog.table.item(rows["10.50.0.2"], 7).text()
    assert local.addresses(network.id) and {address.ip for address in local.addresses(network.id)} == before
    dialog.table.item(rows["10.0.12.2"], COL_TICK).setCheckState(Qt.Unchecked)
    dialog.table.item(rows["10.50.0.20"], COL_NAME).setText("lab-printer")  # Renamed first
    dialog.table.item(rows["10.50.0.2"], COL_DESCRIPTION).setText("Access switch")  # Described
    dialog.table.item(rows["10.50.0.21"], COL_TICK).setCheckState(Qt.Checked)  # And update that MAC
    dialog.show_combo.setCurrentIndex(1)  # Filtered: what was ticked stays ticked
    assert "4 to record, 1 MAC address to update" in dialog.status_label.text()
    dialog.record()
    recorded = {address.ip: address for address in local.addresses(network.id)}
    assert set(recorded) == {"10.0.12.1", "10.50.0.2", "10.50.0.3", "10.50.0.20", "10.50.0.21"}
    assert recorded["10.50.0.20"].name == "lab-printer" and recorded["10.50.0.20"].mac == "aa-aa-aa-aa-aa-01"
    assert recorded["10.50.0.2"].name == "sw1" and recorded["10.0.12.1"].name == "r1 Gi0/0"
    assert recorded["10.50.0.2"].description == "Access switch"
    assert (recorded["10.50.0.21"].name, recorded["10.50.0.21"].mac) == ("pc", "aa-aa-aa-aa-aa-02")


def test_recording_offline_in_a_tribe_network_waits(app, server, tmp_path):
    admin = team_store(server, tmp_path, "admin", ADMIN)
    [network] = admin.import_networks([plan()])  # 10.0.0.0/24, with 10.0.0.5 sw1
    team_store(server, tmp_path, "alice").close()
    laptop = offline_store(server, tmp_path)
    network_map = lab_with_hosts()
    network_map.hosts.append(Host("cc-cc-cc-cc-cc-cc", "sw1", "Gi1/0/9", "10.0.0.77", name="field-pc"))
    dialog = RecordDialog(None, laptop, network.id, "11AB SIPR", compare_map(network_map, laptop, network.id),
                          offline=True, hosts=True)
    dialog.record()
    assert laptop.address(network.id, "10.0.0.77").name == "field-pc"
    assert laptop.pending_count() == 1  # Sent when the server can be reached
    laptop.close()


# --------------------------------------------------------------------- On the map page

def test_map_page_shows_and_records_ipam(pages, tmp_path, monkeypatch):
    window, store, network, _, _ = pages
    page = window.netmap_tab
    store.set_address(network.id, "10.50.0.21", name="pc", mac="bb-bb-bb-bb-bb-bb")
    page.show_map(lab_with_hosts(), tmp_path / "lab.nomadmap")
    page.set_ipam_network(key(network))
    table = page.hosts_table
    column = table.columnCount() - 1
    texts = {table.item(row, 1).text(): table.item(row, column).text() for row in range(table.rowCount())}
    assert texts["10.50.0.20"] == "Not in IPAM" and texts["10.50.0.21"].startswith("MAC differs")
    assert texts["172.31.0.9"] == ""  # Another network's, maybe

    nodes = page.l3_nodes
    users = nodes[l3.subnet_key(__import__("ipaddress").ip_network("10.50.0.0/24"))]
    assert users.detail == "" and page.l3_stale  # Worked out only once the logical view is shown
    page.tabs.setCurrentWidget(page.l3_view)
    assert not page.l3_stale
    assert users.detail == "Users · VLAN" and users.tone == ""  # Linked to VLAN 50, where the map has it: well
    elsewhere = next(node for node in nodes.values() if node.kind == l3.SUBNET and node.label == "10.30.0.0/24")
    assert (elsewhere.detail, elsewhere.tone) == ("not in IPAM", "muted")

    def record_all(dialog):
        dialog.record()
        return True
    monkeypatch.setattr(netmap_tab.RecordDialog, "exec_", record_all)
    page.record_in_ipam(devices=["sw1"])
    assert {address.ip for address in store.addresses(network.id)} == {"10.50.0.2", "10.50.0.21"}
    assert "Recorded 1 address in Lab" in page.status_label.text()
    page.record_in_ipam(addresses=["10.50.0.20"])
    assert store.address(network.id, "10.50.0.20").name == "printer"
    texts = {table.item(row, 1).text(): table.item(row, column).text() for row in range(table.rowCount())}
    assert texts["10.50.0.20"] == "In IPAM: printer"

    page.network_map.hosts.append(Host("dd-dd-dd-dd-dd-dd", "sw1", "Gi1/0/10", "10.50.0.99", name="new-pc"))
    page.network_map.devices["r2"].interfaces_l3.append(["10.77.0.1", 24, "Gi0/8"])
    page.log_ipam_news(WatchResult(hosts=["dd-dd-dd-dd-dd-dd"], subnets=[("", "10.77.0.0/24")]))
    log = "\n".join(page.watcher.lines)
    assert "Not in IPAM (Lab): 10.50.0.99 (new-pc)" in log and "Subnet 10.77.0.0/24 isn't in IPAM (Lab)" in log


def test_recording_needs_the_maps_network(pages, tmp_path, monkeypatch):
    window, store, network, _, _ = pages
    page = window.netmap_tab
    page.show_map(lab_with_hosts(), tmp_path / "lab.nomadmap")
    asked = []
    monkeypatch.setattr(page, "choose_ipam_network", lambda: asked.append(True))
    page.record_in_ipam()  # Not tied to a network: asked which first (and nothing recorded when not said)
    assert asked == [True] and store.addresses(network.id) == []


def test_record_in_ipam_from_the_bar_and_map_menu(pages, tmp_path, monkeypatch):
    """The button's clicked signal passes checked=False: it mustn't be taken for a device."""
    window, store, network, _, _ = pages
    page = window.netmap_tab
    page.show_map(lab_with_hosts(), tmp_path / "lab.nomadmap")
    page.set_ipam_network(key(network))
    shown = []

    def look(dialog):
        shown.append(len(dialog.addresses))
        return False
    monkeypatch.setattr(netmap_tab.RecordDialog, "exec_", look)
    # The network devices' 5 addresses in Lab's subnets, and the 4 subnets on r1 and r2 it doesn't have
    assert page.ipam_record_button.text() == "Record in IPAM (9 missing)..."
    assert "5 device addresses and 4 subnets" in page.ipam_record_button.toolTip()
    page.ipam_record_button.click()
    page.update_map_menu()
    next(action for action in page.map_menu.actions() if action.text() == "Record in IPAM (9 missing)...").trigger()
    assert shown == [7, 7]  # Every address on the map in the network's subnets, both times


def test_map_right_click_records_every_selected_device(pages, tmp_path, monkeypatch):
    window, store, network, _, _ = pages
    page = window.netmap_tab
    page.show_map(lab_with_hosts(), tmp_path / "lab.nomadmap")
    page.set_ipam_network(key(network))
    page.tabs.setCurrentWidget(page.view)
    for name in ("sw1", "sw2", "r1"):
        page.view.items_by_key[name].setSelected(True)
    seen = []

    def record_all(dialog):
        seen.append((dialog.windowTitle(), sorted(item.ip for item in dialog.chosen())))
        dialog.record()
        return True
    monkeypatch.setattr(netmap_tab.RecordDialog, "exec_", record_all)
    labels = []

    def choose(menu, *_):
        found = {action.text(): action for action in menu.actions()}
        for action in menu.actions():
            if action.menu() is not None:
                found.update({sub.text(): sub for sub in action.menu().actions()})
        labels.extend(found)
        return found.get("Record 3 Devices' Addresses in IPAM...")
    monkeypatch.setattr(netmap_tab.QMenu, "exec_", choose)
    page.worker = object()  # Even while a crawl runs
    try:
        page.show_device_menu("sw2", None)
    finally:
        page.worker = None
    assert "Record 3 Devices' Addresses in IPAM..." in labels
    # r1's, sw1's and sw2's in Lab's subnets, and r1's in the two subnets Lab doesn't have, added first
    expected = ["10.0.12.1", "10.20.5.1", "10.30.0.1", "10.50.0.2", "10.50.0.3", "192.168.1.1"]
    assert seen == [("Record 3 Devices' Addresses in IPAM", expected)]
    assert sorted(address.ip for address in store.addresses(network.id)) == expected
    assert {"10.20.5.0/24", "10.30.0.0/24"} <= {subnet.cidr for subnet in store.subnets(network.id)}
    assert "10.40.0.0/24" not in {subnet.cidr for subnet in store.subnets(network.id)}  # r2's: not chosen


# --------------------------------------------------------------------- Subnets IPAM lacks, the overlay, watching

def lab_with_subnets():
    """The lab, with a phone VLAN on sw1, a new link r1-r2, and a loopback on r1: subnets Lab doesn't have."""
    network_map = lab_with_hosts()
    sw1 = network_map.devices["sw1"]
    sw1.interfaces_l3.append(["10.60.0.2", 24, "Vlan60"])
    sw1.vlans.append([60, "PHONES"])
    network_map.devices["r1"].interfaces_l3 += [["10.0.13.1", 30, "Gi0/7"], ["10.255.0.1", 32, "Loopback0"]]
    network_map.devices["r2"].interfaces_l3.append(["10.0.13.2", 30, "Gi0/7"])
    return network_map


def tied(pages, tmp_path, network_map):
    window, store, network, _, _ = pages
    page = window.netmap_tab
    page.show_map(network_map, tmp_path / "lab.nomadmap")
    page.set_ipam_network(key(network))
    return window, store, network, page


def test_subnets_the_map_has_that_ipam_lacks(pages, tmp_path):
    from nomad.ipam.map_subnets import lone_loopbacks, missing_subnets
    from nomad.ipam.vlans import VlanStore
    window, store, network, page = tied(pages, tmp_path, lab_with_subnets())
    store.add_subnet(network.id, "10.40.0.128/25", "Half")  # Inside r2's 10.40.0.0/24
    facts = window.integration.facts(key(network))
    found = {item.cidr: item for item in missing_subnets(facts, page.network_map, store.subnets(network.id),
                                                          VlanStore(store), network.id)}
    assert set(found) == {"10.0.13.0/30", "10.10.0.0/24", "10.20.5.0/24", "10.30.0.0/24", "10.40.0.0/24",
                          "10.60.0.0/24"}  # Not 10.255.0.1/32: a loopback's single address
    phones = found["10.60.0.0/24"]
    assert (phones.role, phones.name, phones.gateway, phones.vlan) == ("vlan", "PHONES", "10.60.0.2", 60)
    assert phones.link_text == "New VLAN 60 PHONES in Lab switches" and phones.link[3] is True
    link = found["10.0.13.0/30"]
    assert (link.role, link.name, link.gateway) == ("point-to-point", "r1 Gi0/7 - r2 Gi0/7", "")
    routed = found["10.20.5.0/24"]
    assert (routed.name, routed.gateway, routed.problem) == ("r1 Gi0/2", "10.20.5.1", "")
    assert "IPAM has 10.40.0.128/25 inside it" in found["10.40.0.0/24"].problem
    assert lone_loopbacks(facts) == ["10.255.0.1/32"]


def test_record_dialog_adds_subnets_first(pages, tmp_path, monkeypatch):
    from nomad.ipam.vlans import VlanStore
    window, store, network, page = tied(pages, tmp_path, lab_with_subnets())
    store.add_subnet(network.id, "10.40.0.128/25", "Half")
    dialogs = []

    def look(dialog):
        dialogs.append(dialog)
        return False
    monkeypatch.setattr(netmap_tab.RecordDialog, "exec_", look)
    page.record_map_in_ipam()
    dialog = dialogs[0]
    subnets = {dialog.subnet_table.item(row, 1).text(): row for row in range(dialog.subnet_table.rowCount())}
    assert dialog.subnet_table.item(subnets["10.40.0.0/24"], 0).checkState() == Qt.Unchecked  # Has a problem
    assert dialog.subnet_table.item(subnets["10.60.0.0/24"], 0).checkState() == Qt.Checked
    assert "loopback address on the map (10.255.0.1) isn't in any IPAM subnet" in dialog.subnets_label.text()

    def rows():
        return {dialog.table.item(row, 1).text(): dialog.table.item(row, 7).text()
                for row in range(dialog.table.rowCount())}
    assert rows()["10.60.0.2"] == "Not in IPAM (its subnet is added first)"
    assert "10.40.0.1" not in rows()  # Its subnet isn't ticked
    dialog.subnet_table.item(subnets["10.60.0.0/24"], 0).setCheckState(Qt.Unchecked)
    assert "10.60.0.2" not in rows()  # Nor now
    dialog.subnet_table.item(subnets["10.60.0.0/24"], 0).setCheckState(Qt.Checked)
    dialog.subnet_table.item(subnets["10.60.0.0/24"], 4).setText("Phones")  # Renamed first
    assert "5 subnets to add" in dialog.status_label.text()
    dialog.record()
    added = {subnet.cidr: subnet for subnet in store.subnets(network.id)}
    assert (added["10.60.0.0/24"].name, added["10.60.0.0/24"].gateway) == ("Phones", "10.60.0.2")
    assert "10.40.0.0/24" not in added and "10.0.13.0/30" in added
    domain = next(domain for domain in VlanStore(store).domains() if domain.network_id == network.id)
    vlan = VlanStore(store).vlan(domain.id, 60)
    assert (vlan.name, vlan.subnets) == ("PHONES", ["10.60.0.0/24"])  # Made, and linked
    assert store.address(network.id, "10.60.0.2").name == "sw1 Vlan60"
    assert store.address(network.id, "10.0.13.1").name == "r1 Gi0/7"
    assert store.address(network.id, "10.40.0.1") is None
    assert dialog.subnets_added == 5


def test_not_in_ipam_count_and_overlay(pages, tmp_path):
    from nomad.netmap import overlays
    window, store, network, page = tied(pages, tmp_path, lab())
    for ip in ("10.0.12.1", "10.0.12.2", "10.50.0.2", "10.50.0.3", "192.168.1.1"):
        store.set_address(network.id, ip, name="x")
    page.show_map(page.network_map, page.map_path)  # Drawn again: IPAM has the devices' addresses now
    assert page.ipam_record_button.text() == "Record in IPAM (4 missing)..."  # r1's and r2's other subnets
    page.show_overlay(overlays.NOT_IN_IPAM)
    marks = page.view.overlay.devices
    assert marks["r1"].color == "error" and marks["r1"].label == "2 not in IPAM"
    assert "10.20.5.1 (r1 Gi0/2): its subnet isn't in IPAM" in marks["r1"].note
    assert marks["sw1"].color == "success" and marks["sw1"].label == ""
    assert "Not in IPAM" in page.vlan_label.text()
    store.add_subnet(network.id, "10.20.5.0/24")
    store.add_subnet(network.id, "10.30.0.0/24")
    window.integration.invalidate()  # IPAM changed: the overlay shows it
    assert page.view.overlay.devices["r1"].color == "warning"  # Its subnets are there, its addresses aren't
    assert page.view.overlay.devices["r1"].label == "2 not in IPAM"


def test_logical_view_subnet_offers_adding_it(pages, tmp_path, monkeypatch):
    import ipaddress
    window, store, network, page = tied(pages, tmp_path, lab())
    asked = []
    monkeypatch.setattr(page, "record_in_ipam", lambda **kwargs: asked.append(kwargs))

    def menu_of(cidr):
        labels = {}

        def choose(menu, *_):
            labels.update({action.text(): action for action in menu.actions()})
            return labels.get("Add Subnet to IPAM...") or labels.get("Record Its Addresses in IPAM...")
        monkeypatch.setattr(netmap_tab.QMenu, "exec_", choose)
        page.show_node_menu(l3.subnet_key(ipaddress.ip_network(cidr)), None)
        return labels
    assert "Add Subnet to IPAM..." in menu_of("10.20.5.0/24")
    assert asked[-1] == dict(cidrs=["10.20.5.0/24"], title="Add 10.20.5.0/24 to IPAM")
    assert "Record Its Addresses in IPAM..." in menu_of("10.50.0.0/24")  # Lab has it


def test_watching_keeps_what_ipam_lacks_for_review(pages, tmp_path, monkeypatch):
    window, store, network, page = tied(pages, tmp_path, lab_with_hosts())
    page.network_map.devices["r2"].interfaces_l3.append(["10.77.0.1", 24, "Gi0/8"])
    page.log_ipam_news(WatchResult(devices=["sw2"], hosts=["aa-aa-aa-aa-aa-01"], subnets=[("", "10.77.0.0/24")]))
    assert page.ipam_news == (["sw2"], ["10.50.0.20"], ["10.77.0.0/24"])
    assert not page.watcher.ipam_button.isHidden() and page.watcher.ipam_button.text() == "Review in IPAM (3)..."
    assert "New device sw2: 1 address not in IPAM (10.50.0.3)" in "\n".join(page.watcher.lines)
    dialogs = []

    def look(dialog):
        dialogs.append(dialog)
        return False
    monkeypatch.setattr(netmap_tab.RecordDialog, "exec_", look)
    page.watcher.ipam_button.click()
    dialog = dialogs[0]
    assert dialog.windowTitle() == "New Since Watching: Record in IPAM"
    assert {item.ip for item in dialog.listed()} == {"10.50.0.3", "10.50.0.20", "10.77.0.1"}
    assert [item.cidr for item in dialog.subnets] == ["10.77.0.0/24"]
    assert page.watcher.ipam_button.isHidden() and page.ipam_news == ([], [], [])
