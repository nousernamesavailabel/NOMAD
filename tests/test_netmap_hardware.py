"""The Network Map's Hardware tab: Read Now, the table and its colors, a device's parts and graphs, the Map
Watcher's readings from its summary, changes in the Monitor log, and the Hardware Health overlay."""
import os
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from netmap_fakes import FakeNetwork  # noqa: E402
from PyQt5.QtCore import Qt  # noqa: E402
from PyQt5.QtTest import QTest  # noqa: E402
from PyQt5.QtWidgets import QApplication  # noqa: E402
from test_health import cisco_switch, palo_alto  # noqa: E402
from test_netmap_tab import Window  # noqa: E402

from nomad.netmap import health, health_history, overlays, store  # noqa: E402
from nomad.netmap.model import FIREWALL, SNMP, SWITCH, Device, Link, NetworkMap  # noqa: E402
from nomad.ui import netmap_hardware, netmap_tab  # noqa: E402
from nomad.ui.netmap_hardware import CPU, DEVICE, FANS, FROM, HEALTH  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def tab(app, tmp_path, monkeypatch):
    monkeypatch.setattr(store, "maps_dir", lambda: tmp_path)
    own = health_history.HealthStore(tmp_path / "own-hardware.db")
    monkeypatch.setattr(health_history, "own_store", lambda: own)
    page = netmap_tab.NetworkMapTab(Window())
    page.resize(1200, 800)
    yield page
    page.shutdown()
    own.close()


def settle(condition, ms=5000):
    deadline = time.monotonic() + ms / 1000
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        QTest.qWait(20)
    QApplication.processEvents()


def small_map():
    network_map = NetworkMap(root="sw1", seeds=["10.0.0.2"])
    network_map.devices = {"sw1": Device("sw1", "SW1", "10.0.0.2", kind=SWITCH, source=SNMP),
                           "fw1": Device("fw1", "FW1", "10.0.0.9", kind=FIREWALL, source=SNMP)}
    network_map.links = [Link("sw1", "Gi1/0/1", "fw1", "eth1/1", ["lldp"])]
    return network_map


def with_network(tab, switch=None):
    network = FakeNetwork()
    network.add("10.0.0.2", switch or cisco_switch(cpu5=97, fan2_state=6))
    network.add("10.0.0.9", palo_alto())
    tab.hardware.client_factory = network.client
    tab.snmp_access = lambda address: ("public", 2)
    tab.show_map(small_map())
    return network


def rows(panel):
    table = panel.table
    return {table.item(row, DEVICE).text(): [table.item(row, column).text() for column in range(table.columnCount())]
            for row in range(table.rowCount())}


def test_read_now_fills_the_table_colors_problems_and_logs_them(tab):
    with_network(tab)
    panel = tab.hardware_panel
    assert tab.tabs.tabText(tab.tabs.indexOf(panel)) == "Hardware"
    assert rows(panel)["SW1"][HEALTH] == "Not read"
    panel.read_now()
    settle(lambda: tab.hardware.thread is None and len(tab.hardware.own) == 2)
    found = rows(panel)
    assert found["SW1"][HEALTH] == "Critical" and found["SW1"][CPU] == "97%"
    assert found["SW1"][FANS] == "1 of 2 critical" and found["SW1"][FROM] == "This computer"
    assert found["FW1"][HEALTH] == "Critical"  # Its fan isn't working
    sw1_row = next(row for row in range(panel.table.rowCount()) if panel.table.item(row, DEVICE).text() == "SW1")
    assert panel.table.item(sw1_row, CPU).background().color().alpha() == 55  # Tinted red
    assert "SW1 (10.0.0.2): CPU at 97%" in "\n".join(tab.monitor.lines)
    assert "2 of 2 devices read: 2 critical" in panel.summary_label.text()
    # Kept in this computer's history, under the map's record
    points = health_history.own_store().points(tab.record_shown, "sw1", "cpu", time.time() - 60, time.time() + 1)
    assert [point[1] for point in points] == [97.0]


def test_a_device_s_parts_and_graph(tab):
    with_network(tab)
    panel = tab.hardware_panel
    panel.read_now()
    settle(lambda: tab.hardware.thread is None and len(tab.hardware.own) == 2)
    row = next(row for row in range(panel.table.rowCount()) if panel.table.item(row, DEVICE).text() == "SW1")
    panel.table.selectRow(row)
    parts = {panel.parts.item(index, 0).text(): [panel.parts.item(index, column).text() for column in range(5)]
             for index in range(panel.parts.rowCount())}
    assert parts["Switch 1"][1:4] == ["CPU", "5 s 20%, 1 min 15%, 5 min 97%", "Critical"]
    assert parts["Switch 1 - FAN 1"][2] == "5,280 RPM"
    assert parts["Switch 1 - Inlet Temp Sensor"][4] == "warning over 46 °C, critical over 56 °C"
    settle(lambda: panel.history_of is not None and panel.history.own.get("cpu"))
    assert [name for name, _, _, dashed in panel.graph.series] == ["CPU", "Memory"]
    panel.graph_combo.setCurrentIndex(panel.graph_combo.findData("fan"))
    settle(lambda: panel.history_of is not None and panel.history_of[2] == ("fan:Switch 1 - FAN 1",))
    panel.graph_combo.setCurrentIndex(panel.graph_combo.findData("power"))
    settle(lambda: panel.history_of is not None and panel.history_of[2] == ())
    assert "doesn't say how much power" in panel.graph.note


def test_the_map_watchers_readings_show_and_the_newer_wins(tab):
    with_network(tab)
    reader = tab.hardware
    watcher_reading = health.Reading(time.time() - 30, [health.Cpu("CPU", one_minute=12.0)])
    summary = {"source": "the Map Watcher on CORE", "hardware": health.summary_of({"sw1": watcher_reading})}
    reader.set_watcher(summary)
    assert rows(tab.hardware_panel)["SW1"][FROM] == "Map Watcher"
    assert rows(tab.hardware_panel)["SW1"][CPU] == "12%"
    reader.poll_now()
    settle(lambda: reader.thread is None and reader.own)
    assert rows(tab.hardware_panel)["SW1"][FROM] == "This computer"  # Read just now: newer
    reader.set_watcher({})
    assert rows(tab.hardware_panel)["SW1"][CPU] == "97%"


def test_the_hardware_health_overlay(tab):
    with_network(tab)
    tab.show_hardware_overlay()  # Nothing read yet: it reads first
    assert tab.overlay_shown[0] == overlays.HEALTH
    settle(lambda: tab.hardware.thread is None and len(tab.hardware.own) == 2)
    assert tab.view.overlay.devices["sw1"].color == "error"
    assert tab.view.overlay.devices["sw1"].label.startswith("CPU 97%")
    assert "2 devices read" in tab.vlan_label.text()


def test_the_find_box_filters_the_hardware_tab(tab):
    with_network(tab)
    tab.tabs.setCurrentWidget(tab.hardware_panel)
    tab.find_input.setText("FW1")
    table = tab.hardware_panel.table
    shown = [table.item(row, DEVICE).text() for row in range(table.rowCount()) if not table.isRowHidden(row)]
    assert shown == ["FW1"]
    assert tab.tabs.tabText(tab.tabs.indexOf(tab.hardware_panel)) == "Hardware (1 of 2)"


def test_nothing_to_read_says_so(tab):
    network_map = NetworkMap()
    network_map.devices = {"pc": Device("pc", "PC", "10.0.0.50", kind="host", source=SNMP)}
    tab.show_map(network_map)
    tab.hardware_panel.read_now()
    assert "nothing to read" in tab.hardware_panel.summary_label.text()


def test_graph_draws_without_errors(app):
    graph = netmap_hardware.MetricGraph()
    graph.resize(600, 260)
    now = time.time()
    graph.set_data([("CPU", "#3b82f6", [[now - 600, 10, 10], [now - 300, 20, 20]], False),
                    ("Memory", "#f59e0b", [[now - 300, 40, 40]], True)], "%", now - 3600, now, top=100.0)
    graph.grab()
    x = graph.plot.left() + (3600 - 300) / 3600 * graph.plot.width()  # Over the readings 5 minutes ago
    assert [(name, point[1], dashed) for name, point, dashed in graph.nearest(x)] == \
        [("CPU", 20, False), ("Memory", 40, True)]
    assert graph.nearest(graph.plot.left() + 1) == []  # An hour ago: nothing read
    assert Qt  # Imported for the test module's helpers


def test_a_device_s_transceivers_and_their_light_graph(tab):
    with_network(tab, cisco_switch(rx=-125))
    tab.network_map.devices["sw1"].port_descriptions = {"Te1/1/1": "Uplink to core"}
    panel = tab.hardware_panel
    panel.read_now()
    settle(lambda: tab.hardware.thread is None and len(tab.hardware.own) == 2)
    assert rows(panel)["SW1"][netmap_hardware.OPTICS_COLUMN] == "1 of 2 warning"
    row = next(row for row in range(panel.table.rowCount()) if panel.table.item(row, DEVICE).text() == "SW1")
    panel.table.selectRow(row)
    optics = {panel.optics.item(index, 0).text(): [panel.optics.item(index, column).text()
                                                   for column in range(panel.optics.columnCount())]
              for index in range(panel.optics.rowCount())}
    assert optics["Te1/1/1"][1:5] == ["Warning", "-12.5 dBm", "-2.3 dBm", "33.0 °C"]
    assert optics["Te1/1/1"][netmap_hardware.DESCRIPTION] == "Uplink to core"
    assert optics["Te1/1/2"][1:3] == ["No light", "No light"]
    assert panel.detail_tabs.tabText(1) == "Transceivers (2), 1 with problems"
    rx_cell = next(panel.optics.item(index, netmap_hardware.RX) for index in range(panel.optics.rowCount())
                   if panel.optics.item(index, 0).text() == "Te1/1/1")
    assert "warning under -11.1 dBm" in rx_cell.toolTip() and rx_cell.background().color().alpha() == 55
    # Choosing a transceiver graphs its Rx and Tx
    panel.optics.selectRow(rx_cell.row())
    assert panel.graph_combo.currentData() == health.LIGHT
    settle(lambda: panel.history_of is not None and panel.history_of[2] == ("rx:Te1/1/1", "tx:Te1/1/1")
           and panel.history.own.get("rx:Te1/1/1"))
    assert [name for name, _, _, _ in panel.graph.series] == ["Rx", "Tx"]
    assert panel.graph.value_range(panel.graph.series) == (-15, 0)
    # Another device: no transceivers, so the tab is off
    row = next(row for row in range(panel.table.rowCount()) if panel.table.item(row, DEVICE).text() == "FW1")
    panel.table.selectRow(row)
    assert panel.port == "" and not panel.detail_tabs.isTabEnabled(1)
