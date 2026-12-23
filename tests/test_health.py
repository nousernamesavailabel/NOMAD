"""Hardware health (netmap/health.py): CPU, memory, temperatures, fans and power supplies read over SNMP from Cisco,
Palo Alto, Linux and Aruba devices, judged, logged and shared."""
from netmap_fakes import CISCO_SWITCH, PALO_ALTO, Device, FakeNetwork, number, oid, string

from nomad.netmap import health
from nomad.netmap.health import CRITICAL, FAN, OK, POWER, TEMPERATURE, WARNING
from nomad.snmp import GAUGE32, OBJECT_ID, Value, parse_oid


def gauge(value):
    return Value(GAUGE32, value)


def cisco_switch(cpu5=12, fan2_state=1, temperature=41, rx=-31):
    device = Device("SW1", "Cisco IOS Software, Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4",
                    CISCO_SWITCH)
    # A two-member stack: a CPU each, named for its member
    for index, physical, values in ((1, 1000, (20, 15, cpu5)), (2, 2000, (5, 4, 3))):
        device.set(health.CPU_ENTRY, health.CPU_PHYSICAL, index, number(physical))
        for column, value in zip(health.CPU_REV, values):
            device.set(health.CPU_ENTRY, column, index, gauge(value))
    device.set(health.ENT_PHYSICAL_NAME, 1000, string("Switch 1"))
    device.set(health.ENT_PHYSICAL_NAME, 2000, string("Switch 2"))
    # Enhanced memory pools: Processor and I/O on each member
    for entity, pool, name, used, free in ((1000, 1, "Processor", 400, 600), (1000, 2, "lsmpi_io", 3, 1),
                                           (2000, 1, "Processor", 300, 700)):
        device.set(health.CEMP_ENTRY, health.CEMP_NAME, entity, pool, string(name))
        device.set(health.CEMP_ENTRY, health.CEMP_USED, entity, pool, gauge(used * 2 ** 20))
        device.set(health.CEMP_ENTRY, health.CEMP_FREE, entity, pool, gauge(free * 2 ** 20))
    # ENVMON: fans and supplies by state, an inlet temperature
    device.set(health.ENVMON_FAN, 2, 1, string("Switch 1 - FAN 1"))
    device.set(health.ENVMON_FAN, 3, 1, number(1))
    device.set(health.ENVMON_FAN, 2, 2, string("Switch 1 - FAN 2"))
    device.set(health.ENVMON_FAN, 3, 2, number(fan2_state))
    device.set(health.ENVMON_SUPPLY, 2, 1, string("Switch 1 - Power Supply A"))
    device.set(health.ENVMON_SUPPLY, 3, 1, number(1))
    device.set(health.ENVMON_SUPPLY, 2, 2, string("Switch 1 - Power Supply B"))
    device.set(health.ENVMON_SUPPLY, 3, 2, number(5))  # Empty bay
    device.set(health.ENVMON_TEMPERATURE, 2, 1, string("Switch 1 - Inlet"))
    device.set(health.ENVMON_TEMPERATURE, 3, 1, gauge(39))
    device.set(health.ENVMON_TEMPERATURE, 6, 1, number(1))
    # CISCO-ENTITY-SENSOR-MIB: the inlet temperature with thresholds, a fan's speed, and two SFPs: Te1/1/1 lit
    # (receiving rx tenths of a dBm), Te1/1/2 with no light coming in
    for index, kind, name, value, scale, precision in (
            (1010, health.CELSIUS, "Switch 1 - Inlet Temp Sensor", temperature, 9, 0),
            (1011, health.RPM, "Switch 1 - FAN 1 Speed", 5280, 9, 0),
            (1012, health.CELSIUS, "Te1/1/1 Module Temperature Sensor", 33, 9, 0),
            (1013, health.VOLTS_DC, "Te1/1/1 Supply Voltage Sensor", 329, 9, 2),
            (1014, health.AMPERES, "Te1/1/1 Bias Current Sensor", 65, 8, 1),
            (1015, health.DBM, "Te1/1/1 Transmit Power Sensor", -23, 9, 1),
            (1016, health.DBM, "Te1/1/1 Receive Power Sensor", rx, 9, 1),
            (1020, health.CELSIUS, "Te1/1/2 Module Temperature Sensor", 30, 9, 0),
            (1021, health.DBM, "Te1/1/2 Transmit Power Sensor", -25, 9, 1),
            (1022, health.DBM, "Te1/1/2 Receive Power Sensor", -400, 9, 1),
            (1030, health.VOLTS_DC, "Switch 1 - 3.3V Sensor", 33, 9, 1)):  # The box's voltage: not shown
        device.set(health.CISCO_SENSOR_ENTRY, health.SENSOR_TYPE, index, number(kind))
        device.set(health.CISCO_SENSOR_ENTRY, health.SENSOR_SCALE, index, number(scale))
        device.set(health.CISCO_SENSOR_ENTRY, health.SENSOR_PRECISION, index, number(precision))
        device.set(health.CISCO_SENSOR_ENTRY, health.SENSOR_VALUE, index, number(value))
        device.set(health.CISCO_SENSOR_ENTRY, health.SENSOR_STATUS, index, number(1))
        device.set(health.ENT_PHYSICAL_NAME, index, string(name))
    # Minor over 46 °C, major over 56 °C; Te1/1/1's receive power: minor under -11.1 dBm, major under -15.1 dBm,
    # minor over 1.0 dBm, major over 4.0 dBm; Te1/1/2's: major under -15.1 dBm
    for index, threshold, severity, relation, value in (
            (1010, 1, 10, 3, 46), (1010, 2, 20, 3, 56),
            (1016, 1, 20, 1, -151), (1016, 2, 10, 1, -111), (1016, 3, 10, 3, 10), (1016, 4, 20, 3, 40),
            (1022, 1, 20, 1, -151)):
        device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_SEVERITY, index, threshold, number(severity))
        device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_RELATION, index, threshold, number(relation))
        device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_VALUE, index, threshold, number(value))
    return device


def palo_alto():
    device = Device("FW1", "Palo Alto Networks PA-3220 series firewall", PALO_ALTO)
    device.set(health.HR_PROCESSOR_LOAD, 1, number(9))
    device.set(health.HR_PROCESSOR_LOAD, 2, number(31))
    device.set(health.HR_DEVICE_DESCR, 1, string("Management Plane"))
    device.set(health.HR_DEVICE_DESCR, 2, string("Data Plane"))
    entry = health.HR_STORAGE_ENTRY
    device.set(entry, health.HR_STORAGE_TYPE, 1, Value(OBJECT_ID, parse_oid(health.HR_STORAGE_RAM)))
    device.set(entry, health.HR_STORAGE_TYPE, 2, Value(OBJECT_ID, parse_oid("1.3.6.1.2.1.25.2.1.4")))
    device.set(entry, health.HR_STORAGE_DESCR, 1, string("Physical memory"))
    device.set(entry, health.HR_STORAGE_UNITS, 1, number(1024))
    device.set(entry, health.HR_STORAGE_SIZE, 1, number(16 * 2 ** 20))
    device.set(entry, health.HR_STORAGE_USED, 1, number(15 * 2 ** 20))  # 93.75%: amber
    for index, kind, name, value, scale in ((10, health.CELSIUS, "Temperature @ CPU", 47, 9),
                                            (11, health.RPM, "Fan #1 RPM", 7200, 9),
                                            (12, health.WATTS, "Power Supply #1 Watts", 120500, 8)):
        device.set(health.SENSOR_ENTRY, health.SENSOR_TYPE, index, number(kind))
        device.set(health.SENSOR_ENTRY, health.SENSOR_SCALE, index, number(scale))
        device.set(health.SENSOR_ENTRY, health.SENSOR_PRECISION, index, number(0))
        device.set(health.SENSOR_ENTRY, health.SENSOR_VALUE, index, number(value))
        device.set(health.SENSOR_ENTRY, health.SENSOR_STATUS, index, number(1 if kind != health.RPM else 3))
        device.set(health.ENT_PHYSICAL_NAME, index, string(name))
    return device


def read(device, address="10.0.0.9", cache=None, clock=lambda: 1000.0):
    network = FakeNetwork()
    network.add(address, device)
    return health.read_device(network.client(address, "public", 2), cache or health.DeviceCache(), clock)


def test_cisco_stack_cpu_memory_envmon_and_entity_sensors():
    reading = read(cisco_switch())
    assert [(cpu.name, cpu.five_seconds, cpu.one_minute, cpu.five_minutes) for cpu in reading.cpus] == \
        [("Switch 1", 20, 15, 12), ("Switch 2", 5, 4, 3)]
    assert reading.cpu == 12  # The busier member's 5-minute average
    assert [pool.name for pool in reading.pools] == ["Processor (Switch 1)", "Processor (Switch 2)"]
    assert reading.memory == 40
    names = {(sensor.kind, sensor.name): sensor for sensor in reading.sensors}
    # The entity sensor's temperature (with thresholds) replaces ENVMON's; the SFP's is left out
    assert (TEMPERATURE, "Switch 1 - Inlet") not in names
    inlet = names[(TEMPERATURE, "Switch 1 - Inlet Temp Sensor")]
    assert (inlet.value, inlet.state) == (41, OK)
    assert inlet.note == "warning over 46 °C, critical over 56 °C"
    assert not any("Te1/1/1" in name for _, name in names)
    # The fan's speed goes on ENVMON's fan of that name
    assert names[(FAN, "Switch 1 - FAN 1")].value == 5280
    assert names[(FAN, "Switch 1 - FAN 2")].value is None
    assert names[(POWER, "Switch 1 - Power Supply B")].state == health.ABSENT
    assert reading.state() == OK
    assert reading.kind_summary(FAN) == "2 OK (5,280 RPM)"
    assert reading.kind_summary(POWER) == "1 OK"  # The empty bay isn't counted


def test_thresholds_fan_states_and_cpu_limits_judge_the_device():
    reading = read(cisco_switch(cpu5=97, fan2_state=6, temperature=50))
    names = {sensor.name: sensor for sensor in reading.sensors}
    assert names["Switch 1 - Inlet Temp Sensor"].state == WARNING
    assert (names["Switch 1 - FAN 2"].state, names["Switch 1 - FAN 2"].note) == (CRITICAL, "not functioning")
    assert reading.cpu_state() == CRITICAL
    assert reading.state() == CRITICAL
    assert [text for _, text in reading.problems()] == [
        "CPU at 97% (critical at 95%)", "Switch 1 - FAN 2 critical (not functioning)",
        "Switch 1 - Inlet Temp Sensor warning (50 °C, over 46 °C)"]
    assert reading.kind_summary(FAN) == "1 of 2 critical"


def test_palo_alto_planes_ram_and_entity_sensors():
    reading = read(palo_alto())
    assert [(cpu.name, cpu.one_minute) for cpu in reading.cpus] == [("Management Plane", 9), ("Data Plane", 31)]
    assert reading.cpu == 31
    assert reading.memory == 93.75 and reading.memory_state() == WARNING
    sensors = {sensor.name: sensor for sensor in reading.sensors}
    assert sensors["Temperature @ CPU"].value == 47
    assert sensors["Power Supply #1 Watts"].value == 120.5  # Milliwatts
    assert (sensors["Fan #1 RPM"].state, sensors["Fan #1 RPM"].note) == (CRITICAL, "not working")


def test_linux_ucd_memory_less_cache_and_lm_sensors():
    device = Device("srv", "Linux srv 6.1.0", (1, 3, 6, 1, 4, 1, 8072, 3, 2, 10))
    device.set(health.UCD_CPU_IDLE, number(75))
    for name, value in (("total", 8000000), ("free", 1000000), ("buffers", 500000), ("cached", 2500000)):
        device.set(health.UCD_MEMORY[name], number(value))
    device.set(health.LM_TEMPERATURE, 2, 1, string("Core 0"))
    device.set(health.LM_TEMPERATURE, 3, 1, gauge(52000))
    device.set(health.LM_FAN, 2, 1, string("fan1"))
    device.set(health.LM_FAN, 3, 1, gauge(0))
    reading = read(device)
    assert reading.cpu == 25
    assert reading.memory == 50  # 8 GB less free, buffers and cache
    sensors = {sensor.name: sensor for sensor in reading.sensors}
    assert sensors["Core 0"].value == 52
    assert (sensors["fan1"].state, sensors["fan1"].note) == (WARNING, "not spinning")


def test_aruba_controller():
    device = Device("MC1", "ArubaOS (MODEL: Aruba7210)", (1, 3, 6, 1, 4, 1, 14823, 1, 1, 32))
    device.set(health.ARUBA_PROCESSOR, 2, 1, string("Network Processor CPU1"))
    device.set(health.ARUBA_PROCESSOR, 3, 1, number(14))
    device.set(health.ARUBA_MEMORY, 2, 1, number(4000000))
    device.set(health.ARUBA_MEMORY, 3, 1, number(1000000))
    device.set(health.ARUBA_FAN, 2, 1, number(1))
    device.set(health.ARUBA_SUPPLY, 2, 1, number(2))
    device.set(health.ARUBA_TEMPERATURE, string("38.50 degrees Celsius"))
    reading = read(device)
    assert reading.cpu == 14 and reading.memory == 25
    states = {sensor.name: (sensor.state, sensor.value) for sensor in reading.sensors}
    assert states == {"Fan 1": (OK, None), "Power supply 1": (CRITICAL, None),
                      "Internal temperature": (OK, 38.5)}


def test_what_answered_is_remembered_and_looked_over_again_later():
    network = FakeNetwork()
    network.add("10.0.0.9", palo_alto())
    cache = health.DeviceCache()
    now = [1000.0]
    health.read_device(network.client("10.0.0.9", "public", 2), cache, lambda: now[0])
    assert cache.sources == {health.HR_CPU, health.HR_RAM, health.SENSORS}
    # The next read asks only those
    asked = []
    client = network.client("10.0.0.9", "public", 2)
    original = client.walk
    client.walk = lambda root, *args, **kwargs: (asked.append(tuple(root)), original(root, *args, **kwargs))[1]
    health.read_device(client, cache, lambda: now[0] + 60)
    assert not any(root[:len(parse_oid(health.ENVMON))] == parse_oid(health.ENVMON) for root in asked)
    now[0] += health.RECHECK_SECONDS + 1
    health.read_device(client, cache, lambda: now[0])
    assert parse_oid(health.ENVMON) in asked


def test_poll_leaves_out_devices_that_do_not_answer():
    network = FakeNetwork()
    network.add("10.0.0.2", cisco_switch())
    caches = {}
    found = health.poll([("sw1", "10.0.0.2", "public", 2, 1000), ("gone", "10.0.0.99", "public", 2, 1000)],
                        caches, network.client)
    assert list(found) == ["sw1"]
    assert caches["gone"].sources is None  # Looked over again next time


def test_changes_say_what_went_wrong_and_what_came_back():
    good = read(cisco_switch())
    bad = read(cisco_switch(cpu5=97, fan2_state=6))
    assert health.changes("SW1", "10.0.0.2", None, good) == []
    assert health.changes("SW1", "10.0.0.2", good, bad) == [
        (CRITICAL, "SW1 (10.0.0.2): CPU at 97% (critical at 95%)"),
        (CRITICAL, "SW1 (10.0.0.2): Switch 1 - FAN 2 critical (not functioning)")]
    assert health.changes("SW1", "10.0.0.2", bad, good) == [
        (OK, "SW1 (10.0.0.2): CPU back to normal (12%)"), (OK, "SW1 (10.0.0.2): Switch 1 - FAN 2 back to normal")]
    # The first reading of a device with a problem says so
    assert [state for state, _ in health.changes("SW1", "", None, bad)] == [CRITICAL, CRITICAL]


def test_readings_go_through_json_and_give_metrics():
    reading = read(cisco_switch())
    again = health.from_summary(health.summary_of({"sw1": reading}))["sw1"]
    assert again.to_json() == reading.to_json()
    assert again.state() == reading.state()
    assert health.from_summary({"x": "nonsense", "y": {"at": "soon"}}) == {}
    metrics = dict(health.metrics(reading))
    assert metrics["cpu"] == 12 and metrics["memory"] == 40
    assert metrics["temp:Switch 1 - Inlet Temp Sensor"] == 41
    assert metrics["fan:Switch 1 - FAN 1"] == 5280
    assert "fan:Switch 1 - FAN 2" not in metrics  # No speed: nothing to graph
    assert health.metric_unit("temp:x") == "°C" and health.metric_name("cpu") == "CPU"


def test_targets_are_network_devices_that_answer_snmp():
    from nomad.netmap.model import Device as MapDevice, NetworkMap
    network_map = NetworkMap()
    network_map.devices["sw1"] = MapDevice("sw1", "SW1", mgmt_ip="10.0.0.2", kind="switch", source="snmp")
    network_map.devices["pc"] = MapDevice("pc", "PC", mgmt_ip="10.0.0.50", kind="host", source="snmp")
    network_map.devices["sw2"] = MapDevice("sw2", "SW2", mgmt_ip="10.0.0.3", kind="switch", source="cdp")
    assert health.targets_of(network_map) == ["sw1"]


def test_sensor_scale_and_precision():
    assert health.sensor_value(4150, 9, 2) == 41.5
    assert health.sensor_value(12, 10, 0) == 12000
    assert oid("1.3", 4) == (1, 3, 4)


def test_a_silent_device_is_given_up_on_at_its_first_timeout():
    from nomad.snmp import SnmpError

    class Silent:
        calls = 0

        def walk(self, root, *args, **kwargs):
            Silent.calls += 1
            raise SnmpError("No answer from 10.0.0.9. Check that SNMP is turned on.")
            yield  # A generator, like SnmpClient.walk

        def get(self, oids):
            Silent.calls += 1
            raise SnmpError("No answer from 10.0.0.9.")

    cache = health.DeviceCache()
    try:
        health.read_device(Silent(), cache)
        raise AssertionError("it should have raised")
    except SnmpError:
        pass
    assert Silent.calls == 1 and cache.sources is None


def test_transceivers_are_read_per_port_and_judged_by_the_device_s_thresholds():
    reading = read(cisco_switch())
    assert [optic.label for optic in reading.optics] == ["Te1/1/1", "Te1/1/2"]
    lit, dark = reading.optics
    values = {measure: value.value for measure, value in lit.values.items()}
    assert values == {health.OPT_TEMP: 33, health.OPT_VOLTAGE: 3.29, health.OPT_BIAS: 6.5, health.OPT_TX: -2.3,
                      health.OPT_RX: -3.1}
    rx = lit.values[health.OPT_RX]
    assert (rx.state, rx.low, rx.high) == (OK, (-11.1, -15.1), (1.0, 4.0))
    assert rx.limits_text(health.OPT_RX) == "warning under -11.1 dBm, critical under -15.1 dBm, warning over 1.0 " \
                                            "dBm, critical over 4.0 dBm"
    # No light into Te1/1/2 (nothing at its far end): not judged, though it's under its threshold
    assert dark.dark and dark.values[health.OPT_RX].state == health.ABSENT and dark.state() == OK
    assert dark.values[health.OPT_TX].state == OK
    assert reading.state() == OK
    assert reading.optics_summary() == "1 OK, 1 no light"
    # The box's own voltage isn't a transceiver's, nor one of its sensors shown
    assert not any("3.3V" in sensor.name for sensor in reading.sensors)


def test_a_transceiver_past_its_threshold_is_a_problem_and_logged():
    good, weak, gone = (read(cisco_switch(rx=rx)) for rx in (-31, -125, -400))
    assert weak.optics[0].state() == WARNING and weak.state() == WARNING
    assert weak.optics_summary() == "1 of 2 warning" and weak.optics_state() == WARNING
    assert [text for _, text in weak.problems()] == ["Te1/1/1 Rx power warning (-12.5 dBm, under -11.1 dBm)"]
    assert health.changes("SW1", "10.0.0.2", good, weak) == [
        (WARNING, "SW1 (10.0.0.2): Te1/1/1 Rx power warning (-12.5 dBm, under -11.1 dBm)")]
    assert health.changes("SW1", "10.0.0.2", weak, good) == [
        (OK, "SW1 (10.0.0.2): Te1/1/1 Rx power back to normal (-3.1 dBm)")]
    assert health.changes("SW1", "10.0.0.2", weak, gone) == [
        (OK, "SW1 (10.0.0.2): Te1/1/1 Rx power no longer warning (no light)")]


def test_transceivers_go_through_json_and_give_light_metrics():
    reading = read(cisco_switch(rx=-125))
    again = health.from_summary(health.summary_of({"sw1": reading}))["sw1"]
    assert again.to_json() == reading.to_json()
    assert again.optics_summary() == reading.optics_summary() and again.state() == WARNING
    metrics = dict(health.metrics(reading))
    assert metrics["rx:Te1/1/1"] == -12.5 and metrics["tx:Te1/1/1"] == -2.3
    assert "rx:Te1/1/2" not in metrics and metrics["tx:Te1/1/2"] == -2.5  # No light: nothing to graph
    assert health.graph_metrics(reading, health.LIGHT, "Te1/1/1") == ["rx:Te1/1/1", "tx:Te1/1/1"]
    assert health.graph_metrics(reading, health.LIGHT) == ["rx:Te1/1/1", "rx:Te1/1/2"]
    assert health.graph_series_name("rx:Te1/1/1", "Te1/1/1") == "Rx"
    assert health.metric_unit("tx:Te1/1/1") == "dBm"


def test_transceiver_scale_is_remembered_and_names_are_parsed():
    network = FakeNetwork()
    network.add("10.0.0.2", cisco_switch())
    cache = health.DeviceCache()
    client = network.client("10.0.0.2", "public", 2)
    first = health.read_device(client, cache, lambda: 1000.0)
    asked = []
    original = client.get
    client.get = lambda oids: (asked.extend(tuple(oid) for oid in oids), original(oids))[1]
    again = health.read_device(client, cache, lambda: 1060.0)
    assert again.to_json()["optics"] == first.to_json()["optics"]
    scale = parse_oid(f"{health.CISCO_SENSOR_ENTRY}.{health.SENSOR_SCALE}")
    assert not any(oid[:len(scale)] == scale for oid in asked)  # Only value and status asked again
    assert health.optic_port("Ethernet1/49 Lane 2 Transceiver Bias Current Sensor") == ("Ethernet1/49", "2")
    assert health.optic_port("subslot 0/0 transceiver 0 Rx Power Sensor") == ("subslot 0/0 transceiver 0", "")
    assert health.optic_port("GigabitEthernet1/0/49 Receive Power Sensor") == ("GigabitEthernet1/0/49", "")
    assert health.optic_measure(health.DBM, "subslot 0/0 transceiver 0 Tx Power Sensor") == health.OPT_TX
    # Light given in watts (milliwatts with scale): in dBm
    value = health.optic_reading(health.OPT_RX, health.WATTS, 500, 7, 0, OK, [])  # 500 µW
    assert round(value.value, 2) == -3.01


def test_a_transceiver_s_port_description_and_neighbor_come_from_the_map():
    from nomad.netmap.model import Device as MapDevice, Link, NetworkMap
    network_map = NetworkMap()
    network_map.devices["sw1"] = MapDevice("sw1", "SW1", mgmt_ip="10.0.0.2", kind="switch", source="snmp")
    network_map.devices["core"] = MapDevice("core", "CORE", mgmt_ip="10.0.0.1", kind="switch", source="snmp")
    network_map.devices["sw1"].port_descriptions = {"Te1/1/1": "Uplink to core"}
    network_map.links = [Link("sw1", "TenGigabitEthernet1/1/1", "core", "Te1/0/5", ["cdp"])]
    context = health.port_context(network_map, "sw1")
    optic = health.Transceiver("Te1/1/1")
    assert health.optic_context(context, optic) == ("Uplink to core", "CORE Te1/0/5")
    assert health.optic_context(context, health.Transceiver("Te1/1/2")) == ("", "")


def test_a_threshold_is_judged_by_the_device_s_own_verdict():
    # Over 46 °C is the warning, yet the device says it's crossed at 41 °C: the device knows
    device = cisco_switch(temperature=41)
    device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_EVALUATION, 1010, 1, number(1))
    device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_EVALUATION, 1010, 2, number(2))
    inlet = {sensor.name: sensor for sensor in read(device).sensors}["Switch 1 - Inlet Temp Sensor"]
    assert (inlet.state, inlet.note) == (WARNING, "over 46 °C")
    # Past 46 °C, but the device says it isn't
    device = cisco_switch(temperature=50)
    device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_EVALUATION, 1010, 1, number(2))
    inlet = {sensor.name: sensor for sensor in read(device).sensors}["Switch 1 - Inlet Temp Sensor"]
    assert inlet.state == OK
    # The verdicts are asked on every read, with the values
    network = FakeNetwork()
    network.add("10.0.0.2", device)
    cache = health.DeviceCache()
    client = network.client("10.0.0.2", "public", 2)
    health.read_device(client, cache, lambda: 1000.0)
    asked = []
    original = client.get
    client.get = lambda oids: (asked.extend(tuple(oid) for oid in oids), original(oids))[1]
    health.read_device(client, cache, lambda: 1060.0)
    assert parse_oid(f"{health.THRESHOLD_ENTRY}.{health.THRESHOLD_EVALUATION}.1010.1") in asked


def test_a_threshold_given_turned_around_is_put_right():
    # A switch giving its 105 °C warning as "at or under": 38 °C isn't a warning, and the limit reads the right way
    device = cisco_switch(temperature=38)
    device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_SEVERITY, 1010, 3, number(10))
    device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_RELATION, 1010, 3, number(2))
    device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_VALUE, 1010, 3, number(105))
    # Its verdict on that one was worked out the wrong way round too: not trusted
    device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_EVALUATION, 1010, 3, number(1))
    inlet = {sensor.name: sensor for sensor in read(device).sensors}["Switch 1 - Inlet Temp Sensor"]
    assert (inlet.state, inlet.note) == (OK, "warning over 46 °C, critical over 56 °C, warning at or over 105 °C")
    # Hot enough, it's a warning
    device.set(health.CISCO_SENSOR_ENTRY, health.SENSOR_VALUE, 1010, number(106))
    inlet = {sensor.name: sensor for sensor in read(device).sensors}["Switch 1 - Inlet Temp Sensor"]
    assert inlet.state == CRITICAL  # Past 56 °C too: the worst
    # A low-side limit above every high-side one (not a temperature): a high-side one
    limits = [health.Limit(WARNING, 3, 10, 1), health.Limit(CRITICAL, 2, 40, 2), health.Limit(WARNING, 1, -111, 3)]
    settled = health.settled_limits(limits, health.DBM, 9, 1)
    assert [(limit.relation, limit.turned) for limit in settled] == [(3, False), (4, True), (1, False)]
    # A cold-temperature limit stays low-side
    assert health.settled_limits([health.Limit(WARNING, 1, 5, 1)], health.CELSIUS, 9, 0)[0].relation == 1


def test_a_transceiver_threshold_given_turned_around_is_put_right():
    device = cisco_switch()
    # Te1/1/1's receive power: a "critical under 6.0 dBm" that's above its high-side limits
    device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_SEVERITY, 1016, 5, number(20))
    device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_RELATION, 1016, 5, number(1))
    device.set(health.THRESHOLD_ENTRY, health.THRESHOLD_VALUE, 1016, 5, number(60))
    rx = read(device).optics[0].values[health.OPT_RX]
    assert rx.state == OK and rx.high == (1.0, 4.0)
