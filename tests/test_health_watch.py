"""Hardware health kept over time: the Map Watcher's readings into status.db (latest, values, changes) and its
summary, health_history's stores and graphs, the tribe server's API 22, and the Hardware Health overlay."""
import pytest

from nomad.netmap import counters, health, health_history, overlays, probes, tunnels
from nomad.netmap.health import CRITICAL, FAN, OK, Cpu, Pool, Reading, Sensor
from nomad.netmap.watch import WatchOptions
from nomad.netmap.watch_monitor import MonitorRunner, MonitorStore, StatusReader

from test_watch_monitor import FakeAccess, FakeMaps, a_map


def reading(at, cpu=20.0, fan=OK):
    return Reading(at, [Cpu("CPU", 10, 15, cpu)], [Pool("Processor", 40, 100)],
                   [Sensor(FAN, "Fan 1", fan, note="" if fan == OK else "not functioning"),
                    Sensor("temperature", "Inlet", OK, 38.0, "°C")])


def runner_for(tmp_path, monkeypatch, clock, readings):
    monkeypatch.setattr(probes, "discover", lambda routers, factory: probes.Discovery())
    monkeypatch.setattr(counters, "poll", lambda targets, indexes, factory: {})
    monkeypatch.setattr(tunnels, "poll", lambda *args, **kwargs: {})
    asked = []

    def poll(targets, caches, factory, clock=None, **kwargs):
        asked.append(sorted(target[0] for target in targets))
        return {key: value for key, value in readings.items() if key in [target[0] for target in targets]}

    monkeypatch.setattr(health, "poll", poll)
    store = MonitorStore(tmp_path / "status.db", clock=lambda: clock[0])
    runner = MonitorRunner(FakeMaps(a_map()), [1], store, lambda map_id, settings: WatchOptions(),
                           {"interval": 60, "counter_interval": 300}, client_factory=object,
                           pinger=lambda address: 3, clock=lambda: clock[0], access=FakeAccess())
    return runner, store, asked


def test_the_watcher_reads_hardware_with_the_counters_and_logs_changes(tmp_path, monkeypatch):
    clock = [1000.0]
    readings = {"r1": reading(1000.0), "s1": reading(1000.0)}
    runner, store, asked = runner_for(tmp_path, monkeypatch, clock, readings)
    runner.step()
    assert asked == [["r1", "s1"]]
    reader = StatusReader(tmp_path / "status.db")
    assert {row["device"]: row["data"]["cpus"][0]["five_minutes"] for row in reader.hardware()} == \
        {"r1": 20.0, "s1": 20.0}
    assert reader.hardware_events(0) == []  # All well on the first read: nothing to say
    values = store.hardware_values_after(0)
    assert {(row["device"], row["metric"]) for row in values} >= {("s1", "cpu"), ("s1", "memory"),
                                                                  ("s1", "temp:Inlet")}
    # A fan fails: logged as a change, and the latest kept
    readings["s1"] = reading(1300.0, fan=CRITICAL)
    clock[0] += 301
    runner.step()
    [event] = reader.hardware_events(0)
    assert (event["device"], event["state"]) == ("s1", CRITICAL)
    assert event["text"] == "S1 (10.0.0.2): Fan 1 critical (not functioning)"
    # The next round's summary carries the latest readings, for NOMAD's Hardware tab
    clock[0] += 61
    runner.step()
    summary = reader.summaries()[1]
    shared = health.from_summary(summary["hardware"])
    assert shared["s1"].state() == CRITICAL and shared["r1"].state() == OK
    reader.close()
    store.close()


def test_a_restarted_watcher_does_not_log_the_same_problem_again(tmp_path, monkeypatch):
    clock = [1000.0]
    readings = {"s1": reading(1000.0, fan=CRITICAL)}
    runner, store, _ = runner_for(tmp_path, monkeypatch, clock, readings)
    runner.step()
    assert len(store.rows("SELECT * FROM hardware_events")) == 1  # The first read finds the failed fan
    runner, store2, _ = runner_for(tmp_path, monkeypatch, clock, readings)
    runner.restore()
    clock[0] += 400
    runner.step()
    assert len(store2.rows("SELECT * FROM hardware_events")) == 1
    store.close()
    store2.close()


def test_a_device_gone_from_the_map_is_forgotten(tmp_path, monkeypatch):
    clock = [1000.0]
    readings = {"r1": reading(1000.0), "s1": reading(1000.0)}
    runner, store, _ = runner_for(tmp_path, monkeypatch, clock, readings)
    runner.step()
    del runner.maps.network_map.devices["s1"]
    runner.maps.network_map.links = []
    clock[0] += 301
    runner.step()
    assert set(store.saved_hardware(1)) == {"r1"}
    store.close()


# --------------------------------------------------------------------- health_history

def test_history_keeps_readings_and_hours_and_draws_points(tmp_path):
    store = health_history.HealthStore(tmp_path / "hardware.db", clock=lambda: 10000.0)
    rows = [{"device": "s1", "metric": "cpu", "at": 3600.0 + 60 * minute, "value": float(minute)}
            for minute in range(10)]
    assert store.add("map-1", rows) == 10
    assert store.add("map-1", rows) == 0  # Sent again: kept once
    assert store.points("map-1", "s1", "cpu", 3600, 4500)[:2] == [[3600.0, 0.0, 0.0], [3660.0, 1.0, 1.0]]
    [hour] = store.points("map-1", "s1", "cpu", 0, 10 * 86400)
    assert hour == [3600, 4.5, 9.0]  # Average and peak
    assert store.has_map("map-1") and not store.has_map("map-2")
    assert store.metrics("map-1", "s1", 0) == ["cpu"]
    store.prune(now=3600 + health_history.HOURLY_SECONDS + 7200, force=True)
    assert store.points("map-1", "s1", "cpu", 0, 10 ** 9, hourly=True) == []
    store.close()


def test_history_for_prefers_the_watcher_and_fills_its_gaps_with_this_computer(tmp_path):
    watcher = health_history.HealthStore(tmp_path / "watcher.db", shared=True)
    own = health_history.HealthStore(tmp_path / "own.db")
    watcher.add("map-1", [{"device": "s1", "metric": "cpu", "at": 1000.0 + 300 * n, "value": 10.0} for n in range(5)])
    own.add("map-1", [{"device": "s1", "metric": "cpu", "at": 1000.0 + 300 * n, "value": 50.0} for n in range(10)])
    history = health_history.history_for("map-1", "s1", ["cpu"], 0, 5000, watcher_file=tmp_path / "watcher.db",
                                          own=own)
    assert history.watcher_here
    combined = history.combined("cpu")
    assert [point[1] for point in combined] == [10.0] * 5 + [50.0] * 4  # Own only past the Watcher's last
    watcher.close()
    own.close()


def test_clean_rows_leaves_out_what_is_not_a_reading():
    rows = health_history.clean_rows([{"device": "s1", "metric": "cpu", "at": 1, "value": 2},
                                      {"device": "", "metric": "cpu", "at": 1, "value": 2},
                                      {"device": "s1", "metric": "cpu", "at": 1, "value": float("nan")},
                                      "nonsense"])
    assert rows == [{"device": "s1", "metric": "cpu", "at": 1.0, "value": 2.0}]
    with pytest.raises(ValueError):
        health_history.clean_rows({"device": "s1"})


def test_rows_of_readings():
    rows = health_history.rows_of({"s1": reading(500.0)})
    assert {"device": "s1", "metric": "cpu", "at": 500.0, "value": 20.0} in rows


# --------------------------------------------------------------------- The overlay

def test_hardware_health_overlay():
    network_map = a_map()
    readings = {"s1": reading(1000.0, cpu=96.0)}
    overlay = overlays.build(network_map, overlays.HEALTH, (readings, ""))
    assert overlay.devices["s1"].color == "error"
    assert overlay.devices["s1"].label == "CPU 96% · mem 40% · 38 °C"
    assert "CPU at 96% (critical at 95%)" in overlay.devices["s1"].note
    assert "r1" not in overlay.devices  # Not read: faded
    assert overlay.summary == ["1 device read", "1 critical, 0 with warnings"]
    assert overlay.tone == "error"
    empty = overlays.build(network_map, overlays.HEALTH, ({}, "the Map Watcher isn't monitoring this map"))
    assert empty.summary == ["the Map Watcher isn't monitoring this map"] and empty.tone == "warning"


# --------------------------------------------------------------------- Through the tribe (API 22) and on this computer

def test_hardware_readings_go_through_the_tribe_to_every_nomad(tmp_path):
    import threading
    import time

    from nomad.ipam.client import IpamError, TeamClient
    from nomad.ipam.server import IpamServer
    from nomad.netmap.tribe import TribeMaps
    from test_traffic_graphs import small_map, team
    server = IpamServer(tmp_path / "server", host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    try:
        maps = TribeMaps(server.config["server_id"], TeamClient(team(server), user="watcher"), tmp_path / "team.db")
        map_id = maps.create("HQ", small_map(), {}, {})
        now = time.time()
        rows = [{"device": "r1", "metric": "cpu", "at": now - 600 + 300 * step, "value": 10.0 * (step + 1)}
                for step in range(2)]
        maps.send_hardware(map_id, rows)
        maps.send_hardware(map_id, rows)  # A retry: kept once
        other = TribeMaps(server.config["server_id"], TeamClient(team(server), user="bob"), tmp_path / "bob.db")
        reply = other.fetch_hardware(map_id, "r1", "cpu", now - 3600, now)
        assert [point[1] for point in reply["points"]] == [10.0, 20.0] and reply["hourly"] is False
        history = health_history.history_for("tribe-x-1", "r1", ["cpu"], now - 3600, now, maps=other,
                                             map_id=map_id, watcher_file=tmp_path / "none.db",
                                             own=health_history.HealthStore(tmp_path / "own.db"))
        assert [point[1] for point in history.combined("cpu")] == [10.0, 20.0]
        with pytest.raises(IpamError):
            maps.send_hardware(map_id + 99, rows)  # No such map
    finally:
        server.stop()
        thread.join(10)


class WatcherMaps:
    def __init__(self, error=None):
        self.sent, self.error = [], error

    def map_info(self, map_id):
        return {"name": f"map {map_id}", "record_id": "local1"}

    def send_hardware(self, map_id, rows):
        if self.error is not None:
            raise self.error
        self.sent.append((map_id, rows))


def test_the_watcher_keeps_hardware_here_and_sends_the_tribes_on(tmp_path):
    import time

    from nomad.ipam.client import OldServerError
    from nomad.netmap import watch_service

    class Runner:
        def __init__(self, store, map_ids):
            self.store, self.map_ids = store, map_ids

    store = MonitorStore(tmp_path / "status.db")
    at = time.time() - 300
    store.add_hardware_values(1, [{"device": "r1", "metric": "cpu", "at": at, "value": 12.0}])
    store.add_hardware_values(-1, [{"device": "x1", "metric": "memory", "at": at, "value": 50.0}])
    maps = WatcherMaps()
    engine = watch_service.WatchEngine(maps, [], "test", listen=False, clock=lambda: 5000.0)
    engine.server_id = "srv"
    engine.monitoring = Runner(store, [1, -1])
    engine.hardware = health_history.HealthStore(tmp_path / "shared" / "hardware.db", shared=True)
    engine.share_hardware()
    reader = health_history.HealthReader(tmp_path / "shared" / "hardware.db")
    assert len(reader.points("tribe-srv-1", "r1", "cpu", at - 60, at + 60)) == 1
    assert len(reader.points("map-local1", "x1", "memory", at - 60, at + 60)) == 1
    assert [(map_id, [row["metric"] for row in rows]) for map_id, rows in maps.sent] == [(1, ["cpu"])]
    engine.share_hardware()  # Nothing new
    assert len(maps.sent) == 1
    maps.error = OldServerError("old")
    store.add_hardware_values(1, [{"device": "r1", "metric": "cpu", "at": at + 1, "value": 13.0}])
    engine.share_hardware()
    assert engine.hardware_refused_until == 5000.0 + watch_service.MONITORING_RETRY_SECONDS
    reader.close()
    engine.hardware.close()
    store.close()


# --------------------------------------------------------------------- The NOMAD Dashboard

def test_the_dashboard_shows_the_watchers_hardware_events_overlay_and_graphs(tmp_path):
    from nomad.dashboard import map_overlays, views
    from nomad.dashboard.engine import Engine
    from test_dashboard import FakeCollectors, FakeReader, small_map, snapshot_of

    class Reader(FakeReader):
        def __init__(self):
            super().__init__()
            self.values = [{"id": 3, "map_id": 1, "device": "s1", "metric": "cpu", "at": 990.0, "value": 96.0},
                           {"id": 4, "map_id": 1, "device": "s1", "metric": "memory", "at": 990.0, "value": 40.0}]

        def hardware(self):
            return [{"map_id": 1, "device": "s1", "at": 990.0, "data": reading(990.0, cpu=96.0).to_json()},
                    {"map_id": 1, "device": "gone", "at": 990.0, "data": reading(990.0).to_json()}]

        def hardware_values_after(self, after, limit=20000):
            return [row for row in self.values if row["id"] > after]

        def newest_hardware_value(self):
            return 4

        def hardware_events(self, since, limit=2000):
            return [{"id": 9, "map_id": 1, "device": "s1", "at": 990.0, "state": CRITICAL,
                     "text": "S1 (10.0.0.2): CPU at 96% (critical at 95%)"}]

    engine = Engine(tmp_path, status_reader=Reader(), collectors=FakeCollectors(), clock=lambda: 1000.0)
    engine.publish(tribe=snapshot_of(small_map()).tribe)
    engine.step()
    snapshot = engine.snapshot
    page = views.hardware(snapshot, "1|s1", now=1000.0)
    rows = {row["name"]: row for row in page["devices"]}
    assert rows["S1"]["state"] == CRITICAL and rows["S1"]["cpu"] == 96.0 and rows["S1"]["states"]["cpu"] == CRITICAL
    assert rows["R1"]["state_text"] == "Not read"
    assert page["devices"][0]["name"] == "S1"  # Worst first
    assert page["counts"] == {CRITICAL: 1, "unread": 2}
    assert page["events"][0]["text"].startswith("S1 (10.0.0.2): CPU at 96%")
    assert {part["name"]: part["state_text"] for part in page["detail"]["parts"]}["Fan 1"] == "OK"
    # The same events on the Events page, and the Overview's count
    assert any(event["kind"] == "hardware" for event in views.event_rows(snapshot, engine.history, now=1000.0))
    assert views.overview(snapshot, engine.history, now=1000.0, engine=engine)["hardware"] == {CRITICAL: 1,
                                                                                               "warning": 0}
    # Graphs from the dashboard's own copy of the readings
    series = views.series(engine.history, "hardware", {"map": "1", "device": "s1", "graph": "load", "span": "24h"},
                          now=1000.0, engine=engine)
    assert [(item["name"], [point[1] for point in item["points"]]) for item in series["series"]] == \
        [("CPU", [96.0]), ("Memory", [40.0])]
    engine.step()  # Nothing new: not taken in twice
    assert len(engine.hardware_history.points("1", "s1", "cpu", 0, 2000)) == 1
    # The overlay, as NOMAD shows it
    entry = snapshot.tribe.maps[0]
    overlay = map_overlays.build(snapshot, entry, overlays.HEALTH)
    assert overlay.devices["s1"].color == "error"
    assert overlays.HEALTH in [item["value"] for item in map_overlays.choices(entry.network_map)["checks"]]
    filename, text = views.csv_table("hardware", snapshot, engine.history, engine)
    assert "S1" in text and "CPU at 96%" in text
    engine.stop()


def test_a_dashboard_reader_without_hardware_still_shows_the_monitoring(tmp_path):
    from nomad.dashboard.engine import Engine
    from test_dashboard import FakeCollectors, FakeReader, small_map, snapshot_of
    engine = Engine(tmp_path, status_reader=FakeReader(), collectors=FakeCollectors(), clock=lambda: 1000.0)
    engine.publish(tribe=snapshot_of(small_map()).tribe)
    engine.step()
    assert engine.snapshot.watcher["available"] and engine.snapshot.hardware == {}
    engine.stop()


def test_the_dashboard_lists_a_device_s_transceivers_and_graphs_their_light(tmp_path):
    from nomad.dashboard import views
    from nomad.dashboard.engine import Engine
    from test_dashboard import FakeCollectors, FakeReader, small_map, snapshot_of

    weak = health.OpticValue(-12.5, health.WARNING, "under -11.1 dBm", (-11.1, -15.1), (1.0, 4.0))
    lit = reading(990.0)
    lit.optics = [health.Transceiver("Te1/1/1", values={health.OPT_RX: weak,
                                                        health.OPT_TX: health.OpticValue(-2.3)}),
                  health.Transceiver("Te1/1/2", values={health.OPT_RX: health.OpticValue(-40.0, health.ABSENT,
                                                                                         health.NO_LIGHT)})]

    class Reader(FakeReader):
        def hardware(self):
            return [{"map_id": 1, "device": "s1", "at": 990.0, "data": lit.to_json()}]

        def hardware_values_after(self, after, limit=20000):
            return [{"id": 5, "map_id": 1, "device": "s1", "metric": "rx:Te1/1/1", "at": 990.0, "value": -12.5},
                    {"id": 6, "map_id": 1, "device": "s1", "metric": "tx:Te1/1/1", "at": 990.0, "value": -2.3}][after:]

        def newest_hardware_value(self):
            return 0

        def hardware_events(self, since, limit=2000):
            return []

    engine = Engine(tmp_path, status_reader=Reader(), collectors=FakeCollectors(), clock=lambda: 1000.0)
    engine.publish(tribe=snapshot_of(small_map()).tribe)
    engine.step()
    page = views.hardware(engine.snapshot, "1|s1", now=1000.0)
    row = next(row for row in page["devices"] if row["name"] == "S1")
    assert row["optics"] == "1 of 2 warning" and row["states"]["optics"] == health.WARNING
    assert row["state"] == health.WARNING and "Te1/1/1 Rx power warning (-12.5 dBm, under -11.1 dBm)" in row["problems"]
    optics = {item["port"]: item for item in page["detail"]["optics"]}
    assert optics["Te1/1/1"]["values"]["rx"]["text"] == "-12.5 dBm"
    assert "limits: warning under -11.1 dBm" in optics["Te1/1/1"]["values"]["rx"]["note"]
    assert optics["Te1/1/2"]["state_text"] == "No light" and optics["Te1/1/2"]["values"]["rx"]["text"] == "No light"
    assert {item["value"]: item["metrics"] for item in page["detail"]["graphs"]}["light"] == 2
    series = views.series(engine.history, "hardware", {"map": "1", "device": "s1", "graph": "light", "span": "24h",
                                                        "port": "Te1/1/1"}, now=1000.0, engine=engine)
    assert series["unit"] == "dBm" and series["port"] == "Te1/1/1"
    assert [(item["name"], [point[1] for point in item["points"]]) for item in series["series"]] == \
        [("Rx", [-12.5]), ("Tx", [-2.3])]
    filename, text = views.csv_table("hardware", engine.snapshot, engine.history, engine)
    assert "Transceivers" in text and "1 of 2 warning" in text
    engine.stop()
