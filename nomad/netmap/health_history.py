"""Devices' hardware over time (health.metrics: CPU, memory, temperatures, fan speeds, power), kept for graphs as the
ports' traffic is (traffic_history): each reading for a few days, and each hour's average and peak for a year.

- The Map Watcher's, of the maps it monitors: hardware.db in %ProgramData%\\NOMAD\\monitoring, which anyone on its
  computer can read (the NOMAD Dashboard draws its graphs from it), and for tribe maps sent on to the tribe server
  (API 22), which keeps it in hardware.db in its folder for every NOMAD to ask;
- NOMAD's own, of the map open while its Monitor is on: hardware.db in %LOCALAPPDATA%\\NOMAD\\monitoring.

Each map's readings go by the map's record name (monitor_record.record_name), or by its tribe map ID on the tribe
server, like traffic_history's. Qt-free: the services import it.
"""
import math
import sqlite3
import threading
import time
from pathlib import Path

from .traffic_history import HOURLY_SECONDS, PRUNE_SECONDS, RAW_SECONDS, SPAN_NAMES, SPANS, gap_seconds, outside, \
    span_range, use_hourly

FILE_NAME = "hardware.db"
MAX_ROWS = 20000  # Readings taken in one request to the tribe server
__all__ = ["HealthStore", "HealthReader", "SPANS", "SPAN_NAMES", "span_range", "use_hourly", "gap_seconds", "outside",
           "history_for", "clean_rows", "own_store", "watcher_path"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS readings (map TEXT NOT NULL, device TEXT NOT NULL, metric TEXT NOT NULL, at REAL NOT NULL,
    value REAL NOT NULL, PRIMARY KEY (map, device, metric, at)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS readings_at ON readings(at);
CREATE TABLE IF NOT EXISTS hourly (map TEXT NOT NULL, device TEXT NOT NULL, metric TEXT NOT NULL,
    hour INTEGER NOT NULL, sum REAL NOT NULL, peak REAL NOT NULL, samples INTEGER NOT NULL,
    PRIMARY KEY (map, device, metric, hour)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hourly_hour ON hourly(hour);
"""


# --------------------------------------------------------------------- Points for a graph

def raw_points(rows):
    """[[time, value, value]] of readings (rows with at and value)."""
    return [[row["at"], row["value"], row["value"]] for row in rows]


def hourly_points(rows):
    """[[hour's start, average, peak]] of hours (rows with hour, sum, peak and samples)."""
    return [[row["hour"] * 3600, row["sum"] / row["samples"], row["peak"]] for row in rows if row["samples"]]


def clean_rows(rows, limit=MAX_ROWS):
    """The readings in a request ([{device, metric, at, value}]), checked: anything that isn't one is left out.
    Raises ValueError when it isn't a list or there are too many."""
    if not isinstance(rows, list):
        raise ValueError("The hardware readings aren't valid.")
    if len(rows) > limit:
        raise ValueError(f"Send at most {limit} hardware readings at a time.")
    clean = []
    for row in rows:
        try:
            device, metric = row["device"], row["metric"]
            if not isinstance(device, str) or not isinstance(metric, str) or not device or not metric \
                    or len(device) > 256 or len(metric) > 200:
                continue
            at, value = float(row["at"]), float(row["value"])
            if at < 0 or not math.isfinite(at) or not math.isfinite(value):
                continue
            clean.append({"device": device, "metric": metric, "at": at, "value": value})
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return clean


# --------------------------------------------------------------------- Keeping it

def _connect(path, readonly=False, shared=False):
    if readonly:
        connection = sqlite3.connect(f"file:{Path(path)}?mode=ro", uri=True, timeout=10, check_same_thread=False)
    else:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(str(path), timeout=30, check_same_thread=False)
        # Read by others with read-only rights (the Map Watcher's): a rollback journal, as traffic_history's
        connection.execute("PRAGMA journal_mode=" + ("DELETE" if shared else "WAL"))
        connection.execute("PRAGMA synchronous=NORMAL")
        connection.executescript(SCHEMA)
    connection.row_factory = sqlite3.Row
    return connection


def points(rows, map_name, device, metric, start, end, hourly=None):
    """A metric's graph from start to end (raw_points, or hourly_points over a long span) with rows(sql, params)."""
    if hourly is None:
        hourly = use_hourly(start, end)
    where = (str(map_name), device, metric)
    if hourly:
        return hourly_points(rows(
            "SELECT * FROM hourly WHERE map = ? AND device = ? AND metric = ? AND hour BETWEEN ? AND ? ORDER BY hour",
            (*where, int(start // 3600), int(end // 3600))))
    return raw_points(rows("SELECT * FROM readings WHERE map = ? AND device = ? AND metric = ? AND at BETWEEN ? AND ? "
                           "ORDER BY at", (*where, float(start), float(end))))


def has_map(rows, map_name):
    return bool(rows("SELECT 1 FROM hourly WHERE map = ? LIMIT 1", (str(map_name),)))


def device_metrics(rows, map_name, device, since):
    """The metrics a device has had readings of since a time, in no special order."""
    return [row["metric"] for row in rows("SELECT DISTINCT metric FROM hourly WHERE map = ? AND device = ? AND "
                                          "hour >= ?", (str(map_name), device, int(since // 3600)))]


class HealthStore:
    """Writing and reading devices' hardware readings. Any thread: one connection, behind a lock.

    shared: others read the file (with HealthReader) without the right to write beside it."""

    def __init__(self, path, clock=time.time, shared=False):
        self.path = Path(path)
        self.clock = clock
        self.lock = threading.Lock()
        self.db = _connect(self.path, shared=shared)
        self.next_prune = 0.0

    def close(self):
        with self.lock:
            self.db.close()

    def add(self, map_name, rows):
        """A map's readings ([{device, metric, at, value}]): each kept, and added to its hour, once (a reading sent
        again is left out). Returns how many were new."""
        added = 0
        if not rows:
            return 0
        with self.lock, self.db:
            for row in rows:
                cursor = self.db.execute("INSERT OR IGNORE INTO readings (map, device, metric, at, value) VALUES "
                                         "(?, ?, ?, ?, ?)", (str(map_name), row["device"], row["metric"],
                                                             float(row["at"]), float(row["value"])))
                if not cursor.rowcount:
                    continue
                added += 1
                self.db.execute(
                    "INSERT INTO hourly (map, device, metric, hour, sum, peak, samples) VALUES (?, ?, ?, ?, ?, ?, 1) "
                    "ON CONFLICT(map, device, metric, hour) DO UPDATE SET sum = sum + excluded.sum, "
                    "peak = max(peak, excluded.peak), samples = samples + 1",
                    (str(map_name), row["device"], row["metric"], int(float(row["at"]) // 3600), float(row["value"]),
                     float(row["value"])))
        return added

    def rows(self, sql, parameters=()):
        with self.lock:
            return [dict(row) for row in self.db.execute(sql, parameters).fetchall()]

    def points(self, map_name, device, metric, start, end=None, hourly=None):
        return points(self.rows, map_name, device, metric, start, self.clock() if end is None else end, hourly)

    def has_map(self, map_name):
        return has_map(self.rows, map_name)

    def metrics(self, map_name, device, since):
        return device_metrics(self.rows, map_name, device, since)

    def prune(self, now=None, force=False, keep_maps=None):
        """Forget readings older than RAW_SECONDS and hours older than HOURLY_SECONDS (at most hourly, unless
        forced), and every map but keep_maps' when given."""
        now = self.clock() if now is None else now
        if not force and now < self.next_prune:
            return
        self.next_prune = now + PRUNE_SECONDS
        with self.lock, self.db:
            self.db.execute("DELETE FROM readings WHERE at < ?", (now - RAW_SECONDS,))
            self.db.execute("DELETE FROM hourly WHERE hour < ?", (int((now - HOURLY_SECONDS) // 3600),))
            if keep_maps is not None:
                keep = [str(name) for name in keep_maps]
                marks = ", ".join("?" * len(keep)) or "''"
                for table in ("readings", "hourly"):
                    self.db.execute(f"DELETE FROM {table} WHERE map NOT IN ({marks})", keep)


class HealthReader:
    """A hardware.db someone else writes (the Map Watcher's), read only; opened again after anything goes wrong, so
    it copes with a Map Watcher installed later."""

    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        self.lock = threading.Lock()
        self.db = None

    def rows(self, sql, parameters=()):
        with self.lock:
            try:
                if self.db is None:
                    if not self.path.exists():
                        return []
                    self.db = _connect(self.path, readonly=True)
                return [dict(row) for row in self.db.execute(sql, parameters).fetchall()]
            except sqlite3.Error:
                if self.db is not None:
                    self.db.close()
                    self.db = None
                return []

    def close(self):
        with self.lock:
            if self.db is not None:
                self.db.close()
                self.db = None

    def points(self, map_name, device, metric, start, end=None, hourly=None):
        return points(self.rows, map_name, device, metric, start, self.clock() if end is None else end, hourly)

    def has_map(self, map_name):
        return has_map(self.rows, map_name)

    def metrics(self, map_name, device, since):
        return device_metrics(self.rows, map_name, device, since)


# --------------------------------------------------------------------- Where

def watcher_path(directory=None):
    """The Map Watcher's hardware.db, beside its shared summaries."""
    from .monitor_record import shared_dir
    return Path(directory or shared_dir()) / FILE_NAME


def own_path():
    from .monitor_record import records_dir
    return records_dir() / FILE_NAME


_own = None
_own_lock = threading.Lock()


def own_store():
    """This NOMAD's HealthStore (one for the whole program), or None when it can't be opened."""
    global _own
    with _own_lock:
        if _own is None:
            try:
                _own = HealthStore(own_path())
            except (OSError, sqlite3.Error):
                return None
        return _own


def close_own_store():
    global _own
    with _own_lock:
        if _own is not None:
            _own.close()
            _own = None


# --------------------------------------------------------------------- A device's history, from wherever it's kept

class MetricHistory:
    """What's known of a device's metrics between two times: {metric: points} from the Map Watcher (the NOMAD
    Dashboard's graph), and from this computer (kept while its Monitor was on), and why the Watcher's are missing."""

    def __init__(self, watcher=None, own=None, hourly=False, note="", watcher_here=False):
        self.watcher, self.own = dict(watcher or {}), dict(own or {})
        self.hourly, self.note, self.watcher_here = hourly, note, watcher_here

    def combined(self, metric):
        """The Watcher's points, with this computer's filling its gaps."""
        watcher = sorted(self.watcher.get(metric, []))
        return sorted(watcher + outside(sorted(self.own.get(metric, [])), watcher, self.hourly))


def history_for(record, device, metric_list, start, end, maps=None, map_id=None, watcher_file=None, own=None):
    """A device's MetricHistory for these metrics: the Map Watcher's readings from this computer when it monitors
    the map here, else from the tribe server for a tribe map (maps: its TribeMaps, map_id: the tribe map's ID), and
    this computer's own. Asks the network for a tribe map: call it on a worker thread."""
    hourly = use_hourly(start, end)
    store = own if own is not None else own_store()
    mine = {metric: store.points(record, device, metric, start, end, hourly) for metric in metric_list} \
        if store is not None and record else {}
    reader = HealthReader(watcher_file or watcher_path())
    try:
        if record and reader.has_map(record):
            return MetricHistory({metric: reader.points(record, device, metric, start, end, hourly)
                                  for metric in metric_list}, mine, hourly, watcher_here=True)
    finally:
        reader.close()
    if maps is None or map_id is None:
        return MetricHistory({}, mine, hourly)
    from ..ipam.client import OldServerError
    found = {}
    try:
        for metric in metric_list:
            reply = maps.fetch_hardware(map_id, device, metric, start, end)
            found[metric] = reply.get("points") or []
            hourly = bool(reply.get("hourly", hourly))
    except OldServerError:
        return MetricHistory({}, mine, hourly, "The tribe server needs updating to share the Map Watcher's hardware "
                                               "history (Tools > Tribe Management > Update Service, on the server).")
    except Exception as error:
        return MetricHistory({}, mine, hourly, f"Couldn't ask the tribe server for the Map Watcher's readings: "
                                               f"{error}")
    return MetricHistory(found, mine, hourly)


def rows_of(readings, when=None):
    """[{device, metric, at, value}] of {device key: health.Reading} to keep."""
    from .health import metrics
    rows = []
    for key, reading in readings.items():
        at = reading.at if when is None else when
        rows += [{"device": key, "metric": metric, "at": at, "value": value} for metric, value in metrics(reading)]
    return rows
