"""The Network Map's Hardware tab: each network device's CPU, memory, temperatures, fans, power supplies and
transceivers (netmap/health.py), colored by how bad they are, with the parts and transceivers of the one selected and
graphs of them over time.

Where the readings come from:
- this computer, while the map's Monitor is on (every HARDWARE_SECONDS, after a ping poll) or when Read Now is
  pressed: kept in this computer's hardware history (health_history.own_store) under the map's record;
- the Map Watcher, when it monitors the map: the latest of each device rides in its monitoring summary (the same the
  NOMAD Dashboard shows), and its history is read from its hardware.db on this computer or through the tribe (API 22).
The newer of the two shows for each device. What changes (a fan failing, CPU over its limit) goes in the Monitor log.
"""
import logging
import math
import time

from PyQt5.QtCore import QObject, QPointF, QRectF, Qt, QThread, pyqtSignal
from PyQt5.QtGui import QColor, QPainter, QPainterPath, QPen
from PyQt5.QtWidgets import QComboBox, QHBoxLayout, QLabel, QPushButton, QSizePolicy, QSplitter, QTabWidget, \
    QToolTip, QVBoxLayout, QWidget

from ..netmap import health, health_history
from ..netmap.health import FAN, POWER, PROBLEMS, STATE_COLORS, STATE_ORDER, STATE_TEXT, TEMPERATURE
from ..netmap.model import KIND_NAMES
from ..snmp import SnmpClient
from .common import SortableTableItem, read_only_table, release_thread, run_in_background, set_hint
from .theme import COLORS
from .traffic_graph import nice_ceiling, runs

log = logging.getLogger(__name__)

HARDWARE_SECONDS = 120  # While monitoring, the hardware is read after a ping poll at most this often
COLUMNS = ["Device", "Address", "Kind", "Health", "CPU", "Memory", "Hottest", "Fans", "Power", "Transceivers", "Read",
           "From"]
DEVICE, ADDRESS, KIND, HEALTH, CPU, MEMORY, HOTTEST, FANS, POWER_COLUMN, OPTICS_COLUMN, READ, FROM = \
    range(len(COLUMNS))
PART_COLUMNS = ["Part", "What", "Reading", "State", "Limits or why"]
OPTIC_COLUMNS = ["Port", "State", "Rx", "Tx", "Temperature", "Voltage", "Bias", "Description", "Connects to"]
PORT, OPTIC_STATE, RX, TX, OPTIC_TEMP, VOLTAGE, BIAS, DESCRIPTION, CONNECTS = range(len(OPTIC_COLUMNS))
OPTIC_CELLS = {RX: health.OPT_RX, TX: health.OPT_TX, OPTIC_TEMP: health.OPT_TEMP, VOLTAGE: health.OPT_VOLTAGE,
               BIAS: health.OPT_BIAS}
GRAPHS = [(code, f"{name} ({unit})") for code, name, unit in health.GRAPHS]
GRAPH_NOTES = {"temp": "No temperature readings from this device.",
               "fan": "This device doesn't say how fast its fans spin (most Cisco IOS gear only says whether each "
                      "works).",
               "power": "This device doesn't say how much power it draws.",
               health.LIGHT: "This device doesn't say how much light its transceivers send and receive."}
SERIES_COLORS = ["#3b82f6", "#f59e0b", "#35f28b", "#c792ea", "#ff6b6b", "#4ecdc4", "#ff9f43", "#f78fb3", "#a3e635",
                 "#e6edf3"]
THIS_COMPUTER, WATCHER = "This computer", "Map Watcher"


def tint(state):
    """A cell's background for a state: amber or red, faint (None when all's well)."""
    if state not in PROBLEMS:
        return None
    color = QColor(COLORS[STATE_COLORS[state]])
    color.setAlpha(55)
    return color


def age_text(seconds):
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds} s ago"
    if seconds < 5400:
        return f"{seconds // 60} min ago"
    if seconds < 2 * 86400:
        return f"{seconds // 3600} h {seconds % 3600 // 60} min ago"
    return f"{seconds // 86400} d ago"


# --------------------------------------------------------------------- Reading the hardware

class HardwareThread(QThread):
    finished_poll = pyqtSignal(object)  # {device key: health.Reading}

    def __init__(self, targets, caches, client_factory, parent=None):
        super().__init__(parent)
        self.targets, self.caches, self.client_factory = targets, caches, client_factory

    def run(self):
        self.finished_poll.emit(health.poll(self.targets, self.caches, self.client_factory))


class HardwareReader(QObject):
    """The map's devices' hardware: read from this computer (page: the Network Map page, for the map and how to ask
    its devices), and the Map Watcher's (set_watcher)."""
    updated = pyqtSignal()
    reading_started = pyqtSignal(int)  # How many devices are being read
    log_line = pyqtSignal(str)  # A change worth putting in the Monitor log

    def __init__(self, page):
        super().__init__(page)
        self.page = page
        self.client_factory = SnmpClient  # Tests swap in the fake network's
        self.own = {}  # Device key -> health.Reading read from this computer
        self.watcher = {}  # Device key -> health.Reading, the Map Watcher's latest
        self.watcher_source = ""
        self.caches = {}  # Device key -> health.DeviceCache
        self.thread = None
        self.record = None  # The map's record name the readings are of (the same map mapped again keeps them)
        self.asked = []
        self.last_poll = 0.0
        self.unanswered = []  # Keys of the devices that didn't answer the last read

    def reset(self):
        """Another map: forget what was read."""
        self.own, self.watcher, self.caches, self.unanswered = {}, {}, {}, []
        self.record = getattr(self.page, "record_shown", None)
        self.last_poll = 0.0
        self.updated.emit()

    def readings(self):
        """{device key: (health.Reading, where it's from)}: the newer of this computer's and the Watcher's."""
        found = {key: (reading, WATCHER) for key, reading in self.watcher.items()}
        for key, reading in self.own.items():
            if key not in found or reading.at >= found[key][0].at:
                found[key] = (reading, THIS_COMPUTER)
        devices = self.page.network_map.devices if self.page.network_map is not None else {}
        return {key: value for key, value in found.items() if key in devices}

    def plain(self):
        """{device key: health.Reading} (for the overlay)."""
        return {key: reading for key, (reading, _) in self.readings().items()}

    def set_watcher(self, summary):
        """The Map Watcher's latest readings, from its monitoring summary of the map (None or {}: none)."""
        found = health.from_summary((summary or {}).get("hardware"))
        before = self.plain()
        self.watcher = found
        self.watcher_source = (summary or {}).get("source", "") if found else ""
        if found or before:
            self.note_changes(before)
            self.updated.emit()

    def poll_if_due(self):
        """After a ping poll: read the hardware when it hasn't been read for HARDWARE_SECONDS."""
        if time.time() - self.last_poll >= HARDWARE_SECONDS:
            self.poll_now()

    def poll_now(self):
        """Read every network device's hardware now. Returns how many devices are being read (0: nothing to read,
        or a read's still going)."""
        page = self.page
        network_map = page.network_map
        if self.thread is not None or network_map is None:
            return 0
        record = getattr(page, "record_shown", None)
        if record != self.record:
            self.own, self.caches, self.unanswered = {}, {}, []
            self.record = record
        targets = []
        for key in health.targets_of(network_map):
            address = network_map.devices[key].mgmt_ip
            credential, version = page.snmp_access(address)
            if credential is not None:
                targets.append((key, address, credential, version, page.timeout))
        self.caches = {key: cache for key, cache in self.caches.items() if key in network_map.devices}
        if not targets:
            return 0
        self.last_poll = time.time()
        self.thread = HardwareThread(targets, self.caches, self.client_factory, self)
        self.thread.finished_poll.connect(self.on_results)
        self.thread.finished.connect(self.on_thread_finished)
        self.asked = [target[0] for target in targets]
        self.thread.start()
        self.reading_started.emit(len(targets))
        return len(targets)

    def on_thread_finished(self):
        self.thread = None
        self.updated.emit()  # The tab says what was read, and Read Now works again

    def on_results(self, readings):
        if getattr(self.page, "record_shown", None) != self.record or self.page.network_map is None:
            return  # Another map meanwhile
        before = self.plain()
        self.own.update(readings)
        self.unanswered = [key for key in self.asked if key not in readings]
        self.note_changes(before)
        self.keep_history(readings)
        self.updated.emit()

    def note_changes(self, before):
        """What changed between before ({key: Reading}) and now goes in the Monitor log."""
        network_map = self.page.network_map
        if network_map is None:
            return
        for key, reading in sorted(self.plain().items()):
            old = before.get(key)
            if old is not None and old.at >= reading.at:
                continue
            device = network_map.devices.get(key)
            if device is None:
                continue
            for _state, text in health.changes(device.label, device.mgmt_ip, old, reading):
                self.log_line.emit(f"Hardware: {text}")

    def keep_history(self, readings):
        """Keep this computer's readings in its hardware history, under the map's record."""
        name = getattr(self.page, "record_shown", None)
        store = health_history.own_store() if name else None
        if store is None or not readings:
            return
        try:
            store.add(name, health_history.rows_of(readings))
            store.prune()
        except Exception as error:  # The tab still works: the history just misses this read
            log.warning("Couldn't keep the hardware readings: %s", error)

    def shutdown(self):
        if self.thread is not None:
            release_thread(self.thread, 10000)


# --------------------------------------------------------------------- A graph of several series

class MetricGraph(QWidget):
    """Lines over time: series [(name, color, points [[time, value, peak]])], each from the Map Watcher (solid) or
    this computer (dashed) where the Watcher has none."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.series = []  # [(name, color, points, dashed)]
        self.unit = "%"
        self.top = None  # Fixed top of the axis (100 for percent), or None to fit
        self.hourly = False
        self.start, self.end = time.time() - 86400, time.time()
        self.note = ""
        self.plot = QRectF()
        self.setMinimumHeight(160)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.setMouseTracking(True)

    def set_data(self, series, unit, start, end, hourly=False, top=None, note=""):
        self.series, self.unit, self.start, self.end, self.hourly, self.top, self.note = \
            series, unit, start, end, hourly, top, note
        self.update()

    def value_text(self, value):
        if self.unit in ("RPM", "W"):
            return f"{value:,.0f} {self.unit}"
        if self.unit == "dBm":
            return f"{value:.1f} dBm"
        return f"{value:.0f}{self.unit}" if self.unit == "%" else f"{value:.0f} {self.unit}"

    def value_range(self, shown):
        """(bottom, top) of the axis: 0 up to a round number above the peak (or the fixed top); light in dBm, which
        is below zero, between the 5s round its lowest and highest."""
        values = [value for _, _, points, _ in shown for point in points for value in point[1:3]]
        if self.unit == "dBm" and values:
            low, high = math.floor(min(values) / 5) * 5, math.ceil(max(values) / 5) * 5
            return (min(low, high - 10), high)
        peak = max(values + [0])
        return 0.0, self.top if self.top is not None else nice_ceiling(peak * 1.1)

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.fillRect(self.rect(), QColor(COLORS["input"]))
        metrics = painter.fontMetrics()
        left = metrics.horizontalAdvance("00,000 RPM") + 10
        legend_rows = 1 + len(self.series) // 4
        plot = QRectF(left, 8, max(1, self.width() - left - 12),
                      max(1, self.height() - (1 + legend_rows) * metrics.height() - 20))
        self.plot = plot
        shown = [(name, color, [point for point in points if self.start - 3600 <= point[0] <= self.end], dashed)
                 for name, color, points, dashed in self.series]
        bottom, top = self.value_range(shown)
        grid = QPen(QColor(COLORS["border"]), 1)
        for step in range(5):
            y = plot.top() + plot.height() * step / 4
            painter.setPen(grid)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(QColor(COLORS["muted"]))
            painter.drawText(QRectF(0, y - 10, left - 6, 20), Qt.AlignRight | Qt.AlignVCenter,
                             self.value_text(bottom + (top - bottom) * (4 - step) / 4))
        span = max(1.0, self.end - self.start)

        def x_of(when):
            return plot.left() + (when - self.start) / span * plot.width()

        def y_of(value):
            share = (value - bottom) / (top - bottom) if top > bottom else 0
            return plot.bottom() - max(0.0, min(1.0, share)) * plot.height()

        if not any(points for _, _, points, _ in shown):
            painter.setPen(QColor(COLORS["muted"]))
            painter.drawText(plot.adjusted(20, 0, -20, 0), Qt.AlignCenter | Qt.TextWordWrap,
                             self.note or "No readings in this time.")
        painter.setClipRect(plot)
        for _name, color, points, dashed in shown:
            pen = QPen(QColor(color), 1.5 if dashed else 2)
            pen.setStyle(Qt.DashLine if dashed else Qt.SolidLine)
            painter.setPen(pen)
            for run in runs(points, health_history.gap_seconds(points, self.hourly)):
                if len(run) == 1:
                    painter.drawEllipse(QPointF(x_of(run[0][0]), y_of(run[0][1])), 1.5, 1.5)
                    continue
                path = QPainterPath(QPointF(x_of(run[0][0]), y_of(run[0][1])))
                for point in run[1:]:
                    path.lineTo(QPointF(x_of(point[0]), y_of(point[1])))
                painter.drawPath(path)
        painter.setClipping(False)
        painter.setPen(QColor(COLORS["muted"]))
        labels = QRectF(plot.left(), plot.bottom() + 4, plot.width(), metrics.height())
        stamp = "%H:%M" if span <= 86400 else "%d %b %H:%M" if span <= 8 * 86400 else "%d %b"
        painter.drawText(labels, Qt.AlignLeft, time.strftime(stamp, time.localtime(self.start)))
        painter.drawText(labels, Qt.AlignHCenter, time.strftime(stamp, time.localtime(self.start + span / 2)))
        painter.drawText(labels, Qt.AlignRight, time.strftime(stamp, time.localtime(self.end)))
        x, y = plot.left(), labels.bottom() + 4
        names = {}
        for name, color, _points, _dashed in self.series:
            names.setdefault(name, color)
        for name, color in names.items():
            width = metrics.horizontalAdvance(f"■ {name}   ")
            if x + width > plot.right() and x > plot.left():
                x, y = plot.left(), y + metrics.height()
            painter.fillRect(QRectF(x, y + 3, metrics.horizontalAdvance("■"), metrics.height() - 6), QColor(color))
            painter.setPen(QColor(COLORS["muted"]))
            painter.drawText(QRectF(x + metrics.horizontalAdvance("■ "), y, width, metrics.height()), Qt.AlignLeft,
                             name)
            x += width

    def nearest(self, x):
        if self.plot.width() <= 0:
            return None
        when = self.start + (x - self.plot.left()) / self.plot.width() * (self.end - self.start)
        reach = (self.end - self.start) / 40 + (3600 if self.hourly else 0)
        found = []
        for name, _color, points, dashed in self.series:
            near = [point for point in points if abs(point[0] - when) <= reach]
            if near:
                point = min(near, key=lambda point: abs(point[0] - when))
                found.append((name, point, dashed))
        return found

    def mouseMoveEvent(self, event):
        found = self.nearest(event.pos().x()) if self.plot.contains(QPointF(event.pos())) else None
        if not found:
            QToolTip.hideText()
        else:
            stamp = time.strftime("%d %b %H:%M", time.localtime(found[0][1][0]))
            lines = [stamp + (" (each hour's average, peak)" if self.hourly else "")]
            for name, point, dashed in found:
                peak = f", peak {self.value_text(point[2])}" if self.hourly else ""
                lines.append(f"{name}: {self.value_text(point[1])}{peak}" + (" (this computer)" if dashed else ""))
            QToolTip.showText(event.globalPos(), "\n".join(lines), self)
        super().mouseMoveEvent(event)


# --------------------------------------------------------------------- The tab

class HardwarePanel(QWidget):
    """The Hardware tab (page: the Network Map page; reader: its HardwareReader)."""
    show_requested = pyqtSignal(str)  # A device's key: show it on the map
    overlay_requested = pyqtSignal()  # Show the Hardware Health overlay

    def __init__(self, page, reader, parent=None):
        super().__init__(parent)
        self.page, self.reader = page, reader
        self.table_filter = None  # The page's TableFilter of the table (the find box), applied again after a refill
        self.span = "24h"
        self.generation = 0
        self.history = health_history.MetricHistory()
        self.history_of = None
        self.port = ""  # The transceiver chosen (its label): the Transceiver Light graph draws its Rx and Tx
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 4, 0, 0)
        top = QHBoxLayout()
        self.summary_label = QLabel()
        self.summary_label.setWordWrap(True)
        self.read_button = QPushButton("Read Now")
        self.read_button.setToolTip("Read every switch's, router's and firewall's CPU, memory, temperatures, fans, "
                                    "power supplies and transceivers over SNMP now (while Monitor is on, they're read "
                                    "every few minutes anyway).")
        self.overlay_button = QPushButton("Show on Map")
        self.overlay_button.setToolTip("Color the devices on the map by their hardware's health (Overlay > Hardware "
                                       "Health).")
        top.addWidget(self.summary_label, 1)
        top.addWidget(self.overlay_button)
        top.addWidget(self.read_button)
        layout.addLayout(top)
        self.table = read_only_table(COLUMNS)
        self.table.setSortingEnabled(True)
        self.table.setToolTip("CPU: the 5-minute average where the device gives one (Cisco), else the last minute's; "
                              f"amber from {health.CPU_LIMITS[0]:.0f}%, red from {health.CPU_LIMITS[1]:.0f}%. "
                              f"Memory: amber from {health.MEMORY_LIMITS[0]:.0f}%, red from "
                              f"{health.MEMORY_LIMITS[1]:.0f}%. Temperatures, fans, power supplies and transceivers: "
                              "as the device itself judges them. Double-click a device to show it on the map.")
        self.parts = read_only_table(PART_COLUMNS)
        self.parts.setSortingEnabled(True)
        self.optics = read_only_table(OPTIC_COLUMNS)
        self.optics.setSortingEnabled(True)
        self.optics.setToolTip("Each transceiver's digital optical monitoring, judged by the device's own thresholds "
                               "(hover over a reading for them). A port with no light coming in (nothing plugged "
                               "into its far end, or the far end shut) or its laser off (shut down) isn't judged on "
                               "those. Choose one to graph its light.")
        self.detail_tabs = QTabWidget()
        self.detail_tabs.addTab(self.parts, "Parts")
        self.detail_tabs.addTab(self.optics, "Transceivers")
        detail = QWidget()
        detail_layout = QVBoxLayout(detail)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        graph_bar = QHBoxLayout()
        self.detail_label = QLabel()
        self.graph_combo = QComboBox()
        for code, text in GRAPHS:
            self.graph_combo.addItem(text, code)
        self.span_buttons = {}
        graph_bar.addWidget(self.detail_label, 1)
        graph_bar.addWidget(self.graph_combo)
        for code in health_history.SPANS:
            button = QPushButton(code)
            button.setCheckable(True)
            button.setToolTip(f"The last {health_history.SPAN_NAMES[code]}")
            button.clicked.connect(lambda _=False, code=code: self.set_span(code))
            self.span_buttons[code] = button
            graph_bar.addWidget(button)
        self.span_buttons[self.span].setChecked(True)
        self.graph = MetricGraph()
        self.source_label = QLabel()
        self.source_label.setWordWrap(True)
        graph_side = QWidget()
        graph_layout = QVBoxLayout(graph_side)
        graph_layout.setContentsMargins(0, 0, 0, 0)
        graph_layout.addWidget(self.graph, 1)
        graph_layout.addWidget(self.source_label)
        lower = QSplitter(Qt.Horizontal)
        lower.addWidget(self.detail_tabs)
        lower.addWidget(graph_side)
        lower.setStretchFactor(0, 2)
        lower.setStretchFactor(1, 3)
        detail_layout.addLayout(graph_bar)
        detail_layout.addWidget(lower, 1)
        self.splitter = QSplitter(Qt.Vertical)
        self.splitter.addWidget(self.table)
        self.splitter.addWidget(detail)
        self.splitter.setStretchFactor(0, 3)
        self.splitter.setStretchFactor(1, 2)
        layout.addWidget(self.splitter, 1)
        self.read_button.clicked.connect(self.read_now)
        self.overlay_button.clicked.connect(self.overlay_requested.emit)
        self.table.itemSelectionChanged.connect(self.on_selected)
        self.table.itemDoubleClicked.connect(self.on_double_clicked)
        self.optics.itemSelectionChanged.connect(self.on_optic_selected)
        self.graph_combo.currentIndexChanged.connect(lambda _: self.load_history())
        reader.updated.connect(self.refresh)
        reader.reading_started.connect(self.on_reading_started)
        self.refresh()

    # ----------------------------------------------------------------- The table

    def read_now(self):
        if not self.reader.poll_now():
            if self.reader.thread is not None:
                return
            set_hint(self.summary_label, "No switch, router or firewall on the map answers SNMP with a credential "
                                         "NOMAD knows, so there's nothing to read.", "warning")

    def on_reading_started(self, count):
        set_hint(self.summary_label, f"Reading the hardware of {count} device{'' if count == 1 else 's'}...", "info")
        self.read_button.setEnabled(False)

    def chosen(self):
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows:
            return None
        item = self.table.item(rows[0].row(), DEVICE)
        return item.data(Qt.UserRole) if item is not None else None

    def refresh(self):
        """Fill the table from what's been read (keeping the device selected)."""
        self.read_button.setEnabled(self.reader.thread is None and self.page.network_map is not None)
        network_map = self.page.network_map
        chosen = self.chosen()
        readings = self.reader.readings()
        sorting = self.table.isSortingEnabled()
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        now = time.time()
        counts = {}
        if network_map is not None:
            for key in health.targets_of(network_map):
                device = network_map.devices[key]
                reading, source = readings.get(key, (None, ""))
                row = self.table.rowCount()
                self.table.insertRow(row)
                state = reading.state() if reading is not None else None
                if state is not None:
                    counts[state] = counts.get(state, 0) + 1
                order = STATE_ORDER.get(state, -1)
                hottest = reading.hottest() if reading is not None else None
                cells = [
                    (device.label, device.label.lower()),
                    (device.mgmt_ip, tuple(int(part) for part in device.mgmt_ip.split(".") if part.isdigit())),
                    (KIND_NAMES.get(device.kind, device.kind), device.kind),
                    (STATE_TEXT[state] if state else ("Didn't answer" if key in self.reader.unanswered
                                                      else "Not read"), -order),
                    (f"{reading.cpu:.0f}%" if reading is not None and reading.cpu is not None else "",
                     reading.cpu if reading is not None and reading.cpu is not None else -1),
                    (f"{reading.memory:.0f}%" if reading is not None and reading.memory is not None else "",
                     reading.memory if reading is not None and reading.memory is not None else -1),
                    (f"{hottest.value_text()} ({hottest.name})" if hottest is not None else "",
                     hottest.value if hottest is not None else -999),
                    (reading.kind_summary(FAN) if reading is not None else "", None),
                    (reading.kind_summary(POWER) if reading is not None else "", None),
                    (reading.optics_summary() if reading is not None else "", None),
                    (age_text(now - reading.at) if reading is not None else "", -(reading.at if reading else 0)),
                    (source if source != WATCHER else "Map Watcher", source),
                ]
                for column, (text, sort_key) in enumerate(cells):
                    item = SortableTableItem(text, sort_key)
                    if column == DEVICE:
                        item.setData(Qt.UserRole, key)
                    self.table.setItem(row, column, item)
                if reading is not None:
                    self.color_row(row, reading, state)
                    item = self.table.item(row, HEALTH)
                    problems = reading.problems()
                    item.setToolTip("\n".join(text for _, text in problems) if problems else "All OK")
                    if source == WATCHER and self.reader.watcher_source:
                        self.table.item(row, FROM).setToolTip(f"Read by {self.reader.watcher_source}")
        self.table.setSortingEnabled(sorting)
        if self.table_filter is not None:
            self.table_filter.apply()
        if chosen is not None:
            for row in range(self.table.rowCount()):
                if self.table.item(row, DEVICE).data(Qt.UserRole) == chosen:
                    self.table.selectRow(row)
                    break
        self.show_summary(counts, network_map)
        self.show_parts()

    def color_row(self, row, reading, state):
        states = {HEALTH: state, CPU: reading.cpu_state(), MEMORY: reading.memory_state(),
                  FANS: reading.kind_state(FAN), POWER_COLUMN: reading.kind_state(POWER),
                  HOTTEST: reading.kind_state(TEMPERATURE), OPTICS_COLUMN: reading.optics_state()}
        for column, cell_state in states.items():
            item = self.table.item(row, column)
            if item is None or cell_state is None:
                continue
            if cell_state in PROBLEMS:
                item.setForeground(QColor(COLORS[STATE_COLORS[cell_state]]))
            background = tint(cell_state if column != HEALTH else state)
            if background is not None:
                item.setBackground(background)
        if state in PROBLEMS:
            for column in (DEVICE, ADDRESS, KIND):
                self.table.item(row, column).setBackground(tint(state))

    def show_summary(self, counts, network_map):
        if self.reader.thread is not None:
            return  # Says it's reading
        if network_map is None:
            set_hint(self.summary_label, "Open or make a map first.", "info")
            return
        read = sum(counts.values())
        total = len(health.targets_of(network_map))
        if not total:
            set_hint(self.summary_label, "No switch, router or firewall on the map answered SNMP, so there's no "
                                         "hardware to read.", "info")
            return
        if not read:
            set_hint(self.summary_label, "Not read yet: press Read Now, or turn Monitor on to read it every few "
                                         "minutes.", "info")
            return
        bad = counts.get(health.CRITICAL, 0)
        warned = counts.get(health.WARNING, 0)
        text = f"{read} of {total} devices read: {bad} critical, {warned} with warnings."
        if self.reader.unanswered:
            text += f" {len(self.reader.unanswered)} didn't answer the last read."
        if not getattr(self.page.monitor, "running", False) and not self.reader.watcher:
            text += " Turn Monitor on to read it every few minutes."
        set_hint(self.summary_label, text, "error" if bad else "warning" if warned else "success")

    def on_double_clicked(self, item):
        key = self.table.item(item.row(), DEVICE).data(Qt.UserRole)
        if key:
            self.show_requested.emit(key)

    # ----------------------------------------------------------------- The device chosen

    def on_selected(self):
        self.port = ""
        self.show_parts()
        self.load_history()

    def on_optic_selected(self):
        rows = self.optics.selectionModel().selectedRows() if self.optics.selectionModel() else []
        item = self.optics.item(rows[0].row(), PORT) if rows else None
        port = item.data(Qt.UserRole) if item is not None else ""
        if not port or port == self.port:
            return
        self.port = port
        index = self.graph_combo.findData(health.LIGHT)
        if self.graph_combo.currentIndex() != index:
            self.graph_combo.setCurrentIndex(index)  # Loads its history
        else:
            self.load_history()

    def show_parts(self):
        key = self.chosen()
        reading, source = self.reader.readings().get(key, (None, "")) if key else (None, "")
        self.parts.setSortingEnabled(False)
        self.parts.setRowCount(0)
        network_map = self.page.network_map
        device = network_map.devices.get(key) if network_map is not None and key else None
        if device is None:
            self.detail_label.setText("Choose a device to see its parts and graphs.")
            self.parts.setSortingEnabled(True)
            self.show_optics(None, None)
            return
        self.detail_label.setText(f"<b>{device.label}</b>" + (f" · read {age_text(time.time() - reading.at)} "
                                                              f"({source})" if reading else " · not read yet"))
        self.show_optics(key, reading)
        if reading is None:
            self.parts.setSortingEnabled(True)
            return
        rows = []
        for cpu in reading.cpus:
            figures = ", ".join(f"{name} {value:.0f}%" for name, value in (("5 s", cpu.five_seconds),
                                                                          ("1 min", cpu.one_minute),
                                                                          ("5 min", cpu.five_minutes))
                                if value is not None)
            state = health.level(cpu.figure, reading.cpu_limits)
            rows.append((cpu.name, "CPU", figures, state or health.UNKNOWN,
                         f"amber from {reading.cpu_limits[0]:.0f}%, red from {reading.cpu_limits[1]:.0f}%"))
        for pool in reading.pools:
            state = health.level(pool.percent, reading.memory_limits)
            rows.append((pool.name, "Memory", f"{pool.percent:.0f}% of {pool.total / 2 ** 30:.1f} GB"
                         if pool.percent is not None else "", state or health.UNKNOWN,
                         f"amber from {reading.memory_limits[0]:.0f}%, red from {reading.memory_limits[1]:.0f}%"))
        for sensor in reading.sensors:
            rows.append((sensor.name, health.KIND_TEXT.get(sensor.kind, sensor.kind), sensor.value_text(),
                         sensor.state, sensor.note))
        for name, what, value, state, note in rows:
            row = self.parts.rowCount()
            self.parts.insertRow(row)
            for column, text in enumerate((name, what, value, STATE_TEXT.get(state, state), note)):
                item = SortableTableItem(text, -STATE_ORDER.get(state, 0) if column == 3 else None)
                if column == 3 and state in PROBLEMS:
                    item.setForeground(QColor(COLORS[STATE_COLORS[state]]))
                    item.setBackground(tint(state))
                self.parts.setItem(row, column, item)
        self.parts.setSortingEnabled(True)

    def show_optics(self, key, reading):
        """The Transceivers tab: each of the device's transceivers, a reading a cell, colored by its state."""
        optics = reading.optics if reading is not None else []
        context = health.port_context(self.page.network_map, key) if optics else {}
        self.optics.blockSignals(True)
        self.optics.setSortingEnabled(False)
        self.optics.setRowCount(0)
        chosen_row = None
        for optic in optics:
            row = self.optics.rowCount()
            self.optics.insertRow(row)
            state = optic.state()
            description, connects = health.optic_context(context, optic)
            state_text = STATE_TEXT[state] if state in PROBLEMS else "No light" if optic.dark else "OK"
            cells = {PORT: (optic.label, health.natural_key(optic.label)),
                     OPTIC_STATE: (state_text, -STATE_ORDER.get(state, 0) * 2 - (0 if optic.dark else 1)),
                     DESCRIPTION: (description, None), CONNECTS: (connects, None)}
            for column, measure in OPTIC_CELLS.items():
                value = optic.values.get(measure)
                if value is None:
                    cells[column] = ("", -999)
                elif value.state == health.ABSENT:
                    cells[column] = (value.why.capitalize(), -999)
                else:
                    cells[column] = (health.optic_text(value.value, measure), value.value)
            for column, (text, sort_key) in cells.items():
                item = SortableTableItem(text, sort_key)
                if column == PORT:
                    item.setData(Qt.UserRole, optic.label)
                value = optic.values.get(OPTIC_CELLS.get(column, ""))
                cell_state = state if column == OPTIC_STATE else value.state if value is not None else None
                if cell_state in PROBLEMS:
                    item.setForeground(QColor(COLORS[STATE_COLORS[cell_state]]))
                    item.setBackground(tint(cell_state))
                elif cell_state == health.ABSENT or (column == OPTIC_STATE and optic.dark):
                    item.setForeground(QColor(COLORS["muted"]))
                if value is not None:
                    tip = [f"{health.OPTIC_TEXT[OPTIC_CELLS[column]]}: {text}"]
                    if value.state in PROBLEMS and value.why:
                        tip.append(f"{STATE_TEXT[value.state]}: {value.why}")
                    limits = value.limits_text(OPTIC_CELLS[column])
                    tip.append(f"Limits: {limits}" if limits else "The device gives no limits for it.")
                    item.setToolTip("\n".join(tip))
                self.optics.setItem(row, column, item)
            if optic.label == self.port:
                chosen_row = row
        self.optics.setSortingEnabled(True)
        if chosen_row is not None:
            for row in range(self.optics.rowCount()):
                if self.optics.item(row, PORT).data(Qt.UserRole) == self.port:
                    self.optics.selectRow(row)
                    break
        self.optics.blockSignals(False)
        bad = sum(1 for optic in optics if optic.state() in PROBLEMS)
        index = self.detail_tabs.indexOf(self.optics)
        self.detail_tabs.setTabText(index, f"Transceivers ({len(optics)})" + (f", {bad} with problems" if bad else "")
                                    if optics else "Transceivers")
        self.detail_tabs.setTabEnabled(index, bool(optics))
        if not optics and self.detail_tabs.currentIndex() == index:
            self.detail_tabs.setCurrentWidget(self.parts)

    # ----------------------------------------------------------------- Graphs

    def set_span(self, code):
        self.span = code
        for other, button in self.span_buttons.items():
            button.setChecked(other == code)
        self.load_history()

    def graph_metrics(self, key):
        """The metrics the graph chosen draws for a device: from its latest reading, and what's kept of it."""
        code = self.graph_combo.currentData()
        reading, _ = self.reader.readings().get(key, (None, ""))
        return health.graph_metrics(reading, code, self.port if code == health.LIGHT else "")

    def load_history(self):
        key = self.chosen()
        page = self.page
        start, end = health_history.span_range(self.span)
        if key is None:
            self.history, self.history_of = health_history.MetricHistory(), None
            self.redraw()
            return
        metrics = self.graph_metrics(key)
        record = getattr(page, "record_shown", None)
        map_id = getattr(page, "tribe_map_id", None)
        tribe = getattr(page, "tribe", None)
        maps = tribe.maps if map_id is not None and tribe is not None else None
        self.generation += 1
        generation, where = self.generation, (record, key, tuple(metrics))
        if not metrics:
            self.history, self.history_of = health_history.MetricHistory(), where
            self.redraw()
            return

        def fetch():
            return generation, where, health_history.history_for(record, key, metrics, start, end, maps=maps,
                                                                 map_id=map_id)

        run_in_background(fetch, self.on_history, self.on_history_failed,
                          busy=(self.graph, "Reading the hardware history..."))

    def on_history(self, result):
        generation, where, history = result
        if generation != self.generation:
            return
        self.history, self.history_of = history, where
        self.redraw()

    def on_history_failed(self, error):
        set_hint(self.source_label, f"Couldn't read the hardware history: {error}", "error")

    def redraw(self):
        start, end = health_history.span_range(self.span)
        code = self.graph_combo.currentData()
        metrics = list(self.history_of[2]) if self.history_of else []
        series = []
        port = self.port if code == health.LIGHT else ""
        for number, metric in enumerate(metrics):
            color = SERIES_COLORS[number % len(SERIES_COLORS)]
            name = health.graph_series_name(metric, port)
            watcher = sorted(self.history.watcher.get(metric, []))
            own = health_history.outside(sorted(self.history.own.get(metric, [])), watcher, self.history.hourly)
            if watcher:
                series.append((name, color, watcher, False))
            if own:
                series.append((name, color, own, True))
        unit = health.GRAPH_UNITS.get(code, "")
        if self.chosen() is None:
            note = "Choose a device to graph its hardware."
        elif not metrics:
            note = GRAPH_NOTES.get(code, "Nothing read yet.")
        else:
            note = self.history.note or "No readings in this time: they're kept while Monitor is on (or the Map " \
                                        "Watcher monitors the map)."
        self.graph.set_data(series, unit, start, end, self.history.hourly, 100.0 if code == "load" else None, note)
        if self.history.note:
            set_hint(self.source_label, self.history.note, "warning")
        elif code == health.LIGHT and metrics and not port:
            set_hint(self.source_label, "Every transceiver's receive power. Choose one on the Transceivers tab to "
                                        "graph its Rx and Tx.", "info")
        elif self.history.watcher_here or any(self.history.watcher.values()):
            set_hint(self.source_label, "Solid: the Map Watcher's readings (as the NOMAD Dashboard graphs them). "
                                        "Dashed: this computer's, where the Watcher has none.", "info")
        else:
            set_hint(self.source_label, "This computer's readings (kept while Monitor is on, or after Read Now).",
                     "info")
