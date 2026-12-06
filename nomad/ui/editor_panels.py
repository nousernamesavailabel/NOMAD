"""The Editor page's side panels (Archive, Changes, Standards, Backups), its background threads, and its dialogs
(sending commands to a device, checking against a standard)."""
import datetime
import logging
import threading
from collections import Counter

from PyQt5.QtCore import QThread, Qt, pyqtSignal
from PyQt5.QtGui import QColor, QFont
from PyQt5.QtWidgets import QAbstractItemView, QButtonGroup, QCheckBox, QComboBox, QDialog, QDialogButtonBox, \
    QFormLayout, QHBoxLayout, QLabel, QLineEdit, QListWidget, QMenu, QPushButton, QRadioButton, \
    QSpinBox, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget

from ..configs import archive, pull, review, runner
from ..configs.text import FIXABLE, IOS, PANOS, PLATFORM_NAMES
from ..ipam.client import OldServerError, ServerUnreachable, TeamKeyError
from .common import SortableTableItem, add_action, read_only_table, set_hint
from .table_filter import TableFilter, TreeFilter, natural_key
from .theme import COLORS

log = logging.getLogger(__name__)

RETRY_SECONDS = 15
WAIT_SECONDS = 25
BACKUP_STEP_SECONDS = runner.STEP_SECONDS


def when_text(stamp):
    if not stamp:
        return ""
    moment = datetime.datetime.fromtimestamp(float(stamp))
    today = datetime.date.today()
    if moment.date() == today:
        return moment.strftime("Today %H:%M")
    return moment.strftime("%Y-%m-%d %H:%M")


def change_text(version):
    if version.get("first"):
        return "First copy"
    return f"+{version.get('added') or 0} −{version.get('removed') or 0}"


# ----------------------------------------------------------------- Threads

class ConfigSyncThread(QThread):
    """Keeps a laptop's copy of the tribe's archive in step: sync, then wait for the next change, until stopped."""
    synced = pyqtSignal(bool)  # Whether anything came
    failed = pyqtSignal(str, bool)  # Message, whether the server is too old for the archive

    def __init__(self, configs, parent=None):
        super().__init__(parent)
        self.configs = configs
        self.stop_event = threading.Event()
        self.wake = threading.Event()

    def stop(self):
        self.stop_event.set()
        self.wake.set()

    def run(self):
        while not self.stop_event.is_set():
            self.wake.clear()
            try:
                changed = self.configs.sync()
                self.synced.emit(changed)
                if self.stop_event.is_set() or self.wake.is_set():
                    continue
                with self.configs.lock:
                    revision = self.configs.store.revision()
                self.configs.client.wait_for_configs(revision, timeout=5 if self.configs.waiting() else WAIT_SECONDS)
            except OldServerError as error:
                self.failed.emit(str(error), True)
                return
            except (ServerUnreachable, TeamKeyError) as error:
                self.failed.emit(str(error), False)
                self.wake.wait(RETRY_SECONDS)
            except Exception as error:  # One sync going wrong shouldn't end syncing
                log.exception("Syncing the config archive failed")
                self.failed.emit(str(error), False)
                self.wake.wait(RETRY_SECONDS)


class BackupThread(QThread):
    """Scheduled backups on this computer: a runner step every half minute, until stopped."""
    stepped = pyqtSignal(object)  # [runner.Done]
    failed = pyqtSignal(str)

    def __init__(self, backup_runner, scope_source=None, parent=None):
        super().__init__(parent)
        self.runner = backup_runner
        self.scope_source = scope_source  # () -> scope rows (no tribe: the open map's), or None
        self.stop_event = threading.Event()
        self.wake = threading.Event()  # Set to step now (backups brought forward)

    def stop(self):
        self.stop_event.set()
        self.wake.set()

    def run(self):
        while not self.stop_event.is_set():
            try:
                done = self.runner.step()
                if done:
                    self.stepped.emit(done)
            except (ServerUnreachable, TeamKeyError) as error:
                self.failed.emit(f"The tribe server can't be reached: {error}")
            except Exception as error:
                log.exception("A scheduled backup step failed")
                self.failed.emit(str(error))
            self.wake.wait(BACKUP_STEP_SECONDS)
            self.wake.clear()


# ----------------------------------------------------------------- Panels

class ArchivePanel(QWidget):
    """The archived devices, each with its versions (filled in when opened)."""
    open_version = pyqtSignal(int)
    menu_requested = pyqtSignal(object)  # The position

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        self.status = QLabel()
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        row = QHBoxLayout()
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Filter devices")
        self.filter_input.setClearButtonEnabled(True)
        self.pull_button = QPushButton("Pull Config...")
        self.pull_button.setToolTip("Read a device's running-config over SSH into the archive")
        row.addWidget(self.filter_input, 1)
        row.addWidget(self.pull_button)
        layout.addLayout(row)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Device", "Last backup", "Next backup", "Status"])
        self.tree.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree.setUniformRowHeights(True)
        # Column filters and sorting (a version stays under its device, newest first, whatever the sort)
        self.tree_filter = TreeFilter(self.tree, stretch=0)
        self.tree_filter.row_test = self.matches_words
        self.tree.setSortingEnabled(True)
        self.tree.sortByColumn(0, Qt.AscendingOrder)
        layout.addWidget(self.tree, 1)
        self.filter_input.textChanged.connect(self.apply_filter)
        self.tree.itemDoubleClicked.connect(self.on_double_click)
        self.tree.itemExpanded.connect(self.on_expanded)
        self.tree.customContextMenuRequested.connect(self.on_menu)
        self.history_source = None  # device id -> [versions]

    def fill(self, devices, unreviewed, failing, now, raised=None):
        open_ids = {self.tree.topLevelItem(index).data(0, Qt.UserRole)
                    for index in range(self.tree.topLevelItemCount()) if self.tree.topLevelItem(index).isExpanded()}
        selected = {item.data(0, Qt.UserRole) for item in self.tree.selectedItems()}
        self.tree.setSortingEnabled(False)  # Sorted once, when it's full
        self.tree.clear()
        counts = Counter((device["name"] or device["id"]).lower() for device in devices)
        for device in devices:
            item = ArchiveItem([device_label(device, counts), when_text(device.get("last_ok")),
                                next_text(device, now), device_status(device, unreviewed, failing, now, raised)])
            item.keys = {1: device.get("last_ok") or 0, 2: next_key(device, now)}
            item.setData(0, Qt.UserRole, device["id"])
            item.setData(0, Qt.UserRole + 1, "device")
            item.setToolTip(0, f"{device['id']}  ·  {PLATFORM_NAMES.get(device.get('platform') or '', 'Unknown')}")
            if unreviewed.get(device["id"]) or (raised or {}).get(device["id"]):
                font = item.font(0)
                font.setBold(True)
                item.setFont(0, font)
            if device.get("failures"):
                item.setToolTip(3, "\n".join(f"{failure['computer']}: {failure['reason']}"
                                             for failure in device["failures"]))
            if device.get("in_scope") and not device.get("excluded"):
                item.setToolTip(2, "When it's next due for a scheduled backup (right-click > Back Up Now to bring "
                                   "it forward)")
            item.setChildIndicatorPolicy(QTreeWidgetItem.ShowIndicator)
            self.tree.addTopLevelItem(item)
            if device["id"] in open_ids:
                item.setExpanded(True)
            if device["id"] in selected:
                item.setSelected(True)
        self.tree.setSortingEnabled(True)
        self.apply_filter()

    def on_expanded(self, item):
        if item.data(0, Qt.UserRole + 1) != "device" or self.history_source is None:
            return
        item.takeChildren()
        for version in self.history_source(item.data(0, Qt.UserRole)):
            child = ArchiveItem([f"{pull.WHICH_NAMES.get(version['which'], version['which'])}  ·  "
                                 f"{change_text(version)}", when_text(version["pulled_at"]), "",
                                 version_status(version)])
            child.pulled_at = version.get("pulled_at") or 0
            child.setData(0, Qt.UserRole, version["id"])
            child.setData(0, Qt.UserRole + 1, "version")
            child.setToolTip(0, version_tip(version))
            if review.needs_attention(version):
                font = child.font(0)
                font.setBold(True)
                child.setFont(0, font)
            item.addChild(child)
        if not item.childCount():
            item.setChildIndicatorPolicy(QTreeWidgetItem.DontShowIndicator)

    def on_double_click(self, item, column):
        if item.data(0, Qt.UserRole + 1) == "version":
            self.open_version.emit(int(item.data(0, Qt.UserRole)))
        elif item.childCount() == 0:
            item.setExpanded(True)

    def on_menu(self, position):
        self.menu_requested.emit(self.tree.viewport().mapToGlobal(position))

    def apply_filter(self, *_):
        self.tree_filter.apply()

    def matches_words(self, row):
        """Whether a device has every word in the filter box (in its name, address, platform or status)."""
        words = self.filter_input.text().lower().split()
        if not words:
            return True
        item = self.tree.topLevelItem(row)
        text = f"{item.text(0)} {item.toolTip(0)} {item.text(3)}".lower()
        return all(word in text for word in words)

    def selected(self):
        """([device ids], [version ids]) selected."""
        devices, versions = [], []
        for item in self.tree.selectedItems():
            if item.data(0, Qt.UserRole + 1) == "device":
                devices.append(item.data(0, Qt.UserRole))
            else:
                versions.append(int(item.data(0, Qt.UserRole)))
        return devices, versions

    def device_of_version_item(self, version_id):
        for index in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(index)
            for child in range(item.childCount()):
                if item.child(child).data(0, Qt.UserRole) == version_id:
                    return item.data(0, Qt.UserRole)
        return None

    def show_device(self, device_id):
        for index in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(index)
            if item.data(0, Qt.UserRole) == device_id:
                self.filter_input.clear()
                self.tree_filter.clear()
                self.tree.clearSelection()
                item.setSelected(True)
                item.setExpanded(True)
                self.tree.scrollToItem(item)
                return True
        return False


class ArchiveItem(QTreeWidgetItem):
    """A device in the Archive (sorting by its keys: times as times) or one of its versions (always newest first
    under its device, whichever way the devices are sorted)."""
    keys = {}  # Column -> sort key, for a device's columns that don't sort as text
    pulled_at = None  # A version's

    def __lt__(self, other):
        tree = self.treeWidget()
        if self.pulled_at is not None and getattr(other, "pulled_at", None) is not None:
            # Qt puts b before a when sorting Z to A if a < b: newest first both ways
            descending = tree is not None and tree.header().sortIndicatorOrder() == Qt.DescendingOrder
            return self.pulled_at < other.pulled_at if descending else self.pulled_at > other.pulled_at
        column = tree.sortColumn() if tree is not None else 0
        mine, theirs = self.keys.get(column), getattr(other, "keys", {}).get(column)
        if mine is not None and theirs is not None and mine != theirs:
            return mine < theirs
        return natural_key(self.text(column)) < natural_key(other.text(column))


def next_key(device, now):
    """Sorting Next backup: due now first, then by when, then those not scheduled, then those left out."""
    if device.get("excluded"):
        return 4e12
    if not device.get("in_scope") or not device.get("next_due"):
        return 3e12
    return max(device["next_due"], now)


def table_item(text, key=None, tooltip=None):
    """A read-only cell sorting by key when given (times as times, counts as numbers), else naturally."""
    item = SortableTableItem(text, key if key is not None else natural_key(text))
    item.setFlags(item.flags() & ~Qt.ItemIsEditable)
    if tooltip is not None:
        item.setToolTip(tooltip)
    return item


def add_filters(table, changed=lambda shown, total: None, column=0, order=Qt.AscendingOrder):
    """Column filters and sorting for a panel's table, sorted by column (quietly: fill_sorted() sorts)."""
    table_filter = TableFilter(table, changed)
    table_filter.header.blockSignals(True)
    table_filter.header.setSortIndicator(column, order)
    table_filter.header.blockSignals(False)
    table.setSortingEnabled(True)
    return table_filter


def fill_sorted(table_filter, rows):
    """Fill a filtered table with rows of items (sorted and filtered once it's full), keeping the selected row."""
    table = table_filter.table
    selected = table.selectedItems()
    keep = selected[0].data(Qt.UserRole) if selected else None
    table.setSortingEnabled(False)
    table.clearContents()
    table.setRowCount(len(rows))
    for row, items in enumerate(rows):
        for column, item in enumerate(items):
            table.setItem(row, column, item)
    table.setSortingEnabled(True)
    table_filter.apply()
    if keep is not None:
        for row in range(table.rowCount()):
            item = table.item(row, 0)
            if item is not None and item.data(Qt.UserRole) == keep and not table.isRowHidden(row):
                table.selectRow(row)
                break


def device_status(device, unreviewed, failing, now, raised=None):
    parts = []
    if device.get("excluded"):
        parts.append("Excluded")
    elif device.get("in_scope") and device.get("next_due") and (device.get("last_ok") or device.get("created") or 0) \
            < now - 2 * 24 * 3600 and not device.get("last_ok"):
        parts.append("Not backed up yet")
    if unreviewed.get(device["id"]):
        count = unreviewed[device["id"]]
        parts.append(f"{count} change{'s' if count != 1 else ''} to review")
    if (raised or {}).get(device["id"]):
        parts.append(f"{raised[device['id']]} raised")
    if failing.get(device["id"]):
        parts.append(f"fails {failing[device['id']]} standard line{'s' if failing[device['id']] != 1 else ''}")
    if device.get("failures"):
        parts.append("couldn't back up")
    return ", ".join(parts) or ("Scheduled" if device.get("in_scope") else "Not on a map")


def device_label(device, counts=None):
    """A device's name in the list, with its address when another device has the same name (an old address of it,
    say)."""
    name = device["name"] or device["id"]
    if counts and counts.get(name.lower(), 0) > 1 and name.lower() != device["id"]:
        return f"{name} ({device['id']})"
    return name


def next_text(device, now):
    """When a device's next scheduled backup is: a time, Due now, Left out, or "" (not in the schedule)."""
    if device.get("excluded"):
        return "Left out"
    if not device.get("in_scope") or not device.get("next_due"):
        return ""
    if device["next_due"] <= now:
        return "Due now"
    return when_text(device["next_due"])


def who_text(by):
    """Who backed something up, short: "CORE-PC service" for the Map Watcher, "PC1 (alice)" for NOMAD."""
    name, _, computer = by.partition(" (")
    computer = computer.rstrip(")")
    if not computer:
        return by
    return f"{computer} service" if name == "Map Watcher service" else f"{computer} ({name})"


def version_status(version):
    if version.get("first"):
        return archive.SOURCE_NAMES.get(version.get("source"), "")
    return review.state_text(version)


def version_tip(version):
    lines = [f"{pull.WHICH_NAMES.get(version['which'], version['which'])}, {when_text(version['pulled_at'])}",
             f"{archive.SOURCE_NAMES.get(version.get('source'), version.get('source') or '')} by "
             f"{version.get('pulled_by') or 'someone'}"]
    if version.get("changed_by"):
        lines.append(f"Changed on the device by {version['changed_by']}")
    if version.get("reviewed_by") and not version.get("first"):
        lines.append(f"{review.state_text(version)} by {version['reviewed_by']} "
                     f"{when_text(version.get('reviewed_at'))}")
    return "\n".join(lines)


class ChangesPanel(QWidget):
    """Recent changes (newest first; bold ones to review or raised), and the devices overdue for a backup.
    Double-clicking one reviews it (or shows its review)."""
    open_change = pyqtSignal(int)
    menu_requested = pyqtSignal(int, object)  # The change's version id, where
    settings_requested = pyqtSignal()
    export_requested = pyqtSignal()
    log_requested = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        row = QHBoxLayout()
        self.only_unreviewed = QCheckBox("Only changes to review or raised")
        self.count_label = QLabel()
        self.acknowledge_button = QPushButton("Acknowledge Without Review...")
        self.acknowledge_button.setToolTip("Clear the changes to review without reviewing them, with a reason: kept as "
                                           "Acknowledged, never as reviewed (Review Settings turns it on)")
        self.acknowledge_button.setVisible(False)
        self.reviews_button = QPushButton("Reviews")
        self.reviews_menu = QMenu(self.reviews_button)
        add_action(self.reviews_menu, "Review Log...", self.ask_log)
        add_action(self.reviews_menu, "Review Settings...", self.ask_settings)
        add_action(self.reviews_menu, "Export Review Log...", self.ask_export)
        self.reviews_button.setMenu(self.reviews_menu)
        row.addWidget(self.only_unreviewed, 1)
        row.addWidget(self.count_label)
        row.addWidget(self.acknowledge_button)
        row.addWidget(self.reviews_button)
        layout.addLayout(row)
        self.table = read_only_table(["When", "Device", "Change", "Changed by", "Pulled by", "Review", "By",
                                      "Reason"])
        self.table.setToolTip("Double-click a change to review it: every block gets a verdict while it's on the screen "
                              "(a change already reviewed shows its review). Right-click for more, such as pulling "
                              "the device again to see what's changed since.")
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table_filter = add_filters(self.table, self.show_count, 0, Qt.DescendingOrder)  # Newest first
        layout.addWidget(self.table, 3)
        self.overdue_label = QLabel()
        layout.addWidget(self.overdue_label)
        self.overdue = read_only_table(["Device", "Last backup", "Why not"])
        self.overdue_filter = add_filters(self.overdue, column=1)  # Longest overdue first
        layout.addWidget(self.overdue, 1)
        self.table.cellDoubleClicked.connect(self.on_double_click)
        self.table.customContextMenuRequested.connect(self.on_menu)
        self.only_unreviewed.toggled.connect(self.refill)
        self.recent, self.overdue_rows = [], []
        self.records = {}  # Version id -> its review log rows

    def fill(self, recent, overdue, records=None):
        self.recent, self.overdue_rows = recent, overdue
        self.records = records or {}
        self.refill()

    def refill(self, *_):
        rows = [item for item in self.recent if not self.only_unreviewed.isChecked() or review.needs_attention(item)]
        bold = QFont(self.table.font())
        bold.setBold(True)
        cells = []
        for version in rows:
            state = review.state_of(version)
            records = self.records.get(version["id"], [])
            values = [when_text(version["pulled_at"]), version.get("device_name") or version["device_id"],
                      change_text(version), version.get("changed_by") or "", version.get("pulled_by") or "",
                      review.state_text(version), (version.get("reviewed_by") or "") if state else "",
                      review.reason_text(records)]
            keys = {0: version.get("pulled_at") or 0,
                    2: (-1, 0) if version.get("first") else (0, (version.get("added") or 0) +
                                                               (version.get("removed") or 0))}
            said = "\n".join(review.record_lines(records))
            items = []
            for column, value in enumerate(values):
                item = table_item(value, keys.get(column), said if column >= 5 and said else "")
                item.setData(Qt.UserRole, version["id"])
                item.setFont(bold if review.needs_attention(version) else self.table.font())
                item.setForeground(QColor(COLORS["error"]) if column == 5 and state == review.RAISED else
                                   QColor(COLORS["muted"]) if column == 5 and state in (review.SEEN,
                                                                                         review.ACKNOWLEDGED) else
                                   QColor(COLORS["text"]))
                items.append(item)
            cells.append(items)
        fill_sorted(self.table_filter, cells)
        self.overdue_label.setText(f"Overdue for a backup ({len(self.overdue_rows)}):" if self.overdue_rows else
                                   "No device is overdue for a backup.")
        overdue = []
        for device in self.overdue_rows:
            reasons = "; ".join(f"{failure['computer']}: {failure['reason']}" for failure in device["failures"]) or \
                "No computer running backups has tried it"
            last = when_text(device.get("last_ok")) or "Never"
            overdue.append([table_item(device["name"], tooltip=device["name"]),
                            table_item(last, device.get("last_ok") or 0, last), table_item(reasons, tooltip=reasons)])
            overdue[-1][0].setData(Qt.UserRole, device.get("id") or device["name"])
        fill_sorted(self.overdue_filter, overdue)

    def show_count(self, shown, total):
        self.count_label.setText(f"{shown} of {total} shown" if shown != total else "")

    def on_menu(self, position):
        item = self.table.itemAt(position)
        if item is None:
            return
        self.table.selectRow(item.row())
        self.menu_requested.emit(int(item.data(Qt.UserRole)), self.table.viewport().mapToGlobal(position))

    def on_double_click(self, row, column):
        item = self.table.item(row, 0)
        if item is not None:
            self.open_change.emit(int(item.data(Qt.UserRole)))

    def unreviewed_ids(self):
        """The changes listed that nobody has reviewed (or that were only opened by an older NOMAD)."""
        return [item["id"] for item in self.recent if review.state_of(item) in (None, review.SEEN)]

    def ask_log(self):
        self.log_requested.emit()

    def ask_settings(self):
        self.settings_requested.emit()

    def ask_export(self):
        self.export_requested.emit()

    def set_acknowledge_allowed(self, allowed):
        self.acknowledge_button.setVisible(bool(allowed))


class StandardsPanel(QWidget):
    """The standards, and how each device stands against them (checked as each copy arrives)."""
    open_result = pyqtSignal(str, str)  # Device id, standard

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        self.list = QListWidget()
        self.list.setToolTip("Double-click to edit")
        layout.addWidget(self.list, 1)
        row = QHBoxLayout()
        self.new_button, self.edit_button = QPushButton("New"), QPushButton("Edit")
        self.delete_button, self.check_button = QPushButton("Delete"), QPushButton("Check...")
        self.check_button.setToolTip("Check archived configurations against a standard now (any devices you choose)")
        for button in (self.new_button, self.edit_button, self.delete_button, self.check_button):
            row.addWidget(button)
        layout.addLayout(row)
        self.summary = QLabel()
        layout.addWidget(self.summary)
        self.table = read_only_table(["Device", "Standard", "Failed", "Checked"])
        self.table.setToolTip("Double-click for what fails, and the commands that fix it")
        self.table_filter = add_filters(self.table, column=2, order=Qt.DescendingOrder)  # Most failing first
        layout.addWidget(self.table, 2)
        self.table.cellDoubleClicked.connect(self.on_double_click)
        self.names = {}  # device id -> name

    def fill(self, standards_rows, compliance, names):
        current = self.list.currentItem().text() if self.list.currentItem() else ""
        self.list.clear()
        from ..configs import standards as standard_text
        for row in standards_rows:
            parsed = standard_text.parse(row["text"], row["name"])
            self.list.addItem(row["name"])
            item = self.list.item(self.list.count() - 1)
            item.setToolTip(f"For {parsed.applies_text}\nSaved by {row.get('updated_by') or 'someone'} "
                            f"{when_text(row.get('updated'))}")
            if row["name"] == current:
                self.list.setCurrentItem(item)
        rows = sorted(compliance, key=lambda item: (-(item["failed"] or 0), names.get(item["device_id"], "")))
        failing = 0
        cells = []
        for result in rows:
            failing += 1 if result["failed"] else 0
            values = [names.get(result["device_id"], result["device_id"]), result["standard"],
                      f"{result['failed']} of {result['total']}", when_text(result["checked"])]
            keys = {2: (result["failed"] or 0, result["total"] or 0), 3: result["checked"] or 0}
            items = []
            for column, value in enumerate(values):
                item = table_item(value, keys.get(column))
                item.setData(Qt.UserRole, (result["device_id"], result["standard"]))
                if result["failed"] and column == 2:
                    item.setForeground(Qt.red)
                items.append(item)
            cells.append(items)
        fill_sorted(self.table_filter, cells)
        self.summary.setText(f"{failing} of {len(rows)} checks fail." if rows else
                             "No device has been checked yet: checks run as each copy arrives.")
        self.names = names

    def current_name(self):
        item = self.list.currentItem()
        return item.text() if item is not None else ""

    def on_double_click(self, row, column):
        item = self.table.item(row, 0)
        if item is not None:
            device_id, standard = item.data(Qt.UserRole)
            self.open_result.emit(device_id, standard)


class BackupsPanel(QWidget):
    """Scheduled backups on this computer, the tribe's interval, and how NOMAD logs in to devices."""
    run_toggled = pyqtSignal(bool)
    interval_applied = pyqtSignal(int)

    def __init__(self, parent, login_row):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        self.run_check = QCheckBox("Run scheduled config backups on this computer")
        self.run_check.setToolTip("While NOMAD is open, this computer backs up the devices due (a few at a time). "
                                  "With a tribe, every computer that has this on shares the work, device by device; "
                                  "a device one can't reach goes to another.")
        layout.addWidget(self.run_check)
        explain = QLabel("Backups log in with a device's own login (Device Logins...), else its saved SSH session, "
                         "else the login below (it needs a saved password: nobody's there to type one). This is the "
                         "one place to set them: the Map Watcher service on this computer (Tools > Map Watcher "
                         "Service) is given the same logins whenever they change.")
        explain.setWordWrap(True)
        explain.setStyleSheet(f"color: {COLORS['muted']};")
        layout.addWidget(explain)
        layout.addWidget(login_row)
        device_row = QHBoxLayout()
        self.device_logins_note = QLabel()
        self.device_logins_note.setWordWrap(True)
        self.device_logins_button = QPushButton("Device Logins...")
        self.device_logins_button.setToolTip("Choose a saved credential for the devices that need a different login")
        device_row.addWidget(self.device_logins_note, 1)
        device_row.addWidget(self.device_logins_button)
        layout.addLayout(device_row)
        self.service_note = QLabel()
        self.service_note.setWordWrap(True)
        self.service_note.setTextInteractionFlags(Qt.LinksAccessibleByMouse)
        layout.addWidget(self.service_note)
        form = QFormLayout()
        interval_row = QHBoxLayout()
        self.interval = QSpinBox()
        self.interval.setRange(1, 720)
        self.interval.setSuffix(" hours")
        self.interval_button = QPushButton("Apply")
        interval_row.addWidget(self.interval)
        interval_row.addWidget(self.interval_button)
        interval_row.addStretch(1)
        form.addRow("Back each device up every:", interval_row)
        layout.addLayout(form)
        self.scope_label = QLabel()
        self.scope_label.setWordWrap(True)
        layout.addWidget(self.scope_label)
        self.status = QLabel()
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        runners_row = QHBoxLayout()
        runners_row.addWidget(QLabel("Who's backing up:"), 1)
        self.refresh_button = QPushButton("Refresh")
        self.due_all_button = QPushButton("Back Up Everything Now")
        self.due_all_button.setToolTip("Bring every device's scheduled backup forward to now: the computers running "
                                       "backups take them a few at a time (then each keeps its usual interval)")
        runners_row.addWidget(self.refresh_button)
        runners_row.addWidget(self.due_all_button)
        layout.addLayout(runners_row)
        self.runners = read_only_table(["Computer", "Runs as", "Working on", "Last round", "Last asked"])
        self.runners.setToolTip("The computers (NOMAD windows and Map Watcher services) backing up devices now. "
                                "The service gets the devices due first.")
        self.runners_filter = add_filters(self.runners)
        layout.addWidget(self.runners, 1)
        self.runners_note = QLabel()
        self.runners_note.setWordWrap(True)
        layout.addWidget(self.runners_note)
        layout.addWidget(QLabel("Recent backups (every computer's):"))
        self.results = read_only_table(["When", "Device", "By", "Result"])
        self.results.setToolTip("The last 500 scheduled backups, from the Map Watcher service and every NOMAD "
                                "running them")
        self.results_filter = add_filters(self.results, column=0, order=Qt.DescendingOrder)  # Newest first
        layout.addWidget(self.results, 2)
        self.run_check.toggled.connect(self.run_toggled)
        self.interval_button.clicked.connect(self.apply_interval)

    def apply_interval(self):
        self.interval_applied.emit(self.interval.value())

    def fill_runners(self, runners, due_count):
        cells = []
        for runner in runners:
            user = (runner.get("user") or "").split(" (")[0]  # "alice (LAPTOP7)": the computer has its own column
            kind = "Service" if runner.get("kind") == "service" else f"NOMAD: {user}" if user else "NOMAD"
            values = [runner.get("computer") or runner.get("holder") or "", kind,
                      ", ".join(runner.get("working_on") or []) or "Nothing now", runner.get("status") or "",
                      when_text(runner.get("last_seen"))]
            keys = {4: runner.get("last_seen") or 0}
            cells.append([table_item(value, keys.get(column), value) for column, value in enumerate(values)])
            cells[-1][0].setData(Qt.UserRole, values[0])
        fill_sorted(self.runners_filter, cells)
        due = f"{due_count} device{'s' if due_count != 1 else ''} due now." if due_count else "Nothing is due now."
        if runners:
            set_hint(self.runners_note, due, "info")
        else:
            set_hint(self.runners_note, "No computer is backing up now: tick Run scheduled config backups above, or "
                                        "set the Map Watcher service up to. " + due, "warning")

    def fill_results(self, results):
        cells = []
        for result in results:
            values = [when_text(result.get("at")), result.get("device_name") or result.get("device_id", ""),
                      who_text(result.get("by") or ""),
                      result.get("note") if result.get("ok") else f"Couldn't: {result.get('note')}"]
            items = [table_item(value or "", result.get("at") or 0 if column == 0 else None, value or "")
                     for column, value in enumerate(values)]
            if not result.get("ok"):
                items[3].setForeground(Qt.red)
            cells.append(items)
        fill_sorted(self.results_filter, cells)


# ----------------------------------------------------------------- Dialogs

class DeviceChoice(QComboBox):
    """The Editor's device dropdown (Pull Config, Send to Device): the open map's routers, switches, firewalls and
    WLCs, the archive's devices and the saved SSH sessions, each shown as "name (address)"; type to search, or type
    an address or name that isn't listed."""

    def __init__(self, choices=(), address="", parent=None):
        """choices: [target] ({"id", "name", "address", "names", "platform"})."""
        super().__init__(parent)
        self.setEditable(True)
        self.setInsertPolicy(QComboBox.NoInsert)
        self.setMaxVisibleItems(20)
        for target in choices:
            self.addItem(target_label(target), target)
        self.completer().setFilterMode(Qt.MatchContains)
        self.completer().setCaseSensitivity(Qt.CaseInsensitive)
        self.lineEdit().setPlaceholderText("Pick a device, or type its address or name")
        self.setCurrentIndex(-1)
        self.setEditText(address)

    def target(self, resolve):
        """The device chosen (a copy of its target), or resolve(text) for an address or name typed; None if empty."""
        text = self.currentText().strip()
        if not text:
            return None
        index = self.findText(text, Qt.MatchFixedString)
        if index >= 0 and self.itemData(index):
            return dict(self.itemData(index))
        return resolve(text)


def target_label(target):
    name = target.get("name") or target["address"]
    return name if name == target["address"] else f"{name} ({target['address']})"


class SendDialog(QDialog):
    """Send configuration lines to a device over SSH (with the revert timer on IOS; on PAN-OS, configure, the lines and
    commit when ticked). device: what the tab is known to
    be of ("R1 (10.0.0.1)"): shown, not asked for (Change... picks another from the device dropdown, choices); without
    it the dropdown is shown straight away."""

    def __init__(self, parent, address="", platform=IOS, line_count=0, device="", choices=()):
        super().__init__(parent)
        self.setWindowTitle(f"Send to {device}" if device else "Send to Device")
        self.setMinimumWidth(460)
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.address = DeviceChoice(choices, "" if device else address)
        self.device_label = QLabel(f"<b>{device}</b>")
        self.change_button = QPushButton("Change...")
        self.change_button.setToolTip("Send to another device instead")
        device_row = QHBoxLayout()
        device_row.addWidget(self.device_label, 1)
        device_row.addWidget(self.address, 1)
        device_row.addWidget(self.change_button)
        form.addRow("Device:", device_row)
        self.address.setVisible(not device)
        self.device_label.setVisible(bool(device))
        self.change_button.setVisible(bool(device))
        self.changed = False
        self.change_button.clicked.connect(self.change_device)
        self.address.currentIndexChanged.connect(self.device_picked)
        self.platform = QComboBox()
        for value in sorted(FIXABLE):
            self.platform.addItem(PLATFORM_NAMES[value], value)
        self.platform.setCurrentIndex(max(self.platform.findData(platform), 0))
        form.addRow("Platform:", self.platform)
        revert_row = QHBoxLayout()
        self.revert = QCheckBox("Revert timer")
        self.revert.setToolTip("configure terminal revert timer: the device puts its old configuration back by itself "
                               "unless NOMAD can log in again afterwards and confirm (IOS / IOS XE)")
        self.minutes = QSpinBox()
        self.minutes.setRange(1, 120)
        self.minutes.setValue(5)
        self.minutes.setSuffix(" minutes")
        revert_row.addWidget(self.revert)
        revert_row.addWidget(self.minutes)
        revert_row.addStretch(1)
        form.addRow("", revert_row)
        self.save = QCheckBox("Save to the startup-config afterwards (write memory)")
        form.addRow("", self.save)
        self.commit = QCheckBox("Commit afterwards")
        self.commit.setChecked(True)
        self.commit.setToolTip("Commit the lines once they're all in. Untick to leave them in the candidate "
                               "configuration, to look over and commit in the web interface. Either way, a refused line "
                               "or a failed commit is taken back out with revert config.")
        form.addRow("", self.commit)
        self.pull_after = QCheckBox("Pull its running-config into the archive afterwards")
        self.pull_after.setChecked(True)
        form.addRow("", self.pull_after)
        layout.addLayout(form)
        self.line_count = line_count
        self.note = note = QLabel()
        note.setWordWrap(True)
        layout.addWidget(note)
        self.hint = QLabel()
        layout.addWidget(self.hint)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Send")
        buttons.accepted.connect(self.check_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.platform.currentIndexChanged.connect(self.platform_changed)
        self.platform_changed()

    def platform_changed(self, *_):
        ios = self.platform.currentData() == IOS
        palo_alto = self.platform.currentData() == PANOS
        self.revert.setEnabled(ios)
        self.minutes.setEnabled(ios)
        if not ios:
            self.revert.setChecked(False)
        else:
            self.revert.setChecked(True)
        self.revert.setVisible(not palo_alto)
        self.minutes.setVisible(not palo_alto)
        self.save.setVisible(not palo_alto)
        self.commit.setVisible(palo_alto)
        count = f"{self.line_count} line{'s' if self.line_count != 1 else ''}"
        if palo_alto:
            self.note.setText(f"{count} go in configure mode, one at a time. NOMAD first checks that nobody has "
                              f"changes waiting to be committed, and stops at the first line refused, taking its lines "
                              f"back out (revert config).")
        else:
            self.note.setText(f"{count} go in configuration mode, one at a time; NOMAD stops at the first one the "
                              f"device refuses.")

    def change_device(self):
        self.changed = True
        self.device_label.hide()
        self.change_button.hide()
        self.address.show()
        self.address.setFocus()
        self.address.showPopup()

    def changed_device(self):
        """Whether Change... was used, for another device in place of the one shown."""
        return self.changed

    def device_picked(self, index):
        """A device picked from the list: its platform, when NOMAD knows it and writes for it."""
        target = self.address.itemData(index) if index >= 0 else None
        platform = (target or {}).get("platform")
        if platform in FIXABLE:
            self.platform.setCurrentIndex(max(self.platform.findData(platform), 0))

    def chosen(self, resolve):
        """The device picked or typed (Change..., or when none was known): its target, or None."""
        return self.address.target(resolve)

    def check_accept(self):
        if (self.changed or self.device_label.isHidden()) and not self.address.currentText().strip():
            set_hint(self.hint, "Pick a device, or type its address.", "error")
            return
        self.accept()


class CheckDialog(QDialog):
    """Which standard, and which devices, to check now."""

    def __init__(self, parent, standard_names, current="", selected_count=0):
        super().__init__(parent)
        self.setWindowTitle("Check Against a Standard")
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.standard = QComboBox()
        self.standard.addItems(standard_names)
        if current in standard_names:
            self.standard.setCurrentText(current)
        form.addRow("Standard:", self.standard)
        layout.addLayout(form)
        self.group = QButtonGroup(self)
        self.applies = QRadioButton("The devices it applies to (its applies-to line)")
        self.every = QRadioButton("Every archived device")
        self.selected = QRadioButton(f"The devices selected in the Archive ({selected_count})")
        self.selected.setEnabled(bool(selected_count))
        for index, button in enumerate((self.applies, self.every, self.selected)):
            self.group.addButton(button, index)
            layout.addWidget(button)
        (self.selected if selected_count else self.applies).setChecked(True)
        note = QLabel("It checks the newest archived running-config of each (Pull Config first for one that's "
                      "changed since).")
        note.setWordWrap(True)
        note.setStyleSheet(f"color: {COLORS['muted']};")
        layout.addWidget(note)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Check")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def scope(self):
        return ("applies", "every", "selected")[max(self.group.checkedId(), 0)]


class MergeDialog(QDialog):
    """Merge Into...: the device whose copies these become, picked from the archive's others (one on a map with the
    same name first)."""

    def __init__(self, parent, sources, choices):
        super().__init__(parent)
        self.setWindowTitle("Merge Into")
        self.setMinimumWidth(460)
        layout = QVBoxLayout(self)
        names = ", ".join(device_label(device, Counter({(device["name"] or device["id"]).lower(): 2}))
                          for device in sources[:5]) + \
            (f" and {len(sources) - 5} more" if len(sources) > 5 else "")
        note = QLabel(f"Move the saved copies of {names} to another device, and drop "
                      f"{'them' if len(sources) != 1 else 'it'} from the list. Use this for a device's old address "
                      f"or a pull made under another address.")
        note.setWordWrap(True)
        layout.addWidget(note)
        wanted = {(device["name"] or "").lower() for device in sources}
        choices = sorted(choices, key=lambda device: (not ((device["name"] or "").lower() in wanted and
                                                           device.get("in_scope")),
                                                      not device.get("in_scope"), (device["name"] or "").lower(),
                                                      device["id"]))
        form = QFormLayout()
        self.device = QComboBox()
        self.device.setMaxVisibleItems(20)
        for device in choices:
            where = "on a map" if device.get("in_scope") else "not on a map"
            self.device.addItem(f"{device['name'] or device['id']} ({device['id']}, {where})", device)
        form.addRow("Merge into:", self.device)
        layout.addLayout(form)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Merge")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def target(self):
        return self.device.currentData()


class PullDialog(QDialog):
    """A device to pull a configuration from: picked from the list (the map's network devices, the archive's, saved
    SSH sessions), or an address or name typed."""

    def __init__(self, parent, choices=(), address=""):
        """choices: [target] ({"id", "name", "address", "names", "platform"}), shown as "name (address)"."""
        super().__init__(parent)
        self.setWindowTitle("Pull Config")
        self.setMinimumWidth(420)
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.device = DeviceChoice(choices, address)
        form.addRow("Device:", self.device)
        self.platform = QComboBox()
        self.platform.addItem("Tell from its configuration", "")
        for value, name in PLATFORM_NAMES.items():
            if value != "other":
                self.platform.addItem(name, value)
        form.addRow("Platform:", self.platform)
        self.startup = QCheckBox("Its startup-config too (and compare them)")
        form.addRow("", self.startup)
        layout.addLayout(form)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Pull")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def target(self, resolve):
        """The device chosen (a copy of its target), or resolve(text) for an address or name typed; None if empty."""
        target = self.device.target(resolve)
        if target is None:
            return None
        if self.platform.currentData():
            target["platform"] = self.platform.currentData()
        return target
