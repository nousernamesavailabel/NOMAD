"""Err-disabled ports on the Network Map page: the Err-disabled tab (every err-disabled port on the map), and the
Recover Port window, which brings ports back with shutdown / no shutdown over SSH and looks again a few seconds later,
or reads a switch's err-disabled ports at its command line (for switches whose SNMP can't say).

What's err-disabled comes from netmap.errdisable; this is only the Qt side.
"""
import datetime
import getpass
import logging

from PyQt5.QtCore import QSettings, Qt, pyqtSignal
from PyQt5.QtGui import QColor
from PyQt5.QtWidgets import QAbstractItemView, QCheckBox, QDialog, QHBoxLayout, QLabel, QMenu, QPushButton, \
    QTableWidget, QVBoxLayout, QWidget

from ..netmap import errdisable
from ..netmap.model import SNMP, SWITCH
from .common import SortableTableItem, StoppableThread, read_only_table, release_thread, set_hint
from .ssh_push import LoginRow
from .theme import COLORS

log = logging.getLogger(__name__)

COLUMNS = ["Switch", "Port", "Cause", "Since", "Auto-recovery", "Linked to", "Last seen on it", "Found by", "Group"]
FOUND_BY = {"snmp": "SNMP", "ssh": "Command line", "syslog": "Syslog"}
RECOVER, CHECK = "recover", "check"
RESULT_COLORS = {errdisable.RECOVERED: "success", errdisable.NO_LINK: "warning", errdisable.AGAIN: "error",
                 errdisable.STILL: "error", errdisable.GONE: "muted"}


def count_text(count, noun, plural=None):
    return f"{count} {noun if count == 1 else plural or noun + 's'}"


def who():
    try:
        return getpass.getuser()
    except Exception:  # No user name to be had (a service account, say)
        return "someone"


class ErrdisabledPanel(QWidget):
    """The Err-disabled tab: every err-disabled port on the map, with Recover and Check over SSH."""
    recover_requested = pyqtSignal(object)  # [(device key, port)]
    check_requested = pyqtSignal(object)  # [device key]: empty for every switch on the map
    show_requested = pyqtSignal(str, str)  # Device key, port
    menu_requested = pyqtSignal(object)  # Global position of a right-click on the table

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 4, 0, 0)
        row = QHBoxLayout()
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        row.addWidget(self.summary, 1)
        self.recover_button = QPushButton("Recover Selected...")
        self.recover_button.setToolTip("Bring the selected ports back (shutdown / no shutdown over SSH), then look "
                                       "again to see whether they stayed up.")
        self.check_button = QPushButton("Check over SSH...")
        self.check_button.setToolTip("Read which ports are err-disabled at the switches' command lines (show "
                                     "interfaces status err-disabled): for switches whose SNMP can't say (IOL, "
                                     "older images). The selected ports' switches, or every switch if none is "
                                     "selected.")
        self.show_button = QPushButton("Show on Map")
        for button in (self.recover_button, self.check_button, self.show_button):
            row.addWidget(button)
        layout.addLayout(row)
        self.table = read_only_table(COLUMNS)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.on_menu)
        self.table.itemDoubleClicked.connect(self.on_double_click)
        self.table.itemSelectionChanged.connect(self.update_buttons)
        layout.addWidget(self.table, 1)
        self.recover_button.clicked.connect(self.recover_selected)
        self.check_button.clicked.connect(self.check_selected)
        self.show_button.clicked.connect(self.show_selected)
        self.network_map = None
        self.busy = False
        self.fill(None)

    def fill(self, network_map, now=None):
        """Show the map's err-disabled ports (None: no map)."""
        self.network_map = network_map
        items = errdisable.map_ports(network_map) if network_map is not None else []
        table = self.table
        table.setSortingEnabled(False)
        table.setRowCount(len(items))
        for row, item in enumerate(items):
            device = network_map.devices[item.device]
            entry = device.port_status.get(item.port, {})
            texts = [device.label, item.port, item.cause or "not known",
                     f"{item.since[:16].replace('T', ' ')} ({errdisable.since_text(item.since, now)})"
                     if item.since else "", errdisable.recovery_text(device, entry, now), item.linked_to,
                     ", ".join(item.hosts[:4]) + (" ..." if len(item.hosts) > 4 else ""),
                     FOUND_BY.get(item.by, item.by), network_map.device_group_label(item.device)]
            for column, text in enumerate(texts):
                sort_key = item.since if column == 3 else None
                cell = SortableTableItem(text, sort_key, (item.device, item.port) if column == 0 else None)
                if column == 2:
                    note = errdisable.cause_note(item.cause)
                    if note:
                        cell.setToolTip(note)
                    cell.setForeground(QColor(COLORS["error"]))
                table.setItem(row, column, cell)
        table.setSortingEnabled(True)
        switches = len({item.device for item in items})
        unknown = len(self.unknown_switches())
        if network_map is None:
            text = "No map open."
        elif items:
            text = (f"{count_text(len(items), 'port')} err-disabled on {count_text(switches, 'switch', 'switches')}. "
                    "Select ports and Recover, or right-click one.")
        else:
            text = "No err-disabled ports on this map."
        if unknown:
            text += (f" {count_text(unknown, 'switch', 'switches')} can't say over SNMP (no CISCO-ERR-DISABLE-MIB): "
                     "Check over SSH reads them at their command line.")
        set_hint(self.summary, text, "error" if items else "info")
        self.update_buttons()

    def unknown_switches(self):
        """Keys of the map's switches read over SNMP that can't say which ports are err-disabled."""
        if self.network_map is None:
            return []
        return [key for key, device in self.network_map.devices.items()
                if device.kind == SWITCH and device.source == SNMP and not device.errdisable]

    def selected_ports(self):
        rows = sorted({index.row() for index in self.table.selectedIndexes()})
        found = []
        for row in rows:
            item = self.table.item(row, 0)
            if item is not None and getattr(item, "data_object", None):
                found.append(item.data_object)
        return found

    def update_buttons(self):
        chosen = bool(self.selected_ports())
        self.recover_button.setEnabled(chosen and not self.busy)
        self.show_button.setEnabled(chosen)
        self.check_button.setEnabled(self.network_map is not None and not self.busy)

    def set_busy(self, busy):
        self.busy = busy
        self.update_buttons()

    def recover_selected(self):
        ports = self.selected_ports()
        if ports:
            self.recover_requested.emit(ports)

    def check_selected(self):
        self.check_requested.emit(list(dict.fromkeys(key for key, _ in self.selected_ports())))

    def show_selected(self):
        ports = self.selected_ports()
        if ports:
            self.show_requested.emit(*ports[0])

    def on_double_click(self, item):
        cell = self.table.item(item.row(), 0)
        if cell is not None and getattr(cell, "data_object", None):
            self.show_requested.emit(*cell.data_object)

    def on_menu(self, position):
        self.menu_requested.emit(self.table.viewport().mapToGlobal(position))

    def add_actions(self, menu, actions):
        """The table's right-click (the page adds Export to CSV after)."""
        ports = self.selected_ports()
        if ports and not self.busy:
            label = "Recover Port..." if len(ports) == 1 else f"Recover {len(ports)} Ports..."
            actions[menu.addAction(label)] = self.recover_selected
        if ports:
            actions[menu.addAction("Show on Map")] = self.show_selected
        if not self.busy and self.network_map is not None:
            keys = list(dict.fromkeys(key for key, _ in ports))
            label = "Check Every Switch over SSH..." if not keys else "Check This Switch over SSH..." \
                if len(keys) == 1 else f"Check {len(keys)} Switches over SSH..."
            actions[menu.addAction(label)] = self.check_selected


class ErrdisableThread(StoppableThread):
    """Recovers (or checks) each switch's ports in turn, logging in to each once."""
    device_started = pyqtSignal(str)  # Device key
    device_done = pyqtSignal(str, object)  # Device key, errdisable.Outcome

    def __init__(self, jobs, make_pusher, snmp_read, mode, parent=None, wait=errdisable.RECOVER_WAIT):
        super().__init__(parent)
        self.jobs, self.make_pusher, self.snmp_read, self.mode = jobs, make_pusher, snmp_read, mode
        self.wait_seconds = wait  # (Not self.wait: QThread.wait)

    def run(self):
        pusher = self.make_pusher(lambda: self.stopping)
        try:
            for job in self.jobs:
                if self.stopping:
                    break
                self.device_started.emit(job.key)
                try:
                    if self.mode == RECOVER:
                        outcome = errdisable.recover_device(job, pusher, self.snmp_read, self.wait_seconds,
                                                            lambda: self.stopping)
                    else:
                        outcome = errdisable.check_device(job, pusher)
                except Exception as error:  # One switch's trouble shouldn't stop the rest
                    log.exception("Err-disabled ports on %s", job.address)
                    outcome = errdisable.Outcome(problem=str(error))
                self.device_done.emit(job.key, outcome)
        finally:
            pusher.close()


class ErrdisableDialog(QDialog):
    """Recover err-disabled ports (mode RECOVER: ports [(device key, port)]), or read switches' err-disabled ports at
    their command line (mode CHECK: ports [(device key, None)])."""

    def __init__(self, page, mode, ports):
        super().__init__(page)
        self.page, self.mode = page, mode
        self.setWindowTitle("Recover Err-disabled Ports" if mode == RECOVER else "Check Err-disabled Ports over SSH")
        self.resize(900, 460)
        network_map = page.network_map
        self.thread = None
        self.rows = {}  # (device key, port or None) -> table row
        layout = QVBoxLayout(self)
        intro = QLabel()
        intro.setWordWrap(True)
        layout.addWidget(intro)
        columns = ["Switch", "Port", "Cause", "What it means", "Result"] if mode == RECOVER else \
            ["Switch", "Address", "Result"]
        self.table = QTableWidget(len(ports), len(columns))
        self.table.setHorizontalHeaderLabels(columns)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setWordWrap(True)
        self.ports = []
        causes = []
        for row, (key, port) in enumerate(ports):
            device = network_map.devices[key]
            if mode == RECOVER:
                entry = errdisable.errdisabled_entry_of(device, port) or {}
                cause = entry.get("cause", "")
                causes.append(cause.lower())
                texts = [device.label, port, cause or "not known", errdisable.cause_note(cause), "Not sent yet"]
            else:
                texts = [device.label, device.mgmt_ip, "Not read yet"]
            for column, text in enumerate(texts):
                cell = SortableTableItem(text)
                cell.setToolTip(text)
                self.table.setItem(row, column, cell)
            self.rows[(key, port)] = row
            self.ports.append((key, port))
        self.table.resizeColumnsToContents()
        if mode == RECOVER:
            self.table.setColumnWidth(3, 380)
            self.table.resizeRowsToContents()
        layout.addWidget(self.table, 1)
        self.sticky_check = QCheckBox("Also clear port security's sticky MAC addresses on the psecure-violation "
                                      "ports (clear port-security sticky interface), so another device can use them")
        self.sticky_check.setVisible(any(cause in errdisable.STICKY_CAUSES for cause in causes))
        layout.addWidget(self.sticky_check)
        again = sorted({cause for cause in causes if errdisable.shuts_again(cause)})
        self.warning = QLabel(f"Ports err-disabled by {', '.join(again)} shut again straight away unless what caused "
                              "it (a switch or loop on the port) has been unplugged." if again else "")
        self.warning.setWordWrap(True)
        set_hint(self.warning, self.warning.text(), "warning")
        self.warning.setVisible(bool(again))
        layout.addWidget(self.warning)
        sessions = getattr(page.window, "session_store", None)
        sessions = sessions if hasattr(sessions, "credentials") else None
        self.login_row = LoginRow(self, sessions, "Recover Port" if mode == RECOVER else "Check Err-disabled Ports")
        layout.addWidget(self.login_row)
        self.status = QLabel()
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        switches = len({key for key, _ in ports})
        if mode == RECOVER:
            text = "Recover Port" if len(ports) == 1 else f"Recover {len(ports)} Ports"
            intro.setText("NOMAD logs in to each switch over SSH, checks the port is still err-disabled, sends "
                          "<b>shutdown</b> then <b>no shutdown</b> on it, and looks again "
                          f"{errdisable.RECOVER_WAIT} seconds later. Nothing is saved to the startup config (it "
                          "doesn't change). Each try goes in the Monitor log.")
        else:
            text = "Check Switch" if switches == 1 else f"Check {switches} Switches"
            intro.setText("NOMAD logs in to each switch over SSH and runs <b>show interfaces status err-disabled</b> "
                          "and <b>show errdisable recovery</b>, then marks what they say on the map. For switches "
                          "whose SNMP can't say which ports are err-disabled.")
        self.go_button = QPushButton(text)
        self.go_button.setDefault(True)
        self.stop_button = QPushButton("Stop")
        self.stop_button.setEnabled(False)
        self.close_button = QPushButton("Close")
        for button in (self.go_button, self.stop_button, self.close_button):
            buttons.addWidget(button)
        layout.addLayout(buttons)
        self.go_button.clicked.connect(self.go)
        self.stop_button.clicked.connect(self.stop)
        self.close_button.clicked.connect(self.close)
        self.settings_prefix = "netmap/errdisable"
        self.wait = errdisable.RECOVER_WAIT  # Seconds before looking again (tests make it 0)
        settings = getattr(page.window, "settings", None)
        if isinstance(settings, QSettings):
            self.login_row.restore_settings(settings, self.settings_prefix)

    def jobs(self):
        network_map = self.page.network_map
        by_device = {}
        for key, port in self.ports:
            device = network_map.devices.get(key)
            if device is None or not device.mgmt_ip:
                continue
            job = by_device.get(key)
            if job is None:
                names = [name for name in (device.name, device.label) if name]
                job = by_device[key] = errdisable.Job(key, device.mgmt_ip, names,
                                                      mib=bool((device.errdisable or {}).get("mib")),
                                                      clear_sticky=self.sticky_check.isChecked())
            if port is not None:
                entry = errdisable.errdisabled_entry_of(device, port) or {}
                job.ports.append((port, entry.get("cause", "")))
        return list(by_device.values())

    def go(self):
        if self.thread is not None or self.page.network_map is None:
            return
        jobs = self.jobs()
        if not jobs:
            set_hint(self.status, "None of these switches has a management address to log in to.", "error")
            return
        logins = self.login_row.logins(self.status, [(job.address, job.names) for job in jobs])
        if logins is None:
            return
        settings = getattr(self.page.window, "settings", None)
        if isinstance(settings, QSettings):
            self.login_row.save_settings(settings, self.settings_prefix)
        crawl_settings = self.page.crawl_settings([job.address for job in jobs])

        def snmp_read(address):
            return self.page.read_port_status(crawl_settings, address)
        self.thread = ErrdisableThread(jobs, self.login_row.pusher_maker(logins), snmp_read, self.mode, self,
                                       wait=self.wait)
        self.thread.device_started.connect(self.on_started)
        self.thread.device_done.connect(self.on_done)
        self.thread.finished.connect(self.on_finished)
        self.go_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.page.errdisabled_panel.set_busy(True)
        set_hint(self.status, "Working...", "info")
        self.thread.start()

    def stop(self):
        if self.thread is not None:
            self.thread.stop()
            set_hint(self.status, "Stopping after this switch...", "warning")

    def set_result(self, key, port, text, color="text"):
        row = self.rows.get((key, port))
        if row is None:
            return
        column = self.table.columnCount() - 1
        cell = SortableTableItem(text)
        cell.setToolTip(text)
        cell.setForeground(QColor(COLORS.get(color, color)))
        self.table.setItem(row, column, cell)
        self.table.resizeRowToContents(row)

    def on_started(self, key):
        device = self.page.network_map.devices.get(key) if self.page.network_map is not None else None
        label = device.label if device is not None else key
        for (row_key, port) in self.ports:
            if row_key == key:
                self.set_result(key, port, "Logging in and looking..." if self.mode == RECOVER else "Reading...",
                                "accent")
        set_hint(self.status, f"{label}...", "info")

    def on_done(self, key, outcome):
        if self.mode == RECOVER:
            for port, code, text in outcome.results:
                self.set_result(key, next((item for item_key, item in self.ports if item_key == key
                                           and errdisable.port_key(item) == errdisable.port_key(port)), port),
                                text, RESULT_COLORS.get(code, "text"))
        elif outcome.problem:
            self.set_result(key, None, f"Couldn't read: {outcome.problem}", "error")
        try:
            changes = self.page.apply_errdisable_outcome(key, outcome, self.mode == RECOVER, who())
        except Exception:  # The map changed under it: the result still shows here
            log.exception("Putting err-disabled ports on the map")
            changes = None
        if self.mode == CHECK and not outcome.problem:
            found = errdisable.count(self.page.network_map.devices[key]) if self.page.network_map is not None \
                and key in self.page.network_map.devices else 0
            text = (f"{count_text(found, 'port')} err-disabled" if found else "No err-disabled ports") + \
                (f" ({count_text(len(changes), 'change')} on the map)" if changes else "")
            self.set_result(key, None, text, "error" if found else "success")

    def on_finished(self):
        thread, self.thread = self.thread, None
        if thread is not None:
            thread.deleteLater()
        self.go_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.page.errdisabled_panel.set_busy(False)
        set_hint(self.status, "Done. Close this window, or run it again.", "success")

    def closeEvent(self, event):
        if self.thread is not None:
            self.thread.stop()
            release_thread(self.thread, 2000)
            self.thread = None
            self.page.errdisabled_panel.set_busy(False)
        if self.page.errdisable_dialog is self:
            self.page.errdisable_dialog = None
        super().closeEvent(event)


def menu_for(panel, page, position):
    """The Err-disabled table's right-click."""
    menu = QMenu(panel)
    actions = {}
    panel.add_actions(menu, actions)
    page.add_table_export(menu, actions, panel.table, "Err-disabled Ports")
    if not actions:
        return
    chosen = menu.exec_(position)
    if chosen in actions:
        actions[chosen]()


def now():
    return datetime.datetime.now()
