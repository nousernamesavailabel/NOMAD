"""Recording what a network map found in IPAM, reviewed first: the subnets the map has that the IPAM network doesn't
(added first, linked to their VLAN), then the addresses IPAM doesn't have (or has with another MAC address), those
in the subnets ticked included. Nothing is written until Record Ticked is pressed, and only what's ticked. The
network devices' addresses are listed; the hosts the switches see only when Include hosts is ticked (or they were the
ones chosen)."""
import ipaddress
import logging

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QColor
from PyQt5.QtWidgets import QAbstractItemView, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QHBoxLayout, QLabel, \
    QMessageBox, QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget

from ..ipam.map_compare import HOST
from ..ipam.map_subnets import add_subnet
from ..ipam.reconcile import MAC_DIFFERS, NOT_RECORDED, Finding
from ..ipam.store import USED, IpamError
from .common import set_hint
from .theme import COLORS

log = logging.getLogger(__name__)

COLUMNS = ["", "Address", "What", "Where", "Name in IPAM", "Description", "MAC Address", "IPAM Now"]
COL_TICK, COL_NAME, COL_DESCRIPTION = 0, 4, 5
SUBNET_COLUMNS = ["", "Subnet", "It's for", "Where on the map", "Name in IPAM", "Gateway", "VLAN", "Note"]
SUB_TICK, SUB_NAME, SUB_GATEWAY = 0, 4, 5
SHOW = [("Not in IPAM, or with another MAC", "changes"), ("Not in IPAM", NOT_RECORDED),
        ("With another MAC in IPAM", MAC_DIFFERS), ("Everything on the map in this network", "all")]
NEW_SUBNET_TEXT = "Not in IPAM (its subnet is added first)"


def plural(count, noun, many=None):
    return f"{count} {noun if count == 1 else many or noun + 's'}"


class RecordDialog(QDialog):
    """addresses: [map_compare.MapAddress] judged against the network (store, network_id); subnets: [map_subnets.
    NewSubnet] the network lacks, to add first (vlans: the VLANs page's store, to link them to their VLAN);
    subnets_note: why none can be added now, if so; loopbacks: the single addresses no IPAM subnet holds."""

    def __init__(self, parent, store, network_id, network_name, addresses, title="Record in IPAM", offline=False,
                 hosts=False, subnets=(), vlans=None, subnets_note="", loopbacks=()):
        super().__init__(parent)
        self.store, self.network_id, self.vlans = store, network_id, vlans
        self.addresses = [item for item in addresses if item.finding is not None]
        self.subnets = list(subnets)
        blocks = [item.network for item in self.subnets]
        # Outside the network's subnets, but in one of the map's it lacks: listed once that subnet's ticked
        self.outside = [item for item in addresses if item.finding is None and
                        any(ipaddress.ip_address(item.ip) in block for block in blocks)]
        self.recorded = self.updated = self.subnets_added = 0
        self.setWindowTitle(title)
        self.setWindowFlags(self.windowFlags() | Qt.WindowMaximizeButtonHint)
        self.resize(1100, 680 if self.subnets else 560)
        layout = QVBoxLayout(self)
        skipped = len(addresses) - len(self.addresses) - len(self.outside)
        intro = QLabel(f"What the map found that <b>{network_name}</b> doesn't have. Tick what to record (a name, "
                       "description or gateway can be changed first: double-click it), then Record Ticked. Nothing "
                       "is written to IPAM until then." +
                       (f" {plural(skipped, 'address', 'addresses')} outside the network's subnets (and the map's) "
                        "aren't listed." if skipped else "")
                       + (" The IPAM server can't be reached: the addresses are sent when it's back." if offline
                          else ""))
        intro.setWordWrap(True)
        layout.addWidget(intro)
        splitter = QSplitter(Qt.Vertical)
        layout.addWidget(splitter, 1)
        self.subnet_table = QTableWidget(0, len(SUBNET_COLUMNS))
        subnet_part = QWidget()
        subnet_layout = QVBoxLayout(subnet_part)
        subnet_layout.setContentsMargins(0, 0, 0, 0)
        notes = []
        if self.subnets:
            notes.append(f"<b>Subnets the map has that {network_name} doesn't</b>: ticked ones are added first, "
                         "linked to their VLAN on the VLANs page, and their addresses are listed below.")
        if subnets_note:
            notes.append(subnets_note)
        if loopbacks:
            notes.append(f"{plural(len(loopbacks), 'loopback address', 'loopback addresses')} on the map "
                         f"({', '.join(cidr.split('/')[0] for cidr in loopbacks[:4])}"
                         f"{' ...' if len(loopbacks) > 4 else ''}) {'is' if len(loopbacks) == 1 else 'are'}n't in any "
                         "IPAM subnet: add a loopback subnet holding "
                         f"{'it' if len(loopbacks) == 1 else 'them'} on IP Addresses (New Subnet, Loopbacks ticked), "
                         "then Record in IPAM again.")
        self.subnets_label = QLabel("<br>".join(notes))
        self.subnets_label.setWordWrap(True)
        self.subnets_label.setVisible(bool(notes))
        subnet_layout.addWidget(self.subnets_label)
        self.setup_table(self.subnet_table, SUBNET_COLUMNS)
        subnet_layout.addWidget(self.subnet_table, 1)
        self.subnet_table.setVisible(bool(self.subnets))
        splitter.addWidget(subnet_part)
        subnet_part.setVisible(bool(notes))
        address_part = QWidget()
        address_layout = QVBoxLayout(address_part)
        address_layout.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        row.addWidget(QLabel("<b>Addresses</b>  Show:"))
        self.show_combo = QComboBox()
        for label, key in SHOW:
            self.show_combo.addItem(label, key)
        row.addWidget(self.show_combo)
        self.hosts_box = QCheckBox("Include hosts the switches see")
        self.hosts_box.setToolTip("Unticked, only the network devices' own addresses (their interfaces and the "
                                  "addresses they're managed by) are listed.")
        self.hosts_box.setChecked(hosts)
        self.hosts_box.setVisible(any(item.kind == HOST for item in self.addresses + self.outside))
        row.addWidget(self.hosts_box)
        row.addStretch()
        address_layout.addLayout(row)
        self.table = QTableWidget(0, len(COLUMNS))
        self.setup_table(self.table, COLUMNS)
        address_layout.addWidget(self.table, 1)
        splitter.addWidget(address_part)
        if self.subnets:
            splitter.setSizes([320, 340])
        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        self.record_button = buttons.addButton("Record Ticked", QDialogButtonBox.AcceptRole)
        self.record_button.setProperty("accent", True)
        buttons.accepted.connect(self.record)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.ticks = {}  # Address -> ticked, kept while the list is filtered
        self.names = {}  # Address -> name typed
        self.descriptions = {}  # Address -> description typed
        self.subnet_ticks = {item.cidr: not item.problem for item in self.subnets}
        self.subnet_names = {}  # CIDR -> name typed
        self.gateways = {}  # CIDR -> gateway typed
        self.show_combo.currentIndexChanged.connect(self.fill)
        self.hosts_box.toggled.connect(self.fill)
        self.table.itemChanged.connect(self.on_item_changed)
        self.subnet_table.itemChanged.connect(self.on_subnet_changed)
        self.fill_subnets()
        self.fill()

    @staticmethod
    def setup_table(table, columns):
        table.setHorizontalHeaderLabels(columns)
        table.verticalHeader().setVisible(False)
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setEditTriggers(QAbstractItemView.DoubleClicked | QAbstractItemView.EditKeyPressed)
        table.horizontalHeader().setStretchLastSection(True)

    # ----------------------------------------------------------------- Subnets

    def fill_subnets(self):
        table = self.subnet_table
        table.blockSignals(True)
        table.setRowCount(len(self.subnets))
        for row, item in enumerate(self.subnets):
            tick = QTableWidgetItem()
            tick.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
            tick.setCheckState(Qt.Checked if self.subnet_ticks[item.cidr] else Qt.Unchecked)
            tick.setData(Qt.UserRole, item.cidr)
            table.setItem(row, SUB_TICK, tick)
            values = [item.cidr, item.role_name, item.where, self.subnet_names.get(item.cidr, item.name),
                      self.gateways.get(item.cidr, item.gateway), item.link_text, item.problem]
            for column, text in enumerate(values, start=1):
                cell = QTableWidgetItem(text)
                cell.setToolTip(text)
                flags = Qt.ItemIsEnabled | Qt.ItemIsSelectable
                cell.setFlags(flags | Qt.ItemIsEditable if column in (SUB_NAME, SUB_GATEWAY) else flags)
                if column == len(values) and text:
                    cell.setForeground(QColor(COLORS["warning"]))
                table.setItem(row, column, cell)
        table.resizeColumnsToContents()
        table.blockSignals(False)

    def on_subnet_changed(self, cell):
        cidr = self.subnet_table.item(cell.row(), SUB_TICK).data(Qt.UserRole)
        if cell.column() == SUB_TICK:
            self.subnet_ticks[cidr] = cell.checkState() == Qt.Checked
            self.fill()  # Its addresses come or go
            return
        if cell.column() == SUB_NAME:
            self.subnet_names[cidr] = cell.text().strip()
        elif cell.column() == SUB_GATEWAY:
            self.gateways[cidr] = cell.text().strip()
        self.show_count()

    def chosen_subnets(self):
        return [item for item in self.subnets if self.subnet_ticks.get(item.cidr)]

    # ----------------------------------------------------------------- Addresses

    def finding(self, item):
        """The address's finding against the network, or, outside its subnets but in a subnet ticked to be added,
        that it's to be recorded there; None otherwise."""
        if item.finding is not None:
            return item.finding
        address = ipaddress.ip_address(item.ip)
        if any(address in subnet.network for subnet in self.chosen_subnets()):
            return Finding(item.ip, NOT_RECORDED, NEW_SUBNET_TEXT)
        return None

    def listed(self):
        """The addresses the dialog is about: the devices', and the hosts' when Include hosts is ticked; those in a
        subnet to be added while it's ticked."""
        hosts = self.hosts_box.isChecked()
        return [item for item in self.addresses + self.outside
                if (hosts or item.kind != HOST) and self.finding(item) is not None]

    def shown(self):
        mode = self.show_combo.currentData()
        if mode == "all":
            return self.listed()
        states = (NOT_RECORDED, MAC_DIFFERS) if mode == "changes" else (mode,)
        return [item for item in self.listed() if self.finding(item).state in states]

    def fill(self):
        self.table.blockSignals(True)
        items = self.shown()
        self.table.setRowCount(len(items))
        for row, item in enumerate(items):
            finding = self.finding(item)
            state = finding.state
            changeable = state in (NOT_RECORDED, MAC_DIFFERS)
            tick = QTableWidgetItem()
            tick.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled if changeable else Qt.NoItemFlags)
            tick.setCheckState(Qt.Checked if self.ticks.get(item.ip, state == NOT_RECORDED) and changeable
                               else Qt.Unchecked)
            tick.setData(Qt.UserRole, item.ip)
            self.table.setItem(row, COL_TICK, tick)
            record = finding.record
            name = self.names.get(item.ip, item.name if record is None else record.name or item.name)
            description = self.descriptions.get(item.ip, item.description if record is None else record.description)
            values = [item.ip, "Host" if item.kind == HOST else "Device", item.where, name, description, item.mac,
                      finding.text]
            for column, text in enumerate(values, start=1):
                cell = QTableWidgetItem(text)
                cell.setToolTip(text)
                editable = column in (COL_NAME, COL_DESCRIPTION) and state == NOT_RECORDED
                flags = Qt.ItemIsEnabled | Qt.ItemIsSelectable
                cell.setFlags(flags | Qt.ItemIsEditable if editable else flags)
                if column == len(values) and state in (NOT_RECORDED, MAC_DIFFERS):
                    cell.setForeground(QColor(COLORS["warning"]))
                self.table.setItem(row, column, cell)
        self.table.resizeColumnsToContents()
        self.table.blockSignals(False)
        self.show_count()

    def on_item_changed(self, cell):
        ip = self.table.item(cell.row(), COL_TICK).data(Qt.UserRole)
        if cell.column() == COL_TICK:
            self.ticks[ip] = cell.checkState() == Qt.Checked
        elif cell.column() == COL_NAME:
            self.names[ip] = cell.text().strip()
        elif cell.column() == COL_DESCRIPTION:
            self.descriptions[ip] = cell.text().strip()
        self.show_count()

    def chosen(self):
        """The MapAddresses ticked (whether shown now or not)."""
        return [item for item in self.listed() if self.finding(item).state in (NOT_RECORDED, MAC_DIFFERS)
                and self.ticks.get(item.ip, self.finding(item).state == NOT_RECORDED)]

    def show_count(self):
        chosen, subnets = self.chosen(), self.chosen_subnets()
        new = sum(1 for item in chosen if self.finding(item).state == NOT_RECORDED)
        self.record_button.setEnabled(bool(chosen or subnets))
        if not self.listed() and not self.subnets:
            set_hint(self.status_label, "None of the map's addresses are in this network's subnets." if not
                     self.addresses else "None of the network devices' addresses are in this network's subnets "
                     "(tick Include hosts for the hosts').", "info")
            return
        parts = [f"{plural(len(subnets), 'subnet')} to add"] if self.subnets else []
        parts += [f"{new} to record", f"{plural(len(chosen) - new, 'MAC address', 'MAC addresses')} to update"]
        set_hint(self.status_label, ", ".join(parts) + ".", "info")

    # ----------------------------------------------------------------- Writing

    def record(self):
        problems = []
        for item in self.chosen_subnets():
            try:
                _, problem = add_subnet(self.store, self.network_id, item, self.subnet_names.get(item.cidr, item.name),
                                        self.gateways.get(item.cidr, item.gateway), self.vlans)
                self.subnets_added += 1
                if problem:
                    problems.append(problem)
            except IpamError as error:
                problems.append(f"{item.cidr} wasn't added: {error}")
        chosen = self.chosen()
        for item in chosen:
            finding = self.finding(item)
            record = finding.record
            try:
                if finding.state == NOT_RECORDED:
                    self.store.set_address(self.network_id, item.ip, USED, self.names.get(item.ip, item.name),
                                           item.mac, self.descriptions.get(item.ip, item.description))
                    self.recorded += 1
                else:
                    self.store.set_address(self.network_id, item.ip, record.status, record.name, item.mac,
                                           record.description, record.fields)
                    self.updated += 1
            except IpamError as error:
                problems.append(f"{item.ip}: {error}")
                break  # The server's gone or refused: the rest would be too
        if problems:
            log.warning("Record in IPAM: %s", "; ".join(problems))
            QMessageBox.warning(self, "Not All Recorded", f"Added {plural(self.subnets_added, 'subnet')}, recorded "
                                f"{self.recorded} and updated {self.updated} of {len(chosen)} addresses.\n\n" +
                                "\n".join(problems[:8]))
        if self.subnets_added or self.recorded or self.updated:
            self.accept()
        else:
            self.reject()
