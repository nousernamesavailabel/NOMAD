"""Import Sessions from Ansible: an inventory file or folder read into terminal (and Remote Desktop) sessions.

Each host becomes a session in every group folder it's in. Groups can be left out of the folders (ones that only set
ansible_network_os, say), the protocol each host connects with starts as guessed from ansible_connection and can be
changed by host or by group, and logins work as Import Shared Sessions' do: one saved credential for all, with
exceptions. Importing the same inventory again matches what's already saved, and lists the sessions in the import
folder that aren't in the inventory any more, to delete if ticked."""
import os
import time
from dataclasses import dataclass, field

from PyQt5.QtCore import QSettings, Qt
from PyQt5.QtWidgets import QAbstractItemView, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, \
    QGroupBox, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMenu, QMessageBox, QPushButton, \
    QSizePolicy, QSplitter, QTableWidget, QTableWidgetItem, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget

from ..terminal.ansible_import import CHOICES, FILE_FILTER, SKIP_PROTOCOL, SPECIAL_GROUPS, AnsibleImportError, \
    default_folder, folders_for, host_notes, make_hosts, read_inventory, shared_sessions, stale_sessions
from ..terminal.sessions import CREDENTIAL_PROTOCOLS, RDP, TELNET, normalize_folder, validate_session
from ..terminal.share import DUPLICATE_ACTIONS, KEEP_BOTH, MAX_SESSIONS, REPLACE, SKIP, ImportChoice, \
    import_shared, join_folder, root_store, usable_credential
from .common import ColumnFitter, add_submenu, set_hint
from .credential_dialogs import CredentialDialog
from .session_share_dialogs import ASK_TEXT, FOLLOW, plural

TITLE = "Import Sessions from Ansible"
LAST_PATH_KEY = "ansible_import/last_path"
GROUP_ROLE = Qt.UserRole
GUESSED = "\x00guessed"  # Set Protocol: back to what ansible_connection says
PROTOCOL_TEXT = {SKIP_PROTOCOL: "Skip (don't import)"}


def remembered():
    """Where the last inventory imported is kept, so importing it again (to sync) starts from it."""
    return QSettings()


@dataclass
class HostRow:
    host: object  # AnsibleHost
    protocol: str
    choice: str = FOLLOW  # FOLLOW, "" to ask when connecting, or a credential id
    duplicate: str = SKIP  # For its sessions already saved
    included: bool = True
    copies: list = field(default_factory=list)  # SharedSession, one per folder
    existing: list = field(default_factory=list)  # The saved session each copy matches, or None
    combo: object = None
    protocol_combo: object = None
    duplicate_combo: object = None

    @property
    def saved(self):
        return [item for item in self.existing if item is not None]


class AnsibleImportDialog(QDialog):
    COLUMNS = ["Host", "Folders", "Connects to", "User", "Protocol", "Credential", "Already saved", "Problems"]
    NAME, FOLDERS, TARGET, USER, PROTOCOL, CREDENTIAL, DUPLICATE, PROBLEMS = range(8)

    def __init__(self, parent, store, path="", folder=None):
        super().__init__(parent)
        self.store = root_store(store)
        self.book = self.store.credentials
        self.fixed_folder = normalize_folder(folder) if folder is not None else None  # From a folder's right-click
        self.folder_edited = False
        self.inventory = None
        self.path = ""
        self.rows = []
        self.left_out = set()  # Group names that make no folder
        self.stale_ticks = set()  # Session ids ticked to delete
        self.import_result = None
        self.when = time.time()
        self.setWindowTitle(TITLE)
        self.resize(1150, 760)
        layout = QVBoxLayout(self)
        intro = QLabel("Each host becomes a session in every group it's in, in the group's folder. Untick groups "
                       "that shouldn't be folders (such as ones that only set ansible_network_os). No passwords are "
                       "read: pick a saved credential for all the hosts, then change any that log in differently.")
        intro.setWordWrap(True)
        layout.addWidget(intro)

        source = QHBoxLayout()
        source.addWidget(QLabel("Inventory:"))
        self.path_input = QLineEdit()
        self.path_input.setPlaceholderText("An inventory file (YAML, INI or ansible-inventory --list JSON), or a "
                                           "folder with group_vars and host_vars")
        self.path_input.returnPressed.connect(self.load_typed)
        source.addWidget(self.path_input, 1)
        self.file_button = QPushButton("File...")
        self.file_button.clicked.connect(self.pick_file)
        source.addWidget(self.file_button)
        self.folder_button = QPushButton("Folder...")
        self.folder_button.setToolTip("An inventory folder: every inventory file in it, with its group_vars and "
                                      "host_vars")
        self.folder_button.clicked.connect(self.pick_folder)
        source.addWidget(self.folder_button)
        self.reload_button = QPushButton("Reload")
        self.reload_button.setToolTip("Read the inventory again")
        self.reload_button.clicked.connect(self.load_typed)
        source.addWidget(self.reload_button)
        layout.addLayout(source)
        self.warning_label = QLabel()
        self.warning_label.setWordWrap(True)
        self.warning_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.warning_label.hide()
        layout.addWidget(self.warning_label)

        form = QFormLayout()
        self.folder_combo = QComboBox()
        self.folder_combo.setEditable(True)
        existing_folders = (set(self.store.folders) | set(self.store.rdp_folders)
                            | {session.folder for session in self.store.sessions}) - {""}
        self.folder_combo.addItems(sorted(existing_folders, key=str.lower))
        self.folder_combo.setEditText(self.fixed_folder if self.fixed_folder is not None else "Ansible")
        self.folder_combo.setToolTip("The folder the group folders go in. Importing the same inventory into the same "
                                     "folder again matches the sessions already there.")
        form.addRow("Import into folder:", self.folder_combo)
        all_row = QHBoxLayout()
        self.all_combo = QComboBox()
        self.all_combo.setToolTip("Every SSH and Remote Desktop session logs in with this, except the hosts changed "
                                  "in the list. With none, a host's ansible_user is the user name it asks the "
                                  "password for.")
        self.new_button = QPushButton("New Credential...")
        all_row.addWidget(self.all_combo, 1)
        all_row.addWidget(self.new_button)
        form.addRow("Credential for all:", all_row)
        layout.addLayout(form)

        splitter = QSplitter(Qt.Horizontal)
        groups_box = QWidget()
        groups_layout = QVBoxLayout(groups_box)
        groups_layout.setContentsMargins(0, 0, 0, 0)
        groups_layout.addWidget(QLabel("Groups as folders:"))
        self.group_tree = QTreeWidget()
        self.group_tree.setHeaderLabels(["Group", "Hosts"])
        self.group_tree.setToolTip("Untick a group to make no folder for it: its hosts stay in their other groups' "
                                   "folders (or the import folder itself). Right-click to set its hosts' protocol.")
        self.group_tree.setContextMenuPolicy(Qt.CustomContextMenu)
        groups_layout.addWidget(self.group_tree, 1)
        splitter.addWidget(groups_box)
        hosts_box = QWidget()
        hosts_layout = QVBoxLayout(hosts_box)
        hosts_layout.setContentsMargins(0, 0, 0, 0)
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Filter hosts: name, address, group, protocol")
        self.filter_input.setClearButtonEnabled(True)
        self.filter_input.textChanged.connect(self.apply_filter)
        hosts_layout.addWidget(self.filter_input)
        self.table = QTableWidget(0, len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels(self.COLUMNS)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.setToolTip("Right-click selected hosts to set their protocol, credential, or what happens to "
                              "ones already saved, all at once.")
        hosts_layout.addWidget(self.table, 1)
        splitter.addWidget(hosts_box)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        splitter.setSizes([260, 840])
        layout.addWidget(splitter, 1)

        self.stale_box = QGroupBox("No longer in the inventory")
        stale_layout = QVBoxLayout(self.stale_box)
        self.stale_label = QLabel()
        self.stale_label.setWordWrap(True)
        stale_layout.addWidget(self.stale_label)
        self.stale_list = QListWidget()
        self.stale_list.setMaximumHeight(90)
        stale_layout.addWidget(self.stale_list)
        self.stale_box.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Maximum)
        self.stale_box.hide()
        layout.addWidget(self.stale_box)

        self.summary_label = QLabel()
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.import_button = buttons.button(QDialogButtonBox.Ok)
        self.import_button.setText("Import")
        buttons.accepted.connect(self.do_import)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        self.fill_all_combo(self.book.default_id if self.book.default is not None else "")
        ColumnFitter(self.table)
        self.all_combo.currentIndexChanged.connect(self.all_changed)
        self.new_button.clicked.connect(self.new_credential)
        self.folder_combo.editTextChanged.connect(self.folder_changed)
        self.table.customContextMenuRequested.connect(self.show_menu)
        self.table.itemChanged.connect(self.on_item_changed)
        self.group_tree.itemChanged.connect(self.on_group_changed)
        self.group_tree.customContextMenuRequested.connect(self.show_group_menu)
        self.stale_list.itemChanged.connect(self.on_stale_changed)
        self.update_summary()
        if not path:
            last = str(remembered().value(LAST_PATH_KEY, "") or "")
            if last and os.path.exists(last):
                path = last
        if path:
            self.path_input.setText(path)
            self.load(path, quiet=True)

    # --- Reading the inventory

    def pick_file(self):
        start = self.path_input.text().strip()
        path, _ = QFileDialog.getOpenFileName(self, "Ansible Inventory File",
                                              os.path.dirname(start) if start else "", FILE_FILTER)
        if path:
            self.path_input.setText(os.path.normpath(path))
            self.load(path)

    def pick_folder(self):
        start = self.path_input.text().strip()
        path = QFileDialog.getExistingDirectory(self, "Ansible Inventory Folder",
                                                start if os.path.isdir(start) else os.path.dirname(start))
        if path:
            self.path_input.setText(os.path.normpath(path))
            self.load(path)

    def load_typed(self):
        path = self.path_input.text().strip().strip('"')
        if path:
            self.load(path)

    def load(self, path, quiet=False):
        try:
            inventory = read_inventory(path)
        except AnsibleImportError as error:
            if not quiet:
                QMessageBox.warning(self, TITLE, str(error))
            set_hint(self.warning_label, str(error).split("\n")[0], "warning")
            self.warning_label.show()
            return False
        self.inventory = inventory
        self.path = os.path.normpath(os.path.abspath(path))
        try:
            remembered().setValue(LAST_PATH_KEY, self.path)
        except Exception:  # noqa: BLE001 - remembering the path is a convenience only
            pass
        if self.fixed_folder is None and not self.folder_edited:
            self.folder_combo.blockSignals(True)
            self.folder_combo.setEditText(default_folder(self.path))
            self.folder_combo.blockSignals(False)
        hosts = make_hosts(inventory)
        old = {row.host.name: row for row in self.rows}
        self.rows = []
        for host in hosts:
            previous = old.get(host.name)
            row = HostRow(host, host.protocol)
            if previous is not None:  # Reload keeps what was changed by hand
                row.protocol, row.choice = previous.protocol, previous.choice
                row.duplicate, row.included = previous.duplicate, previous.included
            self.rows.append(row)
        self.left_out &= set(inventory.groups)
        self.show_warnings()
        self.fill_groups()
        self.fill_table()
        return True

    def show_warnings(self):
        warnings = list(self.inventory.warnings)
        problems = sum(1 for row in self.rows if row.host.problems)
        if problems:
            warnings.insert(0, f"{plural(problems, 'host')} with something NOMAD couldn't read (see Problems); "
                               "they connect to their inventory name instead.")
        if warnings:
            text = "\n".join(warnings[:6]) + (f"\n...and {len(warnings) - 6} more" if len(warnings) > 6 else "")
            set_hint(self.warning_label, text, "warning")
            self.warning_label.setToolTip("\n".join(warnings[:50]))
            self.warning_label.show()
        else:
            self.warning_label.hide()

    # --- Groups

    def fill_groups(self):
        inventory = self.inventory
        counts = {}
        for row in self.rows:
            for group in row.host.groups:
                counts[group] = counts.get(group, 0) + 1
        self.group_tree.blockSignals(True)
        self.group_tree.clear()
        made = [0]

        def add(parent_item, name, seen):
            group = inventory.groups.get(name)
            if group is None or name in seen or made[0] > 5000:
                return
            made[0] += 1
            item = QTreeWidgetItem([name, str(counts.get(name, 0))])
            item.setData(0, GROUP_ROLE, name)
            item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
            item.setCheckState(0, Qt.Unchecked if name in self.left_out else Qt.Checked)
            if parent_item is None:
                self.group_tree.addTopLevelItem(item)
            else:
                parent_item.addChild(item)
            for child in group.children:
                add(item, child, (*seen, name))

        for name in inventory.groups["all"].children:
            if name not in SPECIAL_GROUPS:
                add(None, name, ("all",))
        self.group_tree.expandAll()
        self.group_tree.resizeColumnToContents(0)
        self.group_tree.blockSignals(False)

    def group_items(self):
        items, stack = [], [self.group_tree.topLevelItem(index) for index in range(self.group_tree.topLevelItemCount())]
        while stack:
            item = stack.pop()
            items.append(item)
            stack.extend(item.child(index) for index in range(item.childCount()))
        return items

    def on_group_changed(self, item, column):
        if column != 0:
            return
        name = item.data(0, GROUP_ROLE)
        ticked = item.checkState(0) == Qt.Checked
        if ticked:
            self.left_out.discard(name)
        else:
            self.left_out.add(name)
        self.group_tree.blockSignals(True)
        for other in self.group_items():  # A group with several parents shows more than once
            if other.data(0, GROUP_ROLE) == name:
                other.setCheckState(0, Qt.Checked if ticked else Qt.Unchecked)
        self.group_tree.blockSignals(False)
        self.refresh_copies()

    def show_group_menu(self, position):
        item = self.group_tree.itemAt(position)
        if item is None:
            return
        name = item.data(0, GROUP_ROLE)
        rows = [row for row in self.rows if name in row.host.groups]
        menu = QMenu(self)
        actions = {}
        protocols = add_submenu(menu, f"Set Protocol for {name}'s Hosts")
        self.add_protocol_actions(protocols, actions, rows)
        menu.addSeparator()
        if name in self.left_out:
            actions[menu.addAction("Make a Folder for It")] = lambda: item.setCheckState(0, Qt.Checked)
        else:
            actions[menu.addAction("Make No Folder for It")] = lambda: item.setCheckState(0, Qt.Unchecked)
        actions[menu.addAction(f"Import Its Hosts ({len(rows)})")] = lambda: self.set_included(rows, True)
        actions[menu.addAction("Leave Its Hosts Out")] = lambda: self.set_included(rows, False)
        chosen = menu.exec_(self.group_tree.viewport().mapToGlobal(position))
        if chosen in actions:
            actions[chosen]()

    # --- Credential for all

    def fill_all_combo(self, select):
        self.all_combo.blockSignals(True)
        self.all_combo.clear()
        self.all_combo.addItem(ASK_TEXT, "")
        for credential in self.book.sorted():
            self.all_combo.addItem(f"{credential.name}  ({credential.summary()})", credential.id)
        self.all_combo.setCurrentIndex(max(0, self.all_combo.findData(select)))
        self.all_combo.blockSignals(False)

    def all_id(self):
        return self.all_combo.currentData() or ""

    def all_changed(self):
        for row in self.rows:
            self.fill_row_combo(row)
        self.update_summary()

    def new_credential(self):
        dialog = CredentialDialog(self, self.store, title="New Credential")
        if not dialog.exec_():
            return
        self.fill_all_combo(dialog.credential.id)
        self.all_changed()

    # --- The hosts

    def prefix(self):
        return normalize_folder(self.folder_combo.currentText())

    def folder_changed(self):
        self.folder_edited = True
        self.refresh_existing()

    def fill_table(self):
        self.table.blockSignals(True)
        self.table.setRowCount(0)  # Drops the last inventory's combo boxes too
        self.table.setRowCount(len(self.rows))
        for index, row in enumerate(self.rows):
            host = row.host
            name = QTableWidgetItem(host.name)
            name.setFlags(name.flags() | Qt.ItemIsUserCheckable)
            name.setCheckState(Qt.Checked if row.included else Qt.Unchecked)
            name.setToolTip("Untick to leave this host out.")
            self.table.setItem(index, self.NAME, name)
            self.table.setItem(index, self.FOLDERS, QTableWidgetItem(""))
            self.table.setItem(index, self.TARGET, QTableWidgetItem(""))
            self.table.setItem(index, self.USER, QTableWidgetItem(host.user))
            combo = QComboBox()
            for value in CHOICES:
                combo.addItem(PROTOCOL_TEXT.get(value, value), value)
            combo.setCurrentIndex(max(0, combo.findData(row.protocol)))
            combo.setProperty("row", index)
            combo.setToolTip(self.protocol_tip(host))
            combo.currentIndexChanged.connect(self.protocol_changed)
            row.protocol_combo = combo
            self.table.setCellWidget(index, self.PROTOCOL, combo)
            row.combo = None
            row.duplicate_combo = None
            self.table.setItem(index, self.CREDENTIAL, QTableWidgetItem(""))
            self.table.setItem(index, self.DUPLICATE, QTableWidgetItem(""))
            problems = QTableWidgetItem("; ".join(host.problems))
            problems.setToolTip("\n".join(host.problems))
            self.table.setItem(index, self.PROBLEMS, problems)
        self.table.blockSignals(False)
        self.refresh_copies()
        self.apply_filter()

    @staticmethod
    def protocol_tip(host):
        guess = f"Guessed from ansible_connection: {host.connection}" if host.connection else \
            "No ansible_connection: Ansible's default is SSH"
        return guess + ". Telnet and Skip need no login; Remote Desktop needs a password credential."

    def refresh_copies(self, rows=None):
        """Work out each host's sessions (one per folder) after its protocol, or the groups left out, changed."""
        notes_source = self.path
        positions = self.positions()
        for row in self.rows if rows is None else rows:
            notes = host_notes(row.host, notes_source, self.when)
            row.copies = shared_sessions(row.host, row.protocol, self.left_out, notes)
            index = positions[id(row)]
            folders = [copy.session.folder or "(top)" for copy in row.copies] if row.copies else \
                ["(top)" if folder == "" else folder for folder in folders_for(row.host, self.left_out)]
            item = self.table.item(index, self.FOLDERS)
            if item is not None:
                self.table.blockSignals(True)
                item.setText(", ".join(folders))
                item.setToolTip("\n".join(folders))
                target = row.copies[0].session.target() if row.copies else row.host.address
                self.table.item(index, self.TARGET).setText(target)
                self.table.blockSignals(False)
            self.render_credential(row, index)
        self.refresh_existing()

    def positions(self):
        return {id(row): index for index, row in enumerate(self.rows)}

    def render_credential(self, row, index):
        protocol = row.protocol
        if protocol in CREDENTIAL_PROTOCOLS:
            if row.combo is None:
                combo = QComboBox()
                combo.setProperty("row", index)
                combo.currentIndexChanged.connect(self.row_combo_changed)
                row.combo = combo
                self.table.setCellWidget(index, self.CREDENTIAL, combo)
            self.fill_row_combo(row)
            return
        if row.combo is not None:
            self.table.removeCellWidget(index, self.CREDENTIAL)
            row.combo = None
        item = self.table.item(index, self.CREDENTIAL)
        if item is not None:
            item.setText("Not used" if protocol == TELNET else "")
            item.setToolTip("Telnet sessions don't log in with a saved credential." if protocol == TELNET else "")
            item.setForeground(self.palette().placeholderText())

    def follow_text(self, row):
        credential = self.book.get(self.all_id())
        if credential is None:
            return f"For all: {ASK_TEXT}"
        if usable_credential(self.book, credential.id, row.protocol) is None:
            return f"For all: {ASK_TEXT} (Remote Desktop needs a password credential)"
        return f"For all: {credential.name}"

    def fill_row_combo(self, row):
        combo = row.combo
        if combo is None:
            return
        combo.blockSignals(True)
        combo.clear()
        combo.addItem(self.follow_text(row), FOLLOW)
        combo.addItem(ASK_TEXT, "")
        for credential in self.book.sorted(row.protocol):
            combo.addItem(f"{credential.name}  ({credential.summary()})", credential.id)
        index = combo.findData(row.choice)
        if index < 0:
            row.choice, index = FOLLOW, 0
        combo.setCurrentIndex(index)
        combo.blockSignals(False)
        self.style_row(row)

    def style_row(self, row):
        combo = row.combo
        if combo is None:
            return
        font = combo.font()
        font.setBold(row.choice != FOLLOW)
        combo.setFont(font)
        new = len(row.existing) - len(row.saved)
        if row.choice != FOLLOW:
            tip = "An exception: not the credential for all."
        else:
            tip = "Logs in with the credential for all."
        if row.saved and row.duplicate != KEEP_BOTH and not new:
            tip = "Already saved: it keeps its own login." if row.duplicate == REPLACE else \
                "Already saved, and skipped."
        combo.setToolTip(tip)
        combo.setEnabled(not row.saved or row.duplicate == KEEP_BOTH or bool(new))

    def protocol_changed(self):
        combo = self.sender()
        row = self.rows[combo.property("row")]
        self.set_protocol([row], combo.currentData())

    def set_protocol(self, rows, protocol):
        for row in rows:
            row.protocol = row.host.protocol if protocol == GUESSED else protocol
            if row.protocol_combo is not None:
                row.protocol_combo.blockSignals(True)
                row.protocol_combo.setCurrentIndex(max(0, row.protocol_combo.findData(row.protocol)))
                row.protocol_combo.blockSignals(False)
        self.refresh_copies(rows)

    def row_combo_changed(self):
        combo = self.sender()
        row = self.rows[combo.property("row")]
        row.choice = combo.currentData()
        self.style_row(row)
        self.update_summary()

    def set_choice(self, rows, choice):
        for row in rows:
            if row.combo is None:
                continue
            row.choice = choice
            self.fill_row_combo(row)
        self.update_summary()

    # --- Sessions already saved, and ones the inventory no longer has

    def refresh_existing(self):
        prefix = self.prefix()
        saved_index = {}
        for session in self.store.sessions:
            saved_index.setdefault((session.protocol, session.folder.lower(), session.name.lower(),
                                    session.host.lower()), session)
        self.table.blockSignals(True)
        for index, row in enumerate(self.rows):
            row.existing = [saved_index.get((copy.session.protocol, join_folder(prefix, copy.session.folder).lower(),
                                             copy.session.name.lower(), copy.session.host.lower()))
                            for copy in row.copies]
            saved = row.saved
            if not saved:
                if row.duplicate_combo is not None:
                    self.table.removeCellWidget(index, self.DUPLICATE)
                    row.duplicate_combo = None
                text = "New" if row.copies else ""
                self.table.item(index, self.DUPLICATE).setText(text)
            else:
                if row.duplicate_combo is None:
                    combo = QComboBox()
                    for value, label in DUPLICATE_ACTIONS:
                        combo.addItem(label, value)
                    combo.setProperty("row", index)
                    combo.currentIndexChanged.connect(self.duplicate_changed)
                    row.duplicate_combo = combo
                    self.table.item(index, self.DUPLICATE).setText("")
                    self.table.setCellWidget(index, self.DUPLICATE, row.duplicate_combo)
                row.duplicate_combo.blockSignals(True)
                row.duplicate_combo.setCurrentIndex(max(0, row.duplicate_combo.findData(row.duplicate)))
                row.duplicate_combo.blockSignals(False)
                new = len(row.copies) - len(saved)
                row.duplicate_combo.setToolTip(
                    f"{len(saved)} of its {plural(len(row.copies), 'session')} already saved (same folder, name, "
                    "host and protocol)" + (f"; {new} new, added either way." if new else "."))
            self.style_row(row)
        self.table.blockSignals(False)
        self.refresh_stale()
        self.update_summary()

    def duplicate_changed(self):
        combo = self.sender()
        row = self.rows[combo.property("row")]
        row.duplicate = combo.currentData()
        self.style_row(row)
        self.update_summary()

    def set_duplicate(self, rows, action):
        for row in rows:
            row.duplicate = action
            if row.duplicate_combo is not None:
                row.duplicate_combo.blockSignals(True)
                row.duplicate_combo.setCurrentIndex(max(0, row.duplicate_combo.findData(action)))
                row.duplicate_combo.blockSignals(False)
            self.style_row(row)
        self.update_summary()

    def refresh_stale(self):
        """Saved sessions in the import folder that no host of the inventory matches: listed unticked, to delete
        only if ticked."""
        keep = {saved.id for row in self.rows for saved in row.saved}
        stale = stale_sessions(self.store, self.prefix(), keep) if self.inventory is not None else []
        self.stale_list.blockSignals(True)
        self.stale_list.clear()
        for session in sorted(stale, key=lambda item: (item.folder.lower(), item.name.lower())):
            text = f"{session.folder}/{session.name}  ({session.protocol}, {session.target()})"
            item = QListWidgetItem(text)
            item.setData(Qt.UserRole, session.id)
            item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
            item.setCheckState(Qt.Checked if session.id in self.stale_ticks else Qt.Unchecked)
            self.stale_list.addItem(item)
        self.stale_list.blockSignals(False)
        self.stale_ticks &= {session.id for session in stale}
        if stale:
            self.stale_label.setText(
                f"{plural(len(stale), 'saved session')} in {self.prefix()} {'isn' if len(stale) == 1 else 'aren'}'t "
                "in this inventory (or connect differently now). Tick any to delete them when importing; unticked "
                "ones stay as they are.")
        self.stale_box.setVisible(bool(stale))

    def on_stale_changed(self, item):
        session_id = item.data(Qt.UserRole)
        if item.checkState() == Qt.Checked:
            self.stale_ticks.add(session_id)
        else:
            self.stale_ticks.discard(session_id)
        self.update_summary()

    # --- Right-click, filter, summary, import

    def add_protocol_actions(self, menu, actions, rows):
        actions[menu.addAction("As Guessed")] = lambda: self.set_protocol(rows, GUESSED)
        menu.addSeparator()
        for value in CHOICES:
            actions[menu.addAction(PROTOCOL_TEXT.get(value, value))] = \
                lambda value=value: self.set_protocol(rows, value)

    def selected_rows(self):
        return [self.rows[index.row()] for index in self.table.selectionModel().selectedRows()]

    def set_included(self, rows, included):
        positions = self.positions()
        self.table.blockSignals(True)
        for row in rows:
            row.included = included
            self.table.item(positions[id(row)], self.NAME).setCheckState(Qt.Checked if included else Qt.Unchecked)
        self.table.blockSignals(False)
        self.update_summary()

    def on_item_changed(self, item):
        if item.column() == self.NAME:
            self.rows[item.row()].included = item.checkState() == Qt.Checked
            self.update_summary()

    def show_menu(self, position):
        rows = self.selected_rows()
        if not rows:
            return
        menu = QMenu(self)
        actions = {}
        self.add_protocol_actions(add_submenu(menu, "Set Protocol"), actions, rows)
        logins = [row for row in rows if row.protocol in CREDENTIAL_PROTOCOLS]
        if logins:
            credentials = add_submenu(menu, "Set Credential")
            actions[credentials.addAction("Credential for All")] = lambda: self.set_choice(logins, FOLLOW)
            actions[credentials.addAction(ASK_TEXT)] = lambda: self.set_choice(logins, "")
            credentials.addSeparator()
            rdp = any(row.protocol == RDP for row in logins)
            for credential in self.book.sorted(RDP if rdp else None):
                actions[credentials.addAction(credential.name)] = \
                    lambda credential_id=credential.id: self.set_choice(logins, credential_id)
        duplicates = [row for row in rows if row.saved]
        if duplicates:
            submenu = add_submenu(menu, "If Already Saved")
            for value, label in DUPLICATE_ACTIONS:
                actions[submenu.addAction(label)] = lambda value=value: self.set_duplicate(duplicates, value)
        menu.addSeparator()
        actions[menu.addAction("Import These")] = lambda: self.set_included(rows, True)
        actions[menu.addAction("Leave These Out")] = lambda: self.set_included(rows, False)
        chosen = menu.exec_(self.table.viewport().mapToGlobal(position))
        if chosen in actions:
            actions[chosen]()

    def apply_filter(self):
        words = self.filter_input.text().lower().split()
        for index, row in enumerate(self.rows):
            host = row.host
            text = " ".join([host.name, host.address, host.user, row.protocol, " ".join(host.groups),
                             " ".join(copy.session.folder for copy in row.copies)]).lower()
            self.table.setRowHidden(index, not all(word in text for word in words))

    def effective(self, row):
        """The credential id a host logs in with ("" to ask), or None when it doesn't use one."""
        if row.protocol not in CREDENTIAL_PROTOCOLS:
            return None
        choice = self.all_id() if row.choice == FOLLOW else row.choice
        return choice if usable_credential(self.book, choice, row.protocol) else ""

    def choices(self):
        result = []
        for row in self.rows:
            if not row.included:
                continue
            credential = self.effective(row) or ""
            for copy in row.copies:
                result.append(ImportChoice(copy, credential, row.duplicate, username=row.host.user))
        return result

    def update_summary(self, *_):
        if not hasattr(self, "summary_label"):
            return
        if self.inventory is None:
            self.summary_label.setText("Pick an inventory file or folder.")
            self.import_button.setEnabled(False)
            return
        included = [row for row in self.rows if row.included and row.copies]
        added = replaced = skipped = asking = with_credential = 0
        for row in included:
            for saved in row.existing:
                if saved is not None and row.duplicate == SKIP:
                    skipped += 1
                elif saved is not None and row.duplicate == REPLACE:
                    replaced += 1
                else:
                    added += 1
                    if row.protocol in CREDENTIAL_PROTOCOLS:
                        if self.effective(row):
                            with_credential += 1
                        else:
                            asking += 1
        skipped_hosts = sum(1 for row in self.rows if row.included and not row.copies)
        left_out = sum(1 for row in self.rows if not row.included)
        parts = [f"{plural(len(self.rows), 'host')}: {added} session{'' if added == 1 else 's'} to add"]
        if with_credential:
            parts.append(f"{with_credential} with a saved credential")
        if asking:
            parts.append(f"{asking} will ask for a login")
        text = ", ".join(parts) + "."
        if replaced or skipped:
            text += " Already saved: " + ", ".join(
                ([f"{replaced} to update, keeping their logins"] if replaced else [])
                + ([f"{skipped} skipped"] if skipped else [])) + "."
        if self.stale_ticks:
            text += f" {plural(len(self.stale_ticks), 'session')} to delete."
        if skipped_hosts or left_out:
            text += f" {skipped_hosts + left_out} host{'' if skipped_hosts + left_out == 1 else 's'} not imported."
        self.summary_label.setText(text)
        self.import_button.setEnabled(bool(added or replaced or self.stale_ticks))

    def do_import(self):
        choices = self.choices()
        if len(choices) > MAX_SESSIONS:
            QMessageBox.warning(self, TITLE, f"This makes {len(choices)} sessions; NOMAD imports up to "
                                             f"{MAX_SESSIONS} at once. Leave some hosts or groups out.")
            return
        bad = []
        for choice in choices:
            error = validate_session(choice.shared.session)
            if error:
                bad.append(f"{choice.shared.session.name}: {error}")
        if bad:
            QMessageBox.warning(self, TITLE, f"{plural(len(bad), 'session')} can't be saved as they are. Change "
                                             "their protocol or leave them out:\n\n" + "\n".join(bad[:10])
                                + ("\n..." if len(bad) > 10 else ""))
            return
        if self.stale_ticks:
            reply = QMessageBox.question(self, TITLE, f"Delete {plural(len(self.stale_ticks), 'saved session')} "
                                                      "that the inventory no longer has?",
                                         QMessageBox.Yes | QMessageBox.No)
            if reply != QMessageBox.Yes:
                return
        try:
            self.import_result = import_shared(self.store, choices, self.prefix(), delete_ids=self.stale_ticks)
        except OSError as error:
            QMessageBox.critical(self, TITLE, f"Couldn't save the sessions:\n\n{error}")
            return
        self.accept()


def import_ansible_inventory(parent, store, folder=None, path=""):
    """The Import Sessions from Ansible dialog. folder: the import folder to start with (a folder's right-click);
    None picks Ansible/<inventory name>. Returns the ImportResult, or None."""
    dialog = AnsibleImportDialog(parent, store, path, folder)
    if not dialog.exec_():
        return None
    result = dialog.import_result
    lines = [f"Added {plural(result.added, 'session')}."]
    if result.with_credential:
        lines.append(f"{result.with_credential} log in with a saved credential.")
    if result.asking:
        lines.append(f"{result.asking} will ask for a login when you connect.")
    if result.replaced:
        lines.append(f"Updated {plural(result.replaced, 'session')} you already had, keeping their logins.")
    if result.skipped:
        lines.append(f"Skipped {plural(result.skipped, 'session')} you already had.")
    if result.deleted:
        lines.append(f"Deleted {plural(result.deleted, 'session')} the inventory no longer has.")
    QMessageBox.information(parent, TITLE, "\n\n".join(lines))
    return result
