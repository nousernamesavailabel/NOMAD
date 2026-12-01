"""Import Sessions from Ansible: an inventory file or folder read into terminal (and Remote Desktop) sessions.

Each host becomes a session in every group folder it's in. The tree on the left shows those sessions in their folders:
tick what to import, and drag sessions or folders to arrange them (or rename, remove and make folders from the
right-click). Those changes are kept per inventory, so importing it again later puts everything back in the same place.
The protocol each host connects with starts as guessed from ansible_connection and can be changed by host or by folder,
and logins work as Import Shared Sessions' do: one saved credential for all, with exceptions. Importing the same
inventory again matches what's already saved, and lists the sessions in the import folder that aren't in it any more,
to delete if ticked."""
import json
import os
import time
from dataclasses import dataclass, field

from PyQt5.QtCore import QItemSelectionModel, QSettings, Qt, QTimer, pyqtSignal
from PyQt5.QtWidgets import QAbstractItemView, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, \
    QGroupBox, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMenu, QMessageBox, \
    QPushButton, QSizePolicy, QSplitter, QStyle, QTableWidget, QTableWidgetItem, QTreeWidget, QTreeWidgetItem, \
    QVBoxLayout, QWidget

from ..terminal.ansible_import import CHOICES, FILE_FILTER, SKIP_PROTOCOL, AnsibleImportError, Arrangement, \
    all_folders, default_folder, folder_name, host_notes, make_hosts, parent_folder, read_inventory, \
    shared_sessions, stale_sessions, under
from ..terminal.sessions import CREDENTIAL_PROTOCOLS, RDP, TELNET, normalize_folder, validate_session
from ..terminal.share import DUPLICATE_ACTIONS, KEEP_BOTH, MAX_SESSIONS, REPLACE, SKIP, ImportChoice, \
    import_shared, join_folder, root_store, usable_credential
from .common import ColumnFitter, add_submenu, set_hint
from .credential_dialogs import CredentialDialog
from .session_share_dialogs import ASK_TEXT, FOLLOW, plural

TITLE = "Import Sessions from Ansible"
LAST_PATH_KEY = "ansible_import/last_path"
ARRANGEMENTS_KEY = "ansible_import/arrangements"
MAX_ARRANGEMENTS = 20  # Inventories whose arrangement is remembered
GUESSED = "\x00guessed"  # Set Protocol: back to what ansible_connection says
PROTOCOL_TEXT = {SKIP_PROTOCOL: "Skip (don't import)"}
TOP_TEXT = "(top)"

# The tree: what each item is
KIND_ROLE = Qt.UserRole
PATH_ROLE = Qt.UserRole + 1  # A folder's path, or the folder a session is in ("" for the import folder itself)
HOST_ROLE = Qt.UserRole + 2
ROOT, FOLDER, HOST = "root", "folder", "host"


def remembered():
    """Where the last inventory imported is kept, so importing it again (to sync) starts from it."""
    return QSettings()


def _arrangements():
    try:
        data = json.loads(str(remembered().value(ARRANGEMENTS_KEY, "") or "{}"))
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def saved_arrangement(path):
    """The sessions as arranged by hand when this inventory was last imported, or None."""
    entry = _arrangements().get(os.path.normcase(path))
    if not isinstance(entry, dict) or not isinstance(entry.get("ops"), list) or not entry["ops"]:
        return None
    return Arrangement(entry["ops"])


def save_arrangement(path, arrangement):
    try:
        data = _arrangements()
        key = os.path.normcase(path)
        if arrangement.ops:
            data[key] = {"ops": arrangement.ops, "when": time.time()}
        else:
            data.pop(key, None)
        newest = sorted(data.items(), key=lambda item: -float(item[1].get("when", 0) if isinstance(item[1], dict)
                                                             else 0))[:MAX_ARRANGEMENTS]
        remembered().setValue(ARRANGEMENTS_KEY, json.dumps(dict(newest)))
    except Exception:  # noqa: BLE001 - remembering the arrangement is a convenience only
        pass


@dataclass
class HostRow:
    host: object  # AnsibleHost
    protocol: str
    choice: str = FOLLOW  # FOLLOW, "" to ask when connecting, or a credential id
    duplicate: str = SKIP  # For its sessions already saved
    placements: list = field(default_factory=list)  # Placement: where each of its sessions goes, and if imported
    copies: list = field(default_factory=list)  # SharedSession, one per placement ([] when skipped)
    flags: list = field(default_factory=list)  # Whether each copy is imported
    existing: list = field(default_factory=list)  # The saved session each copy matches, or None
    combo: object = None
    protocol_combo: object = None
    duplicate_combo: object = None

    @property
    def wanted(self):
        return sum(1 for on in self.flags if on)

    @property
    def saved(self):
        """The saved sessions its imported copies match."""
        return [item for item, on in zip(self.existing, self.flags) if item is not None and on]

    def placement(self, folder):
        folder = folder.lower()
        return next((item for item in self.placements if item.folder.lower() == folder), None)


class ArrangeTree(QTreeWidget):
    """The sessions to import, in their folders: tick what to import, drag sessions and folders to move them. A drop
    never moves the items itself: it says what was dropped where (dropped), and the dialog draws the tree again."""
    dropped = pyqtSignal(list, str)  # [(kind, path, host)], the folder they go in

    def __init__(self, parent=None):
        super().__init__(parent)
        self.pending = None
        self.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.setDragEnabled(True)
        self.setAcceptDrops(True)
        self.setDropIndicatorShown(True)
        self.setDragDropMode(QAbstractItemView.InternalMove)
        self.setDefaultDropAction(Qt.MoveAction)

    def dragged(self):
        """The selected sessions and folders, as (kind, path, host): ones inside a selected folder go with it."""
        items = [item for item in self.selectedItems() if item.data(0, KIND_ROLE) in (FOLDER, HOST)]
        folders = [item.data(0, PATH_ROLE) for item in items if item.data(0, KIND_ROLE) == FOLDER]
        result = []
        for item in items:
            kind, path = item.data(0, KIND_ROLE), item.data(0, PATH_ROLE)
            if kind == FOLDER and any(under(path, other) and other.lower() != path.lower() for other in folders):
                continue
            if kind == HOST and any(under(path, other) for other in folders):
                continue
            result.append((kind, path, item.data(0, HOST_ROLE) or ""))
        return result

    def drop_target(self, position):
        """The folder a drop at position goes in: the folder dropped on, a session's folder, or between folders their
        parent. Empty space is the import folder itself."""
        item = self.itemAt(position)
        if item is None:
            return ""
        kind, path = item.data(0, KIND_ROLE), item.data(0, PATH_ROLE) or ""
        if kind == ROOT:
            return ""
        if kind == HOST or self.dropIndicatorPosition() == QAbstractItemView.OnItem:
            return path
        return parent_folder(path)

    @staticmethod
    def can_drop(target, moving):
        return bool(moving) and not any(kind == FOLDER and under(target, path) for kind, path, _ in moving)

    def dragMoveEvent(self, event):
        super().dragMoveEvent(event)
        if event.source() is self and self.can_drop(self.drop_target(event.pos()), self.dragged()):
            event.setDropAction(Qt.MoveAction)
            event.accept()
        else:
            event.ignore()

    def dropEvent(self, event):
        if event.source() is not self:
            event.ignore()
            return
        target, moving = self.drop_target(event.pos()), self.dragged()
        # As QTreeWidget does after moving items itself: Copy, so the drag doesn't remove the items it started from
        event.setDropAction(Qt.CopyAction)
        event.accept()
        self.setState(QAbstractItemView.NoState)
        self.viewport().update()
        if self.can_drop(target, moving):
            self.pending = (moving, target)
            QTimer.singleShot(0, self.send_drop)  # Draw the tree again once the drag has finished with its items

    def send_drop(self):
        pending, self.pending = self.pending, None
        if pending is not None:
            self.dropped.emit(*pending)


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
        self.row_by_name = {}
        self.arrangement = Arrangement()
        self.made = []  # Empty folders made by hand
        self.collapsed = set()  # Folders closed in the tree (lower-case paths), kept closed when it's drawn again
        self.stale_ticks = set()  # Session ids ticked to delete
        self.import_result = None
        self.when = time.time()
        self.setWindowTitle(TITLE)
        self.resize(1200, 760)
        layout = QVBoxLayout(self)
        intro = QLabel("Each host becomes a session in every group it's in, in the group's folder. On the left, tick "
                       "the sessions to import, and drag sessions or folders to arrange them (right-click a folder "
                       "to rename or remove it). No passwords are read: pick a saved credential for all the hosts, "
                       "then change any that log in differently.")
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
        self.reload_button.setToolTip("Read the inventory again. Sessions you moved or unticked stay that way.")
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
        tree_box = QWidget()
        tree_layout = QVBoxLayout(tree_box)
        tree_layout.setContentsMargins(0, 0, 0, 0)
        tree_bar = QHBoxLayout()
        tree_bar.addWidget(QLabel("Sessions to import:"), 1)
        self.undo_button = QPushButton("Undo")
        self.undo_button.setToolTip("Undo the last move, rename or tick in the tree (Ctrl+Z)")
        self.undo_button.setShortcut("Ctrl+Z")
        self.undo_button.clicked.connect(self.undo)
        tree_bar.addWidget(self.undo_button)
        self.reset_button = QPushButton("Reset")
        self.reset_button.setToolTip("Put every session back in its inventory group's folder, all ticked")
        self.reset_button.clicked.connect(self.reset_arrangement)
        tree_bar.addWidget(self.reset_button)
        tree_layout.addLayout(tree_bar)
        self.arranged_label = QLabel()
        self.arranged_label.setWordWrap(True)
        self.arranged_label.hide()
        tree_layout.addWidget(self.arranged_label)
        self.tree = ArrangeTree()
        self.tree.setHeaderLabels(["Folder or session", "Imported"])
        self.tree.setToolTip("Tick the sessions to import; a folder's tick covers everything in it. Drag sessions or "
                             "folders onto another folder to move them (onto empty space for the import folder "
                             "itself). Right-click for more.")
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        tree_layout.addWidget(self.tree, 1)
        splitter.addWidget(tree_box)
        hosts_box = QWidget()
        hosts_layout = QVBoxLayout(hosts_box)
        hosts_layout.setContentsMargins(0, 0, 0, 0)
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Filter hosts: name, address, group, folder, protocol")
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
        splitter.setSizes([380, 820])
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
        self.tree.itemChanged.connect(self.on_tree_changed)
        self.tree.customContextMenuRequested.connect(self.show_tree_menu)
        self.tree.dropped.connect(self.on_dropped)
        self.tree.itemExpanded.connect(self.on_expanded)
        self.tree.itemCollapsed.connect(self.on_collapsed)
        self.tree.currentItemChanged.connect(self.on_tree_current)
        self.stale_list.itemChanged.connect(self.on_stale_changed)
        self.update_arrange_buttons()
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
        new_path = os.path.normpath(os.path.abspath(path))
        same = bool(self.path) and os.path.normcase(new_path) == os.path.normcase(self.path)
        self.inventory = inventory
        self.path = new_path
        try:
            remembered().setValue(LAST_PATH_KEY, self.path)
        except Exception:  # noqa: BLE001 - remembering the path is a convenience only
            pass
        if self.fixed_folder is None and not self.folder_edited:
            self.folder_combo.blockSignals(True)
            self.folder_combo.setEditText(default_folder(self.path))
            self.folder_combo.blockSignals(False)
        if not same:  # Reloading keeps what was arranged; another inventory starts from how it was last imported
            saved = saved_arrangement(self.path)
            self.arrangement = saved or Arrangement()
            self.collapsed = set()
            if saved is not None:
                set_hint(self.arranged_label, "Arranged as when you last imported this inventory. Click Reset to "
                                              "start again from its groups.", "info")
            self.arranged_label.setVisible(saved is not None)
        hosts = make_hosts(inventory)
        old = {row.host.name: row for row in self.rows}
        self.rows = []
        for host in hosts:
            previous = old.get(host.name)
            row = HostRow(host, host.protocol)
            if previous is not None:  # Reload keeps what was changed by hand
                row.protocol, row.choice, row.duplicate = previous.protocol, previous.choice, previous.duplicate
            self.rows.append(row)
        self.row_by_name = {row.host.name: row for row in self.rows}
        self.play()
        self.show_warnings()
        self.fill_table()
        self.fill_tree()
        self.update_arrange_buttons()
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

    # --- Arranging: where the sessions go, and which are imported

    def state(self):
        return {row.host.name: row.placements for row in self.rows}

    def play(self):
        """Every session placed as the inventory's groups say, with the changes made by hand played over them."""
        state, self.made = self.arrangement.play([row.host for row in self.rows])
        for row in self.rows:
            row.placements = state[row.host.name]

    def change(self, ops, select=None):
        """Apply changes made by hand (several at once are undone together). Returns False when nothing changed."""
        op = ops[0] if len(ops) == 1 else ["batch", ops]
        changed = self.arrangement.add(self.state(), self.made, op)
        if changed is None:
            self.update_tree_checks()  # A tick that changed nothing (an empty folder) goes back
            return False
        rows = [self.row_by_name[name] for name in changed if name in self.row_by_name]
        self.refresh_copies(rows)
        if all(item[0].startswith("tick") for item in ops):
            self.update_tree_checks()
        else:
            self.fill_tree(select)
        self.update_arrange_buttons()
        return True

    def undo(self):
        if not self.arrangement.ops:
            return
        self.arrangement.undo()
        self.after_replay()

    def reset_arrangement(self):
        if not self.arrangement.ops:
            return
        reply = QMessageBox.question(self, TITLE, "Put every session back in its inventory group's folder, all "
                                                  "ticked? Every move, rename and untick is undone.",
                                     QMessageBox.Yes | QMessageBox.No)
        if reply != QMessageBox.Yes:
            return
        self.arrangement = Arrangement()
        self.arranged_label.hide()
        self.after_replay()

    def after_replay(self):
        self.play()
        self.refresh_copies()
        self.fill_tree()
        self.update_arrange_buttons()

    def update_arrange_buttons(self):
        self.undo_button.setEnabled(bool(self.arrangement.ops))
        self.reset_button.setEnabled(bool(self.arrangement.ops))

    # --- The tree

    def fill_tree(self, select=None):
        """Draw the tree from the placements. select: [("host", name, folder) or ("folder", path)] to select."""
        tree = self.tree
        scroll = tree.verticalScrollBar().value()
        tree.blockSignals(True)
        tree.clear()
        if self.inventory is None:
            tree.blockSignals(False)
            return
        folder_icon = self.style().standardIcon(QStyle.SP_DirIcon)
        root = QTreeWidgetItem([self.prefix() or TOP_TEXT, ""])
        root.setData(0, KIND_ROLE, ROOT)
        root.setData(0, PATH_ROLE, "")
        root.setFlags(Qt.ItemIsEnabled | Qt.ItemIsSelectable | Qt.ItemIsDropEnabled | Qt.ItemIsUserCheckable)
        root.setCheckState(0, Qt.Checked)
        root.setIcon(0, folder_icon)
        root.setToolTip(0, "The import folder. Drop sessions or folders here to put them in it directly.")
        tree.addTopLevelItem(root)
        items = {"": root}
        folders = all_folders(self.state(), self.made)
        for key in sorted(folders, key=lambda name: name.split("/")):  # Parents before their folders
            path = folders[key]
            item = QTreeWidgetItem([folder_name(path), ""])
            item.setData(0, KIND_ROLE, FOLDER)
            item.setData(0, PATH_ROLE, path)
            item.setFlags(Qt.ItemIsEnabled | Qt.ItemIsSelectable | Qt.ItemIsDragEnabled | Qt.ItemIsDropEnabled
                          | Qt.ItemIsUserCheckable)
            item.setCheckState(0, Qt.Checked)
            item.setIcon(0, folder_icon)
            items.get(parent_folder(key), root).addChild(item)
            items[key] = item
        hosts = {}
        gray = self.palette().placeholderText()
        for row in self.rows:
            skip = row.protocol == SKIP_PROTOCOL
            target = row.copies[0].session.target() if row.copies else row.host.address
            details = "Skip" if skip else f"{row.protocol} {target}"
            for placement in row.placements:
                item = QTreeWidgetItem([row.host.name, details])
                item.setData(0, KIND_ROLE, HOST)
                item.setData(0, PATH_ROLE, placement.folder)
                item.setData(0, HOST_ROLE, row.host.name)
                flags = Qt.ItemIsEnabled | Qt.ItemIsSelectable | Qt.ItemIsDragEnabled
                if skip:
                    item.setForeground(0, gray)
                    item.setForeground(1, gray)
                    item.setToolTip(0, "Its protocol is Skip, so it isn't imported. Change its protocol to import "
                                       "it.")
                else:
                    flags |= Qt.ItemIsUserCheckable
                    item.setCheckState(0, Qt.Checked if placement.included else Qt.Unchecked)
                item.setFlags(flags)
                hosts.setdefault(placement.folder.lower(), []).append(item)
        for key, children in hosts.items():
            items.get(key, root).addChildren(children)
        root.setExpanded(True)
        for key, item in items.items():
            if key:
                item.setExpanded(key not in self.collapsed)
        self.update_tree_checks()
        tree.blockSignals(False)
        tree.resizeColumnToContents(0)
        chosen = self.find_tree_items(items, select or [])
        if chosen:
            for item in chosen:
                item.setSelected(True)
            tree.setCurrentItem(chosen[0], 0, QItemSelectionModel.NoUpdate)
            tree.scrollToItem(chosen[0])
        else:
            tree.doItemsLayout()
            tree.verticalScrollBar().setValue(scroll)

    @staticmethod
    def find_tree_items(items, select):
        found = []
        for wanted in select:
            if wanted[0] == FOLDER:
                item = items.get(wanted[1].lower())
                if item is not None:
                    found.append(item)
            else:
                parent = items.get(wanted[2].lower())
                if parent is None:
                    continue
                for index in range(parent.childCount()):
                    child = parent.child(index)
                    if child.data(0, KIND_ROLE) == HOST and child.data(0, HOST_ROLE) == wanted[1]:
                        found.append(child)
                        break
        return found

    def update_tree_checks(self):
        """Every tick in the tree from the placements: a folder is ticked when everything in it is, half when some."""
        root = self.tree.topLevelItem(0)
        if root is None:
            return
        blocked = self.tree.blockSignals(True)
        self.check_item(root)
        self.tree.blockSignals(blocked)

    def check_item(self, item):
        """(imported, total) sessions in item, setting its tick."""
        if item.data(0, KIND_ROLE) == HOST:
            row = self.row_by_name.get(item.data(0, HOST_ROLE))
            placement = row.placement(item.data(0, PATH_ROLE)) if row is not None else None
            if placement is None or row.protocol == SKIP_PROTOCOL:
                return 0, 0
            state = Qt.Checked if placement.included else Qt.Unchecked
            if item.checkState(0) != state:
                item.setCheckState(0, state)
            return int(placement.included), 1
        included = total = 0
        for index in range(item.childCount()):
            done, count = self.check_item(item.child(index))
            included += done
            total += count
        state = Qt.Unchecked if not included else Qt.Checked if included == total else Qt.PartiallyChecked
        if item.checkState(0) != state:
            item.setCheckState(0, state)
        item.setText(1, f"{included} of {total}" if total else "")
        return included, total

    def on_tree_changed(self, item, column):
        if column != 0:
            return
        kind, path = item.data(0, KIND_ROLE), item.data(0, PATH_ROLE) or ""
        on = item.checkState(0) != Qt.Unchecked
        if kind == HOST:
            self.change([["tick", item.data(0, HOST_ROLE), path, on]])
        else:
            self.change([["tick_folder", path, on]])

    def on_dropped(self, moving, target):
        self.move_items(moving, target)

    def move_items(self, moving, target):
        target = normalize_folder(target)
        ops, select = [], []
        for kind, path, host in moving:
            if kind == HOST:
                ops.append(["move", host, path, target])
                select.append((HOST, host, target))
            else:
                ops.append(["move_folder", path, target])
                select.append((FOLDER, join_folder(target, folder_name(path))))
        if ops:
            self.change(ops, select)

    def on_expanded(self, item):
        if item.data(0, KIND_ROLE) == FOLDER:
            self.collapsed.discard(item.data(0, PATH_ROLE).lower())

    def on_collapsed(self, item):
        if item.data(0, KIND_ROLE) == FOLDER:
            self.collapsed.add(item.data(0, PATH_ROLE).lower())

    def on_tree_current(self, item, _previous):
        """A session picked in the tree shows its host in the list."""
        if item is None or item.data(0, KIND_ROLE) != HOST:
            return
        index = self.positions_by_name().get(item.data(0, HOST_ROLE))
        if index is not None and not self.table.isRowHidden(index):
            self.table.selectRow(index)
            self.table.scrollToItem(self.table.item(index, self.NAME))

    def positions_by_name(self):
        return {row.host.name: index for index, row in enumerate(self.rows)}

    def rows_in(self, path):
        return [row for row in self.rows if any(under(placement.folder, path) for placement in row.placements)]

    def show_tree_menu(self, position):
        item = self.tree.itemAt(position)
        if item is None:
            return
        kind, path = item.data(0, KIND_ROLE), item.data(0, PATH_ROLE) or ""
        selected = self.tree.dragged()
        menu = QMenu(self)
        actions = {}
        if kind in (ROOT, FOLDER):
            rows = self.rows_in(path)
            what = "All Hosts" if kind == ROOT else f"{folder_name(path)}'s Hosts"
            self.add_protocol_actions(add_submenu(menu, f"Set Protocol for {what}"), actions, rows)
            menu.addSeparator()
            actions[menu.addAction("New Folder Inside...")] = lambda: self.new_folder(path)
            if kind == FOLDER:
                actions[menu.addAction("Rename Folder...")] = lambda: self.rename_folder(path)
                remove = menu.addAction("Remove Folder, Keep Its Sessions")
                remove.setToolTip("Its sessions move up a folder. A host that's also imported from another folder "
                                  "just loses this session.")
                actions[remove] = lambda: self.change([["remove", path]])
            menu.addSeparator()
            actions[menu.addAction("Import Everything in It")] = lambda: self.change([["tick_folder", path, True]])
            actions[menu.addAction("Leave Everything in It Out")] = \
                lambda: self.change([["tick_folder", path, False]])
        else:
            sessions = [entry for entry in selected if entry[0] == HOST] or \
                [(HOST, path, item.data(0, HOST_ROLE))]
            rows = list({id(row): row for row in (self.row_by_name.get(host) for _, _, host in sessions)
                         if row is not None}.values())
            self.add_protocol_actions(add_submenu(menu, "Set Protocol"), actions, rows)
            menu.addSeparator()
            actions[menu.addAction("Import These")] = \
                lambda: self.change([["tick", host, folder, True] for _, folder, host in sessions])
            actions[menu.addAction("Leave These Out")] = \
                lambda: self.change([["tick", host, folder, False] for _, folder, host in sessions])
        if selected:
            menu.addSeparator()
            actions[menu.addAction("Move to Folder...")] = lambda: self.ask_move(selected)
        if self.arrangement.ops:
            menu.addSeparator()
            actions[menu.addAction("Undo")] = self.undo
        chosen = menu.exec_(self.tree.viewport().mapToGlobal(position))
        if chosen in actions:
            actions[chosen]()

    def folder_choices(self):
        return [TOP_TEXT] + sorted(all_folders(self.state(), self.made).values(), key=str.lower)

    def ask_move(self, moving):
        target, ok = QInputDialog.getItem(self, TITLE, "Move to the folder (inside the import folder). Type a new "
                                                       "one to make it:", self.folder_choices(), 0, True)
        if not ok:
            return
        target = "" if target.strip() == TOP_TEXT else normalize_folder(target)
        if not ArrangeTree.can_drop(target, moving):
            QMessageBox.warning(self, TITLE, "A folder can't go inside itself.")
            return
        self.move_items(moving, target)

    def new_folder(self, parent):
        name, ok = QInputDialog.getText(self, TITLE, "New folder's name:")
        if ok and name.strip():
            path = join_folder(parent, name.replace("/", "-"))
            self.change([["new_folder", path]], [(FOLDER, path)])

    def rename_folder(self, path):
        name, ok = QInputDialog.getText(self, TITLE, "Folder's new name:", text=folder_name(path))
        if ok and name.strip() and name.strip() != folder_name(path):
            self.change([["rename", path, name]], [(FOLDER, join_folder(parent_folder(path), name.replace("/", "-")))])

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
        root = self.tree.topLevelItem(0)
        if root is not None:
            blocked = self.tree.blockSignals(True)
            root.setText(0, self.prefix() or TOP_TEXT)
            self.tree.blockSignals(blocked)
        self.refresh_existing()

    def fill_table(self):
        self.table.blockSignals(True)
        self.table.setRowCount(0)  # Drops the last inventory's combo boxes too
        self.table.setRowCount(len(self.rows))
        for index, row in enumerate(self.rows):
            host = row.host
            name = QTableWidgetItem(host.name)
            name.setFlags(name.flags() | Qt.ItemIsUserCheckable)
            name.setCheckState(Qt.Checked)
            name.setToolTip("Untick to leave all of this host's sessions out. To leave out just one, untick it in "
                            "the tree.")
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
        """Work out each host's sessions (one per placement) after its protocol, or where they go, changed."""
        notes_source = self.path
        positions = self.positions()
        for row in self.rows if rows is None else rows:
            notes = host_notes(row.host, notes_source, self.when)
            row.copies = shared_sessions(row.host, row.protocol, notes=notes,
                                         folders=[placement.folder for placement in row.placements])
            row.flags = [placement.included for placement in row.placements] if row.copies else []
            index = positions[id(row)]
            item = self.table.item(index, self.FOLDERS)
            if item is not None:
                folders = [placement.folder or TOP_TEXT for placement in row.placements if placement.included]
                self.table.blockSignals(True)
                item.setText(", ".join(folders) if folders else "Not imported")
                item.setToolTip("\n".join(folders))
                target = row.copies[0].session.target() if row.copies else row.host.address
                self.table.item(index, self.TARGET).setText(target)
                on = sum(1 for placement in row.placements if placement.included)
                self.table.item(index, self.NAME).setCheckState(
                    Qt.Unchecked if not on else Qt.Checked if on == len(row.placements) else Qt.PartiallyChecked)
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
        new = row.wanted - len(row.saved)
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
        self.fill_tree()  # Skipped sessions have no tick, and each shows its protocol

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
                text = "New" if row.wanted else ""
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
                new = row.wanted - len(saved)
                row.duplicate_combo.setToolTip(
                    f"{len(saved)} of its {plural(row.wanted, 'session')} already saved (same folder, name, "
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
        """Saved sessions in the import folder that no session of the inventory matches (ticked or not): listed
        unticked, to delete only if ticked."""
        keep = {saved.id for row in self.rows for saved in row.existing if saved is not None}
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
                "in this inventory (or are in another folder or connect differently now). Tick any to delete them "
                "when importing; unticked ones stay as they are.")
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
        """Every session of these hosts imported, or none."""
        self.change([["tick_hosts", [row.host.name for row in rows], bool(included)]])

    def on_item_changed(self, item):
        if item.column() == self.NAME:
            self.set_included([self.rows[item.row()]], item.checkState() != Qt.Unchecked)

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
                             " ".join(placement.folder for placement in row.placements)]).lower()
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
            credential = self.effective(row) or ""
            for copy, on in zip(row.copies, row.flags):
                if on:
                    result.append(ImportChoice(copy, credential, row.duplicate, username=row.host.user))
        return result

    def update_summary(self, *_):
        if not hasattr(self, "summary_label"):
            return
        if self.inventory is None:
            self.summary_label.setText("Pick an inventory file or folder.")
            self.import_button.setEnabled(False)
            return
        added = replaced = skipped = asking = with_credential = 0
        for row in self.rows:
            for saved, on in zip(row.existing, row.flags):
                if not on:
                    continue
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
        not_imported = sum(1 for row in self.rows if not row.wanted)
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
        if not_imported:
            text += f" {not_imported} host{'' if not_imported == 1 else 's'} not imported."
        self.summary_label.setText(text)
        self.import_button.setEnabled(bool(added or replaced or self.stale_ticks))

    def do_import(self):
        choices = self.choices()
        if len(choices) > MAX_SESSIONS:
            QMessageBox.warning(self, TITLE, f"This makes {len(choices)} sessions; NOMAD imports up to "
                                             f"{MAX_SESSIONS} at once. Untick some sessions or folders.")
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
        save_arrangement(self.path, self.arrangement)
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
