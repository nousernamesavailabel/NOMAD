"""The ACLs page's Library: an ACL, prefix list or route map kept there, edited in its own window (or a copy of one
made under a new name), without putting it on a device first."""
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QColor
from PyQt5.QtWidgets import QAbstractItemView, QDialog, QDialogButtonBox, QGridLayout, QHBoxLayout, QLabel, \
    QLineEdit, QListWidget, QListWidgetItem, QPushButton, QSplitter, QTableWidgetItem, QVBoxLayout, QWidget

from ..netmap import acl, aclcheck, routepolicy
from ..netmap.acl import PERMIT, STANDARD, V6, numbered_kind
from .acl_dialogs import RuleDialog, severity_color
from .common import read_only_table, set_hint
from .policy_dialogs import MapEntryDialog, PrefixEntryDialog
from .theme import COLORS, accent_button


def bad_name(name):
    """Why IOS won't take name for a prefix list, route map or named ACL, or ""."""
    if not name:
        return "Give it a name."
    if any(char.isspace() for char in name) or "?" in name:
        return "A name can't have spaces or a question mark."
    return ""


class LibraryItemDialog(QDialog):
    """What the library editors share: the names, the entries (numbers kept, typed in, or free ones between), the
    checks. item is what the library entry keeps; device is the whole entry read (what the item names comes with it).
    Duplicating opens this on a copy, with a new name."""
    columns = []
    noun = "entry"
    nouns = "entries"
    list_name = "entries"

    def __init__(self, parent, item, library_name, device=None, taken_names=(), choices=(), copying=False):
        super().__init__(parent)
        self.device = device if device is not None else acl.DeviceAcls()
        self.choices = choices
        self.taken = set(taken_names)  # Other library entries' names
        self.copying = copying
        self.old_name = item.name
        # Each keeps the number it's saved with (wanted, so a moved one gets a free number between)
        self.item = item.copy(**{self.list_name: [entry.copy(seq=0, hits=None, want_seq=entry.want_seq or entry.seq)
                                                  for entry in self.entries_of(item)]})
        self.setWindowTitle(("Duplicate " if copying else "Edit ") + f"{item.title} - Library")
        self.resize(860, 600)
        layout = QVBoxLayout(self)
        grid = QGridLayout()
        self.name_input = QLineEdit(item.name)
        self.name_input.setToolTip("Its name on a device")
        grid.addWidget(QLabel("Name:"), 0, 0)
        grid.addWidget(self.name_input, 0, 1)
        grid.addWidget(QLabel(self.kind_text()), 0, 2)
        self.library_input = QLineEdit(library_name)
        self.library_input.setToolTip("What the Library calls it")
        grid.addWidget(QLabel("Name in the library:"), 1, 0)
        grid.addWidget(self.library_input, 1, 1, 1, 2)
        self.make_extra(grid, 2)
        grid.setColumnStretch(1, 1)
        layout.addLayout(grid)
        split = QSplitter(Qt.Vertical)
        upper = QWidget()
        upper_layout = QVBoxLayout(upper)
        upper_layout.setContentsMargins(0, 0, 0, 0)
        self.table = read_only_table(self.columns)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.itemDoubleClicked.connect(self.edit_entry)
        self.table.itemSelectionChanged.connect(self.update_buttons)
        upper_layout.addWidget(self.table, 1)
        row = QHBoxLayout()
        self.add_button = accent_button(f"Add {self.noun.title()}...")
        self.add_button.clicked.connect(self.add_entry)
        row.addWidget(self.add_button)
        self.edit_button = QPushButton("Edit...")
        self.edit_button.clicked.connect(self.edit_entry)
        row.addWidget(self.edit_button)
        self.duplicate_button = QPushButton("Duplicate")
        self.duplicate_button.clicked.connect(self.duplicate_entries)
        row.addWidget(self.duplicate_button)
        self.remove_button = QPushButton("Delete")
        self.remove_button.clicked.connect(self.delete_entries)
        row.addWidget(self.remove_button)
        self.up_button = QPushButton("Move Up")
        self.up_button.clicked.connect(self.move_up)
        row.addWidget(self.up_button)
        self.down_button = QPushButton("Move Down")
        self.down_button.clicked.connect(self.move_down)
        row.addWidget(self.down_button)
        row.addStretch(1)
        upper_layout.addLayout(row)
        split.addWidget(upper)
        self.findings_list = QListWidget()
        self.findings_list.setWordWrap(True)
        self.findings_list.itemClicked.connect(self.on_finding_clicked)
        split.addWidget(self.findings_list)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 1)
        layout.addWidget(split, 1)
        self.problem_label = QLabel()
        self.problem_label.setWordWrap(True)
        layout.addWidget(self.problem_label)
        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.buttons.button(QDialogButtonBox.Ok).setText("Save Copy" if copying else "Save")
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)
        self.name_input.textChanged.connect(self.on_name_changed)
        self.library_input.textChanged.connect(self.check)
        self.fill()

    # ----------------------------------------------------------------- For each kind to fill in

    def kind_text(self):
        return ""

    def make_extra(self, grid, row):
        pass

    def with_extra(self, item):
        """item with what's typed in the extra fields."""
        return item

    def plan(self, item):
        """item numbered as it's saved (None: not enough numbers free)."""
        return None

    def findings(self, item):
        return []

    def cells(self, entry):
        return []

    def entry_dialog(self, entry=None, number=""):
        """(the entry as filled in, the number typed: None when left as it was, "" for a free one), or (None, None)
        when cancelled."""
        return None, None

    def name_problem(self, name):
        return bad_name(name)

    def add_place(self, entry):
        """Where a new entry goes when none is selected."""
        return len(self.entries)

    # ----------------------------------------------------------------- What it holds

    @classmethod
    def entries_of(cls, item):
        return getattr(item, cls.list_name)

    @property
    def entries(self):
        return self.entries_of(self.item)

    @entries.setter
    def entries(self, value):
        setattr(self.item, self.list_name, value)

    def typed(self):
        """The item with the name and extra fields typed (its entries not numbered yet)."""
        return self.with_extra(self.item.copy(name=self.name_input.text().strip()))

    def numbered(self):
        """The item as it will be saved, each entry numbered (unnumbered when there aren't enough numbers)."""
        item = self.typed()
        return self.plan(item) or item

    def library_name(self):
        return self.library_input.text().strip()

    def problem(self):
        problem = self.name_problem(self.name_input.text().strip())
        if problem:
            return problem
        library = self.library_name()
        if not library:
            return "Give it a name in the library."
        if library in self.taken:
            return f"The library has {library} already."
        if self.plan(self.typed()) is None:
            return "There aren't enough sequence numbers free."
        return ""

    def check(self, *_):
        problem = self.problem()
        set_hint(self.problem_label, problem, "error" if problem else "info")
        self.buttons.button(QDialogButtonBox.Ok).setEnabled(not problem)

    def on_name_changed(self, text):
        if self.library_input.text().strip() == self.old_name:  # Named alike: keep them alike
            self.library_input.setText(text.strip())
        self.old_name = text.strip()
        self.check()

    # ----------------------------------------------------------------- The table

    def fill(self, focus=None):
        selected = self.selected_rows() if focus is None else focus
        item = self.numbered()
        findings = self.findings(item)
        flagged = {}
        for finding in findings:
            if finding.index >= 0 and finding.index not in flagged:
                flagged[finding.index] = finding
        table = self.table
        table.setRowCount(len(self.entries))
        for row, entry in enumerate(self.entries_of(item)):
            for column, text in enumerate([str(entry.seq) if entry.seq else ""] + self.cells(entry)):
                cell = QTableWidgetItem(text)
                cell.setToolTip(text)
                if column == 0:
                    cell.setToolTip("A number typed in." if self.entries[row].want_seq else
                                    f"A free number between the {self.nouns} around it.")
                if column == 1:
                    cell.setForeground(QColor(COLORS["success"] if entry.action == PERMIT else COLORS["error"]))
                table.setItem(row, column, cell)
            finding = flagged.get(row)
            if finding is not None:
                table.item(row, 0).setToolTip(finding.text)
                table.item(row, 0).setBackground(severity_color(finding.severity).darker(250))
        table.resizeColumnsToContents()
        self.select_rows(selected)
        self.findings_list.clear()
        for finding in findings:
            line = QListWidgetItem(finding.text)
            line.setForeground(severity_color(finding.severity))
            line.setData(Qt.UserRole, finding.index)
            self.findings_list.addItem(line)
        if not findings:
            line = QListWidgetItem("Nothing found.")
            line.setForeground(QColor(COLORS["muted"]))
            self.findings_list.addItem(line)
        self.update_buttons()
        self.check()

    def selected_rows(self):
        return sorted({index.row() for index in self.table.selectedIndexes()})

    def select_rows(self, rows):
        table = self.table
        table.clearSelection()
        mode = table.selectionMode()
        table.setSelectionMode(QAbstractItemView.MultiSelection)
        for row in rows:
            if 0 <= row < table.rowCount():
                table.selectRow(row)
        table.setSelectionMode(mode)

    def update_buttons(self):
        rows = self.selected_rows()
        for button in (self.edit_button, self.duplicate_button, self.remove_button):
            button.setEnabled(bool(rows))
        self.up_button.setEnabled(bool(rows) and rows[0] > 0)
        self.down_button.setEnabled(bool(rows) and rows[-1] < len(self.entries) - 1)

    def on_finding_clicked(self, line):
        index = line.data(Qt.UserRole)
        if index is not None and index >= 0:
            self.select_rows([index])

    def planned_numbers(self):
        return [entry.seq for entry in self.entries_of(self.numbered())]

    # ----------------------------------------------------------------- Entries

    def set_number(self, row, number):
        """Give the entry on row number (None: a free one), moving it to its place by that number: its new row."""
        entries = self.entries
        entry = entries[row]
        if number is None:
            entry.want_seq = 0
            return row
        for other_row, other in enumerate(entries):
            if other_row != row and other.want_seq == number:
                set_hint(self.problem_label, f"Line {other_row + 1} has number {number} already: give that one "
                                             "another first.", "error")
                return row
        planned = self.planned_numbers()
        others = [other_row for other_row in range(len(entries)) if other_row != row]
        at = next((place for place, other_row in enumerate(others)
                   if (entries[other_row].want_seq or planned[other_row]) > number), len(others))
        entries.insert(at, entries.pop(row))
        entry.want_seq = number
        return at

    def add_entry(self):
        entry, number = self.entry_dialog()
        if entry is None:
            return
        entry.seq, entry.hits, entry.want_seq = 0, None, 0
        rows = self.selected_rows()
        at = rows[-1] + 1 if rows else self.add_place(entry)
        self.entries.insert(at, entry)
        if number:
            at = self.set_number(at, int(number))
        self.fill([at])

    def edit_entry(self, *_):
        rows = self.selected_rows()
        if not rows:
            return
        row = rows[0]
        old = self.entries[row]
        entry, number = self.entry_dialog(old, self.planned_numbers()[row] or "")
        if entry is None:
            return
        self.entries[row] = entry
        if number is not None:
            row = self.set_number(row, int(number) if number else None)
        self.fill([row])

    def duplicate_entries(self):
        rows = self.selected_rows()
        if not rows:
            return
        copies = [self.entries[row].copy(seq=0, hits=None, want_seq=0) for row in rows]
        at = rows[-1] + 1
        self.entries[at:at] = copies
        self.fill(list(range(at, at + len(copies))))

    def delete_entries(self):
        rows = self.selected_rows()
        if not rows:
            return
        for row in reversed(rows):
            del self.entries[row]
        self.fill([min(rows[0], len(self.entries) - 1)] if self.entries else [])

    def move_rows(self, rows, target):
        entries = self.entries
        moving = [entries[row] for row in rows]
        for entry in moving:  # A number it wanted would pull it back
            entry.want_seq = 0
        before = sum(1 for row in rows if row < target)
        rest = [entry for row, entry in enumerate(entries) if row not in rows]
        at = max(0, min(len(rest), target - before))
        self.entries = rest[:at] + moving + rest[at:]
        self.fill(list(range(at, at + len(moving))))

    def move_up(self):
        rows = self.selected_rows()
        if rows and rows[0] > 0:
            self.move_rows(rows, rows[0] - 1)

    def move_down(self):
        rows = self.selected_rows()
        if rows and rows[-1] < len(self.entries) - 1:
            self.move_rows(rows, rows[-1] + 2)

    def accept(self):
        problem = self.problem()
        if problem:
            set_hint(self.problem_label, problem, "error")
            return
        self.saved = self.numbered()
        super().accept()

    def saved_config(self):
        """The library text for what was saved (with what it names, from the entry it came from)."""
        return ""

    def saved_item(self):
        """What the library entry keeps ("" for an ACL)."""
        return ""


# ----------------------------------------------------------------- Prefix lists

def library_numbered(plist):
    """plist with each entry at the number it's saved with: a number it wants where that fits, else a free one
    between the entries around it (None when there aren't enough numbers free)."""
    final = routepolicy.prefix_change(None, plist).after
    if final is None or len(final.entries) != len(plist.entries):
        return None
    return final


class LibraryPrefixDialog(LibraryItemDialog):
    columns = ["Seq", "Action", "Prefix", "ge", "le", "Matches"]

    def kind_text(self):
        return "IPv6 prefix list" if self.item.family == V6 else "IPv4 prefix list"

    def make_extra(self, grid, row):
        self.description_input = QLineEdit(self.item.description)
        grid.addWidget(QLabel("Description:"), row, 0)
        grid.addWidget(self.description_input, row, 1, 1, 2)

    def with_extra(self, item):
        item.description = self.description_input.text().strip()
        return item

    def plan(self, item):
        return library_numbered(item)

    def findings(self, item):
        return routepolicy.prefix_findings(item)

    def cells(self, entry):
        return [entry.action, entry.prefix, f"/{entry.ge}" if entry.ge else "", f"/{entry.le}" if entry.le else "",
                entry.explain()]

    def entry_dialog(self, entry=None, number=""):
        dialog = PrefixEntryDialog(self, self.item, entry, self.choices, number)
        if dialog.exec_() != QDialog.Accepted:
            return None, None
        typed = dialog.number_input.text().strip()
        return dialog.entry, (None if typed == str(number) else typed)

    def saved_config(self):
        return routepolicy.library_config(self.saved, None)

    def saved_item(self):
        return f"prefix-list {self.saved.family} {self.saved.name}"


# ----------------------------------------------------------------- Route maps

class LibraryMapDialog(LibraryItemDialog):
    """A route map; the prefix lists and ACLs it matches, kept with it in the library, stay with it."""
    columns = ["Seq", "Action", "Match", "Set", "Continue", "Description"]

    def kind_text(self):
        return "Route map"

    def plan(self, item):
        final = routepolicy.map_change(None, item).after
        if final is None or len(final.entries) != len(item.entries):
            return None
        return final

    def findings(self, item):
        return routepolicy.map_findings(item, self.device)

    def cells(self, entry):
        return [entry.action, "; ".join(entry.matches) or "(everything)", "; ".join(entry.sets), entry.cont or "",
                entry.description.replace("\n", " | ")]

    def entry_dialog(self, entry=None, number=""):
        numbers = self.planned_numbers()
        row = next((index for index, item in enumerate(self.entries) if item is entry), len(self.entries))
        later = [seq for seq in numbers[row + 1:] if seq]
        dialog = MapEntryDialog(self, self.item, entry, self.device, number, later)
        if dialog.exec_() != QDialog.Accepted:
            return None, None
        typed = dialog.number_input.text().strip()
        return dialog.entry, (None if typed == str(number) else typed)

    def saved_config(self):
        return routepolicy.library_config(self.saved, self.device)

    def saved_item(self):
        return f"route-map {self.saved.name}"


# ----------------------------------------------------------------- ACLs

class LibraryAclDialog(LibraryItemDialog):
    """An ACL; the object groups and time ranges it names, kept with it in the library, stay with it."""
    columns = ["Seq", "Action", "Protocol", "Source", "Src Ports", "Destination", "Dst Ports", "Options", "Remark"]
    noun = "rule"
    nouns = "rules"
    list_name = "rules"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for column in (2, 4, 5, 6):
            self.table.setColumnHidden(column, self.item.kind == STANDARD)

    def kind_text(self):
        if self.item.family == V6:
            return "IPv6 ACL"
        return f"IPv4 {self.item.kind} ACL"

    def name_problem(self, name):
        problem = bad_name(name)
        if problem or not name.isdigit():
            return problem
        if self.item.family == V6:
            return "An IPv6 ACL needs a name, not a number."
        kind = numbered_kind(name)
        if not kind:
            return "IPv4 ACL numbers are 1-99 and 1300-1999 (standard), 100-199 and 2000-2699 (extended)."
        if kind != self.item.kind:
            return f"{name} is a {kind} ACL's number."
        return ""

    def plan(self, item):
        final = acl.acl_change(None, item).after
        if final is None or len(final.rules) != len(item.rules):
            return None
        return final

    def findings(self, item):
        return aclcheck.findings(item, self.device.groups, self.device.ranges)

    def cells(self, rule):
        return [rule.action, rule.service_group and f"object-group {rule.service_group}" or rule.protocol,
                rule.src.short(), rule.src_ports.text(rule.protocol, names=True), rule.dst.short(),
                rule.dst_ports.text(rule.protocol, names=True), rule.options_text(), rule.remark.replace("\n", " | ")]

    def add_place(self, rule):
        # Above a last rule that takes everything (deny ip any any), not after it where it'd never match
        rules = self.entries
        if rules and aclcheck.covers(rules[-1], rule, self.item.family, self.item.kind, self.device.groups):
            return len(rules) - 1
        return len(rules)

    def entry_dialog(self, entry=None, number=""):
        dialog = RuleDialog(self, self.item, entry, self.device.groups, self.device.ranges, self.choices,
                            number=number)
        if dialog.exec_() != QDialog.Accepted:
            return None, None
        typed = dialog.number_input.text().strip()
        return dialog.rule, (None if typed == str(number) else typed)

    def saved_config(self):
        groups, ranges = acl.needed(self.saved, self.device)
        return acl.library_config(self.saved, groups, ranges)


def library_dialog(entry):
    """The dialog class for what a library entry keeps (None when it keeps nothing it can open)."""
    found = entry.main() if entry is not None else None
    if isinstance(found, routepolicy.PrefixList):
        return LibraryPrefixDialog, found
    if isinstance(found, routepolicy.RouteMap):
        return LibraryMapDialog, found
    if isinstance(found, acl.Acl):
        return LibraryAclDialog, found
    return None, None

