"""Choices in a menu that can run to hundreds (the Network Map's Highlight VLAN, VRF and Subnet, Spanning Tree): a few
stay plain menu items; more become a search box over a list that scrolls, so none is ever left out."""

from PyQt5.QtCore import QEvent, Qt, QTimer
from PyQt5.QtGui import QFont
from PyQt5.QtWidgets import QAbstractItemView, QAction, QApplication, QLineEdit, QListWidget, QListWidgetItem, \
    QVBoxLayout, QWidget, QWidgetAction

PLAIN_ITEMS = 30  # Up to this many choices stay plain menu items; more get the search box and the scrolling list
ROWS_SHOWN = 18  # The list is this many rows tall, then scrolls
MAX_WIDTH = 480  # And no wider than this (a long name is cut short; its tooltip has it whole)


class ChoiceAction(QAction):
    """One plain menu item: calls on_pick(value) when chosen (a method, not a lambda, on its signal)."""

    def __init__(self, text, value, on_pick, menu):
        super().__init__(text, menu)
        self.value = value
        self.on_pick = on_pick
        self.triggered.connect(self.pick)

    def pick(self, _checked=False):
        self.on_pick(self.value)


class MenuList(QWidget):
    """A search box over a scrolling list, inside a menu. Clicking a choice (or Enter on it) closes the menus and
    calls on_pick(value). Down from the search box goes into the list; typing filters it."""

    def __init__(self, choices, on_pick, noun="choices"):
        super().__init__()
        self.on_pick = on_pick
        self.values = []
        self.done = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 4, 6, 4)
        layout.setSpacing(4)
        self.search = QLineEdit()
        self.search.setPlaceholderText(f"Search {len(choices)} {noun}")
        self.search.setClearButtonEnabled(True)
        self.list = QListWidget()
        self.list.setUniformItemSizes(True)
        self.list.setMouseTracking(True)
        self.list.setSelectionMode(QAbstractItemView.SingleSelection)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list.setTextElideMode(Qt.ElideRight)
        ticked = None
        for text, value, checked in choices:
            item = QListWidgetItem(text)
            item.setData(Qt.UserRole, len(self.values))
            item.setToolTip(text)
            self.values.append(value)
            if checked:
                font = QFont(item.font())
                font.setBold(True)
                item.setFont(font)
                ticked = item
            self.list.addItem(item)
        row = self.list.sizeHintForRow(0) if self.list.count() else 0
        row = row if row > 0 else self.fontMetrics().height() + 4
        frame = 2 * self.list.frameWidth()
        self.list.setFixedHeight(row * max(1, min(self.list.count(), ROWS_SHOWN)) + frame)
        width = self.list.sizeHintForColumn(0) + self.list.verticalScrollBar().sizeHint().width() + frame + 8
        self.list.setFixedWidth(max(220, min(width, MAX_WIDTH)))
        if ticked is not None:
            self.list.setCurrentItem(ticked)
        elif self.list.count():
            self.list.setCurrentRow(0)
        layout.addWidget(self.search)
        layout.addWidget(self.list)

        self.search.textChanged.connect(self.on_search)
        self.search.returnPressed.connect(self.pick_current)
        self.search.installEventFilter(self)
        self.list.itemClicked.connect(self.pick_item)
        self.list.itemActivated.connect(self.pick_item)
        self.list.itemEntered.connect(self.list.setCurrentItem)

    def focus_search(self):
        """The menu is showing: into the search box, with the ticked choice in sight."""
        QTimer.singleShot(0, self.search.setFocus)
        current = self.list.currentItem()
        if current is not None:
            self.list.scrollToItem(current, QAbstractItemView.PositionAtCenter)

    def visible_items(self):
        return [self.list.item(row) for row in range(self.list.count()) if not self.list.item(row).isHidden()]

    def on_search(self, text):
        words = text.lower().split()
        for row in range(self.list.count()):
            item = self.list.item(row)
            item.setHidden(not all(word in item.text().lower() for word in words))
        shown = self.visible_items()
        current = self.list.currentItem()
        if shown and (current is None or current.isHidden()):
            self.list.setCurrentItem(shown[0])
        if shown:
            self.list.scrollToItem(self.list.currentItem())

    def eventFilter(self, watched, event):
        if watched is self.search and event.type() == QEvent.KeyPress \
                and event.key() in (Qt.Key_Down, Qt.Key_Up, Qt.Key_PageDown, Qt.Key_PageUp):
            self.list.setFocus()
            QApplication.sendEvent(self.list, event)  # The key moves through the list, as typed there
            return True
        return super().eventFilter(watched, event)

    def pick_current(self):
        current = self.list.currentItem()
        if current is None or current.isHidden():
            shown = self.visible_items()
            current = shown[0] if shown else None
        if current is not None:
            self.pick_item(current)

    def pick_item(self, item):
        if self.done or item is None or item.isHidden():
            return
        self.done = True
        value = self.values[item.data(Qt.UserRole)]
        for _ in range(20):  # Close the menu this is in, and the menus that one is in
            popup = QApplication.activePopupWidget()
            if popup is None:
                break
            popup.close()
        self.on_pick(value)


def add_choices(menu, choices, on_pick, actions=None, noun="choices"):
    """Put choices ([(text, value, ticked)], ticked None for not tickable) at the end of menu: plain items while there
    are PLAIN_ITEMS or fewer, else a MenuList. on_pick(value) is called with the one chosen. With actions (a right-click
    menu's {action: what to do} for after exec_), plain items go in it rather than calling on_pick themselves."""
    if len(choices) <= PLAIN_ITEMS:
        for text, value, ticked in choices:
            action = ChoiceAction(text, value, on_pick if actions is None else ignore, menu)
            if ticked is not None:
                action.setCheckable(True)
                action.setChecked(bool(ticked))
            menu.addAction(action)
            if actions is not None:
                actions[action] = ChoicePick(on_pick, value)
        return
    box = MenuList(choices, on_pick, noun)
    action = QWidgetAction(menu)
    action.setDefaultWidget(box)
    action.menu_list = box  # Python keeps it while the menu has it
    menu.addAction(action)
    menu.aboutToShow.connect(box.focus_search)


def ignore(_value):
    """A plain item in a right-click menu: what it does is run from the menu's actions, after exec_."""


class ChoicePick:
    """What a right-click menu's plain choice does, once exec_ has returned it."""

    def __init__(self, on_pick, value):
        self.on_pick, self.value = on_pick, value

    def __call__(self):
        self.on_pick(self.value)


def menu_list_of(menu):
    """The MenuList in menu, or None (tests, and anything that needs to reach the choices)."""
    for action in menu.actions():
        if isinstance(action, QWidgetAction) and isinstance(action.defaultWidget(), MenuList):
            return action.defaultWidget()
    return None
