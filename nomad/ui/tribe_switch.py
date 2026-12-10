"""Switching between this computer's tribes: one is in use at a time (its IPAM networks, maps and config archive);
the others' copies stay on this computer, changes waiting to be sent included, for when they're switched back to.
Shown as Tools > Switch Tribe, the tribe button in the status line, and Switch Tribe in the Network Map's Tribe menu.
"""
import logging

from PyQt5.QtCore import QObject
from PyQt5.QtWidgets import QActionGroup, QMenu, QToolButton

from ..ipam.client import ADMIN, admin_key, current_key, is_tribe_server, saved_tribes, switch_tribe

log = logging.getLogger(__name__)


def tribe_choices(window):
    """[(server ID, label)] of the tribes this computer can use: the tribe server's own first (on the tribe server,
    as administrator), then the saved ones."""
    choices = []
    if getattr(window, "admin", False) is True and is_tribe_server():
        own = admin_key()
        if own is not None:
            choices.append((own.server_id, "This computer's tribe server"))
    for tribe in saved_tribes():
        if not any(server_id == tribe.key.server_id for server_id, _ in choices):
            choices.append((tribe.key.server_id, tribe.label))
    return choices


def active_label(window):
    """(server ID, label) of the tribe in use, or ("", "") for none."""
    key = current_key(getattr(window, "admin", False) is True)
    if key is None:
        return "", ""
    if key.role == ADMIN:
        return key.server_id, "This computer's tribe server"
    label = next((tribe.label for tribe in saved_tribes() if tribe.key.server_id == key.server_id), "")
    return key.server_id, label or ", ".join(key.hosts)


class SwitchMenu(QObject):
    """Keeps a menu filled with the tribes to switch between (the one in use checked), and Tribe Management, each
    time it's shown. Keep a Python reference to it (it's parented to the menu)."""

    def __init__(self, menu, window):
        super().__init__(menu)
        self.menu, self.window = menu, window
        menu.aboutToShow.connect(self.fill)
        menu.triggered.connect(self.chosen)

    def fill(self):
        menu = self.menu
        menu.clear()
        choices = tribe_choices(self.window)
        active, _ = active_label(self.window)
        group = QActionGroup(menu)
        for server_id, label in choices:
            action = menu.addAction(label.replace("&", "&&"))
            action.setCheckable(True)
            action.setChecked(server_id == active)
            action.setActionGroup(group)
            action.setData(server_id)
        if not choices:
            menu.addAction("Not in a tribe").setEnabled(False)
        manage = getattr(self.window, "show_tribe_management", None)
        if manage is not None:
            menu.addSeparator()
            menu.addAction("Tribe Management...", manage)

    def chosen(self, action):
        server_id = action.data()
        if isinstance(server_id, str) and server_id and hasattr(self.window, "tribe_key_changed"):
            switch_to(self.window, server_id)


def switch_to(window, server_id):
    """Use the tribe server_id (one of tribe_choices): the pages start again with its data. Returns whether it
    switched."""
    active, _ = active_label(window)
    if server_id == active:
        return False
    unsent = unsent_changes(window)
    if not switch_tribe(server_id):
        return False
    log.info("Switched to the tribe %s", server_id)
    window.tribe_key_changed()
    _, label = active_label(window)
    note = (f" The {unsent} change{'' if unsent == 1 else 's'} not yet sent to the tribe switched from "
            f"{'is' if unsent == 1 else 'are'} kept, and sent when it's switched back to." if unsent else "")
    window.show_status(f"Now using the tribe {label}: its networks, maps and configs.{note}", "success", 15000)
    return True


def unsent_changes(window):
    count = 0
    for page in (getattr(window, "ipam_tab", None), getattr(window, "netmap_tab", None)):
        try:
            count += page.unsent_tribe_changes() if page is not None else 0
        except Exception:  # A page not opened yet
            log.debug("Couldn't count a page's unsent tribe changes", exc_info=True)
    return count


class TribeButton(QToolButton):
    """For the status line: the tribe in use, with the others to switch to. Shown once this computer is in more than
    one tribe."""

    def __init__(self, window, parent=None):
        super().__init__(parent)
        self.window = window
        self.setAutoRaise(True)
        self.setPopupMode(QToolButton.InstantPopup)
        self.setToolTip("The tribe in use: its IPAM networks, maps and config archive. Click to switch to another "
                        "of this computer's tribes.")
        self.switch_menu = QMenu(self)
        self.switcher = SwitchMenu(self.switch_menu, window)
        self.setMenu(self.switch_menu)
        self.refresh()

    def refresh(self):
        try:
            choices = tribe_choices(self.window)
            _, label = active_label(self.window)
        except Exception:  # Never let the status line stop the window opening
            log.exception("Couldn't tell which tribe is in use")
            choices, label = [], ""
        self.setText(f"Tribe: {label}" if label else "Tribe: none in use")
        self.setVisible(len(choices) > 1)
