"""Send to All: a bar under the terminal sessions that sends a command to many sessions at once, and can mirror
typing to them (like SecureCRT's Send Commands to All Sessions and MobaXterm's MultiExec)."""
from PyQt5.QtCore import QEvent, Qt, QTimer, pyqtSignal
from PyQt5.QtWidgets import QCheckBox, QComboBox, QFrame, QHBoxLayout, QLabel, QLineEdit, QMenu, QPushButton, \
    QToolButton

from .terminal_view import CONNECTED
from .theme import COLORS

SCOPES = [("screen", "Sessions on screen"), ("all", "All connected sessions"), ("window", "This window's sessions")]
HISTORY_LIMIT = 100
ERASE_LINE = "\x15"  # Ctrl+U: clears the line typed so far (Cisco IOS, NX-OS, Junos, PAN-OS, Linux shells)
# After ? or Tab, the line the device shows is read back into the box once its output stops for READ_BACK_QUIET_MS
READ_BACK_POLL_MS = 50
READ_BACK_QUIET_MS = 250
READ_BACK_LIMIT_MS = 2000
# The Keys menu: keys that can't be typed into the command box as themselves
KEYS = [("Ctrl+C (interrupt)", "\x03"), ("Ctrl+Z (end configuration mode)", "\x1a"),
        ("Ctrl+Shift+6 (Cisco abort: stops ping and traceroute)", "\x1e"), ("Ctrl+D", "\x04"),
        ("Tab (complete)", "\t"), ("Space (next page at --More--)", " "), ("q (quit a pager)", "q"),
        ("Esc", "\x1b"), ("Enter", "\r")]


class CommandInput(QLineEdit):
    """The command box, with the commands sent before on Up and Down. Ctrl+C (unless text is selected, which it
    copies), Ctrl+Z (when the box is empty) and Ctrl+Shift+6 go to the sessions as keys. ? and Tab at the end of
    the line go to the sessions with the line (asked), for the device's help and completion."""
    keys = pyqtSignal(str)
    asked = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.history = []
        self.position = 0

    def remember(self, text):
        if text and (not self.history or self.history[-1] != text):
            self.history = (self.history + [text])[-HISTORY_LIMIT:]
        self.position = len(self.history)

    def event(self, event):
        # Ctrl+C and Ctrl+Z are also shortcuts (copy, undo); take them first when they're meant for the sessions
        if event.type() == QEvent.ShortcutOverride and self.session_key(event):
            event.accept()
            return True
        # Tab would move the focus on before keyPressEvent sees it
        if event.type() == QEvent.KeyPress and event.key() == Qt.Key_Tab and \
                not event.modifiers() & (Qt.ControlModifier | Qt.AltModifier | Qt.ShiftModifier):
            if self.at_end():
                self.asked.emit("\t")
            return True
        return super().event(event)

    def at_end(self):
        return self.cursorPosition() == len(self.text()) and not self.hasSelectedText()

    def session_key(self, event):
        """The control character a key press sends to the sessions, or "" if it's for the box."""
        modifiers = event.modifiers() & (Qt.ControlModifier | Qt.ShiftModifier | Qt.AltModifier)
        if modifiers == Qt.ControlModifier and event.key() == Qt.Key_C and not self.hasSelectedText():
            return "\x03"
        if modifiers == Qt.ControlModifier and event.key() == Qt.Key_Z and not self.text():
            return "\x1a"
        if modifiers & Qt.ControlModifier and event.key() in (Qt.Key_6, Qt.Key_AsciiCircum):
            return "\x1e"
        return ""

    def keyPressEvent(self, event):
        key = self.session_key(event)
        if key:
            self.keys.emit(key)
            return
        if event.text() == "?" and self.at_end():  # Elsewhere in the line it's typed in the box
            self.asked.emit("?")
            return
        if event.key() in (Qt.Key_Up, Qt.Key_Down) and self.history:
            step = -1 if event.key() == Qt.Key_Up else 1
            self.position = max(0, min(len(self.history), self.position + step))
            self.setText(self.history[self.position] if self.position < len(self.history) else "")
            return
        super().keyPressEvent(event)


class SendBar(QFrame):
    """Under a window's sessions. Where to send is shared by every window's bar (it's the page's), as is Type in
    All, so the bars always agree."""

    def __init__(self, page, tabs):
        super().__init__()
        self.page = page
        self.tabs = tabs
        self.setObjectName("sendBar")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(6, 4, 6, 4)
        layout.addWidget(QLabel("Send to:"))
        self.scope_combo = QComboBox()
        for key, label in SCOPES:
            self.scope_combo.addItem(label, key)
        self.scope_combo.setToolTip("Which sessions get the command (sessions left out from their tab's menu and "
                                    "disconnected ones never do)")
        layout.addWidget(self.scope_combo)
        self.command_input = CommandInput()
        self.command_input.setPlaceholderText("Command to send (Enter sends it, with each session's Enter; ? and Tab "
                                              "ask the devices; Up/Down for earlier ones; Ctrl+C interrupts all)")
        layout.addWidget(self.command_input, 1)
        self.send_button = QPushButton("Send")
        layout.addWidget(self.send_button)
        keys_button = QToolButton()
        keys_button.setText("Keys")
        keys_button.setPopupMode(QToolButton.InstantPopup)
        keys_button.setToolTip("Send a key to all of them, such as Ctrl+C or Space at --More--")
        keys_menu = QMenu(keys_button)
        for label, text in KEYS:
            keys_menu.addAction(label, lambda text=text, label=label: self.send_keys(text, label.split(" (")[0]))
        keys_button.setMenu(keys_menu)
        layout.addWidget(keys_button)
        self.mirror_box = QCheckBox("Type in all")
        self.mirror_box.setToolTip("While ticked, what you type in any of these sessions goes to all of them")
        layout.addWidget(self.mirror_box)
        self.status_label = QLabel()
        layout.addWidget(self.status_label)
        close_button = QToolButton()
        close_button.setText("×")
        close_button.setAutoRaise(True)
        close_button.setToolTip("Close Send to All (also stops Type in All)")
        layout.addWidget(close_button)

        # What the sessions hold on their command line after ? or Tab (None: nothing). The next send clears it
        # first, so the box is always the whole line
        self.on_devices = None
        self.read_back = None  # While reading the line back after ? or Tab: what's needed to (see ask)
        self.read_back_timer = QTimer(self)
        self.read_back_timer.setInterval(READ_BACK_POLL_MS)
        self.read_back_timer.timeout.connect(self.poll_read_back)

        self.command_input.returnPressed.connect(self.send)
        self.command_input.asked.connect(self.ask)
        self.command_input.keys.connect(lambda text: self.send_keys(text, {"\x03": "Ctrl+C", "\x1a": "Ctrl+Z"}
                                                                    .get(text, "Ctrl+Shift+6")))
        self.send_button.clicked.connect(self.send)
        self.scope_combo.activated.connect(lambda _: self.page.set_broadcast(scope=self.scope_combo.currentData()))
        self.mirror_box.clicked.connect(lambda checked: self.page.set_broadcast(mirror=checked))
        close_button.clicked.connect(lambda: self.tabs.show_send_bar(False))
        self.setVisible(False)  # Filled in by refresh() when shown

    def targets(self):
        return self.page.broadcast_targets(self.page.broadcast_scope, self.tabs)

    def line_start(self):
        """Ctrl+U when the sessions still hold a line from ? or Tab, so what's sent next replaces it."""
        return ERASE_LINE if self.on_devices is not None else ""

    def send(self):
        text = self.command_input.text()
        self.stop_read_back()
        count = self.page.send_to_all(self.line_start() + text, self.page.broadcast_scope, self.tabs)
        self.on_devices = None
        self.command_input.remember(text)
        self.command_input.clear()
        self.refresh(f"Sent to {count} session{'' if count == 1 else 's'}." if count else
                     "No connected sessions to send to.")

    def send_keys(self, text, label):
        count = self.page.send_keys_to_all(text, self.page.broadcast_scope, self.tabs)
        if text in ("\x03", "\x1a", "\r"):  # Ctrl+C, Ctrl+Z and Enter end the line the sessions held
            self.stop_read_back()
            self.on_devices = None
        self.refresh(f"Sent {label} to {count} session{'' if count == 1 else 's'}." if count else
                     "No connected sessions to send to.")
        self.command_input.setFocus()

    # ----------------------------------------------------------------- ? and Tab

    def reference_view(self, targets):
        """The session whose line is read back after ? or Tab: the one in front in this window, if it's sent to."""
        current = self.tabs.currentWidget()
        return current if current in targets else targets[0]

    def ask(self, key):
        """? (help) or Tab (complete): send the line so far and the key, without Enter, so each device answers as
        if it had been typed there. Then read the line the device shows back into the box: the completed word
        after Tab, the same line after Cisco's help, or the line with ? in it on a device where ? is just a
        character (a Linux shell)."""
        text = self.command_input.text()
        targets = self.targets()
        if not targets:
            self.refresh("No connected sessions to send to.")
            return
        reference = self.reference_view(targets)
        if self.read_back is not None and self.read_back["view"] is reference:
            prompt = self.read_back["prompt"]  # Asked again before the last answer was read: same prompt
        else:
            line, column = reference.cursor_line_text()
            prompt = line[:column]
            if self.on_devices and prompt.endswith(self.on_devices):
                prompt = prompt[:-len(self.on_devices)]
        self.stop_read_back()
        start = self.line_start()
        count = sum(bool(view.send_text(start + text + key)) for view in targets)
        if not count:
            self.refresh("No connected sessions to send to.")
            return
        self.on_devices = text
        self.read_back = {"view": reference, "prompt": prompt, "sent": text, "key": key,
                          "last": reference.cursor_line_text(), "changed": False, "quiet": 0, "elapsed": 0}
        self.read_back_timer.start()
        what = "help (?)" if key == "?" else "completion (Tab)"
        self.refresh(f"Asked {count} session{'' if count == 1 else 's'} for {what}.")

    def stop_read_back(self):
        self.read_back_timer.stop()
        self.read_back = None

    def poll_read_back(self):
        state = self.read_back
        if state is None:
            self.read_back_timer.stop()
            return
        view = state["view"]
        try:
            now = view.cursor_line_text() if view.state == CONNECTED else None
        except RuntimeError:  # Its tab was closed
            now = None
        if now is None:
            self.stop_read_back()
            return
        state["elapsed"] += READ_BACK_POLL_MS
        if now != state["last"]:
            state["last"], state["changed"], state["quiet"] = now, True, 0
        else:
            state["quiet"] += READ_BACK_POLL_MS
        if (state["changed"] and state["quiet"] >= READ_BACK_QUIET_MS) or state["elapsed"] >= READ_BACK_LIMIT_MS:
            self.finish_read_back()

    def finish_read_back(self):
        """Put the device's line into the box, unless it's been typed in since or the line can't be told apart
        from the prompt (a --More-- in long help, a line that wrapped). Then the box keeps what was typed, and the
        next send still clears the device's line first."""
        state = self.read_back
        self.stop_read_back()
        if state is None or self.command_input.text() != state["sent"]:
            return
        line, column = state["last"]
        prompt, sent = state["prompt"], state["sent"]
        if not line.startswith(prompt) or column < len(prompt):
            return
        shown = line[len(prompt):column]
        # Tab only changes the last word; help shows the line again as it was (or with the ?, if it's a character)
        kept = sent if state["key"] == "?" else sent[:len(sent) - len(sent.split(" ")[-1])]
        if shown.startswith(kept):
            self.command_input.setText(shown)
            self.on_devices = shown

    def refresh(self, message=""):
        """Match the page's settings, and say how many sessions a command would reach."""
        index = self.scope_combo.findData(self.page.broadcast_scope)
        self.scope_combo.setCurrentIndex(max(0, index))
        self.mirror_box.setChecked(self.page.mirror_typing)
        count = len(self.targets())
        if not message:
            message = f"{count} session{'' if count == 1 else 's'}"
            if self.page.mirror_typing:
                message = f"Typing goes to {message}"
        self.status_label.setText(message)
        warning = self.page.mirror_typing
        self.setStyleSheet(f"#sendBar {{ background: {COLORS['warning_background']}; "
                           f"border-top: 2px solid {COLORS['warning']}; }}" if warning else
                           f"#sendBar {{ border-top: 1px solid {COLORS['border']}; }}")
        self.status_label.setStyleSheet(f"color: {COLORS['warning'] if warning else COLORS['muted']};")

    def focus(self):
        self.refresh()
        self.command_input.setFocus()
