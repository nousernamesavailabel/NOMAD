"""Help > Setup Guide: an optional walk through what NOMAD remembers for you, one step a page. Set the master password,
save credentials, bring in sessions (PuTTY, SecureCRT, Ansible, a shared sessions file or a NOMAD backup), connect to
the tribe with its key file, and choose the text size and whether NOMAD starts as administrator. Every step can be
skipped, and each one uses the same dialogs as the menus, so what it does is what they do.

It opens by itself once, the first time NOMAD starts with nothing set up (no sessions, credentials, master password
or tribe key, and no window position saved from an earlier run): see offer_setup_guide. Someone who already uses
NOMAD never sees it unless they open it."""
import logging

from PyQt5.QtCore import QRect, QSize, Qt
from PyQt5.QtGui import QColor, QFont, QIcon, QPainter, QPixmap
from PyQt5.QtWidgets import QCheckBox, QComboBox, QDialog, QFormLayout, QFrame, QGridLayout, QHBoxLayout, QLabel, \
    QListWidget, QListWidgetItem, QPushButton, QScrollArea, QStackedWidget, QVBoxLayout, QWidget

from ..system import APP_NAME
from ..terminal.sessions import AUTH_AGENT, AUTH_KEY, read_putty_sessions
from ..terminal.vault import LOCK_CHOICES, MINIMUM_LENGTH, VaultError
from .common import set_hint
from .credential_dialogs import CredentialDialog, CredentialsDialog
from .theme import COLORS, TEXT_SCALES, accent_button
from .vault_dialog import SecurityDialog, password_field, set_master_password

log = logging.getLogger(__name__)

OFFERED_SETTING = "setup/guide_offered"  # Set once it has opened by itself (or NOMAD was found set up already)

WELCOME, PASSWORD, CREDENTIALS, SESSIONS, TRIBE, PREFERENCES, FINISHED = range(7)
STEP_NAMES = {WELCOME: "Welcome", PASSWORD: "Master password", CREDENTIALS: "Saved credentials",
              SESSIONS: "Sessions", TRIBE: "Tribe", PREFERENCES: "Preferences", FINISHED: "All set"}
DONE_MARK, OPEN_MARK = "✓", "○"


def plural(count, word):
    return f"{count} {word}{'' if count == 1 else 's'}"


def is_new_setup(store, tribe_key):
    """Nothing set up yet: no saved sessions (any page's), credentials or master password, and no tribe key."""
    return not store.source_sessions() and not store.credentials.items and not store.vault.enabled \
        and tribe_key is None


def offer_setup_guide(window):
    """At start: open the Setup Guide the first time NOMAD starts with nothing set up. Once asked (or once NOMAD is
    found already set up, as after an update), it never opens by itself again. Returns whether it opened."""
    settings = window.settings
    if settings.value(OFFERED_SETTING, False, bool):
        return False
    used_before = settings.contains("window/geometry")  # Saved when NOMAD closes: this isn't its first start
    settings.setValue(OFFERED_SETTING, True)  # Before it opens: a restart from inside it mustn't bring it back
    if used_before:
        return False
    try:
        new = is_new_setup(window.session_store, window.tribe_key())
    except Exception:  # A tribe key file that can't be read, say: never stop NOMAD starting over the guide
        log.exception("Couldn't check whether NOMAD is set up yet")
        return False
    if not new:
        return False
    log.info("Nothing set up yet: opening the Setup Guide")
    SetupGuide(window).exec_()
    return True


def paragraph(text, muted=False):
    label = QLabel(text)
    label.setWordWrap(True)
    label.setTextFormat(Qt.RichText)
    label.setTextInteractionFlags(Qt.TextBrowserInteraction)
    if muted:
        label.setStyleSheet(f"color: {COLORS['muted']};")
    return label


def mark_icon(mark, color):
    """A step's mark as an icon, so the names line up whichever mark it has."""
    pixmap = QPixmap(32, 32)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.TextAntialiasing)
    font = QFont()
    font.setPixelSize(24)
    font.setBold(True)
    painter.setFont(font)
    painter.setPen(QColor(color))
    painter.drawText(QRect(0, 0, 32, 32), Qt.AlignCenter, mark)
    painter.end()
    return QIcon(pixmap)


def heading(text):
    label = QLabel(text)
    font = label.font()
    font.setBold(True)
    font.setPointSizeF(font.pointSizeF() * 1.3)
    label.setFont(font)
    return label


class SetupGuide(QDialog):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.manager = window.terminal_tab.manager
        self.store = self.manager.store  # Terminal's view: shares the vault, credentials and file with every page
        self.sessions_added = 0
        self.setWindowTitle(f"{APP_NAME} Setup Guide")
        self.setWindowFlags(self.windowFlags() & ~Qt.WindowContextHelpButtonHint)
        self.setMinimumSize(820, 560)

        outer = QVBoxLayout(self)
        body = QHBoxLayout()
        self.step_list = QListWidget()
        self.step_list.setFixedWidth(200)
        self.step_list.setFocusPolicy(Qt.NoFocus)
        self.step_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.step_list.setSpacing(3)
        self.step_list.setIconSize(QSize(16, 16))
        self.marks = {True: mark_icon(DONE_MARK, COLORS["success"]), False: mark_icon(OPEN_MARK, COLORS["muted"]),
                      None: mark_icon("", COLORS["muted"])}  # Blank: Welcome and All set line up with the rest
        for step, name in STEP_NAMES.items():
            item = QListWidgetItem(name)
            item.setData(Qt.UserRole, step)
            self.step_list.addItem(item)
        body.addWidget(self.step_list)
        self.pages = QStackedWidget()
        for build in (self.build_welcome, self.build_password, self.build_credentials, self.build_sessions,
                      self.build_tribe, self.build_preferences, self.build_finished):
            page = QWidget()
            layout = QVBoxLayout(page)
            layout.setContentsMargins(16, 4, 8, 4)
            build(layout)
            layout.addStretch(1)
            scroll = QScrollArea()  # Large text sizes still fit
            scroll.setWidget(page)
            scroll.setWidgetResizable(True)
            scroll.setFrameShape(QFrame.NoFrame)
            scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
            self.pages.addWidget(scroll)
        body.addWidget(self.pages, 1)
        outer.addLayout(body, 1)

        buttons = QHBoxLayout()
        self.later_button = QPushButton("Finish Later")
        self.later_button.setToolTip("Close the guide. Help > Setup Guide opens it again.")
        self.later_button.setAutoDefault(False)
        buttons.addWidget(self.later_button)
        buttons.addStretch(1)
        self.back_button = QPushButton("Back")
        self.back_button.setAutoDefault(False)
        self.next_button = accent_button("Next")
        self.next_button.setDefault(True)
        buttons.addWidget(self.back_button)
        buttons.addWidget(self.next_button)
        outer.addLayout(buttons)

        self.later_button.clicked.connect(self.reject)
        self.back_button.clicked.connect(self.go_back)
        self.next_button.clicked.connect(self.go_next)
        self.step_list.currentRowChanged.connect(self.show_step)
        self.show_step(WELCOME)

    # ----------------------------------------------------------------- Pages

    def build_welcome(self, layout):
        layout.addWidget(heading(f"Welcome to {APP_NAME}"))
        layout.addWidget(paragraph(
            f"This guide sets up the things {APP_NAME} remembers for you, so you can get to work quickly. Every step "
            "is optional. Click <b>Next</b> to skip one, or <b>Finish Later</b> to close the guide."))
        layout.addWidget(paragraph(
            "<ol style='margin-left: -20px;'>"
            "<li><b>Master password</b> protects the passwords you save.</li>"
            "<li><b>Saved credentials</b> are logins, such as your TACACS account, that you pick instead of typing.</li>"
            "<li><b>Sessions</b> come in from PuTTY, SecureCRT, an Ansible inventory, a teammate's shared file or "
            "a backup from another computer.</li>"
            "<li><b>Tribe</b> connects you to your team's shared IP addresses, network maps and config backups.</li>"
            "<li><b>Preferences</b>: text size, and whether to start as administrator.</li></ol>"))
        layout.addWidget(paragraph("You can open this guide again at any time from <b>Help</b> > <b>Setup "
                                   "Guide...</b>", muted=True))

    def build_password(self, layout):
        layout.addWidget(heading("Protect saved passwords"))
        layout.addWidget(paragraph(
            "Saved passwords are always encrypted for your Windows account. A master password adds a second lock, so "
            f"other programs running as you can't read them. {APP_NAME} asks for it once, when a saved password is "
            "first needed."))
        layout.addWidget(paragraph(
            "If you forget it, it can't be recovered. You would have to enter the device passwords again, but your "
            "sessions are kept.", muted=True))
        self.password_form = QWidget()
        form = QFormLayout(self.password_form)
        form.setContentsMargins(0, 8, 0, 0)
        self.new_password = password_field(f"At least {MINIMUM_LENGTH} characters; a passphrase is best")
        self.confirm_password = password_field()
        self.lock_combo = QComboBox()
        for seconds, label in LOCK_CHOICES:
            self.lock_combo.addItem(label, seconds)
        self.lock_combo.setCurrentIndex(max(0, self.lock_combo.findData(self.store.vault.lock_after)))
        form.addRow("Master password:", self.new_password)
        form.addRow("Type it again:", self.confirm_password)
        form.addRow("Stay unlocked:", self.lock_combo)
        row = QHBoxLayout()
        self.set_password_button = accent_button("Set Master Password")
        self.set_password_button.setAutoDefault(False)
        row.addWidget(self.set_password_button)
        row.addStretch(1)
        form.addRow("", row)
        layout.addWidget(self.password_form)
        self.password_status = paragraph("")
        layout.addWidget(self.password_status)
        key_row = QHBoxLayout()
        self.protection_button = QPushButton("Security Keys and More...")
        self.protection_button.setToolTip("Unlock with a YubiKey or another FIDO2 security key instead of typing the "
                                          "master password, change it, or choose how long it stays unlocked.")
        self.protection_button.setAutoDefault(False)
        key_row.addWidget(self.protection_button)
        key_row.addStretch(1)
        layout.addLayout(key_row)
        self.set_password_button.clicked.connect(self.set_password)
        self.confirm_password.returnPressed.connect(self.set_password)
        self.protection_button.clicked.connect(self.show_protection)

    def build_credentials(self, layout):
        layout.addWidget(heading("Save your logins"))
        layout.addWidget(paragraph(
            "Save a user name and password once, such as the TACACS account you use on every switch. Then pick it in "
            "any SSH, SCP or Remote Desktop session instead of typing it again. When the password changes, change it "
            "here and every session using it is updated."))
        self.credentials_warning = paragraph("")
        layout.addWidget(self.credentials_warning)
        self.credential_list = QListWidget()
        self.credential_list.setMinimumHeight(110)
        layout.addWidget(self.credential_list, 1)
        row = QHBoxLayout()
        self.add_credential_button = accent_button("Add Credential...")
        self.edit_credential_button = QPushButton("Edit...")
        self.manage_credentials_button = QPushButton("Manage All...")
        for button in (self.add_credential_button, self.edit_credential_button, self.manage_credentials_button):
            button.setAutoDefault(False)
            row.addWidget(button)
        row.addStretch(1)
        layout.addLayout(row)
        default_row = QHBoxLayout()
        default_row.addWidget(QLabel("New sessions start with:"))
        self.default_combo = QComboBox()
        self.default_combo.setToolTip("New SSH and Remote Desktop sessions start with this credential filled in. "
                                      "You can still choose another in each session.")
        default_row.addWidget(self.default_combo, 1)
        layout.addLayout(default_row)
        self.add_credential_button.clicked.connect(self.add_credential)
        self.edit_credential_button.clicked.connect(self.edit_credential)
        self.manage_credentials_button.clicked.connect(self.manage_credentials)
        self.credential_list.itemDoubleClicked.connect(self.edit_credential)
        self.credential_list.currentRowChanged.connect(self.update_credential_buttons)
        self.default_combo.activated.connect(self.choose_default)

    def build_sessions(self, layout):
        layout.addWidget(heading("Bring in your sessions"))
        layout.addWidget(paragraph(
            "Saved sessions open with a double-click on the Terminal page. Bring in the ones you already have from "
            "another program. You can run more than one of these, and sessions you already have aren't added twice."))
        grid = QGridLayout()
        grid.setContentsMargins(0, 8, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(10)
        grid.setColumnStretch(1, 1)
        self.putty_count = len(self.read_putty())
        self.putty_button = QPushButton("From PuTTY")
        self.putty_note = paragraph("", muted=True)
        rows = [
            (self.putty_button, self.putty_note, self.import_putty),
            (QPushButton("From SecureCRT..."),
             paragraph("An XML file exported from SecureCRT, with its saved passwords if you know its passphrase.",
                       muted=True), self.import_securecrt),
            (QPushButton("From Ansible..."),
             paragraph("An Ansible inventory file. Each host becomes an SSH session, in folders by group.",
                       muted=True), self.import_ansible),
            (QPushButton("Shared Sessions File..."),
             paragraph("A file a teammate made with <b>File</b> > <b>Export Sessions to Share</b>. You choose the "
                       "login the sessions use.", muted=True), self.import_shared),
            (QPushButton("NOMAD Backup..."),
             paragraph("Moving from another computer? A .nomad backup made there with <b>File</b> > <b>Export "
                       "NOMAD Terminal Settings and Sessions</b>. It replaces the sessions and terminal settings here.",
                       muted=True), self.import_backup),
        ]
        for row, (button, note, slot) in enumerate(rows):
            button.setAutoDefault(False)
            button.setMinimumWidth(160)
            grid.addWidget(button, row, 0, Qt.AlignTop)
            grid.addWidget(note, row, 1)
            button.clicked.connect(slot)
        layout.addLayout(grid)
        self.sessions_status = paragraph("")
        layout.addWidget(self.sessions_status)

    def build_tribe(self, layout):
        layout.addWidget(heading("Join your tribe"))
        layout.addWidget(paragraph(
            "A tribe is your team sharing IP addresses (IPAM), network maps and config backups through one tribe "
            f"server. Each computer keeps its own copy, so {APP_NAME} still works offline."))
        layout.addWidget(paragraph(
            "If someone gave you a tribe key file (.nomadkey), connect with it now. Anyone with the file can change "
            "the tribe's data, so keep it safe. If you were given key files for more than one tribe, connect with "
            f"each one. {APP_NAME} uses one tribe at a time: switch with <b>Tools</b> > <b>Switch Tribe</b>.",
            muted=True))
        row = QHBoxLayout()
        self.tribe_button = accent_button("Connect with Key File...")
        self.tribe_button.setAutoDefault(False)
        row.addWidget(self.tribe_button)
        row.addStretch(1)
        layout.addLayout(row)
        self.tribe_status = paragraph("")
        layout.addWidget(self.tribe_status)
        layout.addWidget(paragraph(
            "To make this computer the tribe server, use <b>Tools</b> > <b>Tribe Management...</b> later. It needs "
            "an always-on Windows computer and administrator rights.", muted=True))
        self.tribe_button.clicked.connect(self.connect_tribe)

    def build_preferences(self, layout):
        layout.addWidget(heading("A few preferences"))
        form = QFormLayout()
        form.setContentsMargins(0, 8, 0, 0)
        self.text_size_combo = QComboBox()
        for scale, label in TEXT_SCALES:
            self.text_size_combo.addItem(label, scale)
        self.text_size_combo.setCurrentIndex(max(0, self.text_size_combo.findData(self.window.text_scale)))
        form.addRow("Text size:", self.text_size_combo)
        layout.addLayout(form)
        layout.addWidget(paragraph("The text size changes straight away. Ctrl+= and Ctrl+- change it later too.",
                                   muted=True))
        self.admin_check = QCheckBox("Always start as administrator")
        self.admin_check.setChecked(self.window.start_as_admin_action.isChecked())
        self.admin_check.setEnabled(self.window.elevated_for_other is None)
        layout.addSpacing(8)
        layout.addWidget(self.admin_check)
        layout.addWidget(paragraph(
            "Some tools need administrator rights: changing adapter settings, packet capture, and installing "
            "NOMAD's services. Windows asks each time NOMAD starts. Hold Shift while it starts to start without them "
            "once.", muted=True))
        self.admin_note = paragraph("")
        layout.addWidget(self.admin_note)
        self.text_size_combo.activated.connect(self.choose_text_size)
        self.admin_check.clicked.connect(self.choose_start_as_admin)

    def build_finished(self, layout):
        layout.addWidget(heading("You're all set"))
        self.summary = paragraph("")
        layout.addWidget(self.summary)
        layout.addSpacing(6)
        layout.addWidget(paragraph(
            "<b>Where to next</b>"
            "<ul style='margin-left: -20px;'>"
            "<li>Press <b>Ctrl+K</b> to find any tool by name.</li>"
            "<li>Open <b>Network Map</b>, enter a core switch and click <b>Start</b> to draw your network.</li>"
            "<li>Open <b>Terminal</b> and type into <b>Quick connect</b>, such as admin@10.0.0.1.</li>"
            "<li><b>Help</b> > <b>Keyboard Shortcuts</b> lists the shortcuts for the page you're on.</li></ul>"))
        layout.addWidget(paragraph("<b>Help</b> > <b>Setup Guide...</b> brings this guide back.", muted=True))

    # ----------------------------------------------------------------- Moving between steps

    def current_step(self):
        return self.pages.currentIndex()

    def show_step(self, step):
        if step < 0:
            return
        self.pages.setCurrentIndex(step)
        if self.step_list.currentRow() != step:
            self.step_list.blockSignals(True)
            self.step_list.setCurrentRow(step)
            self.step_list.blockSignals(False)
        refresh = {PASSWORD: self.refresh_password, CREDENTIALS: self.refresh_credentials,
                   SESSIONS: self.refresh_sessions, TRIBE: self.refresh_tribe, FINISHED: self.refresh_summary}
        if step in refresh:
            refresh[step]()
        self.refresh_marks()
        self.back_button.setEnabled(step > WELCOME)
        self.later_button.setVisible(step != FINISHED)
        self.next_button.setText({WELCOME: "Start", FINISHED: "Finish"}.get(step, "Next"))
        focus = {PASSWORD: self.new_password if not self.store.vault.enabled else None}.get(step)
        (focus or self.next_button).setFocus()

    def go_back(self):
        self.show_step(max(WELCOME, self.current_step() - 1))

    def go_next(self):
        step = self.current_step()
        if step == FINISHED:
            self.accept()
            return
        if step == PASSWORD and not self.store.vault.enabled and self.new_password.text():
            if not self.set_password():  # Typed but not set: set it, or stay to put it right
                return
        self.show_step(step + 1)

    def refresh_marks(self):
        done = self.done_steps()
        for row in range(self.step_list.count()):
            item = self.step_list.item(row)
            step = item.data(Qt.UserRole)
            item.setIcon(self.marks[None if step in (WELCOME, FINISHED) else step in done])

    def done_steps(self):
        done = set()
        if self.store.vault.enabled:
            done.add(PASSWORD)
        if self.store.credentials.items:
            done.add(CREDENTIALS)
        if self.session_count():
            done.add(SESSIONS)
        if self.tribe_key() is not None:
            done.add(TRIBE)
        return done

    # ----------------------------------------------------------------- Master password

    def refresh_password(self):
        enabled = self.store.vault.enabled
        self.password_form.setVisible(not enabled)
        self.protection_button.setVisible(enabled)
        if enabled:
            keys = len(self.store.vault.security_keys)
            set_hint(self.password_status, "A master password is set." + (
                f" {plural(keys, 'security key')} can unlock it too." if keys else
                " You can also unlock with a YubiKey or another security key: click Security Keys and More."),
                     "success")
        else:
            self.password_status.clear()

    def set_password(self):
        """Set the master password typed. Returns whether it was set."""
        try:
            cleared = set_master_password(self.store, self.new_password.text(), self.confirm_password.text())
        except VaultError as error:
            set_hint(self.password_status, str(error), "error")
            self.new_password.setFocus()
            return False
        self.store.vault.set_lock_after(self.lock_combo.currentData())
        self.new_password.clear()
        self.confirm_password.clear()
        if cleared:
            log.warning("Setting the master password cleared %d saved secret(s) that couldn't be read", cleared)
        self.manager.update_protection()
        self.refresh_password()
        self.refresh_marks()
        return True

    def show_protection(self):
        SecurityDialog(self, self.store).exec_()
        self.manager.update_protection()
        self.refresh_password()
        self.refresh_marks()

    # ----------------------------------------------------------------- Credentials

    def refresh_credentials(self, select=""):
        book = self.store.credentials
        if self.store.vault.enabled:
            self.credentials_warning.hide()
        else:
            self.credentials_warning.show()
            set_hint(self.credentials_warning, "No master password is set, so saved passwords are protected by your "
                                               "Windows account only. Go Back to set one first if you like.",
                     "warning")
        current = self.selected_credential()
        select = select or (current.id if current else "")
        self.credential_list.clear()
        for credential in book.sorted():
            how = {AUTH_KEY: "key file", AUTH_AGENT: "SSH agent"}.get(
                credential.auth, "saved password" if credential.saved_password else "password asked")
            item = QListWidgetItem(f"{credential.name}  ({credential.username or 'no user name'}, {how})")
            item.setData(Qt.UserRole, credential.id)
            self.credential_list.addItem(item)
            if credential.id == select:
                self.credential_list.setCurrentItem(item)
        if self.credential_list.count() == 0:
            placeholder = QListWidgetItem("No credentials saved yet. Click Add Credential to save one.")
            placeholder.setFlags(Qt.NoItemFlags)
            self.credential_list.addItem(placeholder)
        self.default_combo.clear()
        self.default_combo.addItem("Nothing (type the login in each session)", "")
        for credential in book.sorted():
            self.default_combo.addItem(credential.name, credential.id)
        self.default_combo.setCurrentIndex(max(0, self.default_combo.findData(book.default_id)))
        self.default_combo.setEnabled(bool(book.items))
        self.update_credential_buttons()

    def selected_credential(self):
        item = self.credential_list.currentItem()
        return self.store.credentials.get(item.data(Qt.UserRole)) if item is not None else None

    def update_credential_buttons(self, *_):
        self.edit_credential_button.setEnabled(self.selected_credential() is not None)

    def add_credential(self):
        book = self.store.credentials
        first = not book.items
        dialog = CredentialDialog(self, self.store, title="New Credential")
        if dialog.exec_():
            if first and not book.default_id:  # The first one is most likely the everyday login
                book.put(dialog.credential, default=True)
            self.credentials_changed(dialog.credential.id)

    def edit_credential(self, *_):
        credential = self.selected_credential()
        if credential is None:
            return
        dialog = CredentialDialog(self, self.store, credential, "Edit Credential")
        if dialog.exec_():
            self.credentials_changed(dialog.credential.id)

    def manage_credentials(self):
        CredentialsDialog(self, self.store).exec_()
        self.credentials_changed()

    def choose_default(self, _index):
        book = self.store.credentials
        credential_id = self.default_combo.currentData()
        if credential_id:
            book.put(book.get(credential_id), default=True)
        elif book.default is not None:
            book.put(book.default, default=False)
        self.credentials_changed()

    def credentials_changed(self, select=""):
        self.manager.fill_tree()
        self.refresh_credentials(select)
        self.refresh_marks()

    # ----------------------------------------------------------------- Sessions

    @staticmethod
    def read_putty():
        try:
            return read_putty_sessions()
        except (OSError, ImportError):  # No registry (not Windows), or it couldn't be read
            return []

    def session_count(self):
        return len(self.store.source_sessions())

    def refresh_sessions(self):
        self.putty_button.setEnabled(self.putty_count > 0)
        self.putty_note.setText(f"PuTTY has {plural(self.putty_count, 'saved session')} here. They go in the folder "
                                "Imported from PuTTY." if self.putty_count else
                                "PuTTY has no saved sessions on this computer.")
        count = self.session_count()
        if self.sessions_added:
            set_hint(self.sessions_status, f"Added {plural(self.sessions_added, 'session')}. You have "
                                           f"{plural(count, 'saved session')} now.", "success")
        elif count:
            set_hint(self.sessions_status, f"You have {plural(count, 'saved session')}.", "success")
        else:
            self.sessions_status.clear()

    def run_import(self, function):
        before = self.session_count()
        function()
        self.sessions_added += max(0, self.session_count() - before)
        self.manager.fill_tree()
        self.window.rdp_tab.manager.fill_tree()
        self.refresh_sessions()
        self.refresh_marks()

    def import_putty(self):
        self.run_import(lambda: self.manager.import_from_putty(parent=self))

    def import_securecrt(self):
        self.run_import(lambda: self.manager.import_from_securecrt(parent=self))

    def import_ansible(self):
        self.run_import(lambda: self.manager.import_from_ansible(parent=self))

    def import_shared(self):
        from .session_share_dialogs import import_shared_sessions
        self.run_import(lambda: import_shared_sessions(self, self.window.session_store))

    def import_backup(self):
        from .terminal_transfer import import_terminal
        self.run_import(lambda: import_terminal(self.window, parent=self))
        self.text_size_combo.setCurrentIndex(max(0, self.text_size_combo.findData(self.window.text_scale)))

    # ----------------------------------------------------------------- Tribe

    def tribe_key(self):
        try:
            return self.window.tribe_key()
        except Exception:  # Reading the saved key failed: not connected, as far as the guide can tell
            log.exception("Couldn't read the tribe key")
            return None

    def refresh_tribe(self):
        key = self.tribe_key()
        if key is not None:
            hosts = ", ".join(getattr(key, "hosts", []) or [])
            set_hint(self.tribe_status, "Connected to the tribe" + (f": server at {hosts}." if hosts else "."),
                     "success")
            self.tribe_button.setText("Connect to Another Tribe...")
        else:
            self.tribe_status.clear()
            self.tribe_button.setText("Connect with Key File...")

    def connect_tribe(self):
        from .tribe_join_dialog import connect_to_tribe  # Loads the tribe client only when it's needed
        connect_to_tribe(self, self.window)
        self.refresh_tribe()
        self.refresh_marks()

    # ----------------------------------------------------------------- Preferences

    def choose_text_size(self, _index):
        self.window.set_text_scale(self.text_size_combo.currentData())

    def choose_start_as_admin(self, on):
        self.window.set_start_as_admin(on, offer_restart=False)
        if on and not self.window.admin:
            set_hint(self.admin_note, "NOMAD starts as administrator from the next time it starts. File > Restart as "
                                      "Administrator does it now.", "info")
        else:
            self.admin_note.clear()

    # ----------------------------------------------------------------- Summary

    def refresh_summary(self):
        book = self.store.credentials
        lines = []
        done = self.done_steps()

        def line(step, text_done, text_open):
            mark = (f"<span style='color: {COLORS['success']};'>{DONE_MARK}</span>" if step in done
                    else f"<span style='color: {COLORS['muted']};'>{OPEN_MARK}</span>")
            lines.append(f"{mark}&nbsp;&nbsp;{text_done if step in done else text_open}")

        line(PASSWORD, "Saved passwords are protected by your master password.",
             "No master password. <b>Tools</b> > <b>Saved Password Protection...</b> sets one.")
        line(CREDENTIALS, f"{plural(len(book.items), 'saved credential')}"
                          + (f"; new sessions start with {book.default.name}." if book.default else "."),
             "No saved credentials. <b>Tools</b> > <b>Saved Credentials...</b> adds them.")
        line(SESSIONS, f"{plural(self.session_count(), 'saved session')}.",
             "No saved sessions. <b>File</b> > <b>Import Sessions</b> brings them in.")
        line(TRIBE, "Connected to the tribe.",
             "Not in a tribe. <b>Tools</b> > <b>Tribe Management...</b> connects later.")
        self.summary.setText("<br>".join(lines))
