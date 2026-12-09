"""Master password dialogs: unlocking saved passwords (with the password or a security key), setting or changing the
master password, and managing it and its security keys."""
from PyQt5.QtCore import QThread, Qt, pyqtSignal
from PyQt5.QtGui import QCursor
from PyQt5.QtWidgets import QApplication, QComboBox, QDialog, QDialogButtonBox, QFormLayout, QHBoxLayout, \
    QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMessageBox, QPushButton, QVBoxLayout

from ..terminal import security_key
from ..terminal.vault import LOCK_CHOICES, MINIMUM_LENGTH, VaultError, VaultLocked, password_problem
from .common import set_hint
from .theme import COLORS


def password_field(placeholder=""):
    field = QLineEdit()
    field.setEchoMode(QLineEdit.Password)
    field.setPlaceholderText(placeholder)
    return field


def vault_sessions(store):
    """Folder views share one vault; password changes must include every namespace (and the saved credentials)."""
    return getattr(store, "credential_sessions", store.sessions)


def busy(function):
    """Run a slow step (deriving the key takes a moment) with the wait cursor showing."""
    QApplication.setOverrideCursor(QCursor(Qt.WaitCursor))
    try:
        return function()
    finally:
        QApplication.restoreOverrideCursor()


TOUCH_HINT = "When Windows asks, touch your security key and enter its PIN."


class SecurityKeyWorker(QThread):
    """Runs one security key request (it waits for a touch) off the GUI thread. work is called with no arguments."""
    succeeded = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, parent, work):
        super().__init__(parent)
        self.work = work

    def run(self):
        try:
            result = self.work()
        except security_key.SecurityKeyError as error:
            self.failed.emit(str(error))
        except Exception as error:  # Anything unexpected from Windows or fido2: tell the person, don't crash
            self.failed.emit(f"The security key request failed: {error}")
        else:
            self.succeeded.emit(result)


class KeyRequest:
    """Reads the vault's registered keys in a worker thread (the call it makes waits for a touch)."""

    def __init__(self, keys, window_handle):
        self.keys, self.window_handle = keys, window_handle

    def __call__(self):
        return security_key.read_secret(self.keys, self.window_handle)


class KeyRegistration:
    def __init__(self, name, window_handle):
        self.name, self.window_handle = name, window_handle

    def __call__(self):
        return security_key.register(self.name, self.window_handle)


def window_handle(widget):
    """The native window Windows' security key dialog should sit over."""
    try:
        return int(widget.window().winId())
    except Exception:
        return None


class UnlockDialog(QDialog):
    def __init__(self, parent, store, reason=""):
        super().__init__(parent)
        self.store = store
        self.worker = None
        has_keys = bool(store.vault.security_keys)
        self.setWindowTitle("Master Password")
        self.setMinimumWidth(440)
        layout = QVBoxLayout(self)
        message = QLabel((reason + "\n\n" if reason else "") +
                         ("Enter NOMAD's master password, or use your security key, to use your saved passwords."
                          if has_keys else "Enter NOMAD's master password to use your saved passwords."))
        message.setWordWrap(True)
        layout.addWidget(message)
        self.field = password_field()
        layout.addWidget(self.field)
        self.error = QLabel()
        self.error.setWordWrap(True)
        layout.addWidget(self.error)
        buttons = QHBoxLayout()
        forgot = QPushButton("Forgot It?")
        forgot.setFlat(True)
        buttons.addWidget(forgot)
        buttons.addStretch()
        self.key_button = QPushButton("Use Security Key")
        self.key_button.setAutoDefault(False)
        self.key_button.setVisible(has_keys)
        buttons.addWidget(self.key_button)
        self.box = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.box.button(QDialogButtonBox.Ok).setText("Unlock")
        buttons.addWidget(self.box)
        layout.addLayout(buttons)
        self.box.accepted.connect(self.try_unlock)
        self.box.rejected.connect(self.reject)
        forgot.clicked.connect(self.forgot)
        self.key_button.clicked.connect(self.use_security_key)

    def try_unlock(self):
        if busy(lambda: self.store.vault.unlock(self.field.text())):
            self.accept()
        else:
            set_hint(self.error, "That isn't the master password.", "error")
            self.field.selectAll()
            self.field.setFocus()

    def use_security_key(self):
        reason = security_key.unavailable_reason()
        if reason:
            set_hint(self.error, reason, "error")
            return
        self.set_waiting(True)
        set_hint(self.error, TOUCH_HINT)
        self.worker = SecurityKeyWorker(self, KeyRequest(self.store.vault.security_keys, window_handle(self)))
        self.worker.succeeded.connect(self.key_answered)
        self.worker.failed.connect(self.key_failed)
        self.worker.start()

    def set_waiting(self, waiting):
        for widget in (self.field, self.key_button, self.box):
            widget.setEnabled(not waiting)

    def key_answered(self, result):
        self.set_waiting(False)
        credential, secret = result
        if self.store.vault.unlock_with_security_key(credential, secret):
            self.accept()
        else:
            set_hint(self.error, "That security key isn't set up to unlock NOMAD here. Use the master password.",
                     "error")

    def key_failed(self, message):
        self.set_waiting(False)
        set_hint(self.error, message, "error")

    def reject(self):
        if self.worker is not None and self.worker.isRunning():
            return  # Windows' security key dialog is still open: cancel it there
        super().reject()

    def forgot(self):
        if forget_everything(self, self.store):
            self.reject()


def forget_everything(parent, store):
    reply = QMessageBox.warning(
        parent, "Forget Saved Passwords",
        "A forgotten master password can't be recovered, so the passwords saved with it can't be read.\n\n"
        "Forget every saved password and key passphrase, and turn the master password off (and any security keys "
        "set up to unlock it)? Your sessions are kept; NOMAD will ask for passwords when you connect.",
        QMessageBox.Yes | QMessageBox.No)
    if reply != QMessageBox.Yes:
        return False
    count = store.vault.forget_everything(vault_sessions(store))
    store.save()
    QMessageBox.information(parent, "Forget Saved Passwords",
                            f"Forgot {count} saved password{'' if count == 1 else 's'}. The master password is off.")
    return True


def ensure_unlocked(parent, store, reason=""):
    """True if saved passwords can be used now (no master password, or it's been entered)."""
    vault = store.vault
    if not vault.enabled or vault.unlocked:
        return True
    return UnlockDialog(parent, store, reason).exec_() == QDialog.Accepted


def protect_secret(parent, store, secret):
    """Encrypt a secret for saving, asking for the master password if needed. None if the user cancels."""
    try:
        return store.vault.protect(secret)
    except VaultLocked:
        if not ensure_unlocked(parent, store, "The master password is needed to save this password."):
            return None
        return store.vault.protect(secret)


def set_master_password(store, new, confirm, current=None):
    """Turn the master password on (current None) or change it, and save. Returns how many saved secrets couldn't be
    read and were cleared. Raises VaultError saying what's wrong (too short, the two don't match, wrong current)."""
    problem = password_problem(new)
    if problem:
        raise VaultError(problem)
    if new != confirm:
        raise VaultError("The two new passwords don't match.")
    cleared = busy(lambda: store.vault.set_password(vault_sessions(store), new, current))
    store.save()
    return cleared


class NewPasswordDialog(QDialog):
    """Set the master password for the first time, or change it."""

    def __init__(self, parent, store):
        super().__init__(parent)
        self.store = store
        changing = store.vault.enabled
        self.setWindowTitle("Change Master Password" if changing else "Set Master Password")
        self.setMinimumWidth(460)
        layout = QVBoxLayout(self)
        intro = QLabel(
            "Saved passwords will need both your Windows account and this master password, so other programs "
            "running as you can't read them. NOMAD asks for it once, when a saved password is first needed.\n\n"
            "If you forget it, it can't be recovered: you'd have to enter the device passwords again (your sessions "
            "are kept).")
        intro.setWordWrap(True)
        layout.addWidget(intro)
        form = QFormLayout()
        self.current = password_field()
        if changing:
            form.addRow("Current master password:", self.current)
        self.new = password_field(f"At least {MINIMUM_LENGTH} characters; a passphrase is best")
        self.confirm = password_field()
        form.addRow("New master password:", self.new)
        form.addRow("Type it again:", self.confirm)
        layout.addLayout(form)
        self.error = QLabel()
        self.error.setWordWrap(True)
        layout.addWidget(self.error)
        box = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        box.button(QDialogButtonBox.Ok).setText("Change" if changing else "Set Master Password")
        box.accepted.connect(self.save)
        box.rejected.connect(self.reject)
        layout.addWidget(box)
        self.changing = changing

    def save(self):
        try:
            self.cleared = set_master_password(self.store, self.new.text(), self.confirm.text(),
                                               self.current.text() if self.changing else None)
        except VaultError as error:
            set_hint(self.error, str(error), "error")
            return
        self.accept()


class SecurityDialog(QDialog):
    """How saved passwords are protected, and the master password controls."""

    def __init__(self, parent, store):
        super().__init__(parent)
        self.store = store
        self.setWindowTitle("Saved Password Protection")
        self.setMinimumWidth(520)
        layout = QVBoxLayout(self)
        self.status = QLabel()
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.details = QLabel()
        self.details.setWordWrap(True)
        self.details.setStyleSheet(f"color: {COLORS['muted']};")
        layout.addWidget(self.details)

        lock_row = QHBoxLayout()
        self.lock_label = QLabel("Stay unlocked:")
        self.lock_combo = QComboBox()
        for seconds, label in LOCK_CHOICES:
            self.lock_combo.addItem(label, seconds)
        lock_row.addWidget(self.lock_label)
        lock_row.addWidget(self.lock_combo, 1)
        layout.addLayout(lock_row)

        self.keys_title = QLabel("<b>Security keys</b>")
        layout.addWidget(self.keys_title)
        self.keys_hint = QLabel("Unlock with a YubiKey or another FIDO2 security key instead of typing the master "
                                "password: touch the key and enter its PIN. The master password still works, so keep "
                                "it as a backup in case a key is lost.")
        self.keys_hint.setWordWrap(True)
        self.keys_hint.setStyleSheet(f"color: {COLORS['muted']};")
        layout.addWidget(self.keys_hint)
        self.keys_list = QListWidget()
        self.keys_list.setMaximumHeight(90)
        layout.addWidget(self.keys_list)
        key_buttons = QHBoxLayout()
        self.add_key_button = QPushButton("Add Security Key...")
        self.rename_key_button = QPushButton("Rename...")
        self.remove_key_button = QPushButton("Remove")
        for button in (self.add_key_button, self.rename_key_button, self.remove_key_button):
            key_buttons.addWidget(button)
        key_buttons.addStretch()
        layout.addLayout(key_buttons)
        self.key_status = QLabel()
        self.key_status.setWordWrap(True)
        layout.addWidget(self.key_status)
        self.worker = None

        buttons = QHBoxLayout()
        self.set_button = QPushButton()
        self.remove_button = QPushButton("Remove Master Password...")
        self.lock_button = QPushButton("Lock Now")
        self.forget_button = QPushButton("Forget All Saved Passwords...")
        for button in (self.set_button, self.remove_button, self.lock_button):
            buttons.addWidget(button)
        buttons.addStretch()
        layout.addLayout(buttons)
        forget_row = QHBoxLayout()
        forget_row.addWidget(self.forget_button)
        forget_row.addStretch()
        close = QPushButton("Close")
        forget_row.addWidget(close)
        layout.addLayout(forget_row)

        self.set_button.clicked.connect(self.set_password)
        self.remove_button.clicked.connect(self.remove_password)
        self.lock_button.clicked.connect(self.lock_now)
        self.forget_button.clicked.connect(self.forget)
        self.add_key_button.clicked.connect(self.add_key)
        self.rename_key_button.clicked.connect(self.rename_key)
        self.remove_key_button.clicked.connect(self.remove_key)
        self.keys_list.currentRowChanged.connect(self.key_selected)
        self.lock_combo.activated.connect(lambda _: self.store.vault.set_lock_after(self.lock_combo.currentData()))
        close.clicked.connect(self.accept)
        self.refresh()

    def saved_count(self):
        """Saved secrets, counting a shared credential's once (not again for each session using it)."""
        return sum(1 for session in vault_sessions(self.store) if not getattr(session, "credential_id", "")
                   for field in (session.saved_password, session.saved_passphrase) if field)

    def refresh(self):
        vault = self.store.vault
        count = self.saved_count()
        saved = f"{count} saved password{'' if count == 1 else 's'} or passphrase{'' if count == 1 else 's'}"
        if vault.enabled:
            state = "unlocked" if vault.unlocked else "locked"
            self.status.setText(f"<b>Protected by your Windows account and a master password</b> ({state}). {saved}.")
            self.details.setText("Each saved password is encrypted with AES-256, then encrypted again by Windows for "
                                 "your account (DPAPI). Reading one needs both. The AES key is unlocked with your "
                                 "master password (scrypt) or a security key set up below (FIDO2 hmac-secret).")
        else:
            self.status.setText(f"<b>Protected by your Windows account</b> (no master password). {saved}.")
            self.details.setText("Saved passwords are encrypted by Windows for your account (DPAPI): they can't be "
                                 "read on another computer or account, but programs running as you could read them. "
                                 "A master password adds a second lock that only you know.")
        self.set_button.setText("Change Master Password..." if vault.enabled else "Set Master Password...")
        self.remove_button.setVisible(vault.enabled)
        self.lock_button.setVisible(vault.enabled)
        self.lock_button.setEnabled(vault.enabled and vault.unlocked)
        for widget in (self.lock_label, self.lock_combo):
            widget.setVisible(vault.enabled)
        self.lock_combo.setCurrentIndex(max(0, self.lock_combo.findData(vault.lock_after)))
        self.forget_button.setEnabled(count > 0 or vault.enabled)
        for widget in (self.keys_title, self.keys_hint, self.keys_list, self.add_key_button, self.rename_key_button,
                       self.remove_key_button, self.key_status):
            widget.setVisible(vault.enabled)
        selected = self.selected_key()
        self.keys_list.clear()
        keys = vault.security_keys
        for key in keys:
            item = QListWidgetItem(f"{key.get('name') or 'Security key'}    (added {key.get('added', '?')})")
            item.setData(Qt.UserRole, key["credential"])
            self.keys_list.addItem(item)
            if key["credential"] == selected:
                self.keys_list.setCurrentItem(item)
        if not keys:
            placeholder = QListWidgetItem("No security keys yet.")
            placeholder.setFlags(Qt.NoItemFlags)
            self.keys_list.addItem(placeholder)
        self.key_selected()

    def selected_key(self):
        item = self.keys_list.currentItem()
        return item.data(Qt.UserRole) if item is not None else None

    def key_selected(self, *_):
        waiting = self.worker is not None and self.worker.isRunning()
        self.add_key_button.setEnabled(not waiting)
        for button in (self.rename_key_button, self.remove_key_button):
            button.setEnabled(not waiting and bool(self.selected_key()))

    def add_key(self):
        reason = security_key.unavailable_reason()
        if reason:
            set_hint(self.key_status, reason, "error")
            return
        if not ensure_unlocked(self, self.store, "Unlock first: adding a security key needs the master password "
                                                 "unlocked."):
            self.refresh()
            return
        count = len(self.store.vault.security_keys)
        name, ok = QInputDialog.getText(self, "Add Security Key", "A name for this key (such as where you keep it):",
                                        text="YubiKey" if not count else f"YubiKey {count + 1}")
        if not ok:
            return
        self.adding_name = name.strip() or "Security key"
        set_hint(self.key_status, "Windows asks for the key twice: once to set it up and once to check it works. "
                 + TOUCH_HINT)
        self.worker = SecurityKeyWorker(self, KeyRegistration(self.adding_name, window_handle(self)))
        self.worker.succeeded.connect(self.key_registered)
        self.worker.failed.connect(self.key_failed)
        self.worker.start()
        self.key_selected()

    def key_registered(self, registered):
        vault = self.store.vault
        try:
            vault.add_security_key(self.adding_name, registered["credential"], registered["salt"],
                                   registered["secret"])
        except VaultLocked:
            if not ensure_unlocked(self, self.store, "NOMAD locked itself while the key was being set up. Unlock it "
                                                     "to finish adding the key."):
                set_hint(self.key_status, "The key wasn't added.", "error")
                self.refresh()
                return
            vault.add_security_key(self.adding_name, registered["credential"], registered["salt"],
                                   registered["secret"])
        except VaultError as error:
            set_hint(self.key_status, str(error), "error")
            self.refresh()
            return
        self.store.save()
        set_hint(self.key_status, f"Added {self.adding_name}. When NOMAD asks for the master password, click "
                                  "Use Security Key.", "success")
        self.refresh()

    def key_failed(self, message):
        set_hint(self.key_status, message, "error")
        self.key_selected()

    def rename_key(self):
        credential = self.selected_key()
        key = next((key for key in self.store.vault.security_keys if key["credential"] == credential), None)
        if key is None:
            return
        name, ok = QInputDialog.getText(self, "Rename Security Key", "Name:", text=key.get("name", ""))
        if ok and name.strip():
            self.store.vault.rename_security_key(credential, name.strip())
            self.store.save()
            self.refresh()

    def remove_key(self):
        credential = self.selected_key()
        key = next((key for key in self.store.vault.security_keys if key["credential"] == credential), None)
        if key is None:
            return
        reply = QMessageBox.question(self, "Remove Security Key",
                                     f"Stop {key.get('name') or 'this key'} from unlocking NOMAD? The master password "
                                     "and any other keys still work.", QMessageBox.Yes | QMessageBox.No)
        if reply != QMessageBox.Yes:
            return
        self.store.vault.remove_security_key(credential)
        self.store.save()
        set_hint(self.key_status, "Removed.")
        self.refresh()

    def reject(self):
        if self.worker is not None and self.worker.isRunning():
            return  # Windows' security key dialog is still open: cancel it there
        super().reject()

    def accept(self):
        if self.worker is not None and self.worker.isRunning():
            return
        super().accept()

    def set_password(self):
        dialog = NewPasswordDialog(self, self.store)
        if dialog.exec_() == QDialog.Accepted:
            note = f"\n\n{dialog.cleared} saved password(s) couldn't be read and were cleared." if dialog.cleared \
                else ""
            QMessageBox.information(self, "Master Password", "The master password is set. Your saved passwords are "
                                    "now protected by it." + note)
        self.refresh()

    def remove_password(self):
        field = password_field()
        dialog = QDialog(self)
        dialog.setWindowTitle("Remove Master Password")
        layout = QVBoxLayout(dialog)
        message = QLabel("Saved passwords will be protected by your Windows account only"
                         + (", and your security keys will be removed" if self.store.vault.security_keys else "")
                         + ". Enter the master password to confirm.")
        message.setWordWrap(True)
        layout.addWidget(message)
        layout.addWidget(field)
        error = QLabel()
        layout.addWidget(error)
        box = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        box.button(QDialogButtonBox.Ok).setText("Remove")
        layout.addWidget(box)

        def remove():
            try:
                busy(lambda: self.store.vault.remove_password(vault_sessions(self.store), field.text()))
            except VaultError as problem:
                set_hint(error, str(problem), "error")
                return
            self.store.save()
            dialog.accept()

        box.accepted.connect(remove)
        box.rejected.connect(dialog.reject)
        dialog.exec_()
        self.refresh()

    def lock_now(self):
        self.store.vault.lock()
        self.refresh()

    def forget(self):
        forget_everything(self, self.store)
        self.refresh()
