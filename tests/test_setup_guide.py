"""The Setup Guide (nomad.ui.setup_guide): opening by itself only on a new setup, and each step doing what the menus'
dialogs do (master password, credentials, imports, tribe, preferences)."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PyQt5.QtCore import QSettings  # noqa: E402
from PyQt5.QtWidgets import QAction, QApplication, QDialog  # noqa: E402

from nomad.terminal.sessions import SSH, TERMINAL_PROTOCOLS, Credential, Session, SessionFolderStore, \
    SessionStore  # noqa: E402
from nomad.ui import setup_guide  # noqa: E402
from nomad.ui.setup_guide import CREDENTIALS, FINISHED, OFFERED_SETTING, PASSWORD, PREFERENCES, SESSIONS, TRIBE, \
    WELCOME, SetupGuide, is_new_setup, offer_setup_guide  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


class FakeManager:
    def __init__(self, store):
        self.store = store
        self.filled = 0
        self.protection_updates = 0
        self.imported = []

    def fill_tree(self, *args, **kwargs):
        self.filled += 1

    def update_protection(self):
        self.protection_updates += 1

    def import_from_putty(self, parent=None):
        self.imported.append(("putty", parent))
        self.store.put(Session(name="core1", host="10.0.0.1", protocol=SSH, folder="Imported from PuTTY"))

    def import_from_securecrt(self, parent=None):
        self.imported.append(("securecrt", parent))

    def import_from_ansible(self, folder=None, parent=None):
        self.imported.append(("ansible", parent))
        for number in range(3):
            self.store.put(Session(name=f"leaf{number}", host=f"10.0.1.{number}", protocol=SSH, folder="Ansible"))


class Holder:
    pass


class FakeWindow(QDialog):
    """What the guide uses of MainWindow."""

    def __init__(self, tmp_path):
        super().__init__()
        self.settings = QSettings(str(tmp_path / "settings.ini"), QSettings.IniFormat)
        self.session_store = SessionStore(str(tmp_path / "sessions.json"))
        self.terminal_tab, self.rdp_tab = Holder(), Holder()
        self.terminal_tab.manager = FakeManager(SessionFolderStore(self.session_store, TERMINAL_PROTOCOLS))
        self.rdp_tab.manager = FakeManager(self.session_store)
        self.key = None
        self.text_scale = 1.0
        self.admin = False
        self.elevated_for_other = None
        self.start_as_admin_action = QAction(self)
        self.start_as_admin_action.setCheckable(True)
        self.start_as_admin_calls = []

    def tribe_key(self):
        return self.key

    def set_text_scale(self, scale):
        self.text_scale = scale

    def set_start_as_admin(self, on, offer_restart=True):
        self.start_as_admin_calls.append((on, offer_restart))
        self.start_as_admin_action.setChecked(on)


@pytest.fixture
def window(app, tmp_path, monkeypatch):
    monkeypatch.setattr(setup_guide, "read_putty_sessions", lambda: [("core1", {})])
    window = FakeWindow(tmp_path)
    yield window
    window.deleteLater()


@pytest.fixture
def guide(window):
    guide = SetupGuide(window)
    yield guide
    guide.deleteLater()


def test_new_setup_means_nothing_saved(window):
    store = window.session_store
    assert is_new_setup(store, None)
    assert not is_new_setup(store, object())  # In a tribe
    store.put(Session(name="rdp1", host="10.0.0.9", protocol="rdp"))
    assert not is_new_setup(store, None)  # Any page's sessions count


def test_offered_once_and_only_on_a_new_setup(window, monkeypatch):
    opened = []
    monkeypatch.setattr(SetupGuide, "exec_", lambda self: opened.append(self) or 0)
    assert offer_setup_guide(window) and len(opened) == 1
    assert window.settings.value(OFFERED_SETTING, False, bool)
    assert not offer_setup_guide(window) and len(opened) == 1  # Never by itself again


def test_not_offered_to_someone_already_using_nomad(window, monkeypatch):
    opened = []
    monkeypatch.setattr(SetupGuide, "exec_", lambda self: opened.append(self) or 0)
    window.settings.setValue("window/geometry", b"saved")  # NOMAD has closed here before (an update, say)
    assert not offer_setup_guide(window)
    window.settings.remove("window/geometry")
    assert not offer_setup_guide(window)  # Asked already
    assert not opened


def test_not_offered_when_credentials_saved(window, monkeypatch):
    opened = []
    monkeypatch.setattr(SetupGuide, "exec_", lambda self: opened.append(self) or 0)
    window.session_store.credentials.put(Credential("TACACS", username="jsmith"))
    assert not offer_setup_guide(window) and not opened
    assert window.settings.value(OFFERED_SETTING, False, bool)


def test_next_and_back_walk_the_steps(guide):
    assert guide.current_step() == WELCOME and not guide.back_button.isEnabled()
    assert guide.next_button.text() == "Start"
    for step in (PASSWORD, CREDENTIALS, SESSIONS, TRIBE, PREFERENCES, FINISHED):
        guide.go_next()
        assert guide.current_step() == step
    assert guide.next_button.text() == "Finish"
    guide.go_back()
    assert guide.current_step() == PREFERENCES
    guide.step_list.setCurrentRow(CREDENTIALS)  # Clicking a step goes straight there
    assert guide.current_step() == CREDENTIALS
    guide.show_step(FINISHED)
    guide.go_next()
    assert guide.result() == QDialog.Accepted


def test_master_password_set_from_the_guide(guide, window):
    guide.show_step(PASSWORD)
    guide.new_password.setText("short")
    guide.confirm_password.setText("short")
    guide.go_next()  # Typed but too short: stays to put it right
    assert guide.current_step() == PASSWORD and not window.session_store.vault.enabled
    assert "at least" in guide.password_status.text().lower()
    guide.new_password.setText("correct horse battery")
    guide.confirm_password.setText("correct horse batteryx")
    assert not guide.set_password()
    assert "match" in guide.password_status.text()
    guide.confirm_password.setText("correct horse battery")
    guide.lock_combo.setCurrentIndex(guide.lock_combo.findData(60 * 60))
    guide.go_next()  # Next sets it, then moves on
    assert guide.current_step() == CREDENTIALS
    vault = window.session_store.vault
    assert vault.enabled and vault.lock_after == 60 * 60
    assert window.terminal_tab.manager.protection_updates == 1
    assert not guide.new_password.text()  # Not left in the field
    assert PASSWORD in guide.done_steps()
    guide.show_step(PASSWORD)
    assert guide.password_form.isHidden() and "is set" in guide.password_status.text()


def test_skipping_the_password_with_nothing_typed(guide, window):
    guide.show_step(PASSWORD)
    guide.go_next()
    assert guide.current_step() == CREDENTIALS and not window.session_store.vault.enabled
    assert not guide.credentials_warning.isHidden()  # Says passwords have only Windows' protection


def test_first_credential_added_becomes_the_default(guide, window, monkeypatch):
    added = Credential("TACACS", username="jsmith")

    class FakeDialog:
        def __init__(self, parent, store, credential=None, title=""):
            self.credential = added
            self.store = store

        def exec_(self):
            self.store.credentials.put(self.credential)
            return True

    monkeypatch.setattr(setup_guide, "CredentialDialog", FakeDialog)
    guide.show_step(CREDENTIALS)
    assert not guide.default_combo.isEnabled()
    guide.add_credential()
    book = window.session_store.credentials
    assert book.default_id == added.id
    assert guide.credential_list.count() == 1 and "jsmith" in guide.credential_list.item(0).text()
    assert guide.default_combo.currentData() == added.id
    guide.default_combo.setCurrentIndex(0)
    guide.choose_default(0)
    assert book.default_id == ""
    assert window.terminal_tab.manager.filled  # The session tree shows the change


def test_imports_count_the_sessions_added(guide, window):
    guide.show_step(SESSIONS)
    assert guide.putty_button.isEnabled() and "1 saved session" in guide.putty_note.text()
    guide.putty_button.click()
    guide.import_ansible()
    guide.import_securecrt()  # Cancelled: adds nothing
    manager = window.terminal_tab.manager
    assert [name for name, _ in manager.imported] == ["putty", "ansible", "securecrt"]
    assert all(parent is guide for _, parent in manager.imported)  # Its questions go over the guide
    assert guide.sessions_added == 4
    assert "Added 4 sessions" in guide.sessions_status.text()
    assert window.rdp_tab.manager.filled
    assert SESSIONS in guide.done_steps()


def test_no_putty_sessions(window, monkeypatch):
    monkeypatch.setattr(setup_guide, "read_putty_sessions", lambda: [])
    guide = SetupGuide(window)
    guide.show_step(SESSIONS)
    assert not guide.putty_button.isEnabled() and "no saved sessions" in guide.putty_note.text()
    guide.deleteLater()


def test_tribe_step_connects_with_the_key_file(guide, window, monkeypatch):
    from nomad.ui import tribe_join_dialog

    class Key:
        hosts = ["10.1.1.5"]

    def connect(parent, main_window, title=""):
        assert parent is guide and main_window is window
        window.key = Key()
        return True

    monkeypatch.setattr(tribe_join_dialog, "connect_to_tribe", connect)
    guide.show_step(TRIBE)
    assert not guide.tribe_status.text()
    guide.tribe_button.click()
    assert "10.1.1.5" in guide.tribe_status.text()
    assert guide.tribe_button.text() == "Connect with Another Key File..."
    assert guide.step_list.item(TRIBE).icon().cacheKey() == guide.marks[True].cacheKey()


def test_preferences_apply_without_offering_a_restart(guide, window):
    guide.show_step(PREFERENCES)
    guide.text_size_combo.setCurrentIndex(guide.text_size_combo.findData(1.25))
    guide.choose_text_size(0)
    assert window.text_scale == 1.25
    guide.admin_check.click()
    assert window.start_as_admin_calls == [(True, False)]  # A restart now would close the guide
    assert "next time" in guide.admin_note.text()


def test_summary_says_what_was_set_up(guide, window):
    window.session_store.credentials.put(Credential("TACACS", username="jsmith"), default=True)
    guide.show_step(FINISHED)
    text = guide.summary.text()
    assert "1 saved credential; new sessions start with TACACS." in text
    assert "No master password" in text and "Not in a tribe" in text and "No saved sessions" in text
