"""The master password dialogs' security key parts: Use Security Key on the unlock prompt, and adding, renaming and
removing keys in Saved Password Protection. The key itself is faked (security_key.register / read_secret)."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PyQt5.QtWidgets import QApplication, QInputDialog, QMessageBox  # noqa: E402

from nomad.terminal import credentials, security_key  # noqa: E402
from nomad.terminal.sessions import SSH, Session, SessionStore  # noqa: E402
from nomad.ui import vault_dialog  # noqa: E402

SECRET = b"\x42" * 32


@pytest.fixture
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def store(app, tmp_path, monkeypatch):
    store = SessionStore(str(tmp_path / "sessions.json"))
    store.put(Session("a", SSH, "10.0.0.1", saved_password=credentials.protect("alpha")))
    store.vault.set_password(store.sessions, "correct horse")
    monkeypatch.setattr(security_key, "unavailable_reason", lambda: None)
    monkeypatch.setattr(security_key, "register",
                        lambda name, handle=None: {"credential": "Y3JlZA==", "salt": "c2FsdA==", "secret": SECRET})
    monkeypatch.setattr(security_key, "read_secret", lambda keys, handle=None: (keys[0]["credential"], SECRET))
    return store


def finish(dialog):
    for _ in range(200):
        if dialog.worker is None or not dialog.worker.isRunning():
            break
        dialog.worker.wait(50)
    QApplication.processEvents()
    QApplication.processEvents()


def test_adding_renaming_and_removing_a_key(store, monkeypatch):
    names = iter([("Desk YubiKey", True), ("Spare", True)])
    monkeypatch.setattr(QInputDialog, "getText", lambda *args, **kwargs: next(names))
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.Yes)
    dialog = vault_dialog.SecurityDialog(None, store)
    assert dialog.keys_list.count() == 1 and dialog.selected_key() is None  # The "No security keys yet" line
    assert not dialog.remove_key_button.isEnabled()
    dialog.add_key()
    finish(dialog)
    assert [key["name"] for key in store.vault.security_keys] == ["Desk YubiKey"]
    assert "Added Desk YubiKey" in dialog.key_status.text()
    dialog.keys_list.setCurrentRow(0)
    dialog.rename_key()
    assert [key["name"] for key in store.vault.security_keys] == ["Spare"]
    reopened = SessionStore(store.path)
    assert [key["name"] for key in reopened.vault.security_keys] == ["Spare"]  # Saved
    dialog.keys_list.setCurrentRow(0)
    dialog.remove_key()
    assert store.vault.security_keys == []
    dialog.deleteLater()


def test_unlock_dialog_uses_the_security_key(store):
    without_keys = vault_dialog.UnlockDialog(None, store)
    assert without_keys.key_button.isHidden()
    without_keys.deleteLater()
    store.vault.add_security_key("YubiKey", "Y3JlZA==", "c2FsdA==", SECRET)
    store.vault.lock()
    dialog = vault_dialog.UnlockDialog(None, store)
    assert not dialog.key_button.isHidden()
    dialog.use_security_key()
    finish(dialog)
    assert store.vault.unlocked and dialog.result() == dialog.Accepted
    assert store.vault.reveal(store.sessions[0].saved_password) == "alpha"
    dialog.deleteLater()


def test_unlock_dialog_reports_a_failed_key(store, monkeypatch):
    store.vault.add_security_key("YubiKey", "Y3JlZA==", "c2FsdA==", SECRET)
    store.vault.lock()

    def cancelled(keys, handle=None):
        raise security_key.SecurityKeyError("The security key request was cancelled or timed out.")

    monkeypatch.setattr(security_key, "read_secret", cancelled)
    dialog = vault_dialog.UnlockDialog(None, store)
    dialog.use_security_key()
    finish(dialog)
    assert not store.vault.unlocked and "cancelled" in dialog.error.text()
    assert dialog.key_button.isEnabled() and dialog.field.isEnabled()
    monkeypatch.setattr(security_key, "read_secret", lambda keys, handle=None: (keys[0]["credential"], b"\x00" * 32))
    dialog.use_security_key()
    finish(dialog)
    assert not store.vault.unlocked and "isn't set up" in dialog.error.text()
    dialog.deleteLater()
