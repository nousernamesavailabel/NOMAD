"""Login commands: recognizing a prompt, which commands a session sends, and keeping them (saved sessions, backups,
shared session files, the session editor and the default's editor). Sending them is in test_terminal_sending."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PyQt5.QtCore import QSettings  # noqa: E402
from PyQt5.QtWidgets import QApplication, QWidget  # noqa: E402

from nomad.terminal.backup import read_backup, restore_backup, write_backup  # noqa: E402
from nomad.terminal.commands import CommandStore  # noqa: E402
from nomad.terminal.highlight import HighlightStore  # noqa: E402
from nomad.terminal.login_commands import LOGIN_DEFAULT, LOGIN_NONE, LOGIN_OWN, command_lines, commands_for, \
    looks_like_prompt  # noqa: E402
from nomad.terminal.sessions import TELNET, TERMINAL_PROTOCOLS, Session, SessionFolderStore, SessionStore  # noqa: E402
from nomad.terminal.share import read_share, write_share  # noqa: E402
from nomad.ui.login_commands_dialog import LoginCommandsDialog  # noqa: E402
from nomad.ui.session_dialog import SessionDialog  # noqa: E402


@pytest.fixture
def store(tmp_path):
    return SessionStore(str(tmp_path / "sessions.json"))


@pytest.fixture
def parent():
    app = QApplication.instance() or QApplication([])
    widget = QWidget()
    yield widget
    widget.deleteLater()
    app.processEvents()


@pytest.mark.parametrize("line", ["sw1#", "sw1>", "sw1(config)#", "admin@PA-VM> ", "user@host:~$ ", "[root@srv ~]# ",
                                  "rommon 1 >", "C:\\Users\\me>", "fw1/pri/act#", "R1%"])
def test_prompts(line):
    assert looks_like_prompt(line + "     ", len(line))


@pytest.mark.parametrize("line", ["Username: ", "Password:", "login: ", "####################", "*** Authorized ***",
                                  "<<< WARNING >>>", " --More-- ", "", "Press RETURN to get started!",
                                  "x" * 120 + "#"])
def test_not_prompts(line):
    assert not looks_like_prompt(line, len(line))


def test_something_typed_after_the_prompt_isnt_a_waiting_prompt():
    assert not looks_like_prompt("sw1#sh", 6)
    assert not looks_like_prompt("sw1#", 2)  # The cursor isn't after it


def test_commands_for_each_choice():
    assert command_lines("  terminal monitor \n\n terminal length 0\n") == ["terminal monitor", "terminal length 0"]
    session = Session("sw1", login_commands="show clock")
    assert commands_for(session, "terminal monitor") == ["terminal monitor"]
    session.login_commands_mode = LOGIN_OWN
    assert commands_for(session, "terminal monitor") == ["show clock"]
    session.login_commands_mode = LOGIN_NONE
    assert commands_for(session, "terminal monitor") == []


def test_store_keeps_the_default_and_each_session_choice(store):
    store.login_commands = "terminal monitor"
    store.put(Session("sw1", host="10.0.0.1", login_commands_mode=LOGIN_OWN, login_commands="show clock"))
    again = SessionStore(store.path)
    assert again.login_commands == "terminal monitor"
    assert again.sessions[0].login_commands_mode == LOGIN_OWN and again.sessions[0].login_commands == "show clock"


def test_backup_keeps_the_default(tmp_path, store):
    store.login_commands = "terminal monitor\nterminal length 0"
    store.put(Session("sw1", host="10.0.0.1", login_commands_mode=LOGIN_NONE))
    commands, highlights = CommandStore(str(tmp_path / "c.json")), HighlightStore(str(tmp_path / "h.json"))
    settings = QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat)
    write_backup(str(tmp_path / "b.nomad"), "backup-pass", store, commands, highlights, settings)
    target = SessionStore(str(tmp_path / "other" / "sessions.json"))
    restore_backup(read_backup(str(tmp_path / "b.nomad"), "backup-pass"), target,
                   CommandStore(str(tmp_path / "other" / "c.json")), HighlightStore(str(tmp_path / "other" / "h.json")),
                   QSettings(str(tmp_path / "other" / "s.ini"), QSettings.IniFormat))
    assert SessionStore(target.path).login_commands == "terminal monitor\nterminal length 0"
    assert target.sessions[0].login_commands_mode == LOGIN_NONE


def test_shared_sessions_keep_their_login_commands(tmp_path):
    path = str(tmp_path / "shared.json")
    write_share(path, [Session("sw1", protocol=TELNET, host="10.0.0.1", port=23, login_commands_mode=LOGIN_OWN,
                               login_commands="terminal monitor\nterminal length 0")])
    session = read_share(path).sessions[0].session
    assert session.login_commands_mode == LOGIN_OWN
    assert session.login_commands == "terminal monitor\nterminal length 0"


def test_session_dialog_shows_the_default_and_keeps_its_own(parent, store):
    store.login_commands = "terminal monitor"
    view = SessionFolderStore(store, TERMINAL_PROTOCOLS)
    dialog = SessionDialog(parent, Session("sw1", host="10.0.0.1"), [], "Edit Session", view)
    assert dialog.login_mode_combo.currentData() == LOGIN_DEFAULT
    assert dialog.login_commands_input.toPlainText() == "terminal monitor"
    assert dialog.login_commands_input.isReadOnly()
    dialog.login_mode_combo.setCurrentIndex(dialog.login_mode_combo.findData(LOGIN_OWN))
    assert dialog.login_commands_input.toPlainText() == "terminal monitor"  # Starts from the default's
    assert not dialog.login_commands_input.isReadOnly()
    dialog.login_commands_input.setPlainText("terminal monitor\n\nterminal length 0\n")
    dialog.login_mode_combo.setCurrentIndex(dialog.login_mode_combo.findData(LOGIN_NONE))
    assert dialog.login_commands_input.isHidden()
    dialog.login_mode_combo.setCurrentIndex(dialog.login_mode_combo.findData(LOGIN_OWN))
    assert dialog.login_commands_input.toPlainText() == "terminal monitor\n\nterminal length 0\n"
    dialog.save()
    assert dialog.session.login_commands_mode == LOGIN_OWN
    assert dialog.session.login_commands == "terminal monitor\nterminal length 0"


def test_default_dialog_saves_to_the_store_behind_a_folder_view(parent, store):
    view = SessionFolderStore(store, TERMINAL_PROTOCOLS)
    dialog = LoginCommandsDialog(parent, view)
    dialog.editor.setPlainText("terminal monitor\n\n")
    dialog.save()
    assert store.login_commands == "terminal monitor"
    assert SessionStore(store.path).login_commands == "terminal monitor"


def test_session_dialog_fits_the_screen_with_save_in_view(parent, store):
    from nomad.terminal.sessions import SERIAL, SSH
    dialog = SessionDialog(parent, Session("sw1", protocol=SSH, host="10.0.0.1"), [], "Edit Session", store)
    dialog.show()
    QApplication.processEvents()
    screen = QApplication.primaryScreen().availableGeometry()
    assert dialog.height() <= screen.height() * 0.9 + 1
    assert dialog.buttons.isVisible() and dialog.buttons.parentWidget() is dialog  # Not inside the scrolling part
    telnet_room = []
    for protocol in (TELNET, SERIAL, TELNET):
        dialog.protocol_combo.setCurrentText(protocol)
        telnet_room.append(dialog.pages.sizeHint().height())
    assert telnet_room[0] == telnet_room[2] < telnet_room[1]  # Telnet doesn't keep room for the serial settings
    dialog.close()
