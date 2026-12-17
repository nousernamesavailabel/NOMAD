"""Editing the default login commands: what every terminal session types after it connects, unless the session has
its own (or none). See terminal.login_commands."""
from PyQt5.QtGui import QFontDatabase
from PyQt5.QtWidgets import QDialog, QDialogButtonBox, QLabel, QMessageBox, QPlainTextEdit, QVBoxLayout

from ..terminal.login_commands import LOGIN_DEFAULT, command_lines
from ..terminal.sessions import RDP

EXPLANATION = ("Sent to every terminal session after it connects, and again after every reconnection. NOMAD waits "
               "for the device's prompt first (so on Telnet or a console, until you've logged in), then sends one "
               "command at a time, each after the prompt comes back.\n\n"
               "A session can have its own commands, or none, instead: Edit Session > Login commands.")
PLACEHOLDER = "One command per line, such as:\nterminal monitor\nterminal length 0"


def command_editor(text=""):
    editor = QPlainTextEdit(text)
    editor.setPlaceholderText(PLACEHOLDER)
    editor.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
    editor.setLineWrapMode(QPlainTextEdit.NoWrap)
    return editor


def tidy(text):
    """The commands as they're kept: one per line, no blank lines."""
    return "\n".join(command_lines(text))


class LoginCommandsDialog(QDialog):
    def __init__(self, parent, store):
        super().__init__(parent)
        self.store = getattr(store, "source", store)  # Not a folder view: it would keep the change to itself
        self.setWindowTitle("Default Login Commands")
        self.setMinimumWidth(480)
        layout = QVBoxLayout(self)
        explanation = QLabel(EXPLANATION)
        explanation.setWordWrap(True)
        layout.addWidget(explanation)
        self.editor = command_editor(self.store.login_commands)
        layout.addWidget(self.editor, 1)
        users = sum(1 for session in self.store.sessions if session.protocol != RDP
                    and getattr(session, "login_commands_mode", LOGIN_DEFAULT) == LOGIN_DEFAULT)
        count = QLabel(f"{users} saved session{'s use' if users != 1 else ' uses'} the default, as do quick "
                       "connections.")
        count.setWordWrap(True)
        layout.addWidget(count)
        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def save(self):
        previous = self.store.login_commands
        self.store.login_commands = tidy(self.editor.toPlainText())
        try:
            self.store.save()
        except OSError as error:
            self.store.login_commands = previous
            QMessageBox.critical(self, "Default Login Commands", f"Couldn't save them: {error}")
            return
        self.accept()


def edit_default_login_commands(parent, store):
    """Returns whether they were saved."""
    return LoginCommandsDialog(parent, store).exec_() == QDialog.Accepted
