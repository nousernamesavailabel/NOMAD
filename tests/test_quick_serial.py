"""Quick connect with Serial picked offers the computer's COM ports and a speed instead of a text box."""
import pytest
from PyQt5.QtCore import QSettings
from PyQt5.QtWidgets import QApplication, QWidget

from nomad.terminal.sessions import SERIAL, SSH, SessionStore
from nomad.ui import session_dialog
from nomad.ui.session_manager import SessionManager

PORTS = [("COM3", "USB Serial Port (COM3)"), ("COM12", "COM12")]


class Page(QWidget):
    def __init__(self):
        super().__init__()
        self.opened = []

    def open_session(self, session, saved=False, into=None):
        self.opened.append(session)


@pytest.fixture
def manager(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication([])
    ports = list(PORTS)
    monkeypatch.setattr(session_dialog, "serial_ports", lambda: ports)
    page = Page()
    manager = SessionManager(page, SessionStore(str(tmp_path / "sessions.json")))
    manager.ports = ports
    yield manager
    page.close()
    page.deleteLater()
    app.processEvents()


def test_serial_shows_the_port_list(manager):
    assert not manager.quick_serial.isVisibleTo(manager) and manager.quick_input.isVisibleTo(manager)
    manager.quick_protocol.setCurrentText(SERIAL)
    assert manager.quick_serial.isVisibleTo(manager) and manager.quick_baud.isVisibleTo(manager)
    assert not manager.quick_input.isVisibleTo(manager)
    combo = manager.quick_serial
    assert [combo.itemText(row) for row in range(combo.count())] == ["COM3  (USB Serial Port)", "COM12"]
    assert combo.port() == "COM3"  # The first one is picked

    combo.setCurrentIndex(1)
    manager.quick_baud.setCurrentText("115200")
    manager.quick_connect()
    session = manager.page.opened[-1]
    assert (session.protocol, session.serial_port, session.baud_rate) == (SERIAL, "COM12", 115200)

    manager.quick_protocol.setCurrentText(SSH)
    assert manager.quick_input.isVisibleTo(manager) and not manager.quick_serial.isVisibleTo(manager)


def test_typed_ports_and_mistakes(manager):
    manager.quick_protocol.setCurrentText(SERIAL)
    combo = manager.quick_serial
    combo.setEditText("com7:19200")  # Typed with its own speed
    manager.quick_connect()
    session = manager.page.opened[-1]
    assert (session.serial_port, session.baud_rate) == ("COM7", 19200)

    combo.setEditText("COM9")  # Not plugged in, so not listed; the speed box gives the speed
    manager.quick_connect()
    assert (manager.page.opened[-1].serial_port, manager.page.opened[-1].baud_rate) == ("COM9", 9600)

    count = len(manager.page.opened)
    combo.setEditText("")
    manager.quick_connect()
    assert "Pick a COM port" in manager.quick_status.text() and len(manager.page.opened) == count
    combo.setCurrentIndex(0)
    manager.quick_baud.setCurrentText("fast")
    manager.quick_connect()
    assert "isn't a speed" in manager.quick_status.text() and len(manager.page.opened) == count


def test_plugging_in_a_cable_shows_up_and_the_last_port_is_kept(manager, tmp_path):
    manager.quick_protocol.setCurrentText(SERIAL)
    manager.ports.append(("COM4", "Prolific USB-to-Serial"))
    manager.quick_serial.fill()
    assert manager.quick_serial.findData("COM4") >= 0

    manager.quick_serial.setCurrentIndex(manager.quick_serial.findData("COM4"))
    manager.quick_baud.setCurrentText("38400")
    settings = QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat)
    manager.save_settings(settings)
    manager.quick_protocol.setCurrentText(SSH)
    manager.quick_serial.setCurrentIndex(0)
    manager.quick_baud.setCurrentText("9600")
    manager.restore_settings(settings)
    assert manager.quick_protocol.currentText() == SERIAL
    assert manager.quick_serial.port() == "COM4" and manager.quick_baud.currentText() == "38400"


def line_action(manager, field, value):
    return next(action for action in manager.line_actions if action.data() == (field, value))


def test_connect_button_connects_every_protocol(manager):
    # A typed address: Connect at the end of its line, and no serial line under it
    assert manager.quick_button.isVisibleTo(manager) and not manager.quick_serial_options.isVisibleTo(manager)
    manager.quick_input.setText("admin@10.0.0.1")
    manager.quick_button.click()
    assert (manager.page.opened[-1].host, manager.page.opened[-1].username) == ("10.0.0.1", "admin")

    # Serial: the speed, line settings and Connect on a line of their own
    manager.quick_protocol.setCurrentText(SERIAL)
    assert not manager.quick_button.isVisibleTo(manager)
    assert manager.serial_button.isVisibleTo(manager) and manager.quick_line_button.isVisibleTo(manager)
    manager.serial_button.click()
    session = manager.page.opened[-1]
    assert (session.protocol, session.serial_port, session.baud_rate) == (SERIAL, "COM3", 9600)

    manager.quick_protocol.setCurrentText("Telnet")
    assert manager.quick_button.isVisibleTo(manager) and not manager.quick_serial_options.isVisibleTo(manager)


def test_line_settings_go_into_the_session_and_are_kept(manager, tmp_path):
    manager.quick_protocol.setCurrentText(SERIAL)
    assert manager.quick_line_button.text() == "8N1"
    line_action(manager, "data_bits", 7).trigger()
    line_action(manager, "parity", "Even").trigger()
    line_action(manager, "flow_control", "RTS/CTS").trigger()
    line_action(manager, "local_echo", None).trigger()
    assert manager.quick_line_button.text() == "7E1 RTS"
    manager.quick_connect()
    session = manager.page.opened[-1]
    assert (session.data_bits, session.parity, session.stop_bits, session.flow_control, session.local_echo) == \
        (7, "Even", 1, "RTS/CTS", True)

    settings = QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat)
    manager.save_settings(settings)
    manager.reset_line_settings()
    assert manager.quick_line_button.text() == "8N1" and manager.quick_line["local_echo"]  # Echo isn't part of 8N1
    manager.restore_settings(settings)
    assert manager.quick_line_button.text() == "7E1 RTS"
    manager.tick_line_menu()
    assert line_action(manager, "parity", "Even").isChecked() and not line_action(manager, "parity", "None").isChecked()

    manager.quick_protocol.setCurrentText(SSH)  # Typed "COM5" still uses the line settings
    manager.quick_connect(text="COM5")
    assert (manager.page.opened[-1].serial_port, manager.page.opened[-1].parity) == ("COM5", "Even")


def test_plugging_in_a_cable_picks_it_and_unplugging_says_so(manager):
    manager.page.show()
    manager.quick_protocol.setCurrentText(SERIAL)
    assert manager.port_timer.isActive()
    manager.check_ports()  # Nothing changed: nothing said
    assert not manager.quick_status.isVisible()

    manager.ports.append(("COM5", "USB Serial Port (COM5)"))
    manager.check_ports()
    assert manager.quick_serial.port() == "COM5"
    assert "Found COM5" in manager.quick_status.text() and manager.quick_status.isVisible()

    manager.ports.remove(("COM5", "USB Serial Port (COM5)"))
    manager.check_ports()
    assert "COM5 was unplugged" in manager.quick_status.text()

    manager.ports.clear()
    manager.quick_protocol.setCurrentText(SSH)
    assert not manager.port_timer.isActive()
    manager.quick_protocol.setCurrentText(SERIAL)
    assert "No COM ports found" in manager.quick_status.text() and manager.quick_status.isVisible()


class View:
    def __init__(self, session, state):
        self.session, self.state = session, state


def test_a_port_already_open_switches_to_its_tab(manager):
    from nomad.terminal.sessions import quick_serial_session
    from nomad.ui.terminal_view import CONNECTED, DISCONNECTED
    views, shown = [], []
    manager.page.all_views = lambda: views
    manager.page.show_open_view = shown.append
    manager.quick_protocol.setCurrentText(SERIAL)
    views.append(View(quick_serial_session("COM3"), DISCONNECTED))  # A closed tab doesn't hold the port
    manager.quick_connect()
    assert len(manager.page.opened) == 1 and not shown

    views.append(View(quick_serial_session("com3"), CONNECTED))
    manager.quick_connect()
    assert len(manager.page.opened) == 1 and shown == [views[-1]]
    assert "already open" in manager.quick_status.text()


def test_serial_console_dialog(manager, monkeypatch):
    from nomad.ui.serial_quick_dialog import SerialQuickDialog
    dialog = SerialQuickDialog(None, "COM12", "115200", {"parity": "Odd"})
    assert dialog.port_combo.port() == "COM12" and dialog.parity_combo.currentText() == "Odd"
    dialog.port_combo.setEditText("")
    dialog.accept()
    assert dialog.session is None and "Pick a COM port" in dialog.error_label.text()
    dialog.port_combo.setEditText("COM7 19200")
    dialog.accept()
    assert (dialog.session.serial_port, dialog.session.baud_rate, dialog.session.parity) == ("COM7", 19200, "Odd")
    dialog.deleteLater()

    def chose(self):
        self.stop_bits_combo.setCurrentText("2")
        self.port_combo.setCurrentIndex(self.port_combo.findData("COM12"))
        self.accept()
        return SerialQuickDialog.Accepted
    monkeypatch.setattr(SerialQuickDialog, "exec_", chose)
    manager.serial_connect_dialog()
    session = manager.page.opened[-1]
    assert (session.serial_port, session.stop_bits) == ("COM12", 2)
    assert manager.quick_serial.port() == "COM12" and manager.quick_line_button.text() == "8N2"
