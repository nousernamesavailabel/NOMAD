"""The terminal widget with a mouse: selecting text while the device keeps printing."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PyQt5.QtCore import QEvent, QPoint, QPointF, Qt  # noqa: E402
from PyQt5.QtGui import QMouseEvent  # noqa: E402
from PyQt5.QtTest import QTest  # noqa: E402
from PyQt5.QtWidgets import QApplication  # noqa: E402

from nomad.terminal.sessions import SSH, Session  # noqa: E402
from nomad.ui.terminal_view import SessionView  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def make_view(app, scrollback):
    view = SessionView(Session("t", SSH, "h", scrollback=scrollback))
    view.resize(800, 500)
    view.show()
    app.processEvents()
    return view


def print_lines(view, first, count):
    # Numbered first, so a selection that slips onto another line copies different text
    view.on_data("".join(f"{number:04d} line\r\n" for number in range(first, first + count)).encode())


def cell(view, row, column):
    terminal = view.view
    return QPoint(int((column + 0.5) * terminal.cell_width), int((row + 0.5) * terminal.cell_height))


def start_selecting(view):
    """Press on the top row and drag along it, leaving the button down. Returns the text selected."""
    terminal = view.view
    QTest.mousePress(terminal, Qt.LeftButton, Qt.NoModifier, cell(view, 0, 0))
    # A move with the button held (QTest.mouseMove sends one with no buttons)
    QApplication.sendEvent(terminal, QMouseEvent(QEvent.MouseMove, QPointF(cell(view, 0, 5)), Qt.NoButton,
                                                 Qt.LeftButton, Qt.NoModifier))
    return terminal.selected_text()


def release(view):
    QTest.mouseRelease(view.view, Qt.LeftButton, Qt.NoModifier, cell(view, 0, 6))


def test_output_while_selecting_keeps_the_selection(app):
    view = make_view(app, 1000)
    print_lines(view, 0, 40)
    selected = start_selecting(view)
    assert selected[:4].isdigit()
    print_lines(view, 40, 5)  # The device prints while the mouse button is still down (this used to crash)
    release(view)
    assert view.view.selection is not None
    assert QApplication.clipboard().text() == selected  # The same text, though it has scrolled up
    view.shutdown()


def test_selection_follows_its_text_when_the_scrollback_is_full(app):
    view = make_view(app, 10)
    print_lines(view, 0, 60)  # The 10-line scrollback is full: every new line drops the oldest
    selected = start_selecting(view)
    print_lines(view, 60, 3)
    release(view)
    assert QApplication.clipboard().text() == selected
    view.shutdown()


def test_selected_text_scrolling_away_entirely(app):
    view = make_view(app, 10)
    print_lines(view, 0, 60)
    QApplication.clipboard().setText("before")
    start_selecting(view)
    print_lines(view, 60, 50)  # Far more than the scrollback holds: the selected text has gone
    release(view)
    assert view.view.selection is None
    assert QApplication.clipboard().text() == "before"  # Nothing wrong copied
    view.shutdown()


def test_clear_scrollback_drops_a_selection_there(app):
    view = make_view(app, 1000)
    print_lines(view, 0, 60)
    view.view.set_offset(20)  # Scrolled back, selecting old text
    start_selecting(view)
    release(view)
    view.clear_scrollback()
    assert view.view.selection is None
    view.shutdown()


def test_ctrl_shift_a_selects_and_copies_everything(app):
    view = make_view(app, 1000)
    print_lines(view, 0, 60)  # More than the screen holds, so some is in the scrollback
    view.on_data(b"R1#")
    sent = []
    view.view.key_input.connect(sent.append)
    QTest.keyClick(view.view, Qt.Key_A, Qt.ControlModifier | Qt.ShiftModifier)
    expected = "\n".join(f"{number:04d} line" for number in range(60)) + "\nR1#"
    assert QApplication.clipboard().text() == expected  # No empty rows from under the prompt
    assert view.view.selected_text() == expected
    assert sent == []  # Not sent to the device as Ctrl+A
    QTest.keyClick(view.view, Qt.Key_A, Qt.ControlModifier)
    assert sent == ["\x01"]  # Ctrl+A on its own still goes to the device
    view.shutdown()


def test_select_all_on_an_empty_terminal(app):
    view = make_view(app, 1000)
    QApplication.clipboard().setText("before")
    assert view.view.select_all() is False
    assert view.view.selection is None
    assert QApplication.clipboard().text() == "before"
    view.shutdown()


def test_select_all_is_in_the_tab_menu(app):
    from PyQt5.QtWidgets import QMenu
    view = make_view(app, 1000)
    print_lines(view, 0, 5)
    menu, actions = QMenu(), {}
    view.add_tab_actions(menu, actions)
    select_all = next(action for action in actions if action.text().startswith("Select All"))
    actions[select_all]()
    assert QApplication.clipboard().text() == "\n".join(f"{number:04d} line" for number in range(5))
    view.shutdown()


class StuckTransport:
    """Connects slowly (no answer yet, or waiting on a password), then reports whether it was closed."""
    enter = "\r"
    description = notice = close_reason = ""

    def __init__(self, release, asks):
        self.release, self.asks, self.closed = release, asks, False

    def connect(self):
        self.release.wait(5)
        if self.asks:
            self.answer = self.prompter.secret("Password", "Password:", False)

    def read(self):
        return b""

    def close(self):
        self.closed = True


@pytest.mark.parametrize("asks", [False, True])
def test_closing_while_connecting_lets_the_connection_finish_alone(app, monkeypatch, asks):
    import threading
    import nomad.ui.terminal_view as terminal_view
    release = threading.Event()
    transports = []

    def make(session, prompter, size, vault):
        transport = StuckTransport(release, asks)
        transport.prompter = prompter
        transports.append(transport)
        return transport

    monkeypatch.setattr(terminal_view, "make_transport", make)
    view = make_view(app, 100)
    view.connect_session()
    thread = view.thread
    view.shutdown()  # Closing the tab: this used to destroy the still-running thread, taking the program down
    view.deleteLater()
    app.processEvents()
    assert thread.parent() is None and thread.isRunning()
    release.set()  # The device finally answers (or the password is asked for, for a view that's gone)
    assert thread.wait(3000)
    app.processEvents()
    assert transports[0].closed
    if asks:
        assert transports[0].answer is None


def wheel(view, notches, modifiers=Qt.NoModifier, delta=120):
    from PyQt5.QtGui import QWheelEvent
    terminal = view.view
    position = QPointF(cell(view, 2, 4))
    for _ in range(abs(notches)):
        event = QWheelEvent(position, QPointF(terminal.mapToGlobal(position.toPoint())), QPoint(),
                            QPoint(0, delta if notches > 0 else -delta), Qt.NoButton, modifiers, Qt.NoScrollPhase,
                            False)
        QApplication.sendEvent(terminal, event)


def test_mouse_wheel_scrolls_the_scrollback_or_a_full_screen_program(app):
    view = make_view(app, 1000)
    sent = []
    view.view.key_input.connect(sent.append)
    print_lines(view, 0, 100)
    wheel(view, 1)
    assert view.view.offset == 3 and not sent  # At a shell: NOMAD's scrollback
    wheel(view, -1)
    view.on_data(b"\x1b[?1049h\x1b[?1006h\x1b[?1000h")  # Claude Code, tmux, vim with the mouse on
    wheel(view, 1)
    assert view.view.offset == 0 and sent == ["\x1b[<64;5;3M"]
    for _ in range(3):
        wheel(view, -1, delta=40)  # A touchpad: a third of a notch at a time
    assert sent[1:] == ["\x1b[<65;5;3M"]
    wheel(view, 1, Qt.ShiftModifier)  # Shift: NOMAD's scrollback even then
    assert view.view.offset == 3 and len(sent) == 2
    view.close()


def test_cells_are_measured_at_the_screen_dpi_the_terminal_draws_at(app):
    """On a high-resolution screen the font is drawn bigger in pixels; cells measured at another DPI put the
    cursor off from the text, further out with every column."""
    from PyQt5.QtGui import QFontMetricsF, QPaintDevice
    from nomad.terminal.model import TerminalModel
    from nomad.ui.terminal_view import TerminalView

    class Screen(TerminalView):
        dpi = 96

        def metric(self, which):
            if which in (QPaintDevice.PdmDpiX, QPaintDevice.PdmDpiY):
                return self.dpi
            return super().metric(which)

    view = Screen(TerminalModel(80, 24, 100))
    view.resize(800, 500)
    view.show()
    app.processEvents()
    narrow = view.cell_width
    view.dpi = 144  # Moved to a 150% screen, or Windows scaling changed
    grids = []
    view.grid_changed.connect(lambda columns, rows: grids.append(columns))
    view.repaint()
    app.processEvents()
    assert view.cell_width > narrow
    assert view.cell_width == QFontMetricsF(view.fonts[(False, False)], view).horizontalAdvance("M")
    assert grids and grids[-1] == int(view.width() // view.cell_width)  # Fewer columns fit now
    view.close()
