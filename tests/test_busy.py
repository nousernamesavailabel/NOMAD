"""Loading visuals (nomad.ui.busy): the veil over a widget being read again, the spinner at the start of a status
line, and run_in_background(busy=...) putting the veil up and taking it down."""
import os
import threading
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PyQt5.QtTest import QTest  # noqa: E402
from PyQt5.QtWidgets import QApplication, QLabel, QTableWidget, QVBoxLayout, QWidget  # noqa: E402

from nomad.ui import busy  # noqa: E402
from nomad.ui.busy import BusyOverlay, busy_overlay, label_spinner  # noqa: E402
from nomad.ui.common import run_in_background  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def holder(app):
    widget = QWidget()
    layout = QVBoxLayout(widget)
    widget.label = QLabel("Reading the devices...")
    widget.table = QTableWidget(5, 3)
    layout.addWidget(widget.label)
    layout.addWidget(widget.table)
    widget.resize(500, 400)
    widget.show()
    yield widget
    widget.close()
    widget.deleteLater()


def settle(condition, ms=3000):
    deadline = time.monotonic() + ms / 1000
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        QTest.qWait(20)


def test_the_veil_waits_a_moment_and_covers_the_widget(holder):
    overlay = busy_overlay(holder.table)
    assert busy_overlay(holder.table) is overlay  # One per widget
    overlay.start("Reading...", "a")
    assert not overlay.shown  # Quick answers never show it
    QTest.qWait(busy.SHOW_AFTER_MS + 100)
    assert overlay.shown and overlay.geometry() == holder.table.rect()
    assert overlay.label.text() == "Reading..."
    holder.resize(700, 500)
    QTest.qWait(50)
    assert overlay.geometry() == holder.table.rect()  # Follows the widget's size
    overlay.start("Adding up...", "b")
    overlay.stop("a")
    assert overlay.shown and overlay.label.text() == "Adding up..."  # Still at the other
    overlay.stop("b")
    assert not overlay.shown and not overlay.active


def test_quick_work_never_shows_the_veil(holder):
    overlay = busy_overlay(holder.table)
    overlay.start("Reading...")
    QTest.qWait(30)
    overlay.stop()
    QTest.qWait(busy.SHOW_AFTER_MS + 100)
    assert not overlay.shown


def test_run_in_background_puts_the_veil_up_and_down(holder):
    release = threading.Event()
    results = []
    run_in_background(lambda: release.wait(5) and "done", results.append, busy=(holder.table, "Reading the table..."))
    overlay = holder.table.busy_overlay
    assert isinstance(overlay, BusyOverlay)
    settle(lambda: overlay.shown)
    assert overlay.label.text() == "Reading the table..."
    release.set()
    settle(lambda: results == ["done"])
    settle(lambda: not overlay.shown)


def test_run_in_background_takes_the_veil_down_when_it_fails(holder):
    errors = []

    def fail():
        time.sleep(0.4)
        raise OSError("gone")

    run_in_background(fail, None, errors.append, busy=[(holder.table, "Reading...")])
    overlay = holder.table.busy_overlay
    settle(lambda: overlay.shown)
    settle(lambda: errors)
    settle(lambda: not overlay.shown)


def test_label_spinner_moves_the_text_over_while_it_turns(holder):
    label = holder.label
    before = label.contentsMargins().left()
    spinner = label_spinner(label)
    assert label_spinner(label) is spinner
    spinner.start("one")
    spinner.start("two")
    settle(lambda: not spinner.isHidden())
    assert label.contentsMargins().left() == before + spinner.width() + 6
    angle = spinner.angle
    settle(lambda: spinner.angle != angle)  # Turning
    spinner.stop("one")
    assert not spinner.isHidden()  # The other is still going
    spinner.stop("two")
    assert spinner.isHidden() and label.contentsMargins().left() == before


def test_a_task_that_ends_after_its_caller_has_gone_does_not_abort(app):
    """NOMAD closing (or the test process ending) can free a task's signals while it still runs: reporting then is
    skipped, as an error on the pool's thread would make PyQt abort the whole process."""
    from PyQt5 import sip
    from nomad.ui.common import _Task, _TaskSignals

    def fails():
        raise OSError("Can't reach the IPAM server")

    for function in (fails, lambda: "done"):
        signals = _TaskSignals()
        task = _Task(function, signals)
        sip.delete(signals)
        task.run()  # Raised RuntimeError ("wrapped C/C++ object ... has been deleted") before
