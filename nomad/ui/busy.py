"""Showing that something is being worked on in the background, where the user is looking:

- Spinner: a small turning ring, beside a button or a status line.
- BusyOverlay (busy_overlay(widget)): a dimmed veil over a table or graph with a spinner and what's being done, while
  what it shows is read again. It covers only that widget, so the rest of the page can still be used.

Both appear only after SHOW_AFTER_MS, so answers that come back at once don't flicker. The easy way to use the veil is
run_in_background(..., busy=(widget, "Reading...")) (common.py): it goes up while the work runs and comes down after
the answer has been shown.
"""
from PyQt5.QtCore import QEvent, QRectF, Qt, QTimer
from PyQt5.QtGui import QColor, QPainter, QPen
from PyQt5.QtWidgets import QLabel, QSizePolicy, QVBoxLayout, QWidget

from .theme import COLORS

SHOW_AFTER_MS = 250  # Quicker work than this never shows anything
FRAME_MS = 40
STEP_DEGREES = 24
VEIL_ALPHA = 190  # Of 255: what's under the veil can still be made out


class Spinner(QWidget):
    """A turning ring in the accent color. Hidden until start(); stop() hides it again. With delay, it appears only if
    it's still running after SHOW_AFTER_MS."""

    def __init__(self, parent=None, size=14, delay=True):
        super().__init__(parent)
        self.setFixedSize(size, size)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
        self.angle = 0
        self.running = False
        self.timer = QTimer(self)
        self.timer.setInterval(FRAME_MS)
        self.timer.timeout.connect(self.advance)
        self.delay = QTimer(self)
        self.delay.setSingleShot(True)
        self.delay.setInterval(SHOW_AFTER_MS if delay else 0)
        self.delay.timeout.connect(self.appear)
        self.hide()

    def start(self):
        if self.running:
            return
        self.running = True
        self.delay.start()

    def stop(self):
        self.running = False
        self.delay.stop()
        self.timer.stop()
        self.hide()

    def appear(self):
        if self.running:
            self.show()
            self.timer.start()

    def advance(self):
        self.angle = (self.angle + STEP_DEGREES) % 360
        if self.isVisible():  # Its page may be hidden: no painting then
            self.update()

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        width = max(2.0, self.width() / 8)
        rect = QRectF(self.rect()).adjusted(width, width, -width, -width)
        painter.setPen(QPen(QColor(COLORS["border"]), width))
        painter.drawEllipse(rect)
        pen = QPen(QColor(COLORS["accent"]), width)
        pen.setCapStyle(Qt.RoundCap)
        painter.setPen(pen)
        painter.drawArc(rect, -self.angle * 16, 100 * 16)


class BusyOverlay(QWidget):
    """A veil over target (a table, a graph...) with a spinner and what's being done. start(text, key) puts it up
    (after SHOW_AFTER_MS), stop(key) takes that reason away: it comes down once every reason is gone. Each piece of
    work gives its own key, so two at once don't take each other's veil down. Clicks on the veil don't reach what's
    under it (it's about to change)."""

    def __init__(self, target):
        super().__init__(target)
        # Kept by the target: Qt owning it doesn't keep its Python side (and slots) alive
        target.busy_overlay = self
        self.reasons = {}  # key -> text, in the order they came
        self.spinner = Spinner(self, size=26, delay=False)
        self.label = QLabel(self)
        self.label.setAlignment(Qt.AlignCenter)
        self.label.setWordWrap(True)
        self.label.setStyleSheet(f"color: {COLORS['text']}; background: transparent;")
        layout = QVBoxLayout(self)
        layout.addStretch(1)
        layout.addWidget(self.spinner, 0, Qt.AlignHCenter)
        layout.addWidget(self.label)
        layout.addStretch(1)
        self.delay = QTimer(self)
        self.delay.setSingleShot(True)
        self.delay.setInterval(SHOW_AFTER_MS)
        self.delay.timeout.connect(self.appear)
        target.installEventFilter(self)
        self.hide()

    @property
    def active(self):
        return bool(self.reasons)

    @property
    def shown(self):
        """Whether it's up (it may still be out of sight, on a tab behind)."""
        return not self.isHidden()

    def start(self, text="Loading...", key=None):
        self.reasons.pop(key, None)
        self.reasons[key] = text
        self.label.setText(text)
        if self.isHidden() and not self.delay.isActive():  # (Hidden: not put up, as a table on a tab behind)
            self.delay.start()

    def stop(self, key=None):
        self.reasons.pop(key, None)
        if self.reasons:
            self.label.setText(list(self.reasons.values())[-1])
            return
        self.delay.stop()
        self.spinner.stop()
        self.hide()

    def stop_all(self):
        self.reasons.clear()
        self.stop()

    def appear(self):
        if not self.reasons:
            return
        self.cover()
        self.raise_()
        self.show()
        self.spinner.start()

    def cover(self):
        target = self.parentWidget()
        if target is not None:
            self.setGeometry(target.rect())

    def eventFilter(self, watched, event):
        if event.type() == QEvent.Resize and not self.isHidden():
            self.cover()
        return False

    def paintEvent(self, _event):
        painter = QPainter(self)
        veil = QColor(COLORS["background"])
        veil.setAlpha(VEIL_ALPHA)
        painter.fillRect(self.rect(), veil)


def busy_overlay(target):
    """target's veil, made the first time it's wanted."""
    overlay = getattr(target, "busy_overlay", None)
    return overlay if isinstance(overlay, BusyOverlay) else BusyOverlay(target)


class LabelSpinner(Spinner):
    """A spinner at the start of a status line (a QLabel), the text moved over to make room while it turns: a page's
    "Reading..." line shows it's still at it, with no change to the page's layout. start(key) / stop(key) as for
    BusyOverlay: it stops once every piece of work has."""

    def __init__(self, label, size=14):
        super().__init__(label, size=size)
        label.busy_spinner = self  # Kept by the label (see BusyOverlay)
        self.keys = set()
        self.margins = label.contentsMargins()
        label.installEventFilter(self)

    def start(self, key=None):
        self.keys.add(key)
        super().start()

    def stop(self, key=None):
        self.keys.discard(key)
        if self.keys:
            return
        was_shown = not self.isHidden()
        super().stop()
        if was_shown:
            self.parentWidget().setContentsMargins(self.margins)

    def stop_all(self):
        self.keys.clear()
        self.stop()

    def appear(self):
        if not self.running:
            return
        label = self.parentWidget()
        margins = self.margins
        label.setContentsMargins(margins.left() + self.width() + 6, margins.top(), margins.right(), margins.bottom())
        self.place()
        super().appear()

    def place(self):
        label = self.parentWidget()
        line = label.fontMetrics().height()
        top = self.margins.top() + max(0, (min(line, label.height()) - self.height()) // 2)
        if label.alignment() & Qt.AlignVCenter and not label.wordWrap():
            top = max(0, (label.height() - self.height()) // 2)
        self.move(self.margins.left(), top)

    def eventFilter(self, watched, event):
        if event.type() == QEvent.Resize and not self.isHidden():
            self.place()
        return False


def label_spinner(label):
    """label's spinner, made the first time it's wanted."""
    spinner = getattr(label, "busy_spinner", None)
    return spinner if isinstance(spinner, LabelSpinner) else LabelSpinner(label)
