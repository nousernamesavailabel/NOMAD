"""The key of a Network Map overlay whose values have patterns as well as colors (Color By, Make and Model past ten
values): a square and a name per value, wrapping onto more lines as a whole entry, never between the square and its
name (a label's rich text breaks a line after any picture, which is what a square has to be to show a pattern)."""
from PyQt5.QtCore import QSize, Qt
from PyQt5.QtGui import QPixmap
from PyQt5.QtWidgets import QHBoxLayout, QLabel, QSizePolicy, QWidget

from .netmap_view import swatch_image

GAP_X, GAP_Y = 12, 3  # Between entries across, and between lines


def patterned(legend):
    """Whether an overlay's key has patterns (an entry (color, text, pattern)), so it's shown as an OverlayKey."""
    return any(len(entry) > 2 for entry in legend)


class KeyEntry(QWidget):
    """A square and the name beside it."""

    def __init__(self, color, text, pattern, parent):
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(4)
        self.square = QLabel()
        self.square.setPixmap(QPixmap.fromImage(swatch_image(color, pattern)))
        self.label = QLabel(text)
        self.label.setTextFormat(Qt.PlainText)  # A model's name is never markup
        row.addWidget(self.square)
        row.addWidget(self.label)
        self.setToolTip(text)

    def text(self):
        return self.label.text()


class OverlayKey(QWidget):
    """A wrapping row of a key's entries, as tall as its width needs."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.entries = []  # KeyEntry widgets, one per entry
        policy = QSizePolicy(QSizePolicy.Preferred, QSizePolicy.Preferred)
        policy.setHeightForWidth(True)
        self.setSizePolicy(policy)

    def set_legend(self, legend):
        """Show an overlay's legend: [(color, text) or (color, text, pattern)]."""
        for item in self.entries:
            item.hide()
            item.deleteLater()
        self.entries = []
        for entry in legend:
            item = KeyEntry(entry[0], entry[1], entry[2] if len(entry) > 2 else "", self)
            item.show()
            self.entries.append(item)
        self.updateGeometry()
        self.place(self.width())

    def texts(self):
        return [item.text() for item in self.entries]

    def place(self, width, move=True):
        """Lay the entries out across width; the height that takes."""
        x = y = line = 0
        for label in self.entries:
            size = label.sizeHint()
            if x and x + size.width() > width:
                x, y, line = 0, y + line + GAP_Y, 0
            if move:
                label.setGeometry(x, y, size.width(), size.height())
            x += size.width() + GAP_X
            line = max(line, size.height())
        return y + line

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self.place(width, move=False)

    def sizeHint(self):
        width = max(self.width(), 200)
        return QSize(width, self.heightForWidth(width))

    def minimumSizeHint(self):
        return QSize(0, self.heightForWidth(max(self.width(), 200)))

    def resizeEvent(self, event):
        self.place(event.size().width())
        super().resizeEvent(event)
