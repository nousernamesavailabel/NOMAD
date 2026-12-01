"""A Network Map view as a PDF page: a heading (the map, the view, when), what the bar over the map says of the overlay
or VLAN showing, with its key, and the whole map drawn under it as vector shapes, so it stays sharp however far the
PDF is zoomed. The page is in the map's own dark colors, as the PNG and SVG exports are, or, for printing, white with
dark text and darker colors (netmap_view.print_colors)."""
import contextlib
import datetime
import math

from PyQt5.QtCore import QLocale, QMarginsF, QPointF, QRectF, QSizeF, Qt
from PyQt5.QtGui import QColor, QFont, QFontMetricsF, QPageLayout, QPageSize, QPainter, QPdfWriter, \
    QTextDocument

from ..exporting import saving
from .netmap_view import SWATCH_SIZE, print_colors, printed_html, swatch_image
from .theme import COLORS

MARGIN = 0.4  # Inches round the page's edge
GAP = 0.12  # Inches between the heading, the bar's text, the key and the map


def page_size():
    """Letter where the PC measures in inches (the US), A4 everywhere else."""
    return QPageSize(QPageSize.Letter if QLocale().measurementSystem() == QLocale.ImperialUSSystem
                     else QPageSize.A4)


def orientation(source):
    """Landscape for a map wider than tall, portrait otherwise."""
    return QPageLayout.Landscape if source.width() >= source.height() else QPageLayout.Portrait


def text_document(html_text, width, device, point_size=9.0):
    document = QTextDocument()
    document.documentLayout().setPaintDevice(device)  # Lay it out in the PDF's points, not the screen's pixels
    font = QFont()
    font.setPointSizeF(point_size)
    document.setDefaultFont(font)
    document.setDocumentMargin(0)
    document.setHtml(f"<div style='color:{COLORS['text']}'>{html_text}</div>")
    document.setTextWidth(width)
    return document


def draw_key(painter, legend, left, top, width, device):
    """An overlay's key with patterns, entry by entry, wrapping a whole entry at a time (as OverlayKey does);
    returns how tall it was."""
    font = QFont()
    font.setPointSizeF(8.0)
    painter.setFont(font)
    metrics = QFontMetricsF(font, device)
    square = SWATCH_SIZE / 72 * device.logicalDpiX()  # The screen's 12 pixels as 12 points
    gap_x, gap_y, inner = square, square / 3, square / 3
    line_height = max(square, metrics.height())
    x = y = 0.0
    painter.setPen(QColor(COLORS["text"]))
    for entry in legend:
        text = entry[1]
        entry_width = square + inner + metrics.horizontalAdvance(text)
        if x and x + entry_width > width:
            x, y = 0.0, y + line_height + gap_y
        painter.drawImage(QRectF(left + x, top + y + (line_height - square) / 2, square, square),
                          swatch_image(entry[0], entry[2] if len(entry) > 2 else ""))
        painter.drawText(QRectF(left + x + square + inner, top + y, width, line_height),
                         Qt.AlignLeft | Qt.AlignVCenter, text)
        x += entry_width + gap_x
    return y + line_height if legend else 0.0


def write_pdf(view, path, title, bar_html="", legend=(), printing=False):
    """Save view (a MapView) to path as one PDF page headed by title, with bar_html (what the bar over the map says,
    as rich text) and legend (an overlay's patterned key: [(color, text, pattern)]) between the heading and the map.
    printing: white for paper instead of the screen's dark colors. Raises OSError if the file can't be written."""
    source = view.scene().itemsBoundingRect().adjusted(-30, -30, 30, 30)
    with saving(path) as temporary:
        writer = QPdfWriter(temporary)
        # Laid out at the screen's dots per inch: the map's fonts are in points, which a device turns into dots by
        # its own resolution, so at any other the labels come out bigger or smaller than the boxes drawn round them
        # and run over each other. Everything is vector shapes, so this costs no sharpness.
        writer.setResolution(view.logicalDpiX())
        writer.setTitle(title)
        writer.setCreator("NOMAD")
        writer.setPageLayout(QPageLayout(page_size(), orientation(source), QMarginsF(0, 0, 0, 0)))
        painter = QPainter()
        if not painter.begin(writer):
            raise OSError(f"Couldn't write {path}")
        try:
            with print_colors() if printing else contextlib.nullcontext():
                paint(painter, writer, view, source, title, printed_html(bar_html) if printing else bar_html, legend)
        finally:
            painter.end()


def paint(painter, writer, view, source, title, bar_html, legend):
    page = QRectF(0, 0, writer.width(), writer.height())
    painter.fillRect(page, QColor(COLORS["background"]))
    painter.setRenderHints(QPainter.Antialiasing | QPainter.TextAntialiasing | QPainter.SmoothPixmapTransform)
    inch = writer.logicalDpiX()
    margin, gap = MARGIN * inch, GAP * inch
    area = page.adjusted(margin, margin, -margin, -margin)
    top = area.top()

    font = QFont()
    font.setPointSizeF(14.0)
    font.setBold(True)
    metrics = QFontMetricsF(font, writer)
    painter.setFont(font)
    painter.setPen(QColor(COLORS["text"]))
    painter.drawText(QRectF(area.left(), top, area.width(), metrics.height()), Qt.AlignLeft | Qt.AlignVCenter,
                     metrics.elidedText(title, Qt.ElideRight, area.width()))
    top += metrics.height()
    font = QFont()
    font.setPointSizeF(8.0)
    metrics = QFontMetricsF(font, writer)
    painter.setFont(font)
    painter.setPen(QColor(COLORS["muted"]))
    painter.drawText(QRectF(area.left(), top, area.width(), metrics.height()), Qt.AlignLeft | Qt.AlignVCenter,
                     datetime.datetime.now().strftime("Exported from NOMAD %Y-%m-%d %H:%M"))
    top += metrics.height() + gap

    if bar_html:
        document = text_document(bar_html, area.width(), writer)
        painter.save()
        painter.translate(QPointF(area.left(), top))
        document.drawContents(painter)
        painter.restore()
        top += document.size().height() + gap / 2
    if legend:
        top += draw_key(painter, legend, area.left(), top, area.width(), writer) + gap
    if bar_html or legend:
        painter.setPen(QColor(COLORS["muted"]))
        painter.drawLine(QPointF(area.left(), top), QPointF(area.right(), top))
        top += gap

    room = QRectF(area.left(), top, area.width(), max(1.0, area.bottom() - top))
    scale = min(room.width() / max(1.0, source.width()), room.height() / max(1.0, source.height()))
    size = QSizeF(source.width() * scale, source.height() * scale)
    target = QRectF(room.left() + (room.width() - size.width()) / 2, room.top(), size.width(), size.height())
    if math.isfinite(scale) and scale > 0:
        view.render_scene(painter, target, source)
