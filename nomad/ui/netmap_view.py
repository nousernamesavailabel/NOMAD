"""The drawing on the Network Map page: devices as boxes you can drag, links with the port at each end, each
switch's hosts behind a badge that opens into one box per port, and sites and buildings as boxes round their
devices that can be collapsed into one."""
import contextlib
import math
import re
import time
from collections import namedtuple

from PyQt5.QtCore import QLineF, QPointF, QRectF, QSize, QSizeF, Qt, QTimer, pyqtSignal
from PyQt5.QtGui import QColor, QFont, QFontMetrics, QImage, QKeySequence, QPainter, QPainterPath, \
    QPainterPathStroker, QPen, QPolygonF
from PyQt5.QtWidgets import QApplication, QGraphicsItem, QGraphicsLineItem, QGraphicsScene, QGraphicsView, \
    QStyleOptionGraphicsItem

from ..netmap.l3 import HOP, STAR, SUBNET
from ..netmap.overlays import CHECKS, CROSS, DASH, DOT, DOTS, BARS, LINES, STRIPES, TUNNEL_COLORS, Mark
from ..netmap.layout import GROUP_PAD, GROUP_TITLE, NODE_HEIGHT, NODE_WIDTH
from ..netmap.snap import GRID_SIZES, GUIDE_STRENGTHS, MEDIUM, NORMAL, Box, snap, snap_to_grid
from ..netmap import checks, errdisable, mesh as mesh_module
from ..netmap.monitor import DOWN, UNKNOWN, UP
from ..netmap.monitor_record import not_checked_text, percent_text, short_duration, uptime_text
from ..netmap.vlans import ACCESS, NATIVE, ONE_END, TAGGED
from ..netmap.model import AP, AP_DOWN, BUILDING, FIREWALL, GROUP_KINDS, KIND_NAMES, NO_SNMP, ROOM, ROUTER, \
    SERVER, SHARED_PORT_HOSTS, SITE, SNMP, SWITCH, UNREACHABLE, WEB, WLC
from .theme import COLORS, PRINT_COLORS, print_ink

KIND_COLORS = {SWITCH: COLORS["link"], ROUTER: COLORS["accent"], FIREWALL: "#ff9f43", WLC: "#f78fb3",
               AP: "#c792ea", SERVER: "#4ecdc4", WEB: "#9aa5ff"}
STATUS_COLORS = {UP: COLORS["success"], DOWN: COLORS["error"], UNKNOWN: COLORS["muted"]}
KIND_TAGS = {SWITCH: "SW", ROUTER: "RTR", FIREWALL: "FW", WLC: "WLC", AP: "AP", SERVER: "SRV", WEB: "WEB"}
STRIP_WIDTH = 34


def short_warning(text):
    """"HTTP 503" from "HTTP 503 Service Unavailable": a warning short enough for a device's box."""
    words = (text or "").split()
    return " ".join(words[:2]) if words[:1] == ["HTTP"] else text
BADGE_HEIGHT = 20
NEWS_HEIGHT = 15  # The NEW tag over a device found by watching
PORT_WIDTH = 210
PORT_HEADER = 18
LINE_HEIGHT = 14
HOST_LINES = 6  # Hosts listed in a port's box; the rest are counted (and in its tooltip and the Hosts tab)
PORT_COLUMNS = 4
PORT_GAP = 12
CARD_MAX_ROWS = 6  # A switch's hosts take more columns (up to PORT_COLUMNS) rather than a column longer than this
CARD_GAP = 24  # Between a switch's badge and the box of its hosts' ports
CARD_STEPS = 40  # Most places tried down from where a switch's hosts first go, to find one clear of everything
CARD_SHADOW = 4  # The shadow under a switch's hosts, floating over the map
PROTOCOL_NAMES = {"cdp": "CDP", "lldp": "LLDP", "l3": "address on the subnet", "icmp": "traceroute"}
ZOOM_STEP = 1.15
MIN_ZOOM, MAX_ZOOM = 0.05, 4.0
LABEL_MIN_ZOOM = 0.5  # Port labels are left off below this zoom
UNSEEN_ALPHA = 110  # A link one end no longer gives: drawn faint
COLLAPSED_WIDTH, COLLAPSED_HEIGHT = 200, 64
GROUP_TAGS = {BUILDING: "BLDG", ROOM: "ROOM"}
GROUP_Z = {SITE: -3, BUILDING: -2, ROOM: -1}  # Inner groups' boxes over the ones they're in
SHORT_SOURCE_NAMES = {NO_SNMP: "Pings, no SNMP", UNREACHABLE: "Unreachable"}  # Under a device's address
GROUP_BOX = "group:"  # Starts a group's key among devices' keys when arranging or lining them up together
NODE_RECT = QRectF(-NODE_WIDTH / 2, -NODE_HEIGHT / 2, NODE_WIDTH, NODE_HEIGHT)
# A VLAN highlighted: how each link carries it, and how faint what doesn't carry it is
VLAN_LINK_COLORS = {TAGGED: COLORS["link"], NATIVE: COLORS["link"], ACCESS: COLORS["accent"], ONE_END: COLORS["warning"]}
VLAN_LINK_NAMES = {TAGGED: "tagged", NATIVE: "native (untagged)", ACCESS: "access ports", ONE_END: "one end only"}
# Carry VLAN's planned path, drawn over the links while its window is open: (color, width, line style)
PATH_PLANNED, PATH_CARRIES, PATH_CHOSEN, PATH_OFFERED, PATH_BLOCKED = "planned", "carries", "chosen", "offered", \
    "blocked"
PATH_ROUTE = "route"  # A link of a route set by hand, before it's planned
PATH_STYLES = {PATH_PLANNED: (COLORS["accent"], 5, Qt.DashLine), PATH_CARRIES: (COLORS["accent"], 5, Qt.SolidLine),
               PATH_CHOSEN: (COLORS["warning"], 5, Qt.DashLine), PATH_OFFERED: (COLORS["warning"], 2, Qt.DotLine),
               PATH_BLOCKED: (COLORS["error"], 5, Qt.DashLine), PATH_ROUTE: (COLORS["accent"], 4, Qt.DashDotLine)}
PATH_GAP = (COLORS["error"], 2, Qt.DashLine)  # Switches next to each other on a route with no link between them
PATH_ORDER = [PATH_BLOCKED, PATH_PLANNED, PATH_ROUTE, PATH_CHOSEN, PATH_CARRIES, PATH_OFFERED]  # Which shows, for
# several links
FADED = 0.22
OVERLAY_LINE_STYLES = {DASH: Qt.DashLine, DOT: Qt.DotLine}
OVERLAY_ORDER = ["error", "warning"]  # A line standing for several links shows the worst of their overlay marks
# Which devices' hosts are open, and the device keys, group keys and (device key, port)s selected
DrawingState = namedtuple("DrawingState", "expanded devices groups ports", defaults=((), ()))
GUIDE_COLOR = "#ff4fd8"  # Alignment guides and spacing marks while dragging: unlike anything else on the map
GRID_MIN_PIXELS = 12  # The grid's dots are left off when they'd be closer together than this on screen
GRID_DOT_PIXELS = ((0, 0), (1, 0), (0, 1), (1, 1))  # The screen pixels of each dot, from its top left
GAP_TICK = 5  # Half the height (screen pixels) of the ticks at each end of a spacing mark
ARROWS = {Qt.Key_Left: (-1, 0), Qt.Key_Right: (1, 0), Qt.Key_Up: (0, -1), Qt.Key_Down: (0, 1)}


PRINTING = {}  # While print_colors() draws for paper: {dark color: its print color}


def mark_color(name):
    """An overlay mark's color: a theme color's name ("error") or "#rrggbb" (its print color while printing)."""
    color = COLORS.get(name, name)
    return QColor(PRINTING.get(color.lower(), color) if isinstance(color, str) else color)


def printed(value, ink):
    """A color table's value (a color, or a tuple starting with one) in its print color."""
    if isinstance(value, str):
        return ink.get(value.lower(), value)
    if isinstance(value, tuple) and value and isinstance(value[0], str):
        return (ink.get(value[0].lower(), value[0]),) + value[1:]
    return value


HEX_COLOR = re.compile(r"#[0-9a-fA-F]{6}(?![0-9a-fA-F])")


def printed_html(text):
    """Rich text made with the dark colors (the bar over the map) in their print colors."""
    ink = PRINTING or print_ink()
    return HEX_COLOR.sub(lambda match: ink.get(match.group(0).lower(), match.group(0)), text)


@contextlib.contextmanager
def print_colors():
    """Draw the map for paper while inside: a white background, dark text and darker colors (the theme's
    PRINT_COLORS, and the color tables here mapped the same way). Everything is put back after, even on an error;
    nothing on screen redraws in between, as it's all on the UI thread."""
    global PATH_GAP, SWATCHES
    if PRINTING:  # Already printing
        yield
        return
    ink = print_ink()
    tables = (KIND_COLORS, STATUS_COLORS, VLAN_LINK_COLORS, PATH_STYLES)
    saved = dict(COLORS), [dict(table) for table in tables], PATH_GAP, SWATCHES
    COLORS.update(PRINT_COLORS)
    for table in tables:
        for key, value in table.items():
            table[key] = printed(value, ink)
    PATH_GAP, SWATCHES = printed(PATH_GAP, ink), {}  # Swatches have the panel color in them: made again
    PRINTING.update(ink)
    try:
        yield
    finally:
        PRINTING.clear()
        COLORS.update(saved[0])
        for table, values in zip(tables, saved[1]):
            table.update(values)
        PATH_GAP, SWATCHES = saved[2], saved[3]


def draw_pattern(painter, rect, pattern, color, scale=1.0):
    """An overlay's pattern (netmap.overlays.PATTERNS) in a color over a rectangle: what tells two values of the same
    color apart. scale: how big its lines and gaps are drawn (2 for a key's swatch drawn at twice its size)."""
    if not pattern:
        return
    painter.save()
    painter.setClipRect(rect, Qt.IntersectClip)
    painter.setRenderHint(QPainter.Antialiasing)
    left, top, width, height = rect.left(), rect.top(), rect.width(), rect.height()
    if pattern in (STRIPES, CROSS):
        gap = (7 if pattern == STRIPES else 8) * scale
        painter.setPen(QPen(color, (2.6 if pattern == STRIPES else 1.6) * scale))
        offset = -height
        while offset < width + height:
            painter.drawLine(QLineF(left + offset, top + height, left + offset + height, top))
            if pattern == CROSS:
                painter.drawLine(QLineF(left + offset, top, left + offset + height, top + height))
            offset += gap
    elif pattern in (LINES, BARS):
        gap = 6 * scale
        painter.setPen(QPen(color, 2.2 * scale))
        position = gap / 2
        while position < (height if pattern == LINES else width):
            if pattern == LINES:
                painter.drawLine(QLineF(left, top + position, left + width, top + position))
            else:
                painter.drawLine(QLineF(left + position, top, left + position, top + height))
            position += gap
    elif pattern == DOTS:
        gap = 6 * scale
        painter.setPen(Qt.NoPen)
        painter.setBrush(color)
        for row in range(int(height / gap) + 1):
            for column in range(int(width / gap) + 1):
                shift = gap / 2 if row % 2 else 0
                painter.drawEllipse(QPointF(left + gap / 2 + column * gap + shift, top + gap / 2 + row * gap),
                                    1.9 * scale, 1.9 * scale)
    elif pattern == CHECKS:
        size = 5 * scale
        painter.setPen(Qt.NoPen)
        for row in range(int(height / size) + 1):
            for column in range(row % 2, int(width / size) + 1, 2):
                painter.fillRect(QRectF(left + column * size, top + row * size, size, size), color)
    painter.restore()


SWATCH_SIZE = 12  # A key's square, drawn at twice this so it stays sharp on a high-DPI screen
SWATCHES = {}  # (color, pattern) -> its square's QImage


def swatch_image(color, pattern):
    """A key's square for an overlay's (color, pattern): the color plain, or its pattern over a fainter fill."""
    image = SWATCHES.get((color, pattern))
    if image is None:
        size = SWATCH_SIZE * 2
        image = QImage(size, size, QImage.Format_ARGB32_Premultiplied)
        image.fill(Qt.transparent)
        painter = QPainter(image)
        shade = mark_color(color)
        if pattern:
            faded = QColor(shade)
            faded.setAlpha(80)
            painter.fillRect(QRectF(0, 0, size, size), QColor(COLORS["panel"]))
            painter.fillRect(QRectF(0, 0, size, size), faded)
            draw_pattern(painter, QRectF(0, 0, size, size), pattern, shade, scale=1.3)
            painter.setPen(QPen(shade, 2))
            painter.drawRect(QRectF(1, 1, size - 2, size - 2))
        else:
            painter.fillRect(QRectF(2, 2, size - 4, size - 4), shade)
        painter.end()
        image.setDevicePixelRatio(2)
        SWATCHES[(color, pattern)] = image
    return image


def small_font(scale=0.85, bold=False):
    font = QFont()
    font.setPointSizeF(max(6.0, font.pointSizeF() * scale))
    font.setBold(bold)
    return font


def elided(text, font, width):
    return QFontMetrics(font).elidedText(text, Qt.ElideRight, int(width))


def via_router(via):
    """"R5" from a monitored device's "R5 (vrf MGMT-B)": the router it's checked from, without the VRF."""
    return via.split(" (vrf ", 1)[0]


def probe_text(via, how=""):
    """The tooltip's line for a device checked from a router; how: "TCP 443" for a tcp-connect probe."""
    return f"Checked from {via} with an IP SLA " + (f"TCP connect ({how})" if how else "ping")


def host_line(host):
    """A host in its port's box: its name and address (or MAC), then its VLAN."""
    names = [part for part in (host.name, host.ip) if part] or [host.mac or "?"]
    return "  ".join(names), f"VLAN {host.vlan}" if host.vlan else "VLAN ?"


def port_height(hosts):
    """A port box's height: a header, a line per host (up to HOST_LINES), and a "more" line."""
    lines = min(len(hosts), HOST_LINES) + (1 if len(hosts) > HOST_LINES else 0)
    return PORT_HEADER + lines * LINE_HEIGHT + 6


def card_columns(count, room=None):
    """How many columns a switch's port boxes are shown in: as many as fit in room (the width inside the room or
    building it's in; None: it's in none), up to PORT_COLUMNS, but never so few that a column is longer than
    CARD_MAX_ROWS."""
    if count <= 0:
        return 1
    fit = PORT_COLUMNS if room is None else int((room + PORT_GAP) // (PORT_WIDTH + PORT_GAP))
    return max(1, min(count, PORT_COLUMNS, max(fit, math.ceil(count / CARD_MAX_ROWS))))


def card_rows(host_ports, columns):
    """A switch's port boxes in rows, [[(port, hosts)]], and each row's height."""
    ports = list(host_ports.items())
    rows = [ports[start:start + columns] for start in range(0, len(ports), columns)]
    return rows, [max(port_height(hosts) for _, hosts in row) for row in rows]


def card_size(host_ports, room=None):
    """(width, height) a switch's port boxes take together, in card_columns(room) columns."""
    columns = card_columns(len(host_ports), room)
    rows, heights = card_rows(host_ports, columns)
    return columns * (PORT_WIDTH + PORT_GAP) - PORT_GAP, sum(heights) + PORT_GAP * max(len(rows) - 1, 0)


def card_distance(left, top, width, height):
    """How far a box (left, top, width, height, round a device's center) is from the device's center."""
    return math.hypot(max(left, -(left + width), 0), max(top, -(top + height), 0))


def exit_distance(rect, direction):
    """How far a line from (0, 0) along direction (a unit vector) goes before it leaves rect; 0 if it misses it."""
    entry, leave = -math.inf, math.inf
    for d, low, high in ((direction.x(), rect.left(), rect.right()), (direction.y(), rect.top(), rect.bottom())):
        if abs(d) < 1e-9:
            if not low <= 0 <= high:
                return 0.0
            continue
        near, far = sorted((low / d, high / d))
        entry, leave = max(entry, near), min(leave, far)
    return leave if leave >= max(entry, 0) else 0.0


def link_source(link):
    """How a link is known, for its tooltip: CDP, LLDP, traceroute... or drawn by hand."""
    return "drawn by hand" if link.manual else " + ".join(PROTOCOL_NAMES.get(protocol, protocol)
                                                          for protocol in link.protocols)


def host_tooltip(port, hosts):
    lines = [f"{port}:"]
    for host in hosts[:40]:
        parts = [host.mac, host.ip, host.name, host.vendor, f"VLAN {host.vlan}" if host.vlan else "",
                 "(added by hand)" if host.manual else "", host.note]
        lines.append("  " + "  ".join(part for part in parts if part))
    if len(hosts) > 40:
        lines.append(f"  ...and {len(hosts) - 40} more (see the Hosts tab)")
    return "\n".join(lines)


def draw_padlock(painter, center, color, scale=1.0):
    """A small padlock in color: this box is locked in place."""
    painter.save()
    painter.translate(center)
    painter.scale(scale, scale)
    shackle = QPainterPath(QPointF(-3.2, 0))
    shackle.lineTo(-3.2, -3)
    shackle.arcTo(QRectF(-3.2, -6.2, 6.4, 6.4), 180, -180)
    shackle.lineTo(3.2, 0)
    painter.setBrush(Qt.NoBrush)
    painter.setPen(QPen(color, 1.5))
    painter.drawPath(shackle)
    body = QPainterPath()
    body.addRoundedRect(QRectF(-5, -1, 10, 7.5), 1.5, 1.5)
    painter.fillPath(body, color)
    painter.restore()


class NodeItem(QGraphicsItem):
    """Something on the map that links join and the user can drag: a device, or on the logical view a subnet or a
    hop traceroute found."""

    def __init__(self, key, label, view):
        super().__init__()
        self.key, self.label, self.view = key, label, view
        self.links = []
        self.port_items = []
        self.host_count = 0
        self.expanded = False
        self.highlight = None  # Color of a ring drawn round it (Compare's added and changed devices)
        self.mark = None  # The overlay showing's netmap.overlays.Mark for it (see MapView.set_overlay)
        self.base_tip = None  # Its tooltip without what the overlay showing adds (once one has)
        self.group_item = None  # The GroupItem it's directly in
        self.route_text = ""  # Its place on Carry VLAN's route ("1", or "2, 5" when it's on it twice)
        self.locked = False  # Locked in place: nothing moves it but Undo
        self.mesh_hub = None  # On the L3 view, a point-to-point subnet folded into a mesh's hub: that MeshHubItem
        self.setFlags(QGraphicsItem.ItemIsMovable | QGraphicsItem.ItemIsSelectable
                      | QGraphicsItem.ItemSendsGeometryChanges)
        self.setZValue(2)

    def set_locked(self, locked):
        if locked == self.locked:
            return
        self.locked = locked
        self.setFlag(QGraphicsItem.ItemIsMovable, not locked)  # Qt then leaves it out of a drag of what's selected
        self.base_tip = None
        self.update_tip()
        if self.mark is not None:
            self.set_mark(self.mark)
        self.update()

    def update_tip(self):
        """Its tooltip, without what the overlay showing adds."""

    def lock_note(self):
        return "Locked in place: right-click > Unlock Position to move it" if self.locked else ""

    @property
    def padlock_shown(self):
        """Pictures of the map leave the padlock out: it's only for whoever's arranging it."""
        return self.locked and not self.view.exporting

    def set_highlight(self, color):
        self.highlight = color
        self.update()

    def set_route_text(self, text):
        if text != self.route_text:
            self.route_text = text
            self.update()

    def set_mark(self, mark):
        if self.base_tip is None:
            self.base_tip = self.toolTip()
        self.mark = mark
        self.setToolTip(self.base_tip + (f"\n{mark.note}" if mark is not None and mark.note else ""))
        self.update()

    def draw_highlight(self, painter, rect, radius):
        if self.highlight:
            ring = QPainterPath()
            ring.addRoundedRect(rect.adjusted(-6, -6, 6, 6), radius + 4, radius + 4)
            painter.setPen(QPen(mark_color(self.highlight), 5))
            painter.drawPath(ring)

    def draw_selection(self, painter, path, rect, radius):
        """Selected: a white ring just outside the box and a light wash over it, leaving its outline (the device's
        type, or up or down while monitored) as it is."""
        if not self.isSelected():
            return
        wash = QColor(COLORS["selection"])
        wash.setAlpha(28)
        painter.fillPath(path, wash)
        ring = QPainterPath()
        ring.addRoundedRect(rect.adjusted(-3, -3, 3, 3), radius + 2, radius + 2)
        painter.setPen(QPen(QColor(COLORS["selection"]), 2))
        painter.drawPath(ring)

    def center(self):
        return self.pos()

    def footprint(self):
        """The rectangles (round its center) a link's port label has to clear."""
        return [NODE_RECT]

    def itemChange(self, change, value):
        if change == QGraphicsItem.ItemPositionHasChanged:
            for link in self.links:
                link.update_position()
            if self.group_item is not None and not self.view.groups_suspended:
                self.group_item.update_rect()
            for gap in self.view.gap_items + self.view.tunnel_items + self.view.mesh_gaps:
                if self in (gap.a_item, gap.b_item):
                    gap.update_position()
        elif change == QGraphicsItem.ItemSelectedHasChanged:
            self.update()
        return super().itemChange(change, value)

    def mousePressEvent(self, event):
        super().mousePressEvent(event)
        if event.button() == Qt.LeftButton:
            self.view.begin_node_drag(self)

    def mouseMoveEvent(self, event):
        # Not Qt's own move of what's selected: the view moves them, so they can snap (see MapView.drag_nodes)
        if self.locked:
            self.view.locked_dragged(self, event)
        elif event.buttons() & Qt.LeftButton:
            self.view.drag_nodes(self, event)
            self.view.node_dragged(self)

    def mouseReleaseEvent(self, event):
        super().mouseReleaseEvent(event)
        self.view.on_item_moved()


class DeviceItem(NodeItem):
    def __init__(self, device, host_ports, view):
        super().__init__(device.key, device.label, view)
        self.device, self.host_ports = device, host_ports
        self.monitor_state = None  # A monitor.DeviceStatus while the device is monitored
        self.news_text = ""  # "NEW", or "2 new hosts": found by watching and not looked at yet
        self.config_note = ""  # Its configuration changed (not reviewed) or fails a standard: the Editor page says
        self.rect = QRectF(-NODE_WIDTH / 2, -NODE_HEIGHT / 2, NODE_WIDTH, NODE_HEIGHT)
        self.host_count = sum(len(hosts) for hosts in host_ports.values())
        self.errdisabled_total = errdisable.count(device)  # (The map is drawn again when it changes)
        self.badge = QRectF(-45, NODE_HEIGHT / 2 + 4, 90, BADGE_HEIGHT) if self.host_count else QRectF()
        self.update_tip()

    def update_tip(self):
        """Its tooltip: what the crawl found, and the router that checks it while it's monitored from one."""
        device, state = self.device, self.monitor_state
        tip = [device.label, KIND_NAMES.get(device.kind, device.kind), device.mgmt_ip, device.platform,
               device.found_by, device.error, device.note]
        if device.ap_status:
            tip.append(f"{'Down' if self.ap_down else 'Up'}, as its controller {device.controller} says"
                       + (f" (AP group {device.ap_group})" if device.ap_group else ""))
        how = checks.short_text(checks.spec_of(device))  # "TCP 443" for a device not pinged (a web server)
        if how and (state is None or not state.via):
            line = f"Monitored on {how}"
            if state is not None and state.status == UP and state.problem:
                line += f", with a warning: {state.problem}"
            tip.append(line)
        if state is not None and state.via:
            tip.append(probe_text(state.via, f"TCP {checks.spec_of(device).tcp_port}" if how else ""))
        if state is not None and state.uptime:
            tip.append(f"Uptime: {uptime_text(state.uptime)}")
        if state is not None and state.source:
            tip.append(f"As {state.source} has it")
        if state is not None and not state.exact and state.status in (UP, DOWN):
            tip.append("+: monitoring started again after it last changed, so it's been like this at least that long")
        if self.pings_now:
            tip.append(f"Answers {'on ' + how if how else 'ping'} now (it didn't when crawled): right-click > Check "
                       "SNMP Again to note it")
        if self.host_count:
            tip.append(f"{self.host_count} hosts: double-click to show them by port")
        shut = errdisable.ports_of(device)
        if shut:
            tip.append(f"Err-disabled ({len(shut)}):")
            tip += [f"  {errdisable.port_text(device, port, entry)}" for port, entry in shut[:12]]
            if len(shut) > 12:
                tip.append(f"  ...and {len(shut) - 12} more (Err-disabled tab)")
        tip.append(self.lock_note())
        tip.append(self.config_note)
        self.setToolTip("\n".join(part for part in tip if part))

    def boundingRect(self):
        return self.rect.adjusted(-9, -9 - NEWS_HEIGHT, 9, 9).united(self.badge.adjusted(-2, -2, 2, 2))

    def footprint(self):
        return [self.rect, self.badge] if self.host_count else [self.rect]

    def set_news(self, text):
        if text != self.news_text:
            self.news_text = text
            self.update()

    def draw_news(self, painter):
        """A green tag over the top right corner: new to the map, or has new hosts."""
        font = small_font(0.7, bold=True)
        width = QFontMetrics(font).horizontalAdvance(self.news_text) + 12
        tag = QRectF(self.rect.right() - width + 4, self.rect.top() - NEWS_HEIGHT + 3, width, NEWS_HEIGHT)
        path = QPainterPath()
        path.addRoundedRect(tag, NEWS_HEIGHT / 2, NEWS_HEIGHT / 2)
        painter.fillPath(path, QColor(COLORS["success"]))
        painter.setFont(font)
        painter.setPen(QColor(COLORS["panel"]))
        painter.drawText(tag, Qt.AlignCenter, self.news_text)

    def set_config_note(self, note):
        if note != self.config_note:
            self.config_note = note
            self.update_tip()
            self.update()

    def draw_config_tag(self, painter):
        """An amber CFG tag on the top edge: its configuration changed and nobody has reviewed it, or it fails a
        standard (the Editor page)."""
        font = small_font(0.7, bold=True)
        width = QFontMetrics(font).horizontalAdvance("CFG") + 12
        left = self.rect.left() + (30 if self.route_text else 10)
        tag = QRectF(left, self.rect.top() - NEWS_HEIGHT + 3, width, NEWS_HEIGHT)
        path = QPainterPath()
        path.addRoundedRect(tag, NEWS_HEIGHT / 2, NEWS_HEIGHT / 2)
        painter.fillPath(path, QColor(COLORS["warning"]))
        painter.setFont(font)
        painter.setPen(QColor(COLORS["panel"]))
        painter.drawText(tag, Qt.AlignCenter, "CFG")

    @property
    def errdisabled_count(self):
        """How many of its ports are err-disabled, while the map shows their tags (else 0)."""
        return self.errdisabled_total if self.view.errdisabled_tags else 0

    def draw_errdisabled_tag(self, painter, count):
        """A red tag on the top edge, after the CFG tag: how many of its ports are err-disabled. Shortened when
        there's no room for the words (beside a NEW tag)."""
        font = small_font(0.7, bold=True)
        metrics = QFontMetrics(font)
        left = self.rect.left() + (30 if self.route_text else 10)
        if self.config_note:
            left += metrics.horizontalAdvance("CFG") + 16
        right = self.rect.right() - 4
        if self.news_text:
            right = self.rect.right() + 4 - (metrics.horizontalAdvance(self.news_text) + 12) - 4
        for text in (f"⚠ {count} err-disabled", f"⚠ {count} err", f"⚠ {count}"):
            width = metrics.horizontalAdvance(text) + 12
            if left + width <= right:
                break
        tag = QRectF(left, self.rect.top() - NEWS_HEIGHT + 3, width, NEWS_HEIGHT)
        path = QPainterPath()
        path.addRoundedRect(tag, NEWS_HEIGHT / 2, NEWS_HEIGHT / 2)
        painter.fillPath(path, QColor(COLORS["error"]))
        painter.setFont(font)
        painter.setPen(QColor(COLORS["panel"]))
        painter.drawText(tag, Qt.AlignCenter, text)

    def draw_route_text(self, painter):
        """Its place on Carry VLAN's route, in a tag over the top left corner."""
        font = small_font(0.75, bold=True)
        height = NEWS_HEIGHT + 3
        width = max(height, QFontMetrics(font).horizontalAdvance(self.route_text) + 10)
        tag = QRectF(self.rect.left() - 8, self.rect.top() - 9, width, height)
        path = QPainterPath()
        path.addRoundedRect(tag, height / 2, height / 2)
        painter.fillPath(path, QColor(COLORS["accent"]))
        painter.setFont(font)
        painter.setPen(QColor(COLORS["panel"]))
        painter.drawText(tag, Qt.AlignCenter, self.route_text)

    @property
    def ap_down(self):
        """An access point its wireless controller has down."""
        return self.device.ap_status == AP_DOWN and self.device.kind == AP

    @property
    def pings_now(self):
        """Unreachable when crawled, but monitoring from this computer has it answering ping now."""
        state = self.monitor_state
        return (self.device.source == UNREACHABLE and state is not None and state.status == UP
                and not state.via)

    def name_color(self):
        """Red for a device the crawl couldn't reach (unless it's monitored and answering, or a router's checking
        it: then the router's word counts), or an access point its controller has down."""
        state = self.monitor_state
        if ((self.device.source == UNREACHABLE and not self.pings_now) or self.ap_down) \
                and not (state is not None and state.via):
            return COLORS["error"]
        return COLORS["text"]

    def lasted_text(self, word):
        """"Up 3 d · 99.98%": how long it's been up or down ("+": at least), and its uptime over 24 hours."""
        state = self.monitor_state
        parts = [f"{word} {short_duration(time.time() - state.since)}{'' if state.exact else '+'}"
                 if state.since else word]
        if state.uptime.get("24h") is not None:
            parts.append(percent_text(state.uptime["24h"]))
        return " · ".join(parts)

    def short_source(self, source):
        """"Pings, no SNMP", or for a device checked on a port (a web server) "TCP 443, no SNMP"."""
        how = checks.short_text(checks.spec_of(self.device)) if source == NO_SNMP else ""
        return f"{how}, no SNMP" if how else SHORT_SOURCE_NAMES[source]

    def detail_lines(self):
        """The two lines under its name, each (text, color): its address (and time to answer while it's up), then
        while monitored how long it's been down or up with its uptime over 24 hours (or why it can't be checked, or
        the router checking it), else how the crawl found it, or its platform. An overlay that labels its devices
        (Make and Model) says that instead."""
        device, state = self.device, self.monitor_state
        address = device.mgmt_ip if device.mgmt_ip != device.label else ""
        if state is not None and state.status == UP and state.rtt is not None and not state.stale_at:
            address = f"{address} · {'<1' if state.rtt < 1 else state.rtt} ms".strip(" ·")
        lines = [(address, COLORS["muted"])]
        if self.mark is not None and self.mark.label:  # The overlay showing's (Make and Model); the dot says up/down
            lines.append((self.mark.label, COLORS.get(self.mark.color, self.mark.color)))
        elif state is not None and state.stale_at:  # The Map Watcher stopped: grayed, as it was then
            lines.append((not_checked_text(state), COLORS["muted"]))
        elif state is not None and state.status == DOWN:
            lines.append((self.lasted_text("Down"), COLORS["error"]))
        elif state is not None and state.status == UP and state.problem:  # A web server answering HTTP 503
            lines.append((f"Warning: {short_warning(state.problem)}", COLORS["warning"]))
        elif state is not None and state.problem:
            lines.append((f"Can't check: {state.problem}", COLORS["warning"]))
        elif state is not None and state.via:  # Just the router: the box hasn't room for its VRF (the tooltip has)
            uptime = state.uptime.get("24h")
            lines.append((f"Via {via_router(state.via)}" + (f" · {percent_text(uptime)}" if uptime is not None
                                                             else ""), COLORS["muted"]))
        elif state is not None and state.status == UP and not self.pings_now:
            lines.append((self.lasted_text("Up"), COLORS["muted"]))
        elif state is not None and state.status == UNKNOWN:
            lines.append(("Being checked", COLORS["muted"]))
        elif self.pings_now:
            lines.append((self.short_source(NO_SNMP), COLORS["warning"]))
        elif device.source in (NO_SNMP, UNREACHABLE):
            lines.append((self.short_source(device.source),
                          COLORS["warning" if device.source == NO_SNMP else "error"]))
        elif self.ap_down:
            lines.append(("Down (its controller says)", COLORS["error"]))
        else:
            lines.append((device.platform or (device.sys_descr.splitlines()[0] if device.sys_descr else "")
                          or ("Added by hand" if device.manual else ""), COLORS["muted"]))
        return lines

    def paint(self, painter, option, widget=None):
        device = self.device
        state = self.monitor_state
        color = QColor(KIND_COLORS.get(device.kind, COLORS["muted"]))
        painter.setRenderHint(QPainter.Antialiasing)
        self.draw_highlight(painter, self.rect, 7)
        outline = QColor(COLORS["error"]) if device.source == UNREACHABLE or self.ap_down else color
        if state is not None:  # Monitored: up/down outranks the device type, which the tag still names
            outline = QColor(STATUS_COLORS[UNKNOWN if state.stale_at else state.status])
        marked = self.mark is not None
        if marked:  # An overlay's color outranks both (the status dot still says up or down)
            outline = mark_color(self.mark.color)
        pen = QPen(outline, 3 if marked else 2.6 if state is not None else 1.6)
        if device.source != SNMP:
            pen.setStyle(Qt.DashLine)
        path = QPainterPath()
        path.addRoundedRect(self.rect, 7, 7)
        painter.fillPath(path, QColor(COLORS["panel"]))
        strip = QPainterPath()
        strip.addRoundedRect(QRectF(self.rect.left(), self.rect.top(), STRIP_WIDTH, self.rect.height()), 7, 7)
        painter.save()
        painter.setClipRect(QRectF(self.rect.left(), self.rect.top(), STRIP_WIDTH, self.rect.height()))
        faded = QColor(outline)
        pattern = self.mark.pattern if marked else ""
        faded.setAlpha(70 if pattern else 60 if state is None and not marked else 140)
        painter.fillPath(strip, faded)
        if pattern:  # In the overlay's color over a fainter fill, telling it from a value of the same color
            draw_pattern(painter, QRectF(self.rect.left(), self.rect.top(), STRIP_WIDTH, self.rect.height()),
                         pattern, outline)
        painter.restore()
        painter.setPen(pen)
        painter.drawPath(path)
        self.draw_selection(painter, path, self.rect, 7)

        tag_color = QColor(outline if state is None and not marked else COLORS["text"])
        painter.setFont(small_font(0.75, bold=True))
        if pattern:  # A backing, so the tag reads over the pattern
            tag_width = painter.fontMetrics().horizontalAdvance(KIND_TAGS.get(device.kind, "?")) + 6
            backing = QPainterPath()
            backing.addRoundedRect(QRectF(self.rect.left() + (STRIP_WIDTH - tag_width) / 2, self.rect.center().y() - 8,
                                          tag_width, 16), 3, 3)
            painter.fillPath(backing, QColor(COLORS["panel"]))
        painter.setPen(tag_color)
        painter.drawText(QRectF(self.rect.left(), self.rect.top(), STRIP_WIDTH, self.rect.height()), Qt.AlignCenter,
                         KIND_TAGS.get(device.kind, "?"))
        if self.padlock_shown:  # Under the tag, in its color: nothing else on the box changes
            draw_padlock(painter, QPointF(self.rect.left() + STRIP_WIDTH / 2, self.rect.bottom() - 13), tag_color)
        if state is not None and state.status == DOWN:  # Tint the box: it's the one to look at
            tint = QColor(COLORS["error"])
            tint.setAlpha(45)
            painter.fillPath(path, tint)
        left = self.rect.left() + STRIP_WIDTH + 6
        width = self.rect.right() - left - (18 if state is not None else 5)
        name_font = small_font(0.95, bold=True)
        name_font.setItalic(device.manual)  # Added by hand, as hosts added by hand are
        painter.setFont(name_font)
        painter.setPen(QColor(self.name_color()))
        painter.drawText(QRectF(left, self.rect.top() + 4, width, 18), Qt.AlignLeft | Qt.AlignVCenter,
                         elided(device.label, name_font, width))
        detail_font = small_font(0.8)
        painter.setFont(detail_font)
        lines = self.detail_lines()
        for row, (line, line_color) in enumerate((line, color) for line, color in lines if line):
            painter.setPen(QColor(line_color))
            painter.drawText(QRectF(left, self.rect.top() + 22 + row * 15, width, 15), Qt.AlignLeft | Qt.AlignVCenter,
                             elided(line, detail_font, width))

        if state is not None:
            self.draw_status_dot(painter, state)
        if self.news_text:
            self.draw_news(painter)
        if self.config_note:
            self.draw_config_tag(painter)
        shut = self.errdisabled_count
        if shut:
            self.draw_errdisabled_tag(painter, shut)
        if self.route_text:
            self.draw_route_text(painter)

        if self.host_count:
            painter.setPen(QPen(QColor(COLORS["border"]), 1))
            badge = QPainterPath()
            badge.addRoundedRect(self.badge, BADGE_HEIGHT / 2, BADGE_HEIGHT / 2)
            painter.fillPath(badge, QColor(COLORS["panel_alt"]))
            painter.drawPath(badge)
            painter.setPen(QColor(COLORS["muted"]))
            painter.setFont(small_font(0.78))
            arrow = "▴" if self.expanded else "▾"
            painter.drawText(self.badge, Qt.AlignCenter, f"{arrow} {self.host_count} host"
                             f"{'' if self.host_count == 1 else 's'}")

    def mouseDoubleClickEvent(self, event):
        self.view.toggle_hosts(self)
        event.accept()

    def draw_status_dot(self, painter, state):
        """Monitoring: green when it answers ping, red when it's down, an empty ring until it's been checked."""
        center = QPointF(self.rect.right() - 10, self.rect.top() + 10)
        status = UNKNOWN if state.stale_at else state.status  # A Map Watcher that stopped: an empty gray ring
        color = QColor(COLORS["warning"] if status == UP and state.problem else STATUS_COLORS[status])
        painter.setPen(QPen(color, 1.5))
        painter.setBrush(color if status != UNKNOWN else Qt.NoBrush)
        painter.drawEllipse(center, 5.5, 5.5)
        painter.setBrush(Qt.NoBrush)

    def set_expanded(self, expanded):
        if expanded == self.expanded:
            return
        self.expanded = expanded
        for item in self.port_items:
            self.scene().removeItem(item)
        self.port_items = []
        # Its hosts float over the map: raised over other devices for them, and never growing its group's box (so
        # opening them can't make that box run into the next one)
        self.setZValue(3 if expanded else 2)
        if expanded:
            columns = card_columns(len(self.host_ports), self.card_room())
            rows, row_heights = card_rows(self.host_ports, columns)
            width = columns * (PORT_WIDTH + PORT_GAP) - PORT_GAP
            left, top = self.card_spot(width, sum(row_heights) + PORT_GAP * (len(rows) - 1))
            for row, row_height in zip(rows, row_heights):
                for column, (port, hosts) in enumerate(row):
                    item = HostPortItem(self, port, hosts)
                    item.setPos(left + PORT_WIDTH / 2 + column * (PORT_WIDTH + PORT_GAP), top)
                    item.set_anchor()
                    self.port_items.append(item)
                top += row_height + PORT_GAP
        self.update()

    def card_room(self):
        """The width inside the room or building it's in, for its hosts' boxes; None when it's in none."""
        group = self.group_item
        if group is None or group.group.collapsed or group.rect.isNull():
            return None
        return group.rect.width() - 2 * GROUP_PAD

    def card_spot(self, width, height):
        """Where its hosts' boxes go together, (left, top) in its coordinates: the nearest place under it or beside
        it that covers no other device, no other switch's hosts and no box of a group it isn't in (looking no further
        once one is in the way), kept inside its own group's box where they fit. Failing that, the place covering
        least of them, floating over what's there."""
        x, y = self.pos().x(), self.pos().y()
        below, left = NODE_HEIGHT / 2 + BADGE_HEIGHT + CARD_GAP, -width / 2
        own = self.group_item
        if own is not None and not own.group.collapsed and not own.rect.isNull():
            low, high = own.rect.left() + GROUP_PAD / 2 - x, own.rect.right() - GROUP_PAD / 2 - width - x
            if low <= high:  # Not hanging out of one side of it
                left = min(max(left, low), high)
        mine, group = set(), own
        while group is not None:
            mine.add(group)
            group = group.parent_group
        taken, foreign = [], []
        for item in self.scene().items():
            if item is self or not item.isVisible():
                continue
            if isinstance(item, NodeItem):
                taken.append(item.sceneBoundingRect())
            elif isinstance(item, HostPortItem) and item.parentItem() is not self:  # Other switches' open hosts
                taken.append(item.mapRectToScene(item.rect).adjusted(-PORT_GAP, -PORT_GAP, PORT_GAP, PORT_GAP))
            elif isinstance(item, GroupItem) and item not in mine and not item.rect.isNull():
                foreign.append(item.rect)
        beside = (NODE_WIDTH / 2 + CARD_GAP, -NODE_WIDTH / 2 - CARD_GAP - width)
        candidates, fallbacks = [], []
        for first, lefts in ((below, (left,)), (NODE_HEIGHT / 2 + BADGE_HEIGHT, beside)):
            for each in lefts:
                open_way = True
                for step in range(CARD_STEPS):
                    top = first + step * NODE_HEIGHT / 2
                    rect = QRectF(x + each, y + top, width, height)
                    distance = card_distance(each, top, width, height)
                    if step < 4:  # Near it, for when nowhere's clear
                        fallbacks.append((distance, each, top, rect))
                    open_way = open_way and not any(rect.united(QRectF(x, y, 1, 1)).intersects(box)
                                                    for box in foreign)
                    if open_way:  # Not into another group's box, nor past one with a line across it
                        candidates.append((distance, each, top, rect))
        for _, each, top, rect in sorted(candidates, key=lambda candidate: candidate[0]):
            if not any(rect.intersects(other) for other in taken):
                return each, top

        def covered(rect):
            return sum(area.width() * area.height() for area in (rect.intersected(other) for other in taken + foreign))

        _, each, top, _ = min(fallbacks, key=lambda candidate: (covered(candidate[3]), candidate[0]))
        return each, top


class HostPortItem(QGraphicsItem):
    """One switch port's hosts, shown when the switch's hosts are opened. A child of the switch, so it moves with it."""

    def __init__(self, parent, port, hosts):
        super().__init__(parent)
        self.port, self.hosts = port, hosts
        self.rect = QRectF(-PORT_WIDTH / 2, 0, PORT_WIDTH, port_height(hosts))  # Hangs from its top middle
        self.anchor = QPointF()
        self.setFlag(QGraphicsItem.ItemIsSelectable)
        device = parent.device
        self.errdisabled = errdisable.errdisabled_entry_of(device, port)  # Its port_status entry, if err-disabled
        tip = host_tooltip(port, hosts)
        if self.errdisabled is not None:
            tip = (errdisable.port_text(device, port, self.errdisabled) + "\n" + (errdisable.cause_note(
                self.errdisabled.get("cause")) + "\n" if errdisable.cause_note(self.errdisabled.get("cause")) else "")
                   + "Last seen on it:\n" + tip.partition("\n")[2] + "\nRight-click > Recover Port...")
        self.setToolTip(tip)

    def set_anchor(self):
        """Where the connector meets the switch's badge, in this item's coordinates."""
        self.prepareGeometryChange()
        self.anchor = QPointF(-self.pos().x(), -self.pos().y() + NODE_HEIGHT / 2 + BADGE_HEIGHT + 4)

    def boundingRect(self):
        return self.rect.adjusted(-2, -2, 2 + CARD_SHADOW, 2 + CARD_SHADOW).united(
            QRectF(self.anchor, QSizeF(1, 1)).adjusted(-2, -2, 2, 2))

    def shape(self):
        """Only its box takes clicks: not the line up to its switch or the space round them (all of its bounding
        rectangle), so the devices it hangs past, and the background to drag the map, can still be clicked."""
        path = QPainterPath()
        path.addRoundedRect(self.rect, 5, 5)
        return path

    def paint(self, painter, option, widget=None):
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(QPen(QColor(COLORS["border"]), 1, Qt.DotLine))
        painter.drawLine(QPointF(0, self.rect.top()), self.anchor)
        if not self.parentItem().view.exporting:  # Floating over the map (not in pictures of it)
            shadow = QPainterPath()
            shadow.addRoundedRect(self.rect.translated(CARD_SHADOW / 2, CARD_SHADOW), 5, 5)
            painter.fillPath(shadow, QColor(0, 0, 0, 70))
        shared = len(self.hosts) > SHARED_PORT_HOSTS
        shut = self.errdisabled is not None and self.parentItem().view.errdisabled_tags
        pen = QPen(QColor(COLORS["selection"] if self.isSelected() else COLORS["error"] if shut else
                          COLORS["warning"] if shared else COLORS["border"]), 2 if self.isSelected() or shut else 1)
        if all(host.manual for host in self.hosts) or shut:
            pen.setStyle(Qt.DashLine)  # Only hosts added by hand (not seen by the crawl), or the port's shut
        path = QPainterPath()
        path.addRoundedRect(self.rect, 5, 5)
        painter.fillPath(path, QColor(COLORS["panel_alt"]))
        painter.setPen(pen)
        painter.drawPath(path)
        left, width = self.rect.left() + 6, PORT_WIDTH - 12
        bold = small_font(0.78, bold=True)
        painter.setFont(bold)
        painter.setPen(QColor(COLORS["text"]))
        header = QRectF(left, self.rect.top() + 2, width, PORT_HEADER - 2)
        painter.drawText(header, Qt.AlignLeft | Qt.AlignVCenter, self.port)
        if shut:
            painter.setFont(small_font(0.72, bold=True))
            painter.setPen(QColor(COLORS["error"]))
            cause = self.errdisabled.get("cause", "")
            painter.drawText(header, Qt.AlignRight | Qt.AlignVCenter, f"⊘ err-disabled ({cause})" if cause
                             else "⊘ err-disabled")
        elif len(self.hosts) > 1:
            painter.setFont(small_font(0.72))
            painter.setPen(QColor(COLORS["warning"] if shared else COLORS["muted"]))
            painter.drawText(header, Qt.AlignRight | Qt.AlignVCenter,
                             f"{len(self.hosts)} hosts" + (": unmanaged switch?" if shared else ""))
        regular, vlan_font = small_font(0.74), small_font(0.7, bold=True)
        vlan_width = QFontMetrics(vlan_font).horizontalAdvance("VLAN 4094") + 4
        top = self.rect.top() + PORT_HEADER
        new_hosts = self.parentItem().view.new_hosts
        for host in self.hosts[:HOST_LINES]:
            name, vlan = host_line(host)
            if host.mac in new_hosts:
                painter.setPen(Qt.NoPen)
                painter.setBrush(QColor(COLORS["success"]))
                painter.drawEllipse(QPointF(left - 3, top + LINE_HEIGHT / 2), 2.5, 2.5)
                painter.setBrush(Qt.NoBrush)
            font = QFont(regular)
            font.setItalic(host.manual)  # Added by hand
            painter.setFont(font)
            painter.setPen(QColor(COLORS["muted"] if host.manual else COLORS["text"]))
            painter.drawText(QRectF(left, top, width - vlan_width, LINE_HEIGHT), Qt.AlignLeft | Qt.AlignVCenter,
                             elided(name, font, width - vlan_width - 4))
            painter.setFont(vlan_font)
            painter.setPen(QColor(COLORS["link"] if host.vlan else COLORS["muted"]))
            painter.drawText(QRectF(left + width - vlan_width, top, vlan_width, LINE_HEIGHT),
                             Qt.AlignRight | Qt.AlignVCenter, vlan)
            top += LINE_HEIGHT
        if len(self.hosts) > HOST_LINES:
            painter.setFont(regular)
            painter.setPen(QColor(COLORS["muted"]))
            painter.drawText(QRectF(left, top, width, LINE_HEIGHT), Qt.AlignLeft | Qt.AlignVCenter,
                             f"+ {len(self.hosts) - HOST_LINES} more (see the tooltip or the Hosts tab)")


class SimpleNodeItem(NodeItem):
    """A subnet, a router only traceroute found, an unanswered hop (*) or this computer, on the logical view."""

    def __init__(self, node, view):
        super().__init__(node.key, node.label, view)
        self.node = node
        if node.kind == SUBNET:
            self.rect = QRectF(-NODE_WIDTH / 2 + 10, -18, NODE_WIDTH - 20, 36)
        elif node.kind == STAR:
            self.rect = QRectF(-16, -16, 32, 32)
        else:
            self.rect = QRectF(-NODE_WIDTH / 2 + 20, -22, NODE_WIDTH - 40, 44)
        self.update_tip()

    def update_tip(self):
        node = self.node
        self.setToolTip("\n".join(part for part in (node.label, node.detail, self.lock_note()) if part))

    def boundingRect(self):
        return self.rect.adjusted(-9, -9, 9, 9)

    def paint(self, painter, option, widget=None):
        node = self.node
        painter.setRenderHint(QPainter.Antialiasing)
        radius = self.rect.height() / 2 if node.kind in (SUBNET, STAR) else 6
        self.draw_highlight(painter, self.rect, radius)
        path = QPainterPath()
        path.addRoundedRect(self.rect, radius, radius)
        painter.fillPath(path, QColor(COLORS["panel_alt"] if node.kind == SUBNET else COLORS["panel"]))
        pen = QPen(QColor(COLORS[node.tone] if node.tone else COLORS["link"] if node.kind == SUBNET
                          else COLORS["muted"]), 2.2 if node.tone in ("error", "warning") else 1.4)
        if node.kind in (HOP, STAR):
            pen.setStyle(Qt.DashLine)
        painter.setPen(pen)
        painter.drawPath(path)
        self.draw_selection(painter, path, self.rect, radius)
        room = self.rect.width() - 10
        if self.padlock_shown:  # It has no strip: inside its left edge, with its words kept clear of it
            draw_padlock(painter, QPointF(self.rect.left() + (9 if node.kind == STAR else 13), self.rect.center().y()),
                         QColor(COLORS["muted"]), 0.8 if node.kind == STAR else 1.0)
            room -= 40
        bold = small_font(0.9, bold=True)
        painter.setFont(bold)
        painter.setPen(QColor(COLORS["text"]))
        if node.kind == STAR or not node.detail:
            painter.drawText(self.rect, Qt.AlignCenter, elided(node.label, bold, max(room, 10)))
            return
        painter.drawText(self.rect.adjusted(5, 3, -5, -self.rect.height() / 2), Qt.AlignCenter,
                         elided(node.label, bold, room))
        detail = small_font(0.75)
        painter.setFont(detail)
        painter.setPen(QColor(COLORS["muted"]))
        painter.drawText(self.rect.adjusted(5, self.rect.height() / 2, -5, -3), Qt.AlignCenter,
                         elided(node.detail, detail, room))


class GroupItem(QGraphicsItem):
    """A site, building or room: a box round its devices (and the groups in it) with its name on a title bar, or when
    collapsed one box standing for all of them. Drag the title bar to move everything in it; double-click it to
    collapse or expand. Clicks inside the box (off the title bar) go to the background, so it can still be dragged
    to move around."""

    def __init__(self, group, view):
        super().__init__()
        self.group, self.key, self.view = group, group.key, view
        self.members = []  # DeviceItems directly in it
        self.children = []  # The GroupItems of the groups in it (a site's buildings, a building's rooms)
        self.parent_group = None
        self.links = []  # LinkItems drawn to it while it's collapsed
        self.rect = QRectF()
        self.frozen = False  # Kept still while devices are dragged, so they can be dropped out of it
        self.drop_target = False
        self.drag_from = None
        self.dragged = False
        self.setFlag(QGraphicsItem.ItemIsSelectable)
        self.setZValue(GROUP_Z.get(group.kind, -3))

    @property
    def label(self):
        return self.group.name

    def all_members(self):
        """Its devices and the devices of the groups in it."""
        return self.members + [item for child in self.children for item in child.all_members()]

    def center(self):
        return self.rect.center()

    def depth(self):
        """0 for a group that isn't in one, 1 for one in a group, 2 for one in a group in a group."""
        depth, parent = 0, self.parent_group
        while parent is not None and depth < 3:
            depth, parent = depth + 1, parent.parent_group
        return depth

    def member_rect(self, item):
        # Not its hosts' boxes, while they're open: they float over the map, so opening them never grows this box
        return item.sceneBoundingRect()

    def expanded_rect(self):
        """The box round everything in it, as if it weren't collapsed."""
        area = QRectF()
        for item in self.members:
            area = area.united(self.member_rect(item))
        for child in self.children:
            area = area.united(child.expanded_rect() if not child.group.collapsed else child.rect)
        if area.isNull():
            return area
        return area.adjusted(-GROUP_PAD, -GROUP_PAD - GROUP_TITLE, GROUP_PAD, GROUP_PAD)

    def update_rect(self, propagate=True):
        if self.frozen:
            return
        if self.group.collapsed:
            items = self.all_members()
            area = QRectF()
            for item in items:
                area = area.united(QRectF(item.pos().x() - NODE_WIDTH / 2, item.pos().y() - NODE_HEIGHT / 2,
                                          NODE_WIDTH, NODE_HEIGHT))
            rect = QRectF(0, 0, COLLAPSED_WIDTH, COLLAPSED_HEIGHT)
            rect.moveCenter(area.center())
        else:
            rect = self.expanded_rect()
        if rect != self.rect:
            self.prepareGeometryChange()
            self.rect = rect
            for link in self.links:
                link.update_position()
        if propagate and self.parent_group is not None:
            self.parent_group.update_rect()

    def title_rect(self):
        return self.rect if self.group.collapsed else QRectF(self.rect.left(), self.rect.top(), self.rect.width(),
                                                             GROUP_TITLE)

    def shape(self):
        path = QPainterPath()
        path.addRect(self.title_rect())
        return path

    def boundingRect(self):
        return self.rect.adjusted(-8, -8, 8, 8)

    def set_drop_target(self, on):
        if on != self.drop_target:
            self.drop_target = on
            self.update()

    def summary(self):
        members = self.all_members()
        down = sum(1 for item in members if item.monitor_state is not None and item.monitor_state.status == DOWN)
        text = f"{len(members)} device{'' if len(members) == 1 else 's'}"
        if self.children:
            noun = GROUP_KINDS.get(self.children[0].group.kind, "group").lower()
            text += f", {len(self.children)} {noun}{'' if len(self.children) == 1 else 's'}"
        return text, down

    def paint(self, painter, option, widget=None):
        if self.rect.isNull():
            return
        painter.setRenderHint(QPainter.Antialiasing)
        building = self.group.kind != SITE
        color = QColor(COLORS["warning"] if self.group.kind == ROOM else COLORS["link"] if building
                       else COLORS["accent"])
        selected = self.isSelected()
        text, down = self.summary()
        if self.group.collapsed:
            self.paint_collapsed(painter, color, selected, text, down)
            return
        path = QPainterPath()
        path.addRoundedRect(self.rect, 10, 10)
        fill = QColor(color)
        fill.setAlpha(22 if building else 14)
        painter.fillPath(path, fill)
        border = QColor(COLORS["success"] if self.drop_target else COLORS["selection"] if selected else color)
        if not (self.drop_target or selected):
            border.setAlpha(150)
        pen = QPen(border, 2.5 if self.drop_target or selected else 1.4)
        if self.drop_target:
            pen.setStyle(Qt.DashLine)
        painter.setPen(pen)
        painter.drawPath(path)
        title = self.title_rect()
        bar = QPainterPath()
        bar.addRoundedRect(title, 10, 10)
        painter.save()
        painter.setClipRect(title)
        fill.setAlpha(60 if building else 45)
        painter.fillPath(bar, fill)
        painter.restore()
        name_font = small_font(0.95, bold=True)
        painter.setFont(name_font)
        painter.setPen(QColor(COLORS["text"]))
        name = f"▾ {self.group.name}"
        name_width = min(QFontMetrics(name_font).horizontalAdvance(name) + 4, title.width() - 20)
        painter.drawText(QRectF(title.left() + 10, title.top(), name_width, title.height()),
                         Qt.AlignLeft | Qt.AlignVCenter, elided(name, name_font, name_width))
        detail = small_font(0.78)
        painter.setFont(detail)
        rest = QRectF(title.left() + 18 + name_width, title.top(), title.width() - name_width - 28, title.height())
        painter.setPen(QColor(COLORS["muted"]))
        painter.drawText(rest, Qt.AlignLeft | Qt.AlignVCenter,
                         elided(f"{GROUP_KINDS.get(self.group.kind, '')}  ·  {text}", detail, rest.width()))
        if down:
            painter.setPen(QColor(COLORS["error"]))
            painter.drawText(rest, Qt.AlignRight | Qt.AlignVCenter, f"{down} down")

    def paint_collapsed(self, painter, color, selected, text, down):
        """A stack of boxes: the top one names the group and says what's in it."""
        for offset in (8, 4):
            back = QPainterPath()
            back.addRoundedRect(self.rect.translated(offset, offset), 8, 8)
            painter.fillPath(back, QColor(COLORS["panel_alt"]))
            painter.setPen(QPen(QColor(COLORS["border"]), 1))
            painter.drawPath(back)
        path = QPainterPath()
        path.addRoundedRect(self.rect, 8, 8)
        painter.fillPath(path, QColor(COLORS["panel"]))
        strip_rect = QRectF(self.rect.left(), self.rect.top(), STRIP_WIDTH + 6, self.rect.height())
        strip = QPainterPath()
        strip.addRoundedRect(strip_rect, 8, 8)
        faded = QColor(color)
        faded.setAlpha(60)
        painter.save()
        painter.setClipRect(strip_rect)
        painter.fillPath(strip, faded)
        painter.restore()
        if down:
            tint = QColor(COLORS["error"])
            tint.setAlpha(45)
            painter.fillPath(path, tint)
        painter.setPen(QPen(QColor(COLORS["selection"]) if selected else color, 3 if selected else 1.8))
        painter.drawPath(path)
        painter.setPen(color)
        painter.setFont(small_font(0.72, bold=True))
        painter.drawText(strip_rect, Qt.AlignCenter, GROUP_TAGS.get(self.group.kind, "SITE"))
        left = strip_rect.right() + 6
        width = self.rect.right() - left - 6
        name_font = small_font(0.95, bold=True)
        painter.setFont(name_font)
        painter.setPen(QColor(COLORS["text"]))
        painter.drawText(QRectF(left, self.rect.top() + 5, width, 18), Qt.AlignLeft | Qt.AlignVCenter,
                         elided(self.group.name, name_font, width))
        detail = small_font(0.8)
        painter.setFont(detail)
        painter.setPen(QColor(COLORS["muted"]))
        painter.drawText(QRectF(left, self.rect.top() + 24, width, 15), Qt.AlignLeft | Qt.AlignVCenter,
                         elided(text, detail, width))
        painter.setPen(QColor(COLORS["error"] if down else COLORS["muted"]))
        painter.drawText(QRectF(left, self.rect.top() + 40, width, 15), Qt.AlignLeft | Qt.AlignVCenter,
                         f"{down} down" if down else "▸ double-click to expand")

    def mousePressEvent(self, event):
        if event.button() != Qt.LeftButton:
            event.ignore()
            return
        if event.modifiers() & Qt.ControlModifier:
            self.setSelected(not self.isSelected())
        elif not self.isSelected():
            self.scene().clearSelection()
            self.setSelected(True)
        # Already selected: keep what's selected with it, so dragging moves them all
        self.drag_from, self.dragged = event.scenePos(), False
        event.accept()

    def mouseMoveEvent(self, event):
        if self.drag_from is None:
            return
        self.dragged = True
        self.view.drag_group(self, event.scenePos() - self.drag_from, event)

    def mouseReleaseEvent(self, event):
        clicked = self.drag_from is not None and not self.dragged
        self.drag_from = None
        self.view.end_move()
        if self.dragged:
            self.view.on_item_moved()
        elif clicked and not event.modifiers() & Qt.ControlModifier:  # A click on one of several: just this one
            self.scene().clearSelection()
            self.setSelected(True)

    def mouseDoubleClickEvent(self, event):
        self.view.set_collapsed(self, not self.group.collapsed)
        event.accept()


def bow_point(line, toward, share=0.35):
    """The control point bowing a line out toward a point (its mesh's hub), further for a longer line: the lines
    between devices in a row then nest as arcs rather than lying on top of each other behind the devices (and even
    the shortest, between two side by side, rises clear of them)."""
    length = line.length()
    if length < 1:
        return None
    normal = QPointF(-line.dy() / length, line.dx() / length)
    middle = line.center()
    if normal.x() * (toward.x() - middle.x()) + normal.y() * (toward.y() - middle.y()) < 0:
        normal = -normal
    return middle + normal * (length * share + NODE_HEIGHT)


class LinkItem(QGraphicsItem):
    """The links between two devices: one line, with the ports at each end (and "×2" for a port-channel's
    members). Either end can be a collapsed group, standing in for the devices in it."""

    mesh_hub = None  # The MeshHubItem it's folded into (a link in a full mesh), or None
    mesh_pair = None  # Then the two items drawn for the mesh's devices it joins (through a subnet, on the L3 view)

    def __init__(self, a_item, b_item, links, ends, label_of, errdisabled=None):
        """ends: for each link, its (device on a_item's side, device on b_item's side). errdisabled: {0 (a_item's
        side) or 1: [what to say of each err-disabled port on that side]}."""
        super().__init__()
        self.a_item, self.b_item, self.links, self.ends = a_item, b_item, links, ends
        self.errdisabled = errdisabled or {}  # Drawn red and dashed, with a ⊘ at that end, while tags are shown
        self.line = QLineF()
        self.setZValue(0)
        self.traced = all(link.protocols == ["icmp"] for link in links)
        self.manual = all(link.manual for link in links)  # Drawn by hand
        self.unseen = all(link.unseen_by for link in links)  # One end no longer gives it (Link.unseen_by)
        self.vlan_kind = None  # How it carries the VLAN highlighted (see MapView.set_vlan_focus)
        self.path_kind = None  # How Carry VLAN's planned path uses it (PATH_STYLES; see MapView.set_path_overlay)
        self.mark = None  # The overlay showing's Mark for it (the worst of its links'), or None
        self.base_tip = "\n".join(
            f"{label_of(a)} {link.port_on(a)}  —  {label_of(b)} {link.port_on(b)}  ({link_source(link)})"
            + (f"\n    Not seen by {label_of(link.unseen_by)} since {link.unseen_since[:16].replace('T', ' ')}"
               if link.unseen_by else "")
            for link, (a, b) in zip(links, ends))
        if self.errdisabled:
            self.base_tip += "\n" + "\n".join(text for texts in self.errdisabled.values() for text in texts)
            self.base_tip += "\nRight-click > Recover Port..."
        self.setToolTip(self.base_tip)
        a_item.links.append(self)
        b_item.links.append(self)
        self.update_position()

    def ports_text(self, item):
        if isinstance(item, GroupItem):
            return ""  # Which device in it is in the tooltip
        side = 0 if item is self.a_item else 1
        ports = [port for port in (link.port_on(ends[side]) for link, ends in zip(self.links, self.ends)) if port]
        return ", ".join(ports) if len(ports) <= 2 else f"{len(ports)} ports"

    control = None  # Where a line between two of a mesh's devices in a row bows out to (see bow_point), or None

    def update_position(self):
        self.prepareGeometryChange()
        self.line = QLineF(self.a_item.center(), self.b_item.center())
        hub = self.mesh_hub
        self.control = None
        if hub is not None and hub.bow and self.a_item in hub.members and self.b_item in hub.members:
            self.control = bow_point(self.line, hub.pos())

    def path(self):
        path = QPainterPath(self.line.p1())
        if self.control is not None:
            path.quadTo(self.control, self.line.p2())
        else:
            path.lineTo(self.line.p2())
        return path

    def boundingRect(self):
        if self.control is not None:
            return self.path().boundingRect().adjusted(-90, -20, 90, 20)
        return QRectF(self.line.p1(), self.line.p2()).normalized().adjusted(-90, -20, 90, 20)

    def shape(self):
        """Just the line (a little wider, to be easy to right-click), not the box round it and its labels."""
        stroker = QPainterPathStroker()
        stroker.setWidth(10)
        return stroker.createStroke(self.path())

    def label_point(self, from_start):
        length = self.line.length()
        if length < 1:
            return self.line.p1()
        # Just outside the device's box (and its hosts badge, which a link going down passes through), along the line
        # (as it leaves the device, for a bowed one)
        sign = 1 if from_start else -1
        direction = QPointF(self.line.dx() / length * sign, self.line.dy() / length * sign)
        if self.control is not None:
            start = self.line.p1() if from_start else self.line.p2()
            toward = QLineF(start, self.control)
            if toward.length() >= 1:
                direction = QPointF(toward.dx() / toward.length(), toward.dy() / toward.length())
        item = self.a_item if from_start else self.b_item
        footprint = item.footprint() if isinstance(item, NodeItem) else [NODE_RECT]
        edge = max(exit_distance(rect, direction) for rect in footprint)
        distance = min(edge + 26, length / 2 - 10)
        start = self.line.p1() if from_start else self.line.p2()
        return start + direction * distance

    def line_count(self):
        """How many links it's drawn as standing for: a thick line with "×2" in the middle for more than one."""
        return len(self.links)

    def paint(self, painter, option, widget=None):
        painter.setRenderHint(QPainter.Antialiasing)
        count = self.line_count()
        pen = QPen(QColor(COLORS["muted"]), 3.2 if count > 1 else 1.5)
        if self.vlan_kind is not None:
            pen = QPen(QColor(VLAN_LINK_COLORS[self.vlan_kind]), 4 if count > 1 else 3)
        if self.traced or self.vlan_kind in (NATIVE, ONE_END):
            pen.setStyle(Qt.DashLine)
        elif self.manual:
            pen.setStyle(Qt.DotLine)
        elif self.shut and self.vlan_kind is None:  # A port at an end is err-disabled: red, dashed
            pen = QPen(QColor(COLORS["error"]), 3.2 if count > 1 else 2.2)
            pen.setStyle(Qt.DashLine)
        elif self.unseen and self.vlan_kind is None:  # Faint: it may be gone
            color = pen.color()
            color.setAlpha(UNSEEN_ALPHA)
            pen.setColor(color)
            pen.setStyle(Qt.DashDotDotLine)
        if self.mark is not None:
            pen = QPen(mark_color(self.mark.color), self.mark.width or (4 if count > 1 else 3))
            pen.setStyle(OVERLAY_LINE_STYLES.get(self.mark.style, Qt.SolidLine))
        if self.path_kind is not None:
            color, width, style = PATH_STYLES[self.path_kind]
            pen = QPen(QColor(color), width)
            pen.setStyle(style)
        painter.setPen(pen)
        if self.control is not None:
            painter.setBrush(Qt.NoBrush)
            painter.drawPath(self.path())
        else:
            painter.drawLine(self.line)
        if QStyleOptionGraphicsItem.levelOfDetailFromTransform(painter.worldTransform()) < LABEL_MIN_ZOOM:
            return  # Too small to read: zoom in to see the ports
        font = small_font(0.72)
        painter.setFont(font)
        metrics = QFontMetrics(font)
        shut = self.errdisabled if self.shut else {}
        labels = [(self.label_point(True), self.ports_text(self.a_item), 0 in shut),
                  (self.label_point(False), self.ports_text(self.b_item), 1 in shut)]
        if count > 1:
            labels.append((self.path().pointAtPercent(0.5) if self.control is not None else self.line.center(),
                           f"×{count}", False))
        for point, text, closed in labels:
            if not text:
                continue
            text = f"⊘ {text}" if closed else text  # That end's port is err-disabled
            box = QRectF(0, 0, metrics.horizontalAdvance(text) + 8, metrics.height() + 2)
            box.moveCenter(point)
            painter.setPen(QPen(QColor(COLORS["error"]), 1.2) if closed else Qt.NoPen)
            painter.setBrush(QColor(COLORS["background"]))
            painter.drawRoundedRect(box, 3, 3)
            painter.setPen(QColor(COLORS["error"] if closed else COLORS["text"] if text.startswith("×")
                                  else COLORS["muted"]))
            painter.drawText(box, Qt.AlignCenter, text)

    @property
    def shut(self):
        """A port at an end is err-disabled, and the map shows err-disabled ports."""
        view = next((item.view for item in (self.a_item, self.b_item) if isinstance(item, NodeItem)), None)
        return bool(self.errdisabled) and (view is None or view.errdisabled_tags)


class GapItem(QGraphicsItem):
    """Two things next to each other on Carry VLAN's route with no link between them: a red dashed line."""

    def __init__(self, a_item, b_item, note):
        super().__init__()
        self.a_item, self.b_item = a_item, b_item
        self.line = QLineF()
        self.setZValue(1)
        self.setToolTip(note)
        self.update_position()

    def update_position(self):
        self.prepareGeometryChange()
        self.line = QLineF(self.a_item.center(), self.b_item.center())

    def boundingRect(self):
        return QRectF(self.line.p1(), self.line.p2()).normalized().adjusted(-40, -12, 40, 12)

    def shape(self):
        path = QPainterPath(self.line.p1())
        path.lineTo(self.line.p2())
        stroker = QPainterPathStroker()
        stroker.setWidth(10)
        return stroker.createStroke(path)

    def paint(self, painter, option, widget=None):
        painter.setRenderHint(QPainter.Antialiasing)
        color, width, style = PATH_GAP
        pen = QPen(QColor(color), width)
        pen.setStyle(style)
        painter.setPen(pen)
        painter.drawLine(self.line)
        font = small_font(0.72, bold=True)
        metrics = QFontMetrics(font)
        text = "no link"
        box = QRectF(0, 0, metrics.horizontalAdvance(text) + 8, metrics.height() + 2)
        box.moveCenter(self.line.center())
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(COLORS["background"]))
        painter.drawRoundedRect(box, 3, 3)
        painter.setFont(font)
        painter.setPen(QColor(color))
        painter.drawText(box, Qt.AlignCenter, text)


class TunnelItem(GapItem):
    """A VPN tunnel between two routers (an overlay's extra line): dashed, bowed a little so it isn't hidden by a link
    between the same two, in the overlay mark's color."""

    def __init__(self, a_item, b_item, mark):
        self.mark = mark
        super().__init__(a_item, b_item, mark.note)
        self.setZValue(1.5)

    def path(self):
        line = self.line
        middle = line.center()
        length = max(1.0, line.length())
        bend = min(40.0, length / 5)
        normal = QPointF(-line.dy() / length * bend, line.dx() / length * bend)
        path = QPainterPath(line.p1())
        path.quadTo(middle + normal, line.p2())
        return path

    def boundingRect(self):
        return self.path().boundingRect().adjusted(-12, -12, 12, 12)

    def shape(self):
        stroker = QPainterPathStroker()
        stroker.setWidth(10)
        return stroker.createStroke(self.path())

    def paint(self, painter, option, widget=None):
        painter.setRenderHint(QPainter.Antialiasing)
        pen = QPen(mark_color(self.mark.color), self.mark.width or 2.5)
        pen.setStyle(OVERLAY_LINE_STYLES.get(self.mark.style, Qt.DashLine))
        painter.setPen(pen)
        painter.setBrush(Qt.NoBrush)
        painter.drawPath(self.path())


class SpokeItem(LinkItem):
    """A device's spoke to its mesh's hub, standing for its links to the others in the mesh: drawn thin (it's one
    device's links, not a bundle), red and dashed when one of its own ports on them is err-disabled, faint when one
    may be gone. Hovering it draws those links; right-click has the links' menu."""

    hub = None  # Its MeshHubItem (None while LinkItem's __init__ places it the first time)

    def __init__(self, hub, member, lines, label_of):
        """lines: the mesh's LinkItems that touch member (the item drawn for one of the mesh's devices)."""
        links, ends, errdisabled = [], [], {}
        for line in lines:
            side = 0 if line.a_item is member else 1
            for link, pair in zip(line.links, line.ends):
                links.append(link)
                ends.append((pair[1 - side], pair[side]))  # Its own end second: the spoke's member end
            errdisabled.setdefault(1, []).extend(line.errdisabled.get(side, []))
        super().__init__(hub, member, links, ends, label_of, {key: texts for key, texts in errdisabled.items() if texts})
        self.hub = hub
        self.unseen = any(link.unseen_by for link in links)  # One of them may be gone
        self.setAcceptHoverEvents(True)
        self.setZValue(0.5)
        lines_text = "\n".join(
            f"{label_of(mine)} {link.port_on(mine)}  —  {label_of(other)} {link.port_on(other)}  ({link_source(link)})"
            + (f"\n    Not seen by {label_of(link.unseen_by)} since {link.unseen_since[:16].replace('T', ' ')}"
               if link.unseen_by else "")
            for link, (other, mine) in zip(links, ends))
        count = len(links)
        self.base_tip = (f"{member.label}: {count} link{'' if count == 1 else 's'} in the "
                         f"{'full' if hub.mesh.full else 'near-full'} mesh\n{lines_text}"
                         "\nHover to draw them; double-click the hub to draw every link of the mesh.")
        if self.errdisabled:
            self.base_tip += "\n" + "\n".join(self.errdisabled[1]) + "\nRight-click > Recover Port..."
        self.setToolTip(self.base_tip)

    def line_count(self):
        return 1  # One device's links to several others: not a bundle between two

    def ports_text(self, item):
        return "" if item is self.hub else super().ports_text(item)

    def update_position(self):
        if self.hub is None:
            super().update_position()
        else:
            self.hub.place()  # Moving one of its devices moves the hub, and so every spoke

    def place_line(self):
        super().update_position()

    def hoverEnterEvent(self, event):
        self.hub.view.set_mesh_hover(self.b_item)
        super().hoverEnterEvent(event)

    def hoverLeaveEvent(self, event):
        self.hub.view.set_mesh_hover(None)
        super().hoverLeaveEvent(event)


class MeshGapItem(GapItem):
    """Two devices of a near-full mesh with no link between them, while it's open: a red dashed line saying "no
    link", bowed as the mesh's lines are when its devices are in a row."""

    hub = None  # Its MeshHubItem (None while GapItem's __init__ places it the first time)
    control = None

    def __init__(self, hub, a_item, b_item, note):
        super().__init__(a_item, b_item, note)
        self.hub = hub
        self.update_position()

    def update_position(self):
        super().update_position()
        hub = self.hub
        self.control = bow_point(self.line, hub.pos()) if hub is not None and hub.bow else None

    def path(self):
        path = QPainterPath(self.line.p1())
        if self.control is not None:
            path.quadTo(self.control, self.line.p2())
        else:
            path.lineTo(self.line.p2())
        return path

    def boundingRect(self):
        return self.path().boundingRect().adjusted(-40, -12, 40, 12)

    def shape(self):
        stroker = QPainterPathStroker()
        stroker.setWidth(10)
        return stroker.createStroke(self.path())

    def paint(self, painter, option, widget=None):
        painter.setRenderHint(QPainter.Antialiasing)
        color, width, style = PATH_GAP
        pen = QPen(QColor(color), width)
        pen.setStyle(style)
        painter.setPen(pen)
        painter.setBrush(Qt.NoBrush)
        path = self.path()
        painter.drawPath(path)
        font = small_font(0.72, bold=True)
        metrics = QFontMetrics(font)
        text = "no link"
        box = QRectF(0, 0, metrics.horizontalAdvance(text) + 8, metrics.height() + 2)
        box.moveCenter(path.pointAtPercent(0.5))
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(COLORS["background"]))
        painter.drawRoundedRect(box, 3, 3)
        painter.setFont(font)
        painter.setPen(QColor(color))
        painter.drawText(box, Qt.AlignCenter, text)


class MeshHubItem(QGraphicsItem):
    """A full (or near-full) mesh drawn as a hub: a diamond in the middle of its devices with the number of them,
    and a spoke to each, in place of a line between every two. Double-click (or right-click > Show Every Link) draws
    them all; a device selected, or its spoke hovered, draws just its own."""

    HALF = 15  # Half the diamond's width and height

    def __init__(self, mesh, members, view):
        super().__init__()
        self.mesh, self.members, self.view = mesh, members, view
        self.links = []  # Its spokes add themselves, as a LinkItem does to the things at its ends
        self.spokes = []
        self.lines = []  # The LinkItems it folds
        self.relays = []  # On the L3 view, the point-to-point subnets it folds
        self.gaps = []  # Lines saying "no link" between members of a near-full mesh, shown while it's open
        self.bow = False  # Its devices are in a row (or a column): the lines between them bow out toward it
        self.setZValue(1.6)
        label = self.member_label
        tip = [mesh.summary(), ", ".join(label(key) for key in mesh.members)]
        if mesh.missing:
            tip.append(mesh.missing_text(label))
        tip.append("Double-click to draw every link (and again to fold them back). Select a device, or hover its "
                   "spoke, to draw just its links.")
        self.setToolTip("\n".join(tip))

    def member_label(self, key):
        item = next((item for item in self.members if self.view.item_key(item) == key), None)
        return item.label if item is not None else key

    @property
    def expanded(self):
        return self.mesh.key in self.view.expanded_meshes

    def center(self):
        return self.pos()

    def place(self):
        """In the middle of its devices (or off to the side of them, when they're in a row: mesh.hub_point), with its
        spokes to them."""
        others = []  # Where their other links go
        for member in self.members:
            for line in member.links:
                if line.mesh_hub is self or isinstance(line, SpokeItem):
                    continue
                other = line.b_item if line.a_item is member else line.a_item
                if other not in self.members and other not in self.relays:
                    center = other.center()
                    others.append((center.x(), center.y()))
        points = [(point.x(), point.y()) for point in (item.center() for item in self.members)]
        x, y = mesh_module.hub_point(points, others)
        self.setPos(x, y)
        self.bow = mesh_module.in_line(points)
        for spoke in self.spokes:
            spoke.place_line()
        for line in self.lines + self.gaps:
            line.update_position()

    def label_text(self):
        text = "Mesh" if self.mesh.full else "Near-full mesh"
        if self.mesh.missing:
            text += f" · {len(self.mesh.missing)} missing"
        return text

    def diamond(self):
        half = self.HALF
        return QPolygonF([QPointF(0, -half), QPointF(half, 0), QPointF(0, half), QPointF(-half, 0)])

    def label_rect(self):
        font = small_font(0.72, bold=True)
        width = QFontMetrics(font).horizontalAdvance(self.label_text()) + 10
        return QRectF(-width / 2, self.HALF + 3, width, QFontMetrics(font).height() + 2)

    def boundingRect(self):
        return QRectF(-self.HALF - 3, -self.HALF - 3, 2 * self.HALF + 6, 2 * self.HALF + 6).united(
            self.label_rect()).adjusted(-2, -2, 2, 2)

    def shape(self):
        path = QPainterPath()
        path.addPolygon(self.diamond())
        path.addRect(self.label_rect())
        return path

    def paint(self, painter, option, widget=None):
        painter.setRenderHint(QPainter.Antialiasing)
        warn = bool(self.mesh.missing)
        color = QColor(COLORS["warning"] if warn else COLORS["link"])
        pen = QPen(color, 2)
        if self.expanded:
            pen.setStyle(Qt.DashLine)  # Open: its links are drawn
        painter.setPen(pen)
        painter.setBrush(QColor(COLORS["panel"]))
        painter.drawPolygon(self.diamond())
        font = small_font(0.8, bold=True)
        painter.setFont(font)
        painter.setPen(QColor(COLORS["text"]))
        painter.drawText(QRectF(-self.HALF, -self.HALF, 2 * self.HALF, 2 * self.HALF), Qt.AlignCenter,
                         str(len(self.mesh.members)))
        if QStyleOptionGraphicsItem.levelOfDetailFromTransform(painter.worldTransform()) < LABEL_MIN_ZOOM:
            return
        box = self.label_rect()
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(COLORS["background"]))
        painter.drawRoundedRect(box, 3, 3)
        painter.setFont(small_font(0.72, bold=True))
        painter.setPen(QColor(COLORS["warning"] if warn else COLORS["muted"]))
        painter.drawText(box, Qt.AlignCenter, self.label_text())

    def mousePressEvent(self, event):
        event.accept()  # So the double-click comes here

    def mouseDoubleClickEvent(self, event):
        self.view.toggle_mesh(self.mesh.key)
        event.accept()


class MapView(QGraphicsView):
    selection_changed = pyqtSignal(object)  # ("device", key), ("node", key), ("port", key, port) or None
    positions_changed = pyqtSignal()
    context_requested = pyqtSignal(str, object)  # Node key, global position
    port_context_requested = pyqtSignal(str, str, object)  # Switch key, port, global position
    group_context_requested = pyqtSignal(str, object)  # Group key, global position
    groups_changed = pyqtSignal()  # A group was collapsed or expanded here
    devices_dropped = pyqtSignal(object)  # {device key: group key, or "" for none} after a drag in or out of one
    background_context_requested = pyqtSignal(object, object)  # Scene position, global position
    link_context_requested = pyqtSignal(object, object)  # [Link] the line stands for, global position
    mesh_context_requested = pyqtSignal(str, object, object)  # A mesh's key, its device keys, global position
    link_drawn = pyqtSignal(str, str)  # Drawing a link by hand: from device key, to device key
    device_picked = pyqtSignal(str)  # Picking devices one after another (Carry VLAN's Pick on Map): one clicked
    picking_stopped = pyqtSignal()
    drag_refused = pyqtSignal(str)  # A locked icon was dragged: its name

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setScene(QGraphicsScene(self))
        self.setRenderHints(QPainter.Antialiasing | QPainter.TextAntialiasing)
        # Drag the background to move around (or with the middle button); Shift and drag to select a group
        self.setDragMode(QGraphicsView.ScrollHandDrag)
        self.setFocusPolicy(Qt.StrongFocus)
        self.pan_from = None
        self.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.setViewportUpdateMode(QGraphicsView.BoundingRectViewportUpdate)
        self.setBackgroundBrush(QColor(COLORS["background"]))
        self.items_by_key = {}
        self.new_hosts = set()  # MACs of hosts found by watching, not looked at yet
        self.link_items = []
        self.links = []
        self.group_items = {}
        self.groups_suspended = False  # Moving many devices at once: the groups' boxes are updated after
        self.groups_editable = True  # Dragging devices in and out of groups (not while crawling)
        self.drag = None  # Devices being dragged: {"moving": set of items, "start": {item: position}}
        self.drag_refused_now = False  # This drag of a locked icon has been refused (said once a drag)
        self.exporting = False  # Drawing a picture of the map
        self.errdisabled_tags = True  # Err-disabled ports shown: tags on switches, red links and port boxes
        self.snap_on = True  # Snap what's dragged (Alt held: not this time), as snap_grid and snap_guides say
        self.snap_grid = False  # To the grid, its dots shown
        self.snap_guides = True  # To line up with (or be spaced like) what's round it, with guides shown
        self.grid_step = GRID_SIZES[MEDIUM]
        self.guide_strength = NORMAL  # How hard the guides pull, and from how far round (snap.GUIDE_STRENGTHS)
        self.move = None  # What a drag is moving, for snapping it (see drag_nodes and drag_group)
        self.guide_lines, self.gap_lines = [], []  # The guides and spacing marks showing (snap.Line)
        self.nudged = False  # An arrow key has moved what's selected: saved (and one step for Undo) when let go
        self.setCacheMode(QGraphicsView.CacheBackground)  # The grid's dots aren't drawn again for every move
        self.network_map = None
        self.fit_pending = False
        self.auto_fit = False  # Fitted automatically and not zoomed or panned since: refit when resized
        self.drawing = None  # Drawing a link by hand: (DeviceItem it starts from, the rubber line)
        self.picking = False  # Picking devices one after another: each click on one is device_picked
        self.last_found = None  # (text, match) Find showed last, so Enter again goes on to the next
        self.vlan_focus = None  # netmap.vlans.Focus of the VLAN highlighted, or None
        self.overlay = None  # The netmap.overlays.Overlay showing (one at a time, instead of a VLAN), or None
        self.path_overlay = None  # Carry VLAN's planned path (see set_path_overlay), or None
        self.gap_items = []  # Its GapItems
        self.tunnel_items = []  # The overlay's extra lines (VPN tunnels), or the map's tunnels: TunnelItems
        self.map_tunnels = []  # Show Tunnels: [(device key, device key, state, what to say)] drawn when no overlay is
        self.pick_anchor = None  # While picking: the device a rubber line goes from to the mouse (the last picked)
        self.pick_rubber = None  # That line
        self.pick_mouse = None  # Where the mouse is (scene)
        self.mesh_hubs = True  # Full meshes drawn as hubs (Show Full Meshes as Hubs)
        self.expanded_meshes = set()  # Keys of the meshes opened to draw every link (kept across redraws)
        self.meshes = []  # The netmap.mesh.Meshes drawn as hubs now (keys as item_key gives them)
        self.reset_mesh_items()
        self.scene().selectionChanged.connect(self.on_selection_changed)

    def reset_mesh_items(self):
        """Forget the hubs, spokes and folded subnets (the scene they were in is gone, or they're about to be)."""
        self.hub_items, self.spoke_items, self.mesh_gaps, self.mesh_relays = [], [], [], []
        self.mesh_hover = None  # The item whose spoke the mouse is over
        self.folding = False

    def set_map(self, network_map, positions):
        self.cancel_drawing()
        self.scene().blockSignals(True)  # Not "nothing selected": restore_drawing may be about to select it again
        self.scene().clear()
        self.scene().blockSignals(False)
        self.items_by_key, self.link_items, self.group_items, self.drag = {}, [], {}, None
        self.end_move()
        self.vlan_focus = None  # Its links are new: the page highlights the VLAN again
        self.overlay = None  # Or shows its overlay again
        self.path_overlay = None  # And Carry VLAN draws its path again
        self.gap_items, self.tunnel_items, self.pick_rubber = [], [], None  # Gone with the scene
        self.reset_mesh_items()
        self.network_map, self.links = network_map, network_map.links
        self.groups_suspended = True
        for key, device in network_map.devices.items():
            item = DeviceItem(device, network_map.hosts_by_port(key), self)
            item.setPos(*positions.get(key, (0, 0)))
            item.set_locked(key in network_map.locked)
            self.scene().addItem(item)
            self.items_by_key[key] = item
        self.groups_suspended = False
        self.rebuild_groups()
        self.update_scene_rect()

    def clear_map(self):
        """Show nothing (no map open)."""
        self.cancel_drawing()
        self.scene().clear()
        self.items_by_key, self.link_items, self.group_items, self.drag = {}, [], {}, None
        self.end_move()
        self.vlan_focus = None  # Its links are new: the page highlights the VLAN again
        self.overlay = None  # Or shows its overlay again
        self.path_overlay = None  # And Carry VLAN draws its path again
        self.gap_items, self.tunnel_items, self.pick_rubber = [], [], None  # Gone with the scene
        self.reset_mesh_items()
        self.network_map, self.links, self.last_found = None, [], None
        self.update_scene_rect()

    def set_graph(self, nodes, links, positions, locked=()):
        """Show the logical view: l3.L3Nodes (devices drawn as on the physical view) and the links between them.
        locked: the keys of those locked in place."""
        self.cancel_drawing()
        self.scene().clear()
        self.items_by_key, self.link_items, self.group_items, self.drag = {}, [], {}, None
        self.end_move()
        self.vlan_focus = None  # Its links are new: the page highlights the VLAN again
        self.overlay = None  # Or shows its overlay again
        self.path_overlay = None  # And Carry VLAN draws its path again
        self.gap_items, self.tunnel_items, self.pick_rubber = [], [], None  # Gone with the scene
        self.reset_mesh_items()
        self.network_map, self.links = None, links
        for key, node in nodes.items():
            item = DeviceItem(node.device, {}, self) if node.device is not None else SimpleNodeItem(node, self)
            item.setPos(*positions.get(key, (0, 0)))
            item.set_locked(key in locked)
            self.scene().addItem(item)
            self.items_by_key[key] = item
        self.rebuild_links()
        self.update_scene_rect()

    def rebuild_links(self):
        """One line per pair of things showing: a device, or the collapsed group standing in for it."""
        for item in self.link_items:
            self.scene().removeItem(item)
        for item in list(self.items_by_key.values()) + list(self.group_items.values()):
            item.links = []
        self.link_items = []
        pairs = {}
        for link in self.links:
            if link.a not in self.items_by_key or link.b not in self.items_by_key:
                continue
            a_item, b_item = self.representative(link.a), self.representative(link.b)
            if a_item is b_item:
                continue  # Inside a collapsed group
            if id(a_item) > id(b_item):
                a_item, b_item = b_item, a_item
            ends = (link.a, link.b) if self.representative(link.a) is a_item else (link.b, link.a)
            entry = pairs.setdefault((id(a_item), id(b_item)), (a_item, b_item, [], []))
            entry[2].append(link)
            entry[3].append(ends)
        for a_item, b_item, links, ends in pairs.values():
            item = LinkItem(a_item, b_item, links, ends, lambda key: self.items_by_key[key].label,
                            self.errdisabled_ends(links, ends))
            self.scene().addItem(item)
            self.link_items.append(item)
        self.build_meshes()
        if self.vlan_focus is not None or self.overlay is not None or self.path_overlay is not None:
            self.refresh_overlays()  # The new lines show it too (and which of a mesh's links that draws)
        else:
            self.refresh_mesh_folds()

    # ----------------------------------------------------------------- Full meshes

    @staticmethod
    def item_key(item):
        """A key for what's drawn for a device: its own, or a collapsed group's (GROUP_BOX and the group's key)."""
        return GROUP_BOX + item.key if isinstance(item, GroupItem) else item.key

    def build_meshes(self):
        """Find the full (and near-full) meshes among what's drawn, and draw each as a hub with a spoke to each of its
        devices, folding the lines between them (and on the L3 view, the point-to-point subnets joining them)."""
        for item in self.hub_items + self.spoke_items + self.mesh_gaps:
            if item.scene() is not None:
                item.scene().removeItem(item)
        for relay in self.mesh_relays:
            relay.mesh_hub = None
            relay.setVisible(True)
        self.reset_mesh_items()
        self.meshes = []
        if not self.mesh_hubs or not self.link_items:
            return
        shown = {}
        for line in self.link_items:
            for item in (line.a_item, line.b_item):
                shown[self.item_key(item)] = item

        def relay(key):
            item = shown[key]
            return isinstance(item, SimpleNodeItem) and item.node.kind == SUBNET

        self.meshes = mesh_module.find(list(shown), [(self.item_key(line.a_item), self.item_key(line.b_item))
                                                     for line in self.link_items], relay)
        if not self.meshes:
            return
        hub_of = {}
        for mesh in self.meshes:
            hub = MeshHubItem(mesh, [shown[key] for key in mesh.members], self)
            hub.relays = [shown[key] for key in mesh.relays]
            for key in mesh.members:
                hub_of[key] = hub
            for key in mesh.relays:
                hub_of[key] = hub
                shown[key].mesh_hub = hub
            self.mesh_relays += hub.relays
            self.hub_items.append(hub)
        for line in self.link_items:
            ends = [self.item_key(line.a_item), self.item_key(line.b_item)]
            hub = hub_of.get(ends[0])
            if hub is None or hub_of.get(ends[1]) is not hub:
                continue
            members = [key in hub.mesh.members for key in ends]
            if all(members):
                pair = ends
            elif any(members):  # A device and one of the mesh's subnets: the pair the subnet joins
                pair = hub.mesh.relays[ends[members.index(False)]]
            else:
                continue
            line.mesh_hub, line.mesh_pair = hub, tuple(shown[key] for key in pair)
            hub.lines.append(line)
        label_of = lambda key: self.items_by_key[key].label  # noqa: E731
        for hub in self.hub_items:
            for member in hub.members:
                spoke = SpokeItem(hub, member, [line for line in hub.lines if member in (line.a_item, line.b_item)],
                                  label_of)
                self.scene().addItem(spoke)
                hub.spokes.append(spoke)
                self.spoke_items.append(spoke)
            for a, b in hub.mesh.missing:
                gap = MeshGapItem(hub, shown[a], shown[b], f"No link between {shown[a].label} and "
                                                           f"{shown[b].label}: the rest of the mesh has every link")
                gap.setVisible(False)
                self.scene().addItem(gap)
                hub.gaps.append(gap)
                self.mesh_gaps.append(gap)
            hub.place()
            self.scene().addItem(hub)

    def refresh_mesh_folds(self):
        """Draw which of the meshes' links are wanted: all of an open mesh's; those of the devices selected or whose
        spoke the mouse is over; and those a VLAN highlighted, an overlay or Carry VLAN's path marks."""
        if self.folding or not self.hub_items:
            return
        self.folding = True  # Hiding a subnet that's selected changes the selection, which comes back here
        try:
            try:
                focus = {item for item in self.scene().selectedItems() if isinstance(item, (NodeItem, GroupItem))}
            except RuntimeError:  # Scene being torn down
                return
            if self.mesh_hover is not None:
                focus.add(self.mesh_hover)
            faded = self.vlan_focus is not None or self.path_overlay is not None or \
                (self.overlay is not None and self.overlay.fade)
            for hub in self.hub_items:
                opened = hub.expanded
                lit_relays = set()
                for line in hub.lines:
                    relay = next((item for item in (line.a_item, line.b_item) if item in hub.relays), None)
                    lit = (opened or line.vlan_kind is not None or line.mark is not None or line.path_kind is not None
                           or any(item in focus for item in line.mesh_pair) or (relay is not None and relay in focus))
                    line.setVisible(lit)
                    if lit and relay is not None:
                        lit_relays.add(relay)
                for relay in hub.relays:
                    relay.setVisible(relay in lit_relays)
                for spoke in hub.spokes:
                    spoke.setVisible(not opened)
                    spoke.setOpacity(FADED if faded else 1.0)
                for gap in hub.gaps:
                    gap.setVisible(opened)
                hub.setOpacity(FADED if faded else 1.0)
                hub.update()
        finally:
            self.folding = False

    def set_mesh_hover(self, item):
        if item is not self.mesh_hover:
            self.mesh_hover = item
            self.refresh_mesh_folds()

    def toggle_mesh(self, key, opened=None):
        """Open a mesh to draw every link of it (or fold them back into its hub)."""
        opened = key not in self.expanded_meshes if opened is None else opened
        if opened:
            self.expanded_meshes.add(key)
        else:
            self.expanded_meshes.discard(key)
        self.refresh_mesh_folds()

    def set_mesh_hubs(self, on):
        """Draw full meshes as hubs, or every link of them as it is."""
        if bool(on) != self.mesh_hubs:
            self.mesh_hubs = bool(on)
            self.rebuild_links()

    def mesh_of(self, key):
        """The Mesh drawn as a hub with this key, or None."""
        return next((mesh for mesh in self.meshes if mesh.key == key), None)

    def errdisabled_ends(self, links, ends):
        """For a LinkItem: {side: [what to say of each err-disabled port]} of its links' ends (0: the first item's)."""
        found = {}
        for link, pair in zip(links, ends):
            for side, key in enumerate(pair):
                item = self.items_by_key.get(key)
                device = getattr(item, "device", None)
                port = link.port_on(key)
                entry = errdisable.errdisabled_entry_of(device, port)
                if entry is not None:
                    found.setdefault(side, []).append(f"{device.label} {errdisable.port_text(device, port, entry)}")
        return found

    def set_errdisabled_tags(self, shown):
        """Show (or hide) err-disabled ports: the red tags on switches, red dashed links and red port boxes."""
        if shown == self.errdisabled_tags:
            return
        self.errdisabled_tags = shown
        for item in self.scene().items():
            if isinstance(item, (DeviceItem, LinkItem, HostPortItem)):
                item.update()

    # ----------------------------------------------------------------- Groups

    def rebuild_groups(self):
        """Draw the map's sites and buildings again (after they changed), and the links to collapsed ones."""
        for item in self.group_items.values():
            self.scene().removeItem(item)
        self.group_items, self.drag = {}, None
        for item in self.items_by_key.values():
            item.group_item = None
        if self.network_map is not None:
            for group in self.network_map.groups:
                item = GroupItem(group, self)
                self.scene().addItem(item)
                self.group_items[group.key] = item
            for item in self.group_items.values():
                item.parent_group = self.group_items.get(item.group.parent)
                if item.parent_group is not None:
                    item.parent_group.children.append(item)
            for key, group_key in self.network_map.group_of.items():
                item, group_item = self.items_by_key.get(key), self.group_items.get(group_key)
                if item is not None and group_item is not None:
                    item.group_item = group_item
                    group_item.members.append(item)
        self.apply_collapsed()

    def representative(self, key):
        """What's drawn for a device: itself, or the outermost collapsed group it's in."""
        item = self.items_by_key[key]
        shown, group = item, item.group_item
        while group is not None:
            if group.group.collapsed:
                shown = group
            group = group.parent_group
        return shown

    def apply_collapsed(self):
        for key, item in self.items_by_key.items():
            visible = self.representative(key) is item
            if not visible:
                item.setSelected(False)
            item.setVisible(visible)
        for item in self.group_items.values():
            parent = item.parent_group
            hidden = False
            while parent is not None:
                hidden, parent = hidden or parent.group.collapsed, parent.parent_group
            item.setVisible(not hidden)
            # Collapsed, it stands in for a device: over the links to it rather than under everything
            item.setZValue(2 if item.group.collapsed else GROUP_Z.get(item.group.kind, -3))
        self.rebuild_links()
        self.update_groups()

    def set_collapsed(self, group_item, collapsed):
        group_item.group.collapsed = collapsed
        self.apply_collapsed()
        self.update_scene_rect()
        self.groups_changed.emit()

    def set_all_collapsed(self, collapsed):
        for item in self.group_items.values():
            item.group.collapsed = collapsed
        self.apply_collapsed()
        self.update_scene_rect()
        self.groups_changed.emit()

    def update_groups(self):
        """Fit every group's box round what's in it: rooms first, then the buildings and sites round them."""
        for item in sorted(self.group_items.values(), key=lambda item: -item.depth()):
            item.update_rect(propagate=False)

    def reveal(self, key):
        """Expand the collapsed groups hiding a device (or open the mesh a subnet is folded into). Returns True if any
        groups were."""
        item = self.items_by_key.get(key)
        if item is not None and item.mesh_hub is not None and not item.isVisible():
            self.toggle_mesh(item.mesh_hub.mesh.key, True)
        group = item.group_item if item is not None else None
        opened = False
        while group is not None:
            if group.group.collapsed:
                group.group.collapsed, opened = False, True
            group = group.parent_group
        if opened:
            self.apply_collapsed()
            self.update_scene_rect()
            self.groups_changed.emit()
        return opened

    def move_group(self, group_item, delta):
        self.groups_suspended = True
        for item in group_item.all_members():
            if not item.locked:  # Its box stretches to keep a locked one in it
                item.moveBy(delta.x(), delta.y())
        self.groups_suspended = False
        self.update_groups()

    def show_locked(self, keys):
        """Lock these in place, and unlock the rest."""
        keys = set(keys)
        for key, item in self.items_by_key.items():
            item.set_locked(key in keys)

    def locked_keys(self):
        return [key for key, item in self.items_by_key.items() if item.locked]

    def locked_positions(self):
        """{key: (x, y)} of those locked in place, for arranging the rest round them."""
        return {key: (item.pos().x(), item.pos().y()) for key, item in self.items_by_key.items() if item.locked}

    def locked_centers(self):
        """As locked_positions, with the centers of the groups (keyed as in boxes()) with nothing unlocked in them."""
        found = self.locked_positions()
        for key, item in self.group_items.items():
            members = item.all_members()
            if members and all(member.locked for member in members) and not item.rect.isNull():
                found[GROUP_BOX + key] = (item.rect.center().x(), item.rect.center().y())
        return found

    def move_to(self, positions):
        """Move devices to {key: (x, y)}, as when the user drags them (the layout's saved)."""
        self.groups_suspended = True
        for key, (x, y) in positions.items():
            if key in self.items_by_key:
                self.items_by_key[key].setPos(x, y)
        self.groups_suspended = False
        self.update_groups()
        self.update_scene_rect()
        self.positions_changed.emit()

    def drawing_state(self):
        """What drawing the map again forgets, for restore_drawing."""
        return DrawingState({key for key, item in self.items_by_key.items() if item.expanded},
                            [key for key, item in self.items_by_key.items() if item.isSelected()],
                            [key for key, item in self.group_items.items() if item.isSelected()],
                            [(item.parentItem().device.key, item.port) for item in self.scene().selectedItems()
                             if isinstance(item, HostPortItem)])

    def restore_drawing(self, state):
        """Open those hosts again and select those things again, leaving out any no longer on the map."""
        for key in state.expanded:
            if key in self.items_by_key and self.items_by_key[key].host_count:
                self.items_by_key[key].set_expanded(True)
        self.update_scene_rect()
        items = [self.items_by_key[key] for key in state.devices if key in self.items_by_key]
        items += [self.group_items[key] for key in state.groups if key in self.group_items]
        for key, port in state.ports:
            if key in self.items_by_key:
                items += [item for item in self.items_by_key[key].port_items if item.port == port]
        for item in items:
            item.setSelected(True)
        if (state.devices or state.groups or state.ports) and not self.scene().selectedItems():
            self.selection_changed.emit(None)

    def selected_keys(self):
        """The devices selected (on the logical view, any node), in the order they're drawn."""
        return [key for key, item in self.items_by_key.items() if item.isSelected() and item.isVisible()]

    def selected_group(self):
        groups = [item for item in self.scene().selectedItems() if isinstance(item, GroupItem)]
        return groups[0].key if len(groups) == 1 else None

    def selected_groups(self):
        """The group keys selected, leaving out ones inside another selected group (they move with it)."""
        chosen = {item for item in self.group_items.values() if item.isSelected() and item.isVisible()}
        found = []
        for key, item in self.group_items.items():
            parent = item.parent_group
            while parent is not None and parent not in chosen:
                parent = parent.parent_group
            if item in chosen and parent is None:
                found.append(key)
        return found

    def sizes(self, keys):
        return {key: (self.items_by_key[key].rect.width(), self.items_by_key[key].rect.height()) for key in keys}

    def boxes(self, keys, groups=()):
        """{key: (center x, center y, width, height)} for devices and groups to arrange or line up together: a
        group's key starts with GROUP_BOX, and devices in one of the groups are left out (they go with it)."""
        found, inside = {}, set()
        for group_key in groups:
            item = self.group_items.get(group_key)
            if item is not None and not item.rect.isNull():
                rect = item.rect
                found[GROUP_BOX + group_key] = (rect.center().x(), rect.center().y(), rect.width(), rect.height())
                inside.update(member.key for member in item.all_members())
        for key in keys:
            item = self.items_by_key.get(key)
            if item is not None and key not in inside:
                found[key] = (item.pos().x(), item.pos().y(), item.rect.width(), item.rect.height())
        return found

    def box_links(self, boxes):
        """(a, b) for each pair of the boxes a link joins (a group's box standing for the devices in it)."""
        box_of = {key: key for key in boxes}
        for box in boxes:
            item = self.group_items.get(box[len(GROUP_BOX):]) if box.startswith(GROUP_BOX) else None
            if item is not None:
                box_of.update((member.key, box) for member in item.all_members())
        return [(box_of[a], box_of[b]) for a, b in ((link.a, link.b) for link in self.links)
                if a in box_of and b in box_of and box_of[a] != box_of[b]]

    def move_boxes(self, centers):
        """Move devices and groups (from boxes()) so their centers are at {key: (x, y)}, as when the user drags them
        (the layout's saved): a group with everything in it. What's locked in place stays."""
        self.groups_suspended = True
        for key, (x, y) in centers.items():
            if key.startswith(GROUP_BOX):
                item = self.group_items.get(key[len(GROUP_BOX):])
                if item is not None:
                    dx, dy = x - item.rect.center().x(), y - item.rect.center().y()
                    for member in item.all_members():
                        if not member.locked:
                            member.moveBy(dx, dy)
            elif key in self.items_by_key and not self.items_by_key[key].locked:
                self.items_by_key[key].setPos(x, y)
        self.groups_suspended = False
        self.update_groups()
        self.update_scene_rect()
        self.positions_changed.emit()

    def move_selection(self, delta):
        """Dragging a group's title: move the groups selected with everything in them, and the devices selected."""
        moving = set()
        for key in self.selected_groups():
            moving.update(self.group_items[key].all_members())
        moving.update(item for item in self.scene().selectedItems() if isinstance(item, NodeItem))
        self.groups_suspended = True
        for item in moving:
            if not item.locked:
                item.moveBy(delta.x(), delta.y())
        self.groups_suspended = False
        self.update_groups()

    def group_boxes(self):
        """[(group, (left, top, width, height))] for each group as if expanded (for draw.io), sites first."""
        boxes = []
        for item in sorted(self.group_items.values(), key=lambda item: item.depth()):
            rect = item.expanded_rect()
            if not rect.isNull():
                boxes.append((item.group, (rect.left(), rect.top(), rect.width(), rect.height())))
        return boxes

    def begin_node_drag(self, item):
        """Devices are about to be dragged: groups they're not all of stay still, so they can be dropped out."""
        self.drag_refused_now = False
        if not self.group_items or not self.groups_editable or item.locked:
            self.drag = None
            return
        moving = {other for other in self.scene().selectedItems() if isinstance(other, NodeItem) and not other.locked}
        moving.add(item)
        # The groups selected with it go along (what's in them moved here, as Qt only moves what's selected)
        carried = {member for key in self.selected_groups() for member in self.group_items[key].all_members()
                   if not member.locked} - moving
        self.drag = {"moving": moving, "start": {other: QPointF(other.pos()) for other in moving},
                     "carried": carried, "last": QPointF(item.pos())}
        for group_item in self.group_items.values():
            group_item.frozen = not set(group_item.all_members()) <= moving | carried

    def drop_target(self, point):
        """The innermost group showing whose box (as it was when the drag started) holds the point."""
        found = [item for item in self.group_items.values()
                 if item.frozen and item.isVisible() and not item.group.collapsed and item.rect.contains(point)]
        return min(found, key=lambda item: item.rect.width() * item.rect.height(), default=None)

    def locked_dragged(self, item, event):
        """A locked icon is being dragged: it stays, and the user's told why (once, and not for a shaky click)."""
        travel = (event.scenePos() - event.buttonDownScenePos(Qt.LeftButton)).manhattanLength()
        if not self.drag_refused_now and travel >= QApplication.startDragDistance():
            self.drag_refused_now = True
            self.drag_refused.emit(item.label)

    def node_dragged(self, item):
        if self.drag is None:
            return
        if self.drag["carried"]:
            delta = item.pos() - self.drag["last"]
            self.drag["last"] = QPointF(item.pos())
            self.groups_suspended = True
            for member in self.drag["carried"]:
                member.moveBy(delta.x(), delta.y())
            self.groups_suspended = False
            self.update_groups()
        target = self.drop_target(item.pos())
        for group_item in self.group_items.values():
            group_item.set_drop_target(group_item is target and target is not item.group_item)

    def end_node_drag(self):
        """Devices dropped: into a group's box puts them in it, out of their group's box takes them out."""
        drag, self.drag = self.drag, None
        if drag is None:
            return {}
        changes = {}
        for item in drag["moving"]:
            if item.pos() == drag["start"][item] or not isinstance(item, DeviceItem):
                continue
            current = item.group_item
            if current is not None and not current.frozen:
                continue  # Its whole group moved with it
            target = self.drop_target(item.pos())
            if target is not current:
                changes[item.key] = target.key if target is not None else ""
        for group_item in self.group_items.values():
            group_item.frozen = False
            group_item.set_drop_target(False)
        self.update_groups()
        return changes

    def set_statuses(self, status_of):
        """Monitoring: status_of(key) gives a device's monitor.DeviceStatus, or None if it isn't monitored."""
        for key, item in self.items_by_key.items():
            if isinstance(item, DeviceItem):
                state = status_of(key)
                if state is not item.monitor_state or state is not None:
                    item.monitor_state = state
                    item.update_tip()
                    item.update()
        for item in self.group_items.values():
            item.update()  # How many in it are down

    def set_config_notes(self, notes):
        """The CFG tags: {device's archive id (its management address, else name), lowercase: note}."""
        for item in self.items_by_key.values():
            if isinstance(item, DeviceItem):
                device = item.device
                device_id = (device.mgmt_ip or device.name or device.key).strip().lower()
                item.set_config_note(notes.get(device_id, ""))

    def set_news(self, news):
        """Mark what watching found and nobody's looked at yet (a map's news: {"device:key" or "host:MAC": ...})."""
        self.new_hosts = {ref[5:] for ref in news if ref.startswith("host:")}
        new_devices = {ref[7:] for ref in news if ref.startswith("device:")}
        for key, item in self.items_by_key.items():
            if isinstance(item, DeviceItem):
                hosts = sum(1 for hosts in item.host_ports.values() for host in hosts if host.mac in self.new_hosts)
                item.set_news("NEW" if key in new_devices else f"{hosts} new host{'' if hosts == 1 else 's'}"
                              if hosts else "")
                for port_item in item.port_items:
                    port_item.update()

    def set_vlan_focus(self, focus):
        """Highlight a VLAN (a netmap.vlans.Focus): the devices in it and the links carrying it stay bright (the links
        colored by how they carry it), the rest fade. None shows everything again."""
        self.vlan_focus = focus
        self.refresh_overlays()

    def set_overlay(self, overlay):
        """Show a netmap.overlays.Overlay: its devices and links in their colors, with what it says of them in their
        tooltips, and (if it fades) the rest faded. None takes it off."""
        self.overlay = overlay
        self.refresh_overlays()

    def refresh_overlays(self):
        """Draw the VLAN highlighted, the overlay showing, and Carry VLAN's path (over both), as they are now."""
        focus, overlay = self.vlan_focus, self.overlay
        for key, item in self.items_by_key.items():
            bright = (focus is None or key in focus.devices) and \
                (overlay is None or not overlay.fade or key in overlay.devices)
            item.setOpacity(1.0 if bright else FADED)
            if item.mark is not None or overlay is not None:
                item.set_mark(overlay.devices.get(key) if overlay is not None else None)
        for item in self.link_items:
            kinds = [focus.links.get(id(link)) for link in item.links] if focus is not None else []
            kinds = [kind for kind in kinds if kind]
            item.vlan_kind = (ONE_END if ONE_END in kinds else kinds[0]) if kinds else None
            marks = [overlay.links[id(link)] for link in item.links if id(link) in overlay.links] \
                if overlay is not None else []
            marks.sort(key=lambda mark: OVERLAY_ORDER.index(mark.color) if mark.color in OVERLAY_ORDER
                       else len(OVERLAY_ORDER))
            item.mark = marks[0] if marks else None
            bright = (focus is None or kinds) and (overlay is None or not overlay.fade or marks)
            item.setOpacity(1.0 if bright else FADED)
            tip = item.base_tip
            if item.vlan_kind is not None:
                tip += f"\nVLAN {focus.vlan}: {VLAN_LINK_NAMES[item.vlan_kind]}"
            tip += "".join(f"\n{note}" for note in dict.fromkeys(mark.note for mark in marks if mark.note))
            item.setToolTip(tip)
            item.update()
        for item in self.group_items.values():
            members = item.all_members()
            item.setOpacity(1.0 if not members or any(member.opacity() == 1.0 for member in members) else FADED)
        self.draw_extra_lines()
        self.apply_path_overlay()
        self.refresh_mesh_folds()

    def set_map_tunnels(self, lines):
        """Show Tunnels: the map's tunnels ([(device key, device key, state, what to say)]; [] for none), drawn as
        thin dashed lines in their state's color while no overlay draws its own."""
        self.map_tunnels = list(lines)
        self.draw_extra_lines()

    def draw_extra_lines(self):
        """The overlay's lines that aren't links (VPN tunnels), or else the map's tunnels, between the devices drawn
        now (faded with the rest while a VLAN or an overlay that fades is showing)."""
        for item in self.tunnel_items:
            if item.scene() is not None:
                item.scene().removeItem(item)
        self.tunnel_items = []
        overlay = self.overlay
        lines = overlay.extra_lines if overlay is not None else []
        faded = False
        if not lines and self.map_tunnels:
            lines = [(a, b, Mark(TUNNEL_COLORS.get(state, "muted"), text, DASH, 1.5))
                     for a, b, state, text in self.map_tunnels]
            faded = self.vlan_focus is not None or (overlay is not None and overlay.fade)
        for a, b, mark in lines:
            a_item, b_item = self.items_by_key.get(a), self.items_by_key.get(b)
            if a_item is None or b_item is None or not a_item.isVisible() or not b_item.isVisible():
                continue
            item = TunnelItem(a_item, b_item, mark)
            item.setOpacity(FADED if faded else 1.0)
            self.scene().addItem(item)
            self.tunnel_items.append(item)

    def set_path_overlay(self, overlay):
        """Draw Carry VLAN's path over the links: {"vlan": number (or None), "devices": keys kept bright, "links":
        {Link.key: (PATH_PLANNED, PATH_CARRIES... , what it does there)}, and optionally "order": the route's device
        keys, numbered on the map, and "gaps": [(key, key, why)], switches next to each other on it with no link
        between them}. None takes it off."""
        self.path_overlay = overlay
        self.set_vlan_focus(self.vlan_focus)  # Opacities and tooltips as the VLAN highlight has them, then the path

    def apply_path_overlay(self):
        overlay = self.path_overlay
        title = "Carry VLAN" + (f" {overlay['vlan']}" if overlay is not None and overlay.get("vlan") else "")
        for item in self.link_items:
            tip = item.toolTip().split("\nCarry VLAN")[0]
            found = [overlay["links"][link.key] for link in item.links
                     if overlay is not None and link.key in overlay["links"]]
            found.sort(key=lambda entry: PATH_ORDER.index(entry[0]))
            item.path_kind = found[0][0] if found else None
            if found:
                item.setOpacity(1.0)
                tip += f"\n{title}: " + "; ".join(dict.fromkeys(note for _, note in found))
            item.setToolTip(tip)
            item.update()
        if overlay is not None:
            for key in overlay["devices"]:
                item = self.items_by_key.get(key)
                if item is not None:
                    item.setOpacity(1.0)
                    if item.group_item is not None:
                        item.group_item.setOpacity(1.0)
        self.apply_route_order(overlay)

    def apply_route_order(self, overlay):
        """Number the route's devices, and draw its gaps."""
        places = {}
        for index, key in enumerate(overlay.get("order", ()) if overlay is not None else ()):
            places.setdefault(key, []).append(str(index + 1))
        for key, item in self.items_by_key.items():
            item.set_route_text(", ".join(places.get(key, [])))
        for gap in self.gap_items:
            self.scene().removeItem(gap)
        self.gap_items = []
        for one, other, note in overlay.get("gaps", ()) if overlay is not None else ():
            if one not in self.items_by_key or other not in self.items_by_key:
                continue
            a_item, b_item = self.representative(one), self.representative(other)
            if a_item is not b_item:
                gap = GapItem(a_item, b_item, note)
                self.scene().addItem(gap)
                self.gap_items.append(gap)

    def set_highlights(self, colors):
        """Ring the items in {key: color}; clear the rest."""
        for key, item in self.items_by_key.items():
            item.set_highlight(colors.get(key))

    def update_scene_rect(self):
        rect = self.scene().itemsBoundingRect()
        self.setSceneRect(rect.adjusted(-2000, -2000, 2000, 2000))

    def positions(self):
        return {key: (item.pos().x(), item.pos().y()) for key, item in self.items_by_key.items()}

    # ----------------------------------------------------------------- Navigation

    def wheelEvent(self, event):
        steps = event.angleDelta().y() / 120
        self.auto_fit = False
        if steps:
            self.zoom(ZOOM_STEP ** steps)
        event.accept()

    def zoom(self, factor):
        current = self.transform().m11()
        factor = max(MIN_ZOOM / current, min(MAX_ZOOM / current, factor))
        self.scale(factor, factor)

    def request_fit(self):
        """Fit the map to the view now if it's showing, or when it's next shown (it needs its real size)."""
        self.fit_pending = True
        if self.isVisible():
            QTimer.singleShot(0, self.fit)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self.auto_fit:
            self.fit()

    # ----------------------------------------------------------------- Drawing a link by hand

    def start_drawing(self, key):
        """A line from the device follows the mouse: click another device to link them (link_drawn), or the
        background, Esc or the right button to stop."""
        self.cancel_drawing()
        item = self.items_by_key.get(key)
        if not isinstance(item, DeviceItem) or not item.isVisible():
            return False
        line = QGraphicsLineItem(QLineF(item.pos(), item.pos()))
        line.setPen(QPen(QColor(COLORS["accent"]), 2, Qt.DashLine))
        line.setZValue(5)
        self.scene().addItem(line)
        self.drawing = (item, line)
        self.viewport().setMouseTracking(True)
        self.viewport().setCursor(Qt.CrossCursor)
        self.setFocus()
        return True

    def start_picking(self, anchor=None):
        """Each click on a device is device_picked, until the background is clicked, Esc or the right button (or
        stop_picking). anchor: a device a dashed line goes from to the mouse (see set_pick_anchor)."""
        self.cancel_drawing()
        self.picking = True
        self.viewport().setMouseTracking(True)
        self.viewport().setCursor(Qt.PointingHandCursor)
        self.set_pick_anchor(anchor)
        self.setFocus()

    def set_pick_anchor(self, key):
        """While picking: a dashed line from this device (the last picked) to the mouse. None takes it away."""
        self.pick_anchor = key if self.picking and key in self.items_by_key else None
        self.update_pick_rubber()

    def update_pick_rubber(self):
        if self.pick_anchor is None or self.pick_mouse is None:
            self.remove_pick_rubber()
            return
        if self.pick_rubber is None:
            self.pick_rubber = QGraphicsLineItem()
            self.pick_rubber.setPen(QPen(QColor(COLORS["accent"]), 2, Qt.DashLine))
            self.pick_rubber.setZValue(5)
            self.scene().addItem(self.pick_rubber)
        self.pick_rubber.setLine(QLineF(self.representative(self.pick_anchor).center(), self.pick_mouse))

    def remove_pick_rubber(self):
        rubber, self.pick_rubber = self.pick_rubber, None
        if rubber is not None:
            try:
                self.scene().removeItem(rubber)
            except RuntimeError:  # Scene being torn down
                pass

    def stop_picking(self):
        if not self.picking:
            return
        self.picking = False
        self.pick_anchor, self.pick_mouse = None, None
        self.remove_pick_rubber()
        self.viewport().unsetCursor()
        self.picking_stopped.emit()

    def cancel_drawing(self):
        if self.drawing is None:
            return
        _, line = self.drawing
        self.drawing = None
        try:
            self.scene().removeItem(line)
        except RuntimeError:  # Scene being torn down
            pass
        self.viewport().unsetCursor()

    def device_at(self, pos):
        """The device drawn at a point in the view (or whose hosts' box is there), or None. The line being drawn
        by hand ends under the mouse, on top of everything: look beneath it."""
        rubbers = (self.drawing[1] if self.drawing is not None else None, self.pick_rubber)
        item = next((item for item in self.items(pos) if item not in rubbers and not isinstance(item, GapItem)), None)
        while item is not None and not isinstance(item, DeviceItem):
            item = item.parentItem()
        return item

    def mousePressEvent(self, event):
        self.auto_fit = False
        if self.picking:
            target = self.device_at(event.pos()) if event.button() == Qt.LeftButton else None
            if target is None:
                self.stop_picking()
            else:
                self.device_picked.emit(target.key)
            event.accept()
            return
        if self.drawing is not None:
            start, _ = self.drawing
            target = self.device_at(event.pos()) if event.button() == Qt.LeftButton else None
            if target is start:
                event.accept()
                return  # Still choosing the other end
            self.cancel_drawing()
            if target is not None:
                self.link_drawn.emit(start.key, target.key)
            event.accept()
            return
        if event.button() == Qt.MiddleButton:
            self.pan_from = event.pos()
            self.viewport().setCursor(Qt.ClosedHandCursor)
            event.accept()
            return
        if event.button() == Qt.LeftButton:
            # Drag the background to move around; Shift and drag to draw a box selecting what's in it
            boxing = bool(event.modifiers() & Qt.ShiftModifier) and self.itemAt(event.pos()) is None
            self.setDragMode(QGraphicsView.RubberBandDrag if boxing else QGraphicsView.ScrollHandDrag)
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        if self.drawing is not None:
            start, line = self.drawing
            line.setLine(QLineF(start.pos(), self.mapToScene(event.pos())))
            event.accept()
            return
        if self.picking:
            self.pick_mouse = self.mapToScene(event.pos())
            if self.pick_anchor is not None:
                self.update_pick_rubber()
        if self.pan_from is not None:
            delta = event.pos() - self.pan_from
            self.pan_from = event.pos()
            self.horizontalScrollBar().setValue(self.horizontalScrollBar().value() - delta.x())
            self.verticalScrollBar().setValue(self.verticalScrollBar().value() - delta.y())
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):
        if self.pan_from is not None:
            self.pan_from = None
            self.viewport().unsetCursor()
            event.accept()
            return
        super().mouseReleaseEvent(event)
        if self.dragMode() == QGraphicsView.RubberBandDrag:
            self.setDragMode(QGraphicsView.ScrollHandDrag)

    def keyPressEvent(self, event):
        if event.key() in ARROWS and self.nudge(event):
            event.accept()
        elif event.key() == Qt.Key_Escape and self.picking:
            self.stop_picking()
            event.accept()
        elif event.key() == Qt.Key_Escape and self.drawing is not None:
            self.cancel_drawing()
            event.accept()
        elif event.matches(QKeySequence.SelectAll):
            for item in self.items_by_key.values():
                item.setSelected(item.isVisible())
            event.accept()
        else:
            super().keyPressEvent(event)

    def keyReleaseEvent(self, event):
        if event.key() in ARROWS and not event.isAutoRepeat() and self.nudged:
            self.nudged = False
            self.on_item_moved()
            event.accept()
        else:
            super().keyReleaseEvent(event)

    def showEvent(self, event):
        super().showEvent(event)
        if self.fit_pending:
            QTimer.singleShot(0, self.fit)

    def fit(self):
        self.fit_pending = False
        self.auto_fit = True
        rect = self.scene().itemsBoundingRect()
        if rect.isEmpty():
            return
        self.fitInView(rect.adjusted(-40, -40, 40, 40), Qt.KeepAspectRatio)
        if self.transform().m11() > 1.2:
            self.resetTransform()
            self.scale(1.2, 1.2)
            self.centerOn(rect.center())

    def show_device(self, key):
        item = self.items_by_key.get(key)
        if item is None:
            return False
        self.reveal(key)
        self.auto_fit = False
        self.scene().clearSelection()
        item.setSelected(True)
        self.centerOn(item)
        return True

    def show_devices(self, keys):
        """Select these devices (a link's two ends, say) and bring them into view."""
        items = [self.items_by_key[key] for key in keys if key in self.items_by_key]
        if not items:
            return False
        for key in keys:
            self.reveal(key)
        self.auto_fit = False
        self.scene().clearSelection()
        area = QRectF()
        for item in items:
            item.setSelected(True)
            area = area.united(item.sceneBoundingRect())
        if len(items) == 1:
            self.centerOn(items[0])
        else:
            self.ensureVisible(area, 40, 40)
            self.centerOn(area.center())
        return True

    def show_group(self, key):
        item = self.group_items.get(key)
        if item is None:
            return False
        parent, opened = item.parent_group, False
        while parent is not None:
            if parent.group.collapsed:
                parent.group.collapsed, opened = False, True
            parent = parent.parent_group
        if opened:
            self.apply_collapsed()
            self.groups_changed.emit()
        self.auto_fit = False
        self.scene().clearSelection()
        item.setSelected(True)
        self.ensureVisible(item.rect, 40, 40)
        self.centerOn(item.rect.center())
        return True

    def show_host(self, host):
        """Open the host's switch and select its port."""
        item = self.items_by_key.get(host.device)
        if item is None:
            return False
        self.reveal(host.device)
        item.set_expanded(True)
        self.auto_fit = False
        for port_item in item.port_items:
            if port_item.port == host.port:
                self.scene().clearSelection()
                port_item.setSelected(True)
                self.centerOn(port_item)
                return True
        return self.show_device(host.device)

    def find_matches(self, text):
        """Everything matching text (name, address, MAC, platform, vendor): devices, then sites, buildings and
        rooms, then hosts. Each is (kind, key, label), key being a device or group key, or a host's index."""
        text = text.strip().lower()
        if not text:
            return []
        compact = text.replace("-", "").replace(":", "").replace(".", "")
        matches = []
        for key, item in sorted(self.items_by_key.items()):
            device = getattr(item, "device", None)
            values = [item.label] + ([device.mgmt_ip, device.platform] + device.addresses if device else [])
            if any(text in value.lower() for value in values if value):
                matches.append(("device", key, item.label))
        if self.network_map is None:
            return matches
        for group_item in self.group_items.values():
            if text in group_item.group.name.lower():
                matches.append(("group", group_item.key, group_item.group.name))
        for index, host in enumerate(self.network_map.hosts):
            mac = host.mac.replace("-", "").lower()
            if (len(compact) >= 4 and compact in mac) or any(text in value.lower() for value in (host.ip, host.name,
                                                                                               host.vendor) if value):
                matches.append(("host", index, host.name or host.ip or host.mac))
        return matches

    def find(self, text, backward=False):
        """Select the next thing matching text, after the one found last time with the same text (or before it,
        backward), going round. Returns (position, count, label) of the one shown, or None if nothing matches."""
        matches = self.find_matches(text)
        if not matches:
            self.last_found = None
            return None
        last_text, last_match = self.last_found or (None, None)
        index = 0
        if last_text == text.strip().lower() and last_match in matches:
            index = (matches.index(last_match) + (-1 if backward else 1)) % len(matches)
        elif backward:
            index = len(matches) - 1
        kind, key, label = matches[index]
        if kind == "device":
            self.show_device(key)
        elif kind == "group":
            self.show_group(key)
        else:
            self.show_host(self.network_map.hosts[key])
        self.last_found = (text.strip().lower(), matches[index])
        return index + 1, len(matches), label

    def find_all(self, text):
        """Select every device matching text at once. Returns how many."""
        keys = [key for kind, key, _ in self.find_matches(text) if kind == "device"]
        self.last_found = None
        return len(keys) if self.show_devices(keys) else 0

    # ----------------------------------------------------------------- Items talking back

    def set_all_hosts_shown(self, shown):
        """Open (or close) every switch's hosts."""
        for item in self.items_by_key.values():
            if item.host_count:
                item.set_expanded(shown)
        self.update_scene_rect()

    def open_host_sizes(self, keys):
        """{key: (width, height)} of the hosts' boxes of those devices whose hosts are open, for arranging to leave
        room for: as narrow as they can be drawn in a group (they're only widened to fit the box that's left)."""
        sizes = {}
        for key in keys:
            item = self.items_by_key.get(key)
            if isinstance(item, DeviceItem) and item.expanded:
                sizes[key] = card_size(item.host_ports, None if item.group_item is None else 0)
        return sizes

    def toggle_hosts(self, item):
        if item.host_count:
            item.set_expanded(not item.expanded)
            self.update_scene_rect()

    def on_item_moved(self):
        self.end_move()
        changes = self.end_node_drag()
        self.update_scene_rect()
        if changes:  # First, so the move and the change of group are one step for Undo
            self.devices_dropped.emit(changes)
        self.positions_changed.emit()

    def on_selection_changed(self):
        try:
            selected = self.scene().selectedItems()
        except RuntimeError:  # Scene being torn down
            return
        self.refresh_mesh_folds()  # A device selected in a mesh: its links drawn
        boxes = [item for item in selected if isinstance(item, (NodeItem, GroupItem))]
        if not selected:
            self.selection_changed.emit(None)
        elif len(boxes) > 1 or (boxes and len(selected) > len(boxes)):
            self.selection_changed.emit(("many", len(boxes)))
        elif isinstance(selected[0], GroupItem):
            self.selection_changed.emit(("group", selected[0].key))
        elif isinstance(selected[0], DeviceItem):
            self.selection_changed.emit(("device", selected[0].key))
        elif isinstance(selected[0], SimpleNodeItem):
            self.selection_changed.emit(("node", selected[0].key))
        elif isinstance(selected[0], HostPortItem):
            self.selection_changed.emit(("port", selected[0].parentItem().device.key, selected[0].port))

    def contextMenuEvent(self, event):
        if self.picking:
            self.stop_picking()
            event.accept()
            return
        if self.drawing is not None:
            self.cancel_drawing()
            event.accept()
            return
        item = self.itemAt(event.pos())
        # Where the menu opens, worked out from the click on the map as the tables do theirs. The event's own
        # screen position is off on a second monitor with other Windows scaling, the further the more right and
        # down the click is.
        where = self.viewport().mapToGlobal(event.pos())
        if isinstance(item, MeshHubItem):
            self.mesh_context_requested.emit(item.mesh.key, [member.key for member in item.members
                                                             if isinstance(member, NodeItem)], where)
            return
        if isinstance(item, LinkItem):
            self.link_context_requested.emit(list(item.links), where)
            return
        if isinstance(item, HostPortItem):
            if not item.isSelected():
                self.scene().clearSelection()
                item.setSelected(True)
            self.port_context_requested.emit(item.parentItem().key, item.port, where)
            return
        if isinstance(item, GroupItem):
            if not item.isSelected():
                self.scene().clearSelection()
                item.setSelected(True)
            self.group_context_requested.emit(item.key, where)
            return
        while item is not None and not isinstance(item, NodeItem):
            item = item.parentItem()
        if item is None:
            self.background_context_requested.emit(self.mapToScene(event.pos()), where)
            return
        if not item.isSelected():  # Keep a selection of several when right-clicking one of them
            self.scene().clearSelection()
            item.setSelected(True)
        self.context_requested.emit(item.key, where)

    # ----------------------------------------------------------------- Snapping

    def set_snapping(self, on, grid, guides, step, strength=NORMAL):
        self.snap_on, self.snap_grid, self.snap_guides, self.grid_step = on, grid, guides, step
        self.guide_strength = strength if strength in GUIDE_STRENGTHS else NORMAL
        self.resetCachedContent()  # The grid's dots, shown or not
        self.viewport().update()

    def snapping(self, event):
        return self.snap_on and (self.snap_grid or self.snap_guides) and not event.modifiers() & Qt.AltModifier

    @staticmethod
    def box_of(rect):
        return Box(rect.left(), rect.top(), rect.right(), rect.bottom())

    def snap_references(self, moving):
        """The boxes standing still that what's dragged can line up with: the devices and nodes showing in or near
        the view, and the groups' boxes not stretching round what's moving."""
        area = self.mapToScene(self.viewport().rect()).boundingRect()
        area.adjust(-area.width() / 2, -area.height() / 2, area.width() / 2, area.height() / 2)
        boxes = [self.box_of(item.rect.translated(item.pos())) for item in self.items_by_key.values()
                 if item not in moving and item.isVisible() and area.intersects(item.sceneBoundingRect())]
        boxes += [self.box_of(item.rect) for item in self.group_items.values()
                  if item.isVisible() and not item.rect.isNull() and area.intersects(item.rect)
                  and (item.frozen or not any(member in moving for member in item.all_members()))]
        return boxes

    def snap_offset(self, rect, event):
        """How far to shift a box dragged here so it snaps, showing the guides it snaps to (none with Alt held)."""
        if not self.snapping(event):
            self.show_guides([], [])
            return QPointF()
        if self.move["references"] is None:  # Once a drag: they stand still
            self.move["references"] = self.snap_references(self.move["moving"])
        zoom = max(self.transform().m11(), MIN_ZOOM)  # The same few pixels on screen at any zoom
        pull, reach = GUIDE_STRENGTHS[self.guide_strength]
        found = snap(self.box_of(rect), self.move["references"], pull / zoom, self.snap_guides,
                     self.grid_step if self.snap_grid else None, reach / zoom)
        self.show_guides(found.guides, found.gaps)
        return QPointF(found.dx, found.dy)

    def drag_nodes(self, lead, event):
        """Devices (or the logical view's nodes) dragged by one of them: what's selected moves with it as Qt would
        move it, the one under the mouse snapping and the rest keeping their places round it."""
        if self.move is None or self.move["lead"] is not lead:
            moving = [item for item in self.scene().selectedItems()
                      if isinstance(item, NodeItem) and not item.locked and item.isVisible()]
            if lead not in moving:
                moving.append(lead)
            carried = set(self.drag["carried"]) if self.drag is not None else set()
            self.move = {"lead": lead, "from": QPointF(event.buttonDownScenePos(Qt.LeftButton)),
                         "start": {item: QPointF(item.pos()) for item in moving}, "moving": set(moving) | carried,
                         "references": None}
        move = self.move
        start = move["start"][lead]
        target = start + event.scenePos() - move["from"]
        target += self.snap_offset(lead.rect.translated(target), event)
        offset = target - start
        self.groups_suspended = True
        for item, position in move["start"].items():
            item.setPos(position + offset)
        self.groups_suspended = False
        self.update_groups()

    def drag_group(self, group_item, total, event):
        """A group dragged by its title this far since the button went down: it (with what else is selected, if
        it is) moves with everything in it, its box snapping."""
        if self.move is None or self.move["lead"] is not group_item:
            if group_item.isSelected():
                moving = {member for key in self.selected_groups() for member in self.group_items[key].all_members()}
                moving.update(item for item in self.scene().selectedItems() if isinstance(item, NodeItem))
            else:
                moving = set(group_item.all_members())
            self.move = {"lead": group_item, "rect": QRectF(group_item.rect), "applied": QPointF(), "moving": moving,
                         "references": None}
        move = self.move
        offset = total + self.snap_offset(move["rect"].translated(total), event)
        step, move["applied"] = offset - move["applied"], offset
        if group_item.isSelected():
            self.move_selection(step)
        else:
            self.move_group(group_item, step)

    def end_move(self):
        self.move = None
        self.show_guides([], [])

    def show_guides(self, guides, gaps):
        if guides != self.guide_lines or gaps != self.gap_lines:
            self.guide_lines, self.gap_lines = guides, gaps
            self.viewport().update()

    def nudge(self, event):
        """An arrow key: move what's selected a grid step (with Shift, one unit). False when there's nothing to."""
        if self.drawing is not None or self.picking or self.move is not None:
            return False
        if not any(isinstance(item, (NodeItem, GroupItem)) and item.isVisible()
                   for item in self.scene().selectedItems()):
            return False
        step = 1 if event.modifiers() & Qt.ShiftModifier else self.grid_step
        x, y = ARROWS[event.key()]
        self.move_selection(QPointF(x * step, y * step))
        self.nudged = True
        return True

    def grid_positions(self, keys):
        """{key: (x, y)} putting each of these on the nearest grid point, leaving out those locked in place."""
        keys = set(keys)
        return {key: snap_to_grid(item.pos().x(), item.pos().y(), self.grid_step)
                for key, item in self.items_by_key.items() if key in keys and not item.locked}

    def drawBackground(self, painter, rect):
        super().drawBackground(painter, rect)
        if not (self.snap_on and self.snap_grid):
            return
        step = self.grid_step
        if step * self.transform().m11() < GRID_MIN_PIXELS:
            return  # Zoomed out too far: they'd be a haze
        color = QColor(COLORS["muted"])
        color.setAlpha(110)
        xs = range(math.floor(rect.left() / step), math.ceil(rect.right() / step) + 1)
        ys = range(math.floor(rect.top() / step), math.ceil(rect.bottom() / step) + 1)
        # Each dot two pixels square on the screen, drawn as four one-pixel points: Qt draws those quickly, and wider
        # points through its slow path. One row of dots is moved down for each row, so there's a Python object per
        # row, not per dot: a redraw of the whole background (as each zoom is) took up to 40 ms, now a few.
        scene_to_screen = painter.worldTransform()
        across, left = scene_to_screen.m11() * step, scene_to_screen.dx()
        down, top = scene_to_screen.m22() * step, scene_to_screen.dy()
        painter.save()
        painter.resetTransform()
        pen = QPen(color, 1)
        pen.setCosmetic(True)
        painter.setPen(pen)
        row = QPolygonF([QPointF(round(x * across + left) - 1, 0) for x in xs])
        for y in ys:
            line = row.translated(0, round(y * down + top) - 1)
            for dx, dy in GRID_DOT_PIXELS:
                painter.drawPoints(line.translated(dx, dy))
        painter.restore()

    def drawForeground(self, painter, rect):
        super().drawForeground(painter, rect)
        if not self.guide_lines and not self.gap_lines:
            return
        pen = QPen(QColor(GUIDE_COLOR), 1.5)
        pen.setCosmetic(True)
        painter.setPen(pen)
        for line in self.guide_lines:
            painter.drawLine(QLineF(line.x1, line.y1, line.x2, line.y2))
        tick = GAP_TICK / max(self.transform().m11(), MIN_ZOOM)
        for line in self.gap_lines:
            painter.drawLine(QLineF(line.x1, line.y1, line.x2, line.y2))
            across = (0, tick) if line.y1 == line.y2 else (tick, 0)
            for x, y in ((line.x1, line.y1), (line.x2, line.y2)):
                painter.drawLine(QLineF(x - across[0], y - across[1], x + across[0], y + across[1]))

    # ----------------------------------------------------------------- Pictures

    def render_image(self, scale=2.0):
        rect = self.scene().itemsBoundingRect().adjusted(-30, -30, 30, 30)
        size = QSize(max(1, math.ceil(rect.width() * scale)), max(1, math.ceil(rect.height() * scale)))
        image = QImage(size, QImage.Format_ARGB32)
        self.match_screen_dpi(image)
        image.fill(QColor(COLORS["background"]))
        painter = QPainter(image)
        painter.setRenderHints(QPainter.Antialiasing | QPainter.TextAntialiasing)
        self.render_scene(painter, QRectF(0, 0, size.width(), size.height()), rect)
        painter.end()
        return image

    def render_svg(self, path):
        from PyQt5.QtSvg import QSvgGenerator  # Only needed for this export
        rect = self.scene().itemsBoundingRect().adjusted(-30, -30, 30, 30)
        generator = QSvgGenerator()
        generator.setFileName(str(path))
        generator.setSize(QSize(math.ceil(rect.width()), math.ceil(rect.height())))
        generator.setViewBox(QRectF(0, 0, rect.width(), rect.height()))
        generator.setResolution(self.logicalDpiX())  # Not its own 72: see match_screen_dpi
        generator.setTitle("Network map")
        painter = QPainter(generator)
        painter.fillRect(QRectF(0, 0, rect.width(), rect.height()), QColor(COLORS["background"]))
        self.render_scene(painter, QRectF(0, 0, rect.width(), rect.height()), rect)
        painter.end()

    def match_screen_dpi(self, image):
        """Give a picture the screen's dots per inch before the map is drawn on it. The map's fonts are in points,
        which a device turns into dots by its own resolution, so on any other the labels come out bigger or smaller
        than the boxes drawn round them (scaling the whole picture up is a transform, which is fine)."""
        dots_per_meter = round(self.logicalDpiX() / 0.0254)
        image.setDotsPerMeterX(dots_per_meter)
        image.setDotsPerMeterY(dots_per_meter)

    def render_scene(self, painter, target, source):
        selected = self.scene().selectedItems()
        self.scene().clearSelection()  # The picture shouldn't show what happened to be selected
        self.exporting = True
        try:
            self.scene().render(painter, target, source)
        finally:
            self.exporting = False
        for item in selected:
            item.setSelected(True)
