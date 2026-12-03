"""Snapping on the Network Map: to a grid, and to what's round what's dragged (alignment guides and equal spacing)."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PyQt5.QtCore import QEvent, QPoint, QPointF, QSettings, Qt  # noqa: E402
from PyQt5.QtGui import QKeyEvent, QMouseEvent  # noqa: E402
from PyQt5.QtWidgets import QApplication  # noqa: E402
from test_netmap_groups import make_site  # noqa: E402
from test_netmap_locks import app, crawled, shown, tab  # noqa: E402,F401

from nomad.netmap.layout import NODE_HEIGHT, NODE_WIDTH  # noqa: E402
from nomad.netmap.snap import COARSE, GENTLE, GRID_SIZES, GUIDE_OVERHANG, STRONG, Line, box_at, snap  # noqa: E402

W, H = NODE_WIDTH, NODE_HEIGHT


# --------------------------------------------------------------------- The arithmetic

def test_the_grid_puts_the_center_on_the_nearest_point():
    found = snap(box_at(13, 207, W, H), [], 6, guides=False, grid=20)
    assert (found.dx, found.dy) == (7, -7)
    assert found.guides == [] and found.gaps == []


def test_nothing_moves_without_grid_or_guides():
    found = snap(box_at(13, 207, W, H), [box_at(10, 0, W, H)], 6, guides=False, grid=None)
    assert (found.dx, found.dy) == (0, 0)


def test_lines_up_with_a_neighbor_only_within_the_pull():
    other = box_at(300, 0, W, H)
    near = snap(box_at(304, 200, W, H), [other], 6)
    assert near.dx == -4 and near.dy == 0
    # The same size: one guide, down the middle, across both boxes
    assert near.guides == [Line(300, -H / 2 - GUIDE_OVERHANG, 300, 200 + H / 2 + GUIDE_OVERHANG)]
    far = snap(box_at(310, 200, W, H), [other], 6)
    assert far.dx == 0 and far.guides == []
    # The pull is in the map's units: zoomed out, the caller passes a bigger one
    assert snap(box_at(310, 200, W, H), [other], 12).dx == -10


def test_edges_line_up_with_edges_of_other_sizes():
    other = box_at(0, 0, W, H)  # Its left edge at -85
    found = snap(box_at(-85 + 50 + 3, 200, 100, 40), [other], 6)  # Its left edge 3 right of that
    assert found.dx == -3
    assert [line.x1 for line in found.guides] == [-85]


def test_a_left_edge_never_snaps_to_a_right_edge():
    other = box_at(0, 0, W, H)  # Its right edge at 85
    found = snap(box_at(85 + W / 2 + 2, 200, W, H), [other], 6)  # Its left edge 2 past that
    assert found.dx == 0 and found.guides == []


def test_only_what_is_near_counts():
    near, far = box_at(0, 0, W, H), box_at(500, 2000, W, H)
    found = snap(box_at(503, 300, W, H), [near, far], 6, reach=400)
    assert found.dx == 0 and found.guides == []  # The one 1700 below is out of reach
    found = snap(box_at(503, 300, W, H), [near, far], 6, reach=2000)
    assert found.dx == -3
    # Spacing counts only a neighbor within reach
    row = [box_at(0, 0, W, H), box_at(300, 0, W, H)]
    assert snap(box_at(1597, 0, W, H), row + [box_at(1300, 0, W, H)], 6, reach=100).dx == 0
    assert snap(box_at(1597, 0, W, H), row + [box_at(1300, 0, W, H)], 6, reach=200).dx == 3


def test_a_guide_wins_over_the_grid():
    other = box_at(303, 0, W, H)
    found = snap(box_at(301, 200, W, H), [other], 6, grid=20)
    assert found.dx == 2  # Onto the neighbor's center at 303, not the grid's 300
    assert found.dy == 0  # Nothing to line up with across: its center stays on the grid (200 is on it)


def test_spacing_the_same_as_the_neighbors():
    first, second = box_at(0, 0, W, H), box_at(300, 0, W, H)  # 130 apart
    found = snap(box_at(597, 2, W, H), [first, second], 6)
    assert found.dx == 3  # 130 from the second, at 600
    assert sorted(found.gaps) == [Line(85, 0, 215, 0), Line(385, 0, 515, 0)]


def test_halfway_between_two_neighbors():
    first, third = box_at(0, 0, W, H), box_at(600, 0, W, H)
    found = snap(box_at(296, 40, W, H), [first, third], 6)
    assert found.dx == 4  # Halfway, at 300
    assert sorted(found.gaps) == [Line(85, 20, 215, 20), Line(385, 20, 515, 20)]


def test_spacing_only_counts_the_same_row():
    first, second = box_at(0, 0, W, H), box_at(300, 500, W, H)  # Not level with each other
    found = snap(box_at(597, 2, W, H), [first, second], 6)
    assert found.dx == 0 and found.gaps == []


def test_spacing_never_lands_on_a_neighbor():
    row = [box_at(0, 0, W, H), box_at(300, 0, W, H), box_at(430, 0, 80, H)]
    for found in (snap(box_at(x, 0, W, H), row, 6) for x in range(380, 480, 7)):
        moved = box_at(found.dx, 0, W, H)
        assert found.gaps == [] or not any(moved.left < other.right and other.left < moved.right for other in row)


def test_columns_space_too():
    top, middle = box_at(0, 0, W, H), box_at(0, 200, W, H)  # 142 apart down the page
    found = snap(box_at(30, 398, W, H), [top, middle], 6)
    assert found.dy == 2
    assert Line(15, 229, 15, 371) in found.gaps  # Halfway across where the two face each other


# --------------------------------------------------------------------- Dragging on the map

def place(view, positions):
    """Put the devices just here, the rest far away (out of reach of the guides)."""
    far = {key: (20000 + index * 400, 20000) for index, key in enumerate(view.items_by_key)}
    far.update(positions)
    view.move_to(far)
    view.centerOn(QPointF(0, 0))
    QApplication.processEvents()


def drag(view, start, end, modifiers=Qt.NoModifier, steps=4):
    viewport = view.viewport()
    points = [start + (end - start) * step / steps for step in range(1, steps + 1)]
    events = [(QEvent.MouseButtonPress, start, Qt.LeftButton)]
    events += [(QEvent.MouseMove, point, Qt.LeftButton) for point in points]
    events.append((QEvent.MouseButtonRelease, end, Qt.NoButton))
    for kind, point, buttons in events:
        point = QPoint(round(point.x()), round(point.y()))
        QApplication.sendEvent(viewport, QMouseEvent(kind, QPointF(point), QPointF(viewport.mapToGlobal(point)),
                                                     Qt.LeftButton, buttons, modifiers))


def drag_to(view, key, target, modifiers=Qt.NoModifier):
    """Drag a device by its center to a point on the map."""
    item = view.items_by_key[key]
    drag(view, QPointF(view.mapFromScene(item.pos())), QPointF(view.mapFromScene(target)), modifiers)


def at(view, key):
    position = view.items_by_key[key].pos()
    return round(position.x(), 3), round(position.y(), 3)


def test_a_dragged_device_snaps_into_line(tab, crawled, app):
    view = shown(tab, crawled, app)
    place(view, {"core": (0, 0), "acc1": (300, 250)})
    drag_to(view, "acc1", QPointF(3, 250))
    assert at(view, "acc1") == (0, 250)
    assert view.guide_lines == [] and view.gap_lines == [] and view.move is None  # Gone when let go


def test_guides_show_while_dragging(tab, crawled, app):
    view = shown(tab, crawled, app)
    place(view, {"core": (0, 0), "acc1": (300, 250)})
    item = view.items_by_key["acc1"]
    viewport = view.viewport()
    start = view.mapFromScene(item.pos())
    end = view.mapFromScene(QPointF(3, 250))
    for kind, point, buttons in ((QEvent.MouseButtonPress, start, Qt.LeftButton),
                                 (QEvent.MouseMove, end, Qt.LeftButton)):
        QApplication.sendEvent(viewport, QMouseEvent(kind, QPointF(point), QPointF(viewport.mapToGlobal(point)),
                                                     Qt.LeftButton, buttons, Qt.NoModifier))
    assert [line.x1 for line in view.guide_lines] == [0]
    view.viewport().grab()  # Draws them without trouble
    QApplication.sendEvent(viewport, QMouseEvent(QEvent.MouseButtonRelease, QPointF(end),
                                                 QPointF(viewport.mapToGlobal(end)), Qt.LeftButton, Qt.NoButton,
                                                 Qt.NoModifier))
    assert view.guide_lines == []


def test_alt_or_snap_off_places_freely(tab, crawled, app):
    view = shown(tab, crawled, app)
    place(view, {"core": (0, 0), "acc1": (300, 250)})
    drag_to(view, "acc1", QPointF(4, 250), Qt.AltModifier)
    assert at(view, "acc1")[0] == pytest.approx(4, abs=0.5)  # Where the mouse left it (to a fraction of a pixel)
    tab.snap_button.setChecked(False)
    assert not view.snap_on and not tab.l3_view.snap_on
    drag_to(view, "acc1", QPointF(-3, 250))
    assert at(view, "acc1")[0] == pytest.approx(-3, abs=0.5)


def test_several_dragged_keep_their_places_round_the_one_held(tab, crawled, app):
    view = shown(tab, crawled, app)
    place(view, {"core": (0, 0), "acc1": (300, 250), "acc2": (500, 330)})
    view.scene().clearSelection()
    for key in ("acc1", "acc2"):
        view.items_by_key[key].setSelected(True)
    drag_to(view, "acc1", QPointF(3, 250))
    assert at(view, "acc1") == (0, 250)
    assert at(view, "acc2") == (200, 330)
    assert all(view.items_by_key[key].isSelected() for key in ("acc1", "acc2"))


def test_a_locked_device_is_something_to_line_up_with(tab, crawled, app):
    view = shown(tab, crawled, app)
    place(view, {"core": (0, 0), "acc1": (300, 250)})
    tab.set_locked(view, ["core"], True)
    drag_to(view, "acc1", QPointF(-3, 250))
    assert at(view, "acc1") == (0, 250)
    assert at(view, "core") == (0, 0)


def test_the_grid_and_its_dots(tab, crawled, app):
    view = shown(tab, crawled, app)
    place(view, {"core": (0, 0), "acc1": (300, 250)})
    tab.set_snap_guides(False)
    tab.set_snap_grid(True)
    assert view.snap_grid and view.grid_step == GRID_SIZES[tab.grid_size]
    drag_to(view, "acc1", QPointF(127, 371))
    assert at(view, "acc1") == (120, 380)
    view.viewport().grab()  # The dots draw
    tab.set_grid_size(COARSE)
    drag_to(view, "acc1", QPointF(127, 371))
    assert at(view, "acc1") == (120, 360)


@pytest.mark.parametrize("zoom, shift", [(1.0, (0, 0)), (0.83, (37.3, 11.6)), (1.17, (-5.5, 20.2))])
def test_the_dots_sit_on_the_grid_points_two_pixels_square(app, zoom, shift):
    from PyQt5.QtCore import QRectF
    from PyQt5.QtGui import QColor, QImage, QPainter, QTransform
    from nomad.ui.netmap_view import MapView
    view = MapView()
    step = GRID_SIZES["medium"]
    view.set_snapping(True, True, True, step)
    view.setTransform(QTransform.fromScale(zoom, zoom))
    image = QImage(400, 300, QImage.Format_ARGB32_Premultiplied)
    image.fill(0)
    painter = QPainter(image)
    painter.setTransform(QTransform.fromTranslate(*shift).scale(zoom, zoom))
    hidden = view.backgroundBrush()
    view.setBackgroundBrush(QColor(0, 0, 0, 0))  # Just the dots
    view.drawBackground(painter, QRectF(-shift[0] / zoom, -shift[1] / zoom, 400 / zoom, 300 / zoom))
    painter.end()
    view.setBackgroundBrush(hidden)
    drawn = {(x, y) for y in range(300) for x in range(400) if image.pixel(x, y) >> 24}
    expected = set()
    for row in range(-5, int(300 / (step * zoom)) + 2):
        for column in range(-5, int(400 / (step * zoom)) + 2):
            left = round(column * step * zoom + shift[0]) - 1
            top = round(row * step * zoom + shift[1]) - 1
            expected |= {(left + dx, top + dy) for dx in (0, 1) for dy in (0, 1)
                         if 0 <= left + dx < 400 and 0 <= top + dy < 300}
    assert drawn == expected


def test_pictures_of_the_map_leave_the_grid_and_guides_out(tab, crawled, app):
    view = shown(tab, crawled, app)
    plain = view.render_image(1.0)
    tab.set_snap_grid(True)
    view.guide_lines = [Line(0, -500, 0, 500)]
    assert view.render_image(1.0) == plain
    view.guide_lines = []


def test_ctrl_g_turns_the_grid_on_and_off(tab, crawled, app):
    view = shown(tab, crawled, app)
    tab.snap_button.setChecked(False)
    tab.toggle_grid()  # As Ctrl+G does
    assert tab.snap_grid and tab.snap_button.isChecked() and view.snap_grid
    tab.toggle_grid()
    assert not tab.snap_grid and not view.snap_grid
    assert tab.snap_button.isChecked()  # The guides go on snapping


def test_the_snap_menu(tab, crawled, app):
    shown(tab, crawled, app)
    tab.fill_snap_menu()
    texts = [action.text() for action in tab.snap_menu.actions() if not action.isSeparator()]
    assert texts[:4] == ["Snap to Grid", "Alignment Guides", "Guide Strength", "Grid Size"]
    assert "Snap All to Grid" in texts
    tab.view.items_by_key["core"].setSelected(True)
    tab.fill_snap_menu()
    assert "Snap Selected to Grid" in [action.text() for action in tab.snap_menu.actions()]


def test_the_snap_menu_items_turn_things_on_and_off(tab, crawled, app):
    view = shown(tab, crawled, app)

    def item(text):
        tab.fill_snap_menu()
        return next(action for action in tab.snap_menu.actions() if action.text() == text)

    item("Alignment Guides").trigger()  # As a click does: the slot gets no checked state
    assert not tab.snap_guides and not view.snap_guides
    item("Alignment Guides").trigger()
    assert tab.snap_guides and view.snap_guides
    item("Snap to Grid").trigger()
    assert tab.snap_grid and view.snap_grid
    item("Snap to Grid").trigger()
    assert not tab.snap_grid and not view.snap_grid


def test_snap_selected_to_grid_is_one_step_for_undo(tab, crawled, app):
    view = shown(tab, crawled, app)
    place(view, {"core": (3, 7), "acc1": (311, 252), "rtr1": (507, 13)})
    tab.set_locked(view, ["rtr1"], True)
    locked = at(view, "rtr1")
    before = view.positions()
    tab.snap_to_grid(view, list(view.items_by_key))
    assert at(view, "core") == (0, 0) and at(view, "acc1") == (320, 260)
    assert at(view, "rtr1") == locked
    tab.undo()
    assert view.positions() == before


def key(view, kind, code, modifiers=Qt.NoModifier, repeat=False):
    QApplication.sendEvent(view, QKeyEvent(kind, code, modifiers, "", repeat))


def test_arrow_keys_nudge_and_a_held_key_is_one_undo(tab, crawled, app):
    view = shown(tab, crawled, app)
    place(view, {"core": (0, 0), "acc1": (300, 250)})
    tab.record_layout()
    view.scene().clearSelection()
    view.items_by_key["acc1"].setSelected(True)
    step = view.grid_step
    key(view, QEvent.KeyPress, Qt.Key_Right)
    for _ in range(2):  # Held down: Windows repeats the press (and a release) until it's let go
        key(view, QEvent.KeyRelease, Qt.Key_Right, repeat=True)
        key(view, QEvent.KeyPress, Qt.Key_Right, repeat=True)
    key(view, QEvent.KeyRelease, Qt.Key_Right)
    assert at(view, "acc1") == (300 + 3 * step, 250)
    key(view, QEvent.KeyPress, Qt.Key_Up, Qt.ShiftModifier)
    key(view, QEvent.KeyRelease, Qt.Key_Up, Qt.ShiftModifier)
    assert at(view, "acc1") == (300 + 3 * step, 249)
    tab.undo()
    assert at(view, "acc1") == (300 + 3 * step, 250)
    tab.undo()
    assert at(view, "acc1") == (300, 250)
    assert at(view, "core") == (0, 0)


def test_arrow_keys_with_nothing_selected_still_scroll(tab, crawled, app):
    view = shown(tab, crawled, app)
    view.scene().clearSelection()
    before = view.positions()
    key(view, QEvent.KeyPress, Qt.Key_Right)
    key(view, QEvent.KeyRelease, Qt.Key_Right)
    assert view.positions() == before and not view.nudged


def test_a_group_dragged_by_its_title_snaps(tab, crawled, app):
    view = shown(tab, crawled, app)
    place(view, {"core": (0, 0), "acc1": (400, 300), "acc2": (600, 300)})
    group = make_site(tab, ["acc1", "acc2"])
    QApplication.processEvents()
    item = view.group_items[group.key]
    rect = item.rect
    # Drag its title so its left edge comes 3 short of core's left edge
    grab = QPointF(rect.left() + 30, rect.top() + 8)
    target = grab + QPointF(-W / 2 - 3 - rect.left(), 0)
    view.centerOn(QPointF(200, 200))
    QApplication.processEvents()
    drag(view, QPointF(view.mapFromScene(grab)), QPointF(view.mapFromScene(target)))
    assert round(view.group_items[group.key].rect.left(), 3) == -W / 2
    assert at(view, "acc2")[0] - at(view, "acc1")[0] == 200


def test_snap_settings_last(tab, crawled, app, tmp_path):
    settings = QSettings(str(tmp_path / "snap.ini"), QSettings.IniFormat)
    tab.set_snap_grid(True)
    tab.set_grid_size(COARSE)
    tab.set_snap_guides(False)
    tab.set_guide_strength(GENTLE)
    tab.save_settings(settings)
    tab.set_snap_grid(False)
    tab.set_grid_size("medium")
    tab.set_snap_guides(True)
    tab.set_guide_strength("normal")
    tab.restore_settings(settings)
    assert (tab.snap_grid, tab.grid_size, tab.snap_guides, tab.guide_strength) == (True, COARSE, False, GENTLE)
    assert tab.view.grid_step == GRID_SIZES[COARSE] and tab.l3_view.snap_grid
    assert tab.view.guide_strength == GENTLE == tab.l3_view.guide_strength


@pytest.mark.parametrize("on", [True, False])
def test_snapping_on_or_off_lasts(tab, tmp_path, on):
    settings = QSettings(str(tmp_path / "snap.ini"), QSettings.IniFormat)
    tab.snap_button.setChecked(on)
    tab.save_settings(settings)
    tab.snap_button.setChecked(not on)
    tab.restore_settings(settings)
    assert tab.snap_button.isChecked() == on and tab.view.snap_on == on


def test_guide_strength(tab, crawled, app):
    view = shown(tab, crawled, app)
    place(view, {"core": (0, 0), "acc1": (300, 250)})
    tab.set_guide_strength(GENTLE)  # Pulls from 2 pixels away
    drag_to(view, "acc1", QPointF(3, 250))
    assert at(view, "acc1")[0] == pytest.approx(3, abs=0.5)
    tab.set_guide_strength(STRONG)  # From 7
    drag_to(view, "acc1", QPointF(6, 250))
    assert at(view, "acc1") == (0, 250)
    # And from further round: a device 400 below lines up too (Normal reaches 260)
    place(view, {"core": (0, 0), "acc1": (300, 470)})
    drag_to(view, "acc1", QPointF(3, 470))
    assert at(view, "acc1") == (0, 470)
    tab.set_guide_strength("normal")
    drag_to(view, "acc1", QPointF(3, 470))
    assert at(view, "acc1")[0] == pytest.approx(3, abs=0.5)
