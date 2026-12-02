"""Snapping what's dragged on the Network Map: to a grid, and to the things round it (alignment guides), as drawing
programs do. Kept free of Qt so it can be tested on its own: boxes are (left, top, right, bottom) in the map's
coordinates, and the lines to draw come back as Line(x1, y1, x2, y2)."""
from collections import namedtuple

FINE, MEDIUM, COARSE = "fine", "medium", "coarse"
GRID_SIZES = {FINE: 10, MEDIUM: 20, COARSE: 40}  # A grid step in the map's units (a device's box is 170 x 58)
GRID_NAMES = {FINE: "Fine", MEDIUM: "Medium", COARSE: "Coarse"}
PULL = 4  # How near (in screen pixels) an edge or gap has to come to be pulled onto a guide
REACH = 260  # How near (in screen pixels) another box has to be to line up with: not everything on a busy map
GENTLE, NORMAL, STRONG = "gentle", "normal", "strong"
GUIDE_STRENGTHS = {GENTLE: (2, 160), NORMAL: (PULL, REACH), STRONG: (7, 520)}  # (pull, reach) in screen pixels
STRENGTH_NAMES = {GENTLE: "Gentle", NORMAL: "Normal", STRONG: "Strong"}
SAME = 0.5  # Two positions this close are the same one
GUIDE_OVERHANG = 12  # How far a guide line runs past the boxes it joins
MAX_GAP = 600  # Gaps wider than this aren't spacing anyone would want to repeat

Box = namedtuple("Box", "left top right bottom")
Line = namedtuple("Line", "x1 y1 x2 y2")
Snapped = namedtuple("Snapped", "dx dy guides gaps")  # The offset to add, the guide lines and the spacing marks


def box_at(center_x, center_y, width, height):
    return Box(center_x - width / 2, center_y - height / 2, center_x + width / 2, center_y + height / 2)


def moved(box, dx, dy):
    return Box(box.left + dx, box.top + dy, box.right + dx, box.bottom + dy)


def grid_point(value, step):
    """The nearest grid line to a position."""
    return round(value / step) * step


def snap_to_grid(x, y, step):
    return grid_point(x, step), grid_point(y, step)


# Each axis is worked out the same way, on a "span": the box along that axis (lo, hi) and across it (cross_lo,
# cross_hi). Across x that's (left, right, top, bottom); across y it's (top, bottom, left, right).
Span = namedtuple("Span", "lo hi cross_lo cross_hi")


def span(box, axis):
    return Span(box.left, box.right, box.top, box.bottom) if axis == "x" else \
        Span(box.top, box.bottom, box.left, box.right)


def mid(lo, hi):
    return (lo + hi) / 2


def anchors(item):
    """The edges and center a box lines up by: (which, position). Each matches only the same one of another box
    (left with left, center with center), as devices on a map line up in columns and rows; they don't butt up."""
    return (("lo", item.lo), ("center", mid(item.lo, item.hi)), ("hi", item.hi))


def distance(lo, hi, other_lo, other_hi):
    """How far apart two ranges are (0 when they overlap)."""
    return max(0, other_lo - hi, lo - other_hi)


def within_reach(moving, others, reach):
    """The others near enough across this axis to line up with: a column lines up with what's above and below it,
    not with something across the map."""
    if reach is None:
        return others
    return [other for other in others if distance(moving.cross_lo, moving.cross_hi, other.cross_lo, other.cross_hi)
            <= reach]


def nearest_alignment(moving, others, pull):
    """The smallest shift (within pull) that lines one of the moving box's edges or its center up with another's,
    or None."""
    best = None
    for other in others:
        for kind, at in anchors(moving):
            for other_kind, other_at in anchors(other):
                if kind != other_kind:
                    continue
                shift = other_at - at
                if abs(shift) <= pull and (best is None or abs(shift) < abs(best)):
                    best = shift
    return best


def alignment_lines(moving, others, axis):
    """The guide lines for each position where the (already shifted) moving box lines up with others: one line per
    position, running across every box lined up on it. A box the same size lines up three ways: just its center
    line is drawn."""
    matched = {}  # Position -> (which of the moving box's anchors, [the others lined up there])
    for index, other in enumerate(others):
        for kind, at in anchors(moving):
            for other_kind, other_at in anchors(other):
                if kind == other_kind and abs(other_at - at) <= SAME:
                    matched.setdefault(at, (kind, []))[1].append(index)
    centered = {index for kind, indexes in matched.values() if kind == "center" for index in indexes}
    found = []
    for at, (kind, indexes) in sorted(matched.items()):
        if kind != "center" and set(indexes) <= centered:
            continue
        lo = min([moving.cross_lo] + [others[index].cross_lo for index in indexes]) - GUIDE_OVERHANG
        hi = max([moving.cross_hi] + [others[index].cross_hi for index in indexes]) + GUIDE_OVERHANG
        found.append(Line(at, lo, at, hi) if axis == "x" else Line(lo, at, hi, at))
    return found


def overlaps(lo, hi, other_lo, other_hi):
    return min(hi, other_hi) - max(lo, other_lo) > 0


def in_line(moving, others):
    """The others level with the moving box across this axis (the same row, for x): the ones spacing counts among."""
    return [other for other in others if overlaps(moving.cross_lo, moving.cross_hi, other.cross_lo, other.cross_hi)]


def row_gaps(row):
    """[(gap, left one, right one)] between each box in a row and the nearest one after it (along the axis)."""
    gaps = []
    for item in row:
        after = [other for other in row if other is not item and other.lo >= item.hi]
        if after:
            nearest = min(after, key=lambda other: other.lo)
            gap = nearest.lo - item.hi
            if 0 < gap <= MAX_GAP:
                gaps.append((gap, item, nearest))
    return gaps


def spacing_choices(moving, row, reach=None):
    """[(shift, gap)] that would leave the moving box as far from a neighbor as two others in its row are from each
    other, or halfway between its two neighbors (those within reach of it)."""
    width = moving.hi - moving.lo
    center = mid(moving.lo, moving.hi)
    before = [item for item in row if mid(item.lo, item.hi) < center]
    after = [item for item in row if mid(item.lo, item.hi) > center]
    left = max(before, key=lambda item: item.hi, default=None)
    right = min(after, key=lambda item: item.lo, default=None)
    if reach is not None:
        left = left if left is not None and moving.lo - left.hi <= reach else None
        right = right if right is not None and right.lo - moving.hi <= reach else None
    choices = []
    for gap, _, _ in row_gaps(row):
        if left is not None:
            choices.append((left.hi + gap - moving.lo, gap))
        if right is not None:
            choices.append((right.lo - gap - moving.hi, gap))
    if left is not None and right is not None and right.lo - left.hi > width:
        gap = (right.lo - left.hi - width) / 2
        choices.append((left.hi + gap - moving.lo, gap))
    return [(shift, gap) for shift, gap in choices
            if gap > 0 and not any(overlaps(moving.lo + shift, moving.hi + shift, item.lo, item.hi) for item in row)]


def nearest_spacing(moving, others, pull, reach=None):
    """(shift, gap) for the nearest equal spacing within pull, or None."""
    choices = [(shift, gap) for shift, gap in spacing_choices(moving, in_line(moving, others), reach)
               if abs(shift) <= pull]
    return min(choices, key=lambda choice: abs(choice[0]), default=None)


def gap_line(lo, hi, first, second, axis):
    """A spacing mark across the gap from lo to hi, halfway down where the two boxes either side of it face."""
    cross_lo, cross_hi = max(first.cross_lo, second.cross_lo), min(first.cross_hi, second.cross_hi)
    if cross_hi >= cross_lo:
        at = mid(cross_lo, cross_hi)
    else:  # Both level with the moving box, but not with each other: between their middles
        at = mid(mid(first.cross_lo, first.cross_hi), mid(second.cross_lo, second.cross_hi))
    return Line(lo, at, hi, at) if axis == "x" else Line(at, lo, at, hi)


def spacing_lines(moving, others, gap, axis):
    """Marks on every gap in the moving box's row that's this wide, its own included."""
    row = in_line(moving, others)
    found = [gap_line(first.hi, second.lo, first, second, axis) for width, first, second in row_gaps(row + [moving])
             if abs(width - gap) <= SAME]
    return found


def snap_axis(moving, others, pull, guides, grid, reach=None):
    """(shift, which) along one axis: which is "align", "space", "grid" or None (not moved)."""
    if guides:
        align = nearest_alignment(moving, within_reach(moving, others, reach), pull)
        space = nearest_spacing(moving, others, pull, reach)
        if align is not None and (space is None or abs(align) <= abs(space[0])):
            return align, "align"
        if space is not None:
            return space[0], "space"
    if grid:
        center = mid(moving.lo, moving.hi)
        return grid_point(center, grid) - center, "grid"
    return 0.0, None


def snap(box, others, pull, guides=True, grid=None, reach=None):
    """Where to put a box dragged to here: Snapped(dx, dy, guide lines, spacing marks). pull is how near (in the
    map's units) an edge or a gap has to be to be pulled onto a guide; reach how near another box has to be to count
    (None: any); grid is the grid step, or None for no grid. A guide wins over the grid, as lining up with a
    neighbor is more likely what's meant."""
    others = [other for other in others if other.right > other.left and other.bottom > other.top]
    dx, x_how = snap_axis(span(box, "x"), [span(other, "x") for other in others], pull, guides, grid, reach)
    # Across y the row is where the box has now been put along x
    dy, y_how = snap_axis(span(moved(box, dx, 0), "y"), [span(other, "y") for other in others], pull, guides, grid,
                          reach)
    final = moved(box, dx, dy)
    guide_lines, gap_lines = [], []
    if guides:
        for axis in ("x", "y"):
            item, spans = span(final, axis), [span(other, axis) for other in others]
            guide_lines += alignment_lines(item, within_reach(item, spans, reach), axis)
            how = x_how if axis == "x" else y_how
            if how == "space":
                choice = nearest_spacing(item, spans, SAME, reach)
                if choice is not None:
                    gap_lines += spacing_lines(item, spans, choice[1], axis)
    return Snapped(dx, dy, guide_lines, gap_lines)
