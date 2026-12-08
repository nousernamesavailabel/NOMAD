"""Full meshes on a map: four or more devices each linked to every other. Drawn as they are, n devices need
n(n-1)/2 lines (28 for eight), crossing each other and the devices round them; the map draws each mesh as a hub
with one spoke to each device instead, and the real lines only when they're asked for.

A near-full mesh (five or more devices, with one or two of the links missing) is a mesh too, and says which are
missing: a broken mesh is usually worth knowing about. Four devices need every link, or a ring with a cross-link
would be taken for one.

On the logical (L3) view routers aren't linked to each other but to the subnets they share, so a routed mesh is
routers joined pairwise through point-to-point subnets: a "relay" (a node with just two neighbors, which can stand
for a link between them) counts as a link between its two neighbors, and is folded into the hub with the links.

Pure: the view, the arranging and the dashboard all work it out with this.
"""
from dataclasses import dataclass, field
from itertools import combinations

MIN_MEMBERS = 4
MAX_MISSING = 2  # The most links a near-full mesh may be missing (fewer for small ones: see allowed_missing)
MAX_CLIQUES = 4000  # Enough for any real map; stops a pathological one from taking long
MESH_PREFIX = "mesh:"
HUB_CLEARANCE = 70  # Least distance between a row of a mesh's devices and its hub off to the side of it


def allowed_missing(size):
    """How many links a mesh of this many devices may be missing: none below five (four devices in a ring with one
    cross-link aren't a mesh), and then a fifth of them at most, up to MAX_MISSING."""
    if size < 5:
        return 0
    return min(MAX_MISSING, size * (size - 1) // 2 // 5)


@dataclass
class Mesh:
    members: tuple  # Their keys, sorted
    missing: list = field(default_factory=list)  # [(key, key)] pairs of members with no link between them
    relays: dict = field(default_factory=dict)  # {relay key: (key, key)} the members it joins (L3 subnets)

    @property
    def key(self):
        return MESH_PREFIX + "|".join(self.members)

    @property
    def pairs(self):
        """How many links it has (pairs of members linked)."""
        size = len(self.members)
        return size * (size - 1) // 2 - len(self.missing)

    @property
    def full(self):
        return not self.missing

    def has_pair(self, a, b):
        return a in self.members and b in self.members and a != b and \
            (a, b) not in self.missing and (b, a) not in self.missing

    def summary(self, label=str):
        """"Full mesh of 5 devices (10 links)", or "Near-full mesh of 5 devices: 9 of 10 links"."""
        size = len(self.members)
        if self.full:
            return f"Full mesh of {size} devices ({self.pairs} links)"
        return f"Near-full mesh of {size} devices: {self.pairs} of {size * (size - 1) // 2} links"

    def missing_text(self, label=str):
        """"1 link missing: SW3 – SW5" (or "" when it's full)."""
        if not self.missing:
            return ""
        names = ", ".join(f"{label(a)} – {label(b)}" for a, b in self.missing)
        return f"{len(self.missing)} link{'' if len(self.missing) == 1 else 's'} missing: {names}"


def contracted(nodes, edges, relay=lambda node: False):
    """The graph with relays folded into links: ({node: set of neighbors} of the nodes that aren't folded relays,
    {relay: (node, node)} of those that are)."""
    nodes = list(dict.fromkeys(nodes))
    known = set(nodes)
    adjacent = {node: set() for node in nodes}
    for a, b in edges:
        if a in known and b in known and a != b:
            adjacent[a].add(b)
            adjacent[b].add(a)
    folded = {}
    for node in nodes:
        if relay(node) and len(adjacent[node]) == 2:
            a, b = sorted(adjacent[node])
            if not relay(a) and not relay(b):
                folded[node] = (a, b)
    graph = {node: {other for other in near if other not in folded} for node, near in adjacent.items()
             if node not in folded}
    for a, b in folded.values():
        graph[a].add(b)
        graph[b].add(a)
    return graph, folded


def cliques(graph, nodes):
    """The maximal cliques of three or more among nodes (Bron–Kerbosch with a pivot), at most MAX_CLIQUES of them."""
    found = []

    def expand(inside, candidates, excluded):
        if len(found) >= MAX_CLIQUES:
            return
        if not candidates and not excluded:
            if len(inside) >= 3:
                found.append(inside)
            return
        pivot = max(candidates | excluded, key=lambda node: len(graph[node] & candidates))
        for node in sorted(candidates - graph[pivot]):
            expand(inside | {node}, candidates & graph[node], excluded & graph[node])
            candidates = candidates - {node}
            excluded = excluded | {node}

    expand(frozenset(), set(nodes), set())
    return found


def missing_pairs(graph, members):
    return [(a, b) for a, b in combinations(sorted(members), 2) if b not in graph[a]]


def valid(graph, members):
    """Whether members make a mesh: enough of them, no more links missing than allowed_missing, and none of them
    missing more than one."""
    if len(members) < MIN_MEMBERS:
        return False
    missing = missing_pairs(graph, members)
    if len(missing) > allowed_missing(len(members)):
        return False
    misses = {}
    for a, b in missing:
        misses[a] = misses.get(a, 0) + 1
        misses[b] = misses.get(b, 0) + 1
    return all(count <= 1 for count in misses.values())


def grown(graph, start, available):
    """A clique grown into as large a (near-full) mesh as it can be: devices linked to all but one of those in it
    so far are taken in, most linked first, while none of them misses more than one link and the whole no more than
    MAX_MISSING. Then cut back to the largest stage that's a mesh (a small one needs every link)."""
    members, added = set(start), []
    while True:
        best = None
        for node in sorted(available - members):
            linked = len(graph[node] & members)
            if linked < len(members) - 1:
                continue
            together = members | {node}
            missing = missing_pairs(graph, together)
            if len(missing) > MAX_MISSING:
                continue
            misses = {}
            for a, b in missing:
                misses[a] = misses.get(a, 0) + 1
                misses[b] = misses.get(b, 0) + 1
            if any(count > 1 for count in misses.values()):
                continue
            if best is None or linked > best[0]:
                best = (linked, node)
        if best is None:
            break
        members.add(best[1])
        added.append(best[1])
    while added and not valid(graph, members):
        members.discard(added.pop())
    return members


def find(nodes, edges, relay=lambda node: False):
    """The meshes among nodes joined by edges ([(node, node)]), largest first. relay(node): whether a node with just
    two neighbors stands for a link between them (an L3 point-to-point subnet). A device is in one mesh at most."""
    graph, folded = contracted(nodes, edges, relay)
    # Subnets aren't devices: one every router is on is a star, not a mesh
    available = {node for node, near in graph.items() if len(near) >= 2 and not relay(node)}
    meshes = []
    while len(available) >= MIN_MEMBERS:
        candidates = set()
        for clique in cliques(graph, available):
            members = grown(graph, clique, available)
            if valid(graph, members):
                candidates.add(frozenset(members))
        if not candidates:
            break

        chosen = min(candidates, key=lambda members: (-len(members), len(missing_pairs(graph, members)),
                                                       sorted(members)))
        members = tuple(sorted(chosen))
        missing = missing_pairs(graph, members)
        relays = {node: pair for node, pair in folded.items() if set(pair) <= chosen}
        meshes.append(Mesh(members, missing, relays))
        available -= chosen
    return meshes


def in_line(points):
    """Whether a mesh's devices ([(x, y)] of their centers) are in a row or a column, as arranging puts them: the
    lines between them would then run behind the ones between, so they're drawn bowed out toward the hub."""
    from .layout import NODE_HEIGHT, NODE_WIDTH
    if len(points) < 3:
        return False
    span_x = max(x for x, _ in points) - min(x for x, _ in points)
    span_y = max(y for _, y in points) - min(y for _, y in points)
    return (span_y < NODE_HEIGHT and span_x >= span_y) or span_x < NODE_WIDTH


def hub_point(points, others=()):
    """Where a mesh's hub is drawn: in the middle of its devices ([(x, y)] of their centers). When they're in a row
    (or a column), as arranging puts them, that's under the one in the middle: then it goes off the side of the row
    that fewer of their other links (others: [(x, y)] of what those go to) leave from, far enough off that its spokes
    to the ends of the row clear the devices between."""
    from .layout import NODE_HEIGHT, NODE_WIDTH
    if not points:
        return 0.0, 0.0
    middle_x = sum(x for x, _ in points) / len(points)
    middle_y = sum(y for _, y in points) / len(points)
    span_x = max(x for x, _ in points) - min(x for x, _ in points)
    span_y = max(y for _, y in points) - min(y for _, y in points)
    if len(points) > 1 and span_y < NODE_HEIGHT and span_x >= span_y:  # A row
        down = sum(1 for _, y in others if y > middle_y)
        up = sum(1 for _, y in others if y < middle_y)
        side = -1 if down >= up else 1
        return middle_x, middle_y + side * (NODE_HEIGHT / 2 + max(HUB_CLEARANCE, span_x * 0.2))
    if len(points) > 1 and span_x < NODE_WIDTH:  # A column
        right = sum(1 for x, _ in others if x > middle_x)
        left = sum(1 for x, _ in others if x < middle_x)
        side = -1 if right >= left else 1
        return middle_x + side * (NODE_WIDTH / 2 + max(HUB_CLEARANCE, span_y * 0.2)), middle_y
    for x, y in points:  # Not under one of them
        if abs(middle_x - x) < NODE_WIDTH / 2 + 20 and abs(middle_y - y) < NODE_HEIGHT / 2 + 20:
            return middle_x, y + NODE_HEIGHT / 2 + HUB_CLEARANCE
    return middle_x, middle_y


def layout_graph(nodes, edges, meshes):
    """For arranging with the meshes drawn as hubs: (nodes, edges) with each mesh's hub as a node (its key) linked to
    each of its members, in place of the links between them, so its members are placed round it rather than strung
    out across the layers. A relay hangs off the first of the two it joins (placed beside it, where it shows when
    drawn)."""
    nodes = list(nodes)
    replaced = set()  # Edges (as frozensets) a hub stands for
    extra_nodes, extra_edges = [], []
    for mesh in meshes:
        members = set(mesh.members)
        for a, b in combinations(mesh.members, 2):
            replaced.add(frozenset((a, b)))
        for relay, (a, b) in mesh.relays.items():
            replaced.add(frozenset((relay, a)))
            replaced.add(frozenset((relay, b)))
        extra_nodes.append(mesh.key)
        extra_edges += [(member, mesh.key) for member in sorted(members)]
        extra_edges += [(relay, mesh.relays[relay][0]) for relay in sorted(mesh.relays)]
    kept = [(a, b) for a, b in edges if frozenset((a, b)) not in replaced]
    return nodes + extra_nodes, kept + extra_edges


def common_path(paths):
    """The groups (site, building, room) every one of paths starts with: where a hub goes when arranging by group."""
    paths = [list(path or ()) for path in paths]
    if not paths:
        return []
    found = []
    for steps in zip(*paths):
        if len(set(steps)) != 1:
            break
        found.append(steps[0])
    return found
