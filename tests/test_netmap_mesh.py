"""Full meshes drawn as hubs: finding them (full, near-full, routed through point-to-point subnets on the L3 view),
the map drawing a hub with spokes and folding the lines between them, arranging round the hub, and the dashboard."""
import os
from itertools import combinations

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PyQt5.QtCore import QSettings, pyqtSignal  # noqa: E402
from PyQt5.QtWidgets import QApplication, QWidget  # noqa: E402

from nomad.dashboard import views  # noqa: E402
from nomad.netmap import layout, mesh, overlays, store  # noqa: E402
from nomad.netmap.model import SWITCH, ROUTER, Device, Link, NetworkMap  # noqa: E402
from nomad.ui import netmap_tab  # noqa: E402
from nomad.ui.netmap_view import FADED, LinkItem, MeshHubItem, SimpleNodeItem, SpokeItem  # noqa: E402
from test_dashboard import snapshot_of  # noqa: E402

CORES = ["c1", "c2", "c3", "c4", "c5"]


def full(keys):
    return list(combinations(keys, 2))


# ----------------------------------------------------------------- Finding them

def test_a_full_mesh_is_found():
    [found] = mesh.find(CORES, full(CORES))
    assert found.members == tuple(CORES) and found.full and found.pairs == 10
    assert found.key == "mesh:c1|c2|c3|c4|c5"
    assert found.summary() == "Full mesh of 5 devices (10 links)"


def test_a_near_full_mesh_says_what_is_missing():
    edges = [edge for edge in full(CORES) if edge not in (("c1", "c2"), ("c3", "c4"))]
    [found] = mesh.find(CORES, edges)
    assert found.members == tuple(CORES) and found.missing == [("c1", "c2"), ("c3", "c4")]
    assert found.missing_text(str.upper) == "2 links missing: C1 – C2, C3 – C4"
    assert found.summary() == "Near-full mesh of 5 devices: 8 of 10 links"


def test_a_device_missing_two_links_is_left_out():
    edges = [edge for edge in full(CORES) if edge not in (("c1", "c2"), ("c1", "c3"))]
    [found] = mesh.find(CORES, edges)
    assert found.members == ("c2", "c3", "c4", "c5") and found.full


def test_four_devices_need_every_link():
    ring = [("a", "b"), ("b", "c"), ("c", "d"), ("d", "a"), ("a", "c")]  # A ring with a cross-link
    assert mesh.find("abcd", ring) == []
    assert mesh.find("abc", full("abc")) == []  # A triangle's easy enough to read
    assert len(mesh.find("abcd", full("abcd"))) == 1


def test_two_meshes_and_what_hangs_off_them():
    edges = full("abcd") + full("wxyz") + [("d", "w"), ("a", "access1"), ("access1", "ap")]
    found = mesh.find(list("abcdwxyz") + ["access1", "ap"], edges)
    assert [item.members for item in found] == [tuple("abcd"), tuple("wxyz")]


def routed_mesh():
    """Four routers joined pairwise through /30 subnets, and all on one LAN subnet too."""
    nodes, edges = list("rstu"), []
    for number, (a, b) in enumerate(full("rstu")):
        subnet = f"net:{number}"
        nodes.append(subnet)
        edges += [(a, subnet), (subnet, b)]
    nodes.append("net:lan")
    edges += [(router, "net:lan") for router in "rstu"]
    return nodes, edges


def test_a_routed_mesh_through_point_to_point_subnets():
    nodes, edges = routed_mesh()
    [found] = mesh.find(nodes, edges, relay=lambda key: key.startswith("net:"))
    assert found.members == tuple("rstu")  # The LAN every router is on is a star, not one of them
    assert found.relays == {"net:0": ("r", "s"), "net:1": ("r", "t"), "net:2": ("r", "u"), "net:3": ("s", "t"),
                            "net:4": ("s", "u"), "net:5": ("t", "u")}
    assert mesh.find(nodes, edges) == []  # Without relays there's nothing to find


def test_arranging_places_the_hub_in_place_of_the_mesh_links():
    nodes, edges = routed_mesh()
    found = mesh.find(nodes, edges, relay=lambda key: key.startswith("net:"))
    hub_nodes, hub_edges = mesh.layout_graph(nodes, edges, found)
    hub = found[0].key
    assert hub in hub_nodes
    assert {(router, hub) for router in "rstu"} <= set(hub_edges)
    assert ("net:0", "r") in hub_edges and ("r", "net:0") not in hub_edges  # Beside the first router it joins
    assert ("r", "net:lan") in hub_edges  # Not the mesh's


def test_the_hub_goes_beside_a_row():
    assert mesh.hub_point([(0, 0), (400, 0), (0, 300), (400, 300)]) == (200, 150)  # The middle of them
    row = [(0, 0), (210, 0), (420, 0), (630, 0), (840, 0)]
    x, y = mesh.hub_point(row, others=[(0, 300), (420, 300)])  # Their other links go down: the hub goes above
    assert x == 420 and y < -layout.NODE_HEIGHT / 2 - mesh.HUB_CLEARANCE + 1
    assert mesh.hub_point(row, others=[(0, -300)])[1] > 0
    column = [(0, 0), (0, 200), (0, 400), (0, 600)]
    assert mesh.hub_point(column, others=[(400, 0)])[0] < 0
    x, y = mesh.hub_point([(0, 0), (500, 0), (250, 20), (250, 400)])  # The middle is under one of them
    assert abs(y - 20) > layout.NODE_HEIGHT / 2


def test_common_path_and_ring():
    assert mesh.common_path([["site", "b1"], ["site", "b2"], ["site", "b1", "room"]]) == ["site"]
    assert mesh.common_path([]) == []
    points = {"a": (0, 0), "b": (400, 0), "c": (400, 300), "d": (0, 300)}
    placed = layout.ring(points)
    assert set(placed) == set(points)
    middle = (sum(x for x, _ in placed.values()) / 4, sum(y for _, y in placed.values()) / 4)
    assert middle == pytest.approx((200, 150))
    for one, other in combinations(placed.values(), 2):  # None on top of another
        assert abs(one[0] - other[0]) >= layout.NODE_WIDTH or abs(one[1] - other[1]) >= layout.NODE_HEIGHT


# ----------------------------------------------------------------- On the map

@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


class Window(QWidget):
    adapter_changed = pyqtSignal(object)
    snapshot_changed = pyqtSignal(object)

    def current_adapter(self):
        return None

    def __getattr__(self, name):
        return lambda *args, **kwargs: None


@pytest.fixture
def tab(app, tmp_path, monkeypatch):
    monkeypatch.setattr(store, "maps_dir", lambda: tmp_path)
    page = netmap_tab.NetworkMapTab(Window())
    page.resize(1200, 800)
    yield page
    page.shutdown()


def meshed_map(missing=()):
    """Five core switches in a (near-)full mesh, an access switch off c1, and routers r1-r4 meshed through /30s."""
    network_map = NetworkMap(root="c1", seeds=["10.0.0.1"])
    for number, key in enumerate(CORES + ["acc"], start=1):
        network_map.devices[key] = Device(key, name=key.upper(), kind=SWITCH, mgmt_ip=f"10.0.0.{number}")
    for a, b in full(CORES):
        if (a, b) not in missing:
            network_map.links.append(Link(a, f"Gi1/0/{CORES.index(b) + 1}", b, f"Gi1/0/{CORES.index(a) + 1}",
                                          ["cdp"]))
    network_map.links.append(Link("c1", "Gi1/0/24", "acc", "Gi0/1", ["cdp"]))
    routers = ["r1", "r2", "r3", "r4"]
    for number, key in enumerate(routers, start=1):
        network_map.devices[key] = Device(key, name=key.upper(), kind=ROUTER, mgmt_ip=f"10.9.0.{number}")
    for number, (a, b) in enumerate(full(routers)):
        base = f"172.16.{number}"
        network_map.devices[a].interfaces_l3.append([f"{base}.1", 30, f"Gi0/{number}"])
        network_map.devices[b].interfaces_l3.append([f"{base}.2", 30, f"Gi0/{number}"])
    return network_map


def shown(view):
    found = view.scene().items()
    return ([item for item in found if isinstance(item, MeshHubItem)],
            [item for item in found if isinstance(item, SpokeItem)],
            [item for item in found if isinstance(item, LinkItem) and not isinstance(item, SpokeItem)])


def test_a_full_mesh_is_drawn_as_a_hub(tab):
    tab.show_map(meshed_map())
    [hub], spokes, lines = shown(tab.view)
    assert hub.mesh.members == tuple(CORES) and len(spokes) == 5
    mesh_lines = [line for line in lines if line.mesh_hub is hub]
    assert len(mesh_lines) == 10 and not any(line.isVisible() for line in mesh_lines)
    other = next(line for line in lines if line.mesh_hub is None)
    assert other.isVisible()  # The access switch's link is drawn as it is
    points = [(tab.view.items_by_key[key].pos().x(), tab.view.items_by_key[key].pos().y()) for key in CORES]
    assert (hub.pos().x(), hub.pos().y()) == pytest.approx(mesh.hub_point(points, [(0, 10 ** 6)]), abs=1)
    spoke = next(item for item in spokes if item.b_item.key == "c1")
    assert spoke.ports_text(spoke.b_item) == "4 ports" and "C1: 4 links in the full mesh" in spoke.toolTip()

    tab.view.items_by_key["c2"].setSelected(True)  # Its own links are drawn
    assert {frozenset(item.key for item in line.mesh_pair) for line in mesh_lines if line.isVisible()} == \
        {frozenset(("c2", other)) for other in CORES if other != "c2"}
    tab.view.scene().clearSelection()
    assert not any(line.isVisible() for line in mesh_lines)

    tab.view.set_mesh_hover(tab.view.items_by_key["c3"])  # Hovering its spoke does the same
    assert sum(line.isVisible() for line in mesh_lines) == 4
    tab.view.set_mesh_hover(None)

    tab.view.toggle_mesh(hub.mesh.key)  # Opened: every line, no spokes
    assert all(line.isVisible() for line in mesh_lines) and not any(spoke.isVisible() for spoke in spokes)
    tab.show_map(tab.network_map)  # Still open when drawn again
    [hub], spokes, lines = shown(tab.view)
    assert all(line.isVisible() for line in lines) and hub.expanded
    tab.view.toggle_mesh(hub.mesh.key)
    assert not hub.expanded


def test_turning_hubs_off_draws_every_line(tab):
    tab.show_map(meshed_map())
    tab.set_mesh_hubs(False)
    hubs, spokes, lines = shown(tab.view)
    assert not hubs and not spokes and all(line.isVisible() for line in lines)
    settings = QSettings(os.path.join(os.environ.get("TEMP", "."), "nomad-mesh-test.ini"), QSettings.IniFormat)
    tab.save_settings(settings)
    assert settings.value("netmap/mesh_hubs", True, bool) is False
    tab.set_mesh_hubs(True)
    assert len(shown(tab.view)[0]) == 1


def test_a_near_full_mesh_shows_what_is_missing(tab):
    tab.show_map(meshed_map(missing={("c1", "c2")}))
    [hub], _, _ = shown(tab.view)
    assert hub.mesh.missing == [("c1", "c2")] and hub.label_text() == "Near-full mesh · 1 missing"
    assert "1 link missing: C1 – C2" in hub.toolTip()
    assert not any(gap.isVisible() for gap in hub.gaps)
    tab.view.toggle_mesh(hub.mesh.key)
    [gap] = hub.gaps
    assert gap.isVisible() and {gap.a_item.key, gap.b_item.key} == {"c1", "c2"}


def test_an_overlay_marking_a_mesh_link_draws_it(tab):
    network_map = meshed_map()
    tab.show_map(network_map)
    link = next(item for item in network_map.links if {item.a, item.b} == {"c1", "c2"})
    tab.show_overlay(overlays.IMPACT, [link.key])
    [hub], spokes, lines = shown(tab.view)
    marked = [line for line in lines if line.mesh_hub is hub and line.mark is not None]
    assert marked and all(line.isVisible() for line in marked)
    unmarked = [line for line in lines if line.mesh_hub is hub and line.mark is None and line.vlan_kind is None]
    assert not any(line.isVisible() for line in unmarked)
    if tab.view.overlay.fade:
        assert all(spoke.opacity() == FADED for spoke in spokes)


def test_moving_a_device_moves_the_hub(tab):
    tab.show_map(meshed_map())
    [hub], spokes, _ = shown(tab.view)
    before = hub.pos()
    tab.view.items_by_key["c1"].moveBy(500, 0)
    assert hub.pos().x() == pytest.approx(before.x() + 100)
    spoke = next(item for item in spokes if item.b_item.key == "c1")
    assert spoke.line.p1() == hub.pos() and spoke.line.p2() == tab.view.items_by_key["c1"].pos()


def test_the_logical_view_folds_a_routed_mesh(tab):
    tab.show_map(meshed_map())
    view = tab.l3_view
    hubs, spokes, lines = shown(view)
    [hub] = [item for item in hubs if set(item.mesh.members) == {"r1", "r2", "r3", "r4"}]
    assert len(hub.relays) == 6 and not any(relay.isVisible() for relay in hub.relays)
    assert all(isinstance(relay, SimpleNodeItem) for relay in hub.relays)
    view.items_by_key["r1"].setSelected(True)  # Its subnets and their links come back
    assert sum(relay.isVisible() for relay in hub.relays) == 3
    view.scene().clearSelection()
    relay = hub.relays[0]
    view.show_device(relay.key)  # Found: its mesh opens
    assert hub.expanded and relay.isVisible()


def test_rearranging_places_the_mesh_round_its_hub(tab):
    network_map = meshed_map()
    tab.show_map(network_map)
    nodes, options, hubs = tab.with_mesh_hubs(tab.view, list(network_map.devices),
                                              tab.arrange_options(tab.view, list(network_map.devices)),
                                              layout.TOP_DOWN)
    assert list(hubs) == ["mesh:c1|c2|c3|c4|c5"] and "mesh:c1|c2|c3|c4|c5" in nodes
    assert ("c1", "c2") not in options["edges"] and ("c1", "mesh:c1|c2|c3|c4|c5") in options["edges"]
    assert options["weight"]("mesh:c1|c2|c3|c4|c5") == 0
    tab.rearrange(layout.TOP_DOWN)
    assert not any(key.startswith("mesh:") for key in network_map.positions)
    ys = {round(network_map.positions[key][1]) for key in CORES}
    assert len(ys) == 1  # The mesh's devices in a row round (under) the hub, not strung across the layers
    assert tab.with_mesh_hubs(tab.view, list(network_map.devices), tab.arrange_options(tab.view, []),
                              layout.GRID)[2] == {}


def test_arrange_in_a_ring(tab):
    network_map = meshed_map()
    tab.show_map(network_map)
    tab.arrange_ring(tab.view, CORES)
    points = [tab.view.items_by_key[key].pos() for key in CORES]
    for one, other in combinations(points, 2):
        assert abs(one.x() - other.x()) >= layout.NODE_WIDTH or abs(one.y() - other.y()) >= layout.NODE_HEIGHT
    tab.undo()
    assert tab.view.items_by_key["c1"].pos().x() == pytest.approx(network_map.positions["c1"][0])


# ----------------------------------------------------------------- The dashboard

def test_the_dashboard_map_gets_the_meshes():
    snapshot = snapshot_of(meshed_map(missing={("c1", "c2")}))
    drawn = views.topology(snapshot, 1, "l2", now=1000.0)
    [row] = drawn["meshes"]
    assert row["members"] == CORES and row["missing"] == [["c1", "c2"]] and "x" in row and "y" in row
    assert row["missing_text"] == "1 link missing: C1 – C2"
    assert len(row["links"]) == 9
    for index, a, b in row["links"]:
        link = drawn["links"][index]
        assert {link["a"], link["b"]} == {a, b}
    logical = views.topology(snapshot, 1, "l3", now=1000.0)
    [row] = logical["meshes"]
    assert row["members"] == ["r1", "r2", "r3", "r4"] and len(row["relays"]) == 6 and len(row["links"]) == 12
    for index, a, b in row["links"]:  # Each subnet link names the two routers it joins
        link = logical["links"][index]
        assert {a, b} <= {"r1", "r2", "r3", "r4"} and (link["a"] in (a, b) or link["b"] in (a, b))
