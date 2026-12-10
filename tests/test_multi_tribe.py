"""One computer in several tribes: their keys kept side by side, one in use at a time, each tribe's copies in files of
its own (changes not yet sent kept while another is used), the SNMP credential library's tribe part kept for each, and
the Network Map switching between them without one tribe's map becoming a file another can be given."""
import json
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from netmap_fakes import build_network  # noqa: E402
from PyQt5.QtCore import QSettings  # noqa: E402
from PyQt5.QtWidgets import QInputDialog, QMessageBox  # noqa: E402
from test_netmap_watch_tab import app, crawl, make_tab, wait_for  # noqa: E402,F401

from nomad.ipam import client  # noqa: E402
from nomad.ipam.client import ADMIN, COPY_FILE, TeamClient, TeamKey, TeamStore, active_tribe_id, add_tribe, \
    current_key, forget_key, load_saved_key, remember_moved_key, rename_tribe, saved_tribes, save_key, switch_tribe, \
    tribe_copy_path, tribe_name  # noqa: E402
from nomad.ipam.store import IpamStore  # noqa: E402
from nomad.netmap import credlib, shared  # noqa: E402
from nomad.netmap.model import NetworkMap  # noqa: E402
from nomad.netmap.tribe import TribeMaps  # noqa: E402
from nomad.ui.netmap_tribe import TribeSync  # noqa: E402


def key(name, hosts=None):
    return TeamKey(f"server-{name}", hosts or [f"{name}.example"], 8443, "ab" * 32, f"secret-{name}")


# --------------------------------------------------------------------- Keys side by side

def test_joining_a_second_tribe_keeps_the_first_to_switch_back_to():
    save_key(key("a"), name="North")
    assert load_saved_key().server_id == "server-a" and active_tribe_id() == "server-a"
    add_tribe(key("b"), name="South")
    assert load_saved_key().server_id == "server-b" and active_tribe_id() == "server-b"
    assert [(tribe.key.server_id, tribe.label) for tribe in saved_tribes()] == [("server-a", "North"),
                                                                              ("server-b", "South")]
    assert switch_tribe("server-a")
    assert load_saved_key().secret == "secret-a" and current_key().server_id == "server-a"
    assert not switch_tribe("server-nowhere")
    assert load_saved_key().server_id == "server-a"


def test_a_key_saved_again_keeps_its_name_and_renaming_is_local():
    save_key(key("a"), name="North")
    save_key(key("a", ["new.example"]))
    rename_tribe("server-a", "  Head office ")
    assert [(tribe.key.hosts, tribe.name) for tribe in saved_tribes()] == [(["new.example"], "Head office")]
    assert tribe_name("server-a") == "Head office" and tribe_name("server-zz") == ""


def test_leaving_forgets_only_the_tribe_in_use():
    save_key(key("a"))
    add_tribe(key("b"))
    forget_key()
    assert load_saved_key() is None and active_tribe_id() == ""
    assert [tribe.key.server_id for tribe in saved_tribes()] == ["server-a"]
    assert switch_tribe("server-a") and load_saved_key().server_id == "server-a"


def test_the_key_saved_before_several_tribes_becomes_the_tribe_in_use():
    save_key(key("a"), path=client.settings_path())  # As an older NOMAD saved it: no list of tribes
    assert not client.tribes_path().exists()
    assert active_tribe_id() == "server-a"
    assert [tribe.key.secret for tribe in saved_tribes()] == ["secret-a"]
    stored = json.loads(client.tribes_path().read_text(encoding="utf-8"))
    assert "secret-a" not in json.dumps(stored)  # Still encrypted


def test_a_tribe_not_in_use_still_learns_its_servers_new_address():
    save_key(key("a"))
    add_tribe(key("b"))
    remember_moved_key(TeamKey("server-a", ["moved.example"], 9443, "ab" * 32, "secret-a"))
    found = {tribe.key.server_id: (tribe.key.hosts, tribe.key.port) for tribe in saved_tribes()}
    assert found["server-a"] == (["moved.example"], 9443) and load_saved_key().server_id == "server-b"


def test_on_the_tribe_server_its_own_tribe_is_used_until_another_is_switched_to(monkeypatch):
    own = TeamKey("server-own", ["127.0.0.1"], 8443, "cd" * 32, "admin-secret", ADMIN)
    monkeypatch.setattr(client, "admin_key", lambda directory=None: own)
    add_tribe(key("b"), activate=False)
    assert current_key(admin=True) is own
    assert switch_tribe("server-b")
    assert current_key(admin=True).server_id == "server-b"
    assert switch_tribe("server-own")
    assert current_key(admin=True) is own
    assert current_key(admin=False).server_id == "server-b"  # Not as administrator: the saved key, as before


# --------------------------------------------------------------------- Each tribe's copies

def test_each_tribe_has_its_own_copy_and_the_old_one_goes_to_its_own_tribe():
    legacy = client.log_dir() / COPY_FILE
    old = IpamStore(str(legacy))
    old.set_meta("server_id", "server-a")
    old.close()
    b_path = tribe_copy_path(COPY_FILE, "server-b")
    assert b_path != legacy and not b_path.exists() and legacy.exists()  # Not B's to take
    a_path = tribe_copy_path(COPY_FILE, "server-a")
    assert a_path.exists() and not legacy.exists()
    assert IpamStore(str(a_path)).get_meta("server_id") == "server-a"


def test_switching_tribes_keeps_the_changes_waiting_in_the_other(tmp_path):
    a, b = key("a"), key("b")
    store_a = TeamStore(a, client=TeamClient(a, user="carol", computer="LAPTOP"))
    store_a.copy.set_meta("revision", 7)
    store_a.close()
    store_b = TeamStore(b, client=TeamClient(b, user="carol", computer="LAPTOP"))
    assert store_b.revision == 0
    store_b.close()
    again = TeamStore(a, client=TeamClient(a, user="carol", computer="LAPTOP"))
    assert again.revision == 7  # Not emptied for the other tribe
    again.close()
    client.remove_tribe_copies("server-a")
    assert not client.copy_path("server-a").exists() and client.copy_path("server-b").exists()


# --------------------------------------------------------------------- The credential library, per tribe

def test_a_credential_for_every_map_of_one_tribe_isnt_given_to_anothers():
    saved = {"entries": [{"credential": "s3cret", "use": credlib.ALL_TRIBE, "local": [], "tribe_added": [4],
                          "tribe_done": [4, 5]}]}
    in_a = credlib.Library.from_json(saved, "server-a")  # Saved before several tribes: the first tribe read takes it
    assert (in_a.entries[0].use, in_a.entries[0].tribe_done) == (credlib.ALL_TRIBE, [4, 5])
    in_b = in_a.for_tribe("server-b")
    entry = in_b.entries[0]
    assert (entry.use, entry.tribe_added, entry.tribe_done) == (credlib.ALL, [], [])
    assert in_b.give_to_tribe({4: {}, 9: {}}) == {}  # Tribe B's map 4 isn't tribe A's
    entry.tribe_added.append(9)
    back = in_b.for_tribe("server-a").entries[0]
    assert (back.use, back.tribe_added, back.tribe_done) == (credlib.ALL_TRIBE, [4], [4, 5])
    assert in_b.for_tribe("server-b").entries[0].tribe_added == [9]


# --------------------------------------------------------------------- Where a map came from

def test_a_maps_tribe_stays_in_its_file_but_is_never_shared():
    network_map = NetworkMap(seeds=["10.0.0.1"], from_tribe={"server_id": "server-a", "name": "North"})
    assert NetworkMap.from_json(network_map.to_json()).from_tribe == {"server_id": "server-a", "name": "North"}
    assert "server-a" not in json.dumps(list(shared.flatten(network_map).values()))
    assert NetworkMap.from_json(NetworkMap().to_json()).from_tribe == {}


# --------------------------------------------------------------------- The Network Map switching

@pytest.fixture
def servers(tmp_path):
    import threading
    from nomad.ipam.server import IpamServer
    made = []
    for name in ("north", "south"):
        server = IpamServer(tmp_path / name, host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.serve, daemon=True)
        thread.start()
        made.append((server, thread))
    yield [server for server, _ in made]
    for server, thread in made:
        server.stop()
        thread.join(10)


def test_switching_tribes_on_the_map_page(app, servers, tmp_path, monkeypatch):
    from test_ipam_server import key_for
    north, south = (key_for(server) for server in servers)
    using = [north]
    network = build_network()
    folder = tmp_path / "maps"
    folder.mkdir()
    tribe = TribeSync(key_loader=lambda: using[0], maps_factory=lambda key: TribeMaps(
        key.server_id, TeamClient(key, user="carol", computer="LAPTOP"), tmp_path / f"{key.server_id}-maps.db"))
    page = make_tab(network, folder, monkeypatch, tribe)
    page.window.settings = QSettings(str(tmp_path / "settings.ini"), QSettings.IniFormat)
    monkeypatch.setattr(page, "tribe_key", lambda: using[0])
    monkeypatch.setattr(QInputDialog, "getText", lambda *args, **kwargs: ("HQ", True))
    asked = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *args, **kwargs: asked.append(args[2]) or QMessageBox.No)
    try:
        page.on_crawled(crawl(network))
        page.share_with_tribe()
        north_map = page.tribe_map_id
        assert north_map is not None and wait_for(app, lambda: page.tribe.maps.pending_count() == 0, 15)
        page.monitor_check.setChecked(True)

        using[0] = south  # Tools > Switch Tribe
        page.tribe_key_changed()
        assert page.tribe_map_id is None and page.network_map is None  # Closed, not kept as a file
        assert list(folder.glob("*.json")) == [] and page.tribe.maps.server_id == south.server_id
        assert page.tribe.maps.maps() == [] or all(item["name"] != "HQ" for item in page.tribe.maps.maps())

        using[0] = north  # And back: the map open there opens again, monitored as it was
        page.tribe_key_changed()
        assert page.tribe_map_id == north_map and page.monitor_check.isChecked()

        page.leave_tribe_map()  # Kept as a file: it remembers its tribe
        assert page.network_map.from_tribe["server_id"] == north.server_id
        using[0] = south
        page.tribe_key_changed()
        page.share_with_tribe()  # Into the other tribe: asked first, and No leaves it
        assert asked and "came from the tribe" in asked[0] and page.tribe_map_id is None
    finally:
        page.shutdown()
