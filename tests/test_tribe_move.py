import json
import threading

import pytest

from nomad.ipam.client import ServerMoved, TeamClient, load_saved_key, remember_moved_key, save_key
from nomad.ipam.migrate import MoveError, MoveFile, export_server, import_server, moved, undo_move
from nomad.ipam.server import IpamServer, load_config
from nomad.ipam.store import USED
from test_ipam_server import key_for, plan, small_map, team_store


def start(directory, port=0):
    server = IpamServer(directory, host="127.0.0.1", port=port)
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    return server, thread


def stop(server, thread):
    server.stop()
    thread.join(10)


@pytest.fixture
def old(tmp_path):
    server, thread = start(tmp_path / "old")
    yield server
    stop(server, thread)


def test_move_carries_everything_and_laptops_follow(old, tmp_path):
    from nomad.netmap.tribe import TribeMaps
    admin = team_store(old, tmp_path, "admin", "admin")
    [network] = admin.import_networks([plan()])
    alice = team_store(old, tmp_path, "alice")
    saved = tmp_path / "alice-key.json"
    save_key(alice.key, saved)
    alice.client.on_moved = lambda key: remember_moved_key(key, saved)
    maps = TribeMaps(alice.key.server_id, TeamClient(key_for(old), user="alice", on_moved=lambda key: None), tmp_path / "alice-maps.db")
    map_id = maps.create("HQ", small_map(), {}, {"communities": ["s3cret"]})
    old_config = load_config(old.directory)

    # The old server is stopped for the export, then answers only to point laptops at the new one
    old.stop()
    move_path = tmp_path / "tribe.nomadmove"
    summary = export_server(move_path, "correct horse", ["127.0.0.1"], 0, old.directory)
    assert (summary.networks, summary.maps, summary.lost_secrets) == (1, 1, 0)
    assert b"s3cret" not in move_path.read_bytes() and old_config["team_secret"].encode() not in move_path.read_bytes()
    with pytest.raises(MoveError, match="Wrong password"):
        MoveFile(move_path, "wrong password")

    new_dir = tmp_path / "new"
    (new_dir / "something-old.txt").parent.mkdir()
    (new_dir / "something-old.txt").write_text("kept aside")
    config = import_server(MoveFile(move_path, "correct horse"), new_dir)
    assert {name: config[name] for name in ("server_id", "team_secret", "admin_secret")} == \
        {name: old_config[name] for name in ("server_id", "team_secret", "admin_secret")}
    assert config["backup_dir"] == str(new_dir / "backups") and "moved" not in config
    assert [path.name for path in tmp_path.glob("new-before-move-*/something-old.txt")] == ["something-old.txt"]

    new, new_thread = start(new_dir)
    signpost, signpost_thread = start(old.directory, port=old.port)
    try:
        signpost.config["moved"]["port"] = new.port  # The test's new server is on a port of its own
        assert moved(old.directory)["hosts"] == ["127.0.0.1"]

        # Alice's laptop still has the old address: it's pointed to the new server, and remembers it
        alice.set_address(network.id, "10.0.0.20", USED, "printer")
        assert alice.key.port == new.port and load_saved_key(saved).port == new.port
        assert new.store.address(network.id, "10.0.0.20").name == "printer"
        alice.sync()
        assert alice.online and alice.address(network.id, "10.0.0.5").name == "sw1"  # Same copy, carried on

        # Same certificate, so the pinned fingerprint still matches; the maps and their credentials came too
        maps.sync()  # Its own connection also follows the old server's pointer
        assert maps.client.key.port == new.port
        assert maps.secrets(map_id) == {"communities": ["s3cret"]}
        assert TeamClient(key_for(new)).map_secrets(map_id) == {"communities": ["s3cret"]}
    finally:
        stop(signpost, signpost_thread)
        stop(new, new_thread)


def test_moved_without_an_address_works_as_offline(old, tmp_path):
    admin = team_store(old, tmp_path, "admin", "admin")
    [network] = admin.import_networks([plan()])
    alice = team_store(old, tmp_path, "alice")
    old.stop()
    export_server(tmp_path / "tribe.nomadmove", "correct horse", [], None, old.directory)
    signpost, thread = start(old.directory, port=old.port)
    try:
        with pytest.raises(ServerMoved, match="Ask for the new tribe key file"):
            alice.client.status()
        alice.set_address(network.id, "10.0.0.21", USED, "kept until the new key file")
        assert alice.pending_count() == 1  # Waits, as when the server is down

        undo_move(old.directory)
        assert moved(old.directory) is None
    finally:
        stop(signpost, thread)


def test_old_server_computer_joins_the_new_one(old, tmp_path):
    from nomad.ipam.client import TEAM, admin_key, adopt_moved_key, moved_server_key
    from nomad.netmap.watch_service import _moved_server_key
    old_admin_key = admin_key(old.directory)
    assert old_admin_key is not None and moved_server_key(old.directory) is None
    old.stop()
    export_server(tmp_path / "tribe.nomadmove", "correct horse", ["127.0.0.1"], 0, old.directory)
    new_dir = tmp_path / "new"
    import_server(MoveFile(tmp_path / "tribe.nomadmove", "correct horse"), new_dir)
    new, new_thread = start(new_dir)
    try:
        config = load_config(old.directory)
        config["moved"]["port"] = new.port
        (old.directory / "config.json").write_text(json.dumps(config))

        # Its own admin key no longer counts (the server it opens is a signpost): it gets the new server's key
        assert admin_key(old.directory) is None
        saved = tmp_path / "server-computer-key.json"
        key = adopt_moved_key(old.directory, saved)
        assert (key.role, key.hosts, key.port) == (TEAM, ["127.0.0.1"], new.port)
        assert load_saved_key(saved).secret == config["team_secret"]
        assert TeamClient(load_saved_key(saved)).status()["server_id"] == config["server_id"]
        assert adopt_moved_key(old.directory, saved) is None  # A key already saved is left alone

        # A Map Watcher installed there with the admin key switches to the tribe key at the new address
        assert _moved_server_key(old_admin_key, old.directory).secret == config["team_secret"]
        assert _moved_server_key(load_saved_key(saved), old.directory) is None
    finally:
        stop(new, new_thread)


def test_move_password_and_file_checks(old, tmp_path):
    old.stop()
    with pytest.raises(MoveError, match="at least"):
        export_server(tmp_path / "x.nomadmove", "short", [], None, old.directory)
    other = tmp_path / "other.nomadmove"
    other.write_bytes(b"not a move file")
    with pytest.raises(MoveError, match="isn't a NOMAD"):
        MoveFile(other, "correct horse")
    json.loads((old.directory / "config.json").read_text())  # Untouched by a refused export
    assert moved(old.directory) is None


# --------------------------------------------------------------------- A server folder that's in use

def test_a_folder_in_use_is_left_whole_not_half_deleted(old, tmp_path, monkeypatch):
    from nomad.ipam import migrate
    old.stop()
    move_path = tmp_path / "tribe.nomadmove"
    export_server(move_path, "correct horse", ["127.0.0.1"], 0, old.directory)
    here = tmp_path / "here"
    server, thread = start(here)  # A server already here, still running (its ipam.db open)
    stop(server, thread)
    before = sorted(path.name for path in here.iterdir())

    def locked(source, target):
        raise PermissionError(5, "Access is denied")
    monkeypatch.setattr(migrate.os, "rename", locked)
    monkeypatch.setattr(migrate.time, "sleep", lambda seconds: None)
    with pytest.raises(MoveError, match="Nothing in the folder was changed"):
        import_server(MoveFile(move_path, "correct horse"), here)
    assert sorted(path.name for path in here.iterdir()) == before  # Not copied aside and deleted
    assert not list(tmp_path.glob("here-before-move-*"))


def test_a_folder_with_data_but_no_settings_isnt_made_a_new_server(tmp_path):
    from nomad.ipam.server import set_up
    from nomad.ipam.store import IpamError
    server, thread = start(tmp_path / "server")
    stop(server, thread)
    (tmp_path / "server" / "config.json").unlink()  # Lost (deleted by a failed move, say)
    with pytest.raises(IpamError, match="has the tribe's data .* but not config.json"):
        set_up(tmp_path / "server")
    with pytest.raises(IpamError, match="but not config.json"):
        IpamServer(tmp_path / "server", host="127.0.0.1", port=0)
    assert not (tmp_path / "server" / "config.json").exists()
    fresh = set_up(tmp_path / "fresh")  # An empty folder still becomes a new server
    assert fresh["server_id"] and (tmp_path / "fresh" / "cert.pem").exists()


def test_stopping_a_server_that_never_served_doesnt_hang(tmp_path, monkeypatch):
    from nomad.ipam import server as server_module
    monkeypatch.setattr(server_module, "STOP_WAIT_SECONDS", 0.5)
    server = IpamServer(tmp_path / "server", host="127.0.0.1", port=0)
    finished = threading.Event()
    threading.Thread(target=lambda: (server.stop(), finished.set()), daemon=True).start()
    assert finished.wait(5)  # Python's shutdown() alone waits forever for a serve_forever() never begun
    server.httpd.server_close()
    server.store.close()
    server.maps.close()


def test_a_service_that_wont_stop_is_ended(monkeypatch):
    pytest.importorskip("win32serviceutil")
    import win32serviceutil
    from nomad.ipam import service
    states = iter([service.STOPPING, service.STOPPING, service.STOPPED, service.STOPPED])
    killed = []

    def not_answering(name, waitSecs=0):
        raise RuntimeError("(1053, 'ControlService', 'The service did not respond')")
    monkeypatch.setattr(win32serviceutil, "StopServiceWithDeps", not_answering)
    monkeypatch.setattr(service, "status", lambda spec=service.IPAM: next(states))
    monkeypatch.setattr(service, "service_pid", lambda spec=service.IPAM: 4242)
    monkeypatch.setattr(service.subprocess, "run", lambda arguments, **options: killed.append(arguments))
    monkeypatch.setattr(service.time, "sleep", lambda seconds: None)
    service.stop(force=True)
    assert killed == [["taskkill", "/F", "/T", "/PID", "4242"]]  # /T: the packaged exe's Python is a child
    monkeypatch.setattr(service, "status", lambda spec=service.IPAM: service.STOPPING)
    monkeypatch.setattr(service, "KILL_WAIT_SECONDS", 0)
    with pytest.raises(service.ServiceError, match="won't stop.*process 4242"):
        service.stop(force=True)


def test_installing_one_service_stops_the_other_running_the_same_exe(monkeypatch):
    pytest.importorskip("win32service")
    import sys
    import win32service
    from nomad.ipam import service
    from nomad.flows import service as flow_service
    from nomad.netmap import watch_service
    from nomad.syslogs import service as syslog_service
    watcher = watch_service.spec()
    running = {service.IPAM.name: service.RUNNING, watcher.name: service.RUNNING,
               flow_service.SERVICE_NAME: service.NOT_INSTALLED, syslog_service.SERVICE_NAME: service.NOT_INSTALLED,
               "NOMADDashboard": service.NOT_INSTALLED}
    calls = []

    def stop(spec, force=False):
        calls.append(("stop", spec.name, force))
        running[spec.name] = service.STOPPED

    def start(spec=service.IPAM):
        calls.append(("start", spec.name))
        running[spec.name] = service.RUNNING
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(service, "status", lambda spec=service.IPAM: running[spec.name])
    monkeypatch.setattr(service, "stop", stop)
    monkeypatch.setattr(service, "start", start)
    monkeypatch.setattr(service, "_command", lambda argument: (calls.append(("copy",)) or ("NOMAD.exe", None)))
    for name in ("OpenSCManager", "OpenService", "ChangeServiceConfig", "ChangeServiceConfig2", "CloseServiceHandle"):
        monkeypatch.setattr(win32service, name, lambda *arguments: None)
    service.register(service.IPAM)
    assert calls == [("stop", service.IPAM.name, True), ("stop", watcher.name, True), ("copy",),
                     ("start", watcher.name)]  # The IPAM server itself is started by install()


def test_replacing_the_exe_waits_for_stopped_services_processes_then_ends_them(tmp_path, monkeypatch):
    from nomad.ipam import service
    # A service's process lingers after Windows says it stopped (the Flow Collector's often did); a NOMAD opened from
    # Program Files by someone signed in (session 1) is never ended
    sightings = iter([[(10, 0), (11, 0), (20, 1)], [(11, 0), (20, 1)]])
    monkeypatch.setattr(service, "exe_processes", lambda target: next(sightings, [(20, 1)]))
    monkeypatch.setattr(service.time, "sleep", lambda seconds: None)
    killed = []
    monkeypatch.setattr(service.subprocess, "run", lambda arguments, **options: killed.append(arguments))
    service.end_service_processes(tmp_path / "NOMAD.exe")
    assert killed == []  # They ended by themselves while it waited
    sightings = iter([[(11, 0), (20, 1)]] * 3)
    monkeypatch.setattr(service, "EXIT_WAIT_SECONDS", 0)
    service.end_service_processes(tmp_path / "NOMAD.exe")
    assert killed == [["taskkill", "/F", "/T", "/PID", "11"]]


def test_the_locked_exe_error_says_which_processes_hold_it():
    from nomad.ipam import service
    text = service._holders_text([(11, 0), (20, 1)])
    assert "service's process (11)" in text and "open (20)" in text and "Task Manager" in text
    assert "try again in a moment" in service._holders_text([])


def test_finding_the_processes_running_an_exe():
    pytest.importorskip("win32api")
    import os
    from nomad.ipam import service
    own = service._image_path(os.getpid())
    assert own
    assert os.getpid() in [pid for pid, _ in service.exe_processes(own)]
    assert service._session_id(os.getpid()) is not None


def test_a_client_that_never_finishes_its_handshake_doesnt_stop_the_others(tmp_path, monkeypatch):
    import socket
    from nomad.ipam import server as server_module
    monkeypatch.setattr(server_module, "HANDSHAKE_SECONDS", 2, raising=False)
    server, thread = start(tmp_path / "server")
    stuck = socket.create_connection(("127.0.0.1", server.port))  # Connects, then says nothing (asleep, a scan...)
    synced = []

    def sync():
        laptop = team_store(server, tmp_path, "alice")
        laptop.close()
        synced.append(True)
    try:
        worker = threading.Thread(target=sync, daemon=True)
        worker.start()
        worker.join(8)
        assert synced, "Another laptop couldn't sync while one connection sat in its TLS handshake"
    finally:
        stuck.close()
        stop(server, thread)
    assert not thread.is_alive()  # And it still stops
