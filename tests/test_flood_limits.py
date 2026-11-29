"""Limits that keep someone on the network from locking people out or filling memory: the dashboard's sign-in locks
(an address, and a login guessed at from many addresses, which spares the addresses it signs in from), and the Syslog
Collector's senders and TCP connections."""
import socket
import time

import pytest

from nomad import syslog
from nomad.dashboard import accounts as accounts_module
from nomad.dashboard.accounts import AccountError, Accounts, UserFile
from nomad.syslog import SyslogReceiver, parse_message
from nomad.syslogs import collector


@pytest.fixture
def clock():
    return [1000.0]


@pytest.fixture
def accounts(tmp_path, clock):
    UserFile(tmp_path).add("alice", "correct horse")
    return Accounts(tmp_path, clock=lambda: clock[0])


def fail_from_many(accounts, name, count, first=1):
    for number in range(first, first + count):
        assert accounts.sign_in(name, "wrong", f"10.9.0.{number}") is None


def test_guessing_one_login_from_many_addresses_locks_it_for_new_addresses(accounts):
    fail_from_many(accounts, "alice", accounts_module.NAME_FAILURES - 1)
    assert accounts.sign_in("alice", "correct horse", "10.1.1.1")  # Not yet locked
    fail_from_many(accounts, "alice", accounts_module.NAME_FAILURES, first=20)
    with pytest.raises(AccountError, match="Too many"):
        accounts.sign_in("alice", "correct horse", "10.1.1.2")  # A new address


def test_a_locked_login_still_signs_in_from_an_address_it_used_before(accounts, clock):
    assert accounts.sign_in("alice", "correct horse", "10.1.1.1")
    fail_from_many(accounts, "alice", accounts_module.NAME_FAILURES)
    assert accounts.sign_in("alice", "correct horse", "10.1.1.1")  # The person's own PC
    with pytest.raises(AccountError):
        accounts.sign_in("alice", "correct horse", "10.1.1.2")  # The lock is still on for the rest
    clock[0] += accounts_module.LOCK_SECONDS + 1
    assert accounts.sign_in("alice", "correct horse", "10.1.1.2")


def test_known_addresses_last_a_while_and_survive_a_restart(tmp_path, accounts, clock):
    assert accounts.sign_in("alice", "correct horse", "10.1.1.1")
    again = Accounts(tmp_path, clock=lambda: clock[0])
    fail_from_many(again, "alice", accounts_module.NAME_FAILURES)
    assert again.sign_in("alice", "correct horse", "10.1.1.1")
    clock[0] += accounts_module.KNOWN_DAYS * 86400 + 1  # Not used from there for too long
    fail_from_many(again, "alice", accounts_module.NAME_FAILURES, first=50)
    with pytest.raises(AccountError):
        again.sign_in("alice", "correct horse", "10.1.1.1")


def test_failures_spread_out_over_time_dont_lock_a_login(accounts, clock):
    for round_number in range(3):
        fail_from_many(accounts, "alice", accounts_module.NAME_FAILURES - 1, first=round_number * 20 + 1)
        clock[0] += accounts_module.NAME_WINDOW + 1
    assert accounts.sign_in("alice", "correct horse", "10.1.1.9")


def test_one_address_is_still_locked_after_five_in_a_row(accounts, clock):
    for _ in range(accounts_module.MAX_FAILURES):
        assert accounts.sign_in("alice", "wrong", "10.0.0.9") is None
    with pytest.raises(AccountError):
        accounts.sign_in("alice", "correct horse", "10.0.0.9")
    assert accounts.sign_in("alice", "correct horse", "10.0.0.10")  # Only that address
    clock[0] += accounts_module.LOCK_SECONDS + 1
    assert accounts.sign_in("alice", "correct horse", "10.0.0.9")


def test_a_removed_login_forgets_its_addresses(tmp_path, accounts):
    assert accounts.sign_in("alice", "correct horse", "10.1.1.1")
    users = UserFile(tmp_path)
    users.remove("alice")
    users.add("alice", "a different one")
    time.sleep(0.01)  # So the file's time changes
    fail_from_many(accounts, "alice", accounts_module.NAME_FAILURES)
    with pytest.raises(AccountError):
        accounts.sign_in("alice", "a different one", "10.1.1.1")


def test_failure_counts_are_pruned(accounts, clock, monkeypatch):
    monkeypatch.setattr(accounts_module, "MAX_FAILURE_ENTRIES", 100)
    for number in range(300):
        accounts.sign_in(f"nobody{number}", "wrong", f"10.{number // 250}.{number % 250}.1")
        clock[0] += 1
    assert len(accounts.failures) <= 100
    assert accounts.sign_in("alice", "correct horse", "10.1.1.1")


def test_the_collector_counts_only_so_many_senders(tmp_path, monkeypatch):
    monkeypatch.setattr(collector, "MAX_SENDERS", 3)
    clock = [0.0]
    receiving = collector.SyslogCollector(tmp_path / "syslog.db", 0, clock=lambda: clock[0])
    for source in ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.1", "10.0.0.4", "10.0.0.5"]:
        clock[0] += 1
        receiving.on_message(parse_message("<14>sw app: hi", source))
    status = receiving.status()
    assert sorted(status["senders"]) == ["10.0.0.1", "10.0.0.4", "10.0.0.5"]  # 10.0.0.1 was heard again
    assert status["senders"]["10.0.0.1"]["messages"] == 2
    assert status["senders_dropped"] == 2
    assert status["received"] == 6 and len(receiving.queue) == 6  # Every message is still kept


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, \
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        udp.bind(("127.0.0.1", 0))
        port = udp.getsockname()[1]
        tcp.bind(("127.0.0.1", port))
        return port


def closed_by_server(sock, seconds):
    sock.settimeout(seconds)
    try:
        return sock.recv(1) == b""
    except ConnectionResetError:
        return True
    except socket.timeout:
        return False


def test_syslog_tcp_connections_are_limited_and_idle_ones_closed(monkeypatch):
    monkeypatch.setattr(syslog, "MAX_TCP_CONNECTIONS", 1)
    monkeypatch.setattr(syslog, "TCP_IDLE_SECONDS", 1.0)
    received = []
    port = free_port()
    receiver = SyslogReceiver(received.append, "127.0.0.1", port, tcp=True)
    receiver.start()
    try:
        first = socket.create_connection(("127.0.0.1", port))
        first.sendall(b"<14>one\n")
        deadline = time.monotonic() + 3
        while not received and time.monotonic() < deadline:
            time.sleep(0.05)
        with socket.create_connection(("127.0.0.1", port)) as second:
            assert closed_by_server(second, 3)  # One open already
        assert receiver.tcp_refused == 1
        assert closed_by_server(first, 4)  # Sent nothing for a second
        first.close()
        deadline = time.monotonic() + 3
        while receiver.tcp_open and time.monotonic() < deadline:
            time.sleep(0.05)
        assert receiver.tcp_open == 0
        with socket.create_connection(("127.0.0.1", port)) as third:  # Room again
            third.sendall(b"<14>three\n")
            deadline = time.monotonic() + 3
            while len(received) < 2 and time.monotonic() < deadline:
                time.sleep(0.05)
    finally:
        receiver.stop()
    assert [message.message for message in received] == ["one", "three"]
