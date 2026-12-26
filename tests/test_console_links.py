"""telnet:// links opened in NOMAD (EVE-NG consoles): reading the link strictly, the command line a browser starts
NOMAD with, the tab named from the prompt, handing the link to the open copy, and NOMAD as Windows' telnet app."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import subprocess  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import uuid  # noqa: E402

import pytest  # noqa: E402
from PyQt5.QtCore import pyqtSignal  # noqa: E402
from PyQt5.QtWidgets import QApplication, QComboBox, QMainWindow, QStackedWidget  # noqa: E402

from nomad import link_handler, link_opener  # noqa: E402
from nomad.link_handler import (TelnetLinks, before_owner, describe, is_ours, is_picker, our_command,  # noqa: E402
                                program_of)
from nomad.snapshot import NetworkSnapshot  # noqa: E402
from nomad.system import ELEVATED_FOR_FLAG, RESTARTED_FLAG  # noqa: E402
from nomad.terminal.commands import CommandStore  # noqa: E402
from nomad.terminal.console_links import (OPEN_URL_FLAG, link_argument, link_only_arguments, link_text,  # noqa: E402
                                          parse_console_link, prompt_name)
from nomad.terminal.highlight import HighlightStore  # noqa: E402
from nomad.terminal.login_commands import LOGIN_NONE  # noqa: E402
from nomad.terminal.sessions import TELNET, SessionStore  # noqa: E402
from nomad.ui.single_instance import InstanceServer, find_running_copy, send_link, server_name  # noqa: E402
from nomad.ui.terminal_tab import TerminalTab  # noqa: E402
from nomad.ui.terminal_view import CONNECTED, DISCONNECTED, SessionView  # noqa: E402

PUTTY = '"C:\\Program Files\\EVE-NG\\putty.exe" %1'


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


# ----------------------------------------------------------------- The link

@pytest.mark.parametrize("text, expected", [
    ("telnet://10.18.0.10:32769", ("10.18.0.10", 32769)),
    ("telnet://10.18.0.10:32769/", ("10.18.0.10", 32769)),  # Some browsers add the slash
    ("TELNET://eve.lab.local:32770", ("eve.lab.local", 32770)),
    ("telnet://10.18.0.10", ("10.18.0.10", 23)),
    ("telnet://[fd00::10]:32769", ("fd00::10", 32769)),
    ("telnet://admin@10.18.0.10:32769", ("10.18.0.10", 32769)),  # A user in the link isn't used, nor kept
])
def test_links_read(text, expected):
    assert parse_console_link(text) == expected


@pytest.mark.parametrize("text", [
    "", "ssh://10.0.0.1:22", "telnet://", "telnet://10.0.0.1:99999", "telnet://10.0.0.1:port",
    "telnet://bad_host!:23", 'telnet://10.0.0.1:23" --map-watcher "', "telnet://10.0.0.1:23\n--ipam-service",
    "telnet://" + "a" * 400, "C:\\Windows\\System32\\calc.exe", "file:///C:/evil.bat",
])
def test_anything_else_is_refused(text):
    with pytest.raises(ValueError):
        parse_console_link(text)


def test_link_text_round_trips():
    for host, port in (("10.18.0.10", 32769), ("fd00::10", 32770), ("eve", 23)):
        assert parse_console_link(link_text(host, port)) == (host, port)


def test_only_the_link_counts_on_the_command_line():
    """A web page writes the link: anything slipped in that Windows took as more arguments never counts."""
    argv = ["nomad.exe", "--map-watcher", OPEN_URL_FLAG, "telnet://10.0.0.1:32769", "--ipam-service"]
    assert link_only_arguments(argv) == ["nomad.exe", OPEN_URL_FLAG, "telnet://10.0.0.1:32769"]
    # The flags one copy passes the next (restarting as administrator) are kept
    argv = ["nomad.exe", OPEN_URL_FLAG, "telnet://10.0.0.1:32769", RESTARTED_FLAG, ELEVATED_FOR_FLAG + "me"]
    assert link_only_arguments(argv) == ["nomad.exe", RESTARTED_FLAG, ELEVATED_FOR_FLAG + "me", OPEN_URL_FLAG,
                                         "telnet://10.0.0.1:32769"]
    assert link_only_arguments(["nomad.exe", "--dashboard", OPEN_URL_FLAG]) == ["nomad.exe"]
    assert link_only_arguments(["nomad.exe", "--map-watcher"]) == ["nomad.exe", "--map-watcher"]  # No link: as is
    assert link_argument(["nomad.exe", OPEN_URL_FLAG, "telnet://x:1"]) == "telnet://x:1"
    assert link_argument(["nomad.exe", OPEN_URL_FLAG]) is None
    assert link_argument(["nomad.exe"]) is None


@pytest.mark.parametrize("line, name", [
    ("R5#", "R5"), ("R5>", "R5"), ("R5(config-if)#", "R5"), ("Router>", "Router"), ("SW1.lab.local#", "SW1.lab.local"),
    ("admin@PA-VM> ", "PA-VM"), ("user@srx> ", "srx"), ("root@host:~#", "host"), ("[root@srv ~]# ", "srv"),
    ("rommon 1 >", ""), ("Password:", ""), ("Username: ", ""), ("##########", ""), ("--More--", ""),
])
def test_prompt_names(line, name):
    assert prompt_name(line) == name


def test_tab_named_from_the_prompt_once(app):
    view = SessionView(_session())
    named = []
    view.state_changed.connect(named.append)
    view.name_from_prompt = True
    view.on_data(b"Building configuration...\r\n")
    assert view.title == "10.18.0.10:32769"
    view.on_data(b"\r\nR5#")
    assert view.title == "R5" and named == [view] and not view.name_from_prompt
    view.on_data(b"\r\nR5(config)#hostname R6\r\nR6(config)#")
    assert view.title == "R5"  # Once: a later prompt doesn't rename it
    view.deleteLater()


def _session():
    from nomad.terminal.sessions import parse_quick_connect
    session = parse_quick_connect("telnet://10.18.0.10:32769", TELNET)
    session.name = "10.18.0.10:32769"
    return session


# ----------------------------------------------------------------- Handing the link to the open copy

def test_a_second_copy_hands_the_link_over(app):
    name = f"NOMAD-test-{uuid.uuid4().hex}"
    server = InstanceServer("2.25.0", False)
    shown, received = [], []
    server.show_requested.connect(lambda: shown.append(True))
    server.link_received.connect(lambda: received.append(True))
    assert server.listen(name)
    try:
        def client():
            running, socket = find_running_copy(name)
            send_link(socket, "telnet://10.18.0.10:32769")
            socket.deleteLater()

        thread = threading.Thread(target=client)
        thread.start()
        while thread.is_alive():
            app.processEvents()
            thread.join(0.01)
        for _ in range(20):
            app.processEvents()
        assert received and shown
        assert server.take_links() == ["telnet://10.18.0.10:32769"]
        assert server.take_links() == []
    finally:
        server.close()
        server.deleteLater()


def test_links_wait_until_taken():
    """A copy still building its window keeps the links handed to it (and the one it was started for)."""
    server = InstanceServer("2.25.0", False)
    server.add_link("telnet://a:1")
    server.add_link("telnet://b:2")
    assert server.take_links() == ["telnet://a:1", "telnet://b:2"]
    server.deleteLater()


# ----------------------------------------------------------------- The Terminal page

class Window(QMainWindow):
    snapshot_changed = pyqtSignal(object)
    adapter_changed = pyqtSignal(object)
    focus_mode = False

    def __init__(self):
        super().__init__()
        self.snapshot = NetworkSnapshot()
        self.navigator = QStackedWidget()
        self.setCentralWidget(self.navigator)
        self.adapter_combo = QComboBox(self)

    def current_adapter(self):
        return None

    def clear_busy(self, key):
        pass


@pytest.fixture
def page(app, tmp_path, monkeypatch):
    connected = []

    def connect(view):
        connected.append(view)
        view.set_state(CONNECTED, "connected")

    monkeypatch.setattr(SessionView, "connect_session", connect)
    window = Window()
    page = TerminalTab(window, SessionStore(str(tmp_path / "sessions.json")),
                       HighlightStore(str(tmp_path / "highlights.json")), CommandStore(str(tmp_path / "commands.json")))
    window.navigator.addWidget(page)
    page.connected = connected
    yield page
    page.shutdown()
    window.deleteLater()
    app.processEvents()


def test_a_console_link_opens_a_tab_without_login_commands(page):
    view = page.open_console_link("10.18.0.10", 32769)
    assert page.tabs.views() == [view]
    assert view.session.protocol == TELNET and (view.session.host, view.session.port) == ("10.18.0.10", 32769)
    assert view.session.login_commands_mode == LOGIN_NONE
    assert view.title == "10.18.0.10:32769" and view.name_from_prompt
    assert page.connected == [view]


def test_a_console_already_open_is_shown_not_opened_again(page):
    first = page.open_console_link("10.18.0.10", 32769)
    other = page.open_console_link("10.18.0.10", 32770)
    assert page.open_console_link("10.18.0.10", 32769) is first
    assert page.tabs.views() == [first, other]
    assert page.tabs.currentWidget() is first
    assert page.connected == [first, other]
    first.set_state(DISCONNECTED)  # Dropped (or disconnected): clicking the node reconnects it
    assert page.open_console_link("10.18.0.10", 32769) is first
    assert page.connected == [first, other, first]


# ----------------------------------------------------------------- NOMAD as Windows' telnet app

def test_commands():
    assert our_command(frozen=True, executable="C:\\Apps\\NOMAD-2.25.0.exe") == \
        f'"C:\\Apps\\NOMAD-2.25.0.exe" {OPEN_URL_FLAG} "%1"'
    source = our_command(frozen=False, executable="C:\\nowhere\\python.exe", script="C:\\src\\main.py")
    assert source == f'"C:\\nowhere\\python.exe" "C:\\src\\main.py" {OPEN_URL_FLAG} "%1"'
    assert is_ours(source) and not is_ours(PUTTY) and not is_ours(None)
    assert program_of(PUTTY) == "C:\\Program Files\\EVE-NG\\putty.exe"
    assert describe(PUTTY) == "PuTTY"
    assert describe('"C:\\Program Files\\VanDyke Software\\SecureCRT\\SecureCRT.exe" /T %1') == "SecureCRT"
    assert describe('"C:\\Windows\\System32\\rundll32.exe" "C:\\Windows\\System32\\url.dll",TelnetProtocolHandler '
                    '%l') == "Windows' Telnet"
    assert describe(source) == "NOMAD" and describe("") == "nothing"
    assert describe('C:\\WINDOWS\\system32\\OpenWith.exe "%1"') == "Windows' app picker"


def test_a_packaged_nomad_has_its_link_opener_run():
    """The opener starts at once, where NOMAD's exe unpacks itself first: it's told which NOMAD to start."""
    command = our_command(frozen=True, executable="C:\\Apps\\NOMAD-2.25.1.exe",
                          opener="C:\\Users\\me\\AppData\\Local\\NOMAD\\nomad-link.exe")
    assert command == (f'"C:\\Users\\me\\AppData\\Local\\NOMAD\\nomad-link.exe" "C:\\Apps\\NOMAD-2.25.1.exe" '
                       f'{OPEN_URL_FLAG} "%1"')
    assert is_ours(command) and describe(command) == "NOMAD"
    assert program_of(command).endswith("nomad-link.exe")  # Its icon is NOMAD's
    # From source there's no opener to run
    source = our_command(frozen=False, executable="C:\\nowhere\\python.exe", script="C:\\src\\main.py",
                         opener="C:\\x\\nomad-link.exe")
    assert "nomad-link" not in source


def test_the_opener_is_copied_out_only_when_it_changed(tmp_path):
    bundled = tmp_path / "bundle" / link_opener.OPENER_NAME
    bundled.parent.mkdir()
    bundled.write_bytes(b"opener 1")
    folder = tmp_path / "local"
    folder.mkdir()
    target = link_opener.install_opener(bundled, folder)
    assert target == folder / link_opener.OPENER_NAME and target.read_bytes() == b"opener 1"
    before = target.stat().st_mtime_ns
    time.sleep(0.02)
    assert link_opener.install_opener(bundled, folder) == target and target.stat().st_mtime_ns == before
    bundled.write_bytes(b"opener 2")  # A new version's
    assert link_opener.install_opener(bundled, folder).read_bytes() == b"opener 2"
    assert not (folder / (link_opener.OPENER_NAME + ".new")).exists()
    assert link_opener.install_opener(None, folder) is None  # From source: none bundled


@pytest.fixture(scope="module")
def opener(tmp_path_factory):
    """The real link opener, compiled (needs .NET Framework's C# compiler, as build.ps1 does)."""
    if link_opener.find_compiler() is None:
        pytest.skip("No C# compiler")
    path = tmp_path_factory.mktemp("opener") / link_opener.OPENER_NAME
    link_opener.compile_opener(path)
    return path


@pytest.fixture
def account(monkeypatch):
    """An account name of the tests' own, so the opener and the server meet on a pipe no real NOMAD uses. Its odd
    characters must be made _ the same way on both sides."""
    monkeypatch.setenv("USERDOMAIN", "TEST LAB")
    monkeypatch.setenv("USERNAME", f"t\u00e9st {uuid.uuid4().hex[:12]}")
    return server_name()


def run_opener(app, opener, *arguments):
    process = subprocess.Popen([str(opener), *arguments])
    deadline = time.monotonic() + 20
    while process.poll() is None and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.005)
    for _ in range(20):
        app.processEvents()
    assert process.poll() is not None, "the opener didn't finish"
    return process.returncode


def test_the_opener_hands_the_link_to_the_open_nomad(app, opener, account, tmp_path):
    server = InstanceServer("2.25.0", False)
    shown = []
    server.show_requested.connect(lambda: shown.append(True))
    assert server.listen(account)
    nomad = tmp_path / "never-started.cmd"  # Not run: NOMAD is open
    try:
        assert run_opener(app, opener, str(nomad), OPEN_URL_FLAG, "telnet://10.18.0.10:32769") == 0
        assert server.take_links() == ["telnet://10.18.0.10:32769"] and shown
    finally:
        server.close()
        server.deleteLater()


def fake_nomad(tmp_path):
    """A stand-in for NOMAD's exe that writes down what it was started with."""
    said = tmp_path / "started with.txt"
    nomad = tmp_path / "NOMAD-test.cmd"
    nomad.write_text(f'@echo %*> "{said}"\r\n', encoding="ascii")
    return nomad, said


def wait_for(path):
    deadline = time.monotonic() + 10
    while not path.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    time.sleep(0.1)
    return path.read_text(encoding="ascii", errors="replace").strip()


def test_the_opener_starts_nomad_when_none_is_open(app, opener, account, tmp_path):
    nomad, said = fake_nomad(tmp_path)
    assert run_opener(app, opener, str(nomad), OPEN_URL_FLAG, "telnet://10.18.0.10:32769") == 0
    assert wait_for(said) == f'{OPEN_URL_FLAG} "telnet://10.18.0.10:32769"'


def test_an_odd_link_goes_to_a_new_nomad_not_down_the_pipe(app, opener, account, tmp_path):
    """Spaces (or line breaks) can't be put on the pipe as one line: NOMAD gets it whole, and says what's wrong."""
    server = InstanceServer("2.25.0", False)
    assert server.listen(account)
    nomad, said = fake_nomad(tmp_path)
    try:
        assert run_opener(app, opener, str(nomad), OPEN_URL_FLAG, "telnet://10.0.0.1:23 --map-watcher") == 0
        assert wait_for(said) == f'{OPEN_URL_FLAG} "telnet://10.0.0.1:23 --map-watcher"'
        assert server.take_links() == []
    finally:
        server.close()
        server.deleteLater()


@pytest.fixture
def links():
    """TelnetLinks on a key of its own under HKEY_CURRENT_USER, deleted afterwards."""
    winreg = pytest.importorskip("winreg")
    base = rf"Software\NOMAD-tests-{uuid.uuid4().hex}"
    yield TelnetLinks(base)

    def delete(key):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as handle:
                children = []
                index = 0
                while True:
                    try:
                        children.append(winreg.EnumKey(handle, index))
                    except OSError:
                        break
                    index += 1
            for child in children:
                delete(rf"{key}\{child}")
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
        except OSError:
            pass
    delete(base)


def test_take_over_from_putty_and_give_back(links):
    links.write(links.command_key, PUTTY)
    status = links.status()
    assert not status.taken and not status.ours and status.owner == "PuTTY"
    ours = our_command(frozen=True, executable="C:\\Apps\\NOMAD-2.25.0.exe")
    links.take_over(ours)
    status = links.status()
    assert status.taken and status.ours and status.command == ours and status.previous == PUTTY
    assert links.read(rf"{links.prog_key}\shell\open\command") == ours
    # Listed, and named NOMAD (from source Windows would say Python), so Windows' picker and Default apps offer it
    assert links.listed()
    assert links.read(rf"{links.capabilities_key}\URLAssociations", "telnet") == link_handler.PROG_ID
    assert links.read(rf"{links.prog_key}\Application", "ApplicationName") == "NOMAD"
    assert links.read(rf"{links.prog_key}\shell\open", "FriendlyAppName") == "NOMAD"
    links.take_over(ours)  # Again (another copy): PuTTY is still what's given back
    assert links.status().previous == PUTTY
    links.give_back()
    status = links.status()
    assert not status.taken and links.account_command() == PUTTY
    assert not links.listed()
    assert links.read(rf"{links.prog_key}\shell\open\command") is None
    assert links.read(rf"{links.prog_key}\Application", "ApplicationName") is None
    assert links.read(links.app_key, link_handler.PREVIOUS_VALUE) is None


def test_windows_asking_which_app_is_noticed(links):
    """With other telnet apps listed and none chosen, Windows asks (or picks another) whatever the command says:
    taken, but not ours until NOMAD is picked there."""
    asks = TelnetLinks(links.base, resolve=lambda: "")
    asks.take_over(our_command(frozen=True, executable="C:\\Apps\\NOMAD.exe"))
    status = asks.status()
    assert status.taken and not status.ours and status.needs_choosing
    putty = TelnetLinks(links.base, resolve=lambda: PUTTY)  # As AssocQueryString answered on the user's PC
    assert putty.status().needs_choosing and putty.status().owner == "PuTTY"


def test_picking_nomad_in_windows_counts(links):
    ours = our_command(frozen=True, executable="C:\\Apps\\NOMAD.exe")
    links.take_over(ours)
    links.write(links.choice_key, "Putty.telnet", "ProgId")
    links.write(rf"{links.base}\Classes\Putty.telnet\shell\open\command", PUTTY)
    status = links.status()
    assert status.needs_choosing and status.overridden_by == "Putty.telnet" and status.owner == "PuTTY"
    links.write(links.choice_key, link_handler.PROG_ID, "ProgId")  # Picked: NOMAD and Always
    status = links.status()
    assert status.ours and not status.needs_choosing and not status.overridden_by
    # A new version keeps the choice: it names the ProgID, whose command the new exe takes
    new = our_command(frozen=True, executable="C:\\Apps\\NOMAD-2.26.0.exe")
    assert links.keep_current(new)
    assert links.status().ours and links.status().command == new


def test_newer_windows_keeps_the_choice_in_user_choice_latest(links):
    """Windows 11 (as on the user's PC) keeps the choice in UserChoiceLatest (its ProgId key), not UserChoice."""
    links.take_over(our_command(frozen=True, executable="C:\\Apps\\NOMAD.exe"))
    links.write(links.choice_key, "Putty.telnet", "ProgId")  # An older choice, left behind
    links.write(links.latest_choice_key, link_handler.PROG_ID, "ProgId")
    status = links.status()
    assert links.choice() == link_handler.PROG_ID and status.ours and not status.overridden_by
    links.write(links.latest_choice_key, "Putty.telnet", "ProgId")
    assert links.status().overridden_by == "Putty.telnet"


def test_giving_back_after_nomad_was_picked_leaves_windows_asking(links):
    """Programs can't undo a choice made in Windows: it names NOMAD's ProgID, which is gone, so Windows asks."""
    links.write(links.command_key, PUTTY)
    links.take_over(our_command(frozen=True, executable="C:\\Apps\\NOMAD.exe"))
    links.write(links.latest_choice_key, link_handler.PROG_ID, "ProgId")
    picker = 'C:\\WINDOWS\\system32\\OpenWith.exe "%1"'
    asking = TelnetLinks(links.base, resolve=lambda: picker)
    before = asking.status()
    asking.give_back()
    after = asking.status()
    assert not after.taken and is_picker(after.command) and after.owner == "Windows' app picker"
    assert before_owner(before) == "PuTTY"


def test_an_unlisted_nomad_is_listed_again_at_start(links):
    """A build of this took NOMAD off the list, which left Windows' picker without it."""
    ours = our_command(frozen=False, executable="C:\\nowhere\\python.exe", script="C:\\src\\main.py")
    assert not links.tidy(ours)  # Not NOMAD's: left alone
    links.take_over(ours)
    links.unlist()
    links.delete_key(rf"{links.prog_key}\Application")
    with winreg_key(links.toasts_key) as (winreg, handle):
        winreg.SetValueEx(handle, links.toast_value, 0, winreg.REG_DWORD, 0)
    assert links.tidy(ours)
    assert links.listed() and links.read(rf"{links.prog_key}\Application", "ApplicationName") == "NOMAD"
    assert links.read(links.toasts_key, links.toast_value) is None and not toast(links)
    assert not links.tidy(ours)


def winreg_key(key):
    import contextlib
    import winreg

    @contextlib.contextmanager
    def opened():
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_ALL_ACCESS) as handle:
            yield winreg, handle
    return opened()


def toast(links):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, links.toasts_key) as handle:
            winreg.QueryValueEx(handle, links.toast_value)
            return True
    except OSError:
        return False


def test_give_back_with_nothing_before_leaves_the_computers_own(links):
    links.take_over(our_command(frozen=True, executable="C:\\Apps\\NOMAD.exe"))
    assert links.status().ours
    links.give_back()
    assert links.account_command() is None


def test_a_new_version_points_the_links_at_itself(links):
    old = our_command(frozen=True, executable="C:\\Apps\\NOMAD-2.25.0.exe")
    new = our_command(frozen=True, executable="C:\\Apps\\NOMAD-2.26.0.exe")
    assert not links.keep_current(new)  # Not NOMAD's: left alone
    links.write(links.command_key, PUTTY)
    assert not links.keep_current(new) and links.account_command() == PUTTY
    links.take_over(old)
    assert links.keep_current(new)
    assert links.account_command() == new and links.read(rf"{links.prog_key}\shell\open\command") == new
    assert links.read(rf"{links.prog_key}\Application", "ApplicationIcon") == '"C:\\Apps\\NOMAD-2.26.0.exe",0'
    assert not links.keep_current(new)
    links.give_back()
    assert links.account_command() == PUTTY
