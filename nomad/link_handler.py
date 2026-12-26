"""NOMAD as Windows' telnet app, so EVE-NG's console links (telnet://<eve-ip>:<port>) open as NOMAD tabs.

Taking over puts NOMAD's command under HKCU\\Software\\Classes\\telnet\\shell\\open\\command, where the EVE-NG
Windows Integration Pack put PuTTY's, keeping the one it replaces so giving back puts that back as it was. It also
gives NOMAD a ProgID (NOMAD.telnet, named NOMAD) and lists it as a telnet app (Software\\NOMAD\\Capabilities,
RegisteredApplications), as the integration pack does for PuTTY. Only the account's own part of the registry is
written: no administrator rights needed.

That isn't enough by itself: Windows goes by the telnet apps listed, not the command, and with more than one listed
and none chosen it asks which to use ("How do you want to open this?") at the next link. Windows doesn't let a
program make that choice (UrlAssociations\\telnet\\UserChoice is hashed), so the person makes it once: NOMAD and
Always in that picker, or TELNET set to NOMAD in Settings > Default apps (open_default_apps). status() says whether
Windows opens telnet links with NOMAD (asking Windows itself, AssocQueryString), so NOMAD can say when that's left.
The choice names the ProgID, not the program, so a new version pointing the ProgID at its own exe keeps it.
"""
import logging
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from .link_opener import install_opener
from .terminal.console_links import OPEN_URL_FLAG

try:
    import winreg
except ImportError:  # Not Windows
    winreg = None

log = logging.getLogger(__name__)

PROG_ID = "NOMAD.telnet"
APP_KEY = "NOMAD"  # Under base: NOMAD's own key, which also holds its Qt settings (as NOMAD\NOMAD)
PREVIOUS_VALUE = "TelnetLinksPrevious"  # Under base\NOMAD: the command taken over ("" = none of the account's own)


def our_command(frozen=None, executable=None, script=None, opener=None):
    """The command Windows runs for a telnet:// link: this NOMAD with --open-url and the link. A packaged NOMAD with
    its link opener (link_opener: it starts at once, where NOMAD's exe unpacks itself first) has the opener run, told
    which NOMAD to start when none is open."""
    frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    executable = executable or sys.executable
    if frozen and opener:
        return f'"{opener}" "{executable}" {OPEN_URL_FLAG} "%1"'
    if frozen:
        return f'"{executable}" {OPEN_URL_FLAG} "%1"'
    pythonw = Path(executable).with_name("pythonw.exe")  # No console window
    if pythonw.exists():
        executable = str(pythonw)
    script = script or os.path.abspath(sys.argv[0])
    return f'"{executable}" "{script}" {OPEN_URL_FLAG} "%1"'


def current_command():
    """our_command for this NOMAD, by way of the link opener when it's packaged with one (copied out first)."""
    frozen = getattr(sys, "frozen", False)
    return our_command(opener=install_opener() if frozen else None)


def is_ours(command):
    return bool(command) and OPEN_URL_FLAG in command


def program_of(command):
    """The program a command runs (its path), or ""."""
    command = (command or "").strip()
    if command.startswith('"'):
        return command[1:].split('"', 1)[0]
    return command.split(" ", 1)[0]


def is_picker(command):
    """Whether Windows would ask which app to use (its OpenWith picker) instead of running one."""
    return Path(program_of(command)).name.lower() == "openwith.exe"


def before_owner(status):
    """Who opened telnet:// links before NOMAD took them over, for showing."""
    return describe(status.previous) if status.previous else "the app you want"


def describe(command):
    """A short name for whoever a telnet command belongs to: "NOMAD", "PuTTY", "SecureCRT", "Windows' Telnet"..."""
    if not command:
        return "nothing"
    if is_ours(command):
        return "NOMAD"
    if "TelnetProtocolHandler" in command:
        return "Windows' Telnet"
    if is_picker(command):
        return "Windows' app picker"
    name = Path(program_of(command)).stem
    known = {"putty": "PuTTY", "securecrt": "SecureCRT", "kitty": "KiTTY", "mobaxterm": "MobaXterm",
             "windowsterminal": "Windows Terminal", "wt": "Windows Terminal"}
    return known.get(name.lower(), name or "another program")


@dataclass
class LinkStatus:
    taken: bool  # NOMAD's command is in place (Tools > Open Telnet Links in NOMAD is ticked)
    ours: bool  # Windows opens telnet:// links with NOMAD (taken, and chosen in Windows where it asks)
    command: str  # The command Windows runs for a telnet:// link
    owner: str  # Who that is, for showing
    overridden_by: str = ""  # A Default apps choice of another app, if there is one
    previous: str = ""  # What taking over replaced (while NOMAD has it)

    @property
    def needs_choosing(self):
        """NOMAD is set up, but Windows will ask which app to use (or use another) until NOMAD is picked there."""
        return self.taken and not self.ours


def windows_command():
    """The command Windows runs for a telnet:// link now (what a browser gets), or "" (Windows would ask)."""
    try:
        import ctypes
        from ctypes import wintypes
        size = wintypes.DWORD(2048)
        buffer = ctypes.create_unicode_buffer(size.value)
        result = ctypes.windll.shlwapi.AssocQueryStringW(ASSOCF_IS_PROTOCOL, ASSOCSTR_COMMAND, "telnet", "open",
                                                         buffer, ctypes.byref(size))
    except (AttributeError, OSError):
        return ""
    return buffer.value if result == 0 else ""


ASSOCF_IS_PROTOCOL = 0x1000
ASSOCSTR_COMMAND = 1


class TelnetLinks:
    """The account's telnet:// handling. base is where the keys are under HKEY_CURRENT_USER ("Software"; tests use
    a key of their own, and resolve in place of asking Windows what it runs)."""

    def __init__(self, base="Software", resolve=None):
        self.base = base
        self.resolve = resolve or (windows_command if base == "Software" else self.resolve_here)
        self.command_key = rf"{base}\Classes\telnet\shell\open\command"
        self.prog_key = rf"{base}\Classes\{PROG_ID}"
        self.app_key = rf"{base}\{APP_KEY}"
        self.capabilities_key = rf"{self.app_key}\Capabilities"
        self.registered_key = rf"{base}\RegisteredApplications"
        self.toasts_key = rf"{base}\Microsoft\Windows\CurrentVersion\ApplicationAssociationToasts"
        self.toast_value = f"{PROG_ID}_telnet"  # Written by a build that unlisted NOMAD: deleted now
        associations = rf"{base}\Microsoft\Windows\Shell\Associations\UrlAssociations\telnet"
        self.choice_key = rf"{associations}\UserChoice"
        self.latest_choice_key = rf"{associations}\UserChoiceLatest\ProgId"  # Where newer Windows 11 keeps it

    # ----------------------------------------------------------------- Reading

    @staticmethod
    def read(key, name="", root=None):
        if winreg is None:
            return None
        try:
            with winreg.OpenKey(root if root is not None else winreg.HKEY_CURRENT_USER, key) as handle:
                value, _ = winreg.QueryValueEx(handle, name)
                return value if isinstance(value, str) else None
        except OSError:
            return None

    def account_command(self):
        """The account's own telnet command, or None."""
        return self.read(self.command_key)

    def choice(self):
        """The ProgID chosen for telnet in Windows (the picker's Always, or Default apps), or ""."""
        return self.read(self.latest_choice_key, "ProgId") or self.read(self.choice_key, "ProgId") or ""

    def resolve_here(self):
        """For tests: what Windows would run, from the keys under base alone: the chosen ProgID's command, or the
        account's command if NOMAD is the only telnet app listed."""
        chosen = self.choice()
        if chosen:
            return self.read(rf"{self.base}\Classes\{chosen}\shell\open\command") or ""
        return self.account_command() or ""

    def status(self):
        own = self.account_command()
        taken = is_ours(own)
        command = self.resolve()
        chosen = self.choice()
        overridden = chosen if chosen and chosen != PROG_ID else ""
        previous = (self.read(self.app_key, PREVIOUS_VALUE) or "") if taken else ""
        return LinkStatus(taken, taken and is_ours(command), command, describe(command), overridden, previous)

    def listed(self):
        return self.read(self.registered_key, "NOMAD") is not None

    # ----------------------------------------------------------------- Writing

    @staticmethod
    def write(key, value, name=""):
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_WRITE) as handle:
            winreg.SetValueEx(handle, name, 0, winreg.REG_SZ, value)

    def take_over(self, command):
        """Make NOMAD (command, from our_command) open telnet:// links, keeping what it replaces. Windows may still
        ask once which app to use: see status().needs_choosing."""
        if winreg is None:
            raise OSError("Opening telnet:// links needs Windows.")
        own = self.account_command()
        if not is_ours(own):  # Taken over again (as by another copy of NOMAD): keep what was there first
            self.write(self.app_key, own or "", PREVIOUS_VALUE)
        telnet_key = rf"{self.base}\Classes\telnet"
        if self.read(telnet_key, "URL Protocol") is None:  # Marks it as a link scheme (the computer's has it too)
            self.write(telnet_key, "URL:Telnet Protocol")
            self.write(telnet_key, "", "URL Protocol")
        self.write(self.command_key, command)
        self.write_prog_id(command)
        self.list_app()
        log.info("NOMAD opens telnet:// links now (was: %s)", own or "the computer's default")

    def write_prog_id(self, command):
        """NOMAD.telnet, named NOMAD with NOMAD's icon in Windows' picker and Default apps (from source it would
        say Python otherwise)."""
        icon = f'"{program_of(command)}",0'
        self.write(self.prog_key, "URL:Telnet Protocol (NOMAD)")
        self.write(rf"{self.prog_key}\DefaultIcon", icon)
        self.write(rf"{self.prog_key}\Application", "NOMAD", "ApplicationName")
        self.write(rf"{self.prog_key}\Application", icon, "ApplicationIcon")
        self.write(rf"{self.prog_key}\Application", DESCRIPTION, "ApplicationDescription")
        self.write(rf"{self.prog_key}\shell\open", "NOMAD", "FriendlyAppName")
        self.write(rf"{self.prog_key}\shell\open\command", command)

    def list_app(self):
        """List NOMAD as a telnet app, so Windows' picker and Default apps offer it."""
        self.write(self.capabilities_key, "NOMAD", "ApplicationName")
        self.write(self.capabilities_key, DESCRIPTION, "ApplicationDescription")
        self.write(rf"{self.capabilities_key}\URLAssociations", PROG_ID, "telnet")
        self.write(self.registered_key, rf"{self.app_key}\Capabilities", "NOMAD")
        self.delete_value(self.toasts_key, self.toast_value)

    def unlist(self):
        self.delete_value(self.registered_key, "NOMAD")
        for key in (rf"{self.capabilities_key}\URLAssociations", self.capabilities_key):
            self.delete_key(key)
        self.delete_value(self.toasts_key, self.toast_value)

    def give_back(self):
        """Put back the telnet command NOMAD replaced, and take NOMAD off the list of telnet apps. A choice of NOMAD
        made in Windows stays (programs can't change it), naming a ProgID that's gone, so Windows asks again at the
        next link: status().owner then says so ("Windows' app picker")."""
        if winreg is None:
            return
        previous = self.read(self.app_key, PREVIOUS_VALUE)
        if is_ours(self.account_command()):
            if previous:
                self.write(self.command_key, previous)
            else:  # The account had none of its own: the computer's applies again
                self.delete_key(self.command_key)
                self.prune(rf"{self.base}\Classes\telnet\shell\open")
                self.prune(rf"{self.base}\Classes\telnet\shell")
        self.delete_value(self.app_key, PREVIOUS_VALUE)
        self.unlist()
        for key in (rf"{self.prog_key}\shell\open\command", rf"{self.prog_key}\shell\open", rf"{self.prog_key}\shell",
                    rf"{self.prog_key}\Application", rf"{self.prog_key}\DefaultIcon", self.prog_key):
            self.delete_key(key)
        log.info("telnet:// links go back to %s", describe(previous) if previous else "the computer's default")

    def tidy(self, command):
        """At start, while NOMAD has telnet:// links: listed and named NOMAD (a build of this unlisted it, which
        left Windows' picker without NOMAD in it). command: this NOMAD's. Returns whether anything changed."""
        if winreg is None or not is_ours(self.account_command()):
            return False
        changed = False
        if not self.listed():
            self.list_app()
            changed = True
        if self.read(rf"{self.prog_key}\Application", "ApplicationName") is None:
            self.write_prog_id(self.read(rf"{self.prog_key}\shell\open\command") or command)
            changed = True
        if changed:
            log.info("NOMAD is listed as a telnet app again, named NOMAD")
        return changed

    def keep_current(self, command):
        """While NOMAD has telnet:// links, point them at this NOMAD (command): a new version's exe has a new name.
        Returns whether anything changed."""
        if winreg is None:
            return False
        own = self.account_command()
        if not is_ours(own) or own == command:
            return False
        self.write(self.command_key, command)
        self.write_prog_id(command)
        log.info("telnet:// links now open %s", program_of(command))
        return True

    @staticmethod
    def delete_value(key, name):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as handle:
                winreg.DeleteValue(handle, name)
        except OSError:
            pass

    @staticmethod
    def delete_key(key):
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
        except OSError:
            pass

    @staticmethod
    def prune(key):
        """Delete a key if nothing's left in it."""
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as handle:
                subkeys, values, _ = winreg.QueryInfoKey(handle)
        except OSError:
            return
        if not subkeys and not values:
            TelnetLinks.delete_key(key)


DESCRIPTION = "Opens telnet:// links, such as EVE-NG's consoles, as NOMAD terminal tabs"
DEFAULT_APPS = "ms-settings:defaultapps?registeredAppUser=NOMAD"  # Settings > Default apps, on NOMAD's page


def open_default_apps():
    """Windows Settings > Default apps on NOMAD's page (where TELNET can be set to NOMAD), or Default apps if this
    Windows can't go to an app's page. Raises OSError if neither opens."""
    try:
        os.startfile(DEFAULT_APPS)
    except OSError:
        os.startfile("ms-settings:defaultapps")


def keep_links_current():
    """At start: a packaged NOMAD that has telnet:// links points them at itself, by way of its link opener (see tidy
    too). Never fails the start."""
    try:
        links = TelnetLinks()
        if not is_ours(links.account_command()):
            return
        command = current_command()
        links.tidy(command)
        if getattr(sys, "frozen", False):  # From source, the packaged exe keeps them, if it has them
            links.keep_current(command)
    except OSError as error:
        log.warning("Couldn't point telnet:// links at this NOMAD: %s", error)
