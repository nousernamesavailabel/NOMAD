"""telnet:// links opened in NOMAD, such as EVE-NG's consoles: clicking a node in EVE-NG's web page (with Native
console picked) opens telnet://<eve-ip>:<port>, and with NOMAD set as Windows' telnet app (see nomad.link_handler)
the browser starts NOMAD with --open-url and the link. That copy hands the link to the NOMAD already open, which
opens it as a tab.

The link comes from a web page, so it is read strictly: only telnet, a host and a port, nothing else on the command
line counting while it's there. The tab is named from the device's prompt once one shows (EVE-NG's link only has the
address and port).
"""
import ipaddress
import re
from urllib.parse import unquote, urlsplit

from ..system import RELAUNCH_FLAGS

OPEN_URL_FLAG = "--open-url"
MAX_LINK = 300  # Characters: far more than any telnet://host:port
HOST_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*\.?")

# A device prompt's name: "R5#", "R5(config-if)#", "Router>" ...
CISCO_PROMPT = re.compile(r"(?P<name>[A-Za-z0-9][\w.\-]{0,62})(?:\([^)\s]*\))?[#>]")
# ... or with a user in front: "admin@PA-VM>", "user@srx> ", "root@host:~#", "[root@srv ~]#"
USER_PROMPT = re.compile(r"\[?[^@\s\[\]]+@(?P<name>[A-Za-z0-9][\w.\-]{0,62})(?:[:\s\]][^\r\n]{0,60})?[#>$%]")


def parse_console_link(text):
    """(host, port) from a telnet:// link. Raises ValueError, with a message for the user, for anything else."""
    text = (text or "").strip()
    if not text or len(text) > MAX_LINK or any(ord(char) < 33 or ord(char) > 126 for char in text):
        raise ValueError("The link isn't a telnet:// link NOMAD can open.")
    parts = urlsplit(text)
    if parts.scheme.lower() != "telnet":
        raise ValueError(f"NOMAD only opens telnet:// links, not {parts.scheme or 'this'} ones.")
    try:
        port = parts.port or 23
    except ValueError:
        raise ValueError("The link's port isn't a number from 1 to 65535.") from None
    host = unquote(parts.hostname or "")
    if not host:
        raise ValueError("The link has no address to connect to.")
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        if not HOST_NAME.fullmatch(host) or len(host) > 253:
            raise ValueError(f"'{host}' isn't an address or host name.") from None
    if not 1 <= port <= 65535:
        raise ValueError("The link's port isn't a number from 1 to 65535.")
    return host, port


def link_text(host, port):
    """The telnet:// link for host and port, as one copy of NOMAD passes it to another."""
    shown = f"[{host}]" if ":" in host else host
    return f"telnet://{shown}:{port}"


def link_argument(arguments):
    """The link given with --open-url, or None (no --open-url, or nothing after it)."""
    arguments = list(arguments)
    if OPEN_URL_FLAG not in arguments:
        return None
    index = arguments.index(OPEN_URL_FLAG)
    return arguments[index + 1] if index + 1 < len(arguments) else None


def link_only_arguments(arguments):
    """The command line to go on with when it has --open-url: the program, the flags one copy of NOMAD passes the
    next (as when it restarts itself as administrator) and the link, and nothing else. A web page writes the link, so
    something slipped into it that Windows took as more arguments (such as --map-watcher) never counts."""
    arguments = list(arguments)
    if OPEN_URL_FLAG not in arguments:
        return arguments
    link = link_argument(arguments)
    kept = [argument for argument in arguments[1:] if argument.startswith(RELAUNCH_FLAGS) and argument != link]
    return arguments[:1] + kept + ([OPEN_URL_FLAG, link] if link is not None else [])


def prompt_name(text):
    """The device's name from its prompt ("R5" from "R5(config)#", "PA-VM" from "admin@PA-VM>"), or ""."""
    text = (text or "").strip()
    for pattern in (USER_PROMPT, CISCO_PROMPT):
        match = pattern.fullmatch(text)
        if match:
            return match.group("name")
    return ""
