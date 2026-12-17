"""Login commands: what NOMAD types into a terminal session by itself after every connection (and reconnection),
such as terminal monitor or terminal length 0.

Every session uses the default list (kept with the saved sessions), its own list, or none. Nothing is sent until the
device shows a prompt, so on Telnet or a console the commands wait until the person has logged in (they're never
typed into a Username: or Password: prompt), and each command after the first waits for the prompt to come back."""
import re

LOGIN_DEFAULT, LOGIN_OWN, LOGIN_NONE = "default", "own", "none"
LOGIN_MODES = (LOGIN_DEFAULT, LOGIN_OWN, LOGIN_NONE)

# A prompt waiting for a command: "sw1#", "sw1>", "sw1(config)#", "admin@PA-VM> ", "user@host:~$ ", "[root@srv ~]# ",
# "rommon 1 >". It starts like a name (not like a banner line of #, *, = or <<<), is short, and ends in # > $ or %.
# Username: and Password: end in a colon, so they never match.
PROMPT = re.compile(r"[\w\[(~][^\r\n]{0,99}[#>$%]")
MAX_LINE = 1000  # Characters in one command


def command_lines(text):
    """The commands in a block of text: one per line, blank lines left out."""
    return [line.strip()[:MAX_LINE] for line in (text or "").splitlines() if line.strip()]


def commands_for(session, default_text):
    """The commands to send after this session connects."""
    mode = getattr(session, "login_commands_mode", LOGIN_DEFAULT)
    if mode == LOGIN_NONE:
        return []
    if mode == LOGIN_OWN:
        return command_lines(getattr(session, "login_commands", ""))
    return command_lines(default_text)


def looks_like_prompt(line, cursor_column):
    """Whether a terminal line is a prompt waiting for a command: it looks like one, and the cursor is just after it
    (nothing typed there yet)."""
    text = line.rstrip()
    return bool(text) and cursor_column >= len(text) and bool(PROMPT.fullmatch(text.strip()))

