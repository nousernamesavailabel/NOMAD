"""NOMAD's telnet link opener (link_opener.cs): a small program Windows runs for telnet:// links in place of the
packaged NOMAD. The packaged NOMAD is one file that unpacks itself before it runs, which takes seconds, so a click on
an EVE-NG console waited that long just to hand the link to the NOMAD already open. The opener starts at once and
hands it over itself, or starts NOMAD when none is open.

build.ps1 compiles it (python -m nomad.link_opener <exe> [icon]) with the C# compiler that .NET Framework puts on
every Windows, and bundles it. A packaged NOMAD with telnet links copies it out to %LOCALAPPDATA%\\NOMAD and points
the links at it (link_handler.current_command). From source, or a build without it, links run NOMAD itself.
"""
import logging
import os
import subprocess
import sys
from pathlib import Path

from .system import log_dir, replace_file

log = logging.getLogger(__name__)

SOURCE = Path(__file__).with_name("link_opener.cs")
OPENER_NAME = "nomad-link.exe"
COMPILE_SECONDS = 120


def find_compiler():
    """.NET Framework's C# compiler (csc.exe), or None."""
    windows = Path(os.environ.get("WINDIR", r"C:\Windows"))
    for framework in ("Framework64", "Framework"):
        compiler = windows / "Microsoft.NET" / framework / "v4.0.30319" / "csc.exe"
        if compiler.is_file():
            return compiler
    return None


def compile_opener(output, icon=None):
    """Compile the opener to output (with icon, an .ico, if given). Raises RuntimeError if it can't be."""
    compiler = find_compiler()
    if compiler is None:
        raise RuntimeError("Couldn't find .NET Framework's C# compiler (csc.exe)")
    command = [str(compiler), "/nologo", "/target:winexe", "/optimize+", f"/out:{output}"]
    if icon:
        command.append(f"/win32icon:{icon}")
    command.append(str(SOURCE))
    result = subprocess.run(command, capture_output=True, text=True, timeout=COMPILE_SECONDS,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode != 0:
        raise RuntimeError(f"The C# compiler failed:\n{result.stdout}{result.stderr}")


def bundled_opener():
    """The opener packed into this NOMAD, or None (from source, or a build without it)."""
    if not getattr(sys, "frozen", False):
        return None
    opener = Path(getattr(sys, "_MEIPASS", "")) / OPENER_NAME
    return opener if opener.is_file() else None


def install_opener(source=None, folder=None):
    """Copy the bundled opener (source) to folder (%LOCALAPPDATA%\\NOMAD), where it outlives this run's unpacked
    files, unless the same one is there already. Returns its path, or None when there's none to use."""
    source = source or bundled_opener()
    if source is None:
        return None
    target = Path(folder or log_dir()) / OPENER_NAME
    try:
        data = Path(source).read_bytes()
        if target.is_file() and target.read_bytes() == data:
            return target
        partial = target.with_name(target.name + ".new")
        partial.write_bytes(data)
        replace_file(partial, target)
        log.info("Telnet link opener put at %s", target)
        return target
    except OSError as error:  # Running for a link this moment, say: the one there works as well
        log.warning("Couldn't put the telnet link opener at %s: %s", target, error)
        return target if target.is_file() else None


def main(arguments):
    if not arguments:
        print("Usage: python -m nomad.link_opener <output.exe> [icon.ico]")
        return 2
    try:
        compile_opener(arguments[0], arguments[1] if len(arguments) > 1 else None)
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        print(error)
        return 1
    print(f"Built {arguments[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
