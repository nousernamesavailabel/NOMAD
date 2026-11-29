"""Writing exports with a progress bar: what the writing side needs, without Qt (ui/export_progress.py shows it).

An export reads what it needs on the UI thread (the stores' SQLite connections and the tables belong to it), then
writes the file on a worker thread, telling a Progress how far it has got. Cancel stops it at the next step, and a
cancelled or failed export leaves no half-written file: the file is written beside the target and put in place only
once it's complete.
"""
import contextlib
import csv
import os
import re
import threading
import time

from .system import replace_file

REPORT_EVERY = 0.05  # Seconds between progress reports (one per row would swamp the UI thread)
# How text a spreadsheet would take for a formula starts. Names in exports come from the network (SNMP, NetBIOS, DHCP,
# LLDP) and from the tribe, so a PC named =HYPERLINK(...) mustn't become a working formula (CSV injection)
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")
PLAIN_NUMBER = re.compile(r"[+-]\d+(\.\d+)?")


def csv_cell(value):
    """A CSV value that a spreadsheet shows as text: text starting like a formula gets a ' in front (as Excel itself
    marks text). A plain number such as -65, or a lone - for "none", is left alone: it's no formula, and a ' would
    show."""
    if isinstance(value, str) and len(value) > 1 and value[:1] in FORMULA_STARTS and \
            not PLAIN_NUMBER.fullmatch(value):
        return "'" + value
    return value


def csv_uncell(text):
    """csv_cell undone, for reading a CSV back (the IPAM import reads NOMAD's own exports)."""
    return text[1:] if text[:1] == "'" and text[1:2] in FORMULA_STARTS else text


def keep_text(sheet):
    """Keep an openpyxl sheet's text as text: openpyxl makes any text starting with = a formula. Call it once the
    sheet is filled; the cell shows what was written, and nothing runs."""
    for row in sheet.iter_rows():
        for cell in row:
            if cell.data_type == "f":
                cell.data_type = "s"


class ExportCancelled(Exception):
    """The export was cancelled: whatever it was writing has been removed."""


class Progress:
    """How far an export has got, told to report(done, total, text); total 0 means "can't tell" (a busy bar)."""

    def __init__(self, report=None, stop_event=None):
        self.report = report
        self.stop_event = stop_event or threading.Event()
        self.text, self.total, self.done = "", 0, 0
        self.last_report = 0.0

    def stage(self, text, total=0):
        """A new part of the export: text says what, total how many steps it has (0: unmeasured)."""
        self.check()
        self.text, self.total, self.done = text, max(0, int(total)), 0
        self._send()

    def step(self, count=1):
        self.done = min(self.done + count, self.total) if self.total else self.done + count
        if self.stop_event.is_set():
            raise ExportCancelled()
        now = time.monotonic()
        if now - self.last_report >= REPORT_EVERY or (self.total and self.done >= self.total):
            self._send(now)

    def check(self):
        if self.stop_event.is_set():
            raise ExportCancelled()

    def _send(self, now=None):
        self.last_report = now if now is not None else time.monotonic()
        if self.report is not None:
            self.report(self.done, self.total, self.text)


NO_PROGRESS = Progress()  # For exports made without a progress bar (tests, scripts)


@contextlib.contextmanager
def saving(path):
    """Yields a temporary path beside path to write to; put in place when the block finishes, removed if it fails
    or is cancelled (so a stopped export never leaves half a file, nor spoils one that was already there)."""
    path = os.fspath(path)
    temporary = f"{path}.part"
    try:
        yield temporary
        replace_file(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(temporary)
        raise


def write_csv(path, rows, header=None, progress=NO_PROGRESS, encoding="utf-8-sig", text="Writing rows"):
    """Write rows (a list) to a CSV file, header first; returns how many rows were written (not counting it)."""
    progress.stage(text, len(rows))
    with saving(path) as temporary, open(temporary, "w", newline="", encoding=encoding) as file:
        writer = csv.writer(file)
        if header is not None:
            writer.writerow(header)
        for row in rows:
            writer.writerow([csv_cell(value) for value in row])
            progress.step()
    return len(rows)
