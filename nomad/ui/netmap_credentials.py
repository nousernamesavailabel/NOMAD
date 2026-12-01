"""The Network Map page's SNMP Credentials: the dialog over this computer's credential library (credlib), the maps
to choose for a credential, and what choosing them does to tribe maps."""
import logging
import re
from pathlib import Path

from PyQt5.QtWidgets import QDialog, QMessageBox

from ..ipam.store import IpamError
from ..netmap import credlib, store
from ..netmap.credlib import CHOSEN, UseOn, apply_edits, edits_between, key_of, local_key, secret_keys, tribe_key
from ..netmap.crawl import credentials_from_json, credentials_to_json
from ..snmpv3 import credential_label, credential_from_json, is_v3
from .common import set_hint
from .netmap_dialogs import CommunitiesDialog, MapChooserDialog

log = logging.getLogger(__name__)

RECORD_PATTERN = re.compile(r'"record_id":\s*"([0-9A-Za-z]*)"')
FILE_PREFIX = "file:"  # A map key's record part for a map file that has no record ID yet
_records = {}  # Path -> (modified time, record ID): read once per change, maps can be big


def record_in_file(path):
    """A map file's record ID ("" without one), read without loading the map."""
    try:
        modified = path.stat().st_mtime
    except OSError:
        return ""
    cached = _records.get(path)
    if cached is not None and cached[0] == modified:
        return cached[1]
    try:
        match = RECORD_PATTERN.search(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return ""
    record = match.group(1) if match else ""
    _records[path] = (modified, record)
    return record


def local_maps(page):
    """[(map key, name)] of the maps on this computer: each record once, by its newest file's name, the map open
    first. A file without a record ID yet goes by FILE_PREFIX and its path (it gets one when it's chosen)."""
    here = page.map_key() if page.tribe_map_id is None else None
    found, names = [], {}
    paths = sorted(store.maps_dir().glob(f"*{store.EXTENSION}"), key=lambda path: path.stat().st_mtime, reverse=True)
    if page.map_path is not None and Path(page.map_path) not in paths:
        paths.insert(0, Path(page.map_path))
    for path in paths:
        if page.tribe_map_id is None and page.map_path is not None and path == Path(page.map_path):
            key = here
        else:
            record = record_in_file(path)
            key = local_key(record) if record else local_key(FILE_PREFIX + str(path))
        if key not in names:
            names[key] = path.stem
            found.append(key)
    if here is not None and here not in names:  # A new map, not saved yet
        names[here] = "This map (not saved yet)"
        found.append(here)
    if here in found:
        found.remove(here)
        found.insert(0, here)
    return [(key, names[key]) for key in found]


def give_record(key):
    """A map file chosen that has no record ID yet: give it one (saved in the file). Returns its map key."""
    record = credlib.record_of(key) or ""
    if not record.startswith(FILE_PREFIX):
        return key
    path = Path(record[len(FILE_PREFIX):])
    try:
        network_map = store.load(path)
        if not network_map.record_id:
            from ..netmap.watch_local import ensure_record_id
            ensure_record_id(network_map)
            store.save(network_map, path)
    except (OSError, ValueError) as error:
        log.warning("Couldn't give %s a record ID: %s", path.name, error)
        return None
    _records.pop(path, None)
    return local_key(network_map.record_id)


def tribe_secrets(page):
    """{tribe map ID: its credentials as this computer has them} for every tribe map ({} without a tribe)."""
    maps = page.tribe.maps
    if maps is None:
        return {}
    return {item["id"]: maps.secrets(item["id"]) for item in maps.maps()}


class Chooser:
    """Choose maps... for the dialog's Use on cells (a callable that keeps the page)."""

    def __init__(self, page, here):
        self.page, self.here = page, here

    def __call__(self, use):
        page = self.page
        locals_ = local_maps(page)
        maps = page.tribe.maps
        tribes = [(tribe_key(item["id"]), item["name"]) for item in maps.maps()] if maps is not None else []
        everything = [key for key, _ in locals_ + tribes]
        chosen = {key for key in everything if use.used_on(key)}
        dialog = MapChooserDialog("Use On", locals_, tribes, chosen, self.here, page)
        if dialog.exec_() != QDialog.Accepted:
            return None
        picked = set()
        for key in dialog.chosen():
            key = give_record(key)
            if key is not None:
                picked.add(key)
        return frozenset(picked)


def watcher_records():
    """The record IDs of the maps on this computer the Map Watcher has copies of (none if it can't be read)."""
    from ..netmap import watch_local, watch_service
    try:
        return [entry["record_id"] for entry in watch_local.entries(watch_service.load_config())]
    except (OSError, ValueError, TypeError):
        return []


def watcher_credentials(library, records):
    return {record: library.secrets_for(record) for record in records}


def tribe_changes_text(edits, here_id, names):
    """What the changes do to tribe maps other than the one open, for asking first, or ""."""
    shared, taken = {}, {}
    for map_id, items in edits.items():
        if map_id == here_id:
            continue
        for edit in items:
            if edit.get("op") == "add":
                label = credential_label(credential_from_json(edit.get("credential")))
                shared.setdefault(label, []).append(names.get(map_id, f"map {map_id}"))
            elif edit.get("op") == "remove":
                label = edit.get("key", "")[2:]
                label = f"v3 user {label}" if edit.get("key", "").startswith("u:") else label
                taken.setdefault(label, []).append(names.get(map_id, f"map {map_id}"))
    lines = [f"Share {label} with everyone in the tribe on: {', '.join(sorted(where))}"
             for label, where in shared.items()]
    lines += [f"Take {label} off, for everyone, on: {', '.join(sorted(where))}" for label, where in taken.items()]
    return "\n".join(lines)


def edit_credentials(page):
    """The SNMP Credentials dialog for the map open. Returns whether it closed with Generate SNMP Config."""
    here = page.map_key()
    here_id = page.tribe_map_id
    secrets = tribe_secrets(page)
    if here_id is not None and here_id not in secrets:
        secrets[here_id] = page.tribe_secrets()
    library = page.library
    before, communities, users = {}, [], []
    for entry in library.entries:
        before[entry.key] = (entry.credential, library.use_of(entry, secrets), True)
        (users if is_v3(entry.credential) else communities).append(entry.credential)
    if here_id is not None:  # The tribe map's own, put there by others
        for credential in list(page.communities) + list(page.v3_users):
            key = key_of(credential)
            if key in before or not secrets.get(here_id) or key not in secret_keys(secrets[here_id]):
                continue
            on = frozenset(tribe_key(map_id) for map_id, items in secrets.items() if key in secret_keys(items))
            before[key] = (credential, UseOn(CHOSEN, on | {here}), False)
            (users if is_v3(credential) else communities).append(credential)
    tribe_name = None
    if here_id is not None and page.tribe.maps is not None:
        tribe_name = (page.tribe.maps.map_info(here_id) or {}).get("name", "")
    dialog = CommunitiesDialog(communities, page.overrides, page.version, page.timeout, page, v3_users=users,
                               v3_first=page.v3_first, tribe_map=tribe_name,
                               uses={key: item[1] for key, item in before.items()}, here=here,
                               choose_maps=Chooser(page, here), tribe_available=bool(secrets))
    if dialog.exec_() != QDialog.Accepted:
        return False
    _, overrides, version, timeout, _, v3_first = dialog.values()
    rows = dialog.rows()
    entries, edits = credlib.plan(library, before, rows, secrets, here)
    if here_id is not None:  # The tribe map open: its order, per-subnet ones and users-first too
        now = apply_edits(secrets.get(here_id, {}), edits.get(here_id, []))
        members = set(secret_keys(now))
        listed = [row.credential for row in rows if key_of(row.credential) in members]
        shown = {key_of(item) for item in listed}
        kept_communities, _, kept_users, _ = credentials_from_json(now, [])
        wanted = credentials_to_json(
            [item for item in listed if not is_v3(item)] + [item for item in kept_communities
                                                             if key_of(item) not in shown],
            overrides, [item for item in listed if is_v3(item)] + [item for item in kept_users
                                                                   if key_of(item) not in shown], v3_first)
        more = edits_between(now, wanted)
        if more:
            edits.setdefault(here_id, []).extend(more)
    edits = {map_id: items for map_id, items in edits.items() if items}
    names = {item["id"]: item["name"] for item in page.tribe.maps.maps()} if page.tribe.maps is not None else {}
    text = tribe_changes_text(edits, here_id, names)
    if text:
        answer = QMessageBox.question(page, "SNMP Credentials", f"This also changes tribe maps:\n\n{text}\n\n"
                                      "Everyone in the tribe gets these changes. Go ahead?")
        if answer != QMessageBox.Yes:
            set_hint(page.status_label, "The SNMP credentials weren't changed.", "info")
            return False
    copies = watcher_records()
    watched_before = watcher_credentials(library, copies)
    library.entries = entries
    page.version, page.timeout, page.v3_first = version, timeout, v3_first
    if here_id is None:
        record = page.map_record_id(create=True)
        if [(subnet, item) for subnet, item in overrides] != library.overrides_for(record) or \
                record in library.overrides:
            library.set_overrides(record, overrides)
    page.save_library()
    sent = None
    for map_id, items in edits.items():
        try:
            reached = page.tribe.maps.edit_secrets(map_id, items, send=map_id == here_id)
        except IpamError as error:
            QMessageBox.warning(page, "SNMP Credentials", "The credentials are changed on this computer, but "
                                f"couldn't be saved with the tribe map:\n\n{error}")
            continue
        if map_id == here_id:
            sent = reached
    if edits:
        page.tribe.request_sync()
    page.load_credentials()
    page.save_map_crawl()
    page.watcher.recheck_now()
    if sent is True:
        set_hint(page.status_label, "Shared the SNMP credentials with everyone in the tribe: they're used for this "
                 "map wherever it's opened or watched.", "success")
    elif sent is False:
        set_hint(page.status_label, "The tribe server can't be reached, so the SNMP credentials are used on this "
                 "computer for now and shared with the tribe once it can be.", "warning")
    else:
        used = len(page.communities) + len(page.v3_users)
        message = f"Saved the SNMP credentials. This map tries {used} of them."
        if watcher_credentials(library, copies) != watched_before:
            message += (" The Map Watcher's copies of maps on this computer still have the old ones: click Copy "
                        "Again and Update Service in Tools > Map Watcher Service.")
        set_hint(page.status_label, message, "success")
    return dialog.build_config
