"""The Network Map's SNMP credentials: one list on this computer (the library), and which maps use each.

Each community string and SNMPv3 user in the library is used on:
- ALL: every map on this computer (never sent to the tribe on its own),
- ALL_TRIBE: every map on this computer and every tribe map, those shared later too,
- CHOSEN: the maps chosen for it (this computer's by their record ID, tribe maps by their ID).

A map on this computer is known by its record ID (NetworkMap.record_id), which stays in the map file, so renaming or
moving the file keeps its credentials. Its per-subnet credentials (overrides) are kept here too, by record ID.

A tribe map's credentials stay on the tribe server, as its secrets (crawl.credentials_to_json's form): that's what
everyone in the tribe uses for it. Choosing a library credential for a tribe map adds it to those, and un-choosing it
takes it off, as edits (apply_edits) sent on top of the server's secrets as they are then, so others' changes made
meanwhile aren't undone. The library remembers which tribe maps this computer put each one on (tribe_added), so
switching ALL_TRIBE back off only takes it off those, and which tribe maps an ALL_TRIBE one has been given to
(tribe_done), so new tribe maps get it, and someone taking it off one isn't undone.

A computer in several tribes uses one at a time, and tribe map IDs mean nothing outside their tribe: ALL_TRIBE,
tribe_added and tribe_done are kept for each tribe (by its server ID), and the library is read for the tribe in use
(Library.from_json's server_id), the other tribes' kept as they are (Entry.other_tribes). So a credential used on every
map of one tribe isn't given to another's maps when it's switched to. What NOMAD kept before it knew several tribes
(or with none in use) is kept under UNCLAIMED, and taken by the first tribe it's read for.
"""
from dataclasses import dataclass, field

from ..snmpv3 import credential_from_json, credential_to_json, is_v3
from .crawl import credentials_from_json, credentials_to_json

ALL, ALL_TRIBE, CHOSEN = "all", "all_tribe", "chosen"
USES = (ALL, ALL_TRIBE, CHOSEN)
LOCAL, TRIBE = "local:", "tribe:"
UNCLAIMED = "*"  # The tribe part of a library saved before NOMAD knew several tribes, or with none in use


def key_of(credential):
    """What a credential goes by in the library and among a tribe map's: a user by name (a new password replaces the
    old one), a community string by itself."""
    return f"u:{credential.user}" if is_v3(credential) else f"c:{credential}"


def local_key(record_id):
    return f"{LOCAL}{record_id}"


def tribe_key(map_id):
    return f"{TRIBE}{int(map_id)}"


def tribe_id(key):
    """A tribe map's ID from its map key, or None for one of this computer's."""
    if not str(key).startswith(TRIBE):
        return None
    try:
        return int(key[len(TRIBE):])
    except ValueError:
        return None


def record_of(key):
    """A local map's record ID from its map key, or None."""
    return key[len(LOCAL):] if str(key).startswith(LOCAL) else None


@dataclass(frozen=True)
class UseOn:
    """Which maps a credential is used on: use (ALL, ALL_TRIBE, CHOSEN), and maps, the map keys (local_key,
    tribe_key) it's chosen for or on (for ALL and ALL_TRIBE: the tribe maps it's on, so choosing starts there)."""
    use: str = ALL
    maps: frozenset = frozenset()

    def used_on(self, key):
        if self.use == ALL_TRIBE:
            return True
        if self.use == ALL and str(key).startswith(LOCAL):
            return True
        return key in self.maps

    def tribe_ids(self):
        return {map_id for map_id in (tribe_id(key) for key in self.maps) if map_id is not None}

    def records(self):
        return [record for record in (record_of(key) for key in sorted(self.maps)) if record]


@dataclass
class Entry:
    credential: object  # A community string, or a V3User
    use: str = ALL
    local: list = field(default_factory=list)  # CHOSEN: the record IDs of the maps on this computer it's used on
    tribe_added: list = field(default_factory=list)  # Tribe map IDs this computer put it on
    tribe_done: list = field(default_factory=list)  # ALL_TRIBE: tribe map IDs it has been given to (or found on)
    # The other tribes' part, as saved: server ID -> {"all": ALL_TRIBE there, "added": tribe_added, "done": tribe_done}
    other_tribes: dict = field(default_factory=dict)

    @property
    def key(self):
        return key_of(self.credential)

    def used_on_local(self, record_id):
        return self.use in (ALL, ALL_TRIBE) or (bool(record_id) and record_id in self.local)

    def to_json(self, server_id=""):
        """Saved form, the tribe part for server_id (the tribe in use) beside the other tribes'."""
        tribes = dict(self.other_tribes)
        tribes[server_id or UNCLAIMED] = {"all": self.use == ALL_TRIBE, "added": sorted(self.tribe_added),
                                          "done": sorted(self.tribe_done)}
        return {"credential": credential_to_json(self.credential), "use": ALL if self.use == ALL_TRIBE else self.use,
                "local": list(self.local), "tribes": tribes}

    @classmethod
    def from_json(cls, data, server_id=""):
        """An entry as the tribe server_id (the tribe in use, "" for none) sees it."""
        use = data.get("use")
        use = use if use in USES else ALL
        tribes = data.get("tribes")
        if not isinstance(tribes, dict):  # Saved before NOMAD knew several tribes
            tribes = {UNCLAIMED: {"all": use == ALL_TRIBE, "added": data.get("tribe_added") or [],
                                  "done": data.get("tribe_done") or []}}
        tribes = {str(name): part for name, part in tribes.items() if isinstance(part, dict)}
        here = server_id or UNCLAIMED
        mine = tribes.pop(here, None)
        if mine is None and here != UNCLAIMED:
            mine = tribes.pop(UNCLAIMED, None)  # The first tribe it's read for takes it
        mine = mine or {}
        local_use = ALL if use == ALL_TRIBE else use
        return cls(credential_from_json(data.get("credential")), ALL_TRIBE if mine.get("all") else local_use,
                   [str(item) for item in data.get("local") or []], _ids(mine.get("added")), _ids(mine.get("done")),
                   tribes)


def _ids(items):
    ids = []
    for item in items or []:
        try:
            ids.append(int(item))
        except (TypeError, ValueError):
            continue
    return ids


class Library:
    def __init__(self, entries=(), overrides=None, default_overrides=(), server_id=""):
        self.server_id = server_id  # The tribe in use, whose part of each entry is read (see the module's notes)
        self.entries = list(entries)
        self.overrides = dict(overrides or {})  # Record ID -> [(subnet, credential)]: a map's per-subnet ones
        # Per-subnet credentials from before each map had its own: used for maps without their own
        self.default_overrides = list(default_overrides)

    # ----------------------------------------------------------------- Saved form

    def to_json(self):
        return {"entries": [entry.to_json(self.server_id) for entry in self.entries],
                "overrides": {record: [[subnet, credential_to_json(item)] for subnet, item in items]
                              for record, items in self.overrides.items()},
                "default_overrides": [[subnet, credential_to_json(item)] for subnet, item in self.default_overrides]}

    @classmethod
    def from_json(cls, data, server_id=""):
        """The library as the tribe server_id (the tribe in use, "" for none) sees it."""
        data = data if isinstance(data, dict) else {}
        entries, seen = [], set()
        for item in data.get("entries") or []:
            if isinstance(item, dict):
                entry = Entry.from_json(item, server_id)
                if entry.key not in seen and (is_v3(entry.credential) and entry.credential.user
                                              or not is_v3(entry.credential) and entry.credential):
                    seen.add(entry.key)
                    entries.append(entry)
        overrides = {str(record): _overrides(items) for record, items in (data.get("overrides") or {}).items()}
        return cls(entries, overrides, _overrides(data.get("default_overrides")), server_id)

    def for_tribe(self, server_id):
        """The same library as another tribe sees it (switching tribes)."""
        return Library.from_json(self.to_json(), server_id)

    @classmethod
    def from_legacy(cls, data):
        """The credentials NOMAD kept before maps had their own (credentials_to_json's form): all of them used on every
        map, and their per-subnet ones on every map without its own."""
        communities, overrides, users, _ = credentials_from_json(data, [])
        return cls([Entry(credential) for credential in list(dict.fromkeys(communities)) + users],
                   default_overrides=overrides)

    # ----------------------------------------------------------------- Reading

    def find(self, key):
        return next((entry for entry in self.entries if entry.key == key), None)

    def credentials_for(self, record_id):
        """(community strings, V3Users) a map on this computer uses, in the library's order."""
        chosen = [entry.credential for entry in self.entries if entry.used_on_local(record_id)]
        return [item for item in chosen if not is_v3(item)], [item for item in chosen if is_v3(item)]

    def tribe_fallback(self):
        """(community strings, V3Users) for a tribe map no one has given any: this computer's for every map."""
        chosen = [entry.credential for entry in self.entries if entry.use in (ALL, ALL_TRIBE)]
        return [item for item in chosen if not is_v3(item)], [item for item in chosen if is_v3(item)]

    def overrides_for(self, record_id):
        if record_id and record_id in self.overrides:
            return list(self.overrides[record_id])
        return list(self.default_overrides)

    def set_overrides(self, record_id, overrides):
        if record_id:
            self.overrides[record_id] = list(overrides)

    def secrets_for(self, record_id, v3_first=True):
        """A map on this computer's credentials as tribe maps and the Map Watcher keep them."""
        communities, users = self.credentials_for(record_id)
        return credentials_to_json(communities, self.overrides_for(record_id), users, v3_first)

    def use_of(self, entry, tribe_secrets=None):
        """The UseOn an entry has now: tribe_secrets {tribe map ID: secrets} says which tribe maps it's on."""
        maps = {local_key(record) for record in entry.local} if entry.use == CHOSEN else set()
        maps |= {tribe_key(map_id) for map_id, secrets in (tribe_secrets or {}).items()
                 if entry.key in secret_keys(secrets)}
        return UseOn(entry.use, frozenset(maps))

    # ----------------------------------------------------------------- Changing

    def add(self, credential, record_id, first=True):
        """A credential for one map on this computer (the SNMP Config page's Add to Map): new ones are for that map,
        ones already here are used on it too. A user with the same name is replaced. Returns whether anything
        changed."""
        entry = self.find(key_of(credential))
        if entry is None:
            entry = Entry(credential, CHOSEN, [record_id] if record_id else [])
            self.entries.insert(0 if first else len(self.entries), entry)
            return True
        changed = entry.credential != credential
        if changed:
            self.replace_user(credential)
        if not entry.used_on_local(record_id) and record_id:
            entry.local.append(record_id)
            changed = True
        return changed

    def replace_user(self, user):
        """A user's new passwords, wherever it's used (the per-subnet ones too)."""
        for entry in self.entries:
            if is_v3(entry.credential) and entry.credential.user == user.user:
                entry.credential = user
        swap = [(subnet, user if is_v3(item) and item.user == user.user else item)
                for subnet, item in self.default_overrides]
        self.default_overrides = swap
        for record, items in self.overrides.items():
            self.overrides[record] = [(subnet, user if is_v3(item) and item.user == user.user else item)
                                      for subnet, item in items]

    def keep_for(self, record_id, communities, users, overrides):
        """A tribe map becomes a map on this computer only: its credentials are kept for it (record_id) here."""
        for credential in list(communities) + list(users):
            entry = self.find(key_of(credential))
            if entry is None:
                self.entries.append(Entry(credential, CHOSEN, [record_id]))
            elif not entry.used_on_local(record_id):
                entry.local.append(record_id)
        self.overrides[record_id] = list(overrides)

    def note_shared(self, map_id, secrets):
        """A map was shared with the tribe as map_id with secrets: this computer put its credentials there."""
        keys = secret_keys(secrets)
        for entry in self.entries:
            if entry.key in keys:
                if map_id not in entry.tribe_added:
                    entry.tribe_added.append(map_id)
                if entry.use == ALL_TRIBE and map_id not in entry.tribe_done:
                    entry.tribe_done.append(map_id)

    def give_to_tribe(self, tribe_secrets):
        """ALL_TRIBE credentials for the tribe maps that don't have them yet (new ones, or shared since): returns
        {tribe map ID: edits}, and notes them here (save the library afterwards)."""
        edits = {}
        for entry in self.entries:
            if entry.use != ALL_TRIBE:
                continue
            for map_id, secrets in tribe_secrets.items():
                if map_id in entry.tribe_done:
                    continue
                entry.tribe_done.append(map_id)
                if entry.key not in secret_keys(secrets):
                    edits.setdefault(map_id, []).append(add_edit(entry.credential))
                    if map_id not in entry.tribe_added:
                        entry.tribe_added.append(map_id)
        return edits


def _overrides(items):
    return [(str(item[0]), credential_from_json(item[1])) for item in items or []
            if isinstance(item, (list, tuple)) and len(item) == 2]


# --------------------------------------------------------------------- A tribe map's secrets, changed by edits

def secret_keys(secrets):
    """The keys of the credentials in a tribe map's secrets, in order (community strings, then users)."""
    communities, _, users, _ = credentials_from_json(secrets or {}, [])
    return [key_of(item) for item in communities + users]


def add_edit(credential, index=None):
    """Add a credential (a user with the same name is replaced where it is), at index among its kind or last."""
    return {"op": "add", "credential": credential_to_json(credential), "index": index}


def remove_edit(key):
    return {"op": "remove", "key": key}


def apply_edits(secrets, edits):
    """A tribe map's secrets with edits made on them (made the same way on the server's when they're sent)."""
    communities, overrides, users, v3_first = credentials_from_json(secrets or {}, [])
    for edit in edits or []:
        if not isinstance(edit, dict):
            continue
        op = edit.get("op")
        if op == "add":
            credential = credential_from_json(edit.get("credential"))
            if is_v3(credential):
                at = next((number for number, user in enumerate(users) if user.user == credential.user), None)
                if at is not None:
                    users[at] = credential
                    overrides = [(subnet, credential if is_v3(item) and item.user == credential.user else item)
                                 for subnet, item in overrides]
                else:
                    users.insert(_index(edit, users), credential)
            elif credential and credential not in communities:
                communities.insert(_index(edit, communities), credential)
        elif op == "remove":
            communities = [item for item in communities if key_of(item) != edit.get("key")]
            users = [item for item in users if key_of(item) != edit.get("key")]
        elif op == "order":
            rank = {key: number for number, key in enumerate(edit.get("keys") or [])}
            communities.sort(key=lambda item: rank.get(key_of(item), len(rank)))
            users.sort(key=lambda item: rank.get(key_of(item), len(rank)))
        elif op == "overrides":
            overrides = _overrides(edit.get("overrides"))
        elif op == "v3_first":
            v3_first = bool(edit.get("value"))
    return credentials_to_json(communities, overrides, users, v3_first)


def _index(edit, items):
    index = edit.get("index")
    return len(items) if not isinstance(index, int) else max(0, min(index, len(items)))


def edits_between(before, after):
    """The edits that make secrets before into after (with only what changed, so others' changes stay)."""
    old_communities, old_overrides, old_users, old_first = credentials_from_json(before or {}, [])
    communities, overrides, users, v3_first = credentials_from_json(after or {}, [])
    old = {key_of(item): item for item in old_communities + old_users}
    new = {key_of(item): item for item in communities + users}
    edits = [remove_edit(key) for key in old if key not in new]
    for items in (communities, users):
        for number, item in enumerate(items):
            if old.get(key_of(item)) != item:
                edits.append(add_edit(item, number))
    kept = [key for key in secret_keys(after) if key in old]
    if kept != [key for key in secret_keys(before) if key in new]:
        edits.append({"op": "order", "keys": secret_keys(after)})
    if [(subnet, credential_to_json(item)) for subnet, item in overrides] != \
            [(subnet, credential_to_json(item)) for subnet, item in old_overrides]:
        edits.append({"op": "overrides", "overrides": [[subnet, credential_to_json(item)]
                                                       for subnet, item in overrides]})
    if v3_first != old_first:
        edits.append({"op": "v3_first", "value": v3_first})
    return edits


# --------------------------------------------------------------------- The SNMP Credentials dialog's changes

@dataclass
class Row:
    """A credential as the SNMP Credentials dialog gives it back: origin, the key it was shown with (None for one
    added in the dialog); its credential now; and the maps it's used on now."""
    origin: object
    credential: object
    use: UseOn


def plan(library, before, rows, tribe_secrets, here):
    """What the SNMP Credentials dialog's changes come to: (the library's new entries, {tribe map ID: edits}).

    before: {key: (credential, UseOn, whether it's in the library)} as the dialog showed them (a credential only on
    the tribe map open, put there by someone else, isn't). rows: [Row] in the dialog's order, those removed left out.
    tribe_secrets: {tribe map ID: secrets} of every tribe map. here: the map key of the map open.
    The library's entries keep what it knows about each (tribe_added) up to date; the caller keeps the rest."""
    edits = {}
    tribe_ids = set(tribe_secrets)
    present = {map_id: set(secret_keys(secrets)) for map_id, secrets in tribe_secrets.items()}
    here_tribe = tribe_id(here)

    def on(key):
        return {map_id for map_id, keys in present.items() if key in keys}

    def add(map_id, credential, entry):
        edits.setdefault(map_id, []).append(add_edit(credential))
        if key_of(credential) not in present[map_id] and map_id not in entry.tribe_added:
            entry.tribe_added.append(map_id)

    def remove(map_id, key, entry):
        edits.setdefault(map_id, []).append(remove_edit(key))
        if entry is not None and map_id in entry.tribe_added:
            entry.tribe_added.remove(map_id)

    entries = []
    shown = {row.origin for row in rows if row.origin is not None}
    for row in rows:
        key = key_of(row.credential)
        old = before.get(row.origin) if row.origin is not None else None
        known = library.find(row.origin) if row.origin is not None else None
        entry = Entry(row.credential, row.use.use, row.use.records(),
                      list(known.tribe_added) if known is not None else [],
                      list(known.tribe_done) if known is not None else [],
                      dict(known.other_tribes) if known is not None else {})
        initial = on(row.origin) if row.origin is not None else set()
        unchanged = old is not None and key == row.origin and old[1] == row.use
        if unchanged:
            desired = initial
        elif row.use.use == ALL_TRIBE:
            desired = set(tribe_ids)
        elif row.use.use == CHOSEN:
            desired = row.use.tribe_ids() & tribe_ids
        else:  # Every map on this computer: off the tribe maps this computer put it on (if it was on them)
            desired = initial - set(entry.tribe_added)
        if row.origin is not None and key != row.origin:  # Changed in the dialog: the old one goes
            for map_id in sorted(initial):
                remove(map_id, row.origin, entry)
            initial = on(key)
        for map_id in sorted(desired - initial):
            add(map_id, row.credential, entry)
        for map_id in sorted(initial - desired):
            remove(map_id, key, entry)
        if old is not None and key == row.origin and old[0] != row.credential:  # A user's new passwords
            for map_id in sorted(desired & initial):
                add(map_id, row.credential, entry)
        if row.use.use == ALL_TRIBE:
            entry.tribe_done = sorted(set(entry.tribe_done) | tribe_ids)
        if unchanged and old is not None and not old[2]:
            continue  # Someone else's, only on the tribe map open, left as it is: not for the library
        entries.append(entry)
    for origin, (credential, use, _) in before.items():
        if origin in shown:
            continue
        known = library.find(origin)
        added = set(known.tribe_added) if known is not None else set()
        initial = on(origin)
        for map_id in sorted(initial & (added | ({here_tribe} if here_tribe is not None else set()))):
            remove(map_id, origin, None)
    return entries, edits
