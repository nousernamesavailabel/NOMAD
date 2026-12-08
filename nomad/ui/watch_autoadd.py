"""Giving the Map Watcher service each map made on this computer, when it was set up to take up new maps (Tools > Map
Watcher Service: Take up new maps by themselves). It takes up new tribe maps by itself as they're shared; a map on
this computer has to be copied into its folder, with the SNMP credentials NOMAD uses for it (watch_local.py).

Only an administrator can write to the Watcher's folder. While NOMAD runs as administrator, a new map goes in as soon
as it's saved, and the Watcher reads its config again and starts monitoring it. Otherwise it waits in NOMAD's settings
(WAITING_KEY) and goes in the next time NOMAD runs as administrator.

A map is new to the Watcher when its record ID isn't one the Watcher has: mapping it again (a new file, the same
record ID) doesn't add it twice.
"""
import json
import logging
from pathlib import Path

from PyQt5.QtCore import QObject, QSettings, QTimer

from ..netmap import store, watch_local

log = logging.getLogger(__name__)

WAITING_KEY = "netmap/watcher_waiting"  # [{"record_id", "path", "name"}]: maps made while NOMAD wasn't administrator
TAKES_NEW_KEY = "netmap/watcher_new_maps"  # Whether the Watcher here takes up new maps, as last known


def map_secrets(page, network_map):
    """A map on this computer's SNMP credentials, as NOMAD uses them for it (for the Watcher's copy)."""
    v3_first = network_map.crawl.get("v3_first", page.crawl_defaults.get("v3_first", True))
    return page.library.secrets_for(network_map.record_id, bool(v3_first))


def machine_protect(text):
    from ..terminal.credentials import protect
    return protect(text, machine=True)


def give(config, network_map, path, secrets, name=None):
    """Copy a map into the Watcher's folder and config (saved). Returns its entry."""
    from ..netmap import watch_service
    entry = watch_local.add(config, watch_service.watcher_dir(), network_map, name or Path(path).stem, path, secrets,
                            machine_protect)
    watch_service.save_config(config)
    return entry


class WatcherMaps(QObject):
    """The Network Map page's: hands the Map Watcher the maps made here (map_made)."""

    def __init__(self, page):
        super().__init__(page)
        self.page = page
        self.handled = set()  # Record IDs seen this session (a map is saved often: it's looked at once)
        QTimer.singleShot(0, self.give_waiting)  # Once NOMAD's settings and the credentials are loaded

    @property
    def window(self):
        return self.page.window

    def settings(self):
        settings = getattr(self.window, "settings", None)
        return settings if isinstance(settings, QSettings) else None

    def admin(self):
        return bool(getattr(self.window, "admin", False))

    def waiting(self):
        settings = self.settings()
        if settings is None:
            return []
        try:
            entries = json.loads(settings.value(WAITING_KEY, "[]") or "[]")
        except (TypeError, ValueError):
            return []
        return [entry for entry in entries if isinstance(entry, dict) and entry.get("record_id")]

    def set_waiting(self, entries):
        settings = self.settings()
        if settings is not None:
            settings.setValue(WAITING_KEY, json.dumps(entries))

    def note_takes_new(self, on):
        settings = self.settings()
        if settings is not None:
            settings.setValue(TAKES_NEW_KEY, bool(on))

    def takes_new(self):
        """Whether the Watcher here takes up new maps, as NOMAD last knew (all it can tell without administrator)."""
        settings = self.settings()
        return settings is not None and str(settings.value(TAKES_NEW_KEY, False)).lower() == "true"

    @staticmethod
    def config():
        """The Watcher's config, or None (not installed, or not readable: not administrator). A config left behind
        by an uninstalled service doesn't count."""
        from ..ipam.service import NOT_INSTALLED
        from ..netmap import watch_service
        try:
            if watch_service.status() == NOT_INSTALLED:
                return None
            return watch_service.load_config()
        except (OSError, ValueError):
            return None

    def map_made(self, network_map, path):
        """A map was saved on this computer (path): give it to the Watcher if it takes up new maps and hasn't got
        it. Never gets in the way of saving the map."""
        record_id = getattr(network_map, "record_id", "")
        if not record_id or not path or record_id in self.handled:
            return
        self.handled.add(record_id)
        try:
            if self.admin():
                self.give_now(network_map, Path(path))
            elif self.takes_new():
                self.wait(network_map, Path(path))
        except Exception:  # The map is saved all the same; it can be given in the Map Watcher's window
            log.exception("Couldn't give the Map Watcher the new map")

    def give_now(self, network_map, path):
        config = self.config()
        if config is None:  # Not installed here
            return False
        self.note_takes_new(config.get("new_maps"))
        if not config.get("new_maps"):
            return False
        if any(entry["record_id"] == network_map.record_id for entry in watch_local.entries(config)):
            return False
        give(config, network_map, path, map_secrets(self.page, network_map))
        log.info("Gave the Map Watcher the new map %s", path.name)
        self.window.show_status(f"The Map Watcher service monitors {path.stem} now (it takes up new maps).",
                                "success")
        return True

    def wait(self, network_map, path):
        """Not administrator: keep it for the next time NOMAD is."""
        entries = self.waiting()
        if any(entry["record_id"] == network_map.record_id for entry in entries):
            return
        entries.append({"record_id": network_map.record_id, "path": str(path), "name": path.stem})
        self.set_waiting(entries)
        self.window.show_status(f"The Map Watcher service gets {path.stem} the next time NOMAD runs as "
                                "administrator (File > Restart as Administrator).", "info")

    def give_waiting(self):
        """Running as administrator: give the Watcher the maps made while NOMAD wasn't."""
        entries = self.waiting()
        if not entries or not self.admin():
            return
        given = []
        try:
            for entry in entries:
                try:
                    network_map = store.load(entry["path"])
                except (OSError, ValueError) as error:  # Deleted or moved since: nothing to give
                    log.info("Couldn't give the Map Watcher %s: %s", entry.get("name"), error)
                    continue
                if network_map.record_id != entry["record_id"]:
                    continue
                self.handled.add(network_map.record_id)
                if self.give_now(network_map, Path(entry["path"])):
                    given.append(entry.get("name") or Path(entry["path"]).stem)
        except Exception:
            log.exception("Couldn't give the Map Watcher the maps made since")
            return
        self.set_waiting([])
        if given:
            self.window.show_status("The Map Watcher service monitors " + ", ".join(given) + " now (made while "
                                    "NOMAD wasn't running as administrator).", "success")
