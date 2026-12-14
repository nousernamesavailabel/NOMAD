"""The NOMAD IPAM server: the tribe's shared copy of the IPAM data, served over HTTPS to every NOMAD on the network.

It runs headless (normally as the "NOMAD IPAM Server" Windows service; see service.py) and keeps its files in
%ProgramData%\\NOMAD\\server: the database, its TLS certificate and key, config.json with the tribe and admin
secrets, the log and nightly backups. Only Administrators, SYSTEM and the service can read that folder.

Clients prove who they are with the tribe secret from the tribe key file (the key file also carries the server's
certificate fingerprint, which clients pin, so no certificate authority is needed). The admin secret is accepted
only from the server machine itself: it's what lets NOMAD's GUI there import spreadsheets and add or delete
networks. Every edit names the Windows user and computer it came from, for the change log.

API (JSON; "Authorization: Bearer <secret>"):
    GET  /api/status                  the server's id and name, latest revision, and the caller's role
    GET  /api/changes?since=N         rows changed after revision N (see IpamStore.changes_since)
    GET  /api/log?since=N             the change log after revision N (who changed what, when), for history
    GET  /api/wait?since=N            answers as soon as there's a revision after N (or after about 25 seconds
                                      without one): each laptop keeps one of these waiting, so it syncs the
                                      moment anyone changes anything
    POST /api/edit {"action": ...}    one change, checked against the version the client last saw
    POST /api/import {"plans": [...]} import prepared networks (admin only)

VLANs (API 7; see vlans.py) are rows like the rest, so they come with /api/changes and /api/log. Their edits are
add_vlan_domain, update_vlan_domain, delete_vlan_domain, set_vlan, delete_vlan and set_vlans (several at once).
Subnet placement (API 8; see placement.py): set_placement, plan_move, update_move and complete_move; set_role (API 9).
Moving subnets between networks (API 10; see network_move.py): move_subnet, and take_subnets (from a laptop's own).
Sharing a laptop's whole network, with its VLAN domains (API 15; see network_move.py): take_network. Any tribe member
can, unlike add_network: the network comes with what's in it, when a map of it is shared.
Assets (API 11; see assets.py): set_asset, set_assets (several at once) and delete_asset.
Software targets (API 12; see targets.py): set_target and delete_target.

A viewer key (API 17) is a third secret, for the NOMAD Dashboard: it reads, and nothing else. The server answers it
only the GETs in VIEWER_GETS, which leave out the maps' community strings and the configs' texts.

A server moved to another computer (see migrate.py) answers every request with HTTP 410 and {"hosts", "port"}: the
new server's address, which laptops switch to by themselves.

Tribe maps (network maps shared by everyone; see nomad/netmap/shared.py), kept in maps.db:
    GET  /api/maps/changes?since=N    maps and map items changed after map revision N
    POST /api/maps/create             {"name", "changes": [...], "secrets": {...}}: a new shared map
    POST /api/maps/push               {"map_id", "changes": [...]}: items changed (the latest of each wins)
    POST /api/maps/rename             {"map_id", "name"}
    POST /api/maps/delete             {"map_id"}
    GET  /api/maps/secrets?map_id=N   its community strings; POST /api/maps/secrets {"map_id", "secrets"}
    GET  /api/maps/monitoring?map_id=N  the Map Watcher's monitoring of it (API 18): {"summary", "updated", "by"}
    POST /api/maps/monitoring         {"map_id", "summary"}: the Map Watcher's latest (not a change anyone waits for)
    GET  /api/maps/traffic?map_id=N&device=K&port=P&start=T&end=T  a port's traffic graph (API 19): {"points",
                                      "hourly"}, as traffic_history draws it
    POST /api/maps/traffic            {"map_id", "rates": [{device, port, at, in_bps, out_bps, speed}]}: the Map
                                      Watcher's readings (each kept once)
    GET  /api/maps/hardware?map_id=N&device=K&metric=M&start=T&end=T  a device's CPU, memory, a temperature, a fan's
                                      speed... over time (API 22): {"points", "hourly"}, as health_history draws it
    POST /api/maps/hardware           {"map_id", "values": [{device, metric, at, value}]}: the Map Watcher's
                                      readings of the devices' hardware (each kept once)
    POST /api/maps/lease              {"map_id", "holder", "kind", "release", "take"}: who's watching it for new
                                      devices (so two computers don't both poll the network)
    /api/wait also takes maps_since, and answers when a map changes.

The config archive (API 16; see nomad/configs/archive.py), kept in configs.db: every change to each device's
configuration, scheduled backups handed out device by device, and standards checked as copies arrive:
    GET  /api/configs/changes?since=N devices, versions (without their texts), standards and results after revision N,
                                      and (API 20) the devices gone since: [{"device_id", "into_id"}]
    GET  /api/configs/version?id=N    one version, with its text
    POST /api/configs/claim           {"holder", "kind", "limit", "status"}: due devices for this computer to back up
                                      (status: how its last round went)
    GET  /api/configs/runners         the computers backing up now, and what each is working on
    GET  /api/configs/results?limit=N scheduled backups' outcomes from every computer, newest first
    POST /api/configs/due             {"device_ids"} or {"all": true}: back them up as soon as a computer can
    POST /api/configs/report          {"device_id", "reason"}: this computer couldn't (another gets it)
    POST /api/configs/upload          {"device_id", "which", "text", "source", "changed_by", "name", "address",
                                      "platform"}: a configuration pulled (kept when it changed)
    POST /api/configs/review          {"version_id"}: a change opened by an older NOMAD (noted as Seen; it's still to
                                      review)
    POST /api/configs/review_finish   {"version_id", "verdicts", "reason", "seconds", "started", "self_review"}: a
                                      review, checked against the change's blocks: Approved or Raised (API 21)
    POST /api/configs/review_close    {"version_id", "outcome", "note"}: a raised change Explained or Reverted (API 21)
    POST /api/configs/acknowledge     {"version_ids", "reason"}: changes cleared without a review, when the archive's
                                      settings allow it (API 21)
    POST /api/configs/push            {"source", "target", "names", "lines"}: lines NOMAD typed into a device (API 21)
    GET  /api/configs/pushes?version_id=N  NOMAD's pushes to a change's device before it (API 21)
    GET  /api/configs/reviews?limit=N the newest changes with their review states, and the review log (API 21; a
                                      viewer key may ask: no config text in either)
    POST /api/configs/exclude         {"device_id", "excluded"}: left out of scheduled backups
    POST /api/configs/merge           {"sources", "target"}: devices no longer on a map folded into another (API 20)
    POST /api/configs/forget          {"device_ids"}: devices no longer on a map dropped with their copies (API 20)
    POST /api/configs/standard        {"name", "text"} saves a standard ({"name", "delete": true} removes it)
    POST /api/configs/settings        {"values": {"interval_hours"}}
    /api/wait also takes configs_since.
"""
import datetime
import hashlib
import hmac
import http.server
import ipaddress
import json
import logging
import logging.handlers
import os
import secrets
import socket
import sqlite3
import ssl
import sys
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .. import __version__
from ..system import replace_file
from ..configs import checks as config_checks, scope as config_scope
from ..configs.archive import ArchiveError, ConfigStore
from ..netmap import health_history, traffic_history
from ..netmap.shared import MapError, MapStore
from .store import IpamError, IpamStore
from .assets import AssetStore, label as asset_label
from .targets import TargetStore
from .placement import PlacementStore
from .vlans import VlanStore, check_number

log = logging.getLogger(__name__)

DEFAULT_PORT = 8443
KEY_FILE_SUFFIX = ".nomadkey"
KEY_FILE_FORMAT = 1
MAX_REQUEST_BYTES = 64 * 1024 * 1024  # An import of every page of a large workbook fits easily
BACKUP_KEEP_DAYS = 14
BACKUP_CHECK_SECONDS = 3600
TEAM, ADMIN, VIEWER = "team", "admin", "viewer"
# What a viewer key may ask (all reading): never a map's credentials (/api/maps/secrets) or a config's text
# (/api/configs/version), and nothing that changes anything
VIEWER_GETS = frozenset({"/api/status", "/api/wait", "/api/changes", "/api/log", "/api/sightings",
                         "/api/maps/changes", "/api/maps/monitoring", "/api/maps/traffic", "/api/maps/hardware",
                         "/api/configs/changes", "/api/configs/results",
                         "/api/configs/runners", "/api/configs/reviews"})
ADMIN_ONLY_ACTIONS = {"add_network", "delete_network"}
WHOLE_NETWORK_ACTIONS = {"take_network"}  # Their reply carries every row made, however many
EDIT_REPLY, WHOLE_REPLY = 5000, 10 ** 9
CERTIFICATE_YEARS = 20
MAX_WAIT_SECONDS = 55
VIEWER_RECHECK_SECONDS = 5
STOP_WAIT_SECONDS = 10  # How long stop() waits for the listener to close
HANDSHAKE_SECONDS = 15  # A connection that hasn't finished its TLS handshake by then is dropped
IDLE_SECONDS = MAX_WAIT_SECONDS + 30  # A connection that sends nothing for this long is closed (past /api/wait's)
API_LEVEL = 22  # 2 added /api/wait (instant sync), 3 /api/log (history), 4 loopback subnets, 5 sightings (last seen),
# 6 tribe maps, 7 VLANs, 8 subnet placement, 9 subnet roles, 10 moving subnets between networks, 11 assets,
# 12 software targets, 13 wireless controller assets, 14 map icons locked in place, 15 taking a laptop's whole network,
# 16 the config archive, 17 viewer keys (the NOMAD Dashboard) and ports graphed on the dashboard (a map section),
# 18 the Map Watcher's monitoring of each map (/api/maps/monitoring), for every NOMAD to show, 19 the Map Watcher's
# readings of the ports' traffic (/api/maps/traffic, kept in traffic.db), for every NOMAD's Traffic Graphs, 20 merging
# and forgetting config archive devices (/api/configs/merge and /forget; changes name the devices gone), 21 reviews
# that prove someone went through a change (review_finish, review_close, acknowledge, the review log), and NOMAD's
# pushes kept to explain changes (/api/configs/push, /pushes), 22 the Map Watcher's readings of the devices' hardware
# (/api/maps/hardware, kept in hardware.db), for every NOMAD's Hardware tab graphs.
# Clients cope with servers below this, and recommend updating them (add each new level to client.SERVER_FEATURES)


class ConflictError(IpamError):
    """Someone else changed it first; the message says who and what, and the client should sync."""


def server_dir():
    """%ProgramData%\\NOMAD\\server, where the server keeps everything."""
    return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "NOMAD" / "server"


def host_names():
    """This machine's names and IPv4 addresses, for the tribe key file (clients try each until one answers)."""
    names = []
    for name in (socket.getfqdn(), socket.gethostname()):
        if name and name.lower() not in (existing.lower() for existing in names):
            names.append(name)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            address = info[4][0]
            if not ipaddress.ip_address(address).is_loopback and address not in names:
                names.append(address)
    except OSError:
        pass
    return names


# --------------------------------------------------------------------- Setup: config, secrets, certificate

def load_config(directory=None):
    """The server's config.json (raises OSError if it's missing or can't be read, e.g. without admin rights)."""
    directory = Path(directory or server_dir())
    return json.loads((directory / "config.json").read_text(encoding="utf-8"))


def save_config(config, directory=None):
    directory = Path(directory or server_dir())
    temporary = directory / "config.json.tmp"
    temporary.write_text(json.dumps(config, indent=2), encoding="utf-8")
    replace_file(temporary, directory / "config.json")


def set_up(directory=None, port=DEFAULT_PORT):
    """Create the server's folder, secrets and certificate if they don't exist yet; returns the config.

    Running it again keeps what's there, so reinstalling the service doesn't lock out any laptops. A folder with the
    tribe's data but without its settings or certificate (deleted, or not all moved back) raises IpamError rather
    than get new ones: they'd make it another server, whose tribe key no laptop has.
    """
    directory = Path(directory or server_dir())
    directory.mkdir(parents=True, exist_ok=True)
    data = [name for name in DATA_FILES if (directory / name).exists()]
    identity = [name for name in IDENTITY_FILES if not (directory / name).exists()]
    if data and identity:
        raise IpamError(f"{directory} has the tribe's data ({', '.join(data)}) but not {', '.join(identity)}. New "
                        "ones would make it another server, whose tribe key no laptop has: put them back from a "
                        "backup or a server-before-move folder beside it (or move the folder aside to start a "
                        "new server).")
    try:
        config = load_config(directory)
    except FileNotFoundError:
        config = {"server_id": uuid.uuid4().hex, "port": port, "team_secret": secrets.token_urlsafe(32),
                  "admin_secret": secrets.token_urlsafe(32), "backup_dir": str(directory / "backups"),
                  "backup_keep_days": BACKUP_KEEP_DAYS}
        save_config(config, directory)
        log.info("Created the IPAM server's settings in %s", directory)
    if not (directory / "cert.pem").exists() or not (directory / "key.pem").exists():
        create_certificate(directory)
    return config


DATA_FILES = ("ipam.db", "maps.db", "configs.db")  # The tribe's data: a folder with them is a server already
IDENTITY_FILES = ("config.json", "cert.pem", "key.pem")  # What makes it that server (its id, secrets, fingerprint)


def create_certificate(directory):
    """A self-signed certificate for this machine's names. Clients pin its fingerprint (from the tribe key file),
    so it never needs to be trusted by Windows or renewed by a certificate authority."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, socket.gethostname()),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NOMAD IPAM Server")])
    alternatives = []
    for host in host_names() + ["localhost", "127.0.0.1"]:
        try:
            alternatives.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            alternatives.append(x509.DNSName(host))
    today = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(today - datetime.timedelta(days=1))
                   .not_valid_after(today + datetime.timedelta(days=365 * CERTIFICATE_YEARS))
                   .add_extension(x509.SubjectAlternativeName(alternatives), critical=False)
                   .sign(key, hashes.SHA256()))
    directory = Path(directory)
    (directory / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                          serialization.PrivateFormat.PKCS8,
                                                          serialization.NoEncryption()))
    (directory / "cert.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    log.info("Created the IPAM server's certificate (fingerprint %s)", fingerprint_of_file(directory / "cert.pem"))


def fingerprint(der_bytes):
    """A certificate's SHA-256 fingerprint as hex, as the tribe key file holds it."""
    return hashlib.sha256(der_bytes).hexdigest()


def fingerprint_of_file(path):
    return fingerprint(ssl.PEM_cert_to_DER_cert(Path(path).read_text(encoding="ascii")))


def team_key(config, directory=None):
    """The contents of the tribe key file: where the server is, how to recognize it, and the tribe secret."""
    directory = Path(directory or server_dir())
    return {"format": KEY_FILE_FORMAT, "server_id": config["server_id"], "hosts": host_names(),
            "port": config["port"], "fingerprint": fingerprint_of_file(directory / "cert.pem"),
            "secret": config["team_secret"]}


def write_team_key(path, config, directory=None):
    Path(path).write_text(json.dumps(team_key(config, directory), indent=2), encoding="utf-8")


def ensure_viewer_secret(directory=None):
    """The server's config, with a viewer secret made the first time one's asked for."""
    config = load_config(directory)
    if not config.get("viewer_secret"):
        config["viewer_secret"] = secrets.token_urlsafe(32)
        save_config(config, directory)
    return config


def viewer_key(config, directory=None):
    """The contents of a viewer key file: a tribe key that can only read (for the NOMAD Dashboard)."""
    return dict(team_key(config, directory), secret=config["viewer_secret"], role=VIEWER)


def write_viewer_key(path, directory=None):
    """Save a viewer key file (making the viewer secret the first time). The running server picks it up within a few
    seconds (it reads its config again when a key it doesn't know is used)."""
    config = ensure_viewer_secret(directory)
    Path(path).write_text(json.dumps(viewer_key(config, directory), indent=2), encoding="utf-8")


def change_viewer_secret(directory=None):
    """A new viewer secret: dashboards with the old viewer key stop reading until they get the new one."""
    config = load_config(directory)
    config["viewer_secret"] = secrets.token_urlsafe(32)
    save_config(config, directory)
    return config


def change_team_secret(directory=None):
    """A new tribe secret: every laptop is locked out until it gets the new tribe key file."""
    config = load_config(directory)
    config["team_secret"] = secrets.token_urlsafe(32)
    save_config(config, directory)
    return config


# --------------------------------------------------------------------- Handling requests

class RequestError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _clean(text, limit=64):
    return "".join(character for character in str(text or "") if character.isprintable())[:limit].strip()


def _note(text, limit=2000):
    """A reason or note someone typed: its lines kept as spaces."""
    return _clean(" ".join(str(text or "").splitlines()), limit)


class IpamServer:
    """The server: its database and the HTTPS listener. serve() runs until stop()."""

    def __init__(self, directory=None, host="", port=None):
        self.directory = Path(directory or server_dir())
        self.config = set_up(self.directory, DEFAULT_PORT if port is None else port)
        self.port = self.config["port"] if port is None else port
        self.store = IpamStore(str(self.directory / "ipam.db"), user="server", shared=True)
        self.stop_event = threading.Event()
        self.changed = threading.Condition()  # Notified after every change, to answer waiting laptops
        self.latest = self.store.revision()
        self.latest_sightings = self.store.sighting_seq()  # Sweeps' news, which laptops also wait for
        self.maps = MapStore(self.directory / "maps.db", *_map_secret_protection())
        self.latest_maps = self.maps.revision()
        # The ports' traffic the Map Watcher reads (API 19): history only, so left out of the backups
        self.traffic = traffic_history.TrafficStore(self.directory / traffic_history.FILE_NAME)
        self.hardware = health_history.HealthStore(self.directory / health_history.FILE_NAME)  # Likewise (API 22)
        self.configs = ConfigStore(self.directory / "configs.db")
        self.latest_configs = self.configs.revision()
        self.scope_revision = None  # The map revision the backups' devices were last taken from
        self.viewer_checked = 0.0  # When the config was last read again for a new viewer secret
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.directory / "cert.pem", self.directory / "key.pem")
        handler = type("Handler", (_Handler,), {"server_app": self})
        try:
            self.httpd = _TlsServer((host, self.port), handler, context)
        except OSError as error:
            self.store.close()
            self.maps.close()
            self.configs.close()
            self.traffic.close()
            self.hardware.close()
            raise OSError(f"Couldn't listen on port {self.port}: {error.strerror or error}. Another program may be "
                          f"using it (see which with: netstat -ano | findstr :{self.port}).") from error
        self.port = self.httpd.server_address[1]  # The actual port, when asked for any free one (0)
        self.backup_thread = threading.Thread(target=self._backups, name="IPAM backups", daemon=True)
        self.backup_lock = threading.Lock()  # One backup at a time (the nightly one and any asked for)

    @property
    def address(self):
        return self.httpd.server_address

    def serve(self):
        log.info("NOMAD %s IPAM server listening on port %s (server %s)", __version__, self.port,
                 self.config["server_id"])
        self.backup_thread.start()
        try:
            self.httpd.serve_forever(poll_interval=0.5)
        finally:
            self.httpd.server_close()
            with self.store.lock:
                self.store.close()
            with self.maps.lock:
                self.maps.close()
            with self.configs.lock:
                self.configs.close()
            self.traffic.close()
            self.hardware.close()
            log.info("IPAM server stopped")

    def stop(self):
        self.stop_event.set()
        with self.changed:
            self.changed.notify_all()  # Let waiting requests finish
        # shutdown() waits for serve() to finish, forever if it never started (or died starting): wait a while only
        stopper = threading.Thread(target=self.httpd.shutdown, name="IPAM server stop", daemon=True)
        stopper.start()
        stopper.join(STOP_WAIT_SECONDS)

    def announce(self, revision=None, sightings=None, maps=None, configs=None):
        """Tell every waiting laptop there's a new revision (or new sightings, or a map or config changed)."""
        with self.changed:
            if configs is not None:
                self.latest_configs = max(self.latest_configs, configs)
            if revision is not None:
                self.latest = max(self.latest, revision)
            if sightings is not None:
                self.latest_sightings = max(self.latest_sightings, sightings)
            if maps is not None:
                self.latest_maps = max(self.latest_maps, maps)
            self.changed.notify_all()

    def wait(self, since, timeout, sightings_since=None, maps_since=None, configs_since=None):
        """Block until there's a revision after `since` (or sightings after `sightings_since`, or a map revision
        after `maps_since`, when given), the timeout passes, or the server stops."""
        timeout = max(0.0, min(float(timeout), MAX_WAIT_SECONDS))
        with self.changed:
            self.changed.wait_for(lambda: self.latest > since or self.stop_event.is_set() or
                                  (sightings_since is not None and self.latest_sightings > sightings_since) or
                                  (maps_since is not None and self.latest_maps > maps_since) or
                                  (configs_since is not None and self.latest_configs > configs_since), timeout)
            return {"revision": self.latest, "sightings": self.latest_sightings, "maps": self.latest_maps,
                    "configs": self.latest_configs}

    # ----------------------------------------------------------------- Requests

    def role_for(self, authorization, client_address):
        secret = authorization[7:].strip() if authorization.startswith("Bearer ") else ""
        if secret and hmac.compare_digest(secret, self.config["admin_secret"]):
            if not ipaddress.ip_address(client_address).is_loopback:
                raise RequestError(403, "The admin key only works on the server itself.")
            return ADMIN
        if secret and hmac.compare_digest(secret, self.config["team_secret"]):
            return TEAM
        viewer = self.viewer_secret(secret)
        if secret and viewer and hmac.compare_digest(secret, viewer):
            return VIEWER
        raise RequestError(401, "This tribe key isn't accepted. The tribe key may have been changed: ask for the "
                                "new tribe key file.")

    def viewer_secret(self, offered=""):
        """The viewer secret. A key the server doesn't know may be a viewer key saved (or changed) since it started:
        its config is read again for it, at most every few seconds."""
        current = self.config.get("viewer_secret") or ""
        if offered and offered != current and time.monotonic() - self.viewer_checked > VIEWER_RECHECK_SECONDS:
            self.viewer_checked = time.monotonic()
            try:
                current = load_config(self.directory).get("viewer_secret") or ""
            except (OSError, ValueError):
                return current
            self.config["viewer_secret"] = current
        return current

    def moved_reply(self):
        """What a moved server answers every request with: where the tribe server is now (see migrate.py)."""
        moved = self.config["moved"]
        where = ", ".join(moved.get("hosts") or [])
        return {"error": f"The tribe server has moved to another computer{f' ({where})' if where else ''}."
                         + ("" if where else " Ask for the new tribe key file."),
                "moved": True, "hosts": moved.get("hosts") or [], "port": moved.get("port") or self.port}

    def status(self, role):
        with self.store.lock:
            revision = self.store.revision()
        return {"server_id": self.config["server_id"], "name": socket.gethostname(), "version": __version__,
                "api": API_LEVEL, "revision": revision, "sightings": self.latest_sightings, "maps": self.latest_maps,
                "configs": self.latest_configs, "role": role}

    def sightings(self, since):
        with self.store.lock:
            payload, seq, more = self.store.sightings_since(since)
        return dict(payload, seq=seq, more=more)

    def record_sightings(self, user, request):
        """A laptop's sweep results: kept (newest wins) and passed on to every laptop, but not in the history."""
        network_id = request["network_id"]
        # Who swept is who sent them, whatever the request says
        hosts = [{name: value for name, value in host.items() if name != "seen_by"} for host in request.get("hosts", [])]
        ranges = [{name: value for name, value in swept.items() if name != "swept_by"}
                  for swept in request.get("ranges", [])]
        with self.store.lock:
            self.store.network(network_id)  # Raises if it was deleted
            self.store.record_sightings(network_id, hosts, ranges, by=user)
            seq = self.store.sighting_seq()
        self.announce(sightings=seq)
        return {"seq": seq}

    def log(self, since):
        with self.store.lock:
            entries, revision, more = self.store.log_since(since)
        return {"entries": entries, "revision": revision, "more": more}

    def changes(self, since):
        with self.store.lock:
            items, revision, more = self.store.changes_since(since)
        return {"items": items, "revision": revision, "more": more}

    def edit(self, role, user, request):
        action = request.get("action")
        if action in ADMIN_ONLY_ACTIONS and role != ADMIN:
            raise RequestError(403, "Only the server can add or delete tribe networks.")
        method = getattr(self, f"_edit_{action}", None) if isinstance(action, str) else None
        if method is None:
            raise RequestError(400, f"Unknown change {action!r}.")
        with self.store.lock:
            self.store.user = user
            before = self.store.revision()
            with self.store.transaction():
                method(request)
            items, revision, _ = self.store.changes_since(before, limit=WHOLE_REPLY if action in WHOLE_NETWORK_ACTIONS
                                                          else EDIT_REPLY)
        log.info("%s by %s", action, user)
        self.announce(revision)
        return {"items": items, "revision": revision}

    def import_networks(self, role, user, plans):
        if role != ADMIN:
            raise RequestError(403, "Spreadsheets can only be imported on the server.")
        with self.store.lock:
            self.store.user = user
            before = self.store.revision()
            networks = self.store.import_networks(plans)
            items, revision, _ = self.store.changes_since(before, limit=10 ** 9)
        log.info("Import of %s by %s", ", ".join(network.name for network in networks), user)
        self.announce(revision)
        return {"items": items, "revision": revision, "networks": [network.id for network in networks]}

    # ----------------------------------------------------------------- Tribe maps

    def map_changes(self, since):
        with self.maps.lock:
            payload, revision, more = self.maps.changes_since(since)
            payload["leases"] = self.maps.leases(time.time())
        return dict(payload, revision=revision, more=more)

    def map_request(self, action, user, request):
        """A change to the tribe's maps. Returns the reply; announces the new map revision."""
        if action == "traffic":  # Not a change anyone waits for, and kept outside the maps' lock
            return self.add_traffic(request)
        if action == "hardware":  # Likewise
            return self.add_hardware(request)
        with self.maps.lock:
            if action == "create":
                map_id, revision = self.maps.create(request["name"], user, request.get("changes", []),
                                                    request.get("secrets"))
                reply = {"map_id": map_id}
            elif action == "push":
                revision = self.maps.push(request["map_id"], request.get("changes", []), user)
                reply = {}
            elif action == "rename":
                revision = self.maps.rename(request["map_id"], request["name"])
                reply = {}
            elif action == "delete":
                revision = self.maps.delete(request["map_id"])
                reply = {}
            elif action == "secrets":
                revision = self.maps.set_secrets(request["map_id"], request.get("secrets") or {})
                reply = {}
            elif action == "lease":
                computer = user.rpartition("(")[2].rstrip(")") if "(" in user else user
                lease = self.maps.lease(request["map_id"], _clean(request["holder"], 128), computer,
                                        _clean(request.get("kind", "gui")), time.time(),
                                        release=bool(request.get("release")), take=bool(request.get("take")))
                return {"lease": lease}  # Not a change anyone waits for
            elif action == "monitoring":
                self.maps.set_monitoring(request["map_id"], request.get("summary"), user, time.time())
                return {}  # Nor is this: NOMAD asks for it while the map is open
            else:
                raise RequestError(404, "No such request.")
        if action != "push" or request.get("changes"):
            log.info("Map %s by %s", action, user)
        self.announce(maps=revision)
        return dict(reply, revision=revision)

    def map_secrets(self, map_id):
        with self.maps.lock:
            return {"secrets": self.maps.secrets(map_id)}

    def map_monitoring(self, map_id):
        with self.maps.lock:
            return self.maps.monitoring(map_id)

    def add_traffic(self, request):
        """The Map Watcher's readings of a map's ports' traffic (API 19). Readings of deleted maps go within the
        hour."""
        map_id = int(request["map_id"])
        with self.maps.lock:
            self.maps._map(map_id)  # Still on the server
            keep = [str(item["id"]) for item in self.maps.maps()] if time.time() >= self.traffic.next_prune else None
        rows = traffic_history.clean_rows(request.get("rates"))
        added = self.traffic.add(str(map_id), rows)
        if keep is not None:
            self.traffic.prune(keep_maps=keep)
        return {"added": added}

    def map_traffic(self, query):
        """A port's traffic graph: {"points", "hourly"} (traffic_history.points)."""
        map_id = int(query["map_id"][0])
        with self.maps.lock:
            self.maps._map(map_id)
        end = float(query.get("end", [time.time()])[0])
        start = float(query.get("start", [end - 86400])[0])
        hourly = traffic_history.use_hourly(start, end)
        return {"points": self.traffic.points(str(map_id), query["device"][0], query["port"][0], start, end, hourly),
                "hourly": hourly}

    def add_hardware(self, request):
        """The Map Watcher's readings of a map's devices' hardware (API 22). Readings of deleted maps go within the
        hour."""
        map_id = int(request["map_id"])
        with self.maps.lock:
            self.maps._map(map_id)  # Still on the server
            keep = [str(item["id"]) for item in self.maps.maps()] if time.time() >= self.hardware.next_prune else None
        added = self.hardware.add(str(map_id), health_history.clean_rows(request.get("values")))
        if keep is not None:
            self.hardware.prune(keep_maps=keep)
        return {"added": added}

    def map_hardware(self, query):
        """A device's metric over time: {"points", "hourly"} (health_history.points)."""
        map_id = int(query["map_id"][0])
        with self.maps.lock:
            self.maps._map(map_id)
        end = float(query.get("end", [time.time()])[0])
        start = float(query.get("start", [end - 86400])[0])
        hourly = health_history.use_hourly(start, end)
        return {"points": self.hardware.points(str(map_id), query["device"][0], query["metric"][0], start, end,
                                               hourly), "hourly": hourly}

    # ----------------------------------------------------------------- The config archive

    def _refresh_scope(self):
        """Take the backups' devices from the tribe maps when they've changed since last time (under configs.lock).
        Returns the configs revision when that changed anything, else None."""
        with self.maps.lock:
            revision = self.maps.revision()
            if revision == self.scope_revision:
                return None
            rows = config_scope.rows_for_map_store(self.maps)
        self.scope_revision = revision
        changed = self.configs.sync_devices(rows)
        if changed and self.configs.standards():
            for device_id in changed:
                config_checks.recheck(self.configs, device_id)
        return self.configs.revision() if changed else None

    def config_changes(self, since):
        with self.configs.lock:
            scoped = self._refresh_scope()
            payload, revision = self.configs.changes_since(since)
        if scoped is not None:
            self.announce(configs=scoped)
        return dict(payload, revision=revision)

    def config_results(self, limit):
        with self.configs.lock:
            return {"results": self.configs.results(max(1, min(int(limit), 500)))}

    def config_runners(self):
        with self.configs.lock:
            return {"runners": self.configs.runners()}

    def config_version(self, version_id):
        with self.configs.lock:
            version = self.configs.version(version_id)
        if version is None:
            raise RequestError(404, "That version isn't in the config archive.")
        return {"version": version}

    def config_reviews(self, limit):
        """The newest changes with their review states, the review log, and the review settings (no config text)."""
        limit = max(1, min(int(limit), 2000))
        with self.configs.lock:
            settings = self.configs.settings()
            return {"changes": self.configs.recent(limit), "reviews": self.configs.review_log(limit),
                    "to_review": sum(self.configs.unreviewed().values()),
                    "raised": sum(self.configs.raised().values()),
                    "allow_acknowledge": bool(settings.get("allow_acknowledge"))}

    def config_pushes(self, version_id):
        with self.configs.lock:
            return {"pushes": self.configs.pushes_for_version(version_id)}

    def config_request(self, action, user, request):
        """A change to the config archive (or a claim on backups). Returns the reply; announces the new revision."""
        computer = user.rpartition("(")[2].rstrip(")") if "(" in user else user
        reply = {}
        with self.configs.lock:
            if action == "claim":
                scoped = self._refresh_scope()
                devices = self.configs.claim(_clean(request.get("holder"), 128) or computer, computer,
                                             "service" if request.get("kind") == "service" else "gui",
                                             max(1, min(int(request.get("limit", 3)), 20)),
                                             status=_clean(request.get("status"), 300), user=user)
                if scoped is not None:
                    self.announce(configs=scoped)
                return {"devices": devices}  # Claims aren't changes anyone waits for
            if action == "report":
                revision = self.configs.report_failure(request["device_id"], computer,
                                                       _clean(request.get("reason"), 500), by=user)
            elif action == "upload":
                which = request.get("which", "running")
                outcome = self.configs.upload(request["device_id"], which, request["text"], user,
                                              _clean(request.get("source")) or "manual",
                                              _clean(request.get("changed_by"), 128), _clean(request.get("name"), 200),
                                              _clean(request.get("address"), 100), _clean(request.get("platform")))
                if outcome["stored"] and which == "running":
                    config_checks.recheck(self.configs, request["device_id"])
                revision = self.configs.revision()
                reply = outcome
            elif action == "review":
                revision = self.configs.review(request["version_id"], user)
            elif action == "review_finish":
                reply = self.configs.finish_review(
                    int(request["version_id"]), user, request.get("verdicts") or [],
                    _note(request.get("reason")), float(request.get("seconds") or 0),
                    float(request["started"]) if request.get("started") else None, bool(request.get("self_review")))
                revision = reply["revision"]
            elif action == "review_close":
                revision = self.configs.close_raised(int(request["version_id"]), user, _clean(request.get("outcome")),
                                                     _note(request.get("note")))
            elif action == "acknowledge":
                reply = {"count": self.configs.acknowledge([int(item) for item in request.get("version_ids") or []],
                                                           user, _note(request.get("reason")))}
                revision = self.configs.revision()
            elif action == "push":
                self.configs.record_push(user, _clean(request.get("source"), 100), _clean(request.get("target"), 200),
                                         [_clean(item, 200) for item in request.get("names") or []],
                                         [str(line)[:500] for line in request.get("lines") or []][:5000])
                return {}  # Nothing a copy keeps: asked for when a change is reviewed
            elif action == "exclude":
                revision = self.configs.set_excluded(request["device_id"], bool(request.get("excluded")))
            elif action == "merge":
                target = _clean(request.get("target"), 200)
                revision = self.configs.merge_devices([_clean(item, 200) for item in request.get("sources") or []],
                                                      target)
                config_checks.recheck(self.configs, target)
            elif action == "forget":
                revision = self.configs.forget_devices([_clean(item, 200) for item in
                                                        request.get("device_ids") or []])
            elif action == "standard":
                name = _clean(request.get("name"), 200)
                if request.get("delete"):
                    revision = self.configs.delete_standard(name)
                else:
                    self.configs.save_standard(name, request.get("text") or "", user)
                    config_checks.recheck_all(self.configs, names={name})
                    revision = self.configs.revision()
            elif action == "settings":
                revision = self.configs.set_settings(request.get("values") or {})
            elif action == "due":
                ids = None if request.get("all") else [str(item) for item in request.get("device_ids") or []]
                reply = {"count": self.configs.make_due(ids)}
                revision = self.configs.revision()
            else:
                raise RequestError(404, "No such request.")
        if action != "report":
            log.info("Config archive %s by %s", action, user)
        self.announce(configs=revision)
        return dict(reply, revision=revision)

    # ----------------------------------------------------------------- Edits, each checked for conflicts

    def _address_row(self, network_id, ip):
        """The address's current row, or its latest deleted one (to say who freed it), or None."""
        from .store import ip_key, parse_address
        return self.store.db.execute("SELECT * FROM addresses WHERE network_id = ? AND sort_key = ? "
                                     "ORDER BY deleted, version DESC LIMIT 1",
                                     (network_id, ip_key(parse_address(ip)))).fetchone()

    @staticmethod
    def _when(row):
        return f"{row['modified'][:16].replace('T', ' ')} UTC"

    def _check_address(self, request):
        row = self._address_row(request["network_id"], request["ip"])
        expected = request.get("expected_version")
        live = row is not None and not row["deleted"]
        if expected is None and live:
            status = "reserved" if row["status"] == "reserved" else "in use"
            named = f" for {row['name']}" if row["name"] else ""
            raise ConflictError(f"{request['ip']} was just recorded as {status}{named} by {row['modified_by']} "
                                f"({self._when(row)}). Pick another address.")
        if expected is not None and not live:
            who = f" by {row['modified_by']} ({self._when(row)})" if row is not None else ""
            raise ConflictError(f"{request['ip']} was marked free{who} since you last synced.")
        if expected is not None and row["version"] != expected:
            raise ConflictError(f"{request['ip']} was changed by {row['modified_by']} ({self._when(row)}) since you "
                                "last synced. Check it again, then make your change.")

    def _check_version(self, table, item_id, expected, what):
        row = self.store.db.execute(f"SELECT * FROM {table} WHERE id = ?", (item_id,)).fetchone()
        if row is None:
            raise IpamError(f"That {what} doesn't exist on the server.")
        if row["deleted"]:
            raise ConflictError(f"That {what} was deleted by {row['modified_by']} ({self._when(row)}).")
        if expected is not None and row["version"] != expected:
            raise ConflictError(f"That {what} was changed by {row['modified_by']} ({self._when(row)}) since you last "
                                "synced. Check it again, then make your change.")

    def _edit_set_address(self, request):
        self._check_address(request)
        self.store.set_address(request["network_id"], request["ip"], request.get("status", "used"),
                               request.get("name", ""), request.get("mac", ""), request.get("description", ""),
                               request.get("fields"))

    def _edit_free_address(self, request):
        self._check_address(dict(request, expected_version=request.get("expected_version", -1)))
        self.store.free_address(request["network_id"], request["ip"])

    def _edit_add_subnet(self, request):
        self.store.add_subnet(request["network_id"], request["cidr"], request.get("name", ""),
                              request.get("gateway", ""), request.get("description", ""), request.get("fields"),
                              bool(request.get("loopbacks")))

    def _edit_update_subnet(self, request):
        self._check_version("subnets", request["subnet_id"], request.get("expected_version"), "subnet")
        self.store.update_subnet(request["subnet_id"], **request["changes"])

    def _edit_delete_subnet(self, request):
        self._check_version("subnets", request["subnet_id"], request.get("expected_version"), "subnet")
        self.store.delete_subnet(request["subnet_id"], with_addresses=bool(request.get("with_addresses")))

    def _edit_move_subnet(self, request):
        from .network_move import move
        link = request.get("link")
        move(self.store, request["network_id"], request["cidr"], request["to_network_id"],
             bool(request.get("take_nested", True)), tuple(link) if link else None)

    def _edit_take_subnets(self, request):
        from .network_move import receive
        link = request.get("link")
        receive(self.store, request["to_network_id"], request["data"], tuple(link) if link else None)

    def _edit_take_network(self, request):
        from .network_move import receive_network
        receive_network(self.store, request["data"])

    def _edit_add_network(self, request):
        self.store.add_network(request["name"], request.get("description", ""), request.get("fields"))

    def _edit_update_network(self, request):
        self._check_version("networks", request["network_id"], request.get("expected_version"), "network")
        self.store.update_network(request["network_id"], **request["changes"])

    def _edit_delete_network(self, request):
        self._check_version("networks", request["network_id"], request.get("expected_version"), "network")
        self.store.delete_network(request["network_id"])

    # ----------------------------------------------------------------- VLANs

    def _vlan_row(self, domain_id, number):
        """The VLAN's current row, or its latest deleted one (to say who deleted it), or None."""
        from .store import vlan_key
        return self.store.db.execute("SELECT * FROM vlans WHERE domain_id = ? AND sort_key = ? "
                                     "ORDER BY deleted, version DESC LIMIT 1",
                                     (domain_id, vlan_key(check_number(number)))).fetchone()

    def _check_vlan(self, request):
        """Like _check_address: a VLAN recorded since the client last synced, or changed or deleted, is a
        conflict."""
        number = check_number(request["vlan"])
        row = self._vlan_row(request["domain_id"], number)
        expected = request.get("expected_version")
        live = row is not None and not row["deleted"]
        if expected is None and live:
            named = f" ({row['name']})" if row["name"] else ""
            raise ConflictError(f"VLAN {number}{named} was just recorded by {row['modified_by']} ({self._when(row)}). "
                                "Pick another number.")
        if expected is not None and not live:
            who = f" by {row['modified_by']} ({self._when(row)})" if row is not None else ""
            raise ConflictError(f"VLAN {number} was deleted{who} since you last synced.")
        if expected is not None and row["version"] != expected:
            raise ConflictError(f"VLAN {number} was changed by {row['modified_by']} ({self._when(row)}) since you "
                                "last synced. Check it again, then make your change.")

    @staticmethod
    def _vlan_values(request):
        return dict(name=request.get("name", ""), status=request.get("status", "active"),
                    subnets=request.get("subnets") or [], description=request.get("description", ""),
                    fields=request.get("fields"))

    def _edit_add_vlan_domain(self, request):
        VlanStore(self.store).add_domain(request["name"], request.get("network_id", ""),
                                         request.get("vtp_domain", ""), request.get("description", ""),
                                         request.get("ranges"), request.get("fields"))

    def _edit_update_vlan_domain(self, request):
        self._check_version("vlan_domains", request["domain_id"], request.get("expected_version"), "VLAN domain")
        VlanStore(self.store).update_domain(request["domain_id"], **request["changes"])

    def _edit_delete_vlan_domain(self, request):
        self._check_version("vlan_domains", request["domain_id"], request.get("expected_version"), "VLAN domain")
        VlanStore(self.store).delete_domain(request["domain_id"])

    def _edit_set_vlan(self, request):
        self._check_vlan(request)
        VlanStore(self.store).set_vlan(request["domain_id"], request["vlan"], **self._vlan_values(request))

    def _edit_delete_vlan(self, request):
        self._check_vlan(dict(request, expected_version=request.get("expected_version", -1)))
        VlanStore(self.store).delete_vlan(request["domain_id"], request["vlan"])

    def _edit_set_vlans(self, request):
        """Several VLANs in one domain at once (bringing in a network map's): all, or none if any conflicts."""
        vlans = VlanStore(self.store)
        for item in request["vlans"]:
            self._check_vlan(dict(item, domain_id=request["domain_id"]))
            vlans.set_vlan(request["domain_id"], item["vlan"], **self._vlan_values(item))

    # ----------------------------------------------------------------- Subnet placement

    def _edit_set_placement(self, request):
        current = PlacementStore(self.store).placement(request["network_id"], request["cidr"])
        expected = request.get("expected_version")
        if current is not None and expected is not None and current.version != expected or \
                current is not None and expected is None:
            raise ConflictError(f"How {request['cidr']} is treated was changed by {current.modified_by} since you last "
                                "synced. Check it again, then make your change.")
        PlacementStore(self.store).set_placement(request["network_id"], request["cidr"], request.get("scope", "auto"),
                                                 bool(request.get("one_segment")), request.get("note", ""))

    def _edit_set_role(self, request):
        current = PlacementStore(self.store).role(request["network_id"], request["cidr"])
        expected = request.get("expected_version")
        if current is not None and expected is not None and current.version != expected or                 current is not None and expected is None:
            raise ConflictError(f"What {request['cidr']} is for was changed by {current.modified_by} since you last "
                                "synced. Check it again, then make your change.")
        PlacementStore(self.store).set_role(request["network_id"], request["cidr"], request.get("role", "auto"))

    def _edit_plan_move(self, request):
        PlacementStore(self.store).plan_move(request["network_id"], request["cidr"],
                                             **{name: request.get(name, default) for name, default in
                                                (("from_domain_id", ""), ("from_vlan", 0), ("from_device", ""),
                                                 ("to_domain_id", ""), ("to_vlan", 0), ("to_device", ""),
                                                 ("planned_for", ""), ("note", ""))})

    def _edit_update_move(self, request):
        self._check_version("subnet_moves", request["move_id"], request.get("expected_version"), "move")
        PlacementStore(self.store).update_move(request["move_id"], **request["changes"])

    def _edit_complete_move(self, request):
        self._check_version("subnet_moves", request["move_id"], request.get("expected_version"), "move")
        PlacementStore(self.store).complete_move(request["move_id"])

    # ----------------------------------------------------------------- Assets

    def _check_asset(self, asset_id, expected, values=None):
        """Like _check_vlan: an asset recorded since the client last synced, or changed or deleted, is a conflict, and
        so is a serial number already recorded as another asset."""
        row = self.store.db.execute("SELECT * FROM assets WHERE id = ?", (str(asset_id),)).fetchone()
        live = row is not None and not row["deleted"]
        if expected is None and live:
            raise ConflictError(f"That asset ({row['hostname'] or row['serial'] or row['model']}) was just recorded by "
                                f"{row['modified_by']} ({self._when(row)}).")
        if expected is not None and not live:
            who = f" by {row['modified_by']} ({self._when(row)})" if row is not None else ""
            raise ConflictError(f"That asset was deleted{who} since you last synced.")
        if expected is not None and row["version"] != expected:
            name = row["hostname"] or row["serial"] or row["model"] or "That asset"
            raise ConflictError(f"{name} was changed by {row['modified_by']} ({self._when(row)}) since you last synced. "
                                "Check it again, then make your change.")
        serial = (values or {}).get("serial")
        if serial:
            other = AssetStore(self.store).by_serial(serial)
            if other is not None and other.id != asset_id:
                raise ConflictError(f"Serial number {other.serial} was recorded as {asset_label(other)} by "
                                    f"{other.modified_by} ({other.modified[:16].replace('T', ' ')} UTC).")

    def _edit_set_asset(self, request):
        values = request.get("values") or {}
        self._check_asset(request["asset_id"], request.get("expected_version"), values)
        AssetStore(self.store).set_asset(request["asset_id"], **values)

    def _edit_set_assets(self, request):
        """Several assets at once (bringing in a network map's): all, or none if any conflicts."""
        assets = AssetStore(self.store)
        for item in request["assets"]:
            values = item.get("values") or {}
            self._check_asset(item["asset_id"], item.get("expected_version"), values)
            assets.set_asset(item["asset_id"], **values)

    def _edit_delete_asset(self, request):
        self._check_asset(request["asset_id"], request.get("expected_version", -1))
        AssetStore(self.store).delete_asset(request["asset_id"])

    # ----------------------------------------------------------------- Software targets

    def _edit_set_target(self, request):
        target_id, expected = request.get("target_id"), request.get("expected_version")
        targets = TargetStore(self.store)
        if target_id and expected is not None:
            self._check_version("software_targets", target_id, expected, "software target")
        elif target_id and targets.target(target_id) is not None:
            raise ConflictError("That software target was just set by someone else. Check it again, then make your "
                                "change.")
        values = request.get("values") or {}
        same = targets.by_model(values.get("model", ""))
        if same is not None and same.id != target_id:
            raise ConflictError(f"{same.modified_by} set a target for {same.model} ({same.target}) "
                                f"{same.modified[:16].replace('T', ' ')} UTC: change that one.")
        targets.set_target(target_id, **values)

    def _edit_delete_target(self, request):
        self._check_version("software_targets", request["target_id"], request.get("expected_version", -1),
                            "software target")
        TargetStore(self.store).delete_target(request["target_id"])

    # ----------------------------------------------------------------- Backups

    def backup_now(self):
        """Copy the database to the backup folder (one file a day), and remove backups past the keep limit."""
        with self.backup_lock:
            return self._backup()

    def _backup(self):
        folder = Path(self.config.get("backup_dir") or self.directory / "backups")
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / f"ipam-{datetime.date.today().isoformat()}.db"
        temporary = target.with_name(f"{target.stem}.{uuid.uuid4().hex[:8]}.tmp")
        with self.store.lock:
            destination = sqlite3.connect(temporary)
            try:
                self.store.db.backup(destination)
            finally:
                destination.close()
        replace_file(temporary, target)
        maps_target = folder / f"maps-{datetime.date.today().isoformat()}.db"
        maps_temporary = maps_target.with_name(f"{maps_target.stem}.{uuid.uuid4().hex[:8]}.tmp")
        with self.maps.lock:
            self.maps.backup(maps_temporary)
        replace_file(maps_temporary, maps_target)
        configs_target = folder / f"configs-{datetime.date.today().isoformat()}.db"
        configs_temporary = configs_target.with_name(f"{configs_target.stem}.{uuid.uuid4().hex[:8]}.tmp")
        with self.configs.lock:
            destination = sqlite3.connect(configs_temporary)
            try:
                self.configs.db.backup(destination)
            finally:
                destination.close()
        replace_file(configs_temporary, configs_target)
        keep = datetime.timedelta(days=int(self.config.get("backup_keep_days", BACKUP_KEEP_DAYS)))
        for old in [*folder.glob("ipam-*.db"), *folder.glob("maps-*.db"), *folder.glob("configs-*.db")]:
            try:
                day = datetime.date.fromisoformat(old.stem.partition("-")[2])
            except ValueError:
                continue
            if datetime.date.today() - day > keep:
                old.unlink(missing_ok=True)
        log.info("Backed up the IPAM database to %s", target)
        return target

    def _backups(self):
        while not self.stop_event.is_set():
            folder = Path(self.config.get("backup_dir") or self.directory / "backups")
            if not (folder / f"ipam-{datetime.date.today().isoformat()}.db").exists():
                try:
                    self.backup_now()
                except (OSError, sqlite3.Error) as error:
                    log.error("Backup failed: %s", error)
            self.stop_event.wait(BACKUP_CHECK_SECONDS)


class _TlsServer(http.server.ThreadingHTTPServer):
    """HTTPS with each connection's TLS handshake made on its own thread, with a time limit. (Wrapping the
    listening socket makes accept() make it, on the one thread that accepts: a single client that connects and never
    finishes its handshake, a laptop going to sleep or a port scan, stops the server taking anyone else, and Windows
    then refuses every connection, until the service is ended: it can't even stop.)"""
    daemon_threads = True
    # Not SO_REUSEADDR (http.server's default): on Windows it lets a second server listen on the port alongside one
    # still running, and Windows can go on handing connections to the old one even when it hangs, so restarting the
    # service didn't help. SO_EXCLUSIVEADDRUSE makes a second server fail to start instead, with the port in use.
    allow_reuse_address = sys.platform != "win32"

    def __init__(self, address, handler, context):
        self.context = context
        super().__init__(address, handler)

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):  # Windows: nobody else may take the port alongside
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def get_request(self):
        connection, address = self.socket.accept()
        connection.settimeout(HANDSHAKE_SECONDS)
        return connection, address

    def finish_request(self, request, client_address):
        """On the connection's own thread: the handshake, then the request."""
        try:
            connection = self.context.wrap_socket(request, server_side=True)
        except OSError as error:  # Timed out, not TLS, or the certificate refused (ssl.SSLError is an OSError)
            log.debug("TLS handshake with %s failed: %s", client_address[0], error)
            return
        try:
            connection.settimeout(IDLE_SECONDS)
            super().finish_request(connection, client_address)
        finally:
            connection.close()

    def handle_error(self, request, client_address):
        log.debug("Request from %s failed", client_address[0], exc_info=True)


class _Handler(http.server.BaseHTTPRequestHandler):
    server_app = None  # Set per server by IpamServer
    server_version = "NOMAD-IPAM"
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        log.debug("%s %s", self.client_address[0], format % args)

    def _reply(self, status, body):
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _user(self):
        user = _clean(self.headers.get("X-NOMAD-User")) or "unknown"
        computer = _clean(self.headers.get("X-NOMAD-Computer"))
        return f"{user} ({computer})" if computer else user

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_REQUEST_BYTES:
            raise RequestError(413, "That request is too large.")
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            raise RequestError(400, "The request isn't valid JSON.") from None

    def _handle(self, method):
        app = self.server_app
        try:
            role = app.role_for(self.headers.get("Authorization", ""), self.client_address[0])
            if app.config.get("moved"):
                return self._reply(410, app.moved_reply())
            url = urlparse(self.path)
            if role == VIEWER and (method != "GET" or url.path not in VIEWER_GETS):
                raise RequestError(403, "This is a viewer key: it can only read the tribe's maps and IP addresses.")
            if method == "GET" and url.path == "/api/status":
                return self._reply(200, app.status(role))
            if method == "GET" and url.path == "/api/wait":
                query = parse_qs(url.query)
                sightings_since, maps_since = query.get("sightings_since"), query.get("maps_since")
                configs_since = query.get("configs_since")
                return self._reply(200, app.wait(int(query.get("since", ["0"])[0]),
                                                 float(query.get("timeout", ["25"])[0]),
                                                 int(sightings_since[0]) if sightings_since else None,
                                                 int(maps_since[0]) if maps_since else None,
                                                 int(configs_since[0]) if configs_since else None))
            if method == "GET" and url.path == "/api/maps/changes":
                return self._reply(200, app.map_changes(int(parse_qs(url.query).get("since", ["0"])[0])))
            if method == "GET" and url.path == "/api/maps/monitoring":
                return self._reply(200, app.map_monitoring(int(parse_qs(url.query)["map_id"][0])))
            if method == "GET" and url.path == "/api/maps/traffic":
                return self._reply(200, app.map_traffic(parse_qs(url.query)))
            if method == "GET" and url.path == "/api/maps/hardware":
                return self._reply(200, app.map_hardware(parse_qs(url.query)))
            if method == "GET" and url.path == "/api/maps/secrets":
                return self._reply(200, app.map_secrets(int(parse_qs(url.query)["map_id"][0])))
            if method == "POST" and url.path.startswith("/api/maps/"):
                return self._reply(200, app.map_request(url.path[len("/api/maps/"):], self._user(), self._body()))
            if method == "GET" and url.path == "/api/configs/changes":
                return self._reply(200, app.config_changes(int(parse_qs(url.query).get("since", ["0"])[0])))
            if method == "GET" and url.path == "/api/configs/results":
                return self._reply(200, app.config_results(int(parse_qs(url.query).get("limit", ["200"])[0])))
            if method == "GET" and url.path == "/api/configs/runners":
                return self._reply(200, app.config_runners())
            if method == "GET" and url.path == "/api/configs/version":
                return self._reply(200, app.config_version(int(parse_qs(url.query)["id"][0])))
            if method == "GET" and url.path == "/api/configs/reviews":
                return self._reply(200, app.config_reviews(int(parse_qs(url.query).get("limit", ["200"])[0])))
            if method == "GET" and url.path == "/api/configs/pushes":
                return self._reply(200, app.config_pushes(int(parse_qs(url.query)["version_id"][0])))
            if method == "POST" and url.path.startswith("/api/configs/"):
                return self._reply(200, app.config_request(url.path[len("/api/configs/"):], self._user(),
                                                           self._body()))
            if method == "GET" and url.path == "/api/sightings":
                return self._reply(200, app.sightings(int(parse_qs(url.query).get("since", ["0"])[0])))
            if method == "POST" and url.path == "/api/sightings":
                return self._reply(200, app.record_sightings(self._user(), self._body()))
            if method == "GET" and url.path == "/api/log":
                return self._reply(200, app.log(int(parse_qs(url.query).get("since", ["0"])[0])))
            if method == "GET" and url.path == "/api/changes":
                since = int(parse_qs(url.query).get("since", ["0"])[0])
                return self._reply(200, app.changes(since))
            if method == "POST" and url.path == "/api/edit":
                return self._reply(200, app.edit(role, self._user(), self._body()))
            if method == "POST" and url.path == "/api/import":
                return self._reply(200, app.import_networks(role, self._user(), self._body().get("plans", [])))
            raise RequestError(404, "No such request.")
        except RequestError as error:
            self._reply(error.status, {"error": str(error)})
        except ConflictError as error:
            self._reply(409, {"error": str(error), "conflict": True})
        except (MapError, ArchiveError) as error:
            self._reply(422, {"error": str(error)})
        except IpamError as error:
            self._reply(422, {"error": str(error)})
        except (KeyError, TypeError, ValueError) as error:
            self._reply(400, {"error": f"The request is missing something or malformed ({error})."})
        except Exception:  # Report it to the client rather than dropping the connection
            log.exception("Request failed: %s %s", method, self.path)
            self._reply(500, {"error": "The server had a problem with that request; details are in its log."})

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


def _map_secret_protection():
    """How the server keeps maps' community strings: DPAPI for this computer, so the service can read them."""
    if sys.platform != "win32":
        return None, None
    from ..terminal.credentials import protect, unprotect
    return (lambda text: protect(text, machine=True)), unprotect


def log_to_file(directory=None):
    """Send the server's log to server.log in its folder (a few rotated files)."""
    directory = Path(directory or server_dir())
    directory.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(directory / "server.log", maxBytes=2_000_000, backupCount=3,
                                                   encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.addHandler(handler)
    root.setLevel(logging.INFO)


def run_in_foreground(directory=None, port=None):
    """Run the server in this console until Ctrl+C (NOMAD.exe --ipam-server), for trying it out or troubleshooting.
    In the server's own folder (directory not given), it needs administrator rights, to keep the folder's secrets
    from everyone else on the computer."""
    if directory is None and sys.platform == "win32":
        from ..system import is_admin
        from .service import secure_service_folder
        if not is_admin():
            raise SystemExit("Run NOMAD as administrator to run the IPAM server: its folder holds the tribe's "
                             "secrets, which only administrators may read.")
        secure_service_folder(server_dir())
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(message)s")
    log_to_file(directory)
    server = IpamServer(directory, port=port)
    if sys.stdout is not None:  # The packaged exe has no console
        print(f"NOMAD IPAM server on port {server.port}; press Ctrl+C to stop.")
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    try:
        while thread.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        server.stop()
        thread.join(10)
