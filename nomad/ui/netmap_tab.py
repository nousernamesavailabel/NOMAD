"""Network Map page: crawl switches, routers and firewalls over SNMP from a starting device, and draw what's
connected to what (CDP/LLDP), with the hosts on each switch port (MAC and ARP tables)."""
import datetime
import functools
import html
import ipaddress
import json
import logging
import socket
import sqlite3
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote, unquote

from PyQt5.QtCore import QSettings, Qt, QTimer, QUrl, pyqtSignal
from PyQt5.QtGui import QColor, QKeySequence
from PyQt5.QtWidgets import QAbstractItemView, QActionGroup, QApplication, QCheckBox, QComboBox, QDialog, \
    QAction, QFileDialog, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QMenu, QMessageBox, QPushButton, \
    QShortcut, QSplitter, QTabWidget, QTextBrowser, QToolButton, QVBoxLayout, QWidget

from ..exporting import write_csv as write_rows_csv
from ..ipam.client import ADMIN, current_key, is_tribe_server, tribe_name
from ..ipam.map_compare import DEVICE as DEVICE_ADDRESS, compare_map
from ..ipam.map_subnets import counts as ipam_counts, device_states, lone_loopbacks, missing_subnets, quick_missing
from ..ipam.reconcile import MAC_DIFFERS, NOT_RECORDED
from ..ipam.store import IpamError
from ..ipam.vlans import gateway_records
from ..netmap import checks, credlib, diff, export, hardware, l3, monitor, monitor_record, overlays, shared, store, \
    tunnels
from ..netmap import errdisable, watch
from ..netmap import vlan_path
from ..netmap import vlans as vlan_info
from ..netmap.details import device_details, hardware_blocks, subnet_details, vlan_blocks, vlan_port_text
from ..netmap.crawl import MAX_WORKERS, WORKERS, CrawlSettings, Crawler, apply_inventory, apply_vlans, \
    check_device, communities_for, credentials_from_json, credentials_to_json, ordered_credentials, parse_overrides, \
    read_inventory_of, read_port_status_of, read_vlans_of
from ..netmap.layout import BOTTOM, CENTER, GROUP_PAD, GROUP_TITLE, HORIZONTAL, LEFT, MIDDLE, \
    NORMAL, RESPACE_MIN_GAP, RIGHT, SPACING_NAMES, SPACINGS, STYLE_NAMES, TOP, TOP_DOWN, VERTICAL, align, arrange, \
    GRID, arrange_boxes_in_place, arrange_in_place, clear_of, distribute, merge_positions, nearest_spacing, respace, \
    ring, spacing_of
from ..netmap import mesh as mesh_module
from ..netmap.placement import places as subnet_places
from ..netmap.snap import GENTLE, GRID_NAMES, GRID_SIZES, GUIDE_STRENGTHS, MEDIUM, NORMAL, STRENGTH_NAMES, STRONG
from ..netmap.tribe import SECRETS
from ..netmap.model import BUILDING, FIREWALL, GROUP_KINDS, KIND_NAMES, \
    NETWORK_KINDS, NO_SNMP, PARENT_KIND, ROUTER, SNMP, SWITCH, UNCHECKED, UNREACHABLE, WLC, Group, Link, NetworkMap, \
    display_name, port_key
from ..snmp import V2C
from ..snmpv3 import is_v3
from ..terminal.credentials import CredentialError, protect, unprotect
from .common import OneLineLabel, SortableTableItem, StoppableThread, add_submenu, drop_empty_submenus, \
    read_only_table, release_thread, run_in_background, set_hint, table_contents
from .export_progress import error_text, run_export
from .host_menu import FIND_PORT, HostActions
from .map_ipam_dialog import RecordDialog
from .integration import IPAM, PLACEMENT, VLAN, MapNetworkDialog, TribeNetworkDialog, hub, split_key
from .integration import link as page_link
from .netmap_key import MapKeyDialog
from .netmap_counters import LinkCounters
from .netmap_errdisabled import CHECK, RECOVER, ErrdisableDialog, ErrdisabledPanel, menu_for as errdisabled_menu
from .netmap_hardware import HardwarePanel, HardwareReader
from .netmap_credentials import edit_credentials
from .menu_list import add_choices
from .netmap_monitor import NetworkMonitor
from .netmap_probes import ProbeDialog
from .netmap_progress import CrawlProgress
from .netmap_dialogs import CommunitiesDialog, CompareDialog, DeletedDevicesDialog, DeviceDialog, GroupDialog, \
    HostDialog, LinkDialog, MapChoiceDialog, ScopeDialog
from .netmap_tribe import TribeSync
from .netmap_view import GROUP_BOX, DrawingState, MapView
from .overlay_key import OverlayKey, patterned
from .netmap_vlans import VlanPanel, domain_text
from .vlan_path_dialog import VlanPathDialog
from .netmap_watch import MapWatcher
from .table_filter import TableFilter
from .theme import COLORS, accent_button
from .tribe_join_dialog import connect_to_tribe
from .tribe_switch import SwitchMenu
from .watch_autoadd import WatcherMaps

log = logging.getLogger(__name__)

MAP_FILTER = f"Network maps (*{store.EXTENSION})"
KIND_WEIGHTS = {FIREWALL: 3, ROUTER: 2, SWITCH: 1, WLC: 1}  # Breaks ties when choosing the top device
SAVE_DELAY_MS = 1000
WATCHER_REFRESH_MS = 5000  # How often the Map Watcher's monitoring of the map open is read again on this computer
WATCHER_FETCH_SECONDS = 60  # How often it's fetched from the tribe (a tribe map the Watcher here doesn't monitor)
UNDO_LIMIT = 100  # Layout changes Undo can go back through
DEFAULTS = {"max_hops": 6, "max_devices": 500, "timeout": 2000}
# How a map is crawled, kept with each map (a map on this computer's in its file, a tribe map's on the server, where
# v3_first goes with its credentials); NOMAD's last-used ones start a new map
CRAWL_NAMES = ("scope", "max_hops", "max_devices", "version", "timeout", "collect_hosts", "trace", "workers",
               "v3_first")
STRENGTH_TIPS = {GENTLE: "Pulls only when it's almost lined up, and only to what's right beside it.",
                 NORMAL: "Pulls from a few pixels away, to what's near it.",
                 STRONG: "Pulls from further away, and to what's further round it."}
ALIGNMENTS = [("Align Left", LEFT), ("Align Center", CENTER), ("Align Right", RIGHT), None, ("Align Top", TOP),
              ("Align Middle", MIDDLE), ("Align Bottom", BOTTOM)]
GROUP_LINKS_SHOWN = 20
GRAPH_LINK = "graph:"  # The details pane's Graph link beside a port: graph:<port, quoted>
OVERLAY_ITEMS = 60  # A device's Overlay menu lists this many of its VRFs (Highlight VLAN and Subnet list them all)
CHECK_WORKERS = 8  # Devices added by hand asked over SNMP at once
DETAILS_WIDTH = 260  # The details pane beside the map, at first and when Show Details opens it again
OPEN_MAP, FILE_MAP, TRIBE_MAP, NEW_MAP = "open", "file", "tribe", "new"  # Where Add Device to Map puts one


def ip_sort_key(text):
    try:
        return (0, int(ipaddress.ip_address(text.split(",")[0].strip())))
    except ValueError:
        return (1, text.lower())


def parse_seeds(text):
    return [item for item in text.replace(",", " ").split() if item]


class CrawlThread(StoppableThread):
    progress = pyqtSignal(str)
    event = pyqtSignal(str, object)  # A Crawler event: kind, details
    crawled = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, settings, known=None, parent=None):
        super().__init__(parent)
        self.settings, self.known = settings, known  # known: the map Crawl from Here adds to

    def run(self):
        try:
            seeds = []
            for seed in self.settings.seeds:
                try:
                    seeds.append(str(ipaddress.ip_address(seed)))
                except ValueError:
                    try:
                        seeds.append(socket.gethostbyname(seed))
                    except OSError:
                        self.failed.emit(f"Couldn't find '{seed}'. Enter an IP address or a name DNS knows.")
                        return
            self.settings.seeds = seeds
            network_map = Crawler(self.settings, should_stop=lambda: self.stopping, progress=self.progress.emit,
                                  events=lambda kind, *details: self.event.emit(kind, details),
                                  known=self.known).run()
        except Exception as error:  # Shown to the user rather than lost
            log.exception("Network map crawl failed")
            self.failed.emit(f"The crawl failed: {error}")
            return
        self.crawled.emit(network_map)


class CheckThread(StoppableThread):
    """Asks devices added by hand whether they answer SNMP (or only ping), as a crawl would, a few at once."""
    checked = pyqtSignal(str, str, object)  # Device key, the address asked, crawl.Check

    def __init__(self, settings, targets, checker, parent=None, pingers=None):
        super().__init__(parent)
        self.settings, self.targets, self.checker = settings, targets, checker  # targets: [(key, address)]
        self.pingers = dict(pingers or {})  # Key -> what checks it instead of ping (a web server's TCP 443)

    def run(self):
        def ask(target):
            key, address = target
            if self.stopping:
                return
            try:
                pinger = self.pingers.get(key)
                if pinger is not None:
                    result = self.checker(self.settings, address, pinger=pinger)
                else:
                    result = self.checker(self.settings, address)
            except Exception:  # One device's trouble shouldn't stop the rest
                log.exception("Checking %s over SNMP failed", address)
                return
            if not self.stopping:
                self.checked.emit(key, address, result)

        with ThreadPoolExecutor(max_workers=max(1, min(CHECK_WORKERS, len(self.targets)))) as executor:
            list(executor.map(ask, self.targets))


class VlanReadThread(CheckThread):
    """Reads just the VLANs (and IP interfaces) of the switches on the map, a few at once: Read VLANs Again."""


class HardwareReadThread(CheckThread):
    """Reads just the hardware and software of devices on the map (chassis, parts, serial numbers), a few at once:
    Read Hardware Again."""


class NetworkMapTab(QWidget):
    map_shown = pyqtSignal()  # The map open was drawn again (another opened, mapped again, changed, read again)
    routes_read = pyqtSignal(int, int)  # Read Routes Again finished: devices read, devices that didn't answer
    ipam_network_changed = pyqtSignal()  # The open map was said to be of another IPAM network
    # A crawl, Crawl from Here or Read Hardware Again finished with the map saved: the Assets page brings its hardware
    # in (when it's set to)
    hardware_found = pyqtSignal()

    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.worker = None
        self.network_map = None
        self.map_path = None
        self.config_notes = {}  # The Editor page's: devices whose configuration changed, or that fail a standard
        # The map open's SNMP credentials (from the library, or a tribe map's own): what everything that reads SNMP
        # for the map uses
        self.communities, self.overrides = ["public"], []
        self.v3_users, self.v3_first = [], True  # SNMPv3 users (V3Users) to try too, and whether before communities
        # This computer's SNMP credentials and the maps each is used on
        self.library = credlib.Library([credlib.Entry("public")])
        self.crawl_defaults = {}  # The last-used CRAWL_NAMES values: a new map starts with them
        # The record ID the map open gets when its credentials are first set apart (a new map's, or one without one)
        self.new_record_id = uuid.uuid4().hex
        self.watcher_maps = WatcherMaps(self)  # Gives the Map Watcher service the maps made here, if it takes them
        self.answered = {}  # Address -> the community or V3User it answered to (this session's, never in the map file)
        self.version, self.timeout = V2C, DEFAULTS["timeout"]
        self.scope, self.max_hops, self.max_devices = [], DEFAULTS["max_hops"], DEFAULTS["max_devices"]
        self.collect_hosts = True
        self.trace = True
        self.workers = WORKERS
        self.l3_nodes = {}
        self.l3_links = []
        self.l3_stale = False  # The logical view's subnets need annotate_l3 when it's next shown
        self.arrange_style = TOP_DOWN
        self.arrange_spacing = NORMAL  # How far apart Re-arrange puts things
        self.last_arranged = None  # ((view, keys, group keys), style, spacing) of the last Arrange Selected
        self.keep_groups = True  # Re-arrange lays out each site, building and room in its own box
        self.compare_dialog = None
        self.key_dialog = None
        self.extending = False  # The crawl running adds to the map open (Crawl from Here)
        self.live_map = None  # The map so far, drawn while a crawl runs
        self.live_positions = {}
        self.crawled_map = False
        self.crawl_progress = CrawlProgress(self)
        self.monitor = NetworkMonitor(self)
        self.monitor.access = self.probe_access
        self.probe_dialog = None  # Monitor from a Router (made the first time it's used, then kept)
        self.counters = LinkCounters(self)  # While monitoring: the links' traffic and errors, and the tunnels
        self.hardware = HardwareReader(self)  # While monitoring (or Read Now): the devices' CPU, fans, temperatures...
        self.tunnels_seen = None  # While monitoring: (map, tunnels.by_ends) at the last poll, for the log
        self.stp_reading = None  # While the Spanning Tree overlay's switches are read: {"map", "vlan", "views"...}
        self.tribe_map_id = None  # The tribe map open (None: a map file, or none)
        self.unopened = ""  # The map open last time, when it couldn't be reopened: still the one to try next time
        self.restoring_switches = False  # Turning Monitor and Watch back on as they were: nothing new to note
        self.tribe_seen = None  # Its items as last loaded or saved here: saves send only what changed from them
        self.tribe_reload_waiting = False  # Others' changes held back (a dialog open, a drag): one retry is due
        self.tribe = TribeSync(self, key_loader=self.tribe_key)
        self.ipam_news = ([], [], [])  # (device keys, addresses, CIDRs) watching found IPAM lacks, to review
        self.watcher = MapWatcher(self)
        self.record_shown = None  # The name of the monitoring record the Monitor is keeping (monitor_record)
        self.watcher_wanted = None  # The record name the Map Watcher's monitoring is being fetched for
        self.watcher_applied = None  # (record name, the summary's "updated" or None if fetched, when) shown last
        self.watcher_timer = QTimer(self)
        self.watcher_timer.setInterval(WATCHER_REFRESH_MS)
        self.watcher_timer.timeout.connect(self.refresh_watcher)
        self.host_actions = HostActions(window, self)
        self.check_threads = []  # Asking devices added by hand over SNMP
        self.checking = set()  # Keys of the devices being asked
        self.announce = set()  # Of those, the ones to say what was found for (one added or asked again)
        # (Key, address) of devices marked unreachable that were asked again because monitoring has them up: once each
        self.rechecked = set()
        self.show_added = False  # Add Device to Map (from other pages) shows the map afterwards
        self.check_device = check_device  # What asks one (tests swap in the fake network)
        self.read_vlans = read_vlans_of  # What reads one's VLANs (tests swap in the fake network)
        self.read_hardware = read_inventory_of  # And its hardware
        self.hardware_reading = None  # While Read Hardware Again runs: {"map", "read", "failed"}
        self.vlan_reading = None  # While Read VLANs Again runs: {"map", "read", "failed", "lines"}
        self.carry_dialog = None  # Carry VLAN (made the first time it's used, then kept)
        self.errdisable_dialog = None  # Recover Port / Check Err-disabled Ports over SSH, while open
        self.errdisabled_tags = True  # Err-disabled ports shown on the map (Overlay > Show Err-disabled Ports)
        self.mesh_hubs = True  # Full meshes drawn as hubs on both views (Re-arrange > Show Full Meshes as Hubs)
        self.errdisabled_seen = (None, {})  # (Which map, errdisable.snapshot) for the Monitor log's changes
        self.read_port_status = read_port_status_of  # What Recover Port reads ports with (tests swap in a fake)
        self.save_timer = QTimer(self)
        self.save_timer.setSingleShot(True)
        self.save_timer.setInterval(SAVE_DELAY_MS)
        self.save_timer.timeout.connect(self.save_positions)
        # Undo and Redo: the layout (where everything is on both views, and which group each device is in) before
        # each change, and the changes undone; layout_now is the layout as it is
        self.undo_stack, self.redo_stack = [], []
        self.layout_now = None
        self.restoring = False
        self.vlan_shown = None  # (VLAN, VTP domain) highlighted on the physical view, or None
        self.overlay_shown = None  # (overlays kind, its argument) shown on the physical view instead, or None
        self.init_ui()
        window.adapter_changed.connect(lambda _: self.update_gateway_button())
        window.snapshot_changed.connect(lambda _: self.update_gateway_button())
        self.tribe.synced.connect(self.on_tribe_synced)
        self.tribe.status_changed.connect(self.update_tribe_label)
        self.watcher.applied.connect(self.watch_applied)
        self.watcher.status_changed.connect(self.update_watch_label)
        self.update_gateway_button()
        self.update_buttons()

    def init_ui(self):
        layout = QVBoxLayout(self)
        self.seeds_input = QLineEdit()
        self.seeds_input.setPlaceholderText("Core switch or gateway to start from (IP addresses or names, separated "
                                            "by commas)")
        self.gateway_button = QPushButton("Adapter's Gateway")
        self.communities_button = QPushButton("SNMP Credentials...")
        self.communities_button.setToolTip("The SNMP community strings and SNMPv3 users to try, including ones for "
                                           "particular subnets. A tribe map's are shared with everyone in the tribe.")
        self.scope_button = QPushButton("Scope...")
        self.scope_button.setToolTip("Which subnets the crawl may go into, how many hops, and whether to read "
                                     "MAC tables for hosts and traceroute for the logical view.")
        self.start_button = accent_button("Start")
        self.start_button.setToolTip("Read each device's CDP/LLDP neighbors over SNMP, then theirs, and so on.")
        self.stop_button = QPushButton("Stop")
        self.crawl_row = QWidget()  # Where to start from, Start and Stop
        crawl_row = QHBoxLayout(self.crawl_row)
        crawl_row.setContentsMargins(0, 0, 0, 0)
        crawl_row.addWidget(QLabel("Start from:"))
        crawl_row.addWidget(self.seeds_input, 1)
        for widget in (self.gateway_button, self.communities_button, self.scope_button, self.start_button,
                       self.stop_button):
            crawl_row.addWidget(widget)

        self.status_label = OneLineLabel(wraps=True)

        self.new_button = QPushButton("New Map")
        self.new_button.setToolTip("Put the map away and start a new one: enter where to start from and press "
                                   "Start. The map that was open is left as it is (open it again from Recent, or "
                                   "Tribe).")
        self.open_button = QPushButton("Open...")
        self.recent_button = QToolButton()
        self.recent_button.setText("Recent")
        self.recent_button.setPopupMode(QToolButton.InstantPopup)
        self.recent_menu = QMenu(self.recent_button)
        self.recent_menu.aboutToShow.connect(self.fill_recent_menu)
        self.recent_button.setMenu(self.recent_menu)
        self.save_button = QPushButton("Save As...")
        self.export_button = QToolButton()
        self.export_button.setText("Export")
        self.export_button.setPopupMode(QToolButton.InstantPopup)
        self.export_menu = QMenu(self.export_button)
        self.export_menu.addAction("Picture (PNG)...", self.export_png)
        self.export_menu.addAction("Drawing (SVG)...", self.export_svg)
        self.export_menu.addAction("Page (PDF)...", self.export_pdf)
        self.export_menu.addAction("Page for Printing (PDF)...", self.export_print_pdf)
        self.export_menu.addAction("draw.io / Visio (.drawio)...", self.export_drawio)
        self.export_menu.addSeparator()
        self.export_menu.addAction("Devices (CSV)...", lambda: self.export_csv("devices"))
        self.export_menu.addAction("Links (CSV)...", lambda: self.export_csv("links"))
        self.export_menu.addAction("Hosts (CSV)...", lambda: self.export_csv("hosts"))
        self.export_menu.addAction("VLANs (CSV)...", self.export_vlans_csv)
        self.export_menu.addAction("VLAN Notes and Warnings (CSV)...", self.export_vlan_checks_csv)
        self.export_button.setMenu(self.export_menu)
        self.compare_button = QToolButton()
        self.compare_button.setText("Compare")
        self.compare_button.setToolTip("Compare this map with an earlier one: devices and links that appeared or "
                                       "went away, and hosts that moved port.")
        self.compare_button.setPopupMode(QToolButton.InstantPopup)
        self.compare_menu = QMenu(self.compare_button)
        self.compare_menu.aboutToShow.connect(self.fill_compare_menu)
        self.compare_button.setMenu(self.compare_menu)
        self.ipam_network_button = QPushButton("IPAM Network...")
        self.ipam_network_button.setToolTip("Which IPAM network the map is of: the VLANs and Subnet Placement pages "
                                            "check that network against it, and opening the map opens the network "
                                            "on the IP Addresses, VLANs and Subnet Placement pages.")
        self.ipam_network_button.clicked.connect(self.choose_ipam_network)
        self.ipam_record_button = QPushButton("Record in IPAM...")
        self.ipam_record_button.setToolTip("Record the addresses of the map's devices and hosts that its IPAM "
                                           "network doesn't have (or has with another MAC address): you see them "
                                           "first and tick what to record.")
        self.ipam_record_button.clicked.connect(self.record_map_in_ipam)  # Not record_in_ipam: clicked passes False
        self.find_input = QLineEdit()
        self.find_input.setClearButtonEnabled(True)
        self.fit_button = QPushButton("Fit")
        self.fit_button.setToolTip("Zoom to show the whole map. Scroll to zoom, and drag the background to move "
                                   "around.")
        self.arrange_button = QToolButton()
        self.arrange_button.setText("Re-arrange")
        self.arrange_button.setPopupMode(QToolButton.MenuButtonPopup)
        self.arrange_button.setToolTip("Lay the map out again, forgetting where devices were dragged to. The arrow "
                                       "chooses how (top to bottom, bottom to top, left to right, right to left, a "
                                       "grid or a circle, with each site, building and room in its own box) and how "
                                       "far apart, and arranges or lines up just the devices selected.")
        self.arrange_menu = QMenu(self.arrange_button)
        self.arrange_menu.aboutToShow.connect(self.fill_arrange_menu)
        self.arrange_button.setMenu(self.arrange_menu)
        self.snap_button = QToolButton()
        self.snap_button.setText("Snap")
        self.snap_button.setCheckable(True)
        self.snap_button.setChecked(True)
        self.snap_button.setPopupMode(QToolButton.MenuButtonPopup)
        self.snap_button.setToolTip("Snap what you drag on the map: to line up with what's round it, or be spaced "
                                    "like it, with pink guides showing where, and to a grid if you want one. The "
                                    "arrow chooses which, the grid's size, and snaps devices already placed onto the "
                                    "grid. Hold Alt while dragging to place something freely. Ctrl+G turns the grid "
                                    "on and off; the arrow keys move what's selected a grid step (with Shift, one "
                                    "step at a time).")
        self.snap_menu = QMenu(self.snap_button)
        self.snap_menu.aboutToShow.connect(self.fill_snap_menu)
        self.snap_button.setMenu(self.snap_menu)
        self.snap_grid, self.snap_guides, self.grid_size, self.guide_strength = False, True, MEDIUM, NORMAL
        self.tribe_button = QToolButton()
        self.tribe_button.setText("Tribe")
        self.tribe_button.setToolTip("Maps shared with the tribe through the IPAM server: everyone with the tribe key "
                                     "sees the same map, and changes anyone makes reach the others.")
        self.tribe_button.setPopupMode(QToolButton.InstantPopup)
        self.tribe_menu = QMenu(self.tribe_button)
        self.tribe_menu.aboutToShow.connect(self.fill_tribe_menu)
        self.switch_tribe_menu = QMenu("Switch Tribe", self)  # In the Tribe menu
        self.tribe_switcher = SwitchMenu(self.switch_tribe_menu, self.window)
        self.tribe_button.setMenu(self.tribe_menu)
        self.key_button = QPushButton("Key")
        self.key_button.setToolTip("What the map's colors, outlines and line styles mean.")
        self.key_button.clicked.connect(self.show_key)
        self.monitor_check = QCheckBox("Monitor")
        self.monitor_check.setToolTip("Ping the devices on the map every so often, show which are up or down, and "
                                      "log when one goes down or comes back (on the Monitor tab). Keeps going on "
                                      "other pages while NOMAD is open.")
        self.interval_combo = QComboBox()
        for seconds in monitor.INTERVALS:
            self.interval_combo.addItem(f"every {monitor.duration_text(seconds)}", seconds)
        self.interval_combo.setCurrentIndex(monitor.INTERVALS.index(monitor.DEFAULT_INTERVAL))
        self.interval_combo.setToolTip("How often to ping each device.")
        self.monitor_label = OneLineLabel()
        self.monitor_label.hide()  # Until there's something to say
        self.watch_check = QCheckBox("Watch")
        self.watch_check.setToolTip("Watch for devices and hosts plugged into the network, and add them to the map "
                                    "as they appear, tagged NEW (see the Watch tab). Keeps going on other pages "
                                    "while NOMAD is open.")
        self.watch_label = OneLineLabel()
        self.watch_label.hide()
        self.status_slack = QWidget()  # What the news leave of their room on the compact bar (fit_statuses)
        self.status_slack.setFixedWidth(0)
        self.overlay_button = QToolButton()
        self.overlay_button.setText("Overlay")
        self.overlay_button.setToolTip("Show something over the physical view: a VLAN, VRF or subnet, what one "
                                       "failure would cut off, trunk problems, or devices colored by model, software "
                                       "version, site... One at a time; Esc puts the map back.")
        self.overlay_button.setPopupMode(QToolButton.InstantPopup)
        self.overlay_menu = QMenu(self.overlay_button)
        self.overlay_menu.aboutToShow.connect(self.fill_overlay_menu)
        self.overlay_submenus = []
        self.overlay_button.setMenu(self.overlay_menu)
        self.tunnels_check = QCheckBox("Show Tunnels")
        self.tunnels_check.setChecked(True)
        self.tunnels_check.setToolTip("Draw the tunnels between the map's routers (GRE, IPsec VTI, DMVPN) as dashed "
                                      "lines: green up, amber up but not encrypted, red down, gray not known. Found "
                                      "by the crawl over SNMP (TUNNEL-MIB and the routers' IKE sessions), and on "
                                      "the VPNs page when it has read them. Overlay > VPN Tunnels shows just them.")
        self.hosts_check = QCheckBox("Show Hosts")
        self.hosts_check.setToolTip("Show every switch's hosts, a box per port with each host's VLAN. Or double-click "
                                    "one switch to show just its hosts.")
        self.details_check = QCheckBox("Show Details")
        self.details_check.setChecked(True)
        self.details_check.setToolTip("Show the details pane beside the map, about what's selected. Untick it to give "
                                      "the map the room.")
        self.undo_button = QPushButton("Undo")
        self.undo_button.setToolTip("Put devices back where they were before the last move, re-arrange or "
                                    "alignment, or the last change to the sites, buildings and rooms (Ctrl+Z).")
        self.redo_button = QPushButton("Redo")
        self.redo_button.setToolTip("Do again what Undo undid (Ctrl+Y or Ctrl+Shift+Z).")
        # The compact bar's: the map file's buttons in one menu, and the crawl row shown when wanted
        self.map_button = QToolButton()
        self.map_button.setText("Map")
        self.map_button.setToolTip("Crawl (start from, credentials, scope), New, Open, Recent, Save As, Export, "
                                   "Compare, the map's IPAM network, the tribe's maps, and Monitor from a Router.")
        self.map_button.setPopupMode(QToolButton.InstantPopup)
        self.map_menu = QMenu(self.map_button)
        self.map_button.setMenu(self.map_menu)
        self.build_map_menu()
        self.crawl_button = QToolButton()
        self.crawl_button.setText("Crawl")
        self.crawl_button.setCheckable(True)
        self.crawl_button.setToolTip("Show where to start from, to map again or crawl from another switch (it's "
                                     "shown anyway while there's no map, or a crawl's running).")
        self.crawl_button.toggled.connect(lambda _: self.update_crawl_row())
        self.tribe_label = QLabel()
        self.tribe_label.hide()
        self.top_bar = QWidget()  # The rows above the map: compact or classic (lay_out_top_bar)
        self.top_bar_layout = QVBoxLayout(self.top_bar)
        self.top_bar_layout.setContentsMargins(0, 0, 0, 0)
        self.spare = QWidget(self)  # Holds the buttons the arrangement showing doesn't use
        self.spare.hide()
        self.compact_top = True
        self.lay_out_top_bar()
        layout.addWidget(self.top_bar)
        # Which IPAM network the map is of, when that's worth saying: none, or not the one the other pages are on
        self.network_bar = QWidget()
        self.network_bar.setObjectName("networkBar")
        self.network_bar.setStyleSheet(f"#networkBar {{ background: {COLORS['warning_background']}; border: 1px "
                                       f"solid {COLORS['warning']}; }}")
        bar = QHBoxLayout(self.network_bar)
        bar.setContentsMargins(8, 3, 8, 3)
        self.network_bar_label = QLabel()
        self.network_bar_label.setWordWrap(True)
        self.network_open_button = QPushButton()
        self.network_open_button.clicked.connect(self.open_network_map)
        self.network_back_button = QPushButton()
        self.network_back_button.setToolTip("Put the IP Addresses, VLANs and Subnet Placement pages back on the "
                                            "map's network.")
        self.network_back_button.clicked.connect(self.back_to_map_network)
        self.network_set_button = QPushButton("IPAM Network...")
        self.network_set_button.clicked.connect(self.choose_ipam_network)
        bar.addWidget(self.network_bar_label, 1)
        for button in (self.network_open_button, self.network_back_button, self.network_set_button):
            bar.addWidget(button)
        self.network_bar.hide()
        self.map_networks = {}  # Saved map file -> (when it was changed, the IPAM network it's of)
        layout.addWidget(self.network_bar)

        self.tabs = QTabWidget()
        self.view = MapView()
        self.l3_view = MapView()
        self.devices_table = read_only_table(export.DEVICE_COLUMNS)
        self.links_table = read_only_table(export.LINK_COLUMNS)
        self.hosts_table = read_only_table(export.HOST_COLUMNS + ["IPAM"])  # IPAM: what the map's network has
        self.vlan_panel = VlanPanel()
        self.vlan_panel_gateways = []  # The recorded gateways (GatewayRecords.entries) the VLANs tab shows
        self.hardware_panel = HardwarePanel(self, self.hardware)
        self.errdisabled_panel = ErrdisabledPanel()
        self.tabs.addTab(self.view, "Physical (L2)")
        self.tabs.addTab(self.l3_view, "Logical (L3)")
        self.tabs.addTab(self.devices_table, "Devices")
        self.tabs.addTab(self.links_table, "Links")
        self.tabs.addTab(self.hosts_table, "Hosts")
        self.tabs.addTab(self.vlan_panel, "VLANs")
        self.tabs.addTab(self.hardware_panel, "Hardware")
        self.tabs.addTab(self.errdisabled_panel, "Err-disabled")
        self.tabs.addTab(self.crawl_progress.tab, "Crawl")
        self.tabs.addTab(self.monitor.tab, "Monitor")
        self.tabs.addTab(self.watcher.tab, "Watch")
        self.table_names = {self.devices_table: "Devices", self.links_table: "Links", self.hosts_table: "Hosts"}
        self.table_filters = {table: TableFilter(table, lambda shown, total, table=table:
                                                 self.show_filtered_count(table, shown, total))
                              for table in self.table_names}
        self.table_names[self.vlan_panel] = "VLANs"  # Its find box filters its VLANs
        self.table_filters[self.vlan_panel] = TableFilter(self.vlan_panel.table, self.show_vlan_filter_count)
        self.table_names[self.hardware_panel] = "Hardware"  # Its find box filters its devices
        self.table_filters[self.hardware_panel] = TableFilter(self.hardware_panel.table,
                                                              self.show_hardware_filter_count)
        self.hardware_panel.table_filter = self.table_filters[self.hardware_panel]
        self.table_names[self.errdisabled_panel] = "Err-disabled"  # Its find box filters its ports
        self.table_filters[self.errdisabled_panel] = TableFilter(self.errdisabled_panel.table,
                                                                 self.show_errdisabled_filter_count)
        self.errdisabled_panel.recover_requested.connect(self.recover_errdisabled)
        self.errdisabled_panel.check_requested.connect(self.check_errdisabled)
        self.errdisabled_panel.show_requested.connect(self.show_errdisabled_port)
        self.errdisabled_panel.menu_requested.connect(self.show_errdisabled_menu)
        self.details = QTextBrowser()
        self.details_shown = (None, None)  # The selection and HTML showing, so a refresh can keep the scroll
        self.details.setOpenLinks(False)
        self.details.anchorClicked.connect(self.on_details_link)
        self.splitter = QSplitter(Qt.Horizontal)
        self.splitter.addWidget(self.tabs)
        self.splitter.addWidget(self.details)
        self.splitter.setStretchFactor(0, 4)
        self.splitter.setStretchFactor(1, 1)
        self.splitter.setSizes([900, DETAILS_WIDTH])
        self.details_check.toggled.connect(self.show_details_pane)
        self.splitter.splitterMoved.connect(self.on_splitter_moved)
        self.vlan_bar = QWidget()  # While a VLAN is highlighted: which, and how to stop
        vlan_row = QHBoxLayout(self.vlan_bar)
        vlan_row.setContentsMargins(0, 0, 0, 0)
        self.vlan_label = QLabel()
        self.vlan_label.setWordWrap(True)
        self.overlay_key = OverlayKey()  # A key with patterns, under the label (which then leaves it out)
        self.overlay_key.hide()
        self.vlan_clear_button = QPushButton("Show All")
        self.vlan_clear_button.setToolTip("Stop highlighting the VLAN, or showing the overlay (Esc).")
        vlan_text = QVBoxLayout()
        vlan_text.setContentsMargins(0, 0, 0, 0)
        vlan_text.setSpacing(3)
        vlan_text.addWidget(self.vlan_label)
        vlan_text.addWidget(self.overlay_key)
        vlan_row.addLayout(vlan_text, 1)
        vlan_row.addWidget(self.vlan_clear_button)
        self.vlan_bar.hide()
        layout.addWidget(self.vlan_bar)
        layout.addWidget(self.splitter, 1)
        self.show_details(None)
        self.vlan_clear_button.clicked.connect(self.clear_vlan)
        self.vlan_panel.highlight_requested.connect(self.highlight_vlan)
        self.vlan_panel.show_requested.connect(self.show_vlan_finding)
        self.vlan_panel.add_to_database_requested.connect(self.add_vlans_to_database)
        self.vlan_panel.read_requested.connect(self.read_vlans_again)
        self.vlan_panel.vlans_page_requested.connect(self.show_vlans_page)
        self.vlan_panel.carry_requested.connect(self.carry_vlan_from_panel)
        self.vlan_panel.export_requested.connect(self.export_table)

        self.gateway_button.clicked.connect(self.use_gateway)
        self.communities_button.clicked.connect(self.edit_communities)
        self.scope_button.clicked.connect(self.edit_scope)
        self.start_button.clicked.connect(lambda: self.start())
        self.seeds_input.returnPressed.connect(lambda: self.start())
        self.stop_button.clicked.connect(self.stop)
        self.new_button.clicked.connect(lambda: self.new_map())
        self.open_button.clicked.connect(self.open_map)
        self.save_button.clicked.connect(self.save_map_as)
        self.find_input.returnPressed.connect(self.on_find_return)
        self.find_input.textChanged.connect(self.on_find_text)
        self.find_texts = {}  # Sub-tab -> what was in the find box there: each tab has its own
        self.find_owner = self.tabs.currentWidget()
        self.tabs.currentChanged.connect(self.on_subtab_changed)
        self.set_find_placeholder()
        self.fit_button.clicked.connect(lambda: self.current_view().fit())
        self.undo_button.clicked.connect(self.undo)
        self.redo_button.clicked.connect(self.redo)
        for keys, handler in ((QKeySequence.Undo, self.undo), ("Ctrl+Y", self.redo), ("Ctrl+Shift+Z", self.redo)):
            QShortcut(QKeySequence(keys), self, context=Qt.WidgetWithChildrenShortcut).activated.connect(handler)
        QShortcut(QKeySequence("Esc"), self, context=Qt.WidgetWithChildrenShortcut).activated.connect(
            self.on_escape)
        self.arrange_button.clicked.connect(lambda: self.rearrange())
        self.snap_button.toggled.connect(self.on_snap_toggled)
        QShortcut(QKeySequence("Ctrl+G"), self, context=Qt.WidgetWithChildrenShortcut).activated.connect(
            self.toggle_grid)
        self.hosts_check.toggled.connect(self.view.set_all_hosts_shown)
        self.tunnels_check.toggled.connect(self.show_map_tunnels)
        self.monitor_check.toggled.connect(self.on_monitor_toggled)
        self.watch_check.toggled.connect(self.on_watch_toggled)
        self.interval_combo.currentIndexChanged.connect(
            lambda _: self.monitor.set_interval(self.interval_combo.currentData()))
        self.monitor.statuses_changed.connect(self.show_statuses)
        self.monitor.polled.connect(self.counters.poll_now)
        self.counters.updated.connect(self.on_counters_updated)
        self.monitor.polled.connect(self.hardware.poll_if_due)
        self.hardware.updated.connect(self.on_hardware_updated)
        self.hardware.log_line.connect(self.monitor.log)
        self.hardware_panel.show_requested.connect(self.show_device_key)
        self.hardware_panel.overlay_requested.connect(self.show_hardware_overlay)
        self.monitor.probes_button.clicked.connect(self.show_probes)
        for view in (self.view, self.l3_view):
            view.selection_changed.connect(self.show_details)
            view.positions_changed.connect(self.save_timer.start)
            view.positions_changed.connect(self.record_layout)
            view.context_requested.connect(self.show_device_menu)
            view.drag_refused.connect(self.on_drag_refused)
            view.mesh_context_requested.connect(self.show_mesh_menu)
        self.view.group_context_requested.connect(self.show_group_menu)
        self.view.groups_changed.connect(self.groups_toggled)
        self.view.devices_dropped.connect(self.on_devices_dropped)
        self.devices_table.itemDoubleClicked.connect(lambda item: self.show_on_map("device", item.row()))
        self.links_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        for table, handler in ((self.devices_table, self.show_devices_table_menu),
                               (self.links_table, self.show_links_table_menu)):
            table.setContextMenuPolicy(Qt.CustomContextMenu)
            table.customContextMenuRequested.connect(handler)
        self.hosts_table.itemDoubleClicked.connect(lambda item: self.show_on_map("host", item.row()))
        self.hosts_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.hosts_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.hosts_table.customContextMenuRequested.connect(self.show_hosts_table_menu)
        delete = QShortcut(QKeySequence.Delete, self.hosts_table, context=Qt.WidgetShortcut)
        delete.activated.connect(lambda: self.delete_hosts(self.selected_table_hosts()))
        for widget, selected in ((self.devices_table, self.selected_table_devices),
                                 (self.view, self.view.selected_keys), (self.l3_view, self.l3_view.selected_keys)):
            delete = QShortcut(QKeySequence.Delete, widget, context=Qt.WidgetShortcut)
            delete.activated.connect(lambda selected=selected: self.delete_devices(selected()))
        self.view.port_context_requested.connect(self.show_port_menu)
        self.view.background_context_requested.connect(self.show_background_menu)
        self.view.link_context_requested.connect(self.show_link_menu)
        self.view.link_drawn.connect(lambda a, b: self.add_link(a, b))

    def lay_out_top_bar(self):
        """Put the rows above the map in the compact arrangement (one row of buttons, the map file's in the Map menu;
        the crawl row only while it's wanted; a one-line status, the whole of it in its tooltip) or the classic one
        (the crawl row, the status, the map file's buttons with Monitor and Watch, then the find box and the view's
        tools)."""
        layout = self.top_bar_layout
        old = []
        while layout.count():
            widget = layout.takeAt(0).widget()
            if widget is not None and widget.property("tool_row"):
                old.append(widget)
        rows = []

        def row(*items):
            widget = QWidget(self.top_bar)
            widget.setProperty("tool_row", True)
            line = QHBoxLayout(widget)
            line.setContentsMargins(0, 0, 0, 0)
            for item in items:
                if item is None:
                    line.addStretch(1)
                elif isinstance(item, int):
                    line.addSpacing(item)
                else:
                    line.addWidget(item, 1 if item is self.find_input else 0)
            rows.append(widget)

        file_buttons = [self.new_button, self.open_button, self.recent_button, self.save_button, self.export_button,
                        self.compare_button, self.ipam_network_button, self.ipam_record_button, self.tribe_button,
                        self.key_button]
        watching = [self.monitor_check, self.interval_combo, self.monitor_label, self.watch_check, self.watch_label]
        view_tools = [self.overlay_button, self.tunnels_check, self.hosts_check, self.details_check, self.undo_button,
                      self.redo_button, self.fit_button, self.arrange_button, self.snap_button]
        if self.compact_top:
            unused = file_buttons
            row(self.map_button, self.crawl_button, 12, *watching, self.status_slack, 12, self.find_input, *view_tools)
            rows += [self.crawl_row, self.status_label, self.crawl_progress.row, self.tribe_label]
        else:
            unused = [self.map_button, self.crawl_button, self.status_slack]
            rows += [self.crawl_row, self.status_label, self.crawl_progress.row]
            row(*file_buttons, 16, *watching, None)
            row(self.find_input, *view_tools)
            rows.append(self.tribe_label)
        for widget in unused:
            widget.setParent(self.spare)
        for widget in rows:
            layout.addWidget(widget)
        for widget in old:  # Everything in them has moved
            widget.deleteLater()
        self.status_label.set_one_line(self.compact_top)
        self.fit_statuses()
        self.update_crawl_row()

    def show_summary(self, label, text):
        """Monitor's or Watch's news, beside its switch (none: hidden)."""
        label.setText(text)
        label.setVisible(bool(text))
        self.fit_statuses()

    def fit_statuses(self):
        """On the compact bar, Monitor's and Watch's news share a set amount of room (room for "999 up · 99 down" and
        for "checking · 99 new", for those showing), so the find box keeps its width whatever they say: Monitor's
        takes what it needs (leaving Watch's at least what it needs, or its own share) and Watch's the rest, so a long
        one (who's watching a tribe map, say) has the room a short one leaves."""
        monitor_label, watch_label = self.monitor_label, self.watch_label
        if not self.compact_top:
            for label in (monitor_label, watch_label):
                label.set_one_line(False)
            return
        metrics = monitor_label.fontMetrics()
        share = {monitor_label: metrics.horizontalAdvance("999 up · 99 down") + 8,
                 watch_label: metrics.horizontalAdvance("checking · 99 new") + 8}
        shown = [label for label in share if not label.isHidden()]
        budget = sum(share[label] for label in shown)
        need = {label: metrics.horizontalAdvance(label.text()) + 8 for label in shown}
        widths = {}
        if monitor_label in shown:
            watch_needs = min(need[watch_label], share[watch_label]) if watch_label in shown else 0
            widths[monitor_label] = min(need[monitor_label], max(share[monitor_label], budget - watch_needs))
        if watch_label in shown:
            widths[watch_label] = budget - widths.get(monitor_label, 0)
        for label in (monitor_label, watch_label):
            label.set_one_line(True, widths.get(label) or share[label])
        self.status_slack.setFixedWidth(budget - sum(widths.values()))  # Only monitoring: what its news don't use

    def show_details_pane(self, shown):
        """Show Details: the pane beside the map, or the map the whole width."""
        self.details.setVisible(shown)
        sizes = self.splitter.sizes()
        if shown and sizes[1] == 0:  # Dragged shut: open it to its usual width
            total = sum(sizes)
            self.splitter.setSizes([max(total - DETAILS_WIDTH, 1), DETAILS_WIDTH])

    def on_splitter_moved(self, *_):
        """Dragging the details pane shut unticks Show Details, as if it had been unticked."""
        if self.details_check.isChecked() and self.splitter.sizes()[1] == 0:
            self.details_check.setChecked(False)

    def set_compact_top(self, compact):
        self.compact_top = compact
        self.lay_out_top_bar()
        self.update_buttons()

    def update_crawl_row(self):
        """The crawl row: always on the classic bar; on the compact one while there's no map (to start one) or a crawl
        is running (to stop it), or while Crawl is down."""
        needed = self.network_map is None or self.worker is not None
        self.crawl_button.setEnabled(not needed)
        self.crawl_row.setVisible(not self.compact_top or needed or self.crawl_button.isChecked())

    def build_map_menu(self):
        """The compact bar's Map menu: what the classic bar's map file buttons do, each as enabled as its button."""
        # Its actions and submenus are made here, not by addAction(text) or addMenu(text): Qt doesn't tell Python when
        # it deletes ones it made, so those kept below would outlive the menu as wrappers of freed memory, which a
        # later lookup of another object at that address can be handed (ColumnFitter was, crashing the tests)
        menu = self.map_menu
        self.map_entries = []  # (action or submenu, the classic bar's button it stands for)
        self.mirrored = {}  # Submenu -> (the classic bar's button's menu, what fills that, or None)
        # The crawl row (start from, the adapter's gateway, credentials, scope, Start and Stop), as Crawl shows it
        self.crawl_action = QAction("Crawl: Start From, Gateway, Start, Stop", menu)
        menu.addAction(self.crawl_action)
        self.crawl_action.setCheckable(True)
        self.crawl_action.toggled.connect(self.show_crawl_row)
        menu.addSeparator()
        for button, source, fill in ((self.new_button, None, None), (self.open_button, None, None),
                                     (self.recent_button, self.recent_menu, self.fill_recent_menu),
                                     (self.save_button, None, None), (self.export_button, self.export_menu, None),
                                     (self.compare_button, self.compare_menu, self.fill_compare_menu),
                                     (self.ipam_network_button, None, None), (self.ipam_record_button, None, None),
                                     (None, None, None), (self.communities_button, None, None),
                                     (self.scope_button, None, None), (None, None, None),
                                     (self.tribe_button, self.tribe_menu, self.fill_tribe_menu), (None, None, None),
                                     (self.key_button, None, None)):
            if button is None:
                menu.addSeparator()
                continue
            if source is None:
                entry = QAction(button.text(), menu)
                entry.triggered.connect(button.click)
                menu.addAction(entry)
            else:
                entry = QMenu(button.text(), menu)
                menu.addMenu(entry)
                self.mirrored[entry] = source, fill
                entry.aboutToShow.connect(self.mirror_menu)  # A method, as a lambda or partial isn't safe here
            self.map_entries.append((entry, button))
        # Not a classic bar button (that bar's way there is the Monitor tab's Router Probes), so above Key by hand
        self.probes_action = QAction("Monitor from a Router...", menu)
        self.probes_action.setToolTip("Check devices this PC can't reach from a router on the map that can, with an "
                                      "IP SLA ping on the router.")
        self.probes_action.triggered.connect(self.show_all_probes)
        menu.insertAction(self.map_entries[-1][0], self.probes_action)
        menu.insertSeparator(self.map_entries[-1][0])
        menu.aboutToShow.connect(self.update_map_menu)

    def show_key(self):
        """The map's key, in a window of its own beside the map."""
        if self.key_dialog is None:
            self.key_dialog = MapKeyDialog(self)
        self.key_dialog.show()
        self.key_dialog.raise_()
        self.key_dialog.activateWindow()

    def show_crawl_row(self, shown):
        """The Map menu's Crawl: as the Crawl button does."""
        self.crawl_button.setChecked(shown)
        if shown:
            self.seeds_input.setFocus()

    def update_map_menu(self):
        self.crawl_action.blockSignals(True)
        self.crawl_action.setChecked(self.crawl_row.isVisibleTo(self) if self.compact_top else True)
        self.crawl_action.setEnabled(self.crawl_button.isEnabled())
        self.crawl_action.blockSignals(False)
        self.probes_action.setEnabled(self.network_map is not None)
        for entry, button in self.map_entries:
            if isinstance(entry, QMenu):
                entry.menuAction().setEnabled(button.isEnabled())  # Its entry in the Map menu
            else:
                entry.setEnabled(button.isEnabled())
                entry.setText(button.text())  # Such as IPAM Network: <the map's>...

    def mirror_menu(self, submenu=None):
        """Fill one of the Map menu's submenus (the one about to show, if None) with what the classic bar's button's
        menu has now."""
        submenu = submenu or self.sender()
        source, fill = self.mirrored[submenu]
        if fill is not None:
            fill()
        submenu.clear()
        submenu.addActions(source.actions())

    # ----------------------------------------------------------------- Page interface

    def save_settings(self, settings):
        settings.setValue("netmap/seeds", self.seeds_input.text())
        self.save_library(settings)
        defaults = dict(self.crawl_values(), **self.crawl_defaults)  # The last-used ones, for new maps
        settings.setValue("netmap/version", defaults["version"])
        settings.setValue("netmap/timeout", defaults["timeout"])
        settings.setValue("netmap/scope", "\n".join(defaults["scope"]))
        settings.setValue("netmap/max_hops", defaults["max_hops"])
        settings.setValue("netmap/max_devices", defaults["max_devices"])
        settings.setValue("netmap/collect_hosts", defaults["collect_hosts"])
        settings.setValue("netmap/trace", defaults["trace"])
        settings.setValue("netmap/workers", defaults["workers"])
        settings.setValue("netmap/v3_first", defaults["v3_first"])
        if not self.unopened:  # While the map open last time couldn't be reopened, they're kept for when it is
            for key, value in self.switches().items():
                settings.setValue(key, value)
        settings.setValue("netmap/monitor_interval", self.interval_combo.currentData())
        settings.setValue("netmap/last_map", self.open_map_value())
        timers = self.watcher.timers.values()
        settings.setValue("netmap/watch_neighbors", timers["neighbor_interval"])
        settings.setValue("netmap/watch_hosts", timers["host_interval"])
        settings.setValue("netmap/watch_recheck", timers["recheck_interval"])
        settings.setValue("netmap/watch_trigger_delay", timers["trigger_delay"])
        settings.setValue("netmap/watch_listen", self.watcher.listen_check.isChecked())
        settings.setValue("netmap/splitter", self.splitter.saveState())
        settings.setValue("netmap/details_shown", self.details_check.isChecked())
        settings.setValue("netmap/errdisabled_tags", self.errdisabled_tags)
        settings.setValue("netmap/mesh_hubs", self.mesh_hubs)
        settings.setValue("netmap/arrange_style", self.arrange_style)
        settings.setValue("netmap/arrange_spacing", self.arrange_spacing)
        settings.setValue("netmap/keep_groups", self.keep_groups)
        settings.setValue("netmap/snap", self.snap_button.isChecked())
        settings.setValue("netmap/snap_grid", self.snap_grid)
        settings.setValue("netmap/snap_guides", self.snap_guides)
        settings.setValue("netmap/grid_size", self.grid_size)
        settings.setValue("netmap/guide_strength", self.guide_strength)
        settings.setValue("netmap/compact_top", self.compact_top)

    def restore_settings(self, settings):
        self.seeds_input.setText(settings.value("netmap/seeds", "", str))
        self.restore_library(settings)
        self.version = settings.value("netmap/version", V2C, int)
        self.timeout = settings.value("netmap/timeout", DEFAULTS["timeout"], int)
        self.scope = [line for line in settings.value("netmap/scope", "", str).splitlines() if line.strip()]
        self.max_hops = settings.value("netmap/max_hops", DEFAULTS["max_hops"], int)
        self.max_devices = settings.value("netmap/max_devices", DEFAULTS["max_devices"], int)
        self.collect_hosts = settings.value("netmap/collect_hosts", True, bool)
        self.trace = settings.value("netmap/trace", True, bool)
        self.workers = max(1, min(MAX_WORKERS, settings.value("netmap/workers", WORKERS, int)))
        self.v3_first = settings.value("netmap/v3_first", self.v3_first, bool)
        self.crawl_defaults = self.crawl_values()  # What a new map (or one saved before it had its own) starts with
        style = settings.value("netmap/arrange_style", TOP_DOWN, str)
        self.arrange_style = style if style in STYLE_NAMES else TOP_DOWN
        spacing = settings.value("netmap/arrange_spacing", NORMAL, str)
        self.arrange_spacing = spacing if spacing in SPACINGS else NORMAL
        self.keep_groups = settings.value("netmap/keep_groups", True, bool)
        self.snap_grid = settings.value("netmap/snap_grid", False, bool)
        self.snap_guides = settings.value("netmap/snap_guides", True, bool)
        size = settings.value("netmap/grid_size", MEDIUM, str)
        self.grid_size = size if size in GRID_SIZES else MEDIUM
        strength = settings.value("netmap/guide_strength", NORMAL, str)
        self.guide_strength = strength if strength in GUIDE_STRENGTHS else NORMAL
        self.snap_button.blockSignals(True)  # Not "Snapping off" in the status line as NOMAD starts
        self.snap_button.setChecked(settings.value("netmap/snap", True, bool))
        self.snap_button.blockSignals(False)
        self.apply_snapping()
        if settings.value("netmap/compact_top", True, bool) != self.compact_top:
            self.set_compact_top(not self.compact_top)
        splitter = settings.value("netmap/splitter")
        if splitter is not None:
            self.splitter.restoreState(splitter)
        self.details_check.setChecked(settings.value("netmap/details_shown", True, bool))
        self.set_errdisabled_tags(settings.value("netmap/errdisabled_tags", True, bool))
        self.set_mesh_hubs(settings.value("netmap/mesh_hubs", True, bool), quiet=True)
        self.show_details_pane(self.details_check.isChecked())  # The splitter's state may have it otherwise
        self.reopen(settings.value("netmap/last_map", "", str))
        if self.network_map is None:  # A new map: this computer's credentials for every map
            self.load_credentials()
        interval = settings.value("netmap/monitor_interval", monitor.DEFAULT_INTERVAL, int)
        if interval in monitor.INTERVALS:
            self.interval_combo.setCurrentIndex(monitor.INTERVALS.index(interval))
        self.watcher.timers.set_values({name: settings.value(f"netmap/{key}", default, int) for name, key, default in (
            ("neighbor_interval", "watch_neighbors", watch.NEIGHBOR_INTERVAL),
            ("host_interval", "watch_hosts", watch.HOST_INTERVAL),
            ("recheck_interval", "watch_recheck", watch.RECHECK_INTERVAL),
            ("trigger_delay", "watch_trigger_delay", watch.TRIGGER_DELAY))})
        self.watcher.listen_check.setChecked(settings.value("netmap/watch_listen", True, bool))
        if self.network_map is not None:  # Carry on monitoring and watching from where they were left
            wanted = {key: settings.value(key, False, bool) for key in self.switches()}
            self.restoring_switches = True
            try:
                self.monitor_check.setChecked(wanted["netmap/monitor"])
                self.watch_check.setChecked(wanted["netmap/watch"])
            finally:
                self.restoring_switches = False

    def reopen(self, last):
        """Open the map that was open when NOMAD closed (last: as open_map_value gave it). If it can't be, say why,
        and keep trying it on later starts until another map is opened."""
        if not last:
            return
        problem = ""
        if last.startswith("tribe:"):
            server_id, _, number = last[6:].rpartition(":")  # tribe:<server ID>:<map ID> (tribe:<map ID> before)
            try:
                map_id = int(number)
            except ValueError:
                return
            what = "The tribe map open last time"
            key = self.tribe_key()
            if server_id and key is not None and key.server_id != server_id:
                problem = (f"it's in the tribe {tribe_name(server_id) or 'that was in use then'}, not the one in "
                           "use now (switch with Tools > Switch Tribe)")
            elif self.tribe.ensure() is None:
                problem = ("this is the tribe server: restart NOMAD as administrator (File > Restart as "
                           "Administrator) to use its maps"
                           if is_tribe_server() and getattr(self.window, "admin", False) is not True
                           else "this computer isn't connected to the tribe")
            elif not self.open_tribe_map(map_id, quiet=True):
                info = self.tribe.maps.map_info(map_id)
                if info is not None and info.get("deleted"):
                    return  # Deleted for everyone: nothing to come back to
                problem = "it isn't on this computer yet (it arrives once the tribe server has been reached)"
        else:
            what = f"The map open last time ({Path(last).stem})"
            if not Path(last).is_file():
                problem = "the file isn't there any more"
            else:
                try:
                    self.show_map(store.load(last), Path(last), fit=True)
                    self.use_local_map()
                except (OSError, ValueError) as error:
                    log.warning("Couldn't reopen the last network map %s: %s", last, error)
                    problem = f"it couldn't be read ({error})"
        if problem:
            self.unopened = last
            set_hint(self.status_label, f"{what} wasn't opened: {problem}. It's opened next time NOMAD starts, "
                     "unless another map is opened before then.", "warning")

    def open_map_value(self):
        """The map open, for the settings: "tribe:<id>" for a tribe map, a file's path, or "" for none (or the one
        that couldn't be reopened, while no other has been)."""
        if self.tribe_map_id is not None:
            maps = self.tribe.maps
            return f"tribe:{maps.server_id}:{self.tribe_map_id}" if maps is not None else f"tribe:{self.tribe_map_id}"
        if self.map_path:
            return str(self.map_path)
        return self.unopened if self.network_map is None else ""

    def remember_open_map(self):
        """Note the map open in the settings straight away (not only on closing), so it's the one opened next time
        even if NOMAD doesn't get to close properly."""
        value = self.open_map_value()
        settings = getattr(self.window, "settings", None)
        if isinstance(settings, QSettings) and value != getattr(self, "remembered", None):
            self.remembered = value
            settings.setValue("netmap/last_map", value)
            if self.tribe_map_id is not None and self.tribe.maps is not None:  # Opened again on switching back to it
                settings.setValue(f"netmap/tribe_map/{self.tribe.maps.server_id}", self.tribe_map_id)

    def switches(self):
        """Whether Monitor and Watch are on, as saved in the settings."""
        return {"netmap/monitor": self.monitor_check.isChecked(), "netmap/watch": self.watch_check.isChecked()}

    def remember_switches(self):
        """Note Monitor and Watch being turned on or off in the settings straight away, so they're on again when
        NOMAD starts even if it doesn't get to close properly (say, Windows restarting for updates)."""
        settings = getattr(self.window, "settings", None)
        if isinstance(settings, QSettings) and not self.restoring_switches:
            for key, value in self.switches().items():
                settings.setValue(key, value)
            settings.sync()

    def shutdown(self):
        self.watcher_timer.stop()  # Or it fetches the Watcher's monitoring from the tribe after the page has gone
        if self.carry_dialog is not None:
            self.carry_dialog.session_sender.stop_waiting()
        self.monitor.shutdown()
        self.counters.shutdown()
        self.hardware.shutdown()
        self.watcher.shutdown()
        for thread in list(self.check_threads):
            thread.stop()
            release_thread(thread, self.timeout * 2 + 3000)
        if self.save_timer.isActive():
            self.save_timer.stop()
            self.save_positions()
        if self.worker is not None:
            self.worker.stop()
            release_thread(self.worker, self.timeout * 2 + 3000)
        self.tribe.shutdown()

    # ----------------------------------------------------------------- Inputs

    def gateway(self):
        adapter = self.window.current_adapter()
        return adapter.gateways4[0] if adapter is not None and adapter.gateways4 else None

    def update_gateway_button(self):
        gateway = self.gateway()
        self.gateway_button.setEnabled(gateway is not None)
        self.gateway_button.setText(f"Adapter's Gateway ({gateway})" if gateway else "Adapter's Gateway")

    def use_gateway(self):
        if self.gateway():
            self.seeds_input.setText(self.gateway())

    def edit_communities(self):
        if edit_credentials(self):
            self.watcher.open_config_builder()

    # ----------------------------------------------------------------- Which credentials the map open uses

    def map_record_id(self, create=False):
        """The record ID the library knows the map open by (a new map's is the one it gets when it's saved). create:
        a map without one gets it now (saved in its file)."""
        if self.network_map is None:
            return self.new_record_id
        if not self.network_map.record_id and create:
            self.network_map.record_id = self.new_record_id
            if self.map_path is not None and self.tribe_map_id is None:
                try:
                    store.save(self.network_map, self.map_path)
                except OSError as error:
                    log.warning("Couldn't save the map's record ID: %s", error)
        return self.network_map.record_id or self.new_record_id

    def map_key(self):
        """The map open as the library knows it."""
        if self.tribe_map_id is not None:
            return credlib.tribe_key(self.tribe_map_id)
        return credlib.local_key(self.map_record_id())

    def load_credentials(self):
        """Use the map open's SNMP credentials: a tribe map's own (or, with none yet, this computer's for every map),
        or for one of this computer's, those the library has for it."""
        if self.tribe_map_id is not None and self.tribe.maps is not None:
            if self.apply_tribe_secrets(self.tribe.maps.secrets(self.tribe_map_id)):
                return
            self.communities, self.v3_users = self.library.tribe_fallback()
            self.overrides = []
            return
        record = self.map_record_id()
        self.communities, self.v3_users = self.library.credentials_for(record)
        self.overrides = self.library.overrides_for(record)

    def restore_library(self, settings):
        """This computer's SNMP credentials from the settings, or the ones NOMAD kept before maps had their own (all
        used on every map, so nothing changes until some are set apart)."""
        stored = settings.value("netmap/credentials", "", str)
        if stored:
            try:
                self.library = credlib.Library.from_json(json.loads(unprotect(stored)), self.tribe_server_id())
                return
            except (CredentialError, ValueError, TypeError) as error:
                log.warning("Couldn't read the saved SNMP credentials: %s", error)
        default = settings.value("snmp/community", "public", str) or "public"
        self.library = credlib.Library([credlib.Entry(default)], server_id=self.tribe_server_id())
        legacy = settings.value("netmap/communities", "", str)
        if legacy:
            try:
                data = json.loads(unprotect(legacy))
            except (CredentialError, ValueError, TypeError) as error:
                log.warning("Couldn't read the map's saved community strings: %s", error)
                return
            if data.get("communities") or data.get("v3_users"):
                self.library = credlib.Library.from_legacy(data)
                self.library.server_id = self.tribe_server_id()
            self.v3_first = bool(data.get("v3_first", True))

    def save_library(self, settings=None):
        """Keep the library (encrypted for this Windows account) straight away, or in settings."""
        settings = settings if settings is not None else getattr(self.window, "settings", None)
        if not isinstance(settings, QSettings):
            return
        try:
            settings.setValue("netmap/credentials", protect(json.dumps(self.library.to_json())))
        except CredentialError as error:
            log.warning("Couldn't save the SNMP credentials: %s", error)

    def crawl_values(self):
        """How the map open is crawled (CRAWL_NAMES), as a map keeps it."""
        return {"scope": list(self.scope), "max_hops": self.max_hops, "max_devices": self.max_devices,
                "version": self.version, "timeout": self.timeout, "collect_hosts": self.collect_hosts,
                "trace": self.trace, "workers": self.workers, "v3_first": self.v3_first}

    def apply_crawl_values(self, values):
        """Crawl the map open as values say (those it doesn't say: as last used)."""
        merged = dict(self.crawl_defaults or self.crawl_values())
        merged.update({name: value for name, value in (values or {}).items() if name in CRAWL_NAMES})
        try:
            self.scope = [str(line) for line in merged.get("scope") or []]
            for name in ("max_hops", "max_devices", "version", "timeout", "workers"):
                setattr(self, name, int(merged[name]))
            for name in ("collect_hosts", "trace", "v3_first"):
                setattr(self, name, bool(merged[name]))
        except (KeyError, TypeError, ValueError) as error:
            log.warning("Couldn't read how the map is crawled: %s", error)
        self.workers = max(1, min(MAX_WORKERS, self.workers))

    def save_map_crawl(self):
        """How the map open is crawled changed: keep it with the map (and as the last-used, for new maps)."""
        self.crawl_defaults = self.crawl_values()
        if self.network_map is None:
            return
        if self.tribe_map_id is not None:
            self.write_map(self.network_map, None)  # Kept with the tribe's map
            self.update_tribe_label()
            return
        self.network_map.crawl = self.crawl_values()
        if self.map_path is not None:
            try:
                self.write_map(self.network_map, self.map_path)
            except OSError as error:
                log.warning("Couldn't save the map: %s", error)

    def use_local_map(self):
        """A map on this computer was opened: crawl it as it says, from where it was crawled from, with the
        credentials the library has for it. A new map keeps the start address typed."""
        self.new_record_id = uuid.uuid4().hex
        self.apply_crawl_values(self.network_map.crawl if self.network_map is not None else {})
        if self.network_map is not None and self.network_map.seeds:
            self.seeds_input.setText(", ".join(self.network_map.seeds))
        self.load_credentials()

    def give_tribe_credentials(self):
        """Credentials used on all maps + tribe maps go to the tribe maps that don't have them yet (new ones, or ones
        shared since), once each."""
        maps = self.tribe.maps
        everywhere = [entry for entry in self.library.entries if entry.use == credlib.ALL_TRIBE]
        if maps is None or not everywhere:
            return
        waiting = [item["id"] for item in maps.maps() if any(item["id"] not in entry.tribe_done
                                                             for entry in everywhere)]
        if not waiting:
            return
        before = self.library.to_json()
        edits = self.library.give_to_tribe({map_id: maps.secrets(map_id) for map_id in waiting})
        for map_id, items in edits.items():
            try:
                maps.edit_secrets(map_id, items, send=False)
            except IpamError as error:
                log.warning("Couldn't give tribe map %s its credentials: %s", map_id, error)
        if self.library.to_json() != before:
            self.save_library()
        if edits:
            log.info("Shared credentials used on every map with %d tribe map(s)", len(edits))
            self.tribe.request_sync()
            if self.tribe_map_id in edits:
                self.load_credentials()

    def credentials_changed(self):
        """After the credentials of the map open change: ask the devices that don't answer SNMP with them, and
        share them with the tribe map, if it's one (now, or when the server can next be reached)."""
        self.watcher.recheck_now()
        if self.tribe_map_id is not None:
            try:
                edits = credlib.edits_between(self.tribe.maps.secrets(self.tribe_map_id), self.tribe_secrets())
                sent = self.tribe.maps.edit_secrets(self.tribe_map_id, edits)
            except IpamError as error:
                QMessageBox.warning(self, "SNMP Credentials", "The credentials are changed on this computer, but "
                                    f"couldn't be saved with the tribe map:\n\n{error}")
            else:
                if sent:
                    set_hint(self.status_label, "Shared the SNMP credentials with everyone in the tribe: they're "
                             "used for this map wherever it's opened or watched.", "success")
                else:
                    self.tribe.request_sync()
                    set_hint(self.status_label, "The tribe server can't be reached, so the SNMP credentials are "
                             "used on this computer for now and shared with the tribe once it can be.", "warning")
            self.write_map(self.network_map, None)  # Version and timeout go with the map
            self.update_tribe_label()

    def credentials(self):
        """The community strings and SNMPv3 users a crawl tries, in order."""
        return ordered_credentials(self.communities, self.v3_users, self.v3_first)

    def add_credential(self, credential):
        """Add a community string or V3User (from the SNMP Config page) to those the map open tries, first: on a
        map on this computer, it's used on this map (a credential used elsewhere already is used here too); on a
        tribe map, it's shared with it. A user with the same name is replaced. Returns whether anything changed."""
        if self.tribe_map_id is not None and self.tribe.maps is not None:
            if credential in self.communities or credential in self.v3_users:
                return False
            if is_v3(credential):
                self.v3_users = [credential] + [user for user in self.v3_users if user.user != credential.user]
                self.overrides = [(subnet, credential if is_v3(item) and item.user == credential.user else item)
                                  for subnet, item in self.overrides]
            else:
                self.communities = [credential] + list(self.communities)
            self.credentials_changed()
            return True
        if not self.library.add(credential, self.map_record_id(create=True)):
            return False
        self.save_library()
        self.load_credentials()
        self.watcher.recheck_now()
        return True

    def edit_scope(self):
        dialog = ScopeDialog(self.scope, self.max_hops, self.max_devices, self.collect_hosts, self.trace,
                             self.workers, self)
        if dialog.exec_() == QDialog.Accepted:
            self.scope, self.max_hops, self.max_devices, self.collect_hosts, self.trace, self.workers = \
                dialog.values()
            self.save_map_crawl()  # Kept with the map (a tribe map's on the server)

    # ----------------------------------------------------------------- Crawling

    def crawl_from(self, address):
        """Crawl from one device (the map's right-click menu), adding what it finds to the map open: devices
        already read aren't read again, so it reaches out from there. Start still makes a new map."""
        if self.network_map is None:
            self.seeds_input.setText(address)
            self.start()
        else:
            self.start(seeds=[address], extend=True)

    def start(self, seeds=None, extend=False):
        if self.worker is not None:
            return
        if not extend and self.tribe_map_id is not None and self.network_map is not None \
                and not self.confirm_remap_tribe_map():
            return
        self.extending = extend and self.network_map is not None
        seeds = seeds or parse_seeds(self.seeds_input.text())
        if not seeds:
            if self.gateway():
                self.use_gateway()
                seeds = [self.gateway()]
            else:
                set_hint(self.status_label, "Enter the address of a switch or router to start from.", "error")
                return
        self.worker = CrawlThread(self.crawl_settings(seeds), self.network_map if self.extending else None, self)
        self.worker.event.connect(self.on_crawl_event)
        self.worker.crawled.connect(self.on_crawled)
        self.worker.failed.connect(self.on_crawl_failed)
        self.worker.finished.connect(self.on_thread_finished)
        if self.extending:
            set_hint(self.status_label, f"Crawling from {', '.join(seeds)}, adding to this map. Devices already "
                                        "read aren't read again.", "info")
        else:
            set_hint(self.status_label, f"Mapping from {', '.join(seeds)}. The map fills in as devices are read; "
                                        "the Crawl tab shows what each one is doing and a log of what was found.",
                     "info")
        self.live_map = None
        self.live_positions = dict(self.network_map.positions) if self.network_map else {}
        self.crawled_map = False
        if self.tabs.currentWidget() not in (self.view, self.crawl_progress.tab):
            self.tabs.setCurrentWidget(self.view)
        self.crawl_progress.start()
        self.window.set_busy("netmap", "Mapping the network")
        self.worker.start()
        self.crawl_button.setChecked(False)  # The crawl row stays while it runs (for Stop), and goes when it's done
        self.update_buttons()

    def confirm_remap_tribe_map(self):
        """Start, with a tribe map open: map it again (for everyone), or start a new map and leave it be? Returns
        whether to go on."""
        box = QMessageBox(QMessageBox.Question, "Start Mapping",
                          f"The tribe map {self.map_name()} is open. Start a new map and leave the tribe map as it "
                          "is, or map the tribe map again (for everyone in the tribe)?", parent=self)
        new = box.addButton("New Map", QMessageBox.AcceptRole)
        again = box.addButton("Map the Tribe Map Again", QMessageBox.DestructiveRole)
        box.addButton(QMessageBox.Cancel)
        box.setDefaultButton(new)
        box.exec_()
        if box.clickedButton() is new:
            self.new_map(quiet=True)
            return True
        return box.clickedButton() is again

    def new_map(self, quiet=False):
        """Put the map open away (saved, and left as it is) and have none open: Start then makes a new one."""
        if self.worker is not None:
            return
        self.flush_save()
        for check in (self.watch_check, self.monitor_check):  # Watching lets go of the tribe map before it's closed
            check.setChecked(False)
        self.tribe_map_id, self.tribe_seen = None, None
        self.network_map, self.map_path, self.unopened = None, None, ""
        self.watched_identity = None
        self.undo_stack, self.redo_stack, self.layout_now = [], [], None
        self.view.clear_map()
        self.l3_view.clear_map()
        self.l3_nodes, self.l3_links = {}, []
        for table in (self.devices_table, self.links_table, self.hosts_table):
            table.setRowCount(0)
        self.fill_errdisabled()
        self.vlan_shown, self.overlay_shown = None, None
        self.vlan_panel.set_map(None)
        self.hardware_panel.refresh()
        self.apply_vlan_focus()
        self.monitor.set_map(NetworkMap())
        self.record_shown = None
        self.monitor.set_record(None)
        self.monitor.set_watcher({})
        self.hardware.reset()
        self.watcher_applied = None
        self.watcher_timer.stop()
        self.show_details(None)
        self.use_local_map()  # Crawled as last used, with this computer's credentials for every map
        self.update_tribe_label()
        self.update_watch_label()
        self.update_buttons()
        if not quiet:
            set_hint(self.status_label, "New map: enter the switch or router to start from and press Start. The map "
                     "that was open is as it was: open it again from Recent, or Tribe.", "info")

    def crawl_settings(self, seeds):
        devices = self.network_map.devices.values() if self.network_map else []
        return CrawlSettings(seeds=seeds, communities=self.credentials(), overrides=list(self.overrides),
                             scope=list(self.scope), max_hops=self.max_hops, max_devices=self.max_devices,
                             version=self.version, timeout=self.timeout, collect_hosts=self.collect_hosts,
                             trace=self.trace, workers=self.workers,
                             corrections={device.key: device.corrections() for device in devices if device.corrected},
                             deleted={key: list(addresses) for key, (_, addresses)
                                      in (self.network_map.deleted.items() if self.network_map else [])})

    def stop(self):
        if self.worker is not None:
            self.worker.stop()
            set_hint(self.status_label, "Stopping: finishing the devices being read...", "warning")

    def on_thread_finished(self):
        self.worker = None
        self.crawl_progress.finish()
        live, self.live_map = self.live_map, None
        self.view.set_highlights({})
        if live is not None and not self.crawled_map:  # Failed part way: back to the map there was
            if self.network_map is not None:
                self.redraw_keeping_view()
            else:
                self.view.clear_map()
        self.window.clear_busy("netmap")
        self.record_layout()  # Where Undo starts from on the map crawled
        self.update_buttons()

    def on_crawl_event(self, kind, details):
        self.crawl_progress.handle(kind, details)
        if kind == "community":
            self.answered[details[0]] = details[1]
        elif kind == "map":
            self.show_live(details[0])
        elif kind in ("started", "finished") and self.live_map is not None:
            self.ring_devices_being_read()

    def show_live(self, snapshot):
        """Draw the map found so far. Devices already drawn stay where they are (or where they were dragged)."""
        if QApplication.mouseButtons() != Qt.NoButton:
            return  # Mid-drag or mid-pan: the next snapshot is only a moment away
        first = self.live_map is None
        if not first:
            self.live_positions.update(self.view.positions())
        if self.extending:
            # The map with what's been found so far; a device added by hand that's been read is drawn in its place
            snapshot = self.network_map.preview_with(snapshot, self.live_positions)
            self.live_positions = snapshot.positions
            first = False  # Keep the view where it is: the map's already on screen
        elif self.network_map is not None:  # Mapping again: what's locked stays locked while it's drawn
            snapshot.locked = list(self.network_map.locked)
        nodes = list(snapshot.devices)
        edges = snapshot.layout_edges()
        root = self.network_map.root if self.network_map and self.network_map.root in snapshot.devices else None
        self.live_positions = merge_positions(nodes, edges, self.live_positions, root=root,
                                              weight=lambda key: KIND_WEIGHTS.get(snapshot.devices[key].kind, 0))
        self.live_map = snapshot
        self.view.groups_editable = False
        state = self.view.drawing_state()
        self.view.set_map(snapshot, self.live_positions)
        self.view.restore_drawing(state)
        self.view.set_statuses(self.monitor.status)
        self.ring_devices_being_read()
        if first:
            self.view.request_fit()
        elif self.view.auto_fit:
            self.view.fit()

    def add_crawl(self, newer):
        """Crawl from Here finished: add what it found to the map open, and save it in the same file."""
        base = self.network_map
        base.positions = self.view.positions() if self.live_map is not None else base.positions
        before = {key for key, device in base.devices.items() if device.source == SNMP}
        before_links = base.links_before()
        added, read = base.merge_crawl(newer)
        base.bring_back(added)  # Started from one that was deleted: it's back
        folded = base.fold_manual_devices(new=set(added))  # Ones added by hand it has now found, kept where they were
        self.live_map = None
        if self.map_path is not None or self.tribe_map_id is not None:
            try:
                self.write_map(base, self.map_path)
            except OSError as error:
                log.warning("Couldn't save the network map: %s", error)
        self.redraw_keeping_view()
        newly_read = len(read - before)
        message = (f"{'Stopped' if newer.stopped else 'Done'}: added {len(added)} device"
                   f"{'' if len(added) == 1 else 's'} to this map ({newly_read} read over SNMP for the first time)"
                   f", {len(newer.links)} links and {len(newer.hosts)} hosts from the devices read.")
        problems = sum(1 for key in added if base.devices[key].source in (NO_SNMP, UNREACHABLE))
        if problems:
            message += f" {problems} of the new ones didn't answer SNMP."
        message += folded_text(folded)
        gone, unseen = base.link_changes(before_links)
        if gone:
            message += f" Took off {count_text(len(gone), 'link')} the devices read no longer have."
        if unseen:
            verb = "is" if len(unseen) == 1 else "are"
            message += (f" {count_text(len(unseen), 'link')} one end no longer has {verb} drawn faint until the "
                        "other end is read (or right-click to remove).")
        set_hint(self.status_label, message, "warning" if newer.stopped or problems else "success")
        self.hardware_found.emit()

    def ring_devices_being_read(self):
        if self.live_map is None:
            return
        by_address = {device.mgmt_ip: key for key, device in self.live_map.devices.items() if device.mgmt_ip}
        self.view.set_highlights({by_address[address]: COLORS["accent"]
                                  for address in self.crawl_progress.reading if address in by_address})

    def displayed_map(self):
        """The map being drawn: the one so far while crawling, otherwise the one open."""
        return self.live_map or self.network_map

    def on_crawled(self, network_map):
        self.crawled_map = True
        if self.extending:
            self.add_crawl(network_map)
            return
        dropped, folded, links_left_out = [], [], 0
        if self.network_map is not None:  # Devices and links added by hand, first: their places are kept below
            network_map.carry_deleted(self.network_map)
            network_map.carry_ssh_hardware(self.network_map)  # What their SNMP doesn't say, read over SSH before
            network_map.carry_errdisabled(self.network_map)  # And the links and hosts on err-disabled ports
            # First, so a device added by hand that's folded into a found one keeps its lock
            network_map.locked, network_map.l3_locked = list(self.network_map.locked), list(self.network_map.l3_locked)
            folded, links_left_out = network_map.carry_manual(self.network_map)
            network_map.locked = [key for key in network_map.locked if key in network_map.devices]
            network_map.graphed = {key: list(ports) for key, ports in self.network_map.graphed.items()
                                   if key in network_map.devices}
        if self.live_positions:  # Where devices were drawn (and dragged) while it crawled
            network_map.positions = {key: position for key, position in self.live_positions.items()
                                     if key in network_map.devices}
            if self.live_map is not None:
                network_map.positions.update({key: position for key, position in self.view.positions().items()
                                              if key in network_map.devices})
        if self.network_map is not None:  # Keep where the user put devices that are still there
            if not self.live_positions:
                network_map.positions = {key: position for key, position in self.network_map.positions.items()
                                         if key in network_map.devices}
            for key, device in network_map.devices.items():  # The live drawing only had what the crawl found
                if device.manual and key in self.network_map.positions:
                    network_map.positions.setdefault(key, self.network_map.positions[key])
            network_map.root = self.network_map.root if self.network_map.root in network_map.devices else ""
            dropped = network_map.carry_manual_hosts(self.network_map)
            network_map.carry_groups(self.network_map, folded)  # Sites and buildings, with the devices still there
            network_map.status_log = self.network_map.status_log  # The same network's monitoring history
            network_map.record_id = self.network_map.record_id  # (kept in this record now)
            network_map.ipam_network = self.network_map.ipam_network  # And the same IPAM network
            network_map.from_tribe = dict(self.network_map.from_tribe)  # And the tribe it came from, if one
        if self.tribe_map_id is None:  # The record its credentials are kept by, and how it's crawled, go with it
            network_map.record_id = network_map.record_id or self.new_record_id
            network_map.crawl = self.crawl_values()
        self.live_map = None
        path = None
        try:
            if self.tribe_map_id is not None:  # The tribe's map, mapped again
                self.write_map(network_map, None)
            else:
                path = store.save(network_map)
                self.watcher_maps.map_made(network_map, path)
        except OSError as error:
            log.warning("Couldn't save the network map: %s", error)
        state = self.view.drawing_state()
        self.show_map(network_map, path, fit=not self.live_positions or self.view.auto_fit)
        self.view.restore_drawing(state)
        snmp_count = sum(1 for device in network_map.devices.values() if device.source == SNMP)
        problems = sum(1 for device in network_map.devices.values() if device.source in (NO_SNMP, UNREACHABLE))
        message = (f"{'Stopped' if network_map.stopped else 'Done'}: {len(network_map.devices)} devices "
                   f"({snmp_count} read over SNMP), {len(network_map.links)} links, {len(network_map.hosts)} hosts"
                   + (f", {len(network_map.traces)} traceroutes" if network_map.traces else "") + ".")
        if problems:
            message += f" {problems} didn't answer SNMP (dashed or red; select one to see why)."
        if dropped:
            message += (" 1 host added by hand wasn't kept: its switch isn't on this map." if len(dropped) == 1
                        else f" {len(dropped)} hosts added by hand weren't kept: their switch isn't on this map.")
        message += folded_text(folded)
        if links_left_out:
            message += (f" {count_text(links_left_out, 'link')} drawn by hand "
                        f"{'was' if links_left_out == 1 else 'were'} left out: a device at the end isn't on this map.")
        if path:
            message += f" Saved as {path.name}."
        elif self.tribe_map_id is not None:
            message += " Saved to the tribe map."
        set_hint(self.status_label, message, "warning" if network_map.stopped or problems or dropped
                 or links_left_out else "success")
        # Ask the devices added by hand again, so whether they answer SNMP is as fresh as the rest
        self.check_devices([key for key, device in network_map.devices.items() if device.manual and device.mgmt_ip])
        self.hardware_found.emit()

    # ----------------------------------------------------------------- Showing a map

    def show_map(self, network_map, path=None, fit=False):
        if network_map is not self.network_map:  # Another map: nothing to undo on it yet
            self.undo_stack, self.redo_stack, self.layout_now = [], [], None
            if self.network_map is not None and network_map.record_id != self.network_map.record_id:
                self.ipam_news = ([], [], [])  # Another map's news
                self.watcher.show_ipam_news(0)
        self.network_map, self.map_path = network_map, path
        nodes = list(network_map.devices)
        edges = network_map.layout_edges()
        positions = merge_positions(nodes, edges, network_map.positions, root=network_map.root or None,
                                    weight=lambda key: KIND_WEIGHTS.get(network_map.devices[key].kind, 0))
        network_map.positions = positions
        self.view.groups_editable = True
        self.view.set_map(network_map, positions)
        self.l3_nodes, l3_links = l3.l3_graph(network_map)
        self.l3_links = l3_links
        l3_positions = merge_positions(list(self.l3_nodes), [(link.a, link.b) for link in l3_links],
                                       network_map.l3_positions,
                                       weight=lambda key: 1 if self.l3_nodes[key].kind == l3.DEVICE else 0)
        network_map.l3_positions = l3_positions
        self.l3_view.set_graph(self.l3_nodes, l3_links, l3_positions, network_map.l3_locked)
        self.monitor.set_map(network_map)
        self.use_record(network_map)
        self.show_statuses()
        self.fill_tables()
        records = self.gateway_records()
        self.vlan_panel_gateways = list(records.entries) if records is not None else []
        self.vlan_panel.set_map(network_map, records)
        self.hardware_panel.refresh()
        self.show_map_tunnels()
        self.apply_vlan_focus()
        self.show_details(None)
        if self.hosts_check.isChecked():
            self.view.set_all_hosts_shown(True)
        self.view.set_news(network_map.news)
        self.view.set_config_notes(self.config_notes)
        identity = (self.tribe_map_id, str(path), network_map.started)
        if identity != getattr(self, "watched_identity", None):
            self.watched_identity = identity
            self.watcher.map_changed()  # Watching carries on, on this map
        if fit:
            self.view.request_fit()
            self.l3_view.request_fit()
        self.record_layout()  # Re-arranged: Undo puts it back
        self.update_buttons()
        self.unopened = ""
        self.remember_open_map()
        self.map_shown.emit()
        self.update_network_bar()

    def current_view(self):
        """The drawing showing (or the physical one while a table is)."""
        return self.l3_view if self.tabs.currentWidget() is self.l3_view else self.view

    def rearrange(self, style=None):
        """Lay out the view showing again (in style, which is remembered, or the last one), forgetting where things
        were dragged to, except what's locked in place."""
        if self.network_map is None or self.worker is not None:
            return
        self.arrange_style = style or self.arrange_style
        view = self.current_view()
        nodes = list(self.l3_nodes) if view is self.l3_view else list(self.network_map.devices)
        nodes, options, hubs = self.with_mesh_hubs(view, nodes, self.arrange_options(view, nodes), self.arrange_style)
        positions = self.clear_of_locked(view, {key: point for key, point in arrange(
            nodes, style=self.arrange_style, **options).items() if key not in hubs})
        if view is self.l3_view:
            self.network_map.l3_positions = positions
        else:
            self.network_map.positions = positions
        state = self.view.drawing_state()  # The hosts opened one by one stay open (arranged with room for them)
        self.show_map(self.network_map, self.map_path, fit=True)
        self.view.restore_drawing(state)
        self.save_positions()

    def anchored(self, view, centers):
        """Where things arranged together should go ({key: (x, y)}) when some of them are locked in place: all shifted
        alike, so the arrangement stands with the first locked one where it is."""
        fixed = view.locked_centers()
        anchor = next((key for key in centers if key in fixed), None)
        if anchor is None:
            return centers
        dx, dy = fixed[anchor][0] - centers[anchor][0], fixed[anchor][1] - centers[anchor][1]
        return {key: (x + dx, y + dy) for key, (x, y) in centers.items()}

    def clear_of_locked(self, view, centers):
        """Where things arranged should go ({key: (x, y)}): anything landing on what's locked in place is moved along
        (a group's box isn't, as it may well be round one)."""
        fixed = view.locked_positions()
        if not fixed:
            return centers
        boxes = {key: center for key, center in centers.items() if key.startswith(GROUP_BOX)}
        return {**clear_of({key: center for key, center in centers.items() if key not in boxes}, fixed), **boxes}

    def arrange_options(self, view, keys):
        """What arranging these devices (or the logical view's nodes) needs besides the style."""
        if view is self.l3_view:
            return {"edges": [(link.a, link.b) for link in self.l3_links],
                    "weight": lambda key: 1 if self.l3_nodes[key].kind == l3.DEVICE else 0,
                    "spacing": SPACINGS[self.arrange_spacing]}
        network_map = self.network_map
        options = {"edges": network_map.layout_edges(), "root": network_map.root or None,
                   "weight": lambda key: KIND_WEIGHTS.get(network_map.devices[key].kind, 0)}
        if self.keep_groups and network_map.groups:
            options["path_of"] = {key: [group.key for group in network_map.group_path(key)] for key in keys}
            options["order"] = lambda group_key: network_map.group(group_key).name.lower()
            options["extra"] = view.open_host_sizes(keys)  # Room kept below switches whose hosts are open
        options["spacing"] = SPACINGS[self.arrange_spacing]
        return options

    def fill_arrange_menu(self):
        menu = self.arrange_menu
        menu.clear()
        styles = QActionGroup(menu)
        for style, name in STYLE_NAMES.items():
            action = menu.addAction(name)
            action.setCheckable(True)
            action.setChecked(style == self.arrange_style)
            styles.addAction(action)
            action.triggered.connect(lambda _, style=style: self.rearrange(style))
        view = self.current_view()
        keys, groups = view.selected_keys(), self.selected_groups(view)
        count = len(view.boxes(keys, groups))
        if count > 1 and self.worker is None:  # Spacing what's selected, as Arrange Selected arranges just it
            self.add_spacing_menu(menu, f"Spacing of the {count} {self.selection_name(count, groups)}",
                                  self.measured_spacing(view, keys, groups),
                                  lambda key: self.space_out(view, keys, groups, key))
        else:
            self.add_spacing_menu(menu, "Spacing", self.arrange_spacing, self.set_spacing).setEnabled(self.network_map is not None and self.worker is None)
        menu.addSeparator()
        keep = menu.addAction("Keep Groups Together")
        keep.setCheckable(True)
        keep.setChecked(self.keep_groups)
        keep.toggled.connect(self.set_keep_groups)
        menu.setToolTipsVisible(True)
        self.add_mesh_hubs_action(menu)
        menu.addSeparator()
        self.add_selection_actions(menu, view, keys, always=True, spacing=False)
        menu.addSeparator()
        chosen = set(self.selection_to_lock(view))
        locked = set(view.locked_keys())
        idle = self.worker is None
        menu.addAction("Lock Selected", self.lock_selected).setEnabled(idle and bool(chosen - locked))
        menu.addAction("Unlock Selected", self.unlock_selected).setEnabled(idle and bool(chosen & locked))
        menu.addAction(f"Unlock All ({len(locked)})" if locked else "Unlock All",
                       self.unlock_all).setEnabled(idle and bool(locked))
        if self.network_map is not None and self.network_map.groups and view is self.view:
            menu.addSeparator()
            menu.addAction("Collapse All Groups", lambda: self.view.set_all_collapsed(True))
            menu.addAction("Expand All Groups", lambda: self.view.set_all_collapsed(False))

    def set_spacing(self, key):
        """Space the view showing out this far (keeping it as it's arranged), and re-arrange this far from now on."""
        self.arrange_spacing = key
        if self.network_map is None or self.worker is not None:
            return
        view = self.current_view()
        self.space_out(view, list(view.positions()), (), key)
        view.fit()

    def space_out(self, view, keys, groups=(), spacing=NORMAL):
        """Stretch or shrink the gaps between these devices (and with groups, those groups' boxes, each with everything
        in it) to spacing, keeping them as they're arranged: each stays where it is among the rest."""
        boxes = view.boxes(keys, groups)
        if len(boxes) < 2:
            return
        centers = {key: (x, y) for key, (x, y, _, _) in boxes.items()}
        sizes = {key: (width, height) for key, (_, _, width, height) in boxes.items()}
        view.move_boxes(self.clear_of_locked(view, self.anchored(view, respace(centers, SPACINGS[spacing], sizes,
                                                                               self.closest_gap(view)))))
        # Arranging these again keeps the spacing (and the style they were last arranged in)
        self.last_arranged = ((view, frozenset(keys), frozenset(groups)),
                              self.selection_arrangement(view, keys, groups)[0], spacing)

    def closest_gap(self, view):
        """How close spacing out may bring two devices that were apart: further for two in different sites, buildings
        or rooms, so the boxes drawn round them don't run into each other."""
        group_of = self.network_map.group_of if self.network_map is not None and view is self.view else {}

        def gap(a, b):
            return RESPACE_MIN_GAP + (0 if group_of.get(a) == group_of.get(b) else 2 * GROUP_PAD + GROUP_TITLE)

        return gap

    def measured_spacing(self, view, keys, groups=()):
        """The spacing (key) these are spaced out at now, if they're near enough one: the one to mark in a menu."""
        boxes = view.boxes(keys, groups)
        return nearest_spacing(spacing_of({key: (x, y) for key, (x, y, _, _) in boxes.items()},
                                          {key: (width, height) for key, (_, _, width, height) in boxes.items()}))

    # ----------------------------------------------------------------- Snapping

    def fill_snap_menu(self):
        menu = self.snap_menu
        menu.clear()
        menu.setToolTipsVisible(True)
        grid = menu.addAction("Snap to Grid", self.set_snap_grid)
        grid.setShortcut(QKeySequence("Ctrl+G"))  # Shown only: the page's shortcut does it
        grid.setShortcutContext(Qt.WidgetShortcut)
        grid.setCheckable(True)
        grid.setChecked(self.snap_grid)
        grid.setToolTip("Drop each device's center on the nearest point of a grid, shown as dots.")
        guides = menu.addAction("Alignment Guides", self.set_snap_guides)
        guides.setCheckable(True)
        guides.setChecked(self.snap_guides)
        guides.setToolTip("Pull what you drag into line with the edges or centers of what's round it, or to the same "
                          "spacing as the devices beside it, with pink lines showing what it lines up with.")
        strengths = menu.addMenu("Guide Strength")
        strengths.setToolTipsVisible(True)
        chosen = QActionGroup(strengths)
        for strength, name in STRENGTH_NAMES.items():
            action = strengths.addAction(name, lambda strength=strength: self.set_guide_strength(strength))
            action.setToolTip(STRENGTH_TIPS[strength])
            action.setCheckable(True)
            action.setChecked(strength == self.guide_strength)
            chosen.addAction(action)
        strengths.menuAction().setEnabled(self.snap_guides)
        sizes = menu.addMenu("Grid Size")
        chosen = QActionGroup(sizes)
        for size, name in GRID_NAMES.items():
            action = sizes.addAction(f"{name} ({GRID_SIZES[size]})", lambda size=size: self.set_grid_size(size))
            action.setCheckable(True)
            action.setChecked(size == self.grid_size)
            chosen.addAction(action)
        menu.addSeparator()
        view = self.current_view()
        selected = view.selected_keys()
        action = menu.addAction("Snap Selected to Grid" if selected else "Snap All to Grid",
                                lambda: self.snap_to_grid(view, selected or list(view.items_by_key)))
        action.setToolTip("Move the devices selected (or with none selected, every device) onto the nearest grid "
                          "points, leaving those locked in place. Undo puts them back.")
        action.setEnabled(self.network_map is not None and self.worker is None and bool(view.items_by_key))
        menu.addSeparator()
        menu.addAction("Hold Alt while dragging to place freely").setEnabled(False)

    def apply_snapping(self):
        for view in (self.view, self.l3_view):
            view.set_snapping(self.snap_button.isChecked(), self.snap_grid, self.snap_guides,
                              GRID_SIZES[self.grid_size], self.guide_strength)

    def on_snap_toggled(self, on):
        self.apply_snapping()
        set_hint(self.status_label, "Snapping on: what you drag lines up with what's round it." if on else
                 "Snapping off: what you drag goes just where you put it.", "info")

    def set_snap_grid(self, on=None):
        """Snap to the grid (turning snapping on), or not."""
        self.snap_grid = not self.snap_grid if on is None else on
        if self.snap_grid and not self.snap_button.isChecked():
            self.snap_button.setChecked(True)  # Says so and applies it
        self.apply_snapping()
        set_hint(self.status_label, f"Snap to Grid {'on' if self.snap_grid else 'off'} (Ctrl+G).", "info")

    def toggle_grid(self):
        self.set_snap_grid(not (self.snap_grid and self.snap_button.isChecked()))

    def set_snap_guides(self, on=None):
        """Alignment guides on (turning snapping on), or off. The menu item calls this with nothing: flip them."""
        self.snap_guides = not self.snap_guides if on is None else on
        if self.snap_guides and not self.snap_button.isChecked():
            self.snap_button.setChecked(True)
        self.apply_snapping()

    def set_grid_size(self, size):
        self.grid_size = size
        self.apply_snapping()

    def set_guide_strength(self, strength):
        self.guide_strength = strength
        self.apply_snapping()
        set_hint(self.status_label, f"Alignment guides: {STRENGTH_NAMES[strength]}.", "info")

    def snap_to_grid(self, view, keys):
        """Move these devices onto the nearest grid points: one step for Undo."""
        if self.network_map is None or self.worker is not None:
            return
        positions = view.grid_positions(keys)
        now = view.positions()
        moving = {key: point for key, point in positions.items() if tuple(now[key]) != tuple(point)}
        if moving:
            view.move_to(moving)
        set_hint(self.status_label, f"Snapped {count_text(len(moving), 'device')} to the grid." if moving else
                 "Everything chosen is on the grid already (or locked in place).", "success" if moving else "info")

    def set_keep_groups(self, on):
        self.keep_groups = on
        set_hint(self.status_label, "Re-arrange lays out each site, building and room in its own box." if on else
                 "Re-arrange lays out the devices without regard to their groups.", "info")

    def add_selection_actions(self, menu, view, keys, always=False, groups=None, spacing=True):
        """Arrange Selected, Spacing (unless not spacing) and Align (with Distribute) for the devices and groups
        (sites, buildings and rooms) selected on a map. groups: their keys (those selected, if None). always: show them
        (disabled) when fewer than two are selected."""
        groups = self.selected_groups(view) if groups is None else groups
        count = len(view.boxes(keys, groups))
        if count < 2 and not always:
            return
        enabled = count > 1 and self.worker is None
        what = self.selection_name(count, groups)
        style = self.selection_arrangement(view, keys, groups)[0]
        arranged = self.add_style_menu(menu, f"Arrange the {count} {what}" if count > 1 else "Arrange Selected",
                                       lambda style: self.arrange_selected(view, keys, groups, style), style)
        arranged.setEnabled(enabled)
        if spacing:
            spaced = self.add_spacing_menu(menu, f"Spacing of the {count} {what}" if count > 1 else
                                           "Spacing of the Selected",
                                           self.measured_spacing(view, keys, groups) if count > 1 else None,
                                           lambda key: self.space_out(view, keys, groups, key))
            spaced.setEnabled(enabled)
        lining = menu.addMenu("Align")
        lining.setEnabled(enabled)
        for entry in ALIGNMENTS + [None, ("Distribute Horizontally", HORIZONTAL), ("Distribute Vertically", VERTICAL)]:
            if entry is None:
                lining.addSeparator()
            else:
                lining.addAction(entry[0]).triggered.connect(
                    lambda _, how=entry[1]: self.align_selected(view, keys, how, groups))

    @staticmethod
    def selection_name(count, groups):
        return "Selected" if not groups else "Selected Groups" if count == len(groups) else "Selected Items"

    def add_style_menu(self, menu, title, chosen, current=None):
        """A submenu of the arrangements, calling chosen(style); current (or the one Re-arrange uses) is marked."""
        submenu = menu.addMenu(title)
        for style, name in STYLE_NAMES.items():
            action = submenu.addAction(name)
            action.setCheckable(True)
            action.setChecked(style == (current or self.arrange_style))
            action.triggered.connect(lambda _, style=style: chosen(style))
        return submenu

    def add_spacing_menu(self, menu, title, current, chosen):
        """A submenu of the spacings (how far apart things are spaced out), calling chosen(key); current (how far
        apart they are now, if it's near enough one) is marked."""
        submenu = menu.addMenu(title)
        for key, name in SPACING_NAMES.items():
            action = submenu.addAction(name)
            action.setCheckable(True)
            action.setChecked(key == current)
            action.triggered.connect(lambda _, key=key: chosen(key))
        return submenu

    def selection_arrangement(self, view, keys, groups=()):
        """(style, spacing) these were last arranged in (so changing one keeps the other), or else Re-arrange's."""
        if self.last_arranged is not None and self.last_arranged[0] == (view, frozenset(keys), frozenset(groups)):
            return self.last_arranged[1:]
        return self.arrange_style, self.arrange_spacing

    def selected_groups(self, view):
        return view.selected_groups() if view is self.view else []

    def arrange_selected(self, view, keys, groups=(), style=None, spacing=None):
        """Lay out just these devices, where they are, in style and spacing (if None, those they were last arranged
        in, or Re-arrange's); with groups, those groups' boxes (each with everything in it) and the devices not in
        them."""
        last_style, last_spacing = self.selection_arrangement(view, keys, groups)
        style, spacing = style or last_style, spacing or last_spacing
        self.last_arranged = ((view, frozenset(keys), frozenset(groups)), style, spacing)
        if groups:
            boxes = view.boxes(keys, groups)
            weight = self.arrange_options(view, [])["weight"]
            view.move_boxes(self.clear_of_locked(view, self.anchored(view, arrange_boxes_in_place(
                boxes, view.box_links(boxes), style=style,
                weight=lambda key: 0 if key.startswith(GROUP_BOX) else weight(key), spacing=SPACINGS[spacing]))))
            return
        where = view.positions()
        positions = {key: where[key] for key in keys if key in where}
        nodes, options, hubs = self.with_mesh_hubs(view, list(positions), self.arrange_options(view, keys), style)
        options["spacing"] = SPACINGS[spacing]
        for mesh in hubs.values():  # A hub starts in the middle of its devices
            points = [positions[key] for key in mesh.members]
            positions[mesh.key] = (sum(x for x, _ in points) / len(points), sum(y for _, y in points) / len(points))
        placed = arrange_in_place(positions, style=style, **options)
        view.move_boxes(self.clear_of_locked(view, self.anchored(view, {key: point for key, point in placed.items()
                                                                        if key not in hubs})))

    def with_mesh_hubs(self, view, nodes, options, style):
        """Arranging with full meshes drawn as hubs: each hub is placed as a node linked to the mesh's devices (in
        place of the links between them), so they're placed round it rather than strung out across the layers. Returns
        (nodes, options, {hub key: Mesh}); the hubs' places are for leaving out. Not for a grid, or a mesh opened to
        show every link."""
        if not view.mesh_hubs or style == GRID:
            return nodes, options, {}
        if view is self.l3_view:
            def relay(key):
                node = self.l3_nodes.get(key)
                return node is not None and node.kind == l3.SUBNET
        else:
            def relay(key):
                return False
        meshes = [mesh for mesh in mesh_module.find(nodes, options["edges"], relay)
                  if mesh.key not in view.expanded_meshes]
        if not meshes:
            return nodes, options, {}
        hubs = {mesh.key: mesh for mesh in meshes}
        nodes, edges = mesh_module.layout_graph(nodes, options["edges"], meshes)
        weight = options["weight"]
        options = dict(options, edges=edges, weight=lambda key: 0 if key in hubs else weight(key))
        root = options.get("root")
        for mesh in meshes:
            if root in mesh.members:  # The top device's mesh goes on top, all of it together under its hub
                options["root"] = mesh.key
        if options.get("path_of"):  # In the groups all its devices are in
            path_of = dict(options["path_of"])
            for mesh in meshes:
                path_of[mesh.key] = mesh_module.common_path(path_of.get(key) for key in mesh.members)
            options["path_of"] = path_of
        return nodes, options, hubs

    # ----------------------------------------------------------------- Full meshes

    def set_mesh_hubs(self, on, quiet=False):
        """Draw full meshes as hubs on both views (or every link of them, as they are)."""
        self.mesh_hubs = bool(on)
        for view in (self.view, self.l3_view):
            view.set_mesh_hubs(self.mesh_hubs)
        if not quiet:
            set_hint(self.status_label, "Full meshes drawn as hubs: select a device, or hover its spoke, to see its "
                     "links; double-click a hub to see them all." if self.mesh_hubs else
                     "Full meshes drawn with every link.", "info")

    def toggle_mesh_hubs(self):
        self.set_mesh_hubs(not self.mesh_hubs)

    def add_mesh_hubs_action(self, menu):
        action = menu.addAction("Show Full Meshes as Hubs", self.toggle_mesh_hubs)
        action.setCheckable(True)
        action.setChecked(self.mesh_hubs)
        action.setToolTip("Draw each full mesh (four or more devices each linked to every other) as a hub with a "
                          "spoke to each device, instead of a line between every two. Select a device, or hover its "
                          "spoke, to see its links; double-click a hub to see them all.")
        return action

    def show_mesh_menu(self, key, members, position):
        """Right-click on a mesh's hub."""
        view = self.sender() if isinstance(self.sender(), MapView) else self.current_view()
        mesh = view.mesh_of(key)
        if mesh is None:
            return
        menu = QMenu(self)
        menu.setToolTipsVisible(True)
        actions = {}
        hub_item = next((item for item in view.hub_items if item.mesh.key == key), None)
        label = hub_item.member_label if hub_item is not None else str
        menu.addAction(mesh.summary()).setEnabled(False)
        if mesh.missing:
            menu.addAction(mesh.missing_text(label)).setEnabled(False)
        menu.addSeparator()
        opened = key in view.expanded_meshes
        actions[menu.addAction("Fold Links Into Hub" if opened else "Show Every Link")] = \
            lambda: view.toggle_mesh(key)
        if members:
            actions[menu.addAction(f"Select Its {len(members)} Devices")] = lambda: view.show_devices(members)
        if members and self.worker is None and self.network_map is not None:
            ring_action = menu.addAction("Arrange in a Ring")
            ring_action.setToolTip("Place its devices evenly round an oval, so the links between every two stay "
                                   "inside it rather than running over the devices between them. Undo puts them "
                                   "back.")
            actions[ring_action] = lambda: self.arrange_ring(view, members)
        menu.addSeparator()
        self.add_mesh_hubs_action(menu)
        chosen = menu.exec_(position)
        if chosen in actions:
            actions[chosen]()

    def arrange_ring(self, view, keys):
        """Place a mesh's devices round an oval where they are (those locked in place stay)."""
        where = view.positions()
        positions = {key: where[key] for key in keys if key in where}
        if len(positions) < 2:
            return
        view.move_boxes(self.clear_of_locked(view, self.anchored(view, ring(positions,
                                                                            SPACINGS[self.arrange_spacing]))))

    def align_selected(self, view, keys, how, groups=()):
        """Line up devices (and with groups, those groups' boxes and the devices not in them) by their edges or
        middles, or space them evenly."""
        boxes = view.boxes(keys, groups)
        centers = {key: (x, y) for key, (x, y, _, _) in boxes.items()}
        sizes = {key: (width, height) for key, (_, _, width, height) in boxes.items()}
        line_up = distribute if how in (HORIZONTAL, VERTICAL) else align
        view.move_boxes(self.anchored(view, line_up(centers, how, sizes)))

    # ----------------------------------------------------------------- Locking icons in place

    def locks_of(self, view):
        """The keys locked in place on a view: each view has its own layout, so its own locks."""
        return self.network_map.l3_locked if view is self.l3_view else self.network_map.locked

    def set_locked(self, view, keys, locked):
        """Lock these in place on a view (or unlock them), and save. It's a step for Undo."""
        network_map = self.network_map
        if network_map is None or self.worker is not None or not keys:
            return
        now = set(self.locks_of(view)) | set(keys) if locked else set(self.locks_of(view)) - set(keys)
        if view is self.l3_view:
            network_map.l3_locked = sorted(now)
        else:
            network_map.locked = sorted(now)
        view.show_locked(now)
        self.save_positions()
        self.record_layout()
        what = view.items_by_key[keys[0]].label if len(keys) == 1 and keys[0] in view.items_by_key \
            else count_text(len(keys), "icon")
        message = f"Locked {what} in place." if locked else f"Unlocked {what}."
        maps = self.tribe.maps if self.tribe_map_id is not None else None
        if maps is not None and maps.too_old_for_locks:
            message +=" The tribe server is too old to share locks: they stay on this computer until it's updated."
        set_hint(self.status_label, message, "success")

    def graph_on_dashboard(self, key):
        """Choose the device's ports whose traffic is kept for graphs (by the Map Watcher, for the NOMAD Dashboard and
        every NOMAD's Traffic Graphs, and by this computer while Monitor is on), and save."""
        from .graph_ports_dialog import GraphPortsDialog
        network_map = self.network_map
        if network_map is None or key not in network_map.devices or self.worker is not None:
            return
        dialog = GraphPortsDialog(self, network_map, key)
        if dialog.exec_() != QDialog.Accepted or self.network_map is not network_map:
            return
        ok, message = self.save_graphed(key, dialog.chosen())
        set_hint(self.status_label, message, "success" if ok else "error")

    def set_graphed(self, key, port, on):
        """Keep one port's traffic history (or stop), as Ports to Graph does. Returns (saved, what to say)."""
        network_map = self.network_map
        if network_map is None or key not in network_map.devices:
            return False, "That device isn't on the map open any more."
        if self.worker is not None:
            return False, "Wait for the map to finish being read first."
        chosen = [item for item in network_map.graphed.get(key, []) if port_key(item) != port_key(port)]
        return self.save_graphed(key, chosen + [port] if on else chosen)

    def save_graphed(self, key, chosen):
        network_map = self.network_map
        if chosen:
            network_map.graphed[key] = list(chosen)
        else:
            network_map.graphed.pop(key, None)
        try:
            path = self.write_map(network_map, self.map_path)
        except OSError as error:
            return False, f"Couldn't save the map: {error}"
        if self.tribe_map_id is None:
            self.map_path = path
        label = network_map.devices[key].label
        message = (f"The traffic of {count_text(len(chosen), 'port')} of {label} is kept for graphs, besides its "
                   "links: by the Map Watcher, and by this computer while Monitor is on." if chosen else
                   f"Only the traffic of {label}'s links is kept for graphs now.")
        maps = self.tribe.maps if self.tribe_map_id is not None else None
        if maps is not None and maps.server_api and not maps.sends_graphed:
            message += " The tribe server is too old to share this: it stays on this computer until it's updated."
        return True, message

    def selection_to_lock(self, view):
        """What's selected on a view, with the devices of the groups selected."""
        keys = view.selected_keys()
        for group in self.selected_groups(view):
            keys += [key for key in self.network_map.members(group) if key not in keys]
        return keys

    def lock_selected(self):
        view = self.current_view()
        self.set_locked(view, self.selection_to_lock(view), True)

    def unlock_selected(self):
        view = self.current_view()
        self.set_locked(view, self.selection_to_lock(view), False)

    def unlock_all(self):
        view = self.current_view()
        self.set_locked(view, view.locked_keys(), False)

    def on_drag_refused(self, label):
        set_hint(self.status_label, f"{label} is locked in place: right-click it > Unlock Position to move it.", "info")

    def add_lock_actions(self, menu, actions, view, keys):
        """Lock Position and Unlock Position for what's right-clicked (or selected with it): each for all of them,
        offered if it would change any of them."""
        if self.network_map is None or self.worker is not None:
            return
        locked = view.locked_keys()
        for verb, on, applies in (("Lock", True, any(key not in locked for key in keys)),
                                  ("Unlock", False, any(key in locked for key in keys))):
            if applies:
                label = f"{verb} Position" if len(keys) == 1 else f"{verb} {len(keys)} Selected"
                actions[menu.addAction(label)] = lambda on=on: self.set_locked(view, keys, on)

    def groups_toggled(self):
        """A group was collapsed or expanded. On a tribe map that's this computer's own: kept here now, with nothing
        to send (and no saving the whole layout, which could cross with someone else's move). On a file, saved."""
        if self.tribe_map_id is not None and self.tribe.maps is not None and self.network_map is not None:
            self.tribe.maps.keep_collapsed(self.tribe_map_id, self.network_map)
        else:
            self.save_timer.start()

    def save_positions(self):
        if self.network_map is None or (self.map_path is None and self.tribe_map_id is None):
            return
        self.network_map.positions = self.view.positions()
        self.network_map.l3_positions = self.l3_view.positions()
        try:
            self.write_map(self.network_map, self.map_path)
        except OSError as error:
            log.warning("Couldn't save the network map's layout: %s", error)

    def fill_tables(self):
        network_map = self.network_map
        self.device_keys = [device.key for device in sorted(network_map.devices.values(),
                                                            key=lambda device: device.label.lower())]
        fill_table(self.devices_table, export.device_rows(network_map, self.monitor.status_text), ip_columns={2},
                   keys=self.device_keys)
        fill_table(self.links_table, export.link_rows(network_map),
                   keys=[LinkRow(link) for link in export.sorted_links(network_map)])
        fill_table(self.hosts_table, [row + [""] for row in export.host_rows(network_map)], ip_columns={1},
                   keys=list(range(len(network_map.hosts))))
        self.fill_errdisabled()
        self.fill_ipam_column()
        for table_filter in self.table_filters.values():
            table_filter.apply()  # Filters carry over to the new rows

    def show_filtered_count(self, table, shown, total):
        """ "Hosts (12 of 340)" on the tab while its table is filtered."""
        name = self.table_names[table]
        filtered = self.table_filters[table].active if table in getattr(self, "table_filters", {}) else False
        self.tabs.setTabText(self.tabs.indexOf(table), f"{name} ({shown} of {total})" if filtered else name)

    def show_vlan_filter_count(self, shown, total):
        self.show_filtered_count(self.vlan_panel, shown, total)

    def show_hardware_filter_count(self, shown, total):
        self.show_filtered_count(self.hardware_panel, shown, total)

    def show_errdisabled_filter_count(self, shown, total):
        self.show_filtered_count(self.errdisabled_panel, shown, total)

    # ----------------------------------------------------------------- Err-disabled ports

    def fill_errdisabled(self):
        """The Err-disabled tab (named with how many there are), and the Monitor log's lines for ports that became
        err-disabled, or aren't any more, since this map was last shown."""
        network_map = self.network_map
        self.errdisabled_panel.fill(network_map)
        count = sum(errdisable.count(device) for device in network_map.devices.values()) if network_map else 0
        self.table_names[self.errdisabled_panel] = f"Err-disabled ({count})" if count else "Err-disabled"
        self.table_filters[self.errdisabled_panel].apply()
        identity = (self.tribe_map_id, str(self.map_path) if self.map_path else None,
                    network_map.record_id if network_map is not None else None)
        now = errdisable.snapshot(network_map) if network_map is not None else {}
        seen_identity, before = self.errdisabled_seen
        if network_map is not None and seen_identity == identity:
            for line in errdisable.changes(network_map, before, now):
                self.monitor.log(line)
        self.errdisabled_seen = (identity, now)

    def errdisabled_pairs(self, key, port=None):
        """[(device key, port)] of a device's err-disabled ports (just port, when given and err-disabled)."""
        device = self.network_map.devices.get(key) if self.network_map is not None else None
        if device is None:
            return []
        if port is not None:
            return [(key, port)] if errdisable.is_errdisabled(device, port) else []
        return [(key, name) for name, _ in errdisable.ports_of(device)]

    def recover_errdisabled(self, pairs):
        """Recover Port: bring err-disabled ports back over SSH ([(device key, port)])."""
        self.open_errdisable_dialog(RECOVER, [pair for pair in pairs if self.network_map is not None
                                              and pair[0] in self.network_map.devices])

    def check_errdisabled(self, keys=()):
        """Read switches' err-disabled ports at their command lines (keys, else every switch read on the map)."""
        network_map = self.network_map
        if network_map is None:
            return
        keys = [key for key in keys if key in network_map.devices] or \
            [key for key, device in network_map.devices.items() if device.kind == SWITCH and device.source == SNMP]
        keys = [key for key in keys if network_map.devices[key].mgmt_ip]
        if not keys:
            set_hint(self.status_label, "No switch on the map has an address to log in to.", "warning")
            return
        self.open_errdisable_dialog(CHECK, [(key, None) for key in keys])

    def open_errdisable_dialog(self, mode, pairs):
        if not pairs:
            return
        if self.errdisable_dialog is not None:
            if self.errdisable_dialog.thread is not None:
                self.errdisable_dialog.raise_()
                self.errdisable_dialog.activateWindow()
                return
            self.errdisable_dialog.close()
        self.errdisable_dialog = ErrdisableDialog(self, mode, pairs)
        self.errdisable_dialog.setAttribute(Qt.WA_DeleteOnClose)
        self.errdisable_dialog.show()

    def apply_errdisable_outcome(self, key, outcome, recovering, user=""):
        """What Recover Port or the SSH check found on a switch, put on the map open (saved), with each recovery in
        the Monitor log. Returns the map's changes ([(port, "now" or "cleared")]) for a check, else None."""
        network_map = self.network_map
        device = network_map.devices.get(key) if network_map is not None else None
        if device is None:
            return None
        changes = None
        if recovering:
            for port, code, text in outcome.results:
                if code != errdisable.GONE:
                    self.monitor.log(f"Recover Port by {user or 'someone'}: {device.label} {port}: {text}")
            errdisable.apply_outcome(device, outcome)
        elif outcome.status_text:
            changes = errdisable.apply_ssh(device, outcome.status_text, outcome.recovery_text)
        else:
            return None
        self.map_changed()
        return changes

    def show_errdisabled_port(self, key, port):
        """Show a switch on the physical view, with its hosts open when the port has some."""
        if self.network_map is None or key not in self.network_map.devices:
            return
        self.tabs.setCurrentWidget(self.view)
        self.view.show_devices([key])
        item = self.view.items_by_key.get(key)
        if item is not None and any(errdisable.port_key(name) == errdisable.port_key(port)
                                    for name in getattr(item, "host_ports", {})):
            item.set_expanded(True)

    def show_errdisabled_menu(self, position):
        errdisabled_menu(self.errdisabled_panel, self, position)

    def set_errdisabled_tags(self, shown):
        """Overlay > Show Err-disabled Ports: the red tags, links and port boxes on the map."""
        self.errdisabled_tags = bool(shown)
        for view in (self.view, self.l3_view):
            view.set_errdisabled_tags(self.errdisabled_tags)

    def toggle_errdisabled_tags(self):
        self.set_errdisabled_tags(not self.errdisabled_tags)

    def show_errdisabled_overlay(self):
        self.show_overlay(overlays.ERRDISABLED)

    # ----------------------------------------------------------------- VLANs

    def highlight_vlan(self, vlan, domain=None):
        """Show one VLAN on the physical view: what carries it stays bright, the rest fades."""
        if self.network_map is None:
            return
        self.vlan_shown, self.overlay_shown = (vlan, domain), None
        self.tabs.setCurrentWidget(self.view)
        self.apply_vlan_focus()

    def tunnel_lines(self):
        """[(device key, device key, state, what to say)] of the map's tunnels: the VPNs page's where it has read
        them (it knows more), the crawl's for the rest."""
        read_by_page = getattr(getattr(self.window, "vpn_tab", None), "map_tunnels", None)
        read = read_by_page() if callable(read_by_page) else []
        pairs = {frozenset(line[:2]) for line in read}
        return read + [line for line in tunnels.lines(self.network_map, self.counters.live)
                       if frozenset(line[:2]) not in pairs]

    def show_map_tunnels(self, *_):
        """Show Tunnels: the map's tunnels drawn on it (or not)."""
        shown = self.tunnels_check.isChecked() and self.network_map is not None
        self.view.set_map_tunnels(self.tunnel_lines() if shown else [])

    def apply_ssh_hardware(self, details):
        """Put what network devices said over SSH (hostinfo.HostDetails with parts) on the map devices at their
        addresses, and save. Returns how many were on the map."""
        from ..ipam.asset_compare import map_device_at
        from ..netmap.model import apply_ssh_hardware
        if self.network_map is None:
            return 0
        applied = 0
        for item in details:
            device = map_device_at(self.network_map, item.address) if item.parts else None
            if device is not None:
                apply_ssh_hardware(device, item.parts, item.software, item.mac)
                applied += 1
        if applied:
            self.map_changed()
        return applied

    def read_hardware_over_ssh(self, keys):
        """Right-click > Tools > Read Hardware over SSH: the Assets page asks them (show inventory, show version)."""
        page = getattr(self.window, "assets_tab", None)
        if page is None or self.network_map is None:
            return
        from .. import hostinfo
        addresses = [self.network_map.devices[key].mgmt_ip for key in keys
                     if key in self.network_map.devices and self.network_map.devices[key].mgmt_ip]
        page.read_details(addresses, hostinfo.NETWORK)

    def show_software_overlay(self):
        self.show_overlay(overlays.SOFTWARE)

    def show_ipam_overlay(self):
        self.show_overlay(overlays.NOT_IN_IPAM)

    def software_targets(self):
        """The software targets of the asset list the Assets page shows (the tribe's or this computer's)."""
        read = getattr(getattr(self.window, "assets_tab", None), "software_targets", None)
        try:
            return list(read() or []) if read is not None else []
        except IpamError:
            return []

    def refresh_software_overlay(self):
        """The software targets changed: show the Software Targets overlay again with them, if it's showing."""
        if self.network_map is not None and self.overlay_shown is not None and \
                self.overlay_shown[0] == overlays.SOFTWARE:
            self.apply_vlan_focus()

    def tunnels_changed(self):
        """The VPNs page read routers: the map's tunnels (and the VPN Tunnels overlay) as it now has them."""
        if self.network_map is None:
            return
        self.show_map_tunnels()
        if self.overlay_shown is not None and self.overlay_shown[0] == overlays.VPNS:
            self.apply_vlan_focus()

    def show_overlay(self, kind, argument=None):
        """Show an overlay (netmap.overlays) on the physical view, instead of the VLAN or overlay showing."""
        if self.network_map is None:
            return
        self.vlan_shown, self.overlay_shown = None, (kind, argument)
        self.tabs.setCurrentWidget(self.view)
        self.apply_vlan_focus()

    def apply_vlan_focus(self):
        """Highlight the VLAN chosen, or show the overlay chosen (again, after the map was drawn again), or show
        everything."""
        network_map = self.network_map
        shown = self.overlay_shown
        if shown is not None and shown[0] == overlays.VPNS:  # The map's tunnels, as they are now
            shown = (overlays.VPNS, self.tunnel_lines())
        if shown is not None and shown[0] == overlays.SOFTWARE:  # The Assets page's targets, as they are now
            shown = (overlays.SOFTWARE, self.software_targets())
        if shown is not None and shown[0] == overlays.NOT_IN_IPAM:  # IPAM as it is now
            shown = (overlays.NOT_IN_IPAM, self.ipam_states())
        if shown is not None and shown[0] == overlays.HEALTH:  # The hardware as last read
            shown = (overlays.HEALTH, (self.hardware.plain(), "" if self.monitor.running else
                                       "not read yet: turn Monitor on, or Read Now on the Hardware tab"))
        overlay = overlays.build(network_map, *shown, rates=self.counters.rates,
                                 monitoring=self.monitor.running) if shown is not None else None
        if overlay is None:
            self.overlay_shown = None  # Of a VRF or device that's gone
        if (self.vlan_shown is None and overlay is None) or network_map is None:
            self.view.set_overlay(None)
            self.view.set_vlan_focus(None)
            self.vlan_bar.hide()
            return
        if overlay is not None:
            self.view.set_vlan_focus(None)
            self.view.set_overlay(overlay)
            self.vlan_label.setText(overlay_text(overlay))
            self.overlay_key.setVisible(patterned(overlay.legend))
            if patterned(overlay.legend):
                self.overlay_key.set_legend(overlay.legend)
            self.vlan_bar.show()
            return
        self.view.set_overlay(None)
        vlan, domain = self.vlan_shown
        records = self.gateway_records()
        focus = vlan_info.focus(network_map, vlan, domain, records)
        self.view.set_vlan_focus(focus)
        item = next((item for item in vlan_info.map_vlans(network_map, records)
                     if item.vlan == vlan and (domain is None or item.domain == domain)), None)
        name = f" {item.name}" if item is not None and item.name else ""
        where = f" in {domain_text(domain)}" if domain is not None and vlan_info.domains(network_map)[1:] else ""
        kinds = list(focus.links.values())
        parts = [f"<b>Highlighting VLAN {vlan}{html.escape(name)}{html.escape(where)}</b>:",
                 f"{count_text(len(focus.devices), 'device')}, {count_text(len(kinds), 'link')} carrying it"]
        if item is not None and item.gateways:  # Only a gateway recorded in IPAM (none: nothing said)
            gateways = ", ".join(dict.fromkeys(f"{gateway.address}/{gateway.prefix}" for gateway in item.gateways))
            parts.append(f"· gateway {html.escape(gateways)}")
        if vlan_info.ONE_END in kinds:
            mismatched = kinds.count(vlan_info.ONE_END)
            parts.append(f"· <span style='color:{COLORS['warning']}'>{count_text(mismatched, 'trunk')} with it "
                         "allowed at one end only (dashed orange)</span>")
        parts.append("· blue: tagged on trunks (dashed: native), green: between access ports")
        self.vlan_label.setText(" ".join(parts))
        self.overlay_key.hide()
        self.vlan_bar.show()

    def read_vlans_again(self, routes=False):
        """Read the VLANs of every switch on the map that answered SNMP (not their neighbors or hosts): for a map made
        before NOMAD read VLANs, or to bring them up to date without mapping again. routes: their routing tables
        and VRFs too (Read Routes Again, for the Subnet Placement page). Returns whether it started."""
        network_map = self.network_map
        if network_map is None or self.worker is not None or self.vlan_reading is not None:
            return False
        targets = [(key, device.mgmt_ip) for key, device in network_map.devices.items()
                   if device.source == SNMP and device.mgmt_ip and device.kind in (SWITCH, ROUTER, FIREWALL)]
        if not targets:
            set_hint(self.status_label, "No device on the map answered SNMP, so there's nothing to read.", "warning")
            return False
        self.vlan_reading = {"map": network_map, "read": 0, "failed": [], "lines": [], "routes": routes}
        reader = functools.partial(self.read_vlans, routes=True) if routes else self.read_vlans
        thread = VlanReadThread(self.crawl_settings([address for _, address in targets]), targets, reader, self)
        thread.checked.connect(self.on_vlans_read)
        thread.finished.connect(self.on_vlans_read_finished)
        self.check_threads.append(thread)
        self.vlan_panel.set_reading(True)
        what = "VLANs and routes" if routes else "VLANs"
        set_hint(self.status_label, f"Reading the {what} of {count_text(len(targets), 'device')}...", "info")
        thread.start()
        return True

    def read_hardware_again(self, keys=None):
        """Read the hardware and software (chassis, parts, serial numbers, software version) of the devices on the
        map that answered SNMP, or of those among keys: for a map made before NOMAD read them, or after hardware was
        swapped, without mapping again. Returns whether it started."""
        network_map = self.network_map
        if network_map is None or self.worker is not None or self.hardware_reading is not None:
            return False
        targets = [(key, device.mgmt_ip) for key, device in network_map.devices.items()
                   if (keys is None or key in keys) and device.source == SNMP and device.mgmt_ip]
        if not targets:
            set_hint(self.status_label, "No device chosen answered SNMP, so there's no hardware to read.", "warning")
            return False
        self.hardware_reading = {"map": network_map, "read": 0, "failed": []}
        thread = HardwareReadThread(self.crawl_settings([address for _, address in targets]), targets,
                                    self.read_hardware, self)
        thread.checked.connect(self.on_hardware_read)
        thread.finished.connect(self.on_hardware_read_finished)
        self.check_threads.append(thread)
        set_hint(self.status_label, f"Reading the hardware of {count_text(len(targets), 'device')}...", "info")
        thread.start()
        return True

    def reading_hardware(self):
        return self.hardware_reading is not None

    def on_hardware_read(self, key, address, result):
        reading = self.hardware_reading
        if reading is None or reading["map"] is not self.network_map:
            return  # Another map was opened meanwhile
        device = self.network_map.devices.get(key)
        tables, community = result
        if device is None:
            return
        if tables is None:
            reading["failed"].append(device.label)
            return
        if community:
            self.answered[address] = community
        apply_inventory(device, tables)
        reading["read"] += 1
        if not any(part.get("serial") for part in hardware.chassis(device.parts)):
            reading.setdefault("no_serial", []).append(device.label)

    def on_hardware_read_finished(self):
        thread = self.sender()
        if thread in self.check_threads:
            self.check_threads.remove(thread)
        reading, self.hardware_reading = self.hardware_reading, None
        if reading is None or reading["map"] is not self.network_map:
            return
        if reading["read"]:
            self.map_changed()
        text = f"Read the hardware of {count_text(reading['read'], 'device')}"
        if reading["failed"]:
            listed = ", ".join(reading["failed"][:5]) + ("..." if len(reading["failed"]) > 5 else "")
            text += f"; {len(reading['failed'])} didn't answer SNMP ({listed})"
        unsaid = reading.get("no_serial", [])
        if unsaid:
            listed = ", ".join(unsaid[:5]) + ("..." if len(unsaid) > 5 else "")
            text += (f"; {len(unsaid)} gave no serial number over SNMP ({listed}): right-click > Tools > Read "
                     "Hardware over SSH asks their command line")
        set_hint(self.status_label, text + ".", "warning" if reading["failed"] or unsaid else "success")
        if reading["read"]:
            self.hardware_found.emit()

    def reading_routes(self):
        """Whether Read Routes Again is under way (routes_read says when it's done)."""
        return self.vlan_reading is not None and self.vlan_reading["routes"]

    def read_routes_again(self):
        """Read the VLANs, routing tables and VRFs of every device on the map that answered SNMP (the Subnet Placement
        page's Read Routes Again). Returns whether it started."""
        return self.read_vlans_again(routes=True)

    def on_vlans_read(self, key, address, result):
        reading = self.vlan_reading
        if reading is None or reading["map"] is not self.network_map:
            return  # Another map was opened meanwhile
        device = self.network_map.devices.get(key)
        tables, community = result
        if device is None:
            return
        if tables is None:
            reading["failed"].append(device.label)
            return
        if community:
            self.answered[address] = community
        before = (vlan_info.vlan_names(device), dict(device.port_vlans))
        apply_vlans(device, tables)
        reading["read"] += 1
        reading["lines"] += watch.vlan_changes(device, *before)

    def on_vlans_read_finished(self):
        thread = self.sender()
        if thread in self.check_threads:
            self.check_threads.remove(thread)
        reading, self.vlan_reading = self.vlan_reading, None
        self.vlan_panel.set_reading(False)
        if reading is None:
            return
        if reading["map"] is not self.network_map:
            if reading["routes"]:
                self.routes_read.emit(0, 0)  # Of a map no longer open
            return
        if reading["read"]:
            self.map_changed()
        for line in reading["lines"]:
            self.watcher.log(line)
        what = "VLANs and routes" if reading["routes"] else "VLANs"
        text = f"Read the {what} of {count_text(reading['read'], 'device')}"
        if reading["failed"]:
            listed = ", ".join(reading["failed"][:5]) + ("..." if len(reading["failed"]) > 5 else "")
            text += f"; {len(reading['failed'])} didn't answer SNMP ({listed})"
        changes = [line for line in reading["lines"] if not line.startswith("Read ")]
        text += f". {count_text(len(changes), 'change')} (in the Watch log)." if changes else "."
        set_hint(self.status_label, text, "warning" if reading["failed"] else "success")
        if reading["routes"]:
            self.routes_read.emit(reading["read"], len(reading["failed"]))

    def add_stop_highlight(self, menu):
        """At the top of the physical view's right-click menus while a VLAN is highlighted: an action to stop (the
        caller connects it to clear_vlan). Returns it, or None."""
        if self.tabs.currentWidget() is not self.view:
            return None
        if self.vlan_shown is not None:
            action = menu.addAction(f"Stop Highlighting VLAN {self.vlan_shown[0]} (Show All)")
        elif self.overlay_shown is not None and self.view.overlay is not None:
            action = menu.addAction(f"Stop Showing {self.view.overlay.title} (Show All)")
        else:
            return None
        menu.addSeparator()
        return action

    def clear_vlan(self):
        """Stop highlighting the VLAN, or showing the overlay."""
        self.vlan_shown, self.overlay_shown = None, None
        self.apply_vlan_focus()

    def fill_overlay_menu(self):
        """The Overlay button's menu: every overlay the map can show, the one showing ticked."""
        menu = self.overlay_menu
        menu.clear()
        for submenu in self.overlay_submenus:  # clear() leaves submenus be
            submenu.deleteLater()
        # Made here (not by addMenu(text)), so the Python wrappers kept are of menus Python made
        vlan_menu, vrf_menu, subnet_menu, color_menu, stp_menu = self.overlay_submenus = [
            QMenu(text, menu) for text in ("Highlight VLAN", "Highlight VRF", "Highlight Subnet", "Color By",
                                           "Spanning Tree")]
        network_map = self.network_map
        usable = network_map is not None and bool(network_map.devices) and self.worker is None
        shown = self.overlay_shown
        for submenu in (vlan_menu, vrf_menu, subnet_menu):
            menu.addMenu(submenu)
        items = vlan_info.map_vlans(network_map) if usable else []
        if usable:
            several = len({item.domain for item in items}) > 1
            add_choices(vlan_menu, [
                (f"{item.vlan} {item.name}".strip() + (f"  ({domain_text(item.domain)})" if several else ""),
                 (item.vlan, item.domain if several else None),
                 self.vlan_shown is not None and self.vlan_shown[0] == item.vlan
                 and self.vlan_shown[1] in (None, item.domain)) for item in items],
                self.highlight_vlan_choice, noun="VLANs")
            if not items:
                vlan_menu.addAction("No VLANs read (VLANs tab > Read VLANs Again)").setEnabled(False)
            vrfs = overlays.map_vrfs(network_map)
            add_choices(vrf_menu, [(f"{name}  ({count_text(count, 'device')})", (overlays.VRF, name),
                                    shown == (overlays.VRF, name)) for name, count in vrfs.items()],
                        self.show_overlay_choice, noun="VRFs")
            if not vrfs:
                vrf_menu.addAction("No VRFs read (Subnet Placement > Read Routes Again)").setEnabled(False)
            subnets = overlays.map_subnets(network_map)
            add_choices(subnet_menu, [(text, (overlays.SUBNET, text), shown == (overlays.SUBNET, text))
                                      for text in subnets], self.show_overlay_choice, noun="subnets")
            if subnets:
                subnet_menu.addSeparator()
            subnet_menu.addAction("Other Subnet or Address...", self.choose_subnet_overlay)
        for submenu in (vlan_menu, vrf_menu, subnet_menu):
            submenu.menuAction().setEnabled(usable)
        menu.addSeparator()
        for kind, text, tip in (
                (overlays.SPOF, "Single Points of Failure", "The devices and links that are the only way to part of "
                                                            "the network."),
                (overlays.TRUNKS, "Trunk and Port Problems", "Links whose two ends are set up differently (trunk and "
                                                             "access, native VLANs, VLANs allowed), and ports in VLANs "
                                                             "their switch doesn't have."),
                (overlays.SPEED, "Link Speed and Status", "Each link's speed as color and thickness, and links down "
                                                          "at an end or whose ends' speed or duplex differ (as read "
                                                          "when mapped, or by Read VLANs Again)."),
                (overlays.UTIL, "Utilization and Errors", "How busy each link is and whether it's seeing errors: "
                                                          "while Monitor is on, each poll reads the counters of the "
                                                          "linked ports.")):
            action = menu.addAction(text, lambda kind=kind: self.show_overlay(kind))
            action.setToolTip(tip)
            action.setCheckable(True)
            action.setChecked(shown is not None and shown[0] == kind)
            action.setEnabled(usable)
        action = menu.addAction("Hardware Health", self.show_hardware_overlay)
        action.setToolTip("Each device colored by its hardware's health: red when a fan or power supply has failed or "
                          "it's too hot, amber for a warning (CPU or memory high...), with its CPU, memory and hottest "
                          "temperature on its box. Read while Monitor is on, or by the Map Watcher.")
        action.setCheckable(True)
        action.setChecked(shown is not None and shown[0] == overlays.HEALTH)
        action.setEnabled(usable)
        action = menu.addAction("Software Targets", self.show_software_overlay)
        action.setToolTip("Each device colored by whether it runs its model's software target (Assets > Software "
                          "Targets): on it, behind it, ahead of it, or other software.")
        action.setCheckable(True)
        action.setChecked(shown is not None and shown[0] == overlays.SOFTWARE)
        action.setEnabled(usable)
        action = menu.addAction("VPN Tunnels", lambda: self.show_overlay(overlays.VPNS))
        action.setToolTip("The tunnels between this map's routers, colored by whether they're up: found by the crawl "
                          "over SNMP, and by the VPNs page when it has read them.")
        action.setCheckable(True)
        action.setChecked(shown is not None and shown[0] == overlays.VPNS)
        action.setEnabled(usable)
        action = menu.addAction("Wireless", lambda: self.show_overlay(overlays.WIRELESS))
        action.setToolTip("The wireless controllers and their access points: each AP green when its controller has "
                          "it up, red when it's down, with a dashed line to its controller.")
        action.setCheckable(True)
        action.setChecked(shown is not None and shown[0] == overlays.WIRELESS)
        action.setEnabled(usable)
        action = menu.addAction("Make and Model", lambda: self.show_overlay(overlays.MAKE))
        action.setToolTip("Each device colored by who makes it, with its make and model on its box: from its "
                          "hardware list, its SNMP object ID, what its neighbors say of it, or its MAC address.")
        action.setCheckable(True)
        action.setChecked(shown is not None and shown[0] == overlays.MAKE)
        action.setEnabled(usable)
        action = menu.addAction("Err-disabled Ports", self.show_errdisabled_overlay)
        action.setToolTip("The switches with err-disabled ports in red (how many on their box), the links on those "
                          "ports dashed red, switches with none green, and switches whose SNMP can't say gray.")
        action.setCheckable(True)
        action.setChecked(shown is not None and shown[0] == overlays.ERRDISABLED)
        action.setEnabled(usable)
        action = menu.addAction("Not in IPAM", self.show_ipam_overlay)
        action.setToolTip("Each device by whether the map's IPAM network has its addresses: red when one is in a "
                          "subnet IPAM doesn't have, amber when IPAM lacks some, green when it has them all; how "
                          "many it lacks on the device's box.")
        action.setCheckable(True)
        action.setChecked(shown is not None and shown[0] == overlays.NOT_IN_IPAM)
        action.setEnabled(usable and hub(self.window) is not None)
        menu.addMenu(stp_menu)
        if usable:
            numbers = sorted({item.vlan for item in items})
            add_choices(stp_menu, [(f"VLAN {vlan}", vlan, shown is not None and shown[0] == overlays.STP
                                    and shown[1][0] == vlan) for vlan in numbers],
                        self.read_spanning_tree, noun="VLANs")
            if not numbers:
                stp_menu.addAction("No VLANs read (VLANs tab > Read VLANs Again)").setEnabled(False)
        stp_menu.menuAction().setEnabled(usable and self.stp_reading is None)
        menu.addSeparator()
        action = menu.addAction("Show Err-disabled Ports", self.toggle_errdisabled_tags)
        action.setToolTip("Always, whatever the overlay: a red tag on each switch with err-disabled ports, the links on "
                          "them dashed red with ⊘ at that end, and their port boxes red.")
        action.setCheckable(True)
        action.setChecked(self.errdisabled_tags)
        menu.setToolTipsVisible(True)
        if shown is not None and shown[0] == overlays.IMPACT and self.view.overlay is not None:
            action = menu.addAction(self.view.overlay.title)
            action.setCheckable(True)
            action.setChecked(True)
            action.setEnabled(False)
        menu.addMenu(color_menu)
        for attribute, text in overlays.COLOR_BY:
            action = color_menu.addAction(text, lambda attribute=attribute: self.show_overlay(overlays.COLOR,
                                                                                               attribute))
            action.setCheckable(True)
            action.setChecked(shown == (overlays.COLOR, attribute))
        color_menu.menuAction().setEnabled(usable)
        menu.addSeparator()
        stop = menu.addAction("Show All (Esc)", self.clear_vlan)
        stop.setEnabled(self.vlan_shown is not None or shown is not None)

    def highlight_vlan_choice(self, choice):
        """Highlight VLAN > one of the map's: choice is (VLAN, VTP domain or None)."""
        self.highlight_vlan(*choice)

    def show_overlay_choice(self, choice):
        """Highlight VRF or Subnet > one of the map's: choice is (overlay kind, its argument)."""
        self.show_overlay(*choice)

    def read_spanning_tree(self, vlan):
        """Spanning Tree > VLAN N: read how each switch with the VLAN has its ports in the VLAN's tree, then show it.
        Returns whether the read started."""
        network_map = self.network_map
        if network_map is None or self.worker is not None or self.stp_reading is not None:
            return False
        switches = [(key, device) for key, device in network_map.devices.items()
                    if device.source == SNMP and device.mgmt_ip and device.kind == SWITCH]
        having = [(key, device) for key, device in switches if vlan in vlan_info.vlan_names(device)]
        targets = [(key, device.mgmt_ip) for key, device in (having or switches)]
        if not targets:
            set_hint(self.status_label, "No switch on the map answered SNMP, so there's no spanning tree to read.",
                     "warning")
            return False
        self.stp_reading = {"map": network_map, "vlan": vlan, "views": {}, "failed": []}
        reader = functools.partial(self.read_vlans, stp_vlan=vlan)
        thread = VlanReadThread(self.crawl_settings([address for _, address in targets]), targets, reader, self)
        thread.checked.connect(self.on_stp_read)
        thread.finished.connect(self.on_stp_read_finished)
        self.check_threads.append(thread)
        set_hint(self.status_label, f"Reading the spanning tree of VLAN {vlan} on "
                                    f"{len(targets)} switch{'' if len(targets) == 1 else 'es'}...", "info")
        thread.start()
        return True

    def on_stp_read(self, key, address, result):
        reading = self.stp_reading
        if reading is None or reading["map"] is not self.network_map:
            return
        tables, community = result
        if tables is None:
            reading["failed"].append(key)
            return
        if community:
            self.answered[address] = community
        view = vlan_path.stp_view(tables)
        if view is not None:
            reading["views"][key] = view

    def on_stp_read_finished(self):
        thread = self.sender()
        if thread in self.check_threads:
            self.check_threads.remove(thread)
        reading, self.stp_reading = self.stp_reading, None
        if reading is None or reading["map"] is not self.network_map:
            return
        failed = reading["failed"]
        read = len(reading["views"])
        text = f"Read the spanning tree of VLAN {reading['vlan']} on {read} switch{'' if read == 1 else 'es'}"
        if failed:
            labels = [self.network_map.devices[key].label for key in failed if key in self.network_map.devices]
            text += f"; {len(failed)} didn't answer ({', '.join(labels[:5])}{'...' if len(labels) > 5 else ''})"
        set_hint(self.status_label, text + ".", "warning" if failed else "success")
        self.show_overlay(overlays.STP, (reading["vlan"], reading["views"], failed))

    def choose_subnet_overlay(self):
        """Highlight Subnet > Other: a subnet (or an address) typed."""
        if self.network_map is None:
            return
        text, ok = QInputDialog.getText(self, "Highlight Subnet", "Subnet (such as 10.1.2.0/24) or address:")
        if not ok or not text.strip():
            return
        try:
            network = overlays.parse_network(text)
        except ValueError:
            QMessageBox.warning(self, "Highlight Subnet", f"'{text.strip()}' isn't a subnet or an IP address.")
            return
        self.show_overlay(overlays.SUBNET, str(network))

    def device_overlay_menu(self, menu, actions, device):
        """Overlay > What If It Fails?, and the device's VRFs and subnets to highlight."""
        if self.network_map is None or device.key not in self.network_map.devices or self.worker is not None:
            return
        actions[menu.addAction("What If It Fails?")] = lambda: self.show_overlay(overlays.IMPACT, device.key)
        names = sorted({name for name in device.port_vrfs.values() if name} | set(device.vrf_routes),
                       key=str.lower)
        for name in names[:OVERLAY_ITEMS]:
            actions[menu.addAction(f"Highlight VRF {name}")] = \
                lambda name=name: self.show_overlay(overlays.VRF, name)
        subnets = []
        for address, prefix, _ in device.interfaces_l3:
            try:
                network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
            except ValueError:
                continue
            if network.prefixlen < network.max_prefixlen and str(network) not in subnets:
                subnets.append(str(network))
        if subnets:
            submenu = add_submenu(menu, "Highlight Subnet")
            add_choices(submenu, [(text, (overlays.SUBNET, text), None) for text in subnets],
                        self.show_overlay_choice, actions, noun="subnets")

    def on_escape(self):
        view = self.current_view()
        if view.picking:
            view.stop_picking()
        elif view.drawing is not None:
            view.cancel_drawing()
        else:
            self.clear_vlan()

    # ----------------------------------------------------------------- The IPAM network, and the other pages

    def ipam_key(self):
        """The IPAM network the open map is of, else the one being worked on ("source:id"), or ""."""
        if self.network_map is not None and self.network_map.ipam_network:
            return self.network_map.ipam_network
        integration = hub(self.window)
        return integration.network if integration is not None else ""

    def gateway_records(self):
        """The open map's VLANs' recorded gateways (netmap.vlans.GatewayRecords): the VLAN list's VLANs in the map's
        IPAM network and the gateways IPAM has for their subnets. None when the map has no IPAM network or its
        databases aren't open: then no VLAN has a gateway (none is ever guessed from interface names)."""
        integration = hub(self.window)
        key = self.network_map.ipam_network if self.network_map is not None else ""
        if integration is None or not key:
            return None
        source, network_id = split_key(key)
        store, vlans, _, _ = integration.stores(source)
        if store is None or vlans is None:
            return None
        try:
            return gateway_records(store, vlans, network_id)
        except (IpamError, OSError, sqlite3.Error) as error:
            log.warning("Couldn't read the recorded gateways of %s: %s", key, error)
            return None

    def gateways_changed(self):
        """The VLAN list or IPAM may have changed (or opened): when the VLANs' recorded gateways did, show them as
        they are now (the VLANs tab, and a VLAN highlighted)."""
        if self.network_map is None:
            return
        records = self.gateway_records()
        entries = records.entries if records is not None else []
        if entries == self.vlan_panel_gateways:
            return
        self.vlan_panel_gateways = list(entries)
        self.vlan_panel.set_map(self.network_map, records)
        if self.vlan_shown is not None and self.overlay_shown is None:
            self.apply_vlan_focus()

    def choose_ipam_network(self):
        integration = hub(self.window)
        if integration is None or self.network_map is None:
            return
        self.window.ipam_tab.open_store()
        dialog = MapNetworkDialog(self, integration, self.network_map, self.map_name()) if self.tribe_map_id is None \
            else TribeNetworkDialog(self, integration, self.network_map, "IPAM Network of the Map")
        if dialog.exec_():
            self.set_ipam_network(dialog.result_item or "")

    def network_replaced(self, old, new):
        """One of this computer's networks became a tribe network: the maps of it here are of that one now."""
        for path in store.recent(limit=None):
            if self.tribe_map_id is None and self.map_path and path.resolve() == Path(self.map_path).resolve():
                continue  # The open map, below
            try:
                network_map = store.load(path)
                if network_map.ipam_network == old:
                    network_map.ipam_network = new
                    store.save(network_map, path)
            except (OSError, ValueError) as error:
                log.warning("Couldn't update the IPAM network of %s: %s", path, error)
        self.map_networks.clear()
        if self.network_map is not None and self.network_map.ipam_network == old:
            self.set_ipam_network(new)

    def set_ipam_network(self, key):
        """Say which IPAM network the open map is of (saved with it, and shared with a tribe map)."""
        if self.network_map is None or key == self.network_map.ipam_network:
            return
        self.network_map.ipam_network = key
        log.info("The map %s is now of IPAM network %s", self.map_name(), key or "(none)")
        try:
            self.map_path = self.write_map(self.network_map, self.map_path)
        except OSError as error:
            QMessageBox.warning(self, "Save Network Map", f"Couldn't save the map:\n\n{error}")
        self.ipam_network_changed.emit()
        self.update_network_bar()
        integration = hub(self.window)
        name = integration.network_name(key) if integration is not None else ""
        set_hint(self.status_label, f"The map is of the IPAM network {name}." if key else
                 "The map isn't of any IPAM network now: the pages use it with whichever they show.", "success")

    def maps_of_network(self, key):
        """[(name, ("tribe", map id) or ("file", path))] of the maps known here that are of an IPAM network: the
        tribe's, and the recent map files."""
        found = []
        maps = self.tribe.maps
        if maps is not None:
            for info in maps.maps():
                meta = maps.items(info["id"]).get((shared.META, shared.IPAM)) or {}
                if meta.get("network") == key:
                    found.append((f"{info['name']} (tribe)", ("tribe", info["id"])))
        for path in store.recent():
            try:
                changed = path.stat().st_mtime
                cached = self.map_networks.get(str(path))
                if cached is None or cached[0] != changed:
                    cached = (changed, json.loads(path.read_text(encoding="utf-8")).get("ipam_network", ""))
                    self.map_networks[str(path)] = cached
            except (OSError, ValueError, AttributeError):
                continue
            if cached[1] == key:
                found.append((path.stem, ("file", path)))
        return found

    def update_network_bar(self, *_):
        """Say when the map isn't of any IPAM network, or isn't of the one the other pages are on (and offer that
        network's map, or going back to the map's network)."""
        integration = hub(self.window)
        network_map = self.network_map
        name = integration.network_name(network_map.ipam_network) if integration is not None and network_map \
            is not None and network_map.ipam_network else ""
        self.ipam_network_button.setText(f"IPAM Network: {name}..." if name else "IPAM Network...")
        if integration is None or network_map is None or self.worker is not None:
            self.network_bar.hide()
            return
        mine, theirs = network_map.ipam_network, integration.network
        self.network_open_button.hide()
        self.network_back_button.hide()
        if not mine:
            self.network_bar_label.setText(f"{self.map_name()} isn't tied to an IPAM network, so the VLANs and "
                                           "Subnet Placement pages use it with whichever network they're on. Say "
                                           "which it's of:")
            self.network_set_button.show()
        elif theirs and theirs != mine:
            name, other = integration.network_name(mine), integration.network_name(theirs)
            others = self.maps_of_network(theirs)
            self.network_maps = others
            if others:
                text = f"This map is of {name}; the other pages are on {other}, which has its own map."
                self.network_open_button.setText(f"Open {others[0][0]}" if len(others) == 1 else
                                                 f"Open a Map of {other}")
                self.network_open_button.show()
            else:
                text = (f"This map is of {name}; the other pages are on {other}, which has no map yet (map it "
                        "with Start, then IPAM Network... to say it's of that network).")
            self.network_back_button.setText(f"Back to {name}")
            self.network_back_button.show()
            self.network_set_button.hide()
            self.network_bar_label.setText(text)
        else:
            self.network_bar.hide()
            return
        self.network_bar.show()

    def open_network_map(self):
        """Open the map of the network the other pages are on (choosing one if there are several)."""
        choices = getattr(self, "network_maps", [])
        if not choices:
            return
        chosen = choices[0][1]
        if len(choices) > 1:
            menu = QMenu(self)
            for name, where in choices:
                menu.addAction(name).setData(where)
            action = menu.exec_(self.network_open_button.mapToGlobal(self.network_open_button.rect().bottomLeft()))
            if action is None:
                return
            chosen = action.data()
        kind, where = chosen
        if kind == "tribe":
            self.open_tribe_map(where)
        else:
            self.open_path(Path(where))

    def back_to_map_network(self):
        integration = hub(self.window)
        if integration is not None and self.network_map is not None and self.network_map.ipam_network:
            integration.choose_network(self.network_map.ipam_network, self)
        self.update_network_bar()

    # ----------------------------------------------------------------- IPAM on the map

    def ipam_target(self):
        """(source, IPAM store, network id) of the IPAM network the map is compared with, or None."""
        integration, key = hub(self.window), self.ipam_key()
        if integration is None or not key:
            return None
        source, network_id = split_key(key)
        store = integration.stores(source)[0]
        if store is None:
            return None
        try:
            store.network(network_id)
        except IpamError:
            return None
        return source, store, network_id

    def map_ipam_findings(self):
        """{address: map_compare.MapAddress} judged against the map's IPAM network, or {}."""
        target = self.ipam_target()
        if target is None or self.network_map is None:
            return {}
        _, store, network_id = target
        return {item.ip: item for item in compare_map(self.network_map, store, network_id)}

    def ipam_standing(self):
        """({address: map_compare.MapAddress} judged against the map's IPAM network, [ip_network] of the subnets on
        the map's interfaces it lacks), or ({}, None) without one. Quick enough for each redraw."""
        target = self.ipam_target()
        if target is None or self.network_map is None:
            return {}, None
        _, store, network_id = target
        found = {item.ip: item for item in compare_map(self.network_map, store, network_id)}
        return found, quick_missing(self.network_map, store.subnets(network_id))

    def ipam_states(self):
        """map_subnets.device_states for the Not in IPAM overlay, or None when the map isn't of a network here."""
        found, missing = self.ipam_standing()
        return device_states(list(found.values()), missing) if missing is not None else None

    def show_ipam_count(self, found, missing):
        """Record in IPAM (N missing)...: the network devices' addresses and the subnets the map's IPAM network
        doesn't have (the Map menu's entry says the same)."""
        lacking, subnets = ipam_counts(list(found.values()), missing or [])
        total = lacking + subnets
        self.ipam_record_button.setText(f"Record in IPAM ({total} missing)..." if total else "Record in IPAM...")
        parts = [count_text(lacking, "device address"), count_text(subnets, "subnet")]
        self.ipam_record_button.setToolTip(
            ("The map's IPAM network doesn't have " + " and ".join(part for part in parts if not part.startswith("0 "))
             + ". " if total else "") +
            "Record the subnets and addresses of the map's devices (and hosts, if you like) that its IPAM network "
            "doesn't have (or has with another MAC address): you see them first and tick what to record.")

    def fill_ipam_column(self):
        """The Hosts table's IPAM column: whether the map's IPAM network has each host's address."""
        table, network_map = self.hosts_table, self.network_map
        column = table.columnCount() - 1
        if network_map is None:
            return
        found, missing = self.ipam_standing()
        self.show_ipam_count(found, missing)
        table.setSortingEnabled(False)
        for row in range(table.rowCount()):
            first = table.item(row, 0)
            index = first.data_object if first is not None else None
            if index is None or index >= len(network_map.hosts):
                continue
            item = found.get(network_map.hosts[index].ip)
            finding = item.finding if item is not None else None
            text = finding.text if finding is not None else ""
            cell = SortableTableItem(text)
            cell.setToolTip(text)
            if finding is not None and finding.state in (NOT_RECORDED, MAC_DIFFERS):
                cell.setForeground(QColor(COLORS["warning"]))
            table.setItem(row, column, cell)
        table.setSortingEnabled(True)

    def annotate_l3(self):
        """The logical view's subnets: their IPAM name and role, outlined by what Subnet Placement finds. Only when
        the logical view is showing (else when it's next shown): working it out on each redraw of the physical
        view, a move or a change from the tribe, held NOMAD up on large maps."""
        if self.tabs.currentWidget() is not self.l3_view:
            self.l3_stale = True
            return
        self.l3_stale = False
        integration = hub(self.window)
        facts = integration.facts(self.ipam_key()) if integration is not None and self.network_map is not None \
            else None
        for key, node in getattr(self, "l3_nodes", {}).items():
            if node.kind != l3.SUBNET:
                continue
            row = facts.row(node.label) if facts is not None else None
            node.detail, node.tone = "", ""
            if row is not None and row.subnet is not None:
                node.detail = " · ".join(part for part in (row.subnet.name, row.role.name) if part)
                node.tone = {"problem": "error", "warning": "warning"}.get(row.severity, "")
            elif row is not None and row.pool is not None:
                node.detail = f"in {row.pool.name or row.pool.cidr}"
            elif facts is not None:
                node.detail, node.tone = "not in IPAM", "muted"
            item = self.l3_view.items_by_key.get(key)
            if item is not None:
                item.setToolTip("\n".join(part for part in (node.label, node.detail) if part))
                item.update()

    def on_facts_changed(self, *_):
        """What IPAM, the VLANs and Subnet Placement know changed (or the network the map's used with)."""
        if self.network_map is None:
            return
        self.annotate_l3()
        self.fill_ipam_column()
        self.refresh_ipam_overlay()
        self.gateways_changed()

    def refresh_ipam_overlay(self):
        """IPAM changed: show the Not in IPAM overlay again with it, if it's showing."""
        if self.network_map is not None and self.overlay_shown is not None and \
                self.overlay_shown[0] == overlays.NOT_IN_IPAM:
            self.apply_vlan_focus()

    def showEvent(self, event):
        super().showEvent(event)
        if self.network_map is not None:
            self.fill_ipam_column()  # Addresses may have been recorded on the IP Addresses page meanwhile
            self.refresh_ipam_overlay()

    def record_map_in_ipam(self):
        """Record in IPAM... on the bar or Map menu: every address on the map."""
        self.record_in_ipam()

    def record_in_ipam(self, devices=None, addresses=None, cidrs=None, title=""):
        """Review the subnets and addresses the map has that its IPAM network doesn't (or has with another MAC), and
        record the ones ticked. Given any of devices (keys: their own addresses), addresses (hosts chosen in the
        table) and cidrs (subnets: the addresses in them), only those, and the subnets the network lacks that hold
        them; else the whole map: its subnets and network devices' addresses, with the hosts' a tick away."""
        integration = hub(self.window)
        if integration is None or self.network_map is None:
            return
        self.window.ipam_tab.open_store()
        if not self.network_map.ipam_network:  # Records go to a network: the one the map is of
            self.choose_ipam_network()
            if not self.network_map.ipam_network:
                return
        target = self.ipam_target()
        if target is None:
            QMessageBox.warning(self, "Record in IPAM", "The map's IPAM network isn't on this computer (connect to "
                                "the tribe, or say which network the map is of with IPAM Network...).")
            return
        source, store, network_id = target
        if not self.window.ipam_tab.can_change_addresses(source):
            QMessageBox.warning(self, "Record in IPAM", "Addresses in that network can't be changed here now.")
            return
        items = list(self.map_ipam_findings().values())
        devices = [key for key in devices or () if key in self.network_map.devices]
        blocks = []
        for cidr in cidrs or ():
            try:
                blocks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                pass
        chosen = bool(devices or addresses is not None or blocks)
        if chosen:  # Any of what was chosen
            wanted = set(addresses or ())
            items = [item for item in items if (item.kind == DEVICE_ADDRESS and item.device in devices)
                     or item.ip in wanted or any(ipaddress.ip_address(item.ip) in block for block in blocks)]
        name = integration.network_name(self.network_map.ipam_network)
        title = title or ("Record in IPAM" if not devices or addresses is not None or blocks else
                          f"Record {self.network_map.devices[devices[0]].label}'s Addresses in IPAM"
                          if len(devices) == 1 else f"Record {len(devices)} Devices' Addresses in IPAM")
        team = self.window.ipam_tab.team
        # The subnets it lacks, added first: only while subnets can be changed (a tribe's need the server)
        subnets, loopbacks, note = [], [], ""
        facts = integration.facts(self.network_map.ipam_network)
        if source == "local" or (team is not None and team.online):
            _, vlans, _, _ = integration.stores(source)
            subnets = missing_subnets(facts, self.network_map, store.subnets(network_id), vlans, network_id)
        else:
            vlans = None
            note = ("The IPAM server can't be reached, so the map's subnets it doesn't have can't be added now (nor "
                    "the addresses in them recorded): Record in IPAM again once it's back.")
        loopbacks = lone_loopbacks(facts)
        if chosen:
            ips = {item.ip for item in items}
            held = [ipaddress.ip_address(ip) for ip in ips]
            subnets = [item for item in subnets if item.network in blocks or
                       any(address in item.network for address in held)]
            loopbacks = [cidr for cidr in loopbacks if cidr.split("/")[0] in ips]
        dialog = RecordDialog(self, store, network_id, name, items, title,
                              offline=source == "team" and team is not None and not team.online,
                              hosts=addresses is not None, subnets=subnets, vlans=vlans, subnets_note=note,
                              loopbacks=loopbacks)
        if addresses is not None and not blocks and not devices:
            dialog.show_combo.setCurrentIndex(dialog.show_combo.count() - 1)  # Those chosen, whatever IPAM has
        if dialog.exec_() and (dialog.recorded or dialog.updated or dialog.subnets_added):
            if dialog.subnets_added:
                integration.invalidate()  # New subnets and VLAN links: Subnet Placement, VLANs, the logical view
            self.window.ipam_tab.refresh_after_external_change()
            self.fill_ipam_column()
            self.refresh_ipam_overlay()
            parts = [count_text(dialog.subnets_added, "subnet")] if dialog.subnets_added else []
            parts.append(count_text(dialog.recorded, "address"))
            set_hint(self.status_label, f"Added {parts[0]} and recorded {parts[1]}" if len(parts) == 2 else
                     f"Recorded {parts[0]}", "success")
            set_hint(self.status_label, self.status_label.text() + f" in {name}"
                     + (f" and updated {count_text(dialog.updated, 'MAC address')}" if dialog.updated else "")
                     + (" (sent to the IPAM server now, or when it's back)." if source == "team" else "."),
                     "success")

    def review_ipam_news(self):
        """The Watch panel's Review in IPAM...: what watching found that IPAM doesn't have, in Record in IPAM."""
        devices, addresses, cidrs = self.ipam_news
        self.ipam_news = ([], [], [])
        self.watcher.show_ipam_news(0)
        if devices or addresses or cidrs:
            self.record_in_ipam(devices=devices, addresses=addresses, cidrs=cidrs, title="New Since Watching: "
                                                                                       "Record in IPAM")

    def log_ipam_news(self, result):
        """Watching found new devices, hosts or subnets: note in the Watch log the ones the map's IPAM network
        lacks, and keep them for the Watch panel's Review in IPAM..."""
        integration = hub(self.window)
        if integration is None or self.network_map is None or not (result.hosts or result.subnets or
                                                                    result.devices):
            return
        found = self.map_ipam_findings()
        news_devices, news_addresses, news_cidrs = self.ipam_news
        for key in result.devices:
            lacking = [item.ip for item in found.values() if item.kind == DEVICE_ADDRESS and item.device == key
                       and item.finding is not None and item.finding.state == NOT_RECORDED]
            if lacking and key in self.network_map.devices:
                news_devices.append(key)
                self.watcher.log(f"New device {self.network_map.devices[key].label}: "
                                 f"{count_text(len(lacking), 'address')} not in IPAM ({lacking[0]}"
                                 f"{' ...' if len(lacking) > 1 else ''})")
        new_hosts = [host for host in self.network_map.hosts if host.mac in set(result.hosts) and host.ip]
        missing = [host for host in new_hosts if host.ip in found and found[host.ip].finding is not None
                   and found[host.ip].finding.state == NOT_RECORDED]
        name = integration.network_name(self.ipam_key())
        if missing:
            news_addresses.extend(host.ip for host in missing)
            listed = ", ".join(f"{host.ip}" + (f" ({host.name})" if host.name else "") for host in missing[:8])
            self.watcher.log(f"Not in IPAM ({name}): {listed}" + (f" and {len(missing) - 8} more" if len(missing) > 8
                                                                   else "") + " (Review in IPAM... to add them)")
        integration.forget()  # The map just changed
        facts = integration.facts(self.ipam_key()) if result.subnets else None
        for _, cidr in result.subnets:
            row = facts.row(cidr) if facts is not None else None
            if row is not None and row.found is not None and row.subnet is None and row.pool is None:
                news_cidrs.append(cidr)
                self.watcher.log(f"Subnet {cidr} isn't in IPAM ({name})")
        self.ipam_news = (list(dict.fromkeys(news_devices)), list(dict.fromkeys(news_addresses)),
                          list(dict.fromkeys(news_cidrs)))
        self.watcher.show_ipam_news(sum(len(part) for part in self.ipam_news))

    def show_subnet(self, cidr):
        """Go to a subnet: its node on the logical view, else the devices with addresses in it."""
        self.window.navigator.setCurrentWidget(self)
        if self.network_map is None or not cidr:
            return
        try:
            key = l3.subnet_key(ipaddress.ip_network(cidr))
        except ValueError:
            return
        if key in self.l3_view.items_by_key:
            self.show_in(self.l3_view, [key])
            return
        devices = sorted({place.device for (_, found), group in subnet_places(self.network_map).items()
                          if found == cidr for place in group})
        if devices:
            self.show_in(self.view, devices)
        else:
            set_hint(self.status_label, f"No device on the map has an address in {cidr}.", "info")

    def show_device(self, key):
        self.window.navigator.setCurrentWidget(self)
        if self.network_map is not None and key in self.network_map.devices:
            self.show_in(self.view, [key])

    def add_subnet_links(self, menu, actions, cidr):
        """Show the subnet in IP Addresses, its VLANs on the VLANs page, and in Subnet Placement."""
        integration, key = hub(self.window), self.ipam_key()
        if integration is None or not key:
            return
        source, network_id = split_key(key)
        facts = integration.facts(key)
        row = facts.row(cidr) if facts is not None else None
        if row is not None and row.subnet is not None:
            actions[menu.addAction("Show in IP Addresses")] = lambda: integration.open_link(
                page_link(IPAM, src=source, net=network_id, cidr=cidr))
        for domain, vlan in (row.planned if row is not None else []):
            actions[menu.addAction(f"Show VLAN {vlan.vlan} on the VLANs Page")] = \
                lambda domain=domain, vlan=vlan: integration.open_link(page_link(VLAN, src=source, domain=domain.id,
                                                                            vlan=vlan.vlan))
        actions[menu.addAction("Show in Subnet Placement")] = lambda: integration.open_link(
            page_link(PLACEMENT, src=source, net=network_id, cidr=cidr, vrf=row.vrf if row is not None else ""))

    def add_subnet_record(self, menu, actions, cidr):
        """On a logical view subnet: Add Subnet to IPAM... when the map's IPAM network lacks it, else Record Its
        Addresses in IPAM... (both the Record in IPAM dialog, for that subnet)."""
        integration, key = hub(self.window), self.ipam_key()
        if integration is None or self.network_map is None:
            return
        facts = integration.facts(key) if key else None
        row = facts.row(cidr) if facts is not None else None
        if row is not None and row.found is not None and row.subnet is None and row.pool is None:
            label, title = "Add Subnet to IPAM...", f"Add {cidr} to IPAM"
        else:
            label, title = "Record Its Addresses in IPAM...", f"Record {cidr}'s Addresses in IPAM"
        actions[menu.addAction(label)] = lambda: self.record_in_ipam(cidrs=[cidr], title=title)

    def add_address_link(self, menu, actions, address):
        """Show an address in IP Addresses (of the map's network)."""
        integration, key = hub(self.window), self.ipam_key()
        if integration is None or not key or not address:
            return
        source, network_id = split_key(key)
        actions[menu.addAction(f"Show {address} in IP Addresses")] = lambda: integration.open_link(
            page_link(IPAM, src=source, net=network_id, ip=address))

    def add_vlan_link(self, menu, actions, number, vtp_domain=""):
        integration, key = hub(self.window), self.ipam_key()
        if integration is None:
            return
        source, network_id = split_key(key)
        actions[menu.addAction(f"Show VLAN {number} on the VLANs Page")] = lambda: integration.open_link(
            page_link(VLAN, src=source, net=network_id, vlan=number, vtp=vtp_domain))

    def device_ipam_menu(self, menu, actions, device):
        """IP Addresses > each of the device's addresses; Subnet Placement for the device's subnets."""
        integration, key = hub(self.window), self.ipam_key()
        if integration is None or not key:
            return
        source, network_id = split_key(key)
        addresses = list(dict.fromkeys([(device.mgmt_ip, "management")] * bool(device.mgmt_ip) +
                                       [(address, port) for address, _, port in device.interfaces_l3]))
        if addresses:
            submenu = menu.addMenu("Show in IP Addresses")
            for address, port in addresses[:30]:
                actions[submenu.addAction(f"{address}  ({port})")] = \
                    lambda address=address: integration.open_link(page_link(IPAM, src=source, net=network_id,
                                                                            ip=address))
        if device.interfaces_l3:
            actions[menu.addAction("Show Its Subnets in Subnet Placement")] = lambda: integration.open_link(
                page_link(PLACEMENT, src=source, net=network_id, find=device.label))

    def show_vlans_page(self, number, vtp_domain):
        """The map's VLANs tab asked for a VLAN on the VLANs page."""
        integration, key = hub(self.window), self.ipam_key()
        if integration is not None:
            source, network_id = split_key(key)
            integration.open_link(page_link(VLAN, src=source, net=network_id, vlan=number, vtp=vtp_domain))

    def show_vlan_finding(self, key, port):
        """A VLAN check double-clicked: show the device on the map."""
        self.tabs.setCurrentWidget(self.view)
        self.view.show_device(key)

    def add_vlans_to_database(self):
        """Bring the map's VLANs into Manage > VLANs (reviewed there first)."""
        page = getattr(self.window, "vlan_tab", None)
        if page is not None and self.network_map is not None:
            page.import_from_map(self.network_map, self.map_name())

    def device_vlan_menu(self, menu, actions, device):
        """Highlight VLAN > each of the device's VLANs (a switch's, or a router's subinterfaces')."""
        names = vlan_info.vlan_names(device)
        numbers = sorted(set(names) | {vlan for vlan, _ in vlan_info.vlan_interfaces(device)})
        if not numbers or self.network_map is None or device.key not in self.network_map.devices:
            return
        submenu = add_submenu(menu, "Highlight VLAN")
        domain = device.vtp_domain if device.vlans else None
        add_choices(submenu, [(f"{vlan} {names.get(vlan, '')}".strip(), (vlan, domain), None) for vlan in numbers],
                    self.highlight_vlan_choice, actions, noun="VLANs")

    def carry_vlan_menu(self, menu, actions, key, keys):
        """Carry a VLAN Here... on a switch, and Carry a VLAN Between These... with two network devices selected (B
        a switch: the one right-clicked, if it is)."""
        network_map = self.network_map
        if self.worker is not None or network_map is None or key not in network_map.devices:
            return
        devices = network_map.devices
        if devices[key].kind == SWITCH:
            actions[menu.addAction("Carry a VLAN Here...")] = lambda: self.carry_vlan(b=key)
        chosen = [item for item in keys if item in devices and devices[item].kind in (SWITCH, ROUTER, FIREWALL)]
        if len(chosen) == 2:
            b = key if devices[key].kind == SWITCH else next((item for item in chosen if devices[item].kind == SWITCH),
                                                             None)
            if b is not None:
                a = next(item for item in chosen if item != b)
                actions[menu.addAction("Carry a VLAN Between These...")] = lambda: self.carry_vlan(a=a, b=b)

    def carry_vlan(self, vlan=None, a=None, b=None, port=None, route=None):
        """Carry VLAN: get a VLAN to a switch (b) over the map's links, from a or from wherever it already is."""
        if self.network_map is None:
            return
        if self.carry_dialog is None:
            self.carry_dialog = VlanPathDialog(self)
        self.carry_dialog.set_target(vlan, a, b, port, route)

    def carry_vlan_from_panel(self, vlan, _domain):
        self.carry_vlan(vlan=vlan)

    def show_device_key(self, key):
        """Show a device (by its key) on the physical view."""
        if self.network_map is None or key not in self.network_map.devices:
            return
        self.tabs.setCurrentWidget(self.view)
        self.view.show_device(key)

    def show_on_map(self, kind, row):
        item = (self.devices_table if kind == "device" else self.hosts_table).item(row, 0)
        if item is None or self.network_map is None:
            return
        self.tabs.setCurrentWidget(self.view)
        if kind == "device":
            self.view.show_device(item.data_object)
        else:
            self.view.show_host(self.network_map.hosts[item.data_object])

    # ----------------------------------------------------------------- Find (Ctrl+F), local to each sub-tab

    def focus_find(self):
        """Ctrl+F: the find box, for whichever sub-tab is showing."""
        self.find_input.setFocus()
        self.find_input.selectAll()

    def on_subtab_changed(self, _index):
        self.find_texts[self.find_owner] = self.find_input.text()
        self.find_owner = self.tabs.currentWidget()
        self.find_input.blockSignals(True)  # The table it now belongs to is already filtered by its own text
        self.find_input.setText(self.find_texts.get(self.find_owner, ""))
        self.find_input.blockSignals(False)
        self.set_find_placeholder()
        self.update_buttons()
        if self.l3_stale and self.tabs.currentWidget() is self.l3_view and self.network_map is not None:
            self.annotate_l3()

    def set_find_placeholder(self):
        here = self.tabs.currentWidget()
        if here in self.table_names:
            name = self.table_names[here]
            text = f"Filter the {name if name[:2].isupper() else name.lower()}: words in any column (Ctrl+F)"
        elif here is self.crawl_progress.tab:
            text = "Find in the crawl log (Enter for the next) (Ctrl+F)"
        elif here is self.l3_view:
            text = "Find a router, subnet or hop: name or address (Enter for the next) (Ctrl+F)"
        else:
            text = "Find a device or host: name, IP, MAC or vendor (Enter for the next) (Ctrl+F)"
        self.find_input.setPlaceholderText(text)

    def on_find_text(self, text):
        here = self.tabs.currentWidget()
        if here in self.table_filters:
            self.table_filters[here].set_text(text)  # Tables filter as you type

    def on_find_return(self):
        """Enter: the next match. Shift+Enter: the one before. Ctrl+Enter: every matching device at once."""
        modifiers = QApplication.keyboardModifiers()
        self.find(backward=bool(modifiers & Qt.ShiftModifier), select_all=bool(modifiers & Qt.ControlModifier))

    def find(self, backward=False, select_all=False):
        text = self.find_input.text().strip()
        here = self.tabs.currentWidget()
        if not text or here in self.table_filters:
            return
        if here is self.crawl_progress.tab:
            if not self.crawl_progress.find(text):
                set_hint(self.status_label, f"'{text}' isn't in the crawl log.", "warning")
            return
        view = self.current_view()
        if select_all:
            count = view.find_all(text)
            if count:
                set_hint(self.status_label, f"Selected {count} device{'' if count == 1 else 's'} matching '{text}'.",
                         "info")
            else:
                set_hint(self.status_label, f"No device on the map matches '{text}'.", "warning")
            return
        found = view.find(text, backward)
        if found is None:
            set_hint(self.status_label, f"Nothing on the map matches '{text}'.", "warning")
            return
        position, count, label = found
        if count == 1:
            set_hint(self.status_label, f"Found {label}, the only match for '{text}'.", "info")
        else:
            set_hint(self.status_label, f"{position} of {count} matching '{text}': {label}. Enter for the next, "
                                        f"Shift+Enter the one before, Ctrl+Enter selects every matching device.",
                     "info")

    def show_details(self, selection):
        network_map = self.displayed_map()
        if network_map is None or selection is None:
            if network_map is None:
                text = ("<p>Start from a core switch or your gateway. Each device's CDP and LLDP neighbors are read "
                        "over SNMP, then theirs, until the whole network (within the scope) is mapped.</p>"
                        "<p>Double-click a switch to show its hosts by port, with each one's VLAN (or tick Show "
                        "Hosts for every switch). Right-click a device for SSH, ping, SNMP and more.</p>"
                        "<p>Drag the background to move around. Hold Shift and drag to draw a box round several "
                        "devices, then drag any of them to move them together.</p>"
                        "<p>Right-click devices > Group to put them in a site, building or room, drawn as a box you "
                        "can collapse. Re-arrange's arrow has other layouts.</p>"
                        "<p>Right-click the background to add a device the crawl can't find (an unmanaged switch, "
                        "say), and a device > Edit > Draw Link from Here to link it.</p>")
            else:
                text = "<p>Select a device to see its details.</p>"
            self.set_details(text, None)
            return
        if selection[0] == "many":
            self.set_details(f"<p>{selection[1]} selected. Drag any of them to move them all.</p>"
                             "<p>Shift and drag the background to select several, Ctrl+click a device or a "
                             "group's title to add or remove it, and Ctrl+A to select every device.</p>"
                             "<p>Right-click one of them to put them in a site, building or room (Group), arrange "
                             "just them, or line them up (Align). Sites, buildings and rooms selected are "
                             "arranged and lined up as whole boxes.</p>", selection)
        elif selection[0] == "group":
            self.set_details(group_html(network_map, selection[1], self.monitor.status), selection)
        elif selection[0] == "device":
            key = selection[1]
            shown, watcher = self.monitor.status(key), self.monitor.watcher_status(key)
            if watcher is None:
                other = None
            elif shown is watcher:  # The Watcher's, and this computer's too while it monitors the device
                other = self.monitor.own_status(key)
            else:  # This computer has seen a change the Watcher hasn't caught up with yet
                other = watcher
            self.set_details(device_html(network_map, key, shown, self.counters.live, other), selection)
        elif selection[0] == "node":
            node = self.l3_nodes.get(selection[1])
            if node is not None:
                self.set_details(subnet_html(network_map, node.label) if node.kind == l3.SUBNET
                                 else node_html(network_map, node), selection)
        else:
            self.set_details(port_html(network_map, selection[1], selection[2]), selection)

    def on_details_link(self, url):
        """A link in the details pane: Graph beside a port (graph:<port>) opens its traffic graph."""
        text = url.toString(QUrl.FullyEncoded)
        selection = self.details_shown[0]
        if text.startswith(GRAPH_LINK) and selection and selection[0] == "device" and \
                hasattr(self.window, "show_traffic"):
            self.window.show_traffic(selection[1], unquote(text[len(GRAPH_LINK):]))

    def set_details(self, html, selection):
        """Shows the details, unless they're already showing. A refresh of the same selection (after every monitor
        poll) keeps where the details were scrolled to: setHtml alone would jump back to the top."""
        same = selection is not None and selection == self.details_shown[0]
        if same and html == self.details_shown[1]:
            return
        bars = (self.details.verticalScrollBar(), self.details.horizontalScrollBar())
        positions = [bar.value() for bar in bars]
        self.details.setHtml(html)
        self.details_shown = (selection, html)
        if same:
            for bar, position in zip(bars, positions):
                bar.setValue(position)

    def session_hints(self, network_map, device):
        """For a device's Open SSH Session: its other addresses and names (a saved session may use any of them), its
        name for a new session, and its site, building and room as the folder to suggest when that's saved."""
        aliases = [device.name, display_name(device.name), *device.addresses,
                   *(item[0] for item in device.interfaces_l3)]
        folder = "/".join(group.name.replace("/", "-") for group in network_map.group_path(device.key))
        return {"aliases": [alias for alias in aliases if alias], "name": display_name(device.name), "folder": folder}

    def snmp_access(self, address):
        """(community or V3User, version) for SNMP Details on a device: what it answered to on a crawl or check,
        or else the first the map would try for it."""
        community = self.answered.get(address)
        if community is None:
            try:
                candidates = communities_for(address, self.credentials(), parse_overrides(self.overrides))
            except ValueError:
                candidates = self.credentials()
            community = candidates[0] if candidates else None
        return community, self.version

    def probe_access(self, address):
        """How the monitor reads a router's IP SLA probes over SNMP: (credential, version, timeout), or None."""
        credential, version = self.snmp_access(address)
        return (credential, version, self.timeout) if credential is not None else None

    def show_probes(self, keys=()):
        """Monitor from a Router: check devices this computer can't reach from a router on the map (IP SLA)."""
        if self.network_map is None:
            set_hint(self.status_label, "Open or make a map first: the probes go on its routers.", "warning")
            return
        if self.probe_dialog is None:
            self.probe_dialog = ProbeDialog(self)
        if keys:
            self.probe_dialog.add_devices(keys)
        if self.monitor.discovery is None and not self.monitor.discovering:
            self.monitor.discover()
        self.probe_dialog.fill_probes()
        self.probe_dialog.show()
        self.probe_dialog.raise_()
        self.probe_dialog.activateWindow()

    def show_all_probes(self):
        """The Map menu's Monitor from a Router: the probes on the map's routers, with no device added."""
        self.show_probes()

    def host_session_hints(self, host):
        """session_hints for a host learned on a switch port: its announced name, and the folder of its switch."""
        folder = ""
        if self.network_map is not None and host.device:
            folder = "/".join(group.name.replace("/", "-") for group in self.network_map.group_path(host.device))
        return {"aliases": [host.name] if host.name else [], "name": host.name, "folder": folder}

    def show_device_menu(self, key, position, table=None):
        """Right-click on a device: its host actions, then the map's own, grouped into submenus of like items so the
        menu fits on the screen. table: the table it was right-clicked in, offered for export."""
        shown = self.displayed_map()
        device = shown.devices.get(key) if shown else None
        if device is None:
            self.show_node_menu(key, position)
            return
        menu = QMenu(self)
        stop = self.add_stop_highlight(menu)
        # Show In has Show on Map's views, and IPAM its addresses (when the map is of an IPAM network); Copy Address
        # is at the bottom
        leave_out = ["Show on Map", "Copy IP Address"]
        if device.kind in (SWITCH, ROUTER):  # Its own address: no port to find
            leave_out.append(FIND_PORT)
        if hub(self.window) is not None and self.ipam_key():
            leave_out.append("Show in IPAM")
        actions = self.host_actions.add_to(menu, device.mgmt_ip, **self.session_hints(shown, device),
                                           snmp=self.snmp_access(device.mgmt_ip),
                                           leave_out=leave_out) if device.mgmt_ip else {}
        if stop is not None:
            actions[stop] = self.clear_vlan
        show_in = add_submenu(menu, "Show In")
        self.add_show_in(show_in, actions, key)
        if hasattr(self.window, "assets_tab") and self.network_map is not None and key in self.network_map.devices:
            actions[show_in.addAction("Assets")] = lambda: self.window.assets_tab.show_map_device(key)
        menu.addSeparator()
        shut = self.errdisabled_pairs(key) if self.worker is None else []
        if shut and device.mgmt_ip:
            label = ("Recover Err-disabled Port..." if len(shut) == 1
                     else f"Recover {len(shut)} Err-disabled Ports...")
            actions[menu.addAction(label)] = lambda: self.recover_errdisabled(shut)
        if device.mgmt_ip:
            actions[menu.addAction("Crawl from Here")] = lambda: self.crawl_from(device.mgmt_ip)
        if (device.kind == SWITCH and device.mgmt_ip and self.network_map is not None
                and key in self.network_map.devices and self.worker is None):
            tools = next((action.menu() for action in menu.actions() if action.menu() is not None
                          and action.text() == "Tools"), menu)
            current = self.tabs.currentWidget()
            picked = current.selected_keys() if current in (self.view, self.l3_view) else []
            switches = [item for item in (picked if key in picked else [key])
                        if self.network_map.devices.get(item) is not None
                        and self.network_map.devices[item].kind == SWITCH]
            label = ("Check Err-disabled Ports over SSH..." if len(switches) == 1
                     else f"Check Err-disabled Ports of {len(switches)} over SSH...")
            actions[tools.addAction(label)] = lambda: self.check_errdisabled(switches)
        if device.kind in (SWITCH, ROUTER) and hasattr(self.window, "show_mirror"):  # In Tools, beside Ping...
            tools = next((action.menu() for action in menu.actions() if action.menu() is not None
                          and action.text() == "Tools"), menu)
            actions[tools.addAction("Mirror Ports...")] = lambda: self.window.show_mirror(source=key)
            if hasattr(self.window, "show_acls"):
                actions[tools.addAction("ACLs & Route Maps...")] = lambda: self.window.show_acls(device=key)
        if device.kind in (SWITCH, ROUTER) and hasattr(self.window, "show_snmp_config"):  # In Tools, after ACLs
            tools = next((action.menu() for action in menu.actions() if action.menu() is not None
                          and action.text() == "Tools"), menu)
            location = shown.device_group_label(key)  # Site / Building / Room, as its location
            actions[tools.addAction("Generate SNMP Config...")] = lambda: self.watcher.open_config_builder(location)
        if device.kind in (SWITCH, ROUTER) and device.mgmt_ip and hasattr(self.window, "show_flows"):
            tools = next((action.menu() for action in menu.actions() if action.menu() is not None
                          and action.text() == "Tools"), menu)
            actions[tools.addAction("Top Talkers (NetFlow)")] = lambda: self.show_flows(key)
            actions[tools.addAction("Set Up NetFlow...")] = lambda: self.set_up_netflow(key)
        current = self.tabs.currentWidget()
        here_keys = current.selected_keys() if current in (self.view, self.l3_view) else []
        readable = [item for item in (here_keys if key in here_keys else [key])
                    if self.network_map is not None and item in self.network_map.devices
                    and self.network_map.devices[item].source == SNMP]
        if readable and self.worker is None and self.hardware_reading is None:  # In Tools, beside Ping...
            tools = next((action.menu() for action in menu.actions() if action.menu() is not None
                          and action.text() == "Tools"), menu)
            label = "Read Hardware Again" if len(readable) == 1 else f"Read Hardware of {len(readable)} Again"
            actions[tools.addAction(label)] = lambda: self.read_hardware_again(readable)
        by_ssh = [item for item in (here_keys if key in here_keys else [key])
                  if self.network_map is not None and item in self.network_map.devices
                  and self.network_map.devices[item].mgmt_ip
                  and self.network_map.devices[item].kind in (SWITCH, ROUTER, FIREWALL)]
        if by_ssh and hasattr(self.window, "assets_tab"):  # Also for ones that don't answer SNMP at all
            tools = next((action.menu() for action in menu.actions() if action.menu() is not None
                          and action.text() == "Tools"), menu)
            label = "Read Hardware over SSH..." if len(by_ssh) == 1 else f"Read Hardware of {len(by_ssh)} over SSH..."
            actions[tools.addAction(label)] = lambda: self.read_hardware_over_ssh(by_ssh)
        if self.worker is None:
            actions[menu.addAction("Put at the Top")] = lambda: self.put_at_top(key)
        if self.current_view() is self.view and self.worker is None:
            actions[menu.addAction("Add Host...")] = lambda: self.add_host(key)
        item = self.view.items_by_key.get(key)
        if item is not None and item.host_count and self.tabs.currentWidget() is self.view:
            label = "Hide Hosts" if item.expanded else "Show Hosts"
            actions[menu.addAction(label)] = lambda: self.view.toggle_hosts(item)
        here = self.tabs.currentWidget()
        selected = here.selected_keys() if here in (self.view, self.l3_view) else []
        keys = selected if key in selected else [key]
        if device.kind in (SWITCH, ROUTER) and hasattr(self.window, "show_vpns"):  # In Tools, after ACLs
            tools = next((action.menu() for action in menu.actions() if action.menu() is not None
                          and action.text() == "Tools"), menu)
            routers = [item for item in keys if shown.devices.get(item) is not None and
                       shown.devices[item].kind == ROUTER]
            actions[tools.addAction("VPNs...")] = lambda: self.window.show_vpns(devices=[key])
            if len(routers) >= 2 and key in routers:
                label = "Build VPN Between..." if len(routers) == 2 else f"Build DMVPN of {len(routers)} Routers..."
                actions[tools.addAction(label)] = lambda: self.window.show_vpns(devices=routers, new=True)
        if self.network_map is not None and key in self.network_map.devices and (device.mgmt_ip or device.addresses):
            probed = self.monitor.via(key)
            label = f"Monitored from {probed}..." if probed else "Monitor from a Router..."
            tools = next((action.menu() for action in menu.actions() if action.menu() is not None
                          and action.text() == "Tools"), menu)
            actions[tools.addAction(label)] = lambda: self.show_probes(
                [item for item in keys if item in self.network_map.devices])
        if (self.network_map is not None and key in self.network_map.devices and device.kind in NETWORK_KINDS
                and device.mgmt_ip and hasattr(self.window, "show_traffic")):
            tools = next((action.menu() for action in menu.actions() if action.menu() is not None
                          and action.text() == "Tools"), menu)
            actions[tools.addAction("Graph Traffic")] = lambda: self.window.show_traffic(key)
            if self.worker is None and device.source == SNMP:
                actions[tools.addAction("Ports to Graph...")] = lambda: self.graph_on_dashboard(key)
        news = self.news_of_devices(keys)
        if news and self.worker is None:
            actions[menu.addAction("Mark as Seen")] = lambda: self.mark_seen(news)
        menu.addSeparator()
        editing = self.worker is None and self.network_map is not None and key in self.network_map.devices
        if editing:
            self.add_group_menu(menu, actions, [item for item in keys if item in self.network_map.devices])
        layout = add_submenu(menu, "Layout") if here in (self.view, self.l3_view) else None
        if layout is not None:
            self.add_selection_actions(layout, here, keys)
            self.add_lock_actions(menu, actions, here, keys)
        edit = add_submenu(menu, "Edit") if editing else None
        if edit is not None:
            self.add_by_hand_actions(edit, actions, key, keys)
        overlay = add_submenu(menu, "Overlay")
        self.device_overlay_menu(overlay, actions, device)
        vlans = add_submenu(menu, "VLANs")
        self.device_vlan_menu(vlans, actions, device)
        self.carry_vlan_menu(vlans, actions, key, keys)
        ipam = add_submenu(menu, "IPAM")
        self.device_ipam_menu(ipam, actions, device)
        recordable = [item for item in keys if self.network_map is not None and item in self.network_map.devices]
        if key in recordable and hub(self.window) is not None:
            label = "Record Its Addresses in IPAM..." if len(recordable) == 1 else \
                f"Record {len(recordable)} Devices' Addresses in IPAM..."
            actions[ipam.addAction(label)] = lambda: self.record_in_ipam(devices=recordable)
        config = add_submenu(menu, "Config")
        editor = getattr(self.window, "editor_tab", None)
        if device.kind in NETWORK_KINDS and hasattr(editor, "device_config_menu"):
            editor.device_config_menu(config, actions, device)
        drop_empty_submenus(menu, show_in, layout, edit, overlay, vlans, ipam, config)
        menu.addSeparator()
        actions[menu.addAction("Copy Name")] = lambda: QApplication.clipboard().setText(device.label)
        if device.mgmt_ip:
            actions[menu.addAction("Copy Address")] = lambda: QApplication.clipboard().setText(device.mgmt_ip)
        if table is not None:
            self.add_table_export(menu, actions, table)
        chosen = menu.exec_(position)
        if chosen in actions:
            actions[chosen]()

    def add_show_in(self, menu, actions, key):
        """Physical (L2) / Logical (L3) / Devices / Links (for the device menu's Show In), leaving out the one showing
        and any the device isn't in."""
        here = self.tabs.currentWidget()
        crawling = self.worker is not None  # The tables and logical view are the map from before, until it's done
        choices = [(self.view, "Physical (L2)", key in self.view.items_by_key),
                   (self.l3_view, "Logical (L3)", not crawling and key in self.l3_view.items_by_key),
                   (self.devices_table, "Devices", not crawling and bool(self.table_rows(self.devices_table, key))),
                   (self.links_table, "Links", not crawling and bool(self.table_rows(self.links_table, key)))]
        for widget, label, possible in choices:
            if widget is not here and possible:
                actions[menu.addAction(label)] = lambda widget=widget: self.show_in(widget, [key])

    def table_rows(self, table, key):
        """Rows of the Devices or Links table for a device (a link's row names both its ends)."""
        rows = []
        for row in range(table.rowCount()):
            item = table.item(row, 0)
            data = item.data_object if item is not None else None
            if data == key or (isinstance(data, tuple) and key in data):
                rows.append(row)
        return rows

    def show_in(self, widget, keys):
        """Go to the tab and select these devices there."""
        self.tabs.setCurrentWidget(widget)
        if widget in (self.view, self.l3_view):
            widget.show_devices(keys)
            return
        rows = sorted({row for key in keys for row in self.table_rows(widget, key)})
        widget.clearSelection()
        if not rows:
            return
        if any(widget.isRowHidden(row) for row in rows):
            self.table_filters[widget].clear()  # A filter was hiding it
        if any(widget.isRowHidden(row) for row in rows):
            self.find_input.setText("")  # Its find box's words, then (the box is this table's now)
        mode = widget.selectionMode()
        widget.setSelectionMode(QAbstractItemView.MultiSelection)  # So selectRow adds rather than replaces
        for row in rows:
            widget.selectRow(row)
        widget.setSelectionMode(mode)
        widget.scrollToItem(widget.item(rows[0], 0))

    def show_devices_table_menu(self, position):
        item = self.devices_table.itemAt(position)
        if item is None:
            menu = QMenu(self)
            actions = {}
            if self.worker is None:
                actions[menu.addAction("Add Device...")] = self.add_device
            self.add_table_export(menu, actions, self.devices_table)
            chosen = menu.exec_(self.devices_table.viewport().mapToGlobal(position))
            if chosen in actions:
                actions[chosen]()
            return
        self.devices_table.selectRow(item.row())
        key = self.devices_table.item(item.row(), 0).data_object
        self.show_device_menu(key, self.devices_table.viewport().mapToGlobal(position), self.devices_table)

    def show_links_table_menu(self, position):
        item = self.links_table.itemAt(position)
        if self.network_map is None:
            return
        if item is None:
            menu = QMenu(self)
            actions = {}
            if self.worker is None and len(self.network_map.devices) > 1:
                actions[menu.addAction("Add Link...")] = self.add_link
            self.add_table_export(menu, actions, self.links_table)
            chosen = menu.exec_(self.links_table.viewport().mapToGlobal(position))
            if chosen in actions:
                actions[chosen]()
            return
        if not self.links_table.item(item.row(), 0).isSelected():
            self.links_table.clearSelection()
            self.links_table.selectRow(item.row())
        rows = sorted({index.row() for index in self.links_table.selectionModel().selectedRows()
                       if not self.links_table.isRowHidden(index.row())})
        keys = list(dict.fromkeys(key for row in rows for key in self.links_table.item(row, 0).data_object))
        menu = QMenu(self)
        actions = {}
        ends = "Both Ends" if len(rows) == 1 else "Their Ends"
        actions[menu.addAction(f"Show {ends} in Physical (L2)")] = lambda: self.show_in(self.view, keys)
        if any(key in self.l3_view.items_by_key for key in keys):
            actions[menu.addAction(f"Show {ends} in Logical (L3)")] = lambda: self.show_in(
                self.l3_view, [key for key in keys if key in self.l3_view.items_by_key])
        actions[menu.addAction(f"Show {ends} in Devices")] = lambda: self.show_in(self.devices_table, keys)
        menu.addSeparator()
        actions[menu.addAction("Copy")] = lambda: QApplication.clipboard().setText("\n".join(
            "\t".join(self.links_table.item(row, column).text() for column in range(self.links_table.columnCount()))
            for row in rows))
        if self.worker is None:
            menu.addSeparator()
            self.add_link_actions(menu, actions, [self.links_table.item(row, 0).data_object.link for row in rows])
        self.add_table_export(menu, actions, self.links_table)
        chosen = menu.exec_(self.links_table.viewport().mapToGlobal(position))
        if chosen in actions:
            actions[chosen]()

    def show_node_menu(self, key, position):
        """Right-click on the logical view's subnets and traceroute hops."""
        node = self.l3_nodes.get(key)
        if node is None:
            return
        menu = QMenu(self)
        actions = {}
        if node.kind == l3.SUBNET:
            actions[menu.addAction("Sweep This Subnet")] = lambda: self.sweep_subnet(node.label)
            actions[menu.addAction("Copy Subnet")] = lambda: QApplication.clipboard().setText(node.label)
            menu.addSeparator()
            self.add_subnet_links(menu, actions, node.label)
            self.add_subnet_record(menu, actions, node.label)
        elif node.kind == l3.HOP and key != l3.SELF:
            # Copy Address is below; a hop is a router, with no switch port to find
            actions = self.host_actions.add_to(menu, node.label, snmp=self.snmp_access(node.label),
                                               leave_out=("Copy IP Address", FIND_PORT))
            menu.addSeparator()
            actions[menu.addAction("Crawl from Here")] = lambda: self.crawl_from(node.label)
            actions[menu.addAction("Copy Address")] = lambda: QApplication.clipboard().setText(node.label)
        menu.addSeparator()
        selected = self.l3_view.selected_keys()
        self.add_lock_actions(menu, actions, self.l3_view, selected if key in selected else [key])
        if not actions:
            return
        chosen = menu.exec_(position)
        if chosen in actions:
            actions[chosen]()

    # ----------------------------------------------------------------- Adding and removing hosts

    def selected_table_hosts(self):
        if self.network_map is None:
            return []
        rows = sorted({index.row() for index in self.hosts_table.selectionModel().selectedRows()
                       if not self.hosts_table.isRowHidden(index.row())})  # Not rows a filter hides (Ctrl+A)
        return [self.network_map.hosts[self.hosts_table.item(row, 0).data_object] for row in rows]

    def show_hosts_table_menu(self, position):
        if self.network_map is None or self.worker is not None:
            return
        item = self.hosts_table.itemAt(position)
        if item is not None and not self.hosts_table.item(item.row(), 0).isSelected():
            self.hosts_table.selectRow(item.row())
        hosts = self.selected_table_hosts() if item is not None else []
        menu = QMenu(self)
        actions = {}
        if len(hosts) == 1:
            host = hosts[0]
            if host.ip:
                actions = self.host_actions.add_to(menu, host.ip, **self.host_session_hints(host),
                                                   leave_out=("Show on Map",), mac=host.mac)  # Its own is below
                menu.addSeparator()
            actions[menu.addAction("Show on Map")] = lambda: self.show_on_map("host", item.row())
            if host.device in self.network_map.devices and hasattr(self.window, "show_mirror"):
                actions[menu.addAction("Mirror This Host's Port...")] = \
                    lambda: self.window.show_mirror(source=host.device, ports=[host.port])
            self.add_address_link(menu, actions, host.ip)
        addresses = [host.ip for host in hosts if host.ip]
        if addresses and hub(self.window) is not None:
            label = "Record in IPAM..." if len(addresses) == 1 else f"Record {len(addresses)} in IPAM..."
            actions[menu.addAction(label)] = lambda: self.record_in_ipam(addresses=addresses)
        if len(hosts) == 1:
            host = hosts[0]
            actions[menu.addAction("Edit Host...")] = lambda: self.edit_host(host)
        actions[menu.addAction("Add Host...")] = lambda: self.add_host(hosts[0].device if hosts else None,
                                                                        hosts[0].port if hosts else "")
        if hosts:
            label = "Delete Host" if len(hosts) == 1 else f"Delete {len(hosts)} Hosts"
            actions[menu.addAction(label)] = lambda: self.delete_hosts(hosts)
        news = [f"host:{host.mac}" for host in hosts if f"host:{host.mac}" in self.network_map.news]
        if news:
            actions[menu.addAction("Mark as Seen")] = lambda: self.mark_seen(news)
        self.add_table_export(menu, actions, self.hosts_table)
        chosen = menu.exec_(self.hosts_table.viewport().mapToGlobal(position))
        if chosen in actions:
            actions[chosen]()

    def show_port_menu(self, key, port, position):
        """Right-click on a port's box of hosts on the map."""
        if self.worker is not None:
            return
        hosts = self.network_map.hosts_by_port(key).get(port, []) if self.network_map else []
        menu = QMenu(self)
        stop = self.add_stop_highlight(menu)
        shut = self.errdisabled_pairs(key, port)  # An err-disabled port: Recover Port first
        recover = menu.addAction("Recover Port...") if shut else None
        if recover is not None:
            menu.addSeparator()
        actions = {}
        if len(hosts) == 1 and hosts[0].ip:
            actions = self.host_actions.add_to(menu, hosts[0].ip, **self.host_session_hints(hosts[0]),
                                               mac=hosts[0].mac)
        if recover is not None:
            actions[recover] = lambda: self.recover_errdisabled(shut)
        if stop is not None:
            actions[stop] = self.clear_vlan
            menu.addSeparator()
        device = self.network_map.devices.get(key) if self.network_map else None
        info = vlan_info.port_info(device, port) if device is not None else {}
        domain = device.vtp_domain if device is not None and device.vlans else None
        numbers = list(dict.fromkeys(number for number in (info.get("vlan"), info.get("voice"), info.get("native"))
                                     if number))
        for number in numbers:
            actions[menu.addAction(f"Highlight VLAN {number}")] = \
                lambda number=number: self.highlight_vlan(number, domain)
        for number in numbers:
            self.add_vlan_link(menu, actions, number, domain or "")
        if device is not None and device.kind == SWITCH and key in self.network_map.devices:
            actions[menu.addAction("Carry a VLAN Here...")] = lambda: self.carry_vlan(b=key, port=port)
        if device is not None and device.kind in (SWITCH, ROUTER) and key in self.network_map.devices:
            self.add_mirror_actions(menu, actions, key, port, hosts, to_here=device.kind == SWITCH)
            if hasattr(self.window, "show_acls"):
                actions[menu.addAction("ACLs on This Port...")] =                     lambda: self.window.show_acls(device=key, port=port)
            if hasattr(self.window, "show_flows") and device.mgmt_ip:
                actions[menu.addAction("Top Talkers on This Port (NetFlow)")] = lambda: self.show_flows(key, port)
            if hasattr(self.window, "show_traffic") and device.mgmt_ip:
                actions[menu.addAction("Graph Traffic on This Port")] = lambda: self.window.show_traffic(key, port)
        if len(hosts) == 1:
            self.add_address_link(menu, actions, hosts[0].ip)
        if actions:
            menu.addSeparator()
        if len(hosts) == 1:
            actions[menu.addAction("Edit Host...")] = lambda: self.edit_host(hosts[0])
        actions[menu.addAction("Add Host on This Port...")] = lambda: self.add_host(key, port)
        if hosts:
            label = "Delete Host" if len(hosts) == 1 else f"Delete the {len(hosts)} Hosts on This Port"
            actions[menu.addAction(label)] = lambda: self.delete_hosts(hosts)
        chosen = menu.exec_(position)
        if chosen in actions:
            actions[chosen]()

    def add_mirror_actions(self, menu, actions, key, port, hosts, to_here=True):
        """Mirror This Port... (to Port Mirroring, as a source) and, with to_here (a switch's port: only a switch's
        can be a destination), Mirror to This Port... (as the destination)."""
        if not hasattr(self.window, "show_mirror"):
            return
        label = "Mirror This Host's Port..." if len(hosts) == 1 else "Mirror This Port..."
        actions[menu.addAction(label)] = lambda: self.window.show_mirror(source=key, ports=[port])
        if to_here:
            actions[menu.addAction("Mirror to This Port...")] = \
                lambda: self.window.show_mirror(dest=key, dest_port=port)

    def add_host(self, device=None, port=""):
        if self.network_map is None or not self.network_map.devices:
            return
        dialog = HostDialog(self.network_map, device=device, port=port, parent=self)
        if dialog.exec_() == QDialog.Accepted:
            host = dialog.values()
            self.network_map.hosts.append(host)
            self.map_changed(host)
            set_hint(self.status_label, f"Added {host.name or host.ip or host.mac} on "
                     f"{self.network_map.devices[host.device].label} {host.port}. It's kept when you map again.",
                     "success")

    def edit_host(self, host):
        dialog = HostDialog(self.network_map, host=host, parent=self)
        if dialog.exec_() == QDialog.Accepted:
            edited = dialog.values()
            self.network_map.hosts[self.network_map.hosts.index(host)] = edited
            self.map_changed(edited)

    def delete_hosts(self, hosts):
        if not hosts or self.network_map is None or self.worker is not None:
            return
        found = sum(1 for host in hosts if not host.manual)
        what = hosts[0].name or hosts[0].ip or hosts[0].mac if len(hosts) == 1 else f"these {len(hosts)} hosts"
        text = f"Delete {what} from the map?"
        if found:
            text += ("\n\nHosts the crawl found come back the next time you map, if they're still plugged in."
                     if len(hosts) > 1 else "\n\nIt comes back the next time you map, if it's still plugged in.")
        if QMessageBox.question(self, "Delete Hosts", text, QMessageBox.Yes | QMessageBox.No) != QMessageBox.Yes:
            return
        doomed = {id(host) for host in hosts}
        self.network_map.hosts = [host for host in self.network_map.hosts if id(host) not in doomed]
        self.map_changed()
        set_hint(self.status_label, f"Deleted {len(hosts)} host{'' if len(hosts) == 1 else 's'}.", "info")

    def map_changed(self, show=None, place=None, select=None):
        """Redraw after hosts, devices or links were added, edited or deleted, keeping the view where it was (and
        what was selected), and save. show: a Host whose switch to open; place: {device key: (x, y)} for ones put
        somewhere; select: a device key to select instead."""
        network_map = self.network_map
        network_map.hosts.sort(key=lambda host: (network_map.devices[host.device].label.lower(),
                                                 port_key(host.port), host.mac))
        network_map.positions = {key: position for key, position in self.view.positions().items()
                                 if key in network_map.devices}
        network_map.positions.update(place or {})
        network_map.l3_positions = self.l3_view.positions()
        self.redraw_keeping_view(show, select)
        try:
            self.map_path = self.write_map(network_map, self.map_path)
        except OSError as error:
            QMessageBox.warning(self, "Save Network Map", f"Couldn't save the map:\n\n{error}")

    def sweep_subnet(self, subnet):
        """Fill in the subnet on the Sweep page; sweeping needs a deliberate Sweep there."""
        self.window.navigator.setCurrentWidget(self.window.sweep_tab)
        self.window.sweep_tab.subnet_input.setText(subnet)

    def put_at_top(self, key):
        self.network_map.root = key
        self.tabs.setCurrentWidget(self.view)
        self.rearrange()

    # ----------------------------------------------------------------- Devices and links added by hand

    def add_by_hand_actions(self, menu, actions, key, keys):
        """The device menu's links and devices drawn by hand: draw a link from it, add a device linked to it, edit
        it (or correct one the crawl found), ask again over SNMP, and delete it (or the devices selected)."""
        network_map = self.network_map
        device = network_map.devices[key]
        menu.addSeparator()
        if self.current_view() is self.view and self.view.items_by_key.get(key) is not None \
                and self.view.items_by_key[key].isVisible():
            actions[menu.addAction("Draw Link from Here")] = lambda: self.draw_link_from(key)
        # Add Link links it to the other device selected, or to each of the others when there are more
        others = [item for item in keys if item != key and item in network_map.devices]
        if len(others) > 1:
            actions[menu.addAction(f"Link to the {len(others)} Others Selected...")] = \
                lambda: self.link_to_each(key, others)
        elif len(network_map.devices) > 1:
            actions[menu.addAction("Add Link...")] = lambda: self.add_link(key, others[0] if others else "")
        actions[menu.addAction("Add Device Linked to This...")] = lambda: self.add_device(linked_to=key)
        edit = menu.addAction("Edit Device..." if device.manual else "Correct Device...")
        actions[edit] = lambda: self.edit_device(key)
        if device.mgmt_ip and (device.manual or "mgmt_ip" in device.corrected or device.source != SNMP):
            check = menu.addAction("Checking SNMP..." if key in self.checking else "Check SNMP Again")
            check.setEnabled(key not in self.checking)
            actions[check] = lambda: self.check_devices([key], announce=True)
        if device.corrected:
            actions[menu.addAction("Forget Corrections")] = lambda: self.forget_corrections(key)
        doomed = [item for item in keys if item in network_map.devices]
        menu.addSeparator()
        label = "Delete Device..." if len(doomed) == 1 else f"Delete {len(doomed)} Devices..."
        actions[menu.addAction(label)] = lambda: self.delete_devices(doomed)

    def add_link_actions(self, menu, actions, links):
        """Edit or delete links drawn by hand, and add another between the same two devices."""
        manual = [link for link in links if link.manual]
        if len(manual) == 1:
            actions[menu.addAction("Edit Link...")] = lambda: self.edit_link(manual[0])
        if manual:
            label = "Delete Link" if len(manual) == 1 else f"Delete the {len(manual)} Links Drawn by Hand"
            actions[menu.addAction(label)] = lambda: self.delete_links(manual)
        unseen = [link for link in links if link.unseen_by]
        if unseen:
            label = "Remove Link Not Seen" if len(unseen) == 1 else f"Remove the {len(unseen)} Links Not Seen"
            actions[menu.addAction(label)] = lambda: self.remove_unseen_links(unseen)
        if len({frozenset((link.a, link.b)) for link in links}) == 1:
            actions[menu.addAction("Add Another Link Between These...")] = \
                lambda: self.add_link(links[0].a, links[0].b)
        else:
            actions[menu.addAction("Add Link...")] = lambda: self.add_link()

    def show_background_menu(self, scene_position, position):
        """Right-click on the physical view's background."""
        if self.worker is not None:
            return
        menu = QMenu(self)
        actions = {}
        stop = self.add_stop_highlight(menu)
        if stop is not None:
            actions[stop] = self.clear_vlan
        place = (scene_position.x(), scene_position.y())
        actions[menu.addAction("Add Device Here...")] = lambda: self.add_device(place=place)
        if self.network_map is not None and len(self.network_map.devices) > 1:
            ends = [key for key in self.view.selected_keys() if key in self.network_map.devices]
            ends = ends if len(ends) == 2 else ["", ""]  # Two devices selected: the link between them
            actions[menu.addAction("Add Link...")] = lambda: self.add_link(*ends)
        if self.network_map is not None and self.network_map.deleted:
            actions[menu.addAction(f"Deleted Devices ({len(self.network_map.deleted)})...")] = \
                self.show_deleted_devices
        unseen = self.network_map.unseen_links() if self.network_map is not None else []
        if unseen:
            actions[menu.addAction(f"Remove Links Not Seen ({len(unseen)})...")] = \
                lambda: self.remove_unseen_links(unseen)
        if hasattr(self.window, "show_snmp_config"):
            actions[menu.addAction("Generate SNMP Config...")] = self.watcher.open_config_builder
        if self.network_map is not None and self.network_map.devices:
            menu.addSeparator()
            menu.setToolTipsVisible(True)
            self.add_mesh_hubs_action(menu)
            actions[menu.addAction("Fit")] = self.view.fit
        chosen = menu.exec_(position)
        if chosen in actions:
            actions[chosen]()

    def show_link_menu(self, links, position):
        """Right-click on a line on the physical view (the links it stands for)."""
        if self.network_map is None or self.worker is not None:
            return
        menu = QMenu(self)
        actions = {}
        stop = self.add_stop_highlight(menu)
        if stop is not None:
            actions[stop] = self.clear_vlan
        shut = [pair for link in links for pair in ((key, port) for key, port, _ in
                                                    errdisable.link_ends(self.network_map, link))]
        if shut:
            label = "Recover Port..." if len(shut) == 1 else f"Recover {len(shut)} Err-disabled Ports..."
            actions[menu.addAction(label)] = lambda: self.recover_errdisabled(shut)
            menu.addSeparator()
        actions[menu.addAction("Show in Links")] = lambda: self.show_links_in_table(links)
        known = [link.key for link in links if link in self.network_map.links]
        if known:
            text = "What If It Fails?" if len(known) == 1 else f"What If All {len(known)} Links Fail?"
            actions[menu.addAction(text)] = lambda: self.show_overlay(overlays.IMPACT, known)
        flow_end = self.flow_end(links[0]) if len(links) == 1 and hasattr(self.window, "show_flows") else None
        if flow_end is not None:
            actions[menu.addAction("Top Talkers on This Link (NetFlow)")] = lambda: self.show_flows(*flow_end)
        graph_end = self.graph_end(links[0]) if len(links) == 1 and hasattr(self.window, "show_traffic") else None
        if graph_end is not None:
            actions[menu.addAction("Graph Traffic on This Link")] = lambda: self.window.show_traffic(*graph_end)
        menu.addSeparator()
        self.add_link_actions(menu, actions, links)
        chosen = menu.exec_(position)
        if chosen in actions:
            actions[chosen]()

    def flow_end(self, link):
        """(device key, port) of the end of a link whose router (else switch) would send its flows, or None."""
        ends = []
        for key, port in ((link.a, link.a_port), (link.b, link.b_port)):
            device = self.network_map.devices.get(key)
            if device is not None and port and device.mgmt_ip and device.kind in (ROUTER, SWITCH):
                ends.append((device.kind != ROUTER, key, port))
        return min(ends)[1:] if ends else None

    def graph_end(self, link):
        """(device key, port) of the end of a link to graph the traffic of: one that answers SNMP (a router's, else
        a switch's, else a firewall's), or None."""
        ends = []
        for key, port in ((link.a, link.a_port), (link.b, link.b_port)):
            device = self.network_map.devices.get(key)
            if device is not None and port and device.mgmt_ip and device.kind in NETWORK_KINDS:
                ends.append((device.source != SNMP, device.kind != ROUTER, device.kind != SWITCH, key, port))
        return min(ends)[3:] if ends else None

    def device_addresses(self, key):
        """Every address the map knows a device by (a router sends its flows from any of them)."""
        device = self.network_map.devices.get(key) if self.network_map is not None else None
        if device is None:
            return []
        found = [device.mgmt_ip, *(device.addresses or []),
                 *(item[0] for item in device.interfaces_l3 or [] if item)]
        return [address for address in dict.fromkeys(found) if address]

    def show_flows(self, key, port=""):
        """The NetFlow page on this device (and port)."""
        self.window.show_flows(self.device_addresses(key), port)

    def set_up_netflow(self, key):
        """The NetFlow Config page, for this router (and the ports of its links)."""
        device = self.network_map.devices.get(key) if self.network_map is not None else None
        if device is None:
            return
        ports = [port for link in self.network_map.links for end, port in ((link.a, link.a_port),
                                                                            (link.b, link.b_port))
                 if end == key and port]
        self.window.show_flow_config([device.mgmt_ip], list(dict.fromkeys(ports)))

    def show_links_in_table(self, links):
        self.tabs.setCurrentWidget(self.links_table)
        self.links_table.clearSelection()
        wanted = {id(link) for link in links}
        rows = [row for row in range(self.links_table.rowCount())
                if id(self.links_table.item(row, 0).data_object.link) in wanted]
        if any(self.links_table.isRowHidden(row) for row in rows):
            self.table_filters[self.links_table].clear()
        mode = self.links_table.selectionMode()
        self.links_table.setSelectionMode(QAbstractItemView.MultiSelection)
        for row in rows:
            self.links_table.selectRow(row)
        self.links_table.setSelectionMode(mode)
        if rows:
            self.links_table.scrollToItem(self.links_table.item(rows[0], 0))

    def add_device(self, place=None, linked_to="", address="", name="", parent=None):
        """Add a device by hand (optionally linked to one on the map), and ask it over SNMP if it has an address.
        With no map open, it starts one. address, name: filled in (Add Device to Map, from another page). Returns
        the new device's key, or None."""
        if self.worker is not None:
            return None
        network_map = self.network_map or NetworkMap(started=datetime.datetime.now().isoformat(timespec="seconds"))
        dialog = DeviceDialog(network_map, linked_to=linked_to, parent=parent or self, address=address, name=name)
        if dialog.exec_() != QDialog.Accepted:
            return None
        device, link = dialog.values()
        if self.network_map is not None and network_map is not self.network_map:
            # The map open was replaced while the dialog was open (others' changes to a tribe map): add it to the
            # map open now, or it's added to one nothing shows or saves
            network_map = self.network_map
            if link is not None and link.a not in network_map.devices:
                link = None  # What it was to be linked to is gone
        device = put_device(network_map, device, link)
        first = self.network_map is None
        if first:
            network_map.record_id = network_map.record_id or self.new_record_id  # Its credentials go by it
            network_map.crawl = self.crawl_values()
            self.show_map(network_map)
        self.map_changed(place={device.key: place} if place else None, select=device.key)
        if first:  # The empty view's scroll, kept by the redraw, would leave it off in a corner
            self.tabs.setCurrentWidget(self.view)
            self.view.show_device(device.key)
        message = f"Added {device.label}. It's kept when you map again."
        if device.mgmt_ip:
            message += " Checking whether it answers SNMP..."
            self.check_devices([device.key], announce=True)
        else:
            message += " Give it an IP address (Edit Device) to ping it while monitoring and check it over SNMP."
        set_hint(self.status_label, message, "success")
        return device.key

    # ----------------------------------------------------------------- Add Device to Map (from other pages)

    def map_choices(self):
        """The maps Add Device to Map offers: [(text, kind, value)], the one open here first."""
        if self.network_map is not None:
            choices = [(f"Open map: {self.map_name()}", OPEN_MAP, None)]
        else:
            choices = [("A new map (opened on the Network Map page)", OPEN_MAP, None)]
        open_file = Path(self.map_path).resolve() if self.map_path and self.tribe_map_id is None else None
        try:
            saved = store.recent()
        except OSError:
            saved = []
        choices += [(f"Saved map: {path.stem}", FILE_MAP, path) for path in saved if path.resolve() != open_file]
        maps = self.tribe.ensure() if self.tribe.available else None
        if maps is not None:
            choices += [(f"Tribe map: {item['name']}", TRIBE_MAP, item["id"]) for item in maps.maps()
                        if item["id"] != self.tribe_map_id]
        if self.network_map is not None:
            choices.append(("A new map (saved, not opened)", NEW_MAP, None))
        choices.append(("Another map file...", FILE_MAP, None))
        return choices

    def add_address(self, address, name="", parent=None):
        """Add Device to Map, from an address's right-click menu on any page: choose the map (the one open here, a
        saved one, a tribe map or a new one), then fill in the device as Add Device does. Returns the new device's
        key, or None."""
        parent = parent or self.window
        address = address.partition("%")[0]  # An IPv6 scope means nothing to the map
        dialog = MapChoiceDialog(address, self.map_choices(), parent)
        dialog.show_check.setChecked(self.show_added)
        if dialog.exec_() != QDialog.Accepted:
            return None
        kind, value = dialog.choice()
        self.show_added = show = dialog.show_check.isChecked()
        if kind == FILE_MAP and value is None:
            path, _ = QFileDialog.getOpenFileName(parent, "Add Device to Map", str(store.maps_dir()), MAP_FILTER)
            if not path:
                return None
            value = Path(path)
            if self.tribe_map_id is None and self.map_path and value.resolve() == Path(self.map_path).resolve():
                kind = OPEN_MAP
        if kind == OPEN_MAP:
            return self.add_to_open_map(address, name, show, parent)
        settings = seen = None
        try:
            if kind == FILE_MAP:
                network_map, title = store.load(value), value.stem
            elif kind == TRIBE_MAP:
                maps = self.tribe.ensure()
                info = maps.map_info(value) if maps is not None else None
                if info is None or info.get("deleted"):
                    raise ValueError("That map isn't shared with the tribe any more.")
                network_map, settings, seen = maps.snapshot(value)
                title = info.get("name", "the tribe map")
            else:
                network_map = NetworkMap(started=datetime.datetime.now().isoformat(timespec="seconds"))
                title = "a new map"
        except (OSError, ValueError) as error:
            QMessageBox.warning(parent, "Add Device to Map", f"Couldn't open the map:\n\n{error}")
            return None
        there = self.device_with_address(network_map, address)
        if there is not None:
            QMessageBox.information(parent, "Add Device to Map", f"{address} is already on {title}: it's "
                                    f"{there.label}.")
            if show:
                self.show_on_other_map(kind, value, there.key)
            return None
        dialog = DeviceDialog(network_map, parent=parent, address=address, name=name,
                              title=f"Add Device to {title}")
        if dialog.exec_() != QDialog.Accepted:
            return None
        device = put_device(network_map, *dialog.values())
        try:
            if kind == FILE_MAP:
                store.save(network_map, value)
            elif kind == TRIBE_MAP:
                self.tribe.save(value, network_map, settings, seen)
            else:
                value = store.save(network_map)
                title = value.stem
                self.watcher_maps.map_made(network_map, value)
        except OSError as error:
            QMessageBox.warning(parent, "Add Device to Map", f"Couldn't save the map:\n\n{error}")
            return None
        if show:
            self.show_on_other_map(kind, value, device.key)
        else:
            self.window.show_status(f"Added {device.label} to {title}. Open that map to see it.", "success")
        return device.key

    def add_to_open_map(self, address, name, show, parent):
        """Add Device to Map, to the map open here (or a new one, with none open)."""
        if self.worker is not None:
            QMessageBox.information(parent, "Add Device to Map", "The map is being crawled. Add it once the crawl "
                                    "has finished, or choose another map.")
            return None
        there = self.device_with_address(self.network_map, address) if self.network_map is not None else None
        if there is not None:
            QMessageBox.information(parent, "Add Device to Map", f"{address} is already on {self.map_name()}: it's "
                                    f"{there.label}.")
            key = None
        else:
            key = self.add_device(address=address, name=name, parent=parent)
            if key is None:
                return None
            self.window.show_status(f"Added {self.network_map.devices[key].label} to {self.map_name()}.", "success")
        if show:
            self.window.navigator.setCurrentWidget(self)
            self.show_in(self.view, [key or there.key])
        return key

    def show_on_other_map(self, kind, value, key):
        """Open the map a device was just added to (or found on) here, with it selected."""
        self.window.navigator.setCurrentWidget(self)
        if self.worker is not None:
            set_hint(self.status_label, "The map can't be changed while the crawl runs: open it once it's finished.",
                     "info")
            return
        if kind == TRIBE_MAP:
            if not self.open_tribe_map(value):
                return
        else:
            self.open_path(Path(value))
        if self.network_map is None or key not in self.network_map.devices:
            return
        self.show_in(self.view, [key])
        device = self.network_map.devices[key]
        if device.manual and device.source == UNCHECKED and device.mgmt_ip:
            self.check_devices([key], announce=True)

    @staticmethod
    def device_with_address(network_map, address):
        address = address.partition("%")[0]
        return next((device for device in network_map.devices.values() if device.owns(address)), None)

    def edit_device(self, key):
        device = self.network_map.devices.get(key) if self.network_map else None
        if device is None or self.worker is not None:
            return
        dialog = DeviceDialog(self.network_map, device=device, parent=self)
        if dialog.exec_() != QDialog.Accepted:
            return
        edited, _ = dialog.values()
        self.network_map.devices[key] = edited
        self.map_changed(select=key)
        if not edited.manual and edited.corrected != device.corrected:
            set_hint(self.status_label, f"Corrected {edited.label}. It's kept when you map again; right-click it > "
                     "Forget Corrections to go back to what the crawl found.", "success")
        new_address = edited.source == UNCHECKED or (not edited.manual and edited.mgmt_ip != device.mgmt_ip)
        if edited.mgmt_ip and new_address:  # Ask it there
            set_hint(self.status_label, f"Checking whether {edited.label} answers SNMP at {edited.mgmt_ip}...", "info")
            self.check_devices([key], announce=True)

    def forget_corrections(self, key):
        device = self.network_map.devices.get(key) if self.network_map else None
        if device is None or not device.corrected or self.worker is not None:
            return
        device.forget_corrections()
        self.map_changed(select=key)
        set_hint(self.status_label, f"{device.label} is back to what the crawl found.", "info")

    def selected_table_devices(self):
        rows = {index.row() for index in self.devices_table.selectionModel().selectedRows()
                if not self.devices_table.isRowHidden(index.row())}
        return [self.devices_table.item(row, 0).data_object for row in sorted(rows)]

    def delete_devices(self, keys):
        """Take devices off the map. Ones the crawl found stay off it when mapping again (and aren't crawled
        through), until brought back from the background menu's Deleted Devices."""
        network_map = self.network_map
        keys = [key for key in keys if network_map is not None and key in network_map.devices]
        if not keys or self.worker is not None:
            return
        what = network_map.devices[keys[0]].label if len(keys) == 1 else f"these {len(keys)} devices"
        links = sum(1 for link in network_map.links if link.a in keys or link.b in keys)
        hosts = sum(1 for host in network_map.hosts if host.device in keys)
        text = f"Delete {what} from the map?"
        if links or hosts:
            parts = [count_text(count, noun) for count, noun in ((links, "link"), (hosts, "host")) if count]
            text += f"\n\n{' and '.join(parts).capitalize()} on {'it' if len(keys) == 1 else 'them'} go too."
        found = sum(1 for key in keys if not network_map.devices[key].manual)
        if found:
            which = ("it" if len(keys) == 1 else "them") if found == len(keys) else "the ones the crawl found"
            text += (f"\n\nMapping again leaves {which} off the map, and doesn't crawl through {which} to what's "
                     "beyond. To put them back, right-click the map's background > Deleted Devices.")
        if QMessageBox.question(self, "Delete Devices", text, QMessageBox.Yes | QMessageBox.No) != QMessageBox.Yes:
            return
        network_map.remove_devices(keys, remember=True)
        self.map_changed()
        set_hint(self.status_label, f"Deleted {count_text(len(keys), 'device')}.", "info")

    def show_deleted_devices(self):
        """The devices deleted from the map, to bring some back on the next crawl."""
        if self.network_map is None or not self.network_map.deleted or self.worker is not None:
            return
        dialog = DeletedDevicesDialog(self.network_map.deleted, self)
        if dialog.exec_() != QDialog.Accepted or not dialog.chosen():
            return
        keys = dialog.chosen()
        self.network_map.bring_back(keys)
        self.map_changed()
        set_hint(self.status_label, f"{count_text(len(keys), 'device').capitalize()} will be back on the map when "
                 "you map again (or Crawl from Here on a neighbor).", "success")

    def draw_link_from(self, key):
        self.tabs.setCurrentWidget(self.view)
        if self.view.start_drawing(key):
            set_hint(self.status_label, f"Click the device to link {self.network_map.devices[key].label} to. Esc, a "
                     "right-click or a click on the background stops.", "info")

    def add_link(self, a="", b=""):
        network_map = self.network_map
        if network_map is None or len(network_map.devices) < 2 or self.worker is not None:
            return
        dialog = LinkDialog(network_map, a, b, parent=self)
        if dialog.exec_() != QDialog.Accepted:
            return
        link = dialog.values()
        network_map.add_link(link)
        self.map_changed()
        set_hint(self.status_label, f"Linked {network_map.devices[link.a].label} and "
                 f"{network_map.devices[link.b].label}. It's drawn dotted, and kept when you map again until the "
                 "crawl finds a link between them.", "success")

    def link_to_each(self, key, others):
        """Draw a link by hand (no ports) from a device to each of the others, but not where they're linked already."""
        network_map = self.network_map
        if network_map is None or key not in network_map.devices or self.worker is not None:
            return
        linked = {link.other(key) for link in network_map.links if key in (link.a, link.b)}
        new = [other for other in others if other in network_map.devices and other not in linked]
        name = network_map.devices[key].label
        if not new:
            set_hint(self.status_label, f"{name} is already linked to all of them.", "info")
            return
        text = f"Link {name} to {count_text(len(new), 'device')}?\n\n" + \
            "\n".join(network_map.devices[other].label for other in new)
        if len(new) < len(others):
            text += f"\n\n({count_text(len(others) - len(new), 'other').capitalize()} already linked to it.)"
        text += "\n\nThe ports are left blank: Edit Link on each to fill them in."
        if QMessageBox.question(self, "Add Links", text, QMessageBox.Yes | QMessageBox.No,
                                QMessageBox.Yes) != QMessageBox.Yes:
            return
        for other in new:
            network_map.add_link(Link(key, "", other, "", manual=True))
        self.map_changed()
        set_hint(self.status_label, f"Linked {name} to {count_text(len(new), 'device')}. They're drawn dotted, and "
                 "kept when you map again until the crawl finds links between them.", "success")

    def edit_link(self, link):
        if self.network_map is None or link not in self.network_map.links or self.worker is not None:
            return
        dialog = LinkDialog(self.network_map, link=link, parent=self)
        if dialog.exec_() == QDialog.Accepted:
            self.network_map.links[next(index for index, item in enumerate(self.network_map.links)
                                        if item is link)] = dialog.values()
            self.map_changed()

    def delete_links(self, links):
        if not links or self.network_map is None or self.worker is not None:
            return
        what = "this link" if len(links) == 1 else f"these {len(links)} links"
        if QMessageBox.question(self, "Delete Links", f"Delete {what} drawn by hand?",
                                QMessageBox.Yes | QMessageBox.No) != QMessageBox.Yes:
            return
        doomed = {id(link) for link in links}
        self.network_map.links = [link for link in self.network_map.links if id(link) not in doomed]
        self.map_changed()
        set_hint(self.status_label, f"Deleted {count_text(len(links), 'link')}.", "info")

    def remove_unseen_links(self, links):
        """Take off links one end no longer has (Link.unseen_by), rather than wait for the other end to be read."""
        if not links or self.network_map is None or self.worker is not None:
            return
        devices = self.network_map.devices
        names = "\n".join(f"{devices[link.a].label} {link.a_port} \u2014 {devices[link.b].label} {link.b_port}"
                          for link in links[:15]) + (f"\n...and {len(links) - 15} more" if len(links) > 15 else "")
        what = "this link" if len(links) == 1 else f"these {len(links)} links"
        if QMessageBox.question(self, "Remove Links Not Seen",
                                f"Remove {what}? One end no longer has {'it' if len(links) == 1 else 'them'}, and "
                                f"the other hasn't been read since.\n\n{names}\n\nA crawl that finds "
                                f"{'it' if len(links) == 1 else 'one'} again puts it back.",
                                QMessageBox.Yes | QMessageBox.No) != QMessageBox.Yes:
            return
        doomed = {id(link) for link in links}
        self.network_map.links = [link for link in self.network_map.links if id(link) not in doomed]
        self.map_changed()
        set_hint(self.status_label, f"Removed {count_text(len(links), 'link')}.", "info")

    def check_devices(self, keys, announce=False):
        """Ask devices added by hand, in the background, whether they answer SNMP with the map's community
        strings (or only ping), and note it on them as a crawl would."""
        devices = self.network_map.devices if self.network_map else {}
        targets = [(key, devices[key].mgmt_ip) for key in keys
                   if key in devices and devices[key].mgmt_ip and key not in self.checking]
        if not targets:
            return
        self.checking.update(key for key, _ in targets)
        if announce:
            self.announce.update(key for key, _ in targets)
        pingers = {key: checks.Answers(spec) for key, spec in
                   ((key, checks.spec_of(devices[key])) for key, _ in targets) if not spec.pings}
        thread = CheckThread(self.crawl_settings([address for _, address in targets]), targets, self.check_device,
                             self, pingers)
        thread.checked.connect(self.on_checked)
        thread.finished.connect(self.on_check_finished)
        self.check_threads.append(thread)
        thread.start()

    # Threads' signals go to methods, never lambdas: a lambda's signal still waiting to be delivered when the page
    # (and so its threads) is freed crashes Qt, where a method's is dropped

    def on_crawl_failed(self, message):
        set_hint(self.status_label, message, "error")

    def on_check_finished(self):
        thread = self.sender()
        if thread in self.check_threads:
            self.check_threads.remove(thread)
        for key, _ in thread.targets:  # Any that failed (or were stopped) without an answer
            self.checking.discard(key)
            self.announce.discard(key)

    def on_checked(self, key, address, check):
        self.checking.discard(key)
        if check.community:
            self.answered[address] = check.community
        announce = key in self.announce
        self.announce.discard(key)
        device = self.network_map.devices.get(key) if self.network_map else None
        if device is None or device.mgmt_ip != address:
            return  # Deleted, or given another address meanwhile
        why = f" ({'; '.join(check.reasons)})" if check.reasons else ""
        if not (device.manual or "mgmt_ip" in device.corrected):
            # Found by a crawl: one that answers now is read, as the crawl would have
            if check.source != SNMP:
                if check.source == NO_SNMP and device.source == UNREACHABLE:  # It pings now, at least
                    device.source, device.error = NO_SNMP, check.error
                    if self.worker is None:
                        self.map_changed()
                if announce:
                    set_hint(self.status_label, f"{device.label} still doesn't answer SNMP{why}.", "warning")
                return
            if self.worker is None:
                self.crawl_from(address)
                text = f"{device.label} answers SNMP now: reading it (Crawl from Here)."
            else:
                text = f"{device.label} answers SNMP now. Crawl from Here once the crawl going on has finished."
            if announce:
                set_hint(self.status_label, text, "success")
            return
        check.apply(device)
        if self.worker is None:
            self.map_changed()
        if announce:
            if check.source == SNMP:
                text, level = (f"{device.label} answers SNMP. Right-click it > Crawl from Here to read its neighbors "
                               "and hosts.", "success")
            elif check.source == NO_SNMP:
                how = checks.short_text(checks.spec_of(device))
                text, level = (f"{device.label} answers on {how}, but not SNMP{why}." if how else
                               f"{device.label}: {check.error}{why}"), "warning"
            else:
                how = checks.short_text(checks.spec_of(device)) or "ping"
                text, level = f"{device.label} doesn't answer SNMP or {how}{why}.", "error"
            set_hint(self.status_label, text, level)

    # ----------------------------------------------------------------- Sites, buildings and rooms

    def add_group_menu(self, menu, actions, keys):
        """The Group submenu for the devices right-clicked: a new site, building or room, move to one, or out of
        one."""
        network_map = self.network_map
        what = "Device" if len(keys) == 1 else f"{len(keys)} Devices"
        submenu = menu.addMenu("Group")
        actions[submenu.addAction(f"New Site, Building or Room for the {what}...")] = lambda: self.new_group(keys)
        groups = sorted(network_map.groups, key=lambda group: network_map.group_label(group).lower())
        if groups:
            submenu.addSeparator()
            current = {network_map.group_of.get(key, "") for key in keys}
            for group in groups:
                action = submenu.addAction(f"Move to {network_map.group_label(group)}")
                action.setCheckable(True)
                action.setChecked(current == {group.key})
                actions[action] = lambda group=group: self.move_devices(keys, group.key)
        if any(key in network_map.group_of for key in keys):
            submenu.addSeparator()
            actions[submenu.addAction("Take Out of Its Group" if len(keys) == 1 else "Take Out of Their Groups")] = \
                lambda: self.move_devices(keys, "")

    def show_group_menu(self, key, position):
        network_map = self.network_map
        group = network_map.group(key) if network_map else None
        item = self.view.group_items.get(key)
        if group is None or item is None:
            return
        kind = GROUP_KINDS[group.kind]
        menu = QMenu(self)
        actions = {}
        stop = self.add_stop_highlight(menu)
        if stop is not None:
            actions[stop] = self.clear_vlan
        actions[menu.addAction("Expand" if group.collapsed else "Collapse")] = \
            lambda: self.view.set_collapsed(item, not group.collapsed)
        actions[menu.addAction("Select Its Devices")] = lambda: self.select_group_devices(key)
        if self.worker is None:
            members = network_map.members(key)
            style = self.selection_arrangement(self.view, members)[0]
            self.add_style_menu(menu, f"Arrange This {kind}", lambda style: self.arrange_group(key, style), style)
            self.add_spacing_menu(menu, f"Spacing of This {kind}", self.measured_spacing(self.view, members),
                                  lambda spacing: self.space_group(key, spacing))
            self.add_selection_actions(menu, self.view, self.view.selected_keys())  # With others selected
            menu.addSeparator()
            locked = [member for member in members if member in network_map.locked]
            if len(locked) < len(members):
                actions[menu.addAction("Lock Its Devices")] = lambda: self.set_locked(self.view, members, True)
            if locked:
                actions[menu.addAction("Unlock Its Devices")] = lambda: self.set_locked(self.view, locked, False)
            menu.addSeparator()
            actions[menu.addAction("Rename...")] = lambda: self.rename_group(key)
            if group.kind in PARENT_KIND:
                outer = GROUP_KINDS[PARENT_KIND[group.kind]]
                choices = sorted((other for other in network_map.groups if other.kind == PARENT_KIND[group.kind]),
                                 key=lambda other: network_map.group_label(other).lower())
                move = menu.addMenu(f"Move to {outer}")
                for choice in choices:
                    action = move.addAction(network_map.group_label(choice))
                    action.setCheckable(True)
                    action.setChecked(group.parent == choice.key)
                    actions[action] = lambda choice=choice: self.move_subgroup(key, choice.key)
                if group.parent:
                    actions[move.addAction(f"Not in a {outer}")] = lambda: self.move_subgroup(key, "")
                move.setEnabled(bool(move.actions()))
            actions[menu.addAction(f"Ungroup {kind}")] = lambda: self.ungroup(key)
        chosen = menu.exec_(position)
        if chosen in actions:
            actions[chosen]()

    def new_group(self, keys):
        network_map = self.network_map
        current = {network_map.group_of.get(key, "") for key in keys}
        inside = current.pop() if len(current) == 1 else ""  # All in one group: most likely a group in it
        dialog = GroupDialog(network_map, count=len(keys), inside=inside, parent=self)
        if dialog.exec_() != QDialog.Accepted:
            return
        name, kind, inside = dialog.values()
        group = network_map.new_group(name, kind, inside)
        network_map.set_group(keys, group.key)
        self.groups_edited(f"Made {GROUP_KINDS[kind].lower()} {name} with {count_text(len(keys), 'device')}. Drag "
                           "devices into or out of its box; right-click its title to arrange, rename or collapse it.")

    def move_devices(self, keys, group_key):
        network_map = self.network_map
        for key in keys:
            if group_key:
                network_map.group_of[key] = group_key
            else:
                network_map.group_of.pop(key, None)
        network_map.prune_groups()
        what = network_map.devices[keys[0]].label if len(keys) == 1 else count_text(len(keys), "device")
        group = network_map.group(group_key)
        self.groups_edited(f"Moved {what} to {network_map.group_label(group)}." if group is not None
                           else f"Took {what} out of {'its group' if len(keys) == 1 else 'their groups'}.")

    def on_devices_dropped(self, changes):
        """Devices dragged into a group's box, or out of their group's."""
        if self.network_map is None or self.worker is not None:
            return
        targets = set(changes.values())
        if len(targets) == 1:
            self.move_devices(list(changes), targets.pop())
            return
        for key, group_key in changes.items():
            if group_key:
                self.network_map.group_of[key] = group_key
            else:
                self.network_map.group_of.pop(key, None)
        self.network_map.prune_groups()
        self.groups_edited(f"Moved {count_text(len(changes), 'device')} between groups.")

    def rename_group(self, key):
        group = self.network_map.group(key)
        dialog = GroupDialog(self.network_map, group=group, parent=self)
        if dialog.exec_() == QDialog.Accepted:
            old, group.name = group.name, dialog.values()[0]
            self.groups_edited(f"Renamed {old} to {group.name}.")

    def move_subgroup(self, key, parent_key):
        """Move a building to another site or a room to another building ("" for none)."""
        group = self.network_map.group(key)
        group.parent = parent_key
        outer = self.network_map.group(parent_key)
        self.groups_edited(f"Moved {group.name} to {outer.name}." if outer else
                           f"{group.name} isn't in a {GROUP_KINDS[PARENT_KIND[group.kind]].lower()} now.")

    def ungroup(self, key):
        group = self.network_map.group(key)
        self.network_map.remove_group(key)
        where = f"its {GROUP_KINDS[PARENT_KIND[group.kind]].lower()}" if group.parent else "no group"
        self.groups_edited(f"Ungrouped {group.name}. Its devices stay where they are, in {where}.")

    def select_group_devices(self, key):
        item = self.view.group_items.get(key)
        if item is None:
            return
        if item.group.collapsed:
            self.view.set_collapsed(item, False)
        self.view.show_devices(self.network_map.members(key))

    def arrange_group(self, key, style=None):
        item = self.view.group_items.get(key)
        if item is None:
            return
        if item.group.collapsed:
            self.view.set_collapsed(item, False)
        self.arrange_selected(self.view, self.network_map.members(key), style=style)

    def space_group(self, key, spacing):
        """Space a group's devices out, keeping them as they're arranged."""
        item = self.view.group_items.get(key)
        if item is None:
            return
        if item.group.collapsed:
            self.view.set_collapsed(item, False)
        self.space_out(self.view, self.network_map.members(key), (), spacing)

    def groups_edited(self, message=None):
        """Redraw the groups after they changed, keeping the view where it was, and save."""
        network_map = self.network_map
        network_map.positions = self.view.positions()
        network_map.prune_groups()
        self.view.rebuild_groups()
        self.view.update_scene_rect()
        self.fill_tables()  # The Group column
        try:
            self.map_path = self.write_map(network_map, self.map_path)
        except OSError as error:
            QMessageBox.warning(self, "Save Network Map", f"Couldn't save the map:\n\n{error}")
        if message:
            set_hint(self.status_label, message, "success")
        self.record_layout()

    # ----------------------------------------------------------------- Undo and Redo

    def layout_state(self):
        """What Undo puts back: where everything is on both views and what's locked there, the sites, buildings and
        rooms (not whether they're collapsed), and which one each device is in."""
        network_map = self.network_map
        return {"positions": self.view.positions(), "l3_positions": self.l3_view.positions(),
                "locked": list(network_map.locked), "l3_locked": list(network_map.l3_locked),
                "groups": [(group.key, group.name, group.kind, group.parent) for group in network_map.groups],
                "group_of": dict(network_map.group_of)}

    def record_layout(self):
        """After the layout may have changed: keep the one before it for Undo."""
        if self.network_map is None or self.worker is not None:
            return  # While a crawl runs the views show the map so far, not the one open
        state = self.layout_state()
        if self.layout_now is not None and not self.restoring and state != self.layout_now:
            self.undo_stack = (self.undo_stack + [self.layout_now])[-UNDO_LIMIT:]
            self.redo_stack = []
        self.layout_now = state
        self.update_undo_buttons()

    def undo(self):
        self.step_layout(self.undo_stack, self.redo_stack, "Undid")

    def redo(self):
        self.step_layout(self.redo_stack, self.undo_stack, "Redid")

    def step_layout(self, source, target, verb):
        """Go back (or forward) to the layout on top of source, keeping the one now on target."""
        if not source or self.network_map is None or self.worker is not None:
            return
        target.append(self.layout_now)
        state = source.pop()
        network_map = self.network_map
        collapsed = {group.key for group in network_map.groups if group.collapsed}
        self.restoring = True
        try:
            network_map.groups = [Group(key, name, kind, parent, collapsed=key in collapsed)
                                  for key, name, kind, parent in state["groups"]]
            network_map.group_of = dict(state["group_of"])
            self.view.rebuild_groups()
            network_map.locked, network_map.l3_locked = list(state["locked"]), list(state["l3_locked"])
            self.view.show_locked(network_map.locked)
            self.l3_view.show_locked(network_map.l3_locked)
            self.view.move_to(state["positions"])
            self.l3_view.move_to(state["l3_positions"])
            network_map.l3_positions = self.l3_view.positions()
            self.groups_edited(f"{verb} the last change to the layout.")
        finally:
            self.restoring = False
        self.layout_now = self.layout_state()
        self.update_undo_buttons()

    def update_undo_buttons(self):
        idle = self.network_map is not None and self.worker is None
        self.undo_button.setEnabled(idle and bool(self.undo_stack))
        self.redo_button.setEnabled(idle and bool(self.redo_stack))

    # ----------------------------------------------------------------- Monitoring

    def on_monitor_toggled(self, on):
        if on and self.network_map is None:
            self.monitor_check.setChecked(False)
            return
        if on:
            self.monitor.start(self.interval_combo.currentData())
        else:
            self.monitor.stop()
            self.counters.reset()
            self.tunnels_seen = None
            self.show_map_tunnels()  # As the crawl found them
        self.remember_switches()
        self.show_statuses()
        if self.overlay_shown is not None and self.overlay_shown[0] in (overlays.UTIL, overlays.VPNS):
            self.apply_vlan_focus()

    def show_hardware_overlay(self):
        """Overlay > Hardware Health: read the hardware first when nothing has been (and it can be)."""
        if self.network_map is None:
            return
        if not self.hardware.readings():
            self.hardware.poll_now()
        self.show_overlay(overlays.HEALTH)

    def on_hardware_updated(self):
        """New hardware readings: the Hardware Health overlay shows them."""
        if self.overlay_shown is not None and self.overlay_shown[0] == overlays.HEALTH:
            self.apply_vlan_focus()

    def on_counters_updated(self):
        """A poll's counters and tunnels are in: the Utilization overlay shows them, the tunnels drawn on the map
        (and the VPN Tunnels overlay) are as the routers say now, and tunnels whose state changed go in the log."""
        if self.network_map is not None:
            seen_on, before = self.tunnels_seen or (None, None)
            if seen_on is not self.network_map:  # The first poll of this map: against what the crawl found
                before = tunnels.by_ends(tunnels.find(self.network_map))
            after = tunnels.by_ends(tunnels.find(self.network_map, self.counters.live))
            self.tunnels_seen = (self.network_map, after)
            for text in tunnels.changes(self.network_map, before, after):
                self.monitor.log(text)
            self.show_map_tunnels()
        if self.overlay_shown is not None and self.overlay_shown[0] in (overlays.UTIL, overlays.VPNS):
            self.apply_vlan_focus()

    def show_statuses(self):
        """After a poll: the dots on both maps, the Status column, the summary and the details showing."""
        for view in (self.view, self.l3_view):
            view.set_statuses(self.monitor.status)
        summary = self.monitor.summary()
        self.show_summary(self.monitor_label, summary)
        self.monitor_label.setStyleSheet(f"color: {COLORS['error' if ' down' in summary else 'success']};")
        if self.network_map is not None:
            column = export.DEVICE_COLUMNS.index("Status")
            for row in range(self.devices_table.rowCount()):
                item = self.devices_table.item(row, column)
                key = self.devices_table.item(row, 0).data_object
                if item is not None and item.text() != self.monitor.status_text(key):
                    item.setText(self.monitor.status_text(key))
            self.table_filters[self.devices_table].apply()  # A filter on Status follows the changes
            selected = self.current_view().scene().selectedItems()
            if len(selected) == 1 and getattr(selected[0], "device", None) is not None:
                self.show_details(("device", selected[0].key))
            self.recheck_answering()

    def recheck_answering(self):
        """Devices marked unreachable (by the last check or crawl, perhaps on another computer of the tribe) that
        monitoring from here has answering ping: ask them again, once each, so the map says what's so now."""
        stale = []
        for key, device in self.network_map.devices.items():
            state = self.monitor.own_status(key)
            if (device.source == UNREACHABLE and device.mgmt_ip and state is not None and state.status == monitor.UP
                    and not state.via and (key, device.mgmt_ip) not in self.rechecked):
                self.rechecked.add((key, device.mgmt_ip))
                stale.append(key)
        self.check_devices(stale)

    # ----------------------------------------------------------------- The monitoring record, and the Map Watcher's

    def record_name(self, network_map):
        """What the map's monitoring record goes by: the tribe's map ID for a tribe map, else its own record ID
        (made the first time, and saved with it)."""
        if self.tribe_map_id is not None:
            maps = self.tribe.maps
            return monitor_record.record_name(server_id=maps.server_id if maps is not None else "",
                                              map_id=self.tribe_map_id)
        from ..netmap.watch_local import ensure_record_id
        record_id, made = ensure_record_id(network_map)
        if made and self.map_path is not None:
            self.save_timer.start()
        return monitor_record.record_name(record_id=record_id)

    def use_record(self, network_map):
        """Keep the map's monitoring in its record on this computer (the same record for the map mapped again),
        and show the Map Watcher's monitoring of it when it has some."""
        name = self.record_name(network_map)
        if name != self.record_shown:
            self.record_shown = name
            try:
                record = monitor_record.LocalRecord(monitor_record.records_dir() / f"{name}.db")
            except Exception as error:  # Can't be opened: monitoring still works, it just isn't kept
                log.warning("Couldn't open the map's monitoring record: %s", error)
                record = None
            self.monitor.set_record(record, network_map.status_log)
            self.monitor.set_watcher({})
            self.hardware.reset()
            self.watcher_applied = None
            self.refresh_watcher()
        if not self.watcher_timer.isActive():
            self.watcher_timer.start()

    def refresh_watcher(self):
        """The Map Watcher's monitoring of the map open: from this computer when the Watcher runs here (read every
        WATCHER_REFRESH_MS, shown again when it has written a new round), else from the tribe for a tribe map (in the
        background, every WATCHER_FETCH_SECONDS)."""
        name = self.record_shown
        if name is None or self.network_map is None:
            return
        summary = monitor_record.read_shared(name)
        states = monitor_record.from_summary(summary)
        maps = self.tribe.maps if self.tribe_map_id is not None else None
        if states or maps is None:
            self.apply_watcher(name, summary, states)
            return
        if self.watcher_wanted == name:
            return  # Still being fetched
        if self.watcher_applied is not None and self.watcher_applied[0] == name and self.watcher_applied[1] is None \
                and time.time() - self.watcher_applied[2] < WATCHER_FETCH_SECONDS:
            return  # Fetched from the tribe a moment ago
        self.watcher_wanted = name
        map_id = self.tribe_map_id
        run_in_background(lambda: (name, maps.fetch_monitoring(map_id)), self.on_watcher_fetched,
                          self.on_watcher_fetch_failed)

    def apply_watcher(self, name, summary, states, fetched=False):
        """Show the Watcher's monitoring: a summary read from this computer only when it's a new one (or a minute
        has passed, so a Watcher that stopped is grayed), not on every read."""
        updated = (summary or {}).get("updated") if not fetched else None
        now = time.time()
        if (not fetched and self.watcher_applied is not None and self.watcher_applied[:2] == (name, updated)
                and now - self.watcher_applied[2] < WATCHER_FETCH_SECONDS):
            return
        self.watcher_applied = (name, updated, now)
        self.monitor.set_watcher(states, (summary or {}).get("source", "") if states else "",
                                 (summary or {}).get("interval"))
        self.hardware.set_watcher(summary if states else None)

    def on_watcher_fetched(self, result):
        name, summary = result
        self.watcher_wanted = None
        if name == self.record_shown:
            self.apply_watcher(name, summary, monitor_record.from_summary(summary), fetched=True)

    def on_watcher_fetch_failed(self, _error):
        """Offline, or a tribe server before API 18: the copy fetched last, while it's fresh enough."""
        self.watcher_wanted = None
        maps = self.tribe.maps if self.tribe_map_id is not None else None
        summary = maps.kept_monitoring(self.tribe_map_id) if maps is not None else None
        if self.record_shown is not None:
            self.apply_watcher(self.record_shown, summary, monitor_record.from_summary(summary), fetched=True)

    # ----------------------------------------------------------------- Comparing

    def fill_compare_menu(self):
        self.compare_menu.clear()
        current = Path(self.map_path).resolve() if self.map_path else None
        for path in store.recent(limit=store.RECENT_LIMIT + 1):
            if path.resolve() != current:
                self.compare_menu.addAction(f"With {path.stem}", lambda path=path: self.compare_with(path))
        self.compare_menu.addSeparator()
        self.compare_menu.addAction("With Another Map...", self.compare_with_file)

    def compare_with_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Compare with Map", str(store.maps_dir()), MAP_FILTER)
        if path:
            self.compare_with(Path(path))

    def compare_with(self, path):
        if self.network_map is None:
            return
        try:
            older = store.load(path)
        except (OSError, ValueError) as error:
            QMessageBox.warning(self, "Compare Maps", f"Couldn't open {path.name}:\n\n{error}")
            return
        changes = diff.compare(older, self.network_map)
        if self.compare_dialog is not None:
            self.compare_dialog.close()
        self.compare_dialog = CompareDialog(changes, path.stem, self)
        self.compare_dialog.show_change.connect(self.show_change)
        self.compare_dialog.finished.connect(lambda _: self.view.set_highlights({}))
        colors = {}
        for change in changes:
            if change.what == diff.DEVICE and change.device:
                colors[change.device] = COLORS["success"] if change.change == diff.ADDED else COLORS["warning"]
        self.view.set_highlights(colors)
        self.tabs.setCurrentWidget(self.view)
        self.compare_dialog.show()
        set_hint(self.status_label, f"Compared with {path.stem}: {len(changes)} difference"
                 f"{'' if len(changes) == 1 else 's'}. New devices are ringed in green, changed ones in amber.",
                 "info")

    def show_change(self, change):
        self.tabs.setCurrentWidget(self.view)
        if change.mac:
            host = next((host for host in self.network_map.hosts if host.mac == change.mac), None)
            if host is not None:
                self.view.show_host(host)
                return
        if change.device:
            self.view.show_device(change.device)

    # ----------------------------------------------------------------- Watching for new devices

    def on_watch_toggled(self, on):
        if on and self.network_map is None:
            self.watch_check.setChecked(False)
            return
        if on:
            self.watcher.start()
        else:
            self.watcher.stop()
        self.remember_switches()
        self.update_watch_label()

    def update_watch_label(self):
        summary = self.watcher.summary()
        self.show_summary(self.watch_label, summary)
        new = self.network_map is not None and bool(self.network_map.news)
        self.watch_label.setStyleSheet(f"color: {COLORS['success' if new else 'muted']};")

    def watch_options(self):
        return watch.WatchOptions(communities=self.credentials(), overrides=[list(item) for item in self.overrides],
                                  scope=list(self.scope), version=self.version, timeout=self.timeout,
                                  max_hops=self.max_hops, max_devices=self.max_devices, workers=self.workers)

    def can_watch_now(self):
        """Whether watching may change the map now: not while the user's own crawl runs or something's dragged."""
        return self.worker is None and QApplication.mouseButtons() == Qt.NoButton

    def map_name(self):
        if self.tribe_map_id is not None and self.tribe.maps is not None:
            return (self.tribe.maps.map_info(self.tribe_map_id) or {}).get("name", "the tribe map")
        return Path(self.map_path).stem if self.map_path else "the map"

    def watch_applied(self, result):
        """Watching read some switches again and added what it found: redraw (keeping the view) and save."""
        if self.network_map is None:
            return
        place = {}
        for key in result.devices:  # Beside the switch it was seen on
            near = next((link.other(key) for link in self.network_map.links_of(key)
                         if link.other(key) in self.view.items_by_key), None)
            if near is not None:
                position = self.view.items_by_key[near].pos()
                place[key] = (position.x() + 40 * (1 + len(place)), position.y() + 140)
        self.map_changed(place=place)
        self.log_ipam_news(result)
        if result.hardware or result.devices:
            self.hardware_found.emit()  # The Assets page brings in what changed
        if result:
            self.window.show_status("Watch: " + "; ".join(result.lines[:3])
                                    + (f" (and {len(result.lines) - 3} more)" if len(result.lines) > 3 else ""))
            if result.devices or result.hosts:
                set_hint(self.status_label, "Watching found: " + "; ".join(result.lines[:5]) + ". They're tagged "
                         "NEW until marked as seen (right-click, or Mark All as Seen on the Watch tab).", "success")
        self.update_watch_label()

    def news_of_devices(self, keys):
        """News refs for these devices and the hosts on them."""
        if self.network_map is None:
            return []
        keys = set(keys)
        refs = [f"device:{key}" for key in keys if f"device:{key}" in self.network_map.news]
        refs += [f"host:{host.mac}" for host in self.network_map.hosts
                 if host.device in keys and f"host:{host.mac}" in self.network_map.news]
        return refs

    def show_config_flags(self, notes):
        """The Editor page's CFG tags ({device archive id: note})."""
        self.config_notes = dict(notes)
        self.view.set_config_notes(self.config_notes)

    def mark_seen(self, refs):
        """Clear NEW tags (all of them when refs is None)."""
        if self.network_map is None or not self.network_map.news:
            return
        cleared = watch.acknowledge(self.network_map, refs)
        if not cleared:
            return
        self.view.set_news(self.network_map.news)
        self.fill_tables()
        try:
            self.map_path = self.write_map(self.network_map, self.map_path)
        except OSError as error:
            log.warning("Couldn't save the network map: %s", error)
        self.update_watch_label()
        self.watcher.update_summary()

    # ----------------------------------------------------------------- Tribe maps

    def write_map(self, network_map, path):
        """Save the map where it belongs: the tribe map open, the file it came from, or a new file. Returns the
        file's path (None for a tribe map)."""
        if self.tribe_map_id is not None and self.tribe.maps is not None:
            self.tribe.save(self.tribe_map_id, network_map, self.tribe_settings(), self.tribe_seen)
            self.update_tribe_label()
            return None
        if path:
            return store.save(network_map, path)
        path = store.save(network_map)  # A new map: the Map Watcher may take it up
        self.watcher_maps.map_made(network_map, path)
        return path

    def tribe_settings(self):
        """How the map is crawled, kept with a tribe map (community strings are kept apart, as secrets)."""
        return {"scope": list(self.scope), "max_hops": self.max_hops, "max_devices": self.max_devices,
                "version": self.version, "timeout": self.timeout, "collect_hosts": self.collect_hosts,
                "trace": self.trace, "workers": self.workers, "seeds": self.seeds_input.text()}

    def tribe_secrets(self):
        return credentials_to_json(self.communities, self.overrides, self.v3_users, self.v3_first)

    def apply_tribe_settings(self, settings, secrets):
        self.scope = list(settings.get("scope", self.scope))
        for name in ("max_hops", "max_devices", "version", "timeout", "collect_hosts", "trace", "workers"):
            if name in settings:
                setattr(self, name, type(getattr(self, name))(settings[name]))
        self.workers = max(1, min(MAX_WORKERS, self.workers))
        if settings.get("seeds"):
            self.seeds_input.setText(settings["seeds"])
        self.apply_tribe_secrets(secrets)

    def apply_tribe_secrets(self, secrets):
        """Use a tribe map's SNMP credentials (kept on the tribe server). Returns whether it has any (without,
        those already set here are used)."""
        if not (secrets.get("communities") or secrets.get("v3_users")):
            return False
        self.communities, self.overrides, self.v3_users, self.v3_first = credentials_from_json(secrets, [])
        return True

    def fill_tribe_menu(self):
        menu = self.tribe_menu
        menu.clear()
        maps = self.tribe.ensure()
        if maps is None:
            if is_tribe_server() and getattr(self.window, "admin", False) is not True:
                menu.addAction("This is the tribe server: restart NOMAD as administrator (File > Restart as "
                               "Administrator) to use its maps").setEnabled(False)
                menu.addSeparator()
            menu.addAction("Connect to the Tribe with a Key File...", self.join_tribe)
            return
        listed = maps.maps()
        if not listed:
            menu.addAction("No tribe maps yet" if maps.online else "No tribe maps here yet (the server hasn't "
                           "been reached)").setEnabled(False)
        for item in listed:
            action = menu.addAction(f"Open {item['name']}", lambda map_id=item["id"]: self.open_tribe_map(map_id))
            action.setCheckable(True)
            action.setChecked(item["id"] == self.tribe_map_id)
        menu.addSeparator()
        share = menu.addAction("Share This Map with the Tribe...", self.share_with_tribe)
        share.setEnabled(self.network_map is not None and self.tribe_map_id is None and self.worker is None)
        if self.tribe_map_id is not None:
            menu.addAction("Rename Tribe Map...", self.rename_tribe_map)
            menu.addAction("Keep a Copy on This Computer Only", self.leave_tribe_map)
            menu.addAction("Delete Tribe Map...", self.delete_tribe_map)
        menu.addSeparator()
        menu.addMenu(self.switch_tribe_menu)
        key = self.tribe_key()
        if key is not None and key.role == ADMIN:
            menu.addAction("This computer is the tribe server").setEnabled(False)
        menu.addAction("Connect to Another Tribe with a Key File...", self.join_tribe)

    def tribe_key(self):
        """The key for the tribe's server: its own admin key on the server (as administrator), or the saved one."""
        return current_key(getattr(self.window, "admin", False) is True)

    def join_tribe(self):
        """Save a tribe key file's key for this Windows account (the IP Addresses page uses it too)."""
        if not connect_to_tribe(self, self.window):  # Tells the pages, this one included
            return
        set_hint(self.status_label, "Connected to the tribe. The key is saved, encrypted for your Windows account, and the IP "
                 "Addresses page uses it too. Open the tribe's maps from Tribe (they arrive once the server has "
                 "been reached), or share this one. You can delete the key file now, or keep it somewhere safe: "
                 "anyone with it can change the tribe's maps and IPAM.", "success")

    def unsent_tribe_changes(self):
        return self.tribe.maps.pending_count() if self.tribe.maps is not None else 0

    def tribe_key_changed(self, forget=False):
        """The tribe key was saved, changed or forgotten (here or on the IP Addresses page), or another of this
        computer's tribes was switched to. Switching closes the tribe map open (it stays in its tribe's copy) and opens
        the one last open in the tribe switched to, with Monitor and Watch as they were; leaving keeps it as a file."""
        map_id = self.tribe_map_id
        old = self.tribe.maps.server_id if self.tribe.maps is not None else ""
        key = self.tribe_key()
        switched = bool(old) and key is not None and key.server_id != old and not forget
        if map_id is not None and self.network_map is not None:
            self.flush_save()
            self.mark_from_tribe()
        if switched and map_id is not None:
            self.remember_tribe_switches(old)  # For when it's switched back to
            self.new_map(quiet=True)  # Lets go of the tribe map (and its watch lease) while its tribe is still open
            map_id = None
        self.tribe.reset(forget=forget)
        if self.library.server_id != (key.server_id if key is not None else ""):  # Its tribe part is each tribe's
            self.library = self.library.for_tribe(key.server_id if key is not None else "")
            self.save_library()
        maps = self.tribe.ensure() if key is not None else None
        if switched and maps is not None and self.network_map is None:
            last = self.last_tribe_map(maps.server_id)
            if last is not None and self.open_tribe_map(last, quiet=True):
                resume = self.tribe_switches(maps.server_id)  # Monitored and watched as it was in that tribe
                self.monitor_check.setChecked(resume["netmap/monitor"])
                self.watch_check.setChecked(resume["netmap/watch"])
        elif map_id is not None and (maps is None or maps.map_info(map_id) is None):
            self.leave_tribe_map("This computer no longer uses that tribe, so the tribe map that was open is kept as "
                                 "a file on this computer.")
        self.update_tribe_label()

    def tribe_server_id(self):
        """The server ID of the tribe in use ("" for none)."""
        try:
            key = self.tribe_key()
        except Exception as error:  # A key that can't be read: as if there were none
            log.warning("Couldn't read the tribe key: %s", error)
            return ""
        return key.server_id if key is not None else ""

    def mark_from_tribe(self):
        """The tribe map open is about to become a file on this computer (or a copy saved): note which tribe it came
        from in it, so sharing it with another tribe asks first."""
        maps = self.tribe.maps
        if self.tribe_map_id is None or maps is None or self.network_map is None:
            return
        self.network_map.from_tribe = {"server_id": maps.server_id, "name": tribe_name(maps.server_id) or
                                       ", ".join(maps.client.key.hosts)}

    def remember_tribe_switches(self, server_id):
        """Note whether the tribe map open is monitored and watched, for when its tribe is switched back to."""
        settings = getattr(self.window, "settings", None)
        if isinstance(settings, QSettings) and server_id:
            for key, value in self.switches().items():
                settings.setValue(f"netmap/tribe_switches/{server_id}/{key.split('/')[-1]}", value)

    def tribe_switches(self, server_id):
        settings = getattr(self.window, "settings", None)
        return {key: isinstance(settings, QSettings) and
                settings.value(f"netmap/tribe_switches/{server_id}/{key.split('/')[-1]}", False, bool)
                for key in self.switches()}

    def last_tribe_map(self, server_id):
        """The map last open in a tribe (for when it's switched back to), or None."""
        settings = getattr(self.window, "settings", None)
        if not isinstance(settings, QSettings) or not server_id:
            return None
        try:
            return int(settings.value(f"netmap/tribe_map/{server_id}", "", str))
        except ValueError:
            return None

    def flush_save(self):
        """Save a move waiting on the timer now (before the map open changes)."""
        if self.save_timer.isActive():
            self.save_timer.stop()
            self.save_positions()

    def open_tribe_map(self, map_id, quiet=False):
        """Open a tribe map. Returns whether it was."""
        maps = self.tribe.ensure()
        if maps is None or self.worker is not None:
            return False
        info = maps.map_info(map_id)
        if info is None or info.get("deleted"):
            if not quiet:
                QMessageBox.warning(self, "Open Tribe Map", "That map isn't shared with the tribe any more.")
            return False
        self.flush_save()
        network_map, settings, seen = maps.snapshot(map_id)
        secrets = maps.secrets(map_id)
        if not secrets:
            try:
                secrets = maps.fetch_secrets(map_id)
            except Exception as error:  # Offline: this computer's credentials for every map are used
                log.info("Couldn't fetch a tribe map's community strings: %s", error)
        self.apply_crawl_values({})  # What the tribe map doesn't say (users first, with no credentials): last used
        self.apply_tribe_settings(settings, {})
        self.tribe_map_id, self.tribe_seen = map_id, seen
        self.load_credentials()
        self.show_map(network_map, None, fit=True)
        self.update_tribe_label()
        if not quiet:
            set_hint(self.status_label, f"Opened the tribe map {info['name']}. Changes made here reach everyone "
                     "with the tribe key (and are sent later if the server can't be reached now)." +
                     ("" if secrets.get("communities") or secrets.get("v3_users") else
                      " It has no shared SNMP credentials yet, so this computer's for every map are used: set them "
                      "with SNMP Credentials... to share them with everyone."), "info")
            if not network_map.ipam_network:
                QTimer.singleShot(0, self.ask_tribe_map_network)
        return True

    def ask_tribe_map_network(self):
        """A tribe map no one has said the IPAM network of: ask, once on this computer (everyone gets the answer)."""
        integration, maps = hub(self.window), self.tribe.maps
        if integration is None or maps is None or self.tribe_map_id is None or self.network_map is None or \
                self.network_map.ipam_network:
            return
        if maps.asked(self.tribe_map_id, "ipam_network"):
            return
        maps.note_asked(self.tribe_map_id, "ipam_network")
        log.info("Asking which IPAM network the tribe map %s is of", self.map_name())
        self.window.ipam_tab.open_store()
        if integration.networks():
            self.choose_ipam_network()

    def share_with_tribe(self):
        maps, integration = self.tribe.ensure(), hub(self.window)
        if maps is None or self.network_map is None:
            return
        origin = self.network_map.from_tribe or {}
        if origin.get("server_id") and origin["server_id"] != maps.server_id:
            here = tribe_name(maps.server_id) or "the tribe in use"
            if QMessageBox.warning(self, "Share with Another Tribe",
                                   f"This map came from the tribe {origin.get('name') or 'used before'}. Sharing it "
                                   f"with {here} gives everyone in {here} that tribe's devices, links, hosts and "
                                   f"addresses.\n\nShare it with {here} anyway?",
                                   QMessageBox.Yes | QMessageBox.No) != QMessageBox.Yes:
                return
            log.info("Sharing a map from the tribe %s with the tribe %s", origin["server_id"], maps.server_id)
        default = Path(self.map_path).stem if self.map_path else store.default_name(self.network_map)[:-len(
            store.EXTENSION)]
        if integration is None:  # A page on its own: no IPAM to tie it to
            name, ok = QInputDialog.getText(self, "Share with the Tribe", "Name for the map (everyone in the tribe "
                                            "will see it, and its community strings, by this name):", text=default)
            if not ok or not name.strip():
                return
        else:
            self.window.ipam_tab.open_store()
            dialog = TribeNetworkDialog(self, integration, self.network_map, "Share with the Tribe", default,
                                        [item["name"] for item in maps.maps()])
            if not dialog.exec_():
                return
            name = dialog.map_name
            self.set_ipam_network(dialog.result_item or "")
        self.flush_save()
        self.network_map.positions = self.view.positions()
        self.network_map.l3_positions = self.l3_view.positions()
        secrets = self.tribe_secrets()
        try:
            map_id = maps.create(name, self.network_map, self.tribe_settings(), secrets)
        except IpamError as error:
            QMessageBox.warning(self, "Share with the Tribe", f"Couldn't share the map:\n\n{error}")
            return
        self.library.note_shared(map_id, secrets)  # This computer put them there
        self.save_library()
        self.tribe_map_id, self.map_path = map_id, None
        self.tribe_seen = maps.items(map_id)
        self.watched_identity = (map_id, "None", self.network_map.started)  # Same map: watching carries on
        if self.watcher.running:
            self.watcher.map_changed()
        self.update_tribe_label()
        set_hint(self.status_label, f"Shared as the tribe map {name.strip()}. Everyone with the tribe key can open it "
                 "from Tribe, and changes anyone makes reach the others.", "success")

    def rename_tribe_map(self):
        info = self.tribe.maps.map_info(self.tribe_map_id) or {}
        name, ok = QInputDialog.getText(self, "Rename Tribe Map", "New name:", text=info.get("name", ""))
        if not ok or not name.strip():
            return
        try:
            self.tribe.maps.rename(self.tribe_map_id, name)
        except IpamError as error:
            QMessageBox.warning(self, "Rename Tribe Map", f"Couldn't rename it:\n\n{error}")
        self.update_tribe_label()

    def leave_tribe_map(self, message=None):
        """Carry on with the map as a file on this computer only."""
        self.flush_save()
        self.mark_from_tribe()
        self.network_map.positions = self.view.positions()
        # Its credentials stay with it, as this computer's for this map, and how it's crawled goes in its file
        record = self.network_map.record_id or uuid.uuid4().hex
        self.network_map.record_id = record
        self.library.keep_for(record, self.communities, self.v3_users, self.overrides)
        self.save_library()
        self.network_map.crawl = self.crawl_values()
        self.tribe_map_id, self.tribe_seen = None, None
        try:
            self.map_path = store.save(self.network_map)
            self.watcher_maps.map_made(self.network_map, self.map_path)
        except OSError as error:
            QMessageBox.warning(self, "Tribe Map", f"Couldn't save the map:\n\n{error}")
        self.load_credentials()
        self.watched_identity = (None, str(self.map_path), self.network_map.started)
        if self.watcher.running:
            self.watcher.map_changed()
        self.update_tribe_label()
        set_hint(self.status_label, message or f"This map is now on this computer only, as "
                 f"{self.map_path.name if self.map_path else 'a file'}. The tribe map is unchanged.", "info")

    def delete_tribe_map(self):
        info = self.tribe.maps.map_info(self.tribe_map_id) or {}
        answer = QMessageBox.question(self, "Delete Tribe Map", f"Delete the tribe map {info.get('name', '')} for "
                                      "everyone? This computer keeps a copy as a file.")
        if answer != QMessageBox.Yes:
            return
        map_id = self.tribe_map_id
        try:
            self.tribe.maps.delete(map_id)
        except IpamError as error:
            QMessageBox.warning(self, "Delete Tribe Map", f"Couldn't delete it:\n\n{error}")
            return
        self.leave_tribe_map("Deleted the tribe map. This computer keeps a copy as a file.")

    def update_tribe_label(self):
        self.remember_open_map()  # Called whenever a tribe map is opened, shared or left
        text = self.tribe.status_text(self.tribe_map_id)
        self.tribe_label.setText(text)
        self.tribe_label.setVisible(bool(text))
        offline = bool(self.tribe.error) or (self.tribe.maps is not None and not self.tribe.maps.online)
        self.tribe_label.setStyleSheet(f"color: {COLORS['warning' if offline else 'muted']};")

    def on_tribe_synced(self, touched):
        self.update_tribe_label()
        self.give_tribe_credentials()
        map_id = self.tribe_map_id
        if map_id is None or map_id not in touched:
            return
        info = self.tribe.maps.map_info(map_id)
        if info is None or info.get("deleted"):
            self.leave_tribe_map("Someone deleted this tribe map. This computer keeps a copy as a file.")
            return
        changed = touched[map_id]
        if SECRETS in changed:
            self.tribe_secrets_changed()
        if changed - {SECRETS}:
            self.reload_from_tribe()

    def tribe_secrets_changed(self):
        """Someone changed the tribe map's SNMP credentials: use theirs from now on."""
        if not self.apply_tribe_secrets(self.tribe.maps.secrets(self.tribe_map_id)):
            self.load_credentials()  # Taken off it altogether: this computer's for every map, for now
            return
        self.watcher.recheck_now()
        set_hint(self.status_label, "Someone in the tribe changed this map's SNMP credentials; they're used here "
                 "now.", "info")

    def reload_from_tribe(self):
        """Others changed the tribe map open: show their changes, keeping the view where it is."""
        if self.tribe_map_id is None or self.network_map is None:
            return
        # Mid-crawl, mid-drag, or a dialog open (Add Device, Edit Device...) that changes the map it was opened on
        # when it's OK'd: replacing the map now would lose that change. Try again shortly.
        if not self.can_watch_now() or QApplication.activeModalWidget() is not None:
            if not self.tribe_reload_waiting:
                self.tribe_reload_waiting = True
                QTimer.singleShot(2000, self.retry_tribe_reload)
            return
        # Nothing is held back once a reload goes through, even if the retry it set up hasn't fired yet (another
        # change arrived first): that retry then finds nothing new
        self.tribe_reload_waiting = False
        self.flush_save()
        newer, settings, self.tribe_seen = self.tribe.maps.snapshot(self.tribe_map_id)
        if shared.flatten(newer) == shared.flatten(self.network_map):
            return  # Only this computer's own changes coming back
        newer.status_log = self.network_map.status_log  # Monitoring history is this computer's own
        self.watched_identity = (self.tribe_map_id, "None", newer.started)
        self.network_map = newer
        self.apply_tribe_settings(settings, {})
        self.redraw_keeping_view()
        self.update_watch_label()

    def retry_tribe_reload(self):
        self.tribe_reload_waiting = False
        self.reload_from_tribe()

    def redraw_keeping_view(self, show=None, select=None):
        """Draw the map open again, keeping the view where it was, what was selected and which hosts were open."""
        network_map = self.network_map
        states = {view: view.drawing_state() for view in (self.view, self.l3_view)}
        if show:
            states[self.view].expanded.add(show.device)
        if select:
            states[self.view] = DrawingState(states[self.view].expanded, [select])
        scroll = (self.view.horizontalScrollBar().value(), self.view.verticalScrollBar().value())
        details = (self.details_shown[0], self.details.verticalScrollBar().value())
        self.show_map(network_map, self.map_path)
        for view in sorted(states, key=lambda view: view is self.current_view()):  # Its selection is the one to show
            view.restore_drawing(states[view])
        self.view.horizontalScrollBar().setValue(scroll[0])
        self.view.verticalScrollBar().setValue(scroll[1])
        if self.details_shown[0] == details[0]:
            self.details.verticalScrollBar().setValue(details[1])

    # ----------------------------------------------------------------- Files

    def open_map(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open Network Map", str(store.maps_dir()), MAP_FILTER)
        if path:
            self.open_path(Path(path))

    def open_path(self, path):
        try:
            network_map = store.load(path)
        except (OSError, ValueError) as error:
            QMessageBox.warning(self, "Open Network Map", f"Couldn't open {path.name}:\n\n{error}")
            return
        self.flush_save()
        self.tribe_map_id, self.tribe_seen = None, None
        self.update_tribe_label()
        self.show_map(network_map, path, fit=True)
        self.use_local_map()
        set_hint(self.status_label, f"Opened {path.name} (mapped {network_map.started.replace('T', ' ')}).", "info")

    def fill_recent_menu(self):
        self.recent_menu.clear()
        maps = store.recent()
        if not maps:
            self.recent_menu.addAction("No saved maps").setEnabled(False)
        for path in maps:
            self.recent_menu.addAction(path.stem, lambda path=path: self.open_path(path))

    def save_map_as(self):
        if self.network_map is None:
            return
        start = str(self.map_path or store.maps_dir() / store.default_name(self.network_map))
        path, _ = QFileDialog.getSaveFileName(self, "Save Network Map", start, MAP_FILTER)
        if not path:
            return
        self.mark_from_tribe()
        self.network_map.positions = self.view.positions()
        try:
            saved = store.save(self.network_map, path)
        except OSError as error:
            QMessageBox.critical(self, "Save Network Map", f"Couldn't save the map:\n\n{error}")
            return
        if self.tribe_map_id is not None:  # A copy: the tribe's map stays open
            set_hint(self.status_label, f"Saved a copy as {saved.name}. The tribe map is still the one open.",
                     "success")
            return
        self.map_path = saved
        self.remember_open_map()
        set_hint(self.status_label, f"Saved {self.map_path.name}.", "success")

    def export_path(self, title, extension, file_filter):
        name = Path(self.map_path).stem if self.map_path else "Network map"
        path, _ = QFileDialog.getSaveFileName(self, title, str(Path.home() / f"{name}{extension}"), file_filter)
        return Path(path) if path else None

    def export_png(self):
        path = self.export_path("Export Picture", ".png", "PNG pictures (*.png)")
        if path and not self.current_view().render_image().save(str(path)):
            QMessageBox.critical(self, "Export Picture", f"Couldn't save {path}.")
        elif path:
            self.window.show_status(f"Saved the map as {path}.")

    def export_svg(self):
        path = self.export_path("Export Drawing", ".svg", "SVG drawings (*.svg)")
        if path:
            self.current_view().render_svg(path)
            self.window.show_status(f"Saved the map as {path}.")

    def export_drawio(self):
        path = self.export_path("Export for draw.io", ".drawio", "draw.io files (*.drawio)")
        if not path:
            return
        try:
            if self.current_view() is self.l3_view:
                text = export.drawio_graph([(key, node.label, node.device.kind if node.device else node.kind,
                                             node.kind in (l3.HOP, l3.STAR)) for key, node in self.l3_nodes.items()],
                                           l3.l3_graph(self.network_map)[1], self.l3_view.positions(), "Logical map")
            else:
                text = export.drawio(self.network_map, self.view.positions(), self.view.group_boxes())
            path.write_text(text, encoding="utf-8")
        except OSError as error:
            QMessageBox.critical(self, "Export for draw.io", f"Couldn't save the file:\n\n{error}")
            return
        self.window.show_status(f"Saved {path}. Open it in draw.io (or import it into Visio).")

    def export_csv(self, which):
        columns, rows = {"devices": (export.DEVICE_COLUMNS,
                                     lambda network_map: export.device_rows(network_map, self.monitor.status_text)),
                         "links": (export.LINK_COLUMNS, export.link_rows),
                         "hosts": (export.HOST_COLUMNS, export.host_rows)}[which]
        path = self.export_path(f"Export {which.title()}", f" {which}.csv", "CSV files (*.csv)")
        if not path:
            return
        table = list(rows(self.network_map))  # Read here: the map belongs to the UI thread
        run_export(self, f"Export {which.title()}", lambda progress: export.write_csv(path, columns, table, progress),
                   lambda _: self.window.show_status(f"Saved {path}."),
                   lambda error: QMessageBox.critical(self, "Export",
                                                      f"Couldn't save the file:\n\n{error_text(error)}"),
                   lambda: self.window.show_status("Export cancelled: nothing was saved.", "info"))

    def export_print_pdf(self):
        self.export_pdf(printing=True)

    def export_pdf(self, printing=False):
        """The view showing as a PDF page, with the overlay or VLAN showing on it and what the bar over the map says
        of it (the physical view is drawn while a table's showing, as for the picture). printing: white, for paper."""
        from .netmap_pdf import write_pdf
        view = self.current_view()
        path = self.export_path("Export PDF", " (print).pdf" if printing else ".pdf", "PDF files (*.pdf)")
        if not path:
            return
        name = Path(self.map_path).stem if self.map_path else "Network map"
        title = f"{name}: {'Logical (L3)' if view is self.l3_view else 'Physical (L2)'}"
        bar_html, legend = "", []
        if view is self.view and not self.vlan_bar.isHidden():  # An overlay or VLAN shows on the physical view only
            bar_html = self.vlan_label.text()
            if self.view.overlay is not None and patterned(self.view.overlay.legend):
                legend = list(self.view.overlay.legend)
        try:
            write_pdf(view, path, title, bar_html, legend, printing)
        except OSError as error:
            QMessageBox.critical(self, "Export PDF", f"Couldn't save the file:\n\n{error_text(error)}")
            return
        self.window.show_status(f"Saved the map as {path}.")

    def export_vlans_csv(self):
        self.export_table(self.vlan_panel.table, "VLANs", shown_only=False)

    def export_vlan_checks_csv(self):
        self.export_table(self.vlan_panel.checks, "VLAN notes and warnings", shown_only=False)

    def add_table_export(self, menu, actions, table, name=None):
        """Export to CSV... at the bottom of a table's right-click: the rows it's showing, as it shows them."""
        shown = sum(not table.isRowHidden(row) for row in range(table.rowCount()))
        if not shown:
            return
        menu.addSeparator()
        label = "Export to CSV..." if shown == table.rowCount() else f"Export {shown} Shown Rows to CSV..."
        name = name or self.table_names.get(table, "Table")
        actions[menu.addAction(label)] = lambda: self.export_table(table, name)

    def export_table(self, table, name, shown_only=True):
        """Save a table's rows (only those a filter leaves showing, when shown_only) to a CSV file."""
        header, rows = table_contents(table, shown_only)  # Read here: the table belongs to the UI thread
        if not rows:
            self.window.show_status(f"There's nothing in {name} to export.", "info")
            return
        path = self.export_path(f"Export {name}", f" {name.lower()}.csv", "CSV files (*.csv)")
        if not path:
            return
        run_export(self, f"Export {name}", lambda progress: write_rows_csv(path, rows, header, progress),
                   lambda count: self.window.show_status(f"Saved {count} rows to {path}."),
                   lambda error: QMessageBox.critical(self, "Export",
                                                      f"Couldn't save the file:\n\n{error_text(error)}"),
                   lambda: self.window.show_status("Export cancelled: nothing was saved.", "info"))

    def update_buttons(self):
        running = self.worker is not None
        has_map = self.network_map is not None
        self.start_button.setEnabled(not running)
        self.stop_button.setEnabled(running)
        for widget in (self.save_button, self.export_button, self.compare_button, self.arrange_button,
                       self.ipam_network_button, self.ipam_record_button):
            widget.setEnabled(has_map and not running)  # Not while the map is being drawn from a crawl
        for widget in (self.open_button, self.recent_button):
            widget.setEnabled(not running)
        self.new_button.setEnabled(has_map and not running)
        for widget in (self.fit_button, self.hosts_check, self.tunnels_check):
            widget.setEnabled(has_map or running)
        self.update_undo_buttons()
        self.monitor_check.setEnabled(has_map or self.monitor_check.isChecked())
        self.watch_check.setEnabled(has_map or self.watch_check.isChecked())
        here = self.tabs.currentWidget()
        self.find_input.setEnabled(has_map or running or here is self.crawl_progress.tab)
        self.update_crawl_row()


def put_device(network_map, device, link):
    """Put a device added by hand (and its link, if it's linked to one) on the map, in the same group as what it's
    linked to. Returns the device, with its new key."""
    device.key = network_map.new_device_key()
    network_map.devices[device.key] = device
    if link is not None:
        link.b = device.key
        network_map.add_link(link)
        if link.a in network_map.group_of:  # Most likely in the same room as what it's plugged into
            network_map.group_of[device.key] = network_map.group_of[link.a]
    return device


def fill_table(table, rows, ip_columns=(), keys=None):
    table.setSortingEnabled(False)
    table.setRowCount(len(rows))
    for row_number, row in enumerate(rows):
        for column, text in enumerate(row):
            sort_key = ip_sort_key(text) if column in ip_columns else None
            data = keys[row_number] if keys is not None and column == 0 else None
            table.setItem(row_number, column, SortableTableItem(text, sort_key, data))
    table.setSortingEnabled(True)


def details_html(details):
    """A device's details (netmap.details.device_details) as the details pane's HTML."""
    if details is None:
        return ""
    escape = html.escape
    parts = [f"<h3>{escape(details['title'])}</h3>"]
    for section in details["sections"]:
        if section["title"]:
            parts.append(f"<h4>{escape(section['title'])}</h4>")
        parts.append(blocks_html(section["blocks"]))
    return "".join(parts)


def blocks_html(blocks):
    """Paragraphs, bold lines and tables; a table's rows may have a Graph link (graph:<port>, on_details_link)."""
    escape = html.escape
    parts = []
    for block in blocks:
        if "p" in block:
            parts.append(f"<p>{escape(block['p']).replace(chr(10), '<br>')}</p>")
        elif "label" in block:
            parts.append(f"<p><b>{escape(block['label'])}</b></p>")
        else:
            parts.append("<table>")
            graphs = block.get("graph") or []
            for number, (left, right) in enumerate(block["rows"]):
                left = f"<b>{escape(left)}</b>" if block["bold"] else escape(left)
                port = graphs[number] if number < len(graphs) else None
                link = (f"&nbsp; <a href='{GRAPH_LINK}{escape(quote(port, safe=''))}' "
                        f"style='color: {COLORS['link']}'>Graph</a>") if port else ""
                parts.append(f"<tr><td>{left}&nbsp;</td><td>{escape(right)}{link}</td></tr>")
            parts.append("</table>")
    return "".join(parts)


def device_html(network_map, key, state=None, live=None, other=None):
    """state: the device's monitor.DeviceStatus while it's monitored, as the map shows it (the Map Watcher's when it
    monitors it, else this computer's); live: the tunnels as monitoring last read them; other: the other one's
    DeviceStatus while both monitor it (this computer's under the Watcher's, or the Watcher's when this computer has
    seen a change it hasn't caught up with yet)."""
    return details_html(device_details(network_map, key, monitor_status_text(state), monitor_rows(state, other),
                                       live=live))


def monitor_rows(state, other=None, now=None):
    """The details pane's rows on monitoring, after Status: who monitors it, its uptime, when it was last checked,
    and the other monitoring's status and uptime when both monitor the device: this computer's under the Map
    Watcher's, or the Watcher's under this computer's while the Watcher hasn't caught up with a change yet."""
    now = time.time() if now is None else now
    rows = []
    if state is not None:
        if state.source:
            rows.append(("Monitored by", state.source[0].upper() + state.source[1:]))
        elif other is not None and other.source:
            rows.append(("Monitored by", f"This computer ({other.source} hasn't caught up yet)"))
        if state.uptime:
            rows.append(("Uptime", monitor_record.uptime_text(state.uptime)))
        if state.checked:
            rows.append(("Last checked", f"{monitor.duration_text(now - state.checked)} ago"))
    if other is not None:
        name = other.source[0].upper() + other.source[1:] if other.source else "This computer"
        rows.append((name, monitor_status_text(other)))
        if other.uptime:
            rows.append((f"Uptime ({other.source or 'this computer'})", monitor_record.uptime_text(other.uptime)))
    return rows


def device_hardware_html(device):
    """Its chassis (each stack member's), model, serial number and software, and its parts, as last read."""
    blocks = hardware_blocks(device)
    return f"<h4>Hardware</h4>{blocks_html(blocks)}" if blocks else ""


def device_vlans_html(device):
    """A switch's VLANs, its VTP domain, and which ports are in which VLAN."""
    blocks = vlan_blocks(device)
    return f"<h4>{html.escape(blocks[0])}</h4>{blocks_html(blocks[1:])}" if blocks else ""


def folded_text(folded):
    """For the status line after a crawl: devices added by hand that it has now found."""
    if not folded:
        return ""
    if len(folded) == 1:
        manual, found = folded[0]
        return f" {manual.label}, added by hand, was found by the crawl: it's {found.label} now."
    return f" {len(folded)} devices added by hand were found by the crawl and replaced by what it found."


class LinkRow(tuple):
    """A Links table row's data: its two devices' keys (what Show in looks for), and the Link itself."""

    def __new__(cls, link):
        row = super().__new__(cls, (link.a, link.b))
        row.link = link
        return row


def overlay_text(overlay):
    """What the bar over the map says of an overlay: its title, what it found, and its colors."""
    def escape(text):
        return html.escape(text, quote=False)
    title = escape(overlay.title)
    if overlay.tone:
        title = f"<span style='color:{COLORS[overlay.tone]}'>{title}</span>"
    parts = [f"<b>{title}</b>: " + escape(" · ".join(overlay.summary))]
    if overlay.legend and not patterned(overlay.legend):  # One with patterns has its own row (OverlayKey)
        parts.append(" ".join(f"<span style='color:{COLORS.get(color, color)}'>&#9632;</span>&nbsp;{escape(text)}"
                              for color, text in overlay.legend))
    return " &nbsp;·&nbsp; ".join(parts)


def count_text(count, noun):
    """ "1 device", "2 devices"; "2 addresses" (es after s, x, ch and sh)."""
    if count == 1:
        return f"{count} {noun}"
    return f"{count} {noun}{'es' if noun.endswith(('s', 'x', 'ch', 'sh')) else 's'}"


def group_html(network_map, key, status_of=lambda key: None):
    """A site, building or room: what's in it, how many are down, and its links to the rest of the map."""
    group = network_map.group(key)
    if group is None:
        return ""
    escape = html.escape
    parent = network_map.group(group.parent)
    members = network_map.members(key)
    inside = set(members)
    down = [device for device in members if (status_of(device) or None) is not None
            and status_of(device).status == monitor.DOWN]
    parts = [f"<h3>{escape(group.name)}</h3>",
             f"<p>{GROUP_KINDS[group.kind]}" + (f" in {escape(network_map.group_label(parent))}" if parent else "")
             + f" &middot; {count_text(len(members), 'device')}"
             + (f" &middot; <span style='color:{COLORS['error']}'>{len(down)} down</span>" if down else "") + "</p>"]
    inner = network_map.subgroups(key)
    if inner:
        parts.append(f"<h4>{GROUP_KINDS[inner[0].kind]}s</h4><table>")
        for subgroup in sorted(inner, key=lambda subgroup: subgroup.name.lower()):
            parts.append(f"<tr><td>{escape(subgroup.name)}&nbsp;</td>"
                         f"<td>{count_text(len(network_map.members(subgroup.key)), 'device')}</td></tr>")
        parts.append("</table>")
    parts.append("<h4>Devices</h4><table>")
    for device in sorted((network_map.devices[device] for device in members), key=lambda device: device.label.lower()):
        path = [group.name for group in network_map.group_path(device.key)]
        where = escape(" / ".join(path[len(network_map.group_chain(group)):]))
        state = "<span style='color:%s'>down</span>" % COLORS["error"] if device.key in down else ""
        parts.append(f"<tr><td>{escape(device.label)}&nbsp;</td><td>{escape(KIND_NAMES.get(device.kind, ''))}"
                     f"&nbsp;</td><td>{where}&nbsp;</td><td>{state}</td></tr>")
    parts.append("</table>")
    leaving = [link for link in network_map.links if (link.a in inside) != (link.b in inside)]
    if leaving:
        parts.append(f"<h4>Links out ({len(leaving)})</h4><table>")
        for link in leaving[:GROUP_LINKS_SHOWN]:
            near, far = (link.a, link.b) if link.a in inside else (link.b, link.a)
            parts.append(f"<tr><td>{escape(network_map.devices[near].label)} {escape(link.port_on(near))}&nbsp;</td>"
                         f"<td>&rarr; {escape(network_map.devices[far].label)} {escape(link.port_on(far))}</td></tr>")
        parts.append("</table>")
        if len(leaving) > GROUP_LINKS_SHOWN:
            parts.append(f"<p>...and {len(leaving) - GROUP_LINKS_SHOWN} more.</p>")
    parts.append("<p>Double-click its title to collapse it into one box (or expand it). Drag the title to move "
                 "everything in it.</p>")
    return "".join(parts)


def monitor_status_text(state):
    """The details pane's Status, the same as the NOMAD Dashboard's (monitor_record.status_text)."""
    return monitor_record.status_text(state)


def subnet_html(network_map, subnet):
    return details_html(subnet_details(network_map, subnet))


def node_html(network_map, node):
    """A hop traceroute found, an unanswered hop, or this computer: which traces went through it."""
    escape = html.escape
    parts = [f"<h3>{escape(node.label)}</h3>", f"<p>{escape(node.detail)}</p>" if node.detail else ""]
    through = [item for item in network_map.traces
               if node.key == l3.SELF or node.label in item.hops or node.key.startswith(f"star:{item.target}:")]
    if through:
        parts.append("<h4>Traceroutes</h4>")
        for item in through:
            path = " &rarr; ".join(escape(hop) or "*" for hop in item.hops)
            parts.append(f"<p><b>{escape(item.target)}</b> ({escape(item.reason)}"
                         f"{'' if item.reached else ', not reached'}): {path}</p>")
    return "".join(parts)


def port_html(network_map, key, port):
    escape = html.escape
    device = network_map.devices.get(key)
    hosts = network_map.hosts_by_port(key).get(port, [])
    vlans_text = vlan_port_text(vlan_info.port_info(device, port)) if device is not None else ""
    parts = [f"<h3>{escape(device.label if device else key)} {escape(port)}</h3>",
             f"<p>{escape(vlans_text[0].upper() + vlans_text[1:])}</p>" if vlans_text else "",
             f"<p>{len(hosts)} host{'' if len(hosts) == 1 else 's'}</p><table>"]
    for host in hosts:
        details = [host.ip, host.name, host.vendor or host.platform, f"VLAN {host.vlan}" if host.vlan else "",
                   "(added by hand)" if host.manual else "", host.note]
        parts.append(f"<tr><td>{escape(host.mac)}&nbsp;</td><td>"
                     f"{escape('  '.join(part for part in details if part))}</td></tr>")
    parts.append("</table>")
    return "".join(parts)
