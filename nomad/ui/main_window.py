"""Main window: adapter picker, sidebar of pages, menus, status bar, and shared services for the pages."""
import logging
import os
import time

from PyQt5.QtCore import QSettings, Qt, QTimer, pyqtSignal
from PyQt5.QtWidgets import QAction, QActionGroup, QApplication, QCheckBox, QComboBox, QFrame, QHBoxLayout, QLabel, QMainWindow, QMenu, QMessageBox, \
    QProgressBar, QPushButton, QVBoxLayout, QWidget

from .. import __version__
from ..ipam.client import ADMIN, current_key, remove_tribe_copies
from ..ipconfig import flush_dns
from ..link_handler import TelnetLinks, before_owner, current_command, is_picker
from ..link_handler import open_default_apps as open_telnet_default_apps
from ..profiles import ProfileStore
from ..snapshot import NetworkSnapshot, load_snapshot
from ..system import APP_FULL_NAME, APP_NAME, RESTARTED_FLAG, account_name, is_admin, relaunch_as_admin
from ..terminal.console_links import parse_console_link
from ..terminal.sessions import SessionFolderStore, SessionStore, TERMINAL_PROTOCOLS
from .adapter_tab import AdapterTab
from .capture_tab import CaptureTab
from .common import add_action, run_in_background, set_app_closing
from .connections_tab import ConnectionsTab
from .dhcp_tab import DhcpTab
from .dialogs import AboutDialog, LogDialog, WhatsNewDialog
from .dns_servers_tab import DnsServersTab
from .editor_tab import EditorTab
from .iperf_tab import IperfTab
from .integration import Integration
from .assets_tab import AssetsTab
from .inventory_tab import InventoryTab
from .ipam_tab import IpamTab
from .ip_menu import IpContextMenus
from .latency_tab import LatencyTab
from .lookup_tab import LookupTab
from .mtu_tab import MtuTab
from .navigation import Navigator
from .neighbors_tab import NeighborsTab
from .netmap_tab import NetworkMapTab
from .netreset_tab import NetworkResetTab
from .ping_tab import PingTab
from .placement_tab import PlacementTab
from .ports_tab import PortsTab
from .report_dialog import ReportDialog
from .routing_tab import RoutingTab
from .scp_tab import ScpTab
from .highlight_dialog import HighlightDialog
from .session_tabs import LAYOUTS
from .snmp_config_tab import SnmpConfigTab
from .snmp_tab import SnmpTab
from .subnet_tab import SubnetTab
from .sweep_tab import SweepTab
from .switch_tab import SwitchTab
from .mac_finder_tab import MacFinderTab
from .mirror_tab import MirrorTab
from .acl_tab import AclTab
from .vpn_tab import VpnTab
from .syslog_tab import SyslogTab
from .flows_tab import FlowsTab
from .traffic_tab import TrafficTab
from .flow_config_tab import FlowConfigTab
from .tftp_tab import TftpTab
from .theme import COLORS, DEFAULT_TEXT_SCALE, TEXT_SCALES, closest_text_scale, set_text_scale
from .traceroute_tab import TracerouteTab
from .tribe_version import TribeUpdateBanner
from .terminal_tab import TerminalTab
from .tool_window import OPEN_SETTING, DialogsFollowTools, ToolWindow, show_status_on
from .rdp_tab import RdpTab
from .session_share_dialogs import export_sessions_to_share, import_shared_sessions
from .terminal_transfer import export_securecrt, export_terminal, import_terminal
from .vlan_tab import VlanTab
from .wake_tab import WakeTab
from .web_check_tab import WebCheckTab
from .workflow_shortcuts import install_workflow_shortcuts
from .shortcut_guide import ShortcutGuide

log = logging.getLogger(__name__)

# After a change, keep re-reading the network settings while an adapter waits for its DHCP lease
DHCP_SETTLE_SECONDS = 60
DHCP_RECHECK_MILLISECONDS = 3000

AUTO_REFRESH_AFTER_SECONDS = 3  # Refresh when switching to a tab if the data is older than this
START_AS_ADMIN_SETTING = "startup/as_administrator"  # Read by main() before the window is built
TELNET_LINKS_TITLE = "Open Telnet Links in NOMAD"


class MainWindow(QMainWindow):
    snapshot_changed = pyqtSignal(object)  # NetworkSnapshot
    adapter_changed = pyqtSignal(object)  # Adapter or None

    def __init__(self, memory_log_handler, splash=None, elevated_for=None):
        """splash: the StartupSplash to say what's loading on. elevated_for: the account Always Start as
        Administrator started this copy for (another account's login having been given for the rights)."""
        super().__init__()
        self.memory_log_handler = memory_log_handler
        self.splash = splash
        self.admin = is_admin()
        self.elevated_for_other = elevated_for if elevated_for and elevated_for.lower() != account_name().lower() \
            else None
        self.instance_server = None  # Set by main(): closed when this copy restarts as administrator
        self.settings = QSettings()
        self.profile_store = ProfileStore()
        self.snapshot = NetworkSnapshot()
        self.last_refresh = 0.0
        self.refreshing = False
        self.refresh_pending = False
        self.refresh_callbacks = []
        self.settle_until = 0.0  # Monotonic time until which to recheck adapters waiting for DHCP
        self.recheck_scheduled = False
        self.change_running = None  # Description of the change in progress
        self.busy_reasons = {}
        self.log_dialog = None
        self.text_scale = DEFAULT_TEXT_SCALE
        self.focus_mode = False  # Everything but the current page hidden (F11)
        # The text size, before the pages are built: setting it once they are restyles them all, which took seconds
        self.text_scale = closest_text_scale(self.settings.value("view/text_scale", DEFAULT_TEXT_SCALE, float))
        set_text_scale(QApplication.instance(), self.text_scale)

        self.setWindowTitle(f"{APP_NAME} {__version__} - {APP_FULL_NAME}" + (" (Administrator)" if self.admin else ""))
        self.resize(1180, 800)
        self.setAcceptDrops(True)  # Files dropped open in the Editor
        self.init_ui()
        self.startup_step("Restoring your settings...", 0.94)
        self.ip_context_menus = IpContextMenus(self)
        self.dialogs_follow_tools = DialogsFollowTools(self)  # Over a popped-out tool's window, while it's in use
        QApplication.instance().installEventFilter(self.dialogs_follow_tools)
        self.init_menus()
        self.restore_settings()
        QTimer.singleShot(0, self.restore_tool_windows)  # Once the main window is up
        # Windows logging off or restarting (for updates, say) with NOMAD open: it may never get to close the window
        QApplication.instance().commitDataRequest.connect(lambda manager: self.save_settings())
        log.info("%s started (administrator: %s)", APP_NAME, self.admin)
        self.refresh()
        self.tribe_banner.check()
        self.service_banner.start()
        QTimer.singleShot(500, self.offer_setup_guide)  # Once the window is up and drawn

    # ----------------------------------------------------------------- UI setup

    def init_ui(self):
        central = QWidget(self)
        layout = QVBoxLayout(central)
        self.central_layout = layout

        # Banner explaining read-only mode when not running as administrator
        self.admin_banner = QFrame(central)
        self.admin_banner.setStyleSheet(f"QFrame {{ background: {COLORS['warning_background']}; "
                                        f"border: 1px solid {COLORS['warning']}; }}"
                                        "QLabel { border: none; }")
        banner_layout = QHBoxLayout(self.admin_banner)
        banner_layout.setContentsMargins(8, 4, 8, 4)
        banner_label = QLabel("Running without administrator rights: you can view settings, ping, trace, sweep, "
                              "scan ports and look up names, but changing settings needs administrator rights.")
        banner_label.setWordWrap(True)
        banner_layout.addWidget(banner_label, 1)
        self.start_as_admin_check = QCheckBox("Always start as administrator")
        self.start_as_admin_check.setToolTip("Start NOMAD with administrator rights every time (Windows asks each "
                                             "time). Hold Shift while it starts to start without them for once.")
        self.start_as_admin_check.clicked.connect(self.set_start_as_admin)
        banner_layout.addWidget(self.start_as_admin_check)
        restart_button = QPushButton("Restart as Administrator")
        restart_button.clicked.connect(self.restart_as_admin)
        banner_layout.addWidget(restart_button)
        self.admin_banner.setVisible(not self.admin)
        layout.addWidget(self.admin_banner)
        self.tribe_banner = TribeUpdateBanner(self.tribe_key, central)
        layout.addWidget(self.tribe_banner)
        from .service_banner import ServiceUpdateBanner
        self.service_banner = ServiceUpdateBanner(self.admin, central)
        self.service_banner.open_services.connect(self.show_services)
        self.service_banner.update_wanted.connect(self.update_services)
        self.service_updater = None  # service_updates.ServiceUpdater, made when first needed
        self.service_update_dialog = None  # The window Update Now last opened
        layout.addWidget(self.service_banner)

        # App-wide adapter picker used by the Interfaces, MTU, Ping, Sweep and other pages
        self.picker_bar = QWidget(central)
        picker_layout = QHBoxLayout(self.picker_bar)
        picker_layout.setContentsMargins(0, 0, 0, 0)
        picker_layout.addWidget(QLabel("Adapter:"))
        self.adapter_combo = QComboBox(central)
        self.adapter_combo.setMinimumWidth(420)
        self.adapter_combo.setToolTip("The network adapter the Interfaces, MTU, Ping, Sweep, DHCP Servers and "
                                      "other pages work with.")
        self.adapter_combo.currentIndexChanged.connect(self.on_adapter_selected)
        picker_layout.addWidget(self.adapter_combo, 1)
        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.setToolTip("Reload network settings (F5)")
        self.refresh_button.clicked.connect(lambda: self.refresh())
        picker_layout.addWidget(self.refresh_button)
        layout.addWidget(self.picker_bar)

        self.normal_margins = layout.getContentsMargins()
        self.navigator = Navigator(central)
        self.startup_step("Loading This Computer...", 0.2)
        self.adapter_tab = AdapterTab(self)
        self.routing_tab = RoutingTab(self)
        self.neighbors_tab = NeighborsTab(self)
        self.connections_tab = ConnectionsTab(self)
        self.netreset_tab = NetworkResetTab(self)
        self.startup_step("Loading Diagnostics...", 0.23)
        self.ping_tab = PingTab(self)
        self.latency_tab = LatencyTab(self)
        self.traceroute_tab = TracerouteTab(self)
        self.mtu_tab = MtuTab(self)
        self.ports_tab = PortsTab(self)
        self.iperf_tab = IperfTab(self)
        self.sweep_tab = SweepTab(self)
        self.startup_step("Loading the Network Map...", 0.27)
        self.netmap_tab = NetworkMapTab(self)
        self.switch_tab = SwitchTab(self)
        self.session_store = SessionStore()  # Shared by Terminal, SCP and RDP (and MAC Finder's SSH logins)
        self.mac_finder_tab = MacFinderTab(self)  # Searches the Network Map's crawls
        self.startup_step("Loading Discover...", 0.36)
        self.dhcp_tab = DhcpTab(self)
        self.snmp_tab = SnmpTab(self)
        self.lookup_tab = LookupTab(self)
        self.dns_servers_tab = DnsServersTab(self)
        self.web_check_tab = WebCheckTab(self)
        self.startup_step("Loading Capture & Logs...", 0.4)
        self.capture_tab = CaptureTab(self)
        self.mirror_tab = MirrorTab(self)  # The Network Map's switches, saved sessions' SSH logins, Packet Capture
        self.syslog_tab = SyslogTab(self)
        self.flows_tab = FlowsTab(self)  # Reads the Network Map's SNMP credentials for the live rate
        self.traffic_tab = TrafficTab(self)  # The Network Map's devices, credentials and monitoring record
        self.tftp_tab = TftpTab(self)
        self.subnet_tab = SubnetTab(self)
        self.snmp_config_tab = SnmpConfigTab(self)
        self.flow_config_tab = FlowConfigTab(self)
        self.startup_step("Loading ACLs & Route Maps and VPNs...", 0.52)
        self.acl_tab = AclTab(self)  # The Network Map's switches and routers, saved sessions' SSH logins
        self.vpn_tab = VpnTab(self)  # The same, and the IP Addresses page (for tunnel subnets)
        self.inventory_tab = InventoryTab(self)  # The Network Map's devices and the saved sessions
        self.wake_tab = WakeTab(self)
        self.startup_step("Loading Terminal, SCP and RDP...", 0.73)
        terminal_store = SessionFolderStore(self.session_store, TERMINAL_PROTOCOLS)
        self.terminal_tab = TerminalTab(self, terminal_store)
        self.scp_tab = ScpTab(self, terminal_store)
        self.rdp_tab = RdpTab(self, self.session_store)
        self.startup_step("Loading the Editor...", 0.76)
        self.editor_tab = EditorTab(self)  # The config archive: the Network Map's devices, saved sessions' SSH logins
        self.startup_step("Loading IP Addresses and VLANs...", 0.79)
        self.integration = Integration(self)  # The Manage pages and the map, as one
        self.ipam_tab = IpamTab(self)
        self.vlan_tab = VlanTab(self)  # Uses the IP Addresses page's databases and sync
        self.placement_tab = PlacementTab(self)  # Those and the Network Map's
        self.assets_tab = AssetsTab(self)  # Those, and the Network Map's hardware
        self.integration.connect_pages()
        sections = [
            ("This Computer", [(self.adapter_tab, "Interfaces"), (self.routing_tab, "Routing Table"),
                               (self.neighbors_tab, "ARP"), (self.connections_tab, "Connections"),
                               (self.netreset_tab, "Network Reset")]),
            ("Connect & Transfer", [(self.terminal_tab, "Terminal"), (self.scp_tab, "SCP"), (self.rdp_tab, "RDP"),
                                    (self.tftp_tab, "TFTP"), (self.wake_tab, "Wake-on-LAN")]),
            ("Discover", [(self.sweep_tab, "Sweep"), (self.switch_tab, "Switch Port"),
                          (self.mac_finder_tab, "MAC Finder"),
                          (self.dhcp_tab, "DHCP Servers"), (self.snmp_tab, "SNMP Walk")]),
            ("Diagnostics: Connectivity & Performance", [(self.ping_tab, "Ping"), (self.latency_tab, "Latency"),
                (self.traceroute_tab, "Traceroute"), (self.mtu_tab, "MTU"), (self.ports_tab, "Ports"),
                (self.iperf_tab, "iperf")]),
            ("Diagnostics: DNS & Web", [(self.lookup_tab, "DNS Lookup"), (self.dns_servers_tab, "DNS Servers"),
                                      (self.web_check_tab, "Web Check")]),
            ("Network Management", [(self.netmap_tab, "Network Map"), (self.ipam_tab, "IP Addresses"),
                (self.vlan_tab, "VLANs"), (self.placement_tab, "Subnet Placement"),
                (self.snmp_config_tab, "SNMP Config"), (self.flow_config_tab, "NetFlow Config"),
                (self.acl_tab, "ACLs & Route Maps"), (self.vpn_tab, "VPNs"),
                (self.assets_tab, "Assets"), (self.inventory_tab, "Ansible Inventory")]),
            ("Capture & Logs", [(self.capture_tab, "Packet Capture"), (self.mirror_tab, "Port Mirroring"),
                                (self.syslog_tab, "Syslog"), (self.flows_tab, "NetFlow"),
                                (self.traffic_tab, "Traffic Graphs")]),
            ("Utilities", [(self.subnet_tab, "Subnet Calculator"), (self.editor_tab, "Editor")]),
        ]
        self.all_tabs = []
        self.navigator.fixed_pages = {self.terminal_tab, self.scp_tab, self.rdp_tab}  # Their sessions pop out
        for section, pages in sections:
            self.navigator.add_section(section)
            for page, title in pages:
                self.navigator.add_page(page, title)
                self.all_tabs.append(page)
        self.navigator.currentChanged.connect(self.on_tab_changed)
        self.navigator.popOutRequested.connect(self.pop_out_tool)
        self.navigator.bringBackRequested.connect(self.bring_back_tool)
        layout.addWidget(self.navigator, 1)
        self.setCentralWidget(central)

        # Status bar: messages on the left, busy indicator and log button on the right
        self.busy_label = QLabel()
        self.busy_bar = QProgressBar()
        self.busy_bar.setRange(0, 0)  # Indeterminate
        self.busy_bar.setMaximumWidth(120)
        self.busy_bar.setMaximumHeight(14)
        log_button = QPushButton("View Log")
        log_button.setFlat(True)
        log_button.clicked.connect(self.show_log)
        from .tribe_switch import TribeButton
        self.tribe_button = TribeButton(self)  # The tribe in use, once this computer is in more than one
        self.statusBar().addPermanentWidget(self.busy_label)
        self.statusBar().addPermanentWidget(self.busy_bar)
        self.statusBar().addPermanentWidget(self.tribe_button)
        self.statusBar().addPermanentWidget(log_button)
        self.update_busy_indicator()

    def init_menus(self):
        file_menu = self.menuBar().addMenu("&File")
        file_menu.addAction("&Import Interface Profiles...", self.adapter_tab.import_profiles)
        file_menu.addAction("&Export Interface Profiles...", self.adapter_tab.export_profiles)
        file_menu.addSeparator()
        file_menu.addAction("Import Sessions from &PuTTY",
                            lambda: self.show_terminal(self.terminal_tab.manager.import_from_putty))
        file_menu.addAction("Import Sessions from &SecureCRT...",
                            lambda: self.show_terminal(self.terminal_tab.manager.import_from_securecrt))
        file_menu.addAction("Import Sessions from &Ansible...",
                            lambda: self.show_terminal(self.terminal_tab.manager.import_from_ansible))
        file_menu.addAction("Export SSH Sessions to SecureCRT...", lambda: export_securecrt(self))
        file_menu.addAction("Export Sessions to Share...", lambda: export_sessions_to_share(self, self.session_store))
        file_menu.addAction("Import Shared Sessions...", lambda: import_shared_sessions(self, self.session_store))
        file_menu.addSeparator()
        file_menu.addAction("Export NOMAD Terminal Settings and Sessions...", lambda: export_terminal(self))
        file_menu.addAction("Import NOMAD Terminal Settings and Sessions...", lambda: import_terminal(self))
        file_menu.addSeparator()
        if not self.admin:
            file_menu.addAction("Restart as &Administrator", self.restart_as_admin)
        self.start_as_admin_action = add_action(file_menu, "Always &Start as Administrator", self.set_start_as_admin)
        self.start_as_admin_action.setCheckable(True)
        file_menu.addSeparator()
        file_menu.addAction("E&xit", self.close)

        edit_menu = self.menuBar().addMenu("&Edit")
        edit_menu.addAction("New &Session...", lambda: self.show_terminal(
            lambda: self.terminal_tab.manager.new_session(self.terminal_tab.manager.selected_folder())))
        edit_menu.addAction("New &Folder...", lambda: self.show_terminal(
            lambda: self.terminal_tab.manager.new_folder(self.terminal_tab.manager.selected_folder())))
        edit_menu.addSeparator()
        edit_menu.addAction("Clear &Recent Connections", self.terminal_tab.manager.clear_recent)

        view_menu = self.menuBar().addMenu("&View")
        self.sidebar_action = QAction("Keep Tool &Drawer Open", self)
        self.sidebar_action.setCheckable(True)
        self.sidebar_action.setChecked(False)
        self.sidebar_action.setShortcut("Ctrl+B")
        self.sidebar_action.triggered.connect(self.navigator.set_sidebar_visible)
        self.navigator.sidebarToggled.connect(self.on_sidebar_toggled)
        view_menu.addAction(self.sidebar_action)
        self.addAction(self.sidebar_action)  # Ctrl+B works even while the menu is closed
        self.focus_action = QAction("&Focus Mode", self)
        self.focus_action.setCheckable(True)
        self.focus_action.setShortcut("F11")
        self.focus_action.setToolTip("Hide the sidebar, adapter bar and status bar so the page (such as a terminal "
                                     "session) gets the whole window")
        self.focus_action.triggered.connect(self.set_focus_mode)
        view_menu.addAction(self.focus_action)
        self.addAction(self.focus_action)
        self.pop_out_action = QAction("&Pop Out This Tool", self)
        self.pop_out_action.setShortcuts(["Ctrl+Shift+Return", "Ctrl+Shift+Enter"])
        self.pop_out_action.setToolTip("Move the tool showing to a window of its own (the Terminal and SCP pop out "
                                       "their sessions instead)")
        self.pop_out_action.triggered.connect(self.pop_out_current_tool)
        view_menu.addAction(self.pop_out_action)
        self.addAction(self.pop_out_action)
        self.update_pop_out_action()
        # Also beside the Terminal page's tabs; here too so it can always be reached
        layout_menu = view_menu.addMenu("Terminal &Layout")
        layout_group = QActionGroup(self)
        for key, label, _, _ in LAYOUTS:
            action = layout_menu.addAction(label, lambda key=key: self.set_terminal_layout(key))
            action.setCheckable(True)
            action.setData(key)
            layout_group.addAction(action)
        layout_menu.aboutToShow.connect(lambda: [action.setChecked(action.data() == self.terminal_tab.tabs.layout_key)
                                                 for action in layout_group.actions()])
        self.buttons_action = add_action(view_menu, "Terminal Command &Buttons", self.toggle_command_buttons)
        self.buttons_action.setCheckable(True)
        self.highlight_action = add_action(
            view_menu, "&Highlight Terminal Keywords", lambda checked: self.terminal_tab.highlights.set_enabled(checked))
        self.highlight_action.setCheckable(True)
        view_menu.addAction("Terminal &Keyword Highlighting...",
                            lambda: HighlightDialog(self, self.terminal_tab.highlights).exec_())
        view_menu.addAction("Terminal L&ogin Commands...", lambda: self.terminal_tab.edit_login_commands(self))
        view_menu.aboutToShow.connect(self.update_terminal_actions)
        bar_menu = view_menu.addMenu("Network Map &Top Bar")
        bar_group = QActionGroup(self)
        for compact, label in ((True, "&Compact"), (False, "C&lassic")):
            action = bar_menu.addAction(label, lambda compact=compact: self.netmap_tab.set_compact_top(compact))
            action.setCheckable(True)
            action.setData(compact)
            bar_group.addAction(action)
        bar_menu.aboutToShow.connect(lambda: [action.setChecked(action.data() == self.netmap_tab.compact_top)
                                              for action in bar_group.actions()])
        view_menu.addSeparator()
        text_menu = view_menu.addMenu("&Text Size")
        self.text_scale_group = QActionGroup(self)
        for scale, label in TEXT_SCALES:
            action = text_menu.addAction(label, lambda scale=scale: self.set_text_scale(scale))
            action.setCheckable(True)
            action.setData(scale)
            self.text_scale_group.addAction(action)
        text_menu.addSeparator()
        for label, shortcuts, step in (("&Larger Text", ["Ctrl+=", "Ctrl++"], 1), ("&Smaller Text", ["Ctrl+-"], -1),
                                       ("&Default Size", ["Ctrl+0"], 0)):
            action = QAction(label, self)
            action.setShortcuts(shortcuts)
            action.triggered.connect(lambda _, step=step: self.step_text_scale(step))
            text_menu.addAction(action)
            self.addAction(action)  # Shortcuts work even while the menu is closed

        tools_menu = self.menuBar().addMenu("&Tools")
        report_action = QAction("Run &Diagnostics Report...", self)
        report_action.setShortcut("Ctrl+R")
        report_action.triggered.connect(self.show_report)
        tools_menu.addAction(report_action)
        tools_menu.addSeparator()
        refresh_action = QAction("&Refresh", self)
        refresh_action.setShortcut("F5")
        refresh_action.triggered.connect(lambda: self.refresh())
        tools_menu.addAction(refresh_action)
        find_action = QAction("&Find on This Page", self)
        find_action.setShortcut("Ctrl+F")
        find_action.setToolTip("Focus the current page's main input, search or filter")
        find_action.triggered.connect(self.focus_find)
        tools_menu.addAction(find_action)
        install_workflow_shortcuts(self)
        tools_menu.addSeparator()
        tools_menu.addAction("&Flush DNS Cache", self.flush_dns)
        tools_menu.addAction("Saved Password &Protection...", lambda: self.terminal_tab.manager.show_protection())
        tools_menu.addAction("Saved &Credentials...", lambda: self.terminal_tab.manager.show_credentials())
        tools_menu.addSeparator()
        tools_menu.addAction("Services && Fire&wall...", self.show_services)
        tools_menu.addAction("&Tribe Management...", self.show_tribe_management)
        from .tribe_switch import SwitchMenu
        self.switch_tribe_menu = QMenu("S&witch Tribe", self)  # Made here, so its wrapper can't outlive it
        tools_menu.addMenu(self.switch_tribe_menu)
        self.switch_tribe_menu.setToolTip("Use another of this computer's tribes: its IPAM networks, maps and configs")
        self.tribe_switcher = SwitchMenu(self.switch_tribe_menu, self)
        tools_menu.addAction("&Map Watcher Service...", self.show_map_watcher)
        tools_menu.addAction("F&low Collector Service...", self.show_flow_collector)
        tools_menu.addAction("S&yslog Collector Service...", self.show_syslog_collector)
        tools_menu.addAction("NOMAD &Dashboard Service...", self.show_dashboard_service)
        tools_menu.addSeparator()
        tools_menu.addAction("Add &PuTTY to PATH", self.sweep_tab.add_putty_to_path)
        self.telnet_links_action = add_action(tools_menu, "Open Telnet Li&nks in NOMAD (EVE-NG Consoles)",
                                              self.set_open_telnet_links)
        self.telnet_links_action.setCheckable(True)
        self.telnet_choose_action = add_action(tools_menu, "Pick NOMAD for Telnet Links in &Windows...",
                                               self.choose_telnet_app)
        self.telnet_choose_action.setVisible(False)  # Only while Windows still wants NOMAD picked
        self.telnet_links_action.setToolTip("Open telnet:// links, such as the consoles you click in EVE-NG's web "
                                            "page, as tabs on the Terminal page instead of in PuTTY")
        tools_menu.aboutToShow.connect(self.update_telnet_links_action)
        tools_menu.addAction("Default &Browser Settings...", self.open_default_apps)
        tools_menu.addSeparator()
        tools_menu.addAction("View &Log...", self.show_log)

        help_menu = self.menuBar().addMenu("&Help")
        help_menu.addAction("&Setup Guide...", self.show_setup_guide)
        help_menu.addAction("&Keyboard Shortcuts", self.show_shortcuts)
        help_menu.addAction("What's &New...", self.show_whats_new)
        help_menu.addAction("&About", self.show_about)

    def show_terminal(self, then):
        """Switch to the Terminal page, then do something there (so what it adds is on screen)."""
        self.navigator.setCurrentWidget(self.terminal_tab)
        then()

    def show_snmp_config(self, destination="", credential=None, from_map=False, location=""):
        """The SNMP Config page, sending traps and syslog to destination, with credential or (from_map) the Network
        Map's credentials, and location (a map device's Site / Building / Room)."""
        self.navigator.setCurrentWidget(self.snmp_config_tab)
        self.snmp_config_tab.prefill(destination, credential, from_map, location)

    def show_flows(self, addresses=(), port=""):
        """The NetFlow page, on the router with one of addresses (a Network Map device's) and its port."""
        self.navigator.setCurrentWidget(self.flows_tab)
        if addresses:
            self.flows_tab.show_flows_for(addresses, port)

    def show_traffic(self, key, port=""):
        """The Traffic Graphs page, on a Network Map device's port (its first link's when no port's given)."""
        self.traffic_tab.show_port(key, port)  # First: showing it then reads that port's history
        self.navigator.setCurrentWidget(self.traffic_tab)

    def show_flow_config(self, routers=(), ports=(), destination=""):
        """The NetFlow Config page, sending flows to destination (this computer when not given) from routers."""
        self.navigator.setCurrentWidget(self.flow_config_tab)
        self.flow_config_tab.prefill(routers, ports, destination)

    def show_acls(self, device=None, acl="", port=""):
        """The ACLs page, with the Network Map device's ACLs (read now if they haven't been): acl, or the one on
        port."""
        self.navigator.setCurrentWidget(self.acl_tab)
        self.acl_tab.prefill(device or "", acl, port)

    def show_vpns(self, devices=(), new=False):
        """The VPNs page with Network Map routers chosen and read (their VPNs shown), or (new) a new VPN between
        them."""
        self.navigator.setCurrentWidget(self.vpn_tab)
        self.vpn_tab.prefill(list(devices), new)

    def show_editor(self, path=""):
        """The Editor page, with a file opened in it (when given)."""
        self.navigator.setCurrentWidget(self.editor_tab)
        if path:
            self.editor_tab.open_file(path)

    def dragEnterEvent(self, event):
        """Files dropped on the window (anywhere a page doesn't take them itself) open in the Editor."""
        if event.mimeData().hasUrls() and any(url.isLocalFile() for url in event.mimeData().urls()):
            event.acceptProposedAction()
        else:
            super().dragEnterEvent(event)

    def dropEvent(self, event):
        paths = [url.toLocalFile() for url in event.mimeData().urls() if url.isLocalFile()]
        paths = [path for path in paths if os.path.isfile(path)]
        if not paths:
            super().dropEvent(event)
            return
        event.acceptProposedAction()
        self.navigator.setCurrentWidget(self.editor_tab)
        for path in paths:
            self.editor_tab.open_file(path)

    def show_mirror(self, source=None, ports=(), vlan=0, dest=None, dest_port="", host=""):
        """The Port Mirroring page, filled in from the Network Map: mirror ports (or a VLAN, or a host's port) of
        source, or to dest's dest_port."""
        self.navigator.setCurrentWidget(self.mirror_tab)
        if host:
            self.mirror_tab.mirror_host(host)
        else:
            self.mirror_tab.prefill(source, ports, vlan, dest, dest_port)

    # ----------------------------------------------------------------- Settings

    def startup_step(self, message, progress):
        """Say on the splash what's loading, while the window is built."""
        log.debug("Startup: %s", message)
        if self.splash is not None:
            self.splash.step(message, progress)

    def restore_settings(self):
        geometry = self.settings.value("window/geometry")
        if geometry is not None:
            self.restoreGeometry(geometry)
        self.saved_adapter_name = self.settings.value("window/adapter", "", str)
        self.set_text_scale(self.text_scale)  # Applied before the pages were built: this ticks it in the menu
        self.show_start_as_admin(self.settings.value(START_AS_ADMIN_SETTING, False, bool)
                                 or self.elevated_for_other is not None)
        self.navigator.restore_settings(self.settings)
        self.navigator.setCurrentWidget(self.adapter_tab)  # Always start on Interfaces rather than the last tab used
        for tab in self.all_tabs:
            tab.restore_settings(self.settings)

    def save_settings(self):
        self.settings.setValue("window/geometry", self.saveGeometry())
        self.navigator.save_settings(self.settings)
        self.settings.setValue(OPEN_SETTING, [window.title for window in self.navigator.popped.values()])
        for window in self.navigator.popped.values():
            window.save_geometry()
        adapter = self.current_adapter()
        if adapter is not None:
            self.settings.setValue("window/adapter", adapter.name)
        for tab in self.all_tabs:
            tab.save_settings(self.settings)
        self.settings.sync()

    def closeEvent(self, event):
        if not self.terminal_tab.confirm_close() or not self.scp_tab.confirm_close() or \
                not self.editor_tab.confirm_close():
            event.ignore()
            return
        log.info("Closing NOMAD")
        set_app_closing()  # Threads still busy get a moment each, then are left to the end of the process
        started = time.monotonic()
        steps = []  # (seconds, what)

        def timed(what, step):
            began = time.monotonic()
            try:
                step()
            except Exception:  # One page failing to shut down mustn't keep NOMAD open
                log.exception("Closing: %s failed", what)
            steps.append((time.monotonic() - began, what))

        timed("saving settings", self.save_settings)
        timed("the tribe banner", self.tribe_banner.stop)
        timed("the services banner", self.service_banner.stop)
        for window in list(self.navigator.popped.values()):  # Their pages back first, to shut down with the rest
            window.closing_app = True
            timed(f"the popped-out {window.title} window", window.close)
        for tab in self.all_tabs:
            timed(self.navigator.title(tab) or type(tab).__name__, tab.shutdown)
        slow = sorted((step for step in steps if step[0] >= 0.1), key=lambda step: -step[0])
        log.info("Closed in %.1f s%s", time.monotonic() - started,
                 (": " + ", ".join(f"{what} {seconds:.1f} s" for seconds, what in slow)) if slow else "")
        super().closeEvent(event)

    # ----------------------------------------------------------------- Text size

    def set_text_scale(self, scale):
        """Change the size of all text (saved for next time)."""
        scale = closest_text_scale(scale)
        self.text_scale = scale
        set_text_scale(QApplication.instance(), scale)
        for action in self.text_scale_group.actions():
            action.setChecked(action.data() == scale)
        self.settings.setValue("view/text_scale", scale)

    def step_text_scale(self, step):
        """Go one size larger (step 1) or smaller (-1), or back to the default (0)."""
        scales = [choice for choice, _ in TEXT_SCALES]
        if step == 0:
            self.set_text_scale(DEFAULT_TEXT_SCALE)
        else:
            index = scales.index(self.text_scale) + step
            self.set_text_scale(scales[max(0, min(len(scales) - 1, index))])

    def set_focus_mode(self, on):
        """Give the current page the whole window: no sidebar, adapter bar, banner, status bar or session list."""
        on = bool(on)
        self.focus_action.setChecked(on)
        for page in (self.terminal_tab, self.scp_tab):
            page.focus_button.setChecked(on)
        if on == self.focus_mode:
            return
        self.focus_mode = on
        self.navigator.set_navigation_hidden(on)
        self.picker_bar.setVisible(not on)
        self.admin_banner.setVisible(not on and not self.admin)
        self.tribe_banner.set_focused(on)
        self.service_banner.set_focused(on)
        self.statusBar().setVisible(not on)
        self.central_layout.setContentsMargins(*((0, 0, 0, 0) if on else self.normal_margins))
        for page in (self.terminal_tab, self.scp_tab):
            if on:
                page.set_manager_visible(False, remember=False)
            else:
                page.show_page(page.stack.currentIndex())
        if on:
            self.show_status("Focus mode: press F11 to bring everything back.", "info")

    def update_terminal_actions(self):
        tabs = self.terminal_tab.tabs
        self.buttons_action.setChecked(tabs.command_bar is not None and tabs.command_bar.isVisibleTo(tabs))
        self.highlight_action.setChecked(self.terminal_tab.highlights.enabled)

    def toggle_command_buttons(self, visible):
        self.terminal_tab.tabs.show_command_bar(visible)
        self.navigator.setCurrentWidget(self.terminal_tab)

    def set_terminal_layout(self, key):
        self.terminal_tab.tabs.set_layout(key)
        self.navigator.setCurrentWidget(self.terminal_tab)

    # ----------------------------------------------------------------- Tools popped out to windows of their own

    def pop_out_tool(self, page):
        """Move a tool's page to a window of its own (or bring its window forward if it's popped out already)."""
        if page in self.navigator.popped:
            self.navigator.popped[page].show_window()
            return
        if not self.navigator.can_pop_out(page):
            return
        window = ToolWindow(self, page, self.navigator.title(page))
        self.navigator.detach(page, window)
        window.open()
        log.info("Popped out %s", window.title)

    def pop_out_current_tool(self):
        self.pop_out_tool(self.navigator.currentWidget())

    def bring_back_tool(self, page):
        window = self.navigator.popped.get(page)
        if window is not None:
            window.close()  # tool_window_closed puts the page back

    def tool_window_closed(self, window):
        """A tool's window is closing: its page goes back in the main window, shown there unless NOMAD is closing."""
        self.navigator.attach(window.page)
        if not window.closing_app:
            self.navigator.setCurrentWidget(window.page)
            self.bring_to_front()
        log.info("Brought %s back to the main window", window.title)

    def restore_tool_windows(self):
        """Pop out again the tools that were popped out when NOMAD last closed."""
        titles = self.settings.value(OPEN_SETTING, [])
        if isinstance(titles, str):
            titles = [titles]
        for title in titles or []:
            page = self.navigator.page_titled(title)
            if page is not None:
                self.pop_out_tool(page)
        if titles:
            self.activateWindow()

    def update_pop_out_action(self):
        """Ctrl+Shift+Enter pops out the tool showing; on the Terminal and SCP pages it's theirs, for a session."""
        self.pop_out_action.setEnabled(self.navigator.can_pop_out(self.navigator.currentWidget()))

    def is_page_showing(self, page):
        """Whether a page is on screen: the main window's current page, or popped out to a window of its own."""
        return page is self.navigator.currentWidget() or page in self.navigator.popped

    def on_sidebar_toggled(self, visible):
        self.sidebar_action.setChecked(visible)
        self.settings.setValue("view/sidebar", visible)

    # ----------------------------------------------------------------- Snapshot and adapter picker

    def refresh(self, then=None):
        """Reload the network snapshot in the background, then call then() (if given)."""
        if then is not None:
            self.refresh_callbacks.append(then)
        if self.refreshing:
            self.refresh_pending = True
            return
        self.refreshing = True
        self.set_busy("refresh", "Reading network settings")
        run_in_background(load_snapshot, self.on_snapshot_loaded, self.on_snapshot_failed)

    def on_snapshot_loaded(self, snapshot):
        self.refreshing = False
        self.clear_busy("refresh")
        if self.refresh_pending:  # Something changed while loading; load again before notifying
            self.refresh_pending = False
            self.refresh()
            return
        self.snapshot = snapshot
        self.last_refresh = time.monotonic()
        self.update_adapter_picker()
        self.snapshot_changed.emit(snapshot)
        self.run_refresh_callbacks()
        self.schedule_dhcp_recheck()

    def schedule_dhcp_recheck(self):
        """Windows gets a DHCP lease a few seconds after the change that asked for it, so look again shortly."""
        if self.recheck_scheduled or time.monotonic() > self.settle_until:
            return
        if any(adapter.awaiting_dhcp for adapter in self.snapshot.real_adapters()):
            self.recheck_scheduled = True
            QTimer.singleShot(DHCP_RECHECK_MILLISECONDS, self.dhcp_recheck)

    def dhcp_recheck(self):
        self.recheck_scheduled = False
        self.refresh()

    def on_snapshot_failed(self, error):
        self.refreshing = False
        self.clear_busy("refresh")
        self.refresh_pending = False
        self.show_status(f"Couldn't read network settings: {error}", "error")
        self.run_refresh_callbacks()

    def run_refresh_callbacks(self):
        callbacks, self.refresh_callbacks = self.refresh_callbacks, []
        for callback in callbacks:
            callback()

    def update_adapter_picker(self):
        combo = self.adapter_combo
        previous = combo.currentData()
        combo.blockSignals(True)
        combo.clear()
        for adapter in self.snapshot.real_adapters():
            combo.addItem(adapter.picker_label(), adapter.index)
            combo.setItemData(combo.count() - 1, adapter.description, Qt.ToolTipRole)
        index = combo.findData(previous) if previous is not None else -1
        if index < 0 and self.saved_adapter_name:
            saved = self.snapshot.adapter_by_name(self.saved_adapter_name)
            index = combo.findData(saved.index) if saved else -1
        combo.setCurrentIndex(max(index, 0) if combo.count() else -1)
        combo.blockSignals(False)
        if combo.currentData() != previous:
            self.adapter_changed.emit(self.current_adapter())

    def on_adapter_selected(self):
        adapter = self.current_adapter()
        if adapter is not None:
            self.saved_adapter_name = adapter.name
        self.adapter_changed.emit(adapter)

    def current_adapter(self):
        return self.snapshot.adapters.get(self.adapter_combo.currentData())

    def on_tab_changed(self, index):
        self.page_shown(self.navigator.widget(index))
        if hasattr(self, "pop_out_action"):  # Not while the pages are first added
            self.update_pop_out_action()

    def page_shown(self, widget):
        """Refresh data that may have changed outside the app when switching to a page that shows it (in the main
        window, or its own)."""
        if widget in (self.adapter_tab, self.routing_tab):
            if time.monotonic() - self.last_refresh > AUTO_REFRESH_AFTER_SECONDS:
                self.refresh()
        elif widget in (self.neighbors_tab, self.connections_tab, self.netreset_tab):
            widget.refresh_if_stale()
        self.connections_tab.update_timer()  # Auto refresh only while its page is showing

    # ----------------------------------------------------------------- Changes, admin and status

    def require_admin(self, action):
        """Return True if running as administrator; otherwise offer to restart elevated."""
        if self.admin:
            return True
        reply = QMessageBox.question(
            self, "Administrator Rights Needed",
            f"{action} needs administrator rights.\n\nRestart {APP_NAME} as administrator now? "
            "Your window layout and inputs will be kept.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes)
        if reply == QMessageBox.Yes:
            self.restart_as_admin()
        return False

    def show_tribe_management(self):
        from .tribe_dialog import TribeDialog  # Loads pywin32 only when it's needed
        TribeDialog(self).exec_()

    def tribe_key(self):
        """The key NOMAD uses for the tribe on this computer, or None (safe on a worker thread)."""
        return current_key(self.admin)

    def tribe_key_changed(self, origin=None):
        """A page saved or forgot the tribe key: the other pages that use the tribe start again with it."""
        if origin is not self.netmap_tab:
            self.netmap_tab.tribe_key_changed()
        if origin is not self.ipam_tab and self.ipam_tab.local_store is not None:  # Opened: else it's read later
            self.ipam_tab.connect_team()
            self.ipam_tab.fill_networks()  # The tribe's networks shown now are another tribe's (or none)
        if origin is not self.editor_tab:
            self.editor_tab.tribe_key_changed()
        self.tribe_banner.check()
        self.tribe_button.refresh()

    def confirm_leave_tribe(self, parent):
        """Ask, then stop using the tribe on this computer, showing the steps (Tools > Tribe Management is the one
        place to leave). Returns whether it left."""
        from .tribe_leave_dialog import disconnect_from_tribe
        leaving = self.tribe_key()
        left = disconnect_from_tribe(parent, self)
        if left:
            self.editor_tab.tribe_key_changed()  # Back to this computer's config archive
            if leaving is not None and leaving.role != ADMIN:
                remove_tribe_copies(leaving.server_id)  # Emptied already: the files go too
            self.tribe_banner.check()
            self.tribe_button.refresh()
        return left

    def show_services(self):
        from .services_dialog import ServicesDialog  # Loads pywin32 only when it's needed
        ServicesDialog(self).exec_()
        self.service_banner.check()  # It may have updated some

    def update_services(self, keys):
        """The banner's Update Now: update these services with the settings they have (no service's own window),
        showing each one's progress in a window."""
        from .. import services_catalog
        from .service_update_dialog import ServiceUpdateDialog
        from .service_updates import ServiceUpdater
        if self.service_updater is None:
            self.service_updater = ServiceUpdater(self, self)
            self.service_updater.finished.connect(self.services_updated)
        entries = [entry for entry in services_catalog.SERVICES if entry.key in keys]
        if not entries or self.service_updater.running:
            return
        if self.service_update_dialog is not None:  # The last one's, still open
            self.service_update_dialog.close()
            self.service_update_dialog.deleteLater()
        self.service_update_dialog = ServiceUpdateDialog(self, entries, self.service_updater)
        self.service_update_dialog.show()
        if self.service_updater.update(entries):
            self.service_banner.set_updating(True)

    def services_updated(self, problems):
        self.service_banner.set_updating(False, problems)

    def show_syslog_collector(self):
        from .syslog_service_dialog import SyslogCollectorDialog  # Loads pywin32 only when it's needed
        SyslogCollectorDialog(self, self.syslog_tab).exec_()
        self.syslog_tab.service_changed()

    def show_flow_collector(self):
        from .flow_service_dialog import FlowCollectorDialog  # Loads pywin32 only when it's needed
        FlowCollectorDialog(self, self.flows_tab).exec_()
        self.flows_tab.check_source()

    def show_map_watcher(self):
        from .watch_service_dialog import MapWatcherDialog  # Loads pywin32 only when it's needed
        MapWatcherDialog(self).exec_()

    def show_dashboard_service(self):
        from .dashboard_dialog import DashboardDialog  # Loads pywin32 only when it's needed
        DashboardDialog(self).exec_()

    def show_start_as_admin(self, on):
        self.start_as_admin_action.setChecked(on)
        self.start_as_admin_check.setChecked(on)

    def set_start_as_admin(self, on, offer_restart=True):
        """Always Start as Administrator ticked or unticked (File menu, the banner, or the Setup Guide): saved for
        main() to read next time. Ticked without the rights now, it offers to restart with them (not from the Setup
        Guide, which would close)."""
        if self.elevated_for_other is not None:
            self.show_start_as_admin(True)
            QMessageBox.information(
                self, "Always Start as Administrator",
                f"This copy of {APP_NAME} runs as {account_name()}, whose login was given for administrator rights, "
                f"so it can't change how {APP_NAME} starts for {self.elevated_for_other}.\n\nTo stop starting as "
                f"administrator, hold Shift while {APP_NAME} starts (or answer No when Windows asks for the rights): "
                "it then starts without them, and File > Always Start as Administrator can be unticked there.")
            return
        self.settings.setValue(START_AS_ADMIN_SETTING, bool(on))
        self.show_start_as_admin(bool(on))
        log.info("Always start as administrator: %s", "on" if on else "off")
        if on and not self.admin and offer_restart:
            reply = QMessageBox.question(
                self, "Always Start as Administrator",
                f"{APP_NAME} will start as administrator from now on (hold Shift while it starts to start without "
                "administrator rights for once).\n\nRestart as administrator now? Your window layout and inputs will "
                "be kept.", QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes)
            if reply == QMessageBox.Yes:
                self.restart_as_admin()

    def update_telnet_links_action(self):
        status = TelnetLinks().status()
        self.telnet_links_action.setChecked(status.taken)
        self.telnet_choose_action.setVisible(status.needs_choosing)

    def set_open_telnet_links(self, on):
        """Tools > Open Telnet Links in NOMAD ticked or unticked: make NOMAD Windows' telnet app (so a console
        clicked in EVE-NG opens as a tab here), or give telnet links back to what had them (see link_handler)."""
        links = TelnetLinks()
        if self.elevated_for_other is not None:
            self.update_telnet_links_action()
            QMessageBox.information(
                self, TELNET_LINKS_TITLE, f"This copy of {APP_NAME} runs as {account_name()}, whose login was given "
                f"for administrator rights, so it can't change which app opens links for "
                f"{self.elevated_for_other}.\n\nHold Shift while {APP_NAME} starts to start it without administrator "
                "rights, then try again.")
            return
        before = links.status()
        try:
            if on:
                links.take_over(current_command())
            else:
                links.give_back()
        except OSError as error:
            log.warning("Couldn't change which app opens telnet links: %s", error)
            self.update_telnet_links_action()
            QMessageBox.critical(self, TELNET_LINKS_TITLE,
                                 f"Couldn't change which app opens telnet:// links:\n\n{error}")
            return
        status = links.status()
        self.update_telnet_links_action()
        if not on:
            if status.taken or not is_picker(status.command):
                QMessageBox.information(self, TELNET_LINKS_TITLE, f"telnet:// links open in {status.owner} again, "
                                        "as before.")
                return
            # NOMAD was picked in Windows, which programs can't undo: Windows asks again at the next link
            reply = QMessageBox.question(
                self, TELNET_LINKS_TITLE, f"NOMAD no longer opens telnet:// links. Windows still has NOMAD picked, "
                f"so it will ask which app to use the next time you click a node: pick {before_owner(before)} and "
                "click Always.\n\nOr set TELNET in Windows Default apps now. Open Default apps?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes)
            if reply == QMessageBox.Yes:
                try:
                    os.startfile("ms-settings:defaultapps")
                except OSError as error:
                    QMessageBox.critical(self, TELNET_LINKS_TITLE, f"Couldn't open Windows Default apps:\n\n{error}")
            return
        if status.needs_choosing:
            self.choose_telnet_app(status)
            return
        QMessageBox.information(
            self, TELNET_LINKS_TITLE, "NOMAD now opens telnet:// links as tabs on the Terminal page. In EVE-NG, pick "
            "Native console, then click a node to open its console here."
            + (f"\n\nBefore, {before.owner} opened them. Untick this to give them back." if before.command and
               not before.taken else "")
            + "\n\nIn Firefox, check that Settings > Applications > telnet is set to Use system default.")

    def choose_telnet_app(self, status=None):
        """NOMAD is set up for telnet:// links, but Windows wants the person to pick it once (Windows doesn't let
        programs make that choice): say how, and offer Default apps on NOMAD's page."""
        status = status if status else TelnetLinks().status()  # From the menu, status is its checked flag
        if not status.needs_choosing:
            self.update_telnet_links_action()
            QMessageBox.information(self, TELNET_LINKS_TITLE, "Windows already opens telnet:// links with NOMAD.")
            return
        reply = QMessageBox.question(
            self, TELNET_LINKS_TITLE, "NOMAD is set up to open telnet:// links. Windows wants you to pick NOMAD once "
            "yourself, since it doesn't let programs do that"
            + (f" (it's set to {status.overridden_by} now)" if status.overridden_by else "") + ".\n\n"
            "Either:\n"
            "- Click a node in EVE-NG. When Windows asks how to open it, pick NOMAD and click Always.\n"
            "- Or, in Windows Default apps, set TELNET to NOMAD.\n\n"
            "Open Default apps now?", QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes)
        if reply != QMessageBox.Yes:
            return
        try:
            open_telnet_default_apps()
        except OSError as error:
            QMessageBox.critical(self, TELNET_LINKS_TITLE, f"Couldn't open Windows Default apps:\n\n{error}")

    def open_pending_links(self):
        """Open the telnet:// links this copy was started for or other copies handed over."""
        if self.instance_server is None:
            return
        for link in self.instance_server.take_links():
            self.open_console_link(link)

    def open_console_link(self, link):
        """A telnet:// link (an EVE-NG console clicked in a browser): a Terminal tab for it, in front."""
        try:
            host, port = parse_console_link(link)
        except ValueError as error:
            self.show_status(f"Couldn't open the link: {error}", "warning", 15000)
            return
        log.info("Opening the console link %s", link)
        view = self.terminal_tab.open_console_link(host, port)
        if view in self.terminal_tab.tabs.views():  # Not in a pop-out window, which comes to the front itself
            self.bring_to_front()

    def bring_to_front(self):
        """Another copy was opened: show this one instead (restored if minimized, kept maximized if it was)."""
        if self.isMinimized():
            self.setWindowState(self.windowState() & ~Qt.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()

    def restart_as_admin(self):
        self.save_settings()
        if relaunch_as_admin([RESTARTED_FLAG]):
            if self.instance_server is not None:
                self.instance_server.close()  # Copies opened from now on start on their own, as the new one is
            log.info("Closing NOMAD to restart it as administrator")
            set_app_closing()  # As closing does: threads still busy get a moment each
            for tab in self.all_tabs:
                tab.shutdown()
            self.hide()
            QApplication.quit()
        else:
            self.show_status("Restarting as administrator was cancelled.", "warning")

    def run_change(self, description, function, on_success=None, on_error=None, needs_admin=True):
        """Run a system change in the background, then refresh the snapshot.

        on_success(result) runs after the refresh, so tabs see the new state. Errors go to
        on_error(exception) if given, otherwise to an error dialog. Returns False if not started.
        """
        if needs_admin and not self.require_admin(description):
            return False
        if self.change_running:
            QMessageBox.information(self, "Please Wait", f"Wait for \"{self.change_running}\" to finish first.")
            return False
        self.change_running = description
        self.set_busy("change", description)
        log.info("Starting: %s", description)

        def succeeded(result):
            self.change_running = None
            self.clear_busy("change")
            log.info("Finished: %s", description)
            self.settle_until = time.monotonic() + DHCP_SETTLE_SECONDS
            self.refresh(then=(lambda: on_success(result)) if on_success else None)

        def failed(error):
            self.change_running = None
            self.clear_busy("change")
            log.error("%s failed: %s", description, error)
            self.settle_until = time.monotonic() + DHCP_SETTLE_SECONDS
            self.refresh()
            if on_error:
                on_error(error)
            else:
                QMessageBox.critical(self, "Error", f"{description} failed:\n\n{error}")

        run_in_background(function, succeeded, failed)
        return True

    def set_busy(self, key, text):
        self.busy_reasons[key] = text
        self.update_busy_indicator()

    def clear_busy(self, key):
        self.busy_reasons.pop(key, None)
        self.update_busy_indicator()

    def update_busy_indicator(self):
        busy = bool(self.busy_reasons)
        self.busy_bar.setVisible(busy)
        self.busy_label.setText(" · ".join(self.busy_reasons.values()) + "..." if busy else "")
        self.refresh_button.setEnabled(not self.refreshing)

    def show_status(self, message, kind="success", timeout=10000):
        """A message on the status bar, and on a popped-out tool's when that window is the one in use."""
        show_status_on(self.statusBar(), message, kind, timeout)
        for window in self.navigator.popped.values():
            if window.isActiveWindow():
                window.show_status(message, kind, timeout)
        log.info("Status: %s", message)

    # ----------------------------------------------------------------- Menu actions

    def flush_dns(self):
        self.run_change("Flushing the DNS cache", flush_dns,
                        on_success=lambda _: self.show_status("DNS cache flushed."))

    def show_report(self):
        adapter = self.current_adapter()
        if adapter is None:
            QMessageBox.information(self, "Diagnostics Report", "Choose an adapter to check first.")
            return
        ReportDialog(self, adapter).exec_()

    def wake_device(self, mac, name=""):
        """Open the Wake-on-LAN tab with a device filled in (from the Sweep and ARP tabs)."""
        self.navigator.setCurrentWidget(self.wake_tab)
        self.wake_tab.wake_device(mac, name)

    def focus_find(self):
        """Ctrl+F: the current page's search, filter or primary input."""
        page = self.navigator.currentWidget()
        if hasattr(page, "focus_find"):
            page.focus_find()
        else:
            self.show_status("This page has nothing to search.", "info", 3000)

    def show_log(self):
        if self.log_dialog is None or not self.log_dialog.isVisible():
            self.log_dialog = LogDialog(self, self.memory_log_handler)
        self.log_dialog.show()
        self.log_dialog.raise_()
        self.log_dialog.activateWindow()

    def open_default_apps(self):
        """Windows Settings page for choosing the browser that the Sweep tab's Open in Browser uses."""
        try:
            os.startfile("ms-settings:defaultapps")
        except OSError as error:
            QMessageBox.critical(self, "Default Apps", f"Couldn't open Windows Default Apps settings:\n\n{error}")

    def show_shortcuts(self, page_title=None):
        if getattr(self, "shortcut_guide", None) is None:
            self.shortcut_guide = ShortcutGuide(self)
        if not isinstance(page_title, str):
            page_title = self.navigator.title(self.navigator.currentWidget())
        self.shortcut_guide.show_for_page(page_title)

    def show_about(self):
        AboutDialog(self).exec_()

    def show_whats_new(self):
        WhatsNewDialog(self).exec_()

    def show_setup_guide(self):
        from .setup_guide import SetupGuide
        SetupGuide(self).exec_()

    def offer_setup_guide(self):
        """The first time NOMAD starts with nothing set up, open the Setup Guide (once only)."""
        from .setup_guide import offer_setup_guide
        # This timer can fire inside splash.finish(), which waits for the window to show with events running; the
        # guide's exec_() would then hold finish() up, leaving the splash (always on top) over the guide
        if self.splash is not None:
            self.splash.close()
        offer_setup_guide(self)
