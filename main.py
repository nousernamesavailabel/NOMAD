"""NOMAD: Network Operations, Monitoring And Diagnostics.

Run with:  python Main.py   (or pythonw Main.py to avoid a console window)
"""
import ctypes
import logging
import os
import sys
import traceback

from PyQt5.QtCore import QSettings, QTimer
from PyQt5.QtWidgets import QApplication, QMessageBox

from nomad import __version__
from nomad.link_handler import keep_links_current
from nomad.logs import log_file_path, setup_logging
from nomad.system import (APP_NAME, ELEVATED_FOR_FLAG, LEGACY_APP_NAME, RESTARTED_FLAG, account_name, elevated_for,
                          is_admin, relaunch_as_admin, shift_held)
from nomad.ui.hang_watchdog import FREEZES_FILE, HangWatchdog, window_context
from nomad.ui.icon import app_icon
from nomad.terminal.console_links import (OPEN_URL_FLAG, link_argument, link_only_arguments, link_text,
                                          parse_console_link)
from nomad.ui.single_instance import (InstanceServer, bring_to_front, find_running_copy, hang_up, needs_asking,
                                      send_link)
from nomad.ui.splash import StartupSplash, close_bootloader_splash
from nomad.ui.theme import apply_theme
from nomad.ui.yes_default import install_yes_by_default

START_AS_ADMIN_SETTING = "startup/as_administrator"  # The same as MainWindow's, read before it's loaded

log = logging.getLogger("nomad")


def install_exception_hook():
    """Log unexpected errors and show them, instead of PyQt aborting the whole app."""
    def handle(exception_type, exception, trace):
        log.critical("Unhandled error:\n%s", "".join(traceback.format_exception(exception_type, exception, trace)))
        if QApplication.instance() is not None:
            QMessageBox.critical(None, "Unexpected Error",
                                 f"Something went wrong: {exception}\n\nDetails are in the log:\n{log_file_path()}")
    sys.excepthook = handle


def migrate_settings():
    """Copy window settings saved under the app's old name, the first time the new name is used."""
    settings = QSettings()
    if settings.allKeys():
        return
    legacy = QSettings(LEGACY_APP_NAME, LEGACY_APP_NAME)
    for key in legacy.allKeys():
        settings.setValue(key, legacy.value(key))
    if legacy.allKeys():
        log.info("Copied settings from %s", LEGACY_APP_NAME)


def hand_over_to_open_copy(splash, admin):
    """If NOMAD is open already, show it instead of starting another. Asks first when it's another version, or
    this copy has administrator rights it hasn't. Returns (handed over: stop here, another copy stays open)."""
    running, socket = find_running_copy()
    if running is None:
        return False, False
    if needs_asking(running, __version__, admin):
        splash.hide()
        if running.version != __version__:
            text = (f"{APP_NAME} {running.version} is already open"
                    f"{' as administrator' if running.admin else ''}.\n\nSwitch to it, or open {APP_NAME} "
                    f"{__version__} as well?")
            other = f"Open {__version__} Too"
        else:
            text = (f"{APP_NAME} is already open without administrator rights.\n\nSwitch to it, or open this copy, "
                    "as administrator, as well? (To have just the one with the rights, close the open one first.)")
            other = "Open as Administrator Too"
        box = QMessageBox(QMessageBox.Question, APP_NAME, text)
        switch = box.addButton("Switch to It", QMessageBox.AcceptRole)
        box.addButton(other, QMessageBox.ActionRole)
        box.setDefaultButton(switch)
        box.setEscapeButton(switch)
        box.exec_()
        if box.clickedButton() is not switch:
            hang_up(socket)
            log.info("%s %s is open too", APP_NAME, running.version)
            splash.show()
            return False, True
    log.info("%s is already open: showing it instead", APP_NAME)
    bring_to_front(socket)
    return True, True


def read_link():
    """The telnet:// link this copy was started for (--open-url, from a browser), checked: (link, problem). link is
    None without one, or with one NOMAD won't open (problem then says why)."""
    text = link_argument(sys.argv)
    if text is None:
        return None, ""
    try:
        return link_text(*parse_console_link(text)), ""
    except ValueError as error:
        log.warning("Not opening the link %r: %s", text[:300], error)
        return None, str(error)


def hand_link_to_open_copy(link):
    """If NOMAD is open already, have it open link, without asking even when it's another version (a click on a
    console shouldn't bring up a question). Returns whether it was handed over."""
    running, socket = find_running_copy()
    if running is None:
        return False
    log.info("%s is already open: handing it the link", APP_NAME)
    send_link(socket, link)
    return True


def start_as_admin_wanted():
    """Always Start as Administrator is on, and Shift isn't held to start without the rights this once."""
    if not QSettings().value(START_AS_ADMIN_SETTING, False, bool):
        return False
    if shift_held():
        log.info("Shift held: starting without administrator rights this once")
        return False
    return True


def main():
    """Main entry point for the application."""
    if OPEN_URL_FLAG in sys.argv:  # Started by a browser for a link: nothing else on the command line counts
        sys.argv[:] = link_only_arguments(sys.argv)
    service = next((argument for argument in sys.argv[1:] if argument.endswith("-service")), None)
    if service is not None:  # Started by Windows as one of NOMAD's services: note which NOMAD it runs
        from nomad.service_versions import note_started
        note_started(service)
    if "--ipam-service" in sys.argv:  # Started by Windows as the NOMAD IPAM Server service
        from nomad.ipam.service import run_service_dispatcher
        run_service_dispatcher()
        return
    if "--map-watcher-service" in sys.argv:  # Started by Windows as the NOMAD Map Watcher service
        from nomad.netmap.watch_service import run_service_dispatcher
        run_service_dispatcher()
        return
    if "--map-watcher" in sys.argv:  # The Map Watcher in this console, for trying it out or troubleshooting
        from nomad.netmap.watch_service import run_in_foreground
        run_in_foreground()
        return
    if "--flow-collector-service" in sys.argv:  # Started by Windows as the NOMAD Flow Collector service
        from nomad.flows.service import run_service_dispatcher
        run_service_dispatcher()
        return
    if "--flow-collector" in sys.argv:  # The Flow Collector in this console, for trying it out or troubleshooting
        from nomad.flows.service import run_in_foreground
        run_in_foreground()
        return
    if "--syslog-collector-service" in sys.argv:  # Started by Windows as the NOMAD Syslog Collector service
        from nomad.syslogs.service import run_service_dispatcher
        run_service_dispatcher()
        return
    if "--syslog-collector" in sys.argv:  # The Syslog Collector in this console, for trying it out or troubleshooting
        from nomad.syslogs.service import run_in_foreground
        run_in_foreground()
        return
    if "--dashboard-service" in sys.argv:  # Started by Windows as the NOMAD Dashboard service
        from nomad.dashboard.service import run_service_dispatcher
        run_service_dispatcher()
        return
    if "--dashboard" in sys.argv:  # The NOMAD Dashboard in this console, for trying it out or troubleshooting
        from nomad.dashboard.service import run_in_foreground
        run_in_foreground()
        return
    if "--ipam-server" in sys.argv:  # The IPAM server in this console, for trying it out or troubleshooting
        from nomad.ipam.server import run_in_foreground
        run_in_foreground()
        return
    memory_log_handler = setup_logging()
    install_exception_hook()
    log.info("Starting %s %s", APP_NAME, __version__)
    if sys.platform == "win32":
        # Show NOMAD's own icon on the taskbar instead of grouping it under python.exe
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("NOMAD.NOMAD")
    app = QApplication(sys.argv)
    app.setOrganizationName(APP_NAME)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    migrate_settings()
    apply_theme(app)
    install_yes_by_default(app)
    app.setWindowIcon(app_icon())
    link, link_problem = read_link()
    if link is not None and RESTARTED_FLAG not in sys.argv and hand_link_to_open_copy(link):
        close_bootloader_splash()
        return
    if link_problem:
        close_bootloader_splash()
        QMessageBox.warning(None, APP_NAME, f"NOMAD couldn't open the link.\n\n{link_problem}")
    # Up as soon as Qt is: the packaged exe's own splash (shown while it unpacks) looks the same and goes now
    splash = StartupSplash()
    splash.show()
    app.processEvents()  # Nothing else exists yet to run
    close_bootloader_splash()

    admin = is_admin()
    other_copy_open = False
    if RESTARTED_FLAG not in sys.argv:  # Not started by a copy that's closing, which would be handed over to
        handed_over, other_copy_open = hand_over_to_open_copy(splash, admin)
        if handed_over:
            return
    declined = False
    if not admin and start_as_admin_wanted():
        splash.step("Asking for administrator rights...")
        if relaunch_as_admin([RESTARTED_FLAG, ELEVATED_FOR_FLAG + account_name()]):
            log.info("Started again as administrator")
            return
        declined = True
        log.info("Administrator rights declined: starting without them")

    instance_server = InstanceServer(__version__, admin, app)
    if not other_copy_open:  # Opening NOMAD again shows this copy (while the other is open, that one answers)
        instance_server.listen()
    app.aboutToQuit.connect(instance_server.close)
    splash.step("Loading...", 0.05)
    log.debug("Startup: loading the pages' code")
    from nomad.ui.main_window import MainWindow  # Imported once the splash is up: it loads every page's code
    window = MainWindow(memory_log_handler, splash, elevated_for(sys.argv))
    window.instance_server = instance_server
    instance_server.show_requested.connect(window.bring_to_front)
    if link is not None:
        instance_server.add_link(link)
    instance_server.link_received.connect(window.open_pending_links)
    splash.step("Opening...", 1.0)
    window.show()
    splash.finish(window)
    window.splash = None
    if declined:
        window.show_status("Started without administrator rights: Windows' prompt for them was answered No. "
                           "File > Always Start as Administrator turns asking off.", "warning", 30000)
    # Freezes of 2 seconds or more are written to the log, with what NOMAD was doing (from once the window's up)
    watchdog = HangWatchdog(lambda: window_context(window), freezes_path=str(log_file_path().with_name(FREEZES_FILE)))
    QTimer.singleShot(0, watchdog.start)
    QTimer.singleShot(0, window.open_pending_links)  # The link this copy was started for, and any handed over
    if window.elevated_for_other is None:  # Otherwise it's another account's registry
        keep_links_current()
    code = app.exec_()
    watchdog.stop()
    log.info("%s closed", APP_NAME)
    end_process(code)


def end_process(code):
    """End NOMAD now. Threads stopped while closing that are still finishing (a wait on the tribe server, an SSH
    connection closing) would otherwise hold the process open, or crash Qt when they're freed while running."""
    logging.shutdown()
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream is not None:
                stream.flush()
        except (OSError, ValueError):
            pass
    os._exit(code)


if __name__ == "__main__":
    main()
