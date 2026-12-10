"""Shared test set-up: free the Qt objects each test left for deletion, let go of keys a test left held, and keep the
map monitor off the network, and keep the NOMAD services installed on this computer out of the tests.

Tests end with window.deleteLater() and processEvents(), but outside a running event loop processEvents() doesn't
carry out deferred deletes: every test's windows stayed alive until the interpreter shut down, and freeing them all
then crashed now and then (a Windows access violation after the last test, with every test passed).

QTest.keyClick(widget, key, Qt.ShiftModifier) ends with Shift's release still carrying Shift, so Qt thinks Shift (or
Ctrl, or Alt) is held into every later test: there, selectRow() on a multi-select table extends (or toggles) the
selection instead of choosing one row.
"""
import pytest


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item, nextitem):
    yield
    try:
        from PyQt5.QtCore import QCoreApplication, QEvent, Qt
        from PyQt5.QtTest import QTest
        from PyQt5.QtWidgets import QApplication, QWidget
    except ImportError:
        return
    app = QCoreApplication.instance()
    if app is not None:
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
    if isinstance(app, QApplication) and app.keyboardModifiers():
        QTest.keyRelease(QWidget(), Qt.Key_Shift)  # A release with no modifiers: nothing's held now


class _NoSnmp:
    """Stands in for SnmpClient where a page reads devices in the background on its own (the map's monitor looking
    for IP SLA probes): no packets leave a test, and every device is silent."""

    def __init__(self, host, *args, **kwargs):
        from nomad.snmp import SnmpError
        raise SnmpError(f"No answer from {host} (tests don't use the network).")


@pytest.fixture(autouse=True)
def _no_nomad_services(monkeypatch, tmp_path):
    """Tests see no NOMAD service on this computer, whatever is installed on it: a Flow or Syslog Collector really
    running here would otherwise be read instead of the test's own data, and the Map Watcher's folders
    (in ProgramData) are a test's own. Monitoring records go in the test's folder too. Tests about the services
    stand in for them themselves."""
    monkeypatch.setenv("ProgramData", str(tmp_path / "ProgramData"))
    try:  # Backups' device logins are the test's own, not this computer's
        from nomad.configs import logins as backup_logins
        monkeypatch.setattr(backup_logins, "default_path", lambda: str(tmp_path / backup_logins.FILE_NAME))
    except ImportError:
        pass
    try:
        from nomad.netmap import monitor_record
        records = tmp_path / "monitoring-records"
        monkeypatch.setattr(monitor_record, "records_dir", lambda: records.mkdir(exist_ok=True) or records)
    except ImportError:
        pass
    try:
        from nomad.syslogs import service as syslog_service
        from nomad.ui import flows_tab, service_banner, syslog_tab
    except ImportError:
        return
    monkeypatch.setattr(service_banner, "find_behind", lambda: [])
    monkeypatch.setattr(syslog_service, "running", lambda: False)
    monkeypatch.setattr(flows_tab, "service_state", lambda: "Not installed")
    monkeypatch.setattr(syslog_tab, "service_state", lambda: "Not installed")


@pytest.fixture(autouse=True)
def _own_traffic_store():
    """NOMAD's own traffic history (one for the whole program) is opened afresh in each test's folder."""
    try:
        from nomad.netmap import traffic_history
    except ImportError:
        yield
        return
    traffic_history.close_own_store()
    yield
    traffic_history.close_own_store()


@pytest.fixture(autouse=True)
def _no_monitor_snmp(monkeypatch):
    try:
        from nomad.ui import netmap_monitor
    except ImportError:
        return
    monkeypatch.setattr(netmap_monitor, "SnmpClient", _NoSnmp)


@pytest.fixture(autouse=True)
def _own_tribes(monkeypatch, tmp_path):
    """The tribes this computer is in (their saved keys) and the copies of their data are the test's own: never the
    ones in this account's NOMAD folders."""
    try:
        from nomad.ipam import client
    except ImportError:
        return
    folder = tmp_path.parent / f"{tmp_path.name}-tribes"  # Beside the test's folder, which stays as it leaves it

    def made():
        folder.mkdir(exist_ok=True)
        return folder

    monkeypatch.setattr(client, "settings_path", lambda: made() / client.SETTINGS_FILE)
    monkeypatch.setattr(client, "tribes_path", lambda: made() / client.TRIBES_FILE)
    monkeypatch.setattr(client, "log_dir", made)
