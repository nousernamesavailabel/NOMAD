import json
import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PyQt5.QtCore import QSettings, Qt
from PyQt5.QtWidgets import QApplication, QDialog, QMessageBox, QWidget

from nomad.terminal import ansible_import
from nomad.terminal.ansible_import import RANGE_WARNING, SKIP_PROTOCOL, AnsibleImportError, Vaulted, \
    default_folder, expand_pattern, folders_for, host_notes, make_hosts, read_inventory, shared_sessions, \
    split_port, stale_sessions
from nomad.terminal.sessions import AUTH_PASSWORD, RDP, SSH, TELNET, Credential, Session, SessionStore
from nomad.terminal.share import REPLACE, SKIP, ImportChoice, import_shared
from nomad.ui import ansible_import_dialog
from nomad.ui.ansible_import_dialog import AnsibleImportDialog, LAST_PATH_KEY

INI = """
# A comment
jump1 ansible_host=10.9.9.9

[site1:children]
core
access

[core]
core-sw[1:2].corp ansible_host="{{ inventory_hostname_short }}.mgmt"

[access]
acc-[a:c] ansible_port=2222
10.0.0.[1:3]:2200

[ios:children]
core
[ios:vars]
ansible_network_os=cisco.ios.ios
ansible_connection=ansible.netcommon.network_cli
ansible_password=secret

[windows]
win1 ansible_connection=winrm ansible_port=5986 ansible_user=Administrator

[fw]
pa1 ansible_connection=httpapi ansible_port=443 snmp_location="Rack 4" api_key=zzz

[containers]
box1 ansible_connection=community.docker.docker

[legacy]
old-sw ansible_connection=telnet ansible_port=2323
"""

YAML = """
all:
  vars:
    ansible_user: netops
  children:
    dc:
      children:
        leafs:
          hosts:
            leaf[01:02]:
              ansible_host: "10.1.1.{{ idx }}"
            leaf03:
              ansible_host: "{{ mgmt_prefix }}.3"
          vars:
            mgmt_prefix: 10.1.2
        spines:
          hosts:
            spine1: {ansible_host: 10.1.0.1, secret_thing: !vault "$ANSIBLE_VAULT;1.1;AES256\\n3131"}
    ungrouped:
      hosts:
        lone:
"""


def write(folder, name, text):
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return str(path)


def hosts_by_name(path):
    return {host.name: host for host in make_hosts(read_inventory(path))}


@pytest.fixture
def parent(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication([])
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.IniFormat)
    monkeypatch.setattr(ansible_import_dialog, "remembered", lambda: settings)
    widget = QWidget()
    yield widget
    for dialog in widget.findChildren(QDialog):
        dialog.close()
    widget.close()
    widget.deleteLater()
    app.processEvents()


@pytest.fixture
def store(tmp_path):
    return SessionStore(str(tmp_path / "sessions.json"))


# ----------------------------------------------------------------- Reading inventories

def test_ini_groups_ranges_ports_and_templates(tmp_path):
    hosts = hosts_by_name(write(tmp_path, "hosts", INI))
    assert sorted(hosts) == sorted(["jump1", "core-sw1.corp", "core-sw2.corp", "acc-a", "acc-b", "acc-c", "10.0.0.1",
                                    "10.0.0.2", "10.0.0.3", "win1", "pa1", "box1", "old-sw"])
    assert hosts["jump1"].address == "10.9.9.9" and folders_for(hosts["jump1"]) == [""]
    core = hosts["core-sw1.corp"]
    assert core.address == "core-sw1.mgmt" and core.network_os == "cisco.ios.ios"
    assert folders_for(core) == ["site1/core", "ios/core"]
    assert hosts["acc-b"].port_for(SSH) == 2222 and hosts["10.0.0.2"].port_for(SSH) == 2200
    assert folders_for(hosts["10.0.0.3"]) == ["site1/access"]


def test_connections_pick_the_protocol_and_port(tmp_path):
    hosts = hosts_by_name(write(tmp_path, "hosts", INI))
    win = hosts["win1"]
    assert win.protocol == RDP and win.port_for(RDP) == 3389 and win.user == "Administrator"  # Not WinRM's 5986
    assert hosts["pa1"].protocol == SSH and hosts["pa1"].port_for(SSH) == 22  # 443 is the API's port
    assert hosts["box1"].protocol == SKIP_PROTOCOL
    assert hosts["old-sw"].protocol == TELNET and hosts["old-sw"].port_for(TELNET) == 2323
    assert hosts["core-sw1.corp"].port_for(TELNET) == 23


def test_left_out_groups_merge_into_the_fuller_folder(tmp_path):
    core = hosts_by_name(write(tmp_path, "hosts", INI))["core-sw1.corp"]
    assert folders_for(core, {"ios"}) == ["site1/core"]
    assert folders_for(core, {"site1"}) == ["ios/core"]  # core reached through ios, site1 gives no folder
    assert folders_for(core, {"core"}) == ["site1", "ios"]
    assert folders_for(core, {"core", "site1", "ios"}) == [""]


def test_notes_keep_secrets_out(tmp_path):
    hosts = hosts_by_name(write(tmp_path, "hosts", INI))
    notes = host_notes(hosts["pa1"], "C:\\inv\\hosts", when=0)
    assert "snmp_location: Rack 4" in notes and "Groups: fw" in notes and "C:\\inv\\hosts" in notes
    assert "zzz" not in notes and "api_key" not in notes
    core = host_notes(hosts["core-sw1.corp"])
    assert "ansible_network_os: cisco.ios.ios" in core and "secret" not in core  # Group vars aren't host notes


def test_yaml_nesting_templates_and_vault(tmp_path):
    hosts = hosts_by_name(write(tmp_path, "inventory.yml", YAML))
    assert hosts["leaf01"].address == "leaf01"  # {{ idx }} isn't set: the name instead, and flagged
    assert any("can't fill in" in problem for problem in hosts["leaf01"].problems)
    assert hosts["leaf03"].address == "10.1.2.3"  # From the group's vars
    assert hosts["spine1"].address == "10.1.0.1" and hosts["spine1"].user == "netops"
    assert "secret_thing" not in host_notes(hosts["spine1"])
    assert folders_for(hosts["leaf02"]) == ["dc/leafs"] and folders_for(hosts["lone"]) == [""]


def test_list_json(tmp_path):
    data = {"_meta": {"hostvars": {"r1": {"ansible_host": "1.1.1.1", "ansible_user": "ops"}, "r2": {}}},
            "all": {"children": ["ungrouped", "routers"]}, "routers": {"hosts": ["r1"], "vars": {"x": 1}},
            "ungrouped": {"hosts": ["r2"]}}
    hosts = hosts_by_name(write(tmp_path, "inv.json", json.dumps(data)))
    assert hosts["r1"].address == "1.1.1.1" and hosts["r1"].user == "ops"
    assert folders_for(hosts["r1"]) == ["routers"] and folders_for(hosts["r2"]) == [""]


def test_folder_with_group_vars_and_host_vars(tmp_path):
    folder = tmp_path / "prod"
    write(folder, "hosts.yml", "routers:\n  hosts:\n    r1:\n  vars:\n    ansible_user: from-inventory\n")
    write(folder, "more", "[switches]\nsw1\n")
    write(folder, "README.md", "[nothing]\nnot-a-host\n")
    write(folder, "ansible.cfg", "[defaults]\ninventory = hosts.yml\n")
    write(folder, "group_vars/routers/main.yml", "ansible_user: from-group-vars\n")
    write(folder, "group_vars/all.yml", "ansible_connection: network_cli\n")
    write(folder, "host_vars/sw1.yml", "ansible_host: 10.2.0.1\n")
    write(folder, "host_vars/r1.yml", "$ANSIBLE_VAULT;1.1;AES256\n6162\n")
    inventory = read_inventory(str(folder))
    hosts = {host.name: host for host in make_hosts(inventory)}
    assert sorted(hosts) == ["r1", "sw1"]
    assert hosts["r1"].user == "from-group-vars" and hosts["sw1"].address == "10.2.0.1"
    assert hosts["sw1"].connection == "network_cli"
    assert any("Vault" in warning for warning in inventory.warnings)
    assert default_folder(str(folder)) == "Ansible/prod"
    assert default_folder(str(folder / "hosts.yml")) == "Ansible/prod"
    assert default_folder(str(folder / "more")) == "Ansible/more"


def test_vault_encrypted_inventory_and_plugin_configs(tmp_path):
    with pytest.raises(AnsibleImportError, match="no hosts"):
        read_inventory(write(tmp_path, "secret.yml", "$ANSIBLE_VAULT;1.1;AES256\n6162\n"))
    with pytest.raises(AnsibleImportError, match="ansible-inventory"):
        read_inventory(write(tmp_path, "aws_ec2.yml", "plugin: amazon.aws.aws_ec2\nregions: [us-east-1]\n"))
    with pytest.raises(AnsibleImportError, match="isn't valid YAML"):
        read_inventory(write(tmp_path, "bad.yml", "all:\n  hosts: [unclosed\n"))
    with pytest.raises(AnsibleImportError, match="doesn't exist"):
        read_inventory(str(tmp_path / "missing.yml"))


def test_yaml_tags_never_run_anything(tmp_path):
    marker = tmp_path / "ran"
    text = ("all:\n  hosts:\n    h1:\n      ansible_host: !!python/object/apply:os.system "
            f"['echo > \"{marker}\"']\n      note: !unsafe '{{{{ not_a_template }}}}'\n")
    hosts = hosts_by_name(write(tmp_path, "evil.yml", text))
    assert not marker.exists()
    assert "h1" in hosts


def test_ranges_and_ports():
    assert expand_pattern("web[01:03].corp") == ["web01.corp", "web02.corp", "web03.corp"]
    assert expand_pattern("sw[1:9:4]") == ["sw1", "sw5", "sw9"]
    assert expand_pattern("[a:c]-[1:2]") == ["a-1", "a-2", "b-1", "b-2", "c-1", "c-2"]
    with pytest.raises(AnsibleImportError):
        expand_pattern("h[1:99999999]")
    with pytest.raises(AnsibleImportError):
        expand_pattern("h[5:1]")
    assert split_port("sw1:2222") == ("sw1", 2222)
    assert split_port("web[01:20]") == ("web[01:20]", 0)
    assert split_port("10.0.0.[1:5]:22") == ("10.0.0.[1:5]", 22)
    assert split_port("fe80::1") == ("fe80::1", 0)
    assert split_port("[2001:db8::1]:830") == ("2001:db8::1", 830)


def test_a_big_range_is_flagged(tmp_path):
    inventory = read_inventory(write(tmp_path, "hosts", f"[lab]\nh[1:{RANGE_WARNING + 1}]\n"))
    assert len(inventory.hosts) == RANGE_WARNING + 1
    assert any("makes" in warning for warning in inventory.warnings)


def test_bad_lines_are_warnings_not_failures(tmp_path):
    inventory = read_inventory(write(tmp_path, "hosts", "[g]\nok1\nbad[9:1]\n[g:vars]\nnot a var\n[x:weird]\nh\n"))
    assert list(inventory.hosts) == ["ok1"]
    assert len(inventory.warnings) == 3


# ----------------------------------------------------------------- Importing

def test_import_then_sync(tmp_path, store):
    path = write(tmp_path, "hosts", INI)
    hosts = hosts_by_name(path)
    tacacs = Credential("TACACS", username="jsmith", saved_password=store.vault.protect("pw"))
    store.credentials.put(tacacs)
    choices = []
    for name in ("core-sw1.corp", "win1", "jump1"):
        host = hosts[name]
        for copy in shared_sessions(host, host.protocol, notes="n"):
            choices.append(ImportChoice(copy, tacacs.id if name == "core-sw1.corp" else "", username=host.user))
    result = import_shared(store, choices, "Ansible/hosts")
    assert result.added == 4 and result.with_credential == 2 and result.asking == 2
    saved = {(session.folder, session.name): session for session in store.sessions}
    assert set(saved) == {("Ansible/hosts/site1/core", "core-sw1.corp"), ("Ansible/hosts/ios/core", "core-sw1.corp"),
                          ("Ansible/hosts/windows", "win1"), ("Ansible/hosts", "jump1")}
    assert saved[("Ansible/hosts/site1/core", "core-sw1.corp")].username == "jsmith"
    win = saved[("Ansible/hosts/windows", "win1")]
    assert win.protocol == RDP and win.username == "Administrator" and win.auth == AUTH_PASSWORD
    assert store.rdp_folders >= {"Ansible/hosts"}

    # Again, with jump1 gone from the inventory: it's the one stale session, deleted only when asked
    win.username = "mine"
    keep = []
    again = []
    for name in ("core-sw1.corp", "win1"):
        host = hosts[name]
        for copy in shared_sessions(host, host.protocol):
            from nomad.terminal.share import existing_match
            match = existing_match(store, copy.session, "Ansible/hosts")
            keep.append(match.id)
            again.append(ImportChoice(copy, "", REPLACE if name == "win1" else SKIP))
    stale = stale_sessions(store, "Ansible/hosts", set(keep))
    assert [session.name for session in stale] == ["jump1"]
    result = import_shared(store, again, "Ansible/hosts", delete_ids={session.id for session in stale})
    assert (result.added, result.replaced, result.skipped, result.deleted) == (0, 1, 2, 1)
    names = sorted(session.name for session in store.sessions)
    assert names == ["core-sw1.corp", "core-sw1.corp", "win1"]
    assert next(session for session in store.sessions if session.name == "win1").username == "mine"


def test_stale_sessions_only_inside_the_folder(store):
    inside = Session("a", host="1.1.1.1", folder="Ansible/x/core")
    outside = Session("b", host="1.1.1.2", folder="Ansible/xy")
    store.sessions = [inside, outside]
    assert stale_sessions(store, "ansible/X", set()) == [inside]
    assert stale_sessions(store, "", set()) == []


# ----------------------------------------------------------------- The dialog

def make_dialog(parent, store, path, folder=None):
    return AnsibleImportDialog(parent, store, path, folder)


def row_of(dialog, name):
    return next(row for row in dialog.rows if row.host.name == name)


def test_dialog_imports_with_folders_protocols_and_credentials(parent, store, tmp_path):
    path = write(tmp_path / "lab", "hosts", INI)
    tacacs = Credential("TACACS", username="jsmith", saved_password=store.vault.protect("pw"))
    store.credentials.put(tacacs)
    dialog = make_dialog(parent, store, path)
    assert dialog.prefix() == "Ansible/lab" and len(dialog.rows) == 13
    assert row_of(dialog, "box1").copies == []  # Skipped: a docker container
    # Leave the ios group out: core switches only in site1/core
    item = next(item for item in dialog.group_items() if item.data(0, Qt.UserRole) == "ios")
    item.setCheckState(0, Qt.Unchecked)
    assert [copy.session.folder for copy in row_of(dialog, "core-sw1.corp").copies] == ["site1/core"]
    assert all(other.checkState(0) == Qt.Unchecked for other in dialog.group_items()
               if other.data(0, Qt.UserRole) == "ios")
    # Every host in access over Telnet, by group
    dialog.set_protocol([row for row in dialog.rows if "access" in row.host.groups], TELNET)
    assert row_of(dialog, "acc-a").combo is None and row_of(dialog, "acc-a").copies[0].session.port == 23
    dialog.all_combo.setCurrentIndex(dialog.all_combo.findData(tacacs.id))
    dialog.set_included([row_of(dialog, "pa1")], False)
    dialog.do_import()
    assert dialog.result() == QDialog.Accepted
    saved = {(session.folder, session.name): session for session in store.sessions}
    assert ("Ansible/lab/fw", "pa1") not in saved
    assert saved[("Ansible/lab/site1/core", "core-sw1.corp")].credential_id == tacacs.id
    assert saved[("Ansible/lab/site1/access", "acc-a")].protocol == TELNET
    assert saved[("Ansible/lab/windows", "win1")].protocol == RDP
    assert "Imported from the Ansible inventory" in saved[("Ansible/lab", "jump1")].notes
    assert ansible_import_dialog.remembered().value(LAST_PATH_KEY) == os.path.normpath(path)


def test_dialog_sync_lists_and_deletes_stale_sessions(parent, store, tmp_path, monkeypatch):
    path = write(tmp_path, "hosts", "[core]\nsw1\nsw2\n")
    first = make_dialog(parent, store, path)
    first.do_import()
    assert len(store.sessions) == 2
    store.put(Session("mine", host="10.5.5.5", folder="Elsewhere"))
    write(tmp_path, "hosts", "[core]\nsw1\nsw3\n")
    second = make_dialog(parent, store, "")  # Starts from the inventory imported last
    assert second.path == os.path.normpath(path)
    assert not second.stale_box.isHidden() and second.stale_list.count() == 1
    assert row_of(second, "sw1").saved and not row_of(second, "sw3").saved
    item = second.stale_list.item(0)
    assert item.checkState() == Qt.Unchecked and "sw2" in item.text()
    item.setCheckState(Qt.Checked)
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.Yes)
    second.do_import()
    assert sorted(session.name for session in store.sessions) == ["mine", "sw1", "sw3"]
    assert second.import_result.deleted == 1 and second.import_result.skipped == 1


def test_dialog_from_a_folder_imports_into_it(parent, store, tmp_path):
    path = write(tmp_path, "hosts", "[core]\nsw1\n")
    dialog = make_dialog(parent, store, path, folder="Site A")
    assert dialog.prefix() == "Site A"
    dialog.do_import()
    assert [(session.folder, session.name) for session in store.sessions] == [("Site A/core", "sw1")]


def test_dialog_with_a_bad_file_says_why(parent, store, tmp_path, monkeypatch):
    shown = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *args, **kwargs: shown.append(args[2]))
    dialog = make_dialog(parent, store, "")
    assert not dialog.import_button.isEnabled()
    assert not dialog.load(write(tmp_path, "empty.yml", "---\n"))
    assert shown and "no hosts" in shown[0]


def test_vaulted_marker_is_never_text():
    assert isinstance(ansible_import.VAULTED, Vaulted)


def test_nomad_own_inventories_read_back_the_same_in_both_formats(tmp_path):
    from nomad.inventory import INI as INI_FORMAT, YAML as YAML_FORMAT, Entry, Options, build, render
    from nomad.netmap.model import FIREWALL, SWITCH
    entries = [
        Entry(key="t:core", name="core-sw1.corp.example", address="10.0.0.1", kind=SWITCH, detected="ios",
              location=["HQ", "Bldg A"], username="admin", from_map=True, from_session=True),
        Entry(key="t:fw", name="pa-fw1", address="10.0.0.5", kind=FIREWALL, detected="panos", from_map=True),
        Entry(key="t:lab", name="lab box", address="198.51.100.7", port=2222, folder="Lab", from_session=True),
    ]
    built = build(entries, Options(username="netops"))
    results = []
    for fmt, name in ((YAML_FORMAT, "nomad.yml"), (INI_FORMAT, "nomad.ini")):
        hosts = hosts_by_name(write(tmp_path, name, render(built, fmt)))
        results.append({name: (host.address, host.port_for(host.protocol), host.user, host.protocol,
                               tuple(folders_for(host, {"switches", "firewalls", "cisco_ios", "panos"})))
                        for name, host in hosts.items()})
    assert results[0] == results[1]
    assert results[0]["core-sw1"] == ("10.0.0.1", 22, "admin", SSH, ("hq/hq_bldg_a",))
    assert results[0]["pa-fw1"] == ("10.0.0.5", 22, "netops", SSH, ("",))
    assert results[0]["lab-box"] == ("198.51.100.7", 2222, "netops", SSH, ("lab",))
