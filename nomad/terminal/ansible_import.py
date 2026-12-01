"""Reading an Ansible inventory into terminal sessions: YAML and INI inventory files, the JSON `ansible-inventory --list`
prints (which also covers dynamic inventories, already run on a control node), and inventory folders with their
group_vars/ and host_vars/.

Everything read is untrusted data: YAML is read with the safe loader only, nothing is run, and templates are filled in
only where they name a variable outright ("{{ inventory_hostname }}.corp"). Anything with filters or logic is left as
written and flagged. Vault-encrypted values and files are skipped, and no password, key file or token is ever read
into a session: a host's ansible_user only fills in the user name.

A host becomes one session in every group it's in (the group's folder, with the group's parents above it), so the
sessions sit in the same folders the inventory's groups do; a host in no group goes in the top folder. The sessions
can then be moved, ticked and unticked by hand (Arrangement), and those changes are kept per inventory so importing it
again later lands everything in the same place.
"""
import ast
import json
import os
import re
import shlex
import time
from dataclasses import dataclass, field

import yaml

from .sessions import DEFAULT_PORTS, RDP, SSH, TELNET, Session, normalize_folder
from .share import MAX_NOTES, MAX_SESSIONS, SharedSession

SKIP_PROTOCOL = "Skip"
CHOICES = (SSH, TELNET, RDP, SKIP_PROTOCOL)  # What a host can become
ROOT_FOLDER = "Ansible"
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_FILES = 2000  # Inventory files and vars files read from one folder
MAX_HOSTS = 20000  # Hosts in one inventory (each may make several sessions; MAX_SESSIONS caps the import)
RANGE_WARNING = 500  # One host pattern making more hosts than this is worth a second look
MAX_RANGE = 10000  # One host pattern making more than this is read as a mistake, not expanded
MAX_PATHS = 20  # Folders one group can be in (a group with several parents is in each)
TEMPLATE_DEPTH = 5
FILE_FILTER = "Ansible inventories (*.yml *.yaml *.ini *.json *.cfg hosts *);;All files (*)"

# Ansible leaves these out when reading an inventory folder (REJECT_EXTS and INVENTORY_IGNORE_EXTS)
IGNORED_SUFFIXES = (".pyc", ".pyo", ".swp", ".bak", "~", ".rpm", ".md", ".txt", ".rst", ".orig", ".cfg", ".retry",
                    ".py", ".sh", ".ps1", ".exe")
VARS_SUFFIXES = ("", ".yml", ".yaml", ".json")
VARS_FOLDERS = ("group_vars", "host_vars")
SPECIAL_GROUPS = ("all", "ungrouped")

# What ansible_connection says about how to reach a host's command line
SSH_CONNECTIONS = {"network_cli", "ssh", "paramiko", "paramiko_ssh", "libssh", "smart"}
API_CONNECTIONS = {"netconf", "httpapi"}  # They reach the device another way, but it has an SSH command line
WINDOWS_CONNECTIONS = {"winrm", "psrp"}
NO_LOGIN_CONNECTIONS = {"local", "docker", "podman", "chroot", "lxd", "lxc", "jail", "zone", "kubectl", "buildah",
                        "qubes", "saltstack", "funcd", "iocage", "incus", "nspawn", "machinectl", "aws_ssm", "vmware_tools"}

USED_VARS = {"ansible_host", "ansible_ssh_host", "ansible_port", "ansible_ssh_port", "ansible_user", "ansible_ssh_user",
             "ansible_connection", "ansible_network_os"}
SECRET_WORDS = re.compile(r"pass|secret|token|key|cred|community|psk|auth|private|cert|vault|otp|pin\b|salt",
                          re.IGNORECASE)
TEMPLATE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
TEMPLATE_MARK = re.compile(r"\{\{|\{%|\{#")
RANGE = re.compile(r"\[([0-9A-Za-z]+):([0-9A-Za-z]+)(?::(\d+))?\]")


class AnsibleImportError(Exception):
    pass


class TooManyHosts(AnsibleImportError):
    """More hosts than NOMAD imports at once: the whole read stops, not just the one file."""


class Vaulted:
    """A !vault value: encrypted with Ansible Vault, so never read."""

    def __repr__(self):
        return "<vaulted>"


VAULTED = Vaulted()


class InventoryLoader(yaml.SafeLoader):
    """YAML's safe loader, knowing Ansible's own tags: !vault (kept out) and !unsafe (taken as plain text)."""


def _vault(loader, node):
    return VAULTED


def _unsafe(loader, node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    return VAULTED  # An !unsafe list or mapping: nothing a session needs


def _unknown(loader, suffix, node):
    """Any other tag (!!python/object and the like): its plain value, never what the tag asks for."""
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_mapping(node, deep=True)


InventoryLoader.add_constructor("!vault", _vault)
InventoryLoader.add_constructor("!vault-encrypted", _vault)
InventoryLoader.add_constructor("!unsafe", _unsafe)
InventoryLoader.add_multi_constructor("!", _unknown)
InventoryLoader.add_multi_constructor("tag:yaml.org,2002:python/", _unknown)


# ----------------------------------------------------------------- The inventory

@dataclass
class Group:
    name: str
    hosts: list = field(default_factory=list)  # Host names directly in it, in the order read
    children: list = field(default_factory=list)  # Group names
    vars: dict = field(default_factory=dict)


@dataclass
class Host:
    name: str
    vars: dict = field(default_factory=dict)  # Its own: from its inventory line and host_vars
    port: int = 0  # From "name:port" in the inventory


@dataclass
class Inventory:
    groups: dict = field(default_factory=dict)  # Name -> Group, "all" and "ungrouped" included
    hosts: dict = field(default_factory=dict)  # Name -> Host
    sources: list = field(default_factory=list)  # Files read
    warnings: list = field(default_factory=list)
    _cache: dict = field(default_factory=dict, repr=False)  # Worked out from the groups; cleared when they change

    def group(self, name):
        name = str(name).strip()
        if name not in self.groups:
            self.groups[name] = Group(name)
            self._cache.clear()
        return self.groups[name]

    def add_host(self, name, group_name, variables=None, port=0):
        host = self.hosts.get(name)
        if host is None:
            if len(self.hosts) >= MAX_HOSTS:
                raise TooManyHosts(f"The inventory has more than {MAX_HOSTS} hosts; NOMAD imports up to "
                                         f"{MAX_HOSTS} at once.")
            host = self.hosts[name] = Host(name)
        if port and not host.port:
            host.port = port
        if variables:
            host.vars.update(variables)
        group = self.group(group_name)
        if name not in group.hosts:
            group.hosts.append(name)
            self._cache.clear()
        return host

    def add_child(self, parent, child):
        parent_group, child_group = self.group(parent), self.group(child)
        if child_group.name not in parent_group.children and child_group.name != parent_group.name:
            parent_group.children.append(child_group.name)
            self._cache.clear()

    def warn(self, text):
        if text not in self.warnings:
            self.warnings.append(text)

    # --- Group structure

    def parents(self):
        """Group name -> its parent groups' names ("all" for a group nothing else holds)."""
        if "parents" in self._cache:
            return self._cache["parents"]
        parents = self._cache["parents"] = {name: [] for name in self.groups}
        for group in self.groups.values():
            for child in group.children:
                if child != "all":
                    parents.setdefault(child, []).append(group.name)
        for name, found in parents.items():
            if name != "all" and not found:
                found.append("all")
        return parents

    def membership(self):
        """Host name -> the groups it's directly in."""
        if "membership" not in self._cache:
            membership = {}
            for group in self.groups.values():
                for host in group.hosts:
                    membership.setdefault(host, []).append(group.name)
            self._cache["membership"] = membership
        return self._cache["membership"]

    def finish(self):
        """Ansible's own tidying: every group is under "all", and a host in no group is in "ungrouped"."""
        self.group("all")
        self.group("ungrouped")
        parents = self.parents()
        for name in self.groups:
            if name != "all" and parents.get(name) == ["all"] and name not in self.groups["all"].children:
                self.groups["all"].children.append(name)
        grouped = {host for group in self.groups.values() if group.name not in SPECIAL_GROUPS for host in group.hosts}
        for name in self.hosts:
            if name not in grouped and name not in self.groups["ungrouped"].hosts:
                self.groups["ungrouped"].hosts.append(name)
        ungrouped = self.groups["ungrouped"]
        ungrouped.hosts = [name for name in ungrouped.hosts if name not in grouped]
        self.groups["all"].hosts = [name for name in self.groups["all"].hosts if name not in grouped]
        self._cache.clear()

    def paths(self, name, _seen=()):
        """Every chain of groups from the top down to this one, such as [["site1", "core"]] ("all" left out)."""
        if name in SPECIAL_GROUPS:
            return [[]]
        if name in _seen:
            return []  # A loop (Ansible refuses these): cut it
        result = []
        for parent in self.parents().get(name, ["all"]):
            for path in self.paths(parent, (*_seen, name)):
                result.append([*path, name])
                if len(result) >= MAX_PATHS:
                    return result
        return result or [[name]]

    def depth(self, name, _seen=()):
        depths = self._cache.setdefault("depth", {})
        if name in depths:
            return depths[name]
        if name == "all" or name in _seen:
            return 0
        depth = 1 + max((self.depth(parent, (*_seen, name)) for parent in self.parents().get(name, ["all"])),
                        default=0)
        if not _seen:
            depths[name] = depth
        return depth

    def host_groups(self, host_name):
        """The groups a host is in, directly or through a child group (as Ansible's group_names, plus "all")."""
        direct = self.direct_groups(host_name)
        parents = self.parents()
        found, queue = [], list(direct)
        while queue:
            name = queue.pop(0)
            if name in found:
                continue
            found.append(name)
            queue.extend(parents.get(name, []))
        if "all" not in found:
            found.append("all")
        return found

    def direct_groups(self, host_name):
        return list(self.membership().get(host_name, []))

    def host_vars(self, host_name):
        """A host's variables merged as Ansible does: "all", then groups from the top down (deeper wins, then
        ansible_group_priority, then name), then the host's own."""
        groups = self.host_groups(host_name)
        order = sorted(groups, key=lambda name: (self.depth(name), _priority(self.groups.get(name)), name))
        merged = {}
        for name in order:
            group = self.groups.get(name)
            if group is not None:
                merged.update(group.vars)
        merged.update(self.hosts[host_name].vars)
        return merged


def _priority(group):
    if group is None:
        return 1
    value = group.vars.get("ansible_group_priority", 1)
    try:
        return int(value)
    except (TypeError, ValueError):
        return 1


# ----------------------------------------------------------------- Host patterns

def expand_pattern(pattern):
    """A host pattern's names: "web[01:03].corp" -> web01.corp, web02.corp, web03.corp; "[a:c]-sw" -> a-sw...
    Raises AnsibleImportError for a range too big to be meant."""
    match = RANGE.search(pattern)
    if match is None:
        return [pattern]
    start, end, step = match.group(1), match.group(2), int(match.group(3) or 1)
    if step < 1:
        raise AnsibleImportError(f"{pattern}: a range's step must be 1 or more.")
    before, after = pattern[:match.start()], pattern[match.end():]
    if start.isdigit() and end.isdigit():
        first, last = int(start), int(end)
        if last < first:
            raise AnsibleImportError(f"{pattern}: the range ends before it starts.")
        if (last - first) // step + 1 > MAX_RANGE:
            raise AnsibleImportError(f"{pattern} would make more than {MAX_RANGE} hosts.")
        width = len(start) if start.startswith("0") and len(start) > 1 else 0
        values = [str(number).zfill(width) for number in range(first, last + 1, step)]
    elif len(start) == 1 and len(end) == 1 and start.isalpha() and end.isalpha():
        if ord(end) < ord(start):
            raise AnsibleImportError(f"{pattern}: the range ends before it starts.")
        values = [chr(code) for code in range(ord(start), ord(end) + 1, step)]
    else:
        raise AnsibleImportError(f"{pattern}: a range is numbers ([01:20]) or single letters ([a:f]).")
    names = []
    for value in values:
        for rest in expand_pattern(after):
            names.append(f"{before}{value}{rest}")
            if len(names) > MAX_RANGE:
                raise AnsibleImportError(f"{pattern} would make more than {MAX_RANGE} hosts.")
    return names


def split_port(pattern):
    """("name", port) from "name:port", "[v6 address]:port", or a bare name or IPv6 address (port 0)."""
    pattern = pattern.strip()
    bracketed = re.fullmatch(r"\[([0-9A-Fa-f:.%]+)\](?::(\d+))?", pattern)
    if bracketed and ":" in bracketed.group(1):
        return bracketed.group(1), int(bracketed.group(2) or 0)
    outside = re.sub(r"\[[^\]]*\]", "", pattern)
    if outside.count(":") > 1:
        return pattern, 0  # An IPv6 address with no port
    match = re.fullmatch(r"(.+):(\d+)", pattern)
    if match and ":" in outside:
        return match.group(1), int(match.group(2))
    return pattern, 0


def host_names(pattern, inventory):
    """The (name, port) pairs a host pattern makes, warning when one makes a lot."""
    name, port = split_port(pattern)
    names = expand_pattern(name)
    if len(names) > RANGE_WARNING:
        inventory.warn(f"{pattern} makes {len(names)} hosts.")
    return [(item, port) for item in names]


# ----------------------------------------------------------------- YAML and JSON inventories

def _is_list_output(data):
    """True for what `ansible-inventory --list` prints: groups whose hosts and children are lists."""
    if "_meta" in data:
        return True
    for value in data.values():
        if isinstance(value, dict) and (isinstance(value.get("hosts"), list) or isinstance(value.get("children"),
                                                                                            list)):
            return True
        if isinstance(value, list):
            return True  # Script inventories may give a group as a plain list of hosts
    return False


def _clean_vars(value, where, inventory):
    if value is None:
        return {}
    if not isinstance(value, dict):
        inventory.warn(f"{where}: vars should be a mapping; left out.")
        return {}
    return {str(key): item for key, item in value.items()}


def read_yaml_groups(data, inventory, where):
    """A YAML inventory: top-level keys are groups, each with hosts (a mapping), vars and children."""
    def walk(name, body, parent, seen):
        group = inventory.group(name)
        if parent is not None:
            inventory.add_child(parent, group.name)
        if body is None:
            return
        if not isinstance(body, dict):
            inventory.warn(f"{where}: group {name} isn't a mapping; left out.")
            return
        if name in seen:
            return
        group.vars.update(_clean_vars(body.get("vars"), f"{where}: group {name}", inventory))
        hosts = body.get("hosts")
        if isinstance(hosts, dict):
            for pattern, variables in hosts.items():
                if variables is not None and not isinstance(variables, dict):
                    inventory.warn(f"{where}: host {pattern} has vars that aren't a mapping; they're left out.")
                    variables = None
                try:
                    for host_name, port in host_names(str(pattern), inventory):
                        inventory.add_host(host_name, group.name, _clean_vars(variables, where, inventory), port)
                except TooManyHosts:
                    raise
                except AnsibleImportError as error:
                    inventory.warn(str(error))
        elif hosts is not None:
            inventory.warn(f"{where}: group {name}'s hosts should be a mapping (host: vars); left out.")
        children = body.get("children")
        if isinstance(children, dict):
            for child, child_body in children.items():
                walk(str(child), child_body, group.name, (*seen, name))
        elif children is not None:
            inventory.warn(f"{where}: group {name}'s children should be a mapping; left out.")
        for key in body:
            if key not in ("vars", "hosts", "children"):
                inventory.warn(f"{where}: group {name} has an unknown key {str(key)[:40]}; left out.")

    for name, body in data.items():
        walk(str(name), body, None, ())


def read_list_output(data, inventory, where):
    """The JSON `ansible-inventory --list` (or an inventory script) prints."""
    hostvars = {}
    meta = data.get("_meta")
    if isinstance(meta, dict) and isinstance(meta.get("hostvars"), dict):
        hostvars = meta["hostvars"]
    for name, body in data.items():
        if name == "_meta":
            continue
        group = inventory.group(name)
        if isinstance(body, list):
            body = {"hosts": body}
        if not isinstance(body, dict):
            inventory.warn(f"{where}: group {name} isn't a mapping; left out.")
            continue
        group.vars.update(_clean_vars(body.get("vars"), f"{where}: group {name}", inventory))
        for host_name in body.get("hosts") or []:
            host_name = str(host_name)
            variables = hostvars.get(host_name)
            inventory.add_host(host_name, group.name, variables if isinstance(variables, dict) else None)
        for child in body.get("children") or []:
            inventory.add_child(group.name, str(child))
    for host_name, variables in hostvars.items():
        if str(host_name) not in inventory.hosts and isinstance(variables, dict):
            inventory.add_host(str(host_name), "ungrouped", variables)


def read_groups(data, inventory, where):
    """A YAML or JSON inventory's groups, in whichever of the two layouts it has."""
    if isinstance(data.get("plugin"), str):
        raise AnsibleImportError(f"{where} sets up the {data['plugin']} inventory plugin, which NOMAD can't run. "
                                 "Run `ansible-inventory -i <file> --list > inventory.json` on your control node and "
                                 "import the JSON instead.")
    (read_list_output if _is_list_output(data) else read_yaml_groups)(data, inventory, where)


def load_yaml_text(text, where):
    try:
        return yaml.load(text, Loader=InventoryLoader)  # noqa: S506 - InventoryLoader is a SafeLoader
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        line = f" (line {mark.line + 1})" if mark is not None else ""
        raise AnsibleImportError(f"{where} isn't valid YAML{line}: {getattr(error, 'problem', None) or error}") \
            from None


# ----------------------------------------------------------------- INI inventories

def _ini_value(text, literal):
    """A value from an INI inventory: on a host line, a Python literal where it reads as one."""
    if not literal:
        return text
    try:
        value = ast.literal_eval(text)
    except (ValueError, SyntaxError, MemoryError, RecursionError, TypeError):
        return text
    return value if isinstance(value, (str, int, float, bool, list, dict, tuple)) or value is None else text


def _split_line(line, where, number, inventory):
    try:
        return shlex.split(line, comments=True, posix=True)
    except ValueError as error:
        inventory.warn(f"{where} line {number}: {error}; left out.")
        return []


def read_ini(text, inventory, where):
    section, kind = "ungrouped", "hosts"
    pending_children = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        header = re.fullmatch(r"\[([^\]]+)\]", line)
        if header:
            name, _, suffix = header.group(1).strip().partition(":")
            if suffix and suffix not in ("vars", "children"):
                if re.fullmatch(r"\d+", suffix):  # "[web:8080]" isn't a group header Ansible knows
                    inventory.warn(f"{where} line {number}: {line} isn't a group header; left out.")
                    section, kind = None, "hosts"
                    continue
                inventory.warn(f"{where} line {number}: unknown section kind :{suffix}; left out.")
                section, kind = None, "hosts"
                continue
            section, kind = name.strip(), suffix or "hosts"
            inventory.group(section)
            continue
        if section is None:
            continue
        if kind == "vars":
            key, equals, value = line.partition("=")
            if not equals:
                inventory.warn(f"{where} line {number}: expected name=value in [{section}:vars].")
                continue
            inventory.group(section).vars[key.strip()] = _strip_quotes(value.strip())
        elif kind == "children":
            child = _split_line(line, where, number, inventory)
            if child:
                pending_children.append((section, child[0]))
        else:
            tokens = _split_line(line, where, number, inventory)
            if not tokens:
                continue
            variables = {}
            for token in tokens[1:]:
                key, equals, value = token.partition("=")
                if not equals:
                    inventory.warn(f"{where} line {number}: {token[:40]} isn't name=value; left out.")
                    continue
                variables[key] = _ini_value(value, literal=True)
            try:
                for host_name, port in host_names(tokens[0], inventory):
                    inventory.add_host(host_name, section, variables, port)
            except TooManyHosts:
                raise
            except AnsibleImportError as error:
                inventory.warn(f"{where} line {number}: {error}")
    for parent, child in pending_children:
        inventory.add_child(parent, child)


def _strip_quotes(value):
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


# ----------------------------------------------------------------- Files and folders

def _read_text(path):
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            raise AnsibleImportError(f"{os.path.basename(path)} is too large to be an inventory.")
        with open(path, encoding="utf-8-sig", errors="replace") as file:
            return file.read()
    except OSError as error:
        raise AnsibleImportError(f"Couldn't read {os.path.basename(path)}: {error.strerror or error}") from None


def read_inventory_file(path, inventory):
    where = os.path.basename(path) or path
    text = _read_text(path)
    if text.lstrip().startswith("$ANSIBLE_VAULT;"):
        inventory.warn(f"{where} is encrypted with Ansible Vault; left out.")
        return
    stripped = text.lstrip()
    extension = os.path.splitext(path)[1].lower()
    if stripped.startswith("{") or extension == ".json":
        try:
            data = json.loads(text)
        except ValueError as error:
            raise AnsibleImportError(f"{where} isn't valid JSON: {error}") from None
        if not isinstance(data, dict):
            raise AnsibleImportError(f"{where} isn't an Ansible inventory.")
        read_groups(data, inventory, where)
    elif extension in (".yml", ".yaml") or not _looks_like_ini(text):
        data = load_yaml_text(text, where)
        if data is None:
            inventory.warn(f"{where} is empty.")
            return
        if not isinstance(data, dict):
            raise AnsibleImportError(f"{where} isn't an Ansible inventory (no groups at the top).")
        read_groups(data, inventory, where)
    else:
        read_ini(text, inventory, where)
    inventory.sources.append(path)


def _looks_like_ini(text):
    """An inventory with no telling extension: INI unless it reads as a YAML mapping of groups."""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") or line == "---":
            return line.startswith("[")
        return not re.fullmatch(r"[^\s=]+:(\s.*)?", line)
    return True


def _vars_files(folder, name):
    """The files holding the vars of the group or host called name, in the order Ansible reads them."""
    found = []
    for suffix in VARS_SUFFIXES:
        path = os.path.join(folder, name + suffix)
        if os.path.isfile(path):
            found.append(path)
    directory = os.path.join(folder, name)
    if os.path.isdir(directory):
        for root, folders, files in os.walk(directory):
            folders[:] = sorted(item for item in folders if not item.startswith("."))
            for file_name in sorted(files):
                if file_name.startswith(".") or os.path.splitext(file_name)[1].lower() not in VARS_SUFFIXES:
                    continue
                found.append(os.path.join(root, file_name))
                if len(found) > MAX_FILES:
                    return found
    return found


def read_vars_file(path, inventory):
    where = os.path.relpath(path, os.path.dirname(os.path.dirname(path)))
    try:
        text = _read_text(path)
    except AnsibleImportError as error:
        inventory.warn(str(error))
        return {}
    if text.lstrip().startswith("$ANSIBLE_VAULT;"):
        inventory.warn(f"{where} is encrypted with Ansible Vault; left out.")
        return {}
    try:
        data = load_yaml_text(text, where)
    except AnsibleImportError as error:
        inventory.warn(str(error))
        return {}
    if data is None:
        return {}
    if not isinstance(data, dict):
        inventory.warn(f"{where} isn't a mapping of variables; left out.")
        return {}
    return {str(key): value for key, value in data.items()}


def read_vars_folders(base, inventory):
    """group_vars/ and host_vars/ beside the inventory: they win over vars set in the inventory itself."""
    groups = os.path.join(base, "group_vars")
    if os.path.isdir(groups):
        for name, group in inventory.groups.items():
            for path in _vars_files(groups, name):
                group.vars.update(read_vars_file(path, inventory))
    hosts = os.path.join(base, "host_vars")
    if os.path.isdir(hosts):
        for name, host in inventory.hosts.items():
            for path in _vars_files(hosts, name):
                host.vars.update(read_vars_file(path, inventory))


def _inventory_files(folder, inventory, depth=0):
    """The inventory files in a folder, as Ansible picks them: sorted, sub-folders too, vars folders and hidden or
    ignored files left out."""
    if depth > 8:
        return []
    try:
        names = sorted(os.listdir(folder))
    except OSError as error:
        raise AnsibleImportError(f"Couldn't read the folder {folder}: {error.strerror or error}") from None
    found = []
    for name in names:
        path = os.path.join(folder, name)
        if name.startswith(".") or name in VARS_FOLDERS:
            continue
        if os.path.isdir(path):
            found.extend(_inventory_files(path, inventory, depth + 1))
        elif name.lower().endswith(IGNORED_SUFFIXES) or name.lower() in ("ansible.cfg", "readme"):
            continue
        else:
            found.append(path)
        if len(found) > MAX_FILES:
            raise AnsibleImportError(f"The folder has more than {MAX_FILES} files; pick the inventory folder itself.")
    return found


def read_inventory(path):
    """Read an inventory file or folder (with group_vars/ and host_vars/ beside it). Raises AnsibleImportError."""
    inventory = Inventory()
    if os.path.isdir(path):
        files = _inventory_files(path, inventory)
        for file_path in files:
            try:
                read_inventory_file(file_path, inventory)
            except TooManyHosts:
                raise
            except AnsibleImportError as error:
                inventory.warn(str(error))
        if not inventory.sources:
            raise AnsibleImportError("No inventory file in this folder could be read."
                                     + ("\n\n" + "\n".join(inventory.warnings[:5]) if inventory.warnings else ""))
        base = path
    elif os.path.isfile(path):
        read_inventory_file(path, inventory)
        base = os.path.dirname(os.path.abspath(path))
    else:
        raise AnsibleImportError(f"{path} doesn't exist.")
    inventory.finish()
    read_vars_folders(base, inventory)
    if not inventory.hosts:
        raise AnsibleImportError("There are no hosts in this inventory."
                                 + ("\n\n" + "\n".join(inventory.warnings[:5]) if inventory.warnings else ""))
    return inventory


# ----------------------------------------------------------------- Hosts as sessions

def resolve(value, variables, _depth=0):
    """value with plain {{ name }} templates filled in from variables. Returns (text, fully_resolved)."""
    if isinstance(value, Vaulted):
        return "", False
    if not isinstance(value, str):
        return value, True
    if not TEMPLATE_MARK.search(value):
        return value, True
    if _depth >= TEMPLATE_DEPTH:
        return value, False
    ok = True

    def fill(match):
        nonlocal ok
        name = match.group(1)
        if name not in variables:
            ok = False
            return match.group(0)
        text, done = resolve(variables[name], variables, _depth + 1)
        if not done or isinstance(text, (dict, list)) or isinstance(text, Vaulted):
            ok = False
            return match.group(0)
        return str(text)

    text = TEMPLATE.sub(fill, value)
    if TEMPLATE_MARK.search(text):
        ok = False
    return text, ok


def connection_kind(connection):
    """The last part of ansible_connection ("ansible.netcommon.network_cli" -> "network_cli")."""
    return str(connection or "").strip().rpartition(".")[2].lower()


def guess_protocol(connection):
    kind = connection_kind(connection)
    if not kind or kind in SSH_CONNECTIONS or kind in API_CONNECTIONS:
        return SSH
    if kind in WINDOWS_CONNECTIONS:
        return RDP
    if kind == "telnet":
        return TELNET
    if kind in NO_LOGIN_CONNECTIONS:
        return SKIP_PROTOCOL
    return SSH


def is_secret(name, value):
    return isinstance(value, Vaulted) or bool(SECRET_WORDS.search(name))


def _show(value):
    if isinstance(value, (dict, list, tuple)):
        text = json.dumps(value, default=lambda item: "<vaulted>" if isinstance(item, Vaulted) else str(item),
                          ensure_ascii=False)
    else:
        text = str(value)
    text = " ".join(text.split())
    return text if len(text) <= 200 else text[:197] + "..."


@dataclass
class AnsibleHost:
    """One inventory host, ready to become sessions."""
    name: str
    address: str
    port: int  # The SSH (or Telnet) port: ansible_port where it means the command line
    user: str
    connection: str  # ansible_connection as resolved ("" when not set)
    network_os: str
    protocol: str  # The guess: SSH, Telnet, RDP or Skip
    groups: list  # Every group it's in (group_names)
    paths: list  # Its group chains: [["site1", "core"], ["ios"]]
    notes_vars: list  # (name, shown value) of its own non-secret vars
    problems: list = field(default_factory=list)  # Templates left as written and the like

    def port_for(self, protocol):
        if protocol == RDP:
            return DEFAULT_PORTS[RDP]
        if protocol == TELNET:
            return self.port if self.port and self.connection_kind == "telnet" else DEFAULT_PORTS[TELNET]
        return self.port if self.port and self.port_is_cli else DEFAULT_PORTS[SSH]

    @property
    def connection_kind(self):
        return connection_kind(self.connection)

    @property
    def port_is_cli(self):
        """ansible_port is the command line's port for SSH connections, not for httpapi, netconf or winrm."""
        kind = self.connection_kind
        return not kind or kind in SSH_CONNECTIONS or kind == "telnet"


def make_hosts(inventory):
    """Every host in the inventory as an AnsibleHost, in inventory order."""
    result = []
    for name, host in inventory.hosts.items():
        merged = inventory.host_vars(name)
        groups = [group for group in inventory.host_groups(name) if group != "all"]
        context = dict(merged)
        context.update(inventory_hostname=name, inventory_hostname_short=name.split(".")[0], group_names=groups)
        problems = []

        def value(*names, _context=context, _problems=problems):
            for var in names:
                if var in _context:
                    raw = _context[var]
                    if isinstance(raw, Vaulted):
                        _problems.append(f"{var} is vault-encrypted, so it's left out")
                        return ""
                    text, done = resolve(raw, _context)
                    if not done:
                        _problems.append(f"{var} is a template NOMAD can't fill in: {_show(raw)}")
                        return None
                    return text
            return ""

        address = value("ansible_host", "ansible_ssh_host")
        if address is None or not str(address).strip():
            address = name
        user = value("ansible_user", "ansible_ssh_user")
        connection = value("ansible_connection")
        network_os = value("ansible_network_os")
        port_value = value("ansible_port", "ansible_ssh_port")
        port = host.port
        if port_value not in (None, ""):
            try:
                port = int(port_value)
            except (TypeError, ValueError):
                problems.append(f"ansible_port isn't a number: {_show(port_value)}")
        if not 0 <= port <= 65535:
            problems.append(f"ansible_port {port} is out of range")
            port = 0
        paths = []
        for group in inventory.direct_groups(name):
            for path in inventory.paths(group):
                if path not in paths:
                    paths.append(path)
        notes_vars = [(key, _show(item)) for key, item in host.vars.items()
                      if key not in USED_VARS and not is_secret(key, item)]
        result.append(AnsibleHost(
            name=name, address=str(address).strip(), port=port, user=str(user or "").strip(),
            connection=str(connection or ""), network_os=str(network_os or ""),
            protocol=guess_protocol(connection or ""), groups=groups, paths=paths or [[]],
            notes_vars=notes_vars, problems=problems))
    return result


def safe_name(text):
    """A session or folder name: "/" separates folders, so it can't be in one."""
    return " ".join(str(text).replace("/", "-").replace("\\", "-").split()) or "-"


def folders_for(host, left_out=()):
    """The folders (inside the import folder) a host's sessions go in: one per group chain, with groups left out
    dropped from each chain. A chain that's the tail end of a longer one is the same group reached a shorter way
    (ios/core with ios left out is core, already in site1/core), so it adds no copy; nor does the top folder when
    a host has any other."""
    chains = []
    for path in host.paths:
        kept = tuple(safe_name(group) for group in path if group not in left_out)
        if kept not in chains:
            chains.append(kept)
    kept_chains = [chain for chain in chains
                   if not any(len(other) > len(chain) and other[len(other) - len(chain):] == chain
                              for other in chains)]
    return [normalize_folder("/".join(chain)) for chain in kept_chains] or [""]


def host_notes(host, source="", when=None):
    lines = []
    if source:
        stamp = time.strftime("%Y-%m-%d", time.localtime(when)) if when is not None else time.strftime("%Y-%m-%d")
        lines.append(f"Imported from the Ansible inventory {source} on {stamp}.")
    if host.groups:
        lines.append("Groups: " + ", ".join(host.groups))
    if host.network_os:
        lines.append(f"ansible_network_os: {host.network_os}")
    if host.connection:
        lines.append(f"ansible_connection: {host.connection}")
    if host.notes_vars:
        lines.append("Host variables:")
        lines.extend(f"  {key}: {value}" for key, value in host.notes_vars)
    text = "\n".join(lines)
    return text if len(text) <= MAX_NOTES else text[:MAX_NOTES - 3] + "..."


def make_session(host, protocol, folder, notes=""):
    """A session (not saved) for one of a host's copies. folder is inside the import folder."""
    session = Session(name=safe_name(host.name), protocol=protocol, host=host.address, port=host.port_for(protocol),
                      folder=normalize_folder(folder), username=host.user if protocol in (SSH, RDP) else "",
                      notes=notes)
    return session


def shared_sessions(host, protocol, left_out=(), notes="", folders=None):
    """The SharedSessions (one per folder) a host becomes, or [] when it's skipped. folders: where its sessions go,
    when they've been moved by hand (folders_for otherwise)."""
    if protocol not in (SSH, TELNET, RDP):
        return []
    if folders is None:
        folders = folders_for(host, left_out)
    return [SharedSession(make_session(host, protocol, folder, notes)) for folder in folders]


# ----------------------------------------------------------------- Arranging the sessions by hand

MAX_OPS = 5000  # Changes kept for one inventory


@dataclass
class Placement:
    """One of a host's sessions: the folder it goes in (inside the import folder) and whether it's imported."""
    folder: str
    included: bool = True


def under(folder, path):
    """True when folder is path or inside it ("" holds everything)."""
    folder, path = folder.lower(), path.lower()
    return not path or folder == path or folder.startswith(path + "/")


def parent_folder(path):
    return path.rpartition("/")[0]


def folder_name(path):
    return path.rpartition("/")[2]


def moved_folder(folder, old, new):
    """folder (inside old, or old itself) with old swapped for new."""
    rest = folder[len(old):].strip("/")
    return normalize_folder("/".join(part for part in (new, rest) if part))


def _merge(placements):
    """One placement per folder: two landing in the same folder become one, imported if either was."""
    merged, seen = [], {}
    for placement in placements:
        key = placement.folder.lower()
        if key in seen:
            seen[key].included = seen[key].included or placement.included
        else:
            seen[key] = Placement(placement.folder, placement.included)
            merged.append(seen[key])
    placements[:] = merged


def default_placements(host):
    return [Placement(folder) for folder in folders_for(host)]


def apply_op(state, made, op):
    """One change made by hand, applied to state (host name -> [Placement], changed in place) and made (empty
    folders made by hand). Returns the names of the hosts it changed, or None when it can't apply (nothing to move,
    or a folder into itself), so it isn't kept.

    ("tick", host, folder, on)       one session imported or not
    ("tick_hosts", [host...], on)    all of these hosts' sessions
    ("tick_folder", folder, on)      every session in a folder and the folders inside it ("" for all)
    ("move", host, from, to)         one session to another folder
    ("move_folder", folder, to)      a folder (and all in it) into another ("" for the top)
    ("rename", folder, new_name)
    ("remove", folder)               the folder goes; its sessions move up into its parent, but a host with a session
                                     imported from another folder too just loses this one
    ("new_folder", folder)           an empty folder
    ("batch", [op...])               several at once (one drag of several sessions), undone together"""
    kind = op[0] if op else ""
    changed = set()
    try:
        if kind == "tick":
            _, host, folder, on = op
            for placement in state.get(host, []):
                if placement.folder.lower() == folder.lower() and placement.included != bool(on):
                    placement.included = bool(on)
                    changed.add(host)
            return changed or None
        if kind == "tick_hosts":
            _, hosts, on = op
            for host in hosts:
                for placement in state.get(host, []):
                    if placement.included != bool(on):
                        placement.included = bool(on)
                        changed.add(host)
            return changed or None
        if kind == "batch":
            results = [apply_op(state, made, item) for item in op[1] if isinstance(item, (list, tuple))]
            done = [result for result in results if result is not None]
            return set().union(*done) if done else None
        if kind == "tick_folder":
            _, folder, on = op
            for host, placements in state.items():
                for placement in placements:
                    if under(placement.folder, folder) and placement.included != bool(on):
                        placement.included = bool(on)
                        changed.add(host)
            return changed or None
        if kind == "move":
            _, host, source, target = op
            target = normalize_folder(target)
            placements = state.get(host, [])
            for placement in placements:
                if placement.folder.lower() == source.lower() and placement.folder.lower() != target.lower():
                    placement.folder = target
                    changed.add(host)
            _merge(placements)
            return changed or None
        if kind in ("move_folder", "rename"):
            if kind == "move_folder":
                _, source, target = op
                new = normalize_folder("/".join(part for part in (target, folder_name(source)) if part))
                if under(target, source):
                    return None  # Into itself
            else:
                _, source, name = op
                name = safe_name(name).strip()
                new = normalize_folder("/".join(part for part in (parent_folder(source), name) if part))
            if not source or not new or new.lower() == source.lower():
                return None
            return _refolder(state, made, source, new)
        if kind == "remove":
            _, path = op
            if not path:
                return None
            parent = parent_folder(path)
            found = False
            for host, placements in state.items():
                inside = [placement for placement in placements if under(placement.folder, path)]
                if not inside:
                    continue
                found = True
                elsewhere = any(placement.included for placement in placements if not under(placement.folder, path))
                if elsewhere:
                    placements[:] = [placement for placement in placements if not under(placement.folder, path)]
                else:
                    for placement in inside:
                        placement.folder = moved_folder(placement.folder, path, parent)
                    _merge(placements)
                changed.add(host)
            kept = []
            for folder in made:
                if folder.lower() == path.lower():
                    found = True
                    continue
                if under(folder, path):
                    found = True
                    folder = moved_folder(folder, path, parent)
                if folder and folder.lower() not in {item.lower() for item in kept}:
                    kept.append(folder)
            made[:] = kept
            return changed if found else None
        if kind == "new_folder":
            _, path = op
            path = normalize_folder("/".join(safe_name(part) for part in path.split("/") if part.strip()))
            if not path or path.lower() in {folder.lower() for folder in all_folders(state, made)}:
                return None
            made.append(path)
            return changed
    except (TypeError, ValueError, AttributeError):  # A change saved by an older or newer NOMAD: left out
        return None
    return None


def _refolder(state, made, source, new):
    changed, found = set(), False
    for host, placements in state.items():
        for placement in placements:
            if under(placement.folder, source):
                placement.folder = moved_folder(placement.folder, source, new)
                changed.add(host)
        if host in changed:
            _merge(placements)
    kept = []
    for folder in made:
        if under(folder, source):
            found = True
            folder = moved_folder(folder, source, new)
        if folder.lower() not in {item.lower() for item in kept}:
            kept.append(folder)
    made[:] = kept
    return changed if changed or found else None


def all_folders(state, made=()):
    """Every folder the sessions are in or under, and the ones made by hand, by lower-case path -> path."""
    folders = {}
    for path in [placement.folder for placements in state.values() for placement in placements] + list(made):
        while path:
            folders.setdefault(path.lower(), path)
            path = parent_folder(path)
    return folders


class Arrangement:
    """The changes made by hand to where an inventory's sessions go and which are imported: kept as a list and
    played back over the inventory's own group folders, so reading the inventory again (or importing it again next
    month) keeps them, and a new host in a renamed or removed group follows its group."""

    def __init__(self, ops=()):
        self.ops = [list(op) for op in ops if isinstance(op, (list, tuple))][-MAX_OPS:]

    def play(self, hosts):
        """(state, made): host name -> [Placement] for every host, and the empty folders made by hand. Changes that
        no longer apply are dropped."""
        state = {host.name: default_placements(host) for host in hosts}
        made = []
        kept = []
        for op in self.ops:
            if apply_op(state, made, op) is not None:
                kept.append(op)
        self.ops = kept
        return state, made

    def add(self, state, made, op):
        """Apply op and keep it. Returns the hosts changed, or None when it changed nothing."""
        op = list(op)
        changed = apply_op(state, made, op)
        if changed is None:
            return None
        self.ops.append(op)
        del self.ops[:-MAX_OPS]
        return changed

    def undo(self):
        if self.ops:
            self.ops.pop()


def default_folder(path):
    """Ansible/<inventory name>: the file's name without its extension, or the folder's name. A file with a name
    every inventory has (hosts, inventory) is named after its folder instead: prod/hosts is Ansible/prod."""
    name = os.path.basename(os.path.normpath(path))
    if os.path.isfile(path):
        name = os.path.splitext(name)[0]
    generic = ("hosts", "inventory", "inventories")
    if name.lower() in generic:
        parent = os.path.basename(os.path.dirname(os.path.abspath(path)))
        if parent and parent.lower() not in generic:
            name = parent
    return normalize_folder(f"{ROOT_FOLDER}/{safe_name(name)}") if name else ROOT_FOLDER


def stale_sessions(store, prefix, keep_ids):
    """Saved sessions in the import folder (or inside it) that this import doesn't match: Sync offers to delete
    them."""
    prefix = normalize_folder(prefix).lower()
    if not prefix:
        return []
    root = getattr(store, "source", store)
    return [session for session in root.sessions
            if (session.folder.lower() == prefix or session.folder.lower().startswith(prefix + "/"))
            and session.id not in keep_ids]
