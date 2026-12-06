"""The Editor with Cisco ASA, Cisco FTD and Palo Alto PAN-OS: telling them apart, pulling, fix commands, sending."""
from types import SimpleNamespace

from nomad.configs import diff, fix, panos, pull, text
from nomad.netmap import configpush, macssh

FTD_CONFIG = """: Saved

:
: Serial Number: 9A1B2C3D4E5
: Hardware:   NGFWv, 8192 MB RAM, CPU Xeon 4100/6100/8100 series 2200 MHz, 1 CPU (4 cores)
:
NGFW Version 7.2.5
!
hostname firepower
!
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.0
!
access-list CSM_FW_ACL_ remark rule-id 268434432: ACCESS POLICY: Base - Default
access-list CSM_FW_ACL_ advanced deny ip any any rule-id 268434432 event-log flow-start
Cryptochecksum:0123456789abcdef0123456789abcdef
: end
"""

ASA_CURRENT = """: Saved
:
ASA Version 9.16(4)
!
hostname fw
!
object network WEB
 host 10.0.0.10
!
access-list OUTSIDE extended permit tcp any object WEB eq 80
access-list OUTSIDE extended permit tcp any object WEB eq 443
access-list OUTSIDE extended deny ip any any
!
tunnel-group 198.51.100.1 ipsec-attributes
 ikev2 remote-authentication pre-shared-key *****
Cryptochecksum:aaaa
"""

PANOS_CURRENT = """set deviceconfig system hostname FW1
set deviceconfig system timezone UTC
set address web1 ip-netmask 10.0.0.10/32
set address web1 description "Web server"
set address old ip-netmask 10.0.0.99/32
set rulebase security rules allow-web from untrust
set rulebase security rules allow-web to trust
set rulebase security rules allow-web source any
set rulebase security rules allow-web action allow
set rulebase security rules block-all from any
set rulebase security rules block-all action deny
"""

PANOS_WANTED = """set deviceconfig system hostname FW2
set deviceconfig system timezone UTC
set address web1 ip-netmask 10.0.0.10/32
set address web2 ip-netmask 10.0.0.11/32
set rulebase security rules allow-dns from untrust
set rulebase security rules allow-dns action allow
set rulebase security rules allow-web from untrust
set rulebase security rules allow-web to trust
set rulebase security rules allow-web source [ web1 web2 ]
set rulebase security rules allow-web action allow
set rulebase security rules block-all from any
set rulebase security rules block-all action deny
"""


# ----------------------------------------------------------------- telling them apart

def test_platform_of_ftd_asa_and_palo_alto():
    assert text.platform_of(FTD_CONFIG) == text.FTD
    assert text.platform_of(ASA_CURRENT) == text.ASA
    assert text.platform_of(PANOS_CURRENT) == text.PANOS
    assert text.FTD not in text.FIXABLE and text.FTD in text.READ_ONLY
    assert text.PANOS in text.FIXABLE and text.ASA in text.FIXABLE


def test_platform_for_a_firepower_map_device():
    device = SimpleNamespace(sys_descr="Cisco Firepower Threat Defense, Version 7.2.5", kind="firewall",
                             platform="", sys_object_id="1.3.6.1.4.1.9.1.2313")
    assert text.platform_for_device(device) == text.FTD


def test_set_tokens_entries_and_format():
    assert text.set_tokens('set address "web 1" description "a b" tag [ x y ]') == \
        ["set", "address", '"web 1"', "description", '"a b"', "tag", "[ x y ]"]
    assert text.set_entry("set rulebase security rules R1 profile-setting group default") == \
        ["set", "rulebase", "security", "rules", "R1"]
    assert text.set_entry("set address web1 ip-netmask 1.1.1.1/32") == ["set", "address", "web1"]
    assert text.set_entry("set deviceconfig system hostname FW1") == ["set", "deviceconfig", "system"]
    assert text.is_set_format(PANOS_CURRENT) and not text.is_set_format(ASA_CURRENT)


def test_section_aware_names_where_a_set_line_is():
    result = diff.compare(PANOS_CURRENT, PANOS_WANTED, diff.SECTION)
    paths = {hunk.path for hunk in result.hunks}
    assert "rulebase security rules allow-dns" in paths and "deviceconfig system" in paths


# ----------------------------------------------------------------- PAN-OS fix commands

def test_panos_fix_commands():
    lines = panos.fix_commands(PANOS_CURRENT, PANOS_WANTED)
    assert "delete deviceconfig system hostname" in lines
    assert lines.index("delete deviceconfig system hostname") < lines.index("set deviceconfig system hostname FW2")
    assert "set address web2 ip-netmask 10.0.0.11/32" in lines
    assert "delete address old" in lines and "delete address web1 description" in lines
    assert "set address web1 ip-netmask 10.0.0.10/32" not in lines  # The same on both
    # A member list changed: deleted, then set with every member (set alone would keep any)
    assert "delete rulebase security rules allow-web source" in lines
    assert "set rulebase security rules allow-web source [ web1 web2 ]" in lines
    assert "set rulebase security rules allow-dns from untrust" in lines
    # The new rule goes at the bottom when set: moved to the top
    assert lines[-1] == "move rulebase security rules allow-dns top"
    assert not any(line.startswith("set deviceconfig system timezone") for line in lines)


def test_panos_fix_moves_rules_and_nothing_when_same():
    current = "set rulebase security rules a action allow\nset rulebase security rules b action allow\n" \
              "set rulebase security rules c action deny\n"
    wanted = "set rulebase security rules b action allow\nset rulebase security rules a action allow\n" \
             "set rulebase security rules c action deny\n"
    assert panos.fix_commands(current, wanted) in (["move rulebase security rules b top"],
                                                   ["move rulebase security rules a after b"])
    for current_order, wanted_order in ((list("abcd"), list("dacb")), (list("abcdef"), list("fedcba")),
                                        (list("abc"), list("abcx")), (list("abc"), list("xbc"))):
        found = panos.moves(current_order, wanted_order, ["rulebase", "security", "rules"])
        order = [name for name in current_order if name in wanted_order] + \
            [name for name in wanted_order if name not in current_order]
        for move in found:
            words = move.split()
            order.remove(words[4])
            order.insert(0 if words[5] == "top" else order.index(words[6]) + 1, words[4])
        assert order == wanted_order
        assert len(found) <= len(wanted_order) - 1
    assert len(panos.moves(list("abcd"), list("dabc"), ["rules"])) == 1
    assert panos.fix_commands(PANOS_CURRENT, PANOS_CURRENT) == []


def test_fix_commands_picks_panos_and_wraps_it():
    lines = fix.fix_commands(PANOS_CURRENT, PANOS_WANTED)
    assert "delete address old" in lines
    wrapped = fix.as_config(lines, platform=text.PANOS).splitlines()
    assert wrapped[0] == "configure" and wrapped[-1] == "commit"
    assert panos.as_config(["set a b"], commit=False).splitlines()[-1] == "exit"
    assert panos.config_lines(wrapped) == lines


# ----------------------------------------------------------------- PAN-OS sending

class PanShell:
    def __init__(self, answers=None, pending="no", commit="Configuration committed successfully"):
        self.answers = answers or {}
        self.pending, self.commit_answer = pending, commit
        self.typed = []

    def line(self, line, timeout=30):
        self.typed.append(line)
        if line == "check pending-changes":
            return self.pending
        if line == "commit":
            return f"Commit job 12 is in progress. Use Ctrl+C to return to command prompt\n...100%\n{self.commit_answer}"
        return self.answers.get(line, "")


class PanPusher:
    source = "Editor"

    def __init__(self, shell):
        self.the_shell = shell
        self.problems = {}
        self.forgotten = []

    def shell(self, address, names=()):
        return self.the_shell

    def forget(self, address):
        self.forgotten.append(address)


def test_panos_send_commits():
    shell = PanShell()
    outcome = panos.send(PanPusher(shell), "10.10.10.52", ["configure", "set a b", "set c d", "commit"])
    assert outcome.ok and outcome.committed
    assert shell.typed == ["set cli pager off", "set cli scripting-mode on", "check pending-changes", "configure",
                           "set a b", "set c d", "commit", "exit"]


def test_panos_send_without_commit_leaves_the_candidate():
    shell = PanShell()
    outcome = panos.send(PanPusher(shell), "10.10.10.52", ["set a b"], commit=False)
    assert outcome.ok and outcome.left_in_candidate and not outcome.committed and "commit" not in shell.typed


def test_panos_send_refused_line_is_reverted():
    shell = PanShell({"set bad": "Invalid syntax."})
    outcome = panos.send(PanPusher(shell), "10.10.10.52", ["set a b", "set bad", "set c d"])
    assert not outcome.ok and outcome.reverted and "set bad" in outcome.problem
    assert "set c d" not in shell.typed and "commit" not in shell.typed and "revert config" in shell.typed


def test_panos_send_failed_commit_is_reverted():
    shell = PanShell(commit="Commit failed\nValidation Error: rulebase -> security is invalid")
    outcome = panos.send(PanPusher(shell), "10.10.10.52", ["set a b"])
    assert not outcome.ok and not outcome.committed and outcome.reverted and "commit failed" in outcome.problem.lower()


def test_panos_send_stops_when_someone_has_uncommitted_changes():
    shell = PanShell(pending="yes")
    outcome = panos.send(PanPusher(shell), "10.10.10.52", ["set a b"])
    assert not outcome.ok and "aren't committed" in outcome.problem and "configure" not in shell.typed


# ----------------------------------------------------------------- ASA

def test_asa_fix_puts_new_rules_at_their_line():
    wanted = ASA_CURRENT.replace(
        "access-list OUTSIDE extended permit tcp any object WEB eq 443\n",
        "access-list OUTSIDE extended permit tcp any object WEB eq 22\n"
        "access-list OUTSIDE extended permit tcp any object WEB eq 443\n").replace(
        "access-list OUTSIDE extended permit tcp any object WEB eq 80\n", "")
    lines = fix.fix_commands(ASA_CURRENT, wanted, text.ASA)
    assert "no access-list OUTSIDE extended permit tcp any object WEB eq 80" in lines
    assert "access-list OUTSIDE line 1 extended permit tcp any object WEB eq 22" in lines
    assert fix.fix_commands(ASA_CURRENT, ASA_CURRENT, text.ASA) == []


def test_asa_fix_appends_a_rule_at_the_end_and_a_new_list():
    wanted = ASA_CURRENT.replace("access-list OUTSIDE extended deny ip any any\n",
                                 "access-list OUTSIDE extended deny ip any any\n"
                                 "access-list OUTSIDE extended deny icmp any any\n"
                                 "access-list INSIDE extended permit ip any any\n")
    lines = [line.strip() for line in fix.fix_commands(ASA_CURRENT, wanted, text.ASA)]
    assert lines == ["access-list OUTSIDE extended deny icmp any any", "access-list INSIDE extended permit ip any any"]


def test_asa_pull_reads_the_real_keys_with_paging_off():
    shell = FakeShell({"terminal pager 0": "", pull.ASA_RUNNING: ASA_CURRENT.replace("*****", "s3cret")})
    result = pull.pull_device(FakePusher(shell), "10.0.0.1", platform=text.ASA)
    assert shell.ran == ["terminal pager 0", pull.ASA_RUNNING]
    assert result.ok and "s3cret" in result.texts[pull.RUNNING]


def test_asa_pull_falls_back_to_show_running_config():
    shell = FakeShell({"terminal pager 0": "", "show running-config": ASA_CURRENT})
    result = pull.pull_device(FakePusher(shell), "10.0.0.1", platform=text.ASA)
    assert shell.ran == ["terminal pager 0", pull.ASA_RUNNING, "show running-config"] and result.ok


def test_masked_like_hides_keys_the_startup_config_masks():
    running = ASA_CURRENT.replace("*****", "s3cret")
    masked = pull.masked_like(running, ASA_CURRENT)
    assert "s3cret" not in masked and diff.compare(ASA_CURRENT, masked, diff.NOISE).same
    assert pull.masked_like(running, "hostname fw\n") == running


# ----------------------------------------------------------------- FTD

def test_ftd_pull_and_prompt():
    shell = FakeShell({"terminal pager 0": "", "show running-config": FTD_CONFIG})
    result = pull.pull_device(FakePusher(shell), "10.0.0.2", platform=text.FTD)
    assert result.ok and "show running-config" in shell.ran
    unknown = pull.pull_device(FakePusher(FakeShell({"show running-config": FTD_CONFIG})), "10.0.0.2")
    assert unknown.platform == text.FTD
    assert macssh.PROMPT.match(">") and macssh.PROMPT.match("fw#") and not macssh.PROMPT.match(">>x")


def test_no_enable_at_ftds_bare_prompt(monkeypatch):
    opened = []
    monkeypatch.setattr(macssh.SshShell, "open", lambda self: opened.append(True))
    shell = configpush.ConfigShell(None)
    shell.prompt = ">"
    monkeypatch.setattr(shell, "enable", lambda: (_ for _ in ()).throw(AssertionError("enable at FTD's >")))
    shell.open()
    assert opened


# ----------------------------------------------------------------- the editor's highlighting

def test_panos_language_and_folding():
    from nomad.ui import code_editor
    assert code_editor.language_for("", PANOS_CURRENT) == code_editor.PANOS
    assert code_editor.language_for("", ASA_CURRENT) == code_editor.CISCO
    lines = PANOS_CURRENT.splitlines()
    depths = [code_editor.set_depth(lines[index - 1] if index else "", line) for index, line in enumerate(lines)]
    assert depths == [0, 2, 0, 2, 1, 0, 2, 2, 2, 1, 2]
    header = code_editor.QsciScintilla.SC_FOLDLEVELHEADERFLAG
    assert code_editor.set_fold_level("", lines[0], lines[1]) & header
    assert not code_editor.set_fold_level(lines[0], lines[1], lines[2]) & header


class FakeShell:
    def __init__(self, answers):
        self.answers = answers
        self.ran = []

    def run(self, command, timeout=30):
        self.ran.append(command)
        return self.answers.get(command, "% Invalid input detected at '^' marker.")


class FakePusher:
    def __init__(self, shell):
        self.the_shell = shell
        self.problems, self.login_labels = {}, {}

    def shell(self, address, names=()):
        return self.the_shell

    def forget(self, address):
        pass
