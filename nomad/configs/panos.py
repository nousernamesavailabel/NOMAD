"""Palo Alto PAN-OS: the set, delete and move commands that take a firewall's configuration (current) to another
(wanted), both as set commands (set cli config-output-format set), and sending them.

Each set line is a path of words (a quoted name or a [ member list ] is one word), and the lines make a tree. Where the
trees differ:
- a branch only wanted is set, line by line;
- a branch only current is deleted (delete address web1);
- where the values under a branch differ (hostname FW1 -> FW2, from trust -> from [ trust dmz ]), the branch is
  deleted and set again: set adds to a member list rather than replacing it, so a set alone would leave the old
  members in. Both go in the candidate configuration, which is only checked when it's committed.
Rules are kept in order: a rule that ends up somewhere other than wanted is moved (move ... top / after ...).

Sending: pager off and scripting mode on, check pending-changes (NOMAD won't mix its lines with someone else's
uncommitted changes, so a refused line or a failed commit can be taken back with revert config), configure, the lines,
then commit when asked."""
import difflib
import re
from dataclasses import dataclass, field

import paramiko

from ..netmap import vpn
from ..terminal.transports import Cancelled, ConnectionFailed
from . import text

SETUP = ("set cli pager off", "set cli scripting-mode on")
LINE_TIMEOUT = 30
COMMIT_TIMEOUT = 900  # A big firewall's commit takes minutes
ERROR = re.compile(r"^\s*(?:Invalid syntax|Unknown command|Server error|Validation Error|Error:|"
                   r"Commit failed|.*\bis not a valid\b|.*\bis an invalid\b|.*\bnot allowed\b)", re.IGNORECASE)
COMMITTED = re.compile(r"Configuration committed successfully|committed successfully", re.IGNORECASE)
COMMIT_FAILED = re.compile(r"Commit failed|Validation Error|failed to commit", re.IGNORECASE)
WRAPPING = ("configure", "commit", "exit", "quit", "end")


class Branch:
    def __init__(self):
        self.children = {}  # Word -> Branch, in the order first met
        self.lines = []  # The whole lines that end here

    def child(self, word):
        return self.children.setdefault(word, Branch())

    def all_lines(self):
        found = list(self.lines)
        for branch in self.children.values():
            found += branch.all_lines()
        return found

    def leaves(self):
        """The words under it that nothing is under (its values)."""
        return {word for word, branch in self.children.items() if not branch.children}


def tree(config):
    """The Branch of a configuration's set lines (other lines left out)."""
    root = Branch()
    for raw in diff_lines(config):
        line = vpn.collapse(raw.strip())
        if not line.startswith("set "):
            continue
        words = text.set_tokens(line)[1:]
        branch = root
        for word in words:
            branch = branch.child(word)
        branch.lines.append(line)
    return root


def diff_lines(config):
    return (config or "").replace("\r\n", "\n").replace("\r", "\n").split("\n") if isinstance(config, str) else \
        list(config)


@dataclass
class Fix:
    lines: list = field(default_factory=list)
    moves: list = field(default_factory=list)


def compare(current, wanted, path, fix):
    current_leaves, wanted_leaves = current.leaves(), wanted.leaves()
    if path and current_leaves != wanted_leaves:
        fix.lines.append("delete " + " ".join(path))
        fix.lines += wanted.all_lines()
        return
    for word, branch in wanted.children.items():
        if word in wanted_leaves:
            continue
        old = current.children.get(word)
        if old is None or not old.children:
            fix.lines += branch.all_lines()
        else:
            compare(old, branch, path + [word], fix)
    for word, branch in current.children.items():
        if word not in wanted.children and branch.children:
            fix.lines.append("delete " + " ".join(path + [word]))
    if path and path[-1] == "rules" and any(word.endswith("rulebase") for word in path):
        fix.moves += moves(list(current.children), list(wanted.children), path)


def moves(current_order, wanted_order, path):
    """The move commands that put a rulebase's rules in the wanted order, once the rules gone are deleted and the
    new ones set (set puts a new rule at the bottom)."""
    order = [name for name in current_order if name in wanted_order] + \
        [name for name in wanted_order if name not in current_order]
    if order == wanted_order:
        return []
    stay = set()  # The most rules already in the wanted order among themselves: the rest are moved around them
    for block in difflib.SequenceMatcher(None, order, wanted_order, autojunk=False).get_matching_blocks():
        stay.update(wanted_order[block.b:block.b + block.size])
    where = " ".join(path)
    result = []
    for index, name in enumerate(wanted_order):
        if name in stay:
            continue
        result.append(f"move {where} {name} top" if index == 0 else
                      f"move {where} {name} after {wanted_order[index - 1]}")
    return result


def fix_commands(current, wanted):
    """The set, delete and move lines that take current to wanted, or [] when nothing needs typing (or neither is
    set commands)."""
    fix = Fix()
    compare(tree(current), tree(wanted), [], fix)
    return list(dict.fromkeys(fix.lines)) + fix.moves


def as_config(lines, commit=True):
    """Lines wrapped for typing: configure, the lines, commit (when asked)."""
    return "\n".join(["configure"] + list(lines) + (["commit"] if commit else ["exit"]))


def config_lines(lines):
    """The lines to type, without the configure / commit / exit around them."""
    return [line for line in lines if line.strip() and line.strip().split()[0] not in WRAPPING]


def errors_in(answer):
    return [line.strip() for line in (answer or "").splitlines() if ERROR.match(line)]


def pending_changes(shell):
    """True when the candidate configuration has changes nobody has committed, False when not, None when it won't
    say."""
    answer = shell.line("check pending-changes").strip().lower()
    if re.search(r"^\s*yes\b", answer, re.MULTILINE):
        return True
    if re.search(r"^\s*no\b", answer, re.MULTILINE):
        return False
    return None


def send(pusher, address, lines, commit=True, names=()):
    """Type lines into a Palo Alto in configure mode and commit when asked. A refused line or a failed commit is
    taken back (revert config). configpush.Outcome, with committed and left_in_candidate set."""
    from ..netmap import configpush
    outcome = configpush.Outcome()
    outcome.committed = False
    outcome.left_in_candidate = False
    shell = pusher.shell(address, names)
    if shell is None:
        outcome.problem = f"Couldn't log in: {pusher.problems.get(address, 'no reason given')}"
        return outcome
    transcript = []
    lines = config_lines(lines)
    entered = False
    try:
        for setup in SETUP:
            shell.line(setup)
        pending = pending_changes(shell)
        if pending:
            outcome.problem = ("It has changes that aren't committed yet (someone may be in the middle of something): "
                               "commit or revert them first, so NOMAD's lines don't go in with them.")
            return outcome
        transcript.append(shell.line("configure"))
        entered = True
        taken = []
        for line in lines:
            answer = shell.line(line, timeout=LINE_TIMEOUT)
            transcript += [line, answer.rstrip()] if answer.strip() else [line]
            errors = errors_in(answer)
            if errors:
                outcome.refused.append((line, errors))
                break
            taken.append(line)
        if outcome.refused:
            outcome.reverted = revert(shell, transcript)
            outcome.problem = f"It refused {outcome.first_error}"
        elif commit:
            answer = shell.line("commit", timeout=COMMIT_TIMEOUT)
            transcript += ["commit", answer.rstrip()]
            if COMMITTED.search(answer) and not COMMIT_FAILED.search(answer):
                outcome.ok = outcome.committed = True
            else:
                failed = errors_in(answer) or [line.strip() for line in answer.splitlines() if line.strip()][-3:]
                outcome.refused.append(("commit", failed or ["no answer"]))
                outcome.reverted = revert(shell, transcript)
                outcome.problem = f"The commit failed: {'; '.join(failed) or 'no answer'}"
        else:
            outcome.ok = outcome.left_in_candidate = True
        transcript.append(shell.line("exit"))
        configpush.notify_pushed(address, names, taken if outcome.ok else [], pusher.source)
    except Cancelled:
        outcome.ok = False
        outcome.problem = "Stopped." + (" The lines typed so far are in its candidate configuration (not committed): "
                                        "revert config takes them out." if entered else "")
    except (ConnectionFailed, paramiko.SSHException, OSError, EOFError) as error:
        pusher.forget(address)
        outcome.ok = False
        outcome.problem = f"The connection failed partway: {error}" + (
            " Lines it took are in its candidate configuration (not committed)." if entered else "")
    outcome.transcript = "\n".join(transcript)
    return outcome


def revert(shell, transcript):
    """Take NOMAD's lines back out of the candidate configuration: whether it worked."""
    answer = shell.line("revert config", timeout=LINE_TIMEOUT * 4)
    transcript += ["revert config", answer.rstrip()]
    return not errors_in(answer)
