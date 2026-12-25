"""Command approval metadata shared by the service and native host."""
import os
import re
import shlex

from .i18n import load_ui_lang_pref, resolve_lang, t

PREFIX = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}", re.ASCII)
SHELL_SYNTAX = frozenset("|&;<>`$(){}[]*?~#\\\n\r")
HIGH_RISK = {
    "bash", "sh", "dash", "zsh", "fish", "env", "eval", "exec", "source",
    "sudo", "su", "doas", "rm", "dd", "mkfs", "shutdown", "poweroff", "reboot",
    "kill", "pkill", "killall", "systemctl", "chmod", "chown", "curl", "wget",
}


WINDOWS_HIGH_RISK = set("""
pwsh powershell powershell_ise cmd del erase rd rmdir rm ri format diskpart reg regedit
schtasks icacls cacls takeown iex invoke-expression invoke-command remove-item clear-content
remove-itemproperty start-process saps start rundll32 regsvr32 wscript cscript mshta
stop-computer restart-computer stop-process kill sp sc sc.exe bcdedit
""".split())


def windows_prefix(command):
    # Only this literal subset of PowerShell has a shareable prefix. Quotes
    # may group ordinary arguments, while backslashes remain path separators.
    if any(not (ch.isalnum() or ch in "_./:\\-+=' \"\t") for ch in command):
        return None
    lexer = shlex.shlex(command, posix=True)
    lexer.whitespace_split = True
    lexer.escape = ""
    try:
        words = list(lexer)
    except ValueError:
        return None
    if not words or not PREFIX.fullmatch(words[0]) or not command.lstrip().startswith(words[0]):
        return None
    name = words[0].lower().removesuffix(".exe")
    if name in WINDOWS_HIGH_RISK | HIGH_RISK or (name == "git" and "push" in words[1:]):
        return None
    return words[0]


def command_prefix(command):
    if os.name == "nt":
        return windows_prefix(command)
    if any(char in SHELL_SYNTAX or (ord(char) < 32 and char != "\t") for char in command):
        return None
    try:
        words = shlex.split(command, comments=False)
    except ValueError:
        return None
    if not words or not PREFIX.fullmatch(words[0]):
        return None
    prefix = words[0]
    executable = prefix.casefold()
    if executable in HIGH_RISK or executable.startswith("mkfs.") or (executable == "git" and "push" in words[1:]):
        return None
    return prefix


def valid_prefixes(value):
    return (
        isinstance(value, list)
        and len(value) <= 64
        and all(isinstance(item, str) and command_prefix(item) == item for item in value)
        and len(set(value)) == len(value)
    )


def command_allow_options(prefix, prefixes, *, lang=None, directory=None):
    effective = resolve_lang(lang if lang is not None else load_ui_lang_pref(directory))
    options = []
    if prefix is not None and prefix not in prefixes and len(prefixes) < 64:
        options.append({
            "decision": "allow_similar",
            "label": t("command.allow_similar", lang=effective, prefix=prefix),
            "prefix": prefix,
        })
    options.append({
        "decision": "allow_all",
        "label": t("command.allow_all", lang=effective),
        "hint": t("command.allow_all_hint", lang=effective),
    })
    return options


# ---------------------------------------------------------------------------
# Phase 5: Tier 3 Shell Risk Analysis (stdio mode)
# ---------------------------------------------------------------------------

RISK_POLICY_VERSION = "stdio-risk-v1"

RISK_LEVEL_ORDER = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
    "CRITICAL": 3,
}

PRIVILEGE_ESCALATION_COMMANDS = frozenset({
    "sudo", "su", "doas", "pkexec", "pfexec",
})

SYSTEM_DESTRUCTIVE_COMMANDS = frozenset({
    "shutdown", "poweroff", "reboot", "halt", "mkfs", "fdisk", "diskpart",
    "csrutil", "nvram", "bless",
})

SYSTEM_SENSITIVE_COMMANDS = frozenset({
    "launchctl", "diskutil", "pmset", "systemctl", "service", "kextload",
    "kextunload", "systemsetup", "scutil", "dscl",
})

DELETE_COMMANDS = frozenset({
    "rm", "rmdir", "unlink", "shred", "srm",
})

PERMISSION_COMMANDS = frozenset({
    "chmod", "chown", "chgrp", "xattr", "chflags", "setfacl",
})

NETWORK_COMMANDS = frozenset({
    "curl", "wget", "fetch", "nc", "ncat", "netcat", "socat",
    "ssh", "scp", "sftp", "ftp", "telnet",
})

DYNAMIC_EXEC_COMMANDS = frozenset({
    "eval", "exec", "source", ".",
})

SHELL_INTERPRETERS = frozenset({
    "bash", "sh", "dash", "zsh", "fish", "ksh", "csh", "tcsh",
})

SCRIPT_INTERPRETERS = frozenset({
    "python", "python3", "python2", "node", "ruby", "perl", "php", "osascript",
})

BATCH_EXEC_COMMANDS = frozenset({
    "xargs", "parallel",
})

WRITE_MODIFY_COMMANDS = frozenset({
    "tee", "dd", "truncate", "cp", "mv", "ln", "install", "mkdir", "touch", "sed",
})

_WRAPPER_COMMANDS = frozenset({
    "env", "command", "builtin", "nohup", "nice", "time",
})

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_REDIR_TOKEN_RE = re.compile(r"^(?:\d*>>?|\d*>\||&>>?|<>)$")
_SUBSTITUTION_RE = re.compile(r"\$\([^)]*\)|`[^`]*`|<\([^)]*\)|>\([^)]*\)")
_CONTROL_OTHER_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _max_risk(current: str, candidate: str) -> str:
    if RISK_LEVEL_ORDER.get(candidate, 0) > RISK_LEVEL_ORDER.get(current, 0):
        return candidate
    return current


def _split_shell_segments(tokens: list[str]) -> list[list[str]]:
    segments: list[list[str]] = []
    cur: list[str] = []
    separators = {";", "&&", "||", "|", "&", "\n", "(", ")"}
    for tok in tokens:
        if tok in separators or tok.startswith((";", "|", "&")):
            if cur:
                segments.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        segments.append(cur)
    return segments


def _extract_segment_head(segment: list[str]) -> tuple[str | None, list[str]]:
    """Strip leading env assignments and wrapper commands to find the effective executable & args."""
    idx = 0
    while idx < len(segment):
        tok = segment[idx]
        if _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        base = os.path.basename(tok).casefold()
        if base in _WRAPPER_COMMANDS:
            idx += 1
            while idx < len(segment) and segment[idx].startswith("-"):
                flag = segment[idx]
                idx += 1
                if flag in {"-n", "-u", "-C"} and idx < len(segment):
                    idx += 1
            continue
        return tok, segment[idx + 1:]
    return None, []


class CommandRiskAnalysis:
    """Structured result of Tier 3 shell command risk analysis (never executes commands)."""

    def __init__(
        self,
        *,
        risk_level: str,
        reasons: list[str],
        categories: list[str],
        parsed_tokens: list[str],
        segment_heads: list[str],
        blocked: bool,
        block_reason: str | None = None,
        policy_version: str = RISK_POLICY_VERSION,
    ) -> None:
        self.risk_level = risk_level
        self.reasons = tuple(reasons)
        self.categories = tuple(categories)
        self.parsed_tokens = tuple(parsed_tokens)
        self.segment_heads = tuple(segment_heads)
        self.blocked = blocked
        self.block_reason = block_reason
        self.policy_version = policy_version

    def to_dict(self) -> dict:
        return {
            "risk_level": self.risk_level,
            "reasons": list(self.reasons),
            "categories": list(self.categories),
            "parsed_tokens": list(self.parsed_tokens),
            "segment_heads": list(self.segment_heads),
            "blocked": self.blocked,
            "block_reason": self.block_reason,
            "policy_version": self.policy_version,
        }


def analyze_shell_command(command: str) -> CommandRiskAnalysis:
    """Analyze a shell command string for risk without executing anything or spawning subprocesses."""
    from .audit import redact_secrets

    if not isinstance(command, str) or not command.strip():
        raise ValueError("Shell command must be a non-empty string.")
    if "\0" in command:
        raise ValueError("Shell command must not contain NUL bytes.")

    risk_level = "LOW"
    reasons: list[str] = []
    categories: list[str] = []
    blocked = False
    block_reason: str | None = None

    def _add(level: str, category: str, reason: str, *, block: bool = False) -> None:
        nonlocal risk_level, blocked, block_reason
        risk_level = _max_risk(risk_level, level)
        if category not in categories:
            categories.append(category)
        if reason not in reasons:
            reasons.append(reason)
        if block:
            blocked = True
            if block_reason is None:
                block_reason = reason

    if _CONTROL_OTHER_RE.search(command):
        _add("HIGH", "control_chars", "Command contains ASCII control characters.")

    if "\n" in command or "\r" in command:
        _add("MEDIUM", "shell_composition", "Command contains multi-line shell statements.")

    if _SUBSTITUTION_RE.search(command):
        _add("HIGH", "dynamic_execution", "Command uses command or process substitution ($(...), `...`, <(...), >(...)).")

    parse_failed = False
    raw_tokens: list[str] = []
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = "#"
        raw_tokens = list(lexer)
    except ValueError:
        parse_failed = True
        _add("HIGH", "unparsed_syntax", "Shell syntax could not be cleanly parsed (e.g. unclosed quotes); risk elevated.")
        raw_tokens = command.split()

    for tok in raw_tokens:
        if tok in {"|", "||", "&&", ";", "&"} or (len(tok) > 1 and tok[0] in {"|", "&", ";"}):
            _add("MEDIUM", "shell_composition", f"Uses shell composition operator '{tok}'.")
        elif tok in {"(", ")"}:
            _add("MEDIUM", "shell_composition", "Uses subshell grouping '(...)'.")
        elif _REDIR_TOKEN_RE.match(tok):
            _add("HIGH", "overwrite", f"Uses output redirection '{tok}' which can overwrite or create files.")

    segments = _split_shell_segments(raw_tokens)
    segment_heads: list[str] = []

    for seg in segments:
        head, args = _extract_segment_head(seg)
        if not head:
            continue
        base = os.path.basename(head).casefold()
        segment_heads.append(base)
        args_lower = [a.casefold() for a in args]

        if base in PRIVILEGE_ESCALATION_COMMANDS:
            _add(
                "CRITICAL",
                "privilege_escalation",
                f"Privilege escalation command '{base}' is prohibited in P0.",
                block=True,
            )
            continue

        if base in SYSTEM_DESTRUCTIVE_COMMANDS or base.startswith("mkfs."):
            _add(
                "CRITICAL",
                "system_operation",
                f"System-level destructive command '{base}' is prohibited in P0.",
                block=True,
            )
            continue

        if base in SYSTEM_SENSITIVE_COMMANDS:
            if base == "diskutil" and any(a.startswith(("erase", "partition", "apfs")) for a in args_lower[:2]):
                _add(
                    "CRITICAL",
                    "system_operation",
                    "Destructive 'diskutil' operation is prohibited in P0.",
                    block=True,
                )
            else:
                _add("HIGH", "system_operation", f"System configuration command '{base}' affects host state.")

        if base in DELETE_COMMANDS:
            _add("HIGH", "delete", f"Deletes files or directories via '{base}'.")
        elif base == "find":
            if "-delete" in args_lower:
                _add("HIGH", "delete", "Uses 'find -delete' to delete matching paths.")
            if "-exec" in args_lower or "-execdir" in args_lower:
                _add("HIGH", "batch_execution", "Uses 'find -exec/-execdir' for batch command execution.")

        if base in PERMISSION_COMMANDS:
            _add("HIGH", "permission_change", f"Modifies file permissions or ownership via '{base}'.")

        if base in NETWORK_COMMANDS:
            _add("HIGH", "network", f"Performs network transfer or remote connection via '{base}'.")
        elif base == "rsync" and any(":" in a for a in args):
            _add("HIGH", "network", "Performs remote transfer via 'rsync'.")

        if base in DYNAMIC_EXEC_COMMANDS:
            _add("HIGH", "dynamic_execution", f"Executes dynamic shell code via '{base}'.")
        elif base in SHELL_INTERPRETERS:
            if any(a == "-c" or (a.startswith("-") and "c" in a[1:]) for a in args_lower):
                _add("HIGH", "dynamic_execution", f"Invokes nested shell '{base} -c'.")
            else:
                _add("MEDIUM", "shell_composition", f"Invokes subshell interpreter '{base}'.")
        elif base in SCRIPT_INTERPRETERS:
            if any(a in {"-c", "-e", "--eval", "-r"} for a in args_lower):
                _add("HIGH", "dynamic_execution", f"Executes inline script via '{base}'.")

        if base in BATCH_EXEC_COMMANDS:
            _add("HIGH", "batch_execution", f"Performs batch command execution via '{base}'.")

        if base == "dd":
            _add("HIGH", "overwrite", "Performs raw block/file copy via 'dd'.")
        elif base in WRITE_MODIFY_COMMANDS:
            if base == "sed" and any(a == "-i" or a.startswith("-i") for a in args_lower):
                _add("MEDIUM", "overwrite", "Modifies files in-place via 'sed -i'.")
            elif base in {"tee", "truncate", "mv", "cp", "ln", "install", "mkdir", "touch"}:
                _add("MEDIUM", "file_modification", f"Modifies filesystem state via '{base}'.")

        if base == "git":
            sub = next((a for a in args_lower if not a.startswith("-")), "")
            if sub in {"push", "remote", "config"}:
                _add("HIGH", "git_remote", f"Modifies Git remote or configuration via 'git {sub}'.")
            elif sub in {"reset", "clean", "checkout"}:
                _add("MEDIUM", "overwrite", f"May overwrite working tree state via 'git {sub}'.")

        if base in {"pip", "pip3", "npm", "pnpm", "yarn", "brew", "cargo", "gem", "go"}:
            if any(a in {"install", "i", "add", "upgrade", "uninstall"} for a in args_lower[:3]):
                _add("MEDIUM", "package_install", f"Installs or modifies packages via '{base}'.")
        elif base == "uv" and len(args_lower) >= 2 and args_lower[0] == "pip" and args_lower[1] in {"install", "uninstall"}:
            _add("MEDIUM", "package_install", "Modifies Python packages via 'uv pip'.")

    if parse_failed:
        for priv in PRIVILEGE_ESCALATION_COMMANDS:
            if re.search(rf"(?<![A-Za-z0-9_]){re.escape(priv)}(?![A-Za-z0-9_])", command, re.IGNORECASE):
                _add(
                    "CRITICAL",
                    "privilege_escalation",
                    f"Privilege escalation command '{priv}' detected in unparsed syntax.",
                    block=True,
                )

    if not reasons:
        reasons.append(
            "No obvious high-risk features detected; command still executes with current user privileges."
        )

    redacted_tokens = [redact_secrets(t, max_chars=256) for t in raw_tokens[:64]]
    safe_reasons = [redact_secrets(r, max_chars=512) for r in reasons]

    return CommandRiskAnalysis(
        risk_level=risk_level,
        reasons=safe_reasons,
        categories=categories,
        parsed_tokens=redacted_tokens,
        segment_heads=[redact_secrets(h, max_chars=64) for h in segment_heads[:32]],
        blocked=blocked,
        block_reason=redact_secrets(block_reason, max_chars=512) if block_reason else None,
        policy_version=RISK_POLICY_VERSION,
    )
