"""Safeguards: refuse dangerous tool calls before they run, and audit every call.

These are guardrails against mistakes and prompt-injected instructions, not a
sandbox. A determined script can still evade pattern matching (aliases, string
building, encoded payloads), which is why encoded commands are refused outright
and why the protected-path and registry checks act on structured arguments.

Configured from the ``[safeguards]`` table of ``~/.windows-mcp/config.toml``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import ntpath
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware, MiddlewareContext

from windows_mcp.infrastructure.config import SafeguardsConfig

logger = logging.getLogger(__name__)

# Each entry: (reason, regex). Matched case-insensitively against the command.
DEFAULT_POWERSHELL_DENY: tuple[tuple[str, str], ...] = (
    (
        "disk formatting or partitioning",
        r"\b(format-volume|clear-disk|initialize-disk|remove-partition|diskpart)\b"
        r"|\bformat(\.com)?\s+[a-z]:",
    ),
    (
        "backup or shadow-copy deletion",
        r"\b(vssadmin|wbadmin)\b[^\n;|]*\bdelete\b|\bwmic\b[^\n;|]*\bshadowcopy\b[^\n;|]*\bdelete\b",
    ),
    ("boot configuration change", r"\bbcdedit\b"),
    ("free-space wipe", r"\bcipher(\.exe)?\b[^\n;|]*\s/w"),
    (
        "shutdown or restart",
        r"\b(stop-computer|restart-computer)\b|\bshutdown(\.exe)?\b[^\n;|]*\s[/-][srp]\b",
    ),
    ("execution policy change", r"\bset-executionpolicy\b"),
    ("antivirus tampering", r"\bset-mppreference\b|\badd-mppreference\b[^\n;|]*exclusion"),
    ("encoded command", r"(^|\s)-e(c|nc|ncodedcommand)?\s+[a-z0-9+/=]{16,}"),
    (
        "download-and-execute",
        r"\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|net\.webclient)\b"
        r"[^\n;]*\|\s*(iex|invoke-expression)\b"
        r"|\b(iex|invoke-expression)\b[^\n;]*\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b",
    ),
    (
        "local account or administrator change",
        r"\bnet(\.exe)?\s+(user|localgroup)\b[^\n;|]*\s/(add|delete)\b"
        r"|\b(new-localuser|remove-localuser|add-localgroupmember|set-localuser)\b",
    ),
    ("event log clearing", r"\bwevtutil(\.exe)?\s+(cl|clear-log)\b|\bclear-eventlog\b"),
    ("file ownership takeover", r"\btakeown(\.exe)?\b"),
    (
        "machine-wide registry deletion",
        r"\breg(\.exe)?\s+delete\s+(hklm|hkey_local_machine|hkcr|hkey_classes_root)\b"
        r"|\b(remove-item|remove-itemproperty|ri|rp)\b[^\n;|]*\b(hklm|hkcr):",
    ),
    (
        "deletion of a drive root or system folder",
        r"\b(remove-item|rm|ri|del|erase|rd|rmdir)\b[^\n;|]*"
        r"(\b[a-z]:\\?\*?[\"']?(\s|$|;|\|)"
        r"|\b[a-z]:\\(windows|program files( \(x86\))?|programdata)\b)",
    ),
)

_REGISTRY_MACHINE_ROOTS = (
    "hklm:",
    "hkcr:",
    "hku:",
    "hkey_local_machine",
    "hkey_classes_root",
    "hkey_users",
    "registry::hkey_local_machine",
    "registry::hkey_classes_root",
    "registry::hkey_users",
)

_FILESYSTEM_WRITE_MODES = frozenset({"write", "copy", "move", "delete"})

# Argument values that hold user content; the audit log records only their size.
_REDACTED_ARGS = frozenset({"content", "body", "text", "value", "html_body"})

SECRET_MASK = "<masqué>"

# Applied to every string written to the audit log, in both detail levels. Each
# pattern keeps its ``key`` group and replaces its ``value`` group with SECRET_MASK.
_SECRET_WORD = r"(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|credential)"
_QUOTED = r"\"[^\"]*\"|'[^']*'"
SECRET_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(rx, re.IGNORECASE)
    for rx in (
        # password = x, "api_key": "x", Password=x; (connection strings), $token = 'x'
        rf"(?P<key>\b[\w-]*{_SECRET_WORD}[\w-]*[\"']?\s*[=:]\s*)"
        rf"(?P<value>{_QUOTED}|[^\s;,&\"']+)",
        # PowerShell parameters: -Password x, -AccessToken:x, -Credential $c, -ClientSecret 'x'
        rf"(?P<key>(?<![\w-])-\w*{_SECRET_WORD}\w*\s*:?\s*)(?P<value>{_QUOTED}|[^\s;|]+)",
        # Authorization headers, with or without a scheme word
        r"(?P<key>\bauthorization[\"']?\s*[:=]\s*[\"']?(?:(?:bearer|basic|token)\s+)?)"
        r"(?P<value>[^\s\"';,]+)",
        r"(?P<key>\bbearer\s+)(?P<value>[\w.~+/=-]{8,})",
        # ConvertTo-SecureString "plain" -AsPlainText
        rf"(?P<key>\bconvertto-securestring\s+(?:-string\s+)?)(?P<value>{_QUOTED}|\S+)",
        # user:password@ in URLs
        r"(?P<key>://[^/\s:@]+:)(?P<value>[^@\s/]+)(?=@)",
        # Prefixed API keys (sk-...)
        r"(?P<key>)(?P<value>\bsk-[\w-]{16,})",
    )
)


def mask_secrets(text: str) -> str:
    """Replace the values of recognised secrets in *text* with SECRET_MASK."""
    for pattern in SECRET_PATTERNS:
        text = pattern.sub(lambda m: m.group("key") + SECRET_MASK, text)
    return text


def _mask_deep(value: Any) -> Any:
    if isinstance(value, str):
        return mask_secrets(value)
    if isinstance(value, list):
        return [_mask_deep(v) for v in value]
    if isinstance(value, dict):
        return {k: _mask_deep(v) for k, v in value.items()}
    return value


# -- minimal audit detail --------------------------------------------------
# Only the fields listed per tool keep their value; every other string becomes its
# length, so a field or a tool added later is never written in clear by default.

_FIRST_WORD = re.compile(r"[a-z][\w.-]{0,39}", re.IGNORECASE)


def _default(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value if value.lower() in ("true", "false") else f"<{len(value)} chars>"
    if isinstance(value, (list, tuple)) and all(
        isinstance(v, (int, float)) and not isinstance(v, bool) for v in value
    ):
        return list(value)
    if isinstance(value, (list, tuple, dict)):
        return f"<{len(value)} items>"
    return f"<{type(value).__name__}>"


def _keep(value: Any) -> Any:
    return value


def _length(value: Any) -> Any:
    return f"<{len(value)} chars>" if isinstance(value, str) else _default(value)


def _count(value: Any) -> Any:
    if isinstance(value, str):
        return "<1 items>" if value else "<0 items>"
    return f"<{len(value)} items>" if isinstance(value, (list, tuple)) else _default(value)


def _command(value: Any) -> Any:
    if not isinstance(value, str):
        return _default(value)
    words = value.split()
    first = words[0] if words else ""
    return {
        "chars": len(value),
        "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
        "first_word": first if _FIRST_WORD.fullmatch(first) else "<expression>",
    }


def _tail(value: Any) -> Any:
    return f"...{value[-8:]}" if isinstance(value, str) else _default(value)


def _host(value: Any) -> Any:
    if not isinstance(value, str):
        return _default(value)
    parts = urlsplit(value)
    host = parts.hostname or ""
    return f"{parts.scheme}://{host}" if parts.scheme and host else f"<{len(value)} chars>"


def _basename(value: Any) -> Any:
    return ntpath.basename(value) if isinstance(value, str) else _default(value)


def _edit_pairs(value: Any) -> Any:
    """MultiEdit [[x, y, text], ...] or [[label, text], ...]: keep targets, hide texts."""
    if not isinstance(value, list):
        return _default(value)
    return [
        [*item[:-1], _length(item[-1])] if isinstance(item, list) and item else _default(item)
        for item in value
    ]


_COORDS: dict[str, Callable[[Any], Any]] = {
    "loc": _keep,
    "label": _keep,
    "locs": _keep,
    "labels": _keep,
    "from_loc": _keep,
}
_MINIMAL_FIELDS: dict[str, dict[str, Callable[[Any], Any]]] = {
    "PowerShell": {"command": _command},
    "Outlook": {
        "mode": _keep,
        "folder": _keep,
        "start": _keep,
        "entry_id": _tail,
        "store_id": _tail,
        # The user's own mailboxes and sending accounts: needed to read a refusal.
        "mailbox": _keep,
        "account": _keep,
        "attachments": _count,
    },
    "Scrape": {"url": _host},
    "App": {
        "mode": _keep,
        "name": _keep,
        "cwd": _keep,
        "executable": _basename,
        "args": _count,
    },
    "Registry": {"mode": _keep, "path": _keep, "name": _keep, "type": _keep},
    "FileSystem": {
        "mode": _keep,
        "path": _keep,
        "destination": _keep,
        "pattern": _keep,
        "encoding": _keep,
    },
    "Process": {"mode": _keep, "name": _keep, "sort_by": _keep},
    "Clipboard": {"mode": _keep},
    "Notification": {"app_id": _keep},
    "Click": {**_COORDS, "button": _keep},
    "Type": {**_COORDS, "caret_position": _keep},
    "Scroll": {**_COORDS, "type": _keep, "direction": _keep},
    "Move": _COORDS,
    "MultiSelect": _COORDS,
    "MultiEdit": {"locs": _edit_pairs, "labels": _edit_pairs},
    "Shortcut": {"shortcut": _keep},
    "WaitFor": {"condition": _keep, "window_name": _keep},
    "Snapshot": {"region": _keep},
    "Screenshot": {"region": _keep},
}


def _restrict_to_current_user(path: Path) -> None:
    """Give the current Windows account, and nobody else, access to *path*.

    The DACL is marked protected so the folder's inherited entries no longer apply.
    """
    import ntsecuritycon
    import win32api
    import win32security

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), ntsecuritycon.TOKEN_QUERY)
    sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    dacl = win32security.ACL()
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, sid)
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        dacl,
        None,
    )


def _norm(path: str) -> str:
    return ntpath.normcase(ntpath.normpath(os.path.expandvars(path)))


def _is_within(path: str, root: str) -> bool:
    path, root = _norm(path), _norm(root)
    return path == root or path.startswith(root.rstrip("\\") + "\\")


def _is_drive_root(path: str) -> bool:
    return re.fullmatch(r"[a-z]:\\?", _norm(path)) is not None


# Active while safeguards.outlook_allow_send is false: the same consent as the Outlook tool.
EMAIL_SEND_RULE: tuple[str, str] = (
    "email sending (set safeguards.outlook_allow_send = true to allow)",
    r"outlook\.application[\s\S]*\.send\s*\("
    r"|\bsend-mailmessage\b"
    r"|\bnet\.mail\.smtpclient\b[\s\S]*\.send(async)?\s*\("
    r"|\bcdo\.message\b[\s\S]*\.send\s*\("
    r"|/sendmail\b",
)

# PowerShell writes to a registry key; the key's path follows on the same statement.
_REGISTRY_WRITE = (
    r"(\b(set-itemproperty|new-itemproperty|remove-itemproperty|remove-item|new-item|sp|rp|ni)\b"
    r"|\breg(\.exe)?\s+(add|delete|import)\b)[^\n;|]*"
)

_HIVES = {
    "hkey_current_user": "hkcu",
    "hkey_local_machine": "hklm",
    "hkey_classes_root": "hkcr",
    "hkey_users": "hku",
}


def _registry_key(path: str) -> str:
    """One spelling for a key: 'HKCU:\\A\\B', 'HKEY_CURRENT_USER/A/B/' and
    'Registry::HKEY_CURRENT_USER\\A\\B' all become 'hkcu\\a\\b'."""
    text = path.strip().replace("/", "\\")
    text = re.sub(r"^(microsoft\.powershell\.core\\)?registry::", "", text, flags=re.IGNORECASE)
    hive, _, rest = text.strip("\\").lower().partition("\\")
    hive = hive.rstrip(":")
    hive = _HIVES.get(hive, hive)
    rest = "\\".join(part for part in rest.split("\\") if part)
    return f"{hive}\\{rest}" if rest else hive


def _process_key(name: str) -> str:
    name = name.strip().lower()
    return name[:-4] if name.endswith(".exe") else name


def _process_name(pid: int) -> str | None:
    import psutil

    try:
        return psutil.Process(pid).name()
    except psutil.NoSuchProcess, psutil.AccessDenied, ValueError:
        return None


def _count_processes(name: str) -> int:
    """Processes the Process tool would stop for *name*: same exact, case-blind match."""
    import psutil

    wanted = name.lower()
    count = 0
    for proc in psutil.process_iter(["name"]):
        if (proc.info["name"] or "").lower() == wanted:
            count += 1
    return count


def _own_pids() -> set[int]:
    """This server and the processes that started it (the MCP client among them)."""
    import psutil

    pids = {os.getpid()}
    try:
        pids |= {parent.pid for parent in psutil.Process().parents()}
    except psutil.NoSuchProcess, psutil.AccessDenied:
        pass
    return pids


def _default_desktop() -> str:
    try:
        from platformdirs import user_desktop_dir

        return user_desktop_dir()
    except Exception:
        return ntpath.join(os.path.expanduser("~"), "Desktop")


class Safeguards:
    """Pure policy decisions; no I/O except the audit log."""

    def __init__(
        self,
        config: SafeguardsConfig | None = None,
        *,
        desktop_dir: Callable[[], str] = _default_desktop,
        process_name: Callable[[int], str | None] = _process_name,
        count_processes: Callable[[str], int] = _count_processes,
        own_pids: Callable[[], set[int]] = _own_pids,
    ) -> None:
        self.config = config or SafeguardsConfig()
        self._desktop_dir = desktop_dir
        self._process_name = process_name
        self._count_processes = count_processes
        self._own_pids = own_pids
        rules: list[tuple[str, str]] = []
        if self.config.powershell_default_deny:
            rules += DEFAULT_POWERSHELL_DENY
            if not self.config.outlook_allow_send:
                rules.append(EMAIL_SEND_RULE)
            for key in self.config.protected_user_registry_keys:
                tail = _registry_key(key).partition("\\")[2]
                if tail:
                    rules.append(
                        (
                            f"change to the protected autostart key {key}",
                            _REGISTRY_WRITE + re.escape(tail) + r"(?!\w)",
                        )
                    )
        rules += [("custom deny rule", pattern) for pattern in self.config.powershell_deny]
        self._ps_rules = [(reason, re.compile(rx, re.IGNORECASE)) for reason, rx in rules]
        self._audit_lock = threading.Lock()

    # -- decisions -------------------------------------------------------

    def check(self, tool: str, arguments: dict[str, Any] | None) -> str | None:
        """Return why the call is refused, or None when it may run."""
        if not self.config.enabled:
            return None
        args = arguments or {}
        match tool:
            case "PowerShell":
                return self._check_powershell(str(args.get("command") or ""))
            case "FileSystem":
                return self._check_filesystem(args)
            case "Registry":
                return self._check_registry(args)
            case "Process":
                return self._check_process(args)
            case "Outlook":
                if args.get("mode") == "send" and not self.config.outlook_allow_send:
                    return (
                        "sending email is disabled; the message stays in Drafts for the "
                        "user to review (set safeguards.outlook_allow_send = true to allow)"
                    )
        return None

    def _check_powershell(self, command: str) -> str | None:
        for reason, rule in self._ps_rules:
            if rule.search(command):
                return f"PowerShell command refused: {reason}"
        return None

    def _resolve(self, path: str) -> str:
        path = os.path.expandvars(path)
        if not ntpath.isabs(path):
            path = ntpath.join(self._desktop_dir(), path)
        return ntpath.normpath(path)

    def _check_filesystem(self, args: dict[str, Any]) -> str | None:
        mode = args.get("mode")
        if mode not in _FILESYSTEM_WRITE_MODES:
            return None
        targets = []
        if args.get("path"):
            # copy only reads its source.
            if mode != "copy":
                targets.append(self._resolve(str(args["path"])))
        if args.get("destination"):
            targets.append(self._resolve(str(args["destination"])))
        home = os.path.expanduser("~")
        for target in targets:
            if _is_drive_root(target):
                return f"FileSystem {mode} refused: {target} is a drive root"
            if mode in ("delete", "move") and _norm(target) == _norm(home):
                return f"FileSystem {mode} refused: {target} is the user profile folder"
            for root in self.config.protected_paths:
                if root and _is_within(target, root):
                    return f"FileSystem {mode} refused: {target} is inside protected {root}"
            roots = [r for r in self.config.allowed_write_roots if r]
            if roots and not any(_is_within(target, r) for r in roots):
                return f"FileSystem {mode} refused: {target} is outside the allowed write roots"
        return None

    def _check_registry(self, args: dict[str, Any]) -> str | None:
        mode = args.get("mode")
        if mode not in ("set", "delete"):
            return None
        raw = str(args.get("path") or "")
        if self.config.protect_machine_registry and raw.strip().lower().startswith(
            _REGISTRY_MACHINE_ROOTS
        ):
            return f"Registry {mode} refused: machine-wide key {raw}"
        target = _registry_key(raw)
        # delete without a value name removes the whole key, with every subkey.
        removes_key = mode == "delete" and not args.get("name")
        for key in self.config.protected_user_registry_keys:
            protected = _registry_key(key) if key else ""
            if not protected:
                continue
            inside = target == protected or target.startswith(protected + "\\")
            above = removes_key and protected.startswith(target + "\\")
            if inside or above:
                return (
                    f"Registry {mode} refused: {raw} would change the protected autostart key {key}"
                )
        return None

    def _check_process(self, args: dict[str, Any]) -> str | None:
        if args.get("mode") != "kill":
            return None
        protected = {_process_key(n) for n in self.config.protected_processes if n}
        pid, name = args.get("pid"), args.get("name")
        if pid is not None:
            try:
                pid = int(pid)
            except TypeError, ValueError:
                return None  # The tool rejects it.
            if pid in self._own_pids():
                return (
                    f"Process kill refused: PID {pid} is this server or one of the processes "
                    "that started it"
                )
            found = self._process_name(pid)
            if found and _process_key(found) in protected:
                return f"Process kill refused: {found} (PID {pid}) is a protected process"
            return None
        if name:
            name = str(name)
            if _process_key(name) in protected:
                return f"Process kill refused: {name} is a protected process"
            count = self._count_processes(name)
            if count > 1:
                return (
                    f"Process kill refused: {count} processes are named {name}; give the PID of "
                    "the one to stop (mode list shows them)"
                )
        return None

    # -- audit -----------------------------------------------------------

    def _summarize(self, tool: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
        """Arguments as written to the audit log; secrets are masked in both levels."""
        summary: dict[str, Any] = {}
        if self.config.audit_detail == "full":
            for key, value in (arguments or {}).items():
                if key in _REDACTED_ARGS and isinstance(value, str):
                    summary[key] = f"<{len(value)} chars>"
                    continue
                value = _mask_deep(value)
                if isinstance(value, str) and len(value) > 500:
                    value = value[:500] + "..."
                summary[key] = value
            return summary
        fields = _MINIMAL_FIELDS.get(tool, {})
        for key, value in (arguments or {}).items():
            summary[key] = _mask_deep(fields.get(key, _default)(value))
        return summary

    def _rotate(self, path: Path) -> None:
        """Shift audit.jsonl -> audit.1.jsonl -> ... and drop what exceeds audit_keep."""
        keep = self.config.audit_keep

        def archive(index: int) -> Path:
            return path.with_name(f"{path.stem}.{index}{path.suffix}")

        if keep <= 0:
            path.unlink()
            return
        archive(keep).unlink(missing_ok=True)
        for index in range(keep - 1, 0, -1):
            if archive(index).exists():
                archive(index).replace(archive(index + 1))
        path.replace(archive(1))

    def audit(
        self, tool: str, arguments: dict[str, Any] | None, outcome: str, detail: str | None = None
    ) -> None:
        if not self.config.audit_log:
            return
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "tool": tool,
            "outcome": outcome,
            "args": self._summarize(tool, arguments),
        }
        if detail:
            detail = mask_secrets(detail)
            record["detail"] = detail[:200] if self.config.audit_detail == "minimal" else detail
        try:
            path = Path(self.config.audit_log).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            line = json.dumps(record, ensure_ascii=False, default=str) + "\n"
            with self._audit_lock:
                if (
                    path.exists()
                    and path.stat().st_size + len(line.encode("utf-8"))
                    > self.config.audit_max_bytes
                ):
                    self._rotate(path)
                if not path.exists():
                    path.touch()
                    try:
                        _restrict_to_current_user(path)
                    except Exception:
                        logger.warning("Could not restrict audit log access", exc_info=True)
                with path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
        except Exception:
            logger.warning("Could not write audit log", exc_info=True)


class SafeguardMiddleware(Middleware):
    """Refuse calls the safeguards reject and audit every call."""

    def __init__(self, safeguards: Safeguards) -> None:
        self.safeguards = safeguards

    async def on_call_tool(self, context: MiddlewareContext, call_next: Callable) -> Any:
        name = context.message.name
        arguments = getattr(context.message, "arguments", None)
        reason = self.safeguards.check(name, arguments)
        if reason:
            self.safeguards.audit(name, arguments, "blocked", reason)
            raise ToolError(f"Blocked by safeguards: {reason}")
        try:
            result = await call_next(context)
        except Exception as exc:
            self.safeguards.audit(name, arguments, "error", str(exc)[:500])
            raise
        self.safeguards.audit(name, arguments, "ok")
        return result
