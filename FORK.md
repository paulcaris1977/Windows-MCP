# Taranis fork of Windows-MCP

Fork of [CursorTouch/Windows-MCP](https://github.com/CursorTouch/Windows-MCP) (MIT,
© 2025 Jeomon George). Changes are kept in new modules where possible so upstream
updates merge cleanly.

## What this fork adds

### Safeguards (`infrastructure/safeguards.py`)
Every tool call passes through `SafeguardMiddleware` before it reaches the desktop:

- **PowerShell**: refuses disk formatting, shadow-copy/backup deletion, `bcdedit`,
  shutdown/restart, execution-policy and Defender changes, encoded commands,
  download-and-execute (`iwr ... | iex`), local account/admin changes, event-log
  clearing, `takeown`, machine-wide registry deletion, and deleting drive roots or
  system folders.
- **FileSystem**: refuses write/copy-into/move/delete under `C:\Windows`,
  `C:\Program Files`, `C:\Program Files (x86)` and `C:\ProgramData`, on drive roots,
  and deleting or moving the user profile folder.
- **Registry**: refuses `set`/`delete` under `HKLM`, `HKCR` and `HKU`.
  It also refuses changes to the per-user autostart keys `HKCU:\...\CurrentVersion\Run`
  and `RunOnce` (any spelling of the path, and deleting a parent key), and PowerShell
  writes to them.
- **Email by PowerShell**: while `outlook_allow_send = false`, refuses Outlook automation
  ending in `.Send()`, `Send-MailMessage`, `Net.Mail.SmtpClient`, `CDO.Message` and
  Microsoft Graph `/sendMail`.
- **Process**: refuses to kill a protected process (by name or PID), this server or the
  processes that started it, and a kill by name when several processes share the name.
- **Outlook**: drafts only; `send` is refused unless enabled.
- **Audit log**: one JSON line per call in `~/.windows-mcp/audit.jsonl`
  (`ok`, `blocked` or `error`), readable only by the account running the server.
  - `audit_detail = "minimal"` (default) keeps what explains a decision: tool, mode,
    file and registry paths. PowerShell commands become length, SHA-256 and first
    word; Outlook addresses, subjects and queries become lengths; Scrape URLs keep
    only scheme and host; every other text becomes its length, including fields of
    tools added later.
  - `audit_detail = "full"` keeps arguments for diagnosis (message bodies and file
    contents still as a character count).
  - In both levels, values after recognised secrets (`password=`, `-Password`,
    `-Credential`, `Authorization`/`Bearer`, `ConvertTo-SecureString`, `sk-…`,
    `user:pass@`) are written as `<masqué>`.
  - The file rotates to `audit.1.jsonl` … once it would exceed `audit_max_bytes`.

These are guardrails against mistakes and prompt-injected instructions, not a
sandbox: a deliberately obfuscated script can still get past pattern matching.

### Outlook tool (`tools/outlook.py`, `outlook/service.py`)
Mail and calendar through the **classic** Outlook desktop app (COM). Modes:
`search`, `read`, `draft`, `reply`, `send`, `calendar`, `folders`. The new Outlook
for Windows has no COM interface and is not supported.

- Every mailbox of the profile: `mailbox` (display name or address) on `search`,
  `calendar`, `folders`, `read`, `reply`, `send`; a folder path may also start with
  the mailbox name. `search` returns the mailbox's StoreID, which `read`, `reply`
  and `send` accept as `store_id` for messages outside the main mailbox.
- `draft` takes `account` (a sending account of the profile) or `mailbox` (another
  mailbox opened in Outlook, such as a delegated one). With `mailbox` the draft is
  placed in that mailbox's Drafts and marked as sent on its behalf; Exchange
  permissions decide "on behalf of" or "as". The text goes above the default
  signature Outlook inserts, image-only signatures included.
- Observed on a delegated Exchange mailbox: `Items.Add` on its Drafts saves the item
  in the main mailbox's Drafts, so the draft is moved afterwards. The signature is
  the default one of the profile, not one specific to the delegated mailbox.
- `folders` reports a refused mailbox or folder and carries on with the others.
- COM failures come back as a readable error with the likely cause.
- Mailboxes that are not in the Outlook profile (`GetSharedDefaultFolder`) are not
  reachable.

### Deletions through the Recycle Bin (`filesystem/service.py`)
- FileSystem `delete` sends files and directories to the Windows Recycle Bin
  (`SHFileOperation` with `FOF_ALLOWUNDO`, from pywin32) instead of deleting them.
- `copy` and `move` with `overwrite=True` send the existing destination to the
  Recycle Bin before replacing it; copying or moving a path onto itself is refused.
- `FOF_WANTNUKEWARNING` makes Windows ask on screen before any permanent deletion.
  If recycling fails or is cancelled, nothing is deleted and the tool returns an
  error: there is no fallback to permanent deletion.
- Network paths (UNC or mapped drives) have no Recycle Bin and are refused.
- A symbolic link or junction is removed itself; its target is never touched.
- Not covered: `write` still overwrites a file in place, and PowerShell deletions
  only go through the `powershell_deny` rules.

### Faster, private startup
- Telemetry is **off by default** (set `ANONYMIZED_TELEMETRY=true` to opt in), and
  `posthog` is no longer imported unless telemetry is on.
- `WINDOWS_MCP_PROFILE_STARTUP=1` prints `windows-mcp: ready N.NNs after process start`
  to the server log, to measure startup on the real machine.

## Configuration

Optional `~/.windows-mcp/config.toml` (all keys optional; defaults shown):

```toml
[safeguards]
enabled = true
powershell_default_deny = true          # built-in PowerShell rules
powershell_deny = []                    # extra regexes, case-insensitive
protected_paths = ['C:\Windows', 'C:\Program Files', 'C:\Program Files (x86)', 'C:\ProgramData']
allowed_write_roots = []                # non-empty: FileSystem may write only here
protect_machine_registry = true
outlook_allow_send = false
audit_log = '~/.windows-mcp/audit.jsonl' # "" disables the audit log
audit_detail = "minimal"                # or "full"
audit_max_bytes = 1048576               # rotate above this size (at least 65536)
audit_keep = 3                          # archives kept; 0 starts a fresh file
protected_processes = ['explorer.exe', 'OUTLOOK.EXE', 'claude.exe', 'Docker Desktop.exe',
  'csrss.exe', 'lsass.exe', 'winlogon.exe', 'wininit.exe', 'services.exe', 'smss.exe',
  'svchost.exe', 'dwm.exe']                # ".exe" optional, any case
protected_user_registry_keys = ['HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce']  # [] disables
```

## Install in Claude Desktop

```powershell
C:\path\to\venv\Scripts\python.exe -m pip install -U "git+https://github.com/paulcaris1977/Windows-MCP.git@taranis"
```

```json
"windows-mcp": {
  "command": "C:\\path\\to\\venv\\Scripts\\python.exe",
  "args": ["-m", "windows_mcp", "serve"]
}
```

Current upstream needs the `serve` subcommand; `python -m windows_mcp` alone only
prints usage.
