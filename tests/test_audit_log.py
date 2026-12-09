"""The audit log keeps decisions readable without keeping secrets or correspondence."""

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastmcp.exceptions import ToolError

from windows_mcp.infrastructure.config import SafeguardsConfig, load_config, write_config
from windows_mcp.infrastructure.safeguards import (
    SECRET_MASK,
    Safeguards,
    SafeguardMiddleware,
    mask_secrets,
)

FAKE_PASSWORD = "Fict1f-Passw0rd-42"


def make(tmp_path, **overrides):
    config = SafeguardsConfig(audit_log=str(tmp_path / "audit.jsonl"))
    for key, value in overrides.items():
        setattr(config, key, value)
    return Safeguards(config)


def records(tmp_path, name="audit.jsonl"):
    return [json.loads(line) for line in (tmp_path / name).read_text("utf-8").splitlines()]


# -- secret masking -------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f'$password = "{FAKE_PASSWORD}"',
        f"$pwd='{FAKE_PASSWORD}'; Connect-Thing",
        f"New-Session -Password {FAKE_PASSWORD} -User alex",
        f"Connect-Api -AccessToken:{FAKE_PASSWORD}",
        f"Invoke-Thing -Credential {FAKE_PASSWORD}",
        f"ConvertTo-SecureString '{FAKE_PASSWORD}' -AsPlainText -Force",
        f"ConvertTo-SecureString -String {FAKE_PASSWORD} -AsPlainText -Force",
        f'-Headers @{{Authorization = "Bearer {FAKE_PASSWORD}"}}',
        f"curl -H 'Authorization: Basic {FAKE_PASSWORD}'",
        f'{{"api_key": "{FAKE_PASSWORD}"}}',
        f"Server=db;User Id=sa;Password={FAKE_PASSWORD};",
        f"https://alex:{FAKE_PASSWORD}@example.com/x",
        f"$env:OPENAI = 'sk-{FAKE_PASSWORD}abcdef'",
        f"client_secret={FAKE_PASSWORD}&grant_type=x",
    ],
)
def test_recognised_secrets_are_masked(text):
    masked = mask_secrets(text)
    assert FAKE_PASSWORD not in masked
    assert SECRET_MASK in masked


@pytest.mark.parametrize(
    "text",
    [
        "Get-ChildItem $env:USERPROFILE\\Documents -Recurse -Filter *.pdf",
        "Get-Credential",
        "Set-Location $pwd",
        "$o = New-Object -ComObject Outlook.Application; $o.Session.Folders.Count",
    ],
)
def test_ordinary_text_is_left_alone(text):
    assert mask_secrets(text) == text


# -- acceptance criteria --------------------------------------------------

SECRET_COMMAND = f"$p = ConvertTo-SecureString '{FAKE_PASSWORD}' -AsPlainText; Connect-X -Cred $p"


def test_minimal_keeps_neither_command_nor_password(tmp_path):
    make(tmp_path).audit("PowerShell", {"command": SECRET_COMMAND, "timeout": 30}, "ok")
    raw = (tmp_path / "audit.jsonl").read_text("utf-8")
    assert FAKE_PASSWORD not in raw
    assert "ConvertTo-SecureString" not in raw
    args = records(tmp_path)[0]["args"]
    assert args["command"]["chars"] == len(SECRET_COMMAND)
    assert len(args["command"]["sha256"]) == 64
    assert args["command"]["first_word"] == "<expression>"
    assert args["timeout"] == 30


def test_minimal_keeps_a_plain_first_word(tmp_path):
    make(tmp_path).audit("PowerShell", {"command": "Get-Process | Select -First 5"}, "ok")
    assert records(tmp_path)[0]["args"]["command"]["first_word"] == "Get-Process"


def test_full_keeps_command_with_password_masked(tmp_path):
    make(tmp_path, audit_detail="full").audit("PowerShell", {"command": SECRET_COMMAND}, "ok")
    command = records(tmp_path)[0]["args"]["command"]
    assert FAKE_PASSWORD not in command
    assert command == SECRET_COMMAND.replace(f"'{FAKE_PASSWORD}'", SECRET_MASK)


def test_blocked_decisions_stay_readable(tmp_path):
    guard = make(tmp_path)
    middleware = SafeguardMiddleware(guard)

    async def call_next(context):
        return "never"

    context = SimpleNamespace(
        message=SimpleNamespace(name="PowerShell", arguments={"command": "Stop-Computer -Force"})
    )
    with pytest.raises(ToolError):
        asyncio.run(middleware.on_call_tool(context, call_next))
    record = records(tmp_path)[0]
    assert record["tool"] == "PowerShell"
    assert record["outcome"] == "blocked"
    assert record["detail"] == "PowerShell command refused: shutdown or restart"
    assert record["ts"]


# -- minimal detail per tool ----------------------------------------------


def test_minimal_outlook_keeps_no_correspondence(tmp_path):
    args = {
        "mode": "draft",
        "folder": "Inbox",
        "to": "client@example.com",
        "cc": "other@example.com",
        "bcc": "hidden@example.com",
        "subject": "Contrat confidentiel",
        "query": "facture impayée",
        "body": "Bonjour",
        "attachments": [r"C:\Users\someone\Documents\offre.pdf", r"C:\x\y.xlsx"],
        "entry_id": "00000000ABCDEF0123456789",
        "limit": 20,
    }
    make(tmp_path).audit("Outlook", args, "ok")
    raw = (tmp_path / "audit.jsonl").read_text("utf-8")
    for secret in ("example.com", "Contrat", "facture", "offre.pdf", "Bonjour", "ABCDEF"):
        assert secret not in raw
    logged = records(tmp_path)[0]["args"]
    assert logged["mode"] == "draft" and logged["folder"] == "Inbox"
    assert logged["to"] == "<18 chars>"
    assert logged["attachments"] == "<2 items>"
    assert logged["entry_id"] == "...23456789"
    assert logged["limit"] == 20


def test_minimal_outlook_keeps_mailbox_and_account(tmp_path):
    args = {"mode": "search", "mailbox": "Shared Mailbox", "account": "shared@example.com"}
    args["store_id"] = "0000000038A1BB1005E5101AA1BB08002B2A56C20000"
    make(tmp_path).audit("Outlook", args, "ok")
    logged = records(tmp_path)[0]["args"]
    assert logged["mailbox"] == "Shared Mailbox"
    assert logged["account"] == "shared@example.com"
    assert logged["store_id"] == "...56C20000"


def test_minimal_scrape_keeps_only_scheme_and_host(tmp_path):
    url = "https://example.com/private/page?id=42&mail=alex"
    make(tmp_path).audit("Scrape", {"url": url, "query": "prix"}, "ok")
    logged = records(tmp_path)[0]["args"]
    assert logged == {"url": "https://example.com", "query": "<4 chars>"}


def test_minimal_app_keeps_executable_name_and_arg_count(tmp_path):
    args = {
        "mode": "launch_executable",
        "executable": r"C:\Tools\client.exe",
        "args": ["--user", "alex", "--secret-file", r"C:\keys\k.txt"],
    }
    make(tmp_path).audit("App", args, "ok")
    logged = records(tmp_path)[0]["args"]
    assert logged == {"mode": "launch_executable", "executable": "client.exe", "args": "<4 items>"}


def test_minimal_keeps_registry_and_filesystem_paths(tmp_path):
    guard = make(tmp_path)
    guard.audit(
        "Registry", {"mode": "set", "path": r"HKCU:\Software\X", "name": "N", "value": "v"}, "ok"
    )
    guard.audit("FileSystem", {"mode": "write", "path": r"C:\a.txt", "content": "hello"}, "ok")
    registry, filesystem = (r["args"] for r in records(tmp_path))
    assert registry == {
        "mode": "set",
        "path": r"HKCU:\Software\X",
        "name": "N",
        "value": "<1 chars>",
    }
    assert filesystem == {"mode": "write", "path": r"C:\a.txt", "content": "<5 chars>"}


def test_minimal_multiedit_hides_typed_text(tmp_path):
    args = {"locs": [[10, 20, FAKE_PASSWORD], [30, 40, "alex"]], "labels": [[3, "hello"]]}
    make(tmp_path).audit("MultiEdit", args, "ok")
    raw = (tmp_path / "audit.jsonl").read_text("utf-8")
    assert FAKE_PASSWORD not in raw and "alex" not in raw and "hello" not in raw
    logged = records(tmp_path)[0]["args"]
    assert logged["locs"] == [[10, 20, f"<{len(FAKE_PASSWORD)} chars>"], [30, 40, "<4 chars>"]]


def test_minimal_notification_hides_title_and_message(tmp_path):
    make(tmp_path).audit("Notification", {"title": "Rappel", "message": "Appeler X"}, "ok")
    assert records(tmp_path)[0]["args"] == {"title": "<6 chars>", "message": "<9 chars>"}


def test_minimal_hides_strings_of_unknown_tools(tmp_path):
    make(tmp_path).audit("FutureTool", {"note": "private", "count": 3, "flag": "true"}, "ok")
    assert records(tmp_path)[0]["args"] == {"note": "<7 chars>", "count": 3, "flag": "true"}


def test_detail_is_masked_and_truncated_in_minimal(tmp_path):
    detail = f"failed with password={FAKE_PASSWORD} " + "x" * 400
    make(tmp_path).audit("Snapshot", {}, "error", detail)
    logged = records(tmp_path)[0]["detail"]
    assert FAKE_PASSWORD not in logged
    assert len(logged) == 200


# -- rotation and access rights -------------------------------------------


def test_rotation_keeps_the_configured_number_of_archives(tmp_path):
    guard = make(tmp_path, audit_max_bytes=2000, audit_keep=2)
    for i in range(200):
        guard.audit("Wait", {"duration": i}, "ok")
    files = sorted(p.name for p in tmp_path.iterdir())
    assert files == ["audit.1.jsonl", "audit.2.jsonl", "audit.jsonl"]
    for name in files:
        assert (tmp_path / name).stat().st_size <= 2000
    # Newest calls are in the current file, oldest surviving ones in the last archive.
    assert records(tmp_path)[-1]["args"]["duration"] == 199
    assert (
        records(tmp_path, "audit.2.jsonl")[0]["args"]["duration"]
        < (records(tmp_path, "audit.1.jsonl")[0]["args"]["duration"])
    )


def test_rotation_with_no_archive_starts_over(tmp_path):
    guard = make(tmp_path, audit_max_bytes=2000, audit_keep=0)
    for i in range(200):
        guard.audit("Wait", {"duration": i}, "ok")
    assert [p.name for p in tmp_path.iterdir()] == ["audit.jsonl"]
    assert records(tmp_path)[-1]["args"]["duration"] == 199


def test_new_audit_file_is_restricted_to_current_user(tmp_path):
    import ntsecuritycon
    import win32api
    import win32security

    make(tmp_path).audit("Wait", {"duration": 1}, "ok")
    descriptor = win32security.GetNamedSecurityInfo(
        str(tmp_path / "audit.jsonl"),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION,
    )
    dacl = descriptor.GetSecurityDescriptorDacl()
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), ntsecuritycon.TOKEN_QUERY)
    me = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    aces = [dacl.GetAce(i) for i in range(dacl.GetAceCount())]
    assert [ace[2] for ace in aces] == [me]
    assert descriptor.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED


# -- configuration --------------------------------------------------------


def test_audit_settings_round_trip(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(
        '[safeguards]\naudit_detail = "full"\naudit_max_bytes = 200000\naudit_keep = 5\n',
        encoding="utf-8",
    )
    cfg = load_config(path)
    assert (cfg.safeguards.audit_detail, cfg.safeguards.audit_max_bytes) == ("full", 200000)
    assert cfg.safeguards.audit_keep == 5
    out = tmp_path / "out.toml"
    write_config(cfg, out)
    assert load_config(out).safeguards == cfg.safeguards


def test_audit_defaults():
    cfg = SafeguardsConfig()
    assert (cfg.audit_detail, cfg.audit_max_bytes, cfg.audit_keep) == ("minimal", 1048576, 3)


@pytest.mark.parametrize(
    "line, message",
    [
        ('audit_detail = "verbose"', "audit_detail"),
        ("audit_max_bytes = 1000", "audit_max_bytes"),
        ("audit_keep = -1", "audit_keep"),
        ('audit_keep = "3"', "audit_keep"),
    ],
)
def test_bad_audit_settings_are_rejected(tmp_path, line, message):
    path = tmp_path / "config.toml"
    path.write_text(f"[safeguards]\n{line}\n", encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_config(path)
