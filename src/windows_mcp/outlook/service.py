"""Outlook service: mail and calendar through the classic Outlook desktop COM API.

The new Outlook for Windows (olk.exe) has no COM automation interface; every
call fails with ``OutlookUnavailable`` there.

Each public function opens its own COM apartment because tools run on generic
worker threads, and Outlook objects must not cross threads.
"""

from __future__ import annotations

import logging
import re
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Any, Iterator

from tabulate import tabulate

logger = logging.getLogger(__name__)

# OlDefaultFolders
FOLDER_IDS = {
    "inbox": 6,
    "sent": 5,
    "drafts": 16,
    "deleted": 3,
    "outbox": 4,
    "junk": 23,
    "calendar": 9,
}
OL_MAIL_ITEM = 0
OL_MAIL_CLASS = 43
OL_FORMAT_HTML = 2

MAX_SCAN = 2000  # Items examined per search; bounds latency on large folders.
MAX_BODY_CHARS = 20000


class OutlookUnavailable(RuntimeError):
    pass


@contextmanager
def _outlook() -> Iterator[Any]:
    import pythoncom
    import win32com.client

    initialized = False
    try:
        pythoncom.CoInitialize()
        initialized = True
    except pythoncom.com_error:
        pass  # Thread already has an apartment; Outlook is out-of-process either way.
    try:
        try:
            app = win32com.client.Dispatch("Outlook.Application")
            namespace = app.GetNamespace("MAPI")
        except pythoncom.com_error as exc:
            raise OutlookUnavailable(
                "Classic Outlook is not available through COM. This tool needs the classic "
                "Outlook desktop app (the new Outlook for Windows has no automation API)."
            ) from exc
        yield namespace
    finally:
        if initialized:
            pythoncom.CoUninitialize()


def _local(dt: Any) -> datetime:
    """pywin32 tags Outlook's local times as UTC; drop the tzinfo, keep the wall time."""
    return datetime(dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)


def _fmt(dt: Any) -> str:
    return _local(dt).strftime("%Y-%m-%d %H:%M")


def _jet_date(dt: datetime) -> str:
    """Format *dt* the way Outlook parses Jet date literals: the user's short date and time."""
    import ctypes
    from ctypes import wintypes

    st = wintypes.WORD * 8
    system_time = st(dt.year, dt.month, dt.isoweekday() % 7, dt.day, dt.hour, dt.minute, 0, 0)
    kernel32 = ctypes.windll.kernel32
    date_buf = ctypes.create_unicode_buffer(80)
    time_buf = ctypes.create_unicode_buffer(80)
    # LOCALE_NAME_USER_DEFAULT (None), DATE_SHORTDATE = 1, TIME_NOSECONDS = 2
    kernel32.GetDateFormatEx(None, 1, ctypes.byref(system_time), None, date_buf, 80, None)
    kernel32.GetTimeFormatEx(None, 2, ctypes.byref(system_time), None, time_buf, 80)
    return f"{date_buf.value} {time_buf.value}"


def _dasl_quote(text: str) -> str:
    return text.replace("'", "''")


def _search_filter(query: str, search_body: bool) -> str:
    q = _dasl_quote(query)
    fields = [
        "urn:schemas:httpmail:subject",
        "urn:schemas:httpmail:fromname",
        "urn:schemas:httpmail:fromemail",
    ]
    if search_body:
        fields.append("urn:schemas:httpmail:textdescription")
    clauses = " OR ".join(f"\"{f}\" LIKE '%{q}%'" for f in fields)
    return f"@SQL=({clauses})"


def _same(a: Any, b: str) -> bool:
    return isinstance(a, str) and a.strip().lower() == b.strip().lower()


def _find_store(namespace: Any, mailbox: str) -> Any | None:
    """A store by display name, or the delivery store of an account by address or name."""
    for store in namespace.Stores:
        if _same(store.DisplayName, mailbox):
            return store
    for account in namespace.Accounts:
        if _same(account.SmtpAddress, mailbox) or _same(account.DisplayName, mailbox):
            store = account.DeliveryStore
            if store is not None:
                return store
    return None


def _mailboxes(namespace: Any) -> str:
    names = [store.DisplayName for store in namespace.Stores]
    names += [
        account.SmtpAddress
        for account in namespace.Accounts
        if account.SmtpAddress and account.SmtpAddress not in names
    ]
    return ", ".join(names) or "none"


def _store(namespace: Any, mailbox: str) -> Any:
    store = _find_store(namespace, mailbox)
    if store is None:
        raise ValueError(
            f"Mailbox not found: {mailbox!r}. Available mailboxes: {_mailboxes(namespace)}"
        )
    return store


def _account(namespace: Any, account: str) -> Any:
    for candidate in namespace.Accounts:
        if _same(candidate.SmtpAddress, account) or _same(candidate.DisplayName, account):
            return candidate
    available = ", ".join(a.SmtpAddress or a.DisplayName for a in namespace.Accounts)
    raise ValueError(f"Account not found: {account!r}. Available accounts: {available or 'none'}")


def _default_folder(namespace: Any, store: Any | None, key: str) -> Any:
    if store is None:
        return namespace.GetDefaultFolder(FOLDER_IDS[key])
    # Store.GetDefaultFolder returns Nothing when the store has no such folder.
    found = store.GetDefaultFolder(FOLDER_IDS[key])
    if found is None:
        raise ValueError(f"Mailbox {store.DisplayName!r} has no {key} folder.")
    return found


def _folder(namespace: Any, folder: str, mailbox: str | None = None) -> Any:
    """Resolve *folder* in *mailbox* (default store when None).

    The path may also start with a mailbox name, e.g. "Shared Mailbox/Inbox/Acme".
    """
    store = _store(namespace, mailbox) if mailbox else None
    parts = [p for p in folder.replace("\\", "/").split("/") if p]
    if store is None and parts:
        leading = _find_store(namespace, parts[0])
        if leading is not None:
            store, parts = leading, parts[1:]
    if not parts:
        return _default_folder(namespace, store, "inbox")
    if len(parts) == 1 and parts[0].lower() in FOLDER_IDS:
        return _default_folder(namespace, store, parts[0].lower())
    # A path such as "Inbox/Clients/Acme", resolved from the store's root.
    if store is None:
        current = namespace.GetDefaultFolder(FOLDER_IDS["inbox"]).Parent
    else:
        current = store.GetRootFolder()
    for part in parts:
        match = next(
            (f for f in current.Folders if f.Name.lower() == part.lower()),
            None,
        )
        if match is None:
            raise ValueError(
                f"Folder not found: {folder!r} (missing {part!r}). Paths start at the mailbox "
                f"root; mode 'folders' shows the tree. Mailboxes: {_mailboxes(namespace)}"
            )
        current = match
    return current


def _item(
    namespace: Any, entry_id: str, store_id: str | None = None, mailbox: str | None = None
) -> Any:
    """GetItemFromID with the store ID when known: items outside the default store need it."""
    if not store_id and mailbox:
        store_id = _store(namespace, mailbox).StoreID
    if store_id:
        return namespace.GetItemFromID(entry_id, store_id)
    return namespace.GetItemFromID(entry_id)


def _escape_html(text: str) -> str:
    return (
        text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", "<br>")
    )


_BODY_TAG = re.compile(r"<body[^>]*>", re.IGNORECASE)


def _insert_html(document: str, fragment: str) -> str:
    """Put *fragment* at the top of the HTML body, above what Outlook already placed there."""
    match = _BODY_TAG.search(document)
    if match is None:
        return fragment + document
    return document[: match.end()] + fragment + document[match.end() :]


def _write_above_signature(mail: Any, body: str, html: bool) -> bool:
    """Write *body* above the default signature; return whether a signature was there.

    Outlook adds the account's default signature when the item gets an inspector.
    The object model does not document this, so a missing signature is reported,
    never treated as an error.
    """
    try:
        mail.GetInspector
    except Exception:
        logger.debug("Outlook gave no inspector for the new draft", exc_info=True)
    existing_html = (mail.HTMLBody or "") if mail.BodyFormat == OL_FORMAT_HTML else ""
    # An image-only signature has no plain text: look for the image too.
    has_signature = bool((mail.Body or "").strip()) or "<img" in existing_html.lower()
    if _BODY_TAG.search(existing_html):
        # Always insert into what Outlook prepared, never overwrite it: an overwrite
        # would drop a signature that this check failed to recognise.
        fragment = body if html else f"<div>{_escape_html(body)}</div><br>"
        mail.HTMLBody = _insert_html(existing_html, fragment)
    elif html:
        mail.BodyFormat = OL_FORMAT_HTML
        mail.HTMLBody = body
    elif has_signature:
        mail.Body = body + "\n\n" + mail.Body
    else:
        mail.Body = body
    return has_signature


def _sender(item: Any) -> str:
    try:
        address = item.SenderEmailAddress or ""
        if item.SenderEmailType == "EX":
            exchange_user = item.Sender.GetExchangeUser()
            if exchange_user is not None:
                address = exchange_user.PrimarySmtpAddress
    except Exception:
        address = ""
    name = getattr(item, "SenderName", "") or ""
    return f"{name} <{address}>" if address and address != name else name


def search_mail(
    folder: str = "inbox",
    query: str | None = None,
    unread_only: bool = False,
    days: int | None = None,
    limit: int = 20,
    search_body: bool = False,
    mailbox: str | None = None,
) -> str:
    with _outlook() as ns:
        target = _folder(ns, folder, mailbox)
        # Folder.Store is Nothing for shared folders; the StoreID still identifies the items.
        owner = target.Store
        name = owner.DisplayName if owner is not None else "(shared folder)"
        header = f"Mailbox: {name}\nStoreID: {target.StoreID}\n\n"
        items = target.Items
        if query:
            items = items.Restrict(_search_filter(query, search_body))
        if unread_only:
            items = items.Restrict("[UnRead] = True")
        last_part = folder.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].strip().lower()
        sort_field = "[SentOn]" if last_part in ("sent", "drafts") else "[ReceivedTime]"
        items.Sort(sort_field, True)
        cutoff = datetime.now() - timedelta(days=days) if days else None

        rows = []
        item = items.GetFirst()
        scanned = 0
        while item is not None and len(rows) < limit and scanned < MAX_SCAN:
            scanned += 1
            if getattr(item, "Class", None) == OL_MAIL_CLASS:
                when = item.ReceivedTime if sort_field == "[ReceivedTime]" else item.SentOn
                if cutoff and _local(when) < cutoff:
                    break
                rows.append(
                    [
                        _fmt(when),
                        _sender(item),
                        item.Subject or "(no subject)",
                        "yes" if item.UnRead else "",
                        item.EntryID,
                    ]
                )
            item = items.GetNext()
    if not rows:
        return header + "No matching messages."
    return header + tabulate(rows, headers=["Date", "From", "Subject", "Unread", "EntryID"])


def read_mail(
    entry_id: str,
    max_chars: int = MAX_BODY_CHARS,
    store_id: str | None = None,
    mailbox: str | None = None,
) -> str:
    with _outlook() as ns:
        item = _item(ns, entry_id, store_id, mailbox)
        body = item.Body or ""
        if len(body) > max_chars:
            body = body[:max_chars] + f"\n... [truncated, {len(item.Body)} chars total]"
        attachments = [
            item.Attachments.Item(i).FileName for i in range(1, item.Attachments.Count + 1)
        ]
        when = item.ReceivedTime if getattr(item, "ReceivedTime", None) else item.CreationTime
        lines = [
            f"From: {_sender(item)}",
            f"To: {item.To or ''}",
            f"Cc: {item.CC or ''}",
            f"Date: {_fmt(when)}",
            f"Subject: {item.Subject or ''}",
            f"Attachments: {', '.join(attachments) if attachments else 'none'}",
            f"EntryID: {item.EntryID}",
            "",
            body,
        ]
    return "\n".join(lines)


def create_draft(
    to: str,
    subject: str,
    body: str,
    cc: str | None = None,
    bcc: str | None = None,
    html: bool = False,
    attachments: list[str] | None = None,
    account: str | None = None,
    mailbox: str | None = None,
) -> str:
    if account and mailbox:
        raise ValueError(
            "Use account for a sending account of the profile, or mailbox for another "
            "mailbox opened in it (such as a delegated one), not both."
        )
    with _outlook() as ns:
        where = "Drafts"
        if mailbox:
            # A mailbox opened through another account has no Account object, so the
            # draft is created in its own Drafts and marked as sent on its behalf.
            # SentOnBehalfOfName takes a display name; Exchange permissions decide
            # whether the message leaves "as" or "on behalf of" that mailbox.
            store = _store(ns, mailbox)
            mailbox_drafts = _default_folder(ns, store, "drafts")
            mail = mailbox_drafts.Items.Add(OL_MAIL_ITEM)
            mail.SentOnBehalfOfName = store.DisplayName
            where = f"Drafts of {store.DisplayName}, on behalf of {store.DisplayName}"
        elif account:
            sender = _account(ns, account)
            store = sender.DeliveryStore
            drafts = store.GetDefaultFolder(FOLDER_IDS["drafts"]) if store is not None else None
            # Items.Add creates the item in that folder, so the draft lands in the
            # account's own Drafts; SendUsingAccount makes it leave from that account.
            if drafts is not None:
                mail = drafts.Items.Add(OL_MAIL_ITEM)
                where = f"Drafts of {store.DisplayName}"
            else:
                mail = ns.Application.CreateItem(OL_MAIL_ITEM)
            mail.SendUsingAccount = sender
        else:
            mail = ns.Application.CreateItem(OL_MAIL_ITEM)
        mail.To = to
        if cc:
            mail.CC = cc
        if bcc:
            mail.BCC = bcc
        mail.Subject = subject
        has_signature = _write_above_signature(mail, body, html)
        for path in attachments or []:
            mail.Attachments.Add(path)
        mail.Save()
        if mailbox and mail.Parent.StoreID != store.StoreID:
            # Observed on a delegated Exchange mailbox (Dec 2026): Items.Add on its Drafts
            # saves the item in the default mailbox's Drafts. Move it where it belongs;
            # Move returns the item at its new place, with a new EntryID.
            mail = mail.Move(mailbox_drafts)
        note = (
            "default signature kept below the text"
            if has_signature
            else "no default signature was found for this account"
        )
        return f"Draft saved in {where} ({note}). EntryID: {mail.EntryID}" + (
            f" StoreID: {store.StoreID}" if mailbox else ""
        )


def reply_draft(
    entry_id: str,
    body: str,
    reply_all: bool = False,
    store_id: str | None = None,
    mailbox: str | None = None,
) -> str:
    with _outlook() as ns:
        original = _item(ns, entry_id, store_id, mailbox)
        reply = original.ReplyAll() if reply_all else original.Reply()
        if reply.BodyFormat == OL_FORMAT_HTML:
            escaped = (
                body.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\n", "<br>")
            )
            reply.HTMLBody = f"<div>{escaped}</div><br>" + reply.HTMLBody
        else:
            reply.Body = body + "\n\n" + reply.Body
        reply.Save()
        return f"Reply draft saved in Drafts (to: {reply.To}). EntryID: {reply.EntryID}"


def send_draft(entry_id: str, store_id: str | None = None, mailbox: str | None = None) -> str:
    with _outlook() as ns:
        item = _item(ns, entry_id, store_id, mailbox)
        if getattr(item, "Sent", False):
            return "Error: this message has already been sent."
        subject, to = item.Subject, item.To
        item.Send()
        return f"Sent '{subject}' to {to}."


def list_events(
    days_ahead: int = 7, start: str | None = None, limit: int = 50, mailbox: str | None = None
) -> str:
    begin = (
        datetime.fromisoformat(start)
        if start
        else datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    )
    end = begin + timedelta(days=days_ahead)
    with _outlook() as ns:
        store = _store(ns, mailbox) if mailbox else None
        items = _default_folder(ns, store, "calendar").Items
        # Order matters: recurrences expand only with IncludeRecurrences set after sorting.
        items.Sort("[Start]")
        items.IncludeRecurrences = True
        restricted = items.Restrict(
            f"[Start] < '{_jet_date(end)}' AND [End] > '{_jet_date(begin)}'"
        )
        rows = []
        item = restricted.GetFirst()
        while item is not None and len(rows) < limit:
            item_start = _local(item.Start)
            if item_start >= end:
                break
            if _local(item.End) > begin:
                rows.append(
                    [
                        item_start.strftime("%a %Y-%m-%d %H:%M"),
                        _local(item.End).strftime("%H:%M"),
                        item.Subject or "(no subject)",
                        item.Location or "",
                        item.Organizer or "",
                    ]
                )
            item = restricted.GetNext()
    if not rows:
        return f"No events between {begin:%Y-%m-%d} and {end:%Y-%m-%d}."
    return tabulate(rows, headers=["Start", "End", "Subject", "Location", "Organizer"])


DENIED = "access denied or unavailable"


def list_folders(depth: int = 2, mailbox: str | None = None) -> str:
    """Folder tree of every mailbox, or of *mailbox*; one refused mailbox does not stop the rest."""
    import pythoncom

    lines: list[str] = []

    def walk(folder: Any, level: int) -> None:
        if level > depth:
            return
        for sub in folder.Folders:
            try:
                count = sub.Items.Count
            except pythoncom.com_error:
                lines.append(f"{'  ' * level}{sub.Name} ({DENIED})")
                continue
            lines.append(f"{'  ' * level}{sub.Name} ({count})")
            walk(sub, level + 1)

    with _outlook() as ns:
        stores = [_store(ns, mailbox)] if mailbox else list(ns.Stores)
        for store in stores:
            try:
                name = store.DisplayName
            except pythoncom.com_error:
                name = "(unnamed mailbox)"
            lines.append(f"[{name}]")
            try:
                walk(store.GetRootFolder(), 1)
            except pythoncom.com_error:
                lines.append(f"  ({DENIED})")
    return "\n".join(lines)
