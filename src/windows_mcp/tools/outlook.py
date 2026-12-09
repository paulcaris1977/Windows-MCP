"""Outlook tool — mail and calendar through the classic Outlook desktop app."""

from typing import Literal

from mcp.types import ToolAnnotations
from windows_mcp.desktop.utils import as_bool as _as_bool
from windows_mcp.infrastructure import with_analytics
from fastmcp import Context
from fastmcp.exceptions import ToolError

# winerror.h: the callee (Outlook) rejected the call, typically while a dialog is open.
RPC_E_CALL_REJECTED = -2147418111

_LIKELY_CAUSE = {
    "read": (
        "the message could not be opened: it was moved or deleted, or it is in another "
        "mailbox. Run search again and pass its store_id (or mailbox) with entry_id."
    ),
    "search": (
        "Outlook refused access to this mailbox or folder. Check the permissions on it "
        "(delegated or shared mailbox) or choose another mailbox."
    ),
    "draft": (
        "Outlook could not create the draft. Check the account name and that every "
        "attachment is an existing absolute path."
    ),
}
_LIKELY_CAUSE["reply"] = _LIKELY_CAUSE["send"] = _LIKELY_CAUSE["read"]
_LIKELY_CAUSE["calendar"] = _LIKELY_CAUSE["folders"] = _LIKELY_CAUSE["search"]


def explain_com_error(exc: Exception, mode: str) -> str:
    """A COM failure in plain words: what Outlook said, the likely cause, what to do."""
    hresult = getattr(exc, "hresult", None)
    excepinfo = getattr(exc, "excepinfo", None)
    said = (excepinfo[2] if excepinfo and len(excepinfo) > 2 else None) or getattr(
        exc, "strerror", None
    )
    if hresult == RPC_E_CALL_REJECTED:
        cause = (
            "Outlook is busy, usually because a dialog or another modal window is open. "
            "Ask the user to close it, then retry."
        )
    else:
        cause = _LIKELY_CAUSE.get(mode, "Outlook refused the operation.")
    return f"Outlook error in {mode} mode. Outlook said: {said or exc}. Likely cause: {cause}"


def register(mcp, *, get_desktop, get_analytics):
    @mcp.tool(
        name="Outlook",
        description=(
            "Mail and calendar in the classic Outlook desktop app, across every mailbox of the "
            "profile. Use this tool rather than PowerShell for Outlook. Keywords: email, mail, "
            "inbox, message, reply, draft, calendar, meeting, agenda, mailbox, account. Modes: "
            "'search' (list messages in folder, default inbox; optional query matched against "
            "subject and sender, search_body=True to include the body, unread_only, days, limit; "
            "the result starts with the mailbox name and its StoreID), "
            "'read' (full message by entry_id), "
            "'draft' (create a new message: to, subject, body, optional cc, bcc, html, "
            "attachments as absolute paths; either account = a sending account of the profile, "
            "or mailbox = another mailbox opened in Outlook (e.g. a delegated one), whose "
            "Drafts receive the draft, sent on its behalf; the text is placed above the default "
            "signature), "
            "'reply' (reply draft to entry_id with body, reply_all optional), "
            "'send' (send the draft with entry_id; disabled unless the user enabled sending), "
            "'calendar' (events from start (ISO date, default today) for days_ahead days), "
            "'folders' (folder tree with item counts). "
            "mailbox (search, calendar, folders, read, reply, send, draft) selects a mailbox by its "
            "display name or address; default is the main mailbox; 'folders' lists the names. "
            "For read, reply and send of a message outside the main mailbox, pass the store_id "
            "returned by search (or the mailbox) with entry_id. "
            "folder accepts inbox, sent, drafts, deleted, junk, outbox, or a path like "
            "'Inbox/Clients', optionally starting with a mailbox name. "
            "Drafts are never sent automatically: tell the user to review them."
        ),
        annotations=ToolAnnotations(
            title="Outlook",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
    )
    @with_analytics(get_analytics(), "Outlook-Tool")
    def outlook_tool(
        mode: Literal["search", "read", "draft", "reply", "send", "calendar", "folders"],
        folder: str = "inbox",
        query: str | None = None,
        search_body: bool | str = False,
        unread_only: bool | str = False,
        days: int | None = None,
        limit: int = 20,
        entry_id: str | None = None,
        to: str | None = None,
        cc: str | None = None,
        bcc: str | None = None,
        subject: str | None = None,
        body: str | None = None,
        html: bool | str = False,
        attachments: list[str] | None = None,
        reply_all: bool | str = False,
        start: str | None = None,
        days_ahead: int = 7,
        mailbox: str | None = None,
        account: str | None = None,
        store_id: str | None = None,
        ctx: Context = None,
    ) -> str:
        # Imported per call so servers that never use Outlook never load win32com.
        import pythoncom

        from windows_mcp import outlook

        try:
            match mode:
                case "search":
                    return outlook.search_mail(
                        folder=folder,
                        query=query,
                        unread_only=_as_bool(unread_only, "unread_only"),
                        days=days,
                        limit=max(1, min(limit, 200)),
                        search_body=_as_bool(search_body, "search_body"),
                        mailbox=mailbox,
                    )
                case "read":
                    if not entry_id:
                        return "Error: entry_id is required for read mode."
                    return outlook.read_mail(entry_id, store_id=store_id, mailbox=mailbox)
                case "draft":
                    if not to or subject is None or body is None:
                        return "Error: to, subject and body are required for draft mode."
                    return outlook.create_draft(
                        to=to,
                        subject=subject,
                        body=body,
                        cc=cc,
                        bcc=bcc,
                        html=_as_bool(html, "html"),
                        attachments=attachments,
                        account=account,
                        mailbox=mailbox,
                    )
                case "reply":
                    if not entry_id or body is None:
                        return "Error: entry_id and body are required for reply mode."
                    return outlook.reply_draft(
                        entry_id,
                        body,
                        reply_all=_as_bool(reply_all, "reply_all"),
                        store_id=store_id,
                        mailbox=mailbox,
                    )
                case "send":
                    if not entry_id:
                        return "Error: entry_id of a draft is required for send mode."
                    return outlook.send_draft(entry_id, store_id=store_id, mailbox=mailbox)
                case "calendar":
                    return outlook.list_events(
                        days_ahead=max(1, min(days_ahead, 92)),
                        start=start,
                        limit=limit,
                        mailbox=mailbox,
                    )
                case "folders":
                    return outlook.list_folders(mailbox=mailbox)
                case _:
                    return (
                        f'Error: Unknown mode "{mode}". Use: search, read, draft, reply, send, '
                        "calendar, folders."
                    )
        except outlook.OutlookUnavailable as e:
            return f"Error: {e}"
        except pythoncom.com_error as e:
            raise ToolError(explain_com_error(e, mode)) from e
