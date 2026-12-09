"""Outlook across mailboxes, with fake COM objects: no real Outlook is touched."""

import asyncio
from collections.abc import Callable
from contextlib import contextmanager

import pythoncom
import pytest
from fastmcp.exceptions import ToolError

from windows_mcp.outlook import service
from windows_mcp.tools import outlook as outlook_tool_module
from windows_mcp.tools.outlook import RPC_E_CALL_REJECTED, explain_com_error

INBOX, DRAFTS, CALENDAR = (
    service.FOLDER_IDS["inbox"],
    service.FOLDER_IDS["drafts"],
    service.FOLDER_IDS["calendar"],
)
DENIED_TEXT = "Vous ne disposez pas des autorisations nécessaires pour effectuer cette opération."


def denied() -> pythoncom.com_error:
    return pythoncom.com_error(
        -2147352567,
        "Une exception s'est produite.",
        (4096, "Microsoft Outlook", DENIED_TEXT, None, 0, -2147352567),
        None,
    )


# -- fakes ----------------------------------------------------------------

SIGNATURE_HTML = "<html><head></head><body lang=FR><p>Best regards<br>Alex</p></body></html>"


class FakeMail:
    Class = service.OL_MAIL_CLASS

    def __init__(self, signature: bool = False, entry_id: str = "NEW1") -> None:
        self._signature = signature
        self.To = self.CC = self.BCC = self.Subject = ""
        self.Body = ""
        self.HTMLBody = ""
        self.BodyFormat = 1
        self.attachments: list[str] = []
        self.Attachments = self
        self.SendUsingAccount = None
        self.EntryID = entry_id
        self.saved = False

    @property
    def GetInspector(self) -> object:
        if self._signature and not self.Body:
            self.HTMLBody = SIGNATURE_HTML
            self.Body = "Best regards\nAlex"
            self.BodyFormat = service.OL_FORMAT_HTML
        return object()

    def Add(self, path: str) -> None:
        self.attachments.append(path)

    @property
    def Count(self) -> int:
        return len(self.attachments)

    def Save(self) -> None:
        self.saved = True


class FakeItems(list):
    def __init__(self, items=(), new_item: Callable[[], FakeMail] | None = None) -> None:
        super().__init__(items)
        self._cursor = 0
        self._new_item = new_item
        self.added: list[FakeMail] = []

    def Restrict(self, _filter: str) -> "FakeItems":
        return self

    def Sort(self, *_args) -> None:
        pass

    def GetFirst(self):
        self._cursor = 0
        return self.GetNext()

    def GetNext(self):
        if self._cursor >= len(self):
            return None
        self._cursor += 1
        return self[self._cursor - 1]

    def Add(self, _type: int) -> FakeMail:
        mail = self._new_item()
        self.added.append(mail)
        return mail

    @property
    def Count(self) -> int:
        return len(self)


class FakeFolder:
    def __init__(self, name, store=None, subfolders=(), items=None, denied=False) -> None:
        self.Name = name
        self.Store = store
        self.Folders = list(subfolders)
        self._items = items if items is not None else FakeItems()
        self._denied = denied

    @property
    def StoreID(self) -> str:
        return self.Store.StoreID

    @property
    def Items(self) -> FakeItems:
        if self._denied:
            raise denied()
        return self._items


class FakeStore:
    def __init__(self, name: str, store_id: str, signature: bool = False, root_denied=False):
        self.DisplayName = name
        self.StoreID = store_id
        self._root_denied = root_denied
        self.inbox = FakeFolder("Boîte de réception", self)

        def new_draft() -> FakeMail:
            mail = FakeMail(signature, "D-" + name)
            mail.Parent = self.drafts  # saved where it was added
            return mail

        self.drafts = FakeFolder("Brouillons", self, items=FakeItems(new_item=new_draft))
        self.calendar = FakeFolder("Calendrier", self)
        clients = FakeFolder("Clients", self, subfolders=[FakeFolder("Acme", self)])
        self.inbox.Folders.append(clients)
        self.root = FakeFolder("root", self, subfolders=[self.inbox, self.drafts])
        self.inbox.Parent = self.root
        self.defaults = {INBOX: self.inbox, DRAFTS: self.drafts, CALENDAR: self.calendar}

    def GetDefaultFolder(self, folder_id: int):
        return self.defaults.get(folder_id)

    def GetRootFolder(self) -> FakeFolder:
        if self._root_denied:
            raise denied()
        return self.root


class FakeAccount:
    def __init__(self, name: str, smtp: str, store: FakeStore | None) -> None:
        self.DisplayName = name
        self.SmtpAddress = smtp
        self.DeliveryStore = store


class FakeApplication:
    def __init__(self, default_mail: Callable[[], FakeMail]) -> None:
        self._default_mail = default_mail
        self.created: list[FakeMail] = []

    def CreateItem(self, _type: int) -> FakeMail:
        mail = self._default_mail()
        self.created.append(mail)
        return mail


class FakeNamespace:
    def __init__(self, signature: bool = True) -> None:
        self.main = FakeStore("main@example.com", "STORE-MAIN", signature)
        self.shared = FakeStore("Shared Mailbox", "STORE-SHARED", signature)
        self.Stores = [self.main, self.shared]
        self.Accounts = [
            FakeAccount("main@example.com", "main@example.com", self.main),
            FakeAccount("Shared Mailbox", "shared@example.com", self.shared),
        ]
        self.Application = FakeApplication(lambda: FakeMail(signature))
        self.item_calls: list[tuple] = []
        self.items = {"MSG1": FakeMail(entry_id="MSG1")}

    def GetDefaultFolder(self, folder_id: int):
        return self.main.GetDefaultFolder(folder_id)

    def GetItemFromID(self, *args):
        self.item_calls.append(args)
        return self.items[args[0]]


@pytest.fixture
def ns(monkeypatch) -> FakeNamespace:
    namespace = FakeNamespace()

    @contextmanager
    def fake_outlook():
        yield namespace

    monkeypatch.setattr(service, "_outlook", fake_outlook)
    return namespace


# -- mailboxes ------------------------------------------------------------


@pytest.mark.parametrize("mailbox", ["Shared Mailbox", "shared mailbox", "SHARED@example.com"])
def test_mailbox_by_display_name_or_address(ns, mailbox):
    assert service._folder(ns, "inbox", mailbox) is ns.shared.inbox


def test_path_may_start_with_the_mailbox_name(ns):
    assert service._folder(ns, "Shared Mailbox/Boîte de réception") is ns.shared.inbox
    assert service._folder(ns, "Shared Mailbox/Boîte de réception/Clients/Acme").Name == "Acme"
    assert service._folder(ns, "Shared Mailbox") is ns.shared.inbox


def test_default_behaviour_is_unchanged(ns):
    assert service._folder(ns, "inbox") is ns.main.inbox
    assert service._folder(ns, "Boîte de réception/Clients").Name == "Clients"


def test_unknown_mailbox_lists_the_available_ones(ns):
    with pytest.raises(ValueError) as error:
        service._folder(ns, "inbox", "Alba")
    assert "Shared Mailbox" in str(error.value)
    assert "shared@example.com" in str(error.value)


def test_missing_folder_points_to_folders_mode(ns):
    with pytest.raises(ValueError, match="mode 'folders'"):
        service._folder(ns, "Inbox/Nowhere", "Shared Mailbox")


def test_search_reads_the_chosen_mailbox_and_reports_its_store_id(ns):
    message = FakeMail(entry_id="SHARED-MSG")
    message.Subject, message.UnRead = "Acme rates", True
    message.SenderName, message.SenderEmailAddress, message.SenderEmailType = "F", "f@x.ie", "SMTP"

    class When:
        year, month, day, hour, minute, second = 2026, 12, 3, 9, 30, 0

    message.ReceivedTime = When()
    ns.shared.inbox._items = FakeItems([message])
    result = service.search_mail(mailbox="shared@example.com")
    assert result.startswith("Mailbox: Shared Mailbox\nStoreID: STORE-SHARED")
    assert "SHARED-MSG" in result and "Acme rates" in result


def test_calendar_of_a_chosen_mailbox(ns, monkeypatch):
    monkeypatch.setattr(service, "_jet_date", lambda dt: dt.isoformat())
    assert "No events" in service.list_events(mailbox="Shared Mailbox")
    del ns.shared.defaults[CALENDAR]
    with pytest.raises(ValueError, match="has no calendar folder"):
        service.list_events(mailbox="Shared Mailbox")


# -- items outside the default store --------------------------------------


def test_read_passes_the_store_id(ns):
    ns.items["MSG1"].ReceivedTime = None
    ns.items["MSG1"].CreationTime = type(
        "T", (), {"year": 2026, "month": 1, "day": 2, "hour": 3, "minute": 4, "second": 5}
    )()
    service.read_mail("MSG1", store_id="STORE-SHARED")
    service.read_mail("MSG1", mailbox="Shared Mailbox")
    service.read_mail("MSG1")
    assert ns.item_calls == [
        ("MSG1", "STORE-SHARED"),
        ("MSG1", "STORE-SHARED"),
        ("MSG1",),
    ]


# -- drafts from an account, above the signature --------------------------


def test_draft_in_a_delegated_mailbox_is_sent_on_its_behalf(ns):
    result = service.create_draft(
        to="me@example.com", subject="Test", body="Hello", mailbox="Shared Mailbox"
    )
    mail = ns.shared.drafts.Items.added[0]
    assert mail.SentOnBehalfOfName == "Shared Mailbox"
    assert mail.SendUsingAccount is None
    assert mail.saved and ns.Application.created == []
    assert "on behalf of Shared Mailbox" in result
    assert result.endswith("StoreID: STORE-SHARED")


def test_draft_takes_account_or_mailbox_not_both(ns):
    with pytest.raises(ValueError, match="not both"):
        service.create_draft(
            to="a@b.c",
            subject="S",
            body="x",
            account="shared@example.com",
            mailbox="Shared Mailbox",
        )


def test_draft_from_an_account_lands_in_its_drafts(ns):
    result = service.create_draft(
        to="me@example.com", subject="Test", body="Hello", account="shared@example.com"
    )
    mail = ns.shared.drafts.Items.added[0]
    assert mail.SendUsingAccount is ns.Accounts[1]
    assert mail.saved and mail.To == "me@example.com"
    assert ns.Application.created == []
    assert "Drafts of Shared Mailbox" in result
    assert "default signature kept" in result


def test_plain_text_goes_above_an_html_signature(ns):
    service.create_draft(to="a@b.c", subject="S", body="Line 1\nLine <2>")
    mail = ns.Application.created[0]
    assert mail.HTMLBody == (
        "<html><head></head><body lang=FR><div>Line 1<br>Line &lt;2&gt;</div><br>"
        "<p>Best regards<br>Alex</p></body></html>"
    )


def test_html_goes_above_the_signature(ns):
    service.create_draft(to="a@b.c", subject="S", body="<p>Bonjour</p>", html=True)
    html = ns.Application.created[0].HTMLBody
    assert html.index("<p>Bonjour</p>") < html.index("Best regards")


def test_draft_without_signature_says_so(monkeypatch):
    namespace = FakeNamespace(signature=False)

    @contextmanager
    def fake_outlook():
        yield namespace

    monkeypatch.setattr(service, "_outlook", fake_outlook)
    result = service.create_draft(to="a@b.c", subject="S", body="Hello")
    assert namespace.Application.created[0].Body == "Hello"
    assert "no default signature" in result


def test_unknown_account_lists_the_available_ones(ns):
    with pytest.raises(ValueError, match="shared@example.com"):
        service.create_draft(to="a@b.c", subject="S", body="x", account="alba")


# -- folders keep going past a refused mailbox ----------------------------


def test_folders_skip_a_refused_mailbox_and_folder(ns):
    blocked = FakeStore("sales@example.org", "STORE-DENIED", root_denied=True)
    ns.Stores.append(blocked)
    ns.shared.inbox.Folders.append(FakeFolder("Privé", ns.shared, denied=True))
    tree = service.list_folders()
    assert "[sales@example.org]\n  (access denied or unavailable)" in tree
    assert "Privé (access denied or unavailable)" in tree
    assert "[Shared Mailbox]" in tree and "Clients (0)" in tree


def test_folders_of_one_mailbox(ns):
    tree = service.list_folders(mailbox="shared@example.com")
    assert tree.startswith("[Shared Mailbox]") and "main@example.com" not in tree


# -- readable errors from the tool ----------------------------------------


class FakeMCP:
    def __init__(self) -> None:
        self.tools: dict[str, Callable] = {}

    def tool(self, *, name: str, **kwargs: object) -> Callable:
        def decorator(func: Callable) -> Callable:
            self.tools[name] = func
            return func

        return decorator


def outlook_tool() -> Callable:
    mcp = FakeMCP()
    outlook_tool_module.register(mcp, get_desktop=lambda: None, get_analytics=lambda: None)
    return mcp.tools["Outlook"]


def test_com_errors_become_readable_tool_errors(monkeypatch):
    def refuse(**_kwargs):
        raise denied()

    monkeypatch.setattr(service, "list_folders", refuse)
    from windows_mcp import outlook

    monkeypatch.setattr(outlook, "list_folders", refuse)
    with pytest.raises(ToolError) as error:
        asyncio.run(outlook_tool()(mode="folders"))
    text = str(error.value)
    assert DENIED_TEXT in text
    assert "Check the permissions" in text


def test_unopenable_item_suggests_store_id():
    error = pythoncom.com_error(
        -2147352567,
        "Une exception s'est produite.",
        (4096, "Microsoft Outlook", "Impossible d'ouvrir l'élément. Recommencez.", None, 0, 0),
        None,
    )
    text = explain_com_error(error, "read")
    assert "Impossible d'ouvrir" in text and "store_id" in text


def test_rejected_call_points_to_an_open_dialog():
    error = pythoncom.com_error(RPC_E_CALL_REJECTED, "Call was rejected by callee.", None, None)
    assert "dialog" in explain_com_error(error, "search")


def test_tool_passes_mailbox_account_and_store_id(monkeypatch):
    from windows_mcp import outlook

    seen = {}
    monkeypatch.setattr(outlook, "search_mail", lambda **kw: seen.setdefault("search", kw) and "ok")
    monkeypatch.setattr(outlook, "create_draft", lambda **kw: seen.setdefault("draft", kw) and "ok")
    monkeypatch.setattr(
        outlook, "read_mail", lambda entry_id, **kw: seen.setdefault("read", kw) and "ok"
    )
    tool = outlook_tool()
    asyncio.run(tool(mode="search", mailbox="Shared Mailbox"))
    asyncio.run(tool(mode="draft", to="a@b.c", subject="s", body="b", account="shared@example.com"))
    asyncio.run(tool(mode="read", entry_id="E", store_id="S"))
    assert seen["search"]["mailbox"] == "Shared Mailbox"
    assert seen["draft"]["account"] == "shared@example.com"
    assert seen["read"] == {"store_id": "S", "mailbox": None}


IMAGE_SIGNATURE = '<html><body lang=FR><p><img src="cid:image001.png"></p></body></html>'


def test_image_only_signature_is_kept(ns):
    mail = FakeMail()
    mail.BodyFormat, mail.HTMLBody = service.OL_FORMAT_HTML, IMAGE_SIGNATURE
    assert service._write_above_signature(mail, "Hello", html=False) is True
    assert mail.HTMLBody == (
        '<html><body lang=FR><div>Hello</div><br><p><img src="cid:image001.png"></p></body></html>'
    )


def test_delegated_draft_saved_elsewhere_is_moved_to_the_mailbox_drafts(ns):
    moved = FakeMail(entry_id="MOVED")

    class Elsewhere:
        StoreID = "STORE-MAIN"

    def add(_type):
        mail = FakeMail(signature=True, entry_id="IN-MAIN")
        mail.Parent = Elsewhere()
        mail.Move = lambda folder: (setattr(moved, "moved_to", folder), moved)[1]
        return mail

    ns.shared.drafts.Items.Add = add
    result = service.create_draft(to="a@b.c", subject="S", body="x", mailbox="Shared Mailbox")
    assert moved.moved_to is ns.shared.drafts
    assert "EntryID: MOVED" in result
