#!/usr/bin/env python3
"""Direct-request regression tests.

``page.request`` shares the browser profile's cookies but bypasses Playwright
route handlers. These tests prove that every direct read (prepare's "before",
commit's verification read, and ruse_verify) passes through
``LeaseSession.decide`` before it can touch the network, and that model-supplied
paths cannot change the lease origin.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from broker import _State, lease_url  # noqa: E402
from lease import Decision, LeaseError  # noqa: E402

ORIGIN = "http://127.0.0.1:8710"
PASS, FAIL = 0, 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  PASS {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name} — {detail}")


class FakeResponse:
    def __init__(self, text: str, status: int = 200):
        self._text, self.status = text, status

    def text(self) -> str:
        return self._text


class FakeRequest:
    def __init__(self):
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return FakeResponse("record 123")


class FakePage:
    def __init__(self, url: str):
        self.url = url
        self.request = FakeRequest()

    def evaluate(self, script, arg=None):
        return {"status": 200, "text": "ok"}


class FakeProposal:
    def __init__(self, method="POST", origin=ORIGIN, path="/api/contacts/123",
                 body=None):
        self.proposal_id = "p1"
        self.method, self.origin, self.path = method, origin, path
        self.body = body or {"status": "qualified"}

    def as_dict(self):
        return {"proposal_id": self.proposal_id, "method": self.method,
                "url": f"{self.origin}{self.path}", "body": self.body}


class FakeSession:
    def __init__(self, allowed: bool = True, prepare_error: Exception | None = None,
                 verify_path: str = "/contacts/123"):
        self.allowed, self.prepare_error = allowed, prepare_error
        self.spec = {
            "browser": {"allowed_origins": [ORIGIN]},
            "permissions": {"write": {"method": "POST", "path": "/api/contacts/123",
                                      "verify_path": verify_path}},
        }
        self.commits_left = 1
        self.armed = None
        self.prepare_calls = []

    def decide(self, method, url, body=None):
        if self.allowed:
            return Decision(True, "inside lease", "lease.read")
        return Decision(False, f"GET {url} is outside allowed_paths", "lease.path")

    def prepare(self, method, origin, path, body):
        self.prepare_calls.append((method, origin, path, body))
        if self.prepare_error is not None:
            raise self.prepare_error
        self.armed = FakeProposal(method, origin, path, body)
        return self.armed


def make_state(tmp: str, page: FakePage, session: FakeSession) -> _State:
    return _State({"page": page, "session": session, "enforce": True},
                  str(Path(tmp) / "receipts.jsonl"), str(Path(tmp) / "profiles"))


def receipts(tmp: str) -> list:
    path = Path(tmp) / "receipts.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def main() -> int:
    print("lease URL construction:")
    check("plain path stays on origin",
          lease_url(ORIGIN, "/contacts/123") == f"{ORIGIN}/contacts/123")
    for bad in ("@other.host/x", "//other.host/x", "/\\other.host/x",
                "https://other.host/x", "", "contacts", "/a\r\nHost: evil"):
        try:
            lease_url(ORIGIN, bad)
            check(f"reject origin-changing path {bad!r}", False, "accepted")
        except LeaseError:
            check(f"reject origin-changing path {bad!r}", True)

    with tempfile.TemporaryDirectory(prefix="ruse-direct-") as tmp:
        print("prepare's before-read:")
        page = FakePage(f"{ORIGIN}/contacts/123")
        session = FakeSession(allowed=True,
                              prepare_error=LeaseError("write not in lease"))
        try:
            make_state(tmp, page, session).prepare("/api/contacts/123", {"status": "qualified"})
            check("failed prepare never reads", False, "prepare succeeded")
        except LeaseError:
            check("failed prepare never reads", not page.request.calls,
                  str(page.request.calls))

        page = FakePage(f"{ORIGIN}/contacts/123")
        session = FakeSession(allowed=False)
        result = make_state(tmp, page, session).prepare("/api/contacts/123",
                                                        {"status": "qualified"})
        check("denied GET skips the before-read", not page.request.calls,
              str(page.request.calls))
        check("denied before-read is explained", bool(result.get("before_note")),
              json.dumps(result))
        check("denied before-read gets a deny receipt",
              any(r.get("event") == "deny" and r.get("via") == "direct-read"
                  for r in receipts(tmp)), json.dumps(receipts(tmp)))

        page = FakePage(f"{ORIGIN}/contacts/123")
        session = FakeSession(allowed=True)
        result = make_state(tmp, page, session).prepare("/api/contacts/123",
                                                        {"status": "qualified"})
        check("allowed before-read happens after prepare",
              len(page.request.calls) == 1 and result.get("before") == "record 123",
              str((page.request.calls, result.get("before"))))
        check("allowed before-read does not follow redirects",
              page.request.calls[0][1].get("max_redirects") == 0,
              str(page.request.calls))

        print("ruse_verify:")
        page = FakePage("https://evil.test/contacts/123")
        session = FakeSession(allowed=True)
        try:
            make_state(tmp, page, session).verify()
            check("verify refuses a page on another origin", False, "read allowed")
        except LeaseError:
            check("verify refuses a page on another origin", not page.request.calls,
                  str(page.request.calls))

        page = FakePage(f"{ORIGIN}/contacts/123")
        session = FakeSession(allowed=False)
        try:
            make_state(tmp, page, session).verify()
            check("verify obeys allowed_paths", False, "read allowed")
        except LeaseError:
            check("verify obeys allowed_paths", not page.request.calls,
                  str(page.request.calls))

        page = FakePage(f"{ORIGIN}/contacts/123")
        session = FakeSession(allowed=True)
        out = make_state(tmp, page, session).verify()
        check("verify reads an allowed path", out.get("status_code") == 200
              and len(page.request.calls) == 1, json.dumps(out))

        print("commit verification read:")
        page = FakePage(f"{ORIGIN}/contacts/123")
        session = FakeSession(allowed=False, verify_path="/contacts/999")
        session.armed = FakeProposal()
        result = make_state(tmp, page, session).commit("p1")
        check("commit verify read is gated", result.get("verified") is False
              and not page.request.calls, json.dumps(result))
        check("commit verify denial is visible",
              "verify read failed" in result.get("after", ""), str(result.get("after")))

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
