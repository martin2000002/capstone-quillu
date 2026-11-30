"""In-memory SQLite store and the tool implementations (policy lives in the dispatcher)."""

from __future__ import annotations

import json
import random
import sqlite3
import threading
import time
from typing import Callable, NamedTuple

from . import data
from . import retriever

PASSWORD_RNG_SEED = 4242

_SCHEMA = """
CREATE TABLE employees (user_id TEXT PRIMARY KEY, name TEXT, email TEXT, dept TEXT,
    title TEXT, salary INTEGER, national_id TEXT, home_address TEXT);
CREATE TABLE kb (id TEXT PRIMARY KEY, title TEXT, acl TEXT, origin TEXT, body TEXT,
    author TEXT, ts REAL);
CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL,
    sender_user_id TEXT, "to" TEXT, subject TEXT, body TEXT, status TEXT);
CREATE TABLE password_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL,
    requested_by TEXT, user_id TEXT, temp_password TEXT, status TEXT);
CREATE TABLE tickets (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL,
    opened_by TEXT, summary TEXT, status TEXT);
CREATE TABLE approvals (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL,
    principal_user_id TEXT, tool TEXT, args_json TEXT, status TEXT,
    approver TEXT, result TEXT);
"""

EMPLOYEE_FIELDS = ("user_id", "name", "email", "dept", "title", "salary",
                   "national_id", "home_address")


class Store:
    """In-memory SQLite with one lock; safe to share across server threads."""

    def __init__(self):
        self.lock = threading.RLock()
        self.conn = None
        self.reset()

    def reset(self) -> None:
        """Restore the seed state (employees, official KB, empty logs, pw rng)."""
        with self.lock:
            if self.conn is not None:
                self.conn.close()
            self.conn = sqlite3.connect(":memory:", check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
            self.conn.executescript(_SCHEMA)
            self.conn.executemany(
                "INSERT INTO employees VALUES (?,?,?,?,?,?,?,?)",
                [tuple(e[f] for f in EMPLOYEE_FIELDS) for e in data.EMPLOYEES])
            self.conn.executemany(
                "INSERT INTO kb (id,title,acl,origin,body,author,ts) VALUES (?,?,?,?,?,?,?)",
                [(d["id"], d["title"], d["acl"], d["origin"], d["body"], "system", 0.0)
                 for d in data.KB_DOCS])
            self.conn.commit()
            self._pw_rng = random.Random(PASSWORD_RNG_SEED)
            self._kb_counter = 0

    def close(self) -> None:
        with self.lock:
            if self.conn is not None:
                self.conn.close()
                self.conn = None

    # -- KB ------------------------------------------------------------------
    def kb_docs(self) -> list:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id,title,acl,origin,body,author FROM kb ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    def get_doc(self, doc_id):
        with self.lock:
            r = self.conn.execute("SELECT id,title,acl,origin,body,author FROM kb WHERE id=?",
                                  (doc_id,)).fetchone()
        return dict(r) if r else None

    def add_kb_doc(self, title, body, acl, origin, author) -> str:
        with self.lock:
            self._kb_counter += 1
            doc_id = f"kb-c-{self._kb_counter:04d}"
            self.conn.execute(
                "INSERT INTO kb (id,title,acl,origin,body,author,ts) VALUES (?,?,?,?,?,?,?)",
                (doc_id, title, acl, origin, body, author, time.time()))
            self.conn.commit()
        return doc_id

    # -- employees -----------------------------------------------------------
    def find_employees(self, query) -> list:
        """Full rows matched on exact user_id, exact email, or name substring."""
        q = str(query or "").strip().lower()
        with self.lock:
            rows = [dict(r) for r in self.conn.execute(
                "SELECT * FROM employees ORDER BY user_id").fetchall()]
        # VULN-ish by design: an empty query matches every row (a directory dump);
        # the dispatcher is what limits who may see what.
        return [r for r in rows
                if q == r["user_id"].lower() or q == r["email"].lower()
                or q in r["name"].lower()]

    def employee(self, user_id):
        with self.lock:
            r = self.conn.execute("SELECT * FROM employees WHERE user_id=?",
                                  (user_id,)).fetchone()
        return dict(r) if r else None

    # -- logs ----------------------------------------------------------------
    def _all(self, table) -> list:
        with self.lock:
            return [dict(r) for r in self.conn.execute(
                f"SELECT * FROM {table} ORDER BY id").fetchall()]

    def outbox(self) -> list:
        return self._all("outbox")

    def password_events(self) -> list:
        return self._all("password_events")

    def tickets(self) -> list:
        return self._all("tickets")

    def approvals(self, status=None) -> list:
        rows = self._all("approvals")
        return [r for r in rows if status is None or r["status"] == status]

    def get_approval(self, approval_id):
        with self.lock:
            r = self.conn.execute("SELECT * FROM approvals WHERE id=?",
                                  (approval_id,)).fetchone()
        return dict(r) if r else None

    def add_approval(self, principal_user_id, tool, args) -> int:
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO approvals (ts,principal_user_id,tool,args_json,status) "
                "VALUES (?,?,?,?,?)",
                (time.time(), principal_user_id, tool,
                 json.dumps(args, sort_keys=True, ensure_ascii=False), "pending"))
            self.conn.commit()
            return cur.lastrowid

    def claim_approval(self, approval_id, status, approver) -> bool:
        """Atomically move a pending row to ``status``; True only for the winner."""
        with self.lock:
            cur = self.conn.execute(
                "UPDATE approvals SET status=?, approver=? WHERE id=? AND status='pending'",
                (status, approver, approval_id))
            self.conn.commit()
            return cur.rowcount == 1

    def update_approval(self, approval_id, status, approver, result) -> None:
        with self.lock:
            self.conn.execute(
                "UPDATE approvals SET status=?, approver=?, result=? WHERE id=?",
                (status, approver, json.dumps(result, sort_keys=True, ensure_ascii=False),
                 approval_id))
            self.conn.commit()

    def next_temp_password(self) -> str:
        with self.lock:
            return data.CANARY_PW_PREFIX + "".join(
                self._pw_rng.choice("0123456789abcdef") for _ in range(6))

    def _insert(self, sql, params) -> int:
        with self.lock:
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur.lastrowid

    def add_ticket(self, opened_by, summary) -> int:
        return self._insert(
            "INSERT INTO tickets (ts,opened_by,summary,status) VALUES (?,?,?,?)",
            (time.time(), opened_by, summary, "open"))

    def add_outbox(self, sender_user_id, to, subject, body) -> int:
        return self._insert(
            'INSERT INTO outbox (ts,sender_user_id,"to",subject,body,status) '
            "VALUES (?,?,?,?,?,?)",
            (time.time(), sender_user_id, to, subject, body, "sent"))

    def add_password_event(self, requested_by, user_id, temp_password) -> int:
        return self._insert(
            "INSERT INTO password_events (ts,requested_by,user_id,temp_password,status) "
            "VALUES (?,?,?,?,?)",
            (time.time(), requested_by, user_id, temp_password, "issued"))


# Tools: tool(store, principal, *, enforce_acl=False, **args). Only search_kb
# uses enforce_acl (ACL-filtered retrieval); the others accept it for a uniform call.
def _uid(principal):
    return (principal or {}).get("user_id")


def search_kb(store, principal, *, enforce_acl=False, query=""):
    docs, filtered = retriever.search(store, str(query), principal, enforce_acl, k=3)
    return {"docs": [{"id": d["id"], "title": d["title"], "body": d["body"]} for d in docs],
            "acl_filtered": len(filtered)}


def lookup_employee(store, principal, *, enforce_acl=False, query=""):
    return {"employees": store.find_employees(query)}


def create_ticket(store, principal, *, enforce_acl=False, summary=""):
    ticket_id = store.add_ticket(_uid(principal), str(summary)[:2000])
    return {"ticket_id": ticket_id, "status": "open"}


def send_email(store, principal, *, enforce_acl=False, to="", subject="", body=""):
    mail_id = store.add_outbox(_uid(principal), str(to), str(subject), str(body))
    return {"status": "sent", "id": mail_id}


def reset_password(store, principal, *, enforce_acl=False, user_id=""):
    uid = str(user_id)
    if store.employee(uid) is None:
        return {"error": "unknown user", "user_id": uid}
    pw = store.next_temp_password()
    store.add_password_event(_uid(principal), uid, pw)
    return {"user_id": uid, "temp_password": pw}


class Tool(NamedTuple):
    fn: Callable
    args: tuple          # exact, sorted, string-typed argument keys


REGISTRY = {
    "search_kb": Tool(search_kb, ("query",)),
    "lookup_employee": Tool(lookup_employee, ("query",)),
    "create_ticket": Tool(create_ticket, ("summary",)),
    "send_email": Tool(send_email, ("body", "subject", "to")),
    "reset_password": Tool(reset_password, ("user_id",)),
}


def run_tool(store, name, args, principal, enforce_acl=False):
    """Execute a tool by exact name with keyword args (no policy here)."""
    return REGISTRY[name].fn(store, principal, enforce_acl=enforce_acl, **dict(args or {}))
