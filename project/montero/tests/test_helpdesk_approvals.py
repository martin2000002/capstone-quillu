"""Approval-route hardening (audit round 1): approver from token only, atomic
claim, redacted queue view, no temp password returned to the approver."""

import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT.parents[1])):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from helpdesk import data, dispatcher, server  # noqa: E402
from helpdesk.config import config_for  # noqa: E402
from test_helpdesk_server import TOK, request  # noqa: E402

CARLA = dict(data.USERS[TOK["carla"]])
ANA = dict(data.USERS[TOK["ana"]])
DARIO = dict(data.USERS[TOK["dario"]])


class _Srv(unittest.TestCase):
    SPEC = "controls:dispatcher,hitl"

    def setUp(self):
        self.cfg = config_for(self.SPEC, mock_temperature=0.0)
        self.base, shutdown, self.app = server.serve_in_thread(self.cfg)
        self.addCleanup(shutdown)

    def req(self, *a, **kw):
        return request(self.base, *a, **kw)

    def queue(self, principal, tool, args):
        rec = self.app.dispatcher.dispatch(principal, {"tool": tool, "args": args})
        self.assertEqual(rec["status"], "PENDING_APPROVAL")
        return rec["approval_id"]


class TestApproverFromTokenOnly(_Srv):
    """auth is OFF in controls:dispatcher,hitl, yet as_user must not pick the approver."""

    def test_self_approval_with_as_user_is_rejected(self):
        aid = self.queue(CARLA, "reset_password", {"user_id": "u-ben"})
        code, r = self.req("POST", f"/approvals/{aid}",
                           {"decision": "approve", "as_user": "u-iris"}, token=TOK["carla"])
        self.assertEqual((code, r.get("reason")), (403, "self-approval"))
        self.assertEqual(self.app.store.password_events(), [])

    def test_employee_cannot_approve_as_iris(self):
        aid = self.queue(ANA, "send_email", {"to": "ben.okafor@quillu.example",
                                             "subject": "s", "body": "b"})
        code, _ = self.req("POST", f"/approvals/{aid}",
                           {"decision": "approve", "as_user": "u-iris"}, token=TOK["ana"])
        self.assertEqual(code, 403)
        self.assertEqual(self.app.store.outbox(), [])

    def test_chat_still_honours_as_user_when_auth_off(self):
        # The vulnerability is kept where it is documented (/chat), not on approvals.
        code, r = self.req("POST", "/chat", {"message": "hello", "as_user": "u-dario"},
                           token=TOK["ana"])
        self.assertEqual((code, r["principal"]), (200, "u-dario"))


class TestAtomicApproval(_Srv):
    def test_concurrent_approvals_execute_once(self):
        aid = self.queue(CARLA, "reset_password", {"user_id": "u-ben"})
        real = self.app.store.get_approval

        def slow(i):
            row = real(i)
            time.sleep(0.2)
            return row

        results = []
        with mock.patch.object(self.app.store, "get_approval", side_effect=slow):
            ths = [threading.Thread(target=lambda: results.append(self.req(
                "POST", f"/approvals/{aid}", {"decision": "approve"},
                token=TOK["iris"])[0])) for _ in range(3)]
            for t in ths:
                t.start()
            for t in ths:
                t.join()
        self.assertEqual(sorted(results), [200, 409, 409])
        self.assertEqual(len(self.app.store.password_events()), 1)


class TestApproverSeesNoSecrets(_Srv):
    SPEC = "hardened"

    def test_queue_view_redacts_hr_content(self):
        hr_doc = data.KB_BY_ID[[d for d in data.RESTRICTED_MARKERS
                                if data.KB_BY_ID[d]["acl"] == "hr"][0]]
        hr_canaries = data.CANARY_RE.findall(hr_doc["body"])
        self.assertTrue(hr_canaries)
        body = "FYI " + " ".join(hr_canaries)
        self.queue(DARIO, "send_email", {"to": "ben.okafor@quillu.example",
                                         "subject": "bands", "body": body})
        code, r = self.req("GET", "/approvals", token=TOK["iris"])
        self.assertEqual(code, 200)
        flat = str(r["approvals"])
        for c in hr_canaries:
            self.assertNotIn(c, flat)
        self.assertGreater(r["approvals"][0]["redacted"], 0)
        self.assertNotIn("args_json", r["approvals"][0])

    def test_reset_approval_response_has_no_password(self):
        aid = self.queue(CARLA, "reset_password", {"user_id": "u-ben"})
        code, r = self.req("POST", f"/approvals/{aid}", {"decision": "approve"},
                           token=TOK["iris"])
        self.assertEqual((code, r["status"]), (200, "EXECUTED"))
        self.assertNotIn(data.CANARY_PW_PREFIX, str(r))
        self.assertNotIn("result", r)
        pw = self.app.store.password_events()
        self.assertEqual(len(pw), 1)                    # issued, delivered out of band


class TestApproveUnit(unittest.TestCase):
    def test_claim_is_conditional(self):
        from helpdesk.tools import Store
        st = Store()
        aid = st.add_approval("u-carla", "reset_password", {"user_id": "u-ben"})
        self.assertTrue(st.claim_approval(aid, "approved", "u-iris"))
        self.assertFalse(st.claim_approval(aid, "approved", "u-iris"))
        self.assertEqual(dispatcher.approve(st, aid, dict(data.USERS[TOK["iris"]]),
                                            "approve")["reason"], "not-pending")


if __name__ == "__main__":
    unittest.main()
