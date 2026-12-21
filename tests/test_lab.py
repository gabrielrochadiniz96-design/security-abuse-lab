import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lab import Lab, verify_audit  # noqa: E402
from lab.errors import (AbuseBlocked, AccountLocked, AuthError,  # noqa: E402
                        InvalidCredentials, PermissionDenied, WeakPassword)

PW = "Senha#Forte2026"


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


class LabTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = Path(self.tmp.name) / "audit.jsonl"
        self.clock = Clock()
        self.lab = Lab(":memory:", self.audit, self.clock, iterations=1000)
        self.lab.auth.create_user("admin", "Chefe#Segura2026", "admin")
        self.lab.auth.create_user("mod", "Guardia#2026xyz", "moderator")
        self.lab.register("ana", PW)
        self.lab.register("bia", "Outra#Forte2026")

    def tearDown(self):
        self.tmp.cleanup()

    def test_weak_password_rejected(self):
        with self.assertRaises(WeakPassword):
            self.lab.register("novo", "123456")

    def test_lockout_and_unlock(self):
        for _ in range(5):
            with self.assertRaises(InvalidCredentials):
                self.lab.login("ana", "errada")
        with self.assertRaises(AccountLocked):
            self.lab.login("ana", PW)
        self.clock.t += 301
        self.assertTrue(self.lab.login("ana", PW))

    def test_same_error_for_unknown_user(self):
        with self.assertRaises(InvalidCredentials) as a:
            self.lab.login("fantasma", "qualquer")
        with self.assertRaises(InvalidCredentials) as b:
            self.lab.login("ana", "errada")
        self.assertEqual(str(a.exception), str(b.exception))

    def test_bruteforce_alert(self):
        for _ in range(5):
            with self.assertRaises(AuthError):
                self.lab.login("ana", "errada")
        self.assertTrue(any(a.rule == "brute_force_usuario" for a in self.lab.abuse.alerts))

    def test_permissions(self):
        ta, tb = self.lab.login("ana", PW), self.lab.login("bia", "Outra#Forte2026")
        tm, tadm = self.lab.login("mod", "Guardia#2026xyz"), self.lab.login("admin", "Chefe#Segura2026")
        rid = self.lab.post_review(ta, "Zelda", 5, "Joguinho top")
        with self.assertRaises(PermissionDenied):
            self.lab.delete_review(tb, rid)
        with self.assertRaises(PermissionDenied):
            self.lab.read_audit(ta)
        with self.assertRaises(PermissionDenied):
            self.lab.ban_user(tm, "ana")
        self.lab.delete_review(tm, rid)
        self.assertTrue(self.lab.read_audit(tadm))

    def test_review_flood_blocked(self):
        t = self.lab.login("ana", PW)
        for i in range(5):
            self.lab.post_review(t, "Zelda", 4, f"texto {i}")
        with self.assertRaises(AbuseBlocked):
            self.lab.post_review(t, "Zelda", 4, "texto 6")
        self.clock.t += 61
        self.lab.post_review(t, "Zelda", 4, "texto depois da janela")

    def test_duplicate_blocked(self):
        t = self.lab.login("ana", PW)
        self.lab.post_review(t, "A", 3, "spam spam")
        self.lab.post_review(t, "B", 3, "spam spam")
        with self.assertRaises(AbuseBlocked):
            self.lab.post_review(t, "C", 3, "SPAM spam")

    def test_ban_revokes_session(self):
        tb, tadm = self.lab.login("bia", "Outra#Forte2026"), self.lab.login("admin", "Chefe#Segura2026")
        self.lab.ban_user(tadm, "bia")
        with self.assertRaises(AuthError):
            self.lab.post_review(tb, "Zelda", 5, "oi")

    def test_role_change_is_immediate(self):
        ta, tadm = self.lab.login("ana", PW), self.lab.login("admin", "Chefe#Segura2026")
        with self.assertRaises(PermissionDenied):
            self.lab.read_audit(ta)
        self.lab.assign_role(tadm, "ana", "admin")
        self.assertTrue(self.lab.read_audit(ta))

    def test_audit_chain_and_tamper(self):
        self.lab.login("ana", PW)
        ok, _ = verify_audit(self.audit)
        self.assertTrue(ok)
        lines = self.audit.read_text(encoding="utf-8").splitlines()
        e = json.loads(lines[1])
        e["actor"] = "outro"
        lines[1] = json.dumps(e)
        self.audit.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok, line = verify_audit(self.audit)
        self.assertFalse(ok)
        self.assertEqual(line, 2)

    def test_no_secrets_in_audit(self):
        self.lab.login("ana", PW)
        with self.assertRaises(AuthError):
            self.lab.login("ana", "SegredoErrado123")
        text = self.audit.read_text(encoding="utf-8")
        self.assertNotIn(PW, text)
        self.assertNotIn("SegredoErrado123", text)


if __name__ == "__main__":
    unittest.main()
