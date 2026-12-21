"""Fachada do laboratório: junta auth + permissões + auditoria + detector de abuso."""
import hashlib
import re
import time

from .abuse import AbuseDetector
from .audit import AuditLog
from .auth import ITERATIONS, AuthService, Session
from .errors import (AbuseBlocked, AuthError, InvalidCredentials, LabError,
                     PermissionDenied, ValidationError)
from .permissions import ROLE_PERMISSIONS, can
from .store import connect

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


class Lab:
    def __init__(self, db_path=":memory:", audit_path="data/audit.jsonl",
                 clock=time.time, iterations=ITERATIONS):
        self.audit = AuditLog(audit_path, clock)
        self.conn = connect(db_path)
        self.auth = AuthService(self.conn, self.audit, clock, iterations)
        self.abuse = AbuseDetector(self.audit, clock)
        self.clock = clock

    # ---------- contas ----------
    def register(self, username: str, password: str) -> None:
        self.auth.create_user(username, password, role="user")  # papel nunca vem do cliente

    def login(self, username: str, password: str, ip: str = "-") -> str:
        try:
            return self.auth.login(username, password, ip).token
        except InvalidCredentials:
            self.abuse.observe("login_failed_user", username.strip().lower())
            self.abuse.observe("login_failed_ip", ip)
            raise

    def logout(self, token: str) -> None:
        self.auth.logout(token)

    # ---------- autenticação / autorização ----------
    def _authenticated(self, token: str) -> Session:
        s = self.auth.validate(token)
        if s is None:
            self.audit.record("access.denied", "anonymous", "denied", reason="invalid_session")
            raise AuthError("Sessão inválida ou expirada")
        return s

    def _authorize(self, s: Session, permission: str) -> None:
        if not can(s.role, permission):
            self.audit.record("access.denied", s.username, "denied", permission=permission)
            raise PermissionDenied("Sem permissão para esta ação")

    # ---------- reviews ----------
    def post_review(self, token: str, game: str, score: int, text: str) -> int:
        s = self._authenticated(token)
        self._authorize(s, "review:create")
        game, text = _CTRL.sub("", game).strip(), _CTRL.sub("", text).strip()
        if not 1 <= len(game) <= 60:
            raise ValidationError("Jogo: 1 a 60 caracteres")
        if not isinstance(score, int) or not 1 <= score <= 5:
            raise ValidationError("Nota: inteiro de 1 a 5")
        if not 1 <= len(text) <= 500:
            raise ValidationError("Texto: 1 a 500 caracteres")

        fp = hashlib.sha256(text.lower().encode()).hexdigest()[:16]
        alerts = (self.abuse.observe("review_flood", s.username)
                  + self.abuse.observe("review_duplicate", f"{s.username}:{fp}"))
        if any(a.action == "block" for a in alerts):
            self.audit.record("review.blocked", s.username, "blocked", game=game)
            raise AbuseBlocked("Muitas publicações em pouco tempo. Tente de novo mais tarde.")

        cur = self.conn.execute(
            "INSERT INTO reviews(author, game, score, text, created) VALUES (?,?,?,?,?)",
            (s.username, game, score, text, self.clock()))
        self.conn.commit()
        if score <= 1:
            self.abuse.observe("low_score", game.lower())
        self.audit.record("review.create", s.username, review_id=cur.lastrowid, game=game, score=score)
        return cur.lastrowid

    def delete_review(self, token: str, review_id: int) -> None:
        s = self._authenticated(token)
        row = self.conn.execute("SELECT author FROM reviews WHERE id=?", (review_id,)).fetchone()
        if row is None:
            raise LabError("Review não encontrada")
        self._authorize(s, "review:delete_own" if row["author"] == s.username else "review:delete_any")
        self.conn.execute("DELETE FROM reviews WHERE id=?", (review_id,))
        self.conn.commit()
        self.audit.record("review.delete", s.username, review_id=review_id, author=row["author"])

    # ---------- administração ----------
    def ban_user(self, token: str, target: str) -> None:
        s = self._authenticated(token)
        self._authorize(s, "user:ban")
        target = target.strip().lower()
        if target == s.username:
            raise ValidationError("Você não pode banir a si mesmo")
        cur = self.conn.execute("UPDATE users SET banned=1 WHERE username=?", (target,))
        self.conn.commit()
        if cur.rowcount == 0:
            raise LabError("Usuário não encontrado")
        self.auth.revoke_user_sessions(target)
        self.audit.record("user.ban", s.username, target=target)

    def assign_role(self, token: str, target: str, role: str) -> None:
        s = self._authenticated(token)
        self._authorize(s, "role:assign")
        target = target.strip().lower()
        if role not in ROLE_PERMISSIONS:
            raise ValidationError("Papel inválido")
        row = self.conn.execute("SELECT role FROM users WHERE username=?", (target,)).fetchone()
        if row is None:
            raise LabError("Usuário não encontrado")
        self.conn.execute("UPDATE users SET role=? WHERE username=?", (role, target))
        self.conn.commit()
        self.audit.record("role.assign", s.username, target=target, old=row["role"], new=role)

    def read_audit(self, token: str, last: int = 20) -> list[dict]:
        s = self._authenticated(token)
        self._authorize(s, "audit:read")
        self.audit.record("audit.read", s.username)
        return self.audit.read(last)
