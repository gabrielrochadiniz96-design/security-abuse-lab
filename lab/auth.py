"""Autenticação: PBKDF2-SHA256 + salt, política de senha, lockout e sessões."""
import hashlib
import hmac
import os
import re
import secrets
import time
from dataclasses import dataclass

from .errors import (AccountLocked, AuthError, InvalidCredentials,
                     ValidationError, WeakPassword)

ITERATIONS = 210_000
MAX_FAILED = 5
LOCK_SECONDS = 300
SESSION_TTL = 1800
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,20}$")
COMMON = {"password123", "senha12345", "12345678910", "qwerty12345"}


@dataclass
class Session:
    token: str
    username: str
    role: str
    expires: float


def hash_password(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def check_policy(username: str, password: str) -> None:
    problems = []
    if len(password) < 10:
        problems.append("mínimo de 10 caracteres")
    if not re.search(r"[a-z]", password):
        problems.append("uma letra minúscula")
    if not re.search(r"[A-Z]", password):
        problems.append("uma letra maiúscula")
    if not re.search(r"\d", password):
        problems.append("um número")
    if username in password.lower():
        problems.append("não pode conter o nome de usuário")
    if password.lower() in COMMON:
        problems.append("senha muito comum")
    if problems:
        raise WeakPassword("Senha fraca: " + ", ".join(problems))


class AuthService:
    def __init__(self, conn, audit, clock=time.time, iterations=ITERATIONS):
        self.conn, self.audit, self.clock, self.iterations = conn, audit, clock, iterations
        self._sessions: dict[str, Session] = {}

    @staticmethod
    def _norm(username: str) -> str:
        return username.strip().lower()

    def create_user(self, username: str, password: str, role: str = "user") -> None:
        username = self._norm(username)
        if not USERNAME_RE.match(username):
            raise ValidationError("Usuário: 3-20 caracteres (letras, números e _)")
        check_policy(username, password)
        if self.conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            raise AuthError("Usuário já existe")
        salt = os.urandom(16)
        self.conn.execute(
            "INSERT INTO users(username, salt, pw_hash, iterations, role) VALUES (?,?,?,?,?)",
            (username, salt, hash_password(password, salt, self.iterations), self.iterations, role),
        )
        self.conn.commit()
        self.audit.record("user.register", username, role=role)

    def login(self, username: str, password: str, ip: str = "-") -> Session:
        username, now = self._norm(username), self.clock()
        row = self.conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

        if row is None:
            # gasta o mesmo tempo de CPU para não revelar quais usuários existem
            hash_password(password, b"\0" * 16, self.iterations)
            self.audit.record("login", username, "failed", ip=ip, reason="unknown_user")
            raise InvalidCredentials("Credenciais inválidas")

        if row["banned"]:
            self.audit.record("login", username, "denied", ip=ip, reason="banned")
            raise AccountLocked("Conta indisponível")
        if row["locked_until"] > now:
            self.audit.record("login", username, "denied", ip=ip, reason="locked")
            raise AccountLocked("Conta bloqueada temporariamente")

        candidate = hash_password(password, row["salt"], row["iterations"])
        if not hmac.compare_digest(candidate, row["pw_hash"]):
            failed = row["failed"] + 1
            locked_until = 0.0
            if failed >= MAX_FAILED:
                locked_until, failed = now + LOCK_SECONDS, 0
                self.audit.record("account.locked", username, "denied", ip=ip, seconds=LOCK_SECONDS)
            self.conn.execute("UPDATE users SET failed=?, locked_until=? WHERE username=?",
                              (failed, locked_until, username))
            self.conn.commit()
            self.audit.record("login", username, "failed", ip=ip, reason="bad_password")
            raise InvalidCredentials("Credenciais inválidas")

        self.conn.execute("UPDATE users SET failed=0, locked_until=0 WHERE username=?", (username,))
        self.conn.commit()
        session = Session(secrets.token_urlsafe(32), username, row["role"], now + SESSION_TTL)
        self._sessions[session.token] = session
        self.audit.record("login", username, ip=ip)
        return session

    def validate(self, token: str) -> Session | None:
        s = self._sessions.get(token)
        if s is None:
            return None
        if s.expires <= self.clock():
            self._sessions.pop(token, None)
            return None
        row = self.conn.execute("SELECT role, banned FROM users WHERE username=?", (s.username,)).fetchone()
        if row is None or row["banned"]:
            self._sessions.pop(token, None)
            return None
        # papel lido do banco a cada chamada: mudança de role vale na hora
        return Session(s.token, s.username, row["role"], s.expires)

    def logout(self, token: str) -> None:
        s = self._sessions.pop(token, None)
        if s:
            self.audit.record("logout", s.username)

    def revoke_user_sessions(self, username: str) -> None:
        for t in [t for t, s in self._sessions.items() if s.username == username]:
            del self._sessions[t]
