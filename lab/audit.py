"""Trilha de auditoria append-only com encadeamento de hash (tamper-evident).

Cada linha (JSONL) guarda o hash da linha anterior. Se alguém editar ou apagar
uma linha do meio, a cadeia quebra e `verify()` aponta onde.
NUNCA registre senhas, tokens ou dados pessoais sensíveis aqui.
"""
import hashlib
import json
import time
from pathlib import Path

GENESIS = "0" * 64


def _digest(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    payload = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        self._last = self._load_last_hash()

    def _load_last_hash(self) -> str:
        last = GENESIS
        if self.path.exists():
            with self.path.open(encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        last = json.loads(line)["hash"]
        return last

    def record(self, event: str, actor: str, outcome: str = "ok", **details) -> dict:
        entry = {
            "ts": round(self.clock(), 3),
            "event": event,
            "actor": actor,
            "outcome": outcome,
            "details": details,
            "prev": self._last,
        }
        entry["hash"] = _digest(entry)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self._last = entry["hash"]
        return entry

    def read(self, last: int | None = None) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open(encoding="utf-8") as f:
            rows = [json.loads(line) for line in f if line.strip()]
        return rows[-last:] if last else rows


def verify(path) -> tuple[bool, int | None]:
    """Retorna (True, None) se a cadeia está íntegra, ou (False, nº da linha)."""
    prev = GENESIS
    with Path(path).open(encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                return False, n
            if e.get("prev") != prev or e.get("hash") != _digest(e):
                return False, n
            prev = e["hash"]
    return True, None
