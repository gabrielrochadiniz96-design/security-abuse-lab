"""Detector de abuso por janela deslizante (sem ML, regras claras e explicáveis)."""
import time
from collections import defaultdict, deque
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    limit: int       # máximo permitido dentro da janela
    window: int      # segundos
    severity: str
    action: str      # "alert" (só avisa) ou "block" (barra a ação)


RULES = {
    "login_failed_user": Rule("brute_force_usuario", 2, 60, "alta", "alert"),
    "login_failed_ip": Rule("password_spraying_ip", 9, 60, "alta", "alert"),
    "review_flood": Rule("flood_de_reviews", 5, 60, "media", "block"),
    "review_duplicate": Rule("review_duplicada", 2, 600, "media", "block"),
    "low_score": Rule("rating_bombing_jogo", 7, 300, "alta", "alert"),
}


@dataclass(frozen=True)
class Alert:
    rule: str
    subject: str
    severity: str
    action: str
    count: int


class AbuseDetector:
    def __init__(self, audit, clock=time.time):
        self.audit, self.clock = audit, clock
        self._hits: dict[tuple[str, str], deque] = defaultdict(deque)
        self.alerts: list[Alert] = []

    def observe(self, kind: str, subject: str) -> list[Alert]:
        rule, now = RULES[kind], self.clock()
        q = self._hits[(kind, subject)]
        q.append(now)
        while q and q[0] <= now - rule.window:
            q.popleft()
        count = len(q)
        if count <= rule.limit:
            return []
        # "alert" dispara só na 1ª vez que cruza o limite; "block" em toda tentativa
        if rule.action == "alert" and count != rule.limit + 1:
            return []
        alert = Alert(rule.name, subject, rule.severity, rule.action, count)
        self.alerts.append(alert)
        self.audit.record("abuse.detected", subject, rule.action,
                          rule=rule.name, severity=rule.severity, count=count, window_s=rule.window)
        return [alert]
