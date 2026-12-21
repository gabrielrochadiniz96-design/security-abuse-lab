"""Security & Abuse Lab — Evalon / V!BE GameTech
Uso:
    python main.py demo            roda o cenário completo
    python main.py verify [arq]    confere a integridade da trilha de auditoria
"""
import json
import shutil
import sys
import tempfile
from pathlib import Path

from lab import Lab, verify_audit
from lab.errors import LabError

BASE = Path(__file__).parent / "data"
AUDIT = BASE / "audit_demo.jsonl"


def step(t):
    print(f"\n=== {t} ===")


def try_(label, fn):
    try:
        r = fn()
        print(f"  [OK]        {label}")
        return r
    except LabError as e:
        print(f"  [BLOQUEADO] {label} -> {e}")


def demo():
    BASE.mkdir(exist_ok=True)
    AUDIT.unlink(missing_ok=True)
    lab = Lab(":memory:", AUDIT)

    step("1. Contas e papéis")
    lab.auth.create_user("admin_vibe", "Admin#Segura2026", "admin")
    lab.auth.create_user("mod_vibe", "Moderador#2026x", "moderator")
    try_("senha fraca ('123456')", lambda: lab.register("gabriel", "123456"))
    lab.register("gabriel", "Senha#Forte2026")
    lab.register("rival", "Outra#Forte2026")
    print("  contas criadas: admin_vibe, mod_vibe, gabriel, rival")

    step("2. Brute force no login do 'gabriel'")
    for i in range(1, 7):
        try_(f"tentativa {i} com senha errada", lambda: lab.login("gabriel", f"chute{i}", ip="203.0.113.7"))
    try_("senha CORRETA logo depois (conta já bloqueada)", lambda: lab.login("gabriel", "Senha#Forte2026", ip="203.0.113.7"))
    print("  alerta:", lab.abuse.alerts[-1])

    step("3. Flood de reviews")
    t_rival = lab.login("rival", "Outra#Forte2026")
    for i in range(1, 8):
        try_(f"rival publica review {i}", lambda: lab.post_review(t_rival, "Valorant", 4, f"Review número {i}"))

    step("4. Permissões (RBAC)")
    t_mod = lab.login("mod_vibe", "Moderador#2026x")
    t_admin = lab.login("admin_vibe", "Admin#Segura2026")
    try_("rival tenta ler a auditoria", lambda: lab.read_audit(t_rival))
    try_("rival tenta banir alguém", lambda: lab.ban_user(t_rival, "gabriel"))
    try_("moderador apaga review do rival", lambda: lab.delete_review(t_mod, 1))
    try_("moderador tenta banir (só admin pode)", lambda: lab.ban_user(t_mod, "rival"))
    try_("admin bane o rival", lambda: lab.ban_user(t_admin, "rival"))
    try_("rival tenta postar com a sessão antiga", lambda: lab.post_review(t_rival, "Valorant", 5, "Voltei"))

    step("5. Trilha de auditoria (últimos 8 eventos, lidos pelo admin)")
    for e in lab.read_audit(t_admin, last=8):
        print(f"  {e['event']:<16} actor={e['actor']:<11} {e['outcome']:<8} {json.dumps(e['details'], ensure_ascii=False)}")

    step("6. Integridade do log")
    ok, line = verify_audit(AUDIT)
    print(f"  log original: {'ÍNTEGRO' if ok else f'ADULTERADO na linha {line}'}")
    tmp = Path(tempfile.mkdtemp()) / "copia.jsonl"
    shutil.copy(AUDIT, tmp)
    lines = tmp.read_text(encoding="utf-8").splitlines()
    lines[3] = lines[3].replace('"outcome":"ok"', '"outcome":"failed"').replace('"outcome": "ok"', '"outcome": "failed"')
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, line = verify_audit(tmp)
    print(f"  cópia editada à mão: {'ÍNTEGRO' if ok else f'ADULTERADO na linha {line}'}")
    print(f"\nLog completo em: {AUDIT}")


def verify(path=None):
    path = Path(path) if path else AUDIT
    ok, line = verify_audit(path)
    print("ÍNTEGRO" if ok else f"ADULTERADO na linha {line}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "demo"
    if cmd == "demo":
        demo()
    elif cmd == "verify":
        verify(sys.argv[2] if len(sys.argv) > 2 else None)
    else:
        print(__doc__)
