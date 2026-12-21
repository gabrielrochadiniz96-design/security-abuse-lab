"""RBAC simples: papel -> conjunto de permissões. Negado por padrão."""

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "user": frozenset({"review:create", "review:delete_own"}),
    "moderator": frozenset({"review:create", "review:delete_own", "review:delete_any"}),
    "admin": frozenset({
        "review:create", "review:delete_own", "review:delete_any",
        "user:ban", "role:assign", "audit:read",
    }),
}


def can(role: str, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, frozenset())
