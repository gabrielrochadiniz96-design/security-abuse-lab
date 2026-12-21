"""Erros do laboratório. Mensagens genéricas de propósito (não vazar detalhes)."""


class LabError(Exception):
    pass


class ValidationError(LabError):
    pass


class AuthError(LabError):
    pass


class WeakPassword(AuthError):
    pass


class InvalidCredentials(AuthError):
    pass


class AccountLocked(AuthError):
    pass


class PermissionDenied(LabError):
    pass


class AbuseBlocked(LabError):
    pass
