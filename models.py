"""Доменные модели, роли и исключения шлюза доступа к
СУБД."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Role(str, Enum):
    """Роли субъектов доступа финансовой
    подсистемы."""

    OPERATOR = "operator"
    ANALYST = "analyst"
    AUDITOR = "auditor"
    SERVICE_ADMIN = "service_admin"

@dataclass(frozen=True)
class QueryContext:
    """Контекст безопасности входящего запроса
    приложения."""

    user_id: str
    role: Role
    session_id: str
    source_ip: str = "127.0.0.1"


class SecurityPolicyError(Exception):
    """Базовое исключение нарушения политики
    безопасности."""

    error_code: str = "SEC_POLICY_VIOLATION"
    layer: str = "unknown"

    def __init__(
        self, message: str, detail: str = ""
    ) -> None:
        super().__init__(message)
        self.public_message = message
        self.internal_detail = detail or message


class InputValidationError(SecurityPolicyError):
    """Ошибка входного контроля и валидации (Уровень
    1)."""

    error_code = "ERR_INVALID_INPUT"
    layer = "L1_VALIDATION"


class AuthorizationError(SecurityPolicyError):
    """Отказ ролевого разграничения доступа RBAC
    (Уровень 2)."""

    error_code = "ERR_ACCESS_DENIED"
    layer = "L2_RBAC"
class TemplateRegistryError(SecurityPolicyError):
    """Попытка вызова незарегистрированного шаблона
    (Уровень 3)."""

    error_code = "ERR_UNKNOWN_OPERATION"
    layer = "L3_TEMPLATE"


class DatabasePolicyError(SecurityPolicyError):
    """Блокировка запроса политикой СУБД или лимитом
    (Уровень 4)."""

    error_code = "ERR_DBMS_POLICY"
    layer = "L4_DBMS_GUARD"


@dataclass
class GatewayResponse:
    """Унифицированный безопасный ответ шлюза
    приложению."""
    ok: bool
    data: Any = None
    error_code: str = ""
    message: str = ""
    blocked_by_layer: str = ""
    rows_affected: int = 0
    meta: dict[str, Any] = field(
        default_factory=dict
    )
