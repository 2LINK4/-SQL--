"""Уровень 2 и 4: матрица RBAC и authorizer СУБД
(least privilege)."""

import sqlite3
from typing import Callable

from models import AuthorizationError, Role

# Уровень 2: допустимые операции уровня приложения по
# ролям
ROLE_OPERATIONS: dict[Role, frozenset[str]] = {
    Role.OPERATOR: frozenset(
        {
            "get_client_by_inn",
            "search_clients",
            "list_accounts",
            "create_client",
            "create_credit_app",
            "list_credit_apps",
            "create_transaction",
            "get_client_report",
        }
    ),
    Role.ANALYST: frozenset(
        {
            "get_client_by_inn",
            "search_clients",
            "list_accounts",
            "list_credit_apps",
            "list_transactions",
            "get_client_report",
        }
    ),
    Role.AUDITOR: frozenset(
        {
            "list_accounts",
            "list_credit_apps",
            "list_transactions",
            "read_audit_log",
            "verify_audit_chain",
        }
    ),
    Role.SERVICE_ADMIN: frozenset(
        {
            "get_client_by_inn",
            "list_accounts",
            "list_credit_apps",
            "archive_credit_app",
            "read_audit_log",
            "verify_audit_chain",
        }
    ),
}

# Уровень 4: политика минимальных привилегий на
# уровне СУБД
READ_ONLY_TABLES = frozenset(
    {
        "clients",
        "accounts",
        "credit_applications",
        "transactions",
    }
)
OP_INSERT_TABLES = frozenset(
    {
        "clients",
        "credit_applications",
        "transactions",
    }
)
OP_FUNCS = frozenset(
    {
        "like",
        "lower",
        "upper",
        "count",
        "sum",
        "coalesce",
        "length",
    }
)
AN_FUNCS = frozenset(
    {
        "like",
        "lower",
        "upper",
        "count",
        "sum",
        "avg",
        "min",
        "max",
    }
)
AUD_TABLES = frozenset(
    {
        "accounts",
        "credit_applications",
        "transactions",
        "audit_log",
    }
)

ROLE_DB_POLICY: dict[
    Role, dict[int, frozenset[str]]
] = {
    Role.OPERATOR: {
        sqlite3.SQLITE_SELECT: frozenset({""}),
        sqlite3.SQLITE_READ: READ_ONLY_TABLES,
        sqlite3.SQLITE_INSERT: OP_INSERT_TABLES,
        sqlite3.SQLITE_UPDATE: frozenset(
            {"accounts"}
        ),
        sqlite3.SQLITE_TRANSACTION: frozenset({""}),
        sqlite3.SQLITE_FUNCTION: OP_FUNCS,
    },
    Role.ANALYST: {
        sqlite3.SQLITE_SELECT: frozenset({""}),
        sqlite3.SQLITE_READ: READ_ONLY_TABLES,
        sqlite3.SQLITE_FUNCTION: AN_FUNCS,
    },
    Role.AUDITOR: {
        sqlite3.SQLITE_SELECT: frozenset({""}),
        sqlite3.SQLITE_READ: AUD_TABLES,
        sqlite3.SQLITE_FUNCTION: frozenset(
            {"count", "max", "min"}
        ),
    },
    Role.SERVICE_ADMIN: {
        sqlite3.SQLITE_SELECT: frozenset({""}),
        sqlite3.SQLITE_READ: READ_ONLY_TABLES
        | frozenset({"audit_log"}),
        sqlite3.SQLITE_UPDATE: frozenset(
            {"credit_applications"}
        ),
        sqlite3.SQLITE_TRANSACTION: frozenset({""}),
        sqlite3.SQLITE_FUNCTION: frozenset(
            {"count", "lower", "upper"}
        ),
    },
}

# Системные и DDL-операции, безусловно запрещенные
# для всех бизнес-ролей
FORBIDDEN_SYSTEM_ACTIONS: frozenset[int] = frozenset(
    {
        sqlite3.SQLITE_DROP_TABLE,
        sqlite3.SQLITE_DROP_INDEX,
        sqlite3.SQLITE_DROP_VIEW,
        sqlite3.SQLITE_DROP_TRIGGER,
        sqlite3.SQLITE_CREATE_TABLE,
        sqlite3.SQLITE_CREATE_INDEX,
        sqlite3.SQLITE_CREATE_VIEW,
        sqlite3.SQLITE_CREATE_TRIGGER,
        sqlite3.SQLITE_ALTER_TABLE,
        sqlite3.SQLITE_ATTACH,
        sqlite3.SQLITE_DETACH,
        sqlite3.SQLITE_PRAGMA,
        sqlite3.SQLITE_DELETE,
    }
)

def check_rbac(role: Role, operation: str) -> None:
    """Проверка права роли на выполнение
    бизнес-операции."""
    allowed = ROLE_OPERATIONS.get(role, frozenset())
    if operation not in allowed:
        raise AuthorizationError(
            "Недостаточно прав для выполнения "
            "операции.",
            f"role={role.value} denied op="
            f"{operation}",
        )


def build_sqlite_authorizer(
    role: Role,
    denied_events: list[str] | None = None,
) -> Callable[
    [
        int,
        str | None,
        str | None,
        str | None,
        str | None,
    ],
    int,
]:
    """Создает callback sqlite3_set_authorizer для
    указанной роли."""
    policy = ROLE_DB_POLICY.get(role, {})

    def authorizer(
        action: int,
        arg1: str | None,
        arg2: str | None,
        db_name: str | None,
        trigger: str | None,
    ) -> int:
        if action in FORBIDDEN_SYSTEM_ACTIONS:
            if denied_events is not None:
                denied_events.append(
                    f"SYS_ACTION_{action}:{arg1}"
                )
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK

        if action == sqlite3.SQLITE_TRANSACTION:
            if sqlite3.SQLITE_TRANSACTION in policy:
                return sqlite3.SQLITE_OK
            if denied_events is not None:
                denied_events.append(
                    f"TX_DENY:{arg1}"
                )
            return sqlite3.SQLITE_DENY

        if action == sqlite3.SQLITE_FUNCTION:
            allowed_funcs = policy.get(
                sqlite3.SQLITE_FUNCTION, frozenset()
            )
            fn_name = (arg2 or "").lower()
            if fn_name in allowed_funcs:
                return sqlite3.SQLITE_OK
            if denied_events is not None:
                denied_events.append(
                    f"FUNC_DENY:{fn_name}"
                )
            return sqlite3.SQLITE_DENY

        allowed_tables = policy.get(action)
        if allowed_tables is None:
            if denied_events is not None:
                denied_events.append(
                    f"ACTION_DENY_{action}:{arg1}"
                )
            return sqlite3.SQLITE_DENY

        target_table = (arg1 or "").lower()
        # Блокировка чтения системных каталогов
        # sqlite_master/sqlite_schema
        if target_table.startswith("sqlite_"):
            if denied_events is not None:
                denied_events.append(
                    f"META_READ_DENY:{target_table}"
                )
            return sqlite3.SQLITE_DENY
        if target_table in allowed_tables:
            return sqlite3.SQLITE_OK

        if denied_events is not None:
            denied_events.append(
                f"TABLE_DENY_{action}:{target_table}"
            )
        return sqlite3.SQLITE_DENY

    return authorizer
