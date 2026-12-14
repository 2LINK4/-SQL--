"""Ядро модели безопасного взаимодействия приложения
с СУБД."""

import sqlite3
from decimal import Decimal
from pathlib import Path
from typing import Any

from audit import AuditLogger
from models import (
    DatabasePolicyError,
    GatewayResponse,
    InputValidationError,
    QueryContext,
    SecurityPolicyError,
    TemplateRegistryError,
)
from rbac import build_sqlite_authorizer, check_rbac
from validators import (
    ALLOWED_APP_STATUSES,
    CLIENT_SEARCH_FIELDS,
    SORT_COLUMNS,
    SORT_DIRECTIONS,
    canonicalize_text,
    escape_like_pattern,
    resolve_allowlist,
    validate_account_number,
    validate_amount,
    validate_inn,
    validate_positive_int,
)

MAX_VM_STEPS = 50_000
MAX_RESULT_ROWS = 100


def init_demo_database(db_path: str | Path) -> None:
    """Инициализирует демонстрационную БД
    финансово-банковской подсистемы."""
    path = Path(db_path)
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            inn TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            segment TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id INTEGER NOT NULL,
            account_number TEXT UNIQUE NOT NULL,
            currency TEXT NOT NULL,
            balance TEXT NOT NULL,
            status TEXT NOT NULL,
            FOREIGN KEY (client_id) REFERENCES
                clients(id)
        );

        CREATE TABLE credit_applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id INTEGER NOT NULL,
            amount TEXT NOT NULL,
            term_months INTEGER NOT NULL,
            status TEXT NOT NULL,
            purpose TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (client_id) REFERENCES
                clients(id)
        );

        CREATE TABLE transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id INTEGER NOT NULL,
            amount TEXT NOT NULL,
            direction TEXT NOT NULL,
            purpose TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (account_id) REFERENCES
                accounts(id)
        );

        CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_utc TEXT NOT NULL,
            user_id TEXT NOT NULL,
            role TEXT NOT NULL,
            session_id TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            operation TEXT NOT NULL,
            outcome TEXT NOT NULL,
            layer TEXT NOT NULL,
            detail TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        );
        """
    )

    clients = [
        (
            "7701234567",
            "ООО Вектор Финанс",
            "CORP",
            "2026-01-12",
        ),
        (
            "7702345678",
            "АО Альфа-Строй Групп",
            "CORP",
            "2026-01-18",
        ),
        (
            "770345678912",
            "О'Брайен Павел Сергеевич",
            "VIP",
            "2026-02-04",
        ),
        (
            "770456789012",
            "Соколова Елена Дмитриевна",
            "RETAIL",
            "2026-02-11",
        ),
        (
            "7705678901",
            "ООО Северо-Запад Логистика",
            "CORP",
            "2026-03-02",
        ),
        (
            "770678901234",
            "Д'Артаньян Алексей Игоревич",
            "VIP",
            "2026-03-19",
        ),
        (
            "770789012345",
            "Морозов Виктор Андреевич",
            "RETAIL",
            "2026-04-07",
        ),
        (
            "7708901234",
            "ПАО ТехноПром Инвест",
            "CORP",
            "2026-05-15",
        ),
    ]
    cur.executemany(
        "INSERT INTO clients (inn, full_name, "
        "segment, created_at) "
        "VALUES (?, ?, ?, ?)",
        clients,
    )
    accounts = [
        (
            1,
            "40702810400000010001",
            "RUB",
            "1250000.00",
            "ACTIVE",
        ),
        (
            2,
            "40702810400000010002",
            "RUB",
            "890500.50",
            "ACTIVE",
        ),
        (
            3,
            "40817810900000020003",
            "RUB",
            "415200.00",
            "ACTIVE",
        ),
        (
            4,
            "40817810900000020004",
            "RUB",
            "98450.25",
            "ACTIVE",
        ),
        (
            5,
            "40702810400000010005",
            "RUB",
            "3420000.00",
            "ACTIVE",
        ),
        (
            6,
            "40817810900000020006",
            "RUB",
            "640000.00",
            "ACTIVE",
        ),
        (
            7,
            "40817810900000020007",
            "RUB",
            "52300.00",
            "BLOCKED",
        ),
        (
            8,
            "40702810400000010008",
            "RUB",
            "7850000.00",
            "ACTIVE",
        ),
    ]
    cur.executemany(
        "INSERT INTO accounts "
        "(client_id, account_number, currency, "
        "balance, status) "
        "VALUES (?, ?, ?, ?, ?)",
        accounts,
    )
    apps = [
        (
            1,
            "500000.00",
            24,
            "APPROVED",
            "Пополнение оборотных средств",
            "2026-06-01",
        ),
        (
            2,
            "1200000.00",
            36,
            "REVIEW",
            "Закупка оборудования",
            "2026-06-14",
        ),
        (
            3,
            "350000.00",
            12,
            "NEW",
            "Рефинансирование обязательств",
            "2026-07-03",
        ),
        (
            4,
            "150000.00",
            18,
            "REJECTED",
            "Потребительский кредит",
            "2026-07-19",
        ),
        (
            5,
            "2500000.00",
            48,
            "APPROVED",
            "Лизинг автотранспорта",
            "2026-08-05",
        ),
        (
            6,
            "450000.00",
            24,
            "NEW",
            "Оплата договора N 12 -- 10%",
            "2026-09-10",
        ),
    ]
    cur.executemany(
        "INSERT INTO credit_applications "
        "(client_id, amount, term_months, status, "
        "purpose, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        apps,
    )

    txs = [
        (
            1,
            "120000.00",
            "DEBIT",
            "Оплата по счету 145",
            "2026-09-01",
        ),
        (
            1,
            "450000.00",
            "CREDIT",
            "Поступление от контрагента",
            "2026-09-04",
        ),
        (
            3,
            "35000.00",
            "DEBIT",
            "Перевод клиенту O'Brien",
            "2026-09-08",
        ),
        (
            5,
            "890000.00",
            "DEBIT",
            "Аванс 30% -- договор логистики",
            "2026-09-12",
        ),
        (
            8,
            "1500000.00",
            "CREDIT",
            "Расчеты по контракту N 88",
            "2026-09-20",
        ),
    ]
    cur.executemany(
        "INSERT INTO transactions "
        "(account_id, amount, direction, purpose, "
        "created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        txs,
    )
    conn.commit()
    conn.close()


class SecureDBGateway:
    """Пятиуровневый шлюз безопасного взаимодействия
    с СУБД."""

    def __init__(
        self,
        db_path: str | Path,
        buffered_audit: bool = False,
    ) -> None:
        self._db_path = str(db_path)
        self._audit = AuditLogger(
            self._db_path, buffered=buffered_audit
        )

    def flush_audit(self) -> int:
        """Сбрасывает буферизованные записи аудита в
        БД."""
        return self._audit.flush()

    def _open_guarded_connection(
        self,
        ctx: QueryContext,
        denied_events: list[str],
    ) -> sqlite3.Connection:
        """Открывает соединение с политикой СУБД и
        лимитом шагов ВМ."""
        conn = sqlite3.connect(
            self._db_path, timeout=3.0
        )
        conn.row_factory = sqlite3.Row
        conn.set_authorizer(
            build_sqlite_authorizer(
                ctx.role, denied_events
            )
        )

        steps = {"count": 0}

        def progress_guard() -> int:
            steps["count"] += 1
            return (
                1
                if steps["count"] > MAX_VM_STEPS
                else 0
            )

        conn.set_progress_handler(
            progress_guard, 500
        )
        return conn

    def execute_operation(
        self,
        ctx: QueryContext,
        operation: str,
        params: dict[str, Any] | None = None,
    ) -> GatewayResponse:
        """Единая точка входа: L1 -> L2 -> L3 -> L4
        -> L5."""
        params = params or {}
        denied_events: list[str] = []
        try:
            # Уровень 1: входной контроль,
            # канонизация и белые списки
            clean = self._validate_inputs(
                operation, params
            )

            # Уровень 2: проверка прав роли до выбора
            # шаблона и СУБД
            check_rbac(ctx.role, operation)

            # Уровень 3: выбор статического
            # параметризованного шаблона
            sql, bind_values, is_write = (
                self._prepare_template(
                    operation, clean
                )
            )

            # Уровень 4: исполнение под authorizer и
            # лимитом ресурсов
            conn = self._open_guarded_connection(
                ctx, denied_events
            )
            try:
                cur = conn.cursor()
                if operation == "verify_audit_chain":
                    valid, count = (
                        AuditLogger.verify_chain(
                            conn
                        )
                    )
                    data: Any = {
                        "chain_valid": valid,
                        "records": count,
                    }
                    affected = count
                else:
                    cur.execute(sql, bind_values)
                    if is_write:
                        conn.commit()
                        data = {
                            "last_id": cur.lastrowid
                        }
                        affected = cur.rowcount
                    else:
                        rows = cur.fetchmany(
                            MAX_RESULT_ROWS
                        )
                        data = [
                            dict(r) for r in rows
                        ]
                        affected = len(data)
            except sqlite3.DatabaseError as exc:
                detail = (
                    ";".join(denied_events)
                    if denied_events
                    else type(exc).__name__
                )
                raise DatabasePolicyError(
                    "Операция отклонена политикой "
                    "безопасности СУБД.",
                    detail,
                ) from exc
            finally:
                conn.close()

            # Уровень 5: аудит успешной операции
            self._audit.log_event(
                ctx,
                operation,
                "ALLOWED",
                "L5_AUDIT",
                f"rows={affected}",
            )
            return GatewayResponse(
                ok=True,
                data=data,
                rows_affected=affected,
            )

        except SecurityPolicyError as exc:
            self._audit.log_event(
                ctx,
                operation,
                "BLOCKED",
                exc.layer,
                exc.internal_detail,
            )
            return GatewayResponse(
                ok=False,
                error_code=exc.error_code,
                message=exc.public_message,
                blocked_by_layer=exc.layer,
            )

    def execute_raw_under_guard(
        self,
        ctx: QueryContext,
        raw_sql: str,
        bind_values: tuple[Any, ...] = (),
    ) -> GatewayResponse:
        """Демонстрация рубежа L4 при обходе верхних
        уровней."""
        denied_events: list[str] = []
        conn = self._open_guarded_connection(
            ctx, denied_events
        )
        try:
            cur = conn.cursor()
            cur.execute(raw_sql, bind_values)
            rows = [
                dict(r)
                for r in cur.fetchmany(
                    MAX_RESULT_ROWS
                )
            ]
            self._audit.log_event(
                ctx,
                "raw_probe",
                "ALLOWED",
                "L4_DBMS_GUARD",
                f"rows={len(rows)}",
            )
            return GatewayResponse(
                ok=True,
                data=rows,
                rows_affected=len(rows),
            )
        except sqlite3.DatabaseError as exc:
            detail = (
                ";".join(denied_events)
                if denied_events
                else f"{type(exc).__name__}"
            )
            self._audit.log_event(
                ctx,
                "raw_probe",
                "BLOCKED",
                "L4_DBMS_GUARD",
                detail,
            )
            return GatewayResponse(
                ok=False,
                error_code="ERR_DBMS_POLICY",
                message=(
                    "Запрос заблокирован политикой "
                    "СУБД."
                ),
                blocked_by_layer="L4_DBMS_GUARD",
            )
        finally:
            conn.close()
    def _validate_inputs(
        self,
        operation: str,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Уровень 1: канонизация, строгая типизация
        и белые списки."""
        if operation == "get_client_by_inn":
            return {
                "inn": validate_inn(
                    params.get("inn")
                )
            }

        if operation == "search_clients":
            field_col = resolve_allowlist(
                params.get("field", "full_name"),
                CLIENT_SEARCH_FIELDS,
                "field",
            )
            query_text = canonicalize_text(
                params.get("query", ""),
                "query",
                min_len=1,
                max_len=80,
            )
            pattern = escape_like_pattern(query_text)
            limit = validate_positive_int(
                params.get("limit", 20),
                "limit",
                1,
                MAX_RESULT_ROWS,
            )
            return {
                "field_col": field_col,
                "pattern": pattern,
                "limit": limit,
            }

        if operation == "list_accounts":
            if (
                "account_number" in params
                and params["account_number"]
                is not None
            ):
                acc = validate_account_number(
                    params["account_number"]
                )
                return {"account_number": acc}
            client_id = validate_positive_int(
                params.get("client_id"),
                "client_id",
                1,
                10_000_000,
            )
            return {"client_id": client_id}

        if operation == "create_client":
            inn = validate_inn(params.get("inn"))
            full_name = canonicalize_text(
                params.get("full_name"),
                "full_name",
                2,
                120,
            )
            segment = resolve_allowlist(
                params.get("segment", "RETAIL"),
                {
                    "corp": "CORP",
                    "retail": "RETAIL",
                    "vip": "VIP",
                },
                "segment",
            )
            return {
                "inn": inn,
                "full_name": full_name,
                "segment": segment,
            }

        if operation == "create_credit_app":
            client_id = validate_positive_int(
                params.get("client_id"),
                "client_id",
                1,
                10_000_000,
            )
            amount = validate_amount(
                params.get("amount")
            )
            term = validate_positive_int(
                params.get("term_months"),
                "term_months",
                1,
                360,
            )
            purpose = canonicalize_text(
                params.get("purpose"),
                "purpose",
                3,
                200,
            )
            return {
                "client_id": client_id,
                "amount": amount,
                "term": term,
                "purpose": purpose,
            }

        if operation == "list_credit_apps":
            sort_col = resolve_allowlist(
                params.get("sort_by", "created_at"),
                SORT_COLUMNS,
                "sort_by",
            )
            sort_dir = resolve_allowlist(
                params.get("sort_dir", "desc"),
                SORT_DIRECTIONS,
                "sort_dir",
            )
            limit = validate_positive_int(
                params.get("limit", 20),
                "limit",
                1,
                MAX_RESULT_ROWS,
            )
            status_val: str | None = None
            if (
                "status" in params
                and params["status"] is not None
            ):
                st = canonicalize_text(
                    params["status"], "status", 2, 16
                ).upper()
                if st not in ALLOWED_APP_STATUSES:
                    raise InputValidationError(
                        "Недопустимый статус "
                        "заявки.",
                        f"status_reject:{st}",
                    )
                status_val = st
            return {
                "sort_col": sort_col,
                "sort_dir": sort_dir,
                "limit": limit,
                "status": status_val,
            }

        if operation == "create_transaction":
            acc_id = validate_positive_int(
                params.get("account_id"),
                "account_id",
                1,
                10_000_000,
            )
            amount = validate_amount(
                params.get("amount")
            )
            direction = resolve_allowlist(
                params.get("direction"),
                {
                    "debit": "DEBIT",
                    "credit": "CREDIT",
                },
                "direction",
            )
            purpose = canonicalize_text(
                params.get("purpose"),
                "purpose",
                3,
                200,
            )
            return {
                "acc_id": acc_id,
                "amount": amount,
                "direction": direction,
                "purpose": purpose,
            }

        if operation == "list_transactions":
            acc_id = validate_positive_int(
                params.get("account_id"),
                "account_id",
                1,
                10_000_000,
            )
            limit = validate_positive_int(
                params.get("limit", 20),
                "limit",
                1,
                MAX_RESULT_ROWS,
            )
            return {"acc_id": acc_id, "limit": limit}

        if operation == "get_client_report":
            client_name = canonicalize_text(
                params.get("full_name"),
                "full_name",
                1,
                120,
            )
            return {"full_name": client_name}

        if operation == "archive_credit_app":
            app_id = validate_positive_int(
                params.get("app_id"),
                "app_id",
                1,
                10_000_000,
            )
            return {"app_id": app_id}

        if operation == "read_audit_log":
            limit = validate_positive_int(
                params.get("limit", 50),
                "limit",
                1,
                MAX_RESULT_ROWS,
            )
            return {"limit": limit}

        return {}

    def _prepare_template(
        self,
        operation: str,
        clean: dict[str, Any],
    ) -> tuple[str, tuple[Any, ...], bool]:
        """Уровень 3: реестр статических
        параметризованных SQL-шаблонов."""
        if operation == "get_client_by_inn":
            sql = (
                "SELECT id, inn, full_name, segment,"
                " created_at "
                "FROM clients WHERE inn = ?"
            )
            return sql, (clean["inn"],), False

        if operation == "search_clients":
            field_col = clean["field_col"]
            sql = (
                "SELECT id, inn, full_name, "
                "segment, created_at "
                f"FROM clients WHERE {field_col} "
                "LIKE ? ESCAPE '\\' "
                f"ORDER BY id ASC LIMIT ?"
            )
            return (
                sql,
                (clean["pattern"], clean["limit"]),
                False,
            )
        if operation == "list_accounts":
            if "account_number" in clean:
                sql = (
                    "SELECT id, client_id, "
                    "account_number, currency, "
                    "balance, status FROM accounts "
                    "WHERE account_number = ?"
                )
                return (
                    sql,
                    (clean["account_number"],),
                    False,
                )
            sql = (
                "SELECT id, client_id, "
                "account_number, currency, "
                "balance, status FROM accounts "
                "WHERE client_id = ?"
            )
            return sql, (clean["client_id"],), False
        if operation == "create_client":
            sql = (
                "INSERT INTO clients (inn, "
                "full_name, segment, created_at) "
                "VALUES (?, ?, ?, '2026-12-11')"
            )
            return (
                sql,
                (
                    clean["inn"],
                    clean["full_name"],
                    clean["segment"],
                ),
                True,
            )

        if operation == "create_credit_app":
            sql = (
                "INSERT INTO credit_applications "
                "(client_id, amount, term_months, "
                "status, purpose, created_at) "
                "VALUES (?, ?, ?, 'NEW', ?, "
                "'2026-12-11')"
            )
            return (
                sql,
                (
                    clean["client_id"],
                    clean["amount"],
                    clean["term"],
                    clean["purpose"],
                ),
                True,
            )

        if operation == "list_credit_apps":
            sort_col = clean["sort_col"]
            sort_dir = clean["sort_dir"]
            if clean["status"] is not None:
                sql = (
                    "SELECT id, client_id, amount, "
                    "term_months, status, "
                    "purpose, created_at FROM "
                    "credit_applications "
                    "WHERE status = ? ORDER BY "
                    f"{sort_col} {sort_dir} LIMIT ?"
                )
                return (
                    sql,
                    (
                        clean["status"],
                        clean["limit"],
                    ),
                    False,
                )
            sql = (
                "SELECT id, client_id, amount, "
                "term_months, status, "
                "purpose, created_at FROM "
                "credit_applications "
                f"ORDER BY {sort_col} {sort_dir} "
                "LIMIT ?"
            )
            return sql, (clean["limit"],), False

        if operation == "create_transaction":
            sql = (
                "INSERT INTO transactions "
                "(account_id, amount, direction, "
                "purpose, created_at) "
                "VALUES (?, ?, ?, ?, '2026-12-11')"
            )
            return (
                sql,
                (
                    clean["acc_id"],
                    clean["amount"],
                    clean["direction"],
                    clean["purpose"],
                ),
                True,
            )

        if operation == "list_transactions":
            sql = (
                "SELECT id, account_id, amount, "
                "direction, purpose, created_at "
                "FROM transactions WHERE account_id "
                "= ? "
                "ORDER BY id DESC LIMIT ?"
            )
            return (
                sql,
                (clean["acc_id"], clean["limit"]),
                False,
            )

        if operation == "get_client_report":
            # Защита от SQLi второго порядка: данные
            # из БД связываются через ?
            sql = (
                "SELECT c.id, c.inn, c.full_name, "
                "a.account_number, a.balance "
                "FROM clients c LEFT JOIN accounts "
                "a ON a.client_id = c.id "
                "WHERE c.full_name = ?"
            )
            return sql, (clean["full_name"],), False

        if operation == "archive_credit_app":
            sql = (
                "UPDATE credit_applications SET "
                "status = 'ARCHIVED' "
                "WHERE id = ?"
            )
            return sql, (clean["app_id"],), True

        if operation == "read_audit_log":
            sql = (
                "SELECT id, ts_utc, user_id, role, "
                "operation, outcome, "
                "layer, detail FROM audit_log ORDER "
                "BY id DESC LIMIT ?"
            )
            return sql, (clean["limit"],), False

        if operation == "verify_audit_chain":
            return "", (), False

        raise TemplateRegistryError(
            "Запрошенная операция не "
            "зарегистрирована в реестре.",
            f"unknown_op:{operation}",
        )

class VulnerableDBGateway:
    """Незащищенная базовая реализация (конкатенация
    строк, для стенда)."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)

    def _run_select(
        self, sql: str
    ) -> GatewayResponse:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        try:
            cur = conn.cursor()
            cur.execute(sql)
            rows = [dict(r) for r in cur.fetchall()]
            return GatewayResponse(
                ok=True,
                data=rows,
                rows_affected=len(rows),
            )
        except sqlite3.Error as exc:
            # Уязвимость: возврат сырого текста
            # ошибки СУБД клиенту
            return GatewayResponse(
                ok=False,
                error_code="SQL_ERROR",
                message=str(exc),
            )
        finally:
            conn.close()

    def get_client_by_inn(
        self, inn: str
    ) -> GatewayResponse:
        sql = (
            "SELECT id, inn, full_name, segment, "
            "created_at "
            f"FROM clients WHERE inn = '{inn}'"
        )
        return self._run_select(sql)
    def search_clients(
        self, field: str, query: str, limit: Any = 20
    ) -> GatewayResponse:
        sql = (
            "SELECT id, inn, full_name, segment, "
            "created_at "
            f"FROM clients WHERE {field} LIKE "
            f"'%{query}%' LIMIT {limit}"
        )
        return self._run_select(sql)

    def list_accounts_by_client(
        self, client_id: Any
    ) -> GatewayResponse:
        sql = (
            "SELECT id, client_id, account_number, "
            "currency, balance, status "
            "FROM accounts WHERE client_id = "
            f"{client_id}"
        )
        return self._run_select(sql)
    def list_credit_apps(
        self,
        sort_by: str = "created_at",
        sort_dir: str = "desc",
        status: str | None = None,
    ) -> GatewayResponse:
        where = (
            f"WHERE status = '{status}'"
            if status
            else ""
        )
        sql = (
            "SELECT id, client_id, amount, "
            "term_months, status, purpose, "
            "created_at "
            f"FROM credit_applications {where} "
            f"ORDER BY {sort_by} {sort_dir}"
        )
        return self._run_select(sql)
    def get_client_report_by_stored_name(
        self, client_id: int
    ) -> GatewayResponse:
        """Уязвимость второго порядка: подстановка
        значения из БД в SQL."""
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT full_name FROM clients "
                "WHERE id = ?",
                (client_id,),
            )
            row = cur.fetchone()
            if not row:
                return GatewayResponse(
                    ok=True, data=[]
                )
            stored_name = row["full_name"]
            sql = (
                "SELECT c.id, c.inn, c.full_name, "
                "a.account_number, a.balance "
                "FROM clients c LEFT JOIN accounts "
                "a ON a.client_id = c.id "
                "WHERE c.full_name = "
                f"'{stored_name}'"
            )
            cur.execute(sql)
            rows = [dict(r) for r in cur.fetchall()]
            return GatewayResponse(
                ok=True,
                data=rows,
                rows_affected=len(rows),
            )
        except sqlite3.Error as exc:
            return GatewayResponse(
                ok=False,
                error_code="SQL_ERROR",
                message=str(exc),
            )
        finally:
            conn.close()
    def execute_stacked(
        self, raw_inn: str
    ) -> GatewayResponse:
        """Демонстрация многооператорной инъекции
        через executescript."""
        conn = sqlite3.connect(self._db_path)
        try:
            sql = (
                "SELECT * FROM clients WHERE inn = "
                f"'{raw_inn}';"
            )
            conn.executescript(sql)
            return GatewayResponse(
                ok=True, data="executed"
            )
        except sqlite3.Error as exc:
            return GatewayResponse(
                ok=False,
                error_code="SQL_ERROR",
                message=str(exc),
            )
        finally:
            conn.close()
    def execute_raw(
        self, raw_sql: str
    ) -> GatewayResponse:
        """Выполнение произвольного SQL без
        authorizer и лимитов."""
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        try:
            cur = conn.cursor()
            cur.execute(raw_sql)
            if cur.description is not None:
                rows = [
                    dict(r) for r in cur.fetchall()
                ]
                return GatewayResponse(
                    ok=True,
                    data=rows,
                    rows_affected=len(rows),
                )
            conn.commit()
            return GatewayResponse(
                ok=True,
                data="executed",
                rows_affected=cur.rowcount,
            )
        except sqlite3.Error as exc:
            return GatewayResponse(
                ok=False,
                error_code="SQL_ERROR",
                message=str(exc),
            )
        finally:
            conn.close()
