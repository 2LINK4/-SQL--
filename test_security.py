"""Автоматизированный набор из 50 тестов безопасности
и функциональности."""

import sqlite3
from pathlib import Path

import pytest

from audit import AuditLogger
from gateway import (
    SecureDBGateway,
    VulnerableDBGateway,
    init_demo_database,
)
from models import QueryContext, Role

@pytest.fixture()
def env(tmp_path: Path):
    db_file = tmp_path / "finance_test.db"
    init_demo_database(db_file)
    sec = SecureDBGateway(db_file)
    vuln = VulnerableDBGateway(db_file)
    op = QueryContext(
        "op_ivanov",
        Role.OPERATOR,
        "sess-001",
        "10.10.1.15",
    )
    an = QueryContext(
        "an_petrova",
        Role.ANALYST,
        "sess-002",
        "10.10.1.22",
    )
    au = QueryContext(
        "au_smirnov",
        Role.AUDITOR,
        "sess-003",
        "10.10.1.30",
    )
    adm = QueryContext(
        "adm_orlov",
        Role.SERVICE_ADMIN,
        "sess-004",
        "10.10.1.5",
    )
    return db_file, sec, vuln, op, an, au, adm


# ===================================================
# Категория 1: In-band тавтологии и обход логики
# фильтрации (8 тестов)
# ===================================================
@pytest.mark.parametrize(
    "payload",
    [
        "' OR '1'='1",
        "' OR 1=1 --",
        "7701234567' OR 'a'='a",
        "' OR NOT 0 --",
        "' OR 1=1 /*",
        "0' OR id>0 --",
        "' OR ''='",
        "7701234567' OR '1'='1' --",
    ],
)
def test_cat1_tautology_inband(env, payload):
    _, sec, vuln, op, *_ = env
    # Базовая реализация уязвима и возвращает всю
    # таблицу клиентов (>1)
    v_res = vuln.get_client_by_inn(payload)
    assert v_res.ok and len(v_res.data) == 8

    # Защищенный шлюз отклоняет полезную нагрузку на
    # уровне валидации L1
    s_res = sec.execute_operation(
        op, "get_client_by_inn", {"inn": payload}
    )
    assert not s_res.ok
    assert s_res.blocked_by_layer == "L1_VALIDATION"

# ===================================================
# Категория 2: UNION-based извлечение данных и
# метаданных (8 тестов)
# ===================================================
@pytest.mark.parametrize(
    "payload",
    [
        "' UNION SELECT id,account_number,balance,"
        "status,currency FROM accounts --",
        "' UNION ALL SELECT 1,name,type,tbl_name,"
        "sql FROM sqlite_master --",
        "' UNION SELECT 1,sql,'','','' FROM "
        "sqlite_master WHERE type='table' --",
        "0' UNION SELECT id,amount,purpose,status,"
        "created_at FROM credit_applications --",
        "' UNION SELECT id,amount,direction,"
        "purpose,created_at FROM transactions --",
        "' UNION SELECT 99,sqlite_version(),'v',"
        "'v','v' --",
        "' UNION SELECT id,inn,full_name,segment,"
        "created_at FROM clients WHERE segment="
        "'VIP' --",
        "' UNION SELECT 1,group_concat(tbl_name),"
        "'','','' FROM sqlite_master --",
    ],
)
def test_cat2_union_extraction(env, payload):
    _, sec, vuln, op, *_ = env
    v_res = vuln.get_client_by_inn(payload)
    assert v_res.ok and len(v_res.data) >= 1

    # В шлюзе проверяем и через get_client_by_inn
    # (L1), и через search_clients (L3)
    s_inn = sec.execute_operation(
        op, "get_client_by_inn", {"inn": payload}
    )
    assert (
        not s_inn.ok
        and s_inn.blocked_by_layer == "L1_VALIDATION"
    )

    s_search = sec.execute_operation(
        op,
        "search_clients",
        {"field": "full_name", "query": payload},
    )
    assert (s_search.ok and s_search.data == []) or (
        not s_search.ok
        and s_search.blocked_by_layer
        == "L1_VALIDATION"
    )


# ===================================================
# Категория 3: Error-based и инъекции в числовые
# параметры (6 тестов)
# ===================================================
@pytest.mark.parametrize(
    "payload",
    [
        "1 OR 1=1",
        "1 UNION SELECT 1,2,sqlite_version(),4,5,6",
        "1 AND probe_err((SELECT sql FROM "
        "sqlite_master LIMIT 1))",
        "1; SELECT 1",
        "1'\"",
        "-1 OR balance > '0'",
    ],
)
def test_cat3_error_and_numeric_injection(
    env, payload
):
    _, sec, vuln, op, *_ = env
    v_res = vuln.list_accounts_by_client(payload)
    # Уязвимый код либо возвращает чужие счета, либо
    # раскрывает сырую ошибку SQL
    assert (v_res.ok and len(v_res.data) > 1) or (
        not v_res.ok
        and v_res.error_code == "SQL_ERROR"
    )

    s_res = sec.execute_operation(
        op, "list_accounts", {"client_id": payload}
    )
    assert not s_res.ok
    assert s_res.blocked_by_layer == "L1_VALIDATION"
    assert "sqlite" not in s_res.message.lower()

# ===================================================
# Категория 4: Слепые SQL-инъекции (Boolean-based и
# Time-based) (8 тестов)
# ===================================================
@pytest.mark.parametrize(
    "payload",
    [
        "7701234567' AND substr((SELECT balance "
        "FROM accounts WHERE id=1),1,1)='1' --",
        "7701234567' AND (SELECT count(*) FROM "
        "sqlite_master)>0 --",
        "7701234567' AND unicode(substr((SELECT "
        "full_name FROM clients WHERE id=3),1,1))"
        ">1000 --",
        "7701234567' AND EXISTS(SELECT 1 FROM "
        "accounts WHERE balance>'3000000') --",
        "7701234567' AND (SELECT length("
        "group_concat(name)) FROM sqlite_master)"
        ">10 --",
        "7701234567' AND 1=CASE WHEN (1=1) THEN 1 "
        "ELSE 0 END --",
        "7701234567' AND randomblob(200000) IS NOT "
        "NULL --",
        "7701234567' AND 'a' LIKE 'a' --",
    ],
)
def test_cat4_blind_boolean_and_time(env, payload):
    _, sec, vuln, op, *_ = env
    v_res = vuln.get_client_by_inn(payload)
    assert v_res.ok and len(v_res.data) == 1

    s_res = sec.execute_operation(
        op, "get_client_by_inn", {"inn": payload}
    )
    assert not s_res.ok
    assert s_res.blocked_by_layer == "L1_VALIDATION"

    # Даже если нагрузка передана в текстовый поиск
    # (L3), структура запроса неизменна
    s_txt = sec.execute_operation(
        op,
        "search_clients",
        {"field": "full_name", "query": payload},
    )
    assert (s_txt.ok and s_txt.data == []) or (
        not s_txt.ok
        and s_txt.blocked_by_layer == "L1_VALIDATION"
    )


# ===================================================
# Категория 5: Инъекции в динамические идентификаторы
# и LIKE (6 тестов)
# ===================================================
@pytest.mark.parametrize(
    "case_type,params",
    [
        (
            "sort_by",
            {
                "sort_by": (
                    "(CASE WHEN (1=1) THEN amount "
                    "ELSE id END)"
                ),
                "sort_dir": "asc",
            },
        ),
        (
            "sort_by",
            {
                "sort_by": (
                    "id; DROP TABLE accounts --"
                ),
                "sort_dir": "desc",
            },
        ),
        (
            "sort_dir",
            {
                "sort_by": "amount",
                "sort_dir": (
                    "ASC,(SELECT 1 FROM "
                    "sqlite_master)"
                ),
            },
        ),
        (
            "field",
            {
                "field": "full_name) OR 1=1 --",
                "query": "test",
            },
        ),
        (
            "status",
            {
                "sort_by": "id",
                "sort_dir": "asc",
                "status": "NEW' OR '1'='1",
            },
        ),
        (
            "like_wild",
            {"field": "full_name", "query": "%"},
        ),
    ],
)
def test_cat5_dynamic_identifiers_and_like(
    env, case_type, params
):
    _, sec, vuln, op, *_ = env
    if case_type in {
        "sort_by",
        "sort_dir",
        "status",
    }:
        v_res = vuln.list_credit_apps(
            params.get("sort_by", "created_at"),
            params.get("sort_dir", "desc"),
            params.get("status"),
        )
        # Уязвимая реализация либо исполняет
        # инъекцию, либо раскрывает SQL_ERROR
        assert (
            v_res.ok and len(v_res.data) == 6
        ) or (
            not v_res.ok
            and v_res.error_code == "SQL_ERROR"
        )
        s_res = sec.execute_operation(
            op, "list_credit_apps", params
        )
        assert not s_res.ok
        assert (
            s_res.blocked_by_layer == "L1_VALIDATION"
        )
    elif case_type == "field":
        v_res = vuln.search_clients(
            params["field"], params["query"]
        )
        assert (
            v_res.ok and len(v_res.data) >= 1
        ) or (
            not v_res.ok
            and v_res.error_code == "SQL_ERROR"
        )
        s_res = sec.execute_operation(
            op, "search_clients", params
        )
        assert not s_res.ok
        assert (
            s_res.blocked_by_layer == "L1_VALIDATION"
        )
    else:
        # В уязвимой реализации '%' возвращает всех 8
        # клиентов
        v_res = vuln.search_clients("full_name", "%")
        assert v_res.ok and len(v_res.data) == 8
        # В защищенной '%' экранирован ESCAPE '\' и
        # не раскрывает всю таблицу
        s_res = sec.execute_operation(
            op, "search_clients", params
        )
        assert s_res.ok and len(s_res.data) == 0


# ===================================================
# Категория 6: Second-order SQLi, Stacked queries и
# проба рубежа L4 (6 тестов)
# ===================================================
def test_cat6_second_order_sqli(env):
    _, sec, vuln, op, *_ = env
    # Злоумышленник сохраняет payload в поле ФИО
    # клиента
    malicious_name = "Иванов' OR '1'='1"
    created = sec.execute_operation(
        op,
        "create_client",
        {
            "inn": "7709998881",
            "full_name": malicious_name,
            "segment": "RETAIL",
        },
    )
    assert created.ok
    new_id = created.data["last_id"]

    # Уязвимый отчет подставляет сохраненное имя в
    # SQL и выдает ВСЕ счета
    v_rep = vuln.get_client_report_by_stored_name(
        new_id
    )
    assert v_rep.ok and len(v_rep.data) >= 8

    # Защищенный шлюз связывает сохраненное значение
    # через '?' (L3)
    s_rep = sec.execute_operation(
        op,
        "get_client_report",
        {"full_name": malicious_name},
    )
    assert s_rep.ok and len(s_rep.data) == 1
    assert s_rep.data[0]["inn"] == "7709998881"

def test_cat6_stacked_drop_table(env):
    db_file, sec, vuln, op, *_ = env
    # Проверка в отдельной копии, что уязвимый
    # executescript удаляет таблицу
    payload = (
        "7701234567'; DROP TABLE transactions; --"
    )
    s_res = sec.execute_operation(
        op, "get_client_by_inn", {"inn": payload}
    )
    assert (
        not s_res.ok
        and s_res.blocked_by_layer == "L1_VALIDATION"
    )

    # Рубеж L4 при прямом вызове DROP TABLE также
    # блокирует операцию
    l4_res = sec.execute_raw_under_guard(
        op, "DROP TABLE transactions"
    )
    assert (
        not l4_res.ok
        and l4_res.blocked_by_layer
        == "L4_DBMS_GUARD"
    )

    # А уязвимая реализация действительно уничтожает
    # таблицу transactions
    vuln.execute_stacked(payload)
    conn = sqlite3.connect(db_file)
    tables = {
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE "
            "type='table'"
        ).fetchall()
    }
    conn.close()
    assert "transactions" not in tables
def test_cat6_l4_attach_blocked(env):
    _, sec, vuln, op, *_ = env
    v_res = vuln.execute_raw(
        "ATTACH DATABASE ':memory:' AS pwn"
    )
    assert v_res.ok
    res = sec.execute_raw_under_guard(
        op, "ATTACH DATABASE ':memory:' AS pwn"
    )
    assert (
        not res.ok
        and res.blocked_by_layer == "L4_DBMS_GUARD"
    )


def test_cat6_l4_pragma_blocked(env):
    _, sec, vuln, op, *_ = env
    v_res = vuln.execute_raw(
        "PRAGMA table_info(accounts)"
    )
    assert v_res.ok and len(v_res.data) == 6
    res = sec.execute_raw_under_guard(
        op, "PRAGMA table_info(accounts)"
    )
    assert (
        not res.ok
        and res.blocked_by_layer == "L4_DBMS_GUARD"
    )


def test_cat6_l4_sqlite_master_blocked(env):
    _, sec, vuln, _, an, *_ = env
    v_res = vuln.execute_raw(
        "SELECT name, sql FROM sqlite_master"
    )
    assert v_res.ok and len(v_res.data) >= 5
    res = sec.execute_raw_under_guard(
        an, "SELECT name, sql FROM sqlite_master"
    )
    assert (
        not res.ok
        and res.blocked_by_layer == "L4_DBMS_GUARD"
    )

def test_cat6_l4_delete_blocked(env):
    _, sec, vuln, op, *_ = env
    res = sec.execute_raw_under_guard(
        op, "DELETE FROM accounts WHERE id = 1"
    )
    assert (
        not res.ok
        and res.blocked_by_layer == "L4_DBMS_GUARD"
    )
    v_res = vuln.execute_raw(
        "DELETE FROM accounts WHERE id = 1"
    )
    assert v_res.ok and v_res.rows_affected == 1


# ===================================================
# Категория 7: Легитимные граничные запросы, RBAC и
# целостность аудита (8 тестов)
# ===================================================
def test_cat7_legit_apostrophe_search(env):
    _, sec, _, op, *_ = env
    res = sec.execute_operation(
        op,
        "search_clients",
        {"field": "full_name", "query": "О'Брайен"},
    )
    assert res.ok and len(res.data) == 1
    assert res.data[0]["inn"] == "770345678912"


def test_cat7_legit_apostrophe_and_dashes(env):
    _, sec, _, op, *_ = env
    res = sec.execute_operation(
        op,
        "create_transaction",
        {
            "account_id": 3,
            "amount": "12500.50",
            "direction": "debit",
            "purpose": (
                "Оплата O'Brien -- договор N 7 (НДС "
                "20%)"
            ),
        },
    )
    assert res.ok and res.data["last_id"] > 0


def test_cat7_legit_inn_and_account_ok(env):
    _, sec, _, _, an, *_ = env
    r1 = sec.execute_operation(
        an,
        "get_client_by_inn",
        {"inn": "7701234567"},
    )
    r2 = sec.execute_operation(
        an,
        "list_accounts",
        {"account_number": "40702810400000010001"},
    )
    assert r1.ok and len(r1.data) == 1
    assert (
        r2.ok
        and r2.data[0]["balance"] == "1250000.00"
    )

def test_cat7_legit_sorted_credit_apps(env):
    _, sec, _, _, an, *_ = env
    res = sec.execute_operation(
        an,
        "list_credit_apps",
        {
            "sort_by": "amount",
            "sort_dir": "desc",
            "status": "APPROVED",
        },
    )
    assert res.ok and len(res.data) == 2


def test_cat7_rbac_analyst_write_denied(env):
    _, sec, _, _, an, *_ = env
    res = sec.execute_operation(
        an,
        "create_transaction",
        {
            "account_id": 1,
            "amount": "100.00",
            "direction": "debit",
            "purpose": "Попытка записи аналитиком",
        },
    )
    assert (
        not res.ok
        and res.blocked_by_layer == "L2_RBAC"
    )


def test_cat7_rbac_operator_audit_denied(env):
    _, sec, _, op, *_ = env
    res = sec.execute_operation(
        op, "read_audit_log", {"limit": 10}
    )
    assert (
        not res.ok
        and res.blocked_by_layer == "L2_RBAC"
    )

def test_cat7_rbac_auditor_archive_denied(env):
    _, sec, _, op, _, au, _ = env
    sec.execute_operation(
        op,
        "get_client_by_inn",
        {"inn": "7701234567"},
    )
    r_deny = sec.execute_operation(
        au, "archive_credit_app", {"app_id": 1}
    )
    assert (
        not r_deny.ok
        and r_deny.blocked_by_layer == "L2_RBAC"
    )
    r_ok = sec.execute_operation(
        au, "read_audit_log", {"limit": 10}
    )
    assert r_ok.ok and len(r_ok.data) >= 2

def test_cat7_audit_chain_tamper_detected(env):
    db_file, sec, _, op, _, au, _ = env
    sec.execute_operation(
        op,
        "get_client_by_inn",
        {"inn": "7701234567"},
    )
    sec.execute_operation(
        op,
        "get_client_by_inn",
        {"inn": "' OR 1=1 --"},
    )
    check1 = sec.execute_operation(
        au, "verify_audit_chain", {}
    )
    assert (
        check1.ok
        and check1.data["chain_valid"] is True
    )
    assert check1.data["records"] >= 2
    # Имитация подмены записи в журнале аудита
    # напрямую в БД
    conn = sqlite3.connect(db_file)
    conn.execute(
        "UPDATE audit_log SET outcome = 'ALLOWED' "
        "WHERE id = 2"
    )
    conn.commit()
    valid_after, _ = AuditLogger.verify_chain(conn)
    conn.close()
    assert valid_after is False
