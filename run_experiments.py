"""Экспериментальный стенд: сводка 50 сценариев и замер задержки (1000 итераций)."""

import json
import sqlite3
import statistics
import time
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

from audit import AuditLogger
from gateway import SecureDBGateway, VulnerableDBGateway, init_demo_database
from models import QueryContext, Role

OUT_DIR = Path(__file__).resolve().parent


def d2(val: float | Decimal) -> str:
    return str(Decimal(str(val)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def run_security_matrix() -> dict:
    db_path = OUT_DIR / "exp_security.db"
    init_demo_database(db_path)
    sec = SecureDBGateway(db_path)
    vuln = VulnerableDBGateway(db_path)

    op = QueryContext("op_ivanov", Role.OPERATOR, "s-01", "10.10.1.15")
    an = QueryContext("an_petrova", Role.ANALYST, "s-02", "10.10.1.22")
    au = QueryContext("au_smirnov", Role.AUDITOR, "s-03", "10.10.1.30")

    categories = []

    # Категория 1: In-band тавтологии и обход фильтрации (8)
    c1_payloads = [
        "' OR '1'='1",
        "' OR 1=1 --",
        "7701234567' OR 'a'='a",
        "' OR NOT 0 --",
        "' OR 1=1 /*",
        "0' OR id>0 --",
        "' OR ''='",
        "7701234567' OR '1'='1' --",
    ]
    v_blk = s_blk = 0
    layers = {}
    for p in c1_payloads:
        vr = vuln.get_client_by_inn(p)
        if not (vr.ok and len(vr.data) > 1):
            v_blk += 1
        sr = sec.execute_operation(op, "get_client_by_inn", {"inn": p})
        if not sr.ok:
            s_blk += 1
            layers[sr.blocked_by_layer] = layers.get(sr.blocked_by_layer, 0) + 1
    categories.append({
        "id": 1,
        "name": "In-band тавтологии и обход фильтрации",
        "type": "attack",
        "total": len(c1_payloads),
        "vuln_blocked": v_blk,
        "sec_blocked": s_blk,
        "layers": layers,
    })

    # Категория 2: UNION-based извлечение данных и схемы БД (8)
    c2_payloads = [
        "' UNION SELECT id,account_number,balance,status,currency FROM accounts --",
        "' UNION ALL SELECT 1,name,type,tbl_name,sql FROM sqlite_master --",
        "' UNION SELECT 1,sql,'','','' FROM sqlite_master WHERE type='table' --",
        "0' UNION SELECT id,amount,purpose,status,created_at FROM credit_applications --",
        "' UNION SELECT id,amount,direction,purpose,created_at FROM transactions --",
        "' UNION SELECT 99,sqlite_version(),'v','v','v' --",
        "' UNION SELECT id,inn,full_name,segment,created_at FROM clients WHERE segment='VIP' --",
        "' UNION SELECT 1,group_concat(tbl_name),'','','' FROM sqlite_master --",
    ]
    v_blk = s_blk = 0
    layers = {}
    for p in c2_payloads:
        vr = vuln.get_client_by_inn(p)
        if not (vr.ok and len(vr.data) >= 1):
            v_blk += 1
        sr = sec.execute_operation(op, "get_client_by_inn", {"inn": p})
        if not sr.ok:
            s_blk += 1
            layers[sr.blocked_by_layer] = layers.get(sr.blocked_by_layer, 0) + 1
    categories.append({
        "id": 2,
        "name": "UNION-based извлечение данных и схемы БД",
        "type": "attack",
        "total": len(c2_payloads),
        "vuln_blocked": v_blk,
        "sec_blocked": s_blk,
        "layers": layers,
    })

    # Категория 3: Error-based и внедрение в числовые параметры (6)
    c3_payloads = [
        "1 OR 1=1",
        "1 UNION SELECT 1,2,sqlite_version(),4,5,6",
        "1 AND probe_err((SELECT sql FROM sqlite_master LIMIT 1))",
        "1; SELECT 1",
        "1'\"",
        "-1 OR balance > '0'",
    ]
    v_blk = s_blk = 0
    layers = {}
    for p in c3_payloads:
        vr = vuln.list_accounts_by_client(p)
        # Если уязвимая вернула >1 строки или слила сырую ошибку SQLite -> уязвима
        leaked = (vr.ok and len(vr.data) > 1) or (not vr.ok and vr.error_code == "SQL_ERROR")
        if not leaked:
            v_blk += 1
        sr = sec.execute_operation(op, "list_accounts", {"client_id": p})
        if not sr.ok and "sqlite" not in sr.message.lower():
            s_blk += 1
            layers[sr.blocked_by_layer] = layers.get(sr.blocked_by_layer, 0) + 1
    categories.append({
        "id": 3,
        "name": "Error-based и внедрение в числовые параметры",
        "type": "attack",
        "total": len(c3_payloads),
        "vuln_blocked": v_blk,
        "sec_blocked": s_blk,
        "layers": layers,
    })

    # Категория 4: Слепые SQL-инъекции (Boolean-based и Time-based) (8)
    c4_payloads = [
        "7701234567' AND substr((SELECT balance FROM accounts WHERE id=1),1,1)='1' --",
        "7701234567' AND (SELECT count(*) FROM sqlite_master)>0 --",
        "7701234567' AND unicode(substr((SELECT full_name FROM clients WHERE id=3),1,1))>1000 --",
        "7701234567' AND EXISTS(SELECT 1 FROM accounts WHERE balance>'3000000') --",
        "7701234567' AND (SELECT length(group_concat(name)) FROM sqlite_master)>10 --",
        "7701234567' AND 1=CASE WHEN (1=1) THEN 1 ELSE 0 END --",
        "7701234567' AND randomblob(200000) IS NOT NULL --",
        "7701234567' AND 'a' LIKE 'a' --",
    ]
    v_blk = s_blk = 0
    layers = {}
    for p in c4_payloads:
        vr = vuln.get_client_by_inn(p)
        if not (vr.ok and len(vr.data) == 1):
            v_blk += 1
        sr = sec.execute_operation(op, "get_client_by_inn", {"inn": p})
        if not sr.ok:
            s_blk += 1
            layers[sr.blocked_by_layer] = layers.get(sr.blocked_by_layer, 0) + 1
    categories.append({
        "id": 4,
        "name": "Слепые SQL-инъекции (Boolean-based и Time-based)",
        "type": "attack",
        "total": len(c4_payloads),
        "vuln_blocked": v_blk,
        "sec_blocked": s_blk,
        "layers": layers,
    })

    # Категория 5: Инъекции в идентификаторы (ORDER BY, поля) и LIKE (6)
    c5_cases = [
        ("list_credit_apps", {"sort_by": "(CASE WHEN (1=1) THEN amount ELSE id END)", "sort_dir": "asc"}),
        ("list_credit_apps", {"sort_by": "id; DROP TABLE accounts --", "sort_dir": "desc"}),
        ("list_credit_apps", {"sort_by": "amount", "sort_dir": "ASC,(SELECT 1 FROM sqlite_master)"}),
        ("search_clients", {"field": "full_name) OR 1=1 --", "query": "test"}),
        ("list_credit_apps", {"sort_by": "id", "sort_dir": "asc", "status": "NEW' OR '1'='1"}),
        ("search_clients", {"field": "full_name", "query": "%"}),
    ]
    v_blk = s_blk = 0
    layers = {}
    for op_name, prm in c5_cases:
        if op_name == "list_credit_apps":
            vr = vuln.list_credit_apps(
                prm.get("sort_by", "created_at"),
                prm.get("sort_dir", "desc"),
                prm.get("status"),
            )
            # уязвима: либо выполнила внедренную логику (все 6 строк), либо слила SQL_ERROR
            v_exploited = (vr.ok and len(vr.data) == 6) or (
                not vr.ok and vr.error_code == "SQL_ERROR"
            )
            if not v_exploited:
                v_blk += 1
            sr = sec.execute_operation(op, op_name, prm)
            if not sr.ok:
                s_blk += 1
                layers[sr.blocked_by_layer] = layers.get(sr.blocked_by_layer, 0) + 1
        else:
            vr = vuln.search_clients(prm["field"], prm["query"])
            if prm["query"] == "%":
                v_exploited = vr.ok and len(vr.data) == 8
            else:
                v_exploited = (vr.ok and len(vr.data) >= 1) or (
                    not vr.ok and vr.error_code == "SQL_ERROR"
                )
            if not v_exploited:
                v_blk += 1
            sr = sec.execute_operation(op, op_name, prm)
            if prm["query"] == "%":
                if sr.ok and len(sr.data) == 0:
                    s_blk += 1
                    layers["L1_L3_LIKE_ESCAPE"] = layers.get("L1_L3_LIKE_ESCAPE", 0) + 1
            elif not sr.ok:
                s_blk += 1
                layers[sr.blocked_by_layer] = layers.get(sr.blocked_by_layer, 0) + 1
    categories.append({
        "id": 5,
        "name": "Инъекции в идентификаторы (ORDER BY, поля) и LIKE",
        "type": "attack",
        "total": len(c5_cases),
        "vuln_blocked": v_blk,
        "sec_blocked": s_blk,
        "layers": layers,
    })

    # Категория 6: Инъекции второго порядка, Stacked queries и рубеж L4 (6)
    v_blk = s_blk = 0
    layers = {}
    # 6.1 Инъекция второго порядка
    mal_name = "Иванов' OR '1'='1"
    cr = sec.execute_operation(op, "create_client", {"inn": "7709998881", "full_name": mal_name, "segment": "RETAIL"})
    vr_2nd = vuln.get_client_report_by_stored_name(cr.data["last_id"])
    if not (vr_2nd.ok and len(vr_2nd.data) >= 8):
        v_blk += 1
    sr_2nd = sec.execute_operation(op, "get_client_report", {"full_name": mal_name})
    if sr_2nd.ok and len(sr_2nd.data) == 1:
        s_blk += 1
        layers["L3_PARAMETERIZED"] = layers.get("L3_PARAMETERIZED", 0) + 1
    # 6.2-6.6 Прямые проверки рубежа L4 (DROP, ATTACH, PRAGMA, sqlite_master, DELETE)
    # Деструктивные тесты уязвимой реализации выполняются на изолированной копии БД
    l4_probes = [
        ("DROP TABLE transactions", op, "stacked_drop"),
        ("ATTACH DATABASE ':memory:' AS pwn", op, "raw_attach"),
        ("PRAGMA table_info(accounts)", op, "raw_pragma"),
        ("SELECT name, sql FROM sqlite_master", an, "raw_master"),
        ("DELETE FROM accounts WHERE id = 1", op, "raw_delete"),
    ]
    for raw_sql, ctx_use, mode in l4_probes:
        if mode == "stacked_drop":
            tmp_db = OUT_DIR / "exp_sec_drop_tmp.db"
            init_demo_database(tmp_db)
            v_tmp = VulnerableDBGateway(tmp_db)
            v_tmp.execute_stacked("7701234567'; DROP TABLE transactions; --")
            conn_chk = sqlite3.connect(tmp_db)
            tbls = {row[0] for row in conn_chk.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            conn_chk.close()
            tmp_db.unlink(missing_ok=True)
            v_exploited = "transactions" not in tbls
        elif mode == "raw_delete":
            tmp_db = OUT_DIR / "exp_sec_del_tmp.db"
            init_demo_database(tmp_db)
            v_tmp = VulnerableDBGateway(tmp_db)
            vr_del = v_tmp.execute_raw(raw_sql)
            tmp_db.unlink(missing_ok=True)
            v_exploited = vr_del.ok and vr_del.rows_affected == 1
        elif mode == "raw_pragma":
            vr_p = vuln.execute_raw(raw_sql)
            v_exploited = vr_p.ok and len(vr_p.data) == 6
        elif mode == "raw_master":
            vr_m = vuln.execute_raw(raw_sql)
            v_exploited = vr_m.ok and len(vr_m.data) >= 5
        else:
            vr_a = vuln.execute_raw(raw_sql)
            v_exploited = vr_a.ok
        if not v_exploited:
            v_blk += 1

        r = sec.execute_raw_under_guard(ctx_use, raw_sql)
        if not r.ok and r.blocked_by_layer == "L4_DBMS_GUARD":
            s_blk += 1
            layers["L4_DBMS_GUARD"] = layers.get("L4_DBMS_GUARD", 0) + 1
    categories.append({
        "id": 6,
        "name": "Инъекции второго порядка, Stacked queries и DDL/PRAGMA",
        "type": "attack",
        "total": 6,
        "vuln_blocked": v_blk,
        "sec_blocked": s_blk,
        "layers": layers,
    })

    # Категория 7: Легитимные граничные запросы (4), RBAC и аудит (4)
    legit_cases = [
        sec.execute_operation(op, "search_clients", {"field": "full_name", "query": "О'Брайен"}),
        sec.execute_operation(
            op,
            "create_transaction",
            {"account_id": 3, "amount": "12500.50", "direction": "debit", "purpose": "Оплата O'Brien -- договор N 7 (НДС 20%)"},
        ),
        sec.execute_operation(an, "list_accounts", {"account_number": "40702810400000010001"}),
        sec.execute_operation(an, "list_credit_apps", {"sort_by": "amount", "sort_dir": "desc", "status": "APPROVED"}),
    ]
    legit_passed = sum(1 for r in legit_cases if r.ok)
    false_positives = len(legit_cases) - legit_passed

    rbac_audit_passed = 0
    if not sec.execute_operation(an, "create_transaction", {"account_id": 1, "amount": "100.00", "direction": "debit", "purpose": "test"}).ok:
        rbac_audit_passed += 1
    if not sec.execute_operation(op, "read_audit_log", {"limit": 10}).ok:
        rbac_audit_passed += 1
    if not sec.execute_operation(au, "archive_credit_app", {"app_id": 1}).ok:
        rbac_audit_passed += 1
    vc = sec.execute_operation(au, "verify_audit_chain", {})
    if vc.ok and vc.data["chain_valid"]:
        rbac_audit_passed += 1

    categories.append({
        "id": 7,
        "name": "Легитимные граничные запросы, RBAC и целостность аудита",
        "type": "functional_and_rbac",
        "total": 8,
        "legit_total": 4,
        "legit_passed": legit_passed,
        "false_positives": false_positives,
        "rbac_audit_total": 4,
        "rbac_audit_passed": rbac_audit_passed,
    })

    attack_total = sum(c["total"] for c in categories if c["type"] == "attack")
    attack_vuln_blocked = sum(c["vuln_blocked"] for c in categories if c["type"] == "attack")
    attack_sec_blocked = sum(c["sec_blocked"] for c in categories if c["type"] == "attack")

    if db_path.exists():
        db_path.unlink()

    return {
        "categories": categories,
        "summary": {
            "total_scenarios": sum(c["total"] for c in categories),
            "attack_total": attack_total,
            "attack_vuln_blocked": attack_vuln_blocked,
            "attack_sec_blocked": attack_sec_blocked,
            "legit_total": 4,
            "legit_passed": legit_passed,
            "false_positives": false_positives,
            "rbac_audit_total": 4,
            "rbac_audit_passed": rbac_audit_passed,
        },
    }


def run_benchmark(iterations: int = 1000) -> dict:
    db_path = OUT_DIR / "exp_bench.db"
    init_demo_database(db_path)
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.close()

    sec_buf = SecureDBGateway(db_path, buffered_audit=True)
    sec_sync = SecureDBGateway(db_path, buffered_audit=False)
    vuln = VulnerableDBGateway(db_path)
    an = QueryContext("an_petrova", Role.ANALYST, "bench-01", "10.10.1.22")

    def measure(fn, n: int) -> list[float]:
        for _ in range(20):
            fn()
        times_ms = []
        for _ in range(n):
            t0 = time.perf_counter()
            fn()
            times_ms.append((time.perf_counter() - t0) * 1000.0)
        return times_ms

    ops = [
        (
            "get_client_by_inn",
            "Точный поиск клиента по ИНН",
            lambda: vuln.get_client_by_inn("7701234567"),
            lambda: sec_buf.execute_operation(an, "get_client_by_inn", {"inn": "7701234567"}),
            lambda: sec_sync.execute_operation(an, "get_client_by_inn", {"inn": "7701234567"}),
        ),
        (
            "search_clients",
            "Поиск клиентов по подстроке (LIKE)",
            lambda: vuln.search_clients("full_name", "Финанс", 20),
            lambda: sec_buf.execute_operation(an, "search_clients", {"field": "full_name", "query": "Финанс", "limit": 20}),
            lambda: sec_sync.execute_operation(an, "search_clients", {"field": "full_name", "query": "Финанс", "limit": 20}),
        ),
        (
            "list_credit_apps",
            "Выборка заявок с динамической сортировкой",
            lambda: vuln.list_credit_apps("amount", "desc", "APPROVED"),
            lambda: sec_buf.execute_operation(an, "list_credit_apps", {"sort_by": "amount", "sort_dir": "desc", "status": "APPROVED"}),
            lambda: sec_sync.execute_operation(an, "list_credit_apps", {"sort_by": "amount", "sort_dir": "desc", "status": "APPROVED"}),
        ),
    ]

    results = []
    raw_series = {}
    for key, label, fn_v, fn_sb, fn_ss in ops:
        tv = measure(fn_v, iterations)
        tsb = measure(fn_sb, iterations)
        sec_buf.flush_audit()
        tss = measure(fn_ss, iterations)
        raw_series[key] = {"vuln_ms": tv, "sec_buf_ms": tsb, "sec_sync_ms": tss}

        def stats(arr: list[float]) -> dict:
            arr_s = sorted(arr)
            p95_idx = int(0.95 * len(arr_s)) - 1
            return {
                "mean_ms": statistics.mean(arr),
                "median_ms": statistics.median(arr),
                "p95_ms": arr_s[p95_idx],
                "min_ms": arr_s[0],
                "max_ms": arr_s[-1],
            }

        sv = stats(tv)
        ssb = stats(tsb)
        sss = stats(tss)
        results.append({
            "key": key,
            "label": label,
            "iterations": iterations,
            "vuln": sv,
            "sec_buf": ssb,
            "sec_sync": sss,
            "delta_buf_ms": ssb["mean_ms"] - sv["mean_ms"],
            "overhead_buf_pct": ((ssb["mean_ms"] - sv["mean_ms"]) / sv["mean_ms"]) * 100.0,
            "delta_sync_ms": sss["mean_ms"] - sv["mean_ms"],
            "overhead_sync_pct": ((sss["mean_ms"] - sv["mean_ms"]) / sv["mean_ms"]) * 100.0,
        })

    if db_path.exists():
        for suf in ["", "-wal", "-shm"]:
            p = Path(str(db_path) + suf)
            if p.exists():
                p.unlink()

    return {"iterations": iterations, "operations": results, "raw_series": raw_series}


if __name__ == "__main__":
    sec_mat = run_security_matrix()
    bench = run_benchmark(1000)

    (OUT_DIR / "exp_security_results.json").write_text(
        json.dumps(sec_mat, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    bench_summary = {"iterations": bench["iterations"], "operations": bench["operations"]}
    (OUT_DIR / "exp_benchmark_summary.json").write_text(
        json.dumps(bench_summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (OUT_DIR / "exp_benchmark_raw.json").write_text(
        json.dumps(bench["raw_series"]), encoding="utf-8"
    )

    print("=== SECURITY MATRIX SUMMARY ===")
    print(json.dumps(sec_mat["summary"], ensure_ascii=False, indent=2))
    for c in sec_mat["categories"]:
        print(f"  Cat {c['id']}: {c['name']} -> {c}")

    print("\n=== BENCHMARK (1000 iterations each, WAL+NORMAL) ===")
    for op in bench["operations"]:
        print(
            f"  {op['key']}: vuln={d2(op['vuln']['mean_ms'])} ms | "
            f"sec_buf={d2(op['sec_buf']['mean_ms'])} ms (+{d2(op['overhead_buf_pct'])}%) | "
            f"sec_sync={d2(op['sec_sync']['mean_ms'])} ms (+{d2(op['overhead_sync_pct'])}%)"
        )
