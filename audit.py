"""Уровень 5: неизменяемый журнал аудита с
хеш-цепочкой SHA-256."""

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from models import QueryContext

GENESIS_HASH = "0" * 64


def _compute_hash(
    prev_hash: str, payload: dict[str, Any]
) -> str:
    canonical = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    raw = f"{prev_hash}|{canonical}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class AuditLogger:
    """Журнал событий безопасности с контролем
    целостности цепи."""

    def __init__(
        self, db_path: str, buffered: bool = False
    ) -> None:
        self._db_path = db_path
        self._buffered = buffered
        self._buffer: list[tuple[Any, ...]] = []
        self._last_hash: str | None = None

    def log_event(
        self,
        ctx: QueryContext,
        operation: str,
        outcome: str,
        layer: str,
        detail: str,
    ) -> str:
        """Записывает событие в журнал аудита
        (синхронно или в буфер)."""
        ts = datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.%fZ"
        )
        safe_detail = detail[:240]
        if self._buffered and outcome == "ALLOWED":
            if self._last_hash is None:
                conn = sqlite3.connect(
                    self._db_path, timeout=5.0
                )
                try:
                    row = conn.execute(
                        "SELECT entry_hash FROM "
                        "audit_log ORDER BY id DESC "
                        "LIMIT 1"
                    ).fetchone()
                    self._last_hash = (
                        row[0]
                        if row
                        else GENESIS_HASH
                    )
                finally:
                    conn.close()
            prev_hash = self._last_hash
            payload = {
                "ts": ts,
                "user_id": ctx.user_id,
                "role": ctx.role.value,
                "session_id": ctx.session_id,
                "source_ip": ctx.source_ip,
                "operation": operation,
                "outcome": outcome,
                "layer": layer,
                "detail": safe_detail,
            }
            entry_hash = _compute_hash(
                prev_hash, payload
            )
            self._last_hash = entry_hash
            self._buffer.append(
                (
                    ts,
                    ctx.user_id,
                    ctx.role.value,
                    ctx.session_id,
                    ctx.source_ip,
                    operation,
                    outcome,
                    layer,
                    safe_detail,
                    prev_hash,
                    entry_hash,
                )
            )
            if len(self._buffer) >= 50:
                self.flush()
            return entry_hash

        if self._buffer:
            self.flush()

        conn = sqlite3.connect(
            self._db_path, timeout=5.0
        )
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT entry_hash FROM audit_log "
                "ORDER BY id DESC LIMIT 1"
            )
            row = cur.fetchone()
            prev_hash = (
                row[0] if row else GENESIS_HASH
            )

            payload = {
                "ts": ts,
                "user_id": ctx.user_id,
                "role": ctx.role.value,
                "session_id": ctx.session_id,
                "source_ip": ctx.source_ip,
                "operation": operation,
                "outcome": outcome,
                "layer": layer,
                "detail": safe_detail,
            }
            entry_hash = _compute_hash(
                prev_hash, payload
            )
            cur.execute(
                "INSERT INTO audit_log "
                "(ts_utc, user_id, role, session_id,"
                " source_ip, "
                "operation, outcome, layer, detail, "
                "prev_hash, entry_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?,"
                " ?, ?)",
                (
                    ts,
                    ctx.user_id,
                    ctx.role.value,
                    ctx.session_id,
                    ctx.source_ip,
                    operation,
                    outcome,
                    layer,
                    safe_detail,
                    prev_hash,
                    entry_hash,
                ),
            )
            conn.commit()
            self._last_hash = entry_hash
            return entry_hash
        finally:
            conn.close()

    def flush(self) -> int:
        """Сбрасывает буфер событий аудита единой
        транзакцией."""
        if not self._buffer:
            return 0
        rows = self._buffer[:]
        self._buffer.clear()
        conn = sqlite3.connect(
            self._db_path, timeout=5.0
        )
        try:
            conn.executemany(
                "INSERT INTO audit_log "
                "(ts_utc, user_id, role, session_id,"
                " source_ip, "
                "operation, outcome, layer, detail, "
                "prev_hash, entry_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?,"
                " ?, ?)",
                rows,
            )
            conn.commit()
            return len(rows)
        finally:
            conn.close()

    @staticmethod
    def verify_chain(
        conn: sqlite3.Connection,
    ) -> tuple[bool, int]:
        """Проверяет целостность всей хеш-цепочки
        журнала аудита."""
        cur = conn.cursor()
        cur.execute(
            "SELECT ts_utc, user_id, role, "
            "session_id, source_ip, "
            "operation, outcome, layer, detail, "
            "prev_hash, entry_hash "
            "FROM audit_log ORDER BY id ASC"
        )
        rows = cur.fetchall()
        expected_prev = GENESIS_HASH
        for row in rows:
            payload = {
                "ts": row[0],
                "user_id": row[1],
                "role": row[2],
                "session_id": row[3],
                "source_ip": row[4],
                "operation": row[5],
                "outcome": row[6],
                "layer": row[7],
                "detail": row[8],
            }
            if row[9] != expected_prev:
                return False, len(rows)
            recalc = _compute_hash(
                expected_prev, payload
            )
            if row[10] != recalc:
                return False, len(rows)
            expected_prev = row[10]
        return True, len(rows)
