"""Уровень 1: канонизация, строгая валидация и белые
списки."""

import re
import unicodedata
from decimal import Decimal, InvalidOperation
from typing import Any

from models import InputValidationError

RE_INN = re.compile(r"^\d{10}(\d{2})?$")
RE_ACCOUNT = re.compile(r"^\d{20}$")
RE_USER_ID = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
RE_CONTROL = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)

# Белые списки структурных идентификаторов SQL (не
# параметризуемы)
SORT_COLUMNS: dict[str, str] = {
    "id": "id",
    "created_at": "created_at",
    "amount": "amount",
    "status": "status",
}

SORT_DIRECTIONS: dict[str, str] = {
    "asc": "ASC",
    "desc": "DESC",
}

CLIENT_SEARCH_FIELDS: dict[str, str] = {
    "full_name": "full_name",
    "inn": "inn",
}

ALLOWED_APP_STATUSES: frozenset[str] = frozenset(
    {
        "NEW",
        "REVIEW",
        "APPROVED",
        "REJECTED",
        "ARCHIVED",
    }
)

def canonicalize_text(
    value: Any,
    field_name: str,
    min_len: int = 1,
    max_len: int = 120,
) -> str:
    """Нормализация NFKC, проверка длины и запрет
    NUL/управляющих."""
    if not isinstance(value, str):
        raise InputValidationError(
            f"Поле '{field_name}' должно быть "
            "строкой.",
            f"type={type(value).__name__}",
        )
    if RE_CONTROL.search(value):
        raise InputValidationError(
            f"Поле '{field_name}' содержит "
            "недопустимые символы.",
            "control_or_nul_byte",
        )
    normalized = unicodedata.normalize(
        "NFKC", value
    ).strip()
    if (
        len(normalized) < min_len
        or len(normalized) > max_len
    ):
        raise InputValidationError(
            "Недопустимая длина поля "
            f"'{field_name}'.",
            f"len={len(normalized)} not in "
            f"[{min_len}, {max_len}]",
        )
    return normalized


def validate_inn(value: Any) -> str:
    """Проверка ИНН (10 цифр для ЮЛ или 12 цифр для
    ФЛ)."""
    text = canonicalize_text(
        value, "inn", min_len=10, max_len=12
    )
    if not RE_INN.fullmatch(text):
        raise InputValidationError(
            "Некорректный формат ИНН.",
            f"inn_pattern_mismatch:{text[:24]}",
        )
    return text


def validate_account_number(value: Any) -> str:
    """Проверка 20-значного номера банковского
    счета."""
    text = canonicalize_text(
        value, "account_number", 20, 20
    )
    if not RE_ACCOUNT.fullmatch(text):
        raise InputValidationError(
            "Некорректный формат номера счета.",
            f"account_pattern_mismatch:{text[:24]}",
        )
    return text
def validate_positive_int(
    value: Any,
    field_name: str,
    min_val: int = 1,
    max_val: int = 10_000_000,
) -> int:
    """Строгая проверка целого числа без неявного
    приведения строк."""
    if isinstance(value, bool) or not isinstance(
        value, int
    ):
        raise InputValidationError(
            f"Поле '{field_name}' должно быть "
            "целым числом.",
            "invalid_int_type:"
            f"{type(value).__name__}",
        )
    if value < min_val or value > max_val:
        raise InputValidationError(
            f"Значение '{field_name}' вне "
            "допустимого диапазона.",
            f"{value} not in [{min_val}, {max_val}]",
        )
    return value


def validate_amount(value: Any) -> str:
    """Проверка денежной суммы (Decimal, 2 знака, >
    0)."""
    if isinstance(value, bool) or isinstance(
        value, float
    ):
        raise InputValidationError(
            "Сумма должна передаваться строкой или "
            "Decimal.",
            "disallowed_type:"
            f"{type(value).__name__}",
        )
    try:
        dec = Decimal(str(value).strip())
    except InvalidOperation as exc:
        raise InputValidationError(
            "Некорректный формат денежной суммы.",
            f"decimal_parse_error:{str(value)[:24]}",
        ) from exc
    if not dec.is_finite():
        raise InputValidationError(
            "Сумма не является конечным числом."
        )
    if dec < Decimal("0.01") or dec > Decimal(
        "100000000.00"
    ):
        raise InputValidationError(
            "Сумма выходит за пределы лимита "
            "операции.",
            f"amount_out_of_range:{dec}",
        )
    return f"{dec.quantize(Decimal('0.01')):.2f}"


def resolve_allowlist(
    value: Any,
    mapping: dict[str, str],
    field_name: str,
) -> str:
    """Разрешение SQL-идентификатора строго по белому
    списку."""
    key = canonicalize_text(
        value, field_name, min_len=1, max_len=32
    )
    key_lower = key.lower()
    if key_lower not in mapping:
        raise InputValidationError(
            "Недопустимое значение параметра "
            f"'{field_name}'.",
            f"allowlist_reject:{key[:32]}",
        )
    return mapping[key_lower]


def escape_like_pattern(raw_text: str) -> str:
    """Экранирование метасимволов LIKE ('%', '_',
    '\\') для ESCAPE."""
    escaped = raw_text.replace("\\", "\\\\")
    escaped = escaped.replace("%", "\\%")
    escaped = escaped.replace("_", "\\_")
    return f"%{escaped}%"
