"""Input validation helpers.

Every public endpoint validates type, length and range here before touching
the database. All SQL in this project uses parameter binding; identifiers that
come from URLs must be plain positive integers.
"""
import re

from errors import ApiError

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
INTEGER_RE = re.compile(r"^-?[0-9]{1,18}$")
PATH_ID_RE = re.compile(r"^[0-9]{1,18}$")


def req_str(body: dict, field: str, *, min_len: int = 1, max_len: int = 200, strip: bool = True) -> str:
    value = body.get(field)
    if not isinstance(value, str):
        raise ApiError(400, "VALIDATION", f"'{field}' must be a string.", field=field)
    if strip:
        value = value.strip()
    if len(value) < min_len:
        raise ApiError(400, "VALIDATION", f"'{field}' must not be empty.", field=field)
    if len(value) > max_len:
        raise ApiError(400, "VALIDATION", f"'{field}' exceeds {max_len} characters.", field=field)
    return value


def opt_str(body: dict, field: str, *, max_len: int = 200, default=None, allow_empty: bool = False):
    if field not in body or body[field] is None:
        return default
    value = body[field]
    if not isinstance(value, str):
        raise ApiError(400, "VALIDATION", f"'{field}' must be a string.", field=field)
    value = value.strip()
    if not allow_empty and len(value) == 0:
        raise ApiError(400, "VALIDATION", f"'{field}' must not be empty.", field=field)
    if len(value) > max_len:
        raise ApiError(400, "VALIDATION", f"'{field}' exceeds {max_len} characters.", field=field)
    return value


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def req_int(body: dict, field: str, *, min_value: int | None = None, max_value: int | None = None) -> int:
    value = body.get(field)
    if not is_int(value):
        raise ApiError(400, "VALIDATION", f"'{field}' must be an integer.", field=field)
    if min_value is not None and value < min_value:
        raise ApiError(400, "VALIDATION", f"'{field}' must be >= {min_value}.", field=field)
    if max_value is not None and value > max_value:
        raise ApiError(400, "VALIDATION", f"'{field}' must be <= {max_value}.", field=field)
    return value


def opt_int(body: dict, field: str, *, default=None, min_value: int | None = None, max_value: int | None = None):
    if field not in body or body[field] is None:
        return default
    return req_int(body, field, min_value=min_value, max_value=max_value)


def opt_number(body: dict, field: str, *, default=None, min_value: float | None = None, max_value: float | None = None):
    if field not in body or body[field] is None:
        return default
    value = body[field]
    if not is_number(value) or value != value:  # NaN check
        raise ApiError(400, "VALIDATION", f"'{field}' must be a number.", field=field)
    if min_value is not None and value < min_value:
        raise ApiError(400, "VALIDATION", f"'{field}' must be >= {min_value}.", field=field)
    if max_value is not None and value > max_value:
        raise ApiError(400, "VALIDATION", f"'{field}' must be <= {max_value}.", field=field)
    return value


def req_bool(body: dict, field: str) -> bool:
    value = body.get(field)
    if not isinstance(value, bool):
        raise ApiError(400, "VALIDATION", f"'{field}' must be a boolean.", field=field)
    return value


def req_email(body: dict, field: str = "email") -> str:
    value = req_str(body, field, min_len=3, max_len=254).lower()
    if not EMAIL_RE.match(value):
        raise ApiError(400, "VALIDATION", "Invalid email address format.", field=field)
    return value


def parse_path_id(raw: str, field: str = "id") -> int:
    """Path identifiers must be plain positive integers.

    Anything else -- including SQL injection attempts such as ``1 OR 1=1`` --
    is rejected with 400 before any query is built.
    """
    if not isinstance(raw, str) or not PATH_ID_RE.fullmatch(raw):
        raise ApiError(400, "INVALID_ID", f"'{field}' must be a positive integer.", field=field)
    value = int(raw)
    if value < 1 or value > 9_223_372_036_854_775_807:
        raise ApiError(400, "INVALID_ID", f"'{field}' must be a positive integer.", field=field)
    return value


def query_one(query: dict, name: str):
    values = query.get(name)
    if not values:
        return None
    return values[0]


def query_int(query: dict, name: str, *, default: int, min_value: int, max_value: int) -> int:
    raw = query_one(query, name)
    if raw is None or raw == "":
        return default
    if not INTEGER_RE.fullmatch(raw):
        raise ApiError(400, "VALIDATION", f"Query '{name}' must be an integer.", field=name)
    value = int(raw)
    if value < min_value or value > max_value:
        raise ApiError(400, "VALIDATION", f"Query '{name}' must be between {min_value} and {max_value}.", field=name)
    return value
