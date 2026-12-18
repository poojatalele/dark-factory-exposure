"""JSON as the service reads and writes it."""
import json

from .errors import invalid


def canonical(value) -> str:
    """One text per value: sorted keys, no spaces, ASCII only."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _reject_constant(name):
    raise ValueError(name)


def parse(data: bytes):
    """Parse a request body; anything that is not plain JSON is a 422."""
    try:
        value = json.loads(data.decode("utf-8"), parse_constant=_reject_constant)
        # Lone surrogates parse but cannot be stored or echoed as UTF-8.
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError):
        raise invalid("body is not valid JSON") from None
    return value
