"""Version parsing, formatting and range checks."""
import re

_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")


def parse_version(text):
    """Return (major, minor, patch) or None when `text` is not a valid version."""
    if not isinstance(text, str):
        return None
    match = _VERSION.fullmatch(text)
    if match is None:
        return None
    return tuple(int(part) for part in match.groups())


def format_version(version):
    return ".".join(str(part) for part in version)


def in_range(version, rng):
    introduced, fixed = rng
    return (introduced is None or version >= introduced) and (fixed is None or version < fixed)


def in_ranges(version, ranges):
    return any(in_range(version, rng) for rng in ranges)
