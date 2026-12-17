"""Strict request validation helpers. Every failure raises ApiError 422."""
import re

from .errors import invalid
from .versions import ECOSYSTEMS, parse_version

_PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def is_id(value):
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def check_fields(obj, required, optional=()):
    if not isinstance(obj, dict):
        raise invalid("object expected")
    unknown = set(obj) - set(required) - set(optional)
    if unknown:
        raise invalid("unknown field: %s" % sorted(unknown)[0])
    missing = [name for name in required if name not in obj]
    if missing:
        raise invalid("missing field: %s" % missing[0])


def int_in(value, low, high, name):
    if not is_int(value) or not low <= value <= high:
        raise invalid("%s out of range" % name)
    return value


def day_of(value):
    if not is_int(value) or value < 0:
        raise invalid("day must be an integer 0 or more")
    return value


def id_of(value, name):
    if not is_id(value):
        raise invalid("%s is not a valid id" % name)
    return value


def package_of(value):
    if not isinstance(value, str) or _PACKAGE.fullmatch(value) is None:
        raise invalid("invalid package name")
    return value


def ecosystem_of(obj):
    """The optional `ecosystem` of a request object; absent means plain."""
    value = obj.get("ecosystem", "plain")
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        raise invalid("unknown ecosystem")
    return value


def version_of(value, ecosystem):
    """Sort key of a version of `ecosystem`."""
    key = parse_version(ecosystem, value)
    if key is None:
        raise invalid("invalid version")
    return key


def criticality_of(value):
    return int_in(value, 1, 5, "criticality")


def windows_of(value):
    if not isinstance(value, list) or not value:
        raise invalid("windows must be a non-empty list")
    for item in value:
        int_in(item, 0, 6, "windows")
    if len(set(value)) != len(value):
        raise invalid("windows must be distinct")
    return list(value)


def range_of(item, ecosystem):
    """Return (introduced key|None, fixed key|None) for one `{introduced, fixed}` object."""
    check_fields(item, ("introduced", "fixed"))
    low = None if item["introduced"] is None else version_of(item["introduced"], ecosystem)
    high = None if item["fixed"] is None else version_of(item["fixed"], ecosystem)
    if low is not None and high is not None and not low < high:
        raise invalid("introduced must be older than fixed")
    return low, high


def ranges_of(value, ecosystem):
    """Return (parsed ranges as sort keys, ranges as published)."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise invalid("ranges must hold 1 to 10 ranges")
    parsed = [range_of(item, ecosystem) for item in value]
    published = [{"introduced": item["introduced"], "fixed": item["fixed"]} for item in value]
    return parsed, published


def requires_of(value, ecosystem, own_name):
    """Return (requirements as ((ecosystem, name), low, high), as published)."""
    if not isinstance(value, list) or len(value) > 10:
        raise invalid("requires must be a list of at most 10 requirements")
    parsed, published, seen = [], [], set()
    for item in value:
        check_fields(item, ("package", "range"))
        name = package_of(item["package"])
        if name == own_name or name in seen:
            raise invalid("a requirement must name another package, once")
        seen.add(name)
        low, high = range_of(item["range"], ecosystem)
        parsed.append(((ecosystem, name), low, high))
        published.append({"package": name, "range": {"introduced": item["range"]["introduced"],
                                                    "fixed": item["range"]["fixed"]}})
    return parsed, published


def nonempty_string(value, name):
    if not isinstance(value, str) or not value:
        raise invalid("%s must be a non-empty string" % name)
    return value


def idempotency_key_of(headers):
    key = headers.get("Idempotency-Key")
    if key is None or not 1 <= len(key) <= 200:
        raise invalid("Idempotency-Key header required (1 to 200 characters)")
    return key


def validate_reset(body):
    """Validate a reset body and return it unchanged."""
    check_fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = []
    team_ids = set()
    if not isinstance(body["teams"], list):
        raise invalid("teams must be a list")
    for team in body["teams"]:
        check_fields(team, ("team_id", "token"))
        team_id = id_of(team["team_id"], "team_id")
        if team_id in team_ids:
            raise invalid("duplicate team_id")
        team_ids.add(team_id)
        tokens.append(nonempty_string(team["token"], "token"))
    for name in ("feed_token", "scanner_token", "ops_token"):
        tokens.append(nonempty_string(body[name], name))
    if len(set(tokens)) != len(tokens):
        raise invalid("tokens must be unique")
    if not isinstance(body["deployments"], list):
        raise invalid("deployments must be a list")
    deployment_ids = set()
    for dep in body["deployments"]:
        check_fields(dep, ("deployment_id", "team_id", "criticality", "windows"))
        dep_id = id_of(dep["deployment_id"], "deployment_id")
        if dep_id in deployment_ids:
            raise invalid("duplicate deployment_id")
        deployment_ids.add(dep_id)
        if id_of(dep["team_id"], "team_id") not in team_ids:
            raise invalid("deployment references an unknown team")
        criticality_of(dep["criticality"])
        windows_of(dep["windows"])
    return body
