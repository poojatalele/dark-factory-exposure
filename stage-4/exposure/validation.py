"""Shapes of request bodies. Every failure is 422 validation_failed."""
import re
from .errors import invalid
from .versions import ECOSYSTEMS, parse

_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def is_id(value) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def fields(value, required: tuple, optional: tuple = ()) -> dict:
    """An object with all the required fields and no field that is not named."""
    if not isinstance(value, dict):
        raise invalid("expected an object")
    missing = [name for name in required if name not in value]
    unknown = [name for name in value if name not in required and name not in optional]
    if missing or unknown:
        raise invalid(f"missing fields {missing}, unknown fields {unknown}")
    return value


def integer(value, low: int, high=None) -> int:
    if type(value) is not int or value < low or (high is not None and value > high):
        raise invalid("expected an integer in range")
    return value


def _matching(value, pattern, what: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise invalid(f"not a valid {what}")
    return value


def identifier(value) -> str:
    return _matching(value, _ID, "id")


def package_name(value) -> str:
    return _matching(value, _NAME, "package name")


def ecosystem(value) -> str:
    if value not in ECOSYSTEMS:
        raise invalid("not an ecosystem")
    return value


def package(body: dict) -> dict:
    """The package an object names; without an ecosystem it is in plain."""
    return {"ecosystem": ecosystem(body.get("ecosystem", "plain")),
            "package": package_name(body["package"])}


def version(value, ecosystem_name: str) -> str:
    """The text as written, if it is a version of the ecosystem."""
    if isinstance(value, str):
        try:
            parse(ecosystem_name, value)
            return value
        except ValueError:
            pass
    raise invalid(f"not a {ecosystem_name} version")


def token(value) -> str:
    if not isinstance(value, str) or not value:
        raise invalid("expected a non-empty token")
    return value


def items(value, low: int = 0, high=None) -> list:
    if not isinstance(value, list) or len(value) < low or (high is not None and len(value) > high):
        raise invalid("expected a list of the allowed length")
    return value


def windows(value) -> list:
    days = [integer(day, 0, 6) for day in items(value, 1)]
    if len(set(days)) != len(days):
        raise invalid("windows must be distinct")
    return days


def day_of(body: dict) -> int:
    return integer(body["day"], 0)


def yank(value) -> dict:
    body = fields(value, ("package", "version", "day"), ("ecosystem",))
    named = package(body)
    return {**named, "version": version(body["version"], named["ecosystem"]), "day": day_of(body)}


def release(value) -> dict:
    body = fields(value, ("package", "version", "day"), ("ecosystem", "requires"))
    named = package(body)
    return {**named, "version": version(body["version"], named["ecosystem"]), "day": day_of(body),
            "requires": _requirements(body.get("requires", []), named)}


def _requirements(value, own: dict) -> list:
    """Each names another package of the ecosystem, once, with a range of its versions."""
    checked, named = [], {own["package"]}
    for entry in items(value, 0, 10):
        entry = fields(entry, ("package", "range"))
        name = package_name(entry["package"])
        if name in named:
            raise invalid("a requirement names another package, once")
        named.add(name)
        checked.append({"package": name, "range": _range(entry["range"], own["ecosystem"])})
    return checked


def _range(value, ecosystem_name: str) -> dict:
    body = fields(value, ("introduced", "fixed"))
    bounds = {name: None if body[name] is None else version(body[name], ecosystem_name)
              for name in body}
    low, high = bounds["introduced"], bounds["fixed"]
    if low is not None and high is not None and (
            parse(ecosystem_name, low) >= parse(ecosystem_name, high)):
        raise invalid("introduced must be older than fixed")
    return bounds


def _ranges(value, ecosystem_name: str) -> list:
    return [_range(entry, ecosystem_name) for entry in items(value, 1, 10)]


def advisory(value) -> dict:
    body = fields(value, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
                  ("ecosystem",))
    named = package(body)
    return {"advisory_id": identifier(body["advisory_id"]), **named,
            "ranges": _ranges(body["ranges"], named["ecosystem"]),
            "severity": integer(body["severity"], 0, 100),
            "likelihood": integer(body["likelihood"], 0, 1000),
            "day": day_of(body)}


def exploited(value) -> dict:
    body = fields(value, ("day",), ("since",))
    checked = {"day": day_of(body)}
    if "since" in body:
        checked["since"] = integer(body["since"], 0, checked["day"])
    return checked


def amendment(value, ecosystem_name: str) -> dict:
    body = fields(value, ("day",), ("ranges", "severity"))
    if len(body) == 1:
        raise invalid("an amendment needs ranges or severity")
    checked = {"day": day_of(body)}
    if "ranges" in body:
        checked["ranges"] = _ranges(body["ranges"], ecosystem_name)
    if "severity" in body:
        checked["severity"] = integer(body["severity"], 0, 100)
    return checked


def withdrawal(value) -> dict:
    return {"day": day_of(fields(value, ("day",)))}


def acceptance(value) -> dict:
    body = fields(value, ("deployment_id", "advisory_id", "until", "day"))
    day = day_of(body)
    return {"deployment_id": identifier(body["deployment_id"]),
            "advisory_id": identifier(body["advisory_id"]),
            "until": integer(body["until"], day), "day": day}


def scan(value) -> dict:
    body = fields(value, ("day", "packages"))
    packages = {}
    for entry in items(body["packages"]):
        entry = fields(entry, ("package", "version"), ("ecosystem",))
        named = package(entry)
        key = (named["ecosystem"], named["package"])
        if key in packages:
            raise invalid("a package is listed twice")
        packages[key] = version(entry["version"], named["ecosystem"])
    return {"day": day_of(body), "packages": packages}


def change(value) -> dict:
    body = fields(value, ("day",), ("criticality", "windows"))
    if len(body) == 1:
        raise invalid("a change needs criticality or windows")
    checked = {"day": day_of(body)}
    if "criticality" in body:
        checked["criticality"] = integer(body["criticality"], 1, 5)
    if "windows" in body:
        checked["windows"] = windows(body["windows"])
    return checked


def new_token(value) -> dict:
    body = fields(value, ("token", "day"), ("role", "team_id"))
    if ("role" in body) == ("team_id" in body):
        raise invalid("name exactly one of role and team_id")
    if "role" in body:
        if body["role"] not in ("feed", "scanner"):
            raise invalid("role is feed or scanner")
        caller = body["role"]
    else:
        caller = "team:" + identifier(body["team_id"])
    return {"caller": caller, "token": token(body["token"]), "day": day_of(body)}


def plan(value) -> dict:
    body = fields(value, ("day", "slots"))
    return {"day": day_of(body), "slots": integer(body["slots"], 0, 1000)}


def freeze(value) -> dict:
    body = fields(value, ("deployment_id", "from", "until", "day"))
    day = day_of(body)
    start = integer(body["from"], day)
    return {"deployment_id": identifier(body["deployment_id"]), "from": start,
            "until": integer(body["until"], start), "day": day}


def reset(value) -> dict:
    body = fields(value, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    teams, deployments, tokens = {}, {}, {}

    def hold(secret, caller):
        if token(secret) in tokens:
            raise invalid("tokens must be unique")
        tokens[secret] = caller

    for role in ("feed", "scanner", "ops"):
        hold(body[role + "_token"], role)
    for entry in items(body["teams"]):
        entry = fields(entry, ("team_id", "token"))
        team_id = identifier(entry["team_id"])
        if team_id in teams:
            raise invalid("team ids must be unique")
        teams[team_id] = {}
        hold(entry["token"], "team:" + team_id)
    for entry in items(body["deployments"]):
        entry = fields(entry, ("deployment_id", "team_id", "criticality", "windows"))
        deployment_id = identifier(entry["deployment_id"])
        if deployment_id in deployments:
            raise invalid("deployment ids must be unique")
        if identifier(entry["team_id"]) not in teams:
            raise invalid("deployment of an unlisted team")
        deployments[deployment_id] = {
            "team_id": entry["team_id"],
            "criticality": integer(entry["criticality"], 1, 5),
            "windows": windows(entry["windows"]),
            "packages": {}, "last_scan_day": None, "freezes": []}
    return {"teams": teams, "deployments": deployments, "tokens": tokens}
