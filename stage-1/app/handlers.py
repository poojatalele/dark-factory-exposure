"""Endpoint logic. `validate_*` turn a JSON body into parsed arguments (422 on
any problem); `apply_*` run against the state and either mutate it and return
(status, payload) or raise ApiError before mutating anything."""
from . import planner
from .errors import ApiError, invalid
from .validation import (check_fields, criticality_of, day_of, id_of, int_in, nonempty_string,
                         package_of, ranges_of, version_of, windows_of)
from .versions import format_version, in_ranges

# ---------- validators ----------


def validate_release(body):
    check_fields(body, ("package", "version", "day"))
    return {"package": package_of(body["package"]), "version": version_of(body["version"]),
            "day": day_of(body["day"])}


def validate_advisory(body):
    check_fields(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
    return {"advisory_id": id_of(body["advisory_id"], "advisory_id"),
            "package": package_of(body["package"]), "ranges": ranges_of(body["ranges"]),
            "severity": int_in(body["severity"], 0, 100, "severity"),
            "likelihood": int_in(body["likelihood"], 0, 1000, "likelihood"),
            "day": day_of(body["day"])}


def validate_exploited(body):
    check_fields(body, ("day",))
    return {"day": day_of(body["day"])}


def validate_scan(body):
    check_fields(body, ("day", "packages"))
    if not isinstance(body["packages"], list):
        raise invalid("packages must be a list")
    packages = {}
    for entry in body["packages"]:
        check_fields(entry, ("package", "version"))
        name = package_of(entry["package"])
        if name in packages:
            raise invalid("package listed twice")
        packages[name] = version_of(entry["version"])
    return {"day": day_of(body["day"]), "packages": packages}


def validate_change(body):
    check_fields(body, ("day",), ("criticality", "windows"))
    if "criticality" not in body and "windows" not in body:
        raise invalid("criticality or windows required")
    args = {"day": day_of(body["day"])}
    if "criticality" in body:
        args["criticality"] = criticality_of(body["criticality"])
    if "windows" in body:
        args["windows"] = windows_of(body["windows"])
    return args


def validate_token(body):
    check_fields(body, ("token", "day"), ("role", "team_id"))
    if ("role" in body) == ("team_id" in body):
        raise invalid("exactly one of role or team_id required")
    args = {"token": nonempty_string(body["token"], "token"), "day": day_of(body["day"])}
    if "role" in body:
        if body["role"] not in ("feed", "scanner"):
            raise invalid("role must be feed or scanner")
        args["role"] = body["role"]
    else:
        if not isinstance(body["team_id"], str):
            raise invalid("team_id must be a string")
        args["team_id"] = body["team_id"]
    return args


def validate_plan(body):
    check_fields(body, ("day", "slots"))
    return {"day": day_of(body["day"]), "slots": int_in(body["slots"], 0, 1000, "slots")}


# ---------- views ----------


def deployment_view(dep):
    return {"deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
            "criticality": dep["criticality"], "windows": list(dep["windows"]),
            "packages": [{"package": name, "version": format_version(dep["packages"][name])}
                         for name in sorted(dep["packages"])],
            "last_scan_day": dep["last_scan_day"]}


def advisory_view(adv, ranges):
    return {"advisory_id": adv["advisory_id"], "package": adv["package"],
            "ranges": [{"introduced": None if low is None else format_version(low),
                        "fixed": None if high is None else format_version(high)}
                       for low, high in ranges],
            "severity": adv["severity"], "likelihood": adv["likelihood"],
            "published_day": adv["published_day"], "exploited_day": adv["exploited_day"]}


def exposure_view(state, dep_id, adv_id, exposure):
    adv = state.advisories[adv_id]
    return {"deployment_id": dep_id, "advisory_id": adv_id, "package": adv["package"],
            "version": format_version(exposure["version"]), "opened_day": exposure["opened_day"],
            "fix_by": exposure["fix_by"], "exploited": adv["exploited_day"] is not None,
            "overdue": state.highest_day > exposure["fix_by"]}


def _advisory_payload(state, adv_id):
    return {"advisory": advisory_view(state.advisories[adv_id], state.advisory_ranges[adv_id])}


# ---------- mutations ----------


def apply_release(state, caller, params, args, recorded):
    if (args["package"], args["version"]) in state.release_set:
        raise ApiError(409, "already_released", "release exists")
    state.add_release(args["package"], args["version"])
    return 201, {"release": {"package": args["package"],
                             "version": format_version(args["version"]), "day": args["day"]}}


def apply_advisory(state, caller, params, args, recorded):
    adv_id = args["advisory_id"]
    if adv_id in state.advisories:
        raise ApiError(409, "already_exists", "advisory exists")
    record = {"advisory_id": adv_id, "package": args["package"], "severity": args["severity"],
              "likelihood": args["likelihood"], "published_day": args["day"],
              "exploited_day": None}
    state.add_advisory(record, args["ranges"], args["day"])
    return 201, _advisory_payload(state, adv_id)


def apply_exploited(state, caller, params, args, recorded):
    advisory = state.advisories[params["advisory_id"]]
    if advisory["exploited_day"] is not None:
        raise ApiError(409, "already_exploited", "advisory already flagged")
    advisory["exploited_day"] = args["day"]
    return 200, _advisory_payload(state, advisory["advisory_id"])


def apply_scan(state, caller, params, args, recorded):
    for package, version in args["packages"].items():
        if (package, version) not in state.release_set:
            raise ApiError(409, "unknown_release", "%s %s is not released" % (
                package, format_version(version)))
    state.apply_scan(params["deployment_id"], args["packages"], args["day"])
    return 200, {"deployment": deployment_view(state.deployments[params["deployment_id"]])}


def apply_change(state, caller, params, args, recorded):
    dep = state.deployments[params["deployment_id"]]
    if "criticality" in args:
        dep["criticality"] = args["criticality"]
    if "windows" in args:
        dep["windows"] = args["windows"]
    return 200, {"deployment": deployment_view(dep)}


def apply_token(state, caller, params, args, recorded):
    if "team_id" in args:
        if args["team_id"] not in state.team_ids:
            raise ApiError(404, "not_found", "unknown team")
        holder, echo = "team:" + args["team_id"], {"team_id": args["team_id"]}
    else:
        holder, echo = args["role"], {"role": args["role"]}
    if args["token"] in state.held:
        raise ApiError(409, "token_taken", "token already held")
    state.rotate_token(holder, args["token"])
    return 200, {"token": dict(echo, day=args["day"])}


def apply_plan(state, caller, params, args, recorded):
    day = args["day"]
    if day in state.plans:
        raise ApiError(409, "already_planned", "a plan exists for this day")
    if recorded is not None:
        plan = recorded["plan"]
    else:
        upgrades = _planned_upgrades(state, day, args["slots"])
        plan = {"day": day, "slots": args["slots"], "upgrades": upgrades}
    state.plans[day] = plan
    return 201, {"plan": plan}


def _planned_upgrades(state, day, slots):
    deployments = []
    for dep_id in state.sorted_deployment_ids:
        dep = state.deployments[dep_id]
        if day % 7 not in dep["windows"]:
            continue
        open_exposures = [{"advisory_id": adv_id, "package": state.advisories[adv_id]["package"],
                           "fix_by": exposure["fix_by"]}
                          for adv_id, exposure in sorted(state.exposures.get(dep_id, {}).items())]
        deployments.append({"deployment_id": dep_id, "criticality": dep["criticality"],
                            "packages": dict(dep["packages"]), "open": open_exposures})
    releases = {package: list(versions) for package, versions in state.releases.items()}
    advisories = {adv_id: {"package": adv["package"], "ranges": state.advisory_ranges[adv_id],
                           "severity": adv["severity"], "likelihood": adv["likelihood"],
                           "exploited_day": adv["exploited_day"]}
                  for adv_id, adv in state.advisories.items()}
    chosen = planner.choose_upgrades(day, slots, deployments, releases, advisories)
    _check_plan(state, slots, deployments, chosen)
    return [{"deployment_id": dep_id, "package": package, "version": format_version(version)}
            for dep_id, package, version in sorted(chosen, key=lambda item: item[:2])]


def _check_plan(state, slots, deployments, chosen):
    """Planner bugs must surface as errors, never as an invalid plan."""
    by_id = {dep["deployment_id"]: dep for dep in deployments}
    seen = set()
    if len(chosen) > slots:
        raise RuntimeError("planner exceeded slots")
    for dep_id, package, version in chosen:
        dep = by_id.get(dep_id)
        if dep is None or (dep_id, package) in seen or package not in dep["packages"]:
            raise RuntimeError("planner returned a disallowed upgrade")
        seen.add((dep_id, package))
        if (package, version) not in state.release_set or version <= dep["packages"][package]:
            raise RuntimeError("planner returned an unreleased or non-newer version")
        closes = any(exp["package"] == package
                     and not in_ranges(version, state.advisory_ranges[exp["advisory_id"]])
                     for exp in dep["open"])
        if not closes:
            raise RuntimeError("planner returned an upgrade that closes nothing")


# ---------- reads ----------


def read_deployment(state, caller, params, query):
    return 200, {"deployment": deployment_view(state.deployments[params["deployment_id"]])}


def read_advisory(state, caller, params, query):
    return 200, _advisory_payload(state, params["advisory_id"])


def read_summary(state, caller, params, query):
    return 200, state.summary()


def read_exposures(state, caller, params, query):
    dep_filter = query.get("deployment_id")
    if dep_filter is not None:
        dep = state.deployments.get(dep_filter)
        if dep is None or not _may_see(caller, dep):
            raise ApiError(404, "not_found", "unknown deployment")
    limit = _query_limit(query.get("limit"))
    after = _query_after(query.get("after"))
    if dep_filter is not None:
        dep_ids = [dep_filter]
    else:
        dep_ids = [dep_id for dep_id in state.sorted_deployment_ids
                   if _may_see(caller, state.deployments[dep_id])]
    page = []
    for dep_id in dep_ids:
        if after is not None and dep_id < after[0]:
            continue
        for adv_id in sorted(state.exposures.get(dep_id, ())):
            if after is not None and (dep_id, adv_id) <= after:
                continue
            page.append((dep_id, adv_id))
            if len(page) > limit:
                break
        if len(page) > limit:
            break
    has_more = len(page) > limit
    return 200, {"exposures": [exposure_view(state, dep_id, adv_id, state.exposures[dep_id][adv_id])
                               for dep_id, adv_id in page[:limit]],
                 "has_more": has_more}


def _may_see(caller, dep):
    return caller == "ops" or caller == "team:" + dep["team_id"]


def _query_limit(raw):
    if raw is None:
        return 100
    if not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= 500:
        raise invalid("limit must be an integer from 1 to 500")
    return int(raw)


def _query_after(raw):
    if raw is None:
        return None
    parts = raw.split("/")
    if len(parts) != 2:
        raise invalid("after must be <deployment_id>/<advisory_id>")
    return id_of(parts[0], "after"), id_of(parts[1], "after")
