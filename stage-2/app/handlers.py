"""Endpoint logic. `validate_*` turn a JSON body into parsed arguments (422 on
any problem); `apply_*` run against the state and either mutate it and return
(status, payload) or raise ApiError before mutating anything."""
from . import planner
from .errors import ApiError, invalid
from .validation import (check_fields, criticality_of, day_of, ecosystem_of, id_of, int_in,
                         nonempty_string, package_of, ranges_of, version_of, windows_of)
from .versions import ECOSYSTEMS, in_ranges, parse_version

# ---------- validators ----------


def _versioned(body):
    """Common ecosystem, package and version arguments of releases and yanks."""
    ecosystem = ecosystem_of(body)
    return {"package": (ecosystem, package_of(body["package"])),
            "key": version_of(body["version"], ecosystem), "text": body["version"],
            "day": day_of(body["day"])}


def validate_release(body):
    check_fields(body, ("package", "version", "day"), ("ecosystem",))
    return _versioned(body)


def validate_yank(body):
    check_fields(body, ("package", "version", "day"), ("ecosystem",))
    return _versioned(body)


def validate_advisory(body):
    check_fields(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
                 ("ecosystem",))
    ecosystem = ecosystem_of(body)
    ranges, published = ranges_of(body["ranges"], ecosystem)
    return {"advisory_id": id_of(body["advisory_id"], "advisory_id"), "ecosystem": ecosystem,
            "package": package_of(body["package"]), "ranges": ranges, "published": published,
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
        check_fields(entry, ("package", "version"), ("ecosystem",))
        ecosystem = ecosystem_of(entry)
        package = (ecosystem, package_of(entry["package"]))
        if package in packages:
            raise invalid("package listed twice")
        packages[package] = (version_of(entry["version"], ecosystem), entry["version"])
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
        args["team_id"] = id_of(body["team_id"], "team_id")
    return args


def validate_plan(body):
    check_fields(body, ("day", "slots"))
    return {"day": day_of(body["day"]), "slots": int_in(body["slots"], 0, 1000, "slots")}


def validate_freeze(body):
    check_fields(body, ("deployment_id", "from", "until", "day"))
    day = day_of(body["day"])
    start, end = day_of(body["from"]), day_of(body["until"])
    if start < day or end < start:
        raise invalid("from must be at least day and until at least from")
    return {"deployment_id": id_of(body["deployment_id"], "deployment_id"),
            "from": start, "until": end, "day": day}


# ---------- views ----------


def deployment_view(dep):
    return {"deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
            "criticality": dep["criticality"], "windows": list(dep["windows"]),
            "packages": [{"ecosystem": ecosystem, "package": name,
                          "version": dep["packages"][(ecosystem, name)][1]}
                         for ecosystem, name in sorted(dep["packages"])],
            "last_scan_day": dep["last_scan_day"]}


def advisory_view(adv):
    return {"advisory_id": adv["advisory_id"], "ecosystem": adv["ecosystem"],
            "package": adv["package"], "ranges": adv["ranges"], "severity": adv["severity"],
            "likelihood": adv["likelihood"], "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"]}


def exposure_view(state, dep_id, adv_id, exposure):
    adv = state.advisories[adv_id]
    return {"deployment_id": dep_id, "advisory_id": adv_id, "ecosystem": adv["ecosystem"],
            "package": adv["package"], "version": exposure["version"],
            "opened_day": exposure["opened_day"], "fix_by": exposure["fix_by"],
            "exploited": adv["exploited_day"] is not None,
            "overdue": state.highest_day > exposure["fix_by"]}


# ---------- mutations ----------


def apply_release(state, caller, params, args, recorded):
    package, key = args["package"], args["key"]
    if key in state.release_text.get(package, {}):
        raise ApiError(409, "already_released", "release exists")
    state.add_release(package, key, args["text"])
    return 201, {"release": {"ecosystem": package[0], "package": package[1],
                             "version": args["text"], "day": args["day"]}}


def apply_yank(state, caller, params, args, recorded):
    package, key = args["package"], args["key"]
    released = state.release_text.get(package, {}).get(key)
    if released is None:
        raise ApiError(409, "unknown_release", "version is not released")
    if (package, key) in state.yanked:
        raise ApiError(409, "already_yanked", "release already yanked")
    state.yanked.add((package, key))
    return 200, {"yank": {"ecosystem": package[0], "package": package[1], "version": released,
                          "day": args["day"]}}


def apply_advisory(state, caller, params, args, recorded):
    adv_id = args["advisory_id"]
    if adv_id in state.advisories:
        raise ApiError(409, "already_exists", "advisory exists")
    record = {"advisory_id": adv_id, "ecosystem": args["ecosystem"], "package": args["package"],
              "ranges": args["published"], "severity": args["severity"],
              "likelihood": args["likelihood"], "published_day": args["day"],
              "exploited_day": None}
    state.add_advisory(record, args["ranges"], args["day"])
    return 201, {"advisory": advisory_view(record)}


def apply_exploited(state, caller, params, args, recorded):
    advisory = state.advisories[params["advisory_id"]]
    if advisory["exploited_day"] is not None:
        raise ApiError(409, "already_exploited", "advisory already flagged")
    advisory["exploited_day"] = args["day"]
    return 200, {"advisory": advisory_view(advisory)}


def apply_scan(state, caller, params, args, recorded):
    for package, (key, text) in args["packages"].items():
        if key not in state.release_text.get(package, {}):
            raise ApiError(409, "unknown_release", "%s %s is not released" % (package[1], text))
    state.apply_scan(params["deployment_id"], args["packages"], args["day"])
    return 200, {"deployment": deployment_view(state.deployments[params["deployment_id"]])}


def apply_change(state, caller, params, args, recorded):
    dep = state.deployments[params["deployment_id"]]
    if "criticality" in args:
        dep["criticality"] = args["criticality"]
    if "windows" in args:
        dep["windows"] = args["windows"]
    return 200, {"deployment": deployment_view(dep)}


def apply_freeze(state, caller, params, args, recorded):
    dep = state.deployments.get(args["deployment_id"])
    if dep is None or not _may_see(caller, dep):
        raise ApiError(404, "not_found", "unknown deployment")
    state.freezes.setdefault(dep["deployment_id"], []).append((args["from"], args["until"]))
    return 201, {"freeze": {"deployment_id": dep["deployment_id"], "from": args["from"],
                            "until": args["until"], "day": args["day"]}}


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


# ---------- plans ----------


def apply_plan(state, caller, params, args, recorded):
    day = args["day"]
    if day in state.plans:
        raise ApiError(409, "already_planned", "a plan exists for this day")
    if recorded is not None:
        plan = recorded["plan"]
        if state.verify_recorded_plans:
            _verify_recorded_plan(state, args, plan)
    else:
        plan = {"day": day, "slots": args["slots"],
                "upgrades": _planned_upgrades(state, day, args["slots"])}
    state.plans[day] = plan
    return 201, {"plan": plan}


def _planner_deployments(state, day):
    deployments = []
    for dep_id in state.sorted_deployment_ids:
        dep = state.deployments[dep_id]
        if day % 7 not in dep["windows"] or state.is_frozen(dep_id, day):
            continue
        open_exposures = [{"advisory_id": adv_id, "package": state.advisory_package(adv_id),
                           "fix_by": exposure["fix_by"]}
                          for adv_id, exposure in sorted(state.exposures.get(dep_id, {}).items())]
        deployments.append({"deployment_id": dep_id, "criticality": dep["criticality"],
                            "packages": {package: key for package, (key, _) in dep["packages"].items()},
                            "open": open_exposures})
    return deployments


def _planned_upgrades(state, day, slots):
    deployments = _planner_deployments(state, day)
    advisories = {adv_id: {"package": state.advisory_package(adv_id),
                           "ranges": state.advisory_ranges[adv_id],
                           "severity": adv["severity"], "likelihood": adv["likelihood"],
                           "exploited_day": adv["exploited_day"]}
                  for adv_id, adv in state.advisories.items()}
    releases = state.active_releases()
    chosen = planner.choose_upgrades(day, slots, deployments, releases, advisories)
    _check_plan(state, slots, deployments, releases, chosen)
    return [{"deployment_id": dep_id, "ecosystem": package[0], "package": package[1],
             "version": state.release_text[package][key]}
            for dep_id, package, key in sorted(chosen, key=lambda item: (item[0], item[1]))]


def _check_plan(state, slots, deployments, releases, chosen):
    """Planner bugs must surface as errors, never as an invalid plan."""
    by_id = {dep["deployment_id"]: dep for dep in deployments}
    pairs, slots_used = set(), set()
    for dep_id, package, key in chosen:
        dep = by_id.get(dep_id)
        if dep is None or (dep_id, package) in pairs or package not in dep["packages"]:
            raise RuntimeError("planner returned a disallowed upgrade")
        pairs.add((dep_id, package))
        if key not in releases.get(package, ()) or key <= dep["packages"][package]:
            raise RuntimeError("planner returned an unreleased, yanked or non-newer version")
        if not any(exp["package"] == package
                   and not in_ranges(key, state.advisory_ranges[exp["advisory_id"]])
                   for exp in dep["open"]):
            raise RuntimeError("planner returned an upgrade that closes nothing")
        slots_used.add((package, key) if package[0] != "plain" else (dep_id, package, key))
    if len(slots_used) > slots:
        raise RuntimeError("planner exceeded slots")


def _verify_recorded_plan(state, args, plan):
    """A plan taken from a stage-1 export: check its shape and rules 3 and 4
    against the state it was made in, without planning again."""
    day, slots = args["day"], args["slots"]
    if (not isinstance(plan, dict) or set(plan) != {"day", "slots", "upgrades"}
            or plan["day"] != day or plan["slots"] != slots
            or not isinstance(plan["upgrades"], list) or len(plan["upgrades"]) > slots):
        raise ValueError("recorded plan has a bad shape")
    pairs = set()
    for upgrade in plan["upgrades"]:
        if not isinstance(upgrade, dict) or set(upgrade) != {"deployment_id", "package", "version"}:
            raise ValueError("recorded upgrade has a bad shape")
        dep = state.deployments.get(upgrade["deployment_id"])
        package = ("plain", upgrade["package"])
        key = parse_version("plain", upgrade["version"])
        if (dep is None or day % 7 not in dep["windows"] or package not in dep["packages"]
                or key is None or key not in state.release_text.get(package, {})
                or key <= dep["packages"][package][0]
                or (dep["deployment_id"], package) in pairs
                or not _closes_exposure(state, dep["deployment_id"], package, key)):
            raise ValueError("recorded plan breaks rule 3")
        pairs.add((dep["deployment_id"], package))
    if len(pairs) < slots and _closing_upgrade_exists(state, day, pairs):
        raise ValueError("recorded plan breaks rule 4")


def _closes_exposure(state, dep_id, package, key):
    return any(state.advisory_package(adv_id) == package
               and not in_ranges(key, state.advisory_ranges[adv_id])
               for adv_id in state.exposures.get(dep_id, ()))


def _closing_upgrade_exists(state, day, planned_pairs):
    releases = state.active_releases()
    for dep_id in state.sorted_deployment_ids:
        dep = state.deployments[dep_id]
        if day % 7 not in dep["windows"] or state.is_frozen(dep_id, day):
            continue
        for adv_id in state.exposures.get(dep_id, ()):
            package = state.advisory_package(adv_id)
            if (dep_id, package) in planned_pairs:
                continue
            running = dep["packages"][package][0]
            for key in releases.get(package, ()):
                if key > running and not in_ranges(key, state.advisory_ranges[adv_id]):
                    return True
    return False


# ---------- reads ----------


def read_deployment(state, caller, params, query):
    return 200, {"deployment": deployment_view(state.deployments[params["deployment_id"]])}


def read_advisory(state, caller, params, query):
    return 200, {"advisory": advisory_view(state.advisories[params["advisory_id"]])}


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
    ecosystem = _query_ecosystem(query.get("ecosystem"))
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
            if ecosystem is not None and state.advisories[adv_id]["ecosystem"] != ecosystem:
                continue
            page.append((dep_id, adv_id))
            if len(page) > limit:
                break
        if len(page) > limit:
            break
    return 200, {"exposures": [exposure_view(state, dep_id, adv_id, state.exposures[dep_id][adv_id])
                               for dep_id, adv_id in page[:limit]],
                 "has_more": len(page) > limit}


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


def _query_ecosystem(raw):
    if raw is not None and raw not in ECOSYSTEMS:
        raise invalid("unknown ecosystem")
    return raw
