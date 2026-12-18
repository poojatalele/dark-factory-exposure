"""The state-changing requests: what each needs of the state, and its effect.

A handler runs after the body, the repeated key and stale_time have passed. It
raises before changing anything, or changes the state and returns (status, body).
"""
from functools import partial

from .burst import BurstPlanner
from .errors import conflict, not_found
from .packages import package_id

_planner = BurstPlanner()


def release(state, body, _ids):
    package = package_id(body["ecosystem"], body["package"])
    if state.released_as(package, body["version"]) is not None:
        raise conflict("already_released")
    state.add_release(package, body["version"], body["day"], body["requires"])
    return 201, {"release": body}


def yank(state, body, _ids):
    package = package_id(body["ecosystem"], body["package"])
    released = state.released_as(package, body["version"])
    if released is None:
        raise conflict("unknown_release")
    if state.is_yanked(package, released):
        raise conflict("already_yanked")
    state.yank(package, released, body["day"])
    return 200, {"yank": {**body, "version": released}}


def freeze(state, body, caller):
    deployment = state.deployments.get(body["deployment_id"])
    if deployment is None or caller not in ("ops", "team:" + deployment["team_id"]):
        raise not_found("unknown deployment")
    state.freeze(body["deployment_id"], body["from"], body["until"])
    return 201, {"freeze": body}


def publish(state, body, _ids):
    if body["advisory_id"] in state.advisories:
        raise conflict("already_exists")
    advisory = {name: value for name, value in body.items() if name != "day"}
    advisory.update(published_day=body["day"], exploited_day=None,
                    amended_day=None, withdrawn_day=None)
    state.add_advisory(advisory)
    return 201, {"advisory": advisory}


def exploited(state, body, advisory_id):
    advisory = _standing(state, advisory_id)
    if advisory["exploited_day"] is not None:
        raise conflict("already_exploited")
    since = body.get("since", body["day"])
    if since < advisory["published_day"]:
        raise conflict("before_publication")
    state.mark_exploited(advisory_id, since, body["day"])
    return 200, {"advisory": advisory}


def amend(state, body, advisory_id):
    _standing(state, advisory_id)
    values = {name: value for name, value in body.items() if name != "day"}
    state.amend_advisory(advisory_id, values, body["day"])
    return 200, {"advisory": state.advisories[advisory_id]}


def withdraw(state, body, advisory_id):
    _standing(state, advisory_id)
    state.withdraw_advisory(advisory_id, body["day"])
    return 200, {"advisory": state.advisories[advisory_id]}


def _standing(state, advisory_id) -> dict:
    """The advisory, which must not have been withdrawn."""
    advisory = state.advisories[advisory_id]
    if advisory["withdrawn_day"] is not None:
        raise conflict("withdrawn")
    return advisory


def accept(state, body, caller):
    deployment_id, advisory_id = body["deployment_id"], body["advisory_id"]
    deployment = state.deployments.get(deployment_id)
    if deployment is None or caller not in ("ops", "team:" + deployment["team_id"]):
        raise not_found("unknown deployment")
    if not state.is_open(deployment_id, advisory_id):
        raise conflict("not_exposed")
    state.accept_risk(deployment_id, advisory_id, body["day"], body["until"])
    return 201, {"acceptance": {"deployment_id": deployment_id, "advisory_id": advisory_id,
                                "from": body["day"], "until": body["until"]}}


def scan(state, body, deployment_id):
    packages = {package_id(*key): version for key, version in body["packages"].items()}
    for package, version in packages.items():
        if state.released_as(package, version) is None:
            raise conflict("unknown_release")
    state.scan(deployment_id, packages, body["day"])
    return 200, {"deployment": state.deployment_view(deployment_id)}


def change(state, body, deployment_id):
    values = {name: value for name, value in body.items() if name != "day"}
    state.change(deployment_id, values, body["day"])
    return 200, {"deployment": state.deployment_view(deployment_id)}


def give_token(state, body, _ids):
    caller = body["caller"]
    if caller.startswith("team:") and caller[len("team:"):] not in state.teams:
        raise not_found("unknown team")
    if body["token"] in state.tokens:
        raise conflict("token_taken")
    state.set_token(caller, body["token"])
    holder = ({"team_id": caller[len("team:"):]} if caller.startswith("team:")
              else {"role": caller})
    return 200, {"token": {**holder, "day": body["day"]}}


def make_plan(state, body, _ids, choose=_planner.full_plan):
    day, slots = body["day"], body["slots"]
    if str(day) in state.plans:
        raise conflict("already_planned")
    upgrades = [
        {"deployment_id": deployment_id, "ecosystem": ecosystem, "package": name,
         "version": state.release_text(package_id(ecosystem, name), version)}
        for deployment_id, (ecosystem, name), version in choose(*state.snapshot(day), day, slots)]
    state.add_plan(day, upgrades)
    return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}


make_burst_plan = partial(make_plan, choose=_planner.quick_plan)
