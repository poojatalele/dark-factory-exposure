"""The state-changing requests: what each needs of the state, and its effect.

A handler runs after the body, the repeated key and stale_time have passed. It
raises before changing anything, or changes the state and returns (status, body).
"""
from functools import partial

from . import validation
from .burst import quick_plan
from .errors import conflict, not_found
from .planner import plan as choose_upgrades


def release(state, body, _ids):
    if body["version"] in state.releases.get(body["package"], {}):
        raise conflict("already_released")
    state.add_release(body["package"], body["version"], body["day"])
    return 201, {"release": body}


def publish(state, body, _ids):
    if body["advisory_id"] in state.advisories:
        raise conflict("already_exists")
    advisory = {name: value for name, value in body.items() if name != "day"}
    advisory.update(published_day=body["day"], exploited_day=None)
    state.add_advisory(advisory)
    return 201, {"advisory": advisory}


def exploited(state, body, advisory_id):
    if state.advisories[advisory_id]["exploited_day"] is not None:
        raise conflict("already_exploited")
    state.mark_exploited(advisory_id, body["day"])
    return 200, {"advisory": state.advisories[advisory_id]}


def scan(state, body, deployment_id):
    for package, version in body["packages"].items():
        if version not in state.releases.get(package, {}):
            raise conflict("unknown_release")
    state.scan(deployment_id, body["packages"], body["day"])
    return 200, {"deployment": state.deployment_view(deployment_id)}


def change(state, body, deployment_id):
    values = {name: value for name, value in body.items() if name != "day"}
    state.change(deployment_id, values)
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


def make_plan(state, body, _ids, choose=choose_upgrades):
    day, slots = body["day"], body["slots"]
    if str(day) in state.plans:
        raise conflict("already_planned")
    upgrades = [
        {"deployment_id": deployment_id, "package": package,
         "version": validation.version_text(version)}
        for deployment_id, package, version in choose(state.snapshot(), day, slots)]
    state.add_plan(day, upgrades)
    return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}


make_burst_plan = partial(make_plan, choose=quick_plan)
