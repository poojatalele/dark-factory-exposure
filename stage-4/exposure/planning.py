"""What the planner is given: the fleet and feed now, as planned on a day."""
from collections import Counter
from dataclasses import replace

from .packages import fix_days
from .planner import Advisory, Deployment, Requirement, Snapshot
from .versions import parse


def _bound(ecosystem: str, text):
    return None if text is None else parse(ecosystem, text)


def on_day(state, snapshot: Snapshot, day: int) -> Snapshot:
    """The fleet with what is accepted on `day` and what earlier plans missed."""
    accepted = _accepted_on(state, day)
    missed = _missed_before(state, day)
    if not accepted and not missed:
        return snapshot
    return replace(snapshot, deployments=[
        replace(d, accepted=accepted.get(d.deployment_id, {}),
                missed=missed.get(d.deployment_id, {}))
        for d in snapshot.deployments])


def _accepted_on(state, day: int) -> dict:
    """{deployment_id: {advisory_id: until}} for the open exposures."""
    found = {}
    for key in state.acceptances:
        deployment_id, _, advisory_id = key.partition("/")
        until = state.accepted_until(deployment_id, advisory_id, day)
        if until is not None and state.is_open(deployment_id, advisory_id):
            found.setdefault(deployment_id, {})[advisory_id] = until
    return found


def _missed_before(state, day: int) -> dict:
    """{deployment_id: {(ecosystem, name): planned upgrades not carried out}}."""
    found = {}
    for (deployment_id, package), planned in state.planned_upgrades().items():
        running = state.deployments[deployment_id]["packages"].get(package)
        if running is None:
            continue
        key = parse(package.partition("/")[0], running)
        count = sum(planned_day < day and key < version for planned_day, version in planned)
        if count:
            found.setdefault(deployment_id, Counter())[tuple(package.split("/"))] = count
    return found


def fleet(state) -> Snapshot:
    keys = {package: tuple(package.split("/")) for package in
            {*state.releases, *state.advisories_by_package()}}
    deployments = [
        Deployment(
            deployment_id=deployment_id,
            criticality=d["criticality"],
            windows=frozenset(d["windows"]),
            packages={keys[package]: parse(keys[package][0], version)
                      for package, version in d["packages"].items()},
            fix_by={a: opened + fix_days(state.advisories[a]["severity"])
                    for a, opened in state.open_exposures(deployment_id).items()},
            frozen=tuple(tuple(span) for span in d["freezes"]))
        for deployment_id, d in ((i, state.deployments[i]) for i in state.deployment_ids)]
    advisories = {
        keys[package]: [Advisory(
            advisory_id=a["advisory_id"], package=keys[package],
            ranges=tuple((_bound(a["ecosystem"], r["introduced"]),
                          _bound(a["ecosystem"], r["fixed"])) for r in a["ranges"]),
            severity=a["severity"], likelihood=a["likelihood"],
            published_day=a["published_day"], exploited_day=a["exploited_day"])
            for _, a in sorted(by_id.items()) if a["withdrawn_day"] is None]
        for package, by_id in state.advisories_by_package().items()}
    releases = {
        keys[package]: sorted(key for key, text in released.items()
                              if not state.is_yanked(package, text))
        for package, released in state.releases_by_package().items()}
    requires = {}
    for package, released in state.releases_by_package().items():
        ecosystem = keys[package][0]
        for key, text in released.items():
            found = state.releases[package][text]["requires"]
            if found:
                requires.setdefault(keys[package], {})[key] = tuple(
                    Requirement((ecosystem, r["package"]),
                                _bound(ecosystem, r["range"]["introduced"]),
                                _bound(ecosystem, r["range"]["fixed"]))
                    for r in found)
    return Snapshot(deployments=deployments, advisories=advisories, releases=releases,
                    requires=requires)
