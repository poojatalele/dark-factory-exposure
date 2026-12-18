"""Records of an export made by an earlier stage, as this stage keeps them.

Stored responses are left as they are, to be repeated exactly.
"""
from .history import BEFORE_ALL_DAYS
from .packages import package_id


def upgrade(records: list, stage: int) -> list:
    if stage == 1:
        records = [_from_stage_1(*record) for record in records]
    if stage <= 2:
        records = [_from_stage_2(*record) for record in records]
    return _from_stage_3(records, stage)


def _from_stage_1(kind: str, key: str, doc):
    """Every package of stage 1 is in plain."""
    if kind == "release":
        versions = {version: {"day": day, "yanked": None} for version, day in doc.items()}
        return kind, package_id("plain", key), versions
    if kind == "advisory":
        return kind, key, {**doc, "ecosystem": "plain"}
    if kind == "deployment":
        packages = {package_id("plain", name): v for name, v in doc["packages"].items()}
        return kind, key, {**doc, "packages": packages, "freezes": []}
    return kind, key, doc


def _from_stage_2(kind: str, key: str, doc):
    """Releases of stage 2 require nothing."""
    if kind == "release":
        doc = {version: {**release, "requires": []} for version, release in doc.items()}
    return kind, key, doc


def _from_stage_3(records: list, stage: int) -> list:
    """Turn the recorded history into scans, profiles and exposure spans.

    Stages 1 and 2 recorded none, so their days before the highest one cannot be
    read. No stage allows late scans or `known` before the highest day.
    """
    counters = {kind: doc for kind, _, doc in records if kind in ("highest_day", "floor")}
    highest = counters.get("highest_day", 0)
    upgraded = [("highest_day", "", highest),
                ("floor", "", counters.get("floor", 0) if stage == 3 else highest),
                ("known_floor", "", highest)]
    history, deployments = {}, {}
    for kind, key, doc in records:
        if kind == "past":
            deployment_id, _, day = key.rpartition("/")
            history.setdefault(deployment_id, []).append((int(day), doc))
        elif kind == "deployment":
            deployments[key] = doc
        elif kind == "advisory":
            upgraded.append((kind, key, {**doc, "amended_day": None, "withdrawn_day": None}))
            event = [doc["published_day"], 0, doc["ranges"], doc["severity"]]
            upgraded.append(("revisions", key,
                             {"flagged": doc["exploited_day"], "events": [event]}))
        elif kind not in counters:
            upgraded.append((kind, key, doc))
    for deployment_id, deployment in deployments.items():
        entries = sorted(history.get(deployment_id, []), key=lambda entry: entry[0])
        upgraded += _deployment_records(deployment_id, deployment,
                                        entries or [(BEFORE_ALL_DAYS, {**deployment, "closed": []})])
    return upgraded


def _deployment_records(deployment_id: str, deployment: dict, entries: list):
    scans, spans = {}, []
    for day, entry in entries:
        yield "profile", f"{deployment_id}/{day}", {
            "day": day, "criticality": entry["criticality"], "windows": entry["windows"]}
        if entry["last_scan_day"] is not None:
            scans[entry["last_scan_day"]] = entry["packages"]
        spans += [[advisory_id, opened, day] for advisory_id, opened in entry["closed"]]
    for day, packages in scans.items():
        yield "scan", f"{deployment_id}/{day}/0", {
            "day": day, "seq": 0, "recorded": day, "packages": packages}
    spans += [[advisory_id, exposure["opened_day"], None]
              for advisory_id, exposure in deployment["exposures"].items()]
    for number, span in enumerate(spans, 1):
        yield "span", f"{deployment_id}/{number}", [*span, 0, None]
    kept = {name: value for name, value in deployment.items() if name != "exposures"}
    yield "deployment", deployment_id, kept
