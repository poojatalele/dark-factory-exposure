"""Route table: which caller roles may call what, and which handler runs."""
import re
from dataclasses import dataclass
from typing import Callable, Optional

from . import handlers as h
from .errors import ApiError

ID = r"([^/]+)"


@dataclass(frozen=True)
class Route:
    method: str
    pattern: re.Pattern
    roles: frozenset
    names: tuple = ()
    validate: Optional[Callable] = None   # mutating routes only
    apply: Optional[Callable] = None      # mutating routes only
    read: Optional[Callable] = None       # read routes only

    @property
    def mutating(self):
        return self.apply is not None


def _route(method, path, roles, names=(), **kwargs):
    return Route(method, re.compile(path), frozenset(roles), names, **kwargs)


ROUTES = [
    _route("POST", r"/tokens", ("ops",), validate=h.validate_token, apply=h.apply_token),
    _route("POST", r"/releases", ("feed",), validate=h.validate_release, apply=h.apply_release),
    _route("POST", r"/yanks", ("feed",), validate=h.validate_yank, apply=h.apply_yank),
    _route("POST", r"/freezes", ("team", "ops"), validate=h.validate_freeze,
           apply=h.apply_freeze),
    _route("POST", r"/advisories", ("feed",), validate=h.validate_advisory,
           apply=h.apply_advisory),
    _route("POST", r"/advisories/%s/exploited" % ID, ("feed",), ("advisory_id",),
           validate=h.validate_exploited, apply=h.apply_exploited),
    _route("GET", r"/advisories/%s" % ID, ("ops",), ("advisory_id",), read=h.read_advisory),
    _route("POST", r"/deployments/%s/scans" % ID, ("scanner",), ("deployment_id",),
           validate=h.validate_scan, apply=h.apply_scan),
    _route("POST", r"/deployments/%s/changes" % ID, ("ops",), ("deployment_id",),
           validate=h.validate_change, apply=h.apply_change),
    _route("GET", r"/deployments/%s" % ID, ("team", "ops"), ("deployment_id",),
           read=h.read_deployment),
    _route("GET", r"/exposures", ("team", "ops"), read=h.read_exposures),
    _route("GET", r"/summary", ("ops",), read=h.read_summary),
    _route("POST", r"/plans", ("ops",), validate=h.validate_plan, apply=h.apply_plan),
]


def match(method, path):
    """Return (route, path params) or raise 404."""
    for route in ROUTES:
        found = route.pattern.fullmatch(path)
        if found and route.method == method:
            return route, dict(zip(route.names, found.groups()))
    raise ApiError(404, "not_found", "no such endpoint")


def resolve_path_ids(state, caller, params):
    """404 for ids that do not exist, or belong to another team."""
    if "advisory_id" in params and params["advisory_id"] not in state.advisories:
        raise ApiError(404, "not_found", "unknown advisory")
    if "deployment_id" in params:
        dep = state.deployments.get(params["deployment_id"])
        if dep is None or (caller.startswith("team:") and caller != "team:" + dep["team_id"]):
            raise ApiError(404, "not_found", "unknown deployment")
