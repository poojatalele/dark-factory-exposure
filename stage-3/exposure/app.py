"""Routing and the order in which a request is checked (specification §4).

token, permission, path ids, body, repeated key, stale_time, state.
One lock serialises all access to the state, so each request sees and leaves a
consistent fleet, and a change is on disk before its response is returned.
"""
import hashlib
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from . import commands, validation
from .errors import ApiError, conflict, invalid, not_found
from .jsonutil import canonical, parse
from .state import State
from .transfer import export_document, import_document

_DASHBOARD = Path(__file__).parent / "static" / "dashboard.html"
_JSON = "application/json"
_HTML = "text/html; charset=utf-8"


@dataclass
class Request:
    method: str
    target: str
    headers: dict  # lower-case names
    body: bytes


@dataclass(frozen=True)
class Route:
    method: str
    path: tuple           # None marks an id
    callers: tuple        # "team" stands for any team
    action: object
    ids: str = None       # what the action is given: the path id's table, or "caller"
    shape: object = None  # body validator of a state-changing request


class App:
    def __init__(self, storage):
        self._storage = storage
        self._lock = threading.Lock()
        self._state = State(storage.records())
        self._plans_in_flight = 0
        # True from the moment two plan requests overlap until none is in flight.
        self._plan_burst = False
        self._count_lock = threading.Lock()
        feed, scanner, ops = ("feed",), ("scanner",), ("ops",)
        readers = ("team", "ops")
        self._routes = [
            Route("POST", ("releases",), feed, commands.release, shape=validation.release),
            Route("POST", ("advisories",), feed, commands.publish, shape=validation.advisory),
            Route("POST", ("advisories", None, "exploited"), feed, commands.exploited,
                  ids="advisory", shape=validation.exploited),
            Route("GET", ("advisories", None), ops, self._advisory, ids="advisory"),
            Route("POST", ("yanks",), feed, commands.yank, shape=validation.yank),
            Route("POST", ("freezes",), readers, commands.freeze, ids="caller",
                  shape=validation.freeze),
            Route("POST", ("deployments", None, "scans"), scanner, commands.scan,
                  ids="deployment", shape=validation.scan),
            Route("POST", ("deployments", None, "changes"), ops, commands.change,
                  ids="deployment", shape=validation.change),
            Route("GET", ("deployments", None), readers, self._deployment, ids="deployment"),
            Route("GET", ("exposures",), readers, self._exposures),
            Route("GET", ("summary",), ops, self._summary),
            Route("POST", ("tokens",), ops, commands.give_token, shape=validation.new_token),
            Route("POST", ("plans",), ops, commands.make_plan, shape=validation.plan),
        ]

    def handle(self, request: Request):
        """Answer a request with (status, content type, body bytes)."""
        try:
            status, body = self._dispatch(request)
        except ApiError as error:
            status, body = error.status, error.body()
        if body is None:
            return status, _JSON, b""
        if isinstance(body, str):
            return status, _HTML, body.encode("utf-8")
        return status, _JSON, body if isinstance(body, bytes) else canonical(body).encode("ascii")

    def _dispatch(self, request: Request):
        url = urlsplit(request.target)
        segments = tuple(unquote(part) for part in url.path.split("/")[1:])
        method = request.method
        if (method, segments) == ("GET", ("health",)):
            return 200, {"status": "ok"}
        if (method, segments) == ("GET", ("dashboard",)):
            return 200, _DASHBOARD.read_text(encoding="utf-8")
        if (method, segments) == ("GET", ("_test", "export")):
            with self._lock:
                return 200, export_document(self._storage.records())
        if (method, segments) == ("POST", ("_test", "reset")):
            return self._reset(request)
        if (method, segments) == ("POST", ("_test", "import")):
            return self._import(request)
        route = self._route(method, segments)
        if route.action is commands.make_plan:
            with self._counted_plan():
                return self._serve(route, request, url, segments)
        return self._serve(route, request, url, segments)

    @contextmanager
    def _counted_plan(self):
        with self._count_lock:
            self._plans_in_flight += 1
            self._plan_burst = self._plan_burst or self._plans_in_flight > 1
        try:
            yield
        finally:
            with self._count_lock:
                self._plans_in_flight -= 1
                self._plan_burst = self._plan_burst and self._plans_in_flight > 0

    def _serve(self, route: Route, request: Request, url, segments: tuple):
        with self._lock:
            caller = self._authenticate(request)
            kind = "team" if caller.startswith("team:") else caller
            if kind not in route.callers:
                raise ApiError(403, "forbidden")
            item = self._path_id(route, segments, caller)
            if route.shape:
                return self._change(route, request, url.path, caller, item)
            query = parse_qs(url.query, keep_blank_values=True)
            return route.action(caller, item, query)

    def _route(self, method: str, segments: tuple) -> Route:
        for route in self._routes:
            if (route.method == method and len(route.path) == len(segments)
                    and all(want in (None, got) for want, got in zip(route.path, segments))):
                return route
        raise not_found("no such endpoint")

    def _authenticate(self, request: Request) -> str:
        scheme, _, secret = request.headers.get("authorization", "").partition(" ")
        caller = None
        if scheme.lower() == "bearer":
            caller = self._state.caller_of(secret) or self._state.caller_of(secret.strip())
        if caller is None:
            raise ApiError(401, "unauthenticated")
        return caller

    def _path_id(self, route: Route, segments: tuple, caller: str):
        if route.ids is None:
            return None
        if route.ids == "caller":
            return caller
        item = segments[1]
        if route.ids == "advisory":
            if item not in self._state.advisories:
                raise not_found("unknown advisory")
        else:
            self._visible_deployment(item, caller)
        return item

    def _visible_deployment(self, deployment_id: str, caller: str) -> None:
        deployment = self._state.deployments.get(deployment_id)
        other_team = (caller.startswith("team:") and deployment is not None
                      and "team:" + deployment["team_id"] != caller)
        if deployment is None or other_team:
            raise not_found("unknown deployment")

    # State-changing requests

    def _change(self, route: Route, request: Request, path: str, caller: str, item):
        parsed = parse(request.body)
        body = route.shape(parsed)
        key = request.headers.get("idempotency-key", "")
        if not 1 <= len(key) <= 200:
            raise invalid("Idempotency-Key of 1 to 200 characters is required")
        record_key = canonical([caller, key])
        fingerprint = hashlib.sha256(canonical([unquote(path), parsed]).encode()).hexdigest()
        stored = self._storage.get("response", record_key)
        if stored is not None:
            return self._replay(stored, fingerprint)
        try:
            if body["day"] < self._state.highest_day:
                raise conflict("stale_time")
            action = route.action
            if action is commands.make_plan and self._plan_burst:
                action = commands.make_burst_plan
            status, response = action(self._state, body, item)
            self._state.accept_day(body["day"])
        except ApiError as error:
            status, response = error.status, error.body()
        record = canonical({"request": fingerprint, "status": status, "response": response})
        try:
            self._storage.write(self._state.pending() + [("response", record_key, record)])
        except BaseException:
            self._state = State(self._storage.records())  # forget what was not saved
            raise
        return status, response

    @staticmethod
    def _replay(stored: str, fingerprint: str):
        record = parse(stored.encode("ascii"))
        if record["request"] != fingerprint:
            raise conflict("idempotency_key_reuse")
        return record["status"], record["response"]

    # Reads

    def _advisory(self, _caller, advisory_id, _query):
        return 200, {"advisory": self._state.advisories[advisory_id]}

    def _deployment(self, _caller, deployment_id, query):
        return 200, {"deployment": self._state.deployment_view(deployment_id, self._as_of(query))}

    def _summary(self, _caller, _item, query):
        return 200, self._state.summary(self._as_of(query))

    def _as_of(self, query):
        """The earlier day asked for, or None."""
        if "as_of" not in query:
            return None
        text = query["as_of"][0]
        refusal = invalid("as_of is a day from the first recorded one to the highest accepted")
        if not (text.isascii() and text.isdigit()):
            raise refusal
        try:
            day = int(text)
        except ValueError:  # more digits than Python converts
            raise refusal from None
        if not self._state.floor <= day <= self._state.highest_day:
            raise refusal
        return day

    def _exposures(self, caller, _item, query):
        deployment_id = query.get("deployment_id", [None])[0]
        if deployment_id is not None:
            self._visible_deployment(deployment_id, caller)
        limit = 100
        if "limit" in query:
            text = query["limit"][0]
            if not (text.isascii() and text.isdigit() and len(text) <= 9):
                raise invalid("limit is an integer from 1 to 500")
            limit = validation.integer(int(text), 1, 500)
        ecosystem = query.get("ecosystem", [None])[0]
        if ecosystem is not None:
            validation.ecosystem(ecosystem)
        after = None
        if "after" in query:
            after = tuple(query["after"][0].split("/"))
            if len(after) != 2 or not all(map(validation.is_id, after)):
                raise invalid("after is <deployment_id>/<advisory_id>")
        team_id = caller[len("team:"):] if caller.startswith("team:") else None
        found, more = self._state.exposures(team_id, deployment_id, ecosystem, after, limit,
                                            self._as_of(query))
        return 200, {"exposures": found, "has_more": more}

    # Test endpoints

    def _reset(self, request: Request):
        seed = validation.reset(parse(request.body))
        state = State()
        state.teams = seed["teams"]
        state.deployments.update(seed["deployments"])
        state.tokens = {secret: {"caller": caller, "current": True}
                        for secret, caller in seed["tokens"].items()}
        state.deployment_ids = sorted(state.deployments)
        state.adopt()
        return self._replace(list(state.records()))

    def _import(self, request: Request):
        records, from_earlier_stage = import_document(parse(request.body))
        if from_earlier_stage:
            records += State(records).adopt()
        return self._replace(records)

    def _replace(self, records: list):
        with self._lock:
            state = State(records)
            self._storage.write(records, replace_all=True)
            self._state = state
        return 204, None
