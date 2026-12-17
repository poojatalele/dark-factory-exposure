"""Request pipeline: authenticate, authorise, resolve ids, validate, deduplicate,
check time, apply, journal, answer. One lock serialises everything."""
import json
import os
import threading
from urllib.parse import parse_qs

from . import routes
from .errors import ApiError, invalid
from .state import State
from .validation import check_fields, idempotency_key_of, is_int, validate_reset

EXPORT_FORMAT = "exposure-stage3-export/1"
EARLIER_EXPORT_FORMATS = ("exposure-stage2-export/1", "exposure-stage1-export/1")
SUCCESS = (200, 201)


def canonical(body):
    """Canonical JSON text; keeps 1, 1.0 and true distinct."""
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def _reject_constant(name):
    raise ValueError(name)


def parse_json_object(raw):
    try:
        body = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise invalid("malformed JSON body")
    if not isinstance(body, dict):
        raise invalid("body must be a JSON object")
    return body


def execute(state, caller, route, path, params, key, body, args, recorded=None):
    """Deduplicate, check time, apply. Returns (status, payload, is_new).
    `recorded` is the journaled payload when replaying."""
    prior = state.idempotency.get((caller, key))
    if prior is not None:
        prior_path, prior_body, status, payload = prior
        if prior_path != path or prior_body != canonical(body):
            raise ApiError(409, "idempotency_key_reuse", "key used with a different request")
        return status, payload, False
    try:
        if args["day"] < state.highest_day:
            raise ApiError(409, "stale_time", "day is lower than the highest accepted day")
        status, payload = route.apply(state, caller, params, args, recorded)
        state.highest_day = max(state.highest_day, args["day"])
    except ApiError as error:
        status, payload = error.status, error.payload()
    state.idempotency[(caller, key)] = (path, canonical(body), status, payload)
    state.revision += 1
    return status, payload, True


def replay(state, entry, strict):
    """Re-run a journal entry. In strict mode any inconsistency raises ValueError.
    A `legacy` entry came from a stage-1 export: its stored response is kept
    verbatim and its plan is verified, never recomputed."""
    legacy = bool(entry.get("legacy"))
    try:
        route, params = routes.match(entry["method"], entry["path"])
        caller = entry["caller"]
        if not route.mutating or not isinstance(entry["key"], str) or (
                strict and not 1 <= len(entry["key"]) <= 200):
            raise ValueError("not a mutation")
        if strict:
            _check_caller(state, route, caller)
            routes.resolve_path_ids(state, caller, params)
        body = entry["body"]
        args = route.validate(body)
        recorded = entry["response"] if entry["status"] in SUCCESS and (legacy or not strict) \
            else None
        status, payload, is_new = execute(state, caller, route, entry["path"], params,
                                          entry["key"], body, args, recorded)
    except (ApiError, KeyError, TypeError) as error:
        raise ValueError("bad journal entry: %r" % (error,))
    if legacy:
        state.idempotency[(caller, entry["key"])] = (entry["path"], canonical(body),
                                                     entry["status"], entry["response"])
        payload = entry["response"]
    if strict and (not is_new or status != entry["status"] or payload != entry["response"]):
        raise ValueError("journal entry does not reproduce")


def _check_caller(state, route, caller):
    role = caller.split(":", 1)[0]
    valid = caller in ("feed", "scanner", "ops") or (
        role == "team" and caller[5:] in state.team_ids)
    if not valid or role not in route.roles:
        raise ValueError("caller not allowed")


def build_state(config, entries, history_floor=0, *, strict):
    state = State(config)
    state.history_floor = history_floor
    state.verify_recorded_plans = strict
    for entry in entries:
        replay(state, entry, strict)
    state.verify_recorded_plans = False
    return state


class RawResponse:
    """A non-JSON response body."""
    def __init__(self, content_type, data):
        self.content_type = content_type
        self.data = data


DASHBOARD_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")
DASHBOARD_STUB = b"<!doctype html><title>Exposure</title><p>Dashboard is not installed.</p>"


def load_dashboard():
    try:
        with open(DASHBOARD_PATH, "rb") as handle:
            return handle.read()
    except OSError:
        return DASHBOARD_STUB


class Service:
    def __init__(self, store):
        self.dashboard = RawResponse("text/html; charset=utf-8", load_dashboard())
        self.store = store
        self.lock = threading.Lock()
        self.state = build_state(*store.load(), strict=False)

    def handle(self, method, path, raw_query, headers, raw_body):
        """Return (status, payload) for one request."""
        try:
            return self._handle(method, path, raw_query, headers, raw_body)
        except ApiError as error:
            return error.status, error.payload()
        except Exception as error:
            return 500, {"error": {"code": "internal_error", "message": repr(error)}}

    def _handle(self, method, path, raw_query, headers, raw_body):
        if path == "/health" and method == "GET":
            return 200, {"status": "ok"}
        if path == "/dashboard" and method == "GET":
            return 200, self.dashboard
        if path.startswith("/_test/"):
            return self._test_endpoint(method, path, raw_body)
        route, params = routes.match(method, path)
        with self.lock:
            state = self.state
            caller = self._authenticate(headers)
            if caller.split(":", 1)[0] not in route.roles:
                raise ApiError(403, "forbidden", "not allowed to make this call")
            routes.resolve_path_ids(state, caller, params)
            if not route.mutating:
                query = {name: values[-1] for name, values in
                         parse_qs(raw_query, keep_blank_values=True).items()}
                return route.read(state, caller, params, query)
            return self._mutate(route, path, params, caller, headers, raw_body)

    def _authenticate(self, headers):
        auth = headers.get("Authorization", "")
        token = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
        caller = self.state.tokens.get(token)
        if caller is None:
            raise ApiError(401, "unauthenticated", "missing or unknown token")
        return caller

    def _mutate(self, route, path, params, caller, headers, raw_body):
        body = parse_json_object(raw_body)
        args = route.validate(body)
        key = idempotency_key_of(headers)
        state = self.state
        try:
            status, payload, is_new = execute(state, caller, route, path, params, key, body, args)
            if is_new:
                self.store.append({"caller": caller, "method": "POST", "path": path, "key": key,
                                   "body": body, "status": status, "response": payload})
        except ApiError:
            raise
        except Exception:
            self.state = build_state(*self.store.load(), strict=False)
            raise
        return status, payload

    # ----- test endpoints -----

    def _test_endpoint(self, method, path, raw_body):
        if (method, path) == ("GET", "/_test/export"):
            with self.lock:
                config, entries, floor = self.store.load()
                return 200, {"format": EXPORT_FORMAT, "config": config, "journal": entries,
                             "highest_day": self.state.highest_day, "history_floor": floor}
        if (method, path) == ("POST", "/_test/reset"):
            config = validate_reset(parse_json_object(raw_body))
            with self.lock:
                self.store.replace(config, [])
                self.state = State(config)
            return 204, None
        if (method, path) == ("POST", "/_test/import"):
            return self._import(parse_json_object(raw_body))
        raise ApiError(404, "not_found", "no such endpoint")

    def _import(self, doc):
        current = doc.get("format") == EXPORT_FORMAT
        check_fields(doc, ("format", "config", "journal", "highest_day"),
                     ("history_floor",) if current else ())
        if (not current and doc["format"] not in EARLIER_EXPORT_FORMATS) \
                or not isinstance(doc["journal"], list):
            raise invalid("not an export of this service")
        config = validate_reset(doc["config"])
        # An export of an earlier stage has no history before its highest day.
        floor = doc.get("history_floor", 0) if current else doc["highest_day"]
        if not is_int(floor) or floor < 0:
            raise invalid("bad history_floor")
        journal = []
        for entry in doc["journal"]:
            check_fields(entry, ("caller", "method", "path", "key", "body", "status", "response"),
                         ("legacy",))
            if (not isinstance(entry["caller"], str) or not isinstance(entry["path"], str)
                    or entry["method"] != "POST" or not is_int(entry["status"])
                    or not isinstance(entry["body"], dict)
                    or not isinstance(entry.get("legacy", True), bool)):
                raise invalid("malformed journal entry")
            if not current:
                entry = dict(entry, legacy=True)
            journal.append(entry)
        try:
            state = build_state(config, journal, floor, strict=True)
        except (ValueError, RecursionError) as error:
            raise invalid(str(error))
        if not is_int(doc["highest_day"]) or state.highest_day != doc["highest_day"] \
                or floor > state.highest_day:
            raise invalid("highest_day does not match the journal")
        with self.lock:
            self.store.replace(config, journal, floor)
            self.state = state
        return 204, None
