# Exposure — stage 3

Python 3.12, standard library only. State is a SQLite journal (WAL, `synchronous=FULL`) in `$DATA_DIR` (default `/data`).

## Build and start

```
docker build -t exposure-s3 stage-3
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s3
```

`GET /health` answers once the journal is replayed. Local tests: `cd stage-3 && python3.12 -m unittest discover tests`.

## Design

Every accepted mutation (and every refusal decided after the Idempotency-Key check) is appended to the journal in one SQLite transaction *before* the response is sent. On start the journal is replayed through the same code that served the requests, which rebuilds exposures, plans and idempotency records. `GET /_test/export` is the reset body plus the journal; `POST /_test/import` replays it strictly and refuses (422) anything that does not reproduce its recorded responses. One lock serialises all requests; plans are replayed from their recorded result.

## Decisions (ambiguities)

- Check order: 401, 403, path ids 404, body/header 422, key replay or 409 `idempotency_key_reuse`, `stale_time`, state checks (`unknown_release`, `already_*`, `token_taken`, unknown `team_id` in `/tokens` = 404).
- Refusals decided before the key check (401/403/404 path/422) are not stored; later 409/404 refusals are, and replay identically.
- `GET /exposures`: unknown or foreign `deployment_id` 404 is decided before `limit`/`after` 422; unknown query parameters are ignored.
- Idempotency bodies are compared as canonical JSON, so `1`, `1.0` and `true` differ.
- The ops token cannot be rotated (`role` is feed or scanner). Any token ever held is `token_taken`.
- A deployment's `windows` are returned in the order given. `packages` are sorted by name.
- Reset: ids match the id regex, tokens are non-empty and all distinct; empty team/deployment lists are allowed.
- A plan's upgrades are sorted by (deployment_id, package). A planner bug is a 500 and nothing is stored.
- Highest accepted day rises only on 200/201; a request with an equal day is accepted.

## Stage 2 decisions

- Package identity is (ecosystem, name). Version order and "same version" come from a per-ecosystem sort key (`app/versions.py`); equal keys are the same version, so a second release, a scan or a yank written differently still matches. Text is kept as written (release, ranges, latest scan).
- crane: epoch split at the first `:`, revision after the last `-` (a revision cannot contain `-`); heron/wren/crane limits: at most 64 characters, numbers at most 9 digits.
- Plans: non-plain upgrades of one package to one version share a slot. The baseline planner (`app/planner.py`) follows the spec's starting policy; the service validates every planner result (rule 3 and the slot count).
- `/yanks` and `/freezes` raise the highest day like other writes. A freeze for an unknown or another team's deployment is 404, decided after body validation, key replay and `stale_time`.
- Export format is `exposure-stage2-export/1`. `POST /_test/import` also takes `exposure-stage1-export/1`: those journal entries are marked `legacy`, keep their stored responses verbatim (no `ecosystem` field), and their plans are checked against rules 3 and 4 instead of being planned again. A stage-2 export of such a state keeps the marker.
- `GET /dashboard` serves `app/dashboard.html` (read at start; a stub page if the file is missing).

## Stage 3 decisions

- A release's `requires` are stored with the release (parsed and as published) and always shown; a second release of the same version is `already_released` whatever it requires.
- `via` is derived from the deployment's latest scan and the run releases' `requires`, by iterative reachability (cycle-safe). An edge counts whether or not the requirement holds. It is refreshed on every scan for all open exposures of the deployment.
- History is incremental, not replayed: every exposure keeps its interval (`opened_day`, `closed_day`) with its version and `via` per day; deployments keep their scans and criticality/windows per day. `as_of` is the end of that day: an exposure is shown when `opened_day <= as_of < closed_day`. `as_of` equal to the highest day is answered as without it.
- `as_of` is validated after `limit`, `after` and `ecosystem` (and after the 404 for the deployment); it is allowed for every caller that may read the endpoint.
- Export format `exposure-stage3-export/1` (journal plus `history_floor`); stage-2 and stage-1 documents are still accepted and set `history_floor` to the document's highest day, so `as_of` below it is 422. Imported earlier-stage plans are checked for shape, rule 3 (incl. requirements) and a single-upgrade rule 4, never planned again.
- The service checks every planner result against rule 3 (window, frozen, released and not yanked, newer, one per package, requirements of upgraded packages and on upgraded packages hold) and the slot count; upgrades that close nothing by themselves are allowed (they may be helpers of a set).
- `requires` handed to the planner is `{(package, key): [(package, low, high)]}` for every release, yanked ones included (low inclusive, high exclusive; `None` = unbounded).
- Planner v3 (`app/planner.py`, notes in `PLANNER.md`) was finished by the builder from the reviewer's unfinished draft (the draft is kept outside the repo); it implements the stage-3 starting policy only, with no loss tuning beyond it.
- "Walk" in the starting policy is one full pass over the ranked list; passes repeat while one adds something.
