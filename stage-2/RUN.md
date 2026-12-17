# Exposure — stage 2

Python 3.12, standard library only. State is a SQLite journal (WAL, `synchronous=FULL`) in `$DATA_DIR` (default `/data`).

## Build and start

```
docker build -t exposure-s2 stage-2
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s2
```

`GET /health` answers once the journal is replayed. Local tests: `cd stage-2 && python3.12 -m unittest discover tests`.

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
