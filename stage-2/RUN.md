# Exposure — stage 1

Python 3.12, standard library only. State is a SQLite journal (WAL, `synchronous=FULL`) in `$DATA_DIR` (default `/data`).

## Build and start

```
docker build -t exposure-s1 stage-1
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s1
```

`GET /health` answers once the journal is replayed. Local tests: `cd stage-1 && python3.12 -m unittest discover tests`.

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
