# Stage 1 requirement ledger (definition of done)

Tags: MUST / SHOULD / MEASURE. Choices resolving ambiguity are marked (choice).

## Delivery and limits
1. MUST Folder `stage-1/` is self-contained: `Dockerfile`, `RUN.md` (build+start command, no manual setup), source. Image is started with `-e PORT=<port>` plus a port mapping; only HTTP is exercised.
2. MUST `GET /health` -> 200 once ready, within 60 s of start. No auth.
3. MUST No outbound network at run time (all deps fetched at `docker build`). Fits 2 vCPU / 3 GiB.
4. MUST Per-request timeout 1 s (10 s for `/_test/reset` and `/_test/import`) at max volume: 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages/deployment, 180 days; up to 50 requests in flight.
5. MUST State (disk) survives container restart, including SIGKILL without shutdown: every response already sent stays true afterwards (commit durably before responding).
6. MUST Concurrent requests: no lost or duplicated effects; writes behave as if serialized; reads see committed state only.

## Days, versions, names
7. MUST Every state-changing request carries integer `day` >= 0 (bool/float/string/negative -> 422). Day is taken from the request, never the clock.
8. MUST `day` < highest accepted day -> `409 stale_time`, nothing changes. Equal day is fine.
9. MUST Highest accepted day rises only with a 200/201 response (never from refusals).
10. MUST Day `d` is in a deployment's windows iff `d mod 7` in `windows`.
11. MUST Version = `MAJOR.MINOR.PATCH`, three non-negative ints, each <= 9 digits, no leading zero (`0` ok), nothing else; any other text where a version is expected -> 422.
12. MUST Versions compare numerically per component (`1.10.0` newer than `1.9.0`).
13. MUST Range = `{"introduced": version|null, "fixed": version|null}` (both keys required, nothing else); `v` inside iff (introduced null or v >= introduced) and (fixed null or v < fixed); both versions -> introduced < fixed else 422.
14. MUST Package name `^[a-z0-9][a-z0-9-]{0,63}$`; ids (`team_id`, `deployment_id`, `advisory_id`) `^[A-Za-z0-9_.:-]{1,64}$`; wherever they give an order they compare as plain strings char by char. Invalid -> 422.

## Runtime contract and check order
15. MUST Errors: `{"error": {"code": "<code>", "message": "<text>"}}` with the specified status; codes: unauthenticated, forbidden, not_found, validation_failed, stale_time, token_taken, already_released, already_exists, already_exploited, unknown_release, already_planned, idempotency_key_reuse.
16. MUST Malformed JSON, non-object body, missing field, wrong type, out-of-range value, and any unknown field in the body or nested object (scan package entries, ranges, reset teams/deployments) -> 422 validation_failed.
17. MUST Unknown id in a path -> 404 not_found.
18. MUST Check order, first failure wins: token (401) -> what caller may do (403) -> path ids (404) -> body (422, includes Idempotency-Key header validity) -> repeated key (replay or 409 idempotency_key_reuse) -> stale_time (409) -> state (409 etc.). (choice: GET /exposures `deployment_id` unknown -> 404 is decided before `limit`/`after` 422.)
19. MUST `POST /_test/reset` (no auth) replaces ALL state (incl. releases, advisories, scans, plans, changes, token history, idempotency records) -> 204; highest accepted day = 0. Invalid body -> 422 and changes nothing. Body has exactly `teams`, `deployments`, `feed_token`, `scanner_token`, `ops_token`; team = exactly `team_id`,`token`; deployment = exactly `deployment_id`,`team_id`,`criticality`(int 1..5),`windows`(non-empty list of distinct ints 0..6); ids/tokens non-empty strings, unique (all tokens distinct across teams/feed/scanner/ops); every deployment `team_id` is a listed team. (choice: empty teams/deployments lists allowed.)
20. MUST `/health` and `/_test/*` need no token.

## Callers and permissions
21. MUST Missing, malformed or unknown `Authorization: Bearer <token>` -> 401 unauthenticated (all endpoints except /health and /_test/*).
22. MUST Permissions: feed = POST /releases, POST /advisories, POST /advisories/{id}/exploited. scanner = POST /deployments/{id}/scans. team = GET /deployments/{id} (own), GET /exposures (own). ops = POST /plans, POST /deployments/{id}/changes, POST /tokens, GET /deployments/{id}, GET /exposures, GET /advisories/{id}, GET /summary. Known token doing anything else -> 403 forbidden.
23. MUST Another team's deployment is 404 (not 403) to a team (GET deployment, GET /exposures?deployment_id=).
24. MUST `POST /tokens` (ops) body `{"team_id"|"role", "token", "day"}`: exactly one of `team_id` or `role` (role is `feed` or `scanner`; anything else 422). Unknown team -> 404. A token any caller holds or has ever held (reset tokens, earlier new tokens, ops token) -> 409 token_taken. Success 200 `{"token": {"team_id": "t1", "day": 12}}` (for role: `{"token": {"role": "feed", "day": 12}}`); token value never echoed. Old token becomes unknown (401) at once; new token acts as that caller. (choice: ops token cannot be rotated.)

## Releases
25. MUST `POST /releases` (feed) `{package, version, day}` -> 201 `{"release": {package, version, day}}`. Same package+version again -> 409 already_released. A package exists once it has a release.

## Advisories
26. MUST `POST /advisories` (feed) `{advisory_id, package, ranges (1..10), severity (int 0..100), likelihood (int 0..1000), day}` -> 201 `{"advisory": {advisory_id, package, ranges, severity, likelihood, published_day: day, exploited_day: null}}`. Package need not have a release. Known id -> 409 already_exists. Ranges 0 or >10 -> 422.
27. MUST `POST /advisories/{id}/exploited` (feed) `{day}` -> 200 `{"advisory": {..., "exploited_day": day}}`. Already flagged -> 409 already_exploited. Unknown id -> 404.
28. MUST `GET /advisories/{id}` (ops) -> 200 `{"advisory": {...}}`; unknown 404.

## Deployments and scans
29. MUST `POST /deployments/{id}/scans` (scanner) `{day, packages:[{package, version}]}` -> 200 `{"deployment": {...}}`. List replaces everything the deployment runs (empty list = runs nothing). Duplicate package in list -> 422. Package+version not released -> 409 unknown_release (state check, after stale_time). Sets `last_scan_day` = day. Nothing but a scan changes what a deployment runs.
30. MUST `GET /deployments/{id}` (team own, ops) -> `{"deployment": {deployment_id, team_id, criticality, windows, packages (sorted by package name), last_scan_day (null before first scan)}}`; `windows` and `criticality` reflect latest change.
31. MUST `POST /deployments/{id}/changes` (ops) `{day, criticality?, windows?}`, at least one of criticality/windows (else 422), each validated as in reset. 200 `{"deployment": {...}}`. New values apply from the change's day: record, weights (§11) and later plans. Does not move fix_by of open exposures. No unknown fields.

## Exposures
32. MUST Exposure = (deployment, advisory) while deployment runs advisory's package at a version inside some range. Opens on the day that starts to hold (scan day, or advisory publication day = request day); closes the day it stops holding (scan, never earlier). Close-and-hold-again = new exposure (new opened_day/fix_by).
33. MUST Staying exposed across a scan (package version changes but still in range) keeps the same exposure: same opened_day and fix_by; `version` shows the version now run.
34. MUST Fields: `{deployment_id, advisory_id, package, version, opened_day, fix_by, exploited, overdue}`. fix_by = opened_day + 7 (severity>=90), +30 (70..89), +90 (40..69), +180 (<40). fix_by never changes after open (not for exploited, not for criticality/window changes).
35. MUST `exploited` true once advisory has exploited_day. `overdue` true iff highest accepted day > fix_by (evaluated at read time).
36. MUST `GET /exposures` -> `{"exposures": [...], "has_more": bool}`: open exposures sorted by deployment_id, then advisory_id (plain string order). Team sees only own deployments' exposures; ops sees all; feed/scanner 403.
37. MUST Query params: `deployment_id` (unknown, or another team's for a team -> 404), `limit` 1..500 default 100 (else 422), `after` = `<deployment_id>/<advisory_id>` -> continues strictly after that key (the key need not exist); not two valid ids joined by one `/` -> 422. has_more true iff more exist beyond the page. Paging through all pages yields every exposure once.

## Plans
38. MUST `POST /plans` (ops) `{day, slots (int 0..1000)}` -> 201 `{"plan": {day, slots, upgrades: [{deployment_id, package, version}]}}`. One plan per day: second distinct request for a day that has a plan -> 409 already_planned (same key+body replays the original 201).
39. MUST (rule 3) Upgrades only for deployments whose windows include the plan day (using criticality/windows as of the plan), only packages the deployment runs, only to a released version newer than the one it runs; at most `slots` upgrades; at most one per (deployment, package).
40. MUST (rule 4) Fewer than `slots` upgrades only when no further allowed upgrade would close an open exposure. An upgrade closes an exposure when the advisory's ranges do not contain the upgrade's version. Plan changes nothing a deployment runs (only scans do); plan raises highest accepted day to its day.
41. MEASURE Plan quality: quarter loss (sum over days of weights of exposures holding after the day's plan is carried out) not worse than the §14 starting policy, ideally lower. §14 policy: rank eligible open exposures by weight on that day desc, tie lower deployment_id then lower advisory_id; for each, if no upgrade yet for that deployment+package, add the OLDEST released version newer than the one run that is outside every range of that advisory; stop at slots or end of list.

## Risk and summary
42. MUST weight on day d = criticality(on d) x severity x (10 if exploited_day <= d else 1) x (5 if d > fix_by else 1). Exact integers.
43. MUST `GET /summary` (ops) -> `{"day": highest accepted day, "open_exposures", "overdue", "exploited_open", "risk"}` as of that day; risk = sum of weights of open exposures on that day; exploited_open counts open exposures with `exploited` true; overdue counts overdue ones.

## Retries
44. MUST `POST /releases|/advisories|/advisories/{id}/exploited|/deployments/{id}/scans|/deployments/{id}/changes|/tokens|/plans` require `Idempotency-Key` header, 1..200 chars (missing/empty/too long -> 422; (choice) printable ASCII only). Other endpoints do not need it.
45. MUST Same key + same path + same body again -> exact first response (status and body, including a first refusal decided after the key check, e.g. 409 stale_time/already_released/unknown_release/already_planned); nothing applied twice. Refusals decided before the key check (401, 403, 404, 422) are not stored. (choice)
46. MUST Same key with different body, or different path -> 409 idempotency_key_reuse. Body equality is on parsed JSON (key order/whitespace irrelevant).
47. MUST Keys are scoped to the caller (team_id / feed / scanner / ops), not the token: a caller keeps its keys after getting a new token; keys of different callers are independent.
48. MUST A repeat is recognised before stale_time, so a retry of an earlier request still returns its response, even when its day is now stale. Recognised after restart (keys persisted atomically with the effect).

## State transfer
49. MUST `GET /_test/export` (no auth) -> JSON document with teams/deployments/tokens (incl. token history), releases, advisories, scans, changes, new tokens, exposures, plans, highest accepted day, idempotency records (completed responses). `POST /_test/import` of that document -> 204 and the service behaves exactly as the exporting one would (answers, replays, ordering). Document the service did not produce / invalid -> 422 and changes nothing. Import within 10 s at max volume.

## Overall
50. MUST Behaviour holds for combinations: scan + advisory publication order, repeated advisories on same package, exploited flag before/after exposure opens, advisory with multiple ranges, empty scans closing exposures, zero-slot plans.
51. SHOULD Code readable: small modules, no dead code. Commits small, traced to ledger rows.
52. MEASURE Supplied harness (isolated mode, stage 1) passes.
