# Stage 1 requirement ledger (spec: stage-1.md)

Tags: MUST, SHOULD, MEASURE. Status is filled in at stage close.

## Rules, runtime, limits (§1, §2)
1 MUST What a deployment runs is its latest scan; nothing else changes it (plans do not).
2 MUST Exposed exactly while the deployment runs the advisory's package inside one of its ranges.
3 MUST Plan upgrades only deployments whose windows include the day, only packages they run, only to a released version newer than running.
4 MUST Plan has at most `slots` upgrades and at most one per deployment and package.
5 MUST Plan has fewer than `slots` only when no further upgrade allowed by row 3 would close an open exposure.
6 MUST fix_by is set when the exposure opens and never changes.
7 MUST Days are integers; arithmetic is exact.
8 MUST Dockerfile + RUN.md command builds and starts with no manual setup; listens on PORT.
9 MUST No outbound network at run time; healthy within 60 s; fits 2 vCPU / 3 GiB.
10 MEASURE Every request < 1 s (reset, import < 10 s) with 50 in flight at max volume: 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages per deployment, 180 days. Target <= 0.7 s (0.3 s for a plan).
11 MUST State survives a restart, including a kill: every response sent stays true.
12 MUST Concurrent requests and retries: no lost or duplicated effects.

## Days, versions, names (§3)
13 MUST Every state-changing request carries integer day >= 0.
14 MUST day lower than highest accepted day: 409 stale_time, nothing changes.
15 MUST Highest accepted day rises only with a 200 or 201.
16 MUST Day d is in the windows when d mod 7 is one of them.
17 MUST Version = three non-negative ints of <= 9 digits, no leading zero, nothing else; numeric compare; other text 422.
18 MUST Range: introduced null or v >= it; fixed null or v < it; when both given introduced < fixed (else 422).
19 MUST Package names ^[a-z0-9][a-z0-9-]{0,63}$; ids ^[A-Za-z0-9_.:-]{1,64}$; order is character-by-character string order.

## Runtime contract (§4)
20 MUST GET /health 200 once ready.
21 MUST Errors are {"error":{"code","message"}} with the stated status.
22 MUST Malformed body, missing field, wrong type, out of range: 422 validation_failed. Unnamed field in body or any nested object: 422.
23 MUST Unknown id in a path: 404 not_found.
24 MUST Check order: token, permission, path ids, body, repeated key, stale_time, needed state; first failure wins.
25 MUST POST /_test/reset replaces all state, 204; invalid body 422 and changes nothing; afterwards highest day 0, no releases, advisories, scans, plans.
26 MUST Reset validation: ids and tokens unique non-empty strings; criticality int 1..5; windows non-empty distinct ints 0..6; each deployment's team listed.

## Callers and tokens (§5)
27 MUST All but /health and /_test/*: Bearer token; missing or unknown 401 unauthenticated.
28 MUST Known but not allowed: 403 forbidden.
29 MUST feed: releases, advisories, exploited flag. scanner: scans. team: read own deployments and exposures. ops: plans, changes, tokens, read every deployment, exposure, advisory, and summary. Nothing else.
30 MUST Another team's deployment is 404 not_found to a team.
31 MUST POST /tokens (ops): body has token, day, and exactly one of `role` ("feed"|"scanner") or `team_id`; else 422.
32 MUST 200 {"token":{"team_id"|"role":..,"day":..}}; the token is not repeated.
33 MUST Unknown team: 404 not_found.
34 MUST A token any caller holds or has ever held: 409 token_taken.
35 MUST The old token becomes unknown; the new one acts as that caller.

## Releases, advisories (§6, §7)
36 MUST POST /releases: 201 {"release":{package,version,day}}.
37 MUST Package exists once released; same package+version again: 409 already_released.
38 MUST POST /advisories: ranges 1..10, severity int 0..100, likelihood int 0..1000; package needs no release.
39 MUST Known advisory_id: 409 already_exists.
40 MUST 201 {"advisory":{advisory_id,package,ranges,severity,likelihood,published_day,exploited_day:null}}.
41 MUST POST /advisories/{id}/exploited: 200 with exploited_day; flagged twice 409 already_exploited.
42 MUST GET /advisories/{id} (ops): {"advisory":{...}}.

## Deployments, scans, changes (§8)
43 MUST Scan replaces the whole package list (empty = runs nothing): 200 {"deployment":{...}}.
44 MUST Package listed twice: 422.
45 MUST Unreleased package+version: 409 unknown_release.
46 MUST GET /deployments/{id} (own team, ops): deployment_id, team_id, criticality, windows, packages in package order, last_scan_day (null before first scan).
47 MUST POST changes (ops): day plus at least one of criticality, windows; 200 deployment; record, weights and later plans use new values; open fix_by unchanged.

## Exposures (§9)
48 MUST Opens the day rule 2 starts (scan or publication), closes when it stops; holding again is a new exposure; staying inside (even at another version) keeps it.
49 MUST Fields: deployment_id, advisory_id, package, version (running), opened_day, fix_by, exploited, overdue.
50 MUST fix_by = opened_day + 7 (severity >= 90), 30 (70..89), 90 (40..69), 180 (< 40).
51 MUST exploited true once advisory has exploited_day.
52 MUST overdue iff highest accepted day > fix_by.
53 MUST GET /exposures: {"exposures","has_more"}, open ones in deployment_id then advisory_id order.
54 MUST Team sees only its own; ops all.
55 MUST deployment_id, limit (1..500, default 100), after=<deployment_id>/<advisory_id> (continues with what sorts after).
56 MUST deployment_id unknown or another team's: 404.
57 MUST limit out of range or after not two ids joined by "/": 422.

## Plans, risk (§10, §11)
58 MUST POST /plans (ops): slots int 0..1000; 201 {"plan":{day,slots,upgrades:[{deployment_id,package,version}]}}.
59 MUST Second plan for a day: 409 already_planned.
60 MUST A plan changes nothing a deployment runs.
61 MEASURE Quarter loss lower than the starting policy (§14) on several seeds; report loss, start_loss, score.
62 MUST Weight = criticality x severity x (10 if exploited_day <= d) x (5 if d > fix_by), criticality as on day d.
63 MUST GET /summary (ops): day (highest accepted), open_exposures, overdue, exploited_open, risk.

## Retries, transfer (§12, §13)
64 MUST The seven listed POSTs require Idempotency-Key of 1..200 chars, else 422.
65 MUST Keys are per caller, not per token; kept across a new token.
66 MUST Same key + body: first status and body again, nothing changes, refusals included.
67 MUST Same key, different body or path: 409 idempotency_key_reuse.
68 MUST A repeat is recognised before stale_time.
69 MUST A repeat is recognised after a restart.
70 MUST GET /_test/export holds teams, deployments, tokens, releases, advisories, scans, changes, new tokens, exposures, plans, highest day, completed responses.
71 MUST POST /_test/import: 204; afterwards behaves as the exporter would.
72 MUST Import of a document the service did not produce: 422, changes nothing.

## Quality
73 SHOULD Small readable modules, no dead code.

## Recorded readings of open points
- A key is recorded once a request has passed token, permission, path and body checks; the response of the stale_time/state steps (success or refusal) is stored. Earlier refusals are not stored.
- A missing/invalid Idempotency-Key is judged at the body step.
- "Same body" means equal parsed JSON.
- POST /tokens with an unknown team: a state check (after key and stale_time), before token_taken.
- Unknown route or method: 404 not_found. Unknown query parameters are ignored.

## Close (stage-1/ final at 7101238024344711480ea8677bc2b32cea0fe6d4)
- All MUST rows 1-72: pass. Verifier ACCEPT (acceptance/ cases, kill under load, max-volume latency, isolated run checks/r2-s1-4: 8/8, claimed stage 1). Reviewer ACCEPT (static review, all rows).
- Row 10: 50 plan requests at once answer in 0.09-0.43 s (reviewer's figures).
- Row 61: loss about 54% below the starting policy (seeds 1-8), 62% below at max volume.
- Follow-up (SHOULD, row 73): exposure/burst.py is a second, simpler planner used when plan requests overlap; kept for latency margin.
