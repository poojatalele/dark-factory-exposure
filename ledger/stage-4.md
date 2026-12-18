# Stage 4 ledger (rows 301+). Stages 1-3 rows continue to apply (stage-4 text overrides where it restates).

Base: stage-4/ is a copy of accepted stage-3 revision 1194cfb (repo commit 0bc52f1). (choice) = lead's reading.

## Model (read first)
- Accepted request = answered 200/201. Acceptance order = sequence number `seq` (persisted). Requests are ordered by (day, seq). Only SCANS may arrive with a day lower than the highest accepted day (up to 14 lower); every other state-changing request keeps §3 (day >= highest).
- Moments: evaluation is at moment granularity (day, seq), not end-of-day. An exposure runs from the moment rule 2 starts to hold until the moment it stops; close + hold again (even the same day) = a NEW exposure; `opened_day` = day of its first moment. Exposures are always derived from the ordered events, so a late scan re-derives the affected deployment's timeline.
- A deployment runs, at a moment, what its last scan up to that moment (in (day,seq) order) reported. An advisory has, at a moment, the ranges/severity of its last amendment up to that moment, else those published; it covers nothing before publication or after withdrawal.
- Flags are attribute-level: `exploited_day` = `since` (or the flag's day) as known from the accepted prefix; NOT cut by day.
- Read day D = highest accepted day (no as_of) or `as_of`. `known`: the state is computed from the PREFIX of the acceptance log made of requests accepted before the first accepted request with day > known (all requests if none), then evaluated at the end of day D. Without `known` the prefix is everything.

## Amendments / withdrawals / flags
301 MUST `POST /advisories/{id}/amendments` (feed only) `{day, ranges?, severity?}` + Idempotency-Key: at least one of ranges/severity else 422; each validated as §7 (ranges 1..10, ecosystem order, introduced<fixed; severity int 0..100); unknown id 404 (path); 200 `{"advisory": {...}}`. From the amendment day on the advisory has the new values (exposures close/open at that moment: newly opened ones have opened_day = amendment day; ones that keep holding keep opened_day).
302 MUST `POST /advisories/{id}/withdrawal` (feed only) `{day}` + key: 200 `{"advisory": {...}}`; from then on the advisory exposes nothing (its open exposures close at the withdrawal day). Amending, withdrawing or flagging a withdrawn advisory -> 409 `withdrawn` (state check; (choice) order of state checks for a flag: withdrawn, then already_exploited, then before_publication).
303 MUST Advisory record (publish 201, GET, amendment/withdrawal/flag responses) shows current `ranges` and `severity`, and ALWAYS `amended_day` (day of last amendment or null) and `withdrawn_day` (or null); other fields as before (`published_day`, `exploited_day`, ecosystem...). Old replayed responses stay exactly as they were.
304 MUST Flag `POST /advisories/{id}/exploited` accepts optional `since`: int 0..flag's `day` (else 422; bool/float/string rejected); `since` < advisory's `published_day` -> 409 `before_publication`; `exploited_day` becomes `since` (else the flag's day); response `{"advisory": {... "exploited_day": since}}`. Weights, `exploited` flags and `as_of` readings use that exploited_day (exploited if exploited_day <= read day).

## Exposures over time
305 MUST Rule 5 restated: `fix_by` = `opened_day` + (7 | 30 | 90 | 180 by the advisory's severity ON THE READ DAY), read day = highest accepted day or `as_of`; so an amendment of severity moves fix_by for reads on/after the amendment day (reads before it show the old severity). `overdue` = read day > fix_by; unaffected by deployment changes.
306 MUST Exposures derived from the ordered events per 'Model': an amendment of ranges closing coverage closes the exposure; a withdrawal closes all of its exposures; a re-covering amendment opens NEW exposures; `version` = version run at that moment (as the then-latest scan wrote it).
307 MUST Open exposures (GET /exposures, /summary) = those holding now (end of the highest accepted day); GET with `as_of` shows each day as known now (including what late scans received afterwards say about it); fields `version`, `via`, `exploited`, `overdue`, `fix_by`, `accepted_until` all as at that read day.

## Late scans
308 MUST A scan's `day` may be up to 14 below the highest accepted day; lower -> 409 stale_time (decided at the stale_time step, after key replay). Every other request keeps §3 (409 stale_time if below highest). Highest accepted day rises only on 200/201 and never falls (a late scan does not raise it).
309 MUST A scan with a lower day than another scan of the same deployment changes what that deployment runs only until the later scan; scans with equal day are ordered by acceptance (the later accepted wins). Exposures of that deployment are re-derived over the whole timeline (opened_day may move earlier; exposures may appear, vanish or split).
310 MUST `last_scan_day` = highest `day` among the deployment's scans; `packages` = what the latest scan in (day,seq) order reported. unknown_release (package+version never released) and 422 checks as before; (choice) release existence is checked against releases accepted so far, not against the scan day.
311 MUST Stage-3 `as_of` still holds on every endpoint, now on the bitemporal model (state at end of day as_of from events with day <= as_of in (day,seq) order; GET /deployments/{id}?as_of uses the latest scan <= as_of in that order and its day as last_scan_day).

## Reading what was known (`known`)
312 MUST `known` accepted on GET /exposures and GET /summary together with `as_of`: integer from `as_of` to the highest accepted day; anything else, or `known` without `as_of` -> 422, checked after `as_of` (order: deployment_id 404, limit/after/ecosystem, as_of, known). Parsed strictly like `limit`.
313 MUST With `known`: prefix semantics per 'Model' (accepted before the first accepted request with day > known; a scan with day <= known accepted after that cut is NOT included; flags/amendments etc. likewise). `known` = highest accepted day (or the last day with nothing after) equals no `known`. /summary: `day` = as_of, counts and risk worked out with weights on as_of.
314 MUST as_of/known answers within 1 s at max volume (180 days, 300 deployments, 600 advisories, a few late scans per day); history incl. the acceptance sequence survives SIGKILL restart and own export->reset->import (identical answers for every (as_of, known) pair).

## Accepted risk
315 MUST `POST /acceptances` (team own deployments, ops; feed/scanner 403) body exactly `{deployment_id, advisory_id, until, day}` + Idempotency-Key; ids per regex, `until` int >= `day` (else 422); unknown deployment, or another team's to a team -> 404 ((choice) decided after body validation, key replay and stale_time, like freezes); advisory to which the deployment has no open exposure now, including an unknown advisory -> 409 `not_exposed`; 201 `{"acceptance": {"deployment_id", "advisory_id", "from": day, "until"}}`; raises highest day.
316 MUST An exposure is accepted on a day when an acceptance of its deployment+advisory has from <= day <= until (applies to any exposure of that pair, including later new ones). Every exposure record carries `accepted_until`: the highest `until` among acceptances covering the read day, else null. On a day it is accepted: not `overdue`, weight 0 (still counted in open_exposures and exploited_open; risk excludes it). Acceptances respect as_of/known (only those accepted within the prefix; from = request day).
317 MUST Rule 4 and the starting policy: open exposures accepted on the plan's day are left off the list and do not count for rule 4; planner is given fix_by/exploited_day/advisory ranges as of the plan day (withdrawn advisories and amended ranges as current).

## Failed upgrades
318 MUST A plan changes nothing a deployment runs; if a team fails to carry out an upgrade the deployment simply runs what it ran (no scan = no change); a following plan may propose the upgrade again; no state is assumed from plans.

## Upgrades (import)
319 MUST `POST /_test/import` also accepts a stage-3 export (format exposure-stage3-export/1; keep stage-1 and stage-2 parsers): advisories never amended/withdrawn (`amended_day`/`withdrawn_day` null), no acceptances, quarter continues, responses completed before the export replayed EXACTLY as they were; invalid/foreign doc 422 and nothing changes. After a stage-3 (and likewise stage-1/2) import, a scan dated before the highest day the document records -> 409 stale_time (even inside the 14-day window), and `known` below that day -> 422 (stage-1/2 floors for as_of remain).
320 MUST Stage-4's own export document carries everything (acceptance log with seq, late scans, amendments, withdrawals, flags with since, acceptances, plans, idempotency records); import restores identical behaviour.

## Overall
321 MUST Regression: all stage 1-3 MUST rows still pass (with new fields: `accepted_until` on exposures, `amended_day`/`withdrawn_day` on advisories); planner (rules 3/4, requires, slots) unchanged apart from 317; dashboard unchanged and passing; limits (1 s, 50 concurrent, max volume), SIGKILL durability, idempotency for the new endpoints (amendments, withdrawal, acceptances).
322 MEASURE quarter loss <= stage-4 starting-policy reference (stage-3 policy, accepted exposures left off).
323 MEASURE supplied harness, stage 4, isolated, passes.

## Outcome (lead)
- Stage 4 CLOSED at 57226f3 (stage-4/ tree unchanged since). Verifier ACCEPT: all MUST rows pass, isolated harness passes stages 1-4 (checks/final-s4-57226f3-1), own model matches for all (as_of, known) pairs.
- Follow-up (SHOULD, not blocking): 50 concurrent as_of summary reads with 50 DIFFERENT as_of values at max volume measured 0.95-1.00 s on a busy machine (one uncached read ~10 ms, serialized). An identical burst takes 0.07 s. A cheaper uncached read (per-day snapshots) would add margin.
- Reviewer seat was unavailable from stage 3 on; planner v3 and stage 4 were built by the builder, accepted by the verifier, spot-reviewed by the lead.
