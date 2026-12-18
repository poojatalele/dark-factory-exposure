# Stage 3 ledger (rows 201+). Stage-1 (1-52) and stage-2 (101-129) rows continue to apply.

Base: stage-3/ is a copy of accepted stage-2 revision 41c6a29 (repo commit ab1ab19). (choice) = lead's reading.

## Requirements (`requires`)
201 MUST Release may carry `requires`: list of 0..10 entries, each exactly `{"package": name, "range": {"introduced": v|null, "fixed": v|null}}` (unknown/missing fields, non-list, null, >10 -> 422). Package name valid, not the release's own package, at most once per release; the package lives in the release's ecosystem; need not be released. Range validated as §3 in that ecosystem's order (both bounds -> introduced strictly older than fixed; bad version text or >64 chars -> 422).
202 MUST The release record always shows `requires` ([] when none), ranges as published; present in the POST /releases 201 response and on replay. Releasing the same version again (even with other `requires`) -> 409 already_released.
203 MUST "A requires B on a deployment" = the release of the version the deployment runs of A (matched by same version) lists B. The requirement "holds" iff the deployment runs B at a version inside the range (B not run -> does not hold).

## Top-level and `via`
204 MUST Package run by a deployment is top-level iff no OTHER package the deployment runs requires it (edges = "requires", whether or not the requirement holds; a requirement from a package the deployment does not run does not count).
205 MUST Every exposure (GET /exposures) gains `via`: package names of the top-level packages from which the exposure's package is reachable by following requires-edges between packages the deployment runs, including the package itself when top-level; sorted by name (string order), no repeats; [] when no top-level reaches it (e.g. pure cycle). Cycles must not hang.
206 MUST `via` always reflects the deployment's current scan and the releases' `requires`; changes with a new scan while the exposure stays open (same opened_day/fix_by).

## Plans
207 MUST Rule 3 third sentence: after all of a deployment's upgrades in a plan are applied together, (a) every requirement of every upgraded package (in its NEW release) holds, and (b) every requirement naming an upgraded package, made by any package the deployment runs after the upgrades (unchanged or upgraded), holds with the new version. Not-run required package = does not hold. Requirements untouched by the upgrades are not checked. Targets still: released, not yanked, strictly newer, deployment not frozen, window includes day, at most one upgrade per deployment+package, slots counted as in stage 2 (shared slots for wren/heron/crane same package+version across deployments; plain own slot).
208 MUST Rule 4 (replaced): fewer than `slots` slots only when no SET of upgrades of ONE deployment that rule 3 allows to be added to the plan together (together with that deployment's upgrades already in the plan, and within the slots) would close an open exposure. Example: libz/api/worker case in spec: 3 slots -> exposure must be closed by the 3-upgrade set; with 2 slots none fits.
209 MEASURE Quarter loss <= the stage-3 starting policy (spec "A starting policy": walk list; add an upgrade only if rule 3 allows adding it; version = oldest closing and allowed; walk again after each add; when a walk adds nothing take the first exposure on the list that a rule-3-allowed SET of one deployment's upgrades would close, add the set with the FEWEST upgrades, walk again; stop when none). Better is welcome (value per slot, free riders).
210 MUST The planner finishes within the time limit at max volume with dependencies (<=1 s whole request incl. up to 30 packages/deployment, 10 requires/release, 3000 releases, 300 deployments, slots 1000); bounded search.

## Reading the past (`as_of`)
211 MUST `as_of` on GET /exposures, GET /summary, GET /deployments/{id}: decimal integer 0..highest accepted day (strictly parsed like `limit`; negative, > highest, non-integer, empty, other -> 422). For /exposures it is validated AFTER `limit`, `after` (and `ecosystem`); unknown/foreign deployment_id 404 still comes first. Allowed for every caller that may read the endpoint (team own, ops) (choice). `as_of` = highest day behaves exactly like no `as_of`.
212 MUST State at `as_of` = after every accepted request with day <= as_of and nothing later (journal prefix; requests with equal day arriving later are included). Exposures: those open at the END of that day, with `version` and `via` they then had (version as the scan then wrote it), `opened_day`/`fix_by` as then, `exploited` = exploited_day <= as_of, `overdue` = as_of > fix_by; same ordering, paging, filters (deployment_id, ecosystem, limit, after) as without as_of. An exposure that opened and closed within days <= as_of but not open at the end of as_of is absent.
213 MUST /summary?as_of: `day` = as_of; open_exposures/overdue/exploited_open/risk from those exposures with weights on day as_of (criticality the deployment had on that day, exploited if exploited_day <= as_of, x5 if as_of > fix_by).
214 MUST /deployments/{id}?as_of: criticality and windows as of that day (changes with day <= as_of), packages = latest scan up to that day (as it wrote them, sorted ecosystem/package), `last_scan_day` = that scan's day or null; unknown/foreign 404 before as_of 422.
215 MUST as_of answers within 1 s at max volume (180 days, 300 deployments, 20 teams, 600 advisories); history survives restart (journal) and export -> reset -> import of stage-3's OWN export gives identical as_of answers for every day.

## Upgrades (import)
216 MUST POST /_test/import also accepts a document exported by the stage-2 service (format exposure-stage2-export/1; keep the stage-1 parser too): releases require nothing (`requires: []` thereafter), ecosystems kept, exposures' via = [own package] (all top-level), quarter continues; responses completed before the export replayed EXACTLY (stage-2 bodies as they were, no `requires` on old release replays); invalid/foreign doc 422, nothing changed. Plans of imported docs validated by shape + rule 3, not recomputed.
217 MUST After importing a stage-1 or stage-2 export, `as_of` below the highest day the document records -> 422 validation_failed (history before it is unknown); at or above works (value at that day = imported state, later days continue). (choice: applies to stage-1 docs too; stage-3's own export carries full history so no such limit.)

## Overall
218 MUST All stage-1 and stage-2 MUST rows keep passing (regression), with `requires` and `via` added; freezes/yanks still honoured by the planner; dashboard unchanged (still passes its rows); limits as before; SIGKILL durability and idempotency for releases with `requires`.
219 MEASURE supplied harness, stage 3, isolated mode, passes.

## Substitution record
- Reviewer unavailable after "context canceled" (no reply for 45 min). Item R3 (planner v3) reassigned to builder, starting from the reviewer's uncommitted stage-3/app/planner.py + test_planner.py in the worktree. Verifier is the independent check of rules 3/4; lead reviews the planner. Reviewer's code review of B3 dropped (verifier acceptance + lead spot review replace it).
