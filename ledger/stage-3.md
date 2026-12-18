# Stage 3 requirement ledger (spec: stage-3.md)

Stage 1 rows 1-73 and stage 2 rows 80-119 stay in force.

## Requirements
130 MUST POST /releases may carry "requires": up to 10 of {package, range}; none = requires nothing.
131 MUST Each names a package of the same ecosystem other than the release's own, at most once; it need not be released; range as §3 in the ecosystem's order (else 422; unknown fields 422).
132 MUST The release record always shows "requires" ([] when none).
133 MUST A package requires another on a deployment when the release of the running version lists it; it holds when the required package runs inside the range.

## Top-level packages
134 MUST Top-level = no other running package requires it.
135 MUST Every exposure has "via": top-level packages from which the exposure's package is reachable through requirements between running packages, itself included when top-level; names, in package order, no repeats; [] when none (cycles).

## Plans
136 MUST After a deployment's upgrades in a plan, every requirement OF an upgraded package holds, and every requirement ON an upgraded package holds.
137 MUST Fewer than `slots` slots used only when no set of upgrades of one deployment, allowed together on top of the plan and fitting the remaining slots, would close an open exposure.
138 MUST All earlier plan rules still hold (windows, freezes, yanks, newer releases, slots, one per deployment and package).
139 MEASURE Loss (test/world_3.py, every profile) below the stage 3 starting policy on several seeds.

## Reading the past
140 MUST GET /exposures and /summary accept as_of: integer 0..highest accepted day, else 422, checked after limit and after.
141 MUST as_of shows the fleet at the end of that day: every request with day <= as_of and nothing later.
142 MUST Exposures: those open then, with their version and via then; exploited iff exploited_day <= as_of; overdue iff as_of > fix_by; other query parameters apply as usual.
143 MUST Summary: day = as_of; counts and risk from those exposures with weights (criticality, flags) of that day.
144 MUST GET /deployments/{id} accepts as_of: criticality, windows, packages then; last_scan_day = that scan's day or null.

## Upgrade from stage 2
145 MUST /_test/import accepts a stage-2 export (releases require nothing, ecosystems kept) and still a stage-1 export; quarter continues.
146 MUST Responses completed before the export are repeated exactly.
147 MUST After importing an earlier stage's export, as_of must also be >= the highest day the document records, else 422 (kept across restart and stage-3 export/import).
148 MUST Stage-3 export/import and restart keep requires and the history needed for as_of.

## Limits and regressions
149 MEASURE Limits (rows 10, 118) hold with requirements, history over 180 days and as_of queries at max volume.
150 MUST stage-1/ and stage-2/ unchanged; stage-3 passes their cases; dashboard still works.

## Recorded readings
- "a set of upgrades ... added to the plan together": the set may only add upgrades for pairs not yet in the plan, and must fit the remaining slots counting shared slots.
- as_of syntax: decimal digits only; on /deployments/{id} it is judged after token, permission and path id.
- A stage-1 export imported into stage 3 gets the same as_of floor as a stage-2 one.

## Close (stage-3/ final at 5c3848639e636ba86d9299355cc14b83d8ee25ce)
- Verifier ACCEPT, all MUST rows pass: acceptance/reports/s3/5c38486/verdict.md; isolated check r2-s3-1: stages 1-3 pass, claimed stage 3.
- Reviewer: service accepted at cc34f41. The builder's later commits dbc66f1 and 680186b were accepted by the verifier's run on 5c38486.
- Row 139: loss 56-71% below the stage 3 starting policy (3 profiles x 3 seeds). Row 149: 50 plans at once answer within 0.2 s.
- Known limit: a search for an upgrade set stops after 1000 branches and then reports none.
- Planner edits left uncommitted by the reviewer are not part of this revision.
