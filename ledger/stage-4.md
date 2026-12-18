# Stage 4 requirement ledger (spec: stage-4.md)

Rows of stages 1-3 (1-73, 80-119, 130-150) stay in force, except where a row below restates them.

## Amendments, withdrawals, late exploits
160 MUST POST /advisories/{id}/amendments (feed): day plus at least one of ranges, severity (as §7, ecosystem's versions); 200 {"advisory"}; new values from then on.
161 MUST POST /advisories/{id}/withdrawal (feed): day only; 200; the advisory exposes nothing from then on.
162 MUST Both take Idempotency-Key; amending, withdrawing or flagging a withdrawn advisory: 409 withdrawn.
163 MUST Advisory record shows current ranges and severity and always amended_day and withdrawn_day (or null).
164 MUST Flag may carry since: integer 0..day, else 422; before published_day: 409 before_publication; exploited_day = since, else day.

## Exposures over time, late scans
165 MUST Requests are ordered by day, then acceptance order; runs / ranges / severity / coverage are those of the last request up to that moment; nothing before publication or after withdrawal.
166 MUST An exposure runs from the moment rule 2 starts to hold to the moment it stops; opened_day = day of its first moment.
167 MUST fix_by = opened_day + days for the severity on the day read (highest day, or as_of).
168 MUST Past reads show each day as known now, late scans included.
169 MUST A scan may be dated up to 14 days below the highest day; lower: 409 stale_time; every other request keeps the old rule.
170 MUST A late scan changes what runs only until the later scan; last_scan_day = highest scan day.

## Reading what was known
171 MUST /exposures and /summary accept known with as_of: as_of..highest day; anything else, or known without as_of: 422, checked after as_of.
172 MUST known shows day as_of as built only from requests accepted before the first accepted request with day > known.

## Accepted risk, failed upgrades
173 MUST POST /acceptances (team own, ops): deployment_id, advisory_id, until >= day, day; 201 {"acceptance":{deployment_id,advisory_id,from,until}}; idempotent.
174 MUST Unknown or other team's deployment: 404; no open exposure to the advisory (unknown one included): 409 not_exposed.
175 MUST Accepted on a day when an acceptance of the pair has from <= day <= until.
176 MUST Every exposure record carries accepted_until (highest until covering the day read, or null).
177 MUST On accepted days: not overdue, weight 0 (summary included).
178 MUST Rule 4 does not count exposures accepted on the plan's day.
179 MUST A failed upgrade changes nothing: the deployment runs what it ran; later plans still obey the rules.

## Upgrade from stage 3, quality
180 MUST /_test/import accepts a stage-3 export (and still stage-1/2): no amendments, withdrawals or acceptances; quarter continues; earlier responses repeated exactly.
181 MUST After such an import a scan dated before the document's highest day: 409 stale_time; known must be at least that day, else 422.
182 MUST Stage-4 export/import and restart keep amendments, withdrawals, late scans, acceptances and everything known needs.
183 MEASURE Loss (test/world_4.py, profiles standard, shared, staggered, interrupted) below the stage 4 starting policy (stage 3 policy, accepted exposures left off).
184 MEASURE Limits hold at max volume with amendments, late scans, acceptances, as_of and known reads.
185 MUST stage-1/, stage-2/, stage-3/ unchanged; stage-4 passes their cases; dashboard works.
186 SHOULD Dashboard marks accepted exposures without changing the text of any required data-testid.

## Recorded readings
- Refusal order on a flag: withdrawn, already_exploited, before_publication. All after stale_time.
- deployment_id of /acceptances is in the body: its 404 is a state check.
- A late scan's day still may not be negative, and does not lower the highest day.
- After a stage-1/2 import the same floors apply.

## Reassignment: stage 4 planner (row 178), 23:14
- Original owner: reviewer (item #11). Substitute: builder.
- Base revision 82e383c. Reviewer's changes to stage-4/: none, committed or uncommitted (ledger/salvage-s4-planner.patch is empty). Builder starts from the last committed revision.
- Why: no commit or message on the item since stage 4 opened (22:40), and none within 10 minutes of the reminder at 23:04.
- Review and acceptance of the builder's planner change: lead (code) and verifier (tests).

## Close
- Final revision: b2a5330f0dfc4cd1e074d044cd34e74236ecdb59. Verifier verdict ACCEPT (commit 8c5d575):
  acceptance/reports/s4/b2a5330/verdict.md. All MUST rows pass; row 186 (SHOULD) passes.
- Isolated check, --stage 4: stages 1-4 pass, claimed stage 4 (../checks/r2-s4-3).
- Reassignment outcome: substitute builder, commits b8d9175 (row 178), 1f41fcf and b2a5330
  (row 184), 1a39ca0 (row 186). Accepted by lead code review and by the verifier.
- The reviewer's code review of the builder's service did not arrive; the lead did it (ACCEPT).

## Follow-ups (not blocking)
- Concurrent plan requests can be served by the second, simpler planner in burst.py (from stage 1).
- The dependency-set search stops after 1000 branches (from stage 3).
- Even max volume, 50 known reads: max 0.655 s against a 0.7 s target (limit 1 s).
- Latency of an as_of summary with many thousands of acceptances was not measured.
