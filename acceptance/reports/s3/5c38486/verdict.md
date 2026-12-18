# Stage 3 verdict: ACCEPT 5c38486

Clean checkout, 2 CPU / 3 GB. Machine load 4.7-5.1 (7 users) during latency runs.

| rows | check | result |
|---|---|---|
| 130-135, 140-148 | black-box cases (cases.txt) | PASS |
| 136-138 | spec bundle case; brute-force rules 3/4 oracle, 2,500 random fleets, 10,251 upgrades, 20,265 candidate sets (oracle.txt) | PASS |
| 139 | loss vs starting policy, 3 profiles x 3 seeds: -55.8% to -70.5% (loss.txt) | PASS |
| 149, 10 | max volume even and skewed (vol-*.txt); limit 1 s, import/reset 10 s | PASS |
| 146, 148 | 54,000 scans over 180 days: past reads max 0.09 s, export 0.47 s, import 4.0 s, 1.13 GiB (heavy.txt) | PASS |
| 11, 12 | kill under load (killload.txt), restart cases | PASS |
| 150, 1-129 | stage 1-2 cases on stage-3; dashboard 62/62 desktop and phone; stage-1/ and stage-2/ unchanged | PASS |
| harness | isolated --stage 3: stages 1, 2, 3 pass; claimed stage 3 (checks/r2-s3-1) | PASS |

Latency, median / p95 / max seconds (even volume): plan 36 slots 0.157/0.187/0.212; plan 1000
0.155/0.186/0.246; 50 plans for distinct days 0.194/0.199/0.200; 50 as_of reads 0.223/0.412/0.430;
mixed 50 concurrent: plan max 0.286; import 0.534/0.570/0.570. Skew=3: plan max 0.219.

Screenshots: no layout or clarity problem; long package names wrap in the table.

Covers 5c38486 only. Uncommitted edits to stage-3/exposure/planner.py and depsolver.py were in the
shared tree when this was written; they are not part of this verdict.

Added after the lead's row 137 repro: lockstep chains (chain.txt). 6, 8 and 10 linked packages all move
together, and 300 deployments use all 1000 slots; each plan takes under 0.01 s. PASS.
Known limit recorded by the lead: a set search past 1000 branches reports "no set"; no case of mine reaches it.
