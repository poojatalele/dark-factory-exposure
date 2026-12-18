# Stage 2 acceptance, c1a5bf6: ACCEPT

| Rows | Result | Evidence |
|---|---|---|
| 1-72 (regressions) | pass | stage-1 cases against stage-2; row 73 not testable black-box |
| 80-99, 101-108 | pass | cases_s2.py, stage-1 export import, restart, kill under load (43 cases in total) |
| 100 | pass | loss vs stage-2 starting policy, seeds 1-3: 37.66M/86.29M (-56.4%), 14.91M/33.55M (-55.5%), 19.58M/54.54M (-64.1%) |
| 109-117 | pass | dashboard.py: 62 checks at desktop and phone widths |
| 118 | pass | table below, margin 0.7 s (reset/import 7 s) |
| 119 | pass | no diff in stage-1/ since 7101238 |
| harness, isolated | stages 1, 2 pass | band-work/checks/r2-s2-3/report.json |

Latency, seconds, median / p95 / max; 2 CPU / 3 GiB, host load about 0.4-0.9.

| Requests | Releases spread evenly | One package holds most |
|---|---|---|
| plan, alone, 36 slots | .058 / .070 / .084 | .138 / .152 / .157 |
| plan, alone, 1000 slots | .068 / .080 / .107 | .139 / .150 / .182 |
| 50 plans at once | .262 / .594 / .676 | .322 / .486 / .648 |
| mixed, 50 in flight, worst max | .056-.063 / .064-.070 / .093 | .124-.143 / .167-.208 / .282 |
| import | 3.009 / 3.377 / 3.377 | .383 / .422 / .422 |
| export | .209 / .432 / .432 | .024 / .039 / .039 |
| reset | .147 / .287 / .287 | .181 / .322 / .322 |

Unexpected statuses: none.
