# Stage 4 final verdict: ACCEPT b2a5330

Clean checkout, 2 CPU / 3 GB, host load 4.4-7.6 during latency runs.

| rows | result | evidence |
|---|---|---|
| 160-182 | PASS | cases 62/62 (cases.txt); replay reference model, 25 random sequences, 1,754 requests with as_of/known, acceptances, export/import, restart (model.txt) |
| 136-138, 178 | PASS | brute-force oracle: 600 fleets plus 150 with acceptances and amendments; lockstep chains |
| 183 | PASS | loss 52.5-58.6% below the starting policy, seed 1 on 4 profiles (loss.txt); seeds 1-3 on b8d9175: 48-67% |
| 184 | PASS | max volume, skewed and even (vol-*.txt); limit 1 s |
| 185, 1-158 | PASS | earlier cases; stage-1/2/3 folders unchanged |
| 186 | PASS | dashboard 64/64 desktop and phone: accepted row marked, others not, testid texts unchanged |
| 11, 12 | PASS | kill under load |
| harness | PASS | isolated --stage 4: stages 1-4 pass, claimed stage 4 (checks/r2-s4-3) |

Latency, median / p95 / max seconds:
| requests | skewed | even |
|---|---|---|
| plan 36 slots | 0.151 / 0.175 / 0.219 | 0.223 / 0.280 / 0.300 |
| 50 distinct-day plans | 0.243 / 0.267 / 0.270 | 0.344 / 0.367 / 0.370 |
| 50 as_of reads | 0.277 / 0.513 / 0.530 | 0.292 / 0.467 / 0.492 |
| 50 known reads | 0.287 / 0.488 / 0.520 | 0.347 / 0.610 / 0.655 |
| export | 0.139 / 0.213 / 0.213 | 0.286 / 0.345 / 0.345 |
| import (limit 10) | 1.127 / 1.223 / 1.223 | 2.570 / 2.655 / 2.655 |

Closest to the 0.7 s line: even known reads, 0.655. Screenshots of this revision are beside this file.
