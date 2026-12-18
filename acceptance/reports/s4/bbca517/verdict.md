# Stage 4, bbca517: REJECT (rows 184, 178)

| rows | result | evidence |
|---|---|---|
| 160-177, 180-182 | PASS | cases; replay reference model on 25 random sequences with export/import, plus restart |
| 136-138 | PASS | brute-force oracle, stage 3 form and with acceptances/amendments |
| 178 | FAIL | plain packages, d1/A1 accepted on day 3, 1 slot: plan upgrades d1, not d2 (planner, reviewer) |
| 1-158 regressions | PASS | earlier cases (late-scan and history expectations updated for stage 4) |
| 184 | FAIL | max volume, 2 CPU / 3 GB, limit 1 s, line 0.7 s (vol.txt), load 3-4 |

Row 184, median / p95 / max s: 50 concurrent known reads 0.608 / 1.128 / 1.159; 50 concurrent as_of reads
0.478 / 0.869 / 0.897; export (33 MB, 8 sequential) 0.609 / 1.041 / 1.041. Everything else at most 0.44 s;
import 2.4 s.
