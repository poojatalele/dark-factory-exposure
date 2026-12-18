# Stage 4, b8d9175: REJECT on row 184 (skewed volume only); all other MUST rows pass

| rows | result | evidence |
|---|---|---|
| 160-182 | PASS | cases; replay reference model, 60 random sequences, 4,229 requests, with export/import and restart |
| 136-138, 178 | PASS | brute-force oracle: 1,000 fleets, plus accepted/amended fleets (4,004 upgrades) |
| 183 | PASS | loss 48-67% below the starting policy, 4 profiles x 3 seeds (loss.txt) |
| 185, 1-158 | PASS | earlier cases; stage-1/2/3 folders unchanged; dashboard checks of earlier rows |
| 11, 12 | PASS | kill under load |
| 184 | PASS even / FAIL skewed | below |
| 186 (SHOULD) | FAIL | an accepted exposure shows as "open"; nothing on the page says accepted (dashboard 62/64) |
| harness | PASS | isolated --stage 4: stages 1-4 pass, claimed stage 4 (checks/r2-s4-1) |

Row 184, even max volume (vol.txt): plan max 0.44 s, 50 known reads 0.57 s, export 0.37 s, import 2.4 s. PASS.
Skewed (SKEW=3, releases and advisories concentrated in 3 packages, within the stated limits), two runs:
- lone 36-slot plan CPU median 0.70 s, max 0.74 s (stage 3 on the same shape: about 0.17 s wall)
- 50 distinct-day plans max 0.84 s; mixed concurrent requests max 0.90 and 1.04 s (limit 1 s)
Host load 3.5-5.7 during these runs, so wall times are pessimistic; the CPU figure is not.
To clear: plan CPU under about 0.3 s on that shape.

Failures in cases.txt (RemoteDisconnected, Docker port forwarding) passed on rerun (cases-rerun.txt).
