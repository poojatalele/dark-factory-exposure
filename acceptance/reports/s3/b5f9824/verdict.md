# Stage 3, b5f9824: REJECT (early verdict, other checks still running)

Row 149 (and row 10): plan requests under concurrency exceed the 1 s limit by far.
Max volume (volume.py STAGE=3), 2 CPU / 3 GB, client beside the service:

| requests | median | p95 | max | limit |
|---|---|---|---|---|
| 1 plan, 36 slots | 0.400 | | | 0.7 |
| 50 plans, 36 slots, distinct days | 21.1 s | 42.1 s | 45.0 s | 1 s |
| 50 plans, 1000 slots, distinct days | 19.0 s | 33.8 s | 35.0 s | 1 s |
| 50 as_of reads, alone | 0.314 | 0.551 | 0.586 | 0.7 |

Reproduce: run `STAGE=3 volume.py`, then `probe_burst.py`, both against the same container.
To clear: every request of a 50-plan burst at this volume answers within 0.7 s, plan rules still hold
(brute-force oracle, loss). Releases there carry up to 10 requirements each.

Passed so far on b5f9824: 51 of 52 cases plus the oracle (600 fleets, 2,487 upgrades; the 52nd failed
on a bug in the test data, fixed); loss below the starting policy on all three profiles, seeds 1-3
(-54% to -70%, loss.txt).
