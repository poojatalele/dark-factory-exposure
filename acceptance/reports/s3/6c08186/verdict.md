# Stage 3, 6c08186: REJECT on row 149 (latency), everything run so far otherwise passes

Max volume, 2 CPU / 3 GB (host load 4-5, another container busy):
- plan alone: CPU median 0.54 s, max 0.59 s (36 and 1000 slots; wall equals CPU). Limit line 0.7 s.
- max of 90 sequential 36-slot plans 0.796 s wall: over 0.7.
- 50 plans for distinct days: median 0.52 s, max 1.22 s and 1.13 s in two runs: over the 1 s limit.
- 50 as_of reads: max 0.67 s; other requests at or under 0.70 s: pass, little margin.
b5f9824 had 45 s for the same burst.

To clear: the slowest request of the 50-plan burst and a lone 36-slot plan under 0.7 s. The first
requests of a burst appear to wait for two full plans, so one plan near 0.3 s CPU would do it.

Passed: 53 cases including stage 1-2 regressions, restart, import; oracle on 1,500 fleets
(6,086 upgrades, 12,341 candidate sets). Still to run: loss, dashboard, kill under load, skewed volume,
harness.
