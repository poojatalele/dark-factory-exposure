# Stage 1 Planner (`stage-1/app/planner.py`)

## Policy design (Rows 38–41)
`choose_upgrades` improves on the §14 baseline in four ways while strictly preserving §1 rules 3 and 4:

1. **Per-slot net weight optimization**: Groups open exposures by `(deployment_id, package)` because one slot upgrades a single `(deployment, package)` pair and can close multiple open exposures simultaneously.
2. **Avoids stepping into other advisories**: For each candidate release `v > current_ver`, computes exact net weight reduction on `day`:
   `net_gain = sum(weight of closed open exposures) - sum(weight of non-open advisories containing v)`.
3. **Minimal safe step tie-breaking**: When multiple versions achieve the same maximum `net_gain`, picks the oldest version `> current_ver` with that gain. This clears all currently known advisories while avoiding unnecessary jumps into future open-ended (`fixed: null`) regressions.
4. **Urgency & Rule 4 preservation**: Ranks `(deployment_id, package)` pairs by `(-net_gain, min_closed_fix_by, deployment_id, package)`. Any closing upgrade with `net_gain <= 0` remains at the tail so Rule 4 ("fewer than `slots` only when no allowed upgrade closes an open exposure") still holds if slots remain.

## Complexity and latency
Uses a per-package interval sweep (`O(advisories * ranges + releases)`) with arbitrary-precision bitmasks and sorted penalty pruning (`base_penalty > best_penalty`), verified on Python 3.12 (`stage-1/app/test_planner.py`):

- **Max volume** (300 deployments × 30 packages, 3,000 releases, 600 advisories, `slots=1000`): **11.61 ms**
- **Adversarial single-package stress** (300 deployments, 3,000 releases on 1 package, 600 advisories on 1 package): **7.54 ms**

## Comparison against §14 baseline (`python3.12 stage-1/app/test_planner.py`)

### Net weight closed per slot budget (60 deployments × 15 packages, 120 advisories; sum over 5 seeds)
| Slots | §14 Baseline | Improved | Gain |
|---:|---:|---:|---:|
| 5 | 598,695 | 711,536 | +18.85% |
| 15 | 1,311,126 | 1,432,753 | +9.28% |
| 30 | 2,487,367 | 2,828,662 | +13.72% |
| 60 | 3,986,448 | 4,402,864 | +10.45% |

### 90-day quarter loss (60 deployments, 25 packages, 5 seeds)
- **Bounded advisories (`slots=8`, `open_ended_prob=0.0`)**:
  - Seed 1: `1,802,632` -> `1,187,257` (**-34.14%**)
  - Seed 2: `3,853,504` -> `2,403,795` (**-37.62%**)
  - Seed 3: `4,188,931` -> `1,842,705` (**-56.01%**)
  - Seed 4: `1,968,446` -> `745,033` (**-62.15%**)
  - Seed 5: `2,705,087` -> `1,336,601` (**-50.59%**)
- **Mixed advisories (`slots=12`, 15% `fixed=null`)**:
  - Seed 1: `9,818,575` -> `9,455,740` (**-3.70%**)
  - Seed 2: `14,111,602` -> `13,837,119` (**-1.95%**)
  - Seed 3: `24,125,218` -> `23,654,374` (**-1.95%**)
  - Seed 4: `24,687,418` -> `24,513,548` (**-0.70%**)
  - Seed 5: `9,273,376` -> `8,843,557` (**-4.63%**)
