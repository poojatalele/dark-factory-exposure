# Stage 2 Planner (`stage-2/app/planner.py`)

## Policy design (Rows 114–116)
`choose_upgrades` extends the net-weight optimization from Stage 1 to Stage 2's `(ecosystem, package)` identity and shared-slot model while strictly preserving Rules 3 and 4 (including free-riders on already-chosen shared slots):

1. **Per-ecosystem slot model**:
   - `plain`: each `(deployment_id, ("plain", name), target_key)` takes 1 dedicated slot.
   - `wren` / `heron` / `crane`: all upgrades sharing `(("eco", name), target_key)` share **1 slot** across any number of deployments.
2. **Value-per-slot optimization across deployments**:
   - Uses a per-package advisory interval sweep (`O(advisories * ranges + releases)`) and bitmask penalty evaluation to find per-deployment net weight reduction:
     `net_gain(d, pkg, v) = open_weight(d, pkg) - penalty(d, pkg, v)`.
   - For non-plain packages, builds a deduplicated set of candidate target versions (each deployment's optimal net-gain version, oldest closing version, and minimal-step fleet-covering versions in top low-penalty masks) and scores each `(pkg, target_key)` group by total net gain closed across all eligible unassigned deployments per single shared slot.
   - Uses a deterministic max-heap over independent packages (`-total_gain`, urgency `min_closed_fix_by`, tie-broken by `deployment_id`, `ecosystem`, `package`, `target_key`), incrementing slot updates only for the picked package.
3. **Free-rider completion & Rule 4 tail**:
   - Once a shared slot `(pkg, target_key)` is chosen, it is removed from further slot-charging; after the slot budget loop (even when `used == slots`), any remaining unassigned `(dep, pkg)` whose exposure is closed by an already-planned shared slot (`target_key > running`) joins it for 0 slots (row 115).
   - Negative net-gain closing upgrades remain at the tail of the heap so Rule 4 holds whenever spare slots remain.
4. **Deterministic output**: Returns upgrades sorted by `(deployment_id, ecosystem, package)`.

## Latency (`python3.12 stage-2/app/test_planner.py`)
- **Max volume** (300 deployments × 30 packages across all 4 ecosystems, 3,000 releases, 600 advisories, `slots=1000`): **37.31 ms** (6,406 upgrades in 1,000 slots).
- **Adversarial single-package crane stress** (300 deployments, 3,000 releases on 1 package, 600 advisories): **30.03 ms** (296 upgrades in 1 slot).

## Comparison against Stage-2 starting policy

### Single-day net weight closed per slot budget (60 deployments × 15 packages, 120 advisories; sum over 5 seeds)
| Slots | Stage-2 Baseline | Improved | Gain |
|---:|---:|---:|---:|
| 2 | 1,563,030 | 2,317,760 | +48.29% |
| 5 | 2,910,795 | 4,458,680 | +53.18% |
| 10 | 4,381,355 | 6,215,610 | +41.87% |
| 20 | 5,556,755 | 7,619,100 | +37.11% |

### 90-day quarter loss (80 deployments, 30 packages, 5 seeds each)
- **Mixed ecosystems (`slots=3`, 15% `fixed=null`)**: `275,025,685` -> `256,469,130` (**-6.75%**, 5/5 seeds better: -8.38%, -1.12%, -19.21%, -9.36%, -2.13%).
- **Shared-slot-heavy (`wren`/`heron`/`crane` only, `slots=3`, 15% `fixed=null`)**: `263,624,345` -> `261,388,995` (**-0.85%**, 5/5 seeds better: -3.53%, -0.51%, -0.81%, -1.09%, -0.23%).
- **Bounded advisories (`slots=4`, `open_ended_prob=0.0`)**: `68,235,365` -> `49,650,695` (**-27.24%**, 5/5 seeds better: -43.28%, -21.91%, -30.50%, -15.97%, -32.09%).
