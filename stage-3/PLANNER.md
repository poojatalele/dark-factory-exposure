# Stage 3 planner (`app/planner.py`)

Interface: `choose_upgrades(day, slots, deployments, releases, advisories, requires)` (see RUN.md). Pure, stdlib only.

## Policy (the stage-3 starting policy)

1. Rank the open exposures of the eligible deployments by weight on the plan's day (highest first; ties by `deployment_id`, then `advisory_id`).
2. **Walk**: for each exposure whose deployment and package have no upgrade yet, add an upgrade to the oldest released, non-yanked, newer version that is outside the advisory's ranges, fits the slots (a shared slot of a non-plain package costs nothing) and that rule 3 allows on top of the deployment's plan so far. A walk is one pass over the list; walk again while a pass adds something.
3. When a walk adds nothing, take the first exposure that some set of upgrades of its deployment closes, add the set with the fewest upgrades, and walk again. Stop when no exposure has such a set.

## Rule 3 (requirements) and rule 4 (completeness)

- Adding one upgrade is checked incrementally: the requirements of the new release must hold with what the deployment runs after the plan so far, and every requirement naming the package (made by any package as it will be run) must hold with the new version. A required package that is not run fails the requirement.
- The set search is driven by violated requirements: start from "package P to version v" (v closes the exposure), find the first violated requirement, and branch on the only ways to repair it (the required package moves to a version in range; or the requiring package moves to any newer release). Iterative deepening on the set size finds the fewest upgrades; the cost of a set (slots) is bounded by the remaining slots. The search is complete for sets of at most `MAX_SET_SIZE` (8) upgrades.
- `NODE_BUDGET` (10,000 search steps per plan) keeps a plan under a second at the stated maximum volume; when it runs out, no further sets are searched for, so rule 4 completeness is guaranteed below that budget (all the random small graphs in the tests), not for adversarial fleets above it.
- Failed searches and walks are cached until the deployment's plan (or the shared slots of the package) changes.

## Tests (`python3.12 app/test_planner.py`)

The spec example (libz/api/worker: 3 slots plan three upgrades, 2 slots plan none), edge cases (yanked, shared slots, requirement of a package that is not run), 120 random small dependency graphs checked against an exhaustive reference of the policy (same plan) and an exhaustive rule-3 / rule-4 checker, and a max-volume timing (300 deployments x 30 packages, 3,000 releases, 600 advisories, slots 1,000: about 0.5 s on a heavily dependent fleet, 0.03 s through the service on a typical one).
