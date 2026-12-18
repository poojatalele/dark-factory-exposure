"""Stage 3 dependency-aware patch planner (exposure/planner.py)."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
import math
from typing import Any, Mapping, Sequence

PackageKey = tuple[str, str]
Version = Any

_EXPLOITED_FACTOR = 10
_OVERDUE_FACTOR = 5

# Lookahead horizon (days) used to smooth urgency across near-term fix_by deadlines
# and exploitation likelihood when comparing upgrades with different maintenance gaps.
_HORIZON = 7
# Fraction of the marginal slot's rate used as the opportunity-cost baseline (ref_rate)
# when prioritizing rare-window deployments whose rate exceeds the slot cutoff.
_REF_MULT = 0.85
# Blend weight between the steady-state _HORIZON average rate and the forced-wait avg_gap
# rate: eff_rate = (1 - _TAIL_WEIGHT) * avg_gap + _TAIL_WEIGHT * avg_horizon.
_TAIL_WEIGHT = 0.5
_DECAY_STEP = math.exp(-0.1)

# Bounded search caps for dependency-bundle discovery and Rule 4 completion so
# adversarial graphs (30 packages x 30+ releases) cannot blow up.
_BUNDLE_MAX_NODES = 120
_FALLBACK_MAX_NODES = 200
_PLAN_MAX_REPAIR_NODES = 10000


@dataclass(frozen=True)
class Advisory:
    advisory_id: str
    package: PackageKey
    ranges: tuple[tuple[Version | None, Version | None], ...]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None


@dataclass(frozen=True)
class Deployment:
    deployment_id: str
    criticality: int
    windows: frozenset[int]
    packages: Mapping[PackageKey, Version]
    fix_by: Mapping[str, int]
    frozen: tuple[tuple[int, int], ...] = ()


@dataclass(frozen=True)
class Requirement:
    """A release works only with `package` at introduced <= version < fixed."""
    package: PackageKey
    introduced: Version | None
    fixed: Version | None


@dataclass(frozen=True)
class Snapshot:
    deployments: Sequence[Deployment]
    advisories: Mapping[PackageKey, Sequence[Advisory]]
    releases: Mapping[PackageKey, Sequence[Version]]
    # Every release with requirements, yanked ones included: a running version may be yanked.
    requires: Mapping[PackageKey, Mapping[Version, tuple[Requirement, ...]]] = field(
        default_factory=dict)


@dataclass(frozen=True)
class _PackageIndex:
    releases: Sequence[Version]
    bit_of: Mapping[str, int]
    adv_base: list[int]                    # severity * (10 if exploited <= day else 1)
    masks: list[int]                       # masks[i]: bitmask of advisories covering releases[i]
    suffix_and: list[int]                  # suffix_and[i]: advisories covering ALL releases[i:]
    by_loss: list[tuple[int, int, int]]    # (base_loss, -rel_idx, mask), sorted ascending


def _is_frozen(deployment: Deployment, day: int) -> bool:
    return any(start <= day <= end for start, end in deployment.frozen)


def _holds(ver: Version | None, req: Requirement) -> bool:
    if ver is None:
        return False
    return (req.introduced is None or ver >= req.introduced) and (
        req.fixed is None or ver < req.fixed
    )


def _slot_key(dep_id: str, pkg: PackageKey, ver: Version):
    return (dep_id, pkg, ver) if pkg[0] == "plain" else (pkg, ver)


def _build_package_index(
    releases: Sequence[Version], advisories: Sequence[Advisory], day: int
) -> _PackageIndex:
    num_rel = len(releases)
    bit_of: dict[str, int] = {}
    adv_base: list[int] = []
    delta = [0] * (num_rel + 1)

    for bit_idx, adv in enumerate(advisories):
        bit_of[adv.advisory_id] = bit_idx
        exp = _EXPLOITED_FACTOR if (adv.exploited_day is not None and adv.exploited_day <= day) else 1
        adv_base.append(adv.severity * exp)
        if num_rel == 0:
            continue
        intervals: list[tuple[int, int]] = []
        for intro, fixed in adv.ranges:
            lo = 0 if intro is None else bisect_left(releases, intro)
            hi = num_rel if fixed is None else bisect_left(releases, fixed)
            if lo < hi:
                intervals.append((lo, hi))
        if not intervals:
            continue
        intervals.sort()
        cur_lo, cur_hi = intervals[0]
        for lo, hi in intervals[1:]:
            if lo <= cur_hi:
                if hi > cur_hi:
                    cur_hi = hi
            else:
                bit = 1 << bit_idx
                delta[cur_lo] ^= bit
                delta[cur_hi] ^= bit
                cur_lo, cur_hi = lo, hi
        bit = 1 << bit_idx
        delta[cur_lo] ^= bit
        delta[cur_hi] ^= bit

    masks = [0] * num_rel
    cur_mask = 0
    for idx in range(num_rel):
        cur_mask ^= delta[idx]
        masks[idx] = cur_mask

    suffix_and = [0] * num_rel
    by_loss: list[tuple[int, int, int]] = []
    seen_masks: set[int] = set()
    if num_rel > 0:
        running_and = masks[-1]
        for idx in range(num_rel - 1, -1, -1):
            m = masks[idx]
            running_and &= m
            suffix_and[idx] = running_and
            if m not in seen_masks:
                seen_masks.add(m)
                base_loss = 0
                rem = m
                while rem:
                    lsb = rem & -rem
                    base_loss += adv_base[lsb.bit_length() - 1]
                    rem ^= lsb
                by_loss.append((base_loss, -idx, m))
        by_loss.sort()

    return _PackageIndex(
        releases=releases,
        bit_of=bit_of,
        adv_base=adv_base,
        masks=masks,
        suffix_and=suffix_and,
        by_loss=by_loss,
    )


def _mask_loss(mask: int, overdue_mask: int, adv_base: list[int]) -> int:
    loss = 0
    rem = mask
    while rem:
        lsb = rem & -rem
        loss += adv_base[lsb.bit_length() - 1]
        rem ^= lsb
    if overdue_mask:
        ov_bits = overdue_mask & mask
        ov_factor = _OVERDUE_FACTOR - 1
        while ov_bits:
            lsb = ov_bits & -ov_bits
            loss += ov_factor * adv_base[lsb.bit_length() - 1]
            ov_bits ^= lsb
    return loss


class _PkgReqSummary:
    """Fleet-wide summary of which releases of a package carry requirements."""
    __slots__ = ("rel_req_indices", "has_any_reqs")

    def __init__(self, releases: Sequence[Version], pkg_reqs: Mapping[Version, tuple[Requirement, ...]]) -> None:
        self.has_any_reqs = bool(pkg_reqs)
        # Sorted list of (rel_idx, version, reqs) for non-yanked releases that have non-empty reqs.
        entries: list[tuple[int, Version, tuple[Requirement, ...]]] = []
        if pkg_reqs and releases:
            for idx, v in enumerate(releases):
                reqs = pkg_reqs.get(v)
                if reqs:
                    entries.append((idx, v, reqs))
        self.rel_req_indices = entries


class _DepEnv:
    """Lazy dependency metadata + AC-3 pruning for one deployment."""
    __slots__ = (
        "dep", "running", "snapshot", "pkg_summaries", "has_deps",
        "_start_idx", "_valid_cache", "_holders_of", "_in_bounds", "_deps_built",
        "_sig_cache", "_req_opts_cache",
    )

    def __init__(
        self,
        dep: Deployment,
        snapshot: Snapshot,
        pkg_summaries: dict[PackageKey, _PkgReqSummary],
    ) -> None:
        self.dep = dep
        self.running = dep.packages
        self.snapshot = snapshot
        self.pkg_summaries = pkg_summaries
        self._start_idx: dict[PackageKey, int] = {}
        self._valid_cache: dict[PackageKey, list[Version]] | None = None
        self._holders_of: dict[PackageKey, list[PackageKey]] = {}
        self._in_bounds: dict[PackageKey, tuple[tuple[Version | None, Version | None], ...]] = {}
        self._deps_built = False
        self._sig_cache: dict[PackageKey, tuple[dict[Version, int], list[Version]]] = {}
        self._req_opts_cache: dict[tuple[PackageKey, Version | None, Version | None], list[Version]] = {}

        has_deps = False
        for pkg, cur_ver in dep.packages.items():
            rels = snapshot.releases.get(pkg, ())
            start = bisect_right(rels, cur_ver)
            self._start_idx[pkg] = start
            summary = pkg_summaries.get(pkg)
            if summary is None:
                summary = _PkgReqSummary(rels, snapshot.requires.get(pkg, {}))
                pkg_summaries[pkg] = summary
            if summary.has_any_reqs:
                if snapshot.requires.get(pkg, {}).get(cur_ver):
                    has_deps = True
                elif summary.rel_req_indices and summary.rel_req_indices[-1][0] >= start:
                    has_deps = True
        self.has_deps = has_deps

    def _ensure_deps(self) -> None:
        if self._deps_built:
            return
        self._deps_built = True
        running = self.running
        snapshot = self.snapshot
        holders_set: dict[PackageKey, set[PackageKey]] = {}
        in_bounds: dict[PackageKey, set[tuple[Version | None, Version | None]]] = {}
        reqs_by_pkg_ver: dict[PackageKey, list[tuple[Version, tuple[Requirement, ...]]]] = {}
        has_req_rels: set[PackageKey] = set()

        for p, cur_ver in running.items():
            summary = self.pkg_summaries[p]
            start = self._start_idx[p]
            cur_reqs = snapshot.requires.get(p, {}).get(cur_ver)
            if cur_reqs:
                for req in cur_reqs:
                    if req.package in running:
                        holders_set.setdefault(req.package, set()).add(p)
                        in_bounds.setdefault(req.package, set()).add((req.introduced, req.fixed))
            if summary.rel_req_indices:
                entries = summary.rel_req_indices
                # Find first entry with rel_idx >= start
                lo, hi = 0, len(entries)
                while lo < hi:
                    mid = (lo + hi) // 2
                    if entries[mid][0] < start:
                        lo = mid + 1
                    else:
                        hi = mid
                pos = lo
                if pos < len(entries):
                    has_req_rels.add(p)
                    sub: list[tuple[Version, tuple[Requirement, ...]]] = []
                    for _, v, reqs in entries[pos:]:
                        sub.append((v, reqs))
                        for req in reqs:
                            if req.package in running:
                                holders_set.setdefault(req.package, set()).add(p)
                                in_bounds.setdefault(req.package, set()).add((req.introduced, req.fixed))
                    reqs_by_pkg_ver[p] = sub

        for q, hs in holders_set.items():
            self._holders_of[q] = list(hs)
        for q, bs in in_bounds.items():
            self._in_bounds[q] = tuple(bs)

        # AC-3 fixed-point pruning only on packages that actually have candidate versions
        # with requirements (O(only-constrained-releases), never scanning unconstrained ones).
        # Start with all releases > running[p] valid unless pruned.
        pruned_sets: dict[PackageKey, set[Version]] = {}
        # Initialize avail_bounds check via sorted valid lists only for referenced targets.
        valid_lists: dict[PackageKey, list[Version]] = {}

        def get_valid(q: PackageKey) -> Sequence[Version]:
            lst = valid_lists.get(q)
            if lst is not None:
                return lst
            rels = snapshot.releases.get(q, ())
            start = self._start_idx[q]
            bad = pruned_sets.get(q)
            lst = rels[start:] if not bad else [v for v in rels[start:] if v not in bad]
            valid_lists[q] = lst
            return lst

        work: set[PackageKey] = set(has_req_rels)
        while work:
            next_work: set[PackageKey] = set()
            for p in work:
                bad = pruned_sets.setdefault(p, set())
                kept: list[tuple[Version, tuple[Requirement, ...]]] = []
                lost = False
                for v, reqs in reqs_by_pkg_ver[p]:
                    ok = True
                    for req in reqs:
                        q = req.package
                        if q not in running:
                            ok = False
                            break
                        if _holds(running[q], req):
                            continue
                        lst = get_valid(q)
                        if not lst:
                            ok = False
                            break
                        if req.introduced is None:
                            if req.fixed is not None and lst[0] >= req.fixed:
                                ok = False
                                break
                        else:
                            idx = bisect_left(lst, req.introduced)
                            if idx >= len(lst) or (req.fixed is not None and lst[idx] >= req.fixed):
                                ok = False
                                break
                    if ok:
                        kept.append((v, reqs))
                    else:
                        bad.add(v)
                        lost = True
                if lost:
                    reqs_by_pkg_ver[p] = kept
                    valid_lists.pop(p, None)
                    for h in holders_set.get(p, ()):
                        if h in reqs_by_pkg_ver:
                            next_work.add(h)
            work = next_work

        self._valid_cache = {}
        for p in running:
            rels = snapshot.releases.get(p, ())
            start = self._start_idx[p]
            bad = pruned_sets.get(p)
            if not bad:
                self._valid_cache[p] = list(rels[start:])
            else:
                self._valid_cache[p] = [v for v in rels[start:] if v not in bad]

    def valid_newer(self, pkg: PackageKey) -> Sequence[Version]:
        if not self.has_deps:
            rels = self.snapshot.releases.get(pkg, ())
            return rels[self._start_idx[pkg]:]
        self._ensure_deps()
        return self._valid_cache[pkg]

    def reqs_of(self, pkg: PackageKey, ver: Version) -> tuple[Requirement, ...]:
        return self.snapshot.requires.get(pkg, {}).get(ver, ())

    def broken(
        self, eff: dict[PackageKey, Version], moved: set[PackageKey]
    ) -> tuple[PackageKey, Requirement] | None:
        if not self.has_deps:
            return None
        self._ensure_deps()
        for p in moved:
            for req in self.reqs_of(p, eff[p]):
                if not _holds(eff.get(req.package), req):
                    return p, req
        for q in moved:
            for holder in self._holders_of.get(q, ()):
                if holder in moved:
                    continue
                for req in self.reqs_of(holder, eff[holder]):
                    if req.package == q and not _holds(eff[q], req):
                        return holder, req
        return None

    def _get_sigs(self, pkg: PackageKey) -> tuple[dict[Version, int], list[Version]]:
        cached = self._sig_cache.get(pkg)
        if cached is not None:
            return cached
        self._ensure_deps()
        in_reqs = self._in_bounds.get(pkg, ())
        ver_to_id: dict[Version, int] = {}
        sig_ids: dict[tuple, int] = {}
        desc_reps: list[Version] = []
        seen_ids: set[int] = set()
        for v in reversed(self._valid_cache[pkg]):
            in_sig = tuple(
                (lo is None or v >= lo) and (hi is None or v < hi)
                for lo, hi in in_reqs
            )
            sig = (self.reqs_of(pkg, v), in_sig)
            sid = sig_ids.get(sig)
            if sid is None:
                sid = len(sig_ids)
                sig_ids[sig] = sid
            ver_to_id[v] = sid
            if sid not in seen_ids:
                seen_ids.add(sid)
                desc_reps.append(v)
        res = (ver_to_id, desc_reps)
        self._sig_cache[pkg] = res
        return res

    def req_options(self, pkg: PackageKey, req: Requirement) -> list[Version]:
        key = (pkg, req.introduced, req.fixed)
        cached = self._req_opts_cache.get(key)
        if cached is not None:
            return cached
        opts = [v for v in self.valid_newer(pkg) if _holds(v, req)]
        self._req_opts_cache[key] = opts
        return opts

    def equiv_versions(
        self,
        pkg: PackageKey,
        versions: Sequence[Version],
        paid_slots: set,
        require_paid: bool = False,
        prefer_newest: bool = True,
        preserve_order: bool = False,
    ) -> list[Version]:
        """One representative per (reqs, incoming-bounds-satisfaction, paid-slot) class."""
        if not self.has_deps:
            if require_paid:
                return [v for v in versions if (pkg, v) in paid_slots]
            if not versions:
                return []
            if preserve_order:
                return [versions[0]]
            return [versions[-1] if prefer_newest else versions[0]]

        ver_to_id, desc_reps = self._get_sigs(pkg)
        is_shared = pkg[0] != "plain"
        if not paid_slots and not require_paid and not preserve_order and prefer_newest and versions is self._valid_cache[pkg]:
            return desc_reps

        seen: set[int | tuple] = set()
        out: list[Version] = []
        seq = versions if preserve_order else (reversed(versions) if prefer_newest else versions)
        for v in seq:
            paid = is_shared and (pkg, v) in paid_slots
            if require_paid and not paid:
                continue
            sid = ver_to_id[v]
            key = (sid, v) if paid else sid
            if key not in seen:
                seen.add(key)
                out.append(v)
        return out


def _choose_target(
    pkg: PackageKey,
    running: Version,
    open_list: list[tuple[Advisory, int]],
    pkg_index: _PackageIndex,
    day: int,
    target_cache: dict[tuple[PackageKey, int, int, int], int],
) -> tuple[int, Version, list[tuple[Advisory, int]], int, int] | None:
    releases = pkg_index.releases
    start = bisect_right(releases, running)
    if start >= len(releases):
        return None

    open_mask = 0
    overdue_mask = 0
    for adv, fb in open_list:
        bit_idx = pkg_index.bit_of.get(adv.advisory_id)
        if bit_idx is not None:
            bit = 1 << bit_idx
            open_mask |= bit
            if day > fb:
                overdue_mask |= bit

    unclosable = pkg_index.suffix_and[start] & open_mask
    if unclosable == open_mask:
        return None

    newest_idx = len(releases) - 1
    newest_mask = pkg_index.masks[newest_idx]
    if (newest_mask & open_mask) == unclosable and (newest_mask & ~open_mask) == 0:
        closed = [
            (adv, fb)
            for adv, fb in open_list
            if not (newest_mask & (1 << pkg_index.bit_of[adv.advisory_id]))
        ]
        return newest_idx, releases[newest_idx], closed, open_mask, overdue_mask

    cache_key = (pkg, start, open_mask, overdue_mask)
    best_idx = target_cache.get(cache_key)
    if best_idx is None:
        best_idx = -1
        best_loss: int | None = None
        adv_base = pkg_index.adv_base
        ov_factor = _OVERDUE_FACTOR - 1
        for base_loss, neg_idx, mask in pkg_index.by_loss:
            if best_loss is not None and base_loss > best_loss:
                break
            rel_idx = -neg_idx
            if rel_idx < start or (open_mask & ~mask) == 0:
                continue
            loss = base_loss
            if overdue_mask:
                ov_bits = overdue_mask & mask
                while ov_bits:
                    lsb = ov_bits & -ov_bits
                    loss += ov_factor * adv_base[lsb.bit_length() - 1]
                    ov_bits ^= lsb
            if best_loss is None or loss < best_loss or (loss == best_loss and rel_idx > best_idx):
                best_loss = loss
                best_idx = rel_idx
        target_cache[cache_key] = best_idx

    if best_idx < 0:
        return None
    best_mask = pkg_index.masks[best_idx]
    closed = [
        (adv, fb)
        for adv, fb in open_list
        if not (best_mask & (1 << pkg_index.bit_of[adv.advisory_id]))
    ]
    return best_idx, releases[best_idx], closed, open_mask, overdue_mask


def _effective_rate(
    criticality: int,
    closed: list[tuple[Advisory, int]],
    day: int,
    gap: int,
) -> float:
    h_max = gap if gap > _HORIZON else _HORIZON
    gap_sum = 0.0
    h_sum = 0.0
    for adv, fb in closed:
        base = criticality * adv.severity
        p = adv.likelihood / 1000.0
        if adv.exploited_day is not None and adv.exploited_day <= day:
            for dt in range(h_max):
                wt = base * _EXPLOITED_FACTOR * (_OVERDUE_FACTOR if day + dt > fb else 1)
                if dt < gap:
                    gap_sum += wt
                if dt < _HORIZON:
                    h_sum += wt
        elif p > 0.0:
            age0 = max(0, day - adv.published_day)
            e0 = math.exp(-age0 * 0.1)
            s0 = max(1e-9, 1.0 - p * (1.0 - e0))
            inv_s0 = p / s0
            e_cur = e0
            for dt in range(h_max):
                p_by_t = inv_s0 * (e0 - e_cur)
                if p_by_t < 0.0:
                    p_by_t = 0.0
                elif p_by_t > 1.0:
                    p_by_t = 1.0
                exp_f = 1.0 + 9.0 * p_by_t
                ov = _OVERDUE_FACTOR if day + dt > fb else 1
                wt = base * exp_f * ov
                if dt < gap:
                    gap_sum += wt
                if dt < _HORIZON:
                    h_sum += wt
                e_cur *= _DECAY_STEP
        else:
            for dt in range(h_max):
                wt = base * (_OVERDUE_FACTOR if day + dt > fb else 1)
                if dt < gap:
                    gap_sum += wt
                if dt < _HORIZON:
                    h_sum += wt
    return (1.0 - _TAIL_WEIGHT) * (gap_sum / gap) + _TAIL_WEIGHT * (h_sum / _HORIZON)


def _net_bundle_rate(
    env: _DepEnv,
    bundle: dict[PackageKey, Version],
    by_pkg: dict[PackageKey, list[tuple[Advisory, int]]],
    pkg_indices: dict[PackageKey, _PackageIndex],
    snapshot: Snapshot,
    day: int,
    gap: int,
) -> float:
    """Net expected risk rate closed minus any newly opened advisories across `bundle`."""
    dep = env.dep
    total_rate = 0.0
    for p, v in bundle.items():
        pkg_index = pkg_indices.get(p)
        if pkg_index is None:
            pkg_index = _build_package_index(
                snapshot.releases.get(p, ()), snapshot.advisories.get(p, ()), day
            )
            pkg_indices[p] = pkg_index

        rels = pkg_index.releases
        v_idx = bisect_left(rels, v)
        if v_idx >= len(rels) or rels[v_idx] != v:
            continue
        new_mask = pkg_index.masks[v_idx]

        open_list = by_pkg.get(p)
        open_mask = 0
        if open_list:
            closed: list[tuple[Advisory, int]] = []
            for adv, fb in open_list:
                b_idx = pkg_index.bit_of.get(adv.advisory_id)
                if b_idx is not None:
                    bit = 1 << b_idx
                    open_mask |= bit
                    if not (new_mask & bit):
                        closed.append((adv, fb))
            if closed:
                total_rate += _effective_rate(dep.criticality, closed, day, gap)

        # Penalize any advisories newly opened by upgrading `p` to `v`.
        newly_opened_mask = new_mask & ~open_mask
        if newly_opened_mask:
            opened: list[tuple[Advisory, int]] = []
            for adv in snapshot.advisories.get(p, ()):
                b_idx = pkg_index.bit_of.get(adv.advisory_id)
                if b_idx is not None and (newly_opened_mask & (1 << b_idx)):
                    # Approximate default fix_by from severity when newly opened.
                    sev = adv.severity
                    fb_days = 7 if sev >= 90 else (30 if sev >= 70 else (90 if sev >= 40 else 180))
                    opened.append((adv, day + fb_days))
            if opened:
                total_rate -= _effective_rate(dep.criticality, opened, day, gap)

    return total_rate


def _next_window_gap(windows: frozenset[int], day: int) -> int:
    gap = 1
    while gap <= 7 and ((day + gap) % 7) not in windows:
        gap += 1
    return gap


def _find_repair_bundle(
    env: _DepEnv,
    base_upgrades: dict[PackageKey, Version],
    paid_slots: set,
    rem_slots: int,
    target_pkg: PackageKey,
    closers: Sequence[Version],
    max_nodes: int = _BUNDLE_MAX_NODES,
    prefer_newest: bool = True,
    budget: list[int] | None = None,
) -> dict[PackageKey, Version] | None:
    """Bounded iterative-deepening dependency repair for Rule 3/4."""
    if not closers or (budget is not None and budget[0] <= 0):
        return None
    dep_id = env.dep.deployment_id
    running0 = env.running
    target_cands = env.equiv_versions(
        target_pkg, closers, paid_slots, require_paid=(rem_slots == 0), preserve_order=True
    )
    if not target_cands:
        return None

    if not env.has_deps:
        return {target_pkg: target_cands[0]}

    node_cap = max_nodes if budget is None else min(max_nodes, budget[0])
    nodes = 0

    def dfs(
        chosen: dict[PackageKey, Version],
        eff: dict[PackageKey, Version],
        moved: set[PackageKey],
        extra_cost: int,
        max_depth: int,
        seen: set[frozenset],
    ) -> dict[PackageKey, Version] | None:
        nonlocal nodes
        if nodes >= node_cap:
            return None
        nodes += 1

        state_key = frozenset(chosen.items())
        if state_key in seen:
            return None
        seen.add(state_key)

        prob = env.broken(eff, moved)
        if prob is None:
            return dict(chosen)

        if len(chosen) >= max_depth:
            return None

        holder, req = prob
        dep_pkg = req.package
        need_paid = extra_cost >= rem_slots
        options: list[tuple[PackageKey, Version]] = []

        if dep_pkg in running0 and dep_pkg not in moved:
            dep_rels = env.req_options(dep_pkg, req)
            for v in env.equiv_versions(
                dep_pkg, dep_rels, paid_slots, require_paid=need_paid, prefer_newest=prefer_newest
            ):
                options.append((dep_pkg, v))

        if holder not in moved:
            for v in env.equiv_versions(
                holder, env.valid_newer(holder), paid_slots, require_paid=need_paid, prefer_newest=prefer_newest
            ):
                options.append((holder, v))

        for p, v in options:
            add_cost = 0 if _slot_key(dep_id, p, v) in paid_slots else 1
            if extra_cost + add_cost > rem_slots:
                continue
            prev_v = eff[p]
            chosen[p] = v
            eff[p] = v
            moved.add(p)
            res = dfs(chosen, eff, moved, extra_cost + add_cost, max_depth, seen)
            if res is not None:
                return res
            del chosen[p]
            eff[p] = prev_v
            moved.remove(p)
            if nodes >= node_cap:
                return None
        return None

    max_depth = min(len(running0) - len(base_upgrades), rem_slots + len(running0))
    found_bundle: dict[PackageKey, Version] | None = None
    for depth in range(1, max_depth + 1):
        seen: set[frozenset] = set()
        for v in target_cands:
            add_cost = 0 if _slot_key(dep_id, target_pkg, v) in paid_slots else 1
            if add_cost > rem_slots:
                continue
            eff = dict(running0)
            eff.update(base_upgrades)
            eff[target_pkg] = v
            moved = set(base_upgrades) | {target_pkg}
            res = dfs({target_pkg: v}, eff, moved, add_cost, depth, seen)
            if res is not None:
                found_bundle = res
                break
            if nodes >= node_cap:
                break
        if found_bundle is not None or nodes >= node_cap:
            break
    if budget is not None:
        budget[0] = max(0, budget[0] - nodes)
    return found_bundle


def _best_closing_candidates(
    pkg_index: _PackageIndex,
    running: Version,
    open_list: list[tuple[Advisory, int]],
    day: int,
    valid_set: set[Version] | None,
) -> list[Version]:
    """Closing versions ordered from lowest residual loss (newest first on ties) to highest."""
    releases = pkg_index.releases
    start = bisect_right(releases, running)
    if start >= len(releases):
        return []

    open_mask = 0
    overdue_mask = 0
    for adv, fb in open_list:
        b_idx = pkg_index.bit_of.get(adv.advisory_id)
        if b_idx is not None:
            bit = 1 << b_idx
            open_mask |= bit
            if day > fb:
                overdue_mask |= bit

    if (pkg_index.suffix_and[start] & open_mask) == open_mask:
        return []

    scored: list[tuple[int, int, Version]] = []
    for base_loss, neg_idx, mask in pkg_index.by_loss:
        rel_idx = -neg_idx
        if rel_idx < start or (open_mask & ~mask) == 0:
            continue
        ver = releases[rel_idx]
        if valid_set is not None and ver not in valid_set:
            continue
        loss = base_loss
        if overdue_mask:
            ov_bits = overdue_mask & mask
            ov_factor = _OVERDUE_FACTOR - 1
            while ov_bits:
                lsb = ov_bits & -ov_bits
                loss += ov_factor * pkg_index.adv_base[lsb.bit_length() - 1]
                ov_bits ^= lsb
        scored.append((loss, neg_idx, ver))
    if not scored:
        return []
    scored.sort()
    # Expand each loss bucket with all valid closing versions sharing that mask?
    # Note: by_loss keeps only the newest release per mask, which is ideal for shared-slot
    # convergence and single-class optimality; include all valid closing versions only if needed.
    return [ver for _, _, ver in scored]


def plan(snapshot: Snapshot, day: int, slots: int) -> list[tuple[str, PackageKey, Version]]:
    """Choose upgrades for `day` obeying Stage 3 rules (dependency-aware, shared slots)."""
    if slots <= 0:
        return []

    by_id: dict[str, Advisory] = {}
    for adv_list in snapshot.advisories.values():
        for adv in adv_list:
            by_id[adv.advisory_id] = adv

    pkg_indices: dict[PackageKey, _PackageIndex] = {}
    pkg_summaries: dict[PackageKey, _PkgReqSummary] = {}
    target_cache: dict[tuple[PackageKey, int, int, int], int] = {}
    weekday = day % 7

    dep_envs: dict[str, _DepEnv] = {}
    dep_by_pkg: dict[str, dict[PackageKey, list[tuple[Advisory, int]]]] = {}
    dep_gaps: dict[str, int] = {}

    # (dep_id, bundle_items_sorted_tuple, net_rate, gap)
    _UnitMember = tuple[str, tuple[tuple[PackageKey, Version], ...], float, int]
    plain_units: list[tuple[frozenset, list[_UnitMember]]] = []
    shared_groups: dict[frozenset, list[_UnitMember]] = {}
    phase1_budget = [_PLAN_MAX_REPAIR_NODES]

    for dep in snapshot.deployments:
        if weekday not in dep.windows or not dep.fix_by or _is_frozen(dep, day):
            continue

        dep_id = dep.deployment_id
        env = _DepEnv(dep, snapshot, pkg_summaries)
        dep_envs[dep_id] = env
        gap = _next_window_gap(dep.windows, day)
        dep_gaps[dep_id] = gap

        by_pkg: dict[PackageKey, list[tuple[Advisory, int]]] = {}
        for adv_id, fb in dep.fix_by.items():
            adv = by_id.get(adv_id)
            if adv is not None and adv.package in dep.packages:
                by_pkg.setdefault(adv.package, []).append((adv, fb))
        dep_by_pkg[dep_id] = by_pkg
        seen_dep_bundles: set[tuple] = set()

        for pkg, open_list in by_pkg.items():
            pkg_index = pkg_indices.get(pkg)
            if pkg_index is None:
                pkg_index = _build_package_index(
                    snapshot.releases.get(pkg, ()), snapshot.advisories.get(pkg, ()), day
                )
                pkg_indices[pkg] = pkg_index

            bundle: dict[PackageKey, Version] | None = None
            net_rate = 0.0

            if not env.has_deps:
                chosen = _choose_target(
                    pkg, dep.packages[pkg], open_list, pkg_index, day, target_cache
                )
                if chosen is None:
                    continue
                _, target, closed, _, _ = chosen
                bundle = {pkg: target}
                net_rate = _effective_rate(dep.criticality, closed, day, gap)
            else:
                valid_seq = env.valid_newer(pkg)
                if not valid_seq:
                    continue
                valid_set = set(valid_seq)

                # Try optimal Stage-2 target first if valid alone.
                chosen = _choose_target(
                    pkg, dep.packages[pkg], open_list, pkg_index, day, target_cache
                )
                if chosen is not None and chosen[1] in valid_set:
                    target = chosen[1]
                    eff = dict(env.running)
                    eff[pkg] = target
                    if env.broken(eff, {pkg}) is None:
                        bundle = {pkg: target}
                        net_rate = _effective_rate(dep.criticality, chosen[2], day, gap)

                # Otherwise check best single-upgrade valid candidate and/or dependency repair bundle.
                if bundle is None:
                    cands = _best_closing_candidates(
                        pkg_index, dep.packages[pkg], open_list, day, valid_set
                    )
                    if not cands:
                        open_mask = 0
                        for adv, _ in open_list:
                            b_idx = pkg_index.bit_of.get(adv.advisory_id)
                            if b_idx is not None:
                                open_mask |= 1 << b_idx
                        rels = pkg_index.releases
                        start = bisect_right(rels, dep.packages[pkg])
                        cands = [
                            rels[i]
                            for i in range(len(rels) - 1, start - 1, -1)
                            if rels[i] in valid_set and (open_mask & ~pkg_index.masks[i]) != 0
                        ]
                    if not cands:
                        continue

                    eff = dict(env.running)
                    single_bundle: dict[PackageKey, Version] | None = None
                    for v in cands:
                        eff[pkg] = v
                        if env.broken(eff, {pkg}) is None:
                            single_bundle = {pkg: v}
                            break
                        eff[pkg] = env.running[pkg]

                    repair_bundle: dict[PackageKey, Version] | None = None
                    if (single_bundle is None or cands[0] != single_bundle[pkg]) and phase1_budget[0] > 0:
                        top_cands = cands[:4]
                        repair_bundle = _find_repair_bundle(
                            env,
                            {},
                            set(),
                            slots,
                            pkg,
                            top_cands,
                            max_nodes=_BUNDLE_MAX_NODES,
                            budget=phase1_budget,
                        )

                    if repair_bundle is not None and single_bundle is not None:
                        s_rate = _net_bundle_rate(env, single_bundle, by_pkg, pkg_indices, snapshot, day, gap)
                        r_rate = _net_bundle_rate(env, repair_bundle, by_pkg, pkg_indices, snapshot, day, gap)
                        if (r_rate / len(repair_bundle)) > s_rate:
                            bundle = repair_bundle
                            net_rate = r_rate
                        else:
                            bundle = single_bundle
                            net_rate = s_rate
                    elif repair_bundle is not None:
                        bundle = repair_bundle
                        net_rate = _net_bundle_rate(env, bundle, by_pkg, pkg_indices, snapshot, day, gap)
                    elif single_bundle is not None:
                        bundle = single_bundle
                        net_rate = _net_bundle_rate(env, bundle, by_pkg, pkg_indices, snapshot, day, gap)

            if bundle is None or net_rate <= 0.0:
                continue

            items = tuple(sorted(bundle.items()))
            if items in seen_dep_bundles:
                continue
            seen_dep_bundles.add(items)
            member: _UnitMember = (dep_id, items, net_rate, gap)
            if pkg[0] == "plain":
                s_keys = frozenset((dep_id, p, v) for p, v in items)
                plain_units.append((s_keys, [member]))
            else:
                s_keys = frozenset(items)
                shared_groups.setdefault(s_keys, []).append(member)

    all_units: list[tuple[frozenset, list[_UnitMember]]] = plain_units + list(shared_groups.items())

    upgrades: list[tuple[str, PackageKey, Version]] = []
    dep_upgrades: dict[str, dict[PackageKey, Version]] = {}
    paid_slots: set = set()

    if all_units:
        total_possible_slots = sum(len(s_keys) for s_keys, _ in all_units)
        unit_records: list[tuple[float, float, frozenset, list[_UnitMember]]] = []
        for s_keys, members in all_units:
            tot_rate = sum(m[2] for m in members)
            eff_gap = sum(m[2] * m[3] for m in members) / tot_rate if tot_rate > 0.0 else 1.0
            unit_rate = tot_rate / len(s_keys)
            unit_records.append((unit_rate, eff_gap, s_keys, members))

        unit_records.sort(key=lambda r: (-r[0], -len(r[3]), r[3][0][0]))

        if total_possible_slots > slots:
            cum = 0
            ref_rate = unit_records[-1][0] * _REF_MULT
            for u_rate, _, s_keys, _ in unit_records:
                cum += len(s_keys)
                if cum >= slots:
                    ref_rate = u_rate * _REF_MULT
                    break

            def unit_score(rec: tuple[float, float, frozenset, list[_UnitMember]]):
                u_rate, eg, _, members = rec
                diff = u_rate - ref_rate
                if diff > 0.0:
                    return -(eg * diff), members[0][0], members[0][1]
                return -diff, members[0][0], members[0][1]

            unit_records.sort(key=unit_score)

        # Commit selected units in priority order, checking slot budget and Rule 3 compatibility.
        for _, _, s_keys, members in unit_records:
            rem_slots = slots - len(paid_slots)
            need_keys = s_keys - paid_slots
            if len(need_keys) > rem_slots:
                continue

            valid_members: list[tuple[str, list[tuple[PackageKey, Version]]]] = []
            needed_for_valid: set = set()
            for dep_id, items, _, _ in members:
                du = dep_upgrades.setdefault(dep_id, {})
                # Check if all items not yet in du can join du cleanly.
                conflict = False
                new_items: list[tuple[PackageKey, Version]] = []
                for p, v in items:
                    if p in du:
                        if du[p] != v:
                            conflict = True
                            break
                    else:
                        new_items.append((p, v))
                if conflict or not new_items:
                    continue
                env = dep_envs[dep_id]
                if env.has_deps and du:
                    eff = dict(env.running)
                    eff.update(du)
                    for p, v in new_items:
                        eff[p] = v
                    moved = set(du) | {p for p, _ in new_items}
                    if env.broken(eff, moved) is not None:
                        continue
                valid_members.append((dep_id, new_items))
                for p, v in new_items:
                    sk = _slot_key(dep_id, p, v)
                    if sk not in paid_slots:
                        needed_for_valid.add(sk)

            if valid_members and len(needed_for_valid) <= rem_slots:
                for dep_id, new_items in valid_members:
                    du = dep_upgrades[dep_id]
                    for p, v in new_items:
                        du[p] = v
                        paid_slots.add(_slot_key(dep_id, p, v))
                        upgrades.append((dep_id, p, v))

    # Free shared-slot pass (when slots are full or after initial pass):
    # Add zero-slot shared upgrades with strict net risk reduction and Rule 3 validity.
    if paid_slots:
        paid_by_pkg: dict[PackageKey, list[Version]] = {}
        for sk in paid_slots:
            if len(sk) == 2:
                paid_by_pkg.setdefault(sk[0], []).append(sk[1])
        if paid_by_pkg:
            for p in paid_by_pkg:
                paid_by_pkg[p].sort(reverse=True)
            for dep_id, by_pkg in dep_by_pkg.items():
                env = dep_envs[dep_id]
                du = dep_upgrades.setdefault(dep_id, {})
                for pkg, open_list in by_pkg.items():
                    if pkg[0] == "plain" or pkg in du:
                        continue
                    opts = paid_by_pkg.get(pkg)
                    if not opts:
                        continue
                    pkg_index = pkg_indices[pkg]
                    running = env.running[pkg]
                    open_mask = 0
                    overdue_mask = 0
                    for adv, fb in open_list:
                        b_idx = pkg_index.bit_of.get(adv.advisory_id)
                        if b_idx is not None:
                            bit = 1 << b_idx
                            open_mask |= bit
                            if day > fb:
                                overdue_mask |= bit
                    cur_loss = _mask_loss(open_mask, overdue_mask, pkg_index.adv_base)
                    best_v = None
                    best_loss = cur_loss
                    for v in opts:
                        if v <= running:
                            break
                        v_idx = bisect_left(pkg_index.releases, v)
                        if v_idx >= len(pkg_index.releases) or pkg_index.releases[v_idx] != v:
                            continue
                        mask = pkg_index.masks[v_idx]
                        if (open_mask & ~mask) == 0:
                            continue
                        res_loss = _mask_loss(mask, overdue_mask, pkg_index.adv_base)
                        if res_loss >= best_loss:
                            continue
                        if env.has_deps:
                            eff = dict(env.running)
                            eff.update(du)
                            eff[pkg] = v
                            moved = set(du) | {pkg}
                            if env.broken(eff, moved) is not None:
                                continue
                        best_loss = res_loss
                        best_v = v
                    if best_v is not None:
                        du[pkg] = best_v
                        upgrades.append((dep_id, pkg, best_v))

    # Rule 4 strict guarantee pass: if fewer than `slots` slots are used, ensure no
    # open exposure on any eligible deployment can be closed by ANY Rule-3-valid upgrade
    # set of that deployment fitting in the remaining slots.
    if len(paid_slots) < slots and dep_envs:
        dep_epoch: dict[str, int] = {d_id: 0 for d_id in dep_envs}
        shared_epoch = 0
        failed_pair: dict[tuple[str, PackageKey], tuple[int, int, int]] = {}
        fallback_budget = [_PLAN_MAX_REPAIR_NODES]

        while len(paid_slots) < slots:
            rem_slots = slots - len(paid_slots)
            added_any = False

            for dep_id, by_pkg in dep_by_pkg.items():
                if len(paid_slots) >= slots:
                    break
                env = dep_envs[dep_id]
                if env.has_deps and fallback_budget[0] <= 0:
                    continue
                du = dep_upgrades.setdefault(dep_id, {})

                for pkg, open_list in by_pkg.items():
                    if pkg in du:
                        continue
                    rem_slots = slots - len(paid_slots)
                    if rem_slots == 0:
                        break
                    state_sig = (dep_epoch[dep_id], shared_epoch, rem_slots)
                    if failed_pair.get((dep_id, pkg)) == state_sig:
                        continue

                    pkg_index = pkg_indices[pkg]
                    running = env.running[pkg]
                    open_mask = 0
                    for adv, _ in open_list:
                        b_idx = pkg_index.bit_of.get(adv.advisory_id)
                        if b_idx is not None:
                            open_mask |= 1 << b_idx

                    valid_seq = env.valid_newer(pkg)
                    if not valid_seq:
                        failed_pair[(dep_id, pkg)] = state_sig
                        continue

                    # Collect ALL closing released versions (lowest loss first), because Rule 4
                    # forbids leaving slots unused even if every closing version opens another advisory.
                    rels = pkg_index.releases
                    start = bisect_right(rels, running)
                    valid_set = set(valid_seq) if env.has_deps else None
                    closers_scored: list[tuple[int, int, Version]] = []
                    for i in range(start, len(rels)):
                        v = rels[i]
                        if valid_set is not None and v not in valid_set:
                            continue
                        if (open_mask & ~pkg_index.masks[i]) != 0:
                            loss = _mask_loss(pkg_index.masks[i], 0, pkg_index.adv_base)
                            closers_scored.append((loss, -i, v))
                    if not closers_scored:
                        failed_pair[(dep_id, pkg)] = state_sig
                        continue
                    closers_scored.sort()
                    closers = [v for _, _, v in closers_scored]

                    bundle: dict[PackageKey, Version] | None = None
                    if not env.has_deps:
                        bundle = {pkg: closers[0]}
                    elif fallback_budget[0] > 0:
                        bundle = _find_repair_bundle(
                            env,
                            du,
                            paid_slots,
                            rem_slots,
                            pkg,
                            closers,
                            max_nodes=_FALLBACK_MAX_NODES,
                            budget=fallback_budget,
                        )
                    if bundle is not None:
                        new_shared = False
                        for p, v in bundle.items():
                            du[p] = v
                            sk = _slot_key(dep_id, p, v)
                            if sk not in paid_slots and p[0] != "plain":
                                new_shared = True
                            paid_slots.add(sk)
                            upgrades.append((dep_id, p, v))
                        dep_epoch[dep_id] += 1
                        if new_shared:
                            shared_epoch += 1
                        added_any = True
                        break
                    failed_pair[(dep_id, pkg)] = state_sig

                if added_any and len(paid_slots) >= slots:
                    break

            if not added_any:
                break

    return upgrades
