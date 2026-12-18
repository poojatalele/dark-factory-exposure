"""Dependency environment, AC-3 domain pruning, and propagation-based solver (Stage 3)."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

PackageKey = tuple[str, str]
Version = Any


@dataclass(frozen=True)
class Requirement:
    """A release works only with `package` at introduced <= version < fixed."""
    package: PackageKey
    introduced: Version | None
    fixed: Version | None


def holds(ver: Version | None, req: Requirement) -> bool:
    if ver is None:
        return False
    return (req.introduced is None or ver >= req.introduced) and (
        req.fixed is None or ver < req.fixed
    )


class PkgReqSummary:
    """Fleet-wide summary of which releases of a package carry requirements."""
    __slots__ = ("rel_req_indices", "has_any_reqs")

    def __init__(
        self, releases: Sequence[Version], pkg_reqs: Mapping[Version, tuple[Requirement, ...]]
    ) -> None:
        self.has_any_reqs = bool(pkg_reqs)
        entries: list[tuple[int, Version, tuple[Requirement, ...]]] = []
        if pkg_reqs and releases:
            for idx, v in enumerate(releases):
                reqs = pkg_reqs.get(v)
                if reqs:
                    entries.append((idx, v, reqs))
        self.rel_req_indices = entries


class DepEnv:
    """Lazy dependency metadata, AC-3 pruning, and equivalence classes for one deployment."""
    __slots__ = (
        "running",
        "releases",
        "requires",
        "pkg_summaries",
        "has_deps",
        "running_key",
        "shared_pkgs_sorted",
        "_start_idx",
        "_valid_cache",
        "_holders_of",
        "_running_on",
        "_running_incoming",
        "_in_bounds",
        "_deps_built",
        "_sig_cache",
        "_req_opts_cache",
    )

    def __init__(
        self,
        running: Mapping[PackageKey, Version],
        releases: Mapping[PackageKey, Sequence[Version]],
        requires: Mapping[PackageKey, Mapping[Version, tuple[Requirement, ...]]],
        pkg_summaries: dict[PackageKey, PkgReqSummary],
        running_key: tuple[tuple[PackageKey, Version], ...] | None = None,
    ) -> None:
        self.running = running
        self.releases = releases
        self.requires = requires
        self.pkg_summaries = pkg_summaries
        self.running_key = running_key
        self.shared_pkgs_sorted: tuple[PackageKey, ...] | None = None
        self._start_idx: dict[PackageKey, int] = {}
        self._valid_cache: dict[PackageKey, list[Version]] | None = None
        self._holders_of: dict[PackageKey, tuple[PackageKey, ...]] = {}
        self._running_on: dict[tuple[PackageKey, PackageKey], tuple[Requirement, ...]] = {}
        self._running_incoming: dict[PackageKey, list[tuple[PackageKey, Requirement]]] = {}
        self._in_bounds: dict[PackageKey, tuple[tuple[Version | None, Version | None], ...]] = {}
        self._deps_built = False
        self._sig_cache: dict[PackageKey, tuple[dict[Version, int], list[Version]]] = {}
        self._req_opts_cache: dict[tuple[PackageKey, Version | None, Version | None], list[Version]] = {}

        has_deps = False
        for pkg, cur_ver in running.items():
            summary = pkg_summaries.get(pkg)
            if summary is None:
                rels = releases.get(pkg, ())
                summary = PkgReqSummary(rels, requires.get(pkg, {}))
                pkg_summaries[pkg] = summary
            if summary.has_any_reqs:
                rels = releases.get(pkg, ())
                start = bisect_right(rels, cur_ver)
                self._start_idx[pkg] = start
                cur_reqs = requires.get(pkg, {}).get(cur_ver)
                if cur_reqs:
                    has_deps = True
                    for req in cur_reqs:
                        self._running_incoming.setdefault(req.package, []).append((pkg, req))
                elif summary.rel_req_indices and summary.rel_req_indices[-1][0] >= start:
                    has_deps = True
        self.has_deps = has_deps

    def _start_for(self, pkg: PackageKey) -> int:
        start = self._start_idx.get(pkg)
        if start is None:
            start = bisect_right(self.releases.get(pkg, ()), self.running[pkg])
            self._start_idx[pkg] = start
        return start

    def _ensure_deps(self) -> None:
        if self._deps_built:
            return
        self._deps_built = True
        running = self.running
        releases = self.releases
        requires = self.requires
        if self.running_key is None:
            self.running_key = tuple(sorted(running.items()))
        self.shared_pkgs_sorted = tuple(sorted(p for p in running if p[0] != "plain"))

        holders_set: dict[PackageKey, set[PackageKey]] = {}
        in_bounds: dict[PackageKey, set[tuple[Version | None, Version | None]]] = {}
        reqs_by_pkg_ver: dict[PackageKey, list[tuple[Version, tuple[Requirement, ...]]]] = {}
        has_req_rels: set[PackageKey] = set()

        for p, cur_ver in running.items():
            summary = self.pkg_summaries[p]
            if not summary.has_any_reqs:
                continue
            start = self._start_for(p)
            cur_reqs = requires.get(p, {}).get(cur_ver)
            if cur_reqs:
                by_target: dict[PackageKey, list[Requirement]] = {}
                for req in cur_reqs:
                    if req.package in running:
                        holders_set.setdefault(req.package, set()).add(p)
                        in_bounds.setdefault(req.package, set()).add((req.introduced, req.fixed))
                        by_target.setdefault(req.package, []).append(req)
                for target_q, rlist in by_target.items():
                    self._running_on[(p, target_q)] = tuple(rlist)

            if summary.rel_req_indices:
                entries = summary.rel_req_indices
                lo, hi = 0, len(entries)
                while lo < hi:
                    mid = (lo + hi) // 2
                    if entries[mid][0] < start:
                        lo = mid + 1
                    else:
                        hi = mid
                if lo < len(entries):
                    has_req_rels.add(p)
                    sub: list[tuple[Version, tuple[Requirement, ...]]] = []
                    for _, v, reqs in entries[lo:]:
                        sub.append((v, reqs))
                        for req in reqs:
                            if req.package in running:
                                holders_set.setdefault(req.package, set()).add(p)
                                in_bounds.setdefault(req.package, set()).add(
                                    (req.introduced, req.fixed)
                                )
                    reqs_by_pkg_ver[p] = sub

        for q, hs in holders_set.items():
            self._holders_of[q] = tuple(hs)
        for q, bs in in_bounds.items():
            self._in_bounds[q] = tuple(bs)

        # AC-3 fixed-point pruning on packages with candidate versions carrying requirements.
        pruned_sets: dict[PackageKey, set[Version]] = {}
        valid_lists: dict[PackageKey, Sequence[Version]] = {}

        def get_valid(q: PackageKey) -> Sequence[Version]:
            lst = valid_lists.get(q)
            if lst is not None:
                return lst
            rels = releases.get(q, ())
            start = self._start_for(q)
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
                        if holds(running[q], req):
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
            rels = releases.get(p, ())
            start = self._start_for(p)
            bad = pruned_sets.get(p)
            if not bad:
                self._valid_cache[p] = list(rels[start:])
            else:
                self._valid_cache[p] = [v for v in rels[start:] if v not in bad]

    def valid_newer(self, pkg: PackageKey) -> Sequence[Version]:
        if not self.has_deps:
            rels = self.releases.get(pkg, ())
            return rels[self._start_for(pkg):]
        self._ensure_deps()
        return self._valid_cache[pkg]

    def reqs_of(self, pkg: PackageKey, ver: Version) -> tuple[Requirement, ...]:
        return self.requires.get(pkg, {}).get(ver, ())

    def holders_of(self, pkg: PackageKey) -> tuple[PackageKey, ...]:
        self._ensure_deps()
        return self._holders_of.get(pkg, ())

    def running_reqs_on(self, holder: PackageKey, target: PackageKey) -> tuple[Requirement, ...]:
        return self._running_on.get((holder, target), ())

    def single_valid(self, pkg: PackageKey, ver: Version) -> bool:
        for req in self.requires.get(pkg, {}).get(ver, ()):
            if not holds(self.running.get(req.package), req):
                return False
        for _, req in self._running_incoming.get(pkg, ()):
            if not holds(ver, req):
                return False
        return True

    def broken(
        self, eff: dict[PackageKey, Version], moved: set[PackageKey]
    ) -> tuple[PackageKey, Requirement] | None:
        if not self.has_deps:
            return None
        for p in moved:
            for req in self.reqs_of(p, eff[p]):
                if not holds(eff.get(req.package), req):
                    return p, req
        for q in moved:
            qv = eff[q]
            for holder, req in self._running_incoming.get(q, ()):
                if holder not in moved and not holds(qv, req):
                    return holder, req
        return None

    def _compatible_with_fixed(
        self, pkg: PackageKey, ver: Version, fixed: dict[PackageKey, Version]
    ) -> bool:
        for req in self.reqs_of(pkg, ver):
            fv = fixed.get(req.package)
            if fv is not None and not holds(fv, req):
                return False
        for holder in self._holders_of.get(pkg, ()):
            hv = fixed.get(holder)
            if hv is not None:
                for req in self.reqs_of(holder, hv):
                    if req.package == pkg and not holds(ver, req):
                        return False
        return True

    def _rel_satisfies_target(
        self, pkg: PackageKey, ver: Version, target: PackageKey, target_ver: Version
    ) -> bool:
        for req in self.reqs_of(pkg, ver):
            if req.package == target and not holds(target_ver, req):
                return False
        return True

    def _get_sigs(self, pkg: PackageKey) -> tuple[dict[Version, int], list[Version]]:
        cached = self._sig_cache.get(pkg)
        if cached is not None:
            return cached
        self._ensure_deps()
        valid = self._valid_cache[pkg]
        n = len(valid)
        in_reqs = self._in_bounds.get(pkg, ())
        in_masks = [0] * n
        if in_reqs and n > 0:
            delta = [0] * (n + 1)
            for b_idx, (lo, hi) in enumerate(in_reqs):
                l_idx = 0 if lo is None else bisect_left(valid, lo)
                r_idx = n if hi is None else bisect_left(valid, hi)
                if l_idx < r_idx:
                    bit = 1 << b_idx
                    delta[l_idx] ^= bit
                    delta[r_idx] ^= bit
            cur_mask = 0
            for i in range(n):
                cur_mask ^= delta[i]
                in_masks[i] = cur_mask

        ver_to_id: dict[Version, int] = {}
        sig_ids: dict[tuple, int] = {}
        desc_reps: list[Version] = []
        seen_ids: set[int] = set()
        pkg_reqs = self.requires.get(pkg, {})
        for idx in range(n - 1, -1, -1):
            v = valid[idx]
            sig = (pkg_reqs.get(v, ()), in_masks[idx])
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
        valid = self.valid_newer(pkg)
        lo = 0 if req.introduced is None else bisect_left(valid, req.introduced)
        hi = len(valid) if req.fixed is None else bisect_left(valid, req.fixed)
        opts = list(valid[lo:hi]) if lo < hi else []
        self._req_opts_cache[key] = opts
        return opts

    def equiv_versions(
        self,
        pkg: PackageKey,
        versions: Sequence[Version],
        paid_by_pkg: Mapping[PackageKey, set[Version]],
        require_paid: bool = False,
        prefer_newest: bool = True,
        preserve_order: bool = False,
    ) -> list[Version]:
        """One representative per (reqs, incoming-bounds-satisfaction, paid-slot) class."""
        paid_set = paid_by_pkg.get(pkg)
        if not self.has_deps:
            if require_paid:
                return [v for v in versions if paid_set and v in paid_set]
            if not versions:
                return []
            if preserve_order:
                return [versions[0]]
            return [versions[-1] if prefer_newest else versions[0]]

        ver_to_id, desc_reps = self._get_sigs(pkg)
        is_shared = pkg[0] != "plain"
        if (
            not paid_by_pkg
            and not require_paid
            and not preserve_order
            and prefer_newest
            and versions is self._valid_cache[pkg]
        ):
            return desc_reps

        seen: set[int | tuple] = set()
        out: list[Version] = []
        seq = versions if preserve_order else (reversed(versions) if prefer_newest else versions)
        for v in seq:
            paid = bool(is_shared and paid_set and v in paid_set)
            if require_paid and not paid:
                continue
            sid = ver_to_id[v]
            key = (sid, v) if paid else sid
            if key not in seen:
                seen.add(key)
                out.append(v)
        return out


class SolveCache:
    """Fleet-wide cache of repair solves across identical deployment dependency states."""
    __slots__ = ("_entries",)

    def __init__(self) -> None:
        self._entries: dict[tuple, tuple[dict[PackageKey, Version] | None, int]] = {}

    def make_key(
        self,
        env: DepEnv,
        base_upgrades: dict[PackageKey, Version],
        paid_by_pkg: Mapping[PackageKey, set[Version]],
        target_pkg: PackageKey,
        target_cands: Sequence[Version],
        prefer_newest: bool,
    ) -> tuple:
        env._ensure_deps()
        base_key = tuple(sorted(base_upgrades.items())) if base_upgrades else ()
        if paid_by_pkg and env.shared_pkgs_sorted:
            dep_paid = tuple(
                (p, tuple(sorted(paid_by_pkg[p])))
                for p in env.shared_pkgs_sorted
                if p in paid_by_pkg
            )
        else:
            dep_paid = ()
        return (env.running_key, base_key, dep_paid, target_pkg, tuple(target_cands), prefer_newest)

    def lookup(
        self,
        key: tuple,
        rem_slots: int,
        paid_by_pkg: Mapping[PackageKey, set[Version]],
    ) -> tuple[bool, dict[PackageKey, Version] | None]:
        hit = self._entries.get(key)
        if hit is None:
            return False, None
        bundle, failed_at = hit
        if bundle is not None:
            cost = 0
            for p, v in bundle.items():
                if p[0] == "plain" or v not in paid_by_pkg.get(p, ()):
                    cost += 1
            if cost <= rem_slots:
                return True, dict(bundle)
            return False, None
        if rem_slots <= failed_at:
            return True, None
        return False, None

    def store(self, key: tuple, bundle: dict[PackageKey, Version] | None, rem_slots: int) -> None:
        prev = self._entries.get(key)
        if bundle is not None:
            self._entries[key] = (dict(bundle), -1)
        elif prev is None or (prev[0] is None and rem_slots > prev[1]):
            self._entries[key] = (None, rem_slots)


def _propagate(
    env: DepEnv,
    base_upgrades: dict[PackageKey, Version],
    paid_by_pkg: Mapping[PackageKey, set[Version]],
    rem_slots: int,
    fixed: dict[PackageKey, Version],
    forced_doms: dict[PackageKey, list[Version]],
    queue: list[PackageKey],
) -> bool:
    """Propagate forced requirements and narrow candidate domains until fixed point."""
    running = env.running
    while queue:
        p = queue.pop()
        v = fixed[p]

        # 1. Outgoing requirements of (p, v).
        for req in env.reqs_of(p, v):
            q = req.package
            if q not in running:
                return False
            if q in fixed:
                if not holds(fixed[q], req):
                    return False
            elif q in forced_doms:
                new_dom = [u for u in forced_doms[q] if holds(u, req)]
                if not new_dom:
                    return False
                if len(new_dom) == 1:
                    del forced_doms[q]
                    fixed[q] = new_dom[0]
                    queue.append(q)
                else:
                    forced_doms[q] = new_dom
            elif not holds(running[q], req):
                opts = [
                    u for u in env.req_options(q, req)
                    if env._compatible_with_fixed(q, u, fixed)
                ]
                if not opts:
                    return False
                if len(opts) == 1:
                    fixed[q] = opts[0]
                    queue.append(q)
                else:
                    forced_doms[q] = opts

        # 2. Incoming requirements ON p from running or forced/fixed holders.
        for h in env.holders_of(p):
            if h in fixed:
                for req in env.reqs_of(h, fixed[h]):
                    if req.package == p and not holds(v, req):
                        return False
            elif h in forced_doms:
                new_dom = [
                    u for u in forced_doms[h] if env._rel_satisfies_target(h, u, p, v)
                ]
                if not new_dom:
                    return False
                if len(new_dom) == 1:
                    del forced_doms[h]
                    fixed[h] = new_dom[0]
                    queue.append(h)
                else:
                    forced_doms[h] = new_dom
            else:
                broken_running = False
                for req in env.running_reqs_on(h, p):
                    if not holds(v, req):
                        broken_running = True
                        break
                if broken_running:
                    opts = [
                        u for u in env.valid_newer(h)
                        if env._compatible_with_fixed(h, u, fixed)
                    ]
                    if not opts:
                        return False
                    if len(opts) == 1:
                        fixed[h] = opts[0]
                        queue.append(h)
                    else:
                        forced_doms[h] = opts

        # 3. Exact lower-bound slot budget check.
        used = 0
        for pk, pv in fixed.items():
            if pk not in base_upgrades:
                if pk[0] == "plain" or pv not in paid_by_pkg.get(pk, ()):
                    used += 1
        for pk, dom in forced_doms.items():
            if pk[0] == "plain":
                used += 1
            else:
                pb = paid_by_pkg.get(pk)
                if not pb or not any(u in pb for u in dom):
                    used += 1
        if used > rem_slots:
            return False

    return True


def find_repair_bundle(
    env: DepEnv,
    base_upgrades: dict[PackageKey, Version],
    paid_by_pkg: Mapping[PackageKey, set[Version]],
    rem_slots: int,
    target_pkg: PackageKey,
    closers: Sequence[Version],
    max_branches: int = 500,
    prefer_newest: bool = True,
    cache: SolveCache | None = None,
) -> dict[PackageKey, Version] | None:
    """Constraint propagation + MRV DFS over equivalence classes for Rule 3/4."""
    if not closers:
        return None
    target_cands = env.equiv_versions(
        target_pkg, closers, paid_by_pkg, require_paid=(rem_slots == 0), preserve_order=True
    )
    if not target_cands:
        return None
    if not env.has_deps:
        return {target_pkg: target_cands[0]}

    cache_key: tuple | None = None
    if cache is not None:
        cache_key = cache.make_key(
            env, base_upgrades, paid_by_pkg, target_pkg, target_cands, prefer_newest
        )
        found, cached_res = cache.lookup(cache_key, rem_slots, paid_by_pkg)
        if found:
            return cached_res

    branches = 0
    seen: set[frozenset] = set()

    def fixed_cost(fixed: dict[PackageKey, Version]) -> int:
        c = 0
        for pk, pv in fixed.items():
            if pk not in base_upgrades and (pk[0] == "plain" or pv not in paid_by_pkg.get(pk, ())):
                c += 1
        return c

    def dfs(
        fixed: dict[PackageKey, Version],
        forced_doms: dict[PackageKey, list[Version]],
    ) -> dict[PackageKey, Version] | None:
        nonlocal branches
        if not forced_doms:
            return {k: v for k, v in fixed.items() if k not in base_upgrades}

        state_key = frozenset(fixed.items())
        if state_key in seen:
            return None
        seen.add(state_key)

        if branches >= max_branches:
            return None

        # MRV: branch on the forced package with fewest equivalence classes / versions.
        pkg = min(forced_doms, key=lambda k: len(forced_doms[k]))
        slack = rem_slots - fixed_cost(fixed)
        if slack < 0:
            return None
        cands = env.equiv_versions(
            pkg,
            forced_doms[pkg],
            paid_by_pkg,
            require_paid=(slack == 0),
            prefer_newest=prefer_newest,
        )
        if not cands:
            return None

        # Prefer already-paid shared versions first when available.
        pb = paid_by_pkg.get(pkg)
        if pkg[0] != "plain" and pb and len(cands) > 1:
            paid_opts = [v for v in cands if v in pb]
            if paid_opts:
                unpaid_opts = [v for v in cands if v not in pb]
                cands = paid_opts + unpaid_opts

        for v in cands:
            if branches >= max_branches:
                return None
            branches += 1
            new_fixed = dict(fixed)
            new_fixed[pkg] = v
            new_forced = {k: list(d) for k, d in forced_doms.items() if k != pkg}
            if _propagate(env, base_upgrades, paid_by_pkg, rem_slots, new_fixed, new_forced, [pkg]):
                res = dfs(new_fixed, new_forced)
                if res is not None:
                    return res
        return None

    result: dict[PackageKey, Version] | None = None
    target_pb = paid_by_pkg.get(target_pkg)
    ordered_targets = target_cands
    if target_pkg[0] != "plain" and target_pb and len(target_cands) > 1:
        paid_t = [v for v in target_cands if v in target_pb]
        if paid_t:
            ordered_targets = paid_t + [v for v in target_cands if v not in target_pb]

    for v in ordered_targets:
        add_cost = 0 if (target_pkg[0] != "plain" and target_pb and v in target_pb) else 1
        if add_cost > rem_slots:
            continue
        fixed0 = dict(base_upgrades)
        fixed0[target_pkg] = v
        forced0: dict[PackageKey, list[Version]] = {}
        if _propagate(env, base_upgrades, paid_by_pkg, rem_slots, fixed0, forced0, [target_pkg]):
            res = dfs(fixed0, forced0)
            if res is not None:
                result = res
                break
        if branches >= max_branches:
            break

    if cache is not None and cache_key is not None:
        # Only cache negative results if we completed without truncating at max_branches.
        if result is not None or branches < max_branches:
            cache.store(cache_key, result, rem_slots)
    return result
