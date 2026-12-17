# Stage 2 ledger (rows 101+). Stage-1 rows 1-52 and the stage-1 spec continue to apply, with the changes below.

Base: stage-2/ is a copy of accepted stage-1 revision e945f71 (repo rev 6b3c981). (choice) = lead's reading of an ambiguity.

## Ecosystems
101 MUST `ecosystem` optional on release, advisory, scan-package entry, yank; absent = `plain`; any other value than plain|wren|heron|crane (incl. non-string, null) -> 422.
102 MUST A package is (ecosystem, name) everywhere: release uniqueness (already_released), unknown_release, scan duplicate detection (same name in two ecosystems is fine; same (eco,name) twice -> 422), advisory ranges apply only to packages of the advisory's ecosystem, exposures, plans.
103 MUST Every record naming a package carries `ecosystem` beside it, always present (also "plain"): release, advisory, deployment `packages` entries, exposure, plan upgrade, yank.
104 MUST A deployment's `packages` sorted by ecosystem name then package name (string order).
105 MUST `GET /exposures?ecosystem=` filters to that ecosystem; other value -> 422 (decided with the other query validation); combines with deployment_id/limit/after; order unchanged (deployment_id, advisory_id).

## Versions
106 MUST Each ecosystem has its own syntax; text that is not a version of the package's ecosystem, or longer than 64 chars, -> 422 in a release, a range bound (in the advisory's ecosystem), a scan entry, a yank.
107 MUST plain = stage 1 (MAJOR.MINOR.PATCH, numbers <= 9 digits, no leading zero).
108 MUST wren: MAJOR.MINOR.PATCH[-prerelease][+build]; identifiers [0-9A-Za-z-]+, dot separated, non-empty; numeric-only pre-release identifier must be a number (<=9 digits, no leading zero); order per spec (release > any pre-release of same triple; identifier-wise compare; numeric < alphanumeric; shorter prefix older; build ignored).
109 MUST heron: [epoch!]release[suffix]; epoch number; release 1..5 numbers dot-separated; at most one suffix: a|b|rc + number, or .post|.dev + number; order: epoch, release (shorter padded with zeros), suffix kind .dev < a < b < rc < none < .post, then suffix number.
110 MUST crane: [epoch:]upstream[-revision]; upstream starts with a digit, chars [0-9A-Za-z.+~]; revision [0-9A-Za-z.+~]+; digit runs <= 9 digits, leading zeros allowed; missing revision = "0"; order: epoch, upstream, revision using alternating non-digit/digit runs; digit runs numeric (empty = 0); non-digit runs char by char with `~` < end-of-run < letters < `.` < `+`. (choice: the epoch/revision split is at the first `:` and the LAST `-`; a revision may not contain `-`.)
111 MUST "Same version" = neither older. Releases, yanks, scans and ranges compare by this order: a second release of the same version in other text -> 409 already_released; a scan/yank naming a different text of a released version matches it; "newer than running" is strict order.
112 MUST Records keep version text as written: release as released; ranges as published; deployment packages and exposure `version` as the LATEST scan wrote; plan upgrade and yank answer as the RELEASE was released.
113 MUST Range with two bounds needs introduced older than fixed in the ecosystem's order (same version or reversed -> 422).

## Plans
114 MUST Slot counting: upgrades of one wren/heron/crane package to the same version (any number of deployments) share ONE slot; every upgrade of a plain package takes its own slot. Rules 3 and 4 count slots: at most `slots` slots used; at most one upgrade per deployment+package.
115 MUST Rule 4 with shared slots: fewer than `slots` slots only when no further allowed upgrade (that fits) would close an open exposure. (Upgrades joining an already-planned shared slot cost nothing and must be added whenever they close an exposure.)
116 MEASURE Quarter loss <= §starting-policy baseline (every package in its ecosystem, ecosystem order, slot counting, no frozen deployment, no yanked release; version = oldest that closes the exposure and keeps slots within limit; exposures no such version closes are passed over, walk continues to end of list; upgrade names the release as released). Better: exploit slot sharing (value per slot across deployments).

## Yanks
117 MUST `POST /yanks` (feed only; others 403) `{ecosystem?, package, version, day}` + Idempotency-Key -> 200 `{"yank": {ecosystem, package, version (as released), day}}`. Not released -> 409 unknown_release; already yanked (same version) -> 409 already_yanked. Validation 422, stale_time, replay, raise highest day as for other writes.
118 MUST From the yank on, no plan upgrades to a yanked release. A scan may still report a yanked release (no unknown_release). Yank changes nothing a deployment runs and no exposure.

## Freezes
119 MUST `POST /freezes` (team for own deployments, ops; feed/scanner 403) `{deployment_id, from, until, day}` + Idempotency-Key -> 201 `{"freeze": {deployment_id, from, until, day}}`. from >= day, until >= from, all ints >= 0 else 422; unknown deployment, or another team's to a team -> 404 (choice: decided like /tokens team_id: after body validation, key replay and stale_time). Raises highest day on 201.
120 MUST Deployment frozen on every day from..until inclusive of each freeze; a plan for a frozen day has no upgrade of it, even if windows include the day. (A freeze affects only plans of those days.)

## Upgrade (import of stage-1 export)
121 MUST `POST /_test/import` also accepts a document exported by the stage-1 service (e945f71 format; builder keeps that parser): all packages plain; quarter continues (releases, advisories, scans, exposures with same opened_day/fix_by, plans, changes, tokens, highest day, keys); responses completed before the export are repeated EXACTLY as they were (i.e. stage-1 bodies without `ecosystem`). Stage-1 plan responses are accepted by shape and rules 3/4, NOT by recomputing with the current planner. Invalid/foreign doc still 422, nothing changed. Stage-2's own export/import round trip still identical.

## Dashboard
122 MUST `GET /dashboard` needs no token, served by the service itself, loads nothing from another host (no CDN, fonts, analytics), 200 text/html.
123 MUST data-testid: `dashboard-token` text input; `dashboard-open` button reads fleet with that token (GET /summary, GET /exposures with ops token) and shows it; `dashboard-refresh` button re-reads keeping token and ecosystem filter; `dashboard-error` visible with a message when token is not the ops token (empty, team, feed, scanner, unknown) and then NO summary/exposure element is shown; absent or hidden otherwise. Before a successful open no `summary-*` or `exposure-*` element is visible.
124 MUST `summary-day`, `summary-open-exposures`, `summary-overdue`, `summary-exploited-open`, `summary-risk`: the five /summary fields as plain decimal integers (no separators, no units).
125 MUST `exposures-ecosystem` is a `select` with exactly five options, values "" (all), plain, wren, heron, crane; choosing one shows matching exposures. `exposures` container's children are the rows: the FIRST 50 exposures of GET /exposures in the chosen ecosystem, in that order (limit=50). Row testids: `exposure-{deployment_id}/{advisory_id}`, `...-package` ("heron libz"), `...-version` (exposure's version text), `...-due` (fix_by plain integer), `...-state` (`exploited` if exploited, else `overdue` if overdue, else `open`).
126 MUST Refresh keeps token + filter; after a failed open then a successful open the error disappears; after a successful open then bad token on refresh/open the fleet is not shown.
127 SHOULD UI is coherent and presentable: phone to desktop widths, clear loading/empty/error states, labelled controls (aria), keyboard operable, no console errors, escapes content (no HTML injection from ids/package names). Verifier posts screenshots at phone and desktop widths; lead judges.

## Overall
128 MUST All stage-1 MUST rows keep passing (regression), with the ecosystem fields added; limits as before (1 s, 50 concurrent, max volume now with ecosystem versions, durability across SIGKILL, idempotency keys incl. /yanks and /freezes).
129 MEASURE supplied harness, stage 2, isolated mode, passes.
