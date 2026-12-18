# Stage 2 requirement ledger (spec: stage-2.md)

All stage 1 rows (ledger/stage-1.md, 1-73) stay in force; "package" now means a package in its ecosystem.

## Ecosystems
80 MUST Four ecosystems plain, wren, heron, crane; a package is (ecosystem, name); same name in two ecosystems is two packages; a deployment may run both.
81 MUST Release, advisory and each scan entry may carry "ecosystem" (default plain); any other value 422.
82 MUST Every record naming a package carries "ecosystem": release, advisory, deployment packages, exposure, plan upgrade, yank.
83 MUST Deployment packages ordered by ecosystem name, then package name.
84 MUST GET /exposures takes ecosystem=<one of four>; any other value 422.

## Versions
85 MUST Where a version is expected, text that is not a version of the package's ecosystem, or longer than 64 chars: 422. Range bounds use the advisory's ecosystem.
86 MUST Equal-in-order versions are the same version in every rule (release duplicate, scan match, ranges, yank, plan).
87 MUST Records keep the text as written: release as released, ranges as published, deployment/exposure version as latest scan wrote, upgrade as the plan wrote.
88 MUST "number" = decimal, at most 9 digits, no leading zero.
89 MUST plain as stage 1.
90 MUST wren syntax: M.m.p[-pre][+build]; identifiers [0-9A-Za-z-]+ dot separated; all-digit pre-release identifier must be a number.
91 MUST wren order: core; release newer than pre-release; identifier by identifier (numeric as numbers, alphanumeric as strings, numeric NEWER than alphanumeric); prefix older; build ignored.
92 MUST heron syntax: [epoch!]1..5 numbers[aN|bN|rcN|.postN|.devN], nothing else.
93 MUST heron order: epoch; release zero-padded; .dev < a < b < rc < none < .post; then suffix number.
94 MUST crane syntax: [epoch:]upstream[-revision]; upstream starts with a digit; parts [0-9A-Za-z.+~]+; digit runs <= 9, leading zeros allowed; no revision = 0.
95 MUST crane order: epoch, upstream, revision; alternating non-digit/digit runs; digit runs numeric (empty 0); non-digit: ~ < end of run < letters < . < +.

## Plans
96 MUST In wren/heron/crane, upgrades of one package to one version share one slot; each plain upgrade takes its own.
97 MUST Plan takes at most `slots` slots, at most one upgrade per deployment and package.
98 MUST Fewer than `slots` slots used only when no further allowed upgrade (free shared ones included) would close an open exposure.
99 MUST No upgrade to a yanked release; no upgrade of a deployment frozen on the plan's day; only released versions newer than running.
100 MEASURE Quarter loss (test/world_2.py) below the stage 2 starting policy on several seeds.

## Yanks, freezes, upgrade from stage 1
101 MUST POST /yanks (feed): ecosystem optional, 200 {"yank":{ecosystem,package,version as released,day}}.
102 MUST Unreleased version 409 unknown_release; already yanked 409 already_yanked; Idempotency-Key as stage 1; scans may still report a yanked release.
103 MUST POST /freezes (team own, ops): from >= day, until >= from (else 422); 201 {"freeze":{deployment_id,from,until,day}}.
104 MUST Unknown deployment or another team's: 404 not_found; Idempotency-Key as stage 1.
105 MUST Frozen on every day from..until of each freeze (inclusive).
106 MUST /_test/import accepts a stage-1 export: all packages plain, quarter continues.
107 MUST A response completed before the export is repeated exactly as it was (and its key/body still recognised).
108 MUST Stage 2 export/import and restart keep ecosystems, yanks, freezes.

## Dashboard
109 MUST GET /dashboard: no token, served by the service, loads nothing from another host.
110 MUST data-testids: dashboard-token, dashboard-open, dashboard-refresh (keeps token and filter), dashboard-error.
111 MUST dashboard-error visible with a message when the token is not the ops token, with no part of the fleet shown; otherwise absent or hidden.
112 MUST summary-day, summary-open-exposures, summary-overdue, summary-exploited-open, summary-risk: plain decimal integers equal to GET /summary.
113 MUST exposures-ecosystem select with values "", plain, wren, heron, crane; choosing shows matching exposures.
114 MUST exposures container: children are the first 50 exposures of GET /exposures for the filter, in order.
115 MUST Rows exposure-{d}/{a} with -package ("heron libz"), -version, -due (fix_by integer), -state (exploited, else overdue, else open).
116 MUST Before dashboard-open succeeds no summary-* or exposure-* element is visible.
117 SHOULD Coherent, presentation-ready, responsive phone to desktop, labelled controls, keyboard use with visible focus, clear loading/empty/error states, no console errors.

## Limits and regressions
118 MEASURE Stage 1 limits (row 10) hold with four ecosystems, yanks and freezes at max volume.
119 MUST stage-1/ is unchanged; stage-2 passes the stage 1 cases.

## Recorded readings
- POST /freezes: deployment_id is in the body, so its 404 is a state check (after key and stale_time); malformed id syntax is 422.
- ecosystem="" as a query value is "any other value": 422. The dashboard omits the parameter for "every ecosystem".
- The idempotency fingerprint is of the body as sent (no defaults filled in), so stage-1 keys still match.

## Close (stage-2/ final at c1a5bf652494fa9a007bae31c39b8ce820b7e99b)
- Verifier ACCEPT, all MUST rows pass: acceptance/reports/s2/c1a5bf6/verdict.md; isolated checks r2-s2-3: stages 1 and 2 pass, claimed stage 2.
- Reviewer: static review of the service (rows 80-99, 101-109, 119), no defects. Lead: planner and dashboard accepted (code and screenshots).
- Row 100: loss 55-64% below the stage 2 starting policy (seeds 1-3). Row 118: max 0.68 s with 50 plans at once.
- The computer slept from about 17:30 to 21:08 during this stage; unfinished runs were repeated afterwards.
