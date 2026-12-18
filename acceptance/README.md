# Stage 1 acceptance (verifier) — black box, any base URL

    acceptance/serve.sh <rev> <new dir under band-work/checks> [port]   # rows 8, 9
    cd acceptance && export BASE_URL=http://127.0.0.1:18080 CONTAINER=r2-verifier-<rev>
    python3.12 -B run_cases.py                       # functional, state, kill, concurrency
    python3.12 -B killload_net.py r2-verifier-<rev>   # rows 11, 12: kill under load (image name)
    python3.12 -B volume.py                          # row 10
    <venv python> -B baseline.py 1 2 3 4 5           # row 61 (needs httpx; --largest)

Row 73 (readability) is not tested black-box.

## Stage 2

    STAGE_DIR=stage-2 acceptance/serve.sh <rev> <dir> 18120     # and stage-1 of the same rev for S1_URL
    STAGE=2 S1_URL=... <venv python> -B run_cases.py            # stage-1 regressions + cases_s2
    <venv python> -B dashboard.py <rev>                         # rows 109-117, screenshots in reports/s2/<rev>/
    STAGE=2 python3.12 -B volume.py                             # row 118
    <venv python> -B baseline2.py 1 2 3                         # row 100
    git diff --stat 7101238 <rev> -- stage-1                    # row 119: must be empty

## Stage 3
`STAGE=3 BASE_URL=... S2_URL=... S1_URL=... CONTAINER=... <venv python> -B run_cases.py` adds cases_s3.py
(rows 130-150; brute-force oracle for plan rules 3 and 4, ORACLE_SEEDS=120). `baseline3.py SEEDS` runs the
loss comparison on all three profiles (WORLD_DIR and PYTHONPATH = challenge test/ directory).
`STAGE=3 volume.py` adds requirements, scan history and as_of reads.
