# Stage 1 acceptance (verifier) — black box, any base URL

    acceptance/serve.sh <rev> <new dir under band-work/checks> [port]   # rows 8, 9
    cd acceptance && export BASE_URL=http://127.0.0.1:18080 CONTAINER=r2-verifier-<rev>
    python3.12 -B run_cases.py                       # functional, state, kill, concurrency
    python3.12 -B killload_net.py r2-verifier-<rev>   # rows 11, 12: kill under load (image name)
    python3.12 -B volume.py                          # row 10
    <venv python> -B baseline.py 1 2 3 4 5           # row 61 (needs httpx; --largest)

Row 73 (readability) is not tested black-box.
