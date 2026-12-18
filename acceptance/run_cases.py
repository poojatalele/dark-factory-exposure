"""Run the functional, state and concurrency cases: BASE_URL=... CONTAINER=... python3.12 run_cases.py
Optional arguments filter case names."""
import sys
import traceback

import cases_api  # noqa: F401
import cases_state  # noqa: F401
import os

import lib
from lib import CASES, Fail

STAGE = int(os.environ.get("STAGE", "1"))
if STAGE >= 2:
    import cases_s2  # noqa: F401
if STAGE >= 3:
    import cases_s3  # noqa: F401
if STAGE >= 4:
    import cases_s4  # noqa: F401


def main():
    wanted = sys.argv[1:]
    failed = 0
    for rows, name, fn in CASES:
        if wanted and not any(x in name for x in wanted):
            continue
        label = ",".join(map(str, rows))
        stage_of = int(fn.__module__[-1]) if fn.__module__[-2] == "s" else 1
        lib.STRIP = STAGE >= 2 and stage_of < 2
        lib.STRIP_NEW = STAGE >= 3 and stage_of < 3
        lib.STRIP_S4 = STAGE >= 4 and stage_of < 4
        try:
            fn()
            print(f"PASS rows {label:20} {name}", flush=True)
        except Fail as error:
            failed += 1
            print(f"FAIL rows {label:20} {name}: {error}"[:900], flush=True)
        except Exception as error:
            failed += 1
            print(f"ERR  rows {label:20} {name}: {type(error).__name__} {error}"[:900], flush=True)
            traceback.print_exc(limit=-3)
    print(f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
