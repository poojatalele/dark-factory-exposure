"""Kill-under-load without the host port forwarder (Docker Desktop drops connections after a kill
under load): the client runs in a sidecar container on the service's network.
usage (host): python3.12 -B killload_net.py <image>"""
import json
import os
import subprocess
import sys
import threading
import time

ACKED = "/data/acked.json"


def write():
    from lib import newkey, req, reset
    reset()
    acked = {}

    def writer(n):
        for i in range(10 ** 6):
            body, key = {"package": f"p{n}", "version": f"1.0.{i}", "day": 0}, newkey()
            try:
                s, j, _ = req("POST", "/releases", "feed-tok", body, key, timeout=3)
            except Exception:
                return
            acked[key] = (body, s, j)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(20)]
    for t in threads:
        t.start()
    print("writing", flush=True)
    for t in threads:
        t.join()
    json.dump(acked, open(ACKED, "w"))


def verify():
    from lib import post, raw
    for _ in range(300):
        try:
            if raw("GET", "/health", timeout=2)[0] == 200:
                break
        except OSError:
            time.sleep(0.1)
    acked, lost = json.load(open(ACKED)), []
    for key, (body, s, j) in acked.items():
        fresh = post("/releases", "feed-tok", body)
        again = post("/releases", "feed-tok", body, key)
        if s != 201 or fresh[0] != 409 or again != (s, j):
            lost.append((body, s, fresh[0], again[0]))
    print(f"acked {len(acked)} lost {len(lost)} {lost[:3]}")
    sys.exit(1 if lost or not acked else 0)


def host(image):
    def docker(*a, **kw):
        return subprocess.run(["docker", *a], check=True, capture_output=True, text=True, **kw).stdout

    here, net, svc = os.path.dirname(os.path.abspath(__file__)), "r2-verifier-net", "r2-verifier-kl"
    data = os.path.join(here, "..", "..", "checks", "r2-s1-verifier-killload")
    os.makedirs(data, exist_ok=True)
    side = ["run", "--rm", "--network", net, "-e", f"BASE_URL=http://{svc}:8099",
            "-e", "PYTHONDONTWRITEBYTECODE=1", "-v", f"{here}:/acc:ro", "-v",
            f"{os.path.abspath(data)}:/data", "-w", "/acc", "--entrypoint", "python", image,
            "killload_net.py"]
    docker("network", "create", net)
    failed = 0
    try:
        docker("run", "-d", "--name", svc, "--network", net, "--cpus", "2", "--memory", "3g",
               "-e", "PORT=8099", image)
        time.sleep(2)
        for delay in (0.5, 1.0, 2.0):
            writer = subprocess.Popen(["docker", *side, "write"], stdout=subprocess.PIPE, text=True)
            writer.stdout.readline()
            time.sleep(delay)
            docker("kill", "-s", "KILL", svc)
            writer.wait(timeout=60)
            docker("start", svc)
            result = subprocess.run(["docker", *side, "verify"], capture_output=True, text=True,
                                    timeout=200)
            print(f"kill after {delay}s: {result.stdout.strip()} {result.stderr[-600:]}", flush=True)
            failed += result.returncode != 0
    finally:
        subprocess.run(["docker", "rm", "-f", svc], capture_output=True)
        subprocess.run(["docker", "network", "rm", net], capture_output=True)
    print("ROWS 11,12 kill under load:", "FAIL" if failed else "PASS")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    {"write": write, "verify": verify}.get(sys.argv[1], lambda: host(sys.argv[1]))()
