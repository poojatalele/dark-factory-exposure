"""as_of history survives SIGKILL restart and own export -> reset -> import (row 215). usage: python3 asof_restart.py <image> [port]"""
import subprocess, sys, time, os
image = sys.argv[1]; port = sys.argv[2] if len(sys.argv) > 2 else "18090"
os.environ["PORT"] = port
import test_s3
from lib3 import *
name = "s3-asof-%d" % os.getpid()
def sh(*a): return subprocess.run(a, capture_output=True, text=True)
def health():
    for _ in range(60):
        try:
            if call("GET", "/health")[0] == 200: return True
        except Exception: pass
        time.sleep(1)
    return False
sh("docker", "run", "-d", "--name", name, "-e", "PORT=" + port, "-p", port + ":" + port, image)
res = []
try:
    assert health()
    D = test_s3.build_history(21, 20, 6); hi = call("GET", "/summary", OPS)[1]["day"]
    days = list(range(0, hi + 1))
    t = time.time(); bad = test_s3.compare_asof(D, days); res.append(("history vs model (%d days)" % len(days), not bad, str(bad[:2])))
    code, snap = call("GET", "/exposures?limit=500", OPS)
    before = {a: [call("GET", "/exposures?limit=500&as_of=%d" % a, OPS), call("GET", "/summary?as_of=%d" % a, OPS), call("GET", "/deployments/d2?as_of=%d" % a, OPS)] for a in days}
    sh("docker", "kill", "-s", "KILL", name); sh("docker", "start", name); assert health()
    after = {a: [call("GET", "/exposures?limit=500&as_of=%d" % a, OPS), call("GET", "/summary?as_of=%d" % a, OPS), call("GET", "/deployments/d2?as_of=%d" % a, OPS)] for a in days}
    res.append(("as_of identical after SIGKILL restart", before == after, ""))
    code, doc = call("GET", "/_test/export", timeout=30)
    st(reset(deployments=D.deps), 204)
    r = call("POST", "/_test/import", body=doc, timeout=30); res.append(("own export import 204", r[0] == 204, str(r)))
    after2 = {a: [call("GET", "/exposures?limit=500&as_of=%d" % a, OPS), call("GET", "/summary?as_of=%d" % a, OPS), call("GET", "/deployments/d2?as_of=%d" % a, OPS)] for a in days}
    res.append(("as_of identical after export->reset->import", before == after2, ""))
    res.append(("no floor for own export (as_of=0 works)", call("GET", "/summary?as_of=0", OPS)[0] == 200, ""))
    sh("docker", "kill", "-s", "KILL", name); sh("docker", "start", name); assert health()
    after3 = {a: [call("GET", "/exposures?limit=500&as_of=%d" % a, OPS), call("GET", "/summary?as_of=%d" % a, OPS), call("GET", "/deployments/d2?as_of=%d" % a, OPS)] for a in days}
    res.append(("as_of identical after import + SIGKILL", before == after3, ""))
finally:
    sh("docker", "rm", "-f", name)
for n, p, d in res: print("PASS" if p else "FAIL", n, d)
sys.exit(0 if all(p for _, p, _ in res) else 1)
