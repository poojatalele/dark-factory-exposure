"""(as_of, known) reads survive SIGKILL and own export->reset->import. usage: python3 asof_known_restart.py <image> [port]"""
import subprocess, sys, time, os
image = sys.argv[1]; port = sys.argv[2] if len(sys.argv) > 2 else "18091"
os.environ["PORT"] = port
import test_s4
from test_s4 import *
name = "s4-ak-%d" % os.getpid()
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
def snap(D):
    out = {}
    for a, k in all_pairs(D):
        s = "&as_of=%d" % a + ("&known=%d" % k if k is not None else "")
        out[(a, k)] = [call("GET", "/exposures?limit=500" + s, OPS), call("GET", "/summary?" + s[1:], OPS)]
    return out
try:
    assert health()
    D = build(31, 12); res.append(("model agreement", not compare(D, all_pairs(D)), ""))
    before = snap(D)
    sh("docker", "kill", "-s", "KILL", name); sh("docker", "start", name); assert health()
    res.append(("identical after SIGKILL", before == snap(D), ""))
    code, doc = call("GET", "/_test/export", timeout=30)
    res.append(("export marker", isinstance(doc, dict), str(doc)[:80] if not isinstance(doc, dict) else str([k for k in doc][:6])))
    st(reset(deployments=D.deps), 204)
    r = call("POST", "/_test/import", body=doc, timeout=30); res.append(("import 204", r[0] == 204, str(r)[:200]))
    res.append(("identical after export->reset->import", before == snap(D), ""))
    sh("docker", "kill", "-s", "KILL", name); sh("docker", "start", name); assert health()
    res.append(("identical after import + SIGKILL", before == snap(D), ""))
    res.append(("late scan within 14 days still accepted after import", call("POST", "/deployments/d1/scans", SCAN, body={"day": max(0, D.hi - 14), "packages": []}, key="zz1")[0] == 200, ""))
finally:
    sh("docker", "rm", "-f", name)
for n, p, d in res: print("PASS" if p else "FAIL", n, d)
sys.exit(0 if all(p for _, p, _ in res) else 1)
