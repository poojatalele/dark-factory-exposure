import http.client, json, os, sys, uuid, urllib.parse
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8080"))
FEED, SCAN, OPS = "feed-tok", "scan-tok", "ops-tok"
RESULTS = []
_cur = [""]

def call(method, path, token=None, body=None, key=None, raw=None, headers=None, timeout=15):
    c = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    h = dict(headers or {})
    if token is not None: h["Authorization"] = "Bearer " + token
    if key is not None: h["Idempotency-Key"] = key
    data = None
    if raw is not None: data = raw if isinstance(raw, bytes) else raw.encode()
    elif body is not None: data = json.dumps(body).encode()
    if data is not None: h["Content-Type"] = "application/json"
    c.request(method, path, body=data, headers=h)
    r = c.getresponse(); t = r.read(); c.close()
    try: j = json.loads(t) if t else None
    except Exception: j = {"_raw": t.decode("latin1")}
    return r.status, j

def k(): return uuid.uuid4().hex

def post(path, token, body, key="auto", **kw):
    if key == "auto": key = k()
    return call("POST", path, token, body, key=key, **kw)

def reset(teams=None, deployments=None, feed=FEED, scan=SCAN, ops=OPS):
    teams = teams if teams is not None else [{"team_id": "t1", "token": "tt1"}, {"team_id": "t2", "token": "tt2"}]
    deployments = deployments if deployments is not None else [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [1, 4]}]
    return call("POST", "/_test/reset", body={"teams": teams, "deployments": deployments,
        "feed_token": feed, "scanner_token": scan, "ops_token": ops})

def rel(p, v, day=0):
    return post("/releases", FEED, {"package": p, "version": v, "day": day})
def adv(i, p, ranges, sev=50, lik=100, day=0):
    return post("/advisories", FEED, {"advisory_id": i, "package": p, "ranges": ranges, "severity": sev, "likelihood": lik, "day": day})
def scan(d, pk, day):
    return post("/deployments/%s/scans" % d, SCAN, {"day": day, "packages": [{"package": a, "version": b} for a, b in pk]})
def exps(tok=OPS, q=""):
    return call("GET", "/exposures" + q, tok)
def R(intro, fixed): return {"introduced": intro, "fixed": fixed}

def test(rows):
    def deco(f):
        f._rows = rows; f._is_test = True; return f
    return deco

class Fail(Exception): pass
def eq(got, want, what=""):
    if got != want: raise Fail("%s: got %r want %r" % (what, got, want))
def ok(c, what=""):
    if not c: raise Fail("assert: " + what)
def st(resp, code, what=""):
    if resp[0] != code: raise Fail("%s: status %s want %s body %s" % (what, resp[0], code, json.dumps(resp[1])[:300]))
    return resp[1]
def err(resp, code, status, what=""):
    if resp[0] != status or not isinstance(resp[1], dict) or resp[1].get("error", {}).get("code") != code:
        raise Fail("%s: got %s %s want %s %s" % (what, resp[0], json.dumps(resp[1])[:200], status, code))

def run(mod, only=None):
    n = 0; bad = 0
    for name in sorted(dir(mod)):
        f = getattr(mod, name)
        if not getattr(f, "_is_test", False): continue
        if only and only not in name: continue
        try:
            f(); res = "PASS"; msg = ""
        except Fail as e: res, msg = "FAIL", str(e)
        except Exception as e: res, msg = "ERROR", repr(e)
        n += 1; bad += res != "PASS"
        print("%-5s rows=%-12s %s %s" % (res, f._rows, name, msg)); sys.stdout.flush()
        RESULTS.append((name, f._rows, res, msg))
    print("%d tests, %d not passing" % (n, bad))
    return bad
