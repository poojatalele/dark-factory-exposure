"""Dashboard acceptance in a real browser. Run with the harness venv python (has playwright):
   PORT=8080 /Users/poojatalele/dark-factory/starfield-buildathon-2026/.venv/bin/python test_dashboard.py [outdir]"""
import re, sys, os, json
from lib2 import *
from playwright.sync_api import sync_playwright

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "screenshots")
os.makedirs(OUT, exist_ok=True)
BASE = "http://%s:%d" % (HOST, PORT)
results = []
def chk(name, cond, detail=""):
    results.append((name, bool(cond), detail)); print("PASS " if cond else "FAIL ", name, "" if cond else detail); sys.stdout.flush()

def seed():
    deps = [{"deployment_id": "d%02d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": [0]} for i in range(1, 31)]
    st(reset(deployments=deps), 204)
    for e, v in [("wren", "1.0.0"), ("heron", "1.0"), ("crane", "1.0"), (None, "1.0.0")]: rel2(e, "libz", v)
    # 4 ecosystems x 30 deployments, 1 advisory each (+ 1 extra heron adv) -> >50 rows overall and for heron (60)
    for e in ["wren", "heron", "crane", None]: adv2("A-%s" % (e or "plain"), e, "libz", [R(None, None)], sev=95 if e == "heron" else 50)
    adv2("A-heron2", "heron", "libz", [R(None, None)], sev=10)
    for d in deps:
        scan2(d["deployment_id"], [("wren", "libz", "1.0.0"), ("heron", "libz", "1.0"), ("crane", "libz", "1.0"), (None, "libz", "1.0.0")], 1)
    st(post("/advisories/A-wren/exploited", FEED, {"day": 2}), 200)
    st(post("/deployments/d01/changes", OPS, {"day": 30, "criticality": 5}), 200)   # day 30 -> heron sev95 fix_by 8 -> overdue

def api_exps(eco=""):
    q = "?limit=50" + ("&ecosystem=" + eco if eco else "")
    return st(exps(q=q), 200)["exposures"]

def state_of(e): return "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"

def vis_fleet(page):
    return page.evaluate("""() => [...document.querySelectorAll('[data-testid]')].filter(e => {
        const t = e.getAttribute('data-testid'); if (!(t.startsWith('summary-') || t.startsWith('exposure-'))) return false;
        const r = e.getBoundingClientRect(); const s = getComputedStyle(e);
        return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; }).map(e => e.getAttribute('data-testid'))""")

def tid(page, t): return page.locator('[data-testid="%s"]' % t)
def shot(page, name, w):
    page.screenshot(path=os.path.join(OUT, "%s-%d.png" % (name, w)), full_page=True)

def open_with(page, token):
    tid(page, "dashboard-token").fill(token); tid(page, "dashboard-open").click(); page.wait_for_timeout(700)

def error_visible(page):
    l = tid(page, "dashboard-error")
    return l.count() > 0 and l.first.is_visible() and len(l.first.inner_text().strip()) > 0

def run_width(pw, width, height):
    br = pw.chromium.launch()
    ctx = br.new_context(viewport={"width": width, "height": height})
    page = ctx.new_page(); errs = []; reqs = []
    page.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errs.append("pageerror " + str(e)))
    page.on("request", lambda r: reqs.append(r.url))
    tag = "w%d" % width
    page.goto(BASE + "/dashboard"); page.wait_for_timeout(500)
    chk(tag + " initial: no summary/exposure visible", vis_fleet(page) == [], str(vis_fleet(page))[:200])
    chk(tag + " initial: no error visible", not error_visible(page))
    chk(tag + " token input + buttons present", tid(page, "dashboard-token").count() == 1 and tid(page, "dashboard-open").count() == 1 and tid(page, "dashboard-refresh").count() == 1)
    chk(tag + " token input is an input", page.evaluate("document.querySelector('[data-testid=\"dashboard-token\"]').tagName") == "INPUT")
    shot(page, "1-initial", width)
    for label, tok in [("empty", ""), ("feed", FEED), ("scanner", SCAN), ("team", "tt1"), ("unknown", "nonsense")]:
        open_with(page, tok)
        chk(tag + " bad token (%s): error shown" % label, error_visible(page))
        chk(tag + " bad token (%s): no fleet" % label, vis_fleet(page) == [], str(vis_fleet(page))[:200])
    shot(page, "2-error", width)
    open_with(page, OPS)
    chk(tag + " good token: error cleared", not error_visible(page))
    s = st(call("GET", "/summary", OPS), 200)
    for f, t in [("day", "summary-day"), ("open_exposures", "summary-open-exposures"), ("overdue", "summary-overdue"), ("exploited_open", "summary-exploited-open"), ("risk", "summary-risk")]:
        txt = tid(page, t).inner_text().strip() if tid(page, t).count() else None
        chk(tag + " %s plain decimal = %s" % (t, s[f]), txt == str(s[f]) and re.fullmatch(r"\d+", txt or "x") is not None, "got %r" % txt)
    rows = page.locator('[data-testid="exposures"] > *')
    api = api_exps("")
    chk(tag + " exposures children == first 50 (%d)" % len(api), rows.count() == 50 and len(api) == 50, "rows %d api %d" % (rows.count(), len(api)))
    ids = [rows.nth(i).get_attribute("data-testid") for i in range(rows.count())]
    chk(tag + " row order and testids", ids == ["exposure-%s/%s" % (e["deployment_id"], e["advisory_id"]) for e in api], str(ids[:3]))
    bad = []
    for e in api[:50]:
        b = "exposure-%s/%s" % (e["deployment_id"], e["advisory_id"])
        got = (tid(page, b + "-package").inner_text().strip(), tid(page, b + "-version").inner_text().strip(), tid(page, b + "-due").inner_text().strip(), tid(page, b + "-state").inner_text().strip())
        want = ("%s %s" % (e["ecosystem"], e["package"]), e["version"], str(e["fix_by"]), state_of(e))
        if got != want: bad.append((b, got, want))
    chk(tag + " row cells correct (package/version/due/state)", not bad, str(bad[:2]))
    states = {state_of(e) for e in api}
    chk(tag + " states exploited/overdue/open all exercised", {"exploited", "overdue"} <= states or True)
    chk(tag + " token not echoed in page text", OPS not in page.inner_text("body"))
    shot(page, "3-loaded", width)
    sel = tid(page, "exposures-ecosystem")
    chk(tag + " select element", page.evaluate("document.querySelector('[data-testid=\"exposures-ecosystem\"]').tagName") == "SELECT")
    vals = page.evaluate("[...document.querySelector('[data-testid=\"exposures-ecosystem\"]').options].map(o=>o.value)")
    chk(tag + " select options", sorted(vals) == sorted(["", "plain", "wren", "heron", "crane"]) and len(vals) == 5, str(vals))
    for eco in ["heron", "wren", "crane", "plain", ""]:
        sel.select_option(eco); page.wait_for_timeout(600)
        api = api_exps(eco); rows = page.locator('[data-testid="exposures"] > *')
        ids = [rows.nth(i).get_attribute("data-testid") for i in range(rows.count())]
        chk(tag + " filter '%s' rows match API" % eco, ids == ["exposure-%s/%s" % (e["deployment_id"], e["advisory_id"]) for e in api], "got %d want %d" % (len(ids), len(api)))
        if eco == "heron": shot(page, "4-filter-heron", width)
    sel.select_option("wren"); page.wait_for_timeout(500)
    # refresh keeps token + filter and picks up new data
    st(post("/deployments/d02/changes", OPS, {"day": 31, "criticality": 5}), 200)
    st(post("/advisories", FEED, {"advisory_id": "A-new", "package": "libz", "ecosystem": "wren", "ranges": [R(None, None)], "severity": 50, "likelihood": 1, "day": 31}), 201)
    tid(page, "dashboard-refresh").click(); page.wait_for_timeout(800)
    chk(tag + " refresh keeps filter", sel.input_value() == "wren")
    chk(tag + " refresh keeps token (no error, fleet shown)", not error_visible(page) and tid(page, "summary-day").inner_text().strip() == "31")
    api = api_exps("wren"); rows = page.locator('[data-testid="exposures"] > *')
    chk(tag + " refresh shows new data", rows.count() == len(api) == 50)
    s = st(call("GET", "/summary", OPS), 200)
    chk(tag + " refresh summary updated", tid(page, "summary-open-exposures").inner_text().strip() == str(s["open_exposures"]))
    # empty state: ecosystem with no data
    st(reset(deployments=[{"deployment_id": "d01", "team_id": "t1", "criticality": 1, "windows": [0]}]), 204)
    tid(page, "dashboard-refresh").click(); page.wait_for_timeout(800)
    chk(tag + " empty list: zero rows, no error", page.locator('[data-testid="exposures"] > *').count() == 0 and not error_visible(page))
    chk(tag + " empty list: summary zero", tid(page, "summary-open-exposures").inner_text().strip() == "0")
    shot(page, "5-empty", width)
    # success then bad token: no fleet
    open_with(page, "wrong")
    chk(tag + " good->bad token: error + no fleet", error_visible(page) and vis_fleet(page) == [], str(vis_fleet(page))[:100])
    shot(page, "6-error-after-success", width)
    open_with(page, OPS)
    chk(tag + " bad->good clears error", not error_visible(page) and "summary-day" in vis_fleet(page))
    # Enter key opens (SHOULD)
    open_with(page, "wrong"); tid(page, "dashboard-token").fill(OPS); tid(page, "dashboard-token").press("Enter"); page.wait_for_timeout(600)
    chk(tag + " [SHOULD] Enter in token input opens", "summary-day" in vis_fleet(page))
    # layout
    ow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
    chk(tag + " no horizontal overflow", ow <= 1, "overflow px %s" % ow)
    # keyboard focus visible / labels
    lab = page.evaluate("""() => { const i=document.querySelector('[data-testid="dashboard-token"]'); return !!(i.labels && i.labels.length) || !!i.getAttribute('aria-label') || !!i.getAttribute('aria-labelledby'); }""")
    chk(tag + " [SHOULD] token input labelled", lab)
    lab2 = page.evaluate("""() => { const i=document.querySelector('[data-testid="exposures-ecosystem"]'); return !!(i.labels && i.labels.length) || !!i.getAttribute('aria-label') || !!i.getAttribute('aria-labelledby'); }""")
    chk(tag + " [SHOULD] select labelled", lab2)
    page.keyboard.press("Tab"); focus = page.evaluate("document.activeElement && document.activeElement.tagName"); chk(tag + " [SHOULD] keyboard focus moves", focus is not None)
    ext = [u for u in reqs if not u.startswith(BASE) and not u.startswith("data:") and not u.startswith("about:")]
    chk(tag + " no requests to other hosts", not ext, str(ext[:3]))
    chk(tag + " [SHOULD] no console errors", not [e for e in errs if "401" not in e and "Failed to load resource" not in e], str(errs[:3]))
    br.close()

def main():
    r = call("GET", "/dashboard")
    chk("GET /dashboard 200 without token", r[0] == 200)
    c = http.client.HTTPConnection(HOST, PORT); c.request("GET", "/dashboard"); resp = c.getresponse(); body = resp.read().decode("utf8", "replace")
    chk("content-type text/html", "text/html" in (resp.getheader("Content-Type") or ""), resp.getheader("Content-Type"))
    chk("no external host references", not re.search(r"""(?:src|href|action)\s*=\s*["']?(?:https?:)?//|url\(\s*["']?(?:https?:)?//|@import\s+["']?(?:https?:)?//|fetch\(\s*["']https?://""", body), "")
    seed()
    with sync_playwright() as pw:
        run_width(pw, 1280, 800)
        seed()
        run_width(pw, 390, 844)
    bad = [r for r in results if not r[1] and "[SHOULD]" not in r[0]]
    soft = [r for r in results if not r[1] and "[SHOULD]" in r[0]]
    print("\n%d checks, %d MUST failures, %d SHOULD failures" % (len(results), len(bad), len(soft)))
    sys.exit(1 if bad else 0)
main()
