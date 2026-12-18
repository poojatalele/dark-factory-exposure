"""Rows 109-117 in a real browser (Chromium). usage: BASE_URL=... <venv python> dashboard.py <rev>
Screenshots and notes go to reports/s2/<rev>/."""
import pathlib
import os
import sys
import urllib.parse

from playwright.sync_api import sync_playwright

from lib import BASE, get, ok, post, raw, reset, world

OUT = pathlib.Path(__file__).parent / "reports" / ("s" + os.environ.get("STAGE", "2")) / (sys.argv[1] if len(sys.argv) > 1 else "dev")
ECOS = ["plain", "wren", "heron", "crane"]
RESULTS = []


def result(row, name, good, detail=""):
    RESULTS.append(f"{'PASS' if good else 'FAIL'} rows {row}: {name} {'' if good else detail}"[:400])
    print(RESULTS[-1], flush=True)


def seed(long_names=True, exposures=True):
    ids = [f"d{i:02}" for i in range(16)] + ["edge-deployment.with:long_id-0123456789"]
    reset(world([(d, "t1", 1 + i % 5, list(range(7))) for i, d in enumerate(ids)]))
    if not exposures:
        return
    def pkg(eco):
        return "a-very-long-package-name-" + "x" * 39 if long_names and eco == "crane" else "libz"

    for eco in ECOS:
        name = pkg(eco)
        for v in ("1.0.0", "2.0.0"):
            ok(post("/releases", "feed-tok", {"ecosystem": eco, "package": name, "version": v,
                                              "day": 0}), 201)
    for eco in ECOS:
        name = pkg(eco)
        sev = {"plain": 95, "wren": 75, "heron": 45, "crane": 10}[eco]
        ok(post("/advisories", "feed-tok", {
            "advisory_id": f"ADV-{eco}", "ecosystem": eco, "package": name, "severity": sev,
            "likelihood": 1, "day": 1, "ranges": [{"introduced": None, "fixed": "2.0.0"}]}), 201)
    for d in ids:
        ok(post(f"/deployments/{d}/scans", "scan-tok", {"day": 2, "packages": [
            {"ecosystem": e, "package": "a-very-long-package-name-" + "x" * 39
             if long_names and e == "crane" else "libz", "version": "1.0.0"} for e in ECOS]}), 200)
    ok(post("/advisories/ADV-wren/exploited", "feed-tok", {"day": 3}), 200)
    # move the day past fix_by of the severity-95 advisory so rows are overdue
    ok(post("/releases", "feed-tok", {"package": "other", "version": "1.0.0", "day": 12}), 201)
    if os.environ.get("STAGE") == "4":
        ok(post("/acceptances", "ops-tok", {"deployment_id": "d00", "advisory_id": "ADV-plain",
                                            "until": 40, "day": 12}), 201)


def tid(name):
    return f'[data-testid="{name}"]'


def visible_fleet(page):
    return page.evaluate("""() => [...document.querySelectorAll('[data-testid]')].filter(e =>
        /^(summary-|exposure-)/.test(e.dataset.testid) && e.checkVisibility(
        {checkOpacity:true, checkVisibilityCSS:true})).length""")


def shown(page, name):
    loc = page.locator(tid(name))
    return loc.count() > 0 and loc.first.is_visible()


def compare(page, eco):
    """What the page shows against what the service returns now."""
    params = {"limit": 50} | ({"ecosystem": eco} if eco else {})
    rows = ok(get("/exposures", **params), 200)["exposures"]
    want_ids = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in rows]
    got_ids = page.eval_on_selector(tid("exposures"),
                                    "c => [...c.children].map(x => x.dataset.testid || x.tagName)")
    bad = [] if got_ids == want_ids else [f"children {got_ids[:3]}({len(got_ids)}) want "
                                          f"{want_ids[:3]}({len(want_ids)})"]
    for e, base in zip(rows, want_ids):
        state = "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"
        for part, want in (("package", f"{e['ecosystem']} {e['package']}"),
                           ("version", e["version"]), ("due", str(e["fix_by"])), ("state", state)):
            loc = page.locator(tid(f"{base}-{part}"))
            got = loc.inner_text().strip() if loc.count() == 1 else f"<{loc.count()} elements>"
            # CSS text-transform changes inner_text; textContent is what counts as content
            content = loc.text_content().strip() if loc.count() == 1 else got
            if content != want or (loc.count() == 1 and not loc.is_visible()):
                bad.append(f"{base}-{part}: {content!r} want {want!r}")
        if not page.locator(tid(base)).count():
            bad.append(f"no row {base}")
    summary = ok(get("/summary"), 200)
    for name, key in (("summary-day", "day"), ("summary-open-exposures", "open_exposures"),
                      ("summary-overdue", "overdue"), ("summary-exploited-open", "exploited_open"),
                      ("summary-risk", "risk")):
        text = page.locator(tid(name)).text_content().strip()
        if text != str(summary[key]) or not shown(page, name):
            bad.append(f"{name} {text!r} want {summary[key]}")
    return bad


def settle(page):
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(250)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    seed()
    status, _, body, _ = raw("GET", "/dashboard")
    html = body.decode(errors="replace")
    result(109, "GET /dashboard 200 without token", status == 200, status)
    host = urllib.parse.urlsplit(BASE).netloc
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for label, viewport in (("desktop", {"width": 1440, "height": 900}),
                                ("phone", {"width": 375, "height": 740})):
            seed()
            page = browser.new_page(viewport=viewport)
            console, requests, foreign = [], [], []
            page.on("console", lambda m: console.append(m.text) if m.type in ("error", "warning") else None)
            page.on("pageerror", lambda e: console.append(str(e)))
            page.on("request", lambda r: (requests.append(r.url), foreign.append(r.url)
                    if urllib.parse.urlsplit(r.url).netloc not in (host, "") else None))
            response = page.goto(BASE + "/dashboard")
            settle(page)
            result(109, f"{label} content type", "text/html" in response.headers.get("content-type", ""))
            missing = [n for n in ("dashboard-token", "dashboard-open", "dashboard-refresh")
                       if not shown(page, n)]
            result(110, f"{label} controls visible", not missing, missing)
            result(116, f"{label} nothing of the fleet before open", visible_fleet(page) == 0,
                   visible_fleet(page))
            result(111, f"{label} no error before open", not shown(page, "dashboard-error"))
            page.screenshot(path=OUT / f"{label}-1-initial.png", full_page=True)

            for n, token in enumerate(("", "wrong", "t1-tok", "feed-tok", "scan-tok", "t\u00fck\u20ac")):
                page.fill(tid("dashboard-token"), token)
                page.click(tid("dashboard-open"))
                settle(page)
                err = page.locator(tid("dashboard-error"))
                good = shown(page, "dashboard-error") and err.inner_text().strip() \
                    and visible_fleet(page) == 0
                result(111, f"{label} error for token {token!r}", good,
                       f"error={shown(page, 'dashboard-error')} fleet={visible_fleet(page)}")
                if token == "t1-tok":
                    page.screenshot(path=OUT / f"{label}-2-error.png", full_page=True)

            page.fill(tid("dashboard-token"), "ops-tok")
            page.click(tid("dashboard-open"))
            settle(page)
            result(111, f"{label} error gone after ops token", not shown(page, "dashboard-error"))
            options = page.eval_on_selector(tid("exposures-ecosystem"),
                                            "s => s.tagName + ':' + [...s.options].map(o=>o.value)")
            result(113, f"{label} select options", options.startswith("SELECT:") and
                   sorted(options[7:].split(",")) == sorted([""] + ECOS), options)
            bad = compare(page, "")
            result("112,114,115", f"{label} data matches API (all)", not bad, bad[:4])
            page.screenshot(path=OUT / f"{label}-3-open.png", full_page=True)
            if os.environ.get("STAGE") == "4":
                marked = page.eval_on_selector(tid("exposures"), """c => [...c.children].filter(
                    r => /accept/i.test(r.innerText)).map(r => r.dataset.testid)""")
                result(186, f"{label} accepted row is marked, others not",
                       marked == ["exposure-d00/ADV-plain"], marked[:5])
            page.screenshot(path=OUT / f"{label}-3-open-fold.png")
            overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            result(117, f"{label} no horizontal page overflow", overflow <= 1, f"{overflow}px")
            for eco in ECOS + [""]:
                page.select_option(tid("exposures-ecosystem"), eco)
                settle(page)
                bad = compare(page, eco)
                result("113,114", f"{label} filter {eco or 'all'}", not bad, bad[:3])
            page.select_option(tid("exposures-ecosystem"), "heron")
            settle(page)
            page.screenshot(path=OUT / f"{label}-4-filtered.png", full_page=True)
            # refresh keeps token and filter and shows new data
            ok(post("/deployments/d00/scans", "scan-tok", {"day": 13, "packages": []}), 200)
            page.click(tid("dashboard-refresh"))
            settle(page)
            bad = compare(page, "heron")
            kept = page.input_value(tid("dashboard-token")) == "ops-tok" and \
                page.input_value(tid("exposures-ecosystem")) == "heron"
            result(110, f"{label} refresh keeps token+filter and rereads", kept and not bad, bad[:3])
            # token replaced while the fleet is shown
            ok(post("/tokens", "ops-tok", {"role": "feed", "token": "feed-9", "day": 13}), 200)
            page.fill(tid("dashboard-token"), "nope")
            page.click(tid("dashboard-open"))
            settle(page)
            result(111, f"{label} bad token after good one hides fleet",
                   shown(page, "dashboard-error") and visible_fleet(page) == 0, visible_fleet(page))
            # empty state
            seed(exposures=False)
            page.fill(tid("dashboard-token"), "ops-tok")
            page.click(tid("dashboard-open"))
            settle(page)
            page.select_option(tid("exposures-ecosystem"), "")
            settle(page)
            bad = compare(page, "")
            result("112,114", f"{label} empty fleet", not bad, bad[:3])
            page.screenshot(path=OUT / f"{label}-5-empty.png", full_page=True)
            # loading state: hold the API responses
            seed()
            held = []
            page.route("**/summary*", lambda route: held.append(route))
            page.route("**/exposures*", lambda route: held.append(route))
            page.click(tid("dashboard-refresh"))
            page.wait_for_timeout(500)
            page.screenshot(path=OUT / f"{label}-6-loading.png", full_page=True)
            for route in held:
                route.continue_()
            page.unroute_all(behavior="ignoreErrors")
            settle(page)
            # network failure state
            page.route("**/summary*", lambda route: route.abort())
            page.route("**/exposures*", lambda route: route.abort())
            before = list(console)
            page.click(tid("dashboard-refresh"))
            settle(page)
            page.screenshot(path=OUT / f"{label}-7-offline.png", full_page=True)
            del console[len(before):]
            page.unroute_all(behavior="ignoreErrors")
            # only the refusals the tests provoke may appear in the console
            noisy = [m for m in console if not any(c in m for c in ("401", "403"))]
            result(117, f"{label} no console errors", not noisy, noisy[:3])
            result(109, f"{label} no other host", not foreign, foreign[:3])
            api = sorted({urllib.parse.urlsplit(u).path for u in requests} - {"/dashboard"})
            result(109, f"{label} requests only summary/exposures", set(api) <= {"/summary", "/exposures"},
                   api)
            # keyboard only
            seed()
            page.goto(BASE + "/dashboard")
            settle(page)
            order, unfocused = [], []
            for _ in range(8):
                page.keyboard.press("Tab")
                info = page.evaluate("""() => { const e = document.activeElement;
                    const s = getComputedStyle(e);
                    return {id: e.dataset.testid || e.tagName,
                            ring: (s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0)
                                  || s.boxShadow !== 'none'} }""")
                order.append(info["id"])
                if info["id"].startswith(("dashboard-", "exposures-")) and not info["ring"]:
                    unfocused.append(info["id"])
                if info["id"] == "dashboard-token":
                    page.keyboard.type("ops-tok")
                    page.screenshot(path=OUT / f"{label}-8-focus.png")
                    page.keyboard.press("Enter")
                    settle(page)
            result(117, f"{label} keyboard: Enter opens", visible_fleet(page) > 0, order)
            result(117, f"{label} keyboard order and visible focus",
                   {"dashboard-token", "dashboard-open", "dashboard-refresh"} <= set(order)
                   and not unfocused, f"order={order} no-focus-style={unfocused}")
            # focus stays put while a read is in flight (row 117)
            held = []
            page.route("**/summary*", lambda route: held.append(route))
            page.route("**/exposures*", lambda route: held.append(route))
            kept = {}
            for control in ("dashboard-refresh", "dashboard-open"):
                page.focus(tid(control))
                page.keyboard.press("Enter")
                page.wait_for_timeout(300)
                kept[control] = page.evaluate("document.activeElement.dataset.testid || null")
                for route in held:
                    route.continue_()
                held.clear()
                page.wait_for_timeout(500)
                for route in held:
                    route.continue_()
                held.clear()
                page.wait_for_timeout(300)
            page.unroute_all(behavior="ignoreErrors")
            result(117, f"{label} focus kept during loading",
                   all(k == v for k, v in kept.items()), kept)
            page.route("**/summary*", lambda route: route.abort())
            page.route("**/exposures*", lambda route: route.abort())
            page.click(tid("dashboard-refresh"))
            page.wait_for_timeout(500)
            text = page.evaluate("document.body.innerText")
            result(117, f"{label} network failure not called access denied",
                   "access denied" not in text.lower(), "badge says access denied")
            page.unroute_all(behavior="ignoreErrors")
            unlabelled = page.evaluate("""() => [...document.querySelectorAll('input,select,button')]
                .filter(e => !(e.labels && e.labels.length) && !e.getAttribute('aria-label')
                 && !e.getAttribute('aria-labelledby') && !(e.tagName==='BUTTON' && e.textContent.trim()))
                .map(e => e.dataset.testid || e.tagName)""")
            result(117, f"{label} form controls labelled", not unlabelled, unlabelled)
            page.close()
        browser.close()
    result(109, "no external URL in the HTML",
           not any(x in html for x in ('src="http', 'href="http', "url(http", '@import')))
    (OUT / "results.txt").write_text("\n".join(RESULTS) + "\n")
    print(sum(r.startswith("FAIL") for r in RESULTS), "failed of", len(RESULTS))


if __name__ == "__main__":
    main()
