"""The dashboard in a real browser: navigation, back, the address, and answers that arrive out of order.

    python smoketrace.py --demo &          # or any running demo
    pip install playwright && python -m playwright install chromium
    python test_ui.py [http://127.0.0.1:8099]      # CHROMIUM=<path> to use a browser you already have

Then the targets page, on a server of its own: add, refuse a bad address on its field, rename (the id and so
the history stay), filter without losing a half-filled form, remove.

Each navigation check slows one kind of answer on purpose (a week-long board, a target's range, a traceroute) and then
does what a person does next, so a late answer has the chance to paint over the newer one."""
import json
import os
import sys

sys.stdout.reconfigure(encoding="utf-8")     # labels and texts carry dashes and thin spaces

from playwright.sync_api import sync_playwright

URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8099"
HM_HEAD, HM_ROW = 30, 22      # the heatmap's header height and row height, as the page draws them
SLOW = """
window.__slow = [];   // [substring, ms]: answers for matching URLs arrive late
const realFetch = window.fetch;
window.fetch = async (u, o) => {
  const rule = window.__slow.find(([s]) => String(u).includes(s));
  const r = await realFetch(u, o);
  if (rule) await new Promise(res => setTimeout(res, rule[1]));
  return r;
};
if (!sessionStorage.getItem('init')) {
  sessionStorage.setItem('init', '1');
  localStorage.setItem('lang', 'en'); localStorage.setItem('theme', 'dark'); localStorage.setItem('view', 'heat');
  localStorage.setItem('brange', '86400'); localStorage.setItem('range', '86400');
}
"""
fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def wait_for(pg, expr, timeout=10000):
    """Poll a page expression. CSP forbids the string evaluation wait_for_function does."""
    import time
    end = time.time() + timeout / 1000
    while time.time() < end:
        if pg.evaluate("() => !!(" + expr + ")"):
            return
        pg.wait_for_timeout(100)
    raise TimeoutError(expr)


def jq(s):
    return json.dumps(s)


with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None)
    pg = b.new_page(viewport={"width": 1440, "height": 900}, bypass_csp=True)   # the checks below evaluate strings
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.add_init_script(SLOW)
    pg.goto(URL + "/#/")
    pg.wait_for_function("S.b && document.querySelector('#hm')")

    # 1. a slow week-long board answered after the day it was replaced by
    pg.evaluate("window.__slow = [['range=604800', 1500]]")
    pg.click("[data-brange='604800']")
    pg.wait_for_timeout(100)
    pg.click("[data-brange='86400']")
    pg.wait_for_timeout(2200)
    r = pg.evaluate("[S.range, S.b.range, document.querySelector('[data-brange][aria-pressed=true]').dataset.brange]")
    check("board: the last range clicked wins over a slower earlier one", r == [86400, 86400, "86400"], r)

    # 2. a refresh racing a source switch
    pg.evaluate("window.__slow = [['src=local', 1200]]")
    pg.evaluate("loadBoard()")                      # a refresh for 'local', slowed
    pg.click("[data-src='porto']")
    pg.wait_for_timeout(1800)
    r = pg.evaluate("[S.src, S.b.source]")
    check("board: a slow refresh does not switch the source back", r == ["porto", "porto"], r)
    pg.evaluate("window.__slow = []")
    pg.click("[data-src='local']")
    pg.wait_for_function("S.b.source === 'local'")

    # 3. the overview keeps its place: scroll the heatmap, open a target, come back
    pg.evaluate("document.querySelector('#hmScroll').scrollTop = 300")
    pg.wait_for_timeout(100)
    top = pg.evaluate("document.querySelector('#hmScroll').scrollTop")
    pg.evaluate("openTarget('internet-cloudflare-dns')")
    pg.wait_for_function("S.det && S.trace")
    pg.go_back()
    pg.wait_for_function("!S.id && document.querySelector('#hmScroll')")
    pg.wait_for_timeout(200)
    r = pg.evaluate("document.querySelector('#hmScroll').scrollTop")
    check("back: the heatmap is where it was left", abs(r - top) < 2, [top, r])

    # 4. ranges on a target's page, the slow one first
    pg.evaluate("openTarget('internet-cloudflare-dns')")
    pg.wait_for_function("S.det && S.trace && S.id === 'internet-cloudflare-dns'")
    pg.evaluate("window.__slow = [['range=2592000', 1500]]")
    pg.click("[data-drange='2592000']")
    pg.wait_for_timeout(100)
    pg.click("[data-drange='10800']")
    pg.wait_for_timeout(2200)
    r = pg.evaluate("[S.drange, S.det.to - S.det.from]")
    check("target: the last range clicked wins", r == [10800, 10800], r)
    pg.evaluate("window.__slow = []")

    # 5. two moments picked quickly, the first answer slowed: the second one shows, and it is in the address
    pts = pg.evaluate("S.det.points.map(p => p[0])")
    a, c = pts[5], pts[20]
    pg.evaluate(f"window.__slow = [['ts={a + 299}', 1200]]")
    pg.evaluate(f"pickMoment({a + 299})")
    pg.wait_for_timeout(50)
    pg.evaluate(f"pickMoment({c + 299})")
    pg.wait_for_timeout(1700)
    r = pg.evaluate("[S.sel, S.traceFor, S.trace.cur.ts <= S.sel, location.hash]")
    check("trace: the last moment picked wins and is in the URL", r[0] == c + 299 and r[1] == c + 299 and r[2] and r[3].endswith(f"at={c + 299}"), r)
    pg.evaluate("window.__slow = []")

    # 6. reload keeps the moment
    pg.reload()
    pg.wait_for_function("S.det && S.trace && S.trace.cur")
    r = pg.evaluate("[S.sel, S.traceFor]")
    check("reload: the picked moment survives", r == [c + 299, c + 299], r)

    # 7. the address changes the moment on the same target (back and forward between two moments)
    pg.goto(URL + f"/#/t/internet-cloudflare-dns?at={a + 299}")
    pg.wait_for_function(f"S.traceFor === {a + 299}")
    pg.goto(URL + f"/#/t/internet-cloudflare-dns?at={c + 299}")
    pg.wait_for_function(f"S.traceFor === {c + 299}", timeout=5000)
    check("address: a new ?at= on the same target loads that moment", True)

    # 8. leaving a target while its answers are in flight: nothing paints over the overview
    pg.evaluate("window.__slow = [['/api/target', 1000], ['/api/trace', 1000]]")
    pg.evaluate("openTarget('internet-quad9')")
    pg.wait_for_timeout(100)
    pg.evaluate("location.hash = '#/?g=Sites'")
    pg.wait_for_timeout(1600)
    r = pg.evaluate("[S.id, S.det, document.querySelector('#view').dataset.page, S.f.g, !!document.querySelector('#hm')]")
    check("late answers for a page already left are dropped", r == [None, None, "dash", "Sites", True], r)
    pg.evaluate("window.__slow = []")

    # 9. A to B: B's page never shows A's data
    pg.evaluate("window.__slow = [['id=internet-quad9', 1200]]")
    pg.evaluate("openTarget('internet-quad9')")
    pg.wait_for_timeout(100)
    pg.evaluate("openTarget('internet-google-dns')")
    pg.wait_for_function("S.det && S.trace && S.trace.cur")
    pg.wait_for_timeout(1500)
    r = pg.evaluate("[S.id, S.det.target.id, document.querySelector('#view h1').textContent]")
    check("A then B: B's page shows B", r[0] == r[1] == "internet-google-dns" and "Google" in r[2], r)
    pg.evaluate("window.__slow = []")

    # 10. Escape goes back to the overview it came from, without a new history entry
    pg.goto(URL + "/#/?g=Internet")
    pg.wait_for_function("S.b && document.querySelector('#hm') && S.f.g === 'Internet'")
    n0 = pg.evaluate("history.length")
    pg.evaluate("openTarget('internet-quad9')")
    pg.wait_for_function("S.det")
    pg.keyboard.press("Escape")
    pg.wait_for_function("!S.id")
    r = pg.evaluate("[location.hash, S.f.g]")
    check("Escape returns to the same overview", r == ["#/?g=Internet", "Internet"], r)

    # 11. a stale saved view value does not break the heatmap (0.5 bug)
    pg.evaluate("localStorage.setItem('view', 'list')")
    pg.reload()
    pg.wait_for_function("S.b && document.querySelector('#hm')")
    r = pg.evaluate("[S.view, HROWS.filter(r => r.x).every(r => shownList().some(x => x.id === r.x.id))]")
    check("an old saved view falls back to the heatmap", r == ["heat", True], r)

    # 12. a click on empty space keeps the view (0.11: the page's own data-view was read as a view button)
    pg.goto(URL + "/#/")
    pg.wait_for_function("S.b && document.querySelector('#hm')")
    box = pg.locator("#hm").bounding_box()
    pg.mouse.click(box["x"] + 5, box["y"] + 8)                 # the heatmap's header row: no row, no cell
    head = pg.locator(".page-head").bounding_box()
    pg.mouse.click(head["x"] + head["width"] / 2, head["y"] + head["height"] - 6)
    pg.wait_for_timeout(200)
    r = pg.evaluate("[S.view, [...document.querySelectorAll('[data-view][aria-pressed=true]')].map(b => b.dataset.view), localStorage.getItem('view')]")
    check("clicks on empty space keep the heatmap selected", r == ["heat", ["heat"], "heat"] or r[:2] == ["heat", ["heat"]], r)
    pg.click("[data-mode=latency]")
    pg.wait_for_timeout(100)
    r = pg.evaluate("[S.mode, [...document.querySelectorAll('[data-mode][aria-pressed=true]')].map(b => b.dataset.mode)]")
    check("the heatmap's colour buttons still answer", r == ["latency", ["latency"]], r)
    pg.click("[data-mode=status]")

    pg.goto(URL + "/#/t/internet-cloudflare-dns")
    pg.wait_for_selector("table.hops.named")
    check("a hop's name is shown under its address", pg.evaluate("document.querySelector('table.hops').innerText.includes('core1.home-isp.example')"))

    # the page as a browser really gets it, its Content-Security-Policy enforced: nothing it does is refused
    strict, refused = b.new_page(viewport={"width": 1440, "height": 900}), []
    strict.on("console", lambda m: m.type == "error" and refused.append(m.text))
    strict.on("pageerror", lambda e: refused.append(str(e)))
    for where, ready in (("/#/", "#hm"), ("/#/t/internet-cloudflare-dns", "#chart"), ("/#/targets", "table.tlist"), ("/#/sites", "table.slist")):
        strict.goto(URL + where)
        strict.wait_for_selector(ready)
        strict.wait_for_timeout(500)
    check("the page works under its own Content-Security-Policy", refused == [], refused)
    strict.close()

    # 13. the sites page: where each site is, then back to the overview from the sidebar
    pg.goto(URL + "/#/sites")
    pg.wait_for_selector("table.slist tbody tr")
    r = pg.evaluate("""[S.tpage, document.querySelectorAll('table.slist tbody tr').length,
        document.querySelector('.side a[href="#/sites"]').getAttribute('aria-current'),
        document.querySelector('table.slist tbody').innerText.includes('Lisbon, office'),
        S.b.sources[0].place]""")
    check("the sites page lists both demo sites, where they are", r == ["sites", 2, "true", True, "Lisbon, office"], r)
    pg.reload()
    pg.wait_for_selector("table.slist tbody tr")
    check("a reload stays on the sites page", pg.evaluate("[S.tpage, location.hash]") == ["sites", "#/sites"])
    r = pg.evaluate("[[...document.querySelectorAll('table.slist thead th')].map(th => th.innerText).includes(t('sVer')), document.querySelector('table.slist tbody tr').innerText.includes(S.b.version), $('#upd').hidden]")
    check("each site's version shows, and no update notice when none is out", r == [True, True, True], r)
    pg.click(".side [data-g='']")
    pg.wait_for_function("!S.tpage && document.querySelector('#hm')")
    check("the overview comes back from the sites page", pg.evaluate("[S.tpage, S.view]") == [False, "heat"])

    # 12. every site at once by default; one site when picked; a target shows its worst site and all of them
    pg.evaluate("localStorage.removeItem('src')")
    pg.goto(URL + "/#/")
    pg.reload()
    pg.wait_for_function("S.b && S.b.source === 'all'")
    r = pg.evaluate("[...document.querySelectorAll('.head-meta [data-src]')].map(b => b.dataset.src + ':' + b.getAttribute('aria-pressed'))")
    check("All is the default, before each site", r == ["all:true", "local:false", "porto:false"], r)
    pg.click(".head-meta [data-src=porto]")
    pg.wait_for_function("S.b.source === 'porto'")
    pg.click(".head-meta [data-src=all]")
    pg.wait_for_function("S.b.source === 'all'")
    worst = pg.evaluate("S.b.targets.find(x => x.status === 'crit').id")
    pg.evaluate(f"openTarget('{worst}')")
    pg.wait_for_function("S.det && S.cmp")
    r = pg.evaluate(f"[S.det.source === S.b.targets.find(x => x.id === '{worst}').src, S.cmp.sources.length]")
    check("a target in All shows its worst site with every site on the chart", r == [True, 2], r)
    pg.wait_for_function("(S.traces || []).length === 1 && document.querySelectorAll('#trace table.hops').length === 2")
    r = pg.evaluate("[...document.querySelectorAll('#trace .tsite b')].map(b => b.textContent)")
    check("and every site's traceroute, under its name", sorted(r) == ["local", "porto"], r)
    pg.keyboard.press("Escape")
    pg.wait_for_function("!S.id")

    check("no page errors", not errors, errors)
    b.close()


# ---------- drawing (1): colour reads are cached per theme, canvases are resized only when their size changes ----------
PATCH_COUNTERS = """
window.__gcs = 0; const g0 = window.getComputedStyle;
window.getComputedStyle = (...a) => { __gcs++; return g0.apply(window, a); };
window.__cw = 0; const wd = Object.getOwnPropertyDescriptor(HTMLCanvasElement.prototype, 'width');
Object.defineProperty(HTMLCanvasElement.prototype, 'width', { configurable: true, get() { return wd.get.call(this); }, set(v) { __cw++; wd.set.call(this, v); } });
"""
SCROLL_HEAT = """(async () => {
  const sc = document.querySelector('#hmScroll');
  for (let i = 0; i < 20; i++) { sc.scrollTop = i * 15; await new Promise(r => setTimeout(r, 30)); }
  return true; })()"""

with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None)
    pg = b.new_page(viewport={"width": 1440, "height": 900}, bypass_csp=True)
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.add_init_script(SLOW)
    pg.goto(URL + "/#/")
    pg.wait_for_function("S.b && document.querySelector('#hm') && document.querySelector('#hm').width > 1")
    pg.evaluate(PATCH_COUNTERS)
    pg.evaluate(SCROLL_HEAT)
    r = pg.evaluate("[__gcs, __cw]")
    check("heatmap: scrolling 20 times reads no colour and sets no canvas size", r == [0, 0], r)
    dark = pg.evaluate("cssv('--cell-ok')")
    pg.click("[data-act=theme]")
    light = pg.evaluate("cssv('--cell-ok')")
    check("a theme change still reaches the heatmap colours", dark == "#24361f" and light == "#c3d6b6", [dark, light])
    pg.click("[data-act=theme]")

    pg.evaluate("openTarget('internet-cloudflare-dns')")
    pg.wait_for_function("S.det && S.trace && S.trace.cur && document.querySelector('#chart')")
    pg.wait_for_timeout(300)
    pg.evaluate(PATCH_COUNTERS)
    pg.evaluate("(async () => { for (let i = 0; i < 10; i++) { drawChart(); await new Promise(r => setTimeout(r, 5)); } return 1; })()")
    r = pg.evaluate("[__gcs, __cw]")
    check("chart: ten redraws read no colour and set no canvas size", r == [0, 0], r)
    check("no page errors", not errors, errors)
    b.close()


# ---------- cards and table (2): card lines match their board, batches, one retry, nothing left behind on a route change ----------
MINIS_SPY = """
window.__minis = []; window.__failMinis = 0;
const fetchBefore = window.fetch;
window.fetch = async (u, o) => {
  if (String(u).includes('/api/minis')) { __minis.push(String(u)); if (__failMinis > 0) { __failMinis--; throw new Error('down'); } }
  return fetchBefore(u, o);
};
"""
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None)
    pg = b.new_page(viewport={"width": 1440, "height": 900}, bypass_csp=True)
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.add_init_script(SLOW)
    pg.goto(URL + "/#/")
    pg.wait_for_function("S.b && document.querySelector('#hm')")
    pg.click("[data-view=cards]")
    pg.wait_for_selector("[data-card] canvas")
    pg.wait_for_timeout(600)
    pg.evaluate(MINIS_SPY)

    # a. a card line that answers after the board it belongs to was replaced does not paint over the new one
    pg.evaluate("window.__slow = [['/api/minis?range=86400', 2500]]")
    pg.evaluate("loadBoard()")                           # a refresh: new lines asked for, the 24 h ones slowed
    pg.wait_for_timeout(300)
    pg.click("[data-brange='604800']")
    pg.wait_for_function("S.range === 604800 && S.b.range === 604800")
    pg.wait_for_timeout(3200)
    r = pg.evaluate("""(async () => {
      const id = document.querySelector('[data-card]').dataset.card;
      const pts = S.minis[id] || [];       // a point of the 7 d line stands for hours, one of the 24 h line for minutes
      return [pts.length > 1, pts.length > 1 && pts[1][0] - pts[0][0] > 3600];
    })()""")
    check("cards: a late line from the 24 h range does not stay on a 7 d card", r == [True, True], r)
    pg.evaluate("window.__slow = []")

    # b. 250 cards wanted: asked in batches of at most 120, all of them
    pg.evaluate("window.__minis = []; for (let i = 0; i < 250; i++) wantMinis.add('fake-' + i); fetchMinis();")
    for _ in range(150):                 # the batches go one after another: wait for all of them, not for a time
        if pg.evaluate("wantMinis.size === 0 && __minis.length > 0"):
            break
        pg.wait_for_timeout(100)
    pg.wait_for_timeout(200)
    sizes = pg.evaluate("__minis.map(u => decodeURIComponent(u.split('ids=')[1]).split(',').length)")
    check("cards: 250 wanted, asked in batches of 120 or fewer, all 250 asked", sum(sizes) == 250 and max(sizes) <= 120 and pg.evaluate("wantMinis.size") == 0, sizes)

    # c. a batch that fails is asked again once, then left alone
    pg.evaluate("window.__minis = []; window.__failMinis = 1; wantMinis.add(S.b.targets[0].id); fetchMinis();")
    pg.wait_for_timeout(1000)
    n1 = pg.evaluate("__minis.filter(u => u.includes(S.b.targets[0].id)).length")
    pg.wait_for_timeout(800)
    n2 = pg.evaluate("__minis.filter(u => u.includes(S.b.targets[0].id)).length")
    check("cards: a failed batch is asked again once", n1 == 2 and n2 == 2, [n1, n2])

    # d. leaving the overview stops the card observers and drops the wanted lines
    pg.evaluate("window.__disc = 0; const disconnectBefore = IntersectionObserver.prototype.disconnect; IntersectionObserver.prototype.disconnect = function () { __disc++; return disconnectBefore.call(this); }; wantMinis.add('fake-x');")
    pg.evaluate("openTarget('internet-quad9')")
    pg.wait_for_function("S.det && S.id === 'internet-quad9'")
    r = pg.evaluate("[__disc > 0, wantMinis.size]")
    check("route: the card observers are stopped and nothing is left wanted", r == [True, 0], r)
    pg.evaluate("location.hash = '#/'")
    pg.wait_for_function("!S.id && document.querySelector('[data-view]')")

    # e. the table: a new order starts at the top; a refresh keeps the place
    pg.click("[data-view=table]")
    pg.wait_for_selector("#tw")
    pg.evaluate("document.querySelector('#tw').scrollTop = 400")
    pg.wait_for_timeout(100)
    pg.evaluate("loadBoard()")
    pg.wait_for_timeout(800)
    kept = pg.evaluate("document.querySelector('#tw').scrollTop")
    check("table: a refresh keeps the place", abs(kept - 400) < 3, kept)
    pg.evaluate("S.tshown = 600")
    pg.click("[data-sortk=name]")
    pg.wait_for_timeout(300)
    r = pg.evaluate("[document.querySelector('#tw').scrollTop, S.tshown <= 150]")
    check("table: a new order starts at the top, with the first rows only", r == [0, True], r)

    check("no page errors", not errors, errors)
    b.close()


# ---------- a phone (3): a finger scrubs and still scrolls, the readout stays on screen, a tap shows before it opens ----------
import time  # noqa: E402

PHONE = {"viewport": {"width": 390, "height": 844}, "is_mobile": True, "has_touch": True, "device_scale_factor": 2}


def touch(cdp, pts, kind="touchStart"):
    cdp.send("Input.dispatchTouchEvent", {"type": kind, "touchPoints": pts})


def drag(cdp, x0, y0, x1, y1, steps=14):
    touch(cdp, [{"x": x0, "y": y0}])
    for i in range(1, steps + 1):
        touch(cdp, [{"x": x0 + (x1 - x0) * i / steps, "y": y0 + (y1 - y0) * i / steps}], "touchMove")
        time.sleep(0.02)
    touch(cdp, [], "touchEnd")


def tap(cdp, x, y):
    touch(cdp, [{"x": x, "y": y}])
    touch(cdp, [], "touchEnd")
    time.sleep(0.35)


with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None)
    errors, console = [], []
    for theme in ("dark", "light"):
        ctx = b.new_context(**PHONE, bypass_csp=True)
        pg = ctx.new_page()
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.on("console", lambda m: console.append(m.text) if m.type == "error" else None)
        pg.add_init_script(f"localStorage.setItem('lang','en');localStorage.setItem('theme','{theme}');localStorage.setItem('view','heat');localStorage.setItem('src','local')")
        # no sideways scroll, anywhere
        for where, ready in (("/#/", "#hm"), ("/#/t/internet-cloudflare-dns", "#chart"), ("/#/targets", "table.tlist"), ("/#/sites", "table.slist")):
            pg.goto(URL + where)
            pg.wait_for_selector(ready)
            pg.wait_for_timeout(400)
            r = pg.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
            check(f"phone {theme}: no sideways scroll on {where}", r[0] <= r[1], r)

        # the target's chart: scrub across, keep the readout on screen, scroll the page with a finger
        pg.goto(URL + "/#/t/internet-cloudflare-dns")
        pg.wait_for_function("S.det && S.trace && S.trace.cur && document.querySelector('#chart')")
        pg.wait_for_timeout(300)
        check(f"phone {theme}: the chart keeps vertical scroll and pinch zoom", pg.evaluate("getComputedStyle(document.querySelector('#chart')).touchAction") == "pan-y pinch-zoom")
        cdp = ctx.new_cdp_session(pg)
        pg.evaluate("document.querySelector('#chart').scrollIntoView({block: 'center'})")
        pg.wait_for_timeout(150)
        rc = pg.evaluate("(() => { const r = document.querySelector('#chart').getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; })()")
        x0, y0, x1, _ = rc
        before = pg.evaluate("[S.hover, window.scrollY]")
        drag(cdp, x0 + 60, y0 + 120, x1 - 6, y0 + 120)
        pg.wait_for_timeout(150)
        r = pg.evaluate("[S.hover !== null, window.scrollY, !document.querySelector('#tip').hidden]")
        check(f"phone {theme}: a sideways drag scrubs the chart and does not scroll the page", r[0] and r[1] == before[1] and r[2], [before, r])
        tb = pg.evaluate("(() => { const r = document.querySelector('#tip').getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom, innerWidth, innerHeight]; })()")
        check(f"phone {theme}: the readout is inside the screen at the right edge", tb[0] >= 0 and tb[2] <= 390 and tb[1] >= 0 and tb[3] <= 844, tb)
        drag(cdp, x1 - 8, y0 + 120, x0 + 2, y0 + 120)
        pg.wait_for_timeout(150)
        tb = pg.evaluate("(() => { const r = document.querySelector('#tip').getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; })()")
        check(f"phone {theme}: the readout is inside the screen at the left edge", tb[0] >= 0 and tb[2] <= 390, tb)
        touch(cdp, [{"x": x0 + 150, "y": y0 + 200}])
        touch(cdp, [{"x": x0 + 200, "y": y0 + 200}], "touchMove")
        tb = pg.evaluate("(() => { const r = document.querySelector('#tip').getBoundingClientRect(); return [r.bottom]; })()")[0]
        check(f"phone {theme}: while a finger is down the readout sits above it", tb <= y0 + 200, [tb, y0 + 200])
        touch(cdp, [], "touchEnd")
        drag(cdp, x0 + 100, y0 + 300, x0 + 100, y0 + 100)
        pg.wait_for_timeout(300)
        pg.wait_for_timeout(1200)                      # the fling after a finger lifts: a tap during it does not click
        check(f"phone {theme}: a finger moving up scrolls the page", pg.evaluate("window.scrollY") > 50, pg.evaluate("window.scrollY"))
        pg.evaluate("window.scrollTo(0, 0)")

        # the route line: a station stays round when the row is taller than its standard height
        pg.evaluate("(() => { const s = document.createElement('style'); s.textContent = 'table.hops tbody td { height: 90px !important; }'; document.head.append(s); })()")
        pg.wait_for_timeout(150)
        r = pg.evaluate("""(() => { const cs = [...document.querySelectorAll('table.hops td.rm circle')].map(c => c.getBoundingClientRect());
          return [cs.length, cs.every(c => c.width > 0 && Math.abs(c.width - c.height) < 0.6)]; })()""")
        check(f"phone {theme}: route stations stay round on a taller row", r[0] > 0 and r[1], r)

        # the overview heatmap, in a page of its own (a fling from the chart above would swallow a tap): the first tap shows the readout and does not open; the second opens the target
        ctx.close()
        ctx = b.new_context(**PHONE, bypass_csp=True)
        pg = ctx.new_page()
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.add_init_script(f"localStorage.setItem('lang','en');localStorage.setItem('theme','{theme}');localStorage.setItem('view','heat');localStorage.setItem('src','local')")
        cdp = ctx.new_cdp_session(pg)
        pg.goto(URL + "/#/")
        pg.wait_for_function("S.b && document.querySelector('#hm')")
        pg.wait_for_timeout(300)
        pg.evaluate("document.querySelector('#hm').scrollIntoView({block: 'center'})")
        pg.wait_for_timeout(1200)
        k = pg.evaluate("HROWS.findIndex(r => r.x)")
        cv = pg.evaluate("(() => { const r = document.querySelector('#hm').getBoundingClientRect(), sc = document.querySelector('#hmScroll'); return [r.left, r.top, sc.scrollTop]; })()")
        ty = cv[1] + HM_HEAD + k * HM_ROW - cv[2] + 9
        tap(cdp, cv[0] + 200, ty)
        r = pg.evaluate("[location.hash, !document.querySelector('#tip').hidden]")
        check(f"phone {theme}: a first tap on the heatmap shows the readout and does not open", r == ["#/", True], r)
        tap(cdp, cv[0] + 200, ty)
        pg.wait_for_timeout(300)
        check(f"phone {theme}: a second tap on the same cell opens the target", pg.evaluate("location.hash").startswith("#/t/"), pg.evaluate("location.hash"))
        ctx.close()
    check("no page errors or console errors on the phone", not errors and not console, errors + console)
    b.close()


# ---------- keys, labels and forms (4): a saved value that breaks nothing, real links, focus kept, clusters, Escape, plain headers ----------
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None)
    errors = []
    base = "localStorage.setItem('lang','en');localStorage.setItem('theme','dark');localStorage.setItem('src','all');localStorage.setItem('view','heat')"

    # a saved group list that is not a list of names: the page still opens
    for bad in ("5", "{}", '"x"', '[1, null, "Internet"]'):
        ctx = b.new_context(viewport={"width": 1440, "height": 900}, bypass_csp=True)
        pg = ctx.new_page()
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.add_init_script(base)
        pg.goto(URL + "/#/")
        pg.evaluate(f"localStorage.setItem('treeOpen', {json.dumps(bad)})")
        pg.reload()
        try:
            pg.wait_for_function("S.b && document.querySelector('#tree .node')", timeout=8000)
            ok = True
        except Exception:
            ok = False
        check(f"a saved group list of {bad} does not stop the page", ok and not errors, errors[-1:] if errors else "")
        ctx.close()

    ctx = b.new_context(viewport={"width": 1440, "height": 900}, bypass_csp=True)
    pg = ctx.new_page()
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.add_init_script(SLOW + base)
    pg.goto(URL + "/#/")
    pg.wait_for_function("S.b && document.querySelector('[data-view]')")

    # the chart's label with no reply: names the target, never Infinity
    pg.evaluate("localStorage.setItem('src', 'local')")
    pg.goto(URL + "/#/t/internet-cloudflare-dns")
    pg.wait_for_function("S.det && S.trace && S.trace.cur && document.querySelector('#chart')")
    pg.evaluate("S.det.points = S.det.points.map(p => [p[0], null, 100, null, []]); drawChart();")
    lbl = pg.get_attribute("#chart", "aria-label")
    check("a target with no reply is labelled as such, not as Infinity", "Infinity" not in lbl and "No reply" in lbl, lbl)
    pg.evaluate("localStorage.setItem('src', 'all')")
    pg.goto(URL + "/#/")
    pg.wait_for_function("S.b && document.querySelector('[data-view]')")

    # Escape with a dialog open closes the dialog and leaves the page where it is
    pg.goto(URL + "/#/t/internet-quad9")
    pg.wait_for_function("S.det && S.id === 'internet-quad9'")
    pg.evaluate("const d = $('#udlg'); d.innerHTML = '<p>Update</p>'; d.showModal();")
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(200)
    r = pg.evaluate("[$('#udlg').open, S.id, location.hash]")
    check("Escape closes an open dialog and stays on the target", r == [False, "internet-quad9", "#/t/internet-quad9"], r)

    # clusters: the lede names the biggest, the rail the rest; with a local site named the rail starts from the biggest
    pg.goto(URL + "/#/")
    pg.wait_for_function("S.b && document.querySelector('[data-view]')")
    rail = "[...document.querySelectorAll('.rail .alert')].filter(a => a.innerText.includes('point at the same hop')).map(a => a.innerText)"
    check("clusters: the lede's cluster is not repeated in the rail", not any("203.0.113.70" in x for x in pg.evaluate(rail)) and any("198.51.100.1" in x for x in pg.evaluate(rail)), pg.evaluate(rail))
    pg.evaluate("S.b = {...S.b, local: 'porto'}; renderDash();")
    r = pg.evaluate(rail)
    check("clusters: with a local site named, the rail shows both clusters", len(r) == 2 and any("203.0.113.70" in x for x in r), r)
    pg.evaluate("S.b = {...S.b, local: null}; renderDash();")

    def keyboard():
        # the keyboard: a name is a link, Enter opens the target, from the table and from the cards
        pg.click("[data-view=table]")
        pg.wait_for_selector("#tw tbody a.nm")
        pg.focus("#tw tbody tr[data-open] a.nm")
        pg.keyboard.press("Enter")
        pg.wait_for_function("S.id && S.det")
        check("table: Tab to a name, Enter opens the target", pg.evaluate("location.hash").startswith("#/t/"), pg.evaluate("location.hash"))
        pg.goto(URL + "/#/")
        pg.wait_for_function("S.b && document.querySelector('[data-view]')")
        pg.click("[data-view=cards]")
        pg.wait_for_selector("[data-card] a.nm")
        pg.focus("[data-card] a.nm")
        pg.keyboard.press("Enter")
        pg.wait_for_function("S.id && S.det")
        check("cards: Tab to a name, Enter opens the target", pg.evaluate("location.hash").startswith("#/t/"), pg.evaluate("location.hash"))

        # a refresh keeps the focus on the same name
        pg.goto(URL + "/#/")
        pg.wait_for_function("S.b && document.querySelector('[data-view]')")
        pg.click("[data-view=table]")
        pg.wait_for_selector("#tw tbody a.nm")
        pg.focus("#tw tbody tr[data-open] a.nm")
        before = pg.evaluate("document.activeElement.closest('[data-open]').dataset.open")
        pg.evaluate("refresh()")
        pg.wait_for_timeout(800)
        after = pg.evaluate("document.activeElement.closest('[data-open]') && document.activeElement.closest('[data-open]').dataset.open")
        check("a 60 s refresh keeps the focus on the same name", before and before == after, [before, after])

        # headers: a column that does not sort is not a button
        pg.click("[data-view=table]")
        pg.wait_for_selector("#tw thead")
        check("table: only the sortable headers are buttons", pg.evaluate("document.querySelectorAll('#tw thead th button:not([data-sortk])').length") == 0)
        pg.goto(URL + "/#/t/internet-cloudflare-dns")
        pg.wait_for_function("S.det && S.trace && S.trace.cur")
        pg.evaluate("document.querySelector('#rawd').open = true")
        pg.wait_for_timeout(200)
        check("target: the hop and raw table headers are plain", pg.evaluate("document.querySelectorAll('table.hops thead button, #raw thead button').length") == 0)

    soft_steps = [keyboard]
    for step in soft_steps:
        try:
            step()
        except Exception as e:
            check(f"keyboard step {step.__name__} ran", False, type(e).__name__)
    check("no page errors", not errors, errors)
    ctx.close()
    b.close()


# ---------- words and numbers (5): both languages carry the same keys, the Portuguese numbers and plurals, names for every group and dialog ----------
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None)
    errors = []

    def ev(js):                  # a step that fails on the page is one failed check, not a stopped run
        try:
            return pg.evaluate(js)
        except Exception as e:
            errors.append(f"evaluate: {str(e)[:80]}")
            return None
    ctx = b.new_context(viewport={"width": 1440, "height": 900}, bypass_csp=True)
    pg = ctx.new_page()
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.add_init_script(SLOW + "if (!sessionStorage.getItem('w5')) { sessionStorage.setItem('w5', '1'); localStorage.setItem('lang', 'en'); localStorage.setItem('theme', 'dark'); localStorage.setItem('src', 'all'); }")
    pg.goto(URL + "/#/")
    pg.wait_for_function("S.b && document.querySelector('[data-view]')")
    r = ev("""(() => { const e = I18N.en, p = I18N.pt;
      const same = Object.keys(e).sort().join() === Object.keys(p).sort().join();
      const arity = Object.keys(e).filter(k => typeof e[k] === 'function' && typeof p[k] === 'function' && e[k].length !== p[k].length);
      return [same, arity]; })()""")
    check("both languages have the same keys, with the same arguments", r == [True, []], r)
    gone = ["degraded", "degradedS", "latencyS", "worst", "vantage", "lastRound", "routeChanged", "cAge", "cHop", "sKind", "worstAt", "rmapNow", "rmapBefore", "groupCell"]
    check("no key nothing reads is left", not any(k in I18N.get("en", {}) for k in gone) if False else ev(f"{json.dumps(gone)}.every(k => !(k in I18N.en) && !(k in I18N.pt))"))
    check("one target is answered in the singular", ev("[I18N.en.fBad(1, 5), I18N.en.fClear(1, '')]") == ["<b>1 of 5 targets needs attention.</b>", "The target answers normally."])
    check("the Portuguese singular agrees too", ev("[I18N.pt.fBad(1, 5), I18N.pt.fClear(1, '')]") == ["<b>1 de 5 alvos precisa de atenção.</b>", "O alvo responde normalmente."])
    msg = ev("I18N.pt.httpErr(500)")
    check("the Portuguese error is not English", msg is not None and "HTTP" not in msg, msg)
    check("the search field and the groups are named", ev("[$('#q').getAttribute('aria-label'), $('#tree').getAttribute('aria-label')]") == ["Search", "Groups"])
    check("the groups of the page are named: view, colour, range", ev("[...document.querySelectorAll('[role=group]')].every(g => g.getAttribute('aria-label'))"))
    check("the update and target dialogs are named", ev("[$('#tdlg').getAttribute('aria-labelledby'), $('#udlg').getAttribute('aria-labelledby')]") == ["tdlgT", "udlgT"])

    # the overview with no targets points at Add target when a target can be added
    ev("S.b = {...S.b, targets: [], editable: true}; renderDash();")
    check("no targets yet: the empty overview offers Add target", ev("!!document.querySelector('#view .empty [data-act=tadd]')"))
    pg.reload()
    pg.wait_for_function("S.b && document.querySelector('[data-view]')")

    # the AS name of a block is the one from its own trace, not the main one
    r = ev("""(() => { S.trace = { asn_names: { AS64500: 'AS64500 - Alpha Net' }, ptr_names: {} };
      const own = ipCell({ ip: '10.0.0.1', asn: 'AS64500' }, '', { asn_names: { AS64500: 'AS64500 - Beta Net' }, ptr_names: {} });
      return [own.includes('Beta Net'), own.includes('Alpha Net')]; })()""")
    check("a site's AS name comes from its own traceroute", r == [True, False], r)

    # Portuguese: one place for the decimal sign, the words of the page in Portuguese
    ctx.close()
    ctx = b.new_context(viewport={"width": 1440, "height": 900}, bypass_csp=True)
    pg = ctx.new_page()
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.add_init_script(SLOW + "localStorage.setItem('lang', 'pt'); localStorage.setItem('theme', 'dark'); localStorage.setItem('src', 'all'); localStorage.setItem('view', 'heat');")
    pg.goto(URL + "/#/")
    pg.wait_for_function("S.b && document.querySelector('[data-view]')")
    r = ev("[ms(12.5), ms(1.5), pct(0.5), fmtTick(2.5)]")
    check("Portuguese numbers use the decimal comma", r[:2] == ["12,5", "1,50"] and r[2].startswith("0,5") and r[3] == "2,5", r)
    check("Portuguese: the search, the groups and the view are named in Portuguese",
          ev("[$('#q').getAttribute('aria-label'), $('#tree').getAttribute('aria-label'), $('[data-view]').closest('[role=group]').getAttribute('aria-label')]") == ["Pesquisar", "Grupos", "Vista"])
    pg.goto(URL + "/#/t/internet-cloudflare-dns")
    pg.wait_for_function("S.det && S.trace && S.trace.cur && document.querySelector('#trace h2')")
    check("Portuguese: the traceroute heading is the same name", pg.text_content("#trace h2") == "Traceroute · mtr")
    check("no page errors", not errors, errors)
    ctx.close()
    b.close()


# ---------- the ISP evidence export (7): private addresses, reverse names and a site's own address leave every output;
# the dialog keeps the data it opened with; both languages; a phone; no console or CSP error ----------
import struct  # noqa: E402

EXPORT_PRIVATE = ["10.20.30.40", "gw-lan.corp.internal", "172.20.1.9", "vpn.office.example", "198.51.100.77",
                  "198-51-100-77", "customer.example", "Room 4B", "Rua Secreta", "Ana's desk", "192.168.1.1", "100.64.0.1"]
EXPORT_KEPT = ["203.0.113.50", "edge.isp.example", "198.51.100.44", "ae9.transit.example"]


def export_trace(body):
    # a traceroute with private hops and names, a hop at a site's own public address, and a public hop that must stay
    cur = body.get("cur")
    if not cur:
        return body
    plant = {1: ("10.20.30.40", "gw-lan.corp.internal"), 2: ("172.20.1.9", "vpn.office.example"),
             3: ("198.51.100.77", "198-51-100-77.customer.example"), 4: ("203.0.113.50", "edge.isp.example"),
             5: ("198.51.100.44", "ae9.transit.example")}
    for i, (ip, ptr) in plant.items():
        if i < len(cur["hops"]):
            cur["hops"][i] = {**cur["hops"][i], "ip": ip, "ptr": ptr}
            body.setdefault("ptr_names", {})[ip] = ptr
    return body


def export_board(body):
    # the site 'local' has a public address, a place and a note with names in it
    for s in body.get("sources", []):
        if s["name"] == "local":
            s.update(ip="198.51.100.77", place="Room 4B, Rua Secreta", note="Ana's desk")
    return body


def answered(change):
    def handle(route):
        resp = route.fetch()
        route.fulfill(response=resp, json=change(resp.json()))
    return handle


EXPORT_LANG = "localStorage.setItem('lang','en');localStorage.setItem('theme','dark');localStorage.setItem('src','all');localStorage.setItem('view','heat')"
SPY = """window.__drawn = []; window.__boxes = []; const ft = CanvasRenderingContext2D.prototype.fillText;
CanvasRenderingContext2D.prototype.fillText = function (s, x, y, ...a) {
  const str = String(s), w = this.measureText(str).width, M = this.getTransform();
  const X = (M.a * x + M.c * y + M.e) / 2, Y = (M.b * x + M.d * y + M.f) / 2;   // the card is drawn at 2x: CSS px
  const px = parseFloat(this.font.match(/(\\d+(\\.\\d+)?)px/)[1]);
  __drawn.push(str);
  const l = this.textAlign === "right" ? X - w : this.textAlign === "center" ? X - w / 2 : X;
  __boxes.push([str, l, Y - px * .8, l + w, Y + px * .25]);
  return ft.call(this, s, x, y, ...a); };
window.__printed = 0; window.print = () => { __printed++; };
null;"""
OUT = os.environ.get("EXPORT_OUT")          # pictures and PDFs are kept here when this is set
def keep(name, data):
    if OUT:
        open(os.path.join(OUT, name), "wb").write(data)
EXPORT_PAGE = "/#/t/internet-cloudflare-dns"


def open_export(page):
    page.evaluate(SPY)
    page.click("#xbtn")
    page.wait_for_function("$('#xdlg').open && $('#xmd').value.length > 0")


def export_page(b, lang="en", theme="dark"):
    ctx = b.new_context(viewport={"width": 1440, "height": 900}, bypass_csp=True, accept_downloads=True)
    pg = ctx.new_page()
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
    pg.add_init_script(SLOW + f"if (!sessionStorage.getItem('xb')) {{ sessionStorage.setItem('xb', '1'); localStorage.setItem('lang','{lang}'); localStorage.setItem('theme','{theme}'); localStorage.setItem('src','all'); }}")
    pg.route("**/api/trace*", answered(export_trace))
    pg.route("**/api/board*", answered(export_board))
    pg.goto(URL + EXPORT_PAGE)
    pg.wait_for_function("S.det && S.trace && S.trace.cur && document.querySelector('#xbtn')")
    pg.wait_for_timeout(300)
    pg.evaluate(SPY)
    return ctx, pg, errs


def open_fresh(pg):
    pg.click("#xbtn")
    pg.wait_for_function("$('#xdlg').open && $('#xmd').value.length > 0")


def download(page, selector):
    with page.expect_download() as d:
        page.click(selector)
    dl = d.value
    return dl.suggested_filename, open(dl.path(), "rb").read()


with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None)
    errors = []
    ctx = b.new_context(viewport={"width": 1440, "height": 900}, bypass_csp=True, accept_downloads=True)
    pg = ctx.new_page()
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    pg.add_init_script(SLOW + f"if (!sessionStorage.getItem('x7')) {{ sessionStorage.setItem('x7', '1'); {EXPORT_LANG}; }}")
    pg.route("**/api/trace*", answered(export_trace))
    pg.route("**/api/board*", answered(export_board))
    pg.goto(URL + EXPORT_PAGE)
    pg.wait_for_function("S.det && S.trace && S.trace.cur && document.querySelector('#xbtn')")
    pg.wait_for_timeout(300)
    check("export: the button is there, enabled once a traceroute shows", pg.evaluate("!document.querySelector('#xbtn').disabled"))

    open_export(pg)
    md = pg.input_value("#xmd")
    check("export: the dialog is open and holds the Markdown", pg.evaluate("$('#xdlg').open") and md.startswith("# "), md[:40])
    csv_name, csv = download(pg, "[data-x=csv]")
    json_name, js = download(pg, "[data-x=json]")
    png_name, png = download(pg, "[data-x=png]")
    md_name, mdf = download(pg, "[data-x=md]")
    pg.click("[data-x=print]")
    report = pg.evaluate("document.querySelector('#report').innerHTML")
    drawn = " ".join(pg.evaluate("__drawn"))
    check("export: window.print() is called with the report built", pg.evaluate("__printed") == 1 and "private hop" in report)
    check("export: the report is titled 'Latency and loss report: <target>'",
          pg.evaluate("document.querySelector('#report h1').textContent") == "Latency and loss report: Cloudflare DNS" and md.startswith("# Latency and loss report: "), md[:60])
    check("export: the note says what is left out, reverse names and the site's place and note included",
          "Private addresses with their names, and each site's public address, place and note, are left out" in pg.text_content("#xnote"))
    names = " ".join([csv_name, json_name, png_name, md_name])
    for where, text in (("Markdown", md), ("CSV", csv.decode("utf-8")), ("JSON", js.decode("utf-8")), ("print report", report),
                        ("file names", names), ("text drawn on the card", drawn)):
        leaked = [s for s in EXPORT_PRIVATE if s in text]
        check(f"private removed: none in the {where}", not leaked, leaked)
    check("public addresses and their names stay, in the Markdown and the JSON", all(x in md and x in js.decode("utf-8") for x in EXPORT_KEPT),
          [x for x in EXPORT_KEPT if x not in md])
    check("a private hop reads 'private hop', a site's own address 'address hidden'", "private hop" in md and "address hidden" in md)
    check("the file names are smoketrace-<name>-<time>.<ext>", all(n.startswith("smoketrace-") and n.endswith(e) for n, e in
          ((csv_name, ".csv"), (json_name, ".json"), (png_name, ".png"), (md_name, ".md"))), names)
    check("the PNG is non-empty and 2400x1350", png[:8] == b"\x89PNG\r\n\x1a\n" and len(png) > 5000 and struct.unpack(">II", png[16:24]) == (2400, 1350),
          len(png))
    check("the CSV has a header and the points", csv.decode("utf-8").startswith("time_utc,median_ms") and csv.count(b"\n") > 100)
    check("the JSON is the model, with the switch on", '"privacy": true' in js.decode("utf-8"))

    # the ticket goes into the Markdown and the report
    pg.fill("#xticket", "CIRC-4471")
    check("ticket: the number is in the Markdown", "CIRC-4471" in pg.input_value("#xmd"))
    pg.click("[data-x=print]")
    check("ticket: the number is in the printed report", "CIRC-4471" in pg.evaluate("document.querySelector('#report').innerHTML"))

    # switched off: the private addresses come back, and the dialog says so
    pg.uncheck("#xpriv")
    md_off = pg.input_value("#xmd")
    check("switch off: the private addresses and the site's address are shown", all(s in md_off for s in ("10.20.30.40", "198.51.100.77", "Room 4B")))
    check("switch off: the note says what will show", "Off: this shows private addresses" in pg.text_content("#xnote"))
    pg.check("#xpriv")
    check("switch on again: they leave the Markdown again", not any(s in pg.input_value("#xmd") for s in EXPORT_PRIVATE))

    # the snapshot: the 60 s refresh changes the page, not what the dialog holds
    before = pg.input_value("#xmd")
    pg.evaluate("S.trace.cur.hops.forEach(h => { h.ip = '9.9.9.9'; }); S.det.target.name = 'CHANGED'; renderTrace(); renderDetail()")
    check("snapshot: a change on the page does not change the open dialog", pg.input_value("#xmd") == before and "CHANGED" not in pg.text_content("#xdlgT"))

    # Escape closes the dialog and only that; focus goes back to the button
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(150)
    r = pg.evaluate("[$('#xdlg').open, S.id, document.activeElement && document.activeElement.id]")
    check("export: Escape closes the dialog, stays on the target, focus on Export", r == [False, "internet-cloudflare-dns", "xbtn"], r)

    open_export(pg)
    pg.mouse.click(4, 4)                          # outside the dialog's box: the backdrop
    pg.wait_for_timeout(150)
    r = pg.evaluate("[$('#xdlg').open, S.id, document.activeElement && document.activeElement.id]")
    check("export: a click on the backdrop closes the dialog, stays on the target, focus on Export", r == [False, "internet-cloudflare-dns", "xbtn"], r)

    # leaving the target closes it too
    open_export(pg)
    pg.evaluate("location.hash = '#/'")
    pg.wait_for_function("!S.id")
    check("export: going to the overview closes the dialog", pg.evaluate("$('#xdlg').open") is False)

    # the strict Content-Security-Policy, as a browser enforces it: nothing the export does is refused
    strict, refused = b.new_page(viewport={"width": 1440, "height": 900}), []
    strict.on("console", lambda m: m.type == "error" and refused.append(m.text))
    strict.on("pageerror", lambda e: refused.append(str(e)))
    strict.add_init_script(f"if (!sessionStorage.getItem('x8')) {{ sessionStorage.setItem('x8', '1'); {EXPORT_LANG}; }}")
    strict.goto(URL + EXPORT_PAGE)
    strict.wait_for_selector("#xbtn")                 # waits by selector: a string expression would be refused by the policy
    strict.wait_for_timeout(600)
    strict.click("#xbtn")
    strict.wait_for_selector("#xdlg[open] #xmd")
    strict.wait_for_timeout(300)
    with strict.expect_download() as d:
        strict.click("[data-x=png]")
    check("export under the page's own policy: the PNG downloads", d.value.suggested_filename.endswith(".png"))
    strict.click("[data-x=copy]")
    strict.wait_for_timeout(200)
    strict.close()
    check("export under the page's own policy: no refused script, image or download", refused == [], refused)

    # Portuguese: the words of the button and the dialog
    ctx.close()
    ctx = b.new_context(viewport={"width": 1440, "height": 900}, bypass_csp=True)
    pg = ctx.new_page()
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.add_init_script(SLOW + "if (!sessionStorage.getItem('x9')) { sessionStorage.setItem('x9', '1'); localStorage.setItem('lang','pt'); localStorage.setItem('theme','light'); localStorage.setItem('src','all'); }")
    pg.goto(URL + EXPORT_PAGE)
    pg.wait_for_function("S.det && S.trace && S.trace.cur && document.querySelector('#xbtn')")
    check("Portuguese: the button says Exportar", pg.text_content("#xbtn") == "Exportar")
    pg.click("#xbtn")
    pg.wait_for_function("$('#xmd').value.length > 0")
    check("Portuguese: the dialog and the Markdown are in Portuguese",
          pg.text_content("#xdlgT").startswith("Exportar:") and "Período" in pg.input_value("#xmd") and "Remover endereços" in pg.text_content("#xdlg"))
    check("Portuguese: the report is 'Relatório de latência e perdas'", pg.input_value("#xmd").startswith("# Relatório de latência e perdas: "))
    pg.keyboard.press("Escape")
    ctx.close()

    # a phone: the dialog fits the width, the page does not scroll sideways
    phone = b.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True, device_scale_factor=2, bypass_csp=True)
    pg = phone.new_page()
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.add_init_script(SLOW + "if (!sessionStorage.getItem('xa')) { sessionStorage.setItem('xa', '1'); localStorage.setItem('lang','en'); localStorage.setItem('theme','dark'); localStorage.setItem('src','all'); }")
    pg.goto(URL + EXPORT_PAGE)
    pg.wait_for_function("S.det && S.trace && S.trace.cur && document.querySelector('#xbtn')")
    pg.click("#xbtn")
    pg.wait_for_function("$('#xmd').value.length > 0")
    pg.wait_for_timeout(200)
    r = pg.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth, Math.round($('#xdlg').getBoundingClientRect().right)]")
    check("phone 390 px: the export fits, no sideways scroll", r[0] <= r[1] and r[2] <= 390, r)
    phone.close()

    # the names: every form an ISP writes an address in, and public addresses that must stay
    ctx2, pg2, errs2 = export_page(b)
    leak = pg2.evaluate("""[xLeaks('77.100.51.198.in-addr.arpa', ['198.51.100.77']), xLeaks('077_100_051_198.isp.example', ['198.51.100.77']),
      xLeaks('001-002-003-004.x', ['1.2.3.4']), xLeaks('4.3.2.1.x', ['1.2.3.4']), xLeaks('1.0.0.10.isp.example', []), xLeaks('10.0.0.1.isp', []),
      xLeaks('50.113.0.203.in-addr.arpa', ['198.51.100.77']), xLeaks('edge.isp.example', ['198.51.100.77']), xLeaks('203.0.113.50.x', []),
      xLeaks('198-51-100-44.isp.example', ['198.51.100.77'])]""")
    check("names: reversed, padded, underscored and dashed addresses are caught; public ones are not",
          leak == [True, True, True, True, True, True, False, False, False, False], leak)

    # the loss still going on: the figure is for that stretch, the period's average under it
    pg2.evaluate("S.det.points.slice(-8).forEach(p => { p[2] = 35; })")
    open_fresh(pg2)
    r = pg2.evaluate("[XS.M.target.loss_since && XS.M.target.loss_since.loss_pct, XS.M.target.period_loss_pct, figures(XS.M)[1][1], figures(XS.M)[1][2]]")
    check("loss going on: the loss figure is for the stretch since it began, the period's average under it",
          r[0] is not None and abs(r[0] - 35) < .01 and r[1] < 35 and "35" in r[2] and " over " in r[3], r)
    pg2.keyboard.press("Escape")

    # nothing measured, and a route that stops short: each said only when it was measured
    ctx3, pg3, errs3 = export_page(b)
    pg3.evaluate("S.det.points.forEach(p => { p[2] = null; })")
    open_fresh(pg3)
    f = pg3.evaluate("findings(XS.M)")
    check("no loss measured: the findings say so, and do not say there is no loss",
          any("No loss was measured" in x for x in f) and not any(x == "No loss in this period." for x in f), f)
    ctx3.close()
    ctx4, pg4, errs4 = export_page(b)
    pg4.evaluate("S.trace.cur.hops[S.trace.cur.hops.length - 1].ip = S.det.target.host")
    open_fresh(pg4)
    f = pg4.evaluate("findings(XS.M)")
    check("the route ends at the target: the findings say it reaches the target",
          any("reaches the target" in x for x in f), f)
    ctx4.close()

    # the card at its worst: six sites with long names, long AS and reverse names, all the findings, both languages
    WORST = """(v => {
      const d = S.det, cur = S.trace.cur, tr = S.trace, n = cur.hops.length;
      d.points.slice(-8).forEach(p => { p[2] = 35; });
      tr.asn_names = { 64512: "An unusually long autonomous system organisation name, for the layout check" };
      cur.hops.forEach(h => { if (h.ip) { h.asn = 64512; h.ptr = "a-very-long-reverse-name-for-the-layout-check.backbone-north-region.isp-example.net"; } h.loss = 0; });
      if (v === "origin") {
        cur.hops[0].loss = 3;
        const k = Math.max(2, n - 3);
        for (let i = k; i < n; i++) cur.hops[i].loss = 40;
        cur.origin = cur.hops[k].ttl;
      } else {
        cur.hops[1].loss = 25; cur.origin = null;
      }
      const names = ["A long site name for the layout check, number one", "Second long site name, with extra words", "Third site",
        "Fourth site", "Fifth site", "Sixth long site name for the layout check"];
      const stat = ["down", "crit", "warn", "ok", "ok", "stale"];
      S.b.sources = names.map(nm => ({ name: nm, ip: null, place: null, note: null, network: null, asn: null, cc: "PT" }));
      byId().get(S.id).by_source = Object.fromEntries(names.map((nm, i) => [nm, stat[i]]));
      return names.length;
    })"""
    LAYOUT = """(() => {
      const B = __boxes.filter(b => b[4] > 400), hit = [];
      for (let i = 0; i < B.length; i++) for (let j = i + 1; j < B.length; j++) {
        const a = B[i], c = B[j];
        if (a[1] < c[3] - 1 && c[1] < a[3] - 1 && a[2] < c[4] - 1 && c[2] < a[4] - 1) hit.push([a[0], c[0]]);
      }
      return { hit: hit.slice(0, 6), out: __boxes.filter(b => b[1] < 0 || b[3] > 1200 || b[2] < 0 || b[4] > 675).map(b => b[0]), n: __boxes.length };
    })()"""
    NAMES = ["A long", "Second long", "Third", "Fourth", "Fifth", "Sixth long"]
    for variant, lang, priv in (("origin", "en", False), ("origin", "pt", False), ("limit", "en", True), ("limit", "pt", True)):
        ctxw, pgw, errsw = export_page(b, lang=lang, theme="light" if lang == "pt" else "dark")
        pgw.evaluate(WORST + '("' + variant + '")')
        pgw.evaluate("__boxes = []; __drawn = []")
        pgw.click("#xbtn")
        pgw.wait_for_function("$('#xdlg').open && $('#xmd').value.length > 0")
        if not priv:
            pgw.evaluate("__boxes = []; __drawn = []")
            pgw.uncheck("#xpriv")
        tag = f"{variant}, {lang}, {'private removed' if priv else 'private shown'}"
        lay = pgw.evaluate(LAYOUT)
        check(f"card at its worst ({tag}): no text overlaps another and all is inside the card", not lay["hit"] and not lay["out"], lay)
        drawn = pgw.evaluate("__drawn")
        more = "and 2 more" if lang == "en" else "e mais 2"
        check(f"card ({tag}): four sites listed, the rest counted", any(more in x for x in drawn), more)
        if not priv:
            got = [any(x.startswith(p) for x in drawn) for p in NAMES]
            check(f"card ({tag}): worst status first, the two ok sites left out", got == [True, True, True, False, False, True], got)
        if variant == "origin" and lang == "en":
            keep("worst_card_en.png", download(pgw, "[data-x=png]")[1])
            keep("worst_dialog_en.png", pgw.screenshot())
            pgw.click("[data-x=print]")
            keep("worst_report_en.pdf", pgw.pdf(format="A4", print_background=True))
        if variant == "origin" and lang == "pt":
            keep("worst_card_pt.png", download(pgw, "[data-x=png]")[1])
            pgw.click("[data-x=print]")
            keep("worst_report_pt.pdf", pgw.pdf(format="A4", print_background=True))
        ctxw.close()

    # the print chart: its text at the page's size, both strips labelled; the report from the healthy target, in both languages
    ctxp, pgp, errsp = export_page(b)
    open_fresh(pgp)
    pgp.click("[data-x=print]")
    pgp.set_viewport_size({"width": 695, "height": 900})   # the A4 text width in CSS px: 184 mm
    pgp.emulate_media(media="print")
    ratio = pgp.evaluate("""(() => {
      const s = document.querySelector('#report svg'), tx = s.querySelector('text');
      const k = s.getBoundingClientRect().width / s.viewBox.baseVal.width;
      return [parseFloat(getComputedStyle(tx).fontSize) * k / parseFloat(getComputedStyle(document.querySelector('#report p')).fontSize),
              s.innerHTML.includes('>loss<') && s.innerHTML.includes('>route<')];
    })()""")
    check("print chart: its text is at most the page's text size, and both strips are labelled", .6 <= ratio[0] <= 1 and ratio[1], ratio)
    keep("print_healthy_en.pdf", pgp.pdf(format="A4", print_background=True))
    pgp.emulate_media(media="screen")
    keep("card_healthy_en.png", download(pgp, "[data-x=png]")[1])
    ctxp.close()
    ctxq, pgq, errsq = export_page(b, lang="pt", theme="light")
    open_fresh(pgq)
    pgq.click("[data-x=print]")
    keep("print_healthy_pt.pdf", pgq.pdf(format="A4", print_background=True))
    ctxq.close()

    check("export: no page errors or console errors", not errors, errors[-5:])
    # a target that is down: the route goes quiet, and the report says where it was last heard; a dark page prints white
    dead = b.new_page(viewport={"width": 1440, "height": 900}, bypass_csp=True)
    dead.add_init_script("localStorage.setItem('lang', 'en'); localStorage.setItem('theme', 'dark')")
    dead.goto(URL + "/#/t/services-vps-frankfurt")
    dead.wait_for_selector("#xbtn:not([disabled])")
    dead.click("#xbtn")
    md = dead.input_value("#xmd")
    check("export: a dead target names the last hop that answers", "The last hop that answers is hop 4 · 198.51.100.1" in md and "Loss starts at" not in md, md[:900])
    dead.emulate_media(media="print")
    r = dead.evaluate("(() => { const c = getComputedStyle(document.documentElement); return [c.backgroundColor, c.colorScheme]; })()")
    check("export: a dark page prints on white, margins too", r == ["rgb(255, 255, 255)", "light"], r)
    dead.close()
    b.close()

# ---------- the targets page: its own server on a temporary targets.ini, with a password ----------
import argparse  # noqa: E402
import json  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
from http.server import ThreadingHTTPServer  # noqa: E402
from pathlib import Path  # noqa: E402

import smoketrace as st  # noqa: E402

d = Path(tempfile.mkdtemp())
ini = d / "targets.ini"
ini.write_text("[Internet]\nCloudflare = 1.1.1.1\nGoogle = 8.8.8.8\n\n[Sites / Lisbon]\nRouter = 10.40.1.1\n", encoding="utf-8")
a = argparse.Namespace(smokeping=None, targets=ini, agents="porto=" + "x" * 24, name="home")
st.init_db(d / "s.db", "home")
st.Handler.db = d / "s.db"
st.apply_config(a, st.load_config(a))
st.PASSWORD = "pw-for-the-test"
srv = ThreadingHTTPServer(("127.0.0.1", 0), st.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
EDIT_URL = f"http://127.0.0.1:{srv.server_address[1]}"

with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None)
    pg = b.new_page(viewport={"width": 1440, "height": 900}, bypass_csp=True)   # the checks below evaluate strings
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.add_init_script("localStorage.setItem('lang','en');localStorage.setItem('theme','dark')")
    pg.goto(EDIT_URL + "/login")
    pg.fill("#p", "pw-for-the-test")
    pg.click("#b")
    pg.wait_for_url(EDIT_URL + "/")
    pg.goto(EDIT_URL + "/#/targets")
    pg.wait_for_function("TG.data && document.querySelector('#tlist table')")
    check("the list shows the three targets", pg.evaluate("TG.data.targets.length") == 3)
    check("the sidebar marks Targets", pg.evaluate("document.querySelector('a.node[href=\"#/targets\"]').getAttribute('aria-current')") == "true")

    # add
    pg.click("[data-act=tadd]")
    pg.fill("#tform [name=group]", "Internet")
    pg.fill("#tform [name=name]", "Quad9")
    pg.fill("#tform [name=address]", "not a host!")
    pg.click("#tform button[type=submit]")
    pg.wait_for_function("document.querySelector('.ferr[data-for=address]').textContent.length > 0")
    check("a bad address is shown on its field", pg.evaluate("document.querySelector('[name=address]').getAttribute('aria-invalid')") == "true")
    pg.fill("#tform [name=address]", "9.9.9.9")
    pg.fill("#tform [name=loss_warn]", "5")
    pg.uncheck("#tform [name=agent][value=porto]")
    pg.click("#tform button[type=submit]")
    pg.wait_for_function("!TG.edit && TG.data.targets.some(x => x.name === 'Quad9')")
    q9 = pg.evaluate("TG.data.targets.find(x => x.name === 'Quad9')")
    check("added with its limit and only the server probing", q9["loss_warn"] == 5 and q9["slaves"] == [] and q9["master"] is True, q9)
    saved = json.loads((d / "targets.json").read_text(encoding="utf-8"))
    check("targets.json now holds the list", [t["name"] for t in saved["targets"]] == ["Cloudflare", "Google", "Router", "Quad9"], saved)
    check("the server probes it now", any(t["name"] == "Quad9" for t in st.Handler.targets))

    # edit: rename and move keeps the id
    pg.click("[data-tedit='internet-cloudflare']")
    pg.wait_for_function("TG.edit && TG.edit.id === 'internet-cloudflare'")
    pg.fill("#tform [name=group]", "DNS")
    pg.fill("#tform [name=name]", "Cloudflare 1.0.0.1")
    pg.fill("#tform [name=address]", "1.0.0.1")
    pg.keyboard.press("Enter")
    pg.wait_for_function("!TG.edit && TG.data.targets.some(x => x.group === 'DNS')")
    cf = next(t for t in st.Handler.targets if t["group"] == "DNS")
    check("a rename keeps the id (and the history)", cf["id"] == "internet-cloudflare" and cf["host"] == "1.0.0.1", cf)

    # filter keeps a half-filled form
    pg.click("[data-act=tadd]")
    pg.fill("#tform [name=name]", "half typed")
    pg.fill("#tq", "goo")
    pg.wait_for_timeout(100)
    check("filtering keeps what the form holds", pg.input_value("#tform [name=name]") == "half typed"
          and pg.evaluate("document.querySelectorAll('#tlist tbody tr:not(.grp)').length") == 1)
    pg.click("[data-act=tcancel]")

    # delete, with the confirmation
    pg.fill("#tq", "")
    pg.click("[data-tedit='internet-google']")
    pg.once("dialog", lambda dlg: dlg.accept())
    pg.click("[data-act=tdel]")
    pg.wait_for_function("!TG.data.targets.some(x => x.name === 'Google')")
    check("removed", not any(t["name"] == "Google" for t in st.Handler.targets))

    # the overview shows the new list
    pg.goto(EDIT_URL + "/#/")
    pg.wait_for_function("S.b && S.b.targets.length === 3")
    check("the overview has the edited list", sorted(x["name"] for x in pg.evaluate("S.b.targets")) == ["Cloudflare 1.0.0.1", "Quad9", "Router"])

    # edit where you are: a target's own page, add from a group's page, Esc closes without leaving
    pg.goto(EDIT_URL + "/#/t/internet-quad9")
    pg.wait_for_selector("#dhead [data-tedit]")
    pg.click("#dhead [data-tedit]")
    pg.wait_for_function("document.querySelector('#tdlg').open && document.querySelector('#tform')")
    pg.fill("#tform [name=name]", "Quad9 DNS")
    pg.click("#tform button[type=submit]")
    pg.wait_for_function("!document.querySelector('#tdlg').open && S.det && S.det.target.name === 'Quad9 DNS'")
    check("edited on its own page, which stays open", pg.evaluate("location.hash") == "#/t/internet-quad9")
    pg.goto(EDIT_URL + "/#/?g=Internet")
    pg.wait_for_selector(".head-meta [data-act=tadd]")
    pg.click(".head-meta [data-act=tadd]")
    pg.wait_for_function("document.querySelector('#tdlg').open && document.querySelector('#tform')")
    check("Add target on a group fills the group in", pg.input_value("#tform [name=group]") == "Internet")
    pg.keyboard.press("Escape")
    pg.wait_for_function("!document.querySelector('#tdlg').open && TG.edit === null")    # "close" comes a moment later
    check("Esc closes the form and stays on the group", pg.evaluate("location.hash") == "#/?g=Internet")

    # the sidebar from the targets page opens the group (it used to change only the address)
    pg.goto(EDIT_URL + "/#/targets")
    pg.wait_for_function("TG.data && document.querySelector('#tlist table')")
    pg.click("#tree [data-g='Internet']")
    pg.wait_for_function("document.querySelector('#view').dataset.page === 'dash'", timeout=3000)
    check("a group picked on the targets page opens", pg.evaluate("location.hash") == "#/?g=Internet"
          and pg.text_content("#view h1") == "Internet")

    def signout_and_save():
        # the sign-out is a form that POSTs; no link in the page still does a GET
        pg.goto(EDIT_URL + "/#/")
        pg.wait_for_function("S.b && S.b.auth")
        r = pg.evaluate("[document.querySelector('#out').tagName, document.querySelector('#out').method, document.querySelector('#out').getAttribute('action'), document.querySelector('#out button').textContent, document.querySelector('a[href=\"/logout\"]') === null]")
        check("sign out is a POST form, and no link still does a GET", r == ["FORM", "post", "/logout", "Sign out", True], r)

        # a double press of Save sends one request
        posts = []
        pg.on("request", lambda rq: posts.append(rq.url) if rq.method == "POST" and rq.url.endswith("/api/targets") else None)
        pg.click("[data-act=tadd]")
        pg.fill("#tform [name=group]", "Internet")
        pg.fill("#tform [name=name]", "Twice")
        pg.fill("#tform [name=address]", "9.9.9.10")
        pg.evaluate("(() => { const f = document.querySelector('#tform'); f.requestSubmit(); f.requestSubmit(); })()")
        pg.wait_for_function("!TG.busy && TG.data.targets.some(x => x.name === 'Twice')")
        pg.wait_for_timeout(300)
        check("a double press of Save sends one request", len(posts) == 1, len(posts))
    # the Sites page: Add site makes the texts here; the server keeps nothing and shows no existing token
    def add_site_checks():
        existing = "x" * 24                                   # porto's token in the AGENTS above, never on the page
        pg.goto(EDIT_URL + "/#/sites")
        pg.wait_for_function("SI.data && document.querySelector('[data-act=sadd]')")
        pg.click("[data-act=sadd]")
        pg.wait_for_selector("#aform")
        bad = pg.evaluate("I18N.en.sAddBadName")
        for name, want in (("all", bad), ("lisboa 2", bad), ("porto", pg.evaluate("I18N.en.sAddTaken('porto')"))):
            pg.fill("#aform [name=name]", name)
            pg.click("#aform [type=submit]")
            got = pg.inner_text("#aformErr")
            check(f"the name {name!r} is refused", got == want, got)
        pg.fill("#aform [name=name]", "lisbon-1")
        pg.click("#aform [type=submit]")
        pg.wait_for_selector("#aresult pre")
        tok = pg.evaluate("SI.add.token")
        check("the token is 48 lowercase hex characters", bool(__import__("re").fullmatch(r"[0-9a-f]{48}", tok or "")), tok)
        snips = pg.evaluate("[...document.querySelectorAll('#aresult pre')].map(p => p.textContent)")
        check("five ready texts: AGENTS, docker run, compose, .env, install", len(snips) == 5, len(snips))
        check("the AGENTS line keeps the current sites as a placeholder, plus the new site",
              snips[0] == f"AGENTS=<your current sites>,lisbon-1={tok}", snips[0])
        check("every text that needs the token has it, and the compose file reads it from .env",
              all(tok in s for s in (snips[0], snips[1], snips[3], snips[4])) and "${TOKEN:?" in snips[2])
        check("the server's address is in the texts", "SERVER=http://127.0.0.1:" in snips[1] and "SERVER: http://127.0.0.1:" in snips[2]
              and "--server http://127.0.0.1:" in snips[4], snips[1])
        check("the page warns that a loopback address is not reachable from agents",
              pg.evaluate("[...document.querySelectorAll('#aresult .warn-t')].map(x => x.textContent)") == [pg.evaluate("I18N.en.sAddLoop")])
        plain = pg.evaluate("[['http://nas:8099', 'http://100.101.2.3:8099', 'http://10.0.0.5:8099', 'https://site.example'].map(u => addWarnings(u).length)]")[0]
        check("a one-word name, a VPN address and a private address are not 'over the internet'", plain == [0, 0, 0, 0], plain)
        check("plain http to a public name is warned", pg.evaluate("addWarnings('http://mysite.example').length") == 1)
        page_text = pg.content()
        check("no existing token is on the page", existing not in page_text)
        pg.click("[data-act=smode][data-m=pull]")
        pull = pg.evaluate("[...document.querySelectorAll('#aresult pre')].map(p => p.textContent)")
        check("the pull switch changes the AGENTS line and the agent's command",
              pull[0] == f"AGENTS=<your current sites>,lisbon-1={tok}@http://<this-site-address>:8100" and "LISTEN=0.0.0.0:8100" in pull[1], pull[:2])
        check("the same token stays until the texts are made again", pg.evaluate("SI.add.token") == tok)
        pg.click("[data-act=sacancel]")
        pg.click("[data-act=sadd]")
        pg.fill("#aform [name=name]", "lisbon-2")
        pg.click("#aform [type=submit]")
        pg.wait_for_selector("#aresult pre")
        check("a new token each time the texts are made", pg.evaluate("SI.add.token") not in ("", tok))
        served = pg.evaluate("fetch('/api/sites').then(r => r.text())")
        check("the server answers /api/sites without any token", "token" not in served.lower() and "x" * 24 not in served)
        pg.set_viewport_size({"width": 390, "height": 844})
        pg.wait_for_timeout(200)
        check("the dialog fits a 390 px phone", pg.evaluate("document.documentElement.scrollWidth <= 390"))
        if os.environ.get("SHOT_DIR"):
            pg.screenshot(path=os.environ["SHOT_DIR"] + "/add-site-390-dark.png", full_page=True)
        pg.evaluate("document.documentElement.dataset.theme = 'light'")
        pg.set_viewport_size({"width": 1440, "height": 900})
        if os.environ.get("SHOT_DIR"):
            pg.screenshot(path=os.environ["SHOT_DIR"] + "/add-site-light.png", full_page=True)
        keys = [k for k in pg.evaluate("Object.keys(I18N.en)") if k.startswith("sAdd")]
        check("every Add-site text exists in English and Portuguese", all(k in pg.evaluate("Object.keys(I18N.pt)") for k in keys), keys)
        pg.click("[data-act=sacancel]")
        pg.goto(EDIT_URL + "/#/targets")
        pg.wait_for_timeout(200)
        check("leaving the Sites page drops the token", pg.evaluate("SI.add") is None)
    try:
        add_site_checks()
    except Exception as e:
        check("the Add-site checks ran", False, f"{type(e).__name__}: {e}")
    try:
        signout_and_save()
    except Exception as e:
        check('sign out and a double Save ran', False, type(e).__name__)
    check("no page errors", not errors, errors)
    b.close()
# ---------- keyboard and Escape (6): a group opens from the keyboard, Escape leaves every open form and the drawer,
# a Portuguese threshold is written with a decimal comma ----------
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None)
    pg = b.new_page(viewport={"width": 1440, "height": 900})
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.add_init_script("if (!sessionStorage.getItem('k6')) { sessionStorage.setItem('k6', '1');"
                       " localStorage.setItem('lang', 'en'); localStorage.setItem('theme', 'dark'); localStorage.setItem('view', 'heat'); }")
    pg.goto(URL + "/#/")
    wait_for(pg, "S.b")
    # "all: unset" on a text button must not take its focus ring; Edit stays in sight where the table scrolls sideways
    pg.goto(URL + "/#/sites")
    pg.wait_for_selector("table.slist")
    ring = pg.evaluate("""() => { const b = document.createElement('button'); b.className = 'link'; b.textContent = 'x';
        document.querySelector('#view').append(b); b.focus({focusVisible: true}); const o = getComputedStyle(b).outlineStyle; b.remove(); return o; }""")
    check("a text button shows its focus ring", ring == "solid", ring)
    # a time label at the very end of the chart's axis is drawn whole
    pg.add_init_script("""(() => { const f = CanvasRenderingContext2D.prototype.fillText; window.__cut = [];
        CanvasRenderingContext2D.prototype.fillText = function (s, x, y, ...r) {
          if (this.textAlign === 'center' && this.canvas.isConnected && /[:/]/.test(s) && x + this.measureText(s).width / 2 > this.canvas.clientWidth + .5) window.__cut.push(s);
          return f.call(this, s, x, y, ...r); }; })()""")
    pg.goto(URL + "/#/t/internet-cloudflare-dns")
    pg.reload()
    wait_for(pg, "S.det && document.querySelector('#chart')")
    # the window ends a minute after midnight, so its last label is the date
    cut = pg.evaluate("""() => { const m = new Date(); m.setHours(0, 0, 0, 0); const by = m / 1000 + 60 - S.det.to, d = S.det;
        d.from += by; d.to += by; d.points.forEach(p => p[0] += by); d.segments.forEach(s => { s.from += by; s.end += by; });
        window.__cut = []; drawChart(); return [window.__cut, typeof d.from, typeof d.to]; }""")
    check("a label at the end of the time axis is not cut", cut[0] == [] and cut[1] == cut[2] == "number", cut)
    pg.goto(URL + "/#/")
    pg.reload()
    wait_for(pg, "S.b")
    # a closed group with groups under it: the arrow keys open it, and focus stays on it
    g = pg.evaluate("""() => { const c = [...document.querySelectorAll('#tree .chev[data-tog]')].find(c => !c.classList.contains('open'));
        return c ? c.dataset.tog : null; }""")
    check("the demo has a closed group with groups under it", g is not None)
    if g:
        try:
            pg.focus(f'#tree button.node[data-g="{g}"]')
            pg.keyboard.press("ArrowRight")
            wait_for(pg, f"S.open.has({jq(g)})")
            pg.wait_for_timeout(100)
            r = pg.evaluate("[document.activeElement.dataset.g, !!document.querySelector('#tree .kids')]")
            check("the arrow right key opens a group and keeps the focus on it", r == [g, True], r)
            pg.keyboard.press("ArrowLeft")
            wait_for(pg, f"!S.open.has({jq(g)})")
            pg.wait_for_timeout(100)
            check("the arrow left key closes it again, focus still on it", pg.evaluate("document.activeElement.dataset.g") == g)
        except Exception as e:
            check("the arrow keys open and close a group", False, type(e).__name__)
    pg.set_viewport_size({"width": 390, "height": 844})
    pg.wait_for_timeout(150)
    pg.click("#menuBtn")
    pg.wait_for_timeout(120)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(120)
    check("Escape closes the phone's group drawer", pg.evaluate("document.body.classList.contains('drawer')") is False)
    pg.set_viewport_size({"width": 1440, "height": 900})
    pg.goto(URL + "/#/t/internet-cloudflare-dns")
    wait_for(pg, "S.det")
    pg.evaluate("S.det.loss_crit = 2.5; renderDetail()")
    pg.close()
    pg = b.new_page(viewport={"width": 1440, "height": 900})
    pg.add_init_script("if (!sessionStorage.getItem('k6pt')) { sessionStorage.setItem('k6pt', '1'); localStorage.setItem('lang', 'pt'); localStorage.setItem('theme', 'dark'); }")
    pg.goto(URL + "/#/t/internet-cloudflare-dns")
    wait_for(pg, "S.det")
    pg.evaluate("S.det.loss_crit = 2.5; renderDetail()")
    legend = pg.evaluate("document.querySelector('#legend').textContent")
    check("Portuguese thresholds use the decimal comma", "2,5" in legend and "2.5" not in legend, legend)
    pg.close()
    pg = b.new_page(viewport={"width": 1440, "height": 900})
    pg.add_init_script("if (!sessionStorage.getItem('k6e')) { sessionStorage.setItem('k6e', '1'); localStorage.setItem('lang', 'en'); localStorage.setItem('theme', 'dark'); }")
    pg.goto(EDIT_URL + "/login")
    pg.fill("#p", "pw-for-the-test")
    pg.click("#b")
    pg.wait_for_url(EDIT_URL + "/")
    pg.goto(EDIT_URL + "/#/targets")
    wait_for(pg, "TG.data && document.querySelector('[data-tedit]')")
    pg.click("[data-act=tadd]")
    wait_for(pg, "document.querySelector('#tform')")
    pg.focus("#tform [name=name]")
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(150)
    check("Escape leaves the inline target form", pg.evaluate("!document.querySelector('#tform')"))
    pg.goto(EDIT_URL + "/#/sites")
    wait_for(pg, "SI.data && document.querySelector('[data-act=sadd]')")
    pg.click("[data-act=sadd]")
    wait_for(pg, "document.querySelector('#aform')")
    pg.focus("#aform [name=name]")
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(150)
    check("Escape leaves the Add-site panel", pg.evaluate("!document.querySelector('#aform')"))
    check("no page errors in the keyboard checks", not errors, errors)
    b.close()

# ---------- the printed report (8): the sites table and its privacy note stay on one page, so no page holds a footer alone ----------
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None)
    pg = b.new_page(viewport={"width": 1440, "height": 900})
    pg.add_init_script("if (!sessionStorage.getItem('r8')) { sessionStorage.setItem('r8', '1'); localStorage.setItem('lang', 'pt');"
                       " localStorage.setItem('theme', 'dark'); } window.print = () => {};")
    pg.goto(URL + "/#/t/internet-cloudflare-dns")
    wait_for(pg, "S.det && S.trace && S.trace.cur")
    pg.click("#xbtn")
    wait_for(pg, "document.querySelector('#xdlg[open]')")
    pg.click("[data-x=print]")
    pg.emulate_media(media="print")
    r = pg.evaluate("""() => { const t = document.querySelector('#report .tail');
      return t ? [getComputedStyle(t).breakInside, !!t.querySelector('table'), !!t.querySelector('.foot')] : null; }""")
    check("the report's sites table and privacy note are kept together", r == ["avoid", True, True], r)
    pg.emulate_media(media="screen")
    b.close()

srv.shutdown()

print("\n" + ("ALL PASS" if not fails else f"{len(fails)} FAILED: {fails}"))
sys.exit(1 if fails else 0)
