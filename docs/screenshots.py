"""The README's screenshots and the social preview, taken from the demo. Run from the repository root:

    pip install playwright && python -m playwright install chromium
    python docs/screenshots.py                  # writes into docs/; CHROMIUM=<path> uses a browser you already have
    python docs/screenshots.py <output folder>  # writes elsewhere, e.g. to look before committing anything

They are regenerated rather than edited, so they always show the dashboard as it is. The social card is rendered
from docs/social/preview.html, with its chart taken from the same demo, and every text box is checked to stay on
the card."""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"            # the sources (the card's page); the images go to DOCS unless a folder is given
PORT = 8098
URL = f"http://127.0.0.1:{PORT}"
JPEG = {"type": "jpeg", "quality": 88}
RANGES = {"3 h": 10800, "24 h": 86400, "7 d": 604800, "30 d": 2592000}


def new_page(browser, theme="dark", view="heat", **kw):
    page = browser.new_page(bypass_csp=True, **kw)   # the script evaluates strings in the page
    # the README is in English; the theme and the dashboard's view are the viewer's choices, set here
    page.add_init_script(f"localStorage.setItem('lang', 'en'); localStorage.setItem('theme', '{theme}');"
                         f"localStorage.setItem('view', '{view}'); localStorage.setItem('brange', '86400')")
    return page


def dashboard(page, hash_="#/"):
    page.goto(f"{URL}/{hash_}")
    page.wait_for_function("S.b && document.querySelector('#mainp')")
    page.wait_for_timeout(900)          # the cards' small charts


def open_target(page, tid, range_label=None):
    page.goto(f"{URL}/#/t/{tid}")
    page.wait_for_function(f"S.id === {json.dumps(tid)} && S.det && S.trace && S.geo")   # this target's, not the last one
    if range_label:
        page.get_by_role("button", name=range_label, exact=True).click()
        page.wait_for_function(f"S.det && S.det.to - S.det.from === {RANGES[range_label]}")
    page.wait_for_timeout(300)


def click_route(page, label, last=True):
    """Click the chart in the middle of a segment with that route letter; wait for its traceroute."""
    xy = page.evaluate("""([l, last]) => {
        const segs = S.det.segments.filter(s => s.label === l), s = last ? segs.pop() : segs[0];
        const r = document.querySelector('#chart').getBoundingClientRect();
        return [r.left + S.geo.X((s.from + s.end) / 2), r.top + 110]; }""", [label, last])
    page.mouse.click(*xy)
    page.wait_for_function(f"S.trace && S.trace.cur && S.trace.cur.label === '{label}' && S.sel")


def click_loss(page):
    """Click the round of the most loss (the demo's real-loss hour), in the middle of its bar."""
    xy = page.evaluate("""() => {
        const p = S.det.points.reduce((m, q) => q[2] > m[2] ? q : m), r = document.querySelector('#chart').getBoundingClientRect();
        return [r.left + S.geo.X(p[0]) + S.geo.bw / 2, r.top + 110]; }""")
    page.mouse.click(*xy)
    page.wait_for_function("S.trace && S.trace.cur && S.trace.cur.origin != null")


def section(page, locator, path, right=24):
    """A part of the page with a little of the page around it: the sections have no side padding of their own."""
    box, top = locator.bounding_box(), page.evaluate("scrollY")     # the box is on screen, the clip on the page
    page.screenshot(path=path, full_page=True, clip={"x": box["x"] - 24, "y": box["y"] + top, "width": box["width"] + 24 + right,
                                                     "height": box["height"]}, **JPEG)


def frame(page, first, last, path, pad_bottom=16):
    """From the top of one part of the page to the bottom of another, with the page's padding around it."""
    a, b = first.bounding_box(), last.bounding_box()
    top = page.evaluate("scrollY")
    page.screenshot(path=path, full_page=True, clip={"x": a["x"] - 16, "y": a["y"] + top - 8, "width": a["width"] + 32,
                                                     "height": b["y"] + b["height"] - a["y"] + pad_bottom}, **JPEG)


def main():
    global DOCS
    if len(sys.argv) > 1:
        DOCS = Path(sys.argv[1]).resolve()
        (DOCS / "social").mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        server = subprocess.Popen([sys.executable, str(ROOT / "smoketrace.py"), "--demo", "--port", str(PORT),
                                   "--db", str(Path(tmp, "history.db"))])   # the demo keeps demo.db beside it
        try:
            for _ in range(120):
                try:
                    urllib.request.urlopen(URL + "/api/overview", timeout=2)
                    break
                except OSError:
                    time.sleep(0.5)
            shoot()
        finally:
            server.terminate()
            server.wait()
    print("screenshots written to", DOCS)


def shoot():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None)

        for theme, name in (("dark", "overview.jpg"), ("light", "overview-light.jpg")):
            page = new_page(browser, theme, viewport={"width": 1600, "height": 1000})
            dashboard(page)
            page.screenshot(path=DOCS / name, **JPEG)
            page.close()
        page = new_page(browser, view="cards", viewport={"width": 1600, "height": 1000})
        dashboard(page, "#/?st=down,crit,warn")
        page.screenshot(path=DOCS / "cards.jpg", **JPEG)
        page.close()
        page = new_page(browser, view="table", viewport={"width": 1600, "height": 1000})
        dashboard(page, "#/?g=Sites")
        page.screenshot(path=DOCS / "table.jpg", **JPEG)
        page.close()

        page = new_page(browser, viewport={"width": 1600, "height": 1000})
        open_target(page, "internet-cloudflare-dns")
        click_route(page, "B")
        page.mouse.move(10, 10)
        page.wait_for_timeout(400)
        page.screenshot(path=DOCS / "detail.jpg", full_page=True, **JPEG)
        section(page, page.locator("#trace"), DOCS / "trace.jpg", right=0)

        open_target(page, "internet-quad9")
        click_loss(page)
        section(page, page.locator("#trace"), DOCS / "loss.jpg", right=0)

        open_target(page, "internet-google-dns", "3 h")
        box = page.locator("#chart").bounding_box()
        page.mouse.move(box["x"] + box["width"] * 0.56, box["y"] + 120)
        page.wait_for_timeout(200)
        section(page, page.locator("#chart").locator("xpath=ancestor::section[1]"), DOCS / "flap.jpg")
        page.close()

        page = new_page(browser, viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True, has_touch=True)
        open_target(page, "internet-cloudflare-dns")
        # from the chart's heading to the first site's hop table, the one the page opens on
        frame(page, page.locator("#chart").locator("xpath=ancestor::section[1]"), page.locator("#trace .tw").first,
              DOCS / "phone.jpg", pad_bottom=0)
        page.close()

        page = new_page(browser, viewport={"width": 1600, "height": 1000})
        page.goto(f"{URL}/#/sites")
        page.wait_for_function("""document.querySelector('[data-page="sites"]') && document.querySelector('[data-page="sites"] table, [data-page="sites"] .site')""")
        page.wait_for_timeout(600)          # the sites' answers and their first refresh
        bottom = page.evaluate("""() => { const v = document.querySelector('[data-page="sites"]');
            return Math.max(...[...v.querySelectorAll('*')].map(e => e.getBoundingClientRect().bottom)); }""")
        page.screenshot(path=DOCS / "sites.jpg", clip={"x": 0, "y": 0, "width": 1600, "height": min(1000, bottom + 32)}, **JPEG)
        page.close()

        # the card's chart: the same target and route as detail.jpg, at the width the card shows it in
        page = new_page(browser, viewport={"width": 452, "height": 900}, device_scale_factor=3)
        open_target(page, "internet-cloudflare-dns")
        click_route(page, "B")
        page.mouse.move(2, 2)
        page.wait_for_timeout(300)
        box, top = page.locator("#chart").bounding_box(), page.evaluate("scrollY")
        page.screenshot(path=DOCS / "social" / "chart.jpg", full_page=True,
                        clip={"x": box["x"], "y": box["y"] + top, "width": box["width"], "height": min(334, box["height"])},
                        **JPEG)
        page.close()

        # the card is the repository's page with this chart in it; every text box must stay inside the card
        card = browser.new_page(viewport={"width": 1280, "height": 640})
        card.goto((ROOT / "docs" / "social" / "preview.html").as_uri())
        card.evaluate("src => { document.querySelector('.shot img').src = src; }", (DOCS / "social" / "chart.jpg").as_uri())
        card.wait_for_function("document.querySelector('.shot img').naturalWidth > 0")
        boxes = card.evaluate("""() => [...document.querySelectorAll('.text, .text h1, .text p, .sub, .caption, .shot, .routes, .routes text, .brand img')]
            .map(e => { const r = e.getBoundingClientRect(); return [e.className || e.tagName, r.left, r.top, r.right, r.bottom]; })""")
        bad = [b for b in boxes if b[1] < 0 or b[2] < 0 or b[3] > 1280 or b[4] > 640]
        assert not bad, f"a box passes the card's 1280 x 640 canvas: {bad}"
        card.screenshot(path=DOCS / "social-preview.png")
        browser.close()


if __name__ == "__main__":
    main()
