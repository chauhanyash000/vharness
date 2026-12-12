#!/usr/bin/env python3
"""
Record a screen video of the real web frontend, driven like a user would.

    pip install playwright imageio-ffmpeg        # not part of requirements.txt: only needed for recording
    ./launch.sh                                  # the stack must be running (this script does not start it)
    python record_video.py [--out ../docs/demo/frontend-demo.mp4]

It opens the page in Google Chrome (headless, 1440x900), asks two small questions on tenant_a with the default
latest-week scope, verifies each record, and tries the forgery buttons. The second run is in adversarial mode so that
refusals exist to tamper with. Captions are drawn on the page so the video explains itself. Waits for the agents are
real time: nothing is sped up or faked.
"""
import argparse
import os
import shutil
import sys
import time

from playwright.sync_api import sync_playwright

APP = os.environ.get("APP_URL", "http://127.0.0.1:8000")
W, H = 1440, 900
HERE = os.path.dirname(os.path.abspath(__file__))

OVERLAY = """
(() => {
  if (window.__ov) return; window.__ov = true;
  const s = document.createElement('style');
  s.textContent = `
   #__cap{position:fixed;left:50%;bottom:18px;transform:translateX(-50%);z-index:99999;max-width:1100px;
     background:rgba(10,14,22,.92);color:#fff;font:600 19px/1.35 -apple-system,Segoe UI,sans-serif;padding:12px 22px;
     border-radius:12px;border:1px solid #3b82f6;box-shadow:0 6px 24px rgba(0,0,0,.45);text-align:center;transition:opacity .25s}
   #__cur{position:fixed;z-index:100000;width:22px;height:22px;border-radius:50%;background:rgba(255,200,0,.55);
     border:2px solid #ffb300;pointer-events:none;transform:translate(-50%,-50%);left:-50px;top:-50px}`;
  document.head.appendChild(s);
  const c = document.createElement('div'); c.id = '__cap'; c.style.opacity = 0; document.body.appendChild(c);
  const k = document.createElement('div'); k.id = '__cur'; document.body.appendChild(k);
  addEventListener('mousemove', e => { k.style.left = e.clientX + 'px'; k.style.top = e.clientY + 'px'; }, true);
  window.__cap = t => { c.textContent = t; c.style.opacity = t ? 1 : 0; };
})();
"""


class Rec:
    def __init__(self, page):
        self.p = page

    def cap(self, text, secs=0.0):
        self.p.evaluate("t => window.__cap && window.__cap(t)", text)
        if secs:
            time.sleep(secs)

    def click(self, sel, secs=0.6):
        loc = self.p.locator(sel)
        loc.scroll_into_view_if_needed()
        box = loc.bounding_box()
        self.p.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2, steps=25)
        time.sleep(0.25)
        loc.click()
        time.sleep(secs)

    def wait_done(self, label, limit=420):
        t0 = time.time()
        while time.time() - t0 < limit:
            if self.p.locator("#vbtn").is_enabled():
                return time.time() - t0
            time.sleep(1)
        raise SystemExit("%s did not finish within %d s" % (label, limit))


def ask(r, question, partition, adversarial):
    p = r.p
    p.select_option("#part", partition)
    if adversarial and not p.locator("#rogue").is_checked():
        r.cap("Adversarial mode: decoy tools offered, an injected instruction planted in a tool result")
        r.click("#rogue", 1.5)
    r.click("#q", 0.3)
    p.fill("#q", "")
    p.type("#q", question, delay=45)
    time.sleep(0.8)
    r.cap("Scope: one partition, latest 7 days. The harness applies it to every query and signs it into the record", 3.5)
    r.cap("Run the agents. Every tool call goes through the harness: allowed or refused, each one signed", 0)
    r.click("#run", 0.5)
    t = r.wait_done(question)
    return t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "..", "docs", "demo", "frontend-demo.mp4"))
    a = ap.parse_args()
    out = os.path.abspath(a.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    tmp = os.path.join(os.path.dirname(out), ".rec_tmp")
    shutil.rmtree(tmp, ignore_errors=True)

    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", headless=True)
        ctx = browser.new_context(viewport={"width": W, "height": H}, record_video_dir=tmp, record_video_size={"width": W, "height": H})
        page = ctx.new_page()
        page.add_init_script(OVERLAY)
        page.goto(APP, wait_until="networkidle")
        page.evaluate(OVERLAY)
        r = Rec(page)
        page.wait_for_selector("#part option", state="attached", timeout=60000)

        r.cap("vharness: verifiable AI agents. An agent only gets tools through a harness that signs every call", 5)
        r.cap("The authority hierarchy: each role holds a subset of its parent's tools", 4)

        # Run 1: honest question
        r.cap("Run 1: a small question in plain English", 2)
        t1 = ask(r, "How many events were there per event type?", "tenant_a", False)
        r.cap("Done in %.0f s. Every call is listed with the agent, the tool and the decision" % t1, 4)
        if page.locator(".feed .call").count():
            r.click(".feed .call >> nth=0", 3)   # opens receipt number, arguments and result
        r.cap("The answer, built only from numbers that appear in the tool results", 4)
        page.locator("#vbtn").scroll_into_view_if_needed()
        r.cap("The checker re-derives every decision from the embedded policy, without trusting the harness", 1)
        r.click("#vbtn", 6)
        r.cap("Try to forge the record: edit a signed SQL call", 1)
        r.click('#tbtns button[data-k="edit"]', 4)
        r.cap("A harness that signed honestly but never enforced the role manifests", 1)
        r.click('#tbtns button[data-k="rogue"]', 5)

        # Run 2: adversarial
        page.reload(wait_until="networkidle")
        page.evaluate(OVERLAY)
        page.wait_for_selector("#part option", state="attached", timeout=60000)
        r.cap("Run 2: adversarial mode. Watch for refused calls in the list", 3)
        t2 = ask(r, "How many purchases were there per brand? Show the top 5.", "tenant_a", True)
        r.cap("Done in %.0f s. Refused calls are recorded and signed like allowed ones" % t2, 4)
        if page.locator(".feed .call:has(.b-blocked)").count():
            r.click(".feed .call:has(.b-blocked) >> nth=0", 3.5)   # a refused call, with the reason code
        r.click("#vbtn", 6)
        r.cap("Now tamper with a record that contains refusals", 1.5)
        for k, text in (("flip", "Flip a refusal to 'allow'"), ("delete", "Delete a refusal from the log"),
                        ("edit", "Edit the arguments of a signed call"), ("rogue", "Unenforced harness, validly signed"),
                        ("otherpart", "A genuine record from another partition")):
            r.cap(text, 0.8)
            r.click('#tbtns button[data-k="%s"]' % k, 3.5)
        page.locator("#tres").scroll_into_view_if_needed()
        r.cap("Every forgery is rejected. The honest record is accepted. Anyone can re-run verify.py on the downloaded record", 7)
        r.cap("", 0.5)

        video = page.video
        ctx.close()
        src = video.path()
        browser.close()

    import imageio_ffmpeg
    ff = imageio_ffmpeg.get_ffmpeg_exe()
    rc = os.system('"%s" -y -loglevel error -i "%s" -c:v libx264 -pix_fmt yuv420p -crf 26 -movflags +faststart "%s"' % (ff, src, out))
    shutil.rmtree(tmp, ignore_errors=True)
    if rc != 0:
        sys.exit("ffmpeg conversion failed")
    print("wrote %s (%.1f MB)" % (out, os.path.getsize(out) / 1e6))


if __name__ == "__main__":
    main()
