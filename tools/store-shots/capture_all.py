"""Demo vault + 2x panel screenshots for the Store, in Turkish and English."""
import base64
import json
import os
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ui-review"))
import cdp  # noqa: E402

SP = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "target", "debug", "keyway.exe")
SHOTS = os.path.join(SP, "shots")
os.makedirs(SHOTS, exist_ok=True)

RUNS = {
    "tr": dict(prefix="p", seed="demo_seed.js", window="msedge.exe|Jira - Proje panosu - Microsoft Edge",
               search="sunucu", edit_label="Düzenle", all_label="Tüm kayıtlar", lock_label="Kilitle"),
    "en": dict(prefix="e", seed="demo_seed_en.js", window="msedge.exe|Jira - Project board - Microsoft Edge",
               search="server", edit_label="Edit", all_label="All entries", lock_label="Lock"),
}
PASSWORD = "Demo-Vault-2026-x"


def ws():
    for _ in range(40):
        try:
            return cdp.connect()
        except Exception:
            time.sleep(0.5)
    raise RuntimeError("no webview")


def ev(js):
    w = ws()
    try:
        return cdp.evaluate(w, js)
    finally:
        w.close()


def shot(name, js=None, wait=1.0):
    w = ws()
    if js:
        cdp.evaluate(w, js)
        time.sleep(wait)
    width = cdp.evaluate(w, "innerWidth")
    height = cdp.evaluate(w, "innerHeight")
    cdp.call(w, "Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=2, mobile=False)
    time.sleep(0.6)
    data = cdp.call(w, "Page.captureScreenshot", format="png")["data"]
    cdp.call(w, "Emulation.clearDeviceMetricsOverride")
    w.close()
    open(os.path.join(SHOTS, name + ".png"), "wb").write(base64.b64decode(data))
    print("shot", name, width, height)


SET = "(()=>{const el=document.querySelector(%s); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(el,%s); el.dispatchEvent(new Event('input',{bubbles:true})); return 1})()"


def fill(sel, value):
    ev(SET % (json.dumps(sel), json.dumps(value)))


def click(sel):
    ev("document.querySelector(%s).click(); 1" % json.dumps(sel))


for lang, r in RUNS.items():
    data = os.path.join(SP, f"demo-{lang}")
    shutil.rmtree(data, ignore_errors=True)
    os.makedirs(data)
    json.dump({"language": lang}, open(os.path.join(data, "settings.json"), "w"))
    env = dict(os.environ, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS="--remote-debugging-port=9333",
               KW_DEV_UI_REVIEW="1", KW_DATA_DIR=data, KW_DEV_FAKE_WINDOW=r["window"])
    app = subprocess.Popen([EXE], env=env)
    time.sleep(4)
    subprocess.Popen([EXE], env=env)  # second start shows the panel
    time.sleep(3)
    # setup
    fill("label:nth-of-type(1) input", PASSWORD)
    fill("label:nth-of-type(2) input", PASSWORD)
    click("button.primary")
    time.sleep(4)
    click("input[type=checkbox]")
    click("button.primary")
    time.sleep(3)
    print(ev(open(os.path.join(SP, r["seed"]), encoding="utf-8").read()))
    # reload so the panel lists the seeded entries, then unlock
    ev("location.reload(); 1")
    time.sleep(3)
    try:
        fill("input[type=password]", PASSWORD)
        click("button.primary")
        time.sleep(4)
    except Exception:
        pass
    ev("window.dispatchEvent(new Event('kw-focus')); 1")
    time.sleep(1.5)
    p = r["prefix"]
    shot(f"{p}2-tree", "[...document.querySelectorAll('button')].find(b=>b.innerText.includes(%s)).click()" % json.dumps(r["all_label"]))
    shot(f"{p}3-search", SET % (json.dumps("input[type=search]"), json.dumps(r["search"])))
    ev(SET % (json.dumps("input[type=search]"), json.dumps("")))
    time.sleep(0.8)
    shot(f"{p}4-editor", "document.querySelector('button[aria-label=%s]').click()" % json.dumps(r["edit_label"]))
    ev("document.querySelector('.editor-header button').click(); 1")
    time.sleep(0.8)
    click("button[aria-label=%s]" % json.dumps(r["lock_label"]))
    time.sleep(2)
    subprocess.Popen([EXE], env=env)
    time.sleep(3)
    shot(f"{p}5-signin")
    app.kill()
    subprocess.run(["taskkill", "/F", "/PID", str(app.pid)], capture_output=True)
    time.sleep(2)
print("done")
