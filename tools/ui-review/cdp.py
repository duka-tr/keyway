"""Drive the Keyway panel over the WebView2 DevTools protocol (development only).

No global keystrokes and no screen capture: commands run inside the page and screenshots
come from the webview itself, so nothing outside the panel is touched or recorded.

Build the debug app with a separate identity, so it never collides with an installed
KeyWay (single-instance would otherwise hand over to the user's running copy):
    TAURI_CONFIG='{"identifier":"app.keyway.desktop.dev","productName":"KeyWay Dev"}'         cargo build -p keyway-desktop --features tauri/custom-protocol

Start it with:
    WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9333
    KW_DEV_UI_REVIEW=1  KW_DATA_DIR=<throwaway dir>
Optionally KW_DEV_FAKE_WINDOW="saplogon.exe|TST(1)/000" makes every panel opening behave
as if it came from that window (window matching review without SAP GUI installed).

Stop it by PID only. Never `taskkill /IM keyway.exe`: that also kills the user's copy.

Usage:
    python cdp.py eval "<javascript>"
    python cdp.py shot out.png
    python cdp.py fill "<css selector>" "<value>"      # React-compatible input setter
    python cdp.py click "<css selector or text=Label>"
"""

import base64
import json
import sys
import time
import urllib.request

import websocket

import os
PORT = int(os.environ.get("KW_CDP_PORT", "9333"))


def connect():
    targets = json.load(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json"))
    # KW_CDP_MATCH picks a window by URL (e.g. "#sharing" for the sharing window).
    match = __import__("os").environ.get("KW_CDP_MATCH", "")
    page = next(t for t in targets if t.get("type") == "page" and match in t.get("url", ""))
    return websocket.create_connection(page["webSocketDebuggerUrl"], timeout=20, suppress_origin=True)


_id = 0


def call(ws, method, **params):
    global _id
    _id += 1
    ws.send(json.dumps({"id": _id, "method": method, "params": params}))
    while True:
        msg = json.loads(ws.recv())
        if msg.get("id") == _id:
            if "error" in msg:
                raise RuntimeError(msg["error"])
            return msg.get("result", {})


def evaluate(ws, expr):
    res = call(ws, "Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
    if "exceptionDetails" in res:
        raise RuntimeError(res["exceptionDetails"])
    return res.get("result", {}).get("value")


FILL = """
(() => {
  const el = document.querySelector(%s);
  if (!el) throw new Error('no element ' + %s);
  const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype
    : el.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, %s);
  el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
  return true;
})()
"""

CLICK = """
(() => {
  const q = %s;
  let el = null;
  if (q.startsWith('text=')) {
    const label = q.slice(5);
    el = [...document.querySelectorAll('button, label, [role=option]')]
      .find(e => e.textContent.trim() === label || e.getAttribute('aria-label') === label);
  } else {
    el = document.querySelector(q);
  }
  if (!el) throw new Error('no element ' + q);
  el.click();
  return true;
})()
"""


def main():
    ws = connect()
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "eval":
        print(json.dumps(evaluate(ws, args[0]), ensure_ascii=False))
    elif cmd == "fill":
        sel, value = json.dumps(args[0]), json.dumps(args[1])
        evaluate(ws, FILL % (sel, sel, value))
    elif cmd == "click":
        evaluate(ws, CLICK % json.dumps(args[0]))
    elif cmd == "shot":
        time.sleep(0.3)
        data = call(ws, "Page.captureScreenshot", format="png")["data"]
        with open(args[0], "wb") as f:
            f.write(base64.b64decode(data))
        print("saved", args[0])
    ws.close()


if __name__ == "__main__":
    main()
