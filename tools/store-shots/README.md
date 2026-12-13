# Store screenshots

How the Microsoft Store screenshots (1920x1080) are made, so they can be redone after UI
changes. Everything shown is invented demo data.

1. Debug build with a separate identity (see `tools/ui-review/cdp.py`):
   `TAURI_CONFIG='{"identifier":"app.keyway.desktop.dev","productName":"KeyWay Dev"}' cargo build -p keyway-desktop --features tauri/custom-protocol`.
2. `python capture_all.py` (needs `websocket-client`): for Turkish and English it creates
   a demo vault in a throw-away data folder, seeds `demo_seed*.js` (generic entries: work,
   servers, personal), pretends the panel was opened from a Jira tab in Edge, and saves
   2x screenshots to `shots/` (tree with the window match, search, entry editor, sign-in).
3. `python compose_store.py` (Pillow, Segoe UI) writes `out/tr-1..4.png`, `out/en-1..4.png`.

Listing texts: `docs/release/store-listing.txt`.
