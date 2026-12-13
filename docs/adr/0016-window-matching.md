# 0016. Window matching

- Status: Accepted
- Date: 2026-11-28

## Context

The panel already remembers the window it was opened from as the auto-type target
(ADR 0013). With many systems, finding the right entry is the slow part. Auto-type
was verified against a real SAP GUI logon screen (client prefilled,
the default sequence logs in), so the next step is to put the right entry first.

## Decision

- **Rules on entries.** An entry may carry up to 20 window rules. A rule has an optional
  `process` (executable file name, `.exe` and case optional, no path) and an optional
  `title` pattern; at least one is required. Every part that is set must match.
- **Title patterns.** Without `*` the pattern only has to occur in the title; with `*`
  it must cover the whole title, `*` standing for any text (`SAP*`, `*- Google Chrome`).
  Comparison uses the search folding (case, accents, Turkish dotted/dotless I).
- **Ranking.** A title match beats a process-only match; longer literal titles beat
  shorter ones; ties are sorted by name.
- **Panel.** When the panel opens, the core reads the target window's title and process
  name (`kw-platform::autotype::window_info`). Matching entries are listed first under
  "For this window" and the best one is selected, so Enter fills it in. Searching
  replaces the list as before.
- **SAP GUI.** A `saplogon.exe` window titled `SID(session)/client` (e.g. `TST(1)/000`)
  is recognized as an SAP system. The session and client change with every logon, so the
  proposed rule is `saplogon.exe` + `TST*`: every session and client of that system. The
  same system id in several places matches several entries; the panel shows each
  one's folder so the user picks the right one. If no entry matches, the panel
  offers "No entry for TST yet - add one", prefilled with the name and the rule.
- **Editing.** Rules are shown as short labels ("SAP · TST", "chrome.exe · Portal*").
  "Link to this window" adds the proposed rule for the window the panel was opened from;
  the raw program and title boxes are under "Advanced".
- **Storage.** Rules are part of the encrypted metadata payload (`windowRules`, spec 5.2)
  and travel in share packages (spec 6). Older versions ignore the field. CSV exports
  carry them in a `window` column (`program | title`, rules separated by `;`), written
  only when some entry has rules and read back on import.
- **No automatic typing.** A match only selects an entry; nothing is typed until the user
  presses Enter. A window can choose any title, so a match is a convenience, never an
  authorization (threat model T18).

## Consequences

- Window titles and process names are read only when the panel opens and are kept in
  memory; they are stored only when the user saves them as a rule, encrypted like every
  other field.
- Elevated processes may not reveal their executable name; title rules still work.
- The SAP recognition depends on SAP GUI's default title format; other formats still
  work with manual rules under "Advanced".

## Alternatives considered

- **Learning from use** (remember which entry was typed into which window): no setup,
  but it stores a history of window titles and is hard to explain or correct. May be
  added later as a suggestion on top of explicit rules.
- **Regular expressions**: more power than users need, and a hostile pattern in a shared
  package could be expensive to evaluate. `*` covers the real cases.
- **Browser URL matching**: needs UI Automation or a browser extension; titles usually
  carry the site name. Left for the browser extension.
