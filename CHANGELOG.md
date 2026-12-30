# Changelog

## 0.3.0 (2026-12-30) — "Keyboard & Evidence"

### New Tools (16)
- `wait_for` — wait for text, selector, URL change, or dialog (replaces flaky sleeps)
- `snapshot` — accessibility tree → stable UIDs for click/fill/press_key
- `click` / `fill` / `press_key` / `hover` / `drag` / `upload_file` — UID/selector-based interaction
- `handle_dialog` — pre-configure alert/confirm/prompt handling (accept/dismiss/prompt text)
- `emulate` — viewport, color scheme, media, locale, timezone, geolocation, user agent
- `network_export` — HAR 1.2 or JSON evidence file (opens in DevTools/Charles/Fiddler)
- `search_traffic` — contains/regex over URL/headers/bodies, raw match, scrubbed excerpts, timeout guard
- `vault` — host-scoped test credentials (put/list/get/remove, 0600 file, atomic write)
- `keyboard_status` — display server, installed backends (xdotool/ydotool/wtype), chosen backend, XKB layout
- `keyboard_type` — OS-level typing via xdotool/ydotool/wtype (delay, window targeting)
- `keyboard_key` — OS-level key/combo (Ctrl+Shift+T, Super, F11…) — xdotool/ydotool hold modifiers, wtype sequential

### Core Improvements
- **Pure logic modules** (`src/*.mjs`): cookies, search, similarity, vault hiding, config, keyboard, snapshots, traffic, credentials, guests, prepare, input, format, HAR — all unit-testable without I/O
- **61 unit tests** (0 I/O) + **53 smoke tests** (full browser) + **profile safety test** (byte-identical copy proof)
- **Config layering**: defaults < file < env < flags — file lookup: `$OFFSEC_BROWSER_CONFIG`, `./offsec-browser.json`, `~/.config/offsec-browser/config.json`
- **Error taxonomy**: actionable messages for timeout, connection refused, net::ERR_*, no keyboard backend
- **Stderr privacy disclaimers** on every browser launch and profile copy
- **Traffic ring buffer**: 5000 records / 200 MB, stable IDs, slot-tagged, source-tagged
- **Identity registry** syncs on `activateSlot` + `cookies set` (fixes Playwright Cookie-header-in-event gap)
- **Vault host normalization**: scheme/path stripped, case-insensitive, subdomain coverage
- **Search runs on raw text** (secret queries match); excerpts shown are scrubbed
- **Profile copy mode**: whole user-data-dir copied, caches excluded, source never written, copy cleaned on close

### v0.2.0 Compatibility
All 25 original tool names, argument shapes, and result text formats preserved:
`browser_start`, `browser_close`, `profiles_list`, `profile_launch`, `goto`, `evaluate`, `html`, `screenshot`, `console`, `network`, `cookies`, `local_storage`, `intercept`, `replay`, `xss_reflection_probe`, `form_fill_submit`, `auto_recon`, `taint_scan`, `context_open`, `context_use`, `context_list`, `context_close`, `session_snapshot`, `session_restore`, `profile_safety_test` (external), `offsec-browser` server metadata.

### Bug Fixes
- Cookie `expires: null` (session) vs `undefined` handling — 1970 dates now correctly treated as expired
- `parseSetCookie` `Expires` attribute: `Date.parse` NaN guarded
- `Vault.hideHeaders`: hides cookie **values** (not just names) in header display
- `looksSecret`: 24-char mixed-case+digit threshold (not 20)
- `siteCovers`: IP hostnames handled (no suffix match on IPs)
- `credentials` regex: underscore boundaries `(^|-|_)...(-|_|$)`
- `coerceArgs`: string length cap 10000, unknown keys dropped

## 0.2.0 (2026-12-28) — "Privilege Pairs"
- Multi-context slots (A, B, guest…) for IDOR/BOLA
- `replay` with identity swap (record_id + account + chosen cookies)
- Traffic interception (block/delay/modify/fulfill)
- Auto-recon surface scan
- XSS reflection probe with DOM sink check
- Taint scan heuristic
- Profile copy mode (source never written)
- Ring buffer traffic (5000/200MB)

## 0.1.0 (2026-12-25) — Initial
- Ephemeral browser launch
- Basic navigation, evaluate, console, network, cookies
- Profile launch (copy + attach)

