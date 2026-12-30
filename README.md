# offsec-browser

> A **Chrome/Chromium Model Context Protocol (MCP) server** for offensive-security
> runtime PoC testing — built for AI agents (Claude, OpenCode, Cursor, etc.) to
> drive a real browser: navigate, evaluate JS, capture console/network,
> **tamper with requests**, control cookies/localStorage, replay requests
> server-side, probe XSS reflection, and **reuse an existing browser profile
> without breaking it**. Headless *and* headed.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Node](https://img.shields.io/badge/node-%3E%3D18-brightgreen)
![MCP](https://img.shields.io/badge/MCP-tools-blue)

`mcp` · `chrome` · `browser-automation` · `playwright` · `offensive-security` ·
`pentesting` · `bug-bounty` · `xss` · `request-interception` · `ai-agent` ·
`claude` · `opencode` · `web-security`

---

## Why

Generic browser MCP tools let an agent *look* at a page. Runtime PoC testing needs
an agent to **act** on it: strip an auth header, fulfill a canned response, delay a
request to win a race, steal/set a cookie, replay a tampered request, prove an
XSS actually executed, **type at the OS level** (X11/Wayland) for native/desktop
targets, and **search recorded traffic** for evidence. `offsec-browser` exposes
exactly those primitives over MCP, and can attach to **your real logged-in Chrome
session** safely.

## v0.3.0 Highlights

| New | Purpose |
|---|---|
| `wait_for` | Wait for text/selector/url/dialog — replaces flaky sleeps |
| `snapshot` | Accessibility tree → stable UIDs for click/fill/press_key |
| `click` / `fill` / `press_key` / `hover` / `drag` / `upload_file` | UID/selector-based interaction |
| `handle_dialog` | Pre-configure alert/confirm/prompt (accept/dismiss/prompt text) |
| `emulate` | Viewport, color scheme, media, locale, timezone, geolocation, UA |
| `network_export` | HAR 1.2 or JSON evidence file (DevTools/Charles/Fiddler) |
| `search_traffic` | Contains/regex over URL/headers/bodies, raw match, scrubbed excerpts |
| `vault` | Host-scoped test credentials (put/list/get/remove, 0600, atomic) |
| `keyboard_status` | Display server, installed backends (xdotool/ydotool/wtype), XKB layout |
| `keyboard_type` | OS-level typing via xdotool/ydotool/wtype (delay, window targeting) |
| `keyboard_key` | OS-level key/combo (Ctrl+Shift+T, Super, F11…) — xdotool/ydotool hold modifiers |

**Pure logic modules** (`src/*.mjs`) — 61 unit tests (0 I/O), **config layering**
(defaults < file < env < flags), **error taxonomy** with actionable messages,
**identity registry sync** (fixes Playwright Cookie-header-in-event gap),
**stderr privacy disclaimers** on every launch.

All **25 v0.2.0 tool names, arguments, and result formats preserved** — existing
agents/scripts continue to work.

## Features

| Capability | Tool(s) |
|---|---|
| Launch ephemeral / existing-profile / attach-to-running Chrome | `browser_start`, `profile_launch`, `profiles_list`, `browser_close` |
| Navigate, read final URL + redirects + status | `goto` |
| Run arbitrary JS in the page | `evaluate` |
| Get HTML, screenshots (with sha256) | `html`, `screenshot` |
| Capture console + page errors | `console` |
| Capture requests/responses (headers, body snippets, failures) | `network` |
| **Request interception & tampering** (block / modify headers+body / fulfill / delay) | `intercept` |
| **Server-side request replay** with tampered method/headers/body/cookie | `replay` |
| Cookie get/set/clear (session theft / fixation) | `cookies` |
| localStorage get/set/clear | `local_storage` |
| XSS reflection probe + execution-proof hook | `xss_reflection_probe` |
| Form fill & submit (CSRF / replay) | `form_fill_submit` |
| `window.postMessage` | `post_message` |
| **One-shot recon battery → evidence report** | `auto_recon` |
| **Privilege-pair IDOR/BOLA harness** (isolated contexts, act-as-A/act-as-B) | `context_open`, `context_use`, `context_list`, `context_close`, `session_snapshot`, `session_restore` |
| **DOM source→sink taint tracker** (DOM-XSS discovery) | `taint_scan` |
| **OS-level keyboard (X11/Wayland)** — type/key outside browser DOM | `keyboard_status`, `keyboard_type`, `keyboard_key` |
| **Credentials vault** — store test secrets per host | `vault` |
| **Traffic search & export** — evidence-grade HAR/JSON | `search_traffic`, `network_export` |

## Goated features

### `auto_recon` — one call, full triage
Runs a curated battery on a URL and returns structured findings **plus a markdown
evidence report and screenshot**: tech fingerprint, security headers, CSP analysis,
cookie-flags audit, CORS probe, mixed content, clickjacking, secrets-in-HTML
(AWS/JWT/Stripe/private-key patterns…), sourcemaps, exposed sensitive files
(signature-checked to avoid SPA false positives), open-redirect probe,
subresource-takeover candidates, and reflect headers. Use `probes:"passive"` to skip
active file/redirect probes.

### Privilege-pair IDOR/BOLA harness
The #1 bug-bounty vuln class, as a first-class primitive. Open isolated contexts
(separate cookie/localStorage jars), inject each identity, and cross-test access
control in one flow:

```text
context_open { slot: "victim" }
cookies { action:"set", cookies:[{name:"session", value:"<victim>", url:"https://target/"}] }
goto { url: "https://target/api/create-document" }        # as victim -> get doc id
context_open { slot: "attacker" }
cookies { action:"set", cookies:[{name:"session", value:"<attacker>", url:"https://target/"}] }
goto { url: "https://target/api/documents/<victim-doc-id>" }
# 200 => IDOR ; 403 => access control holds
```

`session_snapshot` / `session_restore` let you log in via the UI once, snapshot the
session, and replay that identity in a fresh context.

### `taint_scan` — DOM-XSS discovery, not grep-reflection
Injects instrumentation that captures attacker-controlled **sources** (URL
search/hash, referrer, cookie, localStorage, postMessage, pathname) and wraps
dangerous **sinks** (`innerHTML`, `outerHTML`, `insertAdjacentHTML`,
`document.write`, `eval`, `Function`, `setTimeout`/`setInterval` strings, `srcdoc`).
Navigates, runs an optional `interact` expression to trigger DOM behavior, and
reports candidate hits with call stacks. Heuristic — flags candidates to confirm.

```text
taint_scan {
  url: "https://target/page#<img src=x onerror=alert(1)>",
  interact: "location.hash='#<img src=x onerror=alert(1)>'"
}
```

## Install

```bash
git clone https://github.com/Gabson0x/offsec-browser.git
cd offsec-browser
npm install
node server.mjs        # starts the MCP server on stdio
```

Requires Node >= 18 and a Chrome/Chromium install (`google-chrome`, `chromium`,
Brave, or Edge — auto-detected). Override with `OFFSEC_BROWSER_CHROME=/path/to/chrome`.

## Register with your agent

### OpenCode (`~/.config/opencode/opencode.json`)

```json
{
  "mcp": {
    "servers": {
      "offsec-browser": {
        "type": "local",
        "command": ["node", "/absolute/path/to/offsec-browser/server.mjs"],
        "enabled": true,
        "timeout": 120000
      }
    }
  }
}
```

### Claude Desktop / any stdio MCP client (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "offsec-browser": {
      "command": "node",
      "args": ["/absolute/path/to/offsec-browser/server.mjs"]
    }
  }
}
```

Restart the agent / start a new session so it picks up the server.

## Launch modes

| mode | tool | touches your real profile? |
|---|---|---|
| **ephemeral** | `browser_start` | no — fresh throwaway profile |
| **profile copy** | `profile_launch {mode:"copy"}` | **read-only** — copies your profile (caches excluded) to a temp dir and launches on the *copy*; original is never written |
| **attach** | `profile_launch {mode:"attach", cdp_url}` | no — connects to a Chrome already running with `--remote-debugging-port`; `browser_close` only **disconnects**, never kills it |

`headless` is a parameter on both launch tools (default `true`). Headed mode
auto-starts **Xvfb** when there is no `DISPLAY`. Set `OFFSEC_BROWSER_HEADLESS=0`
to make headed the default.

### Reuse your existing profile safely

```text
profiles_list        # discover Default / Profile 1, account, cookie-store presence
profile_launch { profile: "Default", mode: "copy", headless: false }
```

- The copy excludes `Cache`, `Code Cache`, `GPUCache`, `ShaderCache`, `Crashpad`,
  `Service Worker`, `blob_storage`. Use `essentials_only: true` for a small, fast
  copy (Local State + cookies + prefs + login/web data).
- The temp copy is deleted on `browser_close` (`keep_copy: true` to retain).
- **Verified safe:** the source profile's files are byte-identical before/after
  (see `test/profile_safety_test.mjs`).

> **Linux cookie caveat:** Chrome cookie values are `v11` OS-crypt encrypted; if the
> key is protected by the login keyring, a headless *copy* cannot decrypt them and
> `cookies get` may return 0. For an authenticated live session use **attach mode**:
> start your Chrome with `--remote-debugging-port=9222`, then
> `profile_launch { mode:"attach", cdp_url:"http://127.0.0.1:9222" }`.

## Agent usage (offsec workflows)

**XSS reflection + execution proof**
```text
xss_reflection_probe {
  url: "https://target/search?q={payload}",
  payload: "<img src=x onerror=alert(1)>",
  verify: "window.__pocFired === true"
}
```

**Strip an auth header / tamper a request (IDOR, auth bypass)**
```text
intercept { action:"add", pattern:"*/api/*", mode:"modify", set_headers:{ Authorization:"" } }
goto { url:"https://target/dashboard" }
network { filter:"/api/" }
```

**Win a race / timing attack**
```text
intercept { action:"add", pattern:"*/checkout", mode:"delay", delay_ms:3000 }
```

**Replay a tampered request with a stolen session cookie**
```text
replay { url:"https://target/api/me", cookie:"session=..." }
```

**CSRF / form replay**
```text
form_fill_submit { fields:{ amount:"100", to:"attacker" } }
```

**Session fixation / cookie injection**
```text
cookies { action:"set", cookies:[{ name:"session", value:"attacker", url:"https://target/" }] }
```

## Configuration (env)

| var | meaning |
|---|---|
| `OFFSEC_BROWSER_CHROME` | browser binary path (auto-detected otherwise) |
| `OFFSEC_BROWSER_HEADLESS` | `0` => headed by default |
| `OFFSEC_BROWSER_ALLOWED_HOSTS` | comma list; restricts `goto`/`replay` to these hosts (unset = allow all) |
| `OFFSEC_BROWSER_SHOT_DIR` | screenshot directory (default `~/.local/share/offsec-browser/shots`) |
| `OFFSEC_BROWSER_PROFILE_DIR` | where profile copies are staged |
| `OFFSEC_BROWSER_IDLE_MINUTES` | slot idle reaping minutes (default 30, 0 = disable) |
| `OFFSEC_BROWSER_SCRUB` | `false` to disable secret scrubbing in model output |
| `OFFSEC_BROWSER_KEYBOARD_BACKEND` | `auto` \| `xdotool` \| `ydotool` \| `wtype` \| `none` |
| `OFFSEC_BROWSER_KEYBOARD_DELAY_MS` | delay between typed keys (default 12) |

## OS-level Keyboard (v0.3.0)

Type and send keys **outside the browser DOM** — for native/desktop-app targets,
browser chrome, or input-method/layout behavior (unicode payloads, RTL, dead keys).

```text
keyboard_status           # shows display server, available backends, chosen backend, XKB layout
keyboard_type { text: "hello world", delay_ms: 5 }   # types via chosen backend
keyboard_key { keys: "ctrl+alt+t" }                   # combo via chosen backend
```

**Backends:**
| Backend | Transport | Combo support | Window targeting |
|---|---|---|---|
| `xdotool` | X11 XTEST | ✅ hold modifiers | ✅ `--name` search+activate |
| `ydotool` | uinput (daemon) | ✅ hold modifiers | ❌ focused session |
| `wtype` | Wayland libei/uinput | ❌ sequential only | ❌ focused session |

`pickBackend("auto")` prefers Wayland backend on Wayland, xdotool on X11. Explicit
backend not available → friendly error with `apt install` hints.

Configure via `OFFSEC_BROWSER_KEYBOARD_BACKEND`, `OFFSEC_BROWSER_KEYBOARD_DELAY_MS`,
or per-call `backend` / `delay_ms` args.

## Testing

```bash
npm run test:unit       # 61 pure unit tests (no I/O)
npm run test:smoke      # 53 browser smoke tests (needs Chrome + Xvfb)
npm run test:profile    # profile safety test (byte-identical copy proof)
npm test                # all three
```

## Security & authorized use

This tool performs request tampering, cookie manipulation and authenticated-session
reuse. **Only use it against systems you own or are explicitly authorized to test.**
Use `OFFSEC_BROWSER_ALLOWED_HOSTS` to hard-restrict navigation. The authors accept
no liability for misuse.

## License

[MIT](LICENSE) © 2026 Gabson0x
