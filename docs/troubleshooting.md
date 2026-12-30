# Troubleshooting (v0.3.0)

## Chrome won't start
- **No Chrome found**: `npx playwright-core install chromium` or install Google Chrome / Chromium system package
- **Sandbox errors**: Run with `args.sandbox: false` (adds `--no-sandbox --disable-dev-shm-usage`) or fix host namespace: `sysctl -w kernel.unprivileged_userns_clone=1`
- **Xvfb issues (headless=false, no DISPLAY)**: `apt install xvfb` — server auto-starts Xvfb on :99
- **Snap/Flatpak Chromium**: Mount namespace issues — prefer `apt install chromium` or `npx playwright-core install chromium`

## Keyboard tools not working
- **No backend available**: Run `keyboard_status` — shows detected backends and install hints
- **xdotool**: `apt install xdotool` — needs X11 (`DISPLAY=:0`), works on bare Xvfb
- **ydotool**: `apt install ydotool && ydotoold &` — needs `/dev/uinput` access (add user to `input` group or run daemon as root)
- **wtype**: `apt install wtype` — needs Wayland session (`WAYLAND_DISPLAY` set)
- **"Modifiers not held" with wtype**: Known limitation — wtype sends sequential keys. Use xdotool/ydotool for true combos.
- **Window targeting not working**: Only `xdotool` supports `--name` window search. ydotool/wtype type into the focused surface of the session.

## Profile copy fails
- **"Profile not found"**: Run `profiles_list` first — lists `root`, `profile`, `has_cookies`, `account`, `size_bytes`
- **Source is locked**: Chrome must be fully closed (check `ps aux | grep chrome`). `browser_close` from a previous session may have left a process.
- **Permission denied on copy**: Source profile dir must be readable. `chmod -R +r ~/.config/google-chrome` (or your Chrome config dir)

## Network / traffic issues
- **No requests captured**: Check `intercept` rules — `block` mode aborts before the listener sees the request. Use `network { clear: true }` to reset.
- **Request shows `status: 0`**: This is a failed request (connection refused, DNS, TLS). Check `error` field for `net::ERR_*`.
- **Cookie not sent in replay**: `replay` uses the identity registry. Ensure the slot had cookies when the request was recorded, or use `account` + `cookies` in the replay call to inject them.
- **Search finds nothing**: Matching runs on raw text; secrets are hidden only in displayed excerpts. Use `contains` for literal, `pattern` for regex. Filter by `in: ["response body"]` to narrow.

## Vault / credentials
- **"No vault entry"**: Host is normalized (scheme stripped, lowercased, path removed). `put host=https://A.io` → `get host=a.io` works.
- **File permissions**: `~/.local/share/offsec-browser/vault.json` is 0600. If permissions change, the store refuses to load.

## Config not loading
- **Env not overriding**: Boolean env vars use `!/^(0|false)$/i` — `OFFSEC_BROWSER_HEADLESS=0` → false, `1`/`true`/`yes` → true.
- **Config file not found**: Checked in order: `$OFFSEC_BROWSER_CONFIG`, `./offsec-browser.json`, `~/.config/offsec-browser/config.json`.

## Stdin/stdout MCP protocol
- **Messages lost**: Each JSON-RPC message must end with `\n`. The server reads line-delimited JSON.
- **Large results truncated**: `evaluate` / `html` / `snapshot` results are capped at `MAX_BODY * 25` (~12 MB). Use `network_export` for full traffic.

## Idle shutdown unexpected
- `idleMinutes` (default 30) closes inactive slots. Set `idleMinutes: 0` in config to disable.
- Whole process exits if no browser and no traffic for `idleMinutes * 2`.

## Module import errors (unit tests)
- Run tests from repo root: `cd /home/gabson/.local/lib/offsec-browser && node test/unit.test.mjs`
- `playwright-core` must be in `node_modules` (install with `npm ci`).

