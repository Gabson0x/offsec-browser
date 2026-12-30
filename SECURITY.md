# Security Policy

## Scope
This is an **offensive security testing tool** (MCP server for browser automation). It is designed for authorized testing only — bug bounty, pentest, red team, audit — within a defined scope.

## Supported Versions
| Version | Supported |
|---------|-----------|
| 0.3.x   | ✅ Current |
| 0.2.x   | ⚠️ Maintenance (security fixes only) |
| < 0.2   | ❌ Unsupported |

## Reporting a Vulnerability
**Do not file public issues for security vulnerabilities.** Email `security@offsec-browser.example` (placeholder — replace with actual contact) with:
- Description and impact
- Steps to reproduce (minimal)
- Affected version(s)
- Any proof-of-concept (non-destructive)

We aim to acknowledge within 48 hours and provide a fix timeline within 7 days.

## Security Model
- **No secrets in code**: API keys, tokens, cookies never hardcoded
- **Vault file**: `~/.local/share/offsec-browser/vault.json` is 0600, atomic write (tmp+rename)
- **Traffic export**: HAR/JSON written 0600; raw ring buffer kept in memory only
- **Profile copy**: Source profile opened read-only; copy deleted on `browser_close` (unless `keep_copy=true`)
- **Scrubbing**: Session-like values hidden from model-facing output (search still matches raw text)
- **No external submission**: Tool never submits findings, posts to APIs, or exfiltrates data

## Safe Usage Rules (operator must enforce)
1. **Authorized targets only** — never test outside scope
2. **Own accounts only** — no credential stuffing, no social engineering
3. **Non-destructive proofs** — no DoS, no data destruction, no state corruption
4. **Reversible changes** — test data cleaned up, test accounts removable
5. **No bulk collection** — targeted requests only
6. **No automatic external submission** — operator approves every report

## Known Limitations
- **Playwright Cookie header gap**: Request events don't include auto-sent cookies. Mitigated by identity registry sync on `activateSlot` and `cookies set`.
- **wtype sequential keys**: Modifiers not held across combo. Use xdotool/ydotool for true combos.
- **ydotool needs uinput daemon**: `ydotoold` must run with `/dev/uinput` access.
- **Headless Chrome sandbox**: May need `--no-sandbox` in containers/CI (set `sandbox: false` or `args.sandbox: false`).

## Dependency Security
- `npm audit` run on every release
- `playwright-core` pinned; browser binaries downloaded by Playwright (HTTPS, checksummed)
- No transitive deps with known CVEs in current lockfile

