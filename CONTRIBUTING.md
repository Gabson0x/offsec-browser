# Contributing

## Development Setup
```bash
cd /home/gabson/.local/lib/offsec-browser
npm ci           # installs playwright-core + chromium
npm run test:unit    # 61 pure unit tests (no I/O, ~2s)
npm run test:smoke   # 53 browser smoke tests (~45s, needs Chrome + Xvfb)
npm run test:profile # profile safety test (byte-identical copy proof)
```

## Test Commands (package.json)
```json
{
  "scripts": {
    "test:unit": "node test/unit.test.mjs",
    "test:smoke": "node test/smoke.mjs",
    "test:profile": "node test/profile_safety_test.mjs",
    "test": "npm run test:unit && npm run test:smoke && npm run test:profile"
  }
}
```

## Code Style
- ESM modules (`*.mjs`), top-level `await` allowed
- `node --check` must pass on every changed file
- Pure modules in `src/` — **no I/O, no global state** — only exports
- Server (`server.mjs`) = integration only (Playwright, stdio, fs, MCP)
- JSDoc on exported functions; behavior-named tests in `test/unit.test.mjs`

## Adding a Tool
1. Create `src/<feature>.mjs` with pure logic + unit tests
2. Add handler in `server.mjs` (wire to Playwright, coerce args, shape result)
3. Add tool definition to `TOOLS` array (schema, description)
4. Add smoke test case in `test/smoke.mjs`
5. Update `docs/tool-reference.md` and `CHANGELOG.md`

## Keyboard Backend Contract
`src/keyboard.mjs` exports:
- `normalizeKeyName(name)` → canonical (ctrl, shift, alt, super, return, escape, up, down, left, right, page_up, page_down, home, end, tab, space, backspace, delete, f1..f12, a..z, 0..9, punctuation)
- `parseCombo(keys)` → canonical[] (throws on empty)
- `buildType(backend, text, {delayMs, window})` → argv[][]
- `buildKey(backend, keys, {window})` → argv[][]
- `detectBackends({env, whichSync})` → `{x11, wayland, available: string[]}`
- `pickBackend({preferred, env, whichSync})` → backend|null (null = no backend)
- `BACKEND_HINTS` — install lines for error messages

## PR Checklist
- [ ] `node --check` on all changed files
- [ ] `npm run test:unit` passes (61/61)
- [ ] `npm run test:smoke` passes (53/53) — needs Chrome + Xvfb
- [ ] `npm run test:profile` passes (byte-identical)
- [ ] New tool documented in `docs/tool-reference.md`
- [ ] `CHANGELOG.md` updated (unreleased section)
- [ ] No secrets, no hardcoded URLs, no I/O in `src/`
- [ ] Commit message: `feat: <tool> — <one-line>` or `fix: <area> — <one-line>`

## Release Process
1. Update `package.json` version
2. `git tag vX.Y.Z`
3. `git push origin main --tags`
4. CI publishes (if configured)

## CI (`.github/workflows/ci.yml`)
```yaml
name: CI
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: '20', cache: 'npm' }
      - run: npm ci
      - run: npx playwright-core install chromium
      - run: sudo apt-get update && sudo apt-get install -y xvfb xdotool
      - run: xvfb-run -a npm run test:unit
      - run: xvfb-run -a npm run test:smoke
      - run: xvfb-run -a npm run test:profile
```

