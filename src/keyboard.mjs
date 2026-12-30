/**
 * X11 / Wayland keyboard automation: key-name normalization, combo parsing and
 * command builders for the three common Linux backends. Pure — no I/O — so it
 * is unit-testable without a display server.
 *
 * Backends:
 *  - xdotool : X11 (XTEST). Works on bare Xvfb. Full modifier-combo support.
 *  - ydotool : uinput (Wayland + X11). Needs the ydotoold daemon running with
 *              access to /dev/uinput. True hold-then-release combos.
 *  - wtype   : Wayland (libei/uinput, per-session). Sequential keys only —
 *              modifiers are not held across keys (documented limitation).
 *
 * Key names follow X11 keysyms for xdotool/wtype and evdev names for ydotool;
 * Playwright-style names ("Control", "ArrowUp", "Enter") are normalized to all.
 */

// Playwright/common name -> canonical key name (backend mappings derive from it).
const CANON = {
  control: "ctrl", ctrl: "ctrl",
  alt: "alt", altgr: "altgr", alt_gr: "altgr",
  super: "super", meta: "super", cmd: "super", command: "super",
  shift: "shift",
  enter: "return", return: "return",
  escape: "escape", esc: "escape",
  backspace: "backspace", delete: "delete", del: "delete",
  tab: "tab", space: "space",
  arrowup: "up", up: "up",
  arrowdown: "down", down: "down",
  arrowleft: "left", left: "left",
  arrowright: "right", right: "right",
  home: "home", end: "end",
  pageup: "page_up", page_up: "page_up", pgup: "page_up",
  pagedown: "page_down", page_down: "page_down", pgdn: "page_down",
  insert: "insert", menu: "menu",
  "caps lock": "caps_lock", capslock: "caps_lock",
  minus: "minus", equal: "equal", comma: "comma", period: "period",
  slash: "slash", backslash: "backslash",
  bracketleft: "bracket_left", bracketright: "bracket_right",
  semicolon: "semicolon", quote: "quote",
  backquote: "grave", grave: "grave",
};
for (let i = 1; i <= 12; i++) CANON[`f${i}`] = `f${i}`;
for (const c of "abcdefghijklmnopqrstuvwxyz") CANON[c] = c;
for (const d of "0123456789") CANON[d] = d;

/** Canonical key name from a Playwright/X11/evdev-ish name. */
export function normalizeKeyName(name) {
  const raw = String(name ?? "").trim().toLowerCase();
  if (CANON[raw]) return CANON[raw];
  // "ctrl+a" typed as one token, or evdev "key_a" / "a"
  if (/^[a-z0-9_]+([+-][a-z0-9_]+)*$/.test(raw)) return raw.replace(/_/g, " ").trim() || raw;
  return raw || "space";
}

/** "Ctrl+Shift+K" / ["ctrl","k"] -> ["ctrl","shift","k"] (canonical names). */
export function parseCombo(keys) {
  const list = (Array.isArray(keys) ? keys : String(keys ?? "").split("+"))
    .flatMap((k) => String(k).split("+"))
    .map((k) => String(k).trim())
    .filter(Boolean);
  const out = list.map(normalizeKeyName);
  if (!out.length) throw new Error("no keys given");
  return out;
}

// canonical -> X11 keysym (xdotool + wtype share X11 keysyms)
const X11 = {
  ctrl: "ctrl", shift: "shift", alt: "alt", altgr: "altgr", super: "super",
  return: "Return", escape: "Escape", backspace: "BackSpace", delete: "Delete",
  tab: "Tab", space: "space", up: "Up", down: "Down", left: "Left", right: "Right",
  home: "Home", end: "End", page_up: "Page_Up", page_down: "Page_Down",
  insert: "Insert", menu: "Menu", caps_lock: "Caps_Lock",
  minus: "minus", equal: "equal", comma: "comma", period: "period",
  slash: "slash", backslash: "backslash", bracket_left: "bracket_left",
  bracket_right: "bracket_right", semicolon: "semicolon", quote: "quoteright",
  grave: "grave",
};
const x11Key = (k) => X11[k] || (k.length === 1 ? k : k.replace(/_/g, ""));

// canonical -> evdev name (ydotool)
const EVDEV = {
  ctrl: "KEY_LEFTCTRL", shift: "KEY_LEFTSHIFT", alt: "KEY_LEFTALT",
  altgr: "KEY_RIGHTALT", super: "KEY_LEFTMETA", return: "KEY_ENTER",
  escape: "KEY_ESC", backspace: "KEY_BACKSPACE", delete: "KEY_DELETE",
  tab: "KEY_TAB", space: "KEY_SPACE", up: "KEY_UP", down: "KEY_DOWN",
  left: "KEY_LEFT", right: "KEY_RIGHT", home: "KEY_HOME", end: "KEY_END",
  page_up: "KEY_PAGEUP", page_down: "KEY_PAGEDOWN", insert: "KEY_INSERT",
  menu: "KEY_MENU", caps_lock: "KEY_CAPSLOCK", minus: "KEY_MINUS",
  equal: "KEY_EQUAL", comma: "KEY_COMMA", period: "KEY_PERIOD",
  slash: "KEY_SLASH", backslash: "KEY_BACKSLASH", bracket_left: "KEY_LEFTBRACE",
  bracket_right: "KEY_RIGHTBRACE", semicolon: "KEY_SEMICOLON",
  quote: "KEY_APOSTROPHE", grave: "KEY_GRAVE",
};
const evdevKey = (k) => EVDEV[k] || (k.length === 1
  ? `KEY_${k.toUpperCase()}`
  : `KEY_${k.replace(/[^a-z0-9]/gi, "").toUpperCase()}`);

/**
 * Command builders. Each returns an array of commands (arrays of argv) so the
 * server can run window-targeting steps before the input steps.
 *
 * opts: { delayMs, window } — window (title substring) is honoured by xdotool
 * via search+activate; ydotool/wtype have no window targeting (they type into
 * the focused surface of the session).
 */
export function buildType(backend, text, opts = {}) {
  const str = String(text ?? "");
  if (!str) throw new Error("keyboard_type needs non-empty text");
  if (str.length > 4000) throw new Error("text is too long for one type call (max 4000 chars)");
  const delay = Math.max(0, Number(opts.delayMs) || 0);
  const commands = [];
  if (opts.window) commands.push(...windowCommands(backend, opts.window));
  if (backend === "xdotool") {
    commands.push(["xdotool", "type", "--delay", String(delay), "--clearmodifiers", "--", str]);
  } else if (backend === "wtype") {
    commands.push(["wtype", delay ? "-d" : undefined, delay ? String(delay) : undefined, "--", str].filter(Boolean));
  } else if (backend === "ydotool") {
    // ydotool types via uinput; send each char as down+up in one key call.
    const parts = [];
    for (const ch of str.slice(0, 4000)) {
      const name = evdevKey(normalizeKeyName(ch === " " ? "space" : ch));
      parts.push(`${name}:1`, `${name}:0`);
    }
    commands.push(["ydotool", "key", ...parts]);
  } else {
    throw new Error(`unknown keyboard backend: ${backend}`);
  }
  return commands;
}

export function buildKey(backend, keys, opts = {}) {
  const combo = parseCombo(keys);
  const commands = [];
  if (opts.window) commands.push(...windowCommands(backend, opts.window));
  if (backend === "xdotool") {
    commands.push(["xdotool", "key", "--clearmodifiers", combo.map(x11Key).join("+")]);
  } else if (backend === "wtype") {
    // wtype sends one keysym per -k; modifiers are NOT held across keys.
    for (const k of combo) commands.push(["wtype", "-k", x11Key(k)]);
  } else if (backend === "ydotool") {
    const names = combo.map(evdevKey);
    // hold all down, release in reverse — true combo semantics
    commands.push(["ydotool", "key", ...names.map((n) => `${n}:1`), ...names.reverse().map((n) => `${n}:0`)]);
  } else {
    throw new Error(`unknown keyboard backend: ${backend}`);
  }
  return commands;
}

function windowCommands(backend, window) {
  if (backend !== "xdotool") return []; // only xdotool can target windows
  return [["xdotool", "search", "--name", String(window), "windowactivate", "--sync"]];
}

/**
 * Detect available backends. `whichSync(name)` returns a path or null;
 * `env` carries DISPLAY / WAYLAND_DISPLAY / XDG_SESSION_TYPE.
 */
export function detectBackends({ env = process.env, whichSync } = {}) {
  const has = (bin) => (whichSync ? !!whichSync(bin) : false);
  const x11 = !!env.DISPLAY;
  const wayland = !!env.WAYLAND_DISPLAY || env.XDG_SESSION_TYPE === "wayland";
  const available = [];
  if (has("xdotool") && x11) available.push("xdotool");
  if (has("ydotool")) available.push("ydotool"); // works on X11 too (uinput)
  if (has("wtype") && wayland) available.push("wtype");
  return { x11, wayland, available };
}

/**
 * Pick a backend: "auto" prefers the one matching the session type.
 * Returns the backend name, or null when "none" / nothing available (callers
 * turn null into an actionable error).
 */
export function pickBackend({ preferred = "auto", env = process.env, whichSync } = {}) {
  const pref = String(preferred || "auto").toLowerCase();
  if (pref === "none") return null;
  const known = ["xdotool", "ydotool", "wtype"];
  if (pref !== "auto" && !known.includes(pref)) {
    throw new Error(`unknown keyboard backend "${pref}" (use ${known.join(", ")} or "auto")`);
  }
  const { available, x11, wayland } = detectBackends({ env, whichSync });
  if (!available.length) return null;
  if (available.includes(pref)) return pref;
  // Explicitly chosen but not usable here: null, so the caller can show the
  // install hints instead of failing later with a bare ENOENT at spawn.
  if (pref !== "auto") return null;
  // auto: match the session type, else first available in preference order.
  if (wayland) {
    for (const b of ["wtype", "ydotool", "xdotool"]) if (available.includes(b)) return b;
  }
  for (const b of ["xdotool", "ydotool", "wtype"]) if (available.includes(b)) return b;
  return available[0];
}

/** Install hints for the no-backend error message. */
export const BACKEND_HINTS = {
  xdotool: "apt install xdotool  (X11/XTEST; works on bare Xvfb)",
  ydotool: "apt install ydotool && ydotoold &  (uinput; Wayland+X11, needs daemon)",
  wtype: "apt install wtype  (Wayland libei/uinput, per-session)",
};