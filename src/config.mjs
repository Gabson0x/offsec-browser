/**
 * Config layering: defaults < config file < environment. Ported in spirit from
 * chrome-devtools-mcp's ServerConfig/ConfigLocator (CLI > file > env >
 * defaults); offsec-browser keeps the CLI as flags on the same command, so the
 * layer order is defaults < file < env < flags.
 *
 * File lookup order: $OFFSEC_BROWSER_CONFIG, ./offsec-browser.json,
 * ~/.config/offsec-browser/config.json. Unknown keys are kept (harmless) but
 * only known keys are applied.
 */
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import os from "node:os";

export const DEFAULTS = {
  chrome: null, // auto-detect otherwise
  headless: true,
  allowedHosts: null, // array or null = allow all
  shotDir: path.join(os.homedir(), ".local", "share", "offsec-browser", "shots"),
  profileDir: path.join(os.homedir(), ".local", "share", "offsec-browser", "profiles"),
  snapshotDir: path.join(os.homedir(), ".local", "share", "offsec-browser", "snapshots"),
  exportDir: path.join(os.homedir(), ".local", "share", "offsec-browser", "exports"),
  idleMinutes: 30, // slot reaping; 0 disables
  scrub: true, // hide secret-looking values from model-facing output
  disabledTools: [], // names of tools to hide from tools/list
  keyboard: {
    backend: "auto", // auto | xdotool | ydotool | wtype | none
    delayMs: 12, // ms between typed keys
    window: null, // activate a window by title substring before typing (xdotool)
  },
};

const FILE_CANDIDATES = [
  null, // filled with process.env.OFFSEC_BROWSER_CONFIG at load time
  "offsec-browser.json",
  path.join(os.homedir(), ".config", "offsec-browser", "config.json"),
];

function envOverrides(env = process.env) {
  const out = {};
  if (env.OFFSEC_BROWSER_CHROME) out.chrome = env.OFFSEC_BROWSER_CHROME;
  if (env.OFFSEC_BROWSER_HEADLESS !== undefined && env.OFFSEC_BROWSER_HEADLESS !== "") {
    out.headless = !/^(0|false)$/i.test(env.OFFSEC_BROWSER_HEADLESS);
  }
  if (env.OFFSEC_BROWSER_ALLOWED_HOSTS) {
    out.allowedHosts = env.OFFSEC_BROWSER_ALLOWED_HOSTS.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  }
  if (env.OFFSEC_BROWSER_SHOT_DIR) out.shotDir = env.OFFSEC_BROWSER_SHOT_DIR;
  if (env.OFFSEC_BROWSER_PROFILE_DIR) out.profileDir = env.OFFSEC_BROWSER_PROFILE_DIR;
  if (env.OFFSEC_BROWSER_IDLE_MINUTES !== undefined && env.OFFSEC_BROWSER_IDLE_MINUTES !== "") {
    out.idleMinutes = Number(env.OFFSEC_BROWSER_IDLE_MINUTES);
  }
  if (env.OFFSEC_BROWSER_SCRUB !== undefined) {
    out.scrub = !/^(0|false)$/i.test(env.OFFSEC_BROWSER_SCRUB);
  }
  if (env.OFFSEC_BROWSER_KEYBOARD_BACKEND) {
    out.keyboard = { ...(out.keyboard || {}), backend: env.OFFSEC_BROWSER_KEYBOARD_BACKEND };
  }
  if (env.OFFSEC_BROWSER_KEYBOARD_DELAY_MS !== undefined && env.OFFSEC_BROWSER_KEYBOARD_DELAY_MS !== "") {
    out.keyboard = { ...(out.keyboard || {}), delayMs: Number(env.OFFSEC_BROWSER_KEYBOARD_DELAY_MS) };
  }
  return out;
}

/**
 * Resolve the effective config. Returns { config, file } where file is the
 * config file that was read (or null when defaults+env only).
 */
export function loadConfig({ env = process.env, cwd = process.cwd(), readFile = readFileSync, exists = existsSync } = {}) {
  const candidates = [...FILE_CANDIDATES];
  if (env.OFFSEC_BROWSER_CONFIG) candidates[0] = env.OFFSEC_BROWSER_CONFIG;
  let file = null;
  let fromFile = {};
  for (const candidate of candidates) {
    if (!candidate) continue;
    const p = path.isAbsolute(candidate) ? candidate : path.join(cwd, candidate);
    if (exists(p)) {
      try {
        fromFile = JSON.parse(readFile(p, "utf8"));
        file = p;
        break;
      } catch {
        file = p; // found but unreadable: report it, still apply env/defaults
        fromFile = {};
      }
    }
  }
  const config = { ...DEFAULTS, ...(fromFile && typeof fromFile === "object" ? fromFile : {}), ...envOverrides(env) };
  if (!Array.isArray(config.disabledTools)) config.disabledTools = [];
  if (config.allowedHosts && !Array.isArray(config.allowedHosts)) {
    config.allowedHosts = String(config.allowedHosts).split(",").map((s) => s.trim()).filter(Boolean);
  }
  return { config, file };
}