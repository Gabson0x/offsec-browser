#!/usr/bin/env node
/**
 * offsec-browser MCP server
 *
 * Chrome/Chromium automation MCP for OpenCode, built for runtime PoC testing
 * in offensive-security work: navigation, JS evaluation, console/network
 * capture, request interception & tampering, cookie/localStorage control,
 * server-side request replay, XSS reflection probes, form replay.
 *
 * Modes:
 *  - browser_start : ephemeral fresh profile (default, safest)
 *  - profile_launch: use an EXISTING Chrome profile safely:
 *      mode=copy   (default) copies the profile to a temp dir (caches
 *                   excluded) and launches Chrome on the COPY — the original
 *                   profile is never written to, never corrupted, and works
 *                   even while your real Chrome is running.
 *      mode=attach connects to a Chrome already running with
 *                   --remote-debugging-port (zero copy, live session).
 *                   browser_close only disconnects; it never kills that Chrome.
 *  - headless=true (default) or headless=false (visible; auto Xvfb fallback).
 *
 * Authorized-testing notice: only point this at systems you are authorized
 * to test. Optionally restrict navigation with OFFSEC_BROWSER_ALLOWED_HOSTS.
 */

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  ListToolsRequestSchema,
  CallToolRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { chromium } from "playwright-core";
import { existsSync, mkdirSync, writeFileSync, readdirSync, readFileSync, statSync, rmSync } from "node:fs";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import os from "node:os";
import path from "node:path";

// ---------------------------------------------------------------- state

let browser = null;
let context = null;
let page = null;
let launched = null;
let attached = false; // true => connected to someone else's Chrome; never kill it
let persistentCtx = null; // set by profile_launch (copy mode)
let profileCopyDir = null;
let xvfbProc = null;
let xvfbDisplay = null;
let routingEnabled = false;

const networkLog = [];
const consoleLog = [];
let interceptRules = [];

// Privilege-pair / multi-context state (IDOR & BOLA harness)
const slots = {};        // slotName -> { context, page }
let activeSlot = null;   // currently active slot name (null = default single page)

const SHOT_DIR = process.env.OFFSEC_BROWSER_SHOT_DIR ||
  path.join(os.homedir(), ".local", "share", "offsec-browser", "shots");
const PROFILE_WORK = process.env.OFFSEC_BROWSER_PROFILE_DIR ||
  path.join(os.homedir(), ".local", "share", "offsec-browser", "profiles");
mkdirSync(SHOT_DIR, { recursive: true });
mkdirSync(PROFILE_WORK, { recursive: true });

const MAX_BODY = 4096;
const MAX_HTML = 200_000;

const CHROME_ROOTS = [
  path.join(os.homedir(), ".config", "google-chrome"),
  path.join(os.homedir(), ".config", "google-chrome-beta"),
  path.join(os.homedir(), ".config", "google-chrome-dev"),
  path.join(os.homedir(), ".config", "chromium"),
  path.join(os.homedir(), ".config", "BraveSoftware", "Brave-Browser"),
  path.join(os.homedir(), ".config", "microsoft-edge"),
];
const CACHE_DIRS = [
  "Cache", "Code Cache", "GPUCache", "GrShaderCache", "ShaderCache",
  "Crashpad", "Crash Reports", "blob_storage", "Dictionaries",
  "Service Worker", "component_crx_cache", "OptGuideOrigins",
];
const ESSENTIAL_FILES = [
  "Local State",
  "Default/Network/Cookies", "Default/Cookies",
  "Default/Preferences", "Default/Secure Preferences",
  "Default/Login Data", "Default/Web Data", "Default/History",
  "Default/Bookmarks", "Default/Top Sites", "Default/Favicons",
  "Default/Session Storage", "Default/Local Storage",
];

// ---------------------------------------------------------------- utils

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function ok(obj) {
  const text = typeof obj === "string" ? obj : JSON.stringify(obj, null, 1);
  return { content: [{ type: "text", text }] };
}
function err(msg) {
  return { content: [{ type: "text", text: `ERROR: ${msg}` }], isError: true };
}
function globToRegex(glob) {
  const esc = glob.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp("^" + esc.replace(/\*/g, ".*") + "$", "i");
}
function matchUrl(url, pattern) {
  if (!pattern || pattern === "*") return true;
  return globToRegex(pattern).test(url);
}
function allowedHosts() {
  const raw = process.env.OFFSEC_BROWSER_ALLOWED_HOSTS;
  if (!raw) return null;
  return raw.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
}
function checkHost(url) {
  const hosts = allowedHosts();
  if (!hosts) return null;
  try {
    const h = new URL(url).hostname.toLowerCase();
    if (hosts.some((x) => h === x || h.endsWith("." + x))) return null;
    return `host ${h} not in OFFSEC_BROWSER_ALLOWED_HOSTS`;
  } catch {
    return `invalid url: ${url}`;
  }
}
function resolveChrome() {
  if (process.env.OFFSEC_BROWSER_CHROME) return process.env.OFFSEC_BROWSER_CHROME;
  const cands = [
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/snap/bin/chromium",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ];
  for (const c of cands) if (existsSync(c)) return c;
  return undefined;
}
async function startSandboxedXvfb() {
  let display = xvfbDisplay;
  if (!display) {
    display = ":" + (90 + Math.floor(Math.random() * 10));
    xvfbDisplay = display;
  }
  xvfbProc = spawn("Xvfb", [display, "-screen", "0", "1280x800x24", "-nolisten", "tcp"], {
    stdio: "ignore",
    detached: false,
  });
  await sleep(700);
  return display;
}
function attachListeners(pg) {
  pg = pg || page;
  const tag = () => (activeSlot ? { slot: activeSlot } : {});
  pg.on("request", (r) => {
    networkLog.push({
      ts: Date.now(), kind: "request", url: r.url(), method: r.method(),
      resourceType: r.resourceType(), headers: r.headers(),
      postData: (r.postData() || "").slice(0, MAX_BODY), ...tag(),
    });
    trim(networkLog);
  });
  pg.on("response", async (res) => {
    const entry = {
      ts: Date.now(), kind: "response", url: res.url(),
      status: res.status(), statusText: res.statusText(), headers: res.headers(), ...tag(),
    };
    try {
      const ct = res.headers()["content-type"] || "";
      if (/json|text|html|xml|javascript/.test(ct)) entry.body = (await res.text()).slice(0, MAX_BODY);
    } catch {}
    networkLog.push(entry);
    trim(networkLog);
  });
  pg.on("requestfailed", (r) => {
    networkLog.push({ ts: Date.now(), kind: "requestfailed", url: r.url(), method: r.method(), error: r.failure()?.errorText || "failed", ...tag() });
    trim(networkLog);
  });
  pg.on("console", (m) => {
    consoleLog.push({ ts: Date.now(), type: m.type(), text: m.text().slice(0, MAX_BODY), location: m.location(), ...tag() });
    trim(consoleLog);
  });
  pg.on("pageerror", (e) => {
    consoleLog.push({ ts: Date.now(), type: "pageerror", text: String(e.message || e).slice(0, MAX_BODY), ...tag() });
    trim(consoleLog);
  });
  pg.on("framenavigated", (f) => {
    if (f === pg.mainFrame()) {
      networkLog.push({ ts: Date.now(), kind: "navigation", url: f.url(), ...tag() });
      trim(networkLog);
    }
  });
}
function trim(arr) {
  if (arr.length > 400) arr.splice(0, arr.length - 400);
}

async function ensurePage() {
  if (page && !page.isClosed()) return page;
  if (persistentCtx) {
    context = persistentCtx;
    page = await context.newPage();
    attachListeners();
    return page;
  }
  if (!browser) throw new Error("no browser; call browser_start or profile_launch first");
  context = browser.contexts()[0] || (await browser.newContext());
  page = await context.newPage();
  attachListeners();
  return page;
}

// ---- privilege-pair / multi-context helpers ----
async function openSlot(slot) {
  if (!browser) await ensureBrowserLaunched();
  if (slots[slot] && !slots[slot].page.isClosed()) return slots[slot];
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 } });
  const pg = await ctx.newPage();
  attachListeners(pg);
  slots[slot] = { context: ctx, page: pg };
  return slots[slot];
}
async function activateSlot(slot) {
  const s = await openSlot(slot);
  context = s.context;
  page = s.page;
  activeSlot = slot;
  return s;
}
function slotRef(slot) {
  return slots[slot] || null;
}

async function applyRouting() {
  if (!page) return;
  if (interceptRules.length > 0 && !routingEnabled) {
    await page.route("**/*", async (route) => {
      const url = route.request().url();
      const rule = interceptRules.find((r) => matchUrl(url, r.pattern));
      if (!rule) return route.continue();
      try {
        if (rule.mode === "block") return await route.abort();
        if (rule.mode === "delay") { await sleep(rule.delay_ms || 1000); return await route.continue(); }
        if (rule.mode === "modify") {
          const headers = { ...route.request().headers(), ...(rule.set_headers || {}) };
          const opts = { headers };
          if (rule.set_body !== undefined) opts.postData = rule.set_body;
          return await route.continue(opts);
        }
        if (rule.mode === "fulfill") {
          const f = rule.fulfill || {};
          return await route.fulfill({ status: f.status || 200, headers: f.headers || { "content-type": "text/plain" }, body: f.body ?? "" });
        }
        return await route.continue();
      } catch {
        return route.continue();
      }
    });
    routingEnabled = true;
  } else if (interceptRules.length === 0 && routingEnabled) {
    await page.unroute("**/*");
    routingEnabled = false;
  }
}

// -------- profile copy (safe: source is never written) ----------------

function copyTree(src, dst, { essentialsOnly = false } = {}) {
  mkdirSync(dst, { recursive: true });
  const stack = [src];
  let copied = 0, bytes = 0;
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const ent of entries) {
      const sp = path.join(dir, ent.name);
      const rel = path.relative(src, sp);
      const dp = path.join(dst, rel);
      if (ent.isDirectory()) {
        if (CACHE_DIRS.some((c) => rel === c || rel.startsWith(c + path.sep) || rel.split(path.sep).includes(c))) continue;
        if (essentialsOnly && !ESSENTIAL_FILES.some((f) => rel === f || rel.startsWith(f + path.sep))) continue;
        stack.push(sp);
        mkdirSync(dp, { recursive: true });
      } else if (ent.isFile()) {
        if (essentialsOnly && !ESSENTIAL_FILES.some((f) => rel === f || rel.startsWith(f + path.sep))) continue;
        try {
          const st = statSync(sp);
          writeFileSync(dp, readFileSync(sp));
          copied++; bytes += st.size;
        } catch {}
      }
    }
  }
  return { copied, bytes };
}

function listProfiles() {
  const out = [];
  for (const root of CHROME_ROOTS) {
    if (!existsSync(root)) continue;
    let entries;
    try { entries = readdirSync(root, { withFileTypes: true }); } catch { continue; }
    for (const ent of entries) {
      if (!ent.isDirectory()) continue;
      if (!/^(Default|Profile \d+)$/.test(ent.name)) continue;
      const dir = path.join(root, ent.name);
      const hasCookies = existsSync(path.join(dir, "Network", "Cookies")) || existsSync(path.join(dir, "Cookies"));
      let account = null;
      try {
        const pref = JSON.parse(readFileSync(path.join(dir, "Preferences"), "utf8"));
        const ai = pref.account_info || [];
        if (ai.length) account = ai.map((a) => a.email || a.gaia_id).filter(Boolean).join(",");
        else if (pref.user_name) account = pref.user_name;
      } catch {}
      let size = 0;
      try { size = statSync(dir).size; } catch {}
      out.push({ root, profile: ent.name, has_cookies: hasCookies, account, size_bytes: size });
    }
  }
  return out;
}

// ---------------------------------------------------------------- taint tracker

// Injected into the page before any page script runs. Captures attacker-controlled
// sources and wraps dangerous sinks; records a hit when a sink receives a value
// containing a tainted source substring. Heuristic (substring taint) — flags
// candidate DOM-XSS for human/agent confirmation, not proof by itself.
function taintInitFn() {
  const W = window;
  W.__taint = { sources: [], hits: [] };
  const addSource = (s) => {
    try {
      if (typeof s !== "string" || s.length < 4) return;
      const push = (x) => { if (typeof x === "string" && x.length >= 4 && W.__taint.sources.indexOf(x) === -1) W.__taint.sources.push(x); };
      push(s);
      if (s[0] === "#" || s[0] === "?") push(s.slice(1));
      try { const d = decodeURIComponent(s); if (d !== s) { push(d); if (d[0] === "#" || d[0] === "?") push(d.slice(1)); } } catch {}
    } catch {}
  };
  try { addSource(location.search); addSource(location.hash); addSource(document.referrer); addSource(document.cookie); } catch {}
  try { for (let i = 0; i < localStorage.length; i++) addSource(localStorage.getItem(localStorage.key(i))); } catch {}
  try { addSource(String(location.pathname)); } catch {}
  W.addEventListener("message", (e) => {
    if (typeof e.data === "string") addSource(e.data);
    else if (e.data && typeof e.data === "object") { try { addSource(JSON.stringify(e.data)); } catch {} }
  });
  W.addEventListener("hashchange", () => { try { addSource(location.hash); } catch {} });

  const isTainted = (v) => {
    if (typeof v !== "string" || v.length < 4) return null;
    for (const s of W.__taint.sources) { if (s && v.indexOf(s) !== -1) return s; }
    return null;
  };
  const record = (sink, value) => {
    try {
      const src = isTainted(value);
      if (src) W.__taint.hits.push({
        sink, value: String(value).slice(0, 300), matched_source: src.slice(0, 120),
        stack: (new Error()).stack.split("\n").slice(1, 4).join(" | "),
      });
    } catch {}
  };
  const wrapSetter = (proto, prop, sinkName) => {
    try {
      const desc = Object.getOwnPropertyDescriptor(proto, prop);
      if (!desc || !desc.set) return;
      Object.defineProperty(proto, prop, { configurable: true, enumerable: desc.enumerable, get: desc.get,
        set(v) { record(sinkName, v); return desc.set.call(this, v); } });
    } catch {}
  };
  wrapSetter(Element.prototype, "innerHTML", "innerHTML");
  wrapSetter(Element.prototype, "outerHTML", "outerHTML");
  try {
    const iah = Element.prototype.insertAdjacentHTML;
    Element.prototype.insertAdjacentHTML = function (pos, html) { record("insertAdjacentHTML", html); return iah.call(this, pos, html); };
  } catch {}
  try {
    const dw = Document.prototype.write, dwl = Document.prototype.writeln;
    Document.prototype.write = function (...a) { record("document.write", a.join("")); return dw.apply(this, a); };
    Document.prototype.writeln = function (...a) { record("document.writeln", a.join("")); return dwl.apply(this, a); };
  } catch {}
  try {
    const oe = W.eval; W.eval = function (s) { record("eval", s); return oe.call(this, s); };
    const OF = W.Function; W.Function = function (...a) { record("Function", a.join(",")); return OF.apply(this, a); };
  } catch {}
  try {
    const ots = W.setTimeout, otsi = W.setInterval;
    W.setTimeout = function (fn, ms, ...rest) { if (typeof fn === "string") record("setTimeout", fn); return ots.call(this, fn, ms, ...rest); };
    W.setInterval = function (fn, ms, ...rest) { if (typeof fn === "string") record("setInterval", fn); return otsi.call(this, fn, ms, ...rest); };
  } catch {}
  try { wrapSetter(HTMLIFrameElement.prototype, "srcdoc", "srcdoc"); } catch {}
  W.__taintDump = () => { try { return JSON.parse(JSON.stringify(W.__taint)); } catch { return { sources: [], hits: [] }; } };
}

// ---------------------------------------------------------------- auto_recon helpers

// Non-destructive server-side HTTP probe (GET by default). Returns status,
// headers, body snippet, elapsed ms, final URL. Does NOT follow redirects unless
// follow=true.
async function httpProbe(url, { method = "GET", headers = {}, body, timeout = 12000, follow = false } = {}) {
  const t0 = Date.now();
  try {
    const res = await fetch(url, {
      method, headers, body,
      redirect: follow ? "follow" : "manual",
      signal: AbortSignal.timeout(timeout),
    });
    const outHeaders = {};
    res.headers.forEach((v, k) => (outHeaders[k] = v));
    let text = "";
    try { text = (await res.text()).slice(0, 8192); } catch {}
    return { status: res.status, headers: outHeaders, body: text, elapsed_ms: Date.now() - t0, location: res.headers.get("location") || null };
  } catch (e) {
    return { status: 0, headers: {}, body: "", error: String(e.message || e), elapsed_ms: Date.now() - t0 };
  }
}

const SECRET_PATTERNS = [
  ["aws_access_key", /AKIA[0-9A-Z]{16}/],
  ["aws_secret_key", /aws(.{0,20})?(secret|key).{0,20}[=:]\s*["']?[A-Za-z0-9/+=]{40}/i],
  ["private_key", /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/],
  ["google_api_key", /AIza[0-9A-Za-z_-]{35}/],
  ["slack_token", /xox[baprs]-[0-9A-Za-z-]{10,}/],
  ["github_token", /gh[pousr]_[0-9A-Za-z]{36}/],
  ["stripe_key", /(?:rk|pk|sk)_(live|test)_[0-9A-Za-z]{16,}/],
  ["generic_bearer", /Bearer\s+[A-Za-z0-9._~+/-]{20,}=*/],
  ["jwt", /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/],
  ["db_conn", /(mysql|postgres|mongodb|redis|amqp):\/\/[^\s"']{10,}/i],
  ["api_key_assign", /api[_-]?key\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']/i],
];

const EXPOSED_PATHS = [
  "/.git/config", "/.git/HEAD", "/.env", "/.env.local", "/.env.production",
  "/config.php", "/wp-config.php", "/wp-config.php.bak", "/web.config",
  "/backup.zip", "/backup.tar.gz", "/db.sql", "/dump.sql", "/database.sql",
  "/phpinfo.php", "/info.php", "/server-status", "/server-info",
  "/actuator/health", "/actuator/env", "/health", "/status",
  "/.well-known/security.txt", "/security.txt", "/robots.txt", "/sitemap.xml",
  "/.DS_Store", "/.htaccess", "/id_rsa", "/.bash_history", "/composer.json",
  "/package.json", "/.npmrc", "/.azure", "/terraform.tfvars",
];

const TAKEOVER_HOSTS = [
  "herokuapp.com", "heroku.com", "github.io", "netlify.app", "netlify.com",
  "azurewebsites.net", "cloudapp.net", "cloudfront.net", "fastly.net",
  "myshopify.com", "pantheonsite.io", "readme.io", "teamwork.com",
  "helpjuice.com", "helpscoutdocs.com", "statuspage.io", "surge.sh",
  "bit.io", "cargocollective.com", "flywheel.io", "getforge.com", "ghost.io",
  "intercom.help", "leadpages.co", "lhkr.net", "mandrillapp.com", "ngrok.io",
  "webflow.io", "wordpress.com", "wix.com", "writespace.com", "wufoo.com",
  " zendesk.com", "typedream.com", "unicaf.org", "redirect.gomeasure.link",
];

const REDIRECT_PARAMS = ["url", "next", "redirect", "redirect_uri", "redirect_url", "return", "returnUrl", "return_to", "dest", "destination", "goto", "target", "r", "u", "continue", "windowURL", "Path"];

function detectFrameworks(html) {
  const found = [];
  const tests = [
    ["React", /react(?:\.min)?\.js|__REACT|data-reactroot|reactdom/i],
    ["Vue", /vue(?:\.min|\.runtime)?\.js|__VUE|data-v-|v-cloak/i],
    ["Angular", /angular(?:\.min)?\.js|ng-version|ng-app|__NG/i],
    ["Next.js", /__NEXT_DATA__|_next\/static|next\.js/i],
    ["Nuxt", /__NUXT|_nuxt\//i],
    ["jQuery", /jquery(?:\.min)?\.js|jQuery\s*v?\d/i],
    ["Bootstrap", /bootstrap(?:\.min)?\.(?:css|js)/i],
    ["Tailwind", /tailwindcss|cdn\.tailwind/i],
    ["WordPress", /wp-content|wp-includes|wordpress/i],
    ["Drupal", /drupal|sites\/default\/files/i],
    ["Laravel", /laravel|csrf-token.*laravel/i],
    ["Express", /x-powered-by:\s*Express/i],
    ["Svelte", /svelte\/(?:chunk|asset)/i],
    ["Ember", /ember\.js|ember-cli/i],
  ];
  for (const [name, re] of tests) if (re.test(html)) found.push(name);
  return found;
}

async function ensureBrowserLaunched() {
  if (browser) return;
  browser = await chromium.launch({
    headless: process.env.OFFSEC_BROWSER_HEADLESS !== "0",
    executablePath: resolveChrome(),
    args: ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
  });
  context = await browser.newContext({ viewport: { width: 1280, height: 720 } });
  page = await context.newPage();
  attachListeners();
  launched = { mode: "ephemeral-auto", headless: true, chrome: resolveChrome() || "bundled" };
}

async function runAutoRecon(url, opts = {}) {
  const hostErr = checkHost(url);
  if (hostErr) return err(hostErr);
  await ensureBrowserLaunched();
  await ensurePage();
  const findings = [];
  const add = (name, status, detail, evidence) => findings.push({ name, status, detail, ...(evidence ? { evidence } : {}) });

  const t0 = Date.now();
  let resp = null;
  try {
    resp = await page.goto(url, { waitUntil: "domcontentloaded", timeout: opts.timeout || 30000 });
  } catch (e) {
    add("navigation", "flag", `goto failed: ${e.message}`);
  }
  const headers = resp ? resp.headers() : {};
  const finalUrl = page.url();
  const isHttps = finalUrl.startsWith("https:");

  // ---- DOM signals ----
  let dom = {};
  try {
    dom = await page.evaluate(() => {
      const out = { metas: {}, scripts: [], links: [], comments: [], globals: {}, title: document.title };
      document.querySelectorAll("meta").forEach((m) => {
        const k = m.getAttribute("name") || m.getAttribute("property") || m.getAttribute("http-equiv");
        if (k) out.metas[k] = m.getAttribute("content") || "";
      });
      document.querySelectorAll("script[src]").forEach((s) => out.scripts.push(s.src));
      document.querySelectorAll('script:not([src])').forEach((s) => { if (s.textContent.trim()) out.scripts.push("[inline:" + s.textContent.trim().slice(0, 200) + "]"); });
      document.querySelectorAll("link[href]").forEach((l) => out.links.push(l.href));
      const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
      let c; while ((c = walker.nextNode())) out.comments.push(c.textContent.trim().slice(0, 200));
      const g = window;
      for (const k of ["React", "Vue", "Angular", "ng", "jQuery", "$", "Next", "__NEXT_DATA__", "__NUXT__", "gsap", "Shopify", "dataLayer", "ga", "fbq"]) {
        if (g[k] !== undefined) out.globals[k] = true;
      }
      return out;
    });
  } catch {}

  const html = await page.content().catch(() => "");

  // 1. tech fingerprint
  const fw = detectFrameworks(html);
  const globals = Object.keys(dom.globals || {});
  add("tech_fingerprint", fw.length || globals.length ? "info" : "info",
    `frameworks: ${fw.join(", ") || "?"} | globals: ${globals.join(", ") || "?"} | server: ${headers["server"] || "?"} | x-powered-by: ${headers["x-powered-by"] || "?"}`,
    { comments: (dom.comments || []).slice(0, 5) });

  // 2. security headers
  const secHeaders = ["content-security-policy", "strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"];
  const missing = secHeaders.filter((h) => !headers[h]);
  add("security_headers", missing.length ? "flag" : "pass",
    `present: ${secHeaders.filter((h) => headers[h]).join(", ") || "none"} | missing: ${missing.join(", ") || "none"}`, headers);

  // 3. cookie flags
  let cookies = [];
  try { cookies = await context.cookies([finalUrl]); } catch {}
  const badCookies = cookies.filter((c) => (!c.httpOnly && /sess|auth|token|sid|jwt/i.test(c.name)) || !c.secure && isHttps || c.sameSite === "None" && !c.secure);
  add("cookie_flags", badCookies.length ? "flag" : cookies.length ? "pass" : "info",
    `${cookies.length} cookies; ${badCookies.length} weak: ${badCookies.map((c) => c.name + "(" + [!c.httpOnly && "no-HttpOnly", !c.secure && "no-Secure", c.sameSite].filter(Boolean).join("/") + ")").join(", ") || "none"}`,
    cookies.map((c) => ({ name: c.name, httpOnly: c.httpOnly, secure: c.secure, sameSite: c.sameSite })));

  // 4. CSP analysis
  const csp = headers["content-security-policy"];
  if (!csp) add("csp", "flag", "no Content-Security-Policy header");
  else {
    const weak = [];
    if (/unsafe-inline/.test(csp)) weak.push("unsafe-inline");
    if (/unsafe-eval/.test(csp)) weak.push("unsafe-eval");
    if (/\*/.test(csp) && !/frame-ancestors/.test(csp)) weak.push("wildcard-src");
    add("csp", weak.length ? "flag" : "pass", weak.length ? `weak CSP: ${weak.join(", ")}` : "CSP present, no obvious weak keywords", { csp: csp.slice(0, 300) });
  }

  // 5. CORS probe (reflect arbitrary origin?)
  const cors = await httpProbe(finalUrl, { headers: { Origin: "https://evil.example" }, timeout: opts.timeout || 12000 });
  const acao = cors.headers["access-control-allow-origin"];
  const acac = cors.headers["access-control-allow-credentials"];
  if (acao === "*" && acac === "true") add("cors", "flag", "ACAO:* with credentials:true", { acao, acac });
  else if (acao && /evil\.example/.test(acao)) add("cors", "flag", `origin reflected: ${acao}`, { acao });
  else add("cors", acao ? "info" : "pass", acao ? `ACAO: ${acao}` : "no permissive CORS");

  // 6. mixed content
  const httpRes = (html.match(/src=["']http:\/\//gi) || []).length + (html.match(/href=["']http:\/\//gi) || []).length;
  add("mixed_content", isHttps && httpRes ? "flag" : "pass", isHttps && httpRes ? `${httpRes} http:// subresources on https page` : "none");

  // 7. SRI
  const extScripts = (dom.scripts || []).filter((s) => s.startsWith("http"));
  add("sri", "info", `${extScripts.length} external scripts (SRI not auto-verified here)`);

  // 8. clickjacking
  const xfo = headers["x-frame-options"];
  const frameAnc = csp && /frame-ancestors/.test(csp);
  add("clickjacking", !xfo && !frameAnc ? "flag" : "pass", !xfo && !frameAnc ? "frameable (no X-Frame-Options / frame-ancestors)" : `protected: ${xfo || "frame-ancestors present"}`);

  // 9. secrets in HTML
  const secretHits = [];
  for (const [name, re] of SECRET_PATTERNS) { const m = html.match(re); if (m) secretHits.push(`${name}: ${String(m[0]).slice(0, 40)}`); }
  add("secrets_in_html", secretHits.length ? "flag" : "pass", secretHits.length ? secretHits.join(" | ") : "no obvious secret patterns", secretHits.slice(0, 5));

  // 10. sourcemaps
  const sm = html.match(/sourceMappingURL=[^\s"']+/g) || [];
  add("sourcemaps", sm.length ? "info" : "pass", sm.length ? `${sm.length} sourceMappingURL refs` : "none", sm.slice(0, 3));

  // 11. exposed files (active GETs) — signature-checked to avoid SPA catch-all false positives
  const EXPOSED_SIGNATURES = {
    "/.git/config": /\[core\]|repositoryformatversion|\[remote /i,
    "/.git/HEAD": /ref: refs\//i,
    "/.env": /(^|\n)\s*[A-Z][A-Z0-9_]*\s*=\s*\S/, "/.env.local": /(^|\n)\s*[A-Z][A-Z0-9_]*\s*=\s*\S/,
    "/.env.production": /(^|\n)\s*[A-Z][A-Z0-9_]*\s*=\s*\S/,
    "/config.php": /<\?php|DB_PASSWORD|db_pass/i, "/wp-config.php": /<\?php|DB_NAME|DB_PASSWORD|table_prefix/i,
    "/wp-config.php.bak": /<\?php|DB_NAME|DB_PASSWORD/i, "/web.config": /<configuration|<connectionStrings/i,
    "/backup.zip": /^PK\x03\x04/, "/backup.tar.gz": /^\x1f\x8b/, "/db.sql": /CREATE TABLE|INSERT INTO|-- MySQL dump|DROP TABLE/i,
    "/dump.sql": /CREATE TABLE|INSERT INTO|DROP TABLE/i, "/database.sql": /CREATE TABLE|INSERT INTO/i,
    "/phpinfo.php": /phpinfo\(\)|PHP Version/i, "/info.php": /phpinfo\(\)|PHP Version/i,
    "/server-status": /Apache Server Status|Server MPM|Virtual Host/i, "/server-info": /Apache Server Information|Server version/i,
    "/actuator/health": /"status"\s*:|{"status"/i, "/actuator/env": /"activeProfiles"|propertySources/i,
    "/.htaccess": /<Files|<IfModule|RewriteEngine|Deny from|Order allow/i,
    "/id_rsa": /-----BEGIN/i, "/.npmrc": /registry=|_authToken|\/\/[^\/\s]+:\/\//i,
    "/composer.json": /"\w+"\s*:\s*[{[]|require/i, "/package.json": /"\w+"\s*:\s*[{[]|dependencies/i,
    "/terraform.tfvars": /^\s*[a-zA-Z_]\w*\s*=\s*["']/m,
  };
  const PUBLIC_RECON = new Set(["/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/security.txt", "/health", "/status"]);
  const exposed = [];
  const publicRecon = [];
  if (opts.probes !== "passive") {
    const base = new URL(finalUrl);
    for (const p of EXPOSED_PATHS) {
      const r = await httpProbe(base.origin + p, { timeout: 6000 });
      if (r.status !== 200 || !r.body) continue;
      const looksHtml = /^\s*(<!doctype html|<html[\s>])/i.test(r.body);
      if (PUBLIC_RECON.has(p)) { publicRecon.push(p); continue; }
      const sig = EXPOSED_SIGNATURES[p];
      // Flag only on a real content signature; without one, only if the body is
      // clearly not a generic HTML page (avoids SPA catch-all false positives).
      if (sig instanceof RegExp ? sig.test(r.body) : (!looksHtml && r.body.trim().length > 0)) {
        exposed.push(p);
      }
    }
  }
  add("exposed_files", exposed.length ? "flag" : "pass",
    exposed.length ? `sensitive content at: ${exposed.join(", ")}` : "none" + (publicRecon.length ? ` (public recon files present: ${publicRecon.join(", ")})` : ""));

  // 12. open redirect probe
  const openRedir = [];
  if (opts.probes !== "passive") {
    for (const p of REDIRECT_PARAMS) {
      const probeUrl = finalUrl + (finalUrl.includes("?") ? "&" : "?") + p + "=https://evil.example/x";
      const r = await httpProbe(probeUrl, { timeout: 6000 });
      if (r.status >= 300 && r.status < 400 && r.location && /evil\.example/.test(r.location)) openRedir.push(p);
    }
  }
  add("open_redirect", openRedir.length ? "flag" : "pass", openRedir.length ? `reflects evil.example via: ${openRedir.join(", ")}` : "no reflection on common redirect params");

  // 13. subresource takeover
  const allSrc = [...(dom.scripts || []), ...(dom.links || [])].filter((s) => s.startsWith("http"));
  const takeover = [];
  for (const s of allSrc) {
    try { const h = new URL(s).hostname; if (TAKEOVER_HOSTS.some((t) => h === t || h.endsWith("." + t.trim()))) takeover.push(h); } catch {}
  }
  add("subresource_takeover", takeover.length ? "flag" : "pass", takeover.length ? `hosts on takeover-prone services: ${[...new Set(takeover)].join(", ")}` : "none detected");

  // 14. interesting reflect headers
  const reflectHeaders = Object.entries(headers).filter(([k]) => /x-debug|x-request-id|via|x-runtime|x-version|x-node|x-served-by|server-timing/i.test(k));
  add("reflect_headers", reflectHeaders.length ? "info" : "pass", reflectHeaders.length ? reflectHeaders.map(([k, v]) => `${k}: ${v}`).join(" | ") : "none");

  // screenshot evidence
  let shot = null;
  try { shot = path.join(SHOT_DIR, `recon-${Date.now()}.png`); await page.screenshot({ path: shot, fullPage: false }); } catch {}

  const flags = findings.filter((f) => f.status === "flag");
  const report = {
    target: url, final_url: finalUrl, elapsed_ms: Date.now() - t0,
    flags: flags.length, findings, screenshot: shot,
  };

  // markdown report
  let md = `# auto_recon: ${url}\n\nfinal: ${finalUrl} · ${report.elapsed_ms}ms · **${flags.length} flag(s)**\n\n`;
  md += `| check | status | detail |\n|---|---|---|\n`;
  for (const f of findings) md += `| ${f.name} | ${f.status.toUpperCase()} | ${String(f.detail).replace(/\|/g, "\\|").slice(0, 160)} |\n`;
  if (shot) md += `\n![screenshot](${shot})\n`;
  report.markdown = md;
  return ok(report);
}

// ---------------------------------------------------------------- tool defs

const TOOLS = [
  {
    name: "browser_start",
    description:
      "Launch Chrome/Chromium with an EPHEMERAL fresh profile (nothing of yours is touched). headless=true (default) or headless=false (visible; auto Xvfb if no DISPLAY).",
    inputSchema: {
      type: "object",
      properties: {
        headless: { type: "boolean", default: true },
        user_agent: { type: "string" },
        ignore_https_errors: { type: "boolean", default: false },
        sandbox: { type: "boolean", default: false },
        proxy: { type: "object", properties: { server: { type: "string" }, bypass: { type: "string" } } },
        viewport: { type: "object", properties: { width: { type: "number" }, height: { type: "number" } } },
        extra_args: { type: "array", items: { type: "string" } },
      },
    },
  },
  {
    name: "profiles_list",
    description:
      "Discover existing Chrome/Chromium/Brave/Edge profiles on this machine (name, account, cookie-store presence). Read-only.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "profile_launch",
    description:
      "Launch Chrome using an EXISTING profile WITHOUT touching it. mode=copy (default, safe): copies the profile (caches excluded) to a temp dir and launches on the copy — works even while your real Chrome runs, original profile never written. mode=attach: connect to a Chrome already running with --remote-debugging-port=PORT (live session, zero copy; browser_close only disconnects). headless supported in both.",
    inputSchema: {
      type: "object",
      required: ["profile"],
      properties: {
        profile: { type: "string", description: "profile dir name, e.g. 'Default' or 'Profile 1' (see profiles_list)" },
        user_data_dir: { type: "string", description: "Chrome user-data dir (default: auto-detect from profile)" },
        mode: { type: "string", enum: ["copy", "attach"], default: "copy" },
        cdp_url: { type: "string", description: "attach mode: e.g. http://127.0.0.1:9222" },
        essentials_only: { type: "boolean", default: false, description: "copy mode: copy only cookies/prefs/login-data (smaller, faster)" },
        extra_args: { type: "array", items: { type: "string" }, description: "copy mode: extra Chrome args, e.g. ['--password-store=basic'] to try keyring-free cookie decryption on Linux" },
        keep_copy: { type: "boolean", default: false, description: "copy mode: keep the temp copy after browser_close (default: delete)" },
        headless: { type: "boolean", default: true },
        user_agent: { type: "string" },
        ignore_https_errors: { type: "boolean", default: false },
        sandbox: { type: "boolean", default: false },
        viewport: { type: "object", properties: { width: { type: "number" }, height: { type: "number" } } },
      },
    },
  },
  {
    name: "browser_close",
    description:
      "Close the browser. For attach mode this only DISCONNECTS (the user's Chrome keeps running). Copy-mode temp profiles are deleted unless keep_copy.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "goto",
    description: "Navigate. Returns final URL (after redirects), status, title, elapsed ms. Respects OFFSEC_BROWSER_ALLOWED_HOSTS.",
    inputSchema: {
      type: "object", required: ["url"],
      properties: {
        url: { type: "string" },
        wait_until: { type: "string", enum: ["load", "domcontentloaded", "networkidle", "commit"], default: "load" },
        timeout_ms: { type: "number", default: 30000 },
      },
    },
  },
  {
    name: "evaluate",
    description: "Run JS in the page, return JSON-serialized result (promises awaited).",
    inputSchema: { type: "object", required: ["expression"], properties: { expression: { type: "string" } } },
  },
  {
    name: "html",
    description: "Page HTML or outerHTML of a selector (truncated 200KB).",
    inputSchema: { type: "object", properties: { selector: { type: "string" } } },
  },
  {
    name: "screenshot",
    description: "Save PNG screenshot; returns path, sha256, bytes.",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string" }, full_page: { type: "boolean", default: false } },
    },
  },
  {
    name: "console",
    description: "Console messages + page errors captured so far.",
    inputSchema: {
      type: "object",
      properties: { clear: { type: "boolean", default: false }, limit: { type: "number", default: 50 }, type: { type: "string" } },
    },
  },
  {
    name: "network",
    description: "Request/response log (url, method, status, headers, body snippet, failures, navigations).",
    inputSchema: {
      type: "object",
      properties: { clear: { type: "boolean", default: false }, limit: { type: "number", default: 50 }, filter: { type: "string" } },
    },
  },
  {
    name: "cookies",
    description: "Get/set/clear cookies (session theft/fixation PoCs).",
    inputSchema: {
      type: "object", required: ["action"],
      properties: {
        action: { type: "string", enum: ["get", "set", "clear"] },
        urls: { type: "array", items: { type: "string" } },
        cookies: {
          type: "array",
          items: {
            type: "object", required: ["name", "value", "url"],
            properties: {
              name: { type: "string" }, value: { type: "string" }, url: { type: "string" },
              domain: { type: "string" }, path: { type: "string" },
              httpOnly: { type: "boolean" }, secure: { type: "boolean" },
              sameSite: { type: "string", enum: ["Strict", "Lax", "None"] }, expires: { type: "number" },
            },
          },
        },
      },
    },
  },
  {
    name: "local_storage",
    description: "Get/set/clear localStorage.",
    inputSchema: {
      type: "object", required: ["action"],
      properties: { action: { type: "string", enum: ["get", "set", "clear"] }, key: { type: "string" }, value: { type: "string" } },
    },
  },
  {
    name: "intercept",
    description:
      "Request interception & tampering. add {pattern, mode}: block | modify(set_headers/set_body) | fulfill({status,headers,body}) | delay(delay_ms). Persists until removed/cleared.",
    inputSchema: {
      type: "object", required: ["action"],
      properties: {
        action: { type: "string", enum: ["add", "remove", "list", "clear"] },
        pattern: { type: "string" },
        mode: { type: "string", enum: ["block", "modify", "fulfill", "delay"] },
        set_headers: { type: "object" },
        set_body: { type: "string" },
        fulfill: { type: "object", properties: { status: { type: "number" }, headers: { type: "object" }, body: { type: "string" } } },
        delay_ms: { type: "number" },
      },
    },
  },
  {
    name: "replay",
    description:
      "Server-side request replay with tampered method/headers/body/cookie (IDOR, auth bypass, CSRF, race). Reports redirect chain. cookie param impersonates a session.",
    inputSchema: {
      type: "object", required: ["url"],
      properties: {
        url: { type: "string" }, method: { type: "string", default: "GET" },
        headers: { type: "object" }, body: { type: "string" }, cookie: { type: "string" },
        timeout_ms: { type: "number", default: 15000 },
      },
    },
  },
  {
    name: "xss_reflection_probe",
    description:
      "Navigate with payload inserted, classify where it lands (script/attr/text), run optional verify expression for execution proof.",
    inputSchema: {
      type: "object", required: ["url", "payload"],
      properties: {
        url: { type: "string", description: "use {payload} placeholder or it appends ?q=" },
        payload: { type: "string" },
        verify: { type: "string", description: "JS expression truthy if payload executed" },
      },
    },
  },
  {
    name: "form_fill_submit",
    description: "Fill named form fields and submit (CSRF/replay PoCs).",
    inputSchema: {
      type: "object", required: ["fields"],
      properties: {
        form_index: { type: "number", default: 0 },
        fields: { type: "object" },
        submit_selector: { type: "string" },
      },
    },
  },
  {
    name: "post_message",
    description: "window.postMessage to the page.",
    inputSchema: { type: "object", required: ["data"], properties: { data: {}, origin: { type: "string", default: "*" } } },
  },
  {
    name: "auto_recon",
    description:
      "One-shot reconnaissance battery on a URL: tech fingerprint, security headers, CSP analysis, cookie flags, CORS probe, mixed content, clickjacking, secrets-in-HTML, sourcemaps, exposed sensitive files, open-redirect probe, subresource-takeover, reflect headers. Returns structured findings + a markdown evidence report + screenshot. probes:'passive' skips active file/redirect probes.",
    inputSchema: {
      type: "object", required: ["url"],
      properties: {
        url: { type: "string" },
        timeout: { type: "number", default: 30000 },
        probes: { type: "string", enum: ["all", "passive"], default: "all" },
      },
    },
  },
  {
    name: "context_open",
    description:
      "Open (or switch to) an ISOLATED browser context slot (e.g. 'A', 'B') with its own cookies/localStorage — the core of the IDOR/BOLA privilege-pair harness. Becomes the active page for goto/evaluate/etc.",
    inputSchema: {
      type: "object", required: ["slot"],
      properties: { slot: { type: "string", description: "slot name, e.g. 'victim' / 'attacker' / 'A' / 'B'" } },
    },
  },
  {
    name: "context_use",
    description: "Switch the active page to an already-open context slot.",
    inputSchema: { type: "object", required: ["slot"], properties: { slot: { type: "string" } } },
  },
  {
    name: "context_list",
    description: "List open context slots with cookie counts.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "context_close",
    description: "Close a context slot.",
    inputSchema: { type: "object", required: ["slot"], properties: { slot: { type: "string" } } },
  },
  {
    name: "session_snapshot",
    description:
      "Export a slot's cookies + localStorage as JSON (so you can log in via the UI once, snapshot, then replay that identity in a fresh context).",
    inputSchema: { type: "object", required: ["slot"], properties: { slot: { type: "string" } } },
  },
  {
    name: "session_restore",
    description:
      "Inject a saved session (cookies, optionally localStorage after navigating to url) into a slot. Fast way to act as a captured identity.",
    inputSchema: {
      type: "object", required: ["slot"],
      properties: {
        slot: { type: "string" },
        cookies: { type: "array", items: { type: "object" } },
        localStorage: { type: "object" },
        url: { type: "string", description: "navigate here before setting localStorage (needed for origin)" },
      },
    },
  },
  {
    name: "taint_scan",
    description:
      "DOM source→sink taint scan for DOM-XSS discovery. Injects instrumentation that captures attacker-controlled sources (URL search/hash, referrer, cookie, localStorage, postMessage, pathname) and wraps dangerous sinks (innerHTML, outerHTML, insertAdjacentHTML, document.write, eval, Function, setTimeout/setInterval strings, srcdoc). Navigates to url, runs optional `interact` expression to trigger DOM behavior, then reports candidate hits (a sink received a value containing tainted source data) with call stacks. Heuristic — flags candidates to confirm, not proof alone.",
    inputSchema: {
      type: "object", required: ["url"],
      properties: {
        url: { type: "string" },
        interact: { type: "string", description: "JS expression run after load to trigger DOM behavior, e.g. \"location.hash='#<img src=x onerror=alert(1)>'\" or \"document.querySelector('#btn').click()\"" },
        wait_ms: { type: "number", default: 500 },
        timeout: { type: "number", default: 30000 },
      },
    },
  },
];

// ---------------------------------------------------------------- handlers

async function handle(name, args = {}) {
  switch (name) {
    case "browser_start": {
      if (browser && !attached) return ok({ status: "already running", ...launched });
      const headless = args.headless !== undefined ? args.headless !== false : process.env.OFFSEC_BROWSER_HEADLESS !== "0";
      let display = process.env.DISPLAY || null;
      if (!headless && !display) { display = await startSandboxedXvfb(); process.env.DISPLAY = display; }
      const chrome = resolveChrome();
      const vp = args.viewport || {};
      browser = await chromium.launch({
        headless,
        executablePath: chrome,
        args: [
          ...(args.sandbox ? [] : ["--no-sandbox", "--disable-dev-shm-usage"]),
          "--disable-gpu",
          ...(args.extra_args || []),
        ],
        ...(args.proxy ? { proxy: args.proxy } : {}),
      });
      context = await browser.newContext({
        ignore_https_errors: !!args.ignore_https_errors,
        viewport: { width: vp.width || 1280, height: vp.height || (headless ? 720 : 800) },
        ...(args.user_agent ? { userAgent: args.user_agent } : {}),
      });
      page = await context.newPage();
      attachListeners();
      launched = { mode: "ephemeral", headless, chrome: chrome || "bundled", display: headless ? null : display, version: browser.version() };
      return ok(launched);
    }

    case "profiles_list": {
      return ok(listProfiles());
    }

    case "profile_launch": {
      if (browser) return err("a browser is already running; browser_close first");
      const headless = args.headless !== undefined ? args.headless !== false : process.env.OFFSEC_BROWSER_HEADLESS !== "0";
      let display = process.env.DISPLAY || null;
      if (!headless && !display) { display = await startSandboxedXvfb(); process.env.DISPLAY = display; }
      const chrome = resolveChrome();
      const vp = args.viewport || {};

      if (args.mode === "attach") {
        const cdp = args.cdp_url || "http://127.0.0.1:9222";
        browser = await chromium.connectOverCDP(cdp);
        attached = true;
        const ctxs = browser.contexts();
        context = ctxs[0] || (await browser.newContext());
        page = context.pages()[0] || (await context.newPage());
        attachListeners();
        launched = { mode: "attach", cdp, headless: null, chrome: "user's running chrome", version: browser.version() };
        return ok(launched);
      }

      // copy mode
      let root = args.user_data_dir;
      if (!root) {
        const found = listProfiles().find((p) => p.profile === args.profile);
        if (!found) return err(`profile '${args.profile}' not found; run profiles_list`);
        root = found.root;
      }
      const profileSrc = path.join(root, args.profile);
      if (!existsSync(profileSrc)) return err(`profile dir not found: ${profileSrc}`);
      // Copy the WHOLE user-data-dir (so <copy>/Default/... exists) — not just
      // the profile subdir — because launchPersistentContext expects a
      // user-data-dir layout. Caches are excluded; source is read-only.
      const copyDir = path.join(PROFILE_WORK, `${Date.now()}-${args.profile.replace(/\s+/g, "_")}`);
      const { copied, bytes } = copyTree(root, copyDir, { essentialsOnly: !!args.essentials_only });
      profileCopyDir = copyDir;
      persistentCtx = await chromium.launchPersistentContext(copyDir, {
        headless,
        executablePath: chrome,
        viewport: { width: vp.width || 1280, height: vp.height || (headless ? 720 : 800) },
        args: [
          ...(args.sandbox ? [] : ["--no-sandbox", "--disable-dev-shm-usage"]),
          "--disable-gpu",
          `--profile-directory=${args.profile}`,
          ...(args.extra_args || []),
        ],
        ...(args.ignore_https_errors ? { ignoreHTTPSErrors: true } : {}),
        ...(args.user_agent ? { userAgent: args.user_agent } : {}),
      });
      page = await persistentCtx.newPage();
      attachListeners();
      launched = {
        mode: "profile-copy", profile: args.profile, source: profileSrc, copy: copyDir,
        copied_files: copied, copied_bytes: bytes, headless, chrome: chrome || "bundled",
        display: headless ? null : display, version: persistentCtx.browser()?.version?.() || null,
      };
      return ok(launched);
    }

    case "browser_close": {
      const keep = args?.keep_copy;
      if (browser) {
        if (attached) {
          // disconnect only — never kill the user's Chrome
        } else {
          await browser.close().catch(() => {});
        }
      }
      if (persistentCtx && !keep) {
        try { rmSync(profileCopyDir, { recursive: true, force: true }); } catch {}
      }
      if (xvfbProc) { try { xvfbProc.kill("SIGTERM"); } catch {} xvfbProc = null; xvfbDisplay = null; }
      browser = context = page = launched = null;
      attached = false; persistentCtx = null; profileCopyDir = null;
      routingEnabled = false;
      for (const k of Object.keys(slots)) delete slots[k];
      activeSlot = null;
      return ok("closed");
    }

    case "goto": {
      await ensurePage();
      const hostErr = checkHost(args.url);
      if (hostErr) return err(hostErr);
      const t0 = Date.now();
      const resp = await page.goto(args.url, { waitUntil: args.wait_until || "load", timeout: args.timeout_ms || 30000 });
      await applyRouting();
      return ok({ final_url: page.url(), redirected: page.url() !== args.url, status: resp ? resp.status() : null, title: await page.title().catch(() => null), elapsed_ms: Date.now() - t0 });
    }

    case "evaluate": {
      await ensurePage();
      try {
        const result = await page.evaluate(args.expression);
        let out;
        try { out = JSON.stringify(result, (k, v) => (typeof v === "function" ? String(v) : v), 1); }
        catch { out = String(result); }
        if (out && out.length > MAX_BODY * 25) out = out.slice(0, MAX_BODY * 25) + "...[truncated]";
        return ok({ ok: true, result: out });
      } catch (e) {
        return ok({ ok: false, error: String(e.message || e) });
      }
    }

    case "html": {
      await ensurePage();
      const h = args.selector
        ? await page.locator(args.selector).first().innerHTML().catch((e) => `ERR ${e.message}`)
        : await page.content();
      return ok(String(h).slice(0, MAX_HTML));
    }

    case "screenshot": {
      await ensurePage();
      const p = args.path || path.join(SHOT_DIR, `shot-${Date.now()}.png`);
      mkdirSync(path.dirname(p), { recursive: true });
      await page.screenshot({ path: p, fullPage: !!args.full_page });
      const buf = readFileSync(p);
      return ok({ path: p, sha256: createHash("sha256").update(buf).digest("hex"), bytes: buf.length });
    }

    case "console": {
      const items = args.type ? consoleLog.filter((c) => c.type === args.type) : consoleLog;
      const out = items.slice(-(args.limit || 50));
      if (args.clear) consoleLog.length = 0;
      return ok(out);
    }

    case "network": {
      let items = networkLog;
      if (args.filter) items = items.filter((n) => (n.url || "").includes(args.filter));
      const out = items.slice(-(args.limit || 50));
      if (args.clear) networkLog.length = 0;
      return ok(out);
    }

    case "cookies": {
      await ensurePage();
      if (args.action === "get") return ok(await context.cookies(args.urls || [page.url()]));
      if (args.action === "set") { await context.addCookies(args.cookies || []); return ok("set " + (args.cookies || []).length); }
      await context.clearCookies();
      return ok("cleared");
    }

    case "local_storage": {
      await ensurePage();
      if (args.action === "get") {
        const all = await page.evaluate(() => {
          const o = {};
          for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); o[k] = localStorage.getItem(k); }
          return o;
        }).catch((e) => ({ error: String(e.message) }));
        if (args.key) return ok(all[args.key] ?? null);
        return ok(all);
      }
      if (args.action === "set") { await page.evaluate(([k, v]) => localStorage.setItem(k, v), [args.key, args.value]); return ok("set"); }
      await page.evaluate(() => localStorage.clear()).catch(() => {});
      return ok("cleared");
    }

    case "intercept": {
      await ensurePage();
      if (args.action === "list") return ok(interceptRules);
      if (args.action === "clear") { interceptRules = []; await applyRouting(); return ok("cleared"); }
      if (args.action === "remove") { interceptRules = interceptRules.filter((r) => r.pattern !== args.pattern); await applyRouting(); return ok(interceptRules); }
      const rule = {
        pattern: args.pattern || "*", mode: args.mode || "block",
        ...(args.set_headers ? { set_headers: args.set_headers } : {}),
        ...(args.set_body !== undefined ? { set_body: args.set_body } : {}),
        ...(args.fulfill ? { fulfill: args.fulfill } : {}),
        ...(args.delay_ms ? { delay_ms: args.delay_ms } : {}),
      };
      interceptRules = interceptRules.filter((r) => r.pattern !== rule.pattern);
      interceptRules.push(rule);
      await applyRouting();
      return ok({ added: rule, active: interceptRules.length });
    }

    case "replay": {
      const hostErr = checkHost(args.url);
      if (hostErr) return err(hostErr);
      const headers = { ...(args.headers || {}) };
      if (args.cookie) headers["cookie"] = args.cookie;
      let u = args.url;
      const method = args.method || "GET";
      const chain = [];
      const t0 = Date.now();
      try {
        for (let i = 0; i < 6; i++) {
          const res = await fetch(u, { method, headers, body: args.body, redirect: "manual", signal: AbortSignal.timeout(args.timeout_ms || 15000) });
          const loc = res.headers.get("location");
          chain.push({ status: res.status, location: loc || null });
          if (res.status >= 300 && res.status < 400 && loc) {
            u = new URL(loc, u).href;
            const h2 = checkHost(u);
            if (h2) return err(h2);
            continue;
          }
          const text = await res.text().catch(() => "");
          const outHeaders = {};
          res.headers.forEach((v, k) => (outHeaders[k] = v));
          return ok({ final_url: u, chain, status: res.status, headers: outHeaders, body: text.slice(0, MAX_BODY), elapsed_ms: Date.now() - t0 });
        }
        return ok({ final_url: u, chain, status: "too many redirects", elapsed_ms: Date.now() - t0 });
      } catch (e) {
        return err(`replay failed: ${e.message}`);
      }
    }

    case "xss_reflection_probe": {
      await ensurePage();
      const hostErr = checkHost(args.url);
      if (hostErr) return err(hostErr);
      const url = args.url.includes("{payload}")
        ? args.url.replaceAll("{payload}", encodeURIComponent(args.payload))
        : args.url + (args.url.includes("?") ? "&" : "?") + "q=" + encodeURIComponent(args.payload);
      await page.goto(url, { waitUntil: "domcontentloaded", timeout: 30000 }).catch(() => {});
      const report = await page.evaluate((payload) => {
        const out = { reflected: false, contexts: [], inline_script_context: false, verify: null };
        const html = document.documentElement ? document.documentElement.innerHTML : "";
        if (!html.includes(payload)) return out;
        out.reflected = true;
        for (const s of document.querySelectorAll("script")) {
          if ((s.textContent || "").includes(payload)) { out.inline_script_context = true; break; }
        }
        for (const el of document.querySelectorAll("*")) {
          for (const attr of el.attributes || []) {
            if (attr.value.includes(payload)) {
              const tag = el.tagName.toLowerCase();
              out.contexts.push(/^on/.test(attr.name) ? `${tag}[${attr.name}]` : `${tag}[${attr.name}]`);
            }
          }
        }
        if (!out.inline_script_context && out.contexts.length === 0) out.contexts.push("text/other");
        return out;
      }, args.payload);
      if (args.verify) {
        try { report.verify = await page.evaluate(args.verify); }
        catch (e) { report.verify = `verify-error: ${e.message}`; }
      }
      const shot = path.join(SHOT_DIR, `xss-${Date.now()}.png`);
      await page.screenshot({ path: shot }).catch(() => {});
      report.screenshot = shot;
      return ok(report);
    }

    case "form_fill_submit": {
      await ensurePage();
      const form = page.locator("form").nth(args.form_index || 0);
      for (const [k, v] of Object.entries(args.fields || {})) {
        await form.locator(`[name="${k}"]`).first().fill(String(v));
      }
      const submit = args.submit_selector ? form.locator(args.submit_selector).first() : form.locator('button[type="submit"], input[type="submit"]').first();
      await submit.click();
      await page.waitForLoadState("domcontentloaded", { timeout: 15000 }).catch(() => {});
      return ok({ final_url: page.url(), title: await page.title().catch(() => null) });
    }

    case "post_message": {
      await ensurePage();
      await page.evaluate(([d, o]) => window.postMessage(d, o), [args.data, args.origin || "*"]);
      return ok("posted");
    }

    case "auto_recon": {
      return await runAutoRecon(args.url, args);
    }

    case "context_open": {
      const s = await activateSlot(args.slot);
      return ok({ slot: args.slot, active: true, isolated: true, note: "fresh cookies/localStorage; use cookies/session_restore to set an identity" });
    }

    case "context_use": {
      if (!slotRef(args.slot)) return err(`slot '${args.slot}' not open; use context_open first`);
      await activateSlot(args.slot);
      return ok({ slot: args.slot, active: true });
    }

    case "context_list": {
      const out = [];
      for (const [name, s] of Object.entries(slots)) {
        let n = 0;
        try { n = (await s.context.cookies()).length; } catch {}
        out.push({ slot: name, active: name === activeSlot, cookies: n, closed: s.page.isClosed() });
      }
      return ok(out);
    }

    case "context_close": {
      const s = slotRef(args.slot);
      if (!s) return err(`slot '${args.slot}' not open`);
      await s.context.close().catch(() => {});
      delete slots[args.slot];
      if (activeSlot === args.slot) {
        const next = Object.keys(slots)[0];
        if (next) await activateSlot(next);
        else { activeSlot = null; }
      }
      return ok({ closed: args.slot });
    }

    case "session_snapshot": {
      const s = slotRef(args.slot) || (await openSlot(args.slot));
      let cookies = [];
      try { cookies = await s.context.cookies(); } catch {}
      let ls = {};
      try {
        ls = await s.page.evaluate(() => {
          const o = {};
          try { for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); o[k] = localStorage.getItem(k); } } catch {}
          return o;
        });
      } catch {}
      return ok({ slot: args.slot, url: s.page.url(), cookies, localStorage: ls });
    }

    case "session_restore": {
      const s = await openSlot(args.slot);
      if (args.cookies && args.cookies.length) {
        await s.context.addCookies(args.cookies.map((c) => ({ ...c })));
      }
      if (args.url) {
        await s.page.goto(args.url, { waitUntil: "domcontentloaded", timeout: 20000 }).catch(() => {});
      }
      if (args.localStorage && Object.keys(args.localStorage).length) {
        await s.page.evaluate((entries) => {
          try { for (const [k, v] of Object.entries(entries)) localStorage.setItem(k, v); } catch {}
        }, args.localStorage).catch(() => {});
      }
      return ok({ slot: args.slot, cookies_set: (args.cookies || []).length, url: s.page.url() });
    }

    case "taint_scan": {
      await ensurePage();
      const hostErr = checkHost(args.url);
      if (hostErr) return err(hostErr);
      await context.addInitScript(taintInitFn);
      await page.goto(args.url, { waitUntil: "domcontentloaded", timeout: args.timeout || 30000 }).catch(() => {});
      if (args.interact) { await page.evaluate(args.interact).catch(() => {}); }
      if (args.wait_ms) await sleep(args.wait_ms);
      let dump;
      try {
        dump = await page.evaluate(() => (window.__taintDump ? window.__taintDump() : { sources: [], hits: [] }));
      } catch (e) {
        dump = { sources: [], hits: [], error: String(e.message || e) };
      }
      return ok({
        url: args.url, final_url: page.url(),
        sources: dump.sources || [], hits: dump.hits || [],
        hit_count: (dump.hits || []).length,
        note: "heuristic substring taint; confirm each hit manually",
      });
    }

    default:
      return err(`unknown tool: ${name}`);
  }
}

// ---------------------------------------------------------------- server

const server = new Server(
  { name: "offsec-browser", version: "0.2.0" },
  { capabilities: { tools: {} } }
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

server.setRequestHandler(CallToolRequestSchema, async (req) => {
  const { name, arguments: args } = req.params;
  try {
    return await handle(name, args || {});
  } catch (e) {
    return err(`${name}: ${e.message || e}`);
  }
});

const transport = new StdioServerTransport();
await server.connect(transport);

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, async () => {
    try { if (browser && !attached) await browser.close(); } catch {}
    process.exit(0);
  });
}
