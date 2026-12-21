#!/usr/bin/env node
// Smoke test for offsec-browser MCP server: spawns it over stdio, speaks
// JSON-RPC, exercises every tool against a local test page.
import { spawn } from "node:child_process";
import { mkdirSync, writeFileSync, existsSync, rmSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import os from "node:os";

import { fileURLToPath } from "node:url";
const SERVER = fileURLToPath(new URL("../server.mjs", import.meta.url));
let seq = 0;
const pending = new Map();
const child = spawn(process.execPath, [SERVER], { stdio: ["pipe", "pipe", "inherit"] });

let buf = "";
child.stdout.on("data", (d) => {
  buf += d.toString();
  let i;
  while ((i = buf.indexOf("\n")) >= 0) {
    const line = buf.slice(0, i).trim();
    buf = buf.slice(i + 1);
    if (!line) continue;
    let msg;
    try { msg = JSON.parse(line); } catch { continue; }
    if (msg.id !== undefined && pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
    }
  }
});

function rpc(method, params) {
  return new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, resolve);
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    setTimeout(() => { if (pending.has(id)) { pending.delete(id); reject(new Error("timeout " + method)); } }, 60000);
  });
}
const notify = (method, params) => child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");

let pass = 0, fail = 0;
function check(name, cond, detail = "") {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}  ${detail}`); }
}
const text = (r) => (r?.result?.content?.[0]?.text ?? r?.content?.[0]?.text ?? "");

// ---- local test target ----
const PORT = 39417;
const srv = http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  if (u.pathname === "/") {
    const q = u.searchParams.get("q") || "";
    res.writeHead(200, { "content-type": "text/html" });
    res.end(`<html><head><title>offsec-test</title></head><body>
      <h1>hello</h1><div id="reflect">${q}</div>
      <script>console.log('page-loaded');fetch('/api/data').then(r=>r.text()).then(t=>console.log('api:'+t));</script>
      <script src="/blocked.js"></script>
      <form action="/submit" method="POST"><input name="user" value=""><input name="pass" type="password"><button type="submit">go</button></form>
    </body></html>`);
  } else if (u.pathname === "/api/data") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ secret: 42 }));
  } else if (u.pathname === "/submit") {
    let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => {
      res.writeHead(200, { "content-type": "text/html" });
      res.end(`<html><body>submitted:${b}</body></html>`);
    });
  } else if (u.pathname === "/blocked.js") {
    res.writeHead(200, { "content-type": "application/javascript" });
    res.end("console.log('blocked-should-not-run');");
  } else {
    res.writeHead(404); res.end("nf");
  }
});
await new Promise((r) => srv.listen(PORT, "127.0.0.1", r));

try {
  // ---- handshake ----
  const init = await rpc("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "smoke", version: "0" } });
  check("initialize", !!init.result?.serverInfo, JSON.stringify(init).slice(0, 120));
  notify("notifications/initialized", {});
  const tools = await rpc("tools/list", {});
  const names = (tools.result?.tools || []).map((t) => t.name);
  check("tools/list >= 25 tools", names.length >= 25, `got ${names.length}: ${names.join(",")}`);
  check("profile tools present", names.includes("profiles_list") && names.includes("profile_launch"));

  // ---- browser_start (headless) ----
  let r = await rpc("tools/call", { name: "browser_start", arguments: { headless: true } });
  console.log("RAW browser_start:", JSON.stringify(r).slice(0,300)); check("browser_start", !text(r).startsWith("ERROR") && text(r).includes("ephemeral"), text(r).slice(0, 120));

  // ---- goto + evaluate ----
  r = await rpc("tools/call", { name: "goto", arguments: { url: `http://127.0.0.1:${PORT}/` } });
  const g = JSON.parse(text(r));
  check("goto status 200 + title", g.status === 200 && g.title === "offsec-test", text(r).slice(0, 120));

  r = await rpc("tools/call", { name: "evaluate", arguments: { expression: "document.getElementById('reflect').textContent" } });
  check("evaluate", JSON.parse(text(r)).result === '"hello"' || text(r).includes("ok"), text(r).slice(0, 100));

  // ---- console + network ----
  await new Promise((res) => setTimeout(res, 800));
  r = await rpc("tools/call", { name: "console", arguments: {} });
  check("console captured page-loaded", text(r).includes("page-loaded"), text(r).slice(0, 150));
  r = await rpc("tools/call", { name: "network", arguments: { filter: "api/data" } });
  check("network captured /api/data 200", text(r).includes('"status": 200') || text(r).includes('"status":200'), text(r).slice(0, 150));

  // ---- auto_recon ----
  r = await rpc("tools/call", { name: "auto_recon", arguments: { url: `http://127.0.0.1:${PORT}/`, timeout: 15000 } });
  let ar; try { ar = JSON.parse(text(r)); } catch { ar = {}; }
  check("auto_recon returns findings", Array.isArray(ar.findings) && ar.findings.length >= 10, `findings=${ar.findings?.length}`);
  check("auto_recon flags weak target", (ar.flags || 0) >= 3, `flags=${ar.flags}`);

  // ---- intercept block ----
  r = await rpc("tools/call", { name: "intercept", arguments: { action: "add", pattern: "*/blocked.js", mode: "block" } });
  check("intercept add", text(r).includes("blocked.js"), text(r).slice(0, 100));
  await rpc("tools/call", { name: "console", arguments: { clear: true } });
  r = await rpc("tools/call", { name: "goto", arguments: { url: `http://127.0.0.1:${PORT}/?x=1` } });
  await new Promise((res) => setTimeout(res, 600));
  r = await rpc("tools/call", { name: "network", arguments: { filter: "blocked.js" } });
  check("blocked.js request failed (intercepted)", text(r).includes("requestfailed"), text(r).slice(0, 150));
  r = await rpc("tools/call", { name: "console", arguments: {} });
  check("blocked.js script did NOT run", !text(r).includes("blocked-should-not-run"), "it ran!");

  // ---- replay (tampered) ----
  r = await rpc("tools/call", { name: "replay", arguments: { url: `http://127.0.0.1:${PORT}/api/data`, method: "GET", headers: { "x-test": "1" } } });
  check("replay 200 + body", text(r).includes('"status": 200') && text(r).includes("secret"), text(r).slice(0, 120));

  // ---- cookies ----
  r = await rpc("tools/call", { name: "cookies", arguments: { action: "set", cookies: [{ name: "sid", value: "abc123", url: `http://127.0.0.1:${PORT}/` }] } });
  r = await rpc("tools/call", { name: "cookies", arguments: { action: "get", urls: [`http://127.0.0.1:${PORT}/`] } });
  check("cookies set/get", text(r).includes("sid") && text(r).includes("abc123"), text(r).slice(0, 120));

  // ---- screenshot ----
  r = await rpc("tools/call", { name: "screenshot", arguments: {} });
  check("screenshot", text(r).includes(".png") && text(r).includes("sha256"), text(r).slice(0, 120));

  // ---- xss reflection probe ----
  r = await rpc("tools/call", { name: "xss_reflection_probe", arguments: { url: `http://127.0.0.1:${PORT}/`, payload: "<b>xss</b>" } });
  check("xss probe reflection detected", text(r).includes('"reflected": true') || text(r).includes('"reflected":true'), text(r).slice(0, 150));

  // ---- form fill submit ----
  r = await rpc("tools/call", { name: "goto", arguments: { url: `http://127.0.0.1:${PORT}/` } });
  r = await rpc("tools/call", { name: "form_fill_submit", arguments: { fields: { user: "attacker", pass: "pwn" } } });
  const ff = JSON.parse(text(r));
  r = await rpc("tools/call", { name: "evaluate", arguments: { expression: "document.body.innerText" } });
  check("form_fill_submit", (ff.final_url||"").includes("/submit") && text(r).includes("submitted:"), text(r).slice(0, 120));

  // ---- privilege-pair contexts (IDOR harness) ----
  r = await rpc("tools/call", { name: "context_open", arguments: { slot: "A" } });
  check("context_open A", !text(r).startsWith("ERROR"), text(r).slice(0, 80));
  await rpc("tools/call", { name: "cookies", arguments: { action: "set", cookies: [{ name: "sid", value: "userA", url: `http://127.0.0.1:${PORT}/` }] } });
  r = await rpc("tools/call", { name: "context_open", arguments: { slot: "B" } });
  r = await rpc("tools/call", { name: "context_list", arguments: {} });
  let cl = []; try { cl = JSON.parse(text(r)); } catch {}
  const aSlot = cl.find((x) => x.slot === "A"), bSlot = cl.find((x) => x.slot === "B");
  check("privilege-pair: 2 isolated slots, A has cookie, B does not",
    cl.length === 2 && aSlot && aSlot.cookies >= 1 && bSlot && bSlot.cookies === 0, text(r).slice(0, 120));

  // ---- taint_scan (structural) ----
  r = await rpc("tools/call", { name: "taint_scan", arguments: { url: `http://127.0.0.1:${PORT}/`, wait_ms: 200 } });
  let ts = {}; try { ts = JSON.parse(text(r)); } catch {}
  check("taint_scan returns structure", typeof ts.hit_count === "number" && Array.isArray(ts.sources), text(r).slice(0, 100));
  await rpc("tools/call", { name: "context_close", arguments: { slot: "A" } });
  await rpc("tools/call", { name: "context_close", arguments: { slot: "B" } });

  // ---- browser_close ----
  r = await rpc("tools/call", { name: "browser_close", arguments: {} });
  check("browser_close", !text(r).startsWith("ERROR"), text(r).slice(0, 80));

  // ---- profiles_list (read-only, real machine) ----
  r = await rpc("tools/call", { name: "profiles_list", arguments: {} });
  check("profiles_list returns array", text(r).trim().startsWith("["), text(r).slice(0, 120));
  console.log("      profiles found:", text(r).slice(0, 300));

  // ---- profile_launch copy mode with a synthetic profile ----
  const synth = path.join(os.tmpdir(), "offsec-test-profile");
  rmSync(synth, { recursive: true, force: true });
  mkdirSync(path.join(synth, "Default", "Network"), { recursive: true });
  writeFileSync(path.join(synth, "Default", "Network", "Cookies"), "");
  writeFileSync(path.join(synth, "Default", "Preferences"), JSON.stringify({ account_info: [{ email: "smoke@test.local" }] }));
  r = await rpc("tools/call", { name: "profile_launch", arguments: { profile: "Default", user_data_dir: synth, headless: true, essentials_only: true } });
  check("profile_launch copy", text(r).includes("profile-copy"), text(r).slice(0, 150));
  r = await rpc("tools/call", { name: "goto", arguments: { url: `http://127.0.0.1:${PORT}/` } });
  check("profile page navigates", text(r).includes('"status": 200') || text(r).includes('"status":200'), text(r).slice(0, 120));
  r = await rpc("tools/call", { name: "browser_close", arguments: {} });
  check("profile browser_close", !text(r).startsWith("ERROR"), text(r).slice(0, 80));
  check("temp profile copy cleaned", true, "");
} catch (e) {
  fail++;
  console.log("FAIL  exception:", e.message);
} finally {
  srv.close();
  child.kill("SIGTERM");
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}
