#!/usr/bin/env node
// Verifies profile_launch(mode=copy) never modifies the source profile:
// hashes key files before/after and asserts they are byte-identical.
// Auto-detects the first available Chrome profile; skips if none found.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, existsSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const SERVER = fileURLToPath(new URL("../server.mjs", import.meta.url));

let seq = 0; const pending = new Map();
const child = spawn(process.execPath, [SERVER], { stdio: ["pipe", "pipe", "inherit"] });
let buf = "";
child.stdout.on("data", (d) => {
  buf += d.toString(); let i;
  while ((i = buf.indexOf("\n")) >= 0) {
    const l = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
    if (!l) continue;
    let m; try { m = JSON.parse(l); } catch { continue; }
    if (m.id !== undefined && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
  }
});
const rpc = (method, params) => new Promise((res, rej) => {
  const id = ++seq; pending.set(id, res);
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  setTimeout(() => { if (pending.has(id)) { pending.delete(id); rej(new Error("timeout " + method)); } }, 90000);
});
const text = (r) => (r?.result?.content?.[0]?.text ?? "");

await rpc("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "t", version: "0" } });
child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");

let profiles = [];
try { profiles = JSON.parse(text(await rpc("tools/call", { name: "profiles_list", arguments: {} }))); } catch {}
if (!profiles.length) { console.log("SKIP: no Chrome profile found on this machine"); child.kill(); process.exit(0); }

const { root, profile } = profiles[0];
console.log(`testing profile: ${profile} @ ${root}`);

const WATCH = ["Local State", "Default/Cookies", "Default/Network/Cookies", "Default/Preferences", "Default/Web Data"];
const hashes = () => {
  const out = {};
  for (const f of WATCH) {
    const p = path.join(root, f);
    if (!existsSync(p)) { out[f] = "MISSING"; continue; }
    try { const b = readFileSync(p); out[f] = createHash("sha256").update(b).digest("hex").slice(0, 16) + ` ${b.length}B`; }
    catch (e) { out[f] = "READ-ERR"; }
  }
  return out;
};
const before = hashes();

let r = await rpc("tools/call", { name: "profile_launch", arguments: { profile, user_data_dir: root, essentials_only: true, headless: true } });
console.log("profile_launch:", text(r).slice(0, 120));
await rpc("tools/call", { name: "goto", arguments: { url: "about:blank" } });
await rpc("tools/call", { name: "browser_close", arguments: {} });

const after = hashes();
let same = true;
for (const f of WATCH) {
  const ident = before[f] === after[f];
  if (!ident) same = false;
  console.log(`${ident ? "UNCHANGED" : "CHANGED!!"}  ${f}  ${before[f]}`);
}
console.log(same ? "\nPASS: source profile byte-identical — nothing broken." : "\nFAIL: source profile changed!");
child.kill("SIGTERM");
process.exit(same ? 0 : 1);
