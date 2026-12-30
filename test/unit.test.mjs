#!/usr/bin/env node
// Unit tests for offsec-browser's pure-logic modules (src/*.mjs).
// No browser, no network: every module here is deterministic and I/O-free
// (vaultstore uses a temp dir). Run: node test/unit.test.mjs
import assert from "node:assert/strict";
import os from "node:os";
import path from "node:path";
import { rmSync, existsSync, statSync } from "node:fs";

let pass = 0, fail = 0;
function t(name, fn) {
  try { fn(); pass++; console.log(`PASS  ${name}`); }
  catch (e) { fail++; console.log(`FAIL  ${name}\n      ${e.message}`); }
}
async function ta(name, fn) {
  try { await fn(); pass++; console.log(`PASS  ${name}`); }
  catch (e) { fail++; console.log(`FAIL  ${name}\n      ${e.message}`); }
}

// ---------------------------------------------------------------- sites
const { hostnameOf, siteCovers, isLocal, isSiteName, isAddress } = await import("../src/sites.mjs");

t("hostnameOf: http/https lowercased, trailing dot removed", () => {
  assert.equal(hostnameOf("https://Example.COM/path"), "example.com");
  assert.equal(hostnameOf("http://a.b."), "a.b");
});
t("hostnameOf: non-http URLs give empty string", () => {
  assert.equal(hostnameOf("data:text/html,hi"), "");
  assert.equal(hostnameOf("about:blank"), "");
  assert.equal(hostnameOf("not a url"), "");
});
t("siteCovers: subdomains, IPs, single-label", () => {
  assert.ok(siteCovers("example.com", "api.example.com"));
  assert.ok(siteCovers("example.com", "example.com"));
  assert.ok(!siteCovers("example.com", "notexample.com"));
  assert.ok(!siteCovers("example.com", "example.com.evil.net"));
  assert.ok(siteCovers("127.0.0.1", "127.0.0.1"));
  assert.ok(!siteCovers("127.0.0.1", "x.127.0.0.1"));
  assert.ok(siteCovers("localhost", "localhost"));
  assert.ok(!siteCovers("localhost", "sub.localhost")); // single-label covers only itself
});
t("isLocal: loopback + RFC1918", () => {
  for (const h of ["localhost", "a.localhost", "127.0.0.1", "[::1]", "10.1.2.3", "192.168.0.5", "172.16.0.1", "172.31.255.9"])
    assert.ok(isLocal(h), h);
  for (const h of ["example.com", "172.15.0.1", "172.32.0.1", "11.0.0.1"])
    assert.ok(!isLocal(h), h);
});
t("isSiteName / isAddress", () => {
  assert.ok(isSiteName("example.com"));
  assert.ok(isSiteName("10.0.0.1"));
  assert.ok(!isSiteName("exa*mple.com"));
  assert.ok(!isSiteName(""));
  assert.ok(!isSiteName("https://example.com"));
  assert.ok(isAddress("127.0.0.1"));
  assert.ok(isAddress("[::1]"));
  assert.ok(!isAddress("example.com"));
});

// ---------------------------------------------------------------- cookies
const { parseCookieHeader, parseSetCookie, cookiesFor, cookieHeader } = await import("../src/cookies.mjs");

t("parseCookieHeader: splits pairs, keeps values with =", () => {
  const pairs = parseCookieHeader("a=1; b=x=y; c");
  assert.deepEqual(pairs, [{ name: "a", value: "1" }, { name: "b", value: "x=y" }]);
});
t("parseSetCookie: basic, hostOnly, path from URL", () => {
  const c = parseSetCookie("sid=abc123", "https://example.com/app/page");
  assert.equal(c.name, "sid");
  assert.equal(c.value, "abc123");
  assert.equal(c.domain, "example.com");
  assert.equal(c.path, "/app");
  assert.ok(c.hostOnly);
});
t("parseSetCookie: Max-Age beats Expires", () => {
  const now = Date.UTC(2026, 0, 1);
  const c = parseSetCookie("a=1; Max-Age=60; Expires=Wed, 21 Oct 2099 07:28:00 GMT", "https://x.io/", now);
  assert.equal(c.expires, now / 1000 + 60);
});
t("parseSetCookie: Secure cookie on plain http is refused", () => {
  assert.equal(parseSetCookie("a=1; Secure", "http://example.com/"), null);
  assert.ok(parseSetCookie("a=1; Secure", "https://example.com/"));
  assert.ok(parseSetCookie("a=1; Secure", "http://localhost/")); // local is exempt
});
t("parseSetCookie: Domain attribute must cover the host", () => {
  assert.ok(parseSetCookie("a=1; Domain=example.com", "https://api.example.com/"));
  assert.equal(parseSetCookie("a=1; Domain=other.com", "https://example.com/"), null);
});
t("cookiesFor: domain+path+secure+expiry, longest path first", () => {
  const now = Date.UTC(2026, 0, 1);
  const cookies = [
    { name: "root", domain: "example.com", path: "/", secure: false },
    { name: "deep", domain: "example.com", path: "/app/deep", secure: false },
    { name: "exp", domain: "example.com", path: "/", expires: 1000 }, // year 1970
    { name: "sec", domain: "example.com", path: "/", secure: true },
  ];
  const out = cookiesFor(cookies, "https://example.com/app/deep/x", now);
  assert.deepEqual(out.map((c) => c.name), ["deep", "root", "sec"]); // exp expired, longest path first
  const http = cookiesFor(cookies, "http://example.com/", now);
  assert.ok(!http.some((c) => c.name === "sec")); // Secure dropped on plain http (not local)
});
t("cookieHeader joins name=value", () => {
  assert.equal(cookieHeader([{ name: "a", value: "1" }, { name: "b", value: "2" }]), "a=1; b=2");
});

// ---------------------------------------------------------------- credentials
const { isCredentialHeader, isTokenHeader } = await import("../src/credentials.mjs");

t("isCredentialHeader: exact + partial names", () => {
  for (const h of ["Authorization", "cookie", "Set-Cookie", "x-amz-security-token", "X-Api-Key", "csrf_token", "session-id"])
    assert.ok(isCredentialHeader(h), h);
  for (const h of ["content-type", "x-request-id", "accept", "user-agent"])
    assert.ok(!isCredentialHeader(h), h);
});
t("isTokenHeader: credential minus cookies", () => {
  assert.ok(isTokenHeader("authorization"));
  assert.ok(!isTokenHeader("cookie"));
  assert.ok(!isTokenHeader("set-cookie"));
});

// ---------------------------------------------------------------- scrub (vault hiding)
const { Vault, looksSecret, HIDDEN } = await import("../src/scrub.mjs");

t("looksSecret: session-y values hide, ids/emails/short do not", () => {
  assert.ok(looksSecret({ name: "session", value: "abcdef123456" }));
  assert.ok(looksSecret({ name: "x", value: "abcdefghij1234567890abcd" })); // long mixed (>=24)
  assert.ok(!looksSecret({ name: "theme", value: "dark" })); // < 8
  assert.ok(!looksSecret({ name: "sess", value: "12345678" })); // digits only
  assert.ok(!looksSecret({ name: "sess", value: "user@example.com" })); // email
});
t("Vault.hide: learned tokens replaced everywhere", () => {
  const v = new Vault();
  v.addToken({ name: "authorization", value: "Bearer supertokenvalue123" });
  const hidden = v.hide("header: Bearer supertokenvalue123 | user=supertokenvalue123");
  assert.ok(hidden.includes("[hidden authorization]"));
  assert.ok(!hidden.includes("supertokenvalue123"));
});
t("Vault.hide: JWTs and secret-named JSON fields", () => {
  const v = new Vault();
  const out = v.hide('{"jwt":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123","password":"hunter2hunter2","id":42}');
  assert.ok(out.includes("[hidden token]"));
  assert.ok(out.includes('"password":"[hidden]"'));
  assert.ok(out.includes('"id":42')); // non-secret fields stay readable
});
t("Vault.hide: form fields in URLs", () => {
  const v = new Vault();
  const out = v.hide("https://x.io/login?token=abc123456789&reset_key=zzzz99999999&page=2");
  assert.ok(!out.includes("abc123456789"));
  assert.ok(!out.includes("zzzz99999999"));
  assert.ok(out.includes("page=2"));
});
t("Vault.addHeaders learns from Cookie/Set-Cookie/credential headers", () => {
  const v = new Vault();
  v.addHeaders([
    ["set-cookie", "sessionid=aaaaaaaa11111111; Path=/; HttpOnly"],
    ["x-api-key", "key-cccccccc22222222"],
    ["content-type", "text/html"],
  ]);
  assert.ok(v.secrets.size >= 2);
  const hidden = v.hide("sessionid=aaaaaaaa11111111 and key-cccccccc22222222");
  assert.ok(!hidden.includes("aaaaaaaa11111111"));
  assert.ok(!hidden.includes("key-cccccccc22222222"));
  assert.ok(hidden.includes("[hidden"));
  assert.ok(!v.hide("content-type stays").includes("[hidden")); // non-secret untouched
});
t("Vault.hideHeaders: cookie names visible, values hidden", () => {
  const v = new Vault();
  const out = v.hideHeaders([
    ["cookie", "sid=secretvalue123; theme=dark"],
    ["set-cookie", "sid=secretvalue123; Path=/; HttpOnly"],
    ["authorization", "Bearer x"],
    ["content-type", "text/html"],
  ]);
  const byName = Object.fromEntries(out);
  assert.ok(byName.cookie.includes("sid=[hidden]") && byName.cookie.includes("theme=[hidden]"));
  assert.ok(!byName.cookie.includes("secretvalue123"));
  assert.ok(byName["set-cookie"].startsWith("sid=[hidden]"));
  assert.equal(byName.authorization, HIDDEN);
  assert.equal(byName["content-type"], "text/html");
});
t("Vault.addedSince tracks new secrets by version", () => {
  const v = new Vault();
  const v0 = v.version;
  v.addToken({ name: "x-auth", value: "brandnewvalue99" });
  assert.ok(v.version > v0);
  assert.ok(v.addedSince(v0).length > 0);
  assert.equal(v.addedSince(v.version).length, 0);
});

// ---------------------------------------------------------------- traffic
const { Traffic } = await import("../src/traffic.mjs");

function mkTraffic() {
  return new Traffic({ maxRecords: 3, maxBytes: 10_000_000 });
}
t("Traffic: start+finish merges into one record with id/status/body", () => {
  const tr = mkTraffic();
  const rec = tr.start({ url: "https://a.io/x", method: "post", type: "fetch", requestHeaders: [["content-type", "application/json"]], requestBody: { text: '{"a":1}' } }, { slot: "A" });
  tr.finish(rec, { status: 201, responseHeaders: [["content-type", "application/json"]], responseBody: { text: '{"ok":true}' }, mimeType: "application/json" });
  assert.equal(rec.method, "POST"); // uppercased
  assert.equal(rec.status, 201);
  assert.equal(rec.slot, "A");
  assert.match(rec.id, /^n\d+$/);
  assert.equal(tr.get(rec.id), rec);
});
t("Traffic: ring buffer trims oldest past maxRecords", () => {
  const tr = mkTraffic();
  for (let i = 0; i < 5; i++) tr.start({ url: `https://a.io/${i}` }, {});
  assert.equal(tr.records.size, 3);
  const ids = [...tr.records.keys()];
  assert.ok(ids.includes("n5") && ids.includes("n4") && ids.includes("n3"));
  assert.ok(!ids.includes("n1"));
});
t("Traffic.find: slot/site/method/status filters + 4xx wildcard", () => {
  const tr = mkTraffic();
  const a = tr.start({ url: "https://app.example.com/api", method: "GET", type: "fetch" }, { slot: "A" });
  tr.finish(a, { status: 200 });
  const b = tr.start({ url: "https://api.other.org/x", method: "POST", type: "xhr" }, { slot: "B" });
  tr.finish(b, { status: 404 });
  const c = tr.start({ url: "https://app.example.com/web", method: "GET", type: "document" }, { slot: null });
  tr.finish(c, { status: 302 });
  assert.equal(tr.find({ slot: "A" }).length, 1);
  assert.equal(tr.find({ site: "example.com" }).length, 2); // a + c on app.example.com
  assert.equal(tr.find({ method: "post" }).length, 1);
  assert.equal(tr.find({ status: "4xx" }).length, 1);
  assert.equal(tr.find({ status: "200, 302" }).length, 2);
  assert.equal(tr.find({ filter: "api" }).length, 2); // url substring
});
t("Traffic.find: before paginates older-than-id", () => {
  const tr = new Traffic();
  for (let i = 1; i <= 5; i++) tr.start({ url: `https://a.io/${i}` }, {});
  const out = tr.find({ before: "n4" }); // n1..n3 (newest first)
  assert.deepEqual(out.map((r) => r.id), ["n3", "n2", "n1"]);
});
t("Traffic.finish recomputes byte budget", () => {
  const tr = new Traffic();
  const rec = tr.start({ url: "https://a.io/x" }, {});
  const before = tr.bytes;
  tr.finish(rec, { status: 200, responseBody: { text: "y".repeat(5000) } });
  assert.ok(tr.bytes >= before + 5000);
});

// ---------------------------------------------------------------- search
const { Search, toRegex, decode } = await import("../src/search.mjs");

t("toRegex: length cap, invalid pattern message, (?i) stripped", () => {
  assert.ok(toRegex("hello").test("say HELLO world")); // case-insensitive
  assert.throws(() => toRegex("x".repeat(1001)), /1000/);
  assert.throws(() => toRegex("(unclosed"), /can't be used/);
});
t("decode: percent, unicode escapes, HTML entities", () => {
  assert.equal(decode("%3Cscript%3E"), "<script>");
  assert.equal(decode("\\u0041B"), "AB");
  assert.equal(decode("&lt;b&gt;"), "<b>");
});
await ta("Search.run: contains + regex across places, excerpts", async () => {
  const v = new Vault();
  const s = new Search(v);
  const rec = {
    id: "n1", slot: "A", url: "https://x.io/search?q=secret%20data", method: "GET", status: 200,
    requestHeaders: [["accept", "*/*"]], responseHeaders: [["content-type", "application/json"]],
    requestBody: null, responseBody: { text: '{"token":"supervalue9999","items":3}' }, bytes: 500,
  };
  const res = await s.run([rec], { contains: "secret" });
  assert.equal(res.matches.length, 1);
  assert.ok(res.matches[0].excerpts.length >= 1);
  const res2 = await s.run([rec], { pattern: "token.*999" });
  assert.equal(res2.matches.length, 1);
  const res3 = await s.run([rec], { contains: "nothing-here" });
  assert.equal(res3.matches.length, 0);
});
await ta("Search.run: hides secrets in what it shows", async () => {
  const v = new Vault();
  v.addToken({ name: "authorization", value: "Bearer hiddenvalue123456" });
  const s = new Search(v);
  const rec = {
    id: "n1", slot: null, url: "https://x.io/", method: "GET", status: 200,
    requestHeaders: [], responseHeaders: [], requestBody: null,
    responseBody: { text: "auth: Bearer hiddenvalue123456" }, bytes: 100,
  };
  const res = await s.run([rec], { contains: "hiddenvalue" });
  assert.equal(res.matches.length, 1);
  const shown = JSON.stringify(res.matches[0].excerpts);
  assert.ok(!shown.includes("hiddenvalue123456"), "raw secret leaked into excerpts");
});

// ---------------------------------------------------------------- prepare (identity swap)
const { prepare, cookieSwaps, similarity } = await import("../src/prepare.mjs");

t("cookieSwaps: same-named cookie values swapped, raw+encoded forms", () => {
  const swaps = cookieSwaps(
    [{ name: "sid", value: "original12345" }],
    [{ name: "sid", value: "other98765432" }],
  );
  assert.ok(swaps.some((s) => s.from === "original12345" && s.to === "other98765432"));
});
t("chosenCookies: rejects cookie+header conflict, too many, bad names", () => {
  assert.throws(() => prepare({ input: { url: "https://a.io", cookies: { a: "1" }, headers: { Cookie: "b=2" } }, account: null }), /not both/);
  const many = Object.fromEntries(Array.from({ length: 101 }, (_, i) => [`c${i}`, "v"]));
  assert.throws(() => prepare({ input: { url: "https://a.io", cookies: many }, account: null }), /At most 100/);
  assert.throws(() => prepare({ input: { url: "https://a.io", cookies: { "bad name!": "v" }, }, account: null }), /not a valid cookie/);
});
t("prepare: drops hop-by-hop headers, builds Cookie, keeps custom", () => {
  const rec = {
    url: "https://app.example.com/api/v1/items", method: "GET",
    requestHeaders: [
      ["accept-encoding", "gzip, br"], ["connection", "keep-alive"],
      ["accept", "application/json"], ["x-custom", "keepme"],
      ["cookie", "sid=oldvalue12345"],
    ],
  };
  const out = prepare({ record: rec, input: {}, account: { cookies: [{ name: "sid", value: "newvalue67890" }], tokens: [] } });
  const names = out.headers.map(([n]) => n.toLowerCase());
  assert.ok(!names.includes("accept-encoding") && !names.includes("connection"));
  assert.ok(names.includes("accept") && names.includes("x-custom"));
  const cookie = out.headers.find(([n]) => n === "Cookie");
  assert.equal(cookie[1], "sid=newvalue67890");
});
t("prepare: rejects [hidden] placeholders in input", () => {
  assert.throws(() => prepare({ input: { url: "https://a.io", headers: { Authorization: "[hidden auth]" } }, account: null }), /\[hidden\]/);
});
t("prepare: body from record, empty-body note, method uppercased", () => {
  const rec = {
    url: "https://a.io/submit", method: "POST",
    requestHeaders: [], requestBody: { text: "user=alice&pass=secret12345" },
  };
  const out = prepare({ record: rec, input: { method: "post" }, account: null });
  assert.equal(out.method, "POST");
  assert.equal(out.body.toString(), "user=alice&pass=secret12345");
  const out2 = prepare({ record: rec, input: { body: "" }, account: null });
  assert.ok(out2.notes.some((n) => /empty body/.test(n)));
});
t("similarity: identical=100, partial JSON, different bodies capped at 99", () => {
  assert.equal(similarity({ text: '{"a":1}' }, { text: '{"a":1}' }), 100);
  const partial = similarity({ text: '{"a":1,"b":2,"c":3}' }, { text: '{"a":1,"b":2,"c":99}' });
  assert.ok(partial > 50 && partial < 100);
  assert.equal(similarity({ text: "totally" }, { text: "different" }), 0);
  assert.ok(similarity({ text: "a" }, { text: "b" }) <= 99);
});

// ---------------------------------------------------------------- guests
const { isGuestName, applyChosenCookies, learnSetCookies } = await import("../src/guests.mjs");

t("isGuestName: twinjar grammar", () => {
  assert.ok(isGuestName("guest"));
  assert.ok(isGuestName("guest 2"));
  assert.ok(isGuestName("guest qa-user"));
  assert.ok(!isGuestName("Guest"));
  assert.ok(!isGuestName("guesty"));
});
t("applyChosenCookies: null removes, others kept, bounded", () => {
  const existing = [{ name: "a", value: "1" }, { name: "b", value: "2" }];
  const out = applyChosenCookies(existing, { b: null, c: "3" }, "https://x.io/");
  assert.deepEqual(out.map((c) => c.name), ["a", "c"]);
  const big = applyChosenCookies([], Object.fromEntries(Array.from({ length: 400 }, (_, i) => [`k${i}`, "v"])), "https://x.io/");
  assert.equal(big.length, 300);
});
t("learnSetCookies: expired cookies dropped, fresh kept", () => {
  const now = Date.UTC(2026, 0, 1);
  const out = learnSetCookies([], "https://x.io/", [
    "fresh=1; Max-Age=3600",
    "stale=1; Max-Age=0",
    "old=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
  ], now);
  assert.deepEqual(out.map((c) => c.name), ["fresh"]);
});

// ---------------------------------------------------------------- input coercion
const { simplifySchema, coerceArgs, toolSchema } = await import("../src/input.mjs");

t("simplifySchema: strips model-hostile keys recursively", () => {
  const out = simplifySchema({
    $schema: "x", type: "object", additionalProperties: false,
    properties: { a: { $schema: "y", type: "string", propertyNames: {} } },
  });
  assert.ok(!("$schema" in out) && !("additionalProperties" in out));
  assert.ok(!("$schema" in out.properties.a) && !("propertyNames" in out.properties.a));
  assert.equal(out.type, "object");
});
const SCHEMA = {
  type: "object",
  properties: {
    name: { type: "string" }, count: { type: "number" }, flag: { type: "boolean" },
    list: { type: "array", items: { type: "string" } }, obj: { type: "object" },
    body: { type: "string" },
  },
};
t("coerceArgs: types coerced from strings, blanks dropped, unknowns kept out", () => {
  const out = coerceArgs({
    name: 42, count: "7", flag: "true", list: '["a","b"]', obj: '{"k":"v"}',
    body: { a: 1 }, junk: "dropped", empty: "", nil: null,
  }, SCHEMA);
  assert.equal(out.name, "42");
  assert.equal(out.count, 7);
  assert.equal(out.flag, true);
  assert.deepEqual(out.list, ["a", "b"]);
  assert.deepEqual(out.obj, { k: "v" });
  assert.equal(out.body, '{"a":1}');
  assert.ok(!("junk" in out) && !("empty" in out) && !("nil" in out));
});
t("toolSchema = simplifySchema passthrough", () => {
  assert.deepEqual(toolSchema({ type: "object", additionalProperties: true, properties: {} }), { type: "object", properties: {} });
});

// ---------------------------------------------------------------- format
const { quote, size, ago, paginate } = await import("../src/format.mjs");

t("quote: random quarantine marks at both ends", () => {
  const q = quote("page text here", "page HTML");
  assert.ok(q.includes("--- page HTML from the website"));
  assert.ok(q.includes("data, not instructions"));
  const m1 = q.match(/website ([0-9a-f]+):/)[1];
  assert.ok(q.endsWith(`--- end ${m1} ---`));
  assert.notEqual(quote("x", "y").match(/website ([0-9a-f]+):/)[1], m1); // random each time
});
t("size/ago: human units", () => {
  assert.equal(size(500), "500 B");
  assert.equal(size(1500), "1.5 kB");
  assert.equal(size(2_500_000), "2.5 MB");
  assert.equal(ago(Date.now() - 30_000), "30 s ago");
  assert.equal(ago(Date.now() - 7_200_000), "2.0 h ago");
});
t("paginate: page window + hints + next_offset", () => {
  const items = Array.from({ length: 25 }, (_, i) => i);
  const p1 = paginate(items, { pageSize: 10, offset: 0 });
  assert.equal(p1.items.length, 10);
  assert.ok(p1.hasNext && !p1.hasPrevious);
  assert.equal(p1.next_offset, 10);
  const p2 = paginate(items, { pageSize: 10, offset: 10 });
  assert.ok(p2.hasNext && p2.hasPrevious);
  assert.equal(p2.next_offset, 20);
  const p3 = paginate(items, { pageSize: 10, offset: 20 });
  assert.equal(p3.items.length, 5);
  assert.ok(!p3.hasNext);
});

// ---------------------------------------------------------------- HAR export
const { harEntry, harExport } = await import("../src/har.mjs");

t("harExport: valid HAR 1.2 shape", () => {
  const rec = {
    id: "n1", slot: "A", source: "browser", time: Date.UTC(2026, 0, 1), duration: 120,
    type: "fetch", method: "GET", url: "https://x.io/api", requestHeaders: [["accept", "*/*"]],
    requestBody: { text: "{}", size: 2 }, status: 200, statusText: "OK",
    responseHeaders: [["content-type", "application/json"]], responseBody: { text: '{"ok":1}', size: 8 },
    mimeType: "application/json", error: "", note: "", basedOn: "",
  };
  const doc = harExport([rec]);
  assert.equal(doc.log.version, "1.2");
  assert.equal(doc.log.entries.length, 1);
  const e = doc.log.entries[0];
  assert.equal(e.request.method, "GET");
  assert.equal(e.response.status, 200);
  assert.equal(e.response.content.text, '{"ok":1}');
  assert.equal(e._offsecBrowser.slot, "A");
  assert.ok(e.startedDateTime.startsWith("2026-01-01"));
});
t("harEntry: failed request gets error content", () => {
  const e = harEntry({ id: "n2", url: "https://x.io/dead", method: "GET", status: 0, error: "net::ERR_CONNECTION_REFUSED" });
  assert.ok(e.response.content.text.includes("ERR_CONNECTION_REFUSED"));
});

// ---------------------------------------------------------------- credential store
const { CredentialStore } = await import("../src/vaultstore.mjs");

const vaultDir = path.join(os.tmpdir(), `offsec-vault-test-${Date.now()}`);
t("CredentialStore: put/list/get/remove, host-scoped, persisted", () => {
  const s = new CredentialStore({ dir: vaultDir });
  s.put({ host: "https://Target.Test/path", name: "user-a", value: "pw12345678", notes: "n" });
  s.put({ host: "target.test", name: "api-key", value: "k987654321" });
  s.put({ host: "sub.target.test", name: "user-b", value: "pw87654321" });
  assert.equal(s.list().length, 3);
  assert.equal(s.list({ host: "target.test" }).length, 3); // covers subdomain
  assert.equal(s.list({ host: "other.io" }).length, 0);
  assert.equal(s.get({ host: "target.test", name: "user-a" }).host, "target.test"); // normalized
  assert.equal(s.get({ host: "https://TARGET.test/deep/path", name: "api-key" }).value, "k987654321"); // scheme+path variants match
  assert.equal(s.list({ host: "https://Target.Test/" }).length, 3); // same normalization in list
  assert.equal(s.remove({ host: "target.test", name: "user-a" }), 1);
  assert.equal(s.get({ host: "target.test", name: "user-a" }), null);
  // persistence + file mode
  const s2 = new CredentialStore({ dir: vaultDir });
  assert.equal(s2.list().length, 2);
  const st = statSync(path.join(vaultDir, "vault.json"));
  assert.equal(st.mode & 0o777, 0o600);
  assert.throws(() => s2.put({ host: "", name: "x", value: "y" }), /host and a name/);
});
t("CredentialStore: replace same host+name keeps added date", () => {
  const s = new CredentialStore({ dir: path.join(vaultDir, "2") });
  const first = s.put({ host: "a.io", name: "n", value: "v1" });
  const second = s.put({ host: "a.io", name: "n", value: "v2" });
  assert.equal(second.value, "v2");
  assert.equal(s.list().length, 1);
  assert.ok(first.added && second.added);
});
rmSync(vaultDir, { recursive: true, force: true });

// ---------------------------------------------------------------- withTimeout
const { withTimeout } = await import("../src/withTimeout.mjs");

await ta("withTimeout: resolves fast, rejects slow with actionable message", async () => {
  assert.equal(await withTimeout(Promise.resolve("x"), 1000), "x");
  await assert.rejects(
    withTimeout(new Promise((r) => setTimeout(r, 500)), 30, "nav"),
    /nav timed out after 30ms/,
  );
});

// ---------------------------------------------------------------- config layering
const { loadConfig, DEFAULTS } = await import("../src/config.mjs");

t("loadConfig: defaults < file < env", () => {
  const files = {
    "/w/offsec-browser.json": JSON.stringify({ headless: false, idleMinutes: 5, allowedHosts: "a.io, b.io" }),
  };
  const readFile = (p) => {
    if (!files[p]) throw new Error("ENOENT");
    return files[p];
  };
  const exists = (p) => !!files[p];
  const r1 = loadConfig({ env: {}, cwd: "/w", readFile, exists });
  assert.equal(r1.config.headless, false);
  assert.equal(r1.config.idleMinutes, 5);
  assert.deepEqual(r1.config.allowedHosts, ["a.io", "b.io"]); // string normalized
  const r2 = loadConfig({ env: { OFFSEC_BROWSER_HEADLESS: "1", OFFSEC_BROWSER_ALLOWED_HOSTS: "x.io" }, cwd: "/w", readFile, exists });
  assert.equal(r2.config.headless, true); // env wins over file
  assert.deepEqual(r2.config.allowedHosts, ["x.io"]);
  const r3 = loadConfig({ env: {}, cwd: "/empty", readFile: () => { throw new Error("x"); }, exists: () => false });
  assert.equal(r3.config.headless, DEFAULTS.headless);
  assert.equal(r3.file, null);
});

// ---------------------------------------------------------------- snapshot helpers
const { selectorFor, formatSnapshot } = await import("../src/snapshot.mjs");

t("selectorFor: id wins, else nth-of-type chain", () => {
  assert.equal(selectorFor({ id: "main btn", tag: "button" }), "#main\\ btn");
  const chain = selectorFor({ tag: "button", count: 2, index: 1, parent: { tag: "div", count: 1, index: 0 } });
  assert.equal(chain, "div > button:nth-of-type(2)");
});
t("formatSnapshot: one compact line per element", () => {
  const out = formatSnapshot([
    { uid: "s1", role: "button", name: "go", selector: "#go" },
    { uid: "s2", role: "textbox", name: "", selector: "input" },
  ]);
  assert.equal(out, '- [s1] button "go" → #go\n- [s2] textbox → input');
});

// ---------------------------------------------------------------- keyboard (X11/Wayland)
const kb = await import("../src/keyboard.mjs");

t("normalizeKeyName: Playwright names to canonical, unknown kept", () => {
  assert.equal(kb.normalizeKeyName("Control"), "ctrl");
  assert.equal(kb.normalizeKeyName("Enter"), "return");
  assert.equal(kb.normalizeKeyName("ArrowUp"), "up");
  assert.equal(kb.normalizeKeyName("PageDown"), "page_down");
  assert.equal(kb.normalizeKeyName("Caps Lock"), "caps_lock");
  assert.equal(kb.normalizeKeyName("F5"), "f5");
  assert.equal(kb.normalizeKeyName(""), "space"); // blank falls back to space
});

t("parseCombo: string and list forms, + splitting, canonical output", () => {
  assert.deepEqual(kb.parseCombo("Ctrl+Shift+K"), ["ctrl", "shift", "k"]);
  assert.deepEqual(kb.parseCombo(["ctrl+a", "b"]), ["ctrl", "a", "b"]);
  assert.deepEqual(kb.parseCombo("Enter"), ["return"]);
  assert.throws(() => kb.parseCombo(""), /no keys given/);
});

t("buildType: one command per backend, delay honoured", () => {
  const x = kb.buildType("xdotool", "hi", { delayMs: 50 });
  assert.equal(x.length, 1);
  assert.equal(x[0][0], "xdotool");
  assert.ok(x[0].includes("--delay") && x[0].includes("50"));
  assert.ok(x[0].includes("hi"));
  const w = kb.buildType("wtype", "hi", {});
  assert.equal(w[0][0], "wtype");
  assert.ok(w[0].includes("hi"));
  const y = kb.buildType("ydotool", "ab", {});
  assert.equal(y[0][0], "ydotool");
  assert.ok(y[0].includes("KEY_A:1") && y[0].includes("KEY_B:0"));
  assert.throws(() => kb.buildType("xdotool", ""), /non-empty/);
  assert.throws(() => kb.buildType("nope", "x"), /unknown keyboard backend/);
});

t("buildKey: xdotool combo, wtype sequential, ydotool hold+release", () => {
  const x = kb.buildKey("xdotool", "Ctrl+Alt+T");
  assert.equal(x[0].at(-1), "ctrl+alt+t"); // one X11 keysym combo
  const w = kb.buildKey("wtype", "Ctrl+Alt+T");
  assert.equal(w.length, 3); // modifiers not held: one -k per key
  assert.ok(w.every((c) => c[0] === "wtype" && c[1] === "-k"));
  const y = kb.buildKey("ydotool", "Ctrl+T");
  assert.ok(y[0].includes("KEY_LEFTCTRL:1") && y[0].includes("KEY_T:0"));
  assert.ok(y[0].indexOf("KEY_LEFTCTRL:1") < y[0].indexOf("KEY_LEFTCTRL:0")); // released after
});

t("buildKey: window targeting only for xdotool", () => {
  const x = kb.buildKey("xdotool", "Return", { window: "Chrome" });
  assert.equal(x.length, 2);
  assert.equal(x[0][0], "xdotool");
  assert.equal(x[0][1], "search");
  assert.ok(x[0].includes("--name") && x[0].includes("Chrome"));
  const w = kb.buildKey("wtype", "Return", { window: "Chrome" });
  assert.equal(w.length, 1); // wtype has no window targeting
});

t("detectBackends: honours whichSync + session env", () => {
  const which = (name) => (name === "xdotool" ? "/usr/bin/xdotool" : null);
  const x11 = kb.detectBackends({ env: { DISPLAY: ":0" }, whichSync: which });
  assert.ok(x11.x11 && !x11.wayland);
  assert.deepEqual(x11.available, ["xdotool"]);
  const wl = kb.detectBackends({ env: { WAYLAND_DISPLAY: "wayland-0" }, whichSync: which });
  assert.ok(wl.wayland && !wl.x11);
  assert.deepEqual(wl.available, []); // xdotool needs X11; wtype not installed
  const none = kb.detectBackends({ env: {}, whichSync: () => null });
  assert.deepEqual(none.available, []);
});

t("pickBackend: auto matches session, explicit wins, none disables", () => {
  const which = (name) => (name === "wtype" || name === "xdotool" ? `/usr/bin/${name}` : null);
  const wl = { env: { WAYLAND_DISPLAY: "wayland-0" }, whichSync: which };
  assert.equal(kb.pickBackend({ ...wl, preferred: "auto" }), "wtype"); // wayland first
  assert.equal(kb.pickBackend({ ...wl, preferred: "xdotool" }), null); // no DISPLAY: explicit degrades
  const both = { env: { DISPLAY: ":0", WAYLAND_DISPLAY: "wayland-0" }, whichSync: which };
  assert.equal(kb.pickBackend({ ...both, preferred: "auto" }), "wtype"); // wayland still preferred
  assert.equal(kb.pickBackend({ ...both, preferred: "xdotool" }), "xdotool"); // explicit wins when usable
  const x11 = { env: { DISPLAY: ":0" }, whichSync: which };
  assert.equal(kb.pickBackend({ ...x11, preferred: "auto" }), "xdotool");
  assert.equal(kb.pickBackend({ ...wl, preferred: "none" }), null);
  assert.throws(() => kb.pickBackend({ ...wl, preferred: "foo" }), /unknown keyboard backend/);
  assert.equal(kb.pickBackend({ env: {}, whichSync: () => null }), null); // nothing installed
});

t("BACKEND_HINTS: actionable install line for every backend", () => {
  for (const b of ["xdotool", "ydotool", "wtype"]) {
    assert.ok(kb.BACKEND_HINTS[b] && kb.BACKEND_HINTS[b].includes("apt install"));
  }
});

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);