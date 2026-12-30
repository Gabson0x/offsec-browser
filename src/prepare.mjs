/**
 * Request preparation for identity-swap replay: a recorded (or new) request
 * with another identity's sign-in in place of the original's. Ported from
 * twinjar's src/hub/sender.js (prepare/cookieSwaps/chosenCookies) and
 * src/hub/compare.js (similarity). Pure — no I/O — so it is unit-testable.
 */
import { hostnameOf, isLocal } from "./sites.mjs";
import { cookieHeader, parseCookieHeader } from "./cookies.mjs";
import { isCredentialHeader, isTokenHeader } from "./credentials.mjs";
import { HIDDEN_PATTERN } from "./scrub.mjs";

// Set by the connection itself, or they would change what the server answers
// ("304, use your cached copy") instead of showing it.
export const DROPPED = new Set([
  "accept-encoding",
  "connection",
  "content-length",
  "expect",
  "host",
  "if-match",
  "if-modified-since",
  "if-none-match",
  "if-range",
  "if-unmodified-since",
  "keep-alive",
  "proxy-connection",
  "range",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);
const METHOD = /^[A-Z][A-Z0-9_-]{0,19}$/;
const HEADER_NAME = /^[\w!#$%&'*+.^`|~-]+$/;
const MAX_CHOSEN_COOKIES = 100;
const MIN_SWAP_LENGTH = 8;

const valueOf = (headers, wanted) =>
  headers.find(([name]) => String(name).toLowerCase() === wanted)?.[1];

function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * Values of the original identity's cookies that also travel elsewhere in the
 * request (a CSRF token repeated in a header or a form field), with what the
 * other identity has in the same cookie. Raw and encoded forms both.
 */
export function cookieSwaps(originalCookies, cookies) {
  const swaps = [];
  for (const { name, value } of originalCookies) {
    const own = cookies.find((cookie) => cookie.name === name)?.value;
    if (!own || own === value || value.length < MIN_SWAP_LENGTH) continue;
    swaps.push({ name, from: value, to: own });
    const decoded = safeDecode(value);
    if (decoded !== value) {
      swaps.push({ name, from: decoded, to: safeDecode(own) });
    }
    const encoded = encodeURIComponent(value);
    if (encoded !== value) {
      swaps.push({ name, from: encoded, to: encodeURIComponent(own) });
    }
  }
  return swaps.sort((a, b) => b.from.length - a.from.length);
}

/** The cookies the agent chose itself, checked: { name: value, or null }. */
export function chosenCookies({ cookies, headers }) {
  const chosen = Object.entries(cookies || {});
  if (!chosen.length) return {};
  if (Object.keys(headers || {}).some((n) => n.toLowerCase() === "cookie")) {
    throw new Error("Give either cookies or a Cookie header, not both.");
  }
  if (chosen.length > MAX_CHOSEN_COOKIES) {
    throw new Error(`At most ${MAX_CHOSEN_COOKIES} cookies.`);
  }
  for (const [name, value] of chosen) {
    const valid =
      HEADER_NAME.test(name) &&
      (value === null ||
        (typeof value === "string" && !/[;\r\n\0]/.test(value)));
    if (!valid) throw new Error(`"${name}" is not a valid cookie.`);
  }
  return Object.fromEntries(chosen);
}

/**
 * Work out the request to send: a recorded one (or a new one) with the chosen
 * identity's sign-in in place of the original's. Pure, so it is easy to test.
 *
 * account: { cookies, tokens, guest } for this URL, or null to send signed out.
 */
export function prepare({ record, input, account }) {
  const notes = [];
  const url = input.url || record?.url;
  const method = String(input.method || record?.method || "GET").toUpperCase();
  if (!url || !hostnameOf(url)) {
    throw new Error("Give a full http(s) URL or a recorded request.");
  }
  if (!METHOD.test(method) || method === "CONNECT") {
    throw new Error(`"${method}" is not a method offsec-browser can send.`);
  }
  const custom = input.headers || {};
  const chosen = chosenCookies(input);
  for (const given of [
    url,
    input.body,
    ...Object.values(custom),
    ...Object.values(chosen),
  ]) {
    if (typeof given === "string" && HIDDEN_PATTERN.test(given)) {
      throw new Error(
        "This contains a [hidden] placeholder. Leave that part out: the slot's own sign-in is filled in by itself.",
      );
    }
  }

  const original = record?.requestHeaders || [];
  const originalCookies = parseCookieHeader(valueOf(original, "cookie"));
  const kept = account?.cookies || [];
  const cookies = [
    ...kept.filter(({ name }) => !Object.hasOwn(chosen, name)),
    ...Object.entries(chosen)
      .filter(([, value]) => value !== null)
      .map(([name, value]) => ({ name, value, chosen: true })),
  ];
  // What the agent chose belongs to a guest, but not to a named slot: there
  // it changes that one cookie and nothing else in the request.
  const own = account?.guest ? cookies : kept;
  const swaps = account ? cookieSwaps(originalCookies, own) : [];
  const swapped = new Set();
  const swap = (text) => {
    let out = text;
    for (const { name, from, to } of swaps) {
      if (!out.includes(from)) continue;
      out = out.split(from).join(to);
      swapped.add(name);
    }
    return out;
  };

  const headers = [];
  const customNames = new Set(
    Object.keys(custom).map((name) => name.toLowerCase()),
  );
  for (const [name, value] of original) {
    const lower = String(name).toLowerCase();
    if (DROPPED.has(lower) || customNames.has(lower)) continue;
    if (name.startsWith(":") || isCredentialHeader(lower)) continue;
    headers.push([name, swap(value)]);
  }

  // Cookies know whether they may travel unencrypted. Tokens don't, so they
  // only do where the site itself was recorded doing it.
  const host = hostnameOf(url);
  const exposed = url.toLowerCase().startsWith("http:") && !isLocal(host);
  if (cookies.length && !customNames.has("cookie")) {
    headers.push(["Cookie", cookieHeader(cookies)]);
  }
  if (account) {
    const originalTokens = exposed ? [] : original.filter(([name]) => isTokenHeader(name));
    if (exposed) {
      notes.push("Sent without token headers: this address is not https.");
    }
    const signedIn = originalCookies.length > 0 || originalTokens.length > 0;
    for (const [name, value] of originalTokens) {
      const lower = String(name).toLowerCase();
      if (customNames.has(lower)) continue;
      // A header that repeats a cookie follows the cookie. Others are whatever
      // the slot's own pages last sent to this host.
      const mirrored = swap(value);
      const repeatsCookie = own.some(
        (cookie) =>
          cookie.value === value || safeDecode(cookie.value) === value,
      );
      if (mirrored !== value || repeatsCookie) {
        headers.push([name, mirrored]);
        continue;
      }
      const token = (account.tokens || []).find((item) => item.name === lower);
      if (token) headers.push([name, token.value]);
      else {
        notes.push(
          account.guest
            ? `Sent without ${name}: a guest has none. Set it in headers if the site needs it.`
            : `Sent without ${name}: this slot has not sent one to this host yet.`,
        );
      }
    }
    if (!signedIn && !exposed) {
      for (const token of account.tokens || []) {
        if (!customNames.has(token.name)) {
          headers.push([token.name, token.value]);
        }
      }
    }
    if (!cookies.length && !(account.tokens || []).length) {
      notes.push(
        account.guest
          ? "This guest has no cookies for this host yet."
          : "This slot has no cookies or tokens for this host.",
      );
    }
  }
  const known = [
    ...headers.filter(([name]) => name !== "Cookie"),
    ["Cookie", cookieHeader(cookies.filter((cookie) => !cookie.chosen))],
  ];

  for (const [name, value] of Object.entries(custom)) {
    if (value === null) continue;
    if (!HEADER_NAME.test(name) || /[\r\n\0]/.test(String(value))) {
      throw new Error(`"${name}" is not a valid header.`);
    }
    if (DROPPED.has(name.toLowerCase())) {
      throw new Error(`offsec-browser sets ${name} itself.`);
    }
    headers.push([name, String(value)]);
  }

  let body = null;
  if (typeof input.body === "string") {
    body = Buffer.from(input.body, "utf8");
    if (!body.length && record?.requestBody) {
      notes.push(
        "Sent with an empty body instead of the recorded one. Leave body out to keep that.",
      );
    }
  } else if (record?.requestBody && method !== "GET" && method !== "HEAD") {
    if (record.requestBody.cut) {
      throw new Error(
        "The recorded body was too large to keep whole, so this can't be sent again as it was. Give a body.",
      );
    }
    body = record.requestBody.base64
      ? Buffer.from(record.requestBody.text, "base64")
      : Buffer.from(swap(record.requestBody.text), "utf8");
  }
  const finalUrl = input.url ? url : swap(url);
  if (swapped.size) {
    notes.push(
      `Also replaced where they were repeated: ${[...swapped].join(", ")}.`,
    );
  }
  return { method, url: finalUrl, headers, body, notes, chosen, known, host };
}

// ---- similarity (twinjar compare.js): how much of two bodies is the same ----

/** The facts in a body: "path=value" for JSON, trimmed lines for the rest. */
export function features(body) {
  if (!body?.text) return new Set();
  if (!body.base64) {
    try {
      const out = new Set();
      flatten(JSON.parse(body.text), "", out);
      return out;
    } catch {
      // not JSON
    }
  }
  return new Set(
    body.text
      .split(/\n|(?<=>)/)
      .map((line) => line.trim())
      .filter(Boolean),
  );
}

function flatten(value, path, out) {
  if (value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      flatten(item, Array.isArray(value) ? `${path}[]` : `${path}.${key}`, out);
    }
    return;
  }
  out.add(`${path}=${JSON.stringify(value)}`);
}

/** 0 to 100: how much of the two bodies is the same. */
export function similarity(a, b) {
  if ((a?.text || "") === (b?.text || "")) return 100;
  const left = features(a);
  const right = features(b);
  let shared = 0;
  for (const item of left) if (right.has(item)) shared++;
  // Scored against the smaller body: how much of it reappears in the other.
  const total = Math.min(left.size, right.size) || left.size + right.size - shared;
  // Bodies that differ are never rounded up to "the same".
  return total ? Math.min(99, Math.round((shared / total) * 100)) : 0;
}