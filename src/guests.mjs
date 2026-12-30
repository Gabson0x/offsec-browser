/**
 * Guest identities and agent-chosen cookies, ported lean from twinjar's
 * src/hub/guests.js. In offsec-browser a live slot IS the cookie jar (a real
 * playwright context), so this module keeps only the pure semantics: the guest
 * name grammar, agent-chosen cookies (null removes) and Set-Cookie learning —
 * all unit-testable without Chrome.
 */
import { parseSetCookie } from "./cookies.mjs";

/** "guest", "guest 2", "guest qa-user" — twinjar's grammar. */
const GUEST = /^guest( [\w-]{1,20})?$/;
const MAX_COOKIES = 300;

export function isGuestName(name) {
  return GUEST.test(String(name || ""));
}

/**
 * Apply agent-chosen cookies { name: value, or null } on top of existing ones.
 * null removes the cookie; others are kept. Bounded like twinjar's guests.
 */
export function applyChosenCookies(existing, chosen, url) {
  let host = "";
  try {
    host = new URL(url).hostname;
  } catch {
    host = "localhost";
  }
  const out = [...(existing || [])];
  for (const [name, value] of Object.entries(chosen || {})) {
    for (let i = out.length - 1; i >= 0; i--) {
      if (out[i].name === name) out.splice(i, 1);
    }
    if (value !== null) {
      out.push({
        name,
        value,
        domain: host,
        path: "/",
        hostOnly: true,
        chosen: true,
      });
    }
  }
  return out.slice(-MAX_COOKIES);
}

/**
 * Learn cookies the site set in its answers (Set-Cookie headers). Expired
 * cookies replace rather than accumulate, like twinjar's learn().
 */
export function learnSetCookies(existing, url, setCookieHeaders, now = Date.now()) {
  const out = [...(existing || [])];
  for (const header of setCookieHeaders || []) {
    const cookie = parseSetCookie(header, url, now);
    if (!cookie) continue;
    for (let i = out.length - 1; i >= 0; i--) {
      const c = out[i];
      if (c.name === cookie.name && c.domain === cookie.domain && c.path === cookie.path) {
        out.splice(i, 1);
      }
    }
    const expired = cookie.expires != null && cookie.expires * 1000 <= now;
    if (!expired) out.push(cookie);
  }
  return out.slice(-MAX_COOKIES);
}