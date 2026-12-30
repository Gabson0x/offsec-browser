/**
 * Which request and response headers carry a sign-in. Ported from twinjar's
 * extension/shared/credentials.js — used by the scrub vault to know which
 * values the agent must never see in plaintext.
 */

const EXACT = new Set([
  "authorization",
  "cookie",
  "cookie2",
  "proxy-authorization",
  "set-cookie",
  "x-amz-security-token",
]);

const PART =
  /(^|-|_)(auth|token|jwt|secret|session|sessionid|api-?key|csrf|xsrf|csrftoken|xsrftoken)(-|_|$)/;

export function isCredentialHeader(name) {
  const lower = String(name || "").toLowerCase();
  return EXACT.has(lower) || PART.test(lower);
}

/** Credential headers other than cookies, which travel separately. */
export function isTokenHeader(name) {
  const lower = String(name || "").toLowerCase();
  return isCredentialHeader(lower) && !/^(set-)?cookie2?$/.test(lower);
}