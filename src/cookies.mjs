/**
 * Cookie handling: the parts of RFC 6265 needed to keep and send cookies like
 * a browser does. Ported from twinjar's src/hub/cookies.js.
 */
import { hostnameOf, isLocal, isSiteName, siteCovers } from "./sites.mjs";

/** Split a Cookie header into {name, value} pairs. */
export function parseCookieHeader(header) {
  const pairs = [];
  for (const part of String(header || "").split(";")) {
    const at = part.indexOf("=");
    if (at < 1) continue;
    pairs.push({
      name: part.slice(0, at).trim(),
      value: part.slice(at + 1).trim(),
    });
  }
  return pairs;
}

function domainMatches(cookie, hostname) {
  const domain = String(cookie.domain || "").replace(/^\./, "").toLowerCase();
  if (!domain) return false;
  if (hostname === domain) return true;
  return !cookie.hostOnly && hostname.endsWith(`.${domain}`);
}

function pathMatches(cookie, pathname) {
  const path = cookie.path || "/";
  if (pathname === path) return true;
  if (!pathname.startsWith(path)) return false;
  return path.endsWith("/") || pathname[path.length] === "/";
}

/** The cookies a browser would send to this URL, longest path first. */
export function cookiesFor(cookies, url, now = Date.now()) {
  const { hostname, pathname, protocol } = new URL(url);
  const secure = protocol === "https:" || isLocal(hostname);
  return cookies
    .filter(
      (cookie) =>
        domainMatches(cookie, hostname) &&
        pathMatches(cookie, pathname) &&
        (secure || !cookie.secure) &&
        (cookie.expires == null || cookie.expires * 1000 > now),
    )
    .sort((a, b) => (b.path || "/").length - (a.path || "/").length);
}

/**
 * The cookie in a Set-Cookie header, or null when a browser would refuse it.
 * Max-Age wins over Expires when both are given (RFC 6265).
 */
export function parseSetCookie(header, url, now = Date.now()) {
  const [pair, ...attributes] = String(header).split(";");
  const [first] = parseCookieHeader(pair);
  if (!first) return null;
  const { hostname, pathname, protocol } = new URL(url);
  const cookie = {
    ...first,
    domain: hostname,
    path: pathname.slice(0, pathname.lastIndexOf("/")) || "/",
    secure: false,
    httpOnly: false,
    hostOnly: true,
    expires: null, // null = session cookie; a number = unix seconds
  };
  let maxAge = null;
  for (const attribute of attributes) {
    const [name, ...rest] = attribute.split("=");
    const value = rest.join("=").trim();
    switch (name.trim().toLowerCase()) {
      case "domain": {
        const domain = value.replace(/^\./, "").toLowerCase();
        if (!domain) break;
        if (!isSiteName(domain) || !siteCovers(domain, hostname)) return null;
        Object.assign(cookie, { domain, hostOnly: false });
        break;
      }
      case "path":
        if (value.startsWith("/")) cookie.path = value;
        break;
      case "expires": {
        const when = Date.parse(value);
        if (!Number.isNaN(when)) cookie.expires = when / 1000;
        break;
      }
      case "max-age":
        if (/^-?\d+$/.test(value)) maxAge = Number(value);
        break;
      case "secure":
        cookie.secure = true;
        break;
      case "httponly":
        cookie.httpOnly = true;
        break;
    }
  }
  // Max-Age counts when both are given.
  if (maxAge !== null) cookie.expires = now / 1000 + Math.max(0, maxAge);
  if (cookie.secure && protocol !== "https:" && !isLocal(hostname)) return null;
  return cookie;
}

/** Join cookies into a Cookie header. */
export function cookieHeader(cookies) {
  return cookies.map(({ name, value }) => `${name}=${value}`).join("; ");
}