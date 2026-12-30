/**
 * Site matching: what counts as "the same site" for traffic filters and cookie
 * rules. Ported lean from twinjar's extension/shared/sites.js.
 *
 * A site is a hostname that covers its subdomains: "example.com" covers
 * "example.com" and "api.example.com". IP addresses and single-label names
 * ("localhost") only cover themselves.
 */

/** The hostname of an http(s) URL, or "" for anything else. */
export function hostnameOf(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return "";
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
  return parsed.hostname.toLowerCase().replace(/\.$/, "");
}

export function isAddress(hostname) {
  return hostname.startsWith("[") || /^\d+(\.\d+){3}$/.test(hostname);
}

/** Loopback / localhost names (twinjar's isLocal, plus RFC1918 private ranges). */
export function isLocal(hostname) {
  return (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname === "127.0.0.1" ||
    hostname === "[::1]" ||
    /^10\./.test(hostname) ||
    /^192\.168\./.test(hostname) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(hostname)
  );
}

/** Can this name be used as a site? Rejects wildcards, URLs, empty labels. */
export function isSiteName(name) {
  if (typeof name !== "string" || name.length > 253 || !name) return false;
  if (isAddress(name)) return true;
  return name.split(".").every((label) =>
    /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(label),
  );
}

/** Does this site cover this hostname? */
export function siteCovers(site, hostname) {
  if (!site || !hostname) return false;
  if (site === hostname) return true;
  // Addresses and single-label names only cover themselves.
  if (isAddress(hostname) || isAddress(site) || !site.includes(".")) return false;
  return hostname.endsWith(`.${site}`);
}