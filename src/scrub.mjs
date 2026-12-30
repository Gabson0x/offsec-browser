/**
 * Secret scrubbing: what the model may see of the site's sign-in values.
 * Ported from twinjar's src/hub/vault.js (the hiding side of its vault).
 *
 * Guarantee: ids and emails stay readable, session values do not. Values are
 * learned from live headers (addHeaders), then hidden wherever they appear in
 * text shown to the agent — bodies, URLs, console lines, snapshots.
 */
import { parseCookieHeader } from "./cookies.mjs";
import { isCredentialHeader, isTokenHeader } from "./credentials.mjs";

const MAX_SECRETS = 5000;
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const SECRET_NAME =
  /(sess|sid|token|auth|jwt|csrf|xsrf|secret|remember|refresh|sso|passwd|password|api[-_]?key)/i;

// Fields whose value is hidden wherever they appear in JSON, forms or URLs.
const SECRET_FIELD =
  "[\\w.[\\]%-]{0,60}(?:password|passwd|passcode)[\\w.[\\]%-]{0,60}" +
  "|(?:[a-z0-9]+[-_]?)?(?:access|refresh|id|auth|session|csrf|xsrf|api|bearer|reset)[-_]?(?:token|key)" +
  "|token|jwt|pass|pwd|otp|client[-_]?secret|secret|authorization";
const JSON_FIELD = new RegExp(
  `("(?:${SECRET_FIELD})"\\s*:\\s*")((?:[^"\\\\]|\\\\.)+)(")`,
  "gi",
);
const FORM_FIELD = new RegExp(
  `((?:^|[?&#;\\s"'])(?:${SECRET_FIELD})=)([^&#\\s"'<>]+)`,
  "gi",
);
const MULTIPART_FIELD = new RegExp(
  `(name="(?:${SECRET_FIELD})"[^\\S\\n]*\\n\\r?\\n)([^\\r\\n]+)`,
  "gi",
);
const JWT = /\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*/g;

export const HIDDEN = "[hidden]";
export const HIDDEN_PATTERN = /\[hidden[^\]]*\]/;

/**
 * Is a cookie worth hiding inside page content? Session values are. Short
 * ones, plain numbers, emails and ids are not: the agent needs to see an
 * account's id in a response to notice it belongs to somebody else.
 */
export function looksSecret({ name = "", value = "", httpOnly = false }) {
  if (value.length < 8 || /^\d+$/.test(value) || value.includes("@")) {
    return false;
  }
  if (SECRET_NAME.test(name)) return true;
  if (UUID.test(value)) return httpOnly;
  if (httpOnly) return true;
  return value.length >= 24 && /[a-z]/i.test(value) && /\d/.test(value);
}

function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function keepLabel(match, before, value, after) {
  // The replacer's last arguments are the offset and the whole text when the
  // pattern has no closing group.
  const end = typeof after === "string" ? after : "";
  return HIDDEN_PATTERN.test(value) ? match : `${before}${HIDDEN}${end}`;
}

/**
 * Every sign-in value seen so far, so it can be taken out of whatever is shown
 * to the agent. Values stay known after they rotate, because recorded traffic
 * may still contain the old ones.
 */
export class Vault {
  constructor() {
    this.secrets = new Map();
    // Counts up with every new secret, so others know when to look again.
    this.version = 0;
  }

  #add(value, label) {
    if (typeof value !== "string" || value.length < 8) return;
    for (const form of new Set([
      value,
      encodeURIComponent(value),
      safeDecode(value),
      JSON.stringify(value).slice(1, -1),
    ])) {
      const added = this.secrets.get(form)?.added || ++this.version;
      this.secrets.delete(form);
      this.secrets.set(form, { label, added });
    }
    while (this.secrets.size > MAX_SECRETS) {
      this.secrets.delete(this.secrets.keys().next().value);
    }
  }

  addedSince(version) {
    return [...this.secrets.keys()].filter(
      (secret) => this.secrets.get(secret).added > version,
    );
  }

  addCookie(cookie) {
    if (looksSecret(cookie)) {
      this.#add(cookie.value, `[hidden cookie ${cookie.name}]`);
    }
  }

  addToken({ name, value }) {
    const label = `[hidden ${String(name).toLowerCase()}]`;
    this.#add(value, label);
    // "Bearer abc": the part after the scheme is a secret on its own too.
    const bare = /^[a-z]+ +(\S+)$/i.exec(value);
    if (bare) this.#add(bare[1], label);
  }

  /** Learn from the headers of a recorded request or response. */
  addHeaders(headers) {
    for (const [name, value] of headers) {
      const lower = String(name).toLowerCase();
      if (lower === "cookie") {
        parseCookieHeader(value).forEach((pair) => this.addCookie(pair));
      } else if (lower === "set-cookie") {
        const [pair] = parseCookieHeader(value.split(";")[0]);
        if (pair) {
          this.addCookie({
            ...pair,
            httpOnly: /;\s*httponly/i.test(value),
          });
        }
      } else if (isCredentialHeader(lower)) {
        this.addToken({ name: lower, value });
      }
    }
  }

  /** Text that is safe to show to the agent. */
  hide(text) {
    if (!text) return text || "";
    let out = String(text);
    // Longest first, so a value that contains another is replaced whole.
    const found = [...this.secrets.keys()]
      .filter((secret) => out.includes(secret))
      .sort((a, b) => b.length - a.length);
    for (const secret of found) {
      out = out.split(secret).join(this.secrets.get(secret).label);
    }
    return out
      .replace(JWT, "[hidden token]")
      .replace(JSON_FIELD, keepLabel)
      .replace(FORM_FIELD, keepLabel)
      .replace(MULTIPART_FIELD, keepLabel);
  }

  /** The sign-in values in a text, as they are. For checks inside the server only. */
  secretsIn(text) {
    if (!text) return new Set();
    const found = [...this.secrets.keys()].filter((secret) =>
      text.includes(secret),
    );
    for (const [token] of text.matchAll(JWT)) found.push(token);
    for (const [, , value] of text.matchAll(JSON_FIELD)) found.push(value);
    for (const [, , value] of text.matchAll(FORM_FIELD)) found.push(value);
    for (const [, , value] of text.matchAll(MULTIPART_FIELD)) found.push(value);
    return new Set(found);
  }

  /** Headers for the agent: cookie names stay visible, their values don't. */
  hideHeaders(headers) {
    return headers.map(([name, value]) => {
      const lower = String(name).toLowerCase();
      if (lower === "cookie") {
        const names = parseCookieHeader(value).map((pair) => pair.name);
        return [name, names.map((item) => `${item}=${HIDDEN}`).join("; ")];
      }
      if (lower === "set-cookie") {
        const [first, ...attributes] = String(value).split(";");
        const cookieName = first.split("=")[0].trim();
        return [name, [`${cookieName}=${HIDDEN}`, ...attributes].join(";")];
      }
      if (isCredentialHeader(lower)) return [name, HIDDEN];
      return [name, this.hide(value)];
    });
  }
}

export { isTokenHeader };