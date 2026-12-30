/**
 * Traffic: a bounded, in-memory ring buffer of recorded requests with stable
 * ids, rich filters and byte budgets. Ported from twinjar's src/hub/traffic.js,
 * adapted to playwright's request/response event model (start/finish instead
 * of one merged add) and to offsec-browser's slot (identity) tagging.
 */
import { hostnameOf, siteCovers } from "./sites.mjs";

const MAX_RECORDS = 5000;
const MAX_BYTES = 200_000_000;
const MAX_HEADERS = 200;
const MAX_HEADER_CHARS = 32_000;
const MAX_BODY_CHARS = 200_000; // raised from offsec's old 4096 for API recon

const text = (value, max) =>
  typeof value === "string" ? value.slice(0, max) : "";

/** "401, 403" or "4xx" as ["401", "403"], or null when nothing is asked for. */
export const choices = (value) => {
  const list = String(value ?? "")
    .toLowerCase()
    .split(/[\s,|]+/)
    .filter(Boolean);
  return list.length ? list : null;
};

function headerList(value) {
  if (!Array.isArray(value)) return [];
  return value
    .filter(
      (pair) =>
        Array.isArray(pair) &&
        typeof pair[0] === "string" &&
        typeof pair[1] === "string",
    )
    .slice(0, MAX_HEADERS)
    .map(([name, content]) => [
      name.slice(0, 200),
      content.slice(0, MAX_HEADER_CHARS),
    ]);
}

function body(value) {
  if (!value || typeof value.text !== "string") return null;
  const cut = value.cut || value.text.length > MAX_BODY_CHARS;
  return {
    text: value.text.slice(0, MAX_BODY_CHARS),
    size: Number(value.size) || value.text.length,
    ...(value.base64 ? { base64: true } : {}),
    ...(cut ? { cut: true } : {}),
  };
}

/** Recorded requests, newest last, in memory only. */
export class Traffic {
  constructor({ maxRecords = MAX_RECORDS, maxBytes = MAX_BYTES } = {}) {
    this.maxRecords = maxRecords;
    this.maxBytes = maxBytes;
    this.records = new Map();
    this.bytes = 0;
    this.count = 0;
  }

  #makeRecord(raw, { slot = null, source = "browser" } = {}) {
    const url = text(raw?.url, 16_000);
    const record = {
      id: `n${++this.count}`,
      slot,
      source,
      time: Number(raw.time) || Date.now(),
      duration: Math.max(0, Number(raw.duration) || 0),
      type: text(raw.type, 40),
      method: (text(raw.method, 20) || "GET").toUpperCase(),
      url,
      requestHeaders: headerList(raw.requestHeaders),
      requestBody: body(raw.requestBody),
      status: Number(raw.status) || 0,
      statusText: text(raw.statusText, 200),
      responseHeaders: headerList(raw.responseHeaders),
      responseBody: body(raw.responseBody),
      mimeType: text(raw.mimeType, 200),
      error: text(raw.error, 300),
      note: text(raw.note, 300),
      basedOn: text(raw.basedOn, 20),
    };
    record.bytes =
      url.length +
      (record.requestBody?.text.length || 0) +
      (record.responseBody?.text.length || 0) +
      1000;
    return record;
  }

  #store(record) {
    this.records.set(record.id, record);
    this.bytes += record.bytes;
    this.#trim();
    return record;
  }

  #trim() {
    for (const [id, record] of this.records) {
      if (this.records.size <= this.maxRecords && this.bytes <= this.maxBytes) {
        return;
      }
      this.records.delete(id);
      this.bytes -= record.bytes;
    }
  }

  /**
   * Start a record from a playwright Request (browser capture). Returns the
   * record so the response can be attached later with finish(). Non-http(s)
   * URLs (data:, about:, blob:) still get a record — they are part of the page.
   */
  start(raw, opts = {}) {
    if (!raw?.url) return null;
    return this.#store(this.#makeRecord(raw, opts));
  }

  /**
   * Attach the answer to a started record (playwright Response). Recomputes
   * the byte budget. Safe to call twice (second call wins).
   */
  finish(record, raw = {}) {
    if (!record) return null;
    if (raw.status !== undefined) record.status = Number(raw.status) || 0;
    if (raw.statusText !== undefined) {
      record.statusText = text(raw.statusText, 200);
    }
    if (raw.responseHeaders !== undefined) {
      record.responseHeaders = headerList(raw.responseHeaders);
    }
    if (raw.responseBody !== undefined) {
      record.responseBody = body(raw.responseBody);
    }
    if (raw.mimeType !== undefined) {
      record.mimeType = text(raw.mimeType, 200);
    }
    if (raw.error !== undefined) record.error = text(raw.error, 300);
    if (raw.duration !== undefined) {
      record.duration = Math.max(0, Number(raw.duration) || 0);
    }
    const newBytes =
      record.url.length +
      (record.requestBody?.text.length || 0) +
      (record.responseBody?.text.length || 0) +
      1000;
    this.bytes += newBytes - record.bytes;
    record.bytes = newBytes;
    this.#trim();
    return record;
  }

  /** Add a complete record (server-side replays, agent-sent requests). */
  add(raw, opts = {}) {
    if (!raw?.url) return null;
    return this.#store(this.#makeRecord(raw, opts));
  }

  get(id) {
    return this.records.get(String(id || "").trim()) || null;
  }

  removeWhere(test) {
    for (const [id, record] of this.records) {
      if (!test(record)) continue;
      this.records.delete(id);
      this.bytes -= record.bytes;
    }
  }

  clear() {
    this.records.clear();
    this.bytes = 0;
  }

  /**
   * Newest first. Filters: slot (equality), site (siteCovers on hostname),
   * before (id pagination, exclusive), method/type/status (multi-value lists,
   * status accepts "4xx" wildcards), filter (url substring — the original
   * offsec-browser behaviour, kept for compatibility).
   */
  find({ slot, site, before, ...rest } = {}) {
    const out = [];
    const methods = choices(rest.method);
    const types = choices(rest.type);
    const statuses = choices(rest.status)?.map((s) => s.replace(/x+$/, ""));
    const beforeNumber = before ? Number(String(before).slice(1)) : Infinity;
    for (const record of [...this.records.values()].reverse()) {
      if (Number(record.id.slice(1)) >= beforeNumber) continue;
      if (slot !== undefined && record.slot !== slot) continue;
      if (
        site &&
        !siteCovers(String(site).toLowerCase(), hostnameOf(record.url))
      )
        continue;
      if (rest.filter && !record.url.includes(rest.filter)) continue;
      if (methods && !methods.includes(record.method.toLowerCase())) continue;
      if (types && !types.includes(record.type.toLowerCase())) continue;
      const answer = String(record.status);
      if (statuses && !statuses.some((s) => answer.startsWith(s))) continue;
      out.push(record);
    }
    return out;
  }
}