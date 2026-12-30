/**
 * Search over recorded traffic: contains + regex, encoding-normalised, with
 * excerpts and a timeout guard so a bad pattern cannot hang the server.
 * Ported from twinjar's src/hub/search.js. HubError becomes a plain Error —
 * the tool handler turns it into an MCP error result.
 */
import vm from "node:vm";

export const PLACES = ["address", "request body", "response body", "headers"];
// Headers repeat a site's name on every request, so they only count when asked.
export const USUAL_PLACES = PLACES.filter((place) => place !== "headers");

const MAX_PATTERN = 1000;
const PATTERN_MS = 2000;
const SEARCH_MS = 5000;
const BATCH_CHARS = 2_000_000;
const MAX_DECODED = 200_000;
const AROUND = 60;
const MAX_FOUND = 120;
const MAX_EXCERPTS = 3;

// Run where it can be stopped: a pattern can take forever on the wrong text.
const LOOK = new vm.Script(`
  texts.map((text) => {
    const found = regex.exec(text);
    return found && [found.index, found[0].length];
  })
`);
const sandbox = vm.createContext({ texts: [], regex: null });

function look(texts, regex, timeout) {
  Object.assign(sandbox, { texts, regex });
  try {
    return LOOK.runInContext(sandbox, { timeout });
  } catch (error) {
    throw new Error(
      error.code === "ERR_SCRIPT_EXECUTION_TIMEOUT"
        ? "This pattern takes too long. Make it simpler, or filter by site, slot or type as well."
        : `This pattern can't be used: ${error.message}`,
    );
  } finally {
    Object.assign(sandbox, { texts: [], regex: null });
  }
}

export function toRegex(pattern) {
  if (pattern.length > MAX_PATTERN) {
    throw new Error(`A pattern has at most ${MAX_PATTERN} characters.`);
  }
  try {
    // Other languages turn on "any case" inside the pattern. Here it always is.
    return new RegExp(pattern.replace(/^\(\?i\)/, ""), "im");
  } catch (error) {
    throw new Error(`This pattern can't be used: ${error.message}`);
  }
}

const escaped = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };

/** The text with what addresses, JSON and HTML write differently undone. */
export function decode(text) {
  return text
    .replace(/(?:%[0-9a-f]{2})+/gi, (part) => {
      try {
        return decodeURIComponent(part);
      } catch {
        return part;
      }
    })
    .replace(/\\u([0-9a-f]{4})/gi, (_, code) =>
      String.fromCharCode(parseInt(code, 16)),
    )
    .replace(/\\(["/])/g, "$1")
    .replace(/&#(?:x([0-9a-f]{1,5})|(\d{1,6}));/gi, (_, hex, number) =>
      String.fromCodePoint(hex ? parseInt(hex, 16) : Number(number)),
    )
    .replace(/&(amp|lt|gt|quot|apos);/g, (_, name) => ENTITIES[name]);
}

function excerpt({ place, text, at: [index, length] }) {
  let start = Math.max(0, index - AROUND);
  let end = index + Math.min(length, MAX_FOUND) + AROUND;
  if (place === "headers") {
    // Only the header itself, not the ones next to it.
    start = Math.max(start, text.lastIndexOf("\n", index - 1) + 1);
    const lineEnd = text.indexOf("\n", index + length);
    if (lineEnd >= 0) end = Math.min(end, lineEnd);
  }
  const part = text.slice(start, end).replace(/\s+/g, " ").trim();
  return `${start > 0 ? "…" : ""}${part}${end < text.length ? "…" : ""}`;
}

const bodyText = (body) => (body && !body.base64 ? body.text : "");
const headerText = (headers) =>
  headers.map(([name, value]) => `${name}: ${value}`).join("\n");

/**
 * Searches recorded requests, but only in what the agent may see. Looking in
 * the raw text would let it guess a hidden value piece by piece: from what is
 * found, and even from how long it takes.
 */
export class Search {
  constructor(vault, { searchMs = SEARCH_MS, patternMs = PATTERN_MS } = {}) {
    this.vault = vault;
    this.searchMs = searchMs;
    this.patternMs = patternMs;
    this.shown = new WeakMap();
  }

  /** A record's searchable text, worked out only once per vault version. */
  #textOf(record) {
    const known = this.shown.get(record);
    const { version } = this.vault;
    if (known?.version === version) return known;
    // Matching runs on the RAW text so a query for a secret value still
    // matches; secrets are hidden again in the excerpts that are shown.
    const text = {
      version,
      address: record.url,
      "request body": bodyText(record.requestBody),
      "response body": bodyText(record.responseBody),
      headers: headerText([
        ...record.requestHeaders,
        ...record.responseHeaders,
      ]),
    };
    this.shown.set(record, text);
    return text;
  }

  /** Where one pattern is found: a list of spots for each record. */
  #spots(records, regex, places) {
    const items = records.flatMap((record, owner) => {
      const text = this.#textOf(record);
      return places
        .filter((place) => text[place])
        .map((place) => ({ owner, place, text: text[place] }));
    });
    const find = (list) => {
      const texts = list.map((item) => item.text);
      const found = look(
        texts,
        regex,
        this.patternMs,
      );
      return list
        .map((item, index) => ({ ...item, at: found[index] }))
        .filter(({ at }) => at);
    };
    const plain = find(items);
    const done = new Set(plain.map(({ text }) => text));
    const decoded = items.flatMap((item) => {
      if (done.has(item.text) || item.text.length > MAX_DECODED) return [];
      const text = decode(item.text);
      return text === item.text ? [] : [{ ...item, text, decoded: true }];
    });
    // Decoding can bring out a sign-in that wasn't recognised as it was written.
    const safe = find(decoded).map((item) => ({
      ...item,
      text: this.vault.hide(item.text),
    }));
    const spots = records.map(() => []);
    for (const spot of [...plain, ...safe]) spots[spot.owner].push(spot);
    return spots;
  }

  /**
   * Which of these records, newest first, contain the text and the pattern.
   * `stopped` is the last one that was reached when time ran out.
   */
  async run(records, { contains, pattern, in: places } = {}) {
    const wanted = [
      ...(contains ? [new RegExp(escaped(contains), "i")] : []),
      ...(pattern ? [toRegex(pattern)] : []),
    ];
    const chosen = places?.length ? places : USUAL_PLACES;
    if (chosen.some((place) => !PLACES.includes(place))) {
      throw new Error(`Search in: ${PLACES.join(", ")}.`);
    }
    const until = Date.now() + this.searchMs;
    const matches = [];
    let next = 0;
    while (next < records.length) {
      const batch = [];
      for (
        let size = 0;
        next < records.length && size < BATCH_CHARS;
        next++
      ) {
        batch.push(records[next]);
        size += records[next].bytes;
      }
      const perPattern = wanted.map((regex) =>
        this.#spots(batch, regex, chosen),
      );
      batch.forEach((record, index) => {
        const spots = perPattern.map((all) => all[index]);
        if (!spots.every((list) => list.length)) return;
        matches.push({ record, excerpts: excerptsOf(spots.flat(), this.vault) });
      });
      if (next < records.length && Date.now() > until) {
        return { matches, stopped: batch.at(-1).id };
      }
      // Let the browser and other agents in between.
      await new Promise((resolve) => setImmediate(resolve));
    }
    return { matches };
  }
}

function excerptsOf(spots, vault) {
  const out = [];
  for (const spot of spots) {
    const { place, at, decoded } = spot;
    // Matching ran on raw text; what is SHOWN has secrets taken out.
    const item = { place, text: vault.hide(excerpt(spot)) };
    if (place === "response body" && !decoded) {
      item.offset = Math.max(0, at[0] - AROUND);
    }
    if (!out.some((other) => other.place === place && other.text === item.text))
      out.push(item);
  }
  return out.slice(0, MAX_EXCERPTS);
}