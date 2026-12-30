/**
 * Model-agnostic tool schemas and argument coercion. Ported from twinjar's
 * src/mcp/input.js, adapted to raw JSON Schema (no zod): some models refuse
 * every tool over a schema key they don't know, and some fill in every field
 * with null or "" for what they don't use, or write numbers, lists and objects
 * as text. Only the fields themselves are read this way — what is inside
 * headers and cookies is left as it is, because there null and "" mean
 * something.
 */

// Correct JSON Schema, but some models refuse every tool over one of these.
// The descriptions say the same in words.
const NOT_EVERYWHERE = new Set([
  "$schema",
  "additionalProperties",
  "propertyNames",
]);

/** Recursively strip schema keys some models choke on. */
export function simplifySchema(schema) {
  if (Array.isArray(schema)) return schema.map(simplifySchema);
  if (schema === null || typeof schema !== "object") return schema;
  return Object.fromEntries(
    Object.entries(schema)
      .filter(([key]) => !NOT_EVERYWHERE.has(key))
      .map(([key, value]) => [key, simplifySchema(value)]),
  );
}

function parsed(text) {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

const isBlank = (value) =>
  value === null || (typeof value === "string" && value.trim() === "");

/** One field as it was meant, or undefined if it wasn't really given. */
export function meant(value, type, name) {
  if (name === "body" && value !== null) {
    // Some programs turn a text that looks like JSON into an object on the way.
    return typeof value === "object" ? JSON.stringify(value) : value;
  }
  if (isBlank(value)) return undefined;
  if (type === "string" && typeof value === "number") return String(value);
  if (type === "number" && typeof value === "string" && value.trim() !== "" && Number.isFinite(Number(value))) {
    return Number(value);
  }
  if (type === "boolean" && typeof value === "string") {
    if (/^true$/i.test(value)) return true;
    if (/^false$/i.test(value)) return false;
  }
  if (type === "array") {
    const list = typeof value === "string" ? parsed(value) : value;
    return [list].flat().filter((item) => !isBlank(item));
  }
  if (typeof value === "string" && (type === "object" || type === undefined)) {
    const maybe = parsed(value);
    if (typeof maybe === "object" && maybe !== null) return maybe;
  }
  return value;
}

/**
 * Make a tool's input work for any model, not only the ones that follow a
 * schema to the letter. Unknown fields are dropped; blanks become "not
 * supplied"; numbers-as-strings and objects-as-strings are coerced to the
 * schema's declared type.
 */
export function coerceArgs(args, schema) {
  const props = schema?.properties || {};
  const out = {};
  for (const [name, value] of Object.entries(args || {})) {
    if (!Object.hasOwn(props, name)) continue; // unknown field: drop, don't fail
    const coerced = meant(value, props[name].type, name);
    if (coerced !== undefined) out[name] = coerced;
  }
  return out;
}

/** Serve a schema to tools/list with the model-hostile keys stripped. */
export function toolSchema(schema) {
  return simplifySchema(schema);
}