/**
 * Snapshot + uid element addressing, in the spirit of chrome-devtools-mcp's
 * TextSnapshot.ts / snapshot tool: a compact text snapshot of the page where
 * every actionable element gets a stable uid, so the model can say "click s12"
 * instead of inventing a CSS selector. The pure parts (selector-path building
 * and line formatting) are unit-testable; the walker runs in the page.
 */

/** Build a robust CSS path for an element: #id, else nth-of-type chain. */
export function selectorFor(info) {
  if (info.id) return `#${cssEscape(info.id)}`;
  const parts = [];
  let node = info;
  while (node && node.tag && parts.length < 6) {
    let part = String(node.tag).toLowerCase();
    if (node.count > 1) part += `:nth-of-type(${node.index + 1})`;
    parts.unshift(part);
    node = node.parent;
  }
  return parts.join(" > ") || "body";
}

function cssEscape(value) {
  // CSS.escape is not guaranteed in every context; this covers the common cases.
  return String(value).replace(/([^\w-])/g, "\\$1");
}

/**
 * The in-page snapshot walker. A function-expression string taking a root
 * element; runs via page.evaluate(`(${SNAPSHOT_WALKER})(root)`). Returns a
 * flat list of interesting elements with uid, role, name and a generated CSS
 * selector.
 */
export const SNAPSHOT_WALKER = `root => {
  const interesting = new Set(["A","BUTTON","INPUT","SELECT","TEXTAREA","LABEL","FORM","H1","H2","H3","H4","H5","H6","P","IMG","VIDEO","AUDIO","CANVAS","SVG","TABLE","NAV","MAIN","HEADER","FOOTER","ASIDE","SECTION","ARTICLE","DIALOG"]);
  const out = [];
  let n = 0;
  const path = (el) => {
    if (el.id) return "#" + el.id.replace(/([^\\w-])/g, "\\\\$1");
    const parts = [];
    let node = el;
    while (node && node.tagName && node.tagName !== "BODY" && parts.length < 6) {
      let part = node.tagName.toLowerCase();
      const parent = node.parentElement;
      if (parent) {
        const same = Array.from(parent.children).filter((c) => c.tagName === node.tagName);
        if (same.length > 1) part += ":nth-of-type(" + (same.indexOf(node) + 1) + ")";
      }
      parts.unshift(part);
      node = node.parentElement;
    }
    return parts.join(" > ") || "body";
  };
  const name = (el) => {
    const aria = el.getAttribute && (el.getAttribute("aria-label") || el.getAttribute("aria-labelledby"));
    if (aria) return aria.slice(0, 80);
    const val = el.value || el.getAttribute("placeholder") || el.getAttribute("title") || el.getAttribute("alt");
    if (val) return String(val).slice(0, 80);
    const text = (el.textContent || "").replace(/\\s+/g, " ").trim();
    return text.slice(0, 80);
  };
  const walk = (el, depth) => {
    if (!el || depth > 12 || out.length >= 300) return;
    for (const child of el.children || []) {
      const tag = child.tagName;
      if (!tag) continue;
      if (interesting.has(tag.toUpperCase()) || child.getAttribute("role") || child.onclick || child.tabIndex >= 0) {
        n++;
        out.push({
          uid: "s" + n,
          tag: tag.toLowerCase(),
          role: child.getAttribute("role") || tag.toLowerCase(),
          name: name(child),
          selector: path(child),
        });
      }
      walk(child, depth + 1);
    }
  };
  walk(root, 0);
  return out;
}`;

/** Format snapshot items as the compact lines the model reads. */
export function formatSnapshot(items) {
  return (items || [])
    .map((it) => `- [${it.uid}] ${it.role}${it.name ? ` "${it.name}"` : ""} → ${it.selector}`)
    .join("\n");
}