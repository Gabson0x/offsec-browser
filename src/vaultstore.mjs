/**
 * Credential store for the `vault` tool: test credentials the agent stores
 * once (host-scoped) and reuses across an engagement. Inspired by twinjar's
 * vault discipline (private file, atomic writes) — but this store holds the
 * agent's OWN test credentials, so values are returned to the agent that
 * stored them. File is 0600, written tmp+rename so a crash never leaves a
 * half file.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync, renameSync, chmodSync } from "node:fs";
import path from "node:path";
import os from "node:os";

const MAX_ENTRIES = 500;

export class CredentialStore {
  constructor({ dir, file } = {}) {
    this.dir = dir || path.join(os.homedir(), ".local", "share", "offsec-browser");
    this.file = file || path.join(this.dir, "vault.json");
    this.entries = [];
    this.#load();
  }

  #load() {
    if (!existsSync(this.file)) return;
    try {
      const parsed = JSON.parse(readFileSync(this.file, "utf8"));
      if (Array.isArray(parsed)) this.entries = parsed;
    } catch {
      // Corrupt file: start fresh rather than crash the server. The store says
      // so on the next save (atomic replace).
      this.entries = [];
    }
  }

  #save() {
    mkdirSync(this.dir, { recursive: true });
    const tmp = `${this.file}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.entries, null, 1), { mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, this.file); // atomic: readers never see a half file
  }

  static #normHost(host) {
    return String(host || "")
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .replace(/\/.*$/, "");
  }

  static #clean(entry) {
    const host = CredentialStore.#normHost(entry.host);
    const name = String(entry.name || "").trim();
    if (!host || !name) throw new Error("vault entry needs a host and a name.");
    if (typeof entry.value !== "string") throw new Error("vault entry needs a string value.");
    return {
      host,
      name,
      value: entry.value,
      notes: entry.notes ? String(entry.notes).slice(0, 300) : "",
      added: entry.added || new Date().toISOString(),
    };
  }

  put(entry) {
    const clean = CredentialStore.#clean(entry);
    const at = this.entries.findIndex(
      (e) => e.host === clean.host && e.name === clean.name,
    );
    if (at >= 0) this.entries[at] = { ...clean, added: this.entries[at].added };
    else {
      this.entries.push(clean);
      while (this.entries.length > MAX_ENTRIES) this.entries.shift();
    }
    this.#save();
    return clean;
  }

  list({ host } = {}) {
    const h = host ? CredentialStore.#normHost(host) : null;
    return this.entries.filter((e) => !h || e.host === h || e.host.endsWith(`.${h}`));
  }

  get({ host, name }) {
    const h = host ? CredentialStore.#normHost(host) : null;
    return this.entries.find(
      (e) =>
        (!h || e.host === h) &&
        (!name || e.name === String(name).trim()),
    ) || null;
  }

  remove({ host, name }) {
    const h = host ? CredentialStore.#normHost(host) : null;
    const before = this.entries.length;
    this.entries = this.entries.filter(
      (e) =>
        !((!h || e.host === h) &&
          (!name || e.name === String(name).trim())),
    );
    const removed = before - this.entries.length;
    if (removed) this.#save();
    return removed;
  }
}