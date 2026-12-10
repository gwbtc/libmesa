// FileStore: the node implementation of the MesaHost store interface
// (doc/26 §5.4.8). One JSON file per world holds checkpoint, revision and
// records, so a commit is atomic: write a temporary file, fsync it, rename it
// over the old one, fsync the directory (as mesa-peer.rs `persist` does). The
// identity is a separate file written the same way, with exclusive create.
import fs from "node:fs/promises";
import path from "node:path";
import { BUNDLE_FORMAT, STALE_EXPORT, checkEnvelope, fromHex, parseBundle, sameRevisions, toHex } from "../../web/mesa-host.js";

async function fsyncDir(dir) {
  const h = await fs.open(dir, "r");
  try {
    await h.sync();
  } finally {
    await h.close();
  }
}

async function writeTemp(file, json) {
  const tmp = `${file}.pending`;
  const h = await fs.open(tmp, "w");
  try {
    await h.writeFile(JSON.stringify(json));
    await h.sync();
  } finally {
    await h.close();
  }
  return tmp;
}

async function readJson(file) {
  try {
    return JSON.parse(await fs.readFile(file, "utf8"));
  } catch (e) {
    if (e.code === "ENOENT") return null;
    throw e;
  }
}

export class FileStore {
  constructor(dir) {
    this.dir = dir;
  }

  static async open(dir) {
    await fs.mkdir(dir, { recursive: true });
    return new FileStore(dir);
  }

  identityFile() {
    return path.join(this.dir, "identity.json");
  }

  worldFile(key) {
    return path.join(this.dir, `world-${encodeURIComponent(key)}.json`);
  }

  async loadIdentity() {
    return readJson(this.identityFile());
  }

  /** Add-only: rejects if an identity exists. */
  async saveIdentity(envelope) {
    const file = this.identityFile();
    const tmp = await writeTemp(file, checkEnvelope(envelope));
    try {
      await fs.link(tmp, file); // atomic exclusive create
    } finally {
      await fs.unlink(tmp);
    }
    await fsyncDir(this.dir);
  }

  async loadWorld(key) {
    const w = await readJson(this.worldFile(key));
    return w ? { checkpoint: fromHex(w.checkpoint), revision: w.revision } : null;
  }

  async commit(key, { baseRevision, revision, checkpoint, record, payload }) {
    const file = this.worldFile(key);
    const w = (await readJson(file)) ?? { key, checkpoint: "", revision: 0, records: [] };
    if (w.revision !== baseRevision) {
      throw new Error(`commit CAS failed: stored ${w.revision}, base ${baseRevision}`);
    }
    w.checkpoint = toHex(checkpoint);
    w.revision = revision;
    w.records.push({ revision, record, payload: payload ? toHex(payload) : null });
    const tmp = await writeTemp(file, w);
    await fs.rename(tmp, file);
    await fsyncDir(this.dir);
  }

  /** Records with payloads as Uint8Array (or null). */
  async records(key) {
    const w = await readJson(this.worldFile(key));
    return (w?.records ?? []).map((r) => ({
      revision: r.revision,
      record: r.record,
      payload: r.payload == null ? null : fromHex(r.payload),
    }));
  }

  async worldKeys() {
    const out = [];
    for (const f of await fs.readdir(this.dir)) {
      const m = /^world-(.*)\.json$/.exec(f);
      if (m) out.push(decodeURIComponent(m[1]));
    }
    return out.sort();
  }

  async exportBundle() {
    const identity = await this.loadIdentity();
    if (!identity) throw new Error("no identity to export");
    const worlds = {};
    for (const key of await this.worldKeys()) {
      const w = await readJson(this.worldFile(key));
      worlds[key] = { checkpoint: w.checkpoint, revision: w.revision, records: w.records };
    }
    return { format: BUNDLE_FORMAT, identity, worlds };
  }

  /** Import into an empty store only. Worlds first, identity last. */
  async importBundle(bundle) {
    const b = parseBundle(bundle);
    if (await this.loadIdentity()) throw new Error("this store already holds an identity");
    for (const [key, w] of Object.entries(b.worlds)) {
      const file = this.worldFile(key);
      if (await readJson(file)) throw new Error(`world ${key} already exists`);
      const tmp = await writeTemp(file, { key, checkpoint: w.checkpoint, revision: w.revision, records: w.records });
      await fs.rename(tmp, file);
    }
    await fsyncDir(this.dir);
    await this.saveIdentity(b.identity);
  }

  /** As IndexedDbStore: `expect` ({key: revision}) refuses a store that changed after the export. */
  async deleteAll({ expect } = {}) {
    const keys = await this.worldKeys();
    if (expect) {
      const current = {};
      for (const key of keys) current[key] = (await readJson(this.worldFile(key)))?.revision;
      if (!sameRevisions(current, expect)) throw new Error(STALE_EXPORT);
    }
    for (const key of keys) await fs.rm(this.worldFile(key), { force: true });
    await fs.rm(this.identityFile(), { force: true });
    await fsyncDir(this.dir);
    return keys;
  }
}
