// Offline verification of an audit proof bundle in the browser. Mirrors pkg/auditlog (Go): the entry hash
// encoding of migration 0007, RFC 6962 Merkle leaves/nodes and the RFC 9162 inclusion check. Nothing here talks to
// a server; the bundle is the only input. A golden vector produced by the Go code is checked in the unit tests.

const te = new TextEncoder();

export interface EntryJSON {
  tenant_id: string;
  seq: number;
  at: string;
  actor_kind: string;
  actor_id: string;
  action: string;
  resource: string;
  payload_b64?: string;
  prev_hash: string;
  entry_hash: string;
}

export interface Bundle {
  version: number;
  entry: EntryJSON;
  batch: { hour: string; root: string; leaf_count: number; leaf_index: number; path: string[] };
  ots_base64?: string;
}

export interface Verdict {
  entryHashOk: boolean;
  inBatchOk: boolean;
  root: string;
  ots: "none" | "matches" | "mismatch" | "unreadable";
}

const HEX64 = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const AT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
// The 31-byte OpenTimestamps header, the major version and the SHA-256 operation marker.
const OTS_MAGIC = Uint8Array.from([0x00, ...te.encode("OpenTimestamps"), 0x00, 0x00, ...te.encode("Proof"), 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94, 0x01, 0x08]);

export function hexToBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function bytesToHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

async function sha256(b: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", b as BufferSource));
}

/** Length-prefixed text: byte length, a colon, the text (vel_lp in SQL). */
function lp(s: string): string {
  return `${te.encode(s).length}:${s}`;
}

function b64ToBytes(s: string): Uint8Array {
  const bin = atob(s);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export async function entryHash(e: EntryJSON): Promise<string> {
  const text = lp(e.tenant_id) + lp(String(e.seq)) + lp(e.at) + lp(e.actor_kind) + lp(e.actor_id) + lp(e.action) + lp(e.resource);
  const payload = e.payload_b64 ? b64ToBytes(e.payload_b64) : new Uint8Array();
  return bytesToHex(await sha256(concat(hexToBytes(e.prev_hash), te.encode(text), payload)));
}

export async function leafHash(tenantId: string, seq: number, entry: string): Promise<Uint8Array> {
  const seqBytes = new Uint8Array(8);
  new DataView(seqBytes.buffer).setBigUint64(0, BigInt(seq));
  return sha256(concat(Uint8Array.of(0x00), hexToBytes(tenantId.replace(/-/g, "")), seqBytes, hexToBytes(entry)));
}

async function node(l: Uint8Array, r: Uint8Array): Promise<Uint8Array> {
  return sha256(concat(Uint8Array.of(0x01), l, r));
}

/** RFC 9162 section 2.1.3.2. */
export async function verifyInclusion(leaf: Uint8Array, index: number, size: number, path: Uint8Array[], root: Uint8Array): Promise<boolean> {
  if (!Number.isInteger(index) || !Number.isInteger(size) || index < 0 || size <= 0 || index >= size) return false;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of path) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = await node(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      r = await node(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && bytesToHex(r) === bytesToHex(root);
}

/** Parses untrusted text into a bundle, refusing anything that is not exactly the documented shape. */
export function parseBundle(text: string): Bundle {
  if (text.length > 1_000_000) throw new Error("The file is too large to be a proof bundle.");
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("That is not valid JSON.");
  }
  const o = raw as Partial<Bundle> | null;
  const e = o?.entry;
  const b = o?.batch;
  if (!o || o.version !== 1 || !e || !b) throw new Error("That is not a Vel audit proof bundle (version 1).");
  const bad = (m: string) => new Error(`Invalid bundle: ${m}.`);
  if (typeof e.tenant_id !== "string" || !UUID.test(e.tenant_id)) throw bad("tenant_id");
  if (!Number.isSafeInteger(e.seq) || e.seq < 1) throw bad("seq");
  if (typeof e.at !== "string" || !AT.test(e.at)) throw bad("at");
  for (const k of ["actor_kind", "actor_id", "action", "resource"] as const) if (typeof e[k] !== "string") throw bad(k);
  if (e.payload_b64 !== undefined && (typeof e.payload_b64 !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(e.payload_b64))) throw bad("payload_b64");
  for (const k of ["prev_hash", "entry_hash"] as const) if (typeof e[k] !== "string" || !HEX64.test(e[k])) throw bad(k);
  if (typeof b.root !== "string" || !HEX64.test(b.root)) throw bad("root");
  if (!Number.isSafeInteger(b.leaf_count) || !Number.isSafeInteger(b.leaf_index)) throw bad("leaf numbers");
  if (!Array.isArray(b.path) || b.path.length > 64 || b.path.some((p) => typeof p !== "string" || !HEX64.test(p))) throw bad("path");
  if (o.ots_base64 !== undefined && typeof o.ots_base64 !== "string") throw bad("ots_base64");
  return o as Bundle;
}

export async function verifyBundle(b: Bundle): Promise<Verdict> {
  const v: Verdict = { entryHashOk: false, inBatchOk: false, root: b.batch.root, ots: "none" };
  v.entryHashOk = (await entryHash(b.entry)) === b.entry.entry_hash;
  if (!v.entryHashOk) return v;
  const leaf = await leafHash(b.entry.tenant_id, b.entry.seq, b.entry.entry_hash);
  v.inBatchOk = await verifyInclusion(leaf, b.batch.leaf_index, b.batch.leaf_count, b.batch.path.map(hexToBytes), hexToBytes(b.batch.root));
  if (b.ots_base64) {
    try {
      const ots = b64ToBytes(b.ots_base64);
      const header = ots.subarray(0, OTS_MAGIC.length);
      if (ots.length < OTS_MAGIC.length + 32 || header.some((x, i) => x !== OTS_MAGIC[i])) v.ots = "unreadable";
      else v.ots = bytesToHex(ots.subarray(OTS_MAGIC.length, OTS_MAGIC.length + 32)) === b.batch.root ? "matches" : "mismatch";
    } catch {
      v.ots = "unreadable";
    }
  }
  return v;
}
