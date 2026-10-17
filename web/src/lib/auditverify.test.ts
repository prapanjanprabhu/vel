// @vitest-environment node
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseBundle, verifyBundle, type Bundle } from "./auditverify";

// Produced by the Go implementation (pkg/auditlog, `UPDATE_GOLDEN=1 go test ./auditlog`). If this test fails the two
// implementations disagree about the hash encoding or the Merkle tree.
const golden = readFileSync(new URL("../../../pkg/auditlog/testdata/bundle_vector.json", import.meta.url), "utf8");

const clone = (): Bundle => JSON.parse(golden) as Bundle;

describe("verifyBundle against the Go golden vector", () => {
  it("accepts the genuine bundle (non-ASCII actor included)", async () => {
    const v = await verifyBundle(parseBundle(golden));
    expect(v).toMatchObject({ entryHashOk: true, inBatchOk: true, ots: "none" });
  });

  it.each([
    ["action", (b: Bundle) => (b.entry.action = "monitor.delete")],
    ["actor", (b: Bundle) => (b.entry.actor_id = "mallory")],
    ["time", (b: Bundle) => (b.entry.at = "2026-10-17T12:20:00.987655Z")],
    ["payload", (b: Bundle) => (b.entry.payload_b64 = "eA==")],
    ["entry hash", (b: Bundle) => (b.entry.entry_hash = "0".repeat(64))],
  ])("detects a changed %s", async (_name, mutate) => {
    const b = clone();
    mutate(b);
    expect((await verifyBundle(b)).entryHashOk).toBe(false);
  });

  it.each([
    ["root", (b: Bundle) => (b.batch.root = "1".repeat(64))],
    ["index", (b: Bundle) => (b.batch.leaf_index = 2)],
    ["path", (b: Bundle) => (b.batch.path[0] = "2".repeat(64))],
    ["short path", (b: Bundle) => (b.batch.path = b.batch.path.slice(0, 1))],
    ["leaf count", (b: Bundle) => (b.batch.leaf_count = 1)],
    ["index out of range", (b: Bundle) => (b.batch.leaf_index = 99)],
  ])("detects a changed %s", async (_name, mutate) => {
    const b = clone();
    mutate(b);
    const v = await verifyBundle(b);
    expect(v.entryHashOk).toBe(true);
    expect(v.inBatchOk).toBe(false);
  });

  it("compares an attached OpenTimestamps proof with the batch root", async () => {
    const b = clone();
    // header + version 1 + SHA-256 marker + the batch root, then a pending attestation (content not checked here)
    const magic = Buffer.concat([Buffer.from([0x00]), Buffer.from("OpenTimestamps"), Buffer.from([0, 0]), Buffer.from("Proof"), Buffer.from([0, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94, 0x01, 0x08])]);
    b.ots_base64 = Buffer.concat([magic, Buffer.from(b.batch.root, "hex")]).toString("base64");
    expect((await verifyBundle(b)).ots).toBe("matches");
    b.ots_base64 = Buffer.concat([magic, Buffer.alloc(32, 7)]).toString("base64");
    expect((await verifyBundle(b)).ots).toBe("mismatch");
    b.ots_base64 = Buffer.from("not an ots file at all, definitely not").toString("base64");
    expect((await verifyBundle(b)).ots).toBe("unreadable");
    b.ots_base64 = "%%%";
    expect((await verifyBundle(b)).ots).toBe("unreadable");
  });
});

describe("parseBundle", () => {
  it("refuses anything that is not exactly a bundle", () => {
    const mutate = (f: (b: Bundle) => void) => {
      const b = clone();
      f(b);
      return JSON.stringify(b);
    };
    for (const text of [
      "",
      "not json",
      "null",
      "[]",
      JSON.stringify({ version: 2 }),
      mutate((b) => (b.entry.tenant_id = "{" + b.entry.tenant_id + "}")),
      mutate((b) => (b.entry.tenant_id = b.entry.tenant_id.toUpperCase().replace(/[0-9]/g, "A"))),
      mutate((b) => (b.entry.seq = 0)),
      mutate((b) => (b.entry.seq = 1.5)),
      mutate((b) => (b.entry.at = "2026-10-17T12:20:00Z")),
      mutate((b) => (b.entry.at = "2026-10-17T12:20:00.987654+00:00")),
      mutate((b) => (b.entry.prev_hash = "xyz")),
      mutate((b) => (b.batch.root = "AB".repeat(32))),
      mutate((b) => (b.batch.path = new Array(65).fill("0".repeat(64)) as string[])),
      mutate((b) => (b.batch.leaf_count = "6" as unknown as number)),
      mutate((b) => (b.entry.action = 5 as unknown as string)),
      "x".repeat(2_000_000),
    ]) {
      expect(() => parseBundle(text)).toThrow();
    }
  });
});
