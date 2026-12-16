import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createHash } from "node:crypto";
import { verify, MAX_FILE } from "../src/verify.mjs";
import { UNIT } from "../src/accounting.mjs";

const file = name => readFileSync(new URL(name, import.meta.url));
const common = "../../../test-vectors/cfw1/";
const vectors = JSON.parse(file(common + "vectors.json"));
vectors.gatt = JSON.parse(file("../fixtures/gatt.json"));
const sample = name => new Uint8Array(file((name === "gatt" ? "../fixtures/" : common) + name + ".cfw"));
const pinOf = name => ({ pin: vectors[name].pin });

for (const [name, { pin, expected }] of Object.entries(vectors)) {
  test(name + " agrees with all fields of the Rust verifier", () => {
    const data = sample(name);
    const expectedOrder = name === "gatt"
      ? { plan: expected.plan, recipient: expected.credits[0].account, amount: 4n * UNIT, minHeight: 68n }
      : {};
    // Pass a non-zero offset view too. The backing buffer need not equal the file.
    const buffer = new Uint8Array(data.length + 4);
    buffer.set(data, 3);
    const { detail, ...core } = verify(buffer.subarray(3, -1), { pin, ...expectedOrder });
    assert.deepEqual(JSON.parse(JSON.stringify(core, (_, n) => typeof n === "bigint" ? Number(n) : n)), expected);
    assert.equal(detail.sha256, createHash("sha256").update(data).digest("hex"));
    assert.equal(detail.paid + core.refunded + core.locked, detail.initial.total);
    if (name === "gatt") assert.equal(detail.sha256, vectors.gatt.sha256);
  });
}

test("two blocks, one stable credit and two separate file hashes", () => {
  const a = verify(sample("block101"), pinOf("block101"));
  const b = verify(sample("block103"), pinOf("block103"));
  assert.notEqual(a.detail.sha256, b.detail.sha256);
  assert.notEqual(a.block, b.block);
  assert.deepEqual(a.credits, b.credits);
  assert.equal(a.detail.bindings, 3);
  assert.equal(a.detail.initial.total, 9n * UNIT);
});

test("same funded plan before and after a fork", () => {
  const a = verify(sample("ready"), pinOf("ready"));
  const b = verify(sample("receipt"), pinOf("receipt"));
  assert.equal(a.plan, b.plan);
  assert.equal(a.locked, 16n * UNIT);
  assert.equal(b.locked, 0n);
  assert.equal(a.detail.forks, 0);
  assert.equal(b.detail.forks, 1);
  assert.equal(a.detail.bindings, 4);
  assert.equal(b.detail.bindings, 0);
  assert.equal(b.detail.deadline, b.height);
  assert.equal(b.detail.paid, 11n * UNIT);
  assert.deepEqual(b.credits.map(c => c.amount), [7n * UNIT, 4n * UNIT]);
});

test("a valid receipt can miss local order requirements", () => {
  const raw = sample("receipt"), { pin, expected } = vectors.receipt;
  const order = { pin, plan: expected.plan, recipient: expected.credits[1].account, amount: 4n * UNIT };
  const a = verify(raw, { ...order, minHeight: 149n, chain: 17n });
  assert.equal(a.matched_credit_id, expected.credits[1].credit_id);
  for (const change of [
    { plan: "00".repeat(32) }, { plan: undefined }, { amount: undefined }, { amount: 0n },
    { amount: 4n * UNIT + 1n }, { recipient: "01".repeat(32) }, { recipient: undefined },
    { chain: 16n }, { minHeight: 150n }, { pin: vectors.gatt.pin }, { pin: " " }, { pin: null }
  ]) assert.throws(() => verify(raw, { ...order, ...change }));
});

test("bounded decoding and committee, signature and inclusion checks are independent", () => {
  const raw = sample("receipt"), opts = pinOf("receipt");
  const header = 13 + 4 * 1984;
  const votes = header + 144 + 16;
  const proof = votes + 1 + 3 * 3374;
  const modified = (offset, value = raw[offset] ^ 1) => {
    const out = raw.slice();
    out[offset] = value;
    return out;
  };
  const bad = [
    [modified(0), /CFW1/], [modified(11), /fingerprint/], [modified(12, 129), /validator/],
    [modified(13), /fingerprint/], [modified(header + 50), /Ed25519/],
    [modified(votes, 2), /quorum/], [modified(votes + 1, 4), /unordered/],
    [modified(votes + 1 + 3374, raw[votes + 1]), /unordered/],
    [modified(votes + 2), /Ed25519/], [modified(votes + 66 + 77), /ML-DSA-65/],
    [modified(proof + 6), /Merkle/], [modified(raw.length - 33, 2), /direction/],
    [modified(raw.length - 1), /Merkle/], [new Uint8Array(MAX_FILE + 1), /700,000/],
    [new Uint8Array([...raw, 0]), /length/]
  ];
  for (const [bytes, reason] of bad) assert.throws(() => verify(bytes, opts), reason);
  for (const end of [0, 3, 13, header - 1, header + 140, votes, votes + 2, proof - 1, raw.length - 1]) {
    assert.throws(() => verify(raw.subarray(0, end), opts));
  }
  assert.equal(verify(raw, opts).height, 149n);
});

test("even if a bad roster is pinned, invalid and duplicated keys are rejected", () => {
  const header = 13 + 4 * 1984;
  function withPin(raw) {
    const pin = createHash("sha256").update("CRX-COMMITTEE-1").update(raw.subarray(4, header)).digest("hex");
    return () => verify(raw, { pin });
  }
  const zero = sample("ready");
  zero.fill(0, 13, 45);
  assert.throws(withPin(zero), /registration/);
  for (const [from, to] of [[13, 45], [45, 1997]]) {
    const copy = sample("receipt");
    copy.copyWithin(from + 1984, from, to);
    assert.throws(withPin(copy), /Repeated committee key/);
  }
});
