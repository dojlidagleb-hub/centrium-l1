// Standalone CFW1 verifier. No network, RPC JSON, device clock or private keys.
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex as hex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { bit, check, inspectPlan, settle } from "./accounting.mjs";

export const MAX_FILE = 700_000;
const MAX_LONG = (1n << 63n) - 1n;
const ascii = (s) => new TextEncoder().encode(s);
const byte = (v) => Uint8Array.of(v);
const equalBytes = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const hash = (...chunks) => sha256(concatBytes(...chunks));
const wide = (...chunks) => sha512(concatBytes(...chunks));

function le32(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}
function le64(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
}
function uint(n) {
  const bytes = [];
  while (n >= 128n) {
    bytes.push(128 | Number(n & 127n));
    n >>= 7n;
  }
  return Uint8Array.of(...bytes, Number(n));
}
function hex32(text, label) {
  check(typeof text === "string" && /^[a-fA-F0-9]{64}$/.test(text), label + " must be 64 hex digits.");
  return hexToBytes(text);
}

class Reader {
  constructor(bytes, magic) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
    this.at = 0;
    if (magic) check(equalBytes(this.take(4), ascii(magic)), "Expected a " + magic + " record.");
  }
  take(n) {
    check(n >= 0 && n <= this.left, "The file ends inside a field.");
    const start = this.at;
    this.at += n;
    return this.bytes.subarray(start, this.at);
  }
  get left() { return this.bytes.length - this.at; }
  u8() { return this.take(1)[0]; }
  u16() { this.take(2); return this.view.getUint16(this.at - 2); }
  u64() {
    this.take(8);
    const v = this.view.getBigUint64(this.at - 8);
    check(v <= MAX_LONG, "Number exceeds the mobile profile.");
    return v;
  }
  done() { check(this.left === 0, "Unexpected bytes after a record."); }
}

function readCommittee(input, pin) {
  const chain = input.u64(), n = input.u8();
  check(n >= 4 && n <= 128, "Invalid validator count.");
  const keys = Array.from({ length: n }, () => input.take(1984));
  const fingerprint = hash(ascii("CRX-COMMITTEE-1"), input.bytes.subarray(4, input.at));
  check(equalBytes(fingerprint, pin), "Committee fingerprint mismatch.");
  const classical = new Set(), pq = new Set();
  for (const key of keys) {
    const ed = key.subarray(0, 32);
    // Strict registration, but ZIP-215 for the vote equation as in centrium-crypto.
    let valid;
    try {
      const point = ed25519.Point.fromBytes(ed, false);
      valid = !point.isSmallOrder() && equalBytes(ed, point.toBytes());
    } catch {
      valid = false;
    }
    check(valid, "Invalid Ed25519 registration key.");
    classical.add(hex(ed));
    pq.add(hex(key.subarray(32)));
  }
  check(classical.size === n && pq.size === n, "Repeated committee key.");
  return { chain, keys, n };
}

function readFinality(input, committee) {
  const { keys, chain, n } = committee;
  const header = input.take(144), h = new Reader(header);
  const height = h.u64();
  check(height > 0n, "Block height must be positive.");
  h.take(32);
  const timestamp = h.u64();
  const stateRoot = h.take(32);
  const block = hash(ascii("CRX-BLK"), header);
  const view = input.u64(), parent = input.u64();
  check(parent < view, "Invalid Simplex round.");
  const count = input.u8();
  check(count >= n - Math.floor((n - 1) / 3) && count <= n, "Missing a finalization quorum.");
  const domain = ascii("CENTRIUM-SIMPLEX-V01_FINALIZE");
  const message = concatBytes(le32(domain.length), domain, byte(0), uint(view), uint(parent), block);
  const indices = [];
  for (let slot = 0; slot < count; ++slot) {
    const index = input.u8();
    check(index < n && (!slot || index > indices[slot - 1]), "Repeated or unordered validator vote.");
    indices.push(index);
    const key = keys[index];
    const edSig = input.take(64), mlSig = input.take(3309);
    const keyHash = wide(byte(1), key).subarray(0, 32);
    const pre = wide(ascii("CENTRIUM-V3.1.1\0"), byte(2), le64(chain), byte(1),
                     keyHash, le32(message.length), message);
    check(ed25519.verify(edSig, pre, key.subarray(0, 32), { zip215: true }),
          "Ed25519 finalization signature failed.");
    const chained = wide(ascii("CENTRIUM-CHAIN-PQ"), pre, edSig);
    check(ml_dsa65.verify(mlSig, chained, key.subarray(32)), "ML-DSA-65 finalization signature failed.");
  }
  return { height, timestamp, stateRoot, block: hex(block), view, parent, indices };
}

function checkInclusion(input, state, closed, id, expectedRoot) {
  const key = concatBytes(ascii(closed ? "cf1/closed/" : "cf1/live/"), id);
  const leaf = hash(ascii("CRX-STATE-LEAF"), le32(4), ascii("meta"), le32(key.length), key,
                    le32(state.length), state);
  let root = hash(byte(0), leaf);
  const depth = input.u8();
  check(depth <= 64 && input.left === depth * 33, "Invalid Merkle path length.");
  for (let i = 0; i < depth; ++i) {
    const side = input.u8(), sibling = input.take(32);
    check(side < 2, "Invalid Merkle sibling direction.");
    root = side === 1 ? hash(byte(1), sibling, root) : hash(byte(1), root, sibling);
  }
  input.done();
  check(equalBytes(root, expectedRoot), "The Merkle proof does not match the signed block.");
  return depth;
}

export function readPlan(bytes) {
  const r = new Reader(bytes, "CFP1");
  const chain = r.u64(), nonce = r.u64(), deadline = r.u64(), reserve = r.u64();
  const n = r.u8();
  check(n >= 2 && n <= 12 && r.left === n * 42 && deadline > 0n, "Invalid plan shape or deadline.");
  const vertices = Array.from({ length: n }, () => ({
    account: hex(r.take(32)), weight: r.u64(), outgoing: r.u16()
  }));
  const plan = inspectPlan(vertices);
  check(plan.initial.total === reserve, "Plan reserve is not exact.");
  return { ...plan, chain, nonce, deadline, reserve };
}

function checkBinding(bytes, id, i, allowed) {
  const row = new Reader(bytes, "CFB1");
  check(equalBytes(row.take(32), id) && row.u8() === i, "Binding belongs to another plan or vertex.");
  const point = row.take(65);
  check(point[0] === 4, "Expected an uncompressed device key.");
  const seen = new Set();
  for (let j = 0; j < 12; ++j) {
    if (!(allowed & bit(j))) continue;
    const openingHash = row.take(32);
    const commitment = hex(openingHash);
    check(openingHash.some(x => x !== 0) && !seen.has(commitment), "Invalid or repeated commitment.");
    seen.add(commitment);
  }
  const sig = row.take(64);
  row.done();
  check(p256.verify(sig, bytes.subarray(0, -64), point, { prehash: true, lowS: true, format: "compact" }),
        "P-256 device binding signature failed.");
  return hex(point);
}

function readBook(input, committee, finality) {
  const size = input.u16();
  check(size >= 144 && size <= 4708, "Invalid state record size.");
  const value = input.take(size), book = new Reader(value, "CFS1");
  const locked = book.u64(), flag = book.u8();
  check(flag <= 1, "Invalid closure flag.");
  const closed = flag === 1;
  const planBytes = book.take(book.u16()), id = hash(planBytes);
  const depth = checkInclusion(input, value, closed, id, finality.stateRoot);
  const plan = readPlan(planBytes);
  check(plan.chain === committee.chain && closed === (finality.height >= plan.deadline),
        "Network or closing height does not match.");
  const edges = [], devices = new Set();
  for (const [i, v] of plan.vertices.entries()) {
    edges.push(book.u16());
    const row = book.take(book.u16());
    if (!row.length) continue;
    check(!closed && row.length <= 518, "Unexpected device binding.");
    const device = checkBinding(row, id, i, v.outgoing);
    check(!devices.has(device), "A device key was registered twice.");
    devices.add(device);
  }
  book.done();
  const ready = devices.size === edges.length;
  check(closed || ready || edges.every(m => m === 0), "Premature presentation.");
  const totals = settle(plan, edges, closed);
  check(totals.locked === locked, "Stored reserve does not match the edges.");
  return { depth, plan, id, closed, ready, edges, totals, bindings: devices.size };
}

// Optional expectations are always supplied by the caller, never by the CFW1 file.
export function verify(raw, expected) {
  check(raw instanceof Uint8Array && raw.length <= MAX_FILE, "Receipt must be at most 700,000 bytes.");
  const pin = hex32(expected?.pin, "Committee fingerprint");
  const input = new Reader(raw, "CFW1");
  const committee = readCommittee(input, pin);
  const finality = readFinality(input, committee);
  const record = readBook(input, committee, finality);
  const { id, plan, totals } = record;
  if (expected.chain !== undefined) check(committee.chain === expected.chain, "Unexpected network.");
  if (expected.plan !== undefined) {
    check(equalBytes(id, hex32(expected.plan, "Plan ID")), "The receipt is for another plan.");
  }
  if (expected.minHeight !== undefined) {
    check(typeof expected.minHeight === "bigint" && expected.minHeight > 0n &&
          finality.height >= expected.minHeight, "Block is below the required height.");
  }
  const credits = [];
  for (const [i, v] of plan.vertices.entries()) {
    if (!(totals.paidMask & bit(i))) continue;
    const digest = hash(ascii("CRX-FRONTIER-CREDIT-1"), pin, id, hexToBytes(v.account));
    credits.push({ account: v.account, amount: v.weight, credit_id: hex(digest) });
  }
  let matched = null;
  if (expected.recipient !== undefined || expected.amount !== undefined) {
    check(expected.plan !== undefined && typeof expected.amount === "bigint" && expected.amount > 0n,
          "An order requires a plan ID, recipient and exact positive amount.");
    const payee = hex(hex32(expected.recipient, "Recipient"));
    const credit = credits.find(c => c.account === payee && c.amount === expected.amount);
    check(credit, "The expected credit is absent or the amount differs.");
    matched = credit.credit_id;
  }
  return {
    plan: hex(id), chain: committee.chain, height: finality.height, block: finality.block,
    signers: finality.indices.length, committee: committee.n, closed: record.closed,
    locked: totals.locked, refunded: totals.refunded, credits, matched_credit_id: matched,
    detail: {
      pin: hex(pin), sha256: hex(hash(raw)), size: raw.length, stateRoot: hex(finality.stateRoot),
      view: finality.view, voteIndices: finality.indices, depth: record.depth, bindings: record.bindings,
      ready: record.ready, vertices: plan.vertices, edges: record.edges, deadline: plan.deadline,
      initial: plan.initial, ...totals,
    }
  };
}
