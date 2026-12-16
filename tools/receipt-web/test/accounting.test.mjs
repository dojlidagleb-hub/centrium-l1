import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { UNIT, formatCRX, parseCRX, inspectPlan, settle, liability, bit } from "../src/accounting.mjs";
import { readPlan } from "../src/verify.mjs";

const bytes = readFileSync(new URL("../../../test-vectors/centrium_protocol_vectors.json", import.meta.url));
const transcript = JSON.parse(bytes);
const plan = readPlan(Buffer.from(transcript.plan, "hex"));

test("liability and tie-breaking use the shared Rust/Kotlin cases", () => {
  for (const { sources, inside, recipients, total } of transcript.liability) {
    assert.deepEqual(liability(plan.vertices, sources), { inside, recipients, total: BigInt(total) });
  }
});

test("additional routes can release collateral without a second credit", () => {
  const direct = settle(plan, [6, 8, 0, 0]);
  const second = settle(plan, [6, 8, 8, 0]);
  const closed = settle(plan, [6, 8, 0, 0], true);
  assert.deepEqual([direct.paid, direct.locked, direct.refunded], [4n,7n,5n].map(v => v * UNIT));
  assert.deepEqual([second.paid, second.locked, second.refunded], [4n,0n,12n].map(v => v * UNIT));
  assert.deepEqual([closed.paid, closed.locked, closed.refunded], [11n,0n,5n].map(v => v * UNIT));
  assert.throws(() => settle(plan, [0,8,0,0]), /prefix/);
  assert.throws(() => settle(plan, [8,0,0,0]), /authorized/);
  assert.throws(() => inspectPlan(plan.vertices.slice(0, 3)), /direction/);
  assert.throws(() => inspectPlan([plan.vertices[0], ...plan.vertices]), /more than once/);
});

test("the exact reserve equals brute force over path unions for all four-vertex DAGs", () => {
  let cases = 0;
  for (let code = 0; code < 64; ++code) {
    let k = 0;
    const vertices = [0,1,2,3].map(i => {
      let outgoing = 0;
      for (let j=i+1; j<4; j++) if (code & bit(k++)) outgoing |= bit(j);
      return { account: String(i), outgoing, weight: [0n,9n,7n,4n][i] * UNIT };
    });
    if (vertices.reduce((acc, v) => acc | v.outgoing, 1) !== 15) continue;
    const graph = inspectPlan(vertices);
    const states = new Map();
    function visit(seen) {
      const composite = seen.join("/");
      if (states.has(composite)) return;
      states.set(composite, seen);
      // Any reached vertex may forward along one more permitted edge.
      const reached = seen.reduce((a,b) => a | b, 1);
      for (let v=0; v<4; ++v) if (reached & bit(v)) {
        for (let j=v+1; j<4; ++j) if (vertices[v].outgoing & bit(j)) {
          const next = seen.slice();
          next[v] |= bit(j);
          visit(next);
        }
      }
    }
    visit([0,0,0,0]);
    for (const observed of states.values()) {
      let maximum = 0n;
      for (const continuation of states.values()) {
        if (observed.some((mask,i) => mask & ~continuation[i])) continue;
        const terminalSum = vertices.reduce((sum, v, i) =>
          sum + (!continuation[i] && continuation.some(m => m & bit(i)) ? v.weight : 0n), 0n);
        if (terminalSum > maximum) maximum = terminalSum;
      }
      const status = settle(graph, observed);
      assert.equal(status.locked + status.paid, maximum);
      assert.equal(status.refunded + maximum, graph.initial.total);
      cases++;
    }
  }
  assert.ok(cases > 100);
});

test("the UI preserves all nine decimal places and rejects approximate numbers", () => {
  for (const amount of [1n, 9n, 177_003_000n, UNIT, 17n * UNIT + 1n, 1000n * UNIT]) {
    assert.equal(parseCRX(formatCRX(amount)), amount);
  }
  for (const s of ["", "-2", "+2", "1,5", "0", "01", "0.0000000001", "1000.000000001", "2e3"]) {
    assert.throws(() => parseCRX(s));
  }
});
