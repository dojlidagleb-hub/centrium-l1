// Integer-only Frontier v1 accounting shared by the verifier and the route lab.
export const UNIT = 1_000_000_000n;
export const CAP = 1_000n * UNIT;
export const bit = (i) => 1 << i;

export function check(predicate, why) {
  if (!predicate) throw new Error(why);
}

export function formatCRX(amount) {
  const fraction = String(amount % UNIT).padStart(9, "0").replace(/0+$/, "");
  return String(amount / UNIT) + (fraction ? "." + fraction : "");
}

export function parseCRX(s) {
  check(typeof s === "string" && /^(0|[1-9][0-9]{0,3})(\.[0-9]{1,9})?$/.test(s),
        "Enter a positive CRX amount with at most nine decimal places.");
  const [whole, fraction = ""] = s.split(".");
  const amount = BigInt(whole) * UNIT + BigInt(fraction.padEnd(9, "0"));
  check(amount > 0n && amount <= CAP, "Amount is outside the plan limit.");
  return amount;
}

export function weight(vertices, mask) {
  let total = 0n;
  for (let i = 0; i < vertices.length; ++i) {
    if (mask & bit(i)) total += vertices[i].weight;
  }
  return total;
}

// Enumeration in numeric order gives the same tie breaker as Rust and Kotlin.
// Each selected non-root vertex needs a selected predecessor. Topological order
// ensures following those predecessors eventually reaches the root.
export function liability(vertices, required) {
  const bound = bit(vertices.length);
  check(vertices.length >= 2 && vertices.length <= 12 && Number.isInteger(required)
        && required > 0 && required < bound && (required & 1), "Invalid source set.");
  let best;
  for (let inside = 1; inside < bound; inside += 2) {
    if ((inside & required) !== required) continue;
    let heads = 0;
    for (let i = 0; i < vertices.length; ++i) {
      if (inside & bit(i)) heads |= vertices[i].outgoing;
    }
    if (inside & ~(heads | 1)) continue;
    const recipients = heads & ~inside;
    const total = weight(vertices, recipients);
    if (!best || best.total < total) best = { inside, recipients, total };
  }
  check(best, "No feasible reserve.");
  return best;
}

export function inspectPlan(vertices) {
  const n = vertices.length;
  check(n >= 2 && n <= 12, "A plan must contain 2–12 accounts.");
  const accounts = new Set();
  let reached = 1, sinks = 0;
  for (const [i, node] of vertices.entries()) {
    const { account, weight: value, outgoing } = node;
    check(!accounts.has(account), "A plan account occurs more than once.");
    accounts.add(account);
    check(reached & bit(i), "An account is unreachable.");
    check(typeof value === "bigint" && (i ? value > 0n && value <= CAP : value === 0n),
          "Invalid plan amount.");
    const allowed = bit(n) - bit(i + 1);
    check(Number.isInteger(outgoing) && outgoing === (outgoing & allowed), "Invalid plan direction.");
    if (!outgoing) sinks |= bit(i);
    if (i !== 0) {
      for (let j = i + 1; j < n; ++j) {
        if (outgoing & bit(j)) check(vertices[j].weight <= value, "A route increases in value.");
      }
    }
    reached |= outgoing;
  }
  const initial = liability(vertices, 1);
  check(initial.total >= 1_000_000n && initial.total <= CAP, "Reserve is outside testnet limits.");
  return { vertices, initial, sinks };
}

export function settle(plan, edges, closed = false) {
  const { vertices, initial, sinks } = plan;
  check(edges.length === vertices.length, "Wrong edge count.");
  let sources = 1, heads = 0, forks = 0;
  for (const [i, mask] of edges.entries()) {
    check(Number.isInteger(mask) && mask === (mask & vertices[i].outgoing), "An edge was never authorized.");
    if (!mask) continue;
    check((heads | 1) & bit(i), "A presented branch has no prefix.");
    sources |= bit(i);
    heads |= mask;
    if (mask & (mask - 1)) forks |= bit(i);
  }
  const terminals = heads & ~sources;
  const paidMask = closed ? terminals : terminals & sinks;
  const paid = weight(vertices, paidMask);
  const remaining = closed ? null : liability(vertices, sources);
  const locked = closed ? 0n : remaining.total - paid;
  const refunded = initial.total - paid - locked;
  check(locked >= 0n && refunded >= 0n, "Invalid reserve accounting.");
  return { sources, terminals, forks, paidMask, paid, locked, refunded, remaining };
}
