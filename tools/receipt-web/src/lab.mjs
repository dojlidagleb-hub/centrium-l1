import { bit, formatCRX, inspectPlan, settle, UNIT } from "./accounting.mjs";
import { $, node, numbers } from "./display.mjs";

const names = ["Sponsor", "Ben", "Dee", "Shop"];
const plan = inspectPlan(names.map((account, i) => ({
  account, weight: [0n, 9n, 7n, 4n][i] * UNIT, outgoing: [6, 8, 8, 0][i]
})));

export function setupLab() {
  const buttons = document.querySelectorAll("[data-route]");
  const edges = [0, 0, 0, 0];
  const history = [];
  let closed = false;
  const refresh = () => {
    const summary = settle(plan, edges, closed);
    for (const [i, j] of [[0,1],[0,2],[1,3],[2,3]]) {
      $("edge" + i + j).classList.toggle("sent", Boolean(edges[i] & bit(j)));
      $("node" + j).classList.toggle("settled", Boolean(summary.paidMask & bit(j)));
    }
    buttons.forEach(button => {
      const route = button.dataset.route;
      const i = Number(route[0]);
      button.disabled = closed || Boolean(route.length === 1 ? edges[0] & bit(i) : edges[i] & bit(3));
    });
    $("close").disabled = closed;
    $("reset").disabled = !history.length;
    const output = $("lab-output");
    output.replaceChildren(node("span", closed ? "Simulated close" : "Simulated plan", "flag waiting"));
    numbers(output, summary, plan.initial.total);
    const paid = names.filter((_, i) => summary.paidMask & bit(i));
    output.append(node("h3", paid.length ? "Paid to " + paid.join(" and ") : "No payments yet"));
    const pending = names.filter((_, i) => summary.terminals & ~summary.paidMask & bit(i));
    const both = Boolean(edges[1] && edges[2]);
    let caption;
    if (closed) {
      caption = "At expiry, every remaining terminal gets its face value once. The rest returns to the sponsor.";
    } else if (both) {
      caption = "Both paths end at one shop. It receives 4 CRX once. No other payment remains possible.";
    } else if (summary.paidMask) {
      caption = "The shop cannot forward, so its credit is final. The other branch can still reach the shop or stop earlier.";
    } else if (pending.length) {
      caption = "Ben and Dee can forward. A direct claim must wait until the plan closes.";
    } else {
      caption = "Try Ben → Shop. Then send a second path through Dee to the same shop. Watch the refund increase without a second payment.";
    }
    output.append(node("p", caption));
    if (pending.length) output.append(node("p", "Waiting at this point — " + pending.join(" and "), "note"));
    if (summary.remaining) {
      const covered = names.filter((_, i) => summary.remaining.recipients & bit(i));
      output.append(node("h3", "Largest possible payout"),
        node("p", covered.join(" + ") + " · " + formatCRX(summary.remaining.total) + " CRX including amounts paid."));
    }
    if (history.length) {
      const list = node("ol");
      history.forEach(event => list.append(node("li", event)));
      output.append(node("h3", "Events"), list);
    }
    output.append(node("p", "What-if calculation only. No payment is submitted.", "note"));
  };
  buttons.forEach(button => {
    button.onclick = () => {
      if (closed || button.disabled) return;
      const route = button.dataset.route.split("").map(Number);
      let from = 0;
      for (const to of route) { edges[from] |= bit(to); from = to; }
      history.push([0, ...route].map(i => names[i]).join(" → "));
      refresh();
    };
  });
  $("close").onclick = () => { closed = true; history.push("Closing block"); refresh(); };
  $("reset").onclick = () => { closed = false; edges.fill(0); history.length = 0; refresh(); };
  refresh();
}
