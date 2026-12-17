import { formatCRX, bit } from "./accounting.mjs";

export const $ = id => document.getElementById(id);
export function node(tag, text, cls) {
  const out = document.createElement(tag);
  if (text !== undefined) out.textContent = text;
  if (cls) out.className = cls;
  return out;
}

export function digest(label, text) {
  const box = node("div", undefined, "digest");
  const line = node("div", undefined, "row");
  const control = node("button", "Copy", "copy");
  control.type = "button";
  control.setAttribute("aria-label", "Copy " + label);
  const data = node("code", text);
  control.onclick = async () => {
    try {
      await navigator.clipboard.writeText(text);
      control.textContent = "Copied";
    } catch {
      const range = document.createRange();
      range.selectNodeContents(data);
      const select = window.getSelection();
      select.removeAllRanges();
      select.addRange(range);
      control.textContent = "Selected";
    }
    setTimeout(() => { control.textContent = "Copy"; }, 1700);
  };
  line.append(node("span", label), control);
  box.append(line, data);
  return box;
}

export function numbers(dest, totals, reserve) {
  const amount = formatCRX(totals.paid);
  const heading = node("strong", amount + " ", amount.length > 7 ? "total long" : "total");
  heading.append(node("span", "CRX"));
  const bar = node("div", undefined, "bar");
  bar.setAttribute("aria-hidden", "true");
  const legend = node("div", undefined, "legend");
  for (const [label, value, cls] of [
    ["Paid", totals.paid, "paid"], ["Refunded", totals.refunded, "refund"], ["Locked", totals.locked, "locked"]
  ]) {
    const segment = node("i", undefined, cls);
    // Monetary values are always BigInt. Only the rounded visual ratio is a Number.
    segment.style.flexGrow = String(Number((value * 1_000_000n) / reserve));
    bar.append(segment);
    const item = node("div", undefined, cls);
    item.append(node("span", label), node("b", formatCRX(value)));
    legend.append(item);
  }
  dest.append(heading, node("p", "Paid from a " + formatCRX(reserve) + " CRX reserve"), bar, legend);
}

export function pending(title, reason) {
  $("result").className = "panel result pending";
  $("result").replaceChildren(node("span", "Local check", "flag waiting"),
    node("h2", title), node("p", reason));
  $("steps").hidden = true;
  $("announcement").textContent = title;
}

export function failure(reason, expectedMutation, restore) {
  const target = $("result");
  target.className = "panel result failure";
  const title = expectedMutation ? "Changed copy rejected" : "Verification failed";
  target.replaceChildren(node("span", "Rejected", "flag invalid"), node("h2", title),
    node("p", reason));
  if (expectedMutation) {
    target.append(node("p", "One bit of a sibling hash changed. The verifier computed a different root. The original receipt is intact."));
    const undo = node("button", "Verify the original", "button quiet");
    undo.onclick = restore;
    target.append(undo);
  }
  $("steps").hidden = true;
  $("announcement").textContent = title + ". " + reason;
}

export function showReceipt(result, isDemo, elapsed) {
  const { detail: d, height, credits, matched_credit_id: matched } = result;
  const target = $("result");
  target.className = "panel result";
  const label = isDemo ? "Sample verified" : matched ? "Expected credit verified" : "Receipt verified";
  const badge = node("div", undefined, "row");
  badge.append(node("span", label, "flag"), node("span", "Block " + height, "note"));
  target.replaceChildren(badge);
  numbers(target, d, d.initial.total);
  const status = result.closed ? "Closed" : d.ready ? "Open" : "Registering";
  target.append(node("p", "Network " + result.chain + "  ·  " + status + "  ·  Closing block " + d.deadline, "note"));
  target.append(node("h3", "Payouts at this height"));
  if (!credits.length) target.append(node("p", "No credits in this snapshot."));
  for (const credit of credits) {
    const item = node("div", undefined, "credit");
    const row = node("div", undefined, "row");
    const i = d.vertices.findIndex(v => v.account === credit.account);
    const exact = matched === credit.credit_id;
    row.append(node("b", "Account #" + i + (exact ? " · order matched" : "")),
      node("strong", formatCRX(credit.amount) + " CRX"));
    item.append(row, node("code", credit.account));
    target.append(item);
  }
  if (matched) target.append(digest("Matched credit ID", matched));
  const detail = node("details");
  detail.append(node("summary", "Proof details & identifiers"),
    node("p", "Simplex view " + d.view + " · voters " + d.voteIndices.join(", "), "note"),
    digest("Committee fingerprint", d.pin), digest("Plan ID", result.plan),
    digest("Block hash", result.block), digest("State root", d.stateRoot), digest("File SHA-256", d.sha256));
  for (const c of credits) {
    const i = d.vertices.findIndex(v => v.account === c.account);
    detail.append(digest("Credit ID for #" + i, c.credit_id));
  }
  detail.append(node("h3", "Authorized and observed routes"));
  const names = mask => d.vertices.map((_, i) => mask & bit(i) ? "#" + i : null).filter(Boolean).join(", ") || "none";
  d.vertices.forEach((v, i) => {
    const row = digest("Account #" + i + (i ? " · " + formatCRX(v.weight) + " CRX" : " · sponsor"), v.account);
    row.append(node("p", "Allowed " + names(v.outgoing) + " · Observed " + names(d.edges[i]), "note"));
    detail.append(row);
  });
  target.append(detail, node("p", "This proof covers block " + height + " only. It cannot show whether the credit has been used.", "note"));
  const checks = $("step-items");
  checks.replaceChildren();
  for (const [name, explanation] of [
    ["Committee matched", "Network " + result.chain + " · " + result.committee + " distinct validator keys"],
    [result.signers + " of " + result.committee + " finalization votes", "Ed25519 and ML-DSA-65 verified for each signer"],
    ["State inclusion confirmed", "Merkle path · " + d.depth + " levels to the signed state root"],
    ["Reserve reconciled", result.closed ? "Closed plan · edge masks retained" :
      d.bindings + " device signatures · " + d.vertices.length + " accounts"]
  ]) {
    const row = node("div", undefined, "check");
    row.append(node("b", name), node("p", explanation));
    checks.append(row);
  }
  checks.append(node("p", d.size.toLocaleString("en-US") + " bytes · " + elapsed + " ms on this device", "note"));
  $("steps").hidden = false;
  $("announcement").textContent = label + ". Block " + height + ". " + formatCRX(d.paid) + " CRX paid.";
}
