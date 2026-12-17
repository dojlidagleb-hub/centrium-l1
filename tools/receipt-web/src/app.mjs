import { $, node, digest, pending, failure, showReceipt } from "./display.mjs";
import { setupLab } from "./lab.mjs";
import { parseCRX } from "./accounting.mjs";

// Filled at build time from checked-in public files. No server or RPC fetches.
const samples = SAMPLE_DATA;
const workerURL = URL.createObjectURL(new Blob([WORKER_SOURCE], { type: "text/javascript" }));
const descriptions = {
  ready: ["Before payment", "16 CRX in reserve", "This is the earlier state of the four-account plan. The sponsor has locked enough to cover Ben and Dee at the same time. Compare it with the final payout."],
  receipt: ["After settlement", "Where did 16 CRX go?", "One recipient received 7 CRX and the shop received 4. The other 5 went back to the sponsor. Change one bit in a copy to see why the proof matters."],
  gatt: ["Three-device test", "Two hops without a signal", "Three Android emulators exchanged a 9 → 4 claim over Bluetooth. This later block proves the 4 CRX credit and 5 CRX refund. The radio events are recorded separately in the lab log."],
  block101: ["Two valid certificates", "One credit, two snapshots", "The file hashes differ. Verify both blocks and compare the credit IDs before treating this as a second sale."],
};
const messages = {
  examples: ["Verify a payment.", "Compare signed blocks, change one bit or check your own receipt. Everything runs on this device."],
  file: ["Verify your file.", "Use a trusted committee fingerprint to check a local CFW1 receipt. Your file stays in this tab."],
  lab: ["Follow the reserve.", "Choose which claims reach the ledger. See how payouts and refunds change when two routes meet."],
};
let current = "receipt";
let mode = "examples";
let selection = null;
let request = 0;
let active = null;

function decode(name) {
  return Uint8Array.from(atob(samples[name].data), c => c.charCodeAt(0));
}

function cancel() {
  ++request;
  if (active) active();
}

function runWorker(bytes, expected) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(workerURL);
    const done = handler => data => {
      worker.terminate();
      clearTimeout(timer);
      active = null;
      handler(data);
    };
    const fail = done(reject);
    const timer = setTimeout(() => fail(new Error("The local check timed out.")), 30_000);
    active = () => fail(new Error("Check cancelled."));
    worker.onmessage = ({ data }) => {
      if (data.error) fail(new Error(data.error));
      else done(resolve)(data.receipt);
    };
    worker.onerror = () => fail(new Error("The verification worker could not start. Use a current browser."));
    worker.onmessageerror = () => fail(new Error("The verification worker returned an unreadable result."));
    worker.postMessage({ buffer: bytes.buffer, expected }, [bytes.buffer]);
  });
}

function displayStory() {
  const name = current === "block103" ? "block101" : current;
  const [tag, title, text] = descriptions[name];
  $("story-tag").textContent = tag;
  $("story-title").textContent = title;
  $("story-text").textContent = text;
  for (const button of document.querySelectorAll("[data-case]")) {
    button.setAttribute("aria-pressed", String(button.dataset.case === name));
  }
}

function compare(a, b) {
  const box = $("comparison");
  const first = a.credits[0]?.credit_id;
  if (!first || a.block === b.block || first !== b.credits[0]?.credit_id || a.plan !== b.plan) {
    throw new Error("The two stored examples no longer attest the same credit.");
  }
  box.replaceChildren(node("strong", "Both verified · one shared credit"),
    node("p", "One 4 CRX payout appears at blocks 101 and 103. A second file does not mean a second sale."),
    digest("Shared credit ID", first));
  const showOther = node("button", "Show block " + b.height, "subtle");
  showOther.onclick = () => { current = b.height === 101n ? "block101" : "block103"; runSample(); };
  box.append(showOther);
  box.hidden = false;
}

function focusResult() {
  if (matchMedia("(max-width:780px)").matches) {
    $("result").scrollIntoView({ behavior: "instant", block: "start" });
  }
}

async function runSample(change = false, move = false) {
  cancel();
  const id = request;
  displayStory();
  $("comparison").hidden = true;
  $("alter").disabled = true;
  $("sample-save").disabled = true;
  $("alter").textContent = change ? "Restore original" : "Flip one bit & verify";
  $("alter").onclick = () => runSample(!change, true);
  pending("Checking signatures…", "Verifying the pinned committee, finalization votes and state proof locally.");
  try {
    const bytes = decode(current);
    if (change) bytes[bytes.length - 1] ^= 1;
    const start = performance.now();
    const result = await runWorker(bytes, samples[current].expected);
    if (request !== id) return;
    if (change) throw new Error("Self-test failed. Do not rely on this verifier.");
    const elapsed = Math.round(performance.now() - start);
    if (current === "block101" || current === "block103") {
      const other = current === "block101" ? "block103" : "block101";
      const second = await runWorker(decode(other), samples[other].expected);
      if (request !== id) return;
      compare(result, second);
    }
    showReceipt(result, true, elapsed);
    $("sample-save").disabled = false;
  } catch (error) {
    if (request !== id) return;
    const altered = change && error.message === "The Merkle proof does not match the signed block.";
    failure(error.message, altered, () => runSample(false, true));
  } finally {
    if (id === request) {
      $("alter").disabled = false;
      if (move) focusResult();
    }
  }
}

function resetFileResult() {
  cancel();
  $("submit").disabled = false;
  pending("Ready for a receipt", "Enter a trusted fingerprint and select one .cfw file. Add an expected order to check the exact payout.");
}

function select(file) {
  resetFileResult();
  selection = null;
  $("file-name").textContent = "Choose a .cfw file";
  $("file-info").textContent = "Or drop it here · max 700,000 bytes";
  if (!file) return;
  if (!file.size || file.size > 700_000) {
    failure("Expected a nonempty receipt of at most 700,000 bytes.");
    return;
  }
  selection = file;
  $("file-name").textContent = file.name;
  $("file-info").textContent = file.size.toLocaleString("en-US") + " bytes · click to replace";
}

function readExpectations() {
  const expected = { pin: $("pin").value.trim() };
  if (!/^[0-9a-fA-F]{64}$/.test(expected.pin)) throw new Error("Enter the full 64-digit committee fingerprint.");
  if ($("exact").checked) {
    expected.plan = $("plan").value.trim();
    expected.recipient = $("who").value.trim();
    expected.amount = parseCRX($("amount").value.trim());
    const floor = $("floor").value.trim();
    if (!/^[1-9][0-9]{0,18}$/.test(floor)) throw new Error("Minimum block must be a positive whole number.");
    expected.minHeight = BigInt(floor);
  }
  return expected;
}

async function verifyFile(event) {
  event.preventDefault();
  if (mode !== "file") return;
  cancel();
  const id = request;
  $("submit").disabled = true;
  pending("Verifying…", "Reading the file on this device.");
  try {
    const expected = readExpectations();
    if (!selection) throw new Error("Choose a local .cfw file first.");
    const file = selection;
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (request !== id) return;
    if (bytes.length !== file.size) throw new Error("File size changed while reading.");
    const start = performance.now();
    const result = await runWorker(bytes, expected);
    if (request !== id) return;
    showReceipt(result, false, Math.round(performance.now() - start));
  } catch (error) {
    if (request !== id) return;
    failure(error.message);
  } finally {
    if (request === id) {
      $("submit").disabled = false;
      focusResult();
    }
  }
}

function switchTo(next) {
  if (!Object.hasOwn(messages, next)) return;
  cancel();
  if (mode === "file" && next !== mode) $("file-form").reset();
  mode = next;
  for (const button of document.querySelectorAll("[data-mode]")) {
    button.setAttribute("aria-pressed", String(button.dataset.mode === mode));
  }
  $("title").textContent = messages[mode][0];
  $("intro").textContent = messages[mode][1];
  $("examples").hidden = $("guide").hidden = mode !== "examples";
  $("lab").hidden = mode !== "lab";
  $("workspace").hidden = mode === "lab";
  $("file-form").hidden = mode !== "file";
  if (mode === "examples") runSample();
  if (mode === "file") resetFileResult();
}

function activateRoute() {
  const key = location.hash.slice(1);
  if (Object.hasOwn(descriptions, key)) current = key;
  switchTo(key === "file" || key === "lab" ? key : "examples");
}
for (const button of document.querySelectorAll("[data-mode]")) {
  button.onclick = () => {
    if (mode === button.dataset.mode) return;
    location.hash = button.dataset.mode === "examples" ? (current === "block103" ? "block101" : current) : button.dataset.mode;
  };
}
for (const button of document.querySelectorAll("[data-case]")) {
  button.onclick = () => {
    const name = button.dataset.case;
    if (location.hash === "#" + name) { current = name; runSample(); }
    else location.hash = name;
  };
}
window.addEventListener("hashchange", activateRoute);
$("sample-save").onclick = () => {
  const url = URL.createObjectURL(new Blob([decode(current)], { type: "application/octet-stream" }));
  const link = node("a");
  link.download = current + ".cfw";
  link.href = url;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
};
$("file-form").onsubmit = verifyFile;
$("file-form").oninput = resetFileResult;
$("source").onchange = e => select(e.target.files[0]);
$("exact").onchange = () => {
  $("order-fields").hidden = $("order-fields").disabled = !$("exact").checked;
  resetFileResult();
};
$("file-form").onreset = () => {
  $("order-fields").hidden = $("order-fields").disabled = true;
  select(null);
};
for (const event of ["dragenter", "dragover", "dragleave", "drop"]) {
  $("drop").addEventListener(event, e => {
    e.preventDefault();
    $("drop").classList.toggle("over", event === "dragenter" || event === "dragover");
    if (event === "drop") {
      $("source").value = "";
      const files = e.dataTransfer.files;
      select(files.length === 1 ? files[0] : null);
      if (files.length !== 1) failure("Drop one receipt at a time.");
    }
  });
}
if (location.protocol === "file:") {
  $("save-page").hidden = true;
  $("offline-status").textContent = "Offline file";
}
setupLab();
activateRoute();
