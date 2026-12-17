import { verify } from "./verify.mjs";

// All jobs are single-shot. The page terminates the worker when a check is
// replaced, the user changes tabs or an input changes while work is pending.
self.onmessage = event => {
  const { buffer, expected } = event.data;
  try {
    const receipt = verify(new Uint8Array(buffer), expected);
    self.postMessage({ receipt });
  } catch (e) {
    const reason = e instanceof Error ? e.message : "";
    self.postMessage({ error: reason.length && reason.length < 130 ? reason : "Invalid receipt data." });
  }
};
