// Bundles a network-independent HTML file with hashed inline code and CSS.
// Source and output are checked into Git so Pages never runs npm on a visitor.
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { createHash } from "node:crypto";
import { build } from "esbuild";
import { fileURLToPath } from "node:url";
import { verify } from "./src/verify.mjs";

const dir = fileURLToPath(new URL(".", import.meta.url));
const read = async name => (await readFile(new URL(name, import.meta.url), "utf8")).replaceAll("\r\n", "\n").trim();
const raw = async name => readFile(new URL(name, import.meta.url));
const out = new URL("../../docs/verify/", import.meta.url);
const digest = text => createHash("sha256").update(text).digest("base64");
const escape = text => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
const bundle = async (entry, define = {}) => {
  const result = await build({
    absWorkingDir: dir, entryPoints: [entry], define, write: false, bundle: true,
    platform: "browser", format: "iife", minify: true, charset: "ascii", target: ["es2022"],
    legalComments: "none", supported: { "inline-script": false, "inline-style": false }
  });
  return result.outputFiles[0].text.trim();
};
const shared = "../../test-vectors/cfw1/";
const vectors = JSON.parse(await read(shared + "vectors.json"));
vectors.gatt = JSON.parse(await read("fixtures/gatt.json"));
const samples = {};
for (const [name, vector] of Object.entries(vectors)) {
  const bytes = await raw((name === "gatt" ? "fixtures/" : shared) + name + ".cfw");
  const expected = { pin: vector.pin, plan: vector.expected.plan };
  const sample = verify(bytes, expected);
  if (sample.block !== vector.expected.block) throw new Error("Unexpected sample block");
  samples[name] = { data: bytes.toString("base64"), expected };
}

const licenses = [];
for (const pkg of ["@noble/curves", "@noble/hashes", "@noble/post-quantum"]) {
  const path = "node_modules/" + pkg + "/";
  const { version } = JSON.parse(await read(path + "package.json"));
  licenses.push(pkg + " " + version + "\n" + await read(path + "LICENSE"));
}
licenses.push("Centrium L1 · MIT option\n" + await read("../../LICENSE-MIT"));
const worker = await bundle("src/worker.mjs");
const code = await bundle("src/app.mjs", {
  WORKER_SOURCE: JSON.stringify(worker),
  SAMPLE_DATA: JSON.stringify(samples)
});
const style = await read("src/style.css");
const mark = await read("../../docs/assets/mark.svg");
const csp = [
  "default-src 'none'", "base-uri 'none'", "object-src 'none'", "form-action 'none'",
  "connect-src 'none'", "worker-src blob:", "img-src data:",
  "script-src 'sha256-" + digest(code) + "'", "style-src 'sha256-" + digest(style) + "'"
].join("; ");
const inject = {
  DEFAULT_CSP: csp, BRAND_MARK: mark.replace("<svg ", '<svg aria-hidden="true" '),
  DATA_ICON: "data:image/svg+xml;base64," + Buffer.from(mark).toString("base64"),
  INLINE_STYLE: style, INLINE_CODE: code, INLINE_LICENSES: escape(licenses.join("\n\n"))
};
const template = await read("src/index.html");
const file = template.replace(/DEFAULT_CSP|DATA_ICON|BRAND_MARK|INLINE_STYLE|INLINE_CODE|INLINE_LICENSES/g, key => inject[key]) + "\n";
if (file.split("</script>").length !== 2) throw new Error("Unsafe inline script boundary");
await mkdir(out, { recursive: true });
await writeFile(new URL("index.html", out), file, "utf8");
console.log("Centrium Verify ·", Buffer.byteLength(file), "bytes · sha256", createHash("sha256").update(file).digest("hex"));
