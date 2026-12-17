// Static app shell only. Receipts stay in page memory. Reject incomplete or
// mixed deploys before activating an updated offline cache.
const FILES = ASSET_HASHES;
const scope = self.registration.scope;
const prefix = "centrium-verify/" + new URL(scope).pathname + "/";
const cacheName = prefix + BUILD_ID;
const inScope = path => new URL(path, scope).href;

async function precache() {
  const responses = await Promise.all(Object.entries(FILES).map(async ([name, expected]) => {
    const url = inScope(name);
    const response = await fetch(url, { cache: "reload", credentials: "omit", redirect: "error" });
    if (!response.ok) throw new Error("Missing offline asset");
    const bytes = await response.clone().arrayBuffer();
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    const hex = Array.from(hash, v => v.toString(16).padStart(2, "0")).join("");
    if (expected !== hex) throw new Error("Mismatched offline asset");
    return [url, response];
  }));
  const cache = await caches.open(cacheName);
  await Promise.all(responses.map(([url, response]) => cache.put(url, response)));
}

self.addEventListener("install", event => event.waitUntil(precache()));
self.addEventListener("activate", event => event.waitUntil((async () => {
  for (const name of await caches.keys()) {
    if (name.startsWith(prefix) && name !== cacheName) await caches.delete(name);
  }
  await self.clients.claim();
})()));
self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  url.search = "";
  const name = url.href === scope ? "index.html" :
    Object.keys(FILES).find(key => inScope(key) === url.href);
  if (!name) return;
  event.respondWith((async () => {
    const cache = await caches.open(cacheName);
    const hit = await cache.match(inScope(name));
    return hit || fetch(request);
  })());
});
