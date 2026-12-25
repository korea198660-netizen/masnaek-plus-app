const CACHE = "masnaek-plus-v26";
const ASSETS = ["./", "./index.html", "./manifest.webmanifest", "./icon.svg", "./icons/apple-touch-icon.png", "./icons/icon-192.png", "./icons/icon-512.png", "./icons/icon-maskable-512.png", "./config.js", "./privacy.html", "./terms.html", "./delete-account.html"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) =>
    Promise.allSettled(ASSETS.map((asset) => cache.add(asset)))));
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(caches.keys().then((keys) =>
    Promise.all(keys.filter((key) => key !== CACHE).map((key) => caches.delete(key)))));
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== self.location.origin) return;
  const networkFirst = event.request.mode === "navigate" || url.pathname.endsWith("/config.js") ||
    url.pathname.endsWith("/index.html") || url.pathname.endsWith("/") ||
    url.pathname.endsWith("/manifest.webmanifest") || url.pathname.endsWith("/icon.svg") ||
    url.pathname.includes("/icons/");
  if (networkFirst) {
    event.respondWith(fetch(event.request).then((response) => {
      const copy = response.clone();
      caches.open(CACHE).then((cache) => cache.put(event.request, copy));
      return response;
    }).catch(async () =>
      (await caches.match(event.request, { ignoreSearch: true })) ||
      (await caches.match("./index.html", { ignoreSearch: true }))));
    return;
  }
  event.respondWith(caches.match(event.request, { ignoreSearch: true })
    .then((cached) => cached || fetch(event.request)));
});
