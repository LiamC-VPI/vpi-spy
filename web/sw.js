const CACHE_NAME = "vpi-spy-pwa-v1";
const SHELL_ASSETS = [
  "/",
  "/ethos.html",
  "/manifest.webmanifest",
  "/icon-192.png",
  "/icon-512.png",
  "/ip-tor-lookup.html",
  "/tls-dns-audit.html",
  "/link-unshortener.html",
  "/exif-eof-forensics.html"
];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((c) => c.addAll(SHELL_ASSETS)));
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.pathname.startsWith("/api/") || url.pathname === "/health") {
    return;
  }
  event.respondWith(
    caches.match(event.request).then((cached) => cached || fetch(event.request))
  );
});
