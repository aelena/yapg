// Offline support. The page never talks to the network for its work; this worker
// only keeps its own files cached so it opens without a connection.
// BUILD is stamped with the commit by the Pages workflow; a new value means a new
// cache, and the old one is dropped when this worker takes over.

const BUILD = "__BUILD__";
const CACHE = `yapg-${BUILD}`;

// Every file the page needs. tests/test_features.py checks this list against web/.
const ASSETS = [
  "./",
  "index.html",
  "styles.css",
  "app.js",
  "wordlist_en.js",
  "wordlist_es.js",
  "wordlist_de.js",
  "manifest.webmanifest",
  "icons/icon-192.png",
  "icons/icon-512.png",
  "icons/icon-maskable-512.png",
  "icons/apple-touch-icon.png",
  "icons/favicon-32.png",
  "icons/qr-yapg.svg",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE)
      .then((cache) => cache.addAll(ASSETS.map((a) => new Request(a, { cache: "reload" }))))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith("yapg-") && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

// Cache first: the files only change with a deploy, and a deploy changes BUILD.
// Look only in our own cache: other apps on this origin keep caches of their own.
self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET" || new URL(req.url).origin !== self.location.origin) return;
  event.respondWith(
    caches.open(CACHE).then(async (cache) => {
      const hit = await cache.match(req, { ignoreSearch: true });
      if (hit) return hit;
      if (req.mode === "navigate") return (await cache.match("index.html")) || fetch(req);
      return fetch(req);
    }),
  );
});
