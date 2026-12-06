// Kill-switch service worker.
//
// This app does NOT use a service worker. This file exists only to clean up a
// STALE worker that a browser may still have registered from a different app
// previously served on this localhost origin. That zombie worker keeps
// requesting /sw.js, which Next 16 + Turbopack cannot resolve and throws
// PageNotFoundError for in the dev server.
//
// Serving this makes the browser update the registered worker to this one,
// which then unregisters itself and reloads open tabs — healing the client.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      await self.registration.unregister();
      const clients = await self.clients.matchAll({ type: "window" });
      for (const client of clients) client.navigate(client.url);
    })()
  );
});
