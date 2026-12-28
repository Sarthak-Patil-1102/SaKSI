// Caches the verifier so it works in airplane mode after one online visit.
const C = 'saksi-v1';
self.addEventListener('install', e => e.waitUntil(caches.open(C).then(c => c.addAll(['verify.html', 'verify.js', 'manifest.json']))));
self.addEventListener('fetch', e => {
  if (e.request.url.includes('/api/')) return;           // live data always from network
  e.respondWith(caches.match(e.request).then(r => r || fetch(e.request)));
});
