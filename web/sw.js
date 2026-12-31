// Caches the verifier so it works in airplane mode after one online visit.
const C = 'saksi-v4';
const FILES = ['verify.html', 'verify.js', 'qr.js', 'i18n.js', 'manifest.json', 'icon.svg', 'style.css', 'fonts/tiro-latin.woff2', 'fonts/tiro-latin-ext.woff2', 'fonts/tiro-devanagari.woff2',
  'fonts/anek-latin.woff2', 'fonts/anek-latin-ext.woff2', 'fonts/anek-devanagari.woff2', 'vendor/jsQR.js', 'vendor/noble-ed25519.js'];
self.addEventListener('install', e => e.waitUntil(caches.open(C).then(c => c.addAll(FILES)).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(ks => Promise.all(
  ks.filter(k => k.startsWith('saksi-') && k !== C).map(k => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET' || e.request.url.includes('/api/')) return;           // live data always from network
  e.respondWith(caches.match(e.request, { ignoreSearch: true }).then(r => r || fetch(e.request)));
});
