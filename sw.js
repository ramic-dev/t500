// T500 Approva - service worker. Nessun dato segreto passa di qui: mostra la notifica e apre l'applicazione.
// La pagina e servita rete-prima con copia locale di riserva (disponibilita se l'host non risponde).
const COPIA = 't500-v2';   // fase 23: op F
const FILE = ['./', 'index.html', 'app.js', 'manifest.webmanifest', 'icona-180.png'];
self.addEventListener('install', e => { e.waitUntil(caches.open(COPIA).then(c => c.addAll(FILE)).catch(() => {})); self.skipWaiting(); });
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(l => Promise.all(l.filter(k => k.startsWith('t500-') && k !== COPIA).map(k => caches.delete(k)))).catch(() => {}).then(() => self.clients.claim())));   // fase 23: via le copie vecchie
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== self.location.origin) return;
  e.respondWith(fetch(e.request).then(r => { if (r.ok) { const k = r.clone(); caches.open(COPIA).then(c => c.put(e.request, k)); } return r; })
    .catch(() => caches.match(e.request, { ignoreSearch: true }).then(r => r || Response.error())));
});
// Web Push classico (riserva): con il formato dichiarativo (iOS 18.4+) il sistema mostra la notifica da solo.
self.addEventListener('push', e => {
  let n = { title: 'T500', body: 'Richiesta di approvazione', navigate: './' };
  try { const d = e.data.json(); if (d && d.notification) n = d.notification; } catch (_) {}
  e.waitUntil(self.registration.showNotification(n.title, { body: n.body, tag: n.tag || 't500', data: { url: n.navigate } }));
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const url = new URL((e.notification.data && e.notification.data.url) || './', self.registration.scope).href;
  if (!url.startsWith(self.registration.scope)) return;
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(l => {
    for (const c of l) if ('navigate' in c) return c.navigate(url).then(x => x && x.focus());
    return self.clients.openWindow(url);
  }));
});
