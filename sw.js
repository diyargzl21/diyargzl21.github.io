'use strict';

/* Uygulama kapalıyken gelen bildirimi gösterir. Arkadaş adını telefondaki kayıttan bulur, bildirimin içinde ad gelmez. */
const TEXT = {
  sorun: ['Yeni sorun mesajı', 'Okumak için dokun.'],
  durdu: ['Program durdu', 'Nedenini görmek için dokun.'],
  bitti: ['Toplu ilan bitti', 'Sonucu görmek için dokun.'],
  sessiz: ['Haber gelmiyor', 'Program ya da bilgisayar kapalı olabilir.'],
  acildi: ['Bildirimler açıldı', 'Bundan sonra haberler buraya gelecek.']
};
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('push', e => e.waitUntil((async () => {
  let d = {}, names = {};
  try { d = e.data.json(); } catch (x) { /* boş bildirim */ }
  try { names = await (await caches.match('./adlar')).json(); } catch (x) { /* ad yoksa kod görünür */ }
  const t = TEXT[d.t] || ['Takip Admin', 'Yeni haber var.'];
  const who = d.code ? (names[d.code] || d.code) + ': ' : '';
  await self.registration.showNotification(who + t[0], { body: t[1], icon: 'simge-180.png', tag: d.t + '|' + (d.code || ''), data: d.t });
  for (const c of await self.clients.matchAll({ type: 'window' })) c.postMessage(d.t);
})()));
self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    if (all.length) return all[0].focus();
    return self.clients.openWindow('./');
  })());
});
