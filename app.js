'use strict';

/* Admin'in telefon hali. Sayfanın kendisinde hiçbir gizli bilgi yoktur.
 * İmza anahtarı ve GitHub bağlantısı bilgisayardaki kare koddan okunur, telefonda şifreyle saklanır. */
const API = 'https://api.github.com';
const RAW = 'https://gist.githubusercontent.com/';
const PUSH = 'BO2ux6oiiHpKZSXg6JJ280xVEy35PTEsH5CZ9zh2rYcRHwQv_Mt_3Pl-4IqA6A6YLpOfw90nRrUzs7MApUaNcSU';   // bildirimi gönderenin açık anahtarı
const VER = (/v=(\d+)/.exec(document.currentScript.src) || [])[1] || '0';   // index.html'deki sayı; her yayında artar
// Telefon eski sayfayı aklında tuttuysa yenisine geçer. Yalnızca kilitliyken, yapılan iş yarım kalmasın.
async function newest() {
  try {
    const v = (/app\.js\?v=(\d+)/.exec(await (await fetch('./?t=' + Date.now(), { cache: 'no-store' })).text()) || [])[1];
    if (v && Number(v) > Number(VER) && !S && !fresh && !stream && !location.search.includes('v=' + v)) location.replace('./?v=' + v);
  } catch (e) { /* internet yoksa eldekiyle açılır */ }
}
const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = b => { let s = ''; for (const x of new Uint8Array(b)) s += String.fromCharCode(x); return btoa(s); };
const un64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

let fresh = null;    // yeni okunan, henüz şifrelenmemiş kurulum
let S = null;        // açık oturum: anahtarlar ve bağlantı
let list = null, names = {}, prices = {}, counts = {}, reports = [], seenAt = 0, boxError = '';
let tab = 'friends', busy = false, hiddenAt = 0, sayTimer = 0;

// ---- Anahtar
const big = b => BigInt('0x' + Array.from(b, x => x.toString(16).padStart(2, '0')).join(''));
function url64(n, len) {
  const h = n.toString(16).padStart(len * 2, '0');
  return b64(Uint8Array.from(h.match(/../g), x => parseInt(x, 16))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function inverse(a, m) {
  let r0 = m, r1 = a % m, t0 = 0n, t1 = 1n;
  while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [t0, t1] = [t1, t0 - q * t1]; }
  if (r0 !== 1n) throw new Error('anahtar');
  return (t0 % m + m) % m;
}

// Kare kodun içi: 'T', 1, p (128 bayt), q (128 bayt), sonra satır satır bağlantı bilgisi.
async function openSetup(raw) {
  if (raw.length < 300 || raw[0] !== 84 || raw[1] !== 1) throw new Error('kod');
  const p = big(raw.subarray(2, 130)), q = big(raw.subarray(130, 258)), e = 65537n;
  const [token, gist, owner, repo, boxToken] = dec.decode(raw.subarray(258)).split('\n');
  if (!token || !gist || !owner) throw new Error('kod');
  const d = inverse(e, (p - 1n) * (q - 1n));
  const pub = { kty: 'RSA', n: url64(p * q, 256), e: 'AQAB' };
  const priv = Object.assign({ d: url64(d, 256), p: url64(p, 128), q: url64(q, 128), dp: url64(d % (p - 1n), 128), dq: url64(d % (q - 1n), 128), qi: url64(inverse(q, p), 128) }, pub);
  const SIGN = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
  return {
    token, gist, owner, repo, boxToken, pub,
    seal: await crypto.subtle.importKey('jwk', pub, { name: 'RSA-OAEP', hash: 'SHA-1' }, false, ['encrypt']),
    sign: await crypto.subtle.importKey('jwk', priv, SIGN, false, ['sign']),
    verify: await crypto.subtle.importKey('jwk', pub, SIGN, false, ['verify']),
    open: await crypto.subtle.importKey('jwk', priv, { name: 'RSA-OAEP', hash: 'SHA-1' }, false, ['decrypt'])
  };
}

async function passKey(pass, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pass.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: salt, iterations: 600000 }, k, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function keep(raw, pass) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const d = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, await passKey(pass, salt), raw);
  localStorage.setItem('kurulum', JSON.stringify({ salt: b64(salt), iv: b64(iv), d: b64(d) }));
}
async function unlock(pass) {
  const o = JSON.parse(localStorage.getItem('kurulum'));
  const raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: un64(o.iv) }, await passKey(pass, un64(o.salt)), un64(o.d));
  return openSetup(new Uint8Array(raw));
}

// Bilgisayardaki Admin'in ve arkadaş programlarının kapattığı zarfı açar.
async function unseal(s, body) {
  const o = JSON.parse(body);
  const k = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, s.open, un64(o.k));
  const aes = await crypto.subtle.importKey('raw', k, 'AES-CBC', false, ['decrypt']);
  return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: un64(o.iv) }, aes, un64(o.d))));
}

async function seal(s, data) {
  const raw = crypto.getRandomValues(new Uint8Array(32)), iv = crypto.getRandomValues(new Uint8Array(16));
  const aes = await crypto.subtle.importKey('raw', raw, 'AES-CBC', false, ['encrypt']);
  return JSON.stringify({ k: b64(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, s.seal, raw)), iv: b64(iv), d: b64(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: iv }, aes, enc.encode(JSON.stringify(data)))) });
}

// ---- GitHub
async function api(token, path, method, body) {
  let r;
  try {
    r = await fetch(API + path, { method: method || 'GET', cache: 'no-store', signal: AbortSignal.timeout(20000), body: body ? JSON.stringify(body) : undefined,
      headers: Object.assign({ Authorization: 'Bearer ' + token, Accept: 'application/vnd.github+json' }, body ? { 'Content-Type': 'application/json' } : {}) });
  } catch (e) { throw new Error('İnternete ulaşılamadı.'); }
  if (r.status === 401) throw new Error('GitHub anahtarı geçersiz. Bilgisayardan yeniden eşleştir.');
  if (!r.ok) throw new Error('GitHub hatası: ' + r.status);
  return r.json();
}
async function readList(s, text) {
  const doc = JSON.parse(text);
  if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', s.verify, un64(doc.s), enc.encode(doc.p))) throw new Error('Listenin imzası geçersiz.');
  return JSON.parse(doc.p);
}
async function rawFile(s, name) {
  const r = await fetch(RAW + s.owner + '/' + s.gist + '/raw/' + name + '?t=' + Date.now(), { cache: 'no-store', signal: AbortSignal.timeout(15000) });
  if (!r.ok) throw new Error('GitHub hatası: ' + r.status);
  return r.text();
}

// Aylık fiyatlar { kod: 'TL' } imzalı listenin içinde şifreli durur; yalnızca bu telefon ve Admin açar.
const openPrices = async (s, l) => l.prices ? unseal(s, l.prices) : {};
async function loadList(s) {
  let l;
  try { l = await readList(s, await rawFile(s, 'lisans.json')); }
  catch (e) { throw new Error(/^(GitHub|Liste)/.test(e.message) ? e.message : 'İnternete ulaşılamadı.'); }
  if (s !== S) return;
  const tl = await openPrices(s, l).catch(() => ({}));
  if (s !== S) return;
  if (!list || l.issued >= list.issued) { list = l; prices = tl; }
  try { const n = await unseal(s, await rawFile(s, 'adlar.json')); if (s === S) { names = Object.assign({}, names, n); keepNames(); } } catch (e) { /* ad yoksa kod görünür */ }
}

async function loadBox(s) {
  if (!s.repo || !s.boxToken) { boxError = 'Sorun kutusu bilgisayardaki Admin\'de kurulu değil.'; return; }
  const all = await api(s.boxToken, '/repos/' + s.repo + '/issues?state=open&sort=updated&per_page=100');
  const found = [], c = {};
  for (const x of all) {
    if (x.title === 'Telefon' || x.title === 'Durum') continue;   // bildirim kayıtları
    const counter = x.title === 'Sayaç';
    let m = null;
    try { m = await unseal(s, x.body); } catch (e) { /* okunamayan mesaj aşağıda belirtilir */ }
    if (!counter) { found.push({ no: x.number, at: Date.parse(x.created_at), code: m ? String(m.code || '') : '', v: m ? String(m.v || '') : '', text: m ? String(m.t || '') : '(Bu mesaj okunamadı.)', err: m ? String(m.err || '') : '' }); continue; }
    const at = Date.parse(x.updated_at);
    if (m && m.day && (!c[m.code] || c[m.code].at < at)) c[m.code] = { at: at, day: m.day, n: Number(m.n) || 0, r: m.r == null ? -1 : Number(m.r) || 0, st: String(m.st || ''), v: String(m.v || '') };
  }
  if (s !== S) return;
  reports = found.filter(r => !gone.has(r.no)).sort((a, b) => b.at - a.at); counts = c; boxError = '';
}

const gone = new Set();   // çözüldü denenler; o sırada süren okuma geri getirmesin
let loading = false;
async function refresh(loud) {
  if (!S || busy || loading) return;
  loading = true;
  const s = S;
  if (!list) $('sub').textContent = 'Yükleniyor…';
  try {
    const r = await Promise.allSettled([loadList(s), loadBox(s)]);
    if (s !== S) return;
    if (r[1].status === 'rejected') boxError = 'Durumlar okunamadı: ' + r[1].reason.message;
    if (r[0].status === 'rejected') { $('sub').textContent = list ? 'Bağlantı yok, bilgiler eski olabilir' : 'Liste okunamadı'; if (loud || !list) say(r[0].reason.message, true); }
    else { seenAt = Date.now(); }
    if (!busy) draw(r[0].status === 'rejected');
  } finally { loading = false; }
}

// En son listeyi okur, değiştirir, imzalar, yayınlar. Bilgisayarda yapılan değişiklikler böylece korunur.
// add: yeni arkadaşın { kod: ad } kaydı. price: değişen { kod: 'TL' } kaydı.
async function change(edit, done, add, price) {
  if (busy || !S) return;
  busy = true;
  const s = S;
  draw();
  say('Kaydediliyor…', false, true);
  try {
    const g = await api(s.token, '/gists/' + s.gist);
    if (!g.files || !g.files['lisans.json']) throw new Error('Liste bulunamadı.');
    const l = await readList(s, g.files['lisans.json'].content);
    const tl = await openPrices(s, l);
    edit(l);
    if (price) { Object.assign(tl, price); l.prices = await seal(s, tl); }
    l.issued = Math.max(Date.now(), l.issued + 1);
    const p = JSON.stringify(l);
    const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', s.sign, enc.encode(p));
    const files = { 'lisans.json': { content: JSON.stringify({ p: p, s: b64(sig) }) } };
    if (add) files['adlar.json'] = { content: await seal(s, Object.assign(g.files['adlar.json'] ? await unseal(s, g.files['adlar.json'].content) : {}, add)) };
    await api(s.token, '/gists/' + s.gist, 'PATCH', { files: files });
    if (add) { Object.assign(names, add); keepNames(); }
    list = l;
    prices = tl;
    draw();
    say(done + ' Yayına çıkması bekleniyor…', false, true);
    let live = false;
    for (const end = Date.now() + 40000; !live && Date.now() < end;) {
      try { live = (await readList(s, await rawFile(s, 'lisans.json'))).issued >= l.issued; } catch (e) { /* yeniden denenir */ }
      if (!live) await new Promise(r => setTimeout(r, 2000));
    }
    say(done + (live ? ' Yeni liste yayında.' : ' Kaydedildi, yayına çıkması birkaç dakika sürebilir.'));
    return true;
  } catch (e) {
    say('Olmadı: ' + e.message + ' Listeyi yenileyip kontrol et.', true);
    return false;
  } finally { busy = false; draw(); }
}

// ---- Görünüm
function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
function say(text, bad, stay) {
  clearTimeout(sayTimer);
  $('say').textContent = text; $('say').className = bad ? 'bad' : ''; $('say').hidden = !text;
  if (text && !stay) sayTimer = setTimeout(() => { $('say').hidden = true; }, bad ? 9000 : 6000);
}
const SCREENS = ['install', 'scan', 'pass', 'lock', 'friends', 'reports', 'note', 'alerts'];
function show(name) { for (const x of SCREENS) $('s-' + x).hidden = x !== name; $('nav').hidden = !S; }

const today = () => new Date().toLocaleDateString('sv');
const clock = (t, o) => new Date(t).toLocaleString('tr-TR', o);
function todayText(code, f) {
  const r = counts[code];
  if (!r) return f.limit ? 'Bilgi yok, sınır ' + f.limit : 'Bilgi yok';
  const n = r.day === today() ? r.n : 0;
  return f.limit ? n + ' / ' + f.limit + (n >= f.limit ? ', doldu' : ', ' + (f.limit - n) + ' kaldı') : n + ' ilan';
}
// Süresi bitmemişken yeniden verilenler; ayrı sayılır. Sınır yazılmamışsa 5'tir.
const renewOf = f => f.renew == null ? 5 : f.renew;
function renewText(code, f) {
  const r = counts[code], max = renewOf(f);
  if (!max) return 'Kapalı';
  if (!r || r.r < 0) return 'Sınır ' + max;
  const n = r.day === today() ? r.r : 0;
  return n + ' / ' + max + (n >= max ? ', doldu' : ', ' + (max - n) + ' kaldı');
}
function seenText(code) {
  const r = counts[code];
  if (!r) return '-';
  const m = (Date.now() - r.at) / 60000;
  if (m < 6) return 'Şimdi açık';
  if (m < 60) return Math.floor(m) + ' dk önce';
  const hm = { hour: '2-digit', minute: '2-digit' };
  return new Date(r.at).toLocaleDateString('sv') === today() ? 'Bugün ' + clock(r.at, hm) : clock(r.at, Object.assign({ day: '2-digit', month: '2-digit' }, hm));
}
function stateText(code, f) {
  const r = counts[code];
  if (!r) return '-';
  if (!f.on) return 'Kapattın';
  const st = r.st || 'Durum için güncellemeli';
  return Date.now() - r.at < 600000 ? st : 'Haber gelmiyor: program ya da bilgisayar kapalı olabilir. En son: ' + st;
}
const nameOf = code => names[code] || code;

function draw(stale) {
  if (!S) return;
  show(tab);
  $('title').textContent = tab === 'friends' ? 'Arkadaşlar' : tab === 'reports' ? 'Sorunlar' : tab === 'note' ? 'Duyuru' : 'Bildirim';
  for (const b of $('nav').children) {
    if (b.dataset.tab === tab) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
    if (b.dataset.tab === 'reports') { b.textContent = reports.length ? 'Sorunlar (' + reports.length + ')' : 'Sorunlar'; b.className = reports.length ? 'alert' : ''; }
  }
  $('send').disabled = busy || !list;
  if (!list) return;
  const now = Date.now(), codes = Object.keys(list.devices);
  const live = f => f.on && !(f.until > 0 && f.until <= now);
  if (!stale) $('sub').textContent = codes.length + ' kişi, ' + codes.filter(c => live(list.devices[c])).length + ' açık' + (seenAt ? ' · ' + clock(seenAt, { hour: '2-digit', minute: '2-digit' }) + '\'de yenilendi' : '');

  const box = $('s-friends');
  box.replaceChildren();
  if (boxError) box.append(el('p', 'err', boxError));
  if (!codes.length) box.append(el('p', 'dim', 'Henüz arkadaş yok. Bilgisayardaki Admin\'den ekle.'));
  for (const code of codes) {
    const f = list.devices[code], on = live(f);
    const card = el('div', 'card'), top = el('div', 'top');
    top.append(el('span', 'name', nameOf(code)), el('span', on ? 'pill on' : 'pill', on ? 'AÇIK' : f.on ? 'SÜRESİ DOLDU' : 'KAPALI'));
    const dl = el('dl');
    for (const [a, b] of [['Paket', f.plan ? f.plan + (planOf(f.plan) ? ' ' + planOf(f.plan)[1] : '') : 'Seçilmedi'], ['Aylık fiyat', priceText(code, f)], ['Bugün verdiği', todayText(code, f)], ['Süresi bitmemiş', renewText(code, f)], ['Son görülme', seenText(code)], ['Program', stateText(code, f)],
      ['Bitiş', f.until ? clock(f.until, { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : 'Süresiz']]) dl.append(el('dt', '', a), el('dd', '', b));
    const b = el('button', on ? 'close' : 'open', on ? 'KAPAT' : 'AÇ');
    b.disabled = busy;
    b.onclick = () => toggle(code, !on);
    const pair = el('div', 'pair'), t = el('button', '', 'Süre ver'), m = el('button', '', 'Günlük sınır');
    t.disabled = m.disabled = busy;
    t.onclick = () => askTime(code);
    m.onclick = () => askLimit(code);
    const k = el('button', '', 'Paketi değiştir');
    k.disabled = busy;
    k.onclick = () => askPlan(code);
    pair.append(t, m, k);
    card.append(top, dl, pair, b);
    box.append(card);
  }

  const more = el('div', 'pair'), plus = el('button', 'main', 'Arkadaş ekle'), pack = el('button', '', 'Paketi gönder');
  plus.disabled = pack.disabled = busy;
  plus.onclick = askAdd;
  pack.onclick = makePack;
  more.append(plus, pack);
  box.append(more);

  const rep = $('s-reports');
  rep.replaceChildren();
  if (boxError) rep.append(el('p', 'err', boxError));
  else if (!reports.length) rep.append(el('p', 'dim', 'Bekleyen sorun bildirimi yok.'));
  for (const r of reports) {
    const card = el('div', 'card');
    card.append(el('div', 'name', r.code ? nameOf(r.code) : 'Admin'), el('div', 'dim', clock(r.at, { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }) + (r.v ? ' · sürüm ' + r.v : '')), el('div', 'text', r.text));
    if (r.err) card.append(el('div', 'err', 'Son hata: ' + r.err));
    const b = el('button', '', 'Çözüldü');
    b.onclick = async () => {
      b.disabled = true;
      try { await api(S.boxToken, '/repos/' + S.repo + '/issues/' + r.no, 'PATCH', { state: 'closed' }); gone.add(r.no); reports = reports.filter(x => x.no !== r.no); draw(); say('Kaldırıldı.'); }
      catch (e) { b.disabled = false; say('Kaldırılamadı: ' + e.message, true); }
    };
    card.append(b);
    rep.append(card);
  }
}

function toggle(code, on) {
  const who = nameOf(code);
  if (!on && !confirm(who + ' kapatılsın mı? Programı çalışmaz olur.')) return;
  change(l => {
    const f = l.devices[code];
    if (!f) throw new Error('Bu arkadaş listeden silinmiş.');
    f.on = on;
    if (on && f.until > 0 && f.until <= Date.now()) f.until = 0;
  }, who + (on ? ' AÇILDI.' : ' KAPATILDI.'));
}

// ---- Süre ve günlük sınır
const LONG = { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' };
let asked = '';
const addTo = (f, ms) => Math.max(Date.now(), f.until || 0) + ms;
function timeMs() { const n = Number($('time-n').value), h = n * Number($('time-unit').value); return Number.isInteger(n) && n > 0 && h <= 3650 * 24 ? h * 3600000 : 0; }
function timeView() {
  const f = list.devices[asked], ms = timeMs(), left = f.until > Date.now();
  $('time-now').textContent = 'Şu anki bitiş: ' + (f.until ? clock(f.until, LONG) + (left ? '' : ' (doldu)') : 'süresiz');
  $('time-new').textContent = ms ? 'Yeni bitiş: ' + clock(addTo(f, ms), LONG) : '1 saat ile 3650 gün arasında bir süre yaz.';
  $('time-add').textContent = left ? 'Kalan süreye ekle' : 'Süreyi başlat';
  $('time-add').disabled = $('time-set').disabled = !ms;
  $('time-set').hidden = !left; $('time-free').hidden = !f.until;
}
function askTime(code) { asked = code; $('time-who').textContent = nameOf(code) + ': süre ver'; timeView(); $('time').showModal(); }
$('time-n').oninput = $('time-unit').onchange = timeView;
$('time-no').onclick = () => $('time').close();
function device(l, code) { const f = l.devices[code]; if (!f) throw new Error('Bu arkadaş listeden silinmiş.'); return f; }
function giveTime(until, done) {
  const code = asked;
  $('time').close();
  change(l => { const f = device(l, code); f.on = true; f.until = until(f); }, nameOf(code) + done);
}
$('time-add').onclick = () => { const ms = timeMs(), t = $('time-n').value + ' ' + $('time-unit').selectedOptions[0].text; giveTime(f => addTo(f, ms), ' için ' + t + (list.devices[asked].until > Date.now() ? ' eklendi.' : ' süre verildi.')); };
$('time-set').onclick = () => { const ms = timeMs(); giveTime(() => Date.now() + ms, ' için süre şimdiden başlatıldı.'); };
$('time-free').onclick = () => giveTime(() => 0, ' süresiz açıldı.');
function askLimit(code) { asked = code; $('limit-who').textContent = nameOf(code) + ': günlük sınır'; $('limit-n').value = list.devices[code].limit || 0; $('limit-r').value = renewOf(list.devices[code]); $('limit').showModal(); }
$('limit-no').onclick = () => $('limit').close();
$('limit-ok').onclick = () => {
  const code = asked, v = $('limit-n').value.trim(), n = Number(v), w = $('limit-r').value.trim(), m = Number(w);
  if (!v || !Number.isInteger(n) || n < 0 || n > 10000) { $('limit-n').focus(); return; }
  if (!w || !Number.isInteger(m) || m < 0 || m > 10000) { $('limit-r').focus(); return; }
  $('limit').close();
  change(l => { const f = device(l, code); f.limit = n; f.renew = m; }, nameOf(code) + (n ? ' günde en çok ' + n + ' ilan verebilir' : ' için sınır yok') + (m ? ', süresi bitmemişlerden en çok ' + m + '.' : ', süresi bitmemişleri veremez.'));
};

// ---- Paketler: ad, günlük sınır, süresi bitmemiş sınırı, gün, liste fiyatı (TL). Kişinin gerçek fiyatı listede şifreli durur.
const PLANS = [['Deneme', 5, 2, 2, 0], ['Başlangıç', 15, 5, 30, 1500], ['Standart', 30, 10, 30, 2700], ['Ekstra', 50, 15, 30, 4200], ['Plus', 60, 20, 30, 4800], ['Pro', 100, 35, 30, 7000], ['Max', 200, 100, 30, 12000]];
for (const id of ['add-plan', 'plan-n']) {
  $(id).append(new Option('Paket seç', ''));
  for (const p of PLANS) $(id).append(new Option('Günde ' + p[1] + ' ilan - ' + p[0], p[0]));
}
const planOf = name => PLANS.find(p => p[0] === name);
const showPlan = id => { const p = planOf($(id).value); $(id + '-info').textContent = p ? 'Ayrıca günde ' + p[2] + ' süresi bitmemiş ilan' : ''; };
const money = n => Number(n).toLocaleString('tr-TR') + ' TL';
const priceText = (code, f) => Number(prices[code]) > 0 ? money(prices[code]) : f.plan === 'Deneme' ? 'Ücretsiz' : 'Yazılmadı';
const readPrice = v => v.replace(/[\s.]|TL/gi, '') || '0';   // "2.400 TL" -> "2400"
const badPrice = v => !/^\d{1,8}$/.test(readPrice(v));
const badDays = v => !/^\d{1,4}$/.test(v) || Number(v) > 3650;
const untilOf = v => Number(v) ? Date.now() + Number(v) * 86400000 : 0;
function askPlan(code) {
  asked = code;
  const f = list.devices[code];
  $('plan-who').textContent = nameOf(code) + ': paket';
  $('plan-n').value = planOf(f.plan) ? f.plan : '';
  $('plan-days').value = $('plan-err').textContent = '';
  $('plan-tl').value = Number(prices[code]) > 0 ? prices[code] : '';
  showPlan('plan-n');
  $('plan').showModal();
}
$('plan-n').onchange = () => {
  showPlan('plan-n');
  const p = planOf($('plan-n').value), old = list.devices[asked].plan;
  if (p) $('plan-tl').value = p[0] === old ? prices[asked] || '' : p[4];
  $('plan-days').value = p && p[0] !== old && (p[0] === 'Deneme' || old === 'Deneme') ? p[3] : '';
};
$('plan-no').onclick = () => $('plan').close();
$('plan-ok').onclick = () => {
  const code = asked, p = planOf($('plan-n').value), d = $('plan-days').value.trim(), tl = $('plan-tl').value;
  $('plan-err').textContent = !p ? 'Bir paket seç.' : badPrice(tl) ? 'Fiyatı yalnızca sayıyla yaz. Örnek: 2500' : d && badDays(d) ? 'Gün 0 ile 3650 arasında olmalı.' : '';
  if ($('plan-err').textContent) return;
  $('plan').close();
  change(l => {
    const f = device(l, code);
    if (f.plan !== p[0]) { f.limit = p[1]; f.renew = p[2]; }
    f.plan = p[0];
    if (d) { f.on = true; f.until = untilOf(d); }
  }, nameOf(code) + ': ' + p[0] + ' paketi.', null, { [code]: readPrice(tl) });
};

// ---- Arkadaş ekleme
$('add-plan').onchange = () => { showPlan('add-plan'); const p = planOf($('add-plan').value); $('add-days').value = p ? p[3] : ''; $('add-tl').value = p ? p[4] : ''; };
function askAdd() { $('add-name').value = $('add-code').value = $('add-err').textContent = ''; $('add-plan').value = $('add-days').value = $('add-tl').value = ''; showPlan('add-plan'); $('add').showModal(); }
$('add-no').onclick = () => $('add').close();
$('add-ok').onclick = () => {
  const name = $('add-name').value.replace(/\s+/g, ' ').trim(), raw = $('add-code').value.toUpperCase().replace(/[^A-Z0-9]/g, '');
  const p = planOf($('add-plan').value), d = $('add-days').value.trim(), tl = $('add-tl').value, code = raw.slice(0, 4) + '-' + raw.slice(4);
  const bad = !name ? 'Adını yaz.' : raw.length !== 8 ? 'Kod 8 karakter olmalı.' : list.devices[code] ? 'Bu kod zaten listede.' : !p ? 'Bir paket seç.' : badPrice(tl) ? 'Fiyatı yalnızca sayıyla yaz. Örnek: 2500' : badDays(d) ? 'Gün 0 ile 3650 arasında olmalı.' : '';
  $('add-err').textContent = bad;
  if (bad) return;
  $('add').close();
  change(l => {
    if (l.devices[code]) throw new Error('Bu kod zaten listede.');
    l.devices[code] = { on: true, until: untilOf(d), limit: p[1], renew: p[2], plan: p[0] };
  }, name + ' eklendi ve açıldı.', { [code]: name }, { [code]: readPrice(tl) });
};

// ---- Arkadaş paketi: yayındaki imzalı sürüm indirilir, içine yalnızca doğrulama bilgisi (lisans.json) eklenir.
function crc32(b) {
  let c = ~0;
  for (const x of b) { c ^= x; for (let i = 0; i < 8; i++) c = c >>> 1 ^ (c & 1 ? 0xEDB88320 : 0); }
  return ~c >>> 0;
}
function zipAdd(zip, name, data) {
  const v = new DataView(zip.buffer, zip.byteOffset, zip.length);
  let e = zip.length - 22;
  while (e >= 0 && v.getUint32(e, true) !== 0x06054b50) e--;
  if (e < 0) throw new Error('Paket bozuk.');
  const count = v.getUint16(e + 10, true), size = v.getUint32(e + 12, true), at = v.getUint32(e + 16, true);
  const n = enc.encode(name), d = new Date();
  const time = d.getHours() << 11 | d.getMinutes() << 5 | d.getSeconds() >> 1, day = d.getFullYear() - 1980 << 9 | d.getMonth() + 1 << 5 | d.getDate();
  const common = new DataView(new ArrayBuffer(26));   // sürüm, bayrak, yöntem, saat, gün, crc, boylar, ad boyu, ek boyu
  [[0, 20], [6, time], [8, day], [22, n.length]].forEach(([o, x]) => common.setUint16(o, x, true));
  [[10, crc32(data)], [14, data.length], [18, data.length]].forEach(([o, x]) => common.setUint32(o, x, true));
  const shared = new Uint8Array(common.buffer);
  const tail = new DataView(new ArrayBuffer(14));     // açıklama, disk, öznitelikler, yerel başlığın yeri
  tail.setUint32(10, at, true);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true); end.setUint16(8, count + 1, true); end.setUint16(10, count + 1, true);
  end.setUint32(12, size + 46 + n.length, true); end.setUint32(16, at + 30 + n.length + data.length, true);
  const parts = [zip.subarray(0, at), [0x50, 0x4b, 3, 4], shared, n, data, zip.subarray(at, at + size), [0x50, 0x4b, 1, 2, 20, 0], shared, new Uint8Array(tail.buffer), n, new Uint8Array(end.buffer)];
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
// Kurulum videosu bu sayfanın yanında durur, güncelleme yayınına girmez. İnmezse paket videosuz hazırlanır.
async function fetchVideo() {
  const stop = new AbortController(), t = setTimeout(() => stop.abort(), 90000);
  try {
    const r = await fetch('Kurulum-Videosu.mp4?v=' + VER, { signal: stop.signal });
    const b = r.ok ? new Uint8Array(await r.arrayBuffer()) : null;
    return b && b.length > 100000 && dec.decode(b.subarray(4, 8)) === 'ftyp' ? b : null;
  } catch (e) { return null; } finally { clearTimeout(t); }
}
async function buildPack(s) {
  const video = fetchVideo();
  const l = await readList(s, await rawFile(s, 'lisans.json'));
  if (!l.update) throw new Error('Yayınlanmış sürüm yok. Bilgisayardaki Admin\'de "Güncellemeyi yayınla"ya bas.');
  const zip = un64((await rawFile(s, 'guncelleme.txt')).trim());
  if (b64(await crypto.subtle.digest('SHA-256', zip)) !== l.update.sha) throw new Error('İnen paket doğrulanamadı. Birkaç dakika sonra tekrar dene.');
  const cfg = JSON.stringify({ url: RAW + 'raw/' + s.gist + '/lisans.json', key: s.pub });
  const mp4 = await video;
  let out = zipAdd(zip, 'eklenti/lisans.json', enc.encode(cfg));
  if (mp4) out = zipAdd(out, 'Kurulum-Videosu.mp4', mp4);
  return { v: l.update.v, video: !!mp4, file: new File([out], 'SahibindenTakip-Arkadas.zip', { type: 'application/zip' }) };
}
let pack = null;
async function makePack() {
  pack = null;
  $('pack-go').disabled = true;
  $('pack-text').textContent = 'Hazırlanıyor… Kurulum videosu da iniyor, internetine göre biraz sürebilir.';
  $('pack').showModal();
  try {
    const p = await buildPack(S);
    pack = p;
    $('pack-text').textContent = 'Hazır: sürüm ' + p.v + (p.video ? ', kurulum videosu içinde. ' : '. DİKKAT: Kurulum videosu inemedi, paket videosuz. Videolu göndermek için kapatıp yeniden dene. ') + 'Paylaş\'a dokun, WhatsApp\'ı seç. Telefonda saklamak istersen "Dosyalara Kaydet"i seç. Arkadaşın kurunca sana 8 harfli kodunu gönderecek; onu "Arkadaş ekle" ile gir.';
    $('pack-go').disabled = false;
  } catch (e) { $('pack-text').textContent = 'Hazırlanamadı: ' + (/^(GitHub|Liste|Yayın|İnen|Paket)/.test(e.message) ? e.message : 'İnternete ulaşılamadı.'); }
}
$('pack-no').onclick = () => $('pack').close();
$('pack-go').onclick = async () => {
  const data = { files: [pack.file] };
  if (navigator.canShare && navigator.canShare(data)) {
    try { await navigator.share(data); return; }
    catch (e) { if (e.name === 'AbortError') return; }
  }
  // Paylaşma ekranı zip kabul etmezse dosya olarak iner.
  const a = el('a'), url = URL.createObjectURL(pack.file);
  a.href = url; a.download = pack.file.name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
  $('pack-text').textContent = 'Paylaşma ekranı açılmadı, dosya indiriliyor. Açılan sayfadaki Paylaş simgesinden ya da Dosyalar uygulamasından gönder.';
};

// ---- Bildirim: abonelik Admin anahtarıyla imzalanıp gizli kutuya konur, bildirimi oradaki otomatik iş gönderir.
const saved = () => JSON.parse(localStorage.getItem('bildirim') || 'null');
const canPush = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
const worker = canPush ? navigator.serviceWorker.register('sw.js').then(() => navigator.serviceWorker.ready) : null;
if (worker) worker.catch(() => {});
async function keepNames() { try { if (saved()) await (await caches.open('takip')).put('./adlar', new Response(JSON.stringify(names))); } catch (e) { /* bildirimde kod görünür */ } }
function alertsView() {
  const o = saved(), denied = canPush && Notification.permission === 'denied';
  $('alerts-state').textContent = !canPush ? 'Bu telefonda bildirim desteklenmiyor. iOS 16.4 ya da üstü gerekir ve uygulama ana ekrandan açılmalı.'
    : denied ? 'Bildirim izni kapalı. iPhone\'da Ayarlar > Bildirimler > Takip Admin\'den izin ver.' : o ? 'Bildirimler açık. Seçimi değiştirirsen Kaydet\'e dokun.' : 'Bildirimler kapalı.';
  $('alerts-on').textContent = o ? 'Kaydet' : 'Bildirimleri aç';
  $('alerts-on').disabled = !canPush || denied;
  $('alerts-off').hidden = !o;
  if (o) for (const x of $('kinds').querySelectorAll('input')) x.checked = o.kinds.includes(x.value);
}
async function sendSub(s, sub, kinds) {
  const p = JSON.stringify({ at: Date.now(), sub: sub, kinds: kinds });
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', s.sign, enc.encode(p));
  const made = await api(s.boxToken, '/repos/' + s.repo + '/issues', 'POST', { title: 'Telefon', body: JSON.stringify({ p: p, s: b64(sig) }) });
  await api(s.boxToken, '/repos/' + s.repo + '/issues/' + made.number, 'PATCH', { state: 'closed' }).catch(() => {});
}
async function subscribe() {
  const push = (await worker).pushManager;
  return await push.getSubscription() || push.subscribe({ userVisibleOnly: true, applicationServerKey: PUSH });
}
$('alerts-on').onclick = async () => {
  const s = S, kinds = [...$('kinds').querySelectorAll('input:checked')].map(x => x.value);
  if (!s.repo || !s.boxToken) return say('Sorun kutusu bilgisayardaki Admin\'de kurulu değil.', true);
  if (!kinds.length) return say('En az birini seç ya da bildirimleri kapat.', true);
  $('alerts-on').disabled = true;
  try {
    if (await Notification.requestPermission() !== 'granted') throw new Error('Bildirim izni verilmedi.');
    say('Kaydediliyor…', false, true);
    const sub = (await subscribe()).toJSON();
    await sendSub(s, { endpoint: sub.endpoint, keys: sub.keys }, kinds);
    localStorage.setItem('bildirim', JSON.stringify({ endpoint: sub.endpoint, kinds: kinds }));
    keepNames();
    say('Kaydedildi. Bir iki dakika içinde "Bildirimler açıldı" bildirimi gelecek.');
  } catch (e) { say('Olmadı: ' + e.message, true); }
  alertsView();
};
$('alerts-off').onclick = async () => {
  $('alerts-off').disabled = true;
  try {
    await sendSub(S, null, []);
    const sub = await (await worker).pushManager.getSubscription();
    if (sub) await sub.unsubscribe();
    localStorage.removeItem('bildirim'); await caches.delete('takip');
    say('Bildirimler kapatıldı.');
  } catch (e) { say('Olmadı: ' + e.message, true); }
  $('alerts-off').disabled = false;
  alertsView();
};
// iPhone aboneliği yenilediyse yeni adres kendiliğinden bildirilir.
async function renewSub(s) {
  const o = saved();
  if (!o || !canPush || Notification.permission !== 'granted') return;
  const sub = (await subscribe()).toJSON();
  if (sub.endpoint === o.endpoint) return;
  await sendSub(s, { endpoint: sub.endpoint, keys: sub.keys }, o.kinds);
  localStorage.setItem('bildirim', JSON.stringify({ endpoint: sub.endpoint, kinds: o.kinds }));
}
if (canPush) navigator.serviceWorker.addEventListener('message', () => refresh());

$('send').onclick = async () => {
  const t = $('note').value.replace(/\s+/g, ' ').trim();
  const cur = (list.note && list.note.t) || '';
  if (t === cur) return say(t ? 'Duyuru değişmedi, zaten yayında.' : 'Duyuru yazmadın.');
  if (!confirm(t ? 'Duyuru bütün arkadaşlarına gönderilsin mi?' : 'Yayındaki duyuru kaldırılsın mı?')) return;
  await change(l => { if (t) l.note = { t: t, at: Date.now() }; else delete l.note; }, t ? 'Duyuru gönderildi.' : 'Duyuru kaldırıldı.');
};
for (const b of $('nav').children) b.onclick = () => {
  tab = b.dataset.tab;
  if (tab === 'note') $('note').value = (list && list.note && list.note.t) || '';
  if (tab === 'alerts') alertsView();
  draw(); scrollTo(0, 0); refresh();
};

// ---- Kurulum ve kilit
function start() {
  for (const d of document.querySelectorAll('dialog')) if (d.open) d.close();
  S = null; list = null; names = {}; prices = {}; counts = {}; reports = []; seenAt = 0; boxError = ''; tab = 'friends';
  for (const x of ['friends', 'reports']) $('s-' + x).replaceChildren();
  $('note').value = '';
  $('title').textContent = 'Takip Admin'; $('sub').textContent = '';
  const home = navigator.standalone === true || matchMedia('(display-mode: standalone)').matches;
  show(localStorage.getItem('kurulum') ? 'lock' : home ? 'scan' : 'install');
}

let stream = null;
function stopCam() { if (stream) for (const t of stream.getTracks()) t.stop(); stream = null; $('cam').hidden = true; $('scan').textContent = 'Kamerayı aç'; }
function find(source, w, h) {
  const c = document.createElement('canvas');
  c.width = w; c.height = h;
  const x = c.getContext('2d', { willReadFrequently: true });
  source(x);
  const r = jsQR(x.getImageData(0, 0, w, h).data, w, h, { inversionAttempts: 'dontInvert' });
  return r && Uint8Array.from(r.binaryData);
}
async function gotCode(raw) {
  try { await openSetup(raw); }
  catch (e) { say('Bu doğru kare kod değil. Admin\'deki "Telefon" penceresinde ikinci kodu okut.', true); return false; }
  fresh = raw;
  stopCam(); say('Eşleşti. Şimdi bir şifre belirle.');
  show('pass');
  return true;
}
$('scan').onclick = async () => {
  if (stream) return stopCam();
  try { stream = await navigator.mediaDevices.getUserMedia({ audio: false, video: { facingMode: 'environment', width: { ideal: 1920 }, height: { ideal: 1080 } } }); }
  catch (e) { return say('Kamera açılamadı. Kamera iznini ver ya da kare kodun fotoğrafını seç.', true); }
  const mine = stream, v = $('cam');
  v.srcObject = mine; v.hidden = false; $('scan').textContent = 'Kamerayı kapat';
  await v.play().catch(() => {});
  while (stream === mine) {
    const side = Math.min(v.videoWidth, v.videoHeight);
    if (side) {
      const n = Math.min(side, 1080);
      const raw = find(x => x.drawImage(v, (v.videoWidth - side) / 2, (v.videoHeight - side) / 2, side, side, 0, 0, n, n), n, n);
      if (raw && stream === mine && await gotCode(raw)) return;
    }
    await new Promise(r => setTimeout(r, 120));
  }
};
$('photo').onchange = async () => {
  const f = $('photo').files[0];
  $('photo').value = '';
  if (!f) return;
  const img = new Image(), url = URL.createObjectURL(f);
  try {
    img.src = url; await img.decode();
    let raw = null;
    for (const max of [1400, 1000, 2000]) {
      const k = Math.min(1, max / Math.max(img.naturalWidth, img.naturalHeight)), w = Math.round(img.naturalWidth * k), h = Math.round(img.naturalHeight * k);
      raw = find(x => x.drawImage(img, 0, 0, w, h), w, h);
      if (raw && raw.length) break;
    }
    if (raw && raw.length) await gotCode(raw); else say('Fotoğrafta kare kod okunamadı. Daha yakından ve düz çek.', true);
  } catch (e) { say('Fotoğraf açılamadı.', true); } finally { URL.revokeObjectURL(url); }
};

async function enter(s) { S = s; draw(); renewSub(s).catch(() => {}); await refresh(true); }
$('s-pass').onsubmit = async e => {
  e.preventDefault();
  const p = $('p1').value, b = e.submitter || $('s-pass').querySelector('.main');
  if (p.length < 8) return say('Şifre en az 8 karakter olmalı.', true);
  if (p !== $('p2').value) return say('İki şifre aynı değil.', true);
  b.disabled = true;
  try {
    await keep(fresh, p);
    const s = await openSetup(fresh);
    fresh = null; $('p1').value = $('p2').value = ''; say('');
    await enter(s);
  } catch (x) { say('Kaydedilemedi: ' + x.message, true); } finally { b.disabled = false; }
};
$('s-lock').onsubmit = async e => {
  e.preventDefault();
  const b = $('s-lock').querySelector('.main');
  b.disabled = true;
  try {
    let s;
    try { s = await unlock($('p0').value); } catch (x) { return say('Şifre yanlış.', true); }
    $('p0').value = ''; say('');
    await enter(s);
  } finally { b.disabled = false; }
};
$('forget').onclick = () => {
  if (!confirm('Telefondaki kurulum silinsin mi? Sonra bilgisayardaki Admin\'den yeniden eşleştirirsin.')) return;
  localStorage.removeItem('kurulum');
  start();
};

setInterval(() => { if (!document.hidden && tab !== 'note') refresh(); }, 30000);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { hiddenAt = Date.now(); stopCam(); return; }
  if (S && !busy && Date.now() - hiddenAt > 10 * 60000) { start(); return; }   // on dakika kapalı kalınca yeniden şifre sorar
  if (S) refresh(); else newest();
});
start();
newest();
