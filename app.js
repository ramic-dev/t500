// T500 Approva - fase 15 (D-157). Applicazione web per la schermata Home dell'iPhone.
// Protocollo (identico a scripts/native/files/fase15/src/comune.c):
//   richiesta = b64url(M || firma),  M = "T5A1" | op | dev(8) | nonce(16) | scadenza(8, BE) | [epk(65) se op = 'L']
//   op 'L' (sblocco disco): K_i = HKDF(PRF della passkey "disco"); risposta = nonce | e_pub | iv | AES-256-GCM(K_i)
//   op 'S' (su -): asserzione WebAuthn della passkey "root" su challenge = SHA-256(M)
// Fase 23 (docs/23-aggiornamento-unico.md): op 'F' (firma di un aggiornamento, chiave iPhone della custodia A), SOLO righe aggiunte:
//   M = "T5A1" | 'F' | dev(8) | nonce(16) | scadenza(8, BE) | epk(65) | modo(1) | len(1) | testo(len <= 96), firmata con la chiave S
//   K_f = HKDF(PRF della passkey "disco" con sale 't500-firma-v1|' + dev, "", "t500-custodia-share-v1")
//   risposta = nonce | e_pub | iv | AES-256-GCM(K_f) [modo 1: | asserzione della passkey "root" su SHA-256("t500-kf-conferma-v1" | M | K_f)]
// Una notifica non autorizza nulla: servono il tocco su "Approva" e la verifica utente della passkey.
'use strict';
const RELAY = 'https://ntfy.sh';
const VAPID_PROVA = 'BG2uk3UBMHisP-R1xBOQdTixJnNzfcZEzP1hjD-iho0b2lB2rJLSIh0UvJqS0VnNqV9NJzE5_BB6Le5AcDNHGow';
const TE = new TextEncoder(), TD = new TextDecoder();
const $ = id => document.getElementById(id);
const S = crypto.subtle;

function diario(t) { $('diario').textContent += t + '\n'; }
function stato(t) { $('stato').textContent = t; }
function b64u(buf) { const b = new Uint8Array(buf); let s = ''; for (const x of b) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function deb64u(s) { if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('base64url non valido'); const t = atob(s.replace(/-/g, '+').replace(/_/g, '/')); const b = new Uint8Array(t.length); for (let i = 0; i < t.length; i++) b[i] = t.charCodeAt(i); return b; }
function unisci(...p) { const n = p.reduce((a, x) => a + x.length, 0), o = new Uint8Array(n); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; }
function esa(b) { return Array.from(b, x => x.toString(16).padStart(2, '0')).join(''); }
function uguali(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }
const sha256 = async d => new Uint8Array(await S.digest('SHA-256', d));
async function hkdf(ikm, salt, info, bit) { const k = await S.importKey('raw', ikm, 'HKDF', false, ['deriveBits']); return new Uint8Array(await S.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: TE.encode(info) }, k, bit)); }
const standalone = () => window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;

// ---- configurazione locale (nessun segreto: chiavi pubbliche del T500, identificativi, argomenti del relay) ----
const conf = () => { try { return JSON.parse(localStorage.getItem('t500cfg')); } catch (_) { return null; } };
const salva = c => localStorage.setItem('t500cfg', JSON.stringify(c));

// ---- richieste ----
function analizza(testo) {
  const b = deb64u(testo);
  if (b.length < 37 + 64 || TD.decode(b.slice(0, 4)) !== 'T5A1') throw new Error('formato non riconosciuto');
  if (b[4] === 0x46) return analizzaF(b);
  const op = String.fromCharCode(b[4]); const ml = op === 'L' ? 37 + 65 : op === 'S' ? 37 : -1;
  if (ml < 0 || b.length !== ml + 64) throw new Error('lunghezza non valida');
  const v = new DataView(b.buffer, b.byteOffset + 29, 8);
  return { op, dev: b.slice(5, 13), nonce: b.slice(13, 29), scad: Number(v.getBigUint64(0)), epk: op === 'L' ? b.slice(37, 102) : null, M: b.slice(0, ml), firma: b.slice(ml) };
}
function analizzaF(b) {
  if (b.length < 37 + 65 + 2 + 64) throw new Error('lunghezza non valida');
  const modo = b[102], tl = b[103], ml = 104 + tl;
  if ((modo !== 0 && modo !== 1) || tl < 1 || tl > 96 || b.length !== ml + 64) throw new Error('lunghezza non valida');
  const testo = new TextDecoder('utf-8', { fatal: true }).decode(b.slice(104, ml));
  if (/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(testo)) throw new Error('testo non ammesso');
  const v = new DataView(b.buffer, b.byteOffset + 29, 8);
  return { op: 'F', dev: b.slice(5, 13), nonce: b.slice(13, 29), scad: Number(v.getBigUint64(0)), epk: b.slice(37, 102), modo, testo, M: b.slice(0, ml), firma: b.slice(ml) };
}
async function autentica(r, c) {
  if (esa(r.dev) !== c.dev) throw new Error('richiesta di un altro dispositivo');
  const k = await S.importKey('raw', deb64u(r.op === 'L' ? c.lpub : c.spub), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  if (!await S.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, r.firma, r.M)) throw new Error('firma del T500 non valida');
  if (r.scad * 1000 < Date.now()) throw new Error('richiesta scaduta');
  if (r.scad * 1000 > Date.now() + 15 * 60 * 1000) throw new Error('scadenza troppo lontana');
  return r;
}
const viste = new Set();
let attuale = null;
async function proponi(testo, origine) {
  const c = conf(); if (!c) return false;
  let r; try { r = await autentica(analizza(testo), c); } catch (e) { diario('richiesta scartata (' + origine + '): ' + e.message); return false; }
  const id = esa(r.nonce); if (viste.has(id)) return false;
  attuale = r;
  $('r-titolo').textContent = r.op === 'L' ? 'Sblocco del disco' : 'Accesso amministratore (su -)';
  $('r-dettagli').textContent = c.nome + ' · richiesta firmata dal T500 · scade alle ' + new Date(r.scad * 1000).toLocaleTimeString('it-IT');
  if (r.op === 'F') { $('r-titolo').textContent = r.modo === 1 ? 'Chiave iPhone della custodia' : 'Firma di un aggiornamento'; $('r-dettagli').textContent = r.testo + ' · ' + $('r-dettagli').textContent; }
  mostra('s-richiesta'); stato('Richiesta in attesa di approvazione.');
  return true;
}
async function cerca() {
  const c = conf(); if (!c) return;
  for (const t of [c.tql, c.tqs]) {
    try {
      const x = await fetch(RELAY + '/' + t + '/json?poll=1&since=5m', { cache: 'no-store' }); if (!x.ok) continue;
      const righe = (await x.text()).split('\n').filter(Boolean).reverse();
      for (const l of righe) { let m; try { m = JSON.parse(l); } catch (_) { continue; } if (m.event === 'message' && typeof m.message === 'string' && await proponi(m.message, 'relay')) return; }
    } catch (e) { diario('relay non raggiungibile: ' + e.message); }
  }
  if (!attuale) { mostra('s-attesa'); stato('Abbinato a ' + c.nome + '.'); }
}
async function pubblica(argomento, dati) {
  const x = await fetch(RELAY + '/' + argomento, { method: 'POST', body: b64u(dati), cache: 'no-store' });
  if (!x.ok) throw new Error('relay: HTTP ' + x.status);
}
async function prf(credId, sale) {
  const a = await navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: location.hostname, userVerification: 'required',
    allowCredentials: [{ type: 'public-key', id: deb64u(credId) }], extensions: { prf: { eval: { first: TE.encode(sale) } } } } });
  const e = a.getClientExtensionResults(); if (!e.prf || !e.prf.results || !e.prf.results.first) throw new Error('la passkey non ha restituito il PRF');
  return new Uint8Array(e.prf.results.first);
}
const sale_disco = c => 't500-luks-v1|' + c.dev;
const sale_firma = c => 't500-firma-v1|' + c.dev;
async function approvaF(r, c) {
  const p = await prf(c.credL, sale_firma(c));
  const kf = await hkdf(p, new Uint8Array(0), 't500-custodia-share-v1', 256);
  const e = await S.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const tk = await S.importKey('raw', r.epk, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const z = new Uint8Array(await S.deriveBits({ name: 'ECDH', public: tk }, e.privateKey, 256));
  const k = await S.importKey('raw', await hkdf(z, await sha256(r.M), 't500-firma-resp-v1', 256), 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await S.encrypt({ name: 'AES-GCM', iv, additionalData: r.M, tagLength: 128 }, k, kf));
  let conferma = new Uint8Array(0);
  if (r.modo === 1) {
    const a = await navigator.credentials.get({ publicKey: { challenge: await sha256(unisci(TE.encode('t500-kf-conferma-v1'), r.M, kf)), rpId: location.hostname, userVerification: 'required',
      allowCredentials: [{ type: 'public-key', id: deb64u(c.credR) }] } });
    const ad = new Uint8Array(a.response.authenticatorData), cd = new Uint8Array(a.response.clientDataJSON), sg = new Uint8Array(a.response.signature);
    if (sg.length > 80 || ad.length > 512 || cd.length > 1024) throw new Error('asserzione fuori misura');
    conferma = unisci(Uint8Array.of(ad.length >> 8, ad.length & 255), ad, Uint8Array.of(cd.length >> 8, cd.length & 255), cd, Uint8Array.of(sg.length), sg);
  }
  await pubblica(c.tas, unisci(r.nonce, new Uint8Array(await S.exportKey('raw', e.publicKey)), iv, ct, conferma));
  p.fill(0); kf.fill(0); z.fill(0);
}
async function approva() {
  const c = conf(), r = attuale; if (!c || !r) return;
  $('b-approva').disabled = true;
  try {
    await autentica(r, c);                                           // di nuovo: la scadenza puo essere passata
    if (r.op === 'F') { await approvaF(r, c); viste.add(esa(r.nonce)); attuale = null; mostra('s-attesa'); stato('Approvazione inviata al T500.'); $('b-approva').disabled = false; return; }
    if (r.op === 'L') {
      const p = await prf(c.credL, sale_disco(c));
      const ki = await hkdf(p, new Uint8Array(0), 't500-luks-share-v1', 256);
      const e = await S.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
      const tk = await S.importKey('raw', r.epk, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      const z = new Uint8Array(await S.deriveBits({ name: 'ECDH', public: tk }, e.privateKey, 256));
      const k = await S.importKey('raw', await hkdf(z, await sha256(r.M), 't500-luks-resp-v1', 256), 'AES-GCM', false, ['encrypt']);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await S.encrypt({ name: 'AES-GCM', iv, additionalData: r.M, tagLength: 128 }, k, ki));
      await pubblica(c.tal, unisci(r.nonce, new Uint8Array(await S.exportKey('raw', e.publicKey)), iv, ct));
      p.fill(0); ki.fill(0); z.fill(0);
    } else {
      const a = await navigator.credentials.get({ publicKey: { challenge: await sha256(r.M), rpId: location.hostname, userVerification: 'required',
        allowCredentials: [{ type: 'public-key', id: deb64u(c.credR) }] } });
      const ad = new Uint8Array(a.response.authenticatorData), cd = new Uint8Array(a.response.clientDataJSON), sg = new Uint8Array(a.response.signature);
      if (sg.length > 80 || ad.length > 512 || cd.length > 1024) throw new Error('asserzione fuori misura');
      await pubblica(c.tas, unisci(r.nonce, Uint8Array.of(ad.length >> 8, ad.length & 255), ad, Uint8Array.of(cd.length >> 8, cd.length & 255), cd, Uint8Array.of(sg.length), sg));
    }
    viste.add(esa(r.nonce)); attuale = null; mostra('s-attesa'); stato('Approvazione inviata al T500.');
  } catch (e) { stato('Approvazione non riuscita: ' + e.message); diario(String(e)); }
  $('b-approva').disabled = false;
}

// ---- notifiche ----
async function iscrivi(chiave) {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) throw new Error('Web Push non disponibile: aprire l\'applicazione dalla schermata Home');
  if (Notification.permission !== 'granted' && await Notification.requestPermission() !== 'granted') throw new Error('permesso di notifica negato');
  const reg = await navigator.serviceWorker.ready;
  const v = deb64u(chiave); let s = await reg.pushManager.getSubscription();
  if (s && !(s.options.applicationServerKey && uguali(new Uint8Array(s.options.applicationServerKey), v))) { await s.unsubscribe(); s = null; }
  if (!s) s = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: v });
  const j = s.toJSON(); return { endpoint: j.endpoint, p256dh: j.keys.p256dh, auth: j.keys.auth };
}

// ---- abbinamento ----
let ab = null;                                                       // stato dell'abbinamento in corso (solo in memoria)
async function crea(nome, conPrf) {
  const cr = await navigator.credentials.create({ publicKey: { rp: { id: location.hostname, name: 'T500' },
    user: { id: crypto.getRandomValues(new Uint8Array(16)), name: nome, displayName: nome }, challenge: crypto.getRandomValues(new Uint8Array(32)),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }], authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    attestation: 'none', extensions: conPrf ? { prf: {} } : {} } });
  if (cr.response.getPublicKeyAlgorithm() !== -7) throw new Error('algoritmo della passkey inatteso');
  const k = await S.importKey('spki', cr.response.getPublicKey(), { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
  return { id: b64u(cr.rawId), pub: b64u(await S.exportKey('raw', k)), prf: cr.getClientExtensionResults().prf };
}
const passi = {
  async p1() {
    const d = JSON.parse(TD.decode(deb64u($('t-codice').value.trim().replace(/^.*#a=/, ''))));
    for (const k of ['dev', 'nome', 'lpub', 'spub', 'vapid', 'tql', 'tal', 'tqs', 'tas', 'te', 'epk', 's']) if (typeof d[k] !== 'string' || !d[k]) throw new Error('campo mancante: ' + k);
    if (d.v !== 1 || !/^[0-9a-f]{16}$/.test(d.dev)) throw new Error('versione o identificativo non validi');
    for (const k of ['tql', 'tal', 'tqs', 'tas', 'te']) if (!/^[A-Za-z0-9_-]{16,64}$/.test(d[k])) throw new Error('argomento non valido');
    for (const k of ['lpub', 'spub', 'vapid', 'epk']) if (deb64u(d[k]).length !== 65) throw new Error('chiave non valida: ' + k);
    const imp = await sha256(unisci(deb64u(d.lpub), deb64u(d.spub)));
    ab = { d }; diario('Dati validi per «' + d.nome + '». Impronta delle chiavi del T500: ' + esa(imp.slice(0, 4)) + ' (deve coincidere con quella mostrata dal T500).');
  },
  async p2() { ab.L = await crea(ab.d.nome + ' disco', true); if (ab.L.prf && ab.L.prf.enabled === false) throw new Error('questa passkey non supporta il PRF'); diario('Passkey «disco» creata.'); },
  async p3() { ab.R = await crea(ab.d.nome + ' root', false); diario('Passkey «root» creata.'); },
  async p4() { ab.sub = await iscrivi(ab.d.vapid); diario('Notifiche attive.'); },
  async p5() {
    const d = ab.d, c = { v: 1, dev: d.dev, nome: d.nome, lpub: d.lpub, spub: d.spub, vapid: d.vapid, tql: d.tql, tal: d.tal, tqs: d.tqs, tas: d.tas, credL: ab.L.id, credR: ab.R.id };
    const p = await prf(c.credL, sale_disco(c)), p2 = await prf(c.credL, sale_disco(c));
    if (!uguali(p, p2)) throw new Error('il PRF non e stabile fra due letture');
    const ki = await hkdf(p, new Uint8Array(0), 't500-luks-share-v1', 256);
    const chiaro = TE.encode(['rpid=' + location.hostname, 'origine=' + location.origin, 'app=' + new URL('./', location.href).href, 'cred_s=' + ab.R.pub,
      'endpoint=' + ab.sub.endpoint, 'p256dh=' + ab.sub.p256dh, 'auth=' + ab.sub.auth, 'ki=' + esa(ki), ''].join('\n'));
    const e = await S.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const tk = await S.importKey('raw', deb64u(d.epk), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const z = new Uint8Array(await S.deriveBits({ name: 'ECDH', public: tk }, e.privateKey, 256));
    const k = await S.importKey('raw', await hkdf(z, deb64u(d.s), 't500-abbinamento-v1', 256), 'AES-GCM', false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await S.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, k, chiaro));
    await pubblica(d.te, unisci(new Uint8Array(await S.exportKey('raw', e.publicKey)), iv, ct));
    p.fill(0); p2.fill(0); ki.fill(0); chiaro.fill(0); z.fill(0);
    salva(c); ab = null; $('t-codice').value = ''; diario('Abbinamento inviato. Completare la procedura sul T500.'); avvia();
  }
};
function collega_passi() {
  const ord = ['p1', 'p2', 'p3', 'p4', 'p5'];
  ord.forEach((n, i) => $('b-' + n).addEventListener('click', async () => {
    $('b-' + n).disabled = true;
    try { await passi[n](); if (ord[i + 1]) $('b-' + ord[i + 1]).disabled = false; }
    catch (e) { diario('Passo ' + (i + 1) + ' non riuscito: ' + e.message); $('b-' + n).disabled = false; }
  }));
}

// ---- prova tecnica (prima dell'abbinamento; nessun dato del T500) ----
async function prova() {
  const r = { v: 1, ua: navigator.userAgent, standalone: standalone(), host: location.hostname, app: new URL('./', location.href).href, errori: [] };
  const codice = b64u(crypto.getRandomValues(new Uint8Array(9))).replace(/[-_]/g, 'x').toLowerCase();
  try { r.sub = await iscrivi(VAPID_PROVA); } catch (e) { r.errori.push('notifiche: ' + e.message); }
  try { const c = await crea('T500 prova', true); r.create_prf = c.prf || null; localStorage.setItem('t500prova', c.id);
        const a = await prf(c.id, 'prova'), b = await prf(c.id, 'prova'), d = await prf(c.id, 'altra'); r.prf_stabile = uguali(a, b); r.prf_distinto = !uguali(a, d); r.prf_len = a.length; }
  catch (e) { r.errori.push('passkey: ' + e.message); }
  try { await pubblica('t500prova-' + codice, TE.encode(JSON.stringify(r))); r.relay = true; } catch (e) { r.errori.push('relay: ' + e.message); }
  localStorage.setItem('t500provacod', codice);
  diario('PROVA TECNICA\nstandalone: ' + r.standalone + '\nPRF stabile: ' + r.prf_stabile + ', distinto per sale: ' + r.prf_distinto + '\nnotifiche: ' + (r.sub ? 'iscritto' : 'NO') + '\nrelay: ' + (r.relay ? 'ok' : 'NO') +
         (r.errori.length ? '\nERRORI: ' + r.errori.join('; ') : '') + '\n\nCODICE DA COMUNICARE: ' + codice);
}
async function prova2(gettone) {
  const id = localStorage.getItem('t500prova'), codice = localStorage.getItem('t500provacod'); const r = { v: 1, fase: 2, gettone, standalone: standalone() };
  try { const a = await prf(id, 'prova'); r.prf_len = a.length; r.prf_imp = esa((await sha256(a)).slice(0, 4)); } catch (e) { r.errore = e.message; }
  try { await pubblica('t500prova-' + codice, TE.encode(JSON.stringify(r))); diario('Prova completata e inviata' + (r.errore ? ' (con errore: ' + r.errore + ')' : '') + '.'); } catch (e) { diario('Invio non riuscito: ' + e.message); }
}

// ---- avvio ----
function mostra(id) { for (const s of ['s-richiesta', 's-attesa', 's-safari', 's-abbina']) $(s).hidden = s !== id; }
async function avvia() {
  const h = location.hash, c = conf();
  $('info').textContent = (standalone() ? 'Applicazione sulla schermata Home' : 'Aperta nel browser') + ' · ' + location.hostname + (c ? ' · abbinata a ' + c.nome + ' (' + c.dev + ')' : ' · non abbinata');
  if (h.startsWith('#prova=')) { $('s-strumenti').open = true; $('b-prova2').hidden = false; $('b-prova2').dataset.gettone = h.slice(7, 40); stato('Notifica di prova ricevuta: tocca «Completa la prova».'); mostra(''); return; }
  if (h.startsWith('#a=')) {
    if (!standalone()) { mostra('s-safari'); stato('Dati di abbinamento ricevuti.'); return; }
    $('t-codice').value = h.slice(3); history.replaceState(null, '', location.pathname);
  }
  if (!c) { mostra('s-abbina'); stato(standalone() ? 'Non ancora abbinata.' : 'Aggiungere prima l\'applicazione alla schermata Home (Condividi → Aggiungi alla schermata Home).'); return; }
  if (h.startsWith('#r=')) { const t = h.slice(3); history.replaceState(null, '', location.pathname); if (await proponi(t, 'notifica')) return; }
  await cerca();
}
window.addEventListener('DOMContentLoaded', () => {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(e => diario('service worker: ' + e.message));
  collega_passi();
  $('b-approva').addEventListener('click', approva);
  $('b-ignora').addEventListener('click', () => { if (attuale) viste.add(esa(attuale.nonce)); attuale = null; mostra('s-attesa'); stato('Richiesta ignorata.'); });
  $('b-cerca').addEventListener('click', cerca);
  $('b-copia').addEventListener('click', async () => { try { await navigator.clipboard.writeText(location.hash.slice(3)); stato('Copiato. Ora apri T500 dalla schermata Home e incolla.'); } catch (e) { stato('Copia non riuscita: ' + e.message); } });
  $('b-incolla').addEventListener('click', async () => { try { $('t-codice').value = await navigator.clipboard.readText(); } catch (e) { diario('Incolla non riuscito: usare il campo di testo.'); } });
  $('b-prova').addEventListener('click', prova);
  $('b-prova2').addEventListener('click', () => prova2($('b-prova2').dataset.gettone || ''));
  $('b-notifiche').addEventListener('click', async () => { const c = conf(); try { const s = await iscrivi(c ? c.vapid : VAPID_PROVA); diario('Iscrizione attiva: ' + s.endpoint.slice(0, 48) + '…'); } catch (e) { diario('Notifiche: ' + e.message); } });
  $('b-azzera').addEventListener('click', () => { if (confirm('Cancellare l\'abbinamento da questo iPhone? Le passkey restano nell\'app Password.')) { localStorage.removeItem('t500cfg'); location.reload(); } });
  avvia();
});
window.addEventListener('hashchange', avvia);
document.addEventListener('visibilitychange', () => { if (!document.hidden && conf() && !attuale && !ab) cerca(); });
