// Kurswerk – Worker
// Liefert die App (index.html) aus und verwaltet zusätzlich:
//   /admin            Admin-Seite (nur für ADMIN_EMAIL, geprüft über das Cloudflare-Access-Token)
//   /admin/api/...    Schnittstelle der Admin-Seite
//   /einladung/<code> Einladungslink: nur einmal gültig, läuft nach 2 Tagen ab
//   /zugang           Formular „Zugang anfragen“
//   /                 die App; für den Admin kommt unter „Mehr“ der Bereich „Freigaben“ dazu
// Freigegeben ist, wer in der Zero-Trust-Liste „kurswerk-nutzer“ steht. Die Access-Regel „Freigeben“ prüft genau diese Liste.
//
// Einstellungen (alle als Secret im Worker hinterlegen, nie hier in den Code schreiben):
//   ADMIN_EMAIL   deine E-Mail-Adresse
//   CF_API_TOKEN  API-Token mit dem Recht „Zero Trust: Bearbeiten“
//   ACCOUNT_ID    Cloudflare-Konto-ID
//   LIST_ID       optional: ID der Zero-Trust-Liste. Fehlt sie, sucht der Worker die Liste „kurswerk-nutzer“ selbst.
//   LIST_NAME     optional: anderer Name der Liste (Standard: kurswerk-nutzer)
//   TEAM_DOMAIN   Team-Name aus Zero Trust (z. B. „kurswerk“ oder „kurswerk.cloudflareaccess.com“)
//   ACCESS_AUD    optional: AUD-Tag der Access-Anwendung „Kurswerk“ (zusätzliche Prüfung)
// Öffentliche Einstellung (steht in wrangler.jsonc unter "vars"):
//   DATEN_QUELLE  Adresse des Zweigs „daten“ auf raw.githubusercontent.com (Kalender, Konjunktur, Scanner)
// Speicher: KV-Namespace mit dem Binding KV (siehe wrangler.jsonc).

const EINLADUNG_TTL = 2 * 24 * 60 * 60; // 2 Tage in Sekunden
const ANFRAGE_TTL = 30 * 24 * 60 * 60; // offene Anfragen verfallen nach 30 Tagen
const MAX_OFFENE_ANFRAGEN = 50;
const ANFRAGEN_PRO_IP_STUNDE = 3;
const EINLOESEVERSUCHE_PRO_IP_STUNDE = 20;
const ADMIN_AKTIONEN_PRO_STUNDE = 300;

const SICHERHEITS_KOPF = {
  'Cache-Control': 'no-store',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const pfad = url.pathname;
    try {
      if (pfad === '/' || pfad === '/index.html') return await appSeite(request, env);
      if (pfad === '/admin' || pfad === '/admin/') return await adminSeite(request, env);
      if (pfad.startsWith('/admin/api/')) return await adminApi(request, env, pfad.slice('/admin/api/'.length));
      if (pfad.startsWith('/einladung/')) return await einladung(request, env, pfad.slice('/einladung/'.length));
      if (pfad === '/zugang' || pfad === '/zugang/') return await zugang(request, env);
    } catch (e) {
      console.error('Kurswerk-Worker:', e && e.stack ? e.stack : e);
      if (pfad.startsWith('/admin/api/')) return json({ fehler: 'Interner Fehler: ' + (e && e.message ? e.message : String(e)) }, 500);
      return seite('Fehler', `<h1>Da ist etwas schiefgelaufen</h1><p>Bitte versuche es in einer Minute noch einmal.</p>`, 500);
    }
    return env.ASSETS.fetch(request);
  },
};

// ---------------------------------------------------------------------------------------------
// Hilfsfunktionen
// ---------------------------------------------------------------------------------------------

function json(daten, status = 200) {
  return new Response(JSON.stringify(daten), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...SICHERHEITS_KOPF },
  });
}

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function normEmail(s) {
  return String(s == null ? '' : s).trim().toLowerCase();
}

function istEmail(s) {
  return typeof s === 'string' && s.length <= 254 && /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[a-z]{2,}$/i.test(s);
}

function zufallsCode(bytes = 24) {
  const u = new Uint8Array(bytes);
  crypto.getRandomValues(u);
  let s = '';
  for (const b of u) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sha256Hex(text) {
  const h = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function kurz(s, max) {
  const t = String(s == null ? '' : s).replace(/\s+/g, ' ').trim();
  return t.length > max ? t.slice(0, max) : t;
}

function fehlendeEinstellungen(env) {
  const fehlt = [];
  for (const k of ['ADMIN_EMAIL', 'CF_API_TOKEN', 'ACCOUNT_ID', 'TEAM_DOMAIN']) if (!env[k]) fehlt.push(k);
  if (!env.KV) fehlt.push('KV (Speicher-Binding)');
  return fehlt;
}

async function zuViele(env, art, request, max) {
  const ip = request.headers.get('cf-connecting-ip') || 'unbekannt';
  const key = `rl:${art}:${await sha256Hex(ip)}`;
  const n = parseInt((await env.KV.get(key)) || '0', 10) || 0;
  if (n >= max) return true;
  await env.KV.put(key, String(n + 1), { expirationTtl: 3600 });
  return false;
}

async function formularLesen(request) {
  const typ = request.headers.get('content-type') || '';
  if (typ.includes('application/json')) {
    try {
      return await request.json();
    } catch (e) {
      return {};
    }
  }
  const fd = await request.formData();
  const o = {};
  for (const [k, v] of fd.entries()) o[k] = typeof v === 'string' ? v : '';
  return o;
}

function gleicheHerkunft(request) {
  const origin = request.headers.get('origin');
  if (!origin) return false;
  return origin === new URL(request.url).origin;
}

// ---------------------------------------------------------------------------------------------
// Prüfung des Cloudflare-Access-Tokens (nur für /admin)
// ---------------------------------------------------------------------------------------------

// TEAM_DOMAIN darf mehrere Namen enthalten (durch Komma getrennt), z. B. nach einer Umbenennung: „kurswerk, snowy-wind-81c4“
function teamDomains(env) {
  return String(env.TEAM_DOMAIN || '')
    .split(',')
    .map((t) => t.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, ''))
    .filter(Boolean)
    .map((d) => (d.includes('.') ? d : d + '.cloudflareaccess.com'));
}

const schluesselCache = new Map();

async function accessSchluessel(quellen, erzwingen) {
  const jetzt = Date.now();
  let letzterFehler = null;
  for (const quelle of quellen) {
    const c = schluesselCache.get(quelle);
    if (!erzwingen && c && jetzt - c.zeit < 60 * 60 * 1000 && c.keys.length) return c.keys;
    try {
      const r = await fetch(`https://${quelle}/cdn-cgi/access/certs`);
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const j = await r.json();
      const keys = Array.isArray(j.keys) ? j.keys : [];
      if (!keys.length) throw new Error('keine Schlüssel');
      schluesselCache.set(quelle, { zeit: jetzt, keys });
      return keys;
    } catch (e) {
      letzterFehler = e;
    }
  }
  throw new Error('Access-Schlüssel nicht abrufbar – stimmt TEAM_DOMAIN? (' + (letzterFehler && letzterFehler.message) + ')');
}

function b64urlBytes(s) {
  let t = String(s).replace(/-/g, '+').replace(/_/g, '/');
  while (t.length % 4) t += '=';
  const bin = atob(t);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}

function b64urlJson(s) {
  return JSON.parse(new TextDecoder().decode(b64urlBytes(s)));
}

async function pruefeAccessToken(token, env, hostName) {
  if (!token) return null;
  const teile = token.split('.');
  if (teile.length !== 3) return null;
  let kopf;
  let daten;
  try {
    kopf = b64urlJson(teile[0]);
    daten = b64urlJson(teile[1]);
  } catch (e) {
    return null;
  }
  if (!kopf || kopf.alg !== 'RS256' || !kopf.kid) return null;
  const domains = teamDomains(env);
  if (!domains.length) return null;
  const iss = String(daten.iss || '').replace(/^https:\/\//, '').toLowerCase();
  if (!domains.includes(iss)) return null;
  // Schlüssel zuerst beim Aussteller holen, sonst bei den anderen Team-Namen oder direkt auf der eigenen Domain
  const quellen = [iss, ...domains.filter((d) => d !== iss)];
  if (hostName) quellen.push(hostName);
  let keys = await accessSchluessel(quellen, false);
  let jwk = keys.find((k) => k.kid === kopf.kid);
  if (!jwk) {
    keys = await accessSchluessel(quellen, true);
    jwk = keys.find((k) => k.kid === kopf.kid);
  }
  if (!jwk) return null;
  const schluessel = await crypto.subtle.importKey(
    'jwk',
    { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify'],
  );
  const gueltig = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    schluessel,
    b64urlBytes(teile[2]),
    new TextEncoder().encode(teile[0] + '.' + teile[1]),
  );
  if (!gueltig) return null;
  const jetzt = Math.floor(Date.now() / 1000);
  if (typeof daten.exp !== 'number' || daten.exp < jetzt) return null;
  if (typeof daten.nbf === 'number' && daten.nbf > jetzt + 60) return null;
  if (env.ACCESS_AUD) {
    const aud = Array.isArray(daten.aud) ? daten.aud : [daten.aud];
    if (!aud.includes(env.ACCESS_AUD)) return null;
  }
  return daten;
}

function accessTokenAus(request) {
  const kopf = request.headers.get('cf-access-jwt-assertion');
  if (kopf) return kopf;
  const cookie = request.headers.get('cookie') || '';
  const m = cookie.match(/(?:^|;\s*)CF_Authorization=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : '';
}

async function istAdmin(request, env) {
  if (!env.ADMIN_EMAIL || !env.TEAM_DOMAIN) return false;
  const daten = await pruefeAccessToken(accessTokenAus(request), env, new URL(request.url).hostname);
  return !!(daten && daten.email && normEmail(daten.email) === normEmail(env.ADMIN_EMAIL));
}

// ---------------------------------------------------------------------------------------------
// Cloudflare-API: Zero-Trust-Liste der freigegebenen E-Mail-Adressen
// ---------------------------------------------------------------------------------------------

async function cfApi(env, method, pfad, body) {
  const r = await fetch(`https://api.cloudflare.com/client/v4/accounts/${env.ACCOUNT_ID}${pfad}`, {
    method,
    headers: { Authorization: 'Bearer ' + env.CF_API_TOKEN, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  let j = null;
  try {
    j = await r.json();
  } catch (e) {
    j = null;
  }
  if (!r.ok || !j || j.success === false) {
    const msg = j && Array.isArray(j.errors) && j.errors.length ? j.errors.map((e) => e.message).join('; ') : 'HTTP ' + r.status;
    throw new Error('Cloudflare-API: ' + msg);
  }
  return j;
}

let listenCache = { name: '', id: '' };

async function listenId(env) {
  if (env.LIST_ID) return env.LIST_ID;
  const name = String(env.LIST_NAME || 'kurswerk-nutzer').trim();
  if (listenCache.name === name && listenCache.id) return listenCache.id;
  const j = await cfApi(env, 'GET', '/gateway/lists');
  const listen = Array.isArray(j.result) ? j.result : [];
  const treffer = listen.find((l) => l && String(l.name).trim().toLowerCase() === name.toLowerCase());
  if (!treffer || !treffer.id) throw new Error(`Zero-Trust-Liste „${name}“ nicht gefunden`);
  listenCache = { name, id: treffer.id };
  return treffer.id;
}

async function freigegebeneListe(env) {
  const listId = await listenId(env);
  const alle = [];
  for (let seiteNr = 1; seiteNr <= 20; seiteNr++) {
    const j = await cfApi(env, 'GET', `/gateway/lists/${listId}/items?page=${seiteNr}&per_page=100`);
    const eintraege = Array.isArray(j.result) ? j.result.flat() : [];
    for (const it of eintraege) if (it && it.value) alle.push({ email: normEmail(it.value), seit: it.created_at || null });
    const info = j.result_info;
    if (!info || !info.total_pages || seiteNr >= info.total_pages) break;
  }
  const gesehen = new Set();
  return alle.filter((n) => (gesehen.has(n.email) ? false : (gesehen.add(n.email), true)));
}

async function freigeben(env, email, quelle) {
  const e = normEmail(email);
  const liste = await freigegebeneListe(env);
  if (!liste.some((n) => n.email === e)) {
    await cfApi(env, 'PATCH', `/gateway/lists/${await listenId(env)}`, { append: [{ value: e }] });
  }
  await env.KV.put('nm:' + e, JSON.stringify({ quelle: kurz(quelle, 120), zeit: Date.now() }));
  return e;
}

async function sperren(env, email) {
  const e = normEmail(email);
  await cfApi(env, 'PATCH', `/gateway/lists/${await listenId(env)}`, { remove: [e] });
  await env.KV.delete('nm:' + e);
  return e;
}

// ---------------------------------------------------------------------------------------------
// Admin-Schnittstelle
// ---------------------------------------------------------------------------------------------

async function kvAlle(env, prefix) {
  const alle = [];
  let cursor;
  for (let i = 0; i < 20; i++) {
    const r = await env.KV.list({ prefix, cursor });
    alle.push(...r.keys);
    if (r.list_complete) break;
    cursor = r.cursor;
  }
  return alle;
}

async function adminApi(request, env, aktion) {
  const fehlt = fehlendeEinstellungen(env);
  if (fehlt.includes('ADMIN_EMAIL') || fehlt.includes('TEAM_DOMAIN')) {
    return json({ fehler: 'Einrichtung unvollständig: ' + fehlt.join(', ') }, 503);
  }
  if (!(await istAdmin(request, env))) return json({ fehler: 'Kein Zugriff' }, 403);
  if (fehlt.length) return json({ fehler: 'Einrichtung unvollständig: ' + fehlt.join(', ') }, 503);

  const origin = new URL(request.url).origin;

  if (aktion === 'status' && request.method === 'GET') {
    const [nutzer, einladungen, anfragen] = await Promise.all([
      freigegebeneListe(env),
      kvAlle(env, 'inv:'),
      kvAlle(env, 'anf:'),
    ]);
    const meta = await Promise.all(nutzer.map((n) => env.KV.get('nm:' + n.email, 'json')));
    return json({
      admin: normEmail(env.ADMIN_EMAIL),
      nutzer: nutzer
        .map((n, i) => ({ ...n, quelle: meta[i] ? meta[i].quelle : '', zeit: meta[i] ? meta[i].zeit : null }))
        .sort((a, b) => a.email.localeCompare(b.email)),
      einladungen: einladungen
        .map((k) => ({
          code: k.name.slice(4),
          link: origin + '/einladung/' + k.name.slice(4),
          ablauf: k.expiration ? k.expiration * 1000 : null,
          notiz: (k.metadata && k.metadata.notiz) || '',
          erstellt: (k.metadata && k.metadata.erstellt) || null,
        }))
        .sort((a, b) => (b.erstellt || 0) - (a.erstellt || 0)),
      anfragen: anfragen
        .map((k) => ({ id: k.name.slice(4), ...(k.metadata || {}) }))
        .sort((a, b) => (b.zeit || 0) - (a.zeit || 0)),
    });
  }

  if (aktion === 'zaehler' && request.method === 'GET') {
    // Sparsam: ein einziger KV-Listenabruf, ohne Cloudflare-API
    const offen = await env.KV.list({ prefix: 'anf:', limit: MAX_OFFENE_ANFRAGEN + 1 });
    const anfragen = offen.keys
      .map((k) => ({ name: (k.metadata && k.metadata.name) || '', zeit: (k.metadata && k.metadata.zeit) || 0 }))
      .sort((a, b) => b.zeit - a.zeit);
    return json({ anfragen: anfragen.length, namen: anfragen.slice(0, 3).map((a) => a.name).filter(Boolean) });
  }

  if (request.method !== 'POST') return json({ fehler: 'Methode nicht erlaubt' }, 405);
  if (!gleicheHerkunft(request)) return json({ fehler: 'Anfrage von fremder Seite abgelehnt' }, 403);
  if (await zuViele(env, 'admin', request, ADMIN_AKTIONEN_PRO_STUNDE)) return json({ fehler: 'Zu viele Aktionen – bitte kurz warten' }, 429);
  const eingabe = await formularLesen(request);

  if (aktion === 'freigeben') {
    const email = normEmail(eingabe.email);
    if (!istEmail(email)) return json({ fehler: 'Bitte eine gültige E-Mail-Adresse eingeben' }, 400);
    await freigeben(env, email, 'Von dir freigegeben');
    return json({ ok: true, email });
  }

  if (aktion === 'sperren') {
    const email = normEmail(eingabe.email);
    if (!istEmail(email)) return json({ fehler: 'Ungültige E-Mail-Adresse' }, 400);
    if (email === normEmail(env.ADMIN_EMAIL)) return json({ fehler: 'Du kannst dich nicht selbst sperren' }, 400);
    await sperren(env, email);
    return json({ ok: true, email });
  }

  if (aktion === 'einladung') {
    const code = zufallsCode(24);
    const notiz = kurz(eingabe.notiz, 80);
    const erstellt = Date.now();
    await env.KV.put('inv:' + code, JSON.stringify({ notiz, erstellt }), {
      expirationTtl: EINLADUNG_TTL,
      metadata: { notiz, erstellt },
    });
    return json({ ok: true, code, link: origin + '/einladung/' + code, ablauf: erstellt + EINLADUNG_TTL * 1000, notiz });
  }

  if (aktion === 'einladung-loeschen') {
    const code = String(eingabe.code || '');
    if (!/^[A-Za-z0-9_-]{20,64}$/.test(code)) return json({ fehler: 'Ungültiger Code' }, 400);
    await env.KV.delete('inv:' + code);
    return json({ ok: true });
  }

  if (aktion === 'anfrage-annehmen' || aktion === 'anfrage-ablehnen') {
    const id = String(eingabe.id || '');
    if (!/^[a-f0-9]{16,64}$/.test(id)) return json({ fehler: 'Ungültige Anfrage' }, 400);
    const anfrage = await env.KV.get('anf:' + id, 'json');
    if (!anfrage) return json({ fehler: 'Anfrage nicht mehr vorhanden' }, 404);
    if (aktion === 'anfrage-annehmen') {
      if (!istEmail(anfrage.email)) return json({ fehler: 'Anfrage enthält keine gültige E-Mail' }, 400);
      await freigeben(env, anfrage.email, 'Anfrage angenommen' + (anfrage.name ? ' (' + anfrage.name + ')' : ''));
    }
    await env.KV.delete('anf:' + id);
    return json({ ok: true });
  }

  return json({ fehler: 'Unbekannte Aktion' }, 404);
}

// ---------------------------------------------------------------------------------------------
// Einladungslink einlösen
// ---------------------------------------------------------------------------------------------

async function einladung(request, env, code) {
  code = code.replace(/\/+$/, '');
  if (!env.KV || fehlendeEinstellungen(env).length) {
    return seite('Einladung', `<h1>Gleich geht's los</h1><p>Kurswerk wird gerade eingerichtet. Bitte versuch es später noch einmal.</p>`, 503);
  }
  const ungueltig = () =>
    seite(
      'Einladung ungültig',
      `<div class="icon">⏳</div><h1>Dieser Link funktioniert nicht mehr</h1>
       <p>Einladungslinks gelten nur einmal und nur 2 Tage lang.</p>
       <a class="knopf" href="/zugang">Zugang anfragen</a>`,
      410,
    );
  if (!/^[A-Za-z0-9_-]{20,64}$/.test(code)) return ungueltig();

  if (request.method === 'GET') {
    const daten = await env.KV.get('inv:' + code, 'json');
    if (!daten) return ungueltig();
    return seite(
      'Einladung zu Kurswerk',
      `<div class="icon">🎟️</div><h1>Du bist zu Kurswerk eingeladen</h1>
       <p>Gib deine E-Mail-Adresse ein. Mit ihr meldest du dich danach an – du bekommst jedes Mal einen Code per Mail, ein Passwort brauchst du nicht.</p>
       <form method="post" action="/einladung/${esc(code)}">
         <label for="email">E-Mail-Adresse</label>
         <input id="email" name="email" type="email" autocomplete="email" inputmode="email" required maxlength="254" placeholder="name@beispiel.de">
         <button class="knopf" type="submit">Einladung annehmen</button>
       </form>
       <p class="klein">Der Link gilt nur einmal.</p>`,
    );
  }

  if (request.method !== 'POST') return new Response('Methode nicht erlaubt', { status: 405, headers: SICHERHEITS_KOPF });
  if (await zuViele(env, 'einl', request, EINLOESEVERSUCHE_PRO_IP_STUNDE)) {
    return seite('Zu viele Versuche', `<h1>Zu viele Versuche</h1><p>Bitte versuch es in einer Stunde noch einmal.</p>`, 429);
  }
  const eingabe = await formularLesen(request);
  const email = normEmail(eingabe.email);
  if (!istEmail(email)) {
    return seite(
      'Einladung',
      `<h1>Bitte prüfe deine E-Mail-Adresse</h1><p>„${esc(kurz(eingabe.email, 80))}“ sieht nicht wie eine gültige Adresse aus.</p>
       <a class="knopf" href="/einladung/${esc(code)}">Zurück</a>`,
      400,
    );
  }
  const schluessel = 'inv:' + code;
  const daten = await env.KV.get(schluessel, 'json');
  if (!daten) return ungueltig();
  // Zuerst entwerten, damit der Link nicht ein zweites Mal genutzt werden kann
  await env.KV.delete(schluessel);
  try {
    await freigeben(env, email, 'Einladung' + (daten.notiz ? ' (' + daten.notiz + ')' : ''));
  } catch (e) {
    const rest = Math.max(60, Math.floor(((daten.erstellt || Date.now()) + EINLADUNG_TTL * 1000 - Date.now()) / 1000));
    await env.KV.put(schluessel, JSON.stringify(daten), { expirationTtl: rest, metadata: { notiz: daten.notiz || '', erstellt: daten.erstellt || Date.now() } });
    console.error('Freigabe über Einladung fehlgeschlagen:', e && e.message);
    return seite('Einladung', `<h1>Das hat nicht geklappt</h1><p>Bitte versuch es in einer Minute noch einmal. Dein Link ist weiterhin gültig.</p>`, 502);
  }
  return seite(
    'Willkommen bei Kurswerk',
    `<div class="icon">✅</div><h1>Du bist freigeschaltet</h1>
     <p>Melde dich jetzt mit <b>${esc(email)}</b> an. Du bekommst einen Code per Mail.</p>
     <a class="knopf" href="/">Zu Kurswerk</a>
     <p class="klein">Falls beim Anmelden „kein Zugriff“ erscheint: eine Minute warten und neu laden.</p>
     <p class="klein">Tipp: Danach in Safari auf „Teilen“ → „Zum Home-Bildschirm“, dann startet Kurswerk wie eine App.</p>`,
  );
}

// ---------------------------------------------------------------------------------------------
// Zugang anfragen
// ---------------------------------------------------------------------------------------------

function zugangFormular(fehler, werte = {}) {
  return `<div class="icon">🔐</div><h1>Zugang zu Kurswerk anfragen</h1>
    <p>Kurswerk ist nur auf Einladung nutzbar. Schick eine Anfrage – du wirst freigeschaltet, sobald sie angenommen ist.</p>
    ${fehler ? `<p class="fehler">${esc(fehler)}</p>` : ''}
    <form method="post" action="/zugang">
      <label for="name">Name</label>
      <input id="name" name="name" autocomplete="name" required maxlength="60" value="${esc(werte.name || '')}">
      <label for="email">E-Mail-Adresse</label>
      <input id="email" name="email" type="email" autocomplete="email" inputmode="email" required maxlength="254" value="${esc(werte.email || '')}">
      <label for="nachricht">Nachricht (optional)</label>
      <textarea id="nachricht" name="nachricht" maxlength="200" rows="3" placeholder="Woher kennen wir uns?">${esc(werte.nachricht || '')}</textarea>
      <div class="versteckt" aria-hidden="true"><label for="website">Website</label><input id="website" name="website" tabindex="-1" autocomplete="off"></div>
      <button class="knopf" type="submit">Anfrage senden</button>
    </form>`;
}

async function zugang(request, env) {
  if (!env.KV) return seite('Zugang anfragen', `<h1>Gleich geht's los</h1><p>Kurswerk wird gerade eingerichtet.</p>`, 503);
  if (request.method === 'GET') return seite('Zugang anfragen', zugangFormular(''));
  if (request.method !== 'POST') return new Response('Methode nicht erlaubt', { status: 405, headers: SICHERHEITS_KOPF });

  const eingabe = await formularLesen(request);
  const werte = { name: kurz(eingabe.name, 60), email: normEmail(eingabe.email), nachricht: kurz(eingabe.nachricht, 200) };
  const danke = seite(
    'Anfrage gesendet',
    `<div class="icon">📬</div><h1>Anfrage gesendet</h1><p>Sobald sie angenommen ist, kannst du dich mit deiner E-Mail-Adresse auf <b>kurswerk.online</b> anmelden.</p>`,
  );
  if (eingabe.website) return danke; // Spam-Falle: Feld ist für Menschen unsichtbar
  if (!werte.name) return seite('Zugang anfragen', zugangFormular('Bitte gib deinen Namen ein.', werte), 400);
  if (!istEmail(werte.email)) return seite('Zugang anfragen', zugangFormular('Bitte gib eine gültige E-Mail-Adresse ein.', werte), 400);
  if (await zuViele(env, 'anf', request, ANFRAGEN_PRO_IP_STUNDE)) {
    return seite('Zugang anfragen', zugangFormular('Zu viele Anfragen – bitte versuch es später noch einmal.', werte), 429);
  }
  const offen = await env.KV.list({ prefix: 'anf:', limit: MAX_OFFENE_ANFRAGEN + 1 });
  const id = (await sha256Hex(werte.email)).slice(0, 32);
  const schonDa = offen.keys.some((k) => k.name === 'anf:' + id);
  if (!schonDa && offen.keys.length >= MAX_OFFENE_ANFRAGEN) {
    return seite('Zugang anfragen', zugangFormular('Gerade sind sehr viele Anfragen offen. Bitte versuch es in ein paar Tagen noch einmal.', werte), 503);
  }
  const eintrag = { name: werte.name, email: werte.email, nachricht: werte.nachricht, zeit: Date.now() };
  // KV-Metadaten dürfen höchstens 1024 Byte groß sein
  while (new TextEncoder().encode(JSON.stringify(eintrag)).length > 1000 && eintrag.nachricht.length) {
    eintrag.nachricht = eintrag.nachricht.slice(0, -10);
  }
  await env.KV.put('anf:' + id, JSON.stringify(eintrag), { expirationTtl: ANFRAGE_TTL, metadata: eintrag });
  return danke;
}

// ---------------------------------------------------------------------------------------------
// App ausliefern – für den Admin mit Bereich „Freigaben“ unter „Mehr“
// ---------------------------------------------------------------------------------------------

const EINSCHUB_VERSION = '2';

// Die App holt Kalender, Konjunktur, Stimmung und Scanner aus dem Zweig „daten“ des GitHub-Repositorys.
// Auf GitHub Pages findet sie den Ort selbst, auf kurswerk.online bekommt sie ihn hier mitgeteilt.
function datenSkript(env) {
  const quelle = String(env.DATEN_QUELLE || '').trim();
  if (!/^https:\/\/raw\.githubusercontent\.com\/[A-Za-z0-9-]{1,39}\/[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._\/-]{1,100}$/.test(quelle)) return '';
  const wert = JSON.stringify(quelle.replace(/\/?$/, '/'));
  return `<script>try{if(!localStorage.getItem('bc.dataBase'))localStorage.setItem('bc.dataBase',${JSON.stringify(wert)});}catch(e){}</script>`;
}

async function appSeite(request, env) {
  if (request.method !== 'GET' || typeof HTMLRewriter === 'undefined') return env.ASSETS.fetch(request);
  let admin = false;
  try {
    admin = await istAdmin(request, env);
  } catch (e) {
    admin = false;
  }
  const kopfZeilen = datenSkript(env);
  if (!admin && !kopfZeilen) return env.ASSETS.fetch(request);

  // Original ohne Vergleichs-Kopfzeilen holen; die Prüfung auf „unverändert“ macht der Worker selbst
  const kopfAnfrage = new Headers(request.headers);
  kopfAnfrage.delete('if-none-match');
  kopfAnfrage.delete('if-modified-since');
  const antwort = await env.ASSETS.fetch(new Request(request.url, { method: 'GET', headers: kopfAnfrage }));
  const typ = antwort.headers.get('content-type') || '';
  if (!antwort.ok || !typ.includes('text/html')) return antwort;

  const original = (antwort.headers.get('etag') || '').replace(/^W\//, '').replace(/"/g, '');
  const etag = original ? `W/"${original}-${admin ? 'a' : 'n'}${kopfZeilen ? 'd' : ''}${EINSCHUB_VERSION}"` : '';
  const cache = 'private, no-cache';
  if (etag && (request.headers.get('if-none-match') || '') === etag) {
    if (antwort.body) await antwort.body.cancel();
    return new Response(null, { status: 304, headers: { ETag: etag, 'Cache-Control': cache } });
  }

  const kopf = new Headers(antwort.headers);
  kopf.set('Cache-Control', cache);
  kopf.delete('Last-Modified');
  kopf.delete('Content-Length');
  if (etag) kopf.set('ETag', etag);
  else kopf.delete('ETag');
  const neu = new Response(antwort.body, { status: antwort.status, headers: kopf });
  let umbau = new HTMLRewriter();
  if (kopfZeilen) {
    umbau = umbau.on('head', {
      element(el) {
        el.prepend(kopfZeilen, { html: true });
      },
    });
  }
  if (admin) {
    umbau = umbau.on('body', {
      element(el) {
        el.append(APP_EINSCHUB, { html: true });
      },
    });
  }
  return umbau.transform(neu);
}

// Läuft nach dem App-Skript: meldet den Bereich „Freigaben“ unter „Mehr“ an und setzt einen Punkt am Reiter,
// solange Anfragen offen sind. Nur der Admin bekommt diesen Teil ausgeliefert.
const APP_EINSCHUB = `
<script>
(function () {
  'use strict';
  var BC = window.BC;
  if (!BC || !BC.app || !BC.views || !BC.ui) return;
  var UI = BC.ui, APP = BC.app;
  var e = (BC.util && BC.util.esc) || function (s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var stand = { anfragen: null, namen: [], fehler: '' };
  var ziel = null, laeuft = false, zuletzt = 0;

  function laden(sofort) {
    if (laeuft || (!sofort && Date.now() - zuletzt < 60000)) return;
    laeuft = true;
    fetch('/admin/api/zaehler', { credentials: 'same-origin', cache: 'no-store' })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok) throw new Error(j.fehler || ('Fehler ' + r.status)); return j; }); })
      .then(function (j) {
        stand = { anfragen: j.anfragen || 0, namen: j.namen || [], fehler: '' };
        if (APP.badge) APP.badge('mehr', stand.anfragen > 0);
      })
      .catch(function (err) { stand.fehler = (err && err.message) || 'Nicht erreichbar'; })
      .then(function () { laeuft = false; zuletzt = Date.now(); malen(); });
  }

  function malen() {
    if (!ziel || !document.body.contains(ziel)) return;
    var n = stand.anfragen;
    var wer = stand.namen.length ? ' (' + stand.namen.map(e).join(', ') + (n > stand.namen.length ? ' …' : '') + ')' : '';
    ziel.innerHTML =
      '<p class="lead">Nur du siehst diesen Bereich. Hier gibst du Leute für Kurswerk frei.</p>' +
      (stand.fehler ? UI.notice(e(stand.fehler)) : '') +
      UI.panel('Überblick', UI.stats([
        ['Offene Anfragen', n == null ? '…' : (String(n) + wer), n ? 'is-up' : ''],
        ['Einladungslinks', 'gelten 2 Tage, nur einmal']
      ])) +
      '<button type="button" class="btn btn-wide" id="kwEinladen">Einladungslink erstellen und teilen</button>' +
      '<a class="btn btn-wide btn-quiet" href="/admin" style="margin-top:10px;display:flex;align-items:center;justify-content:center;text-decoration:none">' +
      (n ? 'Anfragen ansehen (' + n + ')' : 'Alle Freigaben verwalten') + '</a>';
    var b = document.getElementById('kwEinladen');
    if (b) b.onclick = einladen;
  }

  function einladen() {
    var notiz = window.prompt('Für wen ist der Link? (optional)', '');
    if (notiz === null) return;
    var b = document.getElementById('kwEinladen');
    if (b) b.disabled = true;
    fetch('/admin/api/einladung', {
      method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ notiz: notiz })
    })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok) throw new Error(j.fehler || ('Fehler ' + r.status)); return j; }); })
      .then(function (j) {
        var text = 'Hier ist deine Einladung zu Kurswerk (gilt 2 Tage, nur einmal):';
        if (navigator.share) return navigator.share({ title: 'Einladung zu Kurswerk', text: text, url: j.link }).catch(function () {});
        if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(j.link).then(function () { UI.toast && UI.toast('Link kopiert'); }, function () { window.prompt('Link kopieren:', j.link); });
        window.prompt('Link kopieren:', j.link);
      })
      .catch(function (err) { UI.toast ? UI.toast((err && err.message) || 'Fehler') : window.alert((err && err.message) || 'Fehler'); })
      .then(function () { var x = document.getElementById('kwEinladen'); if (x) x.disabled = false; });
  }

  BC.views.freigaben = {
    tab: 'mehr', pill: false,
    back: function () { return '#mehr'; },
    title: function () { return 'Freigaben'; },
    render: function (el) { ziel = el; malen(); laden(true); },
    leave: function () { ziel = null; }
  };
  APP.addModule({ slug: 'freigaben', view: 'freigaben', icon: 'key', order: 5, t: 'Freigaben', d: 'Anfragen, Einladungslinks und Zugänge' });

  // Steht die App gerade auf „Mehr“, neu zeichnen, damit der neue Eintrag sofort erscheint
  try {
    var c = APP.current && APP.current();
    if (c && c.route && c.route.name === 'mehr' && APP.rerender) APP.rerender();
  } catch (err) {}

  laden(true);
  document.addEventListener('visibilitychange', function () { if (!document.hidden) laden(false); });
  setInterval(function () { if (!document.hidden) laden(false); }, 300000);
})();
</script>`;

// ---------------------------------------------------------------------------------------------
// Admin-Seite
// ---------------------------------------------------------------------------------------------

async function adminSeite(request, env) {
  const fehlt = fehlendeEinstellungen(env);
  if (fehlt.includes('ADMIN_EMAIL') || fehlt.includes('TEAM_DOMAIN')) {
    return seite(
      'Einrichtung',
      `<div class="icon">🛠️</div><h1>Einrichtung noch nicht fertig</h1><p>Im Worker fehlen noch diese Einstellungen:</p>
       <ul>${fehlt.map((f) => `<li><code>${esc(f)}</code></li>`).join('')}</ul>`,
      503,
    );
  }
  if (!(await istAdmin(request, env))) {
    return seite('Kein Zugriff', `<div class="icon">⛔</div><h1>Kein Zugriff</h1><p>Dieser Bereich ist nur für den Betreiber von Kurswerk.</p><a class="knopf" href="/">Zu Kurswerk</a>`, 403);
  }
  return seite('Kurswerk · Freigaben', ADMIN_HTML, 200, true);
}

const ADMIN_HTML = `
<header class="kopf"><h1>Freigaben</h1><a class="zurueck" href="/">← App</a></header>
<p id="hinweis" class="hinweis" hidden></p>

<section>
  <h2>📬 Anfragen <span id="anz-anfragen" class="zahl">0</span></h2>
  <div id="anfragen" class="liste"><p class="leer">Lädt …</p></div>
</section>

<section>
  <h2>🔗 Einladungslinks</h2>
  <form id="form-einladung" class="zeile">
    <input id="notiz" name="notiz" maxlength="80" placeholder="Für wen? (optional)">
    <button class="knopf" type="submit">Link erstellen</button>
  </form>
  <p class="klein">Jeder Link gilt nur einmal und läuft nach 2 Tagen ab.</p>
  <div id="einladungen" class="liste"></div>
</section>

<section>
  <h2>👥 Freigegeben <span id="anz-nutzer" class="zahl">0</span></h2>
  <form id="form-freigeben" class="zeile">
    <input id="neue-email" name="email" type="email" inputmode="email" autocomplete="off" placeholder="E-Mail direkt freigeben" required>
    <button class="knopf" type="submit">Freigeben</button>
  </form>
  <div id="nutzer" class="liste"></div>
</section>

<section>
  <h2>📣 Link zum Anfragen</h2>
  <p class="klein">Diesen Link kannst du überall teilen – dort kann jeder eine Anfrage schicken, die hier oben erscheint.</p>
  <div class="eintrag"><div class="text"><code id="zugang-link"></code></div><div class="aktionen"><button class="klein-knopf" id="zugang-kopieren">Kopieren</button></div></div>
</section>

<script>
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var zugangLink = location.origin + '/zugang';
  $('zugang-link').textContent = zugangLink;
  $('zugang-kopieren').onclick = function () { kopieren(zugangLink); };

  function hinweis(text, fehler) {
    var h = $('hinweis');
    h.textContent = text;
    h.className = 'hinweis' + (fehler ? ' fehler' : '');
    h.hidden = false;
    clearTimeout(hinweis.t);
    hinweis.t = setTimeout(function () { h.hidden = true; }, 4000);
  }

  function api(aktion, daten) {
    var opt = daten
      ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(daten), credentials: 'same-origin' }
      : { credentials: 'same-origin' };
    return fetch('/admin/api/' + aktion, opt).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) throw new Error(j.fehler || ('Fehler ' + r.status));
        return j;
      });
    });
  }

  function kopieren(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { hinweis('Kopiert ✓'); }, function () { prompt('Link kopieren:', text); });
    } else {
      prompt('Link kopieren:', text);
    }
  }

  function teilen(text) {
    if (navigator.share) {
      navigator.share({ title: 'Einladung zu Kurswerk', text: 'Hier ist deine Einladung zu Kurswerk (gilt 2 Tage, nur einmal):', url: text }).catch(function () {});
    } else {
      kopieren(text);
    }
  }

  function datum(ms) {
    if (!ms) return '';
    return new Date(ms).toLocaleString('de-DE', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
  }

  function restzeit(ms) {
    var min = Math.max(0, Math.round((ms - Date.now()) / 60000));
    if (min >= 60 * 24) return 'noch ' + Math.floor(min / 1440) + ' T ' + Math.floor((min % 1440) / 60) + ' Std';
    if (min >= 60) return 'noch ' + Math.floor(min / 60) + ' Std ' + (min % 60) + ' Min';
    return 'noch ' + min + ' Min';
  }

  function el(tag, klasse, text) {
    var e = document.createElement(tag);
    if (klasse) e.className = klasse;
    if (text != null) e.textContent = text;
    return e;
  }

  function knopf(text, klasse, aktion) {
    var b = el('button', 'klein-knopf' + (klasse ? ' ' + klasse : ''), text);
    b.type = 'button';
    b.onclick = function () {
      b.disabled = true;
      Promise.resolve(aktion()).catch(function (e) { hinweis(e.message, true); }).then(function () { b.disabled = false; });
    };
    return b;
  }

  function eintrag(titel, unter, knoepfe) {
    var d = el('div', 'eintrag');
    var t = el('div', 'text');
    t.appendChild(el('div', 'titel', titel));
    if (unter) t.appendChild(el('div', 'unter', unter));
    var a = el('div', 'aktionen');
    knoepfe.forEach(function (k) { a.appendChild(k); });
    d.appendChild(t);
    d.appendChild(a);
    return d;
  }

  function leer(box, text) {
    box.innerHTML = '';
    box.appendChild(el('p', 'leer', text));
  }

  function zeigen(d) {
    var box = $('anfragen');
    box.innerHTML = '';
    $('anz-anfragen').textContent = d.anfragen.length;
    $('anz-anfragen').className = 'zahl' + (d.anfragen.length ? ' neu' : '');
    if (!d.anfragen.length) leer(box, 'Keine offenen Anfragen.');
    d.anfragen.forEach(function (a) {
      var unter = a.email + ' · ' + datum(a.zeit) + (a.nachricht ? ' · „' + a.nachricht + '“' : '');
      box.appendChild(eintrag(a.name || a.email, unter, [
        knopf('Annehmen', 'gruen', function () {
          return api('anfrage-annehmen', { id: a.id }).then(function () { hinweis(a.email + ' freigegeben ✓'); return laden(); });
        }),
        knopf('Ablehnen', 'rot', function () {
          if (!confirm('Anfrage von ' + a.email + ' ablehnen?')) return;
          return api('anfrage-ablehnen', { id: a.id }).then(function () { hinweis('Anfrage abgelehnt'); return laden(); });
        }),
      ]));
    });

    box = $('einladungen');
    box.innerHTML = '';
    if (!d.einladungen.length) leer(box, 'Keine aktiven Einladungslinks.');
    d.einladungen.forEach(function (e) {
      box.appendChild(eintrag(e.notiz || 'Einladung', 'erstellt ' + datum(e.erstellt) + ' · ' + (e.ablauf ? restzeit(e.ablauf) : ''), [
        knopf('Teilen', '', function () { teilen(e.link); }),
        knopf('Kopieren', '', function () { kopieren(e.link); }),
        knopf('Löschen', 'rot', function () {
          if (!confirm('Diesen Einladungslink ungültig machen?')) return;
          return api('einladung-loeschen', { code: e.code }).then(function () { hinweis('Link gelöscht'); return laden(); });
        }),
      ]));
    });

    box = $('nutzer');
    box.innerHTML = '';
    $('anz-nutzer').textContent = d.nutzer.length;
    if (!d.nutzer.length) leer(box, 'Noch niemand freigegeben.');
    d.nutzer.forEach(function (n) {
      var istIch = n.email === d.admin;
      var unter = istIch ? 'Du (Admin)' : [n.quelle, datum(n.zeit || (n.seit ? Date.parse(n.seit) : null))].filter(Boolean).join(' · ');
      var knoepfe = istIch ? [] : [knopf('Sperren', 'rot', function () {
        if (!confirm(n.email + ' wirklich sperren?')) return;
        return api('sperren', { email: n.email }).then(function () { hinweis(n.email + ' gesperrt'); return laden(); });
      })];
      box.appendChild(eintrag(n.email, unter, knoepfe));
    });
  }

  function laden() {
    return api('status').then(zeigen).catch(function (e) {
      hinweis(e.message, true);
      leer($('anfragen'), 'Konnte nicht geladen werden: ' + e.message);
    });
  }

  $('form-einladung').onsubmit = function (ev) {
    ev.preventDefault();
    var b = this.querySelector('button');
    b.disabled = true;
    api('einladung', { notiz: $('notiz').value }).then(function (r) {
      $('notiz').value = '';
      hinweis('Link erstellt ✓');
      teilen(r.link);
      return laden();
    }).catch(function (e) { hinweis(e.message, true); }).then(function () { b.disabled = false; });
  };

  $('form-freigeben').onsubmit = function (ev) {
    ev.preventDefault();
    var b = this.querySelector('button');
    var email = $('neue-email').value;
    b.disabled = true;
    api('freigeben', { email: email }).then(function () {
      $('neue-email').value = '';
      hinweis(email + ' freigegeben ✓');
      return laden();
    }).catch(function (e) { hinweis(e.message, true); }).then(function () { b.disabled = false; });
  };

  laden();
  setInterval(function () { if (!document.hidden) laden(); }, 180000);
  document.addEventListener('visibilitychange', function () { if (!document.hidden) laden(); });
})();
</script>`;

// ---------------------------------------------------------------------------------------------
// Seitenrahmen im Kurswerk-Design
// ---------------------------------------------------------------------------------------------

function seite(titel, inhalt, status = 200, breit = false) {
  const html = `<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="theme-color" content="#0b111c">
<title>${esc(titel)}</title>
<style>
  :root { --bg: #0b111c; --karte: #151d2c; --rand: #24304a; --text: #e8ecf5; --leise: #8c97ad; --gold: #f0b33a; --gruen: #3fb27f; --rot: #e0605a; }
  * { box-sizing: border-box; }
  html, body { margin: 0; background: var(--bg); color: var(--text); font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; -webkit-text-size-adjust: 100%; }
  main { max-width: ${breit ? '720px' : '440px'}; margin: 0 auto; padding: calc(24px + env(safe-area-inset-top)) 18px calc(32px + env(safe-area-inset-bottom)); }
  .karte { background: var(--karte); border: 1px solid var(--rand); border-radius: 18px; padding: 24px 20px; }
  .marke { font-weight: 800; letter-spacing: .12em; text-transform: uppercase; color: var(--gold); font-size: 13px; margin-bottom: 14px; }
  .icon { font-size: 40px; line-height: 1; margin-bottom: 10px; }
  h1 { font-size: 24px; line-height: 1.25; margin: 0 0 10px; }
  h2 { font-size: 17px; margin: 0 0 10px; display: flex; align-items: center; gap: 8px; }
  p { margin: 0 0 14px; color: #c9d0de; }
  ul { margin: 0 0 14px; padding-left: 20px; }
  code { background: #0e1524; border: 1px solid var(--rand); border-radius: 6px; padding: 2px 6px; font-size: 13px; word-break: break-all; }
  label { display: block; font-size: 14px; color: var(--leise); margin: 12px 0 6px; }
  input, textarea { width: 100%; font: inherit; color: var(--text); background: #0e1524; border: 1px solid var(--rand); border-radius: 12px; padding: 12px 14px; outline: none; }
  input:focus, textarea:focus { border-color: var(--gold); }
  .knopf { display: inline-block; width: 100%; margin-top: 16px; padding: 14px 18px; border: 0; border-radius: 14px; background: var(--gold); color: #1a1405; font-family: inherit; font-weight: 700; font-size: 16px; line-height: 1.2; text-align: center; text-decoration: none; cursor: pointer; }
  .knopf:disabled, .klein-knopf:disabled { opacity: .5; }
  .klein { font-size: 13px; color: var(--leise); }
  .fehler { color: #ffb4ae; background: rgba(224,96,90,.12); border: 1px solid rgba(224,96,90,.35); border-radius: 12px; padding: 10px 12px; }
  .versteckt { position: absolute; left: -9999px; width: 1px; height: 1px; overflow: hidden; }
  .kopf { display: flex; align-items: center; justify-content: space-between; margin-bottom: 14px; }
  .kopf h1 { margin: 0; }
  .zurueck { color: var(--gold); text-decoration: none; font-weight: 600; }
  section { background: var(--karte); border: 1px solid var(--rand); border-radius: 18px; padding: 18px 16px; margin-bottom: 16px; }
  .zeile { display: flex; gap: 8px; margin-bottom: 8px; }
  .zeile input { flex: 1; min-width: 0; }
  .zeile .knopf { width: auto; margin-top: 0; white-space: nowrap; padding: 12px 14px; font-size: 15px; }
  .liste { display: flex; flex-direction: column; gap: 8px; margin-top: 8px; }
  .eintrag { display: flex; align-items: center; justify-content: space-between; gap: 10px; background: #0e1524; border: 1px solid var(--rand); border-radius: 14px; padding: 10px 12px; }
  .eintrag .text { min-width: 0; flex: 1; }
  .eintrag .titel { font-weight: 600; overflow-wrap: anywhere; }
  .eintrag .unter { font-size: 13px; color: var(--leise); overflow-wrap: anywhere; }
  .aktionen { display: flex; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
  .klein-knopf { border: 1px solid var(--rand); background: #1b2538; color: var(--text); border-radius: 10px; padding: 8px 10px; font-family: inherit; font-weight: 600; font-size: 13px; line-height: 1; cursor: pointer; }
  .klein-knopf.gruen { background: rgba(63,178,127,.15); border-color: rgba(63,178,127,.5); color: #8fe0b9; }
  .klein-knopf.rot { background: rgba(224,96,90,.12); border-color: rgba(224,96,90,.45); color: #ffb4ae; }
  .zahl { font-size: 12px; background: #1b2538; border-radius: 999px; padding: 2px 8px; color: var(--leise); }
  .zahl.neu { background: var(--gold); color: #1a1405; }
  .leer { color: var(--leise); font-size: 14px; margin: 4px 0 0; }
  .hinweis { position: fixed; left: 50%; transform: translateX(-50%); bottom: calc(20px + env(safe-area-inset-bottom)); background: #1f2a40; border: 1px solid var(--rand); border-radius: 12px; padding: 10px 16px; margin: 0; color: var(--text); z-index: 10; max-width: 90vw; }
  .hinweis.fehler { background: #3a1d1d; border-color: rgba(224,96,90,.6); }
  @media (max-width: 520px) { .eintrag { flex-direction: column; align-items: stretch; } .aktionen { justify-content: flex-start; } }
</style>
</head>
<body><main>${breit ? inhalt : `<div class="karte"><div class="marke">Kurswerk</div>${inhalt}</div>`}</main></body>
</html>`;
  return new Response(html, { status, headers: { 'Content-Type': 'text/html; charset=utf-8', ...SICHERHEITS_KOPF } });
}
