// "Add from the logged-in Chrome" with an encrypted envelope: the application password is created in the browser (already
// logged in to wp-admin), encrypted there with the tool's PUBLIC key (RSA-OAEP 2048, SHA-256) and only the ciphertext travels;
// wp-bridge decrypts it with the private key (which lives in the keychain) and stores the site exactly like `wp-bridge add`.
// The clear-text password never goes through the model conversation, argv, logs or files.
import crypto from 'node:crypto';
import { deleteSecret, knownSecrets, readSecret, writeSecret } from './keychain.js';
import { MAX_KEYCHAIN, APP_NAME_PREFIX, appName, restUrl, saveSite, sanitize, testSite } from './wordpress.js';

export const ENVELOPE_SERVICE = 'wp-bridge-envelope';
// `security add-generic-password -w` over stdin truncates at 128 characters and a base64 PKCS#8 RSA-2048 key is about 1600:
// the private key is stored in pieces (envelope-priv-0, envelope-priv-1...) and the piece count in envelope-priv-n.
const PIECE = 100;
const COUNT_ACCOUNT = 'envelope-priv-n';

const keychainOptions = (bin) => ({ service: ENVELOPE_SERVICE, ...(bin ? { bin } : {}) });

export async function loadOrCreateKeyPair({ bin, read = readSecret, write = writeSecret, remove = deleteSecret } = {}) {
  const o = keychainOptions(bin);
  let n = null;
  try { n = await read(COUNT_ACCOUNT, o); } catch (e) { if (e.code !== 'NO_SECRET') throw e; }
  if (n !== null) {
    const pieces = [];
    for (let i = 0; i < Number(n); i++) pieces.push(await read(`envelope-priv-${i}`, o));
    try {
      const priv = crypto.createPrivateKey({ key: Buffer.from(pieces.join(''), 'base64'), format: 'der', type: 'pkcs8' });
      return { privateKey: priv, publicB64: crypto.createPublicKey(priv).export({ type: 'spki', format: 'der' }).toString('base64'), created: false };
    } catch {
      throw new Error(`The envelope key in the keychain (service ${ENVELOPE_SERVICE}) is damaged: it is not overwritten automatically; delete it by hand (accounts envelope-priv-*) to generate a new one`);
    }
  }
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 0x10001 });
  const b64 = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
  const pieces = [];
  for (let i = 0; i < b64.length; i += PIECE) pieces.push(b64.slice(i, i + PIECE));
  for (let i = 0; i < pieces.length; i++) await write(`envelope-priv-${i}`, pieces[i], o);
  await write(COUNT_ACCOUNT, String(pieces.length), o); // the counter goes last: without it the key "does not exist"
  const reread = [];
  for (let i = 0; i < pieces.length; i++) reread.push(await read(`envelope-priv-${i}`, o));
  if (reread.join('') !== b64) {
    for (const c of [COUNT_ACCOUNT, ...pieces.map((_, i) => `envelope-priv-${i}`)]) await remove(c, o);
    throw new Error('The keychain did not return the envelope key that was just stored; the attempt was deleted');
  }
  return { privateKey, publicB64: crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).toString('base64'), created: true };
}

// Accepts base64, base64url or hex (whitespace and dots are ignored).
export function envelopeBytes(text) {
  const t = String(text ?? '').replace(/[\s.]+/g, '');
  if (!t) throw new Error('The encrypted envelope is empty');
  if (/^[0-9a-fA-F]+$/.test(t) && t.length % 2 === 0 && t.length !== 344) return Buffer.from(t, 'hex');
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(t)) throw new Error('The encrypted envelope is neither base64 nor hex');
  return Buffer.from(t.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

export function decryptEnvelope(privateKey, text) {
  let clear;
  try {
    clear = crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, envelopeBytes(text)).toString('utf8');
  } catch {
    throw new Error('Could not decrypt the envelope (was it encrypted with another public key? run `wp-bridge chrome-snippet` again and repeat the browser step)');
  }
  knownSecrets.add(clear);
  return clear;
}

// ---------- JS for a browser automation tool (runs inside a logged-in wp-admin tab) ----------
export function buildChromeSnippet(publicB64, { date = new Date().toISOString().slice(0, 10) } = {}) {
  return `(() => {
  const PUB = ${JSON.stringify(publicB64)};
  const NAME = ${JSON.stringify(appName(date))};
  const done = (o) => { window.__wpEnvelopeState = o; return o; };
  window.__wpEnvelope = null;
  window.__wpEnvelopeState = { state: 'pending' };
  const task = (async () => {
    let http = 0, user = null, isAdmin = false;
    try {
      const p = location.pathname, i = p.indexOf('/wp-admin/');
      if (i < 0) return done({ state: 'error', http, user, isAdmin, reason: 'open a /wp-admin/ page of the site and repeat' });
      const home = location.origin + p.slice(0, i);
      const opt = { credentials: 'same-origin' };
      const rn = await fetch(home + '/wp-admin/admin-ajax.php?action=rest-nonce', opt);
      http = rn.status;
      const nonce = (await rn.text()).trim();
      if (!rn.ok || !nonce || nonce === '0' || nonce === '-1') return done({ state: 'error', http, user, isAdmin, reason: 'no wp-admin session (401/403): log in to the site' });
      const hdr = { 'X-WP-Nonce': nonce };
      const url = (base, route, q) => base + route + (q ? (base.includes('?') ? '&' : '?') + q : '');
      let base = null, me = null;
      for (const b of [home + '/wp-json/', home + '/?rest_route=/']) {
        const r = await fetch(url(b, 'wp/v2/users/me', 'context=edit&_fields=slug,username,roles'), { ...opt, headers: hdr });
        http = r.status;
        let j = null; try { j = await r.json(); } catch (e) { /* not JSON */ }
        if (r.status === 404 || !j) continue;
        base = b; me = { status: r.status, j }; break;
      }
      if (!base) return done({ state: 'error', http, user, isAdmin, reason: 'the REST API does not answer (404): check permalinks or a plugin that blocks it' });
      if (me.status === 401 || me.status === 403) return done({ state: 'error', http: me.status, user, isAdmin, reason: 'no permission (401/403): expired session or the REST API is blocked' });
      user = me.j.username || me.j.slug || null;
      isAdmin = Array.isArray(me.j.roles) && me.j.roles.includes('administrator');
      if (!isAdmin) return done({ state: 'error', http: me.status, user, isAdmin, reason: 'the logged-in user is not an administrator: nothing is created' });
      const rc = await fetch(url(base, 'wp/v2/users/me/application-passwords'), { ...opt, method: 'POST', headers: { ...hdr, 'Content-Type': 'application/json' }, body: JSON.stringify({ name: NAME }) });
      http = rc.status;
      let jc = null; try { jc = await rc.json(); } catch (e) { /* not JSON */ }
      if (rc.status === 501 || rc.status === 404) return done({ state: 'error', http, user, isAdmin, reason: 'application passwords are disabled (a security plugin, or the site does not use https)' });
      if (rc.status === 401 || rc.status === 403) return done({ state: 'error', http, user, isAdmin, reason: 'creation denied (401/403): a firewall or plugin blocks it' });
      if (rc.status !== 201 && rc.status !== 200) return done({ state: 'error', http, user, isAdmin, reason: 'unexpected answer when creating' });
      let pw = jc && jc.password;
      const pwId = jc && jc.uuid;
      if (!pw || !pwId) return done({ state: 'error', http, user, isAdmin, reason: 'the answer does not carry the expected data' });
      const key = await crypto.subtle.importKey('spki', Uint8Array.from(atob(PUB), (c) => c.charCodeAt(0)), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
      const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, new TextEncoder().encode(pw)));
      pw = null; jc = null;
      let bin = ''; for (const b of cipher) bin += String.fromCharCode(b);
      window.__wpEnvelope = { site: home, user, cipher: btoa(bin), uuid: pwId, rest: base };
      return done({ state: 'ok', http, user, isAdmin });
    } catch (e) {
      return done({ state: 'error', http, user, isAdmin, reason: String(e && e.message || e).slice(0, 120) });
    }
  })();
  return task;
})()`;
}

// Second call: returns the encrypted envelope (ciphertext plus non-secret data), as hex in case the tool filters base64.
export function buildChromeReadSnippet() {
  return `(() => {
  const s = window.__wpEnvelope, e = window.__wpEnvelopeState || { state: 'not_started' };
  if (!s) return JSON.stringify({ state: e.state, reason: e.reason || null });
  const bin = atob(s.cipher); let hex = '';
  for (let i = 0; i < bin.length; i++) hex += bin.charCodeAt(i).toString(16).padStart(2, '0');
  return JSON.stringify({ state: 'ok', site: s.site, user: s.user, uuid: s.uuid, rest: s.rest, cipher_hex: hex.match(/.{1,64}/g).join(' ') });
})()`;
}

// ---------- add-encrypted ----------
const basic = (login, secret) => `Basic ${Buffer.from(`${login}:${secret}`).toString('base64')}`;

async function request(fetchFn, url, login, secret) {
  const r = await fetchFn(url, { headers: { Accept: 'application/json', Authorization: basic(login, secret) }, redirect: 'manual', signal: AbortSignal.timeout(30_000) });
  let json = null;
  try { json = JSON.parse(await r.text()); } catch { /* not JSON */ }
  return { status: r.status, json };
}

export async function addEncrypted({ url, user, cipher, uuid = '', rest = '', paths, bin, fetchFn = fetch, now }) {
  if (!user) throw new Error('Missing --user (the login that the snippet returned)');
  if (!cipher) throw new Error('Missing --cipher');
  const u = new URL(url);
  const local = ['127.0.0.1', 'localhost'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(local && u.protocol === 'http:')) throw new Error('The URL must be https://');
  const host = u.host;
  const { privateKey } = await loadOrCreateKeyPair({ bin });
  const secret = decryptEnvelope(privateKey, cipher);
  if (/[\r\n]/.test(secret) || !secret.trim()) throw new Error('The decrypted envelope does not look like an application password; not stored');
  if (`${user}:${secret}`.length > MAX_KEYCHAIN) throw new Error('The keychain value is too long; not stored');

  // REST root: the one the browser reported or, failing that, whichever answers with these credentials.
  let base = String(rest || '');
  if (!base) {
    for (const c of [`${u.origin}/wp-json/`, `${u.origin}/?rest_route=/`]) {
      try {
        const r = await request(fetchFn, restUrl(c, 'wp/v2/users/me'), user, secret);
        if (r.status !== 404 && r.json) { base = c; break; }
      } catch (e) { throw new Error(sanitize(`Network failure talking to ${host}: ${e?.message ?? e}`, [secret])); }
    }
    if (!base) base = `${u.origin}/wp-json/`;
  }
  // uuid (so `remove` can revoke it): the browser's one or the most recent "wp-bridge" password.
  let id = String(uuid || '');
  let warning = null;
  if (!id) {
    try {
      const r = await request(fetchFn, restUrl(base, 'wp/v2/users/me/application-passwords'), user, secret);
      const mine = Array.isArray(r.json) ? r.json.filter((x) => String(x?.name ?? '').startsWith(APP_NAME_PREFIX)).sort((a, b) => String(b.created).localeCompare(String(a.created))) : [];
      if (mine[0]?.uuid) id = String(mine[0].uuid);
    } catch { /* warned below */ }
    if (!id) warning = 'Could not find out the uuid of the application password: `remove` will not be able to revoke it in WordPress (revoke it by hand in the profile) unless you repeat with --uuid';
  }
  await saveSite({ host, login: user, secret, url: `${u.origin}`, rest: base, uuid: id, origin: 'chrome', paths, bin, now });
  const p = await testSite(host, { paths, bin, fetchFn, retries: { notice: () => {} } });
  return { host, user, uuid: id, rest: base, verified: p.ok, verification: p, warning };
}
