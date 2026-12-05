import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import vm from 'node:vm';
import crypto, { webcrypto } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { CLI, FAKE_SECURITY, freePort, tempDir, useFakeKeychain } from '../support/helpers.js';
import { readSites, removeSite, testSite } from '../src/wordpress.js';
import {
  addEncrypted, buildChromeReadSnippet, buildChromeSnippet, decryptEnvelope, envelopeBytes, loadOrCreateKeyPair,
} from '../src/envelope.js';

const pexec = promisify(execFile);
const SECRET = 'abcd EFGH ijkl MNOP qrst UVWX'; // fake application password

// Fake WordPress site: users/me (Basic ana:SECRET), list and delete of application passwords.
async function wpServer() {
  const port = await freePort();
  const requests = [];
  const srv = http.createServer((req, res) => {
    requests.push(`${req.method} ${req.url}`);
    const json = (st, o) => { res.writeHead(st, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); };
    if (!req.url.startsWith('/wp-json/')) { res.writeHead(404); return res.end(); }
    if (req.headers.authorization !== `Basic ${Buffer.from(`ana:${SECRET}`).toString('base64')}`) return json(401, { code: 'rest_not_logged_in' });
    if (req.url.startsWith('/wp-json/wp/v2/users/me/application-passwords/') && req.method === 'DELETE') return json(200, { deleted: true });
    if (req.url.startsWith('/wp-json/wp/v2/users/me/application-passwords')) {
      return json(200, [{ uuid: 'old', name: 'wp-bridge · 2026-01-01', created: '2026-01-01' }, { uuid: 'new-uuid', name: 'wp-bridge · 2026-10-30', created: '2026-10-30' }, { uuid: 'other', name: 'Some other app', created: '2026-12-01' }]);
    }
    if (req.url.startsWith('/wp-json/wp/v2/users/me')) return json(200, { id: 1, slug: 'ana', roles: ['administrator'] });
    res.writeHead(404); res.end();
  });
  await new Promise((r) => srv.listen(port, '127.0.0.1', r));
  return { port, requests, url: `http://127.0.0.1:${port}`, close: () => new Promise((r) => srv.close(r)) };
}

// What the browser would do: import the SPKI public key and encrypt with RSA-OAEP SHA-256 (WebCrypto).
async function encryptLikeBrowser(publicB64, text) {
  const k = await webcrypto.subtle.importKey('spki', Buffer.from(publicB64, 'base64'), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  return Buffer.from(await webcrypto.subtle.encrypt({ name: 'RSA-OAEP' }, k, new TextEncoder().encode(text)));
}

test('envelope: the RSA pair is created once (private key split in the keychain) and reused', async () => {
  const dir = tempDir();
  const restore = useFakeKeychain(dir);
  try {
    const a = await loadOrCreateKeyPair();
    assert.equal(a.created, true);
    const b = await loadOrCreateKeyPair();
    assert.equal(b.created, false);
    assert.equal(a.publicB64, b.publicB64);
    const store = JSON.parse(fs.readFileSync(path.join(dir, 'keychain.json'), 'utf8'));
    assert.ok(Object.keys(store).every((c) => c.startsWith('envelope-priv-')));
    assert.ok(Object.values(store).every((v) => v.length <= 128), 'no piece goes over the 128 limit of security');
    assert.equal(crypto.createPublicKey({ key: Buffer.from(a.publicB64, 'base64'), format: 'der', type: 'spki' }).asymmetricKeyDetails.modulusLength, 2048);
    // damaged key: it is not overwritten automatically
    store['envelope-priv-0'] = 'AAAA';
    fs.writeFileSync(path.join(dir, 'keychain.json'), JSON.stringify(store));
    await assert.rejects(loadOrCreateKeyPair(), /damaged/);
  } finally { restore(); }
});

test('envelope: encrypt with WebCrypto, decrypt with the private key (base64, base64url and hex with spaces)', async () => {
  const dir = tempDir();
  const restore = useFakeKeychain(dir);
  try {
    const { privateKey, publicB64 } = await loadOrCreateKeyPair();
    const c = await encryptLikeBrowser(publicB64, SECRET);
    assert.equal(decryptEnvelope(privateKey, c.toString('base64')), SECRET);
    assert.equal(decryptEnvelope(privateKey, c.toString('base64url')), SECRET);
    assert.equal(decryptEnvelope(privateKey, c.toString('hex').match(/.{1,64}/g).join(' ')), SECRET);
    assert.equal(envelopeBytes(c.toString('hex')).length, 256);
    // envelope encrypted with ANOTHER key: clear error and no clear text
    const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const foreign = crypto.publicEncrypt({ key: other.publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(SECRET));
    assert.throws(() => decryptEnvelope(privateKey, foreign.toString('base64')), (e) => /Could not decrypt/.test(e.message) && !e.message.includes(SECRET));
    assert.throws(() => decryptEnvelope(privateKey, '!not base64!'), /Could not decrypt|neither base64/);
  } finally { restore(); }
});

test('add-encrypted: stores like a normal add (keychain wp:host + sites.json) and list/test/remove work', async () => {
  const dir = tempDir();
  const restore = useFakeKeychain(dir);
  const srv = await wpServer();
  const host = `127.0.0.1:${srv.port}`;
  try {
    const { publicB64 } = await loadOrCreateKeyPair();
    const cipher = (await encryptLikeBrowser(publicB64, SECRET)).toString('base64');
    const r = await addEncrypted({ url: srv.url, user: 'ana', cipher, paths: { base: dir } });
    assert.equal(r.verified, true);
    assert.equal(r.host, host);
    assert.equal(r.uuid, 'new-uuid', 'without --uuid the most recent "wp-bridge" application password is used');
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'keychain.json'), 'utf8'))[`wp:${host}`], `ana:${SECRET}`);
    const site = readSites({ base: dir })[host];
    assert.equal(site.user, 'ana');
    assert.equal(site.rest, `${srv.url}/wp-json/`);
    assert.equal(site.origin, 'chrome');
    assert.equal((await testSite(host, { paths: { base: dir } })).ok, true);
    const removed = await removeSite(host, { paths: { base: dir } });
    assert.equal(removed.revoked, true);
    assert.ok(srv.requests.includes('DELETE /wp-json/wp/v2/users/me/application-passwords/new-uuid'));
    assert.deepEqual(readSites({ base: dir }), {});
    // bad ciphertext: nothing is stored
    await assert.rejects(addEncrypted({ url: srv.url, user: 'ana', cipher: 'AAAA', paths: { base: dir } }), /Could not decrypt/);
    assert.deepEqual(readSites({ base: dir }), {});
    await assert.rejects(addEncrypted({ url: 'http://example.com', user: 'ana', cipher: 'AAAA', paths: { base: dir } }), /https/);
  } finally { await srv.close(); restore(); }
});

// ---- the browser JS, run in a sandbox with a fake fetch and real WebCrypto ----
function fakeBrowser({ page = 'https://site.example.com/wp-admin/index.php', answers }) {
  const calls = [];
  const fakeFetch = async (url, opt = {}) => {
    calls.push({ url, method: opt.method ?? 'GET', headers: opt.headers ?? {}, body: opt.body });
    const f = answers(url, opt) ?? { status: 404, text: '' };
    return { ok: f.status >= 200 && f.status < 300, status: f.status, text: async () => f.text ?? JSON.stringify(f.json ?? null), json: async () => { if (f.json === undefined) throw new Error('no json'); return f.json; } };
  };
  const u = new URL(page);
  const box = { location: { origin: u.origin, pathname: u.pathname }, fetch: fakeFetch, crypto: webcrypto, atob, btoa, TextEncoder, Uint8Array, String, JSON, Array, Promise, Error };
  box.window = box;
  return { box: vm.createContext(box), box0: box, calls };
}
const adminOk = (url, opt) => {
  if (url.includes('admin-ajax.php?action=rest-nonce')) return { status: 200, text: 'abc123nonce' };
  if (url.includes('users/me/application-passwords') && opt.method === 'POST') return { status: 201, json: { uuid: 'u-9', name: 'x', password: SECRET } };
  if (url.includes('wp/v2/users/me')) return { status: 200, json: { slug: 'ana', username: 'ana_login', roles: ['administrator'] } };
  return { status: 404, text: '' };
};

test('chrome-snippet: creates the password, encrypts with the public key and does NOT return the password; the read call returns only the envelope', async () => {
  const dir = tempDir();
  const restore = useFakeKeychain(dir);
  try {
    const { privateKey, publicB64 } = await loadOrCreateKeyPair();
    const js = buildChromeSnippet(publicB64, { date: '2026-10-30' });
    assert.ok(js.includes(publicB64));
    assert.doesNotMatch(js, /PRIVATE|BEGIN/);
    const nav = fakeBrowser({ answers: adminOk });
    const r = await vm.runInContext(js, nav.box);
    assert.deepEqual(JSON.parse(JSON.stringify(r)), { state: 'ok', http: 201, user: 'ana_login', isAdmin: true });
    const returned = JSON.stringify(r);
    assert.doesNotMatch(returned + JSON.stringify(nav.box0.__wpEnvelopeState), /password|abcd|EFGH|UVWX/i, 'the returned value carries neither the password nor "password" keys');
    const post = nav.calls.find((l) => l.method === 'POST');
    assert.equal(post.headers['X-WP-Nonce'], 'abc123nonce');
    assert.deepEqual(JSON.parse(post.body), { name: 'wp-bridge · 2026-10-30' });
    const s = nav.box0.__wpEnvelope;
    assert.deepEqual(Object.keys(s).sort(), ['cipher', 'rest', 'site', 'user', 'uuid']); // (vm: Object.keys returns an array from the other realm; deepEqual tolerates it)
    assert.equal(s.site, 'https://site.example.com');
    assert.equal(decryptEnvelope(privateKey, s.cipher), SECRET, 'the envelope opens with the keychain private key');
    // second call
    const read = JSON.parse(await vm.runInContext(buildChromeReadSnippet(), nav.box));
    assert.equal(read.state, 'ok');
    assert.doesNotMatch(JSON.stringify(read), /password|abcd EFGH/i);
    assert.equal(decryptEnvelope(privateKey, read.cipher_hex), SECRET, 'the read (hex with spaces) also opens');
    assert.equal(read.uuid, 'u-9');
    // without having run anything: the read says so
    const empty = fakeBrowser({ answers: adminOk });
    assert.equal(JSON.parse(await vm.runInContext(buildChromeReadSnippet(), empty.box)).state, 'not_started');
  } finally { restore(); }
});

test('chrome-snippet: clear errors (no session, non-admin creates nothing, passwords disabled, firewall, outside wp-admin)', async () => {
  const dir = tempDir();
  const restore = useFakeKeychain(dir);
  try {
    const { publicB64 } = await loadOrCreateKeyPair();
    const js = buildChromeSnippet(publicB64);
    const exec = async (opts) => { const n = fakeBrowser(opts); return { r: await vm.runInContext(js, n.box), n }; };

    let { r } = await exec({ answers: (url) => (url.includes('rest-nonce') ? { status: 400, text: '0' } : undefined) });
    assert.equal(r.state, 'error'); assert.equal(r.http, 400); assert.match(r.reason, /no wp-admin session/);

    ({ r } = await exec({ answers: (url) => (url.includes('rest-nonce') ? { status: 200, text: 'n' } : url.includes('application-passwords') ? { status: 500, json: {} } : { status: 403, json: { code: 'rest_forbidden' } }) }));
    assert.equal(r.http, 403); assert.match(r.reason, /401\/403/);

    let nav;
    ({ r, n: nav } = await exec({ answers: (url) => (url.includes('rest-nonce') ? { status: 200, text: 'n' } : { status: 200, json: { slug: 'edi', roles: ['editor'] } }) }));
    assert.equal(r.state, 'error'); assert.equal(r.isAdmin, false); assert.match(r.reason, /not an administrator/);
    assert.equal(nav.calls.filter((l) => l.method === 'POST').length, 0, 'a non-admin creates nothing');
    assert.equal(nav.box0.__wpEnvelope, null);

    for (const st of [501, 404]) {
      ({ r } = await exec({ answers: (url, o) => (o.method === 'POST' ? { status: st, json: { code: 'application_passwords_disabled' } } : adminOk(url, o)) }));
      assert.equal(r.http, st); assert.match(r.reason, /disabled/);
    }
    ({ r } = await exec({ answers: (url, o) => (o.method === 'POST' ? { status: 403, json: {} } : adminOk(url, o)) }));
    assert.match(r.reason, /blocks/);

    ({ r } = await exec({ page: 'https://site.example.com/other/page', answers: adminOk }));
    assert.match(r.reason, /wp-admin/);
  } finally { restore(); }
});

test('cli: public-key is stable, chrome-snippet carries the public key, add-encrypted end to end, and help', async () => {
  const dir = tempDir();
  const srv = await wpServer();
  const env = { ...process.env, WP_BRIDGE_HOME: dir, WP_BRIDGE_SECURITY_BIN: FAKE_SECURITY, WP_BRIDGE_FAKE_KEYCHAIN: path.join(dir, 'keychain.json') };
  const cli = (args) => pexec(process.execPath, [CLI, ...args], { env }).then((r) => ({ code: 0, ...r }), (e) => ({ code: e.code, stdout: e.stdout, stderr: e.stderr }));
  const host = `127.0.0.1:${srv.port}`;
  try {
    const p1 = (await cli(['public-key'])).stdout.trim();
    const p2 = (await cli(['public-key'])).stdout.trim();
    assert.equal(p1, p2);
    assert.match(p1, /^[A-Za-z0-9+/]+=*$/);
    const sn = await cli(['chrome-snippet']);
    assert.ok(sn.stdout.includes(p1));
    assert.match((await cli(['chrome-snippet', '--read'])).stdout, /__wpEnvelope/);
    const cipher = (await encryptLikeBrowser(p1, SECRET)).toString('hex');
    const a = await cli(['add-encrypted', '--url', srv.url, '--user', 'ana', '--cipher', cipher, '--uuid', 'u-1']);
    assert.equal(a.code, 0, a.stderr);
    assert.match(a.stdout, /Added .*user ana/);
    assert.match(a.stdout, /Verified/);
    assert.doesNotMatch(a.stdout + a.stderr, /abcd EFGH|UVWX/, 'the decrypted password is never printed');
    assert.match((await cli(['list'])).stdout, new RegExp(host));
    const pr = await cli(['test', host]);
    assert.match(pr.stdout, /OK as ana/);
    assert.equal(readSites({ base: dir })[host].uuid, 'u-1');
    const removed = await cli(['remove', host]);
    assert.match(removed.stdout, /revoked/);
    const bad = await cli(['add-encrypted', '--url', srv.url, '--user', 'ana', '--cipher', 'AAAA']);
    assert.notEqual(bad.code, 0);
    const help = (await cli(['help'])).stdout;
    assert.match(help, /add-encrypted/);
    assert.match(help, /chrome-snippet/);
  } finally { await srv.close(); }
});
