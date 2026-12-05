import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { execFile, spawnSync } from 'node:child_process';
import { promisify } from 'node:util';
import { CLI, FAKE_SECURITY, freePort, tempDir, useFakeKeychain } from '../support/helpers.js';
import { readEnvCredentials } from '../src/env.js';
import {
  addSite, AUTH_HEADER_WARNING, buildAddPlugin, createLftpTransport, createSshTransport, lftpScript, MAX_KEYCHAIN, readSites, removeSite, sha256Hex, wpRest,
} from '../src/wordpress.js';

const pexec = promisify(execFile);
const PHP = spawnSync('php', ['-v']).status === 0 ? 'php' : null;
const SECRET = 'abcd EFGH ijkl MNOP qrst UVWX'; // fake application password (WordPress prints them in groups of four)

// ---------- .env ----------
test('env: SFTP_* family (upper case)', () => {
  const c = readEnvCredentials('SFTP_HOST=site.example.com\nSFTP_PORT=2222\nSFTP_USER=alice\nSFTP_PASSWORD="a#b c"\nREMOTE_PATH=/var/www\n');
  assert.deepEqual({ ...c, seenKeys: undefined }, { protocol: 'sftp', host: 'site.example.com', port: 2222, user: 'alice', secret: 'a#b c', paths: ['/var/www'], seenKeys: undefined });
  assert.ok(c.seenKeys.includes('SFTP_HOST'));
  assert.equal(readEnvCredentials('SFTP_HOST=h\nSFTP_USER=u\nSFTP_PASS=p\n').port, 22);
});

test('env: FTP_* family with the FTP_POST typo, protocol ftp unless port 22', () => {
  const c = readEnvCredentials('FTP_HOST=ftp.example.com\nFTP_POST=21\nFTP_USER=u\nFTP_PASS=p\n');
  assert.equal(c.protocol, 'ftp');
  assert.equal(c.port, 21);
  assert.equal(c.secret, 'p');
  assert.equal(readEnvCredentials('FTP_HOST=h\nFTP_PORT=22\nFTP_USER=u\nFTP_PASSWORD=p\n').protocol, 'sftp');
});

test('env: lower case and YAML block with a path_ key', () => {
  const m = readEnvCredentials('sftp_server=h.example.com\nsftp_user=u\nsftp_password=p\n');
  assert.equal(m.protocol, 'sftp');
  assert.equal(m.host, 'h.example.com');
  const y = readEnvCredentials('OTHER=1\nftp_server:\n  host: "192.0.2.10"\n  user: "x"\n  password: \'y\'\n  port: 22\n  path_remote:/httpdocs/content\n');
  assert.equal(y.host, '192.0.2.10');
  assert.equal(y.user, 'x');
  assert.equal(y.secret, 'y');
  assert.equal(y.port, 22);
  assert.equal(y.protocol, 'sftp');
  assert.deepEqual(y.paths, ['/httpdocs/content']);
});

test('env: a missing password throws an error with key names only, never values', () => {
  assert.throws(() => readEnvCredentials('FTP_HOST=secret-host-value\nFTP_USER=secret-user-value\nOTHER_KEY=x\n'), (e) => {
    assert.match(e.message, /FTP_HOST/);
    assert.match(e.message, /OTHER_KEY/);
    assert.doesNotMatch(e.message, /secret-host-value|secret-user-value/);
    assert.deepEqual(e.seenKeys, ['FTP_HOST', 'FTP_USER', 'OTHER_KEY']);
    return true;
  });
});

// ---------- PHP plugin ----------
test('plugin: passes php -l, does not contain the token but contains its hash, and escapes dangerous values', { skip: !PHP }, () => {
  const token = 'one-time-token-value';
  const hash = sha256Hex(token);
  const php = buildAddPlugin({ tokenHash: hash, user: "o'brien\\x", preferredEmails: ["a'b@example.com", 'c@example.com'], name: "App ' \\ $x {$y}" });
  assert.ok(php.includes(hash));
  assert.ok(!php.includes(token));
  const dir = tempDir();
  const f = path.join(dir, 'p.php');
  fs.writeFileSync(f, php);
  const r = spawnSync(PHP, ['-l', f], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.throws(() => buildAddPlugin({ tokenHash: 'not-a-hash' }));
});

// ---------- lftp ----------
test('lftp: the script has no working-directory command and the password goes only over stdin, never in argv', async () => {
  const cred = { protocol: 'sftp', host: 'h.example.com', port: 22, user: 'u', secret: 'p"ass\\word-UNIQUE', paths: ['/x'] };
  const script = lftpScript(cred, ['cls -1 "x"']);
  assert.doesNotMatch(script, /\bpw[d]\b/);
  assert.match(script, /^set sftp:connect-program "ssh -a -x -o PubkeyAuthentication=no -o PreferredAuthentications=password -o StrictHostKeyChecking=no"/);
  assert.ok(script.includes('open -u "u","p\\"ass\\\\word-UNIQUE" sftp://h.example.com:22'));

  const calls = [];
  const run = async (bin, args, { stdin }) => {
    calls.push({ bin, args, stdin });
    return { code: 0, stdout: stdin.includes('@@0') ? '@@0\n\n@@1\n/public_html/wp-config.php\n' : '', stderr: '' };
  };
  const t = createLftpTransport(cred, { run, bin: 'fake-lftp' });
  const root = await t.locateRoot({});
  assert.equal(root, '.'); // candidates: first the paths from the .env ('/x'), then '.'
  assert.equal(calls.length, 1);
  for (const l of calls) {
    assert.deepEqual(l.args, []);
    assert.ok(![l.bin, ...l.args].join(' ').includes('UNIQUE'));
    assert.ok(l.stdin.includes('UNIQUE'));
    assert.doesNotMatch(l.stdin, /\bpw[d]\b/);
  }
  // sanitized errors do not leak the password
  const t2 = createLftpTransport(cred, { run: async () => ({ code: 1, stdout: '', stderr: 'Login failed sftp://u:p"ass\\word-UNIQUE@h.example.com' }), bin: 'x' });
  await assert.rejects(t2.locateRoot({}), (e) => !/UNIQUE|u:p/.test(e.message));
});

test('lftp: upload uses an explicit remote name with -o and remove uses rm -f', async () => {
  const cred = { protocol: 'ftp', host: 'h', port: 21, user: 'u', secret: 'pppp', paths: [] };
  const scripts = [];
  const t = createLftpTransport(cred, {
    run: async (b, a, { stdin }) => { scripts.push(stdin); return { code: 0, stdout: stdin.startsWith('set') && stdin.includes('cls -1') ? 'zz-a.php\n' : '', stderr: '' }; },
    bin: 'x',
  });
  await t.upload('.', 'zz-a.php', '<?php');
  assert.ok(scripts.some((g) => /put "[^"]+zz-a\.php" -o "wp-content\/mu-plugins\/zz-a\.php"/.test(g)));
  await t.remove('.', 'zz-a.php');
  assert.ok(scripts.some((g) => g.includes('rm -f "wp-content/mu-plugins/zz-a.php"')));
});

test('ssh: uses the alias, no passwords, and the content goes over stdin', async () => {
  const calls = [];
  const t = createSshTransport('my-alias', { run: async (bin, args, { stdin }) => { calls.push({ args, stdin }); return { code: 0, stdout: 'OK EXISTS', stderr: '' }; }, bin: 'ssh' });
  assert.equal(await t.locateRoot({ root: 'www' }), 'www');
  await t.upload('www', 'zz-a.php', 'CONTENT');
  assert.ok(calls.every((l) => l.args.includes('my-alias')));
  assert.ok(calls.some((l) => l.stdin === 'CONTENT'));
  assert.throws(() => createSshTransport('bad alias; rm'));
});

// ---------- add flow with doubles ----------
function fakeTransport({ uploadFails = false } = {}) {
  const t = {
    uploaded: [], removed: [], present: new Set(), content: null,
    async locateRoot({ root } = {}) { return root ?? 'public_html'; },
    async upload(root, name, content) { if (uploadFails) throw new Error('upload broken'); t.content = content; t.uploaded.push(name); t.present.add(name); },
    async remove(root, name) { t.removed.push(name); t.present.delete(name); },
    async exists(root, name) { return t.present.has(name); },
  };
  return t;
}

// Server that simulates the mu-plugin (POST /) and the REST API (users/me with Basic auth).
async function wpServer(transport, { mode = 'ok' } = {}) {
  const port = await freePort();
  const requests = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (d) => { body += d; });
    req.on('end', () => {
      requests.push({ method: req.method, url: req.url });
      if (req.method === 'POST' && req.url === '/') {
        if (mode === 'post-500') { res.writeHead(500); return res.end('<html>boom</html>'); }
        const token = new URLSearchParams(body).get('wp_bridge_add');
        const hash = /\$expected_hash = '([0-9a-f]{64})'/.exec(transport.content ?? '')?.[1];
        if (!transport.present.size || sha256Hex(token ?? '') !== hash) { res.writeHead(200); return res.end('<html>home</html>'); }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, user: 'ana', secret: SECRET, uuid: 'uuid-1234', home: `http://127.0.0.1:${port}`, rest: `http://127.0.0.1:${port}/wp-json/` }));
      }
      if (req.url.startsWith('/wp-json/wp/v2/users/me/application-passwords/') && req.method === 'DELETE') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end('{"deleted":true}');
      }
      if (req.url.startsWith('/wp-json/wp/v2/users/me')) {
        const expected = `Basic ${Buffer.from(`ana:${SECRET}`).toString('base64')}`;
        if (mode === 'no-authorization' || req.headers.authorization !== expected) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          return res.end('{"code":"rest_not_logged_in","message":"You are not currently logged in.","data":{"status":401}}');
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ id: 1, slug: 'ana', roles: ['administrator'] }));
      }
      if (req.url.startsWith('/wp-json/wp/v2/missing')) { res.writeHead(404, { 'Content-Type': 'application/json' }); return res.end('{"code":"rest_no_route"}'); }
      res.writeHead(404); res.end();
    });
  });
  await new Promise((r) => server.listen(port, '127.0.0.1', r));
  return { port, requests, url: `http://127.0.0.1:${port}`, close: () => new Promise((r) => server.close(r)) };
}

test('add: uploads, triggers, deletes the plugin, stores in the keychain (<=128) and config without secrets, and verifies users/me', async () => {
  const dir = tempDir();
  const restore = useFakeKeychain(dir);
  const t = fakeTransport();
  const srv = await wpServer(t);
  try {
    const paths = { base: dir };
    const r = await addSite({ transport: t, url: srv.url, paths, origin: 'sftp' });
    assert.equal(r.verified, true);
    assert.deepEqual(r.warnings, []);
    assert.equal(t.uploaded.length, 1);
    assert.deepEqual(t.removed, t.uploaded);
    assert.equal(t.present.size, 0);
    assert.ok(!t.content.includes(SECRET));
    const keychain = JSON.parse(fs.readFileSync(path.join(dir, 'keychain.json'), 'utf8'));
    const value = keychain[`wp:127.0.0.1:${srv.port}`];
    assert.equal(value, `ana:${SECRET}`);
    assert.ok(value.length <= MAX_KEYCHAIN);
    const cfg = fs.readFileSync(path.join(dir, 'sites.json'), 'utf8');
    assert.doesNotMatch(cfg, new RegExp(SECRET));
    assert.equal(readSites(paths)[`127.0.0.1:${srv.port}`].uuid, 'uuid-1234');
    assert.doesNotMatch(JSON.stringify(r), new RegExp(SECRET));

    // wpRest and remove
    const host = `127.0.0.1:${srv.port}`;
    const me = await wpRest(host, 'get', 'wp/v2/users/me?context=edit', undefined, { paths });
    assert.equal(me.status, 200);
    assert.equal((await wpRest(host, 'GET', '/wp-json/wp/v2/missing', undefined, { paths })).status, 404);
    const b = await removeSite(host, { paths });
    assert.equal(b.revoked, true);
    assert.deepEqual(readSites(paths), {});
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, 'keychain.json'), 'utf8')), {});
  } finally {
    await srv.close();
    restore();
  }
});

test('add: a keychain value longer than 128 characters is rejected', async () => {
  const dir = tempDir();
  const restore = useFakeKeychain(dir);
  const t = fakeTransport();
  const srv = await wpServer(t);
  try {
    await assert.rejects(addSite({
      transport: t, url: srv.url, paths: { base: dir },
      fetchFn: async (u, o) => {
        const r = await fetch(u, o);
        if (o.method === 'POST') return new Response(JSON.stringify({ ok: true, user: 'u'.repeat(120), secret: 'c'.repeat(30), uuid: 'x', home: srv.url, rest: `${srv.url}/wp-json/` }), { status: 200 });
        return r;
      },
    }), /128/);
    assert.equal(t.present.size, 0);
  } finally { await srv.close(); restore(); }
});

test('add: deletes the plugin even if the POST fails (finally) and stores nothing', async () => {
  const dir = tempDir();
  const restore = useFakeKeychain(dir);
  const t = fakeTransport();
  const srv = await wpServer(t, { mode: 'post-500' });
  try {
    await assert.rejects(addSite({ transport: t, url: srv.url, paths: { base: dir } }), /did not return JSON/);
    assert.equal(t.uploaded.length, 1);
    assert.deepEqual(t.removed, t.uploaded);
    assert.equal(t.present.size, 0);
    assert.deepEqual(readSites({ base: dir }), {});
    assert.ok(!fs.existsSync(path.join(dir, 'keychain.json')));
  } finally { await srv.close(); restore(); }
});

test('add: if the upload fails it still tries to delete; if it cannot delete, it warns', async () => {
  const dir = tempDir();
  const t = fakeTransport({ uploadFails: true });
  await assert.rejects(addSite({ transport: t, url: 'http://127.0.0.1:1', paths: { base: dir } }), /upload broken/);
  assert.equal(t.removed.length, 1);
  const t2 = fakeTransport({ uploadFails: true });
  t2.exists = async () => true;
  await assert.rejects(addSite({ transport: t2, url: 'http://127.0.0.1:1', paths: { base: dir } }), /delete it by hand/);
  await assert.rejects(addSite({ transport: t, url: 'http://example.com', paths: { base: dir } }), /https/);
});

test('add: 401 on users/me gives the Authorization header warning (without applying it)', async () => {
  const dir = tempDir();
  const restore = useFakeKeychain(dir);
  const t = fakeTransport();
  const srv = await wpServer(t, { mode: 'no-authorization' });
  try {
    const r = await addSite({ transport: t, url: srv.url, paths: { base: dir } });
    assert.equal(r.verified, false);
    assert.equal(r.verification.status, 401);
    assert.ok(r.warnings.includes(AUTH_HEADER_WARNING));
    assert.match(r.warnings.join(' '), /SetEnvIf Authorization/);
    assert.equal(t.present.size, 0);
  } finally { await srv.close(); restore(); }
});

// ---------- CLI ----------
test('cli: list, test, rest (non-zero exit if >=400) and remove', async () => {
  const dir = tempDir();
  const restore = useFakeKeychain(dir);
  const t = fakeTransport();
  const srv = await wpServer(t);
  const env = { ...process.env, WP_BRIDGE_HOME: dir, WP_BRIDGE_SECURITY_BIN: FAKE_SECURITY, WP_BRIDGE_FAKE_KEYCHAIN: path.join(dir, 'keychain.json') };
  const cli = (args) => pexec(process.execPath, [CLI, ...args], { env }).then((r) => ({ code: 0, ...r }), (e) => ({ code: e.code, stdout: e.stdout, stderr: e.stderr }));
  const host = `127.0.0.1:${srv.port}`;
  try {
    assert.match((await cli(['list'])).stdout, /No WordPress sites/);
    await addSite({ transport: t, url: srv.url, paths: { base: dir } });
    const l = await cli(['list']);
    assert.match(l.stdout, new RegExp(host));
    assert.doesNotMatch(l.stdout + l.stderr, new RegExp(SECRET));
    const p = await cli(['test', host]);
    assert.equal(p.code, 0);
    assert.match(p.stdout, /OK as ana \(administrator\)/);
    const ok = await cli(['rest', host, 'GET', 'wp/v2/users/me']);
    assert.equal(ok.code, 0);
    assert.equal(JSON.parse(ok.stdout).slug, 'ana');
    const bad = await cli(['rest', host, 'GET', 'wp/v2/missing']);
    assert.notEqual(bad.code, 0);
    const removed = await cli(['remove', host]);
    assert.equal(removed.code, 0);
    assert.match(removed.stdout, /revoked/);
    assert.match((await cli(['list'])).stdout, /No WordPress sites/);
    assert.match((await cli(['help'])).stdout, /add-encrypted/);
  } finally { await srv.close(); restore(); }
});

test('wpRest retries only on 429/503 (honoring Retry-After) and returns the final response', async () => {
  const dir = tempDir();
  fs.writeFileSync(path.join(dir, 'sites.json'), JSON.stringify({ 'x.example.com': { url: 'https://x.example.com', rest: 'https://x.example.com/wp-json/', user: 'u', uuid: '1' } }));
  fs.writeFileSync(path.join(dir, 'keychain.json'), JSON.stringify({ 'wp:x.example.com': `u:${SECRET}` }));
  const restore = useFakeKeychain(dir);
  try {
    const statuses = [429, 503, 200];
    const calls = [];
    const fetchFn = async () => { const st = statuses[calls.length]; calls.push(st); return { status: st, text: async () => '{"ok":true}', headers: { get: (h) => (h === 'retry-after' && st === 429 ? '2' : null) } }; };
    const waits = [];
    const r = await wpRest('x.example.com', 'POST', 'wp/v2/pages/1', { a: 1 }, { paths: { base: dir }, fetchFn, retries: { sleep: async (ms) => waits.push(ms), notice: () => {} } });
    assert.equal(r.status, 200);
    assert.deepEqual(calls, [429, 503, 200]);
    assert.deepEqual(waits, [2000, 15000], 'Retry-After wins; otherwise the staggered wait');
    const r2 = await wpRest('x.example.com', 'GET', 'wp/v2/pages', undefined, { paths: { base: dir }, fetchFn: async () => ({ status: 404, text: async () => '{}', headers: { get: () => null } }), retries: { sleep: async () => { throw new Error('must not wait'); }, notice: () => {} } });
    assert.equal(r2.status, 404);
  } finally { restore(); }
});
