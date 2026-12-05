import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { CLI, FAKE_SECURITY, freePort, tempDir, useFakeKeychain } from '../support/helpers.js';
import { readSites } from '../src/wordpress.js';
import { addEncrypted, loadOrCreateKeyPair } from '../src/envelope.js';
import { buildAddScript, buildCronAdd, buildServerCommand, buildServerInstaller, parseServerEnvelope, shortHash, SERVER_REASONS } from '../src/server.js';

const pexec = promisify(execFile);
const OPENSSL = ['/opt/homebrew/bin/openssl', '/usr/bin/openssl'].find((p) => fs.existsSync(p));
const PW = 'aB3dEfGh1jKlMn0pQrStUv9x'; // test application password (24 alphanumerics, like WordPress ones)
const UUID = '5b9a1c3e-1111-4222-8333-444455556666';
const TOOLS = ['find', 'cat', 'tail', 'head', 'tr', 'base64', 'mktemp', 'rm', 'cut', 'grep', 'mv', 'dirname', 'env', 'date', 'mkdir', 'ls', 'wc', 'tee', 'sha256sum', 'sh'];

// Fake `wp`: counts creations in $WP_COUNT and never prints anything beyond what the real one would.
function mountFakeServer({ withWp = true, withOpenssl = true, mode = 'normal' } = {}) {
  const dir = tempDir('wp-server-');
  const bin = path.join(dir, 'bin'); const home = path.join(dir, 'home');
  fs.mkdirSync(bin); fs.mkdirSync(home);
  for (const h of TOOLS) for (const d of ['/usr/bin', '/bin', '/sbin', '/usr/sbin']) if (fs.existsSync(path.join(d, h))) { fs.symlinkSync(path.join(d, h), path.join(bin, h)); break; }
  if (withOpenssl) fs.symlinkSync(OPENSSL, path.join(bin, 'openssl'));
  const count = path.join(dir, 'created.txt'); fs.writeFileSync(count, '');
  if (withWp) {
    fs.writeFileSync(path.join(bin, 'wp'), `#!/bin/sh
case "$*" in
  *"core is-installed"*) [ "$WP_MODE" = nocore ] && exit 1; exit 0;;
  *"user list"*) [ "$WP_MODE" = noadmin ] || echo "admin_real"; exit 0;;
  *"application-password create"*)
    [ "$WP_MODE" = disabled ] && { echo "Error: Application passwords are not available." >&2; exit 1; }
    echo "x" >> "$WP_COUNT"; echo "${PW}"; exit 0;;
  *"application-password list"*) echo "uuid,name"; echo "${UUID},\\"wp-bridge · $WP_DATE\\""; exit 0;;
  *"application-password delete"*) echo "$*" >> "$WP_COUNT.deleted"; exit 0;;
  *eval*) [ "$WP_MODE" = disabled ] && echo no || echo yes; exit 0;;
esac
exit 1
`, { mode: 0o755 });
  }
  const env = { PATH: bin, HOME: home, WP_COUNT: count, WP_MODE: mode, TMPDIR: dir, WP_DATE: '2026-11-01' };
  const exec = async (line, extraEnv = {}) => {
    // on error the script exits with code 1 (cron logs it as a failure) but leaves "WPENVELOPE error=..." on stdout
    const r = await pexec('/bin/sh', ['-c', line], { env: { ...env, ...extraEnv } }).catch((e) => (typeof e.code === 'number' && e.stdout !== undefined ? { stdout: e.stdout, stderr: e.stderr, code: e.code } : Promise.reject(new Error(String(e.message).slice(0, 300)))));
    return { out: r.stdout, err: r.stderr, code: r.code ?? 0 };
  };
  return { dir, home, count, exec, created: () => fs.readFileSync(count, 'utf8').split('\n').filter(Boolean).length };
}

const LINE = (pub, extra = {}) => buildServerCommand(pub, { root: '/home/u1/domains/example.com/public_html', mark: 'abc123xyz0', date: '2026-11-01', ...extra });

function filesContaining(dir, text) {
  const found = [];
  const walk = (d) => { for (const n of fs.readdirSync(d)) { const p = path.join(d, n); const st = fs.lstatSync(p); if (st.isDirectory()) walk(p); else if (st.isFile() && fs.readFileSync(p, 'utf8').includes(text)) found.push(p); } };
  walk(dir);
  return found;
}

// Fake WordPress site that accepts Basic admin_real:PW
async function wpSite() {
  const port = await freePort();
  const srv = http.createServer((req, res) => {
    const json = (st, o) => { res.writeHead(st, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); };
    if (req.headers.authorization !== `Basic ${Buffer.from(`admin_real:${PW}`).toString('base64')}`) return json(401, { code: 'rest_not_logged_in' });
    if (req.url.startsWith('/wp-json/wp/v2/users/me')) return json(200, { id: 1, slug: 'admin_real', roles: ['administrator'] });
    res.writeHead(404); res.end();
  });
  await new Promise((r) => srv.listen(port, '127.0.0.1', r));
  return { port, close: () => new Promise((r) => srv.close(r)) };
}

test('server-command: a single POSIX line (sh and dash accept it), without the private key and with the keychain public key', async () => {
  const dir = tempDir(); const restore = useFakeKeychain(dir);
  try {
    const { publicB64 } = await loadOrCreateKeyPair();
    const l = LINE(publicB64);
    assert.ok(!/[\r\n]/.test(l));
    for (const sh of ['/bin/sh', '/bin/dash']) if (fs.existsSync(sh)) await pexec(sh, ['-n', '-c', l]);
    assert.ok(l.includes('rsa_oaep_md:sha256') && l.includes('rsa_mgf1_md:sha256') && l.includes('rsa_padding_mode:oaep'));
    assert.ok(l.includes('.wp-bridge-abc123xyz0.txt') && l.includes('-mmin +60'));
    assert.ok(!/\bbash\b/.test(l));
    // input validation: nothing with quotes or substitutions reaches the shell
    assert.throws(() => LINE(publicB64, { root: "/x'; rm -rf ~ #" }), /--root/);
    assert.throws(() => LINE(publicB64, { root: 'relative' }), /--root/);
    assert.throws(() => LINE(publicB64, { user: 'a b$(x)' }), /--user/);
    assert.throws(() => LINE(publicB64, { mark: 'AB;x' }), /--mark/);
    const auto = buildServerCommand(publicB64, { root: '/home/u1/public_html' });
    assert.match(auto, /\.wp-bridge-[a-z0-9]{10}\.txt/);
  } finally { restore(); }
});

test('server-command: REAL round trip (system openssl -> add-encrypted), 2nd run repeats the envelope without creating another, and the password never touches stdout/stderr/disk', async () => {
  const dir = tempDir(); const restore = useFakeKeychain(dir);
  const sv = mountFakeServer();
  const site = await wpSite();
  try {
    const { publicB64 } = await loadOrCreateKeyPair();
    const l = LINE(publicB64);
    const a = await sv.exec(l);
    assert.match(a.out.trim(), /^WPENVELOPE user=admin_real uuid=[0-9a-f-]{36} cipher=[A-Za-z0-9+/]{342}==$/);
    assert.equal(a.err, '');
    assert.ok(!a.out.includes(PW));
    assert.equal(sv.created(), 1);
    // 2nd run (cron runs every minute): same envelope, no new password
    const b = await sv.exec(l);
    assert.equal(b.out, a.out);
    assert.equal(sv.created(), 1);
    // the clear password is in no file (neither HOME nor the temp dir) and the public key temp file was deleted
    assert.deepEqual(filesContaining(sv.dir, PW).filter((p) => !p.endsWith(`${path.sep}bin${path.sep}wp`)), []);
    assert.deepEqual(fs.readdirSync(sv.dir).filter((n) => /^tmp\./i.test(n)), []);
    assert.equal(fs.readFileSync(path.join(sv.home, '.wp-bridge-abc123xyz0.txt'), 'utf8').trim(), a.out.trim());
    assert.equal(fs.statSync(path.join(sv.home, '.wp-bridge-abc123xyz0.txt')).mode & 0o077, 0, 'envelope file for the owner only');
    // add-encrypted accepts exactly that base64 (same OAEP/MGF1 padding) and the password arrives intact
    const s = parseServerEnvelope(a.out);
    assert.equal(s.user, 'admin_real'); assert.equal(s.uuid, UUID);
    const r = await addEncrypted({ url: `http://127.0.0.1:${site.port}`, user: s.user, cipher: s.cipher, uuid: s.uuid, paths: { base: dir } });
    assert.equal(r.verified, true);
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'keychain.json'), 'utf8'))[`wp:127.0.0.1:${site.port}`], `admin_real:${PW}`);
    assert.equal(readSites({ base: dir })[`127.0.0.1:${site.port}`].uuid, UUID);
    // CLI read-envelope does the same from the line exactly as it came out of cron (with noise in front)
    const dir2 = tempDir();
    const env = { ...process.env, WP_BRIDGE_SECURITY_BIN: FAKE_SECURITY, WP_BRIDGE_FAKE_KEYCHAIN: path.join(dir, 'keychain.json'), WP_BRIDGE_HOME: dir2 };
    const cli = await pexec('node', [CLI, 'read-envelope', `cron output:\n${a.out}`, '--url', `http://127.0.0.1:${site.port}`], { env });
    assert.match(cli.stdout, /Added 127\.0\.0\.1:\d+: user admin_real/);
    assert.ok(!cli.stdout.includes(PW));
  } finally { await site.close(); restore(); }
});

test('server-command: envelopes older than 60 min are deleted, the given user is respected and errors store no envelope', async () => {
  const dir = tempDir(); const restore = useFakeKeychain(dir);
  try {
    const { publicB64 } = await loadOrCreateKeyPair();
    const sv = mountFakeServer();
    const old = path.join(sv.home, '.wp-bridge-old.txt'); const recent = path.join(sv.home, '.wp-bridge-recent.txt');
    fs.writeFileSync(old, 'WPENVELOPE x\n'); fs.writeFileSync(recent, 'WPENVELOPE y\n');
    const twoHoursAgo = new Date(Date.now() - 2 * 3600 * 1000); fs.utimesSync(old, twoHoursAgo, twoHoursAgo);
    const o = await sv.exec(LINE(publicB64, { user: 'site.admin' }));
    assert.match(o.out, /^WPENVELOPE user=site\.admin /);
    assert.ok(!fs.existsSync(old)); assert.ok(fs.existsSync(recent));

    const cases = [
      ['wp-not-found', { withWp: false }], ['openssl-missing', { withOpenssl: false }], ['no-admin', { mode: 'noadmin' }],
      ['path-without-wordpress', { mode: 'nocore' }], ['app-passwords-disabled', { mode: 'disabled' }],
    ];
    for (const [reason, cfg] of cases) {
      assert.ok(SERVER_REASONS.includes(reason));
      const e = mountFakeServer(cfg);
      // without wp: the fixed candidates (/usr/local/bin/wp...) must not exist on this machine for the test to be valid
      if (reason === 'wp-not-found' && ['/usr/local/bin/wp', '/usr/bin/wp'].some((p) => fs.existsSync(p))) continue;
      // /usr/bin/openssl exists on this machine: the PATH addition is removed from the line to be able to test "openssl missing"
      const line = reason === 'openssl-missing' ? LINE(publicB64).replace('PATH="$PATH:/usr/local/bin:/usr/bin:/bin"; ', '') : LINE(publicB64);
      const r = await e.exec(line);
      assert.equal(r.out.trim(), `WPENVELOPE error=${reason}`, reason);
      assert.equal(r.err, ''); assert.equal(r.code, 1);
      assert.equal(fs.existsSync(path.join(e.home, '.wp-bridge-abc123xyz0.txt')), false, 'an error leaves no stored envelope (cron retries)');
      assert.equal(e.created(), 0);
      assert.throws(() => parseServerEnvelope(r.out), new RegExp(`error=${reason}`));
    }
  } finally { restore(); }
});

test('server-command: if openssl fails after creating the password, it is revoked and no envelope is emitted', async () => {
  const dir = tempDir(); const restore = useFakeKeychain(dir);
  try {
    const { publicB64 } = await loadOrCreateKeyPair();
    const sv = mountFakeServer();
    fs.rmSync(path.join(sv.dir, 'bin', 'openssl'));
    fs.writeFileSync(path.join(sv.dir, 'bin', 'openssl'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
    const r = await sv.exec(LINE(publicB64));
    assert.equal(r.out.trim(), 'WPENVELOPE error=encrypt-failed');
    assert.match(fs.readFileSync(`${sv.count}.deleted`, 'utf8'), /application-password delete admin_real 5b9a1c3e/);
  } finally { restore(); }
});

test('cli server-command: prints one line and validates --root; read-envelope rejects errors', async () => {
  const dir = tempDir();
  const env = { ...process.env, WP_BRIDGE_SECURITY_BIN: FAKE_SECURITY, WP_BRIDGE_FAKE_KEYCHAIN: path.join(dir, 'keychain.json') };
  const ok = await pexec('node', [CLI, 'server-command', '--root', '/home/u1/public_html', '--mark', 'zz11aa22bb'], { env });
  assert.equal(ok.stdout.trim().split('\n').length, 1);
  assert.ok(ok.stdout.includes('.wp-bridge-zz11aa22bb.txt'));
  await assert.rejects(pexec('node', [CLI, 'server-command'], { env }), /--root/);
  await assert.rejects(pexec('node', [CLI, 'read-envelope', 'WPENVELOPE error=no-admin', '--url', 'https://example.org'], { env }), /error=no-admin/);
});

// ---- "Installed once per account" mode (add.sh + installer + cron-add) -------------------------------------------------------

const today = () => new Date().toISOString().slice(0, 10);

test('server-installer: control-panel cron format (<=215 raw, no "%", 160-char base64 chunks in .wpb ending in ";:"), POSIX, idempotent and assembly identical to the script (temp HOME, 2 passes)', async () => {
  const dir = tempDir(); const restore = useFakeKeychain(dir);
  try {
    const { publicB64 } = await loadOrCreateKeyPair();
    const inst = buildServerInstaller(publicB64);
    assert.equal(inst.script, buildAddScript(publicB64));
    assert.equal(inst.hash, shortHash(Buffer.from(inst.script)));
    assert.match(inst.hash, /^[0-9a-f]{16}$/);
    assert.equal(inst.lines.length, inst.chunks + 1);
    assert.equal(inst.lines.at(-1), inst.assemble);
    assert.equal(inst.assemble, 'cd;cd .wpb;cat p??|base64 -d>add.sh;sha256sum add.sh|cut -c1-16');
    const chunks = inst.lines.slice(0, -1);
    for (const l of inst.lines) {
      assert.ok(l.length <= 215, `line of ${l.length} raw characters (max 215)`);
      assert.ok(!l.includes('%'), 'no %');
      assert.ok(!/[\r\n]/.test(l));
      for (const sh of ['/bin/sh', '/bin/dash']) if (fs.existsSync(sh)) await pexec(sh, ['-n', '-c', l]);
    }
    chunks.forEach((l, i) => {
      const nn = String(i).padStart(2, '0');
      const m = l.match(/^cd;mkdir -p \.wpb;\[ -s \.wpb\/p(\d\d) \]\|\|echo ([A-Za-z0-9+/=]+)>\.wpb\/p(\d\d);:$/);
      assert.ok(m, `format of chunk ${i}`);
      assert.equal(m[1], nn); assert.equal(m[3], nn);
      assert.ok(l.endsWith(';:'), 'the last command is the no-op (the panel appends its own redirection at the end)');
      assert.ok(i === chunks.length - 1 ? m[2].length <= 160 : m[2].length === 160, `chunk ${i}: ${m[2].length}`);
    });
    assert.equal(chunks.map((l) => l.match(/echo ([A-Za-z0-9+/=]+)>/)[1]).join(''), Buffer.from(inst.script).toString('base64'));
    // the script may carry "%" (date +%Y...) and is syntactically valid
    assert.ok(inst.script.includes('%'));
    for (const sh of ['/bin/sh', '/bin/dash']) if (fs.existsSync(sh)) await pexec(sh, ['-n', '-c', inst.script]);
    assert.equal(buildAddScript(publicB64).split('\n').filter((l) => l.startsWith('#')).length, 0);

    const sv = mountFakeServer();
    // each chunk twice (idempotent), with empty output (the last command is ":")
    for (const l of chunks) { const r1 = await sv.exec(l); await sv.exec(l); assert.equal(r1.out, ''); }
    const files = fs.readdirSync(path.join(sv.home, '.wpb')).sort();
    assert.deepEqual(files, chunks.map((_, i) => `p${String(i).padStart(2, '0')}`));
    let r = await sv.exec(inst.assemble);
    assert.equal(r.out.trim(), inst.hash);
    assert.equal(fs.readFileSync(path.join(sv.home, '.wpb', 'add.sh'), 'utf8'), inst.script);
    // re-run the whole batch: nothing changes
    for (const l of inst.lines) await sv.exec(l);
    assert.equal((await sv.exec(inst.assemble)).out.trim(), inst.hash);
    assert.equal(fs.readFileSync(path.join(sv.home, '.wpb', 'add.sh'), 'utf8'), inst.script);

    // corrupt or leftover chunk -> the hash does NOT match (the operator compares it)
    fs.writeFileSync(path.join(sv.home, '.wpb', 'p03'), 'AAAA\n');
    r = await sv.exec(inst.assemble);
    assert.notEqual(r.out.trim(), inst.hash);
    fs.rmSync(path.join(sv.home, '.wpb'), { recursive: true });
    for (const l of chunks) await sv.exec(l);
    assert.equal((await sv.exec(inst.assemble)).out.trim(), inst.hash);
  } finally { restore(); }
});

test('cron-add: with add.sh installed and a fake wp it yields an envelope that add-encrypted accepts; 2nd run, same envelope; bad arguments do not pass', async () => {
  const dir = tempDir(); const restore = useFakeKeychain(dir);
  const sv = mountFakeServer();
  const site = await wpSite();
  try {
    const { publicB64 } = await loadOrCreateKeyPair();
    const inst = buildServerInstaller(publicB64);
    for (const l of inst.lines) await sv.exec(l);
    const cron = buildCronAdd({ root: '/home/u1/domains/example.com/public_html', mark: 'abc123xyz0' });
    assert.ok(cron.length <= 215 && !cron.includes('%'));
    assert.equal(cron, "cd;sh .wpb/add.sh '/home/u1/domains/example.com/public_html' abc123xyz0 2>&1|tail -n 1");
    assert.equal(buildCronAdd({ root: '/home/u1/public_html', mark: 'zz11aa22bb', user: 'site.admin' }), "cd;sh .wpb/add.sh '/home/u1/public_html' zz11aa22bb site.admin 2>&1|tail -n 1");
    const envir = { WP_DATE: today() };
    const a = await sv.exec(cron, envir);
    assert.match(a.out.trim(), /^WPENVELOPE user=admin_real uuid=[0-9a-f-]{36} cipher=[A-Za-z0-9+/]{342}==$/);
    assert.equal(a.out.trim().split('\n').length, 1);
    assert.ok(!a.out.includes(PW)); assert.equal(sv.created(), 1);
    const b = await sv.exec(cron, envir);
    assert.equal(b.out, a.out); assert.equal(sv.created(), 1);
    assert.deepEqual(filesContaining(sv.dir, PW).filter((p) => !p.endsWith(`${path.sep}bin${path.sep}wp`)), []);
    assert.equal(fs.statSync(path.join(sv.home, '.wp-bridge-abc123xyz0.txt')).mode & 0o077, 0);
    assert.ok(fs.existsSync(path.join(sv.home, '.wpb', 'add.sh')));
    const s = parseServerEnvelope(a.out);
    const r = await addEncrypted({ url: `http://127.0.0.1:${site.port}`, user: s.user, cipher: s.cipher, uuid: s.uuid, paths: { base: dir } });
    assert.equal(r.verified, true);
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'keychain.json'), 'utf8'))[`wp:127.0.0.1:${site.port}`], `admin_real:${PW}`);
    // errors: last line = WPENVELOPE error=..., no stored envelope, and arguments with junk are rejected inside the script
    const bad = [
      "cd;sh .wpb/add.sh 'relative' abc123xyz0 2>&1|tail -n 1",
      "cd;sh .wpb/add.sh '/home/u1/x' 'AB;x' 2>&1|tail -n 1",
      "cd;sh .wpb/add.sh '/home/u1/x' ab 2>&1|tail -n 1",
      "cd;sh .wpb/add.sh '/home/u1/x' abc123xyz1 'a b' 2>&1|tail -n 1",
    ];
    for (const m of bad) assert.equal((await sv.exec(m, envir)).out.trim(), 'WPENVELOPE error=invalid-arguments', m);
    assert.equal(sv.created(), 1);
    const disabled = mountFakeServer({ mode: 'disabled' });
    for (const l of inst.lines) await disabled.exec(l);
    assert.equal((await disabled.exec(cron, envir)).out.trim(), 'WPENVELOPE error=app-passwords-disabled');
    assert.equal(fs.existsSync(path.join(disabled.home, '.wp-bridge-abc123xyz0.txt')), false);
  } finally { await site.close(); restore(); }
});

test('cli server-installer and cron-add: short lines, hash and chunk count on stderr, --chunk N, validate --root; server-command is unchanged', async () => {
  const dir = tempDir();
  const env = { ...process.env, WP_BRIDGE_SECURITY_BIN: FAKE_SECURITY, WP_BRIDGE_FAKE_KEYCHAIN: path.join(dir, 'keychain.json') };
  const ins = await pexec('node', [CLI, 'server-installer'], { env });
  const lines = ins.stdout.trim().split('\n');
  assert.ok(lines.length > 2 && lines.every((l) => l.length <= 215 && !l.includes('%')));
  const m = ins.stderr.match(/expected hash: ([0-9a-f]{16}) \((\d+) chunks/);
  assert.ok(m, 'expected hash and chunk count on stderr');
  assert.equal(Number(m[2]), lines.length - 1);
  assert.ok(lines.every((l, i) => i === lines.length - 1 ? l.startsWith('cd;cd .wpb;') : l.endsWith(';:')));
  // --chunk N: only that line (N = chunk count -> the assemble line)
  const c3 = await pexec('node', [CLI, 'server-installer', '--chunk', '3'], { env });
  assert.equal(c3.stdout.trim(), lines[3]);
  const cAsm = await pexec('node', [CLI, 'server-installer', '--chunk', String(lines.length - 1)], { env });
  assert.equal(cAsm.stdout.trim(), lines.at(-1));
  const c0 = await pexec('node', [CLI, 'server-installer', '--chunk', '0'], { env });
  assert.equal(c0.stdout.trim(), lines[0]);
  await assert.rejects(pexec('node', [CLI, 'server-installer', '--chunk', '999'], { env }), /--chunk/);
  await assert.rejects(pexec('node', [CLI, 'server-installer', '--chunk', 'x'], { env }), /--chunk/);
  const cron = await pexec('node', [CLI, 'cron-add', '--root', '/home/u1/public_html', '--mark', 'zz11aa22bb'], { env });
  assert.equal(cron.stdout.trim(), "cd;sh .wpb/add.sh '/home/u1/public_html' zz11aa22bb 2>&1|tail -n 1");
  await assert.rejects(pexec('node', [CLI, 'cron-add'], { env }), /--root/);
  await assert.rejects(pexec('node', [CLI, 'cron-add', '--root', "/x'; rm -rf ~ #"], { env }), /--root/);
  assert.throws(() => buildCronAdd({ root: `/${'a'.repeat(300)}` }), /215/);
  const long = await pexec('node', [CLI, 'server-command', '--root', '/home/u1/public_html'], { env });
  assert.equal(long.stdout.trim().split('\n').length, 1);
});
