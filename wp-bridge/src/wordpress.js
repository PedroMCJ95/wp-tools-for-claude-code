// WordPress bridge: create an Application Password (WordPress core feature) without opening wp-admin, plus a REST client.
// A one-time mu-plugin is uploaded over FTP/SFTP/SSH; it creates the password when it receives a token and deletes itself.
// Hard rules: no password in argv, logs, output or repository files. lftp credentials go through STDIN.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { deleteSecret, knownSecrets, readSecret, writeSecret } from './keychain.js';
import { sanitize } from './redact.js';

export { sanitize };

// Label of the Application Password created in WordPress.
export const appName = (date = new Date().toISOString().slice(0, 10)) => `wp-bridge · ${date}`;
export const APP_NAME_PREFIX = 'wp-bridge';
export const ROOT_CANDIDATES = ['.', 'public_html', 'httpdocs', 'htdocs', 'www', 'web'];
export const MAX_KEYCHAIN = 128; // `security add-generic-password -w` over stdin truncates at 128 characters
export const AUTH_HEADER_WARNING = 'the server seems to strip the Authorization header; fix: add `SetEnvIf Authorization "(.*)" HTTP_AUTHORIZATION=$1` to .htaccess (not applied)';

// Prefer these admin e-mails when choosing the administrator (optional, from --email).
export function adminEmailsFrom(option) {
  return [].concat(option ?? []).filter((e) => typeof e === 'string' && e);
}

// ---------- PHP ----------
function phpString(value) {
  return `'${String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
}

export function sha256Hex(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

export function buildAddPlugin({ tokenHash, user = '', preferredEmails = [], name = appName() }) {
  if (!/^[0-9a-f]{64}$/.test(tokenHash ?? '')) throw new Error('tokenHash must be a hexadecimal sha256');
  const emails = (preferredEmails ?? []).map((c) => phpString(String(c).toLowerCase())).join(', ');
  return `<?php
/**
 * wp-bridge: ONE-TIME application password creation. It deletes itself when used or after 15 minutes.
 * It does not contain the token, only its sha256.
 */
if (!defined('ABSPATH')) { exit; }
add_action('init', function () {
	if (empty($_POST['wp_bridge_add']) || !is_string($_POST['wp_bridge_add'])) { return; }
	$expected_hash = ${phpString(tokenHash)};
	if (!hash_equals($expected_hash, hash('sha256', $_POST['wp_bridge_add']))) { return; }
	if (time() - filemtime(__FILE__) > 900) { @unlink(__FILE__); return; }
	@unlink(__FILE__);
	$login = ${phpString(typeof user === 'string' ? user.trim() : '')};
	$preferred = array(${emails});
	$u = null;
	if ($login !== '') {
		$cand = get_user_by('login', $login);
		if ($cand && user_can($cand, 'manage_options')) { $u = $cand; }
	} else {
		$eligible = array();
		foreach (get_users(array('role' => 'administrator')) as $a) {
			if (in_array(strtolower($a->user_email), $preferred, true)) { $eligible[] = $a; }
		}
		if (count($eligible) === 1) { $u = $eligible[0]; }
	}
	if (!$u) {
		$admins = array();
		foreach (get_users(array('role' => 'administrator')) as $a) { $admins[] = $a->user_login; }
		wp_send_json(array('ok' => false, 'error' => 'user', 'admins' => $admins));
	}
	if (!function_exists('wp_is_application_passwords_available_for_user') || !wp_is_application_passwords_available_for_user($u)) {
		wp_send_json(array('ok' => false, 'error' => 'unavailable'));
	}
	$r = WP_Application_Passwords::create_new_application_password($u->ID, array('name' => ${phpString(name)}));
	if (is_wp_error($r)) {
		wp_send_json(array('ok' => false, 'error' => 'create', 'message' => $r->get_error_message()));
	}
	wp_send_json(array('ok' => true, 'user' => $u->user_login, 'secret' => $r[0], 'uuid' => $r[1]['uuid'], 'home' => home_url(), 'rest' => rest_url()));
}, 0);
`;
}

// ---------- processes ----------
export function runProcess(bin, args, { stdin = '', timeoutMs = 120_000 } = {}) {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let p;
    try {
      p = spawn(bin, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    } catch (e) {
      return resolve({ code: -1, stdout, stderr: String(e?.message ?? e) });
    }
    const timer = setTimeout(() => { try { p.kill('SIGKILL'); } catch { /* already finished */ } }, timeoutMs);
    p.stdout.on('data', (d) => { stdout += d; });
    p.stderr.on('data', (d) => { stderr += d; });
    p.on('error', (e) => { clearTimeout(timer); resolve({ code: -1, stdout, stderr: e.code === 'ENOENT' ? `binary not found: ${bin}` : String(e.message) }); });
    p.on('close', (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    p.stdin.on('error', () => { /* the process may close before reading */ });
    p.stdin.end(stdin);
  });
}

// ---------- transports ----------
const join = (...parts) => parts.filter((p) => p && p !== '.').join('/').replace(/\/{2,}/g, '/');
const qlftp = (s) => `"${String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
const qsh = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

// lftp script. The password goes ONLY here (text sent over stdin). Never use the working-directory command in lftp:
// it echoes the resolved URL, credentials included. Only cls / put / rm are used.
export function lftpScript(cred, commands) {
  const lines = [];
  if (cred.protocol === 'sftp') {
    lines.push('set sftp:connect-program "ssh -a -x -o PubkeyAuthentication=no -o PreferredAuthentications=password -o StrictHostKeyChecking=no"');
  }
  lines.push('set net:max-retries 2', 'set net:reconnect-interval-base 6');
  lines.push(`open -u ${qlftp(cred.user)},${qlftp(cred.secret)} ${cred.protocol}://${cred.host}:${cred.port}`);
  lines.push(...commands, 'bye');
  return lines.join('\n') + '\n';
}

function lftpBinary() {
  return fs.existsSync('/opt/homebrew/bin/lftp') ? '/opt/homebrew/bin/lftp' : 'lftp';
}

function candidatesOf({ root, extra = [] }) {
  if (root) return [root];
  return [...new Set([...extra, ...ROOT_CANDIDATES])];
}

export function createLftpTransport(cred, { run = runProcess, bin = lftpBinary() } = {}) {
  knownSecrets.add(cred.secret);
  const exec = async (commands) => {
    const r = await run(bin, [], { stdin: lftpScript(cred, commands) });
    return { ...r, stdout: sanitize(r.stdout, [cred.secret]), stderr: sanitize(r.stderr, [cred.secret]) };
  };
  return {
    name: `${cred.protocol}://${cred.host}:${cred.port}`,
    async locateRoot({ root } = {}) {
      const cands = candidatesOf({ root, extra: cred.paths ?? [] });
      const cmds = cands.flatMap((c, i) => [`echo "@@${i}"`, `cls -1 ${qlftp(join(c, 'wp-config.php'))}`]);
      const r = await exec(cmds);
      const pieces = r.stdout.split(/^@@(\d+)\s*$/m); // [before, idx, text, idx, text...]
      for (let i = 1; i < pieces.length; i += 2) {
        if (/wp-config\.php\s*$/m.test(pieces[i + 1] ?? '')) return cands[Number(pieces[i])];
      }
      throw new Error(`Cannot find wp-config.php in ${cands.join(', ')} over ${this.name}. Give the folder with --root. ${r.stderr.trim().split('\n').slice(0, 2).join(' | ').slice(0, 300)}`);
    },
    async upload(root, name, content) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wp-bridge-'));
      const local = path.join(dir, name);
      try {
        fs.writeFileSync(local, content, { mode: 0o600 }); // the plugin carries no secrets (only the token hash)
        const dest = join(root, 'wp-content', 'mu-plugins');
        const r = await exec([`mkdir -p ${qlftp(dest)}`, `put ${qlftp(local)} -o ${qlftp(join(dest, name))}`]);
        if (!(await this.exists(root, name))) throw new Error(`Could not upload the plugin over ${this.name}. ${r.stderr.trim().slice(0, 300)}`);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
    async remove(root, name) {
      await exec([`rm -f ${qlftp(join(root, 'wp-content', 'mu-plugins', name))}`]);
    },
    async exists(root, name) {
      const r = await exec([`cls -1 ${qlftp(join(root, 'wp-content', 'mu-plugins', name))}`]);
      return r.stdout.includes(name);
    },
  };
}

// SSH transport with an alias from ~/.ssh/config: no passwords anywhere.
export function createSshTransport(alias, { run = runProcess, bin = 'ssh' } = {}) {
  if (!/^[A-Za-z0-9._@-]+$/.test(alias)) throw new Error('Invalid SSH alias');
  const sh = (command, stdin = '') => run(bin, ['-o', 'BatchMode=yes', alias, command], { stdin });
  return {
    name: `ssh ${alias}`,
    async locateRoot({ root } = {}) {
      const cands = candidatesOf({ root });
      for (const c of cands) {
        const r = await sh(`test -f ${qsh(join(c, 'wp-config.php'))} && echo OK`);
        if (r.stdout.includes('OK')) return c;
      }
      throw new Error(`Cannot find wp-config.php in ${cands.join(', ')} over ssh ${alias}. Give the folder with --root.`);
    },
    async upload(root, name, content) {
      const dest = join(root, 'wp-content', 'mu-plugins');
      await sh(`mkdir -p ${qsh(dest)} && cat > ${qsh(join(dest, name))}`, content);
      if (!(await this.exists(root, name))) throw new Error(`Could not upload the plugin over ssh ${alias}`);
    },
    async remove(root, name) {
      await sh(`rm -f ${qsh(join(root, 'wp-content', 'mu-plugins', name))}`);
    },
    async exists(root, name) {
      const r = await sh(`test -e ${qsh(join(root, 'wp-content', 'mu-plugins', name))} && echo EXISTS`);
      return r.stdout.includes('EXISTS');
    },
  };
}

// ---------- non-secret configuration: sites.json ----------
const sitesFile = (paths) => paths.sites ?? path.join(paths.base, 'sites.json');

export function readSites(paths) {
  try {
    return JSON.parse(fs.readFileSync(sitesFile(paths), 'utf8'));
  } catch {
    return {};
  }
}

function writeSites(paths, sites) {
  fs.mkdirSync(paths.base, { recursive: true, mode: 0o700 });
  const f = sitesFile(paths);
  const tmp = `${f}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(sites, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, f);
}

// ---------- REST ----------
export function restUrl(rest, route) {
  const r = String(route ?? '').replace(/^\/+/, '').replace(/^wp-json\//, '');
  if (rest.includes('?')) return `${rest}${r.replace('?', '&')}`; // plain permalinks: ?rest_route=/
  return `${rest}${r}`;
}

const basic = (login, secret) => `Basic ${Buffer.from(`${login}:${secret}`).toString('base64')}`;

async function requestJson(url, { method = 'GET', login, secret, body, fetchFn = fetch, timeoutMs = 30_000 }) {
  const headers = { Accept: 'application/json', Authorization: basic(login, secret) };
  let payload;
  if (body !== undefined) { payload = JSON.stringify(body); headers['Content-Type'] = 'application/json'; }
  const r = await fetchFn(url, { method, headers, body: payload, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* not a JSON response */ }
  return { status: r.status, json, retryAfter: r.headers?.get?.('retry-after') ?? null };
}

// 429/503 (rate limit of the host): retried in here, with growing waits or whatever Retry-After says, so nobody has to
// wrap wp-bridge in retry loops.
export const RETRY_DELAYS_MS = [5_000, 15_000, 30_000, 60_000];
async function requestWithRetries(url, options, { delays = RETRY_DELAYS_MS, sleep = (ms) => new Promise((ok) => setTimeout(ok, ms)), notice = () => {} } = {}) {
  for (let i = 0; ; i++) {
    const r = await requestJson(url, options);
    if (![429, 503].includes(r.status) || i >= delays.length) return r;
    const asked = Number(r.retryAfter);
    const ms = Number.isFinite(asked) && asked > 0 ? Math.min(asked * 1000, 120_000) : delays[i];
    notice(`HTTP ${r.status}: retry ${i + 1}/${delays.length} in ${Math.round(ms / 1000)} s`);
    await sleep(ms);
  }
}

async function credentialsOf(host, { paths, read }) {
  const site = readSites(paths)[host];
  if (!site) throw new Error(`No WordPress site is registered with host ${host} (see: wp-bridge list)`);
  const value = await read(`wp:${host}`);
  const i = value.indexOf(':');
  if (i < 1) throw new Error(`The keychain entry wp:${host} does not have the expected format`);
  const secret = value.slice(i + 1);
  knownSecrets.add(secret);
  return { site, login: value.slice(0, i), secret };
}

export async function wpRest(host, method, route, body, { paths, fetchFn = fetch, bin, retries = {} } = {}) {
  const read = (c) => readSecret(c, bin ? { bin } : undefined);
  const { site, login, secret } = await credentialsOf(host, { paths, read });
  try {
    const notice = retries.notice ?? ((t) => process.stderr.write(`${t}\n`));
    return await requestWithRetries(restUrl(site.rest, route), { method: String(method).toUpperCase(), login, secret, body, fetchFn }, { ...retries, notice });
  } catch (e) {
    throw new Error(sanitize(`Network failure talking to ${host}: ${e?.message ?? e}`, [secret]));
  }
}

export async function testSite(host, opts) {
  const r = await wpRest(host, 'GET', 'wp/v2/users/me?context=edit', undefined, opts);
  const roles = r.json?.roles ?? [];
  return { ok: r.status === 200 && roles.includes('administrator'), status: r.status, user: r.json?.slug ?? r.json?.name ?? null, roles };
}

// ---------- add ----------
function jsonOf(text) {
  try { return JSON.parse(text); } catch { /* maybe there is noise (PHP notices) in front */ }
  const i = text.indexOf('{');
  if (i >= 0) { try { return JSON.parse(text.slice(i)); } catch { /* nothing */ } }
  return null;
}

// Stores a finished registration: `login:secret` in the keychain (wp:<host>) and the non-secret data in sites.json.
// Shared by `add` (mu-plugin over FTP/SSH) and `add-encrypted` (password created from a logged-in browser or the server).
export async function saveSite({ host, login, secret, url, rest, uuid, origin, paths, bin, now = () => new Date().toISOString() }) {
  const value = `${login}:${secret}`;
  if (value.length > MAX_KEYCHAIN) throw new Error(`The keychain value is ${value.length} characters long (maximum ${MAX_KEYCHAIN}); not stored`);
  await writeSecret(`wp:${host}`, value, bin ? { bin } : undefined);
  const sites = readSites(paths);
  sites[host] = { url: String(url), rest: String(rest), user: login, uuid: String(uuid), added: now(), origin };
  writeSites(paths, sites);
}

export async function addSite({
  transport, url, user = '', emails = [], name = appName(), root = null, origin = 'ftp',
  paths, fetchFn = fetch, bin, now = () => new Date().toISOString(),
}) {
  const u = new URL(url);
  const local = ['127.0.0.1', 'localhost'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(local && u.protocol === 'http:')) throw new Error('The URL must be https://');
  const base = `${u.origin}/`;
  const host = u.host;
  const warnings = [];

  const token = crypto.randomBytes(32).toString('base64url');
  knownSecrets.add(token);
  const pluginName = `zz-wp-bridge-add-${crypto.randomBytes(6).toString('hex')}.php`;
  const siteRoot = await transport.locateRoot({ root });
  const plugin = buildAddPlugin({ tokenHash: sha256Hex(token), user, preferredEmails: emails, name });

  let answer;
  let mainError = null;
  try {
    await transport.upload(siteRoot, pluginName, plugin);
    const r = await fetchFn(base, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ wp_bridge_add: token }).toString(),
      redirect: 'manual',
      signal: AbortSignal.timeout(30_000),
    });
    const text = await r.text();
    if (r.status >= 300 && r.status < 400) throw new Error(`The site redirects (${r.status}) instead of answering: use the exact final URL (with https and www if needed)`);
    answer = jsonOf(text);
    if (!answer) throw new Error(`The site did not return JSON (HTTP ${r.status}): page cache, firewall, or the mu-plugin did not load?`);
    if (answer.secret) knownSecrets.add(answer.secret);
  } catch (e) {
    mainError = e;
  } finally {
    try {
      await transport.remove(siteRoot, pluginName);
      if (await transport.exists(siteRoot, pluginName)) warnings.push(`WARNING: could not delete ${pluginName} from wp-content/mu-plugins; delete it by hand (it expires on its own after 15 min and no valid token remains)`);
    } catch (e) {
      warnings.push(`WARNING: could not confirm the deletion of ${pluginName}: ${sanitize(e?.message ?? e)}. Delete it by hand from wp-content/mu-plugins`);
    }
  }
  if (mainError) {
    const e = new Error(sanitize(mainError.message, [token]) + (warnings.length ? ` - ${warnings.join(' ')}` : ''));
    e.warnings = warnings;
    throw e;
  }
  if (!answer.ok) {
    const detail = answer.error === 'user'
      ? `could not choose an administrator (administrators: ${(answer.admins ?? []).join(', ') || 'none'}); pass --user`
      : answer.error === 'unavailable' ? 'application passwords are not available (site without https, or disabled by a plugin?)' : `error "${answer.error}" ${answer.message ?? ''}`;
    const e = new Error(`Add failed: ${sanitize(detail)}${warnings.length ? ' - ' + warnings.join(' ') : ''}`);
    e.warnings = warnings;
    throw e;
  }

  const login = String(answer.user);
  const secret = String(answer.secret);
  const rest = String(answer.rest);
  await saveSite({ host, login, secret, url: String(answer.home || base), rest, uuid: String(answer.uuid), origin, paths, bin, now });

  // Verification: users/me must answer 200 with the administrator role
  let verification = { ok: false, status: 0 };
  try {
    const v = await requestJson(restUrl(rest, 'wp/v2/users/me?context=edit'), { login, secret, fetchFn });
    const roles = v.json?.roles ?? [];
    verification = { ok: v.status === 200 && roles.includes('administrator'), status: v.status, roles };
    if (v.status === 401) warnings.push(AUTH_HEADER_WARNING);
    else if (!verification.ok) warnings.push(`The users/me check returned HTTP ${v.status}${roles.length ? ` with roles ${roles.join(',')}` : ''}`);
  } catch (e) {
    warnings.push(`Could not verify users/me: ${sanitize(e?.message ?? e, [secret])}`);
  }
  return { host, user: login, uuid: String(answer.uuid), rest, verified: verification.ok, verification, warnings };
}

// ---------- remove ----------
export async function removeSite(host, { paths, fetchFn = fetch, bin } = {}) {
  const sites = readSites(paths);
  const site = sites[host];
  if (!site) throw new Error(`No WordPress site is registered with host ${host}`);
  let revoked = false;
  let warning = null;
  try {
    const r = await wpRest(host, 'DELETE', `wp/v2/users/me/application-passwords/${site.uuid}`, undefined, { paths, fetchFn, bin });
    revoked = r.status >= 200 && r.status < 300;
    if (!revoked) warning = `The server answered HTTP ${r.status} when revoking the application password; revoke it by hand in the WordPress profile`;
  } catch (e) {
    warning = `Could not revoke on the server: ${sanitize(e?.message ?? e)}`;
  }
  await deleteSecret(`wp:${host}`, bin ? { bin } : undefined);
  delete sites[host];
  writeSites(paths, sites);
  return { host, revoked, warning };
}
