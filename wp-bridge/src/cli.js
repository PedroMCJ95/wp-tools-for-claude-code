// wp-bridge command line.
import fs from 'node:fs';
import { resolvePaths } from './config.js';
import { readEnvCredentials } from './env.js';
import {
  addSite, adminEmailsFrom, appName, createLftpTransport, createSshTransport, readSites, removeSite, sanitize, testSite, wpRest,
} from './wordpress.js';
import { addEncrypted, buildChromeReadSnippet, buildChromeSnippet, loadOrCreateKeyPair } from './envelope.js';
import { buildCronAdd, buildServerCommand, buildServerInstaller, parseServerEnvelope } from './server.js';

export const USAGE = `wp-bridge: let Claude Code (or any script) work on WordPress sites over the REST API without sharing admin passwords.

Usage:
  wp-bridge add --url https://example.com (--env /path/.env | --ssh alias) [--root dir] [--user login] [--email addr]...
                                              (uploads a one-time mu-plugin over FTP/SFTP/SSH; it creates an application password and deletes itself)
  wp-bridge public-key                        (creates the RSA envelope key pair if missing; prints only the public key)
  wp-bridge chrome-snippet [--read]           (JS for a browser automation tool: creates the password in a logged-in wp-admin tab and encrypts it;
                                               --read prints the second snippet that returns the encrypted envelope)
  wp-bridge add-encrypted --url https://example.com --user <login> --cipher <base64|hex> [--uuid U] [--rest URL]
  wp-bridge server-command --root <WordPress root on the server> [--user login] [--mark id]
                                              (ONE POSIX shell line to paste as a hosting control-panel cron command: it creates the password with
                                               WP-CLI, encrypts it with openssl and prints "WPENVELOPE user=... uuid=... cipher=..." to stdout and to
                                               ~/.wp-bridge-<mark>.txt; a second run repeats the same envelope without creating another password;
                                               envelopes older than 60 min are deleted. Errors: "WPENVELOPE error=<reason>")
  wp-bridge server-installer [--chunk N]      (installs ~/.wpb/add.sh ONCE per account: prints, one per line, cron commands of at most 215 raw
                                               characters without "%": N chunks of 160 base64 characters plus one that assembles the script and
                                               prints a 16-hex hash; the hash and the chunk count go to stderr; --chunk N prints only line N)
  wp-bridge cron-add --root <WordPress root> [--user login] [--mark id]
                                              (the short cron line that runs the installed add.sh; same WPENVELOPE output as server-command)
  wp-bridge read-envelope "<WPENVELOPE line>" --url https://example.com [--rest URL]
                                              (parses the cron output line and runs add-encrypted)
  wp-bridge list
  wp-bridge test <host>
  wp-bridge remove <host>
  wp-bridge rest <host> <GET|POST|PUT|PATCH|DELETE> <route> [--json '{...}' | --json-file f]

Environment: WP_BRIDGE_HOME (data dir, default ~/.config/wp-bridge). Passwords live only in the OS keychain (macOS).`;

const text = (v) => (v === true || v === undefined ? '' : String(v));

export function parseArgs(argv) {
  const positional = [];
  const options = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      let key;
      let value;
      if (eq !== -1) { key = a.slice(2, eq); value = a.slice(eq + 1); }
      else if (argv[i + 1] !== undefined && !argv[i + 1].startsWith('--')) { key = a.slice(2); value = argv[++i]; }
      else { key = a.slice(2); value = true; }
      options[key] = key in options ? [].concat(options[key], value) : value; // a repeated option becomes a list
    } else {
      positional.push(a);
    }
  }
  return { positional, options };
}

function reportAdd(r) {
  console.log(`Added ${r.host}: user ${r.user}, application password stored in the keychain (wp:${r.host}).`);
  console.log(r.verified ? 'Verified: users/me OK as administrator.' : `NOT verified (HTTP ${r.verification.status}).`);
  for (const w of r.warnings ?? []) console.log(`WARNING: ${w}`);
  if (r.warning) console.log(`WARNING: ${r.warning}`);
  if (!r.verified) process.exitCode = 1;
}

export async function run(args, options) {
  const sub = args[0];
  const paths = resolvePaths();

  if (!sub || sub === 'help' || sub === '--help' || options.help) return console.log(USAGE);

  if (sub === 'add') {
    const url = text(options.url);
    if (!url) throw new Error(`Missing --url.\n${USAGE}`);
    if (!options.env && !options.ssh) throw new Error(`Missing --env or --ssh.\n${USAGE}`);
    let transport;
    let origin;
    if (options.ssh) {
      transport = createSshTransport(text(options.ssh));
      origin = `ssh:${options.ssh}`;
    } else {
      const cred = readEnvCredentials(fs.readFileSync(text(options.env), 'utf8'));
      transport = createLftpTransport(cred);
      origin = cred.protocol;
    }
    const r = await addSite({
      transport, url, user: text(options.user), emails: adminEmailsFrom(options.email), name: appName(), root: text(options.root) || null, origin, paths,
    });
    return reportAdd(r);
  }

  if (sub === 'public-key') {
    const { publicB64 } = await loadOrCreateKeyPair();
    console.log(publicB64);
    return;
  }

  if (sub === 'chrome-snippet') {
    if (options.read) return console.log(buildChromeReadSnippet());
    const { publicB64 } = await loadOrCreateKeyPair();
    return console.log(buildChromeSnippet(publicB64));
  }

  if (sub === 'add-encrypted') {
    const url = text(options.url);
    if (!url) throw new Error(`Missing --url.\n${USAGE}`);
    const r = await addEncrypted({ url, user: text(options.user), cipher: text(options.cipher), uuid: text(options.uuid), rest: text(options.rest), paths });
    return reportAdd(r);
  }

  if (sub === 'server-command') {
    const { publicB64 } = await loadOrCreateKeyPair();
    return console.log(buildServerCommand(publicB64, {
      root: text(options.root), user: text(options.user), ...(options.mark ? { mark: text(options.mark) } : {}),
    }));
  }

  if (sub === 'server-installer') {
    const { publicB64 } = await loadOrCreateKeyPair();
    const r = buildServerInstaller(publicB64);
    let out = r.lines;
    if (options.chunk !== undefined && options.chunk !== true) {
      const n = Number(options.chunk);
      if (!Number.isInteger(n) || n < 0 || n > r.chunks) throw new Error(`--chunk must be an integer from 0 to ${r.chunks} (${r.chunks} = the assemble line)`);
      out = [r.lines[n]];
    } else if (options.chunk === true) throw new Error(`--chunk needs a number (0 to ${r.chunks})`);
    for (const l of out) console.log(l);
    console.error(`# WPINSTALLER expected hash: ${r.hash} (${r.chunks} chunks of 160 base64 + 1 to assemble, 0...${r.chunks}; the assemble output must be exactly ${r.hash})`);
    return;
  }

  if (sub === 'cron-add') {
    return console.log(buildCronAdd({
      root: text(options.root), user: text(options.user), ...(options.mark ? { mark: text(options.mark) } : {}),
    }));
  }

  if (sub === 'read-envelope') {
    const url = text(options.url);
    if (!url) throw new Error(`Missing --url.\n${USAGE}`);
    if (!args[1]) throw new Error(`Missing the WPENVELOPE line (in quotes).\n${USAGE}`);
    const s = parseServerEnvelope(args.slice(1).join('\n'));
    const r = await addEncrypted({ url, user: s.user, cipher: s.cipher, uuid: s.uuid, rest: text(options.rest), paths });
    return reportAdd(r);
  }

  if (sub === 'list') {
    const sites = Object.entries(readSites(paths));
    if (!sites.length) return console.log('No WordPress sites registered (wp-bridge add ...).');
    for (const [host, s] of sites) console.log(`${host}  ${s.url}  user ${s.user}  added ${s.added}`);
    return;
  }

  if (sub === 'test') {
    const host = args[1];
    if (!host) throw new Error(`Missing the host.\n${USAGE}`);
    const r = await testSite(host, { paths });
    if (r.ok) console.log(`OK as ${r.user} (administrator)`);
    else {
      console.log(`FAIL: HTTP ${r.status}${r.roles.length ? `, roles ${r.roles.join(',')}` : ''}`);
      if (r.status === 401) console.log('If the user and password are correct, the server may strip the Authorization header: add `SetEnvIf Authorization "(.*)" HTTP_AUTHORIZATION=$1` to .htaccess');
      process.exitCode = 1;
    }
    return;
  }

  if (sub === 'rest') {
    const [, host, method, route] = args;
    if (!host || !method || !route) throw new Error(`Missing arguments.\n${USAGE}`);
    if (!/^(GET|POST|PUT|PATCH|DELETE)$/i.test(method)) throw new Error(`Invalid method: ${method}`);
    let body;
    if (options['json-file']) body = JSON.parse(fs.readFileSync(text(options['json-file']), 'utf8'));
    else if (options.json) body = JSON.parse(text(options.json));
    const r = await wpRest(host, method, route, body, { paths });
    console.log(JSON.stringify(r.json, null, 2));
    if (r.status >= 400) { console.error(`HTTP ${r.status}`); process.exitCode = 1; }
    return;
  }

  if (sub === 'remove') {
    const host = args[1];
    if (!host) throw new Error(`Missing the host.\n${USAGE}`);
    const r = await removeSite(host, { paths });
    console.log(`Removed ${r.host}: ${r.revoked ? 'application password revoked in WordPress' : 'NOT revoked on the server'}; keychain and configuration cleaned.`);
    if (r.warning) console.log(`WARNING: ${sanitize(r.warning)}`);
    return;
  }

  throw new Error(`Unknown command: ${sub}\n${USAGE}`);
}

export async function main(argv) {
  const { positional, options } = parseArgs(argv);
  try {
    await run(positional, options);
  } catch (e) {
    console.error(`Error: ${sanitize(e?.message ?? e)}`);
    process.exitCode = process.exitCode || 1;
  }
}
