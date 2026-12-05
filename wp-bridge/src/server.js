// "Add from the server" with an encrypted envelope: a POSIX shell line (to paste as a hosting control-panel cron command)
// creates the application password with WP-CLI and pipes it DIRECTLY to `openssl pkeyutl`, encrypted with the tool's PUBLIC
// key (RSA-OAEP 2048, SHA-256, MGF1 SHA-256: the same envelope `add-encrypted` decrypts). The clear-text password lives only
// in a shell variable (printf is a builtin: it does not go through argv, stdout, stderr or disk).
// Output: `WPENVELOPE user=<login> uuid=<uuid> cipher=<base64>` or `WPENVELOPE error=<reason>`.
import crypto from 'node:crypto';
import { appName } from './wordpress.js';

const RE_PATH = /^\/[A-Za-z0-9_./-]+$/;
const RE_USER = /^[A-Za-z0-9_.@-]+$/;
const RE_MARK = /^[a-z0-9]{4,32}$/;

export const SERVER_REASONS = [
  'wp-not-found', 'openssl-missing', 'path-without-wordpress', 'no-admin', 'no-temp',
  'app-passwords-disabled', 'create-failed', 'encrypt-failed', 'invalid-arguments',
];

export function randomMark() {
  const a = 'abcdefghijklmnopqrstuvwxyz0123456789';
  return Array.from(crypto.randomBytes(10), (b) => a[b % a.length]).join('');
}

const pem = (publicB64) => ['-----BEGIN PUBLIC KEY-----', ...publicB64.match(/.{1,64}/g), '-----END PUBLIC KEY-----'];
const ERROR_FN = 'e(){ echo "WPENVELOPE error=$1"; }';
const q = (s) => `'${s}'`; // the values are already validated (no single quotes)

// Common body (function `g` and its call): shared by the long line (server-command) and the generic script (add.sh).
// Expects the variables R (path), U (user or empty), N (password name) and F (envelope file) to be already defined.
function addCore(publicB64) {
  const wp = '"$W" --path="$R"';
  return [
    'g(){',
    'W=$(command -v wp 2>/dev/null)',
    '[ -n "$W" ] || for c in /usr/local/bin/wp /usr/bin/wp "$HOME/bin/wp" "$HOME/.local/bin/wp"; do [ -x "$c" ] && { W=$c; break; }; done',
    '[ -n "$W" ] || { e wp-not-found; return 1; }',
    'command -v openssl >/dev/null 2>&1 || { e openssl-missing; return 1; }',
    `${wp} core is-installed >/dev/null 2>&1 || { e path-without-wordpress; return 1; }`,
    `[ -n "$U" ] || U=$(${wp} user list --role=administrator --field=user_login --orderby=ID 2>/dev/null | head -1)`,
    '[ -n "$U" ] || { e no-admin; return 1; }',
    'K=$(mktemp 2>/dev/null) || { e no-temp; return 1; }',
    `trap 'rm -f "$K"' EXIT`,
    `printf '%s\\n' ${pem(publicB64).map(q).join(' ')} > "$K"`,
    `P=$(${wp} user application-password create "$U" "$N" --porcelain 2>/dev/null | tail -n 1)`,
    // no password (or PHP noise on stdout): diagnose; an empty one would "successfully" encrypt nothing
    `case "$P" in ''|*[!A-Za-z0-9]*) P=; rm -f "$K"; if [ "$(${wp} eval 'echo wp_is_application_passwords_available() ? "yes" : "no";' 2>/dev/null | tail -n 1)" = no ]; then e app-passwords-disabled; else e create-failed; fi; return 1;; esac`,
    'C=$(printf %s "$P" | openssl pkeyutl -encrypt -pubin -inkey "$K" -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 2>/dev/null | base64 | tr -d \'\\n\')',
    'P=; rm -f "$K"',
    `I=$(${wp} user application-password list "$U" --fields=uuid,name --format=csv 2>/dev/null | grep -F "$N" | cut -d, -f1 | tail -n 1)`,
    `case "$I" in ''|*[!0-9A-Fa-f-]*) I=-;; esac`,
    // OAEP of RSA-2048 is 256 bytes = 344 base64 characters; otherwise the password just created is revoked
    `[ \${#C} -eq 344 ] || { [ "$I" = - ] || ${wp} user application-password delete "$U" "$I" >/dev/null 2>&1; e encrypt-failed; return 1; }`,
    'L="WPENVELOPE user=$U uuid=$I cipher=$C"',
    'printf \'%s\\n\' "$L" > "$F.tmp" && mv "$F.tmp" "$F"',
    'echo "$L"',
    '}',
    'g',
  ];
}

function validate({ root, user, mark, publicB64 }) {
  if (!RE_PATH.test(String(root ?? ''))) throw new Error('--root must be an absolute server path (only letters, digits, _ . / -), e.g. /home/user/domains/example.com/public_html');
  if (user && !RE_USER.test(user)) throw new Error('--user only accepts letters, digits and _ . @ -');
  if (!RE_MARK.test(mark)) throw new Error('--mark must be [a-z0-9], 4 to 32 characters');
  if (publicB64 !== undefined && !/^[A-Za-z0-9+/]+={0,2}$/.test(publicB64 ?? '')) throw new Error('The public key is not valid base64');
}

export function buildServerCommand(publicB64, { root, user = '', mark = randomMark(), date = new Date().toISOString().slice(0, 10) } = {}) {
  validate({ root, user, mark, publicB64 });
  const parts = [
    'umask 077',
    'PATH="$PATH:/usr/local/bin:/usr/bin:/bin"',
    `F="$HOME/.wp-bridge-${mark}.txt"`,
    // deletes envelopes older than 60 min (the envelope lives on disk only while the add lasts)
    `find "$HOME" -maxdepth 1 -name '.wp-bridge-*.txt' -mmin +60 -exec rm -f {} + 2>/dev/null`,
    'if [ -s "$F" ]; then cat "$F"; else',
    `R=${q(root)}; U=${q(user)}; N=${q(appName(date))}`,
    ERROR_FN,
    ...addCore(publicB64),
    'fi',
  ];
  // Joined with `; ` except after the words that open a block (`else`, `{`).
  let line = '';
  for (const p of parts) line += !line ? p : /(?:\belse|\{)$/.test(line) ? ` ${p}` : `; ${p}`;
  return line;
}

// ---- "Installed once per account" mode ---------------------------------------------------------------------------------------
// Hosting control-panel cron commands have limits (measured against a real hosting account; yours may differ):
//  - at most 255 characters COUNTING the escaping the panel applies to special characters (`$ ; { } [ ] | >`...): a line of
//    255 raw characters with many specials gets a 422; about 210 raw characters with a 160-character base64 chunk pass.
//    That is why the RAW cap here is 215.
//  - `%` breaks in cron.
//  - The panel appends its own output redirection to the command: the `>file` redirection of the LAST command is lost
//    (the file stays empty). Chunks therefore end in `;:` so the last command is the no-op.
//  - The output API returns only the LAST printed line.
// So the script (with the public key inside) is installed ONCE per account as `~/.wpb/add.sh` with several short commands,
// and every later add is a single short line: `cd;sh .wpb/add.sh '<path>' <mark> [user] 2>&1|tail -n 1`.
export const MAX_CRON = 255;
export const MAX_RAW = 215;
export const CHUNK_B64 = 160;
const INSTALL_DIR = '.wpb';

// Generic POSIX sh script: arguments <path> <mark> [user]. A `%` is fine inside (it does not go through cron). Same output
// and guarantees as the long line: envelope in `$HOME/.wp-bridge-<mark>.txt`, the 2nd run repeats the envelope, errors are
// `WPENVELOPE error=...`, revokes if encryption fails, clear-text password only in memory. The last printed line is always
// the WPENVELOPE line.
export function buildAddScript(publicB64) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(publicB64 ?? '')) throw new Error('The public key is not valid base64');
  const lines = [
    'umask 077',
    'PATH="$PATH:/usr/local/bin:/usr/bin:/bin"',
    'R=$1; M=$2; U=$3',
    ERROR_FN,
    // ALWAYS validate the arguments: the mark is part of a file path and the path/user reach WP-CLI
    `case "$R" in ''|*[!A-Za-z0-9_./-]*|[!/]*) e invalid-arguments; exit 1;; esac`,
    `case "$M" in ''|*[!a-z0-9]*) e invalid-arguments; exit 1;; esac`,
    `case "$U" in *[!A-Za-z0-9_.@-]*) e invalid-arguments; exit 1;; esac`,
    '[ ${#M} -ge 4 ] && [ ${#M} -le 32 ] || { e invalid-arguments; exit 1; }',
    'F="$HOME/.wp-bridge-$M.txt"',
    `find "$HOME" -maxdepth 1 -name '.wp-bridge-*.txt' -mmin +60 -exec rm -f {} + 2>/dev/null`,
    '[ -s "$F" ] && { cat "$F"; exit 0; }',
    'N="wp-bridge · $(date +%Y-%m-%d)"',
    ...addCore(publicB64),
  ];
  return `${lines.join('\n')}\n`;
}

export const shortHash = (buf) => crypto.createHash('sha256').update(buf).digest('hex').slice(0, 16);

// Returns { lines, hash, chunks, script, assemble }. `lines` = N "save chunk" commands (`cd;mkdir -p .wpb;[ -s .wpb/pNN ]||echo <160 b64>>.wpb/pNN;:`,
// idempotent: they can be re-run without duplicating) and a last "assemble" (`cd;cd .wpb;cat p??|base64 -d>add.sh;sha256sum add.sh|cut -c1-16`)
// whose output is the 16-hex hash to compare with `hash`. All <=215 raw characters, no `%`, POSIX sh.
export function buildServerInstaller(publicB64) {
  const script = buildAddScript(publicB64);
  const b64 = Buffer.from(script, 'utf8').toString('base64');
  const hash = shortHash(Buffer.from(script, 'utf8'));
  const nn = (i) => String(i).padStart(2, '0');
  const chunks = Math.ceil(b64.length / CHUNK_B64);
  if (chunks > 100) throw new Error('Too many chunks for p00-p99');
  const lines = [];
  for (let i = 0; i < chunks; i++) {
    lines.push(`cd;mkdir -p ${INSTALL_DIR};[ -s ${INSTALL_DIR}/p${nn(i)} ]||echo ${b64.slice(i * CHUNK_B64, (i + 1) * CHUNK_B64)}>${INSTALL_DIR}/p${nn(i)};:`);
  }
  const assemble = `cd;cd ${INSTALL_DIR};cat p??|base64 -d>add.sh;sha256sum add.sh|cut -c1-16`;
  lines.push(assemble);
  for (const l of lines) {
    if (l.length > MAX_RAW) throw new Error(`Installer line of ${l.length} characters (max ${MAX_RAW} raw)`);
    if (l.includes('%')) throw new Error('An installer line contains "%" (breaks in cron)');
  }
  return { lines, hash, chunks, script, assemble };
}

// Short cron line that runs the installed script. No `%`, <=215 raw characters.
export function buildCronAdd({ root, user = '', mark = randomMark() } = {}) {
  validate({ root, user, mark });
  const l = `cd;sh ${INSTALL_DIR}/add.sh ${q(root)} ${mark}${user ? ` ${user}` : ''} 2>&1|tail -n 1`;
  if (l.length > MAX_RAW) throw new Error(`The cron line is ${l.length} characters long (max ${MAX_RAW} raw): path too long`);
  return l;
}

// Parses the `WPENVELOPE ...` line (if the text has several, the last one). Returns { user, uuid, cipher } or throws with the reason.
export function parseServerEnvelope(text) {
  const lines = String(text ?? '').split(/\r?\n/).map((l) => l.trim()).filter((l) => l.startsWith('WPENVELOPE '));
  if (!lines.length) throw new Error('There is no "WPENVELOPE ..." line in the text');
  const fields = {};
  for (const m of lines[lines.length - 1].slice('WPENVELOPE '.length).matchAll(/(\w+)=(\S*)/g)) fields[m[1]] = m[2];
  if (fields.error) throw new Error(`The server returned error=${fields.error}`);
  if (!fields.user || !fields.cipher) throw new Error('The WPENVELOPE line does not carry user and cipher');
  return { user: fields.user, uuid: fields.uuid && fields.uuid !== '-' ? fields.uuid : '', cipher: fields.cipher };
}
