// Reads FTP/SFTP credentials from a .env file (several naming conventions). Error messages never include values.

const PARAM = {
  host: /^(host|server|hostname)$/,
  port: /^(port|post)$/, // `post` is a common typo for `port`
  user: /^(user|username|login)$/,
  secret: /^(pass|password|pwd)$/,
};
const PATH_KEY = /^(path_.*|.*_path|.*_dir|path|remote_path|remote_dir)$/;

function cleanValue(v) {
  const t = String(v ?? '').trim();
  const m = /^(["'])(.*)\1/.exec(t);
  if (m) return m[2];
  return t.replace(/\s+#.*$/, '').trim();
}

function familyOf(text) {
  const t = text.toLowerCase();
  if (t.startsWith('sftp') || t.includes('sftp')) return 'sftp';
  if (t.startsWith('ftp') || t.includes('ftp')) return 'ftp';
  return null;
}

export function readEnvCredentials(text) {
  const fam = { sftp: { paths: [] }, ftp: { paths: [] } };
  const seenKeys = [];
  let block = null; // { name, family }

  const assign = (family, key, value) => {
    const k = key.toLowerCase();
    for (const [field, re] of Object.entries(PARAM)) {
      if (re.test(k)) { fam[family][field] = value; return true; }
    }
    if (PATH_KEY.test(k)) { if (value) fam[family].paths.push(value); return true; }
    return false;
  };

  for (const rawLine of String(text ?? '').split(/\r?\n/)) {
    if (!rawLine.trim() || /^\s*#/.test(rawLine)) continue;
    const indented = /^\s+/.test(rawLine);
    if (indented && block) {
      const m = /^\s+([A-Za-z_][\w.-]*)\s*[:=]\s*(.*)$/.exec(rawLine);
      if (m) {
        seenKeys.push(`${block.name}.${m[1]}`);
        assign(block.family, m[1], cleanValue(m[2]));
      }
      continue;
    }
    block = null;
    const line = rawLine.replace(/^\s*export\s+/, '');
    const bl = /^([A-Za-z_][\w.-]*)\s*:\s*$/.exec(line); // `ftp_server:` opens a YAML block
    if (bl) {
      const family = familyOf(bl[1]);
      seenKeys.push(bl[1]);
      if (family) block = { name: bl[1], family };
      continue;
    }
    const m = /^([A-Za-z_][\w.-]*)\s*=\s*(.*)$/.exec(line);
    if (!m) continue;
    seenKeys.push(m[1]);
    const k = m[1].toLowerCase();
    const mf = /^(s?ftp)_(.+)$/.exec(k);
    if (mf) assign(mf[1], mf[2], cleanValue(m[2]));
    else if (PATH_KEY.test(k) && /^(path_|remote_path$|path$)/.test(k)) fam.ftp.paths.push(cleanValue(m[2]));
  }

  const complete = (f) => f.host && f.user && f.secret;
  const chosen = ['sftp', 'ftp'].find((n) => complete(fam[n]));
  if (!chosen) {
    const e = new Error(`Missing FTP/SFTP host, user or password in the .env file. Keys seen: ${seenKeys.join(', ') || '(none)'}`);
    e.seenKeys = seenKeys;
    throw e;
  }
  const f = fam[chosen];
  const host = String(f.host).replace(/^[a-z]+:\/\//i, '').replace(/\/.*$/, ''); // some .env files carry "ftp://1.2.3.4"
  const portNum = Number.parseInt(f.port, 10);
  const port = Number.isInteger(portNum) && portNum > 0 ? portNum : (chosen === 'sftp' ? 22 : 21);
  const protocol = chosen === 'sftp' || port === 22 ? 'sftp' : 'ftp';
  const paths = [...new Set([...fam.sftp.paths, ...fam.ftp.paths].filter(Boolean))];
  return { protocol, host, port, user: f.user, secret: f.secret, paths, seenKeys };
}
