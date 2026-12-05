// Secret redaction. Every secret that is read from or written to the keychain is registered here so it can be masked
// if it ever shows up in an error message or a process output.

export const knownSecrets = new Set();

export function redact(text) {
  let t = String(text ?? '');
  for (const s of knownSecrets) {
    if (s && s.length >= 4) t = t.split(s).join('********');
  }
  t = t.replace(/\/\/[^\s/:@]+:[^\s@]+@/g, '//<redacted>@');
  return t;
}

// Redacts known secrets, `user:secret@` fragments and any extra values given by the caller.
export function sanitize(text, extra = []) {
  let t = redact(String(text ?? '')).replace(/[A-Za-z0-9._-]+:[^@ ]+@/g, '<redacted>@');
  for (const s of extra) if (s && String(s).length >= 4) t = t.split(String(s)).join('********');
  return t;
}
