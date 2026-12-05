// Secrets live ONLY in the operating system keychain. Never in files or logs.
// macOS: the `security` tool. Other systems fail with a clear message (Linux `secret-tool` is not implemented).
// The `security` binary can be replaced with WP_BRIDGE_SECURITY_BIN (tests use a fake that keeps state in a JSON file).
import { execFile } from 'node:child_process';
import { knownSecrets } from './redact.js';

export { knownSecrets };
export const KEYCHAIN_SERVICE = 'wp-bridge';

export function securityBin(env = process.env) {
  if (env.WP_BRIDGE_SECURITY_BIN) return env.WP_BRIDGE_SECURITY_BIN;
  if (process.platform === 'darwin') return '/usr/bin/security';
  throw new Error(`The OS keychain backend is only implemented for macOS (platform: ${process.platform}). Secret storage is not available here.`);
}

export function addCommand(account, service = KEYCHAIN_SERVICE) {
  return `security add-generic-password -s ${service} -a ${account} -w`;
}

export function readSecret(account, { bin, service = KEYCHAIN_SERVICE } = {}) {
  return new Promise((resolve, reject) => {
    let b;
    try { b = bin ?? securityBin(); } catch (e) { return reject(e); }
    execFile(b, ['find-generic-password', '-s', service, '-a', account, '-w'], { timeout: 15_000, maxBuffer: 64 * 1024 }, (error, stdout) => {
      if (error) {
        // Subprocess output is never included in the message: only what to do.
        const e = new Error(`There is no keychain entry for ${account}. Add it yourself with: ${addCommand(account, service)}`);
        e.code = 'NO_SECRET';
        return reject(e);
      }
      const secret = stdout.replace(/\r?\n$/, '');
      if (!secret) {
        const e = new Error(`The keychain entry for ${account} is empty. Add it again with: ${addCommand(account, service)}`);
        e.code = 'NO_SECRET';
        return reject(e);
      }
      knownSecrets.add(secret);
      resolve(secret);
    });
  });
}

// The value goes through STDIN (the interactive `-w` mode of `security` reads it twice), so it NEVER shows up in the
// process list.
export function writeSecret(account, value, { bin, service = KEYCHAIN_SERVICE } = {}) {
  return new Promise((resolve, reject) => {
    knownSecrets.add(value);
    let b;
    try { b = bin ?? securityBin(); } catch (e) { return reject(e); }
    const child = execFile(b, ['add-generic-password', '-U', '-s', service, '-a', account, '-w'], { timeout: 15_000, maxBuffer: 64 * 1024 }, (error) => {
      if (error) return reject(new Error(`Could not store the keychain entry "${account}"`));
      resolve();
    });
    child.stdin.on('error', () => { /* the process may close before reading */ });
    child.stdin.end(`${value}\n${value}\n`);
  });
}

// Deletes an entry (prints nothing). A missing entry is not an error.
export function deleteSecret(account, { bin, service = KEYCHAIN_SERVICE } = {}) {
  return new Promise((resolve) => {
    let b;
    try { b = bin ?? securityBin(); } catch { return resolve(false); }
    execFile(b, ['delete-generic-password', '-s', service, '-a', account], { timeout: 15_000, maxBuffer: 64 * 1024 }, (error) => resolve(!error));
  });
}
