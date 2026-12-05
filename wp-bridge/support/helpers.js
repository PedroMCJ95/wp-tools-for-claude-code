// Shared test helpers. Importing this file points the keychain at a fake `security` tool, so no test can ever touch the
// real keychain (each test additionally sets WP_BRIDGE_FAKE_KEYCHAIN to a temporary file).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const FAKE_SECURITY = path.join(ROOT, 'support', 'fake-security.js');
export const CLI = path.join(ROOT, 'bin', 'wp-bridge');

process.env.WP_BRIDGE_SECURITY_BIN = FAKE_SECURITY;
process.env.WP_BRIDGE_FAKE_KEYCHAIN = path.join(os.tmpdir(), `wp-bridge-unset-${process.pid}.json`);

export function tempDir(prefix = 'wp-bridge-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

// Points the fake keychain at a file inside `dir`; returns a function that restores the previous value.
export function useFakeKeychain(dir) {
  const prev = process.env.WP_BRIDGE_FAKE_KEYCHAIN;
  process.env.WP_BRIDGE_FAKE_KEYCHAIN = path.join(dir, 'keychain.json');
  return () => { process.env.WP_BRIDGE_FAKE_KEYCHAIN = prev; };
}

// Free TCP port on 127.0.0.1.
export function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
  });
}
