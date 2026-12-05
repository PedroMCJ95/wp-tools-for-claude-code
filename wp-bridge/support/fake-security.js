#!/usr/bin/env node
// Fake macOS `security` tool that keeps its state in a JSON file (WP_BRIDGE_FAKE_KEYCHAIN): find-generic-password and
// add-generic-password with the value over stdin (two lines, like the real interactive `-w`). Tests never touch the real keychain.
import fs from 'node:fs';

const args = process.argv.slice(2);
const file = process.env.WP_BRIDGE_FAKE_KEYCHAIN;
if (!file) { console.error('WP_BRIDGE_FAKE_KEYCHAIN is not set'); process.exit(3); }
const account = args[args.indexOf('-a') + 1];
const readStore = () => (fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {});

if (args[0] === 'find-generic-password') {
  const a = readStore();
  if (!(account in a)) { console.error('The specified item could not be found in the keychain.'); process.exit(44); }
  if (args.includes('-w')) console.log(a[account]);
  process.exit(0);
}
if (args[0] === 'add-generic-password') {
  if (args.includes('-w') && args[args.indexOf('-w') + 1] !== undefined && !args[args.indexOf('-w') + 1].startsWith('-')) {
    console.error('the value must not be passed as an argument'); process.exit(2); // wp-bridge must never put secrets on the command line
  }
  let input = '';
  process.stdin.setEncoding('utf8');
  for await (const t of process.stdin) input += t;
  const [v1, v2] = input.split('\n');
  if (!v1 || v1 !== v2) process.exit(1);
  const a = readStore();
  a[account] = v1;
  fs.writeFileSync(file, JSON.stringify(a));
  process.exit(0);
}
if (args[0] === 'delete-generic-password') {
  const a = readStore();
  if (!(account in a)) process.exit(44);
  delete a[account];
  fs.writeFileSync(file, JSON.stringify(a));
  process.exit(0);
}
process.exit(1);
