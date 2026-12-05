// Tiny own configuration: where wp-bridge keeps its non-secret data.
// Default `~/.config/wp-bridge/`, overridable with the WP_BRIDGE_HOME environment variable.
import os from 'node:os';
import path from 'node:path';

export function resolvePaths(env = process.env) {
  const base = env.WP_BRIDGE_HOME || path.join(os.homedir(), '.config', 'wp-bridge');
  return { base, sites: path.join(base, 'sites.json') };
}
