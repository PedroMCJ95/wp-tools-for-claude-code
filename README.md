# WP Tools for Claude Code

Two small, dependency-free tools that let [Claude Code](https://claude.com/claude-code) (or any script) work on WordPress sites without anyone sharing an admin password with it:

- **`wp-bridge/`**: a Node CLI that registers a site once, keeps its WordPress Application Password in the OS keychain, and then exposes the REST API (`wp-bridge rest <host> GET wp/v2/pages`).
- **`site-review/`**: Playwright scripts for a pre-launch review of a site: real mobile emulation, overflow and touch-target checks, hover coverage, SEO/GEO audit, contrast, broken links and a headers check.

Claude and WordPress are trademarks of their owners; this project is not affiliated with or endorsed by them.

## Why

Agents working on a client's WordPress site tend to stall on "please log in to wp-admin", or worse, end up with a pasted password in a chat. WordPress core already has the right primitive: Application Passwords (REST API, revocable, per user). The hard part is getting one created and stored without the secret ever passing through a conversation, a command line, a log or a repository. `wp-bridge` does that, in three ways to register a site:

1. **From FTP/SFTP or SSH access** (`wp-bridge add`): uploads a one-time mu-plugin that creates the password when it receives a random token, then deletes itself.
2. **From a browser already logged in to wp-admin** (`wp-bridge chrome-snippet`): a JavaScript snippet creates the password in the page and encrypts it with the tool's public key (RSA-OAEP), so only ciphertext leaves the page.
3. **From the server** (`wp-bridge server-command` / `cron-add`): a POSIX shell line (for example a hosting control-panel cron job) creates the password with WP-CLI and encrypts it with `openssl` before printing it.

## Requirements

- Node.js 22 or newer. No runtime npm dependencies.
- macOS for the keychain (it uses the `security` tool). On other systems `wp-bridge` stops with a clear message: secrets are never stored in a file as a fallback.
- Optional: `lftp` (for `add --env`), `ssh`, `php` (one test lints the generated PHP), `openssl` and `sh` (server tests).

## Quick start

```bash
git clone https://github.com/PedroMCJ95/wp-tools-for-claude-code.git
cd wp-tools-for-claude-code/wp-bridge
npm test                      # 29 tests, no network, fake keychain
node bin/wp-bridge help

# register a site from a logged-in browser (no password ever in the chat):
node bin/wp-bridge chrome-snippet          # paste the output in a wp-admin tab (browser automation tool)
node bin/wp-bridge chrome-snippet --read   # second snippet: returns only the encrypted envelope
node bin/wp-bridge add-encrypted --url https://example.com --user admin --cipher <hex-or-base64>

# use it
node bin/wp-bridge list
node bin/wp-bridge test example.com
node bin/wp-bridge rest example.com GET wp/v2/pages
node bin/wp-bridge rest example.com POST wp/v2/pages/42 --json '{"title":"New title"}'
node bin/wp-bridge remove example.com      # revokes the application password and cleans the keychain
```

Data lives in `~/.config/wp-bridge/` (override with `WP_BRIDGE_HOME`): only a non-secret `sites.json`. Passwords are in the keychain, service `wp-bridge`; the envelope private key, split in pieces, in service `wp-bridge-envelope`.

## Security model

- Application passwords only in the OS keychain, written over stdin (never in argv, so never in the process list).
- The clear-text password never appears in the conversation: the browser and server paths encrypt it with RSA-OAEP (2048 bits, SHA-256) before it leaves the page or the host; only the machine holding the private key (in the keychain) can open the envelope.
- All output is redacted: known secrets and `user:secret@host` fragments are masked in errors and process output.
- HTTPS only (plain `http://` is accepted only for `127.0.0.1` and `localhost`, for tests).
- Requests retry on HTTP 429/503 with growing waits (or `Retry-After`), so callers do not need their own retry loops.
- The one-time mu-plugin contains only the SHA-256 of its token, expires after 15 minutes and is deleted in a `finally` block even if the call fails.
- Tests use an injected fake `security` tool and local fake servers; they never touch the real keychain or any real site.

See [SECURITY.md](SECURITY.md) for details and how to report a problem.

## Site review

```bash
npm i -D playwright && npx playwright install chromium webkit
node site-review/quick-review.cjs https://example.com        # mandatory minimum before saying "ready"
node site-review/mobile-overflow.cjs https://example.com / ./out
node site-review/hover.cjs https://example.com
node site-review/seo.cjs https://example.com
node site-review/screenshots.cjs https://example.com ./shots
sh site-review/headers.sh https://example.com
```

See [site-review/README.md](site-review/README.md).

## Contributing

Issues and pull requests are welcome; see [`CONTRIBUTING.md`](CONTRIBUTING.md). Security problems: see [`SECURITY.md`](SECURITY.md). Changes: [`CHANGELOG.md`](CHANGELOG.md).

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
