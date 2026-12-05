# Security

WP Tools for Claude Code (`wp-bridge` and `site-review`) handles WordPress Application Passwords, so how secrets are treated is the core of the project.

## How secrets are handled

- **Storage:** application passwords are stored only in the operating system keychain (macOS `security`), as `login:password` under the account `wp:<host>`. The data directory (`~/.config/wp-bridge/` or `WP_BRIDGE_HOME`) holds only non-secret data (`sites.json`: URL, REST root, login, password uuid, date, origin).
- **No secrets in argv:** the keychain value is written over stdin. `lftp` credentials are sent over stdin as a script; the working-directory command of lftp (which echoes the credentialed URL) is never used.
- **Envelope encryption:** when a password is created in a browser or on a server, it is encrypted on the spot with the tool's public key (RSA-OAEP, 2048 bits, SHA-256, MGF1 SHA-256). The private key is generated locally and kept in the keychain, split in pieces because the keychain tool truncates long values.
- **Redaction:** every secret read or written is registered and masked (`********`) in error messages and subprocess output, together with any `user:secret@` fragment.
- **One-time plugin:** the `add` mu-plugin carries only the SHA-256 of a random 256-bit token, ignores requests that do not match, refuses to run after 15 minutes and deletes itself first thing when used. The CLI also tries to delete it in a `finally` block and warns if it cannot confirm the deletion.
- **Server-side line:** the clear-text password lives only in a shell variable (`printf` is a builtin, so it never reaches argv, stdout, stderr or disk) and is piped straight into `openssl`. If encryption fails, the password just created is revoked. The envelope file is mode 600 and envelopes older than 60 minutes are deleted.
- **Network:** HTTPS only (HTTP only for localhost in tests); redirects are not followed when sending credentials; 429/503 are retried with bounded waits.
- **Tests:** they use a fake keychain tool and local fake servers. They never touch the real keychain or a real site.

## What it does not protect against

- Anyone who can run commands as your OS user can ask the keychain for the entries (this is how keychains work). Treat the machine accordingly.
- An application password gives the permissions of its WordPress user. Create it for the least-privileged user that covers your need; administrator rights are needed for some REST routes only.
- Plugins or firewalls that block Application Passwords or the Authorization header will make registration or verification fail; the tool tells you, it does not work around them.

## Reporting a vulnerability

Please use GitHub private vulnerability reporting: open the repository on GitHub, go to the **Security** tab and choose **Report a vulnerability**. Do not open a public issue for security problems and do not include real credentials in reports. You can expect an acknowledgement within a few days.
