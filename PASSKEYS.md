# Passkeys

Passkeys are available under **Account → Credentials → Passkeys** (`x:Passkey`), and on the hosted OAuth sign-in and device authorization pages. They use the account's normal permissions (`sysPasskey*`), tenant rules, consent, scopes, PKCE, token issuance, IP restrictions, and session revocation. Password and app-password sign-in remain available. Recovery administrators and accounts managed by an external directory cannot enroll local passkeys.

## Deployment

Use the configured public HTTPS server URL, including the correct port. Reverse proxies must preserve that public authority. The relying party ID is that URL's hostname; subdomains and alternate ports are not automatically trusted. HTTP is supported only for `localhost` requests from a loopback address during development.

All nodes serving one origin must share the configured lookup store (for example Redis) so registration and authentication challenges remain valid across nodes.

## Cryptographic implementation & upgrade compatibility

Passkey registration and assertion verification are implemented natively using `aws-lc-rs` (supporting ES256, Ed25519, and RS256 without depending on `webauthn-rs-core` or `rsa`).

Upgrading from fork `v1.0.4` preserves existing passkey credentials transparently: `PasskeyCredential::unpickle` detects legacy 8-field `webauthn-rs` records (field 7) and converts ES256, Ed25519, and RS256 public keys into the native 6-field representation on read (`crates/registry/src/utils/passkey.rs`).

Enrollment requires a fresh password verification (including the account's configured OTP). Secondary credentials cannot enroll passkeys or create app passwords/API keys.

## Validation

Build the SQLite server, install dashboard dependencies and Chromium, then run:

```sh
cargo build --locked -p stalwart --no-default-features --features sqlite
npm ci --prefix webui
webui/node_modules/.bin/playwright install chromium
python3 resources/scripts/test_open_source_server.py --passkeys
```

Unit tests in `crates/registry/tests/passkeys.rs` cover native `PasskeyCredential` round trips and transparent decoding of legacy `v1.0.4` `webauthn-rs` ES256, Ed25519, and RS256 records.
