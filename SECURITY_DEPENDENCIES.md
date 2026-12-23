# Dependency security review — 2026-12-23

CI runs `cargo-audit` and the cryptographic/supply-chain policy guard in
`resources/scripts/check_crypto_policy.py`. Both must pass with **zero
vulnerabilities and zero ignored RustSec advisories** in `.cargo/audit.toml`.

## RUSTSEC-2026-0041 — LZ4 decoder (resolved)

Zenoh 1.10.2 still requests vulnerable `lz4_flex` 0.10.0. The checked-in
`vendor/zenoh-transport` override selects patched `lz4_flex` 0.14.2 (matching
the rest of the workspace), preserving the LZ4 wire format and transport
compression. `vendor/README.md` records its provenance and single manifest
change. The workspace lockfile contains no `0.10.x` decoder. Compression
round-trip tests and workspace all-features compilation validate compatibility.

## RUSTSEC-2023-0071 — RSA private operations (resolved)

`rsa` 0.10.0 fixes RUSTSEC-2023-0071 (Marvin timing side-channel). Across this
workspace:

- `common` and `mail-auth` 0.17.3 both select patched `rsa` 0.10.0, and mail
  signing uses AWS-LC (`aws-lc-rs`) with `rust-crypto` disabled.
- `jsonwebtoken` 12.0.0 signs via AWS-LC (`aws_lc_rs`) with `rust_crypto`
  disabled.
- Passkeys use native `aws-lc-rs` verification (`crates/common/src/auth/passkey/`),
  removing `webauthn-rs-core`, `crypto-glue`, and `rsa 0.10.0-rc.19`.
- Legacy Zenoh RSA challenge exchange (`auth_pubkey`) and `transport_multilink`
  remain disabled in `crates/coordinator`, removing `rsa 0.9.10` from the
  dependency graph completely; coordinator setup rejects their configuration
  fail-closed in favor of authenticated TLS transport.

Because no unpatched `rsa` crate remains in the dependency graph, the prior
`.cargo/audit.toml` applicability exception has been removed. `check_crypto_policy.py`
fails closed if any ignored advisory is re-added, if `rsa < 0.10.0` or
`lz4_flex < 0.14.2` enters the graph, if Zenoh RSA features are re-enabled, or
if `mail-auth`/`jsonwebtoken` switches away from AWS-LC.

## Additional resolved advisories (2026-12-23)

Syncing to upstream Stalwart `v1.3.2` and refreshing `Cargo.lock` also resolved
the following advisories and yanked packages:

- `RUSTSEC-2026-0544` (`libz-sys` upgraded to `>= 1.1.33`)
- `RUSTSEC-2026-0662` (`p521` removed from dependency graph)
- `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659` (`serde_json` upgraded to `>= 1.0.157`)
- `RUSTSEC-2026-0592` (`url` upgraded to `>= 2.5.9`)
- All yanked crates (`ecdsa`, `p521`, `pin-project-lite`, `serde*`) cleared.

Informational `cargo-audit` warnings (such as upstream transitive `unmaintained`
crates) remain visible in CI logs.
