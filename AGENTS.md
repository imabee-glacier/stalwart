# AGENTS.md

Operational guardrails for working in `imabee-glacier/stalwart`. Read this before syncing upstream, changing dependencies, editing the schema, or touching CI/Docker.

## Fork Invariants (Do Not Undo)

1. **No feature-gating or edition flags**
   - No `enterprise` Cargo feature in any `crates/*/Cargo.toml`.
   - No `crates/common/src/enterprise/` directory; keep AI (`crates/common/src/ai/`), branding (`crates/common/src/brand/`), alerts (`crates/common/src/telemetry/alerts/`), retention (`crates/common/src/storage/retention.rs`), and runtime config (`crates/common/src/config/runtime.rs` on `Core.runtime`) wired directly.
   - No `x:Enterprise`, `licenseKey`, or `"enterprise":` keys in `resources/schema/schema.json.gz`.
   - `/api/account` must not return an `edition` field; `webui/` must have no edition checks, upsell components, or locked features.
   - When stripping upstream `enterprise` features, check every `Cargo.toml` for `optional = true` deps that upstream only enabled via `enterprise` (historically: `common` -> `image`/`resvg`, `http` -> `scim`, `scim` -> all deps, `spam-filter` -> `serde_json`). Always compile-check with `--no-default-features --features sqlite`.

2. **POP3 is permanently removed — keep IDs reserved**
   - Do not re-add `crates/pop3`, POP3 listeners, autodiscovery/autoconfig/PACC/Exchange POP3 entries, DNS SRV/TLSA entries, AppArmor rules, Docker `EXPOSE 110 995`, or any `pop3` mentions in `resources/schema/schema.json.gz` (including field/enum descriptions).
   - Keep legacy IDs reserved so existing databases decode cleanly:
     - `NetworkListenerProtocol::RetiredPop3 = 4`, `ServiceProtocol::RetiredPop3 = 2`
     - `Permission::RetiredPop3Authenticate..Dele = 161..=166`, `Permission::RetiredEnterpriseGet/Update = 363/364`
     - `trc` event IDs `330..=347`, metric IDs `14, 19, 194, 195`
   - `AccessTokenInner::new_admin()` must use `Permissions::all_active()` — never `Permissions::all()`, or retired permission bits leak into `/api/account`.

3. **Storage & upgrade compatibility**
   - **Branding migration (raw storage ID 40)**: `crates/common/src/manager/migrate/{v1.rs,legacy.rs}` must decode both upstream `v0` Enterprise and fork `v1.0.4` Branding v1 records at ID 40 into `ObjectType::Branding` and delete raw ID 40.
   - **Legacy `v1.0.4` passkeys**: `PasskeyCredential::unpickle` hooks `crates/registry/src/utils/passkey.rs` when `block.has(7)` to transparently convert old 8-field `webauthn-rs` JSON passkeys (ES256, Ed25519, RS256) into the 6-field native `aws-lc-rs` format. Keep `crates/registry/tests/passkeys.rs` green.

4. **Security hardening (do not relax during upstream merges)**
   - **`Http.trustedProxies`** (`Property::TrustedProxies = 1480` — verify no ID collision when syncing upstream properties): `Forwarded`/`X-Forwarded-For` headers are trusted only from configured `trustedProxies`, or loopback/private peers when empty (`crates/common/src/network/forwarded.rs`).
   - **`OAuthClient.firstParty`** (`Property::FirstParty = 697`): admin-registered first-party clients (such as `webmail`, maintained in a separate repository — do not touch webmail here) skip consent. `OAuthClient::allowed_scopes` must always strip `OAuthScopes::STALWART` for unverified, stateless, dynamic, and tenant-registered clients (`crates/common/src/auth/oauth/client.rs`). Keep refresh-token retry bounds in `crates/common/src/auth/oauth/grant.rs`.
   - **Credential creation step-up**: creating `AppPassword` or `ApiKey` requires the caller's current password (+ TOTP if configured) and rejects secondary credentials (`crates/jmap/src/registry/mapping/account.rs`). Keep `createOnly: true` step-up sections in `schema.json.gz`, `webui/src/components/forms/formLogic.ts`, and `webui/src/stores/schemaStore.ts`.

5. **Schema & bundled WebUI**
   - `resources/schema/schema.json.sha256` must be the **unpadded base64url** SHA-256 of `resources/schema/schema.json.gz` (no trailing newline).
   - `webui/` is built into `resources/webui.zip` via `npm run build` (`webui/bundle.py`) and embedded directly in the binary (`crates/common/src/manager/application.rs`). Delete any nested `webui/.github/` directory if imported from upstream WebUI.

6. **Dependencies, crypto & distribution policy**
   - `.cargo/audit.toml` must remain `ignore = []` (`cargo audit` and `npm audit --prefix webui` must both report 0 vulnerabilities).
   - Keep `vendor/zenoh-transport` patched (`lz4_flex >= 0.14.2`), keep Zenoh `auth_pubkey`/`transport_multilink` disabled with fail-closed checks in `crates/coordinator/src/backend/zenoh/mod.rs`, and keep `COPY vendor/ vendor/` in Dockerfiles.
   - `install.sh` must download from `https://github.com/imabee-glacier/stalwart/releases/latest/download` and verify `.sha256` before extracting. Keep `CNAME` set to `get.imabee.com` and publish container images to `ghcr.io/imabee-glacier/stalwart` only.
   - Pin every non-local `uses:` in `.github/workflows/*.yml` to a full 40-char commit SHA. Never enable `stalwart_tests` in release build configs, and always pass `--locked` to Cargo builds in CI/Docker.

## Required Checks Before Merging

```sh
python3 resources/scripts/check_crypto_policy.py
cargo audit
npm audit --prefix webui
cargo fmt --all --check
cargo check --locked --workspace --all-targets --all-features
cargo check --locked --workspace --all-targets --no-default-features --features stalwart/sqlite,stalwart/postgres,stalwart/mysql
cargo check --locked -p stalwart --no-default-features --features "sqlite postgres mysql rocks foundationdb s3 redis keep azure nats exchange"
cargo test --locked -p registry --test open_source_branding --test passkeys --test removed_pop3 --test trusted_proxies
cargo test --locked -p common --test runtime_settings --test removed_permissions --test security_hardening
cargo test --locked -p common --lib bundled_webadmin_tests
cargo test --locked -p coordinator --features zenoh --lib
cargo test --locked --manifest-path vendor/zenoh-transport/Cargo.toml --lib --features transport_compression common::batch::tests
cargo test --locked --workspace --no-fail-fast
python3 -m unittest discover -s resources/scripts/tests -v
npm ci --prefix webui && npm run typecheck --prefix webui && npm run lint --prefix webui && npm run format:check --prefix webui && npm test --prefix webui && npm run build --prefix webui && python3 webui/bundle.py --check
cargo build --locked -p stalwart --no-default-features --features sqlite
python3 resources/scripts/test_open_source_server.py --bootstrap
python3 resources/scripts/test_open_source_server.py --browser
python3 resources/scripts/test_open_source_server.py --passkeys
git diff --check
```

## Upgrade / Release Notes

- Native Rust FoundationDB (`crates/fdb`) is built into the standard binary; there is no separate `stalwart-foundationdb` artifact or `install.sh --fdb` flag.
- After upgrading an existing server across upstream feature releases, start once with `STALWART_UPDATE_ROLE_PERMISSIONS=true` so default roles receive new permissions, then unset it.
