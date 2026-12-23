// SPDX-License-Identifier: AGPL-3.0-only

use encodify::base64::URL_SAFE_NO_PAD;
use registry::{
    pickle::{Pickle, PickledStream, begin_block, end_block},
    schema::{
        enums::PasskeyAlgorithm,
        structs::{Credential, PasskeyCredential, UserAccount},
    },
    types::datetime::UTCDateTime,
};
use types::id::Id;

fn encode_legacy_v104_passkey(
    credential_id: Id,
    name: &str,
    credential_key: &str,
    legacy_json: &str,
    created_at: UTCDateTime,
) -> Vec<u8> {
    let mut out = vec![0u8];
    let block = begin_block(&mut out, 8, 0, 0);
    credential_id.pickle(&mut out);
    name.to_string().pickle(&mut out);
    "mail.example.org".to_string().pickle(&mut out);
    "opaque-user-handle".to_string().pickle(&mut out);
    credential_key.to_string().pickle(&mut out);
    legacy_json.to_string().pickle(&mut out);
    created_at.pickle(&mut out);
    Option::<UTCDateTime>::None.pickle(&mut out);
    end_block(&mut out, block);
    out
}

#[test]
fn fork_v104_user_accounts_with_trailing_credential_revision_decode_cleanly() {
    // Fork v1.0.4 appended field 15 (credential_revision: u64) to UserAccount.
    let user = UserAccount {
        name: "alice".into(),
        ..Default::default()
    };
    let mut bytes = vec![0];
    let block = begin_block(&mut bytes, 16, 4, 0);
    user.name.pickle(&mut bytes);
    user.domain_id.pickle(&mut bytes);
    user.credentials.pickle(&mut bytes);
    user.created_at.pickle(&mut bytes);
    user.member_group_ids.pickle(&mut bytes);
    user.roles.pickle(&mut bytes);
    user.permissions.pickle(&mut bytes);
    user.quotas.pickle(&mut bytes);
    user.aliases.pickle(&mut bytes);
    user.locale.pickle(&mut bytes);
    user.encryption_at_rest.pickle(&mut bytes);
    42u64.pickle(&mut bytes); // legacy credential_revision field 15
    end_block(&mut bytes, block);

    let restored = UserAccount::unpickle(&mut PickledStream::new(&bytes).unwrap()).unwrap();
    assert_eq!(restored, user);
}

#[test]
fn native_passkey_round_trips_inside_user_account() {
    let key = PasskeyCredential {
        credential_id: 7u32.into(),
        key_id: URL_SAFE_NO_PAD.encode(b"credential-id-bytes"),
        public_key: URL_SAFE_NO_PAD.encode(&[0x04; 65]),
        algorithm: PasskeyAlgorithm::Es256,
        description: "Security key".into(),
        created_at: UTCDateTime::from_timestamp(1_760_000_000),
    };
    let mut user = UserAccount::default();
    user.credentials.push(Credential::Passkey(key.clone()));
    let mut bytes = vec![0];
    user.pickle(&mut bytes);
    assert_eq!(
        UserAccount::unpickle(&mut PickledStream::new(&bytes).unwrap()).unwrap(),
        user
    );
    assert_eq!(user.next_credential_id(), 8);
}

#[test]
fn legacy_v104_webauthn_rs_passkeys_convert_on_unpickle() {
    let created = UTCDateTime::from_timestamp(1_760_000_000);
    let key_id = URL_SAFE_NO_PAD.encode(b"legacy-cred-id");

    // 1. ES256 (P-256)
    let x = [0x11u8; 32];
    let y = [0x22u8; 32];
    let es256_json = serde_json::json!({
        "cred": {
            "cred_id": key_id,
            "cred": {
                "type_": "ES256",
                "key": {
                    "EC_EC2": {
                        "curve": "SECP256R1",
                        "x": URL_SAFE_NO_PAD.encode(x),
                        "y": URL_SAFE_NO_PAD.encode(y),
                    }
                }
            }
        }
    })
    .to_string();
    let bytes = encode_legacy_v104_passkey(5u32.into(), "YubiKey", &key_id, &es256_json, created);
    let decoded = PasskeyCredential::unpickle(&mut PickledStream::new(&bytes).unwrap()).unwrap();
    let mut expected_es256 = vec![0x04u8];
    expected_es256.extend_from_slice(&x);
    expected_es256.extend_from_slice(&y);
    assert_eq!(decoded.credential_id, Id::from(5u32));
    assert_eq!(decoded.key_id, key_id);
    assert_eq!(decoded.algorithm, PasskeyAlgorithm::Es256);
    assert_eq!(decoded.public_key, URL_SAFE_NO_PAD.encode(&expected_es256));
    assert_eq!(decoded.description, "YubiKey");
    assert_eq!(decoded.created_at, created);

    // 2. Ed25519
    let ed_x = [0x33u8; 32];
    let ed_json = serde_json::json!({
        "cred": {
            "cred_id": key_id,
            "cred": {
                "type_": "EDDSA",
                "key": {
                    "EC_OKP": {
                        "curve": "ED25519",
                        "x": URL_SAFE_NO_PAD.encode(ed_x),
                    }
                }
            }
        }
    })
    .to_string();
    let bytes = encode_legacy_v104_passkey(6u32.into(), "Touch ID", &key_id, &ed_json, created);
    let decoded = PasskeyCredential::unpickle(&mut PickledStream::new(&bytes).unwrap()).unwrap();
    assert_eq!(decoded.algorithm, PasskeyAlgorithm::Ed25519);
    assert_eq!(decoded.public_key, URL_SAFE_NO_PAD.encode(ed_x));

    // 3. RS256
    let rsa_n = vec![0x44u8; 256];
    let rsa_e = vec![0x01, 0x00, 0x01];
    let rsa_json = serde_json::json!({
        "cred": {
            "cred_id": key_id,
            "cred": {
                "type_": "RS256",
                "key": {
                    "RSA": {
                        "n": URL_SAFE_NO_PAD.encode(&rsa_n),
                        "e": URL_SAFE_NO_PAD.encode(&rsa_e),
                    }
                }
            }
        }
    })
    .to_string();
    let bytes = encode_legacy_v104_passkey(7u32.into(), "TPM", &key_id, &rsa_json, created);
    let decoded = PasskeyCredential::unpickle(&mut PickledStream::new(&bytes).unwrap()).unwrap();
    let mut expected_rsa = vec![3u8];
    expected_rsa.extend_from_slice(&rsa_e);
    expected_rsa.extend_from_slice(&rsa_n);
    assert_eq!(decoded.algorithm, PasskeyAlgorithm::Rs256);
    assert_eq!(decoded.public_key, URL_SAFE_NO_PAD.encode(&expected_rsa));
}
