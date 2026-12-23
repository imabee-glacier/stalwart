// SPDX-License-Identifier: AGPL-3.0-only

use crate::{
    pickle::{Pickle, PickledStream},
    schema::{enums::PasskeyAlgorithm, structs::PasskeyCredential},
    types::datetime::UTCDateTime,
};
use encodify::base64::{LENIENT, URL_SAFE_NO_PAD};
use serde::Deserialize;
use types::id::Id;

const SEC1_UNCOMPRESSED: u8 = 0x04;
const P256_COORD_LEN: usize = 32;
const ED25519_KEY_LEN: usize = 32;
const RSA_MIN_MODULUS_LEN: usize = 256;
const RSA_MAX_MODULUS_LEN: usize = 1024;
const RSA_MAX_EXPONENT_LEN: usize = 8;

/// Decodes a legacy v1.0.4 8-field `PasskeyCredential` (which stored a
/// serialized `webauthn-rs` Passkey JSON blob) and converts it into the
/// current 6-field native `PasskeyCredential` representation.
pub(crate) fn unpickle_legacy_v104(stream: &mut PickledStream<'_>) -> Option<PasskeyCredential> {
    let credential_id: Id = Pickle::unpickle(stream)?;
    let name: String = Pickle::unpickle(stream)?;
    let _rp_id: String = Pickle::unpickle(stream)?;
    let _user_handle: String = Pickle::unpickle(stream)?;
    let credential_key: String = Pickle::unpickle(stream)?;
    let legacy_json: String = Pickle::unpickle(stream)?;
    let created_at: UTCDateTime = Pickle::unpickle(stream)?;
    let _last_used_at: Option<UTCDateTime> = Pickle::unpickle(stream)?;

    let (parsed_key_id, algorithm, public_key_bytes) = parse_webauthn_rs_passkey(&legacy_json)?;
    let key_id = if !credential_key.is_empty() {
        credential_key
    } else {
        parsed_key_id?
    };
    let description = normalize_description(&name);

    Some(PasskeyCredential {
        credential_id,
        key_id,
        public_key: URL_SAFE_NO_PAD.encode(&public_key_bytes),
        algorithm,
        description,
        created_at,
    })
}

fn normalize_description(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return "Passkey".to_string();
    }
    if trimmed.len() <= 64 {
        trimmed.to_string()
    } else {
        let mut end = 64;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        trimmed[..end].to_string()
    }
}

#[derive(Deserialize)]
struct LegacyPasskey {
    cred: LegacyCredential,
}

#[derive(Deserialize)]
struct LegacyCredential {
    #[serde(default)]
    cred_id: Option<LegacyBytes>,
    cred: LegacyCoseKey,
}

#[derive(Deserialize)]
struct LegacyCoseKey {
    #[serde(rename = "type_")]
    alg: String,
    key: LegacyCoseKeyType,
}

#[derive(Deserialize)]
enum LegacyCoseKeyType {
    #[serde(rename = "EC_EC2")]
    EcEc2 {
        #[serde(default)]
        curve: String,
        x: LegacyBytes,
        y: LegacyBytes,
    },
    #[serde(rename = "EC_OKP")]
    EcOkp {
        #[serde(default)]
        curve: String,
        x: LegacyBytes,
    },
    #[serde(rename = "RSA")]
    Rsa { n: LegacyBytes, e: LegacyBytes },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum LegacyBytes {
    Base64(String),
    Bytes(Vec<u8>),
}

impl LegacyBytes {
    fn decode(&self) -> Option<Vec<u8>> {
        match self {
            LegacyBytes::Base64(s) => URL_SAFE_NO_PAD
                .decode(s)
                .or_else(|_| LENIENT.decode(s))
                .ok(),
            LegacyBytes::Bytes(b) => Some(b.clone()),
        }
    }
}

fn parse_webauthn_rs_passkey(json: &str) -> Option<(Option<String>, PasskeyAlgorithm, Vec<u8>)> {
    let parsed: LegacyPasskey = serde_json::from_str(json).ok()?;
    let key_id = parsed
        .cred
        .cred_id
        .as_ref()
        .and_then(LegacyBytes::decode)
        .map(|raw| URL_SAFE_NO_PAD.encode(&raw));

    let alg = parsed.cred.cred.alg.as_str();
    match (alg, parsed.cred.cred.key) {
        ("ES256" | "ECDSA_SHA256", LegacyCoseKeyType::EcEc2 { curve, x, y })
            if curve.is_empty() || curve.eq_ignore_ascii_case("SECP256R1") =>
        {
            let x = x.decode()?;
            let y = y.decode()?;
            if x.len() != P256_COORD_LEN || y.len() != P256_COORD_LEN {
                return None;
            }
            let mut key = Vec::with_capacity(1 + P256_COORD_LEN * 2);
            key.push(SEC1_UNCOMPRESSED);
            key.extend_from_slice(&x);
            key.extend_from_slice(&y);
            Some((key_id, PasskeyAlgorithm::Es256, key))
        }
        ("EDDSA" | "EdDSA", LegacyCoseKeyType::EcOkp { curve, x })
            if curve.is_empty() || curve.eq_ignore_ascii_case("ED25519") =>
        {
            let x = x.decode()?;
            if x.len() != ED25519_KEY_LEN {
                return None;
            }
            Some((key_id, PasskeyAlgorithm::Ed25519, x))
        }
        ("RS256", LegacyCoseKeyType::Rsa { n, e }) => {
            let n = n.decode()?;
            let e = e.decode()?;
            if !(RSA_MIN_MODULUS_LEN..=RSA_MAX_MODULUS_LEN).contains(&n.len())
                || e.is_empty()
                || e.len() > RSA_MAX_EXPONENT_LEN
            {
                return None;
            }
            let mut key = Vec::with_capacity(1 + e.len() + n.len());
            key.push(e.len() as u8);
            key.extend_from_slice(&e);
            key.extend_from_slice(&n);
            Some((key_id, PasskeyAlgorithm::Rs256, key))
        }
        _ => None,
    }
}
