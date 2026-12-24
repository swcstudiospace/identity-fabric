//! Certification payloads, key encodings and canonical JSON — the
//! public-data formats of the fabric (W2-DESIGN §5).
//!
//! Everything in this module operates on **public values only**: public
//! keys, fingerprints (SHA-256 of a public key), and signatures over
//! public payloads. There is deliberately no type here that can hold a
//! private key — the root's private half never enters this codebase
//! (R-4 split custody), and operational private keys live only in the
//! signer material in `fabric-registry`.
//!
//! The certification payload format is fixed by W2-DESIGN §5: a
//! canonical JSON object (keys sorted, no whitespace) naming the
//! operational public key + fingerprint, the root fingerprint, the
//! purposes, and a validity window. The root signs those exact bytes.
//! If this format and §5 ever disagree, the build stops and returns to
//! the design gate (CEREMONY-SWITCH build-side note) — the format is
//! not edited unilaterally in code.

use serde::Serialize;

/// The payload's `domain` field: separates these signatures from every
/// other thing the root might ever sign.
pub const CERT_DOMAIN: &str = "identity-fabric/opkey-cert/v1";

/// The purposes a W2 operational key is certified for (W2-DESIGN
/// D-W2-2: one operational key, two domain-separated contexts).
pub const CERT_PURPOSES: [&str; 2] = ["snapshot-signing", "biscuit-root"];

/// Domain separator prepended to snapshot bytes before signing, so a
/// snapshot signature can never be mistaken for any other signature
/// the operational key produces.
pub const SNAPSHOT_V2_DOMAIN: &str = "identity-fabric/snapshot/v2";

/// SHA-256 hex of the raw public key bytes — the fingerprint form used
/// for both the root and operational keys (CEREMONY-SWITCH Part A).
pub fn pubkey_fingerprint(pubkey_bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(pubkey_bytes))
}

/// Encode raw ed25519 public key bytes as a `did:key` (multicodec
/// ed25519-pub, base58btc). Returns None for a non-32-byte input.
pub fn did_key_for_ed25519_pubkey(pubkey: &[u8]) -> Option<String> {
    if pubkey.len() != 32 {
        return None;
    }
    // multicodec varint for ed25519-pub (0xed) is the two bytes ED 01.
    let mut payload = Vec::with_capacity(34);
    payload.push(0xed);
    payload.push(0x01);
    payload.extend_from_slice(pubkey);
    Some(format!("did:key:z{}", bs58::encode(payload).into_string()))
}

/// Decode a `did:key` back to raw ed25519 public key bytes. Returns
/// None for any other DID form or key type — fail closed.
pub fn ed25519_pubkey_from_did_key(did: &str) -> Option<Vec<u8>> {
    let rest = did.strip_prefix("did:key:z")?;
    let bytes = bs58::decode(rest).into_vec().ok()?;
    if bytes.len() == 34 && bytes[0] == 0xed && bytes[1] == 0x01 {
        Some(bytes[2..].to_vec())
    } else {
        None
    }
}

/// Serialize a JSON value canonically: object keys sorted at every
/// depth, no insignificant whitespace. This is the byte form the
/// fabric signs; the TypeScript verifier implements the identical
/// canonicalisation (W2-DESIGN D-W2-1 conformance discipline).
pub fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("string key serializes"));
                out.push(':');
                out.push_str(&canonical_json(&map[*k]));
            }
            out.push('}');
            out
        }
        serde_json::Value::Array(items) => {
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        other => serde_json::to_string(other).expect("value serializes"),
    }
}

/// The certification payload (W2-DESIGN §5). The root signs
/// `canonical_bytes()`; the blob that comes back is a signature over
/// public data and is itself public.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
pub struct OpkeyCertPayload {
    pub op_pubkey_b64: String,
    pub op_fingerprint: String,
    pub root_fingerprint: String,
    pub purposes: Vec<String>,
    /// RFC3339, e.g. `2026-01-01T00:00:00Z`.
    pub not_before: String,
    /// RFC3339.
    pub expires_at: String,
}

impl OpkeyCertPayload {
    pub fn new(
        op_pubkey: &[u8],
        root_pubkey: &[u8],
        not_before_unix: i64,
        expires_at_unix: i64,
    ) -> Self {
        OpkeyCertPayload {
            op_pubkey_b64: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                op_pubkey,
            ),
            op_fingerprint: pubkey_fingerprint(op_pubkey),
            root_fingerprint: pubkey_fingerprint(root_pubkey),
            purposes: CERT_PURPOSES.iter().map(|s| s.to_string()).collect(),
            not_before: format_rfc3339(not_before_unix),
            expires_at: format_rfc3339(expires_at_unix),
        }
    }

    /// The exact object §5 fixes, before canonicalisation.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "v": 1,
            "domain": CERT_DOMAIN,
            "op_pubkey": self.op_pubkey_b64,
            "op_fingerprint": self.op_fingerprint,
            "root_fingerprint": self.root_fingerprint,
            "purposes": self.purposes,
            "not_before": self.not_before,
            "expires_at": self.expires_at,
        })
    }

    /// The bytes the root signs.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        canonical_json(&self.to_json()).into_bytes()
    }

    /// Structural self-consistency: the fingerprints named in the
    /// payload must be the fingerprints of the keys named in the
    /// payload (and of the root key the verifier pins). Checked before
    /// any signature verification — a payload that lies about its own
    /// fingerprints is refused without touching crypto.
    pub fn is_self_consistent(&self, root_pubkey: &[u8]) -> bool {
        let op_bytes = match base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &self.op_pubkey_b64,
        ) {
            Ok(b) => b,
            Err(_) => return false,
        };
        pubkey_fingerprint(&op_bytes) == self.op_fingerprint
            && pubkey_fingerprint(root_pubkey) == self.root_fingerprint
            && self.purposes == CERT_PURPOSES.iter().map(|s| s.to_string()).collect::<Vec<_>>()
    }
}

/// Verify a root certification: payload self-consistency, then the
/// ed25519 signature over the canonical bytes against the root public
/// key. This is the check every verifier runs before trusting an
/// operational key (W2-DESIGN §5).
pub fn verify_cert_signature(
    root_pubkey: &[u8],
    payload: &OpkeyCertPayload,
    signature_bytes: &[u8],
) -> bool {
    if !payload.is_self_consistent(root_pubkey) {
        return false;
    }
    // biscuit-auth 6 keeps its Signature type in a private module, so
    // raw payload verification uses ed25519-dalek — the same primitive
    // biscuit's own signing uses; the byte forms are identical.
    use ed25519_dalek::Verifier;
    if root_pubkey.len() != 32 || signature_bytes.len() != 64 {
        return false;
    }
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(root_pubkey);
    let verifying_key = match ed25519_dalek::VerifyingKey::from_bytes(&key_bytes) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(signature_bytes);
    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify(&payload.canonical_bytes(), &signature)
        .is_ok()
}

/// Format a unix timestamp as RFC3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
/// Implemented directly (civil-from-days algorithm) so the fabric
/// carries no date-library dependency for its two timestamp formats.
pub fn format_rfc3339(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Parse the RFC3339 UTC form `format_rfc3339` produces (a trailing
/// `Z`, no fractional seconds) back to a unix timestamp. Anything else
/// is refused — the fabric's own formats are the only ones it parses.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[19] != b'Z' || b[4] != b'-' || b[7] != b'-' || b[10] != b'T'
        || b[13] != b':' || b[16] != b':'
    {
        return None;
    }
    let num = |from: usize, len: usize| -> Option<i64> {
        let mut v: i64 = 0;
        for i in from..from + len {
            let c = b[i];
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (c - b'0') as i64;
        }
        Some(v)
    };
    let (y, mo, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (h, mi, sec) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + sec)
}

/// Howard Hinnant's civil-from-days (public-domain algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Inverse of `civil_from_days`.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_instants() {
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(1_767_225_600 + 900), "2026-01-01T00:15:00Z");
        assert_eq!(parse_rfc3339("2026-01-01T00:00:00Z"), Some(1_767_225_600));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        for t in [0i64, 1, 86_399, 1_767_225_600, 1_900_000_000, -1] {
            assert_eq!(parse_rfc3339(&format_rfc3339(t)), Some(t));
        }
        assert_eq!(parse_rfc3339("2026-01-01 00:00:00"), None);
        assert_eq!(parse_rfc3339("2026-13-01T00:00:00Z"), None);
    }

    #[test]
    fn did_key_round_trip() {
        let pubkey = [7u8; 32];
        let did = did_key_for_ed25519_pubkey(&pubkey).unwrap();
        assert!(did.starts_with("did:key:z"));
        assert_eq!(ed25519_pubkey_from_did_key(&did).unwrap(), pubkey.to_vec());
        assert!(ed25519_pubkey_from_did_key("did:key:z123").is_none());
        assert!(did_key_for_ed25519_pubkey(&[1u8; 16]).is_none());
    }

    #[test]
    fn canonical_json_sorts_recursively() {
        let v = serde_json::json!({"b": {"d": 1, "c": [3, {"f": 2, "e": 1}]}, "a": true});
        assert_eq!(
            canonical_json(&v),
            "{\"a\":true,\"b\":{\"c\":[3,{\"e\":1,\"f\":2}],\"d\":1}}"
        );
    }

    #[test]
    fn cert_payload_canonical_form_matches_design() {
        // The exact §5 example shape: keys sorted, no whitespace,
        // purposes in the fixed order.
        let op = [3u8; 32];
        let root = [9u8; 32];
        let p = OpkeyCertPayload::new(&op, &root, 1_767_225_600, 1_767_830_400);
        let bytes = String::from_utf8(p.canonical_bytes()).unwrap();
        assert!(bytes.starts_with("{\"domain\":\"identity-fabric/opkey-cert/v1\",\"expires_at\":\"2026-01-08T00:00:00Z\""));
        assert!(bytes.contains("\"op_fingerprint\":\""));
        assert!(bytes.contains("\"purposes\":[\"snapshot-signing\",\"biscuit-root\"]"));
        assert!(bytes.ends_with("\"v\":1}"));
        assert!(p.is_self_consistent(&root));
        assert!(!p.is_self_consistent(&[8u8; 32]));
    }

    #[test]
    fn cert_signature_verifies_and_tampering_fails() {
        // TEST keypair only — generated in-process, never persisted.
        let root = biscuit_auth::KeyPair::new_with_algorithm(biscuit_auth::Algorithm::Ed25519);
        let root_pub = root.public().to_bytes();
        let op_pub = [5u8; 32];
        let payload = OpkeyCertPayload::new(&op_pub, &root_pub, 1_767_225_600, 1_767_830_400);
        let sig = root.sign(&payload.canonical_bytes()).unwrap();
        let sig_bytes = sig.to_bytes().to_vec();
        assert!(verify_cert_signature(&root_pub, &payload, &sig_bytes));
        let mut tampered = payload.clone();
        tampered.expires_at = format_rfc3339(1_800_000_000);
        assert!(!verify_cert_signature(&root_pub, &tampered, &sig_bytes));
        let other = biscuit_auth::KeyPair::new_with_algorithm(biscuit_auth::Algorithm::Ed25519);
        assert!(!verify_cert_signature(&other.public().to_bytes(), &payload, &sig_bytes));
    }
}
