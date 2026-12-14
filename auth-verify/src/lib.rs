#![forbid(unsafe_code)]
//! Zero-database stateless `ES384` (`P-384`) and `EdDSA` (`Ed25519`) JWT & JWKS verifier for **Vaelspire** tokens.
//!
//! Embed this crate in **Vaelsgard** or any Rust service to verify Vaelspire OIDC ID tokens
//! and access tokens locally with zero per-request network round-trips.

use std::collections::HashMap;
use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Verification failure — opaque to untrusted callers, typed for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Token did not have three base64url dot-separated JWT segments.
    MalformedToken,
    /// Base64url or JSON decoding of header or claims failed.
    InvalidEncoding,
    /// Algorithm was not `ES384` / `EdDSA` or `kid` was missing.
    UnsupportedHeader,
    /// No public key in the JWKS matched the token's `kid`.
    UnknownKey,
    /// JWS signature verification failed.
    InvalidSignature,
    /// Token `exp` is at or before `now` (minus configured clock skew).
    Expired,
    /// Token `nbf` or `iat` is in the future beyond configured clock skew.
    NotYetValid,
    /// Token `iss` did not match expected issuer.
    IssuerMismatch,
    /// Token `aud` did not contain the expected audience.
    AudienceMismatch,
    /// Token `token_use` did not match the expected token use.
    TokenUseMismatch,
    /// JWKS JSON contained an invalid `P-384` or `Ed25519` key.
    InvalidJwk,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedToken => f.write_str("malformed JWT structure"),
            Self::InvalidEncoding => f.write_str("invalid JWT base64url or JSON encoding"),
            Self::UnsupportedHeader => f.write_str("unsupported JWT header or algorithm"),
            Self::UnknownKey => f.write_str("signing key id not found in JWKS"),
            Self::InvalidSignature => f.write_str("JWT signature verification failed"),
            Self::Expired => f.write_str("JWT has expired"),
            Self::NotYetValid => f.write_str("JWT is not yet valid"),
            Self::IssuerMismatch => f.write_str("JWT issuer does not match"),
            Self::AudienceMismatch => f.write_str("JWT audience does not match"),
            Self::TokenUseMismatch => f.write_str("JWT token_use does not match"),
            Self::InvalidJwk => f.write_str("invalid JWK entry"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Single RFC 7517 public JSON Web Key (`EC` `P-384` or `OKP` `Ed25519`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    /// Key type (`"EC"` or `"OKP"`).
    pub kty: String,
    /// Curve name (`"P-384"` or `"Ed25519"`).
    pub crv: String,
    /// Algorithm (`"ES384"` or `"EdDSA"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    /// Key use (`"sig"`).
    #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,
    /// Key identifier matched against JWT `kid` header.
    pub kid: String,
    /// Base64url-encoded public key X coordinate (48-byte `P-384` X or 32-byte `Ed25519` key).
    pub x: String,
    /// Base64url-encoded 48-byte public key Y coordinate (required for `EC` `P-384`, omitted for `OKP`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
}

/// RFC 7517 JSON Web Key Set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwks {
    /// Public verification keys.
    pub keys: Vec<Jwk>,
}

/// Audience claim supporting either a single string or a list of strings per RFC 7519.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    /// Single audience string.
    Single(String),
    /// Multiple audience strings.
    Multiple(Vec<String>),
}

impl Audience {
    /// Whether this audience claim contains `expected`.
    #[must_use]
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(s) => s == expected,
            Self::Multiple(list) => list.iter().any(|s| s == expected),
        }
    }
}

/// Verified Vaelspire OIDC / OAuth 2.0 JWT claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedClaims {
    /// Issuer URL (`iss`).
    pub iss: String,
    /// Subject identifier (`sub`, user `UUIDv7` or client id for `client_credentials`).
    pub sub: String,
    /// Intended audience (`aud`).
    pub aud: Audience,
    /// Exclusive Unix-seconds expiration (`exp`).
    pub exp: i64,
    /// Issued-at Unix seconds (`iat`).
    pub iat: i64,
    /// Optional not-before Unix seconds (`nbf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    /// Optional JWT identifier (`jti`) for revocation / replay checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Optional OIDC nonce echoed in ID tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Optional normalized email.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Optional owning tenant identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Optional space-delimited OAuth scopes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Optional OAuth client identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Token kind (`"id"` or `"access"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_use: Option<String>,
}

impl VerifiedClaims {
    /// Split the `scope` claim into individual space-separated scope strings.
    #[must_use]
    pub fn scopes(&self) -> Vec<&str> {
        self.scope
            .as_deref()
            .map_or_default(|s| s.split_whitespace().collect())
    }

    /// Whether the token carries `required_scope`.
    #[must_use]
    pub fn has_scope(&self, required_scope: &str) -> bool {
        self.scopes().contains(&required_scope)
    }
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    kid: Option<String>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
enum PublicSigningKey {
    Es384(P384VerifyingKey),
    Ed25519(VerifyingKey),
}

/// Stateless `ES384` / `EdDSA` JWT verifier backed by an in-memory JWKS key map.
#[derive(Debug, Clone)]
pub struct TokenVerifier {
    keys: HashMap<String, PublicSigningKey>,
    expected_issuer: Option<String>,
    expected_audience: Option<String>,
    expected_token_use: Option<String>,
    clock_skew_secs: u64,
}

#[derive(Deserialize)]
struct RawJwks {
    keys: Vec<serde_json::Value>,
}

impl TokenVerifier {
    /// Build a verifier from an RFC 7517 [`Jwks`].
    ///
    /// Non-signing keys (`use` present and not equal to `"sig"`) and unsupported key families
    /// are ignored cleanly.
    ///
    /// # Errors
    /// Returns [`VerifyError::InvalidJwk`] if any `P-384` or `Ed25519` JWK entry cannot be decoded.
    pub fn from_jwks(jwks: &Jwks) -> Result<Self, VerifyError> {
        let mut keys = HashMap::with_capacity(jwks.keys.len());
        for jwk in &jwks.keys {
            if jwk.key_use.as_deref().is_some_and(|u| u != "sig") {
                continue;
            }
            if jwk.kid.trim().is_empty() {
                return Err(VerifyError::InvalidJwk);
            }
            let parsed = match (jwk.kty.as_str(), jwk.crv.as_str()) {
                ("EC", "P-384") => {
                    if jwk.alg.as_deref().is_some_and(|a| a != "ES384") {
                        return Err(VerifyError::InvalidJwk);
                    }
                    let x = URL_SAFE_NO_PAD
                        .decode(jwk.x.as_bytes())
                        .map_err(|_| VerifyError::InvalidJwk)?;
                    let y_b64 = jwk.y.as_deref().ok_or(VerifyError::InvalidJwk)?;
                    let y = URL_SAFE_NO_PAD
                        .decode(y_b64.as_bytes())
                        .map_err(|_| VerifyError::InvalidJwk)?;
                    let x_bytes: [u8; 48] = x.try_into().map_err(|_| VerifyError::InvalidJwk)?;
                    let y_bytes: [u8; 48] = y.try_into().map_err(|_| VerifyError::InvalidJwk)?;
                    let mut point = [0u8; 97];
                    point[0] = 0x04;
                    point[1..49].copy_from_slice(&x_bytes);
                    point[49..97].copy_from_slice(&y_bytes);
                    let vk = P384VerifyingKey::from_sec1_bytes(&point)
                        .map_err(|_| VerifyError::InvalidJwk)?;
                    PublicSigningKey::Es384(vk)
                }
                ("OKP", "Ed25519") => {
                    if jwk.alg.as_deref().is_some_and(|a| a != "EdDSA") {
                        return Err(VerifyError::InvalidJwk);
                    }
                    let raw = URL_SAFE_NO_PAD
                        .decode(jwk.x.as_bytes())
                        .map_err(|_| VerifyError::InvalidJwk)?;
                    let key_bytes: [u8; 32] =
                        raw.try_into().map_err(|_| VerifyError::InvalidJwk)?;
                    let vk = VerifyingKey::from_bytes(&key_bytes)
                        .map_err(|_| VerifyError::InvalidJwk)?;
                    PublicSigningKey::Ed25519(vk)
                }
                _ => continue,
            };
            keys.insert(jwk.kid.clone(), parsed);
        }
        Ok(Self {
            keys,
            expected_issuer: None,
            expected_audience: None,
            expected_token_use: None,
            clock_skew_secs: 30,
        })
    }

    /// Parse a JWKS JSON document directly into a [`TokenVerifier`].
    ///
    /// Classifies raw entries by `kty`/`crv` before typed deserialization so mixed sets
    /// containing unrelated key families (such as RSA) parse cleanly per RFC 7517 §5.
    ///
    /// # Errors
    /// Returns [`VerifyError::InvalidEncoding`] or [`VerifyError::InvalidJwk`].
    pub fn from_jwks_json(json: &str) -> Result<Self, VerifyError> {
        let raw: RawJwks = serde_json::from_str(json).map_err(|_| VerifyError::InvalidEncoding)?;
        let mut keys = Vec::new();
        for entry in raw.keys {
            let Some(obj) = entry.as_object() else {
                return Err(VerifyError::InvalidJwk);
            };
            if let Some(use_val) = obj.get("use") {
                let Some(use_str) = use_val.as_str() else {
                    return Err(VerifyError::InvalidJwk);
                };
                if use_str != "sig" {
                    continue;
                }
            }
            let Some(kty) = obj.get("kty").and_then(serde_json::Value::as_str) else {
                return Err(VerifyError::InvalidJwk);
            };
            if matches!(kty, "EC" | "OKP") {
                let Some(crv) = obj.get("crv").and_then(serde_json::Value::as_str) else {
                    return Err(VerifyError::InvalidJwk);
                };
                if matches!((kty, crv), ("EC", "P-384") | ("OKP", "Ed25519")) {
                    let jwk: Jwk =
                        serde_json::from_value(entry).map_err(|_| VerifyError::InvalidJwk)?;
                    keys.push(jwk);
                }
            }
        }
        Self::from_jwks(&Jwks { keys })
    }

    /// Require tokens to match `issuer` exactly.
    #[must_use]
    pub fn require_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.expected_issuer = Some(issuer.into());
        self
    }

    /// Require tokens to include `audience` in `aud`.
    #[must_use]
    pub fn require_audience(mut self, audience: impl Into<String>) -> Self {
        self.expected_audience = Some(audience.into());
        self
    }

    /// Require tokens to match `token_use` exactly (e.g., `"access"` or `"id"`).
    #[must_use]
    pub fn require_token_use(mut self, token_use: impl Into<String>) -> Self {
        self.expected_token_use = Some(token_use.into());
        self
    }

    /// Configure allowed non-negative clock skew in seconds (default: 30).
    #[must_use]
    pub const fn clock_skew_secs(mut self, secs: u64) -> Self {
        self.clock_skew_secs = secs;
        self
    }

    /// Verify a compact JWS (`header.payload.signature`) at UTC instant `now`.
    ///
    /// # Errors
    /// Returns a typed [`VerifyError`] on any structural, cryptographic, or claim failure.
    pub fn verify(&self, token: &str, now: OffsetDateTime) -> Result<VerifiedClaims, VerifyError> {
        let mut parts = token.split('.');
        let header_b64 = parts.next().ok_or(VerifyError::MalformedToken)?;
        let payload_b64 = parts.next().ok_or(VerifyError::MalformedToken)?;
        let sig_b64 = parts.next().ok_or(VerifyError::MalformedToken)?;
        if parts.next().is_some()
            || header_b64.is_empty()
            || payload_b64.is_empty()
            || sig_b64.is_empty()
        {
            return Err(VerifyError::MalformedToken);
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64.as_bytes())
            .map_err(|_| VerifyError::InvalidEncoding)?;
        let header: JwtHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| VerifyError::InvalidEncoding)?;

        if header.crit.is_some() || (header.alg != "ES384" && header.alg != "EdDSA") {
            return Err(VerifyError::UnsupportedHeader);
        }
        let kid = header.kid.ok_or(VerifyError::UnsupportedHeader)?;
        let verifying_key = self.keys.get(&kid).ok_or(VerifyError::UnknownKey)?;

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64.as_bytes())
            .map_err(|_| VerifyError::InvalidEncoding)?;
        let signing_input = format!("{header_b64}.{payload_b64}");

        match (header.alg.as_str(), verifying_key) {
            ("ES384", PublicSigningKey::Es384(vk)) => {
                if sig_bytes.len() != 96 {
                    return Err(VerifyError::InvalidSignature);
                }
                let sig = P384Signature::from_slice(&sig_bytes)
                    .map_err(|_| VerifyError::InvalidSignature)?;
                vk.verify(signing_input.as_bytes(), &sig)
                    .map_err(|_| VerifyError::InvalidSignature)?;
            }
            ("EdDSA", PublicSigningKey::Ed25519(vk)) => {
                let sig_arr: [u8; 64] = sig_bytes
                    .try_into()
                    .map_err(|_| VerifyError::InvalidSignature)?;
                let signature = Signature::from_bytes(&sig_arr);
                vk.verify(signing_input.as_bytes(), &signature)
                    .map_err(|_| VerifyError::InvalidSignature)?;
            }
            _ => return Err(VerifyError::UnsupportedHeader),
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64.as_bytes())
            .map_err(|_| VerifyError::InvalidEncoding)?;
        let claims: VerifiedClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| VerifyError::InvalidEncoding)?;

        let now_ts = now.unix_timestamp();
        let skew = i64::try_from(self.clock_skew_secs).unwrap_or(i64::MAX);
        if claims.exp <= now_ts.saturating_sub(skew) {
            return Err(VerifyError::Expired);
        }
        let max_valid_start = now_ts.saturating_add(skew);
        if claims.iat > max_valid_start {
            return Err(VerifyError::NotYetValid);
        }
        if let Some(nbf) = claims.nbf
            && nbf > max_valid_start
        {
            return Err(VerifyError::NotYetValid);
        }
        if let Some(expected_iss) = &self.expected_issuer
            && claims.iss != *expected_iss
        {
            return Err(VerifyError::IssuerMismatch);
        }
        if let Some(expected_aud) = &self.expected_audience
            && !claims.aud.contains(expected_aud)
        {
            return Err(VerifyError::AudienceMismatch);
        }
        if let Some(expected_use) = &self.expected_token_use
            && claims.token_use.as_deref() != Some(expected_use.as_str())
        {
            return Err(VerifyError::TokenUseMismatch);
        }

        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};
    use p384::ecdsa::SigningKey as P384SigningKey;

    use super::*;

    fn sample_claims(now: OffsetDateTime) -> VerifiedClaims {
        let ts = now.unix_timestamp();
        VerifiedClaims {
            iss: "https://auth.example.test".to_owned(),
            sub: "user-1".to_owned(),
            aud: Audience::Single("vaelsgard".to_owned()),
            exp: ts + 300,
            iat: ts,
            nbf: None,
            jti: None,
            nonce: None,
            email: Some("ada@example.test".to_owned()),
            tenant_id: None,
            scope: Some("openid".to_owned()),
            client_id: None,
            token_use: Some("id".to_owned()),
        }
    }

    #[test]
    fn verifies_es384_eddsa_mixed_jwks_and_rejects_confusion() {
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_700_000_000);
        let p384_sk = P384SigningKey::from_slice(&[7u8; 48]).expect("p384 key");
        let p384_pt = p384_sk.verifying_key().to_sec1_point(false);
        let p384_bytes = p384_pt.as_bytes();
        let p384_jwk = Jwk {
            kty: "EC".to_owned(),
            crv: "P-384".to_owned(),
            alg: Some("ES384".to_owned()),
            key_use: Some("sig".to_owned()),
            kid: "kid-p384".to_owned(),
            x: URL_SAFE_NO_PAD.encode(&p384_bytes[1..49]),
            y: Some(URL_SAFE_NO_PAD.encode(&p384_bytes[49..97])),
        };

        let ed_sk = SigningKey::from_bytes(&[9u8; 32]);
        let ed_jwk = Jwk {
            kty: "OKP".to_owned(),
            crv: "Ed25519".to_owned(),
            alg: Some("EdDSA".to_owned()),
            key_use: Some("sig".to_owned()),
            kid: "kid-ed".to_owned(),
            x: URL_SAFE_NO_PAD.encode(ed_sk.verifying_key().as_bytes()),
            y: None,
        };

        let verifier = TokenVerifier::from_jwks(&Jwks {
            keys: vec![p384_jwk, ed_jwk],
        })
        .expect("verifier")
        .require_issuer("https://auth.example.test")
        .require_audience("vaelsgard");

        let claims = sample_claims(now);
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());

        let hdr_es384 = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES384","typ":"JWT","kid":"kid-p384"}"#);
        let input_es384 = format!("{hdr_es384}.{payload_b64}");
        let sig_es384: P384Signature = p384_sk.sign(input_es384.as_bytes());
        let jwt_es384 = format!(
            "{input_es384}.{}",
            URL_SAFE_NO_PAD.encode(sig_es384.to_bytes())
        );
        assert_eq!(verifier.verify(&jwt_es384, now).unwrap().sub, "user-1");

        let hdr_ed = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT","kid":"kid-ed"}"#);
        let input_ed = format!("{hdr_ed}.{payload_b64}");
        let sig_ed = ed_sk.sign(input_ed.as_bytes());
        let jwt_ed = format!("{input_ed}.{}", URL_SAFE_NO_PAD.encode(sig_ed.to_bytes()));
        assert_eq!(verifier.verify(&jwt_ed, now).unwrap().sub, "user-1");

        // Algorithm confusion (ES384 header targeting Ed25519 kid) must be rejected.
        let hdr_confused = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES384","typ":"JWT","kid":"kid-ed"}"#);
        let confused_jwt = format!(
            "{hdr_confused}.{payload_b64}.{}",
            URL_SAFE_NO_PAD.encode(sig_es384.to_bytes())
        );
        assert_eq!(
            verifier.verify(&confused_jwt, now).unwrap_err(),
            VerifyError::UnsupportedHeader
        );
    }

    #[test]
    fn rejects_invalid_p384_jwk_coordinates() {
        let bad = Jwk {
            kty: "EC".to_owned(),
            crv: "P-384".to_owned(),
            alg: Some("ES384".to_owned()),
            key_use: Some("sig".to_owned()),
            kid: "bad".to_owned(),
            x: URL_SAFE_NO_PAD.encode([1u8; 32]),
            y: Some(URL_SAFE_NO_PAD.encode([2u8; 48])),
        };
        assert_eq!(
            TokenVerifier::from_jwks(&Jwks { keys: vec![bad] }).unwrap_err(),
            VerifyError::InvalidJwk
        );
    }

    #[test]
    fn enforces_token_use_nbf_and_saturating_skew() {
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_700_000_000);
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let jwk = Jwk {
            kty: "OKP".to_owned(),
            crv: "Ed25519".to_owned(),
            alg: Some("EdDSA".to_owned()),
            key_use: Some("sig".to_owned()),
            kid: "kid-ed".to_owned(),
            x: URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes()),
            y: None,
        };
        let verifier = TokenVerifier::from_jwks(&Jwks { keys: vec![jwk] })
            .unwrap()
            .require_issuer("https://auth.example.test")
            .require_audience("vaelsgard")
            .require_token_use("access");

        let sign = |claims: &VerifiedClaims| {
            let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT","kid":"kid-ed"}"#);
            let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
            let input = format!("{hdr}.{payload}");
            let sig = sk.sign(input.as_bytes());
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
        };

        // ID token cannot satisfy access token verifier
        let id_token = sign(&sample_claims(now));
        assert_eq!(
            verifier.verify(&id_token, now).unwrap_err(),
            VerifyError::TokenUseMismatch
        );

        // Future nbf beyond skew is rejected
        let mut future_nbf = sample_claims(now);
        future_nbf.token_use = Some("access".to_owned());
        future_nbf.nbf = Some(now.unix_timestamp() + 120);
        assert_eq!(
            verifier.verify(&sign(&future_nbf), now).unwrap_err(),
            VerifyError::NotYetValid
        );

        // nbf within skew passes, and extreme clock_skew_secs saturates without panic
        let mut ok_claims = sample_claims(now);
        ok_claims.token_use = Some("access".to_owned());
        ok_claims.nbf = Some(now.unix_timestamp() + 10);
        let ok_jwt = sign(&ok_claims);
        assert_eq!(verifier.verify(&ok_jwt, now).unwrap().sub, "user-1");

        let max_skew_verifier = verifier.clock_skew_secs(u64::MAX);
        assert_eq!(
            max_skew_verifier.verify(&ok_jwt, now).unwrap().sub,
            "user-1"
        );
    }

    #[test]
    fn mixed_jwks_json_with_rsa_and_enc_key_use_parses_cleanly() {
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_700_000_000);
        let p384_sk = P384SigningKey::from_slice(&[7u8; 48]).unwrap();
        let pt = p384_sk.verifying_key().to_sec1_point(false);
        let p384_bytes = pt.as_bytes();
        let ed_sk = SigningKey::from_bytes(&[9u8; 32]);
        let enc_sk = SigningKey::from_bytes(&[5u8; 32]);

        let raw_json = serde_json::json!({
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "kid": "rsa-1",
                    "alg": "RS256",
                    "n": "abc",
                    "e": "AQAB"
                },
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "use": "enc",
                    "kid": "enc-only",
                    "x": URL_SAFE_NO_PAD.encode(enc_sk.verifying_key().as_bytes())
                },
                {
                    "kty": "EC",
                    "crv": "P-384",
                    "use": "sig",
                    "alg": "ES384",
                    "kid": "sig-p384",
                    "x": URL_SAFE_NO_PAD.encode(&p384_bytes[1..49]),
                    "y": URL_SAFE_NO_PAD.encode(&p384_bytes[49..97])
                },
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "kid": "sig-ed",
                    "x": URL_SAFE_NO_PAD.encode(ed_sk.verifying_key().as_bytes())
                }
            ]
        })
        .to_string();

        let verifier = TokenVerifier::from_jwks_json(&raw_json).expect("mixed jwks parses");
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&sample_claims(now)).unwrap());

        let hdr_ed = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT","kid":"sig-ed"}"#);
        let in_ed = format!("{hdr_ed}.{payload}");
        let jwt_ed = format!(
            "{in_ed}.{}",
            URL_SAFE_NO_PAD.encode(ed_sk.sign(in_ed.as_bytes()).to_bytes())
        );
        assert_eq!(verifier.verify(&jwt_ed, now).unwrap().sub, "user-1");

        let hdr_p384 = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES384","typ":"JWT","kid":"sig-p384"}"#);
        let in_p384 = format!("{hdr_p384}.{payload}");
        let sig_p384: P384Signature = p384_sk.sign(in_p384.as_bytes());
        let jwt_p384 = format!("{in_p384}.{}", URL_SAFE_NO_PAD.encode(sig_p384.to_bytes()));
        assert_eq!(verifier.verify(&jwt_p384, now).unwrap().sub, "user-1");

        // Enc-use key must never be imported into signature verification key map
        let hdr_enc = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT","kid":"enc-only"}"#);
        let in_enc = format!("{hdr_enc}.{payload}");
        let jwt_enc = format!(
            "{in_enc}.{}",
            URL_SAFE_NO_PAD.encode(enc_sk.sign(in_enc.as_bytes()).to_bytes())
        );
        assert_eq!(
            verifier.verify(&jwt_enc, now).unwrap_err(),
            VerifyError::UnknownKey
        );
    }

    #[test]
    fn rejects_tokens_with_crit_header() {
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_700_000_000);
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let jwk = Jwk {
            kty: "OKP".to_owned(),
            crv: "Ed25519".to_owned(),
            alg: Some("EdDSA".to_owned()),
            key_use: Some("sig".to_owned()),
            kid: "kid-crit".to_owned(),
            x: URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes()),
            y: None,
        };
        let verifier = TokenVerifier::from_jwks(&Jwks { keys: vec![jwk] }).unwrap();
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&sample_claims(now)).unwrap());

        for raw_hdr in [
            br#"{"alg":"EdDSA","typ":"JWT","kid":"kid-crit","crit":["exp"]}"#.as_slice(),
            br#"{"alg":"EdDSA","typ":"JWT","kid":"kid-crit","crit":["x-policy"]}"#.as_slice(),
            br#"{"alg":"EdDSA","typ":"JWT","kid":"kid-crit","crit":[]}"#.as_slice(),
        ] {
            let hdr = URL_SAFE_NO_PAD.encode(raw_hdr);
            let input = format!("{hdr}.{payload}");
            let jwt = format!(
                "{input}.{}",
                URL_SAFE_NO_PAD.encode(sk.sign(input.as_bytes()).to_bytes())
            );
            assert_eq!(
                verifier.verify(&jwt, now).unwrap_err(),
                VerifyError::UnsupportedHeader
            );
        }
    }

    #[test]
    fn from_jwks_json_handles_enc_without_kid_and_rejects_non_string_crv() {
        let ed_sk = SigningKey::from_bytes(&[13u8; 32]);
        let enc_missing_kid = serde_json::json!({
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "use": "enc",
                    "x": URL_SAFE_NO_PAD.encode(ed_sk.verifying_key().as_bytes())
                },
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "use": "sig",
                    "kid": "sig-1",
                    "x": URL_SAFE_NO_PAD.encode(ed_sk.verifying_key().as_bytes())
                }
            ]
        })
        .to_string();
        let verifier =
            TokenVerifier::from_jwks_json(&enc_missing_kid).expect("enc key without kid ignored");
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_700_000_000);
        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT","kid":"sig-1"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&sample_claims(now)).unwrap());
        let input = format!("{hdr}.{payload}");
        let jwt = format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(ed_sk.sign(input.as_bytes()).to_bytes())
        );
        assert_eq!(verifier.verify(&jwt, now).unwrap().sub, "user-1");

        let bad_crv = serde_json::json!({
            "keys": [
                {
                    "kty": "EC",
                    "crv": 123,
                    "use": "sig",
                    "kid": "bad-crv",
                    "x": "AAAA",
                    "y": "AAAA"
                }
            ]
        })
        .to_string();
        assert_eq!(
            TokenVerifier::from_jwks_json(&bad_crv).unwrap_err(),
            VerifyError::InvalidJwk
        );
    }
}
