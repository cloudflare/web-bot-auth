//! Implementation for a keyring capable of storing keys for signature verification and generation.
use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose};
use serde::{Deserialize, Serialize};

#[cfg(feature = "rust_crypto")]
use crate::crypto::RustCrypto;
use crate::crypto::{CryptoBackend, CryptoError};

const ED25519_PUBLIC_KEY_LEN: usize = 32;
const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;

/// Errors that may be thrown by this module
/// when importing a JWK key.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyringError {
    /// JWK key specified an unsupported algorithm
    UnsupportedAlgorithm,
    /// The contained parameters could not be
    /// parsed correctly
    ParsingError(base64::DecodeError),
    /// The bytes found could not be cast to
    /// a valid public key
    ConversionError(CryptoError),
    /// The key already exists in our keyring
    KeyAlreadyExists,
}

/// Errors that may occur when modifying a keyring.
#[derive(Debug)]
#[non_exhaustive]
pub enum OperationError {
    /// The old key is not present.
    KeyNotPresent,
    /// The new key identifier is already occupied.
    KeyOccupied,
}

/// Represents a public key to be consumed during the verification.
pub type PublicKey = Vec<u8>;

/// Subset of [HTTP signature algorithm](https://www.iana.org/assignments/http-message-signature/http-message-signature.xhtml)
/// implemented in this module. In the future, we may support more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Algorithm {
    /// [The `ed25519` algorithm](https://www.rfc-editor.org/rfc/rfc9421#name-eddsa-using-curve-edwards25)
    Ed25519,
    /// [The `ml-dsa-44` algorithm](https://www.iana.org/assignments/http-message-signature/http-message-signature.xhtml) (FIPS 204)
    MlDsa44,
    /// [The `rsa-pss-sha512` algorithm](https://www.rfc-editor.org/rfc/rfc9421.html#name-rsassa-pss-using-sha-512)
    RsaPssSha512,
    /// [The `rsa-v1_5-sha256` algorithm](https://www.rfc-editor.org/rfc/rfc9421.html#name-rsassa-pkcs1-v1_5-using-sha)
    RsaV1_5Sha256,
    /// [The `hmac-sha256` algorithm](https://www.rfc-editor.org/rfc/rfc9421.html#name-hmac-using-sha-256)
    HmacSha256,
    /// [The `ecdsa-p256-sha256` algorithm](https://www.rfc-editor.org/rfc/rfc9421.html#name-ecdsa-using-curve-p-256-dss)
    EcdsaP256Sha256,
    /// [The `ecdsa-p384-sha384` algorithm](https://www.rfc-editor.org/rfc/rfc9421.html#name-ecdsa-using-curve-p-384-dss)
    EcdsaP384Sha384,
}

impl std::str::FromStr for Algorithm {
    type Err = KeyringError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "ed25519" => Ok(Algorithm::Ed25519),
            "ml-dsa-44" => Ok(Algorithm::MlDsa44),
            "rsa-pss-sha512" => Ok(Algorithm::RsaPssSha512),
            "rsa-v1_5-sha256" => Ok(Algorithm::RsaV1_5Sha256),
            "hmac-sha256" => Ok(Algorithm::HmacSha256),
            "ecdsa-p256-sha256" => Ok(Algorithm::EcdsaP256Sha256),
            "ecdsa-p384-sha384" => Ok(Algorithm::EcdsaP384Sha384),
            _ => Err(KeyringError::UnsupportedAlgorithm),
        }
    }
}

impl std::fmt::Display for Algorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Algorithm::Ed25519 => write!(f, "ed25519"),
            Algorithm::MlDsa44 => write!(f, "ml-dsa-44"),
            Algorithm::RsaPssSha512 => write!(f, "rsa-pss-sha512"),
            Algorithm::RsaV1_5Sha256 => write!(f, "rsa-v1_5-sha256"),
            Algorithm::HmacSha256 => write!(f, "hmac-sha256"),
            Algorithm::EcdsaP256Sha256 => write!(f, "ecdsa-p256-sha256"),
            Algorithm::EcdsaP384Sha384 => write!(f, "ecdsa-p384-sha384"),
        }
    }
}

/// Represents a JSON Web Key containing the bare minimum that
/// can be thumbprinted per [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html),
/// [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html), and
/// [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
#[derive(Eq, PartialEq, Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kty")]
#[non_exhaustive]
pub enum Thumbprintable {
    /// An Algorithm Key Pair (RFC 9964), supporting ML-DSA keys
    AKP {
        /// Corresponding JWK algorithm (e.g. `ML-DSA-44`)
        alg: String,
        /// Base64url-encoded public key (`pub`)
        #[serde(rename = "pub")]
        pub_key: String,
    },
    /// An elliptic curve key
    EC {
        /// Corresponding crv
        crv: String,
        /// Corresponding x
        x: String,
        /// Corresponding y
        y: String,
    },
    /// An OKP key, supporting Ed25519 keys
    OKP {
        /// Corresponding crv
        crv: String,
        /// Corresponding x
        x: String,
    },
    /// An RSA key
    RSA {
        /// Corresponding e
        e: String,
        /// Corresponding n
        n: String,
    },
    /// A symmetric key
    #[serde(rename = "oct")]
    OCT {
        /// Corresponding k
        k: String,
    },
}

/// Representation of a JSON Web Key Set
#[derive(Eq, PartialEq, Debug, Clone, Serialize, Deserialize)]
pub struct JSONWebKeySet {
    /// List of keys contained in the set.
    #[serde(deserialize_with = "skip_unknown_keys")]
    pub keys: Vec<Thumbprintable>,
}

fn skip_unknown_keys<'de, D>(deserializer: D) -> Result<Vec<Thumbprintable>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum MaybeKey {
        Known(Thumbprintable),
        Unknown {},
    }

    // RFC 7517 Section 5: ignore JWKs that are not understood.
    Ok(Vec::<MaybeKey>::deserialize(deserializer)?
        .into_iter()
        .filter_map(|key| match key {
            MaybeKey::Known(key) => Some(key),
            MaybeKey::Unknown {} => None,
        })
        .collect())
}

impl Thumbprintable {
    fn thumbprint_preimage(&self) -> String {
        let esc = |s: &str| serde_json::to_string(s).expect("serializing str cannot fail");
        match self {
            Thumbprintable::AKP { alg, pub_key } => {
                format!(
                    "{{\"alg\":{},\"kty\":\"AKP\",\"pub\":{}}}",
                    esc(alg),
                    esc(pub_key)
                )
            }
            Thumbprintable::EC { crv, x, y } => {
                format!(
                    "{{\"crv\":{},\"kty\":\"EC\",\"x\":{},\"y\":{}}}",
                    esc(crv),
                    esc(x),
                    esc(y)
                )
            }
            Thumbprintable::OKP { crv, x } => {
                format!("{{\"crv\":{},\"kty\":\"OKP\",\"x\":{}}}", esc(crv), esc(x))
            }
            Thumbprintable::RSA { e, n } => {
                format!("{{\"e\":{},\"kty\":\"RSA\",\"n\":{}}}", esc(e), esc(n))
            }
            Thumbprintable::OCT { k } => format!("{{\"k\":{},\"kty\":\"oct\"}}", esc(k)),
        }
    }

    /// Calculate the base64url JWK SHA-256 thumbprint with `backend`.
    pub fn b64_thumbprint_with<B: CryptoBackend>(&self, backend: &B) -> String {
        let digest = backend.sha256(self.thumbprint_preimage().as_bytes());
        general_purpose::URL_SAFE_NO_PAD.encode(digest)
    }

    /// Calculate the base64url JWK SHA-256 thumbprint using `RustCrypto`.
    #[cfg(feature = "rust_crypto")]
    pub fn b64_thumbprint(&self) -> String {
        self.b64_thumbprint_with(&RustCrypto)
    }

    /// Decode and validate the raw public key byte length for this JWK.
    pub fn public_key(&self) -> Result<Vec<u8>, KeyringError> {
        let (encoded, expected_len) = match self {
            Thumbprintable::OKP { crv, x } if crv == "Ed25519" => (x, ED25519_PUBLIC_KEY_LEN),
            Thumbprintable::AKP { alg, pub_key } if alg == "ML-DSA-44" => {
                (pub_key, ML_DSA_44_PUBLIC_KEY_LEN)
            }
            _ => return Err(KeyringError::UnsupportedAlgorithm),
        };
        let decoded = general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(KeyringError::ParsingError)?;
        if decoded.len() != expected_len {
            return Err(KeyringError::ConversionError(CryptoError::InvalidKey));
        }
        Ok(decoded)
    }

    /// Extract the HTTP Message Signature algorithm for this JWK.
    pub fn algorithm(&self) -> Result<Algorithm, KeyringError> {
        match self {
            Thumbprintable::OKP { crv, .. } if crv == "Ed25519" => Ok(Algorithm::Ed25519),
            Thumbprintable::AKP { alg, .. } if alg == "ML-DSA-44" => Ok(Algorithm::MlDsa44),
            _ => Err(KeyringError::UnsupportedAlgorithm),
        }
    }
}

/// Keyring mapping key identifiers to prepared public keys.
#[cfg(feature = "rust_crypto")]
pub struct KeyRing<B: CryptoBackend = RustCrypto> {
    backend: B,
    ring: HashMap<String, KeyEntry<B>>,
}

/// Keyring mapping key identifiers to prepared public keys.
#[cfg(not(feature = "rust_crypto"))]
pub struct KeyRing<B: CryptoBackend> {
    backend: B,
    ring: HashMap<String, KeyEntry<B>>,
}

struct KeyEntry<B: CryptoBackend> {
    raw: (Algorithm, PublicKey),
    prepared: Result<B::VerifyingKey, CryptoError>,
}

impl<B: CryptoBackend> Clone for KeyEntry<B>
where
    B::VerifyingKey: Clone,
{
    fn clone(&self) -> Self {
        Self {
            raw: self.raw.clone(),
            prepared: self.prepared.clone(),
        }
    }
}

impl<B: CryptoBackend> core::fmt::Debug for KeyEntry<B>
where
    B::VerifyingKey: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyEntry")
            .field("raw", &self.raw)
            .field("prepared", &self.prepared)
            .finish()
    }
}

impl<B: CryptoBackend> Clone for KeyRing<B>
where
    B: Clone,
    B::VerifyingKey: Clone,
{
    fn clone(&self) -> Self {
        Self {
            backend: self.backend.clone(),
            ring: self.ring.clone(),
        }
    }
}

impl<B: CryptoBackend> core::fmt::Debug for KeyRing<B>
where
    B: core::fmt::Debug,
    B::VerifyingKey: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyRing")
            .field("backend", &self.backend)
            .field("ring", &self.ring)
            .finish()
    }
}

#[cfg(feature = "rust_crypto")]
impl Default for KeyRing<RustCrypto> {
    fn default() -> Self {
        Self::with_backend(RustCrypto)
    }
}

#[cfg(feature = "rust_crypto")]
impl FromIterator<(String, (Algorithm, PublicKey))> for KeyRing<RustCrypto> {
    fn from_iter<T: IntoIterator<Item = (String, (Algorithm, PublicKey))>>(iter: T) -> Self {
        let mut keyring = Self::default();
        for (id, (algorithm, public_key)) in iter {
            let prepared = keyring
                .backend
                .prepare_verifying_key(algorithm, &public_key);
            keyring.ring.insert(
                id,
                KeyEntry {
                    raw: (algorithm, public_key),
                    prepared,
                },
            );
        }
        keyring
    }
}

impl<B: CryptoBackend> KeyRing<B> {
    /// Create an empty keyring backed by `backend`.
    pub fn with_backend(backend: B) -> Self {
        Self {
            backend,
            ring: HashMap::new(),
        }
    }

    /// Borrow the cryptographic backend configured for this keyring.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Insert a raw public key under a known identifier. If an identifier is already
    /// known, it will *not* be updated and this method will return false.
    pub fn import_raw(
        &mut self,
        identifier: String,
        algorithm: Algorithm,
        public_key: Vec<u8>,
    ) -> bool {
        if self.ring.contains_key(&identifier) {
            return false;
        }
        let prepared = self.backend.prepare_verifying_key(algorithm, &public_key);
        self.ring
            .insert(
                identifier,
                KeyEntry {
                    raw: (algorithm, public_key),
                    prepared,
                },
            )
            .is_none()
    }

    /// Rename a public key from `old_identifier` to `new_identifier`.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::KeyNotPresent`] if the old key is absent, or
    /// [`OperationError::KeyOccupied`] if the new identifier is already present.
    pub fn try_rename_key(
        &mut self,
        old_identifier: String,
        new_identifier: String,
    ) -> Result<(), OperationError> {
        if !self.ring.contains_key(&old_identifier) {
            return Err(OperationError::KeyNotPresent);
        }
        if self.ring.contains_key(&new_identifier) {
            return Err(OperationError::KeyOccupied);
        }
        if old_identifier == new_identifier {
            return Ok(());
        }

        if let Some(value) = self.ring.remove(&old_identifier) {
            self.ring.insert(new_identifier, value);
        }
        Ok(())
    }

    /// Rename a public key from `old_identifier` to `new_identifier`.
    ///
    /// This method does not safely handle destination conflicts. Use [`Self::try_rename_key`]
    /// instead.
    #[deprecated(
        since = "0.7.1",
        note = "does not safely handle destination conflicts; use `try_rename_key`"
    )]
    pub fn rename_key(&mut self, old_identifier: String, new_identifier: String) -> bool {
        match self.ring.remove(&old_identifier) {
            Some(value) => self.ring.insert(new_identifier, value).is_none(),
            None => false,
        }
    }

    /// Retrieve a key. Semantics are identical to `HashMap::get`.
    pub fn get<Q>(&self, identifier: &Q) -> Option<&(Algorithm, Vec<u8>)>
    where
        String: std::borrow::Borrow<Q>,
        Q: std::hash::Hash + Eq + ?Sized,
    {
        self.ring.get(identifier).map(|entry| &entry.raw)
    }

    /// Retrieve the algorithm and prepared verification state for a key.
    /// Used by verification to avoid reconstructing verifying keys per request.
    pub(crate) fn get_prepared<Q>(
        &self,
        identifier: &Q,
    ) -> Option<(Algorithm, &Result<B::VerifyingKey, CryptoError>)>
    where
        String: std::borrow::Borrow<Q>,
        Q: std::hash::Hash + Eq + ?Sized,
    {
        self.ring
            .get(identifier)
            .map(|entry| (entry.raw.0, &entry.prepared))
    }

    /// Import a single JSON Web Key. This method is fallible.
    ///
    /// # Errors
    ///
    /// Unsupported keys will not be imported, as will keys that failed to
    /// be inserted.
    pub fn try_import_jwk(&mut self, jwk: &Thumbprintable) -> Result<(), KeyringError> {
        let thumbprint = jwk.b64_thumbprint_with(&self.backend);
        let public_key = jwk.public_key()?;
        let algorithm = jwk.algorithm()?;
        let prepared = self
            .backend
            .prepare_verifying_key(algorithm, &public_key)
            .map_err(|err| match err {
                CryptoError::UnsupportedAlgorithm(_) => KeyringError::UnsupportedAlgorithm,
                other => KeyringError::ConversionError(other),
            })?;
        if self.ring.contains_key(&thumbprint) {
            return Err(KeyringError::KeyAlreadyExists);
        }
        self.ring.insert(
            thumbprint,
            KeyEntry {
                raw: (algorithm, public_key),
                prepared: Ok(prepared),
            },
        );
        Ok(())
    }

    /// Import a JSON Web Key Set on a best-effort basis. This method returns a vector indicating
    /// whether or not the corresponding key in the key set could be imported.
    pub fn import_jwks(&mut self, jwks: JSONWebKeySet) -> Vec<Option<KeyringError>> {
        jwks.keys
            .iter()
            .map(|jwk| self.try_import_jwk(jwk).err())
            .collect::<Vec<_>>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyBackend;
    impl CryptoBackend for DummyBackend {
        type VerifyingKey = ();
        fn prepare_verifying_key(&self, _: Algorithm, _: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn verify(&self, _: Algorithm, _: &(), _: &[u8], _: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn sha256(&self, _: &[u8]) -> [u8; 32] {
            [0; 32]
        }
    }

    #[test]
    fn try_rename_key_does_not_replace_existing_destination() {
        let mut keyring = KeyRing::with_backend(DummyBackend);
        let source_key = vec![1; 32];
        let destination_key = vec![2; 32];
        assert!(keyring.import_raw("source".to_string(), Algorithm::Ed25519, source_key.clone()));
        assert!(keyring.import_raw(
            "destination".to_string(),
            Algorithm::Ed25519,
            destination_key.clone(),
        ));

        assert!(matches!(
            keyring.try_rename_key("source".to_string(), "destination".to_string()),
            Err(OperationError::KeyOccupied)
        ));
        assert_eq!(
            keyring.get(&"source".to_string()),
            Some(&(Algorithm::Ed25519, source_key))
        );
        assert_eq!(
            keyring.get(&"destination".to_string()),
            Some(&(Algorithm::Ed25519, destination_key))
        );
    }

    #[test]
    fn try_rename_key_applies_error_precedence_to_same_identifier() {
        let mut keyring = KeyRing::with_backend(DummyBackend);
        assert!(matches!(
            keyring.try_rename_key("missing".to_string(), "missing".to_string()),
            Err(OperationError::KeyNotPresent)
        ));

        let public_key = vec![1; 32];
        assert!(keyring.import_raw(
            "existing".to_string(),
            Algorithm::Ed25519,
            public_key.clone(),
        ));

        assert!(matches!(
            keyring.try_rename_key("existing".to_string(), "existing".to_string()),
            Err(OperationError::KeyOccupied)
        ));
        assert_eq!(
            keyring.get(&"existing".to_string()),
            Some(&(Algorithm::Ed25519, public_key))
        );
    }

    #[test]
    fn try_rename_key_with_missing_source_takes_precedence() {
        let mut keyring = KeyRing::with_backend(DummyBackend);
        let public_key = vec![1; 32];
        assert!(keyring.import_raw(
            "existing".to_string(),
            Algorithm::Ed25519,
            public_key.clone(),
        ));

        assert!(matches!(
            keyring.try_rename_key("missing".to_string(), "existing".to_string()),
            Err(OperationError::KeyNotPresent)
        ));
        assert_eq!(
            keyring.get(&"existing".to_string()),
            Some(&(Algorithm::Ed25519, public_key))
        );
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_importing_ed25519_key_from_jwks() {
        let mut keyring = KeyRing::default();
        let jwks: JSONWebKeySet = serde_json::from_str(r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"test-key-ed25519","d":"n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}]}"#).unwrap();
        for (index, result) in keyring.import_jwks(jwks).into_iter().enumerate() {
            assert_eq!(index, 0);
            assert!(result.is_none());
        }
        assert!(
            keyring
                .get(&String::from("poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"))
                .is_some()
        );
        assert!(
            keyring
                .try_rename_key(
                    String::from("poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"),
                    String::from("test-key-ed25519")
                )
                .is_ok()
        );
        assert!(keyring.get(&String::from("test-key-ed25519")).is_some());
    }

    #[test]
    fn jwks_skips_keys_that_are_not_understood() {
        let jwks: JSONWebKeySet = serde_json::from_str(r#"{"keys":[{"kty":"XYZ"},{"kty":"EC","crv":"P-256","x":"AA"},{"kty":"OKP","crv":"Ed25519","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}]}"#).unwrap();
        assert_eq!(
            jwks.keys,
            vec![Thumbprintable::OKP {
                crv: "Ed25519".to_string(),
                x: "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs".to_string(),
            }]
        );

        for invalid in [r#"{"keys":[null]}"#, r#"{"keys":[[]]}"#] {
            assert!(serde_json::from_str::<JSONWebKeySet>(invalid).is_err());
        }
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_importing_mldsa44_key_from_jwks() {
        let mldsa_jwk: Thumbprintable =
            serde_json::from_str(include_str!("../../../examples/rfc9421-keys/mldsa44.json"))
                .unwrap();
        assert_eq!(
            mldsa_jwk.b64_thumbprint(),
            "XqS8KAWB0Sc42bmWeKxan98eQKcHS4DVOHGc_kr_68E"
        );
        let mut keyring = KeyRing::default();
        keyring.try_import_jwk(&mldsa_jwk).unwrap();
        let (alg, pk) = keyring
            .get(&String::from("XqS8KAWB0Sc42bmWeKxan98eQKcHS4DVOHGc_kr_68E"))
            .unwrap();
        assert_eq!(*alg, Algorithm::MlDsa44);
        assert_eq!(pk.len(), ML_DSA_44_PUBLIC_KEY_LEN);
    }

    #[test]
    fn thumbprint_preimage_escapes_json_strings_and_keyring_accepts_str() {
        let crafted = Thumbprintable::OKP {
            crv: "a\",\"x\":\"b".into(),
            x: "c\\\n".into(),
        };
        let preimage = crafted.thumbprint_preimage();
        let parsed: serde_json::Value = serde_json::from_str(&preimage).unwrap();
        assert_eq!(parsed["crv"], "a\",\"x\":\"b");
        assert_eq!(parsed["x"], "c\\\n");

        let mut keyring = KeyRing::with_backend(DummyBackend);
        assert!(keyring.import_raw("k1".into(), Algorithm::Ed25519, vec![1; 32]));
        assert!(keyring.get("k1").is_some());
    }
}
