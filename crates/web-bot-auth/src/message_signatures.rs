//! A generic RFC 9421 compliant HTTP message signatures implementation.
//!
//! This implements the underlying core of web-bot-auth. It does not enforce any web-bot-auth contracts,
//! and instead focuses on the mechanics of generic parsing, picking and verifying a signature.
//!
//!
//! ## Features
//!
//! - **Message Signing**: Generate arbitrary HTTP message signatures using Ed25519 cryptography
//! - **Message Verification**: Verify arbitrary signed HTTP messages against public keys

use std::fmt::Write as _;
use std::sync::LazyLock;
use std::time::Duration;

use indexmap::{IndexMap, IndexSet};
use regex::bytes::Regex;
use sfv::FieldType;
use time::UtcDateTime;

use super::ImplementationError;
use crate::components::{self, CoveredComponent, HTTPField};
use crate::crypto::{CryptoBackend, CryptoError};
use crate::keyring::{Algorithm, KeyRing};

static OBSOLETE_LINE_FOLDING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s*\r\n\s+").unwrap());

/// The component parameters associated with the signature in `Signature-Input`
#[derive(Clone, Debug)]
pub struct SignatureParams {
    /// The raw signature parameters associated with this request.
    pub raw: sfv::Parameters,
    /// Standard values obtained from the component parameters, such as created, etc.
    pub details: ParameterDetails,
}

/// Parsed values from `Signature-Input` header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParameterDetails {
    /// The value of the `alg` parameter, if present and resolves to a known algorithm.
    pub algorithm: Option<Algorithm>,
    /// The value of the `created` parameter, if present.
    pub created: Option<i64>,
    /// The value of the `expires` parameter, if present.
    pub expires: Option<i64>,
    /// The value of the `keyid` parameter, if present.
    pub keyid: Option<String>,
    /// The value of the `nonce` parameter, if present.
    pub nonce: Option<String>,
    /// The value of the `tag` parameter,if present.
    pub tag: Option<String>,
}

impl From<sfv::Parameters> for SignatureParams {
    fn from(value: sfv::Parameters) -> Self {
        let mut parameter_details = ParameterDetails {
            algorithm: None,
            created: None,
            expires: None,
            keyid: None,
            nonce: None,
            tag: None,
        };

        for (key, val) in &value {
            match key.as_str() {
                "alg" => {
                    parameter_details.algorithm = val
                        .as_string()
                        .and_then(|algorithm_string| algorithm_string.as_str().parse().ok());
                }
                "keyid" => {
                    parameter_details.keyid = val.as_string().map(|s| s.as_str().to_string());
                }
                "tag" => parameter_details.tag = val.as_string().map(|s| s.as_str().to_string()),
                "nonce" => {
                    parameter_details.nonce = val.as_string().map(|s| s.as_str().to_string());
                }
                "created" => {
                    parameter_details.created = val.as_integer().map(std::convert::Into::into);
                }
                "expires" => {
                    parameter_details.expires = val.as_integer().map(std::convert::Into::into);
                }
                _ => {}
            }
        }

        Self {
            raw: value,
            details: parameter_details,
        }
    }
}

/// Advises whether or not to accept the message as valid prior to
/// verification, based on a cursory examination of the message parameters.
#[derive(Clone, Debug)]
pub struct SecurityAdvisory {
    /// If the `expires` tag was present on the message, whether or not
    /// the message expired in the past.
    pub is_expired: Option<bool>,
    /// If the `created` tag was present on the message, whether or not
    /// `created` is in the future.
    pub is_created_in_future: Option<bool>,
    /// If the `nonce` tag was present on the message, whether or not
    /// the nonce was valid, as judged py a suitable nonce validator.
    pub nonce_is_invalid: Option<bool>,
}

impl ParameterDetails {
    /// Indicates whether or not the message has semantic errors
    /// that suggest the message should not be verified on account of posing
    /// a security risk. `nonce_validator` should return `true` if the nonce is
    /// invalid, and `false` otherwise.
    pub fn possibly_insecure<F>(&self, nonce_validator: F) -> SecurityAdvisory
    where
        F: FnOnce(&String) -> bool,
    {
        let now = UtcDateTime::now();
        SecurityAdvisory {
            is_expired: self.expires.map(|expires| {
                match UtcDateTime::from_unix_timestamp(expires) {
                    Ok(expiry) => now >= expiry,
                    Err(_) => true,
                }
            }),
            is_created_in_future: self.created.map(
                |created| match UtcDateTime::from_unix_timestamp(created) {
                    Ok(created_at) => now < created_at,
                    Err(_) => true,
                },
            ),
            nonce_is_invalid: self.nonce.as_ref().map(nonce_validator),
        }
    }
}

struct SignatureBaseBuilder {
    components: Vec<CoveredComponent>,
    parameters: SignatureParams,
}

impl TryFrom<sfv::InnerList> for SignatureBaseBuilder {
    type Error = ImplementationError;

    fn try_from(value: sfv::InnerList) -> Result<Self, Self::Error> {
        let components = value
            .items
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<CoveredComponent>, ImplementationError>>()?;
        // RFC 9421 Section 2.5, step 2.1: each component identifier occurs only once.
        if components.len() > 1
            && IndexSet::<&CoveredComponent>::from_iter(&components).len() != components.len()
        {
            return Err(ImplementationError::ParsingError(
                "duplicate covered component".to_string(),
            ));
        }
        Ok(SignatureBaseBuilder {
            components,
            // Note: it is the responsibility of higher layers to check whether the message is
            // expired, down here we just parse.
            parameters: value.params.into(),
        })
    }
}

fn normalize_http_field_value(value: &str) -> Result<String, ImplementationError> {
    let trimmed = value.trim_ascii();
    // Fast-path single-line headers to avoid invoking the obs-fold regex.
    if !trimmed.contains("\r\n") {
        return Ok(trimmed.to_owned());
    }
    String::from_utf8(
        OBSOLETE_LINE_FOLDING
            .replace_all(trimmed.as_bytes(), b" ")
            .into_owned(),
    )
    .map_err(|_| ImplementationError::NonAsciiContentFound)
}

fn is_valid_field_content(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

impl SignatureBaseBuilder {
    fn into_signature_base(
        self,
        message: &impl SignedMessage,
    ) -> Result<SignatureBase, ImplementationError> {
        let mut components = IndexMap::with_capacity(self.components.len());
        for component in self.components {
            let mut values = message.lookup_component(&component);
            let value = match (&component, values.len()) {
                (CoveredComponent::HTTP(_), 1) => normalize_http_field_value(&values[0])?,
                (CoveredComponent::HTTP(_), n) if n > 1 => {
                    let mut normalized = Vec::with_capacity(n);
                    for header_value in &values {
                        normalized.push(normalize_http_field_value(header_value)?);
                    }
                    normalized.join(", ")
                }
                (CoveredComponent::Derived(_), 1) => values.swap_remove(0),
                _ => return Err(ImplementationError::LookupError(component)),
            };
            components.insert(component, value);
        }
        Ok(SignatureBase {
            components,
            parameters: self.parameters,
        })
    }
}

/// A representation of the signature base to be generated during verification and signing.
#[derive(Clone, Debug)]
pub struct SignatureBase {
    /// The components that have been covered and their found values
    pub components: IndexMap<CoveredComponent, String>,
    /// The component parameters associated with this message.
    pub parameters: SignatureParams,
}

impl SignatureBase {
    // Convert `SignatureBase` into its ASCII representation as well as the portion of
    // itself that corresponds to `@signature-params` line.
    fn into_ascii(self) -> Result<(String, String), ImplementationError> {
        let estimated_len = self
            .components
            .values()
            .map(|v| v.len() + 24)
            .sum::<usize>()
            + 128;
        let mut output = String::with_capacity(estimated_len);

        let mut signature_params_line_items: Vec<sfv::Item> =
            Vec::with_capacity(self.components.len());

        for (component, serialized_value) in self.components {
            if !is_valid_field_content(&serialized_value) {
                return Err(ImplementationError::NonAsciiContentFound);
            }
            let sfv_item = match component {
                CoveredComponent::HTTP(http) => sfv::Item::try_from(http)?,
                CoveredComponent::Derived(derived) => sfv::Item::try_from(derived)?,
            };

            let _ = writeln!(output, "{}: {}", sfv_item.serialize(), serialized_value);
            signature_params_line_items.push(sfv_item);
        }

        let signature_params_line = vec![sfv::ListEntry::InnerList(sfv::InnerList::with_params(
            signature_params_line_items,
            self.parameters.raw,
        ))]
        .serialize()
        .ok_or(ImplementationError::SignatureParamsSerialization)?;

        let _ = write!(output, "\"@signature-params\": {signature_params_line}");

        if output.is_ascii() {
            Ok((output, signature_params_line))
        } else {
            Err(ImplementationError::NonAsciiContentFound)
        }
    }
}

/// Trait that messages seeking verification should implement to facilitate looking up
/// raw values from the underlying message.
pub trait SignedMessage {
    /// Retrieve the raw value(s) of a covered component. Implementations should
    /// respect any parameter values set on the covered component per the message
    /// signature spec. Component values that cannot be found must return an empty vector.
    /// For `key`, return the serialized dictionary member value without its key
    /// or `=` (RFC 9421 Section 2.1.2).
    /// `CoveredComponent::HTTP` fields are guaranteed to have lowercase ASCII names, so
    /// care should be taken to ensure HTTP field names in the message are checked in a
    /// case-insensitive way. Only `CoveredComponent::Http` should return a vector with
    /// more than one element.
    ///
    /// This function is also used to look up the values of `Signature-Input`, `Signature`
    /// and (if used for web bot auth) `Signature-Agent` as standard HTTP headers.
    /// Implementations should return those headers as well.
    fn lookup_component(&self, name: &CoveredComponent) -> Vec<String>;
}

/// Trait that messages seeking signing should implement to generate `Signature-Input`
/// and `Signature` header contents.
pub trait UnsignedMessage {
    /// Obtain a list of covered components to be included. HTTP fields must be lowercased before
    /// emitting. `CoveredComponent::HTTP` values are trimmed of leading/trailing ASCII whitespace
    /// and obsolete line folding, and all component values must contain only printable ASCII
    /// (`0x20..=0x7e`) or horizontal tabs (`\t`).
    /// It is NOT RECOMMENDED to include `signature` and `signature-input` fields here.
    /// For `key`, supply the serialized dictionary member value without its key
    /// or `=` (RFC 9421 Section 2.1.2).
    /// If signing a Web Bot Auth message, and `Signature-Agent` header is intended present, you MUST
    /// include it as a component here for successful verification.
    fn fetch_components_to_cover(&self) -> IndexMap<CoveredComponent, String>;
    /// Store the contents of a generated `Signature-Input` and `Signature` header value.
    /// It is the responsibility of the application to generate a consistent label for both.
    /// `signature_header` is guaranteed to be a `sfv` byte sequence element. `signature_input`
    /// is guaranteed to be `sfv` inner list of strings.
    fn register_header_contents(&mut self, signature_input: String, signature_header: String);
}

/// Trait that provides interface to generate signatures given a message and an algorithm.
/// This is implemented for `Vec<u8>` and friends as a batteries-included way to generate
/// signatures from raw key material, but can be implemented for any type of client-controlled
/// signer as well (yubikey, cloud kms, web3 wallet, etc).
pub trait GenerateSignature {
    /// Generate signature given the algorithm and the message to sign.
    fn generate_signature(
        &self,
        algorithm: Algorithm,
        msg: &[u8],
    ) -> Result<Vec<u8>, ImplementationError>;
}

#[cfg(feature = "rust_crypto")]
impl GenerateSignature for [u8] {
    fn generate_signature(
        &self,
        algorithm: Algorithm,
        msg: &[u8],
    ) -> Result<Vec<u8>, ImplementationError> {
        let signature = match algorithm {
            Algorithm::Ed25519 => {
                use ed25519_dalek::{Signer, SigningKey};
                let signing_key_dalek = SigningKey::try_from(self)
                    .map_err(|_| ImplementationError::InvalidKeyLength)?;

                signing_key_dalek.sign(msg).to_bytes().to_vec()
            }
            Algorithm::MlDsa44 => {
                use ml_dsa::{KeyInit, MlDsa44, Signer, SigningKey};
                let signing_key = SigningKey::<MlDsa44>::new_from_slice(self)
                    .map_err(|_| ImplementationError::InvalidKeyLength)?;

                signing_key.sign(msg).encode().to_vec()
            }
            other => return Err(ImplementationError::UnsupportedAlgorithm(other)),
        };

        Ok(signature)
    }
}

#[cfg(feature = "rust_crypto")]
impl GenerateSignature for Vec<u8> {
    fn generate_signature(
        &self,
        algorithm: Algorithm,
        msg: &[u8],
    ) -> Result<Vec<u8>, ImplementationError> {
        self.as_slice().generate_signature(algorithm, msg)
    }
}

#[cfg(feature = "rust_crypto")]
impl GenerateSignature for [u8; 32] {
    fn generate_signature(
        &self,
        algorithm: Algorithm,
        msg: &[u8],
    ) -> Result<Vec<u8>, ImplementationError> {
        self.as_slice().generate_signature(algorithm, msg)
    }
}

/// A struct that implements signing. The struct fields here are serialized into the `Signature-Input`
/// header.
pub struct MessageSigner {
    /// Name to use for `keyid` parameter
    pub keyid: String,
    /// A random nonce to be provided for additional security
    pub nonce: String,
    /// Value to be used for `tag` parameter
    pub tag: String,
}

impl MessageSigner {
    /// Sign the provided method with `signer`, setting an expiration value of
    /// length `expires` from now (the time of signing).
    ///
    /// # Errors
    ///
    /// Returns `ImplementationErrors` relevant to signing and parsing.
    /// Returns an error if the algorithm chosen is not supported by this library.
    pub fn generate_signature_headers_content(
        &self,
        message: &mut impl UnsignedMessage,
        expires: Duration,
        algorithm: Algorithm,
        signer: &(impl GenerateSignature + ?Sized),
    ) -> Result<(), ImplementationError> {
        let mut components_to_cover = message.fetch_components_to_cover();
        for (component, value) in &mut components_to_cover {
            if matches!(component, CoveredComponent::HTTP(_)) {
                *value = normalize_http_field_value(value)?;
            }
        }
        let mut sfv_parameters = sfv::Parameters::new();

        sfv_parameters.insert(
            sfv::KeyRef::constant("keyid").to_owned(),
            sfv::BareItem::String(
                sfv::StringRef::from_str(&self.keyid)
                    .map_err(|_| {
                        ImplementationError::ParsingError(
                            "keyid contains non-printable ASCII characters".into(),
                        )
                    })?
                    .to_owned(),
            ),
        );

        sfv_parameters.insert(
            sfv::KeyRef::constant("nonce").to_owned(),
            sfv::BareItem::String(
                sfv::StringRef::from_str(&self.nonce)
                    .map_err(|_| {
                        ImplementationError::ParsingError(
                            "nonce contains non-printable ASCII characters".into(),
                        )
                    })?
                    .to_owned(),
            ),
        );

        sfv_parameters.insert(
            sfv::KeyRef::constant("tag").to_owned(),
            sfv::BareItem::String(
                sfv::StringRef::from_str(&self.tag)
                    .map_err(|_| {
                        ImplementationError::ParsingError(
                            "tag contains non-printable ASCII characters".into(),
                        )
                    })?
                    .to_owned(),
            ),
        );

        sfv_parameters.insert(
            sfv::KeyRef::constant("alg").to_owned(),
            sfv::BareItem::String(
                sfv::StringRef::from_str(&format!("{}", algorithm))
                    .map_err(|_| {
                        ImplementationError::ParsingError(
                            "tag contains non-printable ASCII characters".into(),
                        )
                    })?
                    .to_owned(),
            ),
        );

        let created = UtcDateTime::now();
        let expiry = created + expires;

        sfv_parameters.insert(
            sfv::KeyRef::constant("created").to_owned(),
            sfv::BareItem::Integer(sfv::Integer::constant(created.unix_timestamp())),
        );

        sfv_parameters.insert(
            sfv::KeyRef::constant("expires").to_owned(),
            sfv::BareItem::Integer(sfv::Integer::constant(expiry.unix_timestamp())),
        );

        let (signature_base, signature_params_content) = SignatureBase {
            components: components_to_cover,
            parameters: sfv_parameters.into(),
        }
        .into_ascii()?;

        let signature = sfv::Item {
            bare_item: sfv::BareItem::ByteSequence(
                signer.generate_signature(algorithm, signature_base.as_bytes())?,
            ),
            params: sfv::Parameters::new(),
        }
        .serialize();

        message.register_header_contents(signature_params_content, signature);

        Ok(())
    }
}

/// A parsed representation of the signature and the components chosen to cover that
/// signature, once `MessageVerifier` has parsed the message. This allows inspection
/// of the chosen labl and its components.
#[derive(Clone, Debug)]
pub struct ParsedLabel {
    /// The label that was chosen.
    pub label: sfv::Key,
    /// The signature obtained from the message that verifiers will verify
    pub signature: Vec<u8>,
    /// The signature base obtained from the message, containining both the chosen
    /// components to cover as well as any interesting parameters of the same.
    pub base: SignatureBase,
}

/// A `MessageVerifier` performs the verifications needed for a signed message.
#[derive(Clone, Debug)]
pub struct MessageVerifier {
    /// Parsed version of the signature label chosen for this message.
    pub parsed: ParsedLabel,
}

/// Micro-measurements of different parts of the process in a call to `verify()`.
/// Useful for measuring overhead.
#[derive(Clone, Debug)]
pub struct SignatureTiming {
    /// Time taken to generate a signature base,
    pub generation: Duration,
    /// Time taken to execute cryptographic verification.
    pub verification: Duration,
}

/// Parses a dictionary while counting its keys, since RFC 9651 parsing keeps only
/// the last of duplicated keys.
#[derive(Default)]
struct CountingDictionary {
    dictionary: sfv::Dictionary,
    keys: usize,
}

impl<'de> sfv::visitor::DictionaryVisitor<'de> for CountingDictionary {
    type Out = (sfv::Dictionary, usize);
    type Error = std::convert::Infallible;

    fn entry(
        &mut self,
        key: &'de sfv::KeyRef,
    ) -> Result<impl sfv::visitor::EntryVisitor<'de>, Self::Error> {
        self.keys += 1;
        sfv::visitor::DictionaryVisitor::entry(&mut self.dictionary, key)
    }

    fn finish(self) -> Result<Self::Out, Self::Error> {
        Ok((self.dictionary, self.keys))
    }
}

/// Parses and merges every value of the `Signature-Input` or `Signature` field.
/// RFC 9421 Sections 4.1 and 4.2: labels are unique across all field values.
fn parse_signature_dictionary(
    message: &impl SignedMessage,
    field: &str,
) -> Result<sfv::Dictionary, ImplementationError> {
    let values = message.lookup_component(&CoveredComponent::HTTP(HTTPField {
        name: field.to_ascii_lowercase(),
        parameters: components::HTTPFieldParametersSet(vec![]),
    }));
    if values.is_empty() {
        return Err(ImplementationError::ParsingError(format!(
            "No `{field}` headers found"
        )));
    }
    let combined: std::borrow::Cow<'_, str> = if values.len() == 1 {
        std::borrow::Cow::Borrowed(&values[0])
    } else {
        std::borrow::Cow::Owned(values.join(", "))
    };
    let (dictionary, labels) = sfv::Parser::new(combined.as_ref())
        .parse_dictionary_with_visitor(CountingDictionary::default())
        .map_err(|e| ImplementationError::ParsingError(format!("Invalid `{field}` header: {e}")))?;
    if dictionary.len() != labels {
        return Err(ImplementationError::ParsingError(format!(
            "duplicate label in `{field}`"
        )));
    }
    Ok(dictionary)
}

pub(crate) fn parse_signature_dictionaries(
    message: &impl SignedMessage,
) -> Result<(sfv::Dictionary, sfv::Dictionary), ImplementationError> {
    let signature_input = parse_signature_dictionary(message, "Signature-Input")?;
    let signature_header = parse_signature_dictionary(message, "Signature")?;
    Ok((signature_input, signature_header))
}

impl MessageVerifier {
    /// Parse a message into a structure that is ready for verification against an
    /// external key with a suitable algorithm. `pick` is a predicate
    /// enabling you to choose which message label should be considered as the message to
    /// verify - if it is known only one signature is in the message, simply return true.
    ///
    /// # Errors
    ///
    /// Returns `ImplementationErrors` relevant to verifying and parsing.
    pub fn parse<P>(message: &impl SignedMessage, pick: P) -> Result<Self, ImplementationError>
    where
        P: Fn(&(sfv::Key, sfv::InnerList)) -> bool,
    {
        let (signature_input, mut signature_header) = parse_signature_dictionaries(message)?;
        let (label, innerlist) = signature_input
            .into_iter()
            .filter_map(|(label, listentry)| match listentry {
                sfv::ListEntry::InnerList(inner_list) => Some((label, inner_list)),
                sfv::ListEntry::Item(_) => None,
            })
            .find(pick)
            .ok_or(ImplementationError::ParsingError(
                "No matching label and signature base found".into(),
            ))?;
        Self::from_selected(message, label, innerlist, &mut signature_header)
    }

    pub(crate) fn from_selected(
        message: &impl SignedMessage,
        label: sfv::Key,
        innerlist: sfv::InnerList,
        signature_header: &mut sfv::Dictionary,
    ) -> Result<Self, ImplementationError> {
        let signature = match signature_header.shift_remove(&label).ok_or(
            ImplementationError::ParsingError("No matching signature found from label".into()),
        )? {
            sfv::ListEntry::Item(sfv::Item {
                bare_item,
                params: _,
            }) => match bare_item {
                sfv::GenericBareItem::ByteSequence(sequence) => sequence,
                other_type => {
                    return Err(ImplementationError::ParsingError(format!(
                        "Invalid type for signature found, expected byte sequence: {other_type:?}"
                    )));
                }
            },
            other_type @ sfv::ListEntry::InnerList(_) => {
                return Err(ImplementationError::ParsingError(format!(
                    "Invalid type for signature found, expected byte sequence: {other_type:?}"
                )));
            }
        };

        let builder = SignatureBaseBuilder::try_from(innerlist)?;
        let base = builder.into_signature_base(message)?;

        Ok(MessageVerifier {
            parsed: ParsedLabel {
                label,
                signature,
                base,
            },
        })
    }

    /// Verify the message, consuming the verifier in the process.
    /// If `key_id` is not supplied, a key ID to fetch the public key
    /// from `keyring` will be sourced from the `keyid` parameter
    /// within the message. Returns information about how long verification
    /// took if successful.
    ///
    /// # Errors
    ///
    /// Returns `ImplementationErrors` relevant to verifying and parsing.
    pub fn verify<B: CryptoBackend>(
        self,
        keyring: &KeyRing<B>,
        key_id: Option<String>,
    ) -> Result<SignatureTiming, ImplementationError> {
        let (algorithm, prepared) = (match key_id {
            Some(key) => keyring.get_prepared(&key),
            None => self
                .parsed
                .base
                .parameters
                .details
                .keyid
                .as_ref()
                .and_then(|key| keyring.get_prepared(key)),
        })
        .ok_or(ImplementationError::NoSuchKey)?;
        let parameters = &self.parsed.base.parameters;
        if parameters.raw.get("alg").is_some()
            && parameters.details.algorithm != Some(algorithm)
            && !matches!(prepared, Err(CryptoError::UnsupportedAlgorithm(_)))
        {
            return Err(ImplementationError::AlgorithmMismatch);
        }
        let generation = UtcDateTime::now();
        let (base_representation, _) = self.parsed.base.into_ascii()?;
        let generation = (UtcDateTime::now() - generation).unsigned_abs();

        let verifying_key = match prepared {
            Ok(key) => key,
            Err(CryptoError::UnsupportedAlgorithm(alg)) => {
                return Err(ImplementationError::UnsupportedAlgorithm(*alg));
            }
            Err(CryptoError::InvalidKey) => return Err(ImplementationError::InvalidKeyLength),
            Err(other) => return Err(ImplementationError::FailedToVerify(other.clone())),
        };

        let verification = UtcDateTime::now();
        keyring
            .backend()
            .verify(
                algorithm,
                verifying_key,
                base_representation.as_bytes(),
                &self.parsed.signature,
            )
            .map_err(|err| match err {
                CryptoError::UnsupportedAlgorithm(alg) => {
                    ImplementationError::UnsupportedAlgorithm(alg)
                }
                CryptoError::InvalidKey => ImplementationError::InvalidKeyLength,
                CryptoError::InvalidSignatureLength => ImplementationError::InvalidSignatureLength,
                other => ImplementationError::FailedToVerify(other),
            })
            .map(|()| SignatureTiming {
                generation,
                verification: (UtcDateTime::now() - verification).unsigned_abs(),
            })
    }
}

#[cfg(test)]
mod tests {
    use indexmap::IndexMap;

    use super::*;
    use crate::components::{DerivedComponent, HTTPField, HTTPFieldParametersSet};

    struct StandardTestVector {}

    impl SignedMessage for StandardTestVector {
        fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
            match name {
                CoveredComponent::HTTP(HTTPField { name, .. }) => {
                    if name == "signature" {
                        return vec!["sig1=:uz2SAv+VIemw+Oo890bhYh6Xf5qZdLUgv6/PbiQfCFXcX/vt1A8Pf7OcgL2yUDUYXFtffNpkEr5W6dldqFrkDg==:".to_owned()];
                    }

                    if name == "signature-input" {
                        return vec![r#"sig1=("@authority");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="gubxywVx7hzbYKatLgzuKDllDAIXAkz41PydU7aOY7vT+Mb3GJNxW0qD4zJ+IOQ1NVtg+BNbTCRUMt1Ojr5BgA==";tag="web-bot-auth""#.to_owned()];
                    }
                    vec![]
                }
                CoveredComponent::Derived(DerivedComponent::Authority { .. }) => {
                    vec!["example.com".to_string()]
                }
                _ => vec![],
            }
        }
    }

    #[test]
    fn test_parsing_as_http_signature() {
        let test = StandardTestVector {};
        let verifier = MessageVerifier::parse(&test, |(_, _)| true).unwrap();
        let expected_signature_params = "(\"@authority\");created=1735689600;keyid=\"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U\";alg=\"ed25519\";expires=1735693200;nonce=\"gubxywVx7hzbYKatLgzuKDllDAIXAkz41PydU7aOY7vT+Mb3GJNxW0qD4zJ+IOQ1NVtg+BNbTCRUMt1Ojr5BgA==\";tag=\"web-bot-auth\"";
        let expected_base = format!(
            "\"@authority\": example.com\n\"@signature-params\": {expected_signature_params}"
        );
        let (base, signature_params) = verifier.parsed.base.into_ascii().unwrap();
        assert_eq!(base, expected_base.as_str());
        assert_eq!(signature_params, expected_signature_params);
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_verifying_as_http_signature() {
        let test = StandardTestVector {};
        let public_key: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = [
            0x26, 0xb4, 0x0b, 0x8f, 0x93, 0xff, 0xf3, 0xd8, 0x97, 0x11, 0x2f, 0x7e, 0xbc, 0x58,
            0x2b, 0x23, 0x2d, 0xbd, 0x72, 0x51, 0x7d, 0x08, 0x2f, 0xe8, 0x3c, 0xfb, 0x30, 0xdd,
            0xce, 0x43, 0xd1, 0xbb,
        ];
        let mut keyring = KeyRing::default();
        keyring.import_raw(
            "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U".to_string(),
            Algorithm::Ed25519,
            public_key.to_vec(),
        );
        let verifier = MessageVerifier::parse(&test, |(_, _)| true).unwrap();
        let timing = verifier.verify(&keyring, None).unwrap();
        assert!(timing.generation.as_nanos() > 0);
        assert!(timing.verification.as_nanos() > 0);
    }

    #[cfg(feature = "rust_crypto")]
    const TEST_KEY_ID: &str = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";
    #[cfg(feature = "rust_crypto")]
    const TEST_PUBLIC_KEY: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = [
        0x26, 0xb4, 0x0b, 0x8f, 0x93, 0xff, 0xf3, 0xd8, 0x97, 0x11, 0x2f, 0x7e, 0xbc, 0x58, 0x2b,
        0x23, 0x2d, 0xbd, 0x72, 0x51, 0x7d, 0x08, 0x2f, 0xe8, 0x3c, 0xfb, 0x30, 0xdd, 0xce, 0x43,
        0xd1, 0xbb,
    ];

    #[cfg(feature = "rust_crypto")]
    fn keyring_with_test_key() -> KeyRing {
        let mut keyring = KeyRing::default();
        keyring.import_raw(
            TEST_KEY_ID.to_string(),
            Algorithm::Ed25519,
            TEST_PUBLIC_KEY.to_vec(),
        );
        keyring
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_verifying_with_prepared_key() {
        let keyring = keyring_with_test_key();
        // Verify repeatedly against the same keyring: the prepared key must be
        // reusable across requests without being cloned or reconstructed.
        for _ in 0..2 {
            let verifier = MessageVerifier::parse(&StandardTestVector {}, |(_, _)| true).unwrap();
            assert!(verifier.verify(&keyring, None).is_ok());
        }
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_importing_invalid_ed25519_key_material_defers_error() {
        let mut keyring = KeyRing::default();
        // `import_raw` historically accepts raw bytes that cannot become a
        // valid `VerifyingKey`; the error surfaces at verification time.
        assert!(keyring.import_raw(TEST_KEY_ID.to_string(), Algorithm::Ed25519, vec![0x42; 7],));
        // The raw bytes remain retrievable through the public `get` API.
        assert_eq!(
            keyring.get(&TEST_KEY_ID.to_string()),
            Some(&(Algorithm::Ed25519, vec![0x42; 7]))
        );
        let verifier = MessageVerifier::parse(&StandardTestVector {}, |(_, _)| true).unwrap();
        let err = verifier.verify(&keyring, None).unwrap_err();
        assert!(matches!(err, ImplementationError::InvalidKeyLength));
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_verifying_invalid_signature_fails() {
        struct TamperedSignature {}
        impl SignedMessage for TamperedSignature {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                let mut values = (StandardTestVector {}).lookup_component(name);
                if let CoveredComponent::HTTP(HTTPField { name, .. }) = name
                    && name == "signature"
                {
                    // A well-formed but wrong signature for the test vector.
                    values = vec!["sig1=:uz2SAv+VIemw+Oo890bhYh6Xf5qZdLUgv6/PbiQfCFXcX/vt1A8Pf7OcgL2yUDUYXFtffNpkEr5W6dldqFrkDA==:".to_owned()];
                }
                values
            }
        }
        let keyring = keyring_with_test_key();
        let verifier = MessageVerifier::parse(&TamperedSignature {}, |(_, _)| true).unwrap();
        let err = verifier.verify(&keyring, None).unwrap_err();
        assert!(matches!(err, ImplementationError::FailedToVerify(_)));
    }

    #[test]
    fn test_parsing_rejects_duplicate_components() {
        struct Duplicated;
        impl SignedMessage for Duplicated {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                (StandardTestVector {})
                    .lookup_component(name)
                    .into_iter()
                    .map(|value| {
                        value.replace(r#"("@authority")"#, r#"("@authority" "@authority")"#)
                    })
                    .collect()
            }
        }
        let err = MessageVerifier::parse(&Duplicated, |(_, _)| true).unwrap_err();
        assert!(matches!(err, ImplementationError::ParsingError(_)));
    }

    #[test]
    fn test_parsing_rejects_duplicate_labels() {
        // RFC 9421 Sections 4.1 and 4.2.
        struct Duplicated {
            field: &'static str,
            same_value: bool,
        }
        impl SignedMessage for Duplicated {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                let values = (StandardTestVector {}).lookup_component(name);
                match name {
                    CoveredComponent::HTTP(HTTPField { name, .. }) if name == self.field => {
                        let value = &values[0];
                        if self.same_value {
                            vec![format!("{value}, {value}")]
                        } else {
                            vec![value.clone(), value.clone()]
                        }
                    }
                    _ => values,
                }
            }
        }
        for field in ["signature-input", "signature"] {
            for same_value in [true, false] {
                let message = Duplicated { field, same_value };
                let err = MessageVerifier::parse(&message, |(_, _)| true).unwrap_err();
                assert!(matches!(err, ImplementationError::ParsingError(_)));
            }
        }
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_verifying_checks_alg_against_key() {
        // RFC 9421 Section 3.2, step 6.
        struct WithAlg(&'static str);
        impl SignedMessage for WithAlg {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                (StandardTestVector {})
                    .lookup_component(name)
                    .into_iter()
                    .map(|value| value.replace(r#";alg="ed25519""#, self.0))
                    .collect()
            }
        }
        let keyring = keyring_with_test_key();
        for alg in [r#";alg="rsa-pss-sha512""#, r#";alg="foo""#] {
            let verifier = MessageVerifier::parse(&WithAlg(alg), |(_, _)| true).unwrap();
            let err = verifier.verify(&keyring, None).unwrap_err();
            assert!(matches!(err, ImplementationError::AlgorithmMismatch));
        }
        // Without `alg`, the key decides; the altered base then fails verification.
        let verifier = MessageVerifier::parse(&WithAlg(""), |(_, _)| true).unwrap();
        let err = verifier.verify(&keyring, None).unwrap_err();
        assert!(matches!(err, ImplementationError::FailedToVerify(_)));
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_verifying_unsupported_algorithm() {
        let mut keyring = KeyRing::default();
        assert!(keyring.import_raw(
            TEST_KEY_ID.to_string(),
            Algorithm::HmacSha256,
            TEST_PUBLIC_KEY.to_vec(),
        ));
        let verifier = MessageVerifier::parse(&StandardTestVector {}, |(_, _)| true).unwrap();
        let err = verifier.verify(&keyring, None).unwrap_err();
        assert!(matches!(
            err,
            ImplementationError::UnsupportedAlgorithm(Algorithm::HmacSha256)
        ));
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_duplicate_import_keeps_original_key() {
        let mut keyring = keyring_with_test_key();
        // Duplicate imports are rejected and leave the original entry intact.
        assert!(!keyring.import_raw(TEST_KEY_ID.to_string(), Algorithm::Ed25519, vec![0x42; 7],));
        let verifier = MessageVerifier::parse(&StandardTestVector {}, |(_, _)| true).unwrap();
        assert!(verifier.verify(&keyring, None).is_ok());
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_verifying_key_from_from_iterator() {
        let keyring = KeyRing::from_iter([(
            TEST_KEY_ID.to_string(),
            (Algorithm::Ed25519, TEST_PUBLIC_KEY.to_vec()),
        )]);
        let verifier = MessageVerifier::parse(&StandardTestVector {}, |(_, _)| true).unwrap();
        assert!(verifier.verify(&keyring, None).is_ok());
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_verifying_renamed_key() {
        let mut keyring = keyring_with_test_key();
        assert!(
            keyring
                .try_rename_key(TEST_KEY_ID.to_string(), "renamed".to_string())
                .is_ok()
        );
        // The old identifier no longer resolves.
        let verifier = MessageVerifier::parse(&StandardTestVector {}, |(_, _)| true).unwrap();
        let err = verifier.verify(&keyring, None).unwrap_err();
        assert!(matches!(err, ImplementationError::NoSuchKey));
        // The renamed key verifies with its prepared state intact.
        let verifier = MessageVerifier::parse(&StandardTestVector {}, |(_, _)| true).unwrap();
        assert!(
            verifier
                .verify(&keyring, Some("renamed".to_string()))
                .is_ok()
        );
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_signing() {
        struct SigningTest {}
        impl UnsignedMessage for SigningTest {
            fn fetch_components_to_cover(&self) -> IndexMap<CoveredComponent, String> {
                IndexMap::from_iter([
                    (
                        CoveredComponent::Derived(DerivedComponent::Method { req: false }),
                        "POST".to_string(),
                    ),
                    (
                        CoveredComponent::Derived(DerivedComponent::Authority { req: false }),
                        "example.com".to_string(),
                    ),
                    (
                        CoveredComponent::HTTP(HTTPField {
                            name: "content-length".to_string(),
                            parameters: HTTPFieldParametersSet(vec![]),
                        }),
                        "18".to_string(),
                    ),
                ])
            }

            fn register_header_contents(
                &mut self,
                _signature_input: String,
                _signature_header: String,
            ) {
            }
        }

        let signer = MessageSigner {
            keyid: "test".into(),
            nonce: "another-test".into(),
            tag: "web-bot-auth".into(),
        };

        let private_key: [u8; ed25519_dalek::SECRET_KEY_LENGTH] = [
            0x9f, 0x83, 0x62, 0xf8, 0x7a, 0x48, 0x4a, 0x95, 0x4e, 0x6e, 0x74, 0x0c, 0x5b, 0x4c,
            0x0e, 0x84, 0x22, 0x91, 0x39, 0xa2, 0x0a, 0xa8, 0xab, 0x56, 0xff, 0x66, 0x58, 0x6f,
            0x6a, 0x7d, 0x29, 0xc5,
        ];

        let mut test = SigningTest {};

        assert!(
            signer
                .generate_signature_headers_content(
                    &mut test,
                    Duration::from_secs(10),
                    Algorithm::Ed25519,
                    &private_key
                )
                .is_ok()
        );
    }

    #[test]
    fn test_algorithm_display_round_trips_through_alg_parameter() {
        for algorithm in [
            Algorithm::Ed25519,
            Algorithm::MlDsa44,
            Algorithm::RsaPssSha512,
            Algorithm::RsaV1_5Sha256,
            Algorithm::HmacSha256,
            Algorithm::EcdsaP256Sha256,
            Algorithm::EcdsaP384Sha384,
        ] {
            let parameters: SignatureParams = IndexMap::from_iter([(
                sfv::Key::from_string("alg".into()).unwrap(),
                sfv::BareItem::String(sfv::String::from_string(algorithm.to_string()).unwrap()),
            )])
            .into();
            assert_eq!(parameters.details.algorithm, Some(algorithm));
        }
    }

    #[test]
    fn test_signing_with_custom_signer_writes_its_alg() {
        // `GenerateSignature` is the extension point for signers this crate does not
        // implement itself, so the `alg` it writes must name the algorithm passed in.
        struct FixedSignature;
        impl GenerateSignature for FixedSignature {
            fn generate_signature(
                &self,
                _algorithm: Algorithm,
                _msg: &[u8],
            ) -> Result<Vec<u8>, ImplementationError> {
                Ok(vec![0; 256])
            }
        }

        struct CapturedInput(String);
        impl UnsignedMessage for CapturedInput {
            fn fetch_components_to_cover(&self) -> IndexMap<CoveredComponent, String> {
                IndexMap::from_iter([(
                    CoveredComponent::Derived(DerivedComponent::Authority { req: false }),
                    "example.com".to_string(),
                )])
            }

            fn register_header_contents(
                &mut self,
                signature_input: String,
                _signature_header: String,
            ) {
                self.0 = signature_input;
            }
        }

        let signer = MessageSigner {
            keyid: "test".into(),
            nonce: "another-test".into(),
            tag: "web-bot-auth".into(),
        };
        let mut message = CapturedInput(String::new());
        signer
            .generate_signature_headers_content(
                &mut message,
                Duration::from_secs(10),
                Algorithm::RsaV1_5Sha256,
                &FixedSignature,
            )
            .unwrap();
        assert!(message.0.contains(r#";alg="rsa-v1_5-sha256";"#));
    }

    #[test]
    fn signature_base_generates_the_expected_representation() {
        let sigbase = SignatureBase {
            components: IndexMap::from_iter([
                (
                    CoveredComponent::Derived(DerivedComponent::Method { req: false }),
                    "POST".to_string(),
                ),
                (
                    CoveredComponent::Derived(DerivedComponent::Authority { req: false }),
                    "example.com".to_string(),
                ),
                (
                    CoveredComponent::HTTP(HTTPField {
                        name: "content-length".to_string(),
                        parameters: HTTPFieldParametersSet(vec![]),
                    }),
                    "18".to_string(),
                ),
            ]),
            parameters: IndexMap::from_iter([
                (
                    sfv::Key::from_string("keyid".into()).unwrap(),
                    sfv::BareItem::String(sfv::String::from_string("test".to_string()).unwrap()),
                ),
                (
                    sfv::Key::from_string("created".into()).unwrap(),
                    sfv::BareItem::Integer(sfv::Integer::constant(1_618_884_473_i64)),
                ),
            ])
            .into(),
        };

        let expected_base = "\"@method\": POST\n\"@authority\": example.com\n\"content-length\": 18\n\"@signature-params\": (\"@method\" \"@authority\" \"content-length\");keyid=\"test\";created=1618884473";
        let (base, _) = sigbase.into_ascii().unwrap();
        assert_eq!(base, expected_base);
    }

    #[test]
    fn signature_base_preserves_percent_encoded_components() {
        let sigbase = SignatureBase {
            components: IndexMap::from_iter([
                (
                    CoveredComponent::Derived(DerivedComponent::Path { req: false }),
                    "/%7Esmith".to_string(),
                ),
                (
                    CoveredComponent::Derived(DerivedComponent::Query { req: false }),
                    "?baz=bat%7Eman".to_string(),
                ),
            ]),
            parameters: IndexMap::new().into(),
        };

        // RFC 9421 sections 2.2.6 and 2.2.7 use values before percent-decoding.
        let (base, _) = sigbase.into_ascii().unwrap();
        assert_eq!(
            base,
            "\"@path\": /%7Esmith\n\"@query\": ?baz=bat%7Eman\n\"@signature-params\": (\"@path\" \"@query\")"
        );
    }

    #[test]
    fn parse_signature_dictionary_fails_closed_on_malformed_or_duplicate_lines() {
        struct MultiLineMessage(Vec<&'static str>);
        impl SignedMessage for MultiLineMessage {
            fn lookup_component(&self, component: &CoveredComponent) -> Vec<String> {
                match component {
                    CoveredComponent::HTTP(HTTPField { name, .. }) if name == "signature-input" => {
                        self.0.iter().map(|s| (*s).to_string()).collect()
                    }
                    _ => vec![],
                }
            }
        }

        let valid_a = r#"sig1=("@authority");created=1735689600"#;
        let valid_b = r#"sig2=("@authority");created=1735689600"#;

        let merged = parse_signature_dictionary(
            &MultiLineMessage(vec![valid_a, valid_b]),
            "Signature-Input",
        )
        .unwrap();
        assert_eq!(merged.len(), 2);

        assert!(
            parse_signature_dictionary(
                &MultiLineMessage(vec![valid_a, "!!!invalid!!!"]),
                "Signature-Input"
            )
            .is_err()
        );
        assert!(
            parse_signature_dictionary(
                &MultiLineMessage(vec![valid_a, valid_a]),
                "Signature-Input"
            )
            .is_err()
        );
    }

    #[test]
    fn single_valued_http_field_normalizes_whitespace_and_obs_fold() {
        struct FoldedHeader;
        impl SignedMessage for FoldedHeader {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                match name {
                    CoveredComponent::HTTP(HTTPField { name, .. }) => match name.as_str() {
                        "signature" => vec!["sig1=:AAAA:".into()],
                        "signature-input" => vec![r#"sig1=("x-test");created=1"#.into()],
                        "x-test" => vec!["  foo \r\n\t bar  ".into()],
                        _ => vec![],
                    },
                    _ => vec![],
                }
            }
        }
        let verifier = MessageVerifier::parse(&FoldedHeader, |(_, _)| true).unwrap();
        let (base, _) = verifier.parsed.base.into_ascii().unwrap();
        assert!(base.starts_with("\"x-test\": foo bar\n"), "{base}");
    }

    #[test]
    fn signature_base_rejects_ascii_control_chars_and_allows_tab() {
        let make_base = |val: &str| SignatureBase {
            components: IndexMap::from_iter([(
                CoveredComponent::HTTP(HTTPField {
                    name: "x-test".into(),
                    parameters: HTTPFieldParametersSet(vec![]),
                }),
                val.to_string(),
            )]),
            parameters: IndexMap::new().into(),
        };
        assert!(make_base("a\tb").into_ascii().is_ok());
        for bad in ["a\nb", "a\rb", "a\0b", "a\x7fb"] {
            assert!(
                matches!(
                    make_base(bad).into_ascii(),
                    Err(ImplementationError::NonAsciiContentFound)
                ),
                "expected rejection for {bad:?}"
            );
        }
    }
}
