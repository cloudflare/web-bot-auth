#![deny(missing_docs)]
// Copyright (c) 2025 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! # web-bot-auth library
//!
//! `web-bot-auth` is a library provides a Rust implementation of HTTP Message Signatures as defined in
//! [RFC 9421](https://datatracker.ietf.org/doc/html/rfc9421), with additional support
//! for verifying a web bot auth signed message.
//!
//! ## Features
//!
//! - **Message Signing**: Generate HTTP message signatures using Ed25519 or ML-DSA-44 cryptography
//! - **Message Verification**: Verify signed HTTP messages against public keys
//! - **Web Bot Auth**: Specialized verification for automated agents with additional security requirements
/// HTTP message components that can be present in a given signed / unsigned message, and all the logic
/// to parse it from an incoming message.
pub mod components;

/// Pluggable cryptographic backend trait and default pure-Rust implementation.
pub mod crypto;

/// Implementation of a JSON Web Key manager suitable for use with `web-bot-auth`. Can be used for arbitrary
/// HTTP message signatures as well.
pub mod keyring;

/// Implementation of HTTP Message Signatures
pub mod message_signatures;

/// Parsers for Signature-Agent, registry, and Signature Agent Card data.
pub mod registry;

use components::{CoveredComponent, HTTPField, HTTPFieldParameters};
use crypto::{CryptoBackend, CryptoError};
use keyring::{Algorithm, KeyRing};
use message_signatures::{
    MessageVerifier, ParsedLabel, SecurityAdvisory, SignatureTiming, SignedMessage,
    parse_signature_dictionaries,
};
use registry::{SignatureAgentDiscoveryType, parse_signature_agent_headers};

/// Default algorithm precedence for [`WebBotAuthVerifier::parse`].
pub const DEFAULT_ALGORITHMS: &[Algorithm] = &[Algorithm::MlDsa44, Algorithm::Ed25519];

/// Errors that may be thrown by this module.
#[derive(Debug)]
pub enum ImplementationError {
    /// Errors that arise from invalid conversions from
    /// parsed structs back into structured field values,
    /// nominally "impossible" because the structs are already
    /// in a valid state.
    ImpossibleSfvError(sfv::Error),
    /// Errors that arise from conversions of structured field
    /// values into parsed structs, with an explanation of what
    /// wrong.
    ParsingError(String),
    /// Errors raised when trying to get the value of a covered
    /// component fails from a `SignedMessage` or `UnsignedMessage`,
    /// likely because the message did not contain the value.
    LookupError(CoveredComponent),
    /// Errors raised when an incoming message references an algorithm
    /// that isn't currently supported by this implementation. The subset
    /// of [registered IANA signature algorithms](https://www.iana.org/assignments/http-message-signature/http-message-signature.xhtml)
    /// implemented here is provided by `Algorithms` struct.
    UnsupportedAlgorithm(Algorithm),
    /// The `alg` signature parameter is unknown or does not match the algorithm
    /// of the resolved key (RFC 9421 Section 3.2, step 6).
    AlgorithmMismatch,
    /// An attempt to resolve key identifier to a valid public key failed.
    /// This prevents message verification.
    NoSuchKey,
    /// The resolved key ID did not have the sufficient length to be parsed as
    /// a valid key for the algorithm chosen.
    InvalidKeyLength,
    /// The signature provided in `Signature` header was not long enough to be
    /// a valid signature for the algorithm chosen.
    InvalidSignatureLength,
    /// Verification of a parsed signature against a resolved key failed, indicating
    /// the signature was invalid.
    FailedToVerify(CryptoError),
    /// A valid signature base must contain only ASCII characters; this error is thrown
    /// if that's not the case. This may be thrown if some of the headers included in
    /// covered components contained non-ASCII characters, for example. This will be thrown
    /// during both signing and verification, as both steps require constructing the signature
    /// base.
    NonAsciiContentFound,
    /// Signature bases are terminated with a line beginning with `@signature-params`. This error
    /// is thrown if the value of that line could not be converted into a structured field value.
    /// This is considered "impossible" as invalid values should not be present in the structure
    /// containing those values.
    SignatureParamsSerialization,
    /// A wrapper around `WebBotAuthError`
    WebBotAuth(WebBotAuthError),
}

impl core::fmt::Display for ImplementationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImplementationError::ImpossibleSfvError(e) => {
                write!(f, "impossible structured field value error: {e}")
            }
            ImplementationError::ParsingError(s) => write!(f, "parsing error: {s}"),
            ImplementationError::LookupError(component) => {
                write!(f, "lookup error: component not found: {component:?}")
            }
            ImplementationError::UnsupportedAlgorithm(alg) => {
                write!(f, "unsupported algorithm: {alg:?}")
            }
            ImplementationError::AlgorithmMismatch => write!(f, "algorithm mismatch"),
            ImplementationError::NoSuchKey => write!(f, "no such key"),
            ImplementationError::InvalidKeyLength => write!(f, "invalid key length"),
            ImplementationError::InvalidSignatureLength => write!(f, "invalid signature length"),
            ImplementationError::FailedToVerify(e) => {
                write!(f, "signature verification failed: {e}")
            }
            ImplementationError::NonAsciiContentFound => {
                write!(f, "non-ASCII content found in signature base")
            }
            ImplementationError::SignatureParamsSerialization => {
                write!(f, "failed to serialize signature params")
            }
            ImplementationError::WebBotAuth(e) => write!(f, "web bot auth error: {e}"),
        }
    }
}

impl core::error::Error for ImplementationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ImplementationError::ImpossibleSfvError(e) => Some(e),
            ImplementationError::FailedToVerify(e) => Some(e),
            ImplementationError::WebBotAuth(e) => Some(e),
            _ => None,
        }
    }
}

/// Errors thrown when verifying a Web Bot Auth-signed message specifically.
#[derive(Debug)]
pub enum WebBotAuthError {
    /// Thrown when the signature is detected to be expired, using the `expires`
    /// and `created` parameters.
    SignatureIsExpired,
    /// Thrown when `created` is still in the future.
    SignatureCreatedInFuture,
}

impl core::fmt::Display for WebBotAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WebBotAuthError::SignatureIsExpired => write!(f, "signature is expired"),
            WebBotAuthError::SignatureCreatedInFuture => write!(f, "created in the future"),
        }
    }
}

impl core::error::Error for WebBotAuthError {}

/// A verifier for Web Bot Auth messages specifically.
#[derive(Clone, Debug)]
pub struct WebBotAuthVerifier {
    message_verifier: MessageVerifier,
    /// List of valid `Signature-Agent` headers to try, if present.
    parsed_directories: Vec<SignatureAgentLink>,
    allowed_algorithms: Option<Vec<Algorithm>>,
}

/// The outcome of [`WebBotAuthVerifier::verify_ignore_expiry`]: cryptographic
/// verification has completed, and advisory conditions that the strict
/// [`WebBotAuthVerifier::verify`] would have enforced are reported instead.
#[derive(Clone, Debug)]
pub struct AdvisoryVerification {
    /// Micro-measurements of the verification process.
    pub timing: SignatureTiming,
    /// Advisory observed before verification, e.g. whether the signature
    /// window had already expired.
    pub advisory: SecurityAdvisory,
}

/// The different types of URLs a `Signature-Agent` can have.
#[derive(Eq, PartialEq, Debug, Clone)]
pub enum SignatureAgentLink {
    /// An origin-only URL: try the well-known path, then this URL on HTTP 404/410.
    Directory(String),
    /// A direct JWK Set URI. The well-known path requires directory validation.
    JwksUri(String),
    /// A Client ID Metadata Document URI.
    Cimd(String),
    /// Legacy sf-string syntax for a directory origin.
    LegacyDirectory(String),
}

fn check_nested_coverage(
    inputs: &sfv::Dictionary,
    outer: &sfv::InnerList,
) -> Result<(), ImplementationError> {
    for component in &outer.items {
        if !component
            .bare_item
            .as_string()
            .is_some_and(|name| name.as_str().eq_ignore_ascii_case("signature"))
        {
            continue;
        }
        let CoveredComponent::HTTP(HTTPField { parameters, .. }) = component.clone().try_into()?
        else {
            continue;
        };
        let [HTTPFieldParameters::Key(key)] = parameters.0.as_slice() else {
            continue;
        };
        let input_component = sfv::Item::try_from(HTTPField {
            name: "signature-input".into(),
            parameters: parameters.clone(),
        })?;
        let Some(sfv::ListEntry::InnerList(inner)) = inputs.get(key.as_str()) else {
            return Err(ImplementationError::ParsingError(format!(
                "Missing `Signature-Input` inner list for {key}"
            )));
        };
        if !outer.items.contains(&input_component) {
            return Err(ImplementationError::ParsingError(format!(
                "Signature must cover `Signature-Input` member {key}"
            )));
        }
        if !inner.items.iter().all(|item| outer.items.contains(item)) {
            return Err(ImplementationError::ParsingError(format!(
                "Signature must cover every component of `Signature-Input` member {key}"
            )));
        }
    }
    Ok(())
}

fn is_wba_tagged(innerlist: &sfv::InnerList) -> bool {
    innerlist
        .params
        .get("tag")
        .and_then(|tag| tag.as_string())
        .is_some_and(|tag| tag.as_str() == "web-bot-auth")
}

fn validate_wba_innerlist(
    inputs: &sfv::Dictionary,
    innerlist: &sfv::InnerList,
    has_signature_agents: bool,
) -> Result<(), ImplementationError> {
    if !innerlist.params.contains_key("keyid")
        || !innerlist.params.contains_key("expires")
        || !innerlist.params.contains_key("created")
    {
        return Err(ImplementationError::ParsingError(
            "Web Bot Auth signature requires keyid, tag, created, and expires parameters".into(),
        ));
    }
    let covers_target = innerlist
        .items
        .iter()
        .any(|item| *item == sfv::Item::new(sfv::StringRef::constant("@authority")))
        || innerlist
            .items
            .iter()
            .any(|item| *item == sfv::Item::new(sfv::StringRef::constant("@target-uri")));
    if !covers_target {
        return Err(ImplementationError::ParsingError(
            "Web Bot Auth signature must cover @authority or @target-uri".into(),
        ));
    }
    if has_signature_agents {
        let covers_agent = innerlist.items.iter().any(|item| {
            item.bare_item
                .as_string()
                .is_some_and(|i| i == sfv::StringRef::constant("signature-agent"))
                && item
                    .params
                    .iter()
                    .all(|(key, value)| key.as_str() == "key" && value.as_string().is_some())
        });
        if !covers_agent {
            return Err(ImplementationError::ParsingError(
                "Web Bot Auth signature must cover `Signature-Agent`".into(),
            ));
        }
    }
    check_nested_coverage(inputs, innerlist)
}

fn resolve_signature_agents(
    signature_agents: &[String],
    message_verifier: &MessageVerifier,
) -> Result<Vec<SignatureAgentLink>, ImplementationError> {
    let parse_link =
        |link_str: &str, discovery_type: &Option<SignatureAgentDiscoveryType>, legacy| {
            if *discovery_type == Some(SignatureAgentDiscoveryType::Cimd) {
                return Some(SignatureAgentLink::Cimd(link_str.into()));
            }
            let url = url::Url::parse(link_str).ok()?;
            Some(if url.path() != "/" {
                SignatureAgentLink::JwksUri(link_str.into())
            } else if legacy {
                SignatureAgentLink::LegacyDirectory(link_str.into())
            } else {
                SignatureAgentLink::Directory(link_str.into())
            })
        };

    let header = parse_signature_agent_headers(signature_agents).map_err(|error| {
        ImplementationError::ParsingError(format!("Failed to parse `Signature-Agent`: {error}"))
    })?;
    let legacy = matches!(header, registry::SignatureAgentHeader::Legacy { .. });
    let mut bare_agent = false;
    let mut keys = Vec::new();
    for component in message_verifier.parsed.base.components.keys() {
        if let CoveredComponent::HTTP(HTTPField { name, parameters }) = component
            && name == "signature-agent"
        {
            match parameters.0.as_slice() {
                [] => bare_agent = true,
                [HTTPFieldParameters::Key(key)] => keys.push(key),
                _ => {}
            }
        }
    }
    let signature_agent_key = match keys.as_slice() {
        _ if legacy && bare_agent => None,
        [] => None,
        // A proxy may have relabeled the signature, not the signed member.
        [key] => Some(*key),
        _ => Some(
            keys.into_iter()
                .find(|key| key.as_str() == message_verifier.parsed.label.as_str())
                .ok_or_else(|| {
                    ImplementationError::ParsingError(
                        "Signature must cover its own `Signature-Agent` member".into(),
                    )
                })?,
        ),
    };
    let mut parsed_directories = Vec::new();
    for entry in header {
        if signature_agent_key.is_none_or(|key| entry.label == *key)
            && let Some(link) = parse_link(&entry.uri, &entry.discovery_type, legacy)
        {
            parsed_directories.push(link);
        }
    }
    if !signature_agents.is_empty() && parsed_directories.is_empty() {
        return Err(ImplementationError::ParsingError(
            "Signed `Signature-Agent` resolved to no supported discovery URIs".into(),
        ));
    }
    Ok(parsed_directories)
}

impl WebBotAuthVerifier {
    /// Parse a message using [`DEFAULT_ALGORITHMS`] precedence.
    pub fn parse(message: &impl SignedMessage) -> Result<Self, ImplementationError> {
        Self::parse_with_algorithms(message, DEFAULT_ALGORITHMS)
    }

    /// Parse the highest-precedence `tag="web-bot-auth"` signature matching `algorithms`.
    ///
    /// Fails closed if multiple `tag="web-bot-auth"` signatures omit `alg` or tie on precedence,
    /// or if the winning signature is malformed. Use [`Self::parse_all`] to inspect every signature.
    ///
    /// Selection happens before any key is known, so a verifier that holds only some of a
    /// signer's keys (for example Ed25519 but not ML-DSA-44) can be handed a signature it has
    /// no key for. Use [`Self::parse_with_keyring`] when the keyring is already populated.
    pub fn parse_with_algorithms(
        message: &impl SignedMessage,
        algorithms: &[Algorithm],
    ) -> Result<Self, ImplementationError> {
        Self::parse_selecting(message, algorithms, |_| true)
    }

    /// Parse the highest-precedence `tag="web-bot-auth"` signature matching `algorithms` whose
    /// `keyid` is in `keyring`.
    ///
    /// This is [`Self::parse_with_algorithms`] for a verifier that already holds its keys, for
    /// example a pinned keyring or a cached directory that predates the signer's ML-DSA-44 key.
    /// Signatures whose key is not in `keyring` are skipped in precedence order; the first one
    /// with a known key is selected and nothing after it is tried. If its verification fails,
    /// the request must be rejected. Fails closed, like [`Self::parse_with_algorithms`], when
    /// signatures omit `alg` or when the rank reached has more than one signature. Returns
    /// [`ImplementationError::NoSuchKey`] when no candidate's key is in `keyring`.
    pub fn parse_with_keyring<B: CryptoBackend>(
        message: &impl SignedMessage,
        keyring: &KeyRing<B>,
        algorithms: &[Algorithm],
    ) -> Result<Self, ImplementationError> {
        Self::parse_selecting(message, algorithms, |innerlist| {
            innerlist
                .params
                .get("keyid")
                .and_then(|keyid| keyid.as_string())
                .is_some_and(|keyid| keyring.get(&keyid.as_str().to_string()).is_some())
        })
    }

    fn parse_selecting(
        message: &impl SignedMessage,
        algorithms: &[Algorithm],
        key_known: impl Fn(&sfv::InnerList) -> bool,
    ) -> Result<Self, ImplementationError> {
        if algorithms.is_empty() {
            return Err(ImplementationError::ParsingError(
                "allowed algorithms list must not be empty".into(),
            ));
        }
        let signature_agents = message.lookup_component(&CoveredComponent::HTTP(HTTPField {
            name: "signature-agent".to_string(),
            parameters: components::HTTPFieldParametersSet(vec![]),
        }));
        let (signature_input, mut signature_header) = parse_signature_dictionaries(message)?;

        let mut wba_count = 0usize;
        let mut excluded_known: Option<Algorithm> = None;
        let mut candidates: Vec<(sfv::Key, sfv::InnerList, Option<usize>)> = Vec::new();

        for (label, listentry) in &signature_input {
            let sfv::ListEntry::InnerList(innerlist) = listentry else {
                continue;
            };
            if !is_wba_tagged(innerlist) {
                continue;
            }
            wba_count += 1;
            match innerlist.params.get("alg") {
                None => candidates.push((label.clone(), innerlist.clone(), None)),
                Some(bare) => {
                    let alg_str = bare.as_string().ok_or_else(|| {
                        ImplementationError::ParsingError("`alg` parameter must be a string".into())
                    })?;
                    let parsed_alg = alg_str.as_str().parse::<Algorithm>().ok();
                    if let Some(alg) = parsed_alg
                        && let Some(rank) = algorithms.iter().position(|allowed| *allowed == alg)
                    {
                        candidates.push((label.clone(), innerlist.clone(), Some(rank)));
                    } else if let Some(alg) = parsed_alg {
                        excluded_known = Some(alg);
                    }
                }
            }
        }

        if wba_count == 0 {
            return Err(ImplementationError::ParsingError(
                "No matching label and signature base found".into(),
            ));
        }
        if candidates.is_empty() {
            if wba_count == 1
                && let Some(alg) = excluded_known
            {
                return Err(ImplementationError::UnsupportedAlgorithm(alg));
            }
            return Err(ImplementationError::ParsingError(
                "No signature matches allowed algorithms".into(),
            ));
        }

        let (label, innerlist) = if candidates.len() == 1 {
            let (label, innerlist, _) = candidates.remove(0);
            if !key_known(&innerlist) {
                return Err(ImplementationError::NoSuchKey);
            }
            (label, innerlist)
        } else {
            if candidates.iter().any(|(_, _, rank)| rank.is_none()) {
                return Err(ImplementationError::ParsingError(
                    "Ambiguous signatures: multiple web-bot-auth signatures include an unspecified algorithm".into(),
                ));
            }
            // Walk ranks in precedence order. A rank with more than one signature is
            // ambiguous; a rank whose only signature has an unknown key is skipped.
            let mut ranks: Vec<usize> =
                candidates.iter().filter_map(|(_, _, rank)| *rank).collect();
            ranks.sort_unstable();
            ranks.dedup();
            let mut selected = None;
            for (position, rank) in ranks.into_iter().enumerate() {
                let mut at_rank: Vec<usize> = candidates
                    .iter()
                    .enumerate()
                    .filter_map(|(index, (_, _, r))| (*r == Some(rank)).then_some(index))
                    .collect();
                if at_rank.len() != 1 {
                    return Err(ImplementationError::ParsingError(if position == 0 {
                        "Ambiguous signatures: multiple web-bot-auth signatures share the highest-precedence algorithm".into()
                    } else {
                        "Ambiguous signatures: multiple web-bot-auth signatures share an algorithm"
                            .into()
                    }));
                }
                let index = at_rank.remove(0);
                if key_known(&candidates[index].1) {
                    selected = Some(index);
                    break;
                }
            }
            let Some(index) = selected else {
                return Err(ImplementationError::NoSuchKey);
            };
            let (label, innerlist, _) = candidates.swap_remove(index);
            (label, innerlist)
        };

        validate_wba_innerlist(&signature_input, &innerlist, !signature_agents.is_empty())?;
        let message_verifier =
            MessageVerifier::from_selected(message, label, innerlist, &mut signature_header)?;
        let parsed_directories = resolve_signature_agents(&signature_agents, &message_verifier)?;

        Ok(Self {
            message_verifier,
            parsed_directories,
            allowed_algorithms: Some(algorithms.to_vec()),
        })
    }

    /// Parse every `tag="web-bot-auth"` signature in `message` in wire order.
    ///
    /// Unlike [`Self::parse`] and [`Self::parse_with_algorithms`], returned verifiers do not
    /// enforce an algorithm allow-list or fail-closed precedence (shared HMAC is still rejected).
    /// Callers must enforce their own algorithm policy and must not fall back to a weaker
    /// signature after a preferred signature fails verification. To select by key knowledge,
    /// use [`Self::parse_with_keyring`] instead.
    pub fn parse_all(message: &impl SignedMessage) -> Result<Vec<Self>, ImplementationError> {
        let signature_agents = message.lookup_component(&CoveredComponent::HTTP(HTTPField {
            name: "signature-agent".to_string(),
            parameters: components::HTTPFieldParametersSet(vec![]),
        }));
        let (signature_input, mut signature_header) = parse_signature_dictionaries(message)?;
        let mut verifiers = Vec::new();

        for (label, listentry) in &signature_input {
            let sfv::ListEntry::InnerList(innerlist) = listentry else {
                continue;
            };
            if !is_wba_tagged(innerlist) {
                continue;
            }
            validate_wba_innerlist(&signature_input, innerlist, !signature_agents.is_empty())?;
            let message_verifier = MessageVerifier::from_selected(
                message,
                label.clone(),
                innerlist.clone(),
                &mut signature_header,
            )?;
            let parsed_directories =
                resolve_signature_agents(&signature_agents, &message_verifier)?;
            verifiers.push(Self {
                message_verifier,
                parsed_directories,
                allowed_algorithms: None,
            });
        }

        if verifiers.is_empty() {
            return Err(ImplementationError::ParsingError(
                "No matching label and signature base found".into(),
            ));
        }

        Ok(verifiers)
    }

    /// Obtain list of Signature-Agents parsed and ready. This method is ideal for populating
    /// a keyring ahead of time at your discretion.
    pub fn get_signature_agents(&self) -> &Vec<SignatureAgentLink> {
        &self.parsed_directories
    }

    /// Verify the message, consuming the verifier in the process.
    /// If `key_id` is not supplied, a key ID to fetch the public key
    /// from `keyring` will be sourced from the `keyid` parameter
    /// within the message.
    ///
    /// Sourced `keyid` parameters that use shared HMAC will not be verified
    /// per <https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html#section-6.4>
    ///
    /// This fails closed when `created` is in the future or `expires` is in the
    /// past (or unparsable), returning [`WebBotAuthError::SignatureCreatedInFuture`]
    /// or [`WebBotAuthError::SignatureIsExpired`] before cryptographic verification.
    /// That matches the TypeScript `web-bot-auth` verifier. Callers that must
    /// process expired-but-valid signatures can opt into [`Self::verify_ignore_expiry`].
    pub fn verify<B: CryptoBackend>(
        self,
        keyring: &KeyRing<B>,
        key_id: Option<String>,
    ) -> Result<SignatureTiming, ImplementationError> {
        let advisory = self
            .message_verifier
            .parsed
            .base
            .parameters
            .details
            .possibly_insecure(|_| false);
        // Web Bot Auth parse requires `created` and `expires`; treat missing
        // or unparsable timestamps as out of window.
        if advisory.is_created_in_future.unwrap_or(true) {
            return Err(ImplementationError::WebBotAuth(
                WebBotAuthError::SignatureCreatedInFuture,
            ));
        }
        if advisory.is_expired.unwrap_or(true) {
            return Err(ImplementationError::WebBotAuth(
                WebBotAuthError::SignatureIsExpired,
            ));
        }

        self.reject_shared_hmac(keyring, key_id.as_ref())?;
        self.check_allowed_algorithm(keyring, key_id.as_ref())?;

        self.message_verifier.verify(keyring, key_id)
    }

    /// Verify the message like [`Self::verify`], but without failing closed on
    /// the `expires` window: full cryptographic verification always runs, and
    /// the pre-verification [`SecurityAdvisory`] is returned alongside the
    /// timing so the caller can decide how to treat an expired signature.
    ///
    /// RFC 9421 leaves enforcement of application requirements such as expiry
    /// to the application; this opt-in serves verifiers that need to parse and
    /// judge such signatures themselves rather than reject them up front.
    pub fn verify_ignore_expiry<B: CryptoBackend>(
        self,
        keyring: &KeyRing<B>,
        key_id: Option<String>,
    ) -> Result<AdvisoryVerification, ImplementationError> {
        self.reject_shared_hmac(keyring, key_id.as_ref())?;
        self.check_allowed_algorithm(keyring, key_id.as_ref())?;
        let advisory = self
            .message_verifier
            .parsed
            .base
            .parameters
            .details
            .possibly_insecure(|_| false);
        let timing = self.message_verifier.verify(keyring, key_id)?;
        Ok(AdvisoryVerification { timing, advisory })
    }

    fn resolved_key_algorithm<B: CryptoBackend>(
        &self,
        keyring: &KeyRing<B>,
        key_id: Option<&String>,
    ) -> Option<Algorithm> {
        key_id
            .or(self
                .message_verifier
                .parsed
                .base
                .parameters
                .details
                .keyid
                .as_ref())
            .and_then(|id| keyring.get(id))
            .map(|(alg, _)| *alg)
    }

    fn check_allowed_algorithm<B: CryptoBackend>(
        &self,
        keyring: &KeyRing<B>,
        key_id: Option<&String>,
    ) -> Result<(), ImplementationError> {
        let Some(allowed) = &self.allowed_algorithms else {
            return Ok(());
        };
        if let Some(alg) = self.resolved_key_algorithm(keyring, key_id)
            && !allowed.contains(&alg)
        {
            return Err(ImplementationError::UnsupportedAlgorithm(alg));
        }
        Ok(())
    }

    /// Refuse to verify a message if it specifies a shared HMAC auth method. This is unique to
    /// Web Bot Auth and is not enforced for generic HTTP message signatures. While shared HMAC is
    /// not supported in underlying keyrings today, this enforces the contract at the Web Bot Auth
    /// level rather than render the generic HTTP message signatures library non-compliant.
    fn reject_shared_hmac<B: CryptoBackend>(
        &self,
        keyring: &KeyRing<B>,
        key_id: Option<&String>,
    ) -> Result<(), ImplementationError> {
        let parameters = &self.message_verifier.parsed.base.parameters;
        if (parameters.raw.get("alg").is_some()
            && parameters.details.algorithm == Some(Algorithm::HmacSha256))
            || self.resolved_key_algorithm(keyring, key_id) == Some(Algorithm::HmacSha256)
        {
            return Err(ImplementationError::UnsupportedAlgorithm(
                Algorithm::HmacSha256,
            ));
        }
        Ok(())
    }

    /// Retrieve the contents of the chosen signature and signature input label for
    /// verification.
    pub fn get_parsed_label(&self) -> &ParsedLabel {
        &self.message_verifier.parsed
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "rust_crypto")]
    use std::time::Duration;

    #[cfg(feature = "rust_crypto")]
    use indexmap::IndexMap;

    use super::*;
    use components::DerivedComponent;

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

    struct SignatureAgentTestVector<'a> {
        components: &'a str,
        headers: Vec<&'a str>,
    }

    impl SignedMessage for SignatureAgentTestVector<'_> {
        fn lookup_component(&self, component: &CoveredComponent) -> Vec<String> {
            if let CoveredComponent::HTTP(HTTPField { name, .. }) = component {
                match name.as_str() {
                    "signature-input" => {
                        return vec![format!(
                            r#"sig1=("@authority" {});created=1735689600;expires=1735693200;keyid="test";tag="web-bot-auth""#,
                            self.components
                        )];
                    }
                    "signature-agent" => {
                        return self.headers.iter().map(|s| s.to_string()).collect();
                    }
                    _ => {}
                }
            }
            StandardTestVector {}.lookup_component(component)
        }
    }

    #[test]
    fn checks_nested_coverage_and_selects_the_outer_signature_agent() {
        struct Message<'a>(&'a str);
        impl SignedMessage for Message<'_> {
            fn lookup_component(&self, component: &CoveredComponent) -> Vec<String> {
                let value = match component {
                    CoveredComponent::Derived(DerivedComponent::Authority { .. }) => "example.com",
                    CoveredComponent::Derived(DerivedComponent::Path { .. }) => "/resource",
                    CoveredComponent::HTTP(HTTPField { name, parameters }) => {
                        const INNER: &str =
                            r#"("@authority" "@path" "signature-agent";key="agent")"#;
                        match (name.as_str(), parameters.0.as_slice()) {
                            ("signature-input", []) => {
                                return vec![format!(
                                    r#"agent={INNER}, browser=("@authority" {});created=1735689600;expires=1735693200;keyid="test";tag="web-bot-auth""#,
                                    self.0
                                )];
                            }
                            ("signature", []) => "agent=:AQ==:, browser=:Ag==:",
                            ("signature-agent", []) => {
                                r#"agent="https://agent.example", browser="https://browser.example""#
                            }
                            ("signature-agent", [HTTPFieldParameters::Key(key)])
                                if key == "browser" =>
                            {
                                r#""https://browser.example""#
                            }
                            (name, [HTTPFieldParameters::Key(key)]) if key == "agent" => match name
                            {
                                "signature-input" => INNER,
                                "signature" => ":AQ==:",
                                "signature-agent" => r#""https://agent.example""#,
                                _ => return vec![],
                            },
                            _ => return vec![],
                        }
                    }
                    _ => return vec![],
                };
                vec![value.to_string()]
            }
        }

        let agent = r#""signature-agent";key="agent""#;
        let browser = r#""signature-agent";key="browser""#;
        let signature = r#""signature";key="agent""#;
        let input = r#""signature-input";key="agent""#;
        for components in [
            format!(r#"{agent} {browser} {signature} {input} "@path""#),
            format!(r#"{browser} {agent} {input} {signature} "@path""#),
        ] {
            let verifier = WebBotAuthVerifier::parse(&Message(&components)).unwrap();
            assert_eq!(
                verifier.get_signature_agents().as_slice(),
                [SignatureAgentLink::Directory(
                    "https://browser.example".into()
                )]
            );
        }
        for (components, expected) in [
            (
                format!(r#"{agent} {browser} {signature} "@path""#),
                "must cover `Signature-Input` member agent",
            ),
            (
                format!("{agent} {browser} {signature} {input}"),
                "must cover every component of `Signature-Input` member agent",
            ),
        ] {
            let err = WebBotAuthVerifier::parse(&Message(&components)).unwrap_err();
            assert!(err.to_string().contains(expected), "{err}");
        }
    }

    #[test]
    fn later_signature_agent_members_replace_earlier_values() {
        // A later member replaces the earlier URI even when its parameters make it unusable.
        for components in [r#""signature-agent";key="agent1""#, r#""signature-agent""#] {
            let message = SignatureAgentTestVector {
                components,
                headers: vec![
                    r#"agent1="https://unsigned.example""#,
                    r#"agent1="https://signed.example""#,
                ],
            };
            let verifier = WebBotAuthVerifier::parse(&message).unwrap();
            assert_eq!(
                verifier.get_signature_agents(),
                &vec![SignatureAgentLink::Directory(
                    "https://signed.example".into()
                )]
            );

            let ignored = SignatureAgentTestVector {
                headers: vec![
                    message.headers[0],
                    r#"agent1="https://signed.example";unknown"#,
                ],
                ..message
            };
            assert!(WebBotAuthVerifier::parse(&ignored).is_err());

            let combined = SignatureAgentTestVector {
                components,
                headers: vec![
                    r#"agent1="https://unsigned.example", agent1="https://signed.example""#,
                ],
            };
            assert_eq!(
                WebBotAuthVerifier::parse(&combined)
                    .unwrap()
                    .get_signature_agents(),
                verifier.get_signature_agents()
            );
        }
    }

    #[test]
    fn signature_agent_requires_matching_header_coverage() {
        for components in [
            r#""signature-agent";tr"#,
            r#""signature-agent";req"#,
            r#""signature-agent";key="agent1";tr"#,
            r#""signature-agent";key="agent1";req"#,
            r#""signature-agent";key="missing""#,
            r#""signature-agent";key=?1"#,
        ] {
            let message = SignatureAgentTestVector {
                components,
                headers: vec![r#"agent1="https://example.com""#],
            };
            assert!(WebBotAuthVerifier::parse(&message).is_err(), "{components}");
        }
    }

    #[test]
    fn signature_agent_ignores_uncovered_members() {
        let message = SignatureAgentTestVector {
            components: r#""signature-agent";tr;key="agent2" "signature-agent";key="agent1""#,
            headers: vec![r#"agent1="https://signed.example", agent2="https://other.example""#],
        };
        assert_eq!(
            WebBotAuthVerifier::parse(&message)
                .unwrap()
                .get_signature_agents(),
            &vec![SignatureAgentLink::Directory(
                "https://signed.example".into()
            )]
        );

        let ignored = SignatureAgentTestVector {
            headers: vec![
                message.headers[0],
                r#"agent1="https://ignored.example";unknown"#,
            ],
            ..message
        };
        assert!(WebBotAuthVerifier::parse(&ignored).is_err());
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_verifying_as_web_bot_auth() {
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
        let verifier = WebBotAuthVerifier::parse(&test).unwrap();
        let advisory = verifier
            .get_parsed_label()
            .base
            .parameters
            .details
            .possibly_insecure(|_| false);
        // Since the expiry date is in the past.
        assert!(advisory.is_expired.unwrap_or(true));
        assert!(!advisory.nonce_is_invalid.unwrap_or(true));
        // WebBotAuthVerifier::verify must fail closed on expired signatures.
        let err = verifier.verify(&keyring, None).unwrap_err();
        assert!(matches!(
            err,
            ImplementationError::WebBotAuth(WebBotAuthError::SignatureIsExpired)
        ));
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_verify_ignore_expiry_on_expired_signature() {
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
        let verifier = WebBotAuthVerifier::parse(&test).unwrap();
        // Opt-in path: full cryptographic verification runs despite the expired
        // window, and the expiry surfaces as an advisory instead of an error.
        let outcome = verifier.verify_ignore_expiry(&keyring, None).unwrap();
        assert!(outcome.advisory.is_expired.unwrap_or(true));
        assert!(!outcome.advisory.nonce_is_invalid.unwrap_or(true));
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_verify_rejects_created_in_the_future() {
        use ed25519_dalek::{Signer, SigningKey};
        use sfv::{self, FieldType};
        use time::UtcDateTime;

        struct FutureCreatedMsg {
            signature_input: String,
            signature_header: String,
        }

        impl SignedMessage for FutureCreatedMsg {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                match name {
                    CoveredComponent::HTTP(HTTPField { name, .. }) => {
                        if name == "signature" {
                            return vec![self.signature_header.clone()];
                        }
                        if name == "signature-input" {
                            return vec![self.signature_input.clone()];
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

        let public_key: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = [
            0x26, 0xb4, 0x0b, 0x8f, 0x93, 0xff, 0xf3, 0xd8, 0x97, 0x11, 0x2f, 0x7e, 0xbc, 0x58,
            0x2b, 0x23, 0x2d, 0xbd, 0x72, 0x51, 0x7d, 0x08, 0x2f, 0xe8, 0x3c, 0xfb, 0x30, 0xdd,
            0xce, 0x43, 0xd1, 0xbb,
        ];
        let private_key: [u8; ed25519_dalek::SECRET_KEY_LENGTH] = [
            0x9f, 0x83, 0x62, 0xf8, 0x7a, 0x48, 0x4a, 0x95, 0x4e, 0x6e, 0x74, 0x0c, 0x5b, 0x4c,
            0x0e, 0x84, 0x22, 0x91, 0x39, 0xa2, 0x0a, 0xa8, 0xab, 0x56, 0xff, 0x66, 0x58, 0x6f,
            0x6a, 0x7d, 0x29, 0xc5,
        ];

        let created = UtcDateTime::now().unix_timestamp() + 3600;
        let expires = created + 3600;
        let params = format!(
            r#"("@authority");created={created};keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";nonce="future-created-test";tag="web-bot-auth";expires={expires}"#
        );
        let base = format!("\"@authority\": example.com\n\"@signature-params\": {params}");
        let signing_key = SigningKey::try_from(&private_key[..]).expect("test key length");
        let signature_header = sfv::Item {
            bare_item: sfv::BareItem::ByteSequence(
                signing_key.sign(base.as_bytes()).to_bytes().to_vec(),
            ),
            params: sfv::Parameters::new(),
        }
        .serialize();

        let msg = FutureCreatedMsg {
            signature_input: format!("sig1={params}"),
            signature_header: format!("sig1={signature_header}"),
        };

        let mut keyring = KeyRing::default();
        keyring.import_raw(
            "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U".to_string(),
            Algorithm::Ed25519,
            public_key.to_vec(),
        );

        let verifier = WebBotAuthVerifier::parse(&msg).unwrap();
        let advisory = verifier
            .get_parsed_label()
            .base
            .parameters
            .details
            .possibly_insecure(|_| false);
        assert!(advisory.is_created_in_future.unwrap_or(false));
        assert!(!advisory.is_expired.unwrap_or(true));

        let err = verifier.verify(&keyring, None).unwrap_err();
        assert!(matches!(
            err,
            ImplementationError::WebBotAuth(WebBotAuthError::SignatureCreatedInFuture)
        ));

        let verifier = WebBotAuthVerifier::parse(&msg).unwrap();
        let outcome = verifier.verify_ignore_expiry(&keyring, None).unwrap();
        assert!(outcome.advisory.is_created_in_future.unwrap_or(false));
        assert!(!outcome.advisory.is_expired.unwrap_or(true));
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_verify_rejects_shared_hmac() {
        use ed25519_dalek::{Signer, SigningKey};
        use sfv::{self, FieldType};
        use time::UtcDateTime;

        struct SharedHmacMsg {
            signature_input: String,
            signature_header: String,
        }

        impl SignedMessage for SharedHmacMsg {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                match name {
                    CoveredComponent::HTTP(HTTPField { name, .. }) => {
                        if name == "signature" {
                            return vec![self.signature_header.clone()];
                        }
                        if name == "signature-input" {
                            return vec![self.signature_input.clone()];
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

        let public_key: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = [
            0x26, 0xb4, 0x0b, 0x8f, 0x93, 0xff, 0xf3, 0xd8, 0x97, 0x11, 0x2f, 0x7e, 0xbc, 0x58,
            0x2b, 0x23, 0x2d, 0xbd, 0x72, 0x51, 0x7d, 0x08, 0x2f, 0xe8, 0x3c, 0xfb, 0x30, 0xdd,
            0xce, 0x43, 0xd1, 0xbb,
        ];
        let private_key: [u8; ed25519_dalek::SECRET_KEY_LENGTH] = [
            0x9f, 0x83, 0x62, 0xf8, 0x7a, 0x48, 0x4a, 0x95, 0x4e, 0x6e, 0x74, 0x0c, 0x5b, 0x4c,
            0x0e, 0x84, 0x22, 0x91, 0x39, 0xa2, 0x0a, 0xa8, 0xab, 0x56, 0xff, 0x66, 0x58, 0x6f,
            0x6a, 0x7d, 0x29, 0xc5,
        ];

        // The signature is genuine and within the valid window, so the shared
        // HMAC declaration is the only reason verification must be refused.
        let created = UtcDateTime::now().unix_timestamp();
        let expires = created + 3600;
        let params = format!(
            r#"("@authority");created={created};keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="hmac-sha256";expires={expires};nonce="shared-hmac-test";tag="web-bot-auth""#
        );
        let base = format!("\"@authority\": example.com\n\"@signature-params\": {params}");
        let signing_key = SigningKey::try_from(&private_key[..]).expect("test key length");
        let signature_header = sfv::Item {
            bare_item: sfv::BareItem::ByteSequence(
                signing_key.sign(base.as_bytes()).to_bytes().to_vec(),
            ),
            params: sfv::Parameters::new(),
        }
        .serialize();

        let msg = SharedHmacMsg {
            signature_input: format!("sig1={params}"),
            signature_header: format!("sig1={signature_header}"),
        };

        let mut keyring = KeyRing::default();
        keyring.import_raw(
            "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U".to_string(),
            Algorithm::Ed25519,
            public_key.to_vec(),
        );

        let err = WebBotAuthVerifier::parse(&msg).unwrap_err();
        assert!(matches!(
            err,
            ImplementationError::UnsupportedAlgorithm(Algorithm::HmacSha256)
        ));

        let mut verifiers = WebBotAuthVerifier::parse_all(&msg).unwrap();
        assert_eq!(verifiers.len(), 1);
        let verifier = verifiers.remove(0);
        let advisory = verifier
            .get_parsed_label()
            .base
            .parameters
            .details
            .possibly_insecure(|_| false);
        assert!(!advisory.is_created_in_future.unwrap_or(true));
        assert!(!advisory.is_expired.unwrap_or(true));

        let err = verifier.verify(&keyring, None).unwrap_err();
        assert!(matches!(
            err,
            ImplementationError::UnsupportedAlgorithm(Algorithm::HmacSha256)
        ));

        let verifier = WebBotAuthVerifier::parse_all(&msg).unwrap().remove(0);
        let err = verifier.verify_ignore_expiry(&keyring, None).unwrap_err();
        assert!(matches!(
            err,
            ImplementationError::UnsupportedAlgorithm(Algorithm::HmacSha256)
        ));
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_signing_then_verifying() {
        struct MyTest {
            signature_input: String,
            signature_header: String,
        }

        impl message_signatures::UnsignedMessage for MyTest {
            fn fetch_components_to_cover(&self) -> IndexMap<CoveredComponent, String> {
                IndexMap::from_iter([(
                    CoveredComponent::Derived(DerivedComponent::Authority { req: false }),
                    "example.com".to_string(),
                )])
            }

            fn register_header_contents(
                &mut self,
                signature_input: String,
                signature_header: String,
            ) {
                self.signature_input = format!("sig1={signature_input}");
                self.signature_header = format!("sig1={signature_header}");
            }
        }

        impl SignedMessage for MyTest {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                match name {
                    CoveredComponent::HTTP(HTTPField { name, .. }) => {
                        if name == "signature" {
                            return vec![self.signature_header.clone()];
                        }

                        if name == "signature-input" {
                            return vec![self.signature_input.clone()];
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

        let public_key: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = [
            0x26, 0xb4, 0x0b, 0x8f, 0x93, 0xff, 0xf3, 0xd8, 0x97, 0x11, 0x2f, 0x7e, 0xbc, 0x58,
            0x2b, 0x23, 0x2d, 0xbd, 0x72, 0x51, 0x7d, 0x08, 0x2f, 0xe8, 0x3c, 0xfb, 0x30, 0xdd,
            0xce, 0x43, 0xd1, 0xbb,
        ];

        let private_key: [u8; ed25519_dalek::SECRET_KEY_LENGTH] = [
            0x9f, 0x83, 0x62, 0xf8, 0x7a, 0x48, 0x4a, 0x95, 0x4e, 0x6e, 0x74, 0x0c, 0x5b, 0x4c,
            0x0e, 0x84, 0x22, 0x91, 0x39, 0xa2, 0x0a, 0xa8, 0xab, 0x56, 0xff, 0x66, 0x58, 0x6f,
            0x6a, 0x7d, 0x29, 0xc5,
        ];

        let mut keyring = KeyRing::default();
        keyring.import_raw(
            "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U".to_string(),
            Algorithm::Ed25519,
            public_key.to_vec(),
        );

        let signer = message_signatures::MessageSigner {
            keyid: "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U".into(),
            nonce: "end-to-end-test".into(),
            tag: "web-bot-auth".into(),
        };

        let mut mytest = MyTest {
            signature_input: String::new(),
            signature_header: String::new(),
        };

        signer
            .generate_signature_headers_content(
                &mut mytest,
                Duration::from_secs(10),
                Algorithm::Ed25519,
                &private_key,
            )
            .unwrap();

        let verifier = WebBotAuthVerifier::parse(&mytest).unwrap();
        let advisory = verifier
            .get_parsed_label()
            .base
            .parameters
            .details
            .possibly_insecure(|_| false);
        assert!(!advisory.is_expired.unwrap_or(true));
        assert!(!advisory.is_created_in_future.unwrap_or(true));
        assert!(!advisory.nonce_is_invalid.unwrap_or(true));

        let timing = verifier.verify(&keyring, None).unwrap();
        assert!(timing.generation.as_nanos() > 0);
        assert!(timing.verification.as_nanos() > 0);
    }

    #[test]
    fn test_missing_tags_break_web_bot_auth() {
        struct MissingParametersTestVector {}

        impl SignedMessage for MissingParametersTestVector {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                match name {
                    CoveredComponent::HTTP(HTTPField { name, .. }) => {
                        if name == "signature" {
                            return vec![
                                "sig1=:uz2SAv+VIemw+Oo890bhYh6Xf5qZdLUgv6/PbiQfCFXcX/vt1A8Pf7OcgL2yUDUYXFtffNpkEr5W6dldqFrkDg==:".to_owned()
                            ];
                        }

                        if name == "signature-input" {
                            return vec![r#"sig1=("@authority");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="gubxywVx7hzbYKatLgzuKDllDAIXAkz41PydU7aOY7vT+Mb3GJNxW0qD4zJ+IOQ1NVtg+BNbTCRUMt1Ojr5BgA==";tag="not-web-bot-auth""#.to_owned()];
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

        let test = MissingParametersTestVector {};
        WebBotAuthVerifier::parse(&test).expect_err("This should not have parsed");
    }

    #[test]
    fn test_signature_agents_are_required_in_signature_input() {
        struct MissingParametersTestVector {}

        impl SignedMessage for MissingParametersTestVector {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                match name {
                    CoveredComponent::HTTP(HTTPField { name, .. }) => {
                        if name == "signature" {
                            return vec!["sig1=:uz2SAv+VIemw+Oo890bhYh6Xf5qZdLUgv6/PbiQfCFXcX/vt1A8Pf7OcgL2yUDUYXFtffNpkEr5W6dldqFrkDg==:".to_owned()];
                        }

                        if name == "signature-input" {
                            return vec![r#"sig1=("@authority");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="gubxywVx7hzbYKatLgzuKDllDAIXAkz41PydU7aOY7vT+Mb3GJNxW0qD4zJ+IOQ1NVtg+BNbTCRUMt1Ojr5BgA==";tag="web-bot-auth""#.to_owned()];
                        }

                        if name == "signature-agent" {
                            return vec![String::from("\"https://myexample.com\"")];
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

        let test = MissingParametersTestVector {};
        WebBotAuthVerifier::parse(&test).expect_err("This should not have parsed");
    }

    #[test]
    fn test_malformed_signature_agents_are_rejected() {
        struct MalformedSignatureAgentTestVector {}

        impl SignedMessage for MalformedSignatureAgentTestVector {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                match name {
                    CoveredComponent::HTTP(HTTPField { name, .. }) => {
                        if name == "signature" {
                            return vec!["sig1=:3q7S1TtbrFhQhpcZ1gZwHPCFHTvdKXNY1xngkp6lyaqqqv3QZupwpu/wQG5a7qybnrj2vZYMeVKuWepm+rNkDw==:".to_owned()];
                        }

                        if name == "signature-input" {
                            return vec![r#"sig1=("@authority" "signature-agent";key="agent1");alg="ed25519";keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";nonce="ZO3/XMEZjrvSnLtAP9M7jK0WGQf3J+pbmQRUpKDhF9/jsNCWqUh2sq+TH4WTX3/GpNoSZUa8eNWMKqxWp2/c2g==";tag="web-bot-auth";created=1749331474;expires=1749331484"#.to_owned()];
                        }

                        if name == "signature-agent" {
                            return vec![String::from("not a structured field")];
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

        let test = MalformedSignatureAgentTestVector {};
        WebBotAuthVerifier::parse(&test).expect_err("This should not have parsed");
    }

    #[test]
    fn test_signature_agent_discovery_types_are_parsed() {
        struct DiscoveryTypeTestVector {
            signature_agent: &'static str,
        }

        impl SignedMessage for DiscoveryTypeTestVector {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                match name {
                    CoveredComponent::HTTP(HTTPField { name, .. }) => {
                        if name == "signature" {
                            return vec!["sig1=:3q7S1TtbrFhQhpcZ1gZwHPCFHTvdKXNY1xngkp6lyaqqqv3QZupwpu/wQG5a7qybnrj2vZYMeVKuWepm+rNkDw==:".to_owned()];
                        }

                        if name == "signature-input" {
                            return vec![r#"sig1=("@authority" "signature-agent";key="agent1");alg="ed25519";keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";nonce="ZO3/XMEZjrvSnLtAP9M7jK0WGQf3J+pbmQRUpKDhF9/jsNCWqUh2sq+TH4WTX3/GpNoSZUa8eNWMKqxWp2/c2g==";tag="web-bot-auth";created=1749331474;expires=1749331484"#.to_owned()];
                        }

                        if name == "signature-agent" {
                            return vec![self.signature_agent.to_owned()];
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

        for (signature_agent, expected) in [
            (
                r#"agent1="https://directory.example""#,
                SignatureAgentLink::Directory("https://directory.example".to_string()),
            ),
            (
                r#"agent1="https://directory.example/jwks.json""#,
                SignatureAgentLink::JwksUri("https://directory.example/jwks.json".to_string()),
            ),
            (
                r#"agent1="https://directory.example/.well-known/http-message-signatures-directory""#,
                SignatureAgentLink::JwksUri(
                    "https://directory.example/.well-known/http-message-signatures-directory"
                        .to_string(),
                ),
            ),
            (
                r#"agent1="https://directory.example/card";type=cimd"#,
                SignatureAgentLink::Cimd("https://directory.example/card".to_string()),
            ),
        ] {
            let test = DiscoveryTypeTestVector { signature_agent };
            let verifier = WebBotAuthVerifier::parse(&test).unwrap();
            assert_eq!(verifier.get_signature_agents(), &vec![expected]);
        }
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_signature_agents_are_parsed_with_fallback() {
        struct StandardTestVector {}

        impl SignedMessage for StandardTestVector {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                match name {
                    CoveredComponent::HTTP(HTTPField { name, .. }) => {
                        if name == "signature" {
                            return vec!["sig1=:3q7S1TtbrFhQhpcZ1gZwHPCFHTvdKXNY1xngkp6lyaqqqv3QZupwpu/wQG5a7qybnrj2vZYMeVKuWepm+rNkDw==:".to_owned()];
                        }

                        if name == "signature-input" {
                            return vec![r#"sig1=("@authority" "signature-agent");alg="ed25519";keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";nonce="ZO3/XMEZjrvSnLtAP9M7jK0WGQf3J+pbmQRUpKDhF9/jsNCWqUh2sq+TH4WTX3/GpNoSZUa8eNWMKqxWp2/c2g==";tag="web-bot-auth";created=1749331474;expires=1749331484"#.to_owned()];
                        }

                        if name == "signature-agent" {
                            return vec![
                                String::from("\"https://myexample.com\""),
                                String::from("\"https://myexample2.com\""),
                            ];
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

        let test = StandardTestVector {};
        let verifier = WebBotAuthVerifier::parse(&test).unwrap();
        assert_eq!(verifier.get_signature_agents().len(), 2);
        assert_eq!(
            verifier.get_signature_agents()[0],
            SignatureAgentLink::LegacyDirectory("https://myexample.com".to_string())
        );
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_signature_agents_are_parsed_correctly() {
        struct StandardTestVector {}

        impl SignedMessage for StandardTestVector {
            fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
                match name {
                    CoveredComponent::HTTP(HTTPField { name, .. }) => {
                        if name == "signature" {
                            return vec!["sig1=:3q7S1TtbrFhQhpcZ1gZwHPCFHTvdKXNY1xngkp6lyaqqqv3QZupwpu/wQG5a7qybnrj2vZYMeVKuWepm+rNkDw==:".to_owned()];
                        }

                        if name == "signature-input" {
                            return vec![r#"sig1=("@authority" "signature-agent";key="agent1");alg="ed25519";keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";nonce="ZO3/XMEZjrvSnLtAP9M7jK0WGQf3J+pbmQRUpKDhF9/jsNCWqUh2sq+TH4WTX3/GpNoSZUa8eNWMKqxWp2/c2g==";tag="web-bot-auth";created=1749331474;expires=1749331484"#.to_owned()];
                        }

                        if name == "signature-agent" {
                            return vec![
                                r#"agent1="https://myexample.com", agent2="https://example2.com""#
                                    .to_owned(),
                            ];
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

        let test = StandardTestVector {};
        let verifier = WebBotAuthVerifier::parse(&test).unwrap();

        assert_eq!(verifier.get_signature_agents().len(), 1);
        assert_eq!(
            verifier.get_signature_agents()[0],
            SignatureAgentLink::Directory("https://myexample.com".to_string())
        );
    }

    #[derive(Clone)]
    struct TestMessage {
        authority: String,
        signature: String,
        signature_input: String,
        signature_agent: Option<String>,
    }

    impl TestMessage {
        fn new(signature_input: String, signature: String) -> Self {
            Self {
                authority: "example.com".into(),
                signature,
                signature_input,
                signature_agent: None,
            }
        }

        #[cfg(feature = "rust_crypto")]
        fn from_vector(v: &serde_json::Value) -> Self {
            let target = url::Url::parse(v["target_url"].as_str().unwrap()).unwrap();
            Self {
                authority: target.authority().into(),
                signature: v["signature"].as_str().unwrap().into(),
                signature_input: v["signature_input"].as_str().unwrap().into(),
                signature_agent: v
                    .get("signature_agent")
                    .and_then(|s| s.as_str())
                    .map(str::to_string),
            }
        }
    }

    impl message_signatures::UnsignedMessage for TestMessage {
        fn fetch_components_to_cover(&self) -> indexmap::IndexMap<CoveredComponent, String> {
            indexmap::IndexMap::from_iter([(
                CoveredComponent::Derived(DerivedComponent::Authority { req: false }),
                self.authority.clone(),
            )])
        }
        fn register_header_contents(&mut self, sig_in: String, sig: String) {
            self.signature_input = format!("sig1={sig_in}");
            self.signature = format!("sig1={sig}");
        }
    }

    impl SignedMessage for TestMessage {
        fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
            use sfv::FieldType;
            match name {
                CoveredComponent::Derived(DerivedComponent::Authority { .. }) => {
                    vec![self.authority.clone()]
                }
                CoveredComponent::HTTP(HTTPField { name, parameters }) => match name.as_str() {
                    "signature" => vec![self.signature.clone()],
                    "signature-input" => vec![self.signature_input.clone()],
                    "signature-agent" => {
                        let Some(raw) = &self.signature_agent else {
                            return vec![];
                        };
                        match parameters.0.as_slice() {
                            [] => vec![raw.clone()],
                            [HTTPFieldParameters::Key(key)] => sfv::Parser::new(raw)
                                .parse_dictionary::<sfv::Dictionary>()
                                .unwrap()
                                .get(key.as_str())
                                .and_then(|e| sfv::List::from(vec![e.clone()]).serialize())
                                .into_iter()
                                .collect(),
                            _ => vec![],
                        }
                    }
                    _ => vec![],
                },
                _ => vec![],
            }
        }
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_mldsa44_and_dual_vectors() {
        let arch: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../../packages/web-bot-auth/test/test_data/web_bot_auth_architecture_v2.json"
        ))
        .unwrap();
        let mut counts = (0usize, 0usize);
        for v in &arch {
            let jwk: keyring::Thumbprintable = serde_json::from_value(v["key"].clone()).unwrap();
            let Ok(alg) = jwk.algorithm() else { continue };
            let mut keyring = KeyRing::default();
            keyring.try_import_jwk(&jwk).unwrap();
            let verifier = WebBotAuthVerifier::parse(&TestMessage::from_vector(v)).unwrap();
            assert_eq!(
                verifier
                    .get_parsed_label()
                    .base
                    .parameters
                    .details
                    .algorithm,
                Some(alg)
            );
            verifier.verify(&keyring, None).unwrap();
            if alg == Algorithm::Ed25519 {
                counts.0 += 1
            } else {
                counts.1 += 1
            }
        }
        assert_eq!(counts, (2, 2));

        let dual: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../../packages/web-bot-auth/test/test_data/web_bot_auth_dual_signature_v1.json"
        ))
        .unwrap();
        assert_eq!(dual.len(), 2);
        for v in &dual {
            let mut keyring = KeyRing::default();
            for entry in v["signatures"].as_array().unwrap() {
                keyring
                    .try_import_jwk(&serde_json::from_value(entry["key"].clone()).unwrap())
                    .unwrap();
            }
            let msg = TestMessage::from_vector(v);

            let v_def = WebBotAuthVerifier::parse(&msg).unwrap();
            assert_eq!(v_def.get_parsed_label().label.as_str(), "sig2");
            v_def.verify(&keyring, None).unwrap();

            for algs in [
                &[Algorithm::Ed25519, Algorithm::MlDsa44][..],
                &[Algorithm::Ed25519],
            ] {
                let v_ed = WebBotAuthVerifier::parse_with_algorithms(&msg, algs).unwrap();
                assert_eq!(v_ed.get_parsed_label().label.as_str(), "sig1");
                v_ed.verify(&keyring, None).unwrap();
            }

            let all = WebBotAuthVerifier::parse_all(&msg).unwrap();
            assert_eq!(all.len(), 2);
            for verifier in all {
                verifier.verify(&keyring, None).unwrap();
            }

            let mut tampered = msg.clone();
            tampered.signature = msg.signature.replacen("sig2=:", "sig2=:AAAA", 1);
            assert!(
                WebBotAuthVerifier::parse(&tampered)
                    .unwrap()
                    .verify(&keyring, None)
                    .is_err()
            );

            let mut malformed = msg.clone();
            malformed.signature_input = msg.signature_input.replacen(
                ";created=1735689600;keyid=\"XqS8",
                ";keyid=\"XqS8",
                1,
            );
            assert_ne!(malformed.signature_input, msg.signature_input);
            assert!(WebBotAuthVerifier::parse(&malformed).is_err());
        }
    }

    // `parse` selects by algorithm before the keyring is known, so a verifier
    // holding only the Ed25519 key is handed the ML-DSA-44 signature and fails.
    // `parse_with_keyring` skips signatures whose key is unknown, verifies with
    // either key alone, and still selects only one signature, so a broken
    // ML-DSA-44 signature does not fall back to Ed25519.
    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_dual_vectors_with_partial_keyring() {
        let dual: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../../packages/web-bot-auth/test/test_data/web_bot_auth_dual_signature_v1.json"
        ))
        .unwrap();
        for v in &dual {
            let msg = TestMessage::from_vector(v);
            for (ktys, label) in [
                (&["OKP"][..], "sig1"),
                (&["AKP"][..], "sig2"),
                (&["OKP", "AKP"][..], "sig2"),
            ] {
                let mut keyring = KeyRing::default();
                for entry in v["signatures"].as_array().unwrap() {
                    if ktys.iter().any(|kty| entry["key"]["kty"] == *kty) {
                        keyring
                            .try_import_jwk(&serde_json::from_value(entry["key"].clone()).unwrap())
                            .unwrap();
                    }
                }

                let default = WebBotAuthVerifier::parse(&msg)
                    .unwrap()
                    .verify(&keyring, None);
                if ktys == ["OKP"] {
                    assert!(matches!(default, Err(ImplementationError::NoSuchKey)));
                } else {
                    default.unwrap();
                }

                let selected =
                    WebBotAuthVerifier::parse_with_keyring(&msg, &keyring, DEFAULT_ALGORITHMS)
                        .unwrap();
                assert_eq!(selected.get_parsed_label().label.as_str(), label);
                selected.verify(&keyring, None).unwrap();

                // The allow-list still applies to the selected signature.
                assert!(
                    matches!(
                        WebBotAuthVerifier::parse_with_keyring(
                            &msg,
                            &keyring,
                            &[Algorithm::MlDsa44]
                        ),
                        Err(ImplementationError::NoSuchKey)
                    ) == (ktys == ["OKP"])
                );

                if ktys.len() == 2 {
                    let mut tampered = msg.clone();
                    tampered.signature = msg.signature.replacen("sig2=:", "sig2=:AAAA", 1);
                    let selected = WebBotAuthVerifier::parse_with_keyring(
                        &tampered,
                        &keyring,
                        DEFAULT_ALGORITHMS,
                    )
                    .unwrap();
                    assert_eq!(selected.get_parsed_label().label.as_str(), "sig2");
                    assert!(selected.verify(&keyring, None).is_err());
                }
            }

            let empty: KeyRing = KeyRing::default();
            assert!(matches!(
                WebBotAuthVerifier::parse_with_keyring(&msg, &empty, DEFAULT_ALGORITHMS),
                Err(ImplementationError::NoSuchKey)
            ));

            // Two Ed25519 signatures behind an unknown ML-DSA-44 key are ambiguous.
            let mut ed_only = KeyRing::default();
            for entry in v["signatures"].as_array().unwrap() {
                if entry["key"]["kty"] == "OKP" {
                    ed_only
                        .try_import_jwk(&serde_json::from_value(entry["key"].clone()).unwrap())
                        .unwrap();
                }
            }
            // Test data members hold no ", ", so splitting on it is safe here.
            let with_dup = |header: &str| {
                let sig1 = header
                    .split(", ")
                    .find_map(|member| member.strip_prefix("sig1="))
                    .unwrap();
                format!("{header}, dup={sig1}")
            };
            let mut duplicated = msg.clone();
            duplicated.signature_input = with_dup(&msg.signature_input);
            duplicated.signature = with_dup(&msg.signature);
            assert!(matches!(
                WebBotAuthVerifier::parse_with_keyring(&duplicated, &ed_only, DEFAULT_ALGORITHMS),
                Err(ImplementationError::ParsingError(message)) if message.ends_with("share an algorithm")
            ));
            // With the ML-DSA-44 key known, the tie below it is never reached.
            let mut both = KeyRing::default();
            for entry in v["signatures"].as_array().unwrap() {
                both.try_import_jwk(&serde_json::from_value(entry["key"].clone()).unwrap())
                    .unwrap();
            }
            WebBotAuthVerifier::parse_with_keyring(&duplicated, &both, DEFAULT_ALGORITHMS)
                .unwrap()
                .verify(&both, None)
                .unwrap();
        }
    }

    #[cfg(feature = "rust_crypto")]
    #[test]
    fn test_mldsa44_signing_then_verifying() {
        use base64::{Engine as _, engine::general_purpose};

        let raw: serde_json::Value =
            serde_json::from_str(include_str!("../../../examples/rfc9421-keys/mldsa44.json"))
                .unwrap();
        let jwk: keyring::Thumbprintable = serde_json::from_value(raw.clone()).unwrap();
        let seed = general_purpose::URL_SAFE_NO_PAD
            .decode(raw["priv"].as_str().unwrap())
            .unwrap();
        let mut keyring = KeyRing::default();
        keyring.try_import_jwk(&jwk).unwrap();

        let mut msg = TestMessage::new(String::new(), String::new());
        message_signatures::MessageSigner {
            keyid: jwk.b64_thumbprint(),
            nonce: "mldsa44-rust-roundtrip".into(),
            tag: "web-bot-auth".into(),
        }
        .generate_signature_headers_content(
            &mut msg,
            Duration::from_secs(60),
            Algorithm::MlDsa44,
            &seed,
        )
        .unwrap();

        let verifier = WebBotAuthVerifier::parse(&msg).unwrap();
        assert_eq!(verifier.get_parsed_label().signature.len(), 2420);
        verifier.verify(&keyring, None).unwrap();
    }

    #[test]
    fn test_custom_crypto_backend_and_hmac_rejection() {
        use std::borrow::Cow;
        use std::time::Duration;

        struct StubBackend;
        impl CryptoBackend for StubBackend {
            type VerifyingKey = Vec<u8>;
            fn prepare_verifying_key(
                &self,
                _: Algorithm,
                pk: &[u8],
            ) -> Result<Vec<u8>, CryptoError> {
                Ok(pk.to_vec())
            }
            fn verify(
                &self,
                alg: Algorithm,
                k: &Vec<u8>,
                msg: &[u8],
                sig: &[u8],
            ) -> Result<(), CryptoError> {
                assert_ne!(
                    alg,
                    Algorithm::HmacSha256,
                    "HMAC must be rejected before backend"
                );
                (sig == [k.as_slice(), msg].concat().as_slice())
                    .then_some(())
                    .ok_or(CryptoError::VerificationFailed(Cow::Borrowed("mismatch")))
            }
            fn sha256(&self, _: &[u8]) -> [u8; 32] {
                [0; 32]
            }
        }
        struct StubSigner(Vec<u8>);
        impl message_signatures::GenerateSignature for StubSigner {
            fn generate_signature(
                &self,
                _: Algorithm,
                msg: &[u8],
            ) -> Result<Vec<u8>, ImplementationError> {
                Ok([self.0.as_slice(), msg].concat())
            }
        }

        let mut keyring = KeyRing::with_backend(StubBackend);
        assert!(keyring.import_raw("k1".into(), Algorithm::MlDsa44, b"pub".to_vec()));
        assert!(keyring.import_raw("hmac".into(), Algorithm::HmacSha256, b"sec".to_vec()));

        let mut msg = TestMessage::new(String::new(), String::new());
        message_signatures::MessageSigner {
            keyid: "k1".into(),
            nonce: "n".into(),
            tag: "web-bot-auth".into(),
        }
        .generate_signature_headers_content(
            &mut msg,
            Duration::from_secs(60),
            Algorithm::MlDsa44,
            &StubSigner(b"pub".to_vec()),
        )
        .unwrap();
        WebBotAuthVerifier::parse(&msg)
            .unwrap()
            .verify(&keyring, None)
            .unwrap();

        let now = time::UtcDateTime::now().unix_timestamp();
        let hmac_msg = TestMessage::new(
            format!(
                r#"sig1=("@authority");created={};expires={};keyid="hmac";tag="web-bot-auth""#,
                now - 10,
                now + 60
            ),
            "sig1=:AAAA:".into(),
        );
        for res in [
            WebBotAuthVerifier::parse_all(&hmac_msg)
                .unwrap()
                .remove(0)
                .verify(&keyring, None)
                .map(|_| ()),
            WebBotAuthVerifier::parse_all(&hmac_msg)
                .unwrap()
                .remove(0)
                .verify_ignore_expiry(&keyring, None)
                .map(|_| ()),
        ] {
            assert!(matches!(
                res,
                Err(ImplementationError::UnsupportedAlgorithm(
                    Algorithm::HmacSha256
                ))
            ));
        }
    }
}
