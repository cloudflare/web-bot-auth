use serde::{Deserialize, Serialize};

use crate::keyring::JSONWebKeySet;

/// Errors returned while parsing registry-related documents and headers.
#[derive(Debug)]
#[non_exhaustive]
pub enum RegistryError {
    /// Structured Fields parsing failed.
    StructuredFields(sfv::Error),
    /// JSON parsing failed.
    Json(serde_json::Error),
    /// A field had an unsupported value.
    Invalid(String),
}

impl core::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RegistryError::StructuredFields(error) => write!(f, "structured fields: {error}"),
            RegistryError::Json(error) => write!(f, "json: {error}"),
            RegistryError::Invalid(error) => write!(f, "{error}"),
        }
    }
}

impl core::error::Error for RegistryError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            RegistryError::StructuredFields(error) => Some(error),
            RegistryError::Json(error) => Some(error),
            RegistryError::Invalid(_) => None,
        }
    }
}

/// Signature-Agent discovery type.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAgentDiscoveryType {
    /// Resolve the member value as a Client ID Metadata Document.
    Cimd,
}

/// One parsed `Signature-Agent` member.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignatureAgentEntry {
    /// Dictionary member label. Empty only for legacy item syntax.
    pub label: String,
    /// Discovery URI.
    pub uri: String,
    /// Discovery extension. Absent means a JWK Set URL.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub discovery_type: Option<SignatureAgentDiscoveryType>,
}

/// Parsed `Signature-Agent` header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SignatureAgentHeader {
    /// Current sf-dictionary syntax.
    Current {
        /// Parsed entries.
        entries: Vec<SignatureAgentEntry>,
    },
    /// Legacy sf-item syntax.
    Legacy {
        /// Parsed entries.
        entries: Vec<SignatureAgentEntry>,
    },
}

impl SignatureAgentHeader {
    /// Returns parsed entries.
    #[must_use]
    pub fn entries(&self) -> &[SignatureAgentEntry] {
        match self {
            SignatureAgentHeader::Current { entries, .. }
            | SignatureAgentHeader::Legacy { entries, .. } => entries,
        }
    }
}

impl IntoIterator for SignatureAgentHeader {
    type Item = SignatureAgentEntry;
    type IntoIter = std::vec::IntoIter<SignatureAgentEntry>;

    fn into_iter(self) -> Self::IntoIter {
        match self {
            SignatureAgentHeader::Current { entries }
            | SignatureAgentHeader::Legacy { entries } => entries.into_iter(),
        }
    }
}

fn deserialize_rfc9309_compliance<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bool::deserialize(deserializer)
        .map(Some)
        .map_err(|_| serde::de::Error::custom("rfc9309-compliance must be a boolean"))
}

/// Web Bot Auth-specific card metadata.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct WebBotAuthMetadata {
    /// Expected User-Agent value or pattern.
    #[serde(
        rename = "expected-user-agent",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_user_agent: Option<String>,
    /// robots.txt product token.
    #[serde(
        rename = "rfc9309-product-token",
        skip_serializing_if = "Option::is_none"
    )]
    pub rfc9309_product_token: Option<String>,
    /// Whether the agent claims RFC 9309 compliance.
    #[serde(
        rename = "rfc9309-compliance",
        default,
        deserialize_with = "deserialize_rfc9309_compliance",
        skip_serializing_if = "Option::is_none"
    )]
    pub rfc9309_compliance: Option<bool>,
    /// Agent trigger mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    /// Agent purpose.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    /// Content the agent targets.
    #[serde(rename = "targeted-content", skip_serializing_if = "Option::is_none")]
    pub targeted_content: Option<String>,
    /// Rate-control mechanism.
    #[serde(rename = "rate-control", skip_serializing_if = "Option::is_none")]
    pub rate_control: Option<String>,
    /// Expected request rate.
    #[serde(rename = "rate-expectation", skip_serializing_if = "Option::is_none")]
    pub rate_expectation: Option<String>,
    /// Known URLs the agent accesses.
    #[serde(rename = "known-urls", skip_serializing_if = "Option::is_none")]
    pub known_urls: Option<Vec<String>>,
    /// JAFAR IP list URI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ips_uri: Option<String>,
}

/// Signature Agent Card.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignatureAgentCard {
    /// Resolvable Signature Agent identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Human-readable client name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// Client information URI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    /// Client logo URI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    /// Contact URIs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contacts: Option<Vec<String>>,
    /// Remote JWK Set URI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Inline JWK Set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks: Option<JSONWebKeySet>,
    /// JAFAR IP list URI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ips_uri: Option<String>,
    /// Web Bot Auth metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_bot_auth: Option<WebBotAuthMetadata>,
}

fn has_scheme(uri: &str, scheme: &str) -> bool {
    uri.get(..scheme.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
        && uri.len() > scheme.len()
}

fn valid_special_uri(uri: &str, scheme: &str) -> bool {
    has_scheme(uri, scheme) && !uri.chars().any(char::is_whitespace)
}

fn valid_http_uri(uri: &str, scheme: &str) -> bool {
    let Some(rest) = uri
        .get(..scheme.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(scheme))
        .and_then(|_| uri.get(scheme.len()..))
    else {
        return false;
    };
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    !authority.is_empty() && !uri.chars().any(char::is_whitespace) && url::Url::parse(uri).is_ok()
}

fn valid_uri_with_scheme(uri: &str, scheme: &str) -> bool {
    match scheme {
        "http://" | "https://" => valid_http_uri(uri, scheme),
        "data:" => valid_special_uri(uri, scheme),
        _ => false,
    }
}

fn has_any_scheme(uri: &str) -> bool {
    // RFC 3986 §3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
    uri.split_once(':').is_some_and(|(scheme, rest)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            && !rest.is_empty()
            && !uri.chars().any(char::is_whitespace)
    })
}

fn validate_discovery_uri(uri: &str) -> Result<(), RegistryError> {
    let (scheme, rest) = uri.split_once(':').unwrap_or_default();
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(RegistryError::Invalid(
            "Signature-Agent must use https".into(),
        ));
    }
    // Check the raw authority before URL parsing can repair it (RFC 9110 §4.2.2).
    let authority = rest
        .strip_prefix("//")
        .and_then(|rest| rest.split(['/', '\\', '?', '#']).next())
        .unwrap_or_default();
    if authority.is_empty() {
        return Err(RegistryError::Invalid(
            "Signature-Agent must name a host".into(),
        ));
    }
    url::Url::parse(uri).map_err(|error| RegistryError::Invalid(error.to_string()))?;
    Ok(())
}

/// Parses a `Signature-Agent` header value.
///
/// Legacy sf-string syntax is accepted and reported with a warning.
///
/// # Errors
///
/// Returns an error when both current and legacy parsing fail, or when a member
/// has an unsupported URI scheme. Members with unknown parameters are ignored.
pub fn parse_signature_agent_header(header: &str) -> Result<SignatureAgentHeader, RegistryError> {
    match parse_signature_agent_dictionary(header) {
        Ok(entries) => Ok(SignatureAgentHeader::Current { entries }),
        Err(dictionary_error) => match parse_signature_agent_legacy(header) {
            Ok(entries) => Ok(SignatureAgentHeader::Legacy { entries }),
            Err(legacy_error) => Err(RegistryError::Invalid(format!(
                "failed to parse Signature-Agent header: {dictionary_error}; {legacy_error}"
            ))),
        },
    }
}

fn parse_signature_agent_dictionary(
    header: &str,
) -> Result<Vec<SignatureAgentEntry>, RegistryError> {
    let dictionary = sfv::Parser::new(header)
        .parse_dictionary::<sfv::Dictionary>()
        .map_err(RegistryError::StructuredFields)?;
    signature_agent_dictionary_entries(dictionary)
}

/// Parse dictionary field lines as their comma-joined value, without copying the headers.
/// Later members replace earlier ones before validation. Ignoring an unsupported replacement
/// must not revive an earlier URI that the selected dictionary member no longer covers.
/// Separate legacy sf-string field lines remain supported for backwards compatibility.
pub(crate) fn parse_signature_agent_headers(
    headers: &[String],
) -> Result<SignatureAgentHeader, RegistryError> {
    // Dictionary keys cannot start with a quote, only legacy sf-strings can.
    if headers
        .iter()
        .all(|header| header.trim_start().starts_with('"'))
    {
        let mut entries = Vec::new();
        for header in headers {
            entries.extend(parse_signature_agent_legacy(header)?);
        }
        return Ok(SignatureAgentHeader::Legacy { entries });
    }

    let mut dictionary = sfv::Dictionary::new();
    for header in headers {
        dictionary = sfv::Parser::new(header)
            .parse_dictionary_with_visitor(dictionary)
            .map_err(RegistryError::StructuredFields)?;
    }
    Ok(SignatureAgentHeader::Current {
        entries: signature_agent_dictionary_entries(dictionary)?,
    })
}

fn signature_agent_dictionary_entries(
    dictionary: sfv::Dictionary,
) -> Result<Vec<SignatureAgentEntry>, RegistryError> {
    if dictionary.is_empty() {
        return Err(RegistryError::Invalid(
            "Signature-Agent header must not be empty".into(),
        ));
    }
    let mut entries = Vec::new();
    for (label, list_entry) in dictionary {
        let sfv::ListEntry::Item(item) = list_entry else {
            return Err(RegistryError::Invalid(
                "Signature-Agent entries must be items".into(),
            ));
        };
        let uri = item
            .bare_item
            .as_string()
            .ok_or_else(|| RegistryError::Invalid("Signature-Agent values must be strings".into()))?
            .as_str()
            .to_string();
        let discovery_type = if item.params.is_empty() {
            None
        } else if item.params.len() == 1
            && item
                .params
                .get("type")
                .and_then(sfv::BareItem::as_token)
                .is_some_and(|token| token.as_str() == "cimd")
        {
            Some(SignatureAgentDiscoveryType::Cimd)
        } else {
            continue;
        };
        validate_discovery_uri(&uri)?;
        entries.push(SignatureAgentEntry {
            label: label.as_str().to_string(),
            uri,
            discovery_type,
        });
    }
    Ok(entries)
}

fn parse_signature_agent_legacy(header: &str) -> Result<Vec<SignatureAgentEntry>, RegistryError> {
    let item = sfv::Parser::new(header)
        .parse_item::<sfv::Item>()
        .map_err(RegistryError::StructuredFields)?;
    let uri = item
        .bare_item
        .as_string()
        .ok_or_else(|| RegistryError::Invalid("legacy Signature-Agent must be a string".into()))?
        .as_str()
        .to_string();
    if !item.params.is_empty() {
        return Err(RegistryError::Invalid(
            "legacy Signature-Agent must not carry parameters".into(),
        ));
    }
    validate_discovery_uri(&uri)?;
    Ok(vec![SignatureAgentEntry {
        label: String::new(),
        uri,
        discovery_type: None,
    }])
}

fn strip_registry_comment(line: &str) -> &str {
    for (index, character) in line.char_indices() {
        if character == '#'
            && (index == 0
                || line[..index]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_whitespace))
        {
            return line[..index].trim();
        }
    }
    line.trim()
}

/// Parses a registry body into Signature Agent Card URLs.
///
/// Inline cards are intentionally rejected.
///
/// # Errors
///
/// Returns an error when any non-empty registry line is not an HTTPS card URL.
pub fn parse_registry(registry: &str) -> Result<Vec<String>, RegistryError> {
    let mut entries = Vec::new();
    for (index, raw_line) in registry.lines().enumerate() {
        let line = strip_registry_comment(raw_line);
        if line.is_empty() {
            continue;
        }
        if has_scheme(line, "data:") {
            return Err(RegistryError::Invalid(
                "inline signature agent cards are not supported".into(),
            ));
        }
        if !valid_uri_with_scheme(line, "https://") {
            return Err(RegistryError::Invalid(format!(
                "registry line {}: registry entries must use https",
                index + 1
            )));
        }
        entries.push(line.to_string());
    }
    Ok(entries)
}

fn validate_optional_uri(
    value: Option<&String>,
    field: &str,
    schemes: &[&str],
) -> Result<(), RegistryError> {
    if let Some(uri) = value {
        if schemes
            .iter()
            .any(|scheme| valid_uri_with_scheme(uri, scheme))
        {
            return Ok(());
        }
        return Err(RegistryError::Invalid(format!(
            "{field} must use one of: {}",
            schemes.join(", ")
        )));
    }
    Ok(())
}

fn validate_contacts(contacts: Option<&Vec<String>>) -> Result<(), RegistryError> {
    if let Some(contacts) = contacts {
        for contact in contacts {
            if !has_any_scheme(contact) {
                return Err(RegistryError::Invalid("contacts must be URIs".into()));
            }
        }
    }
    Ok(())
}

fn validate_web_bot_auth(metadata: Option<&WebBotAuthMetadata>) -> Result<(), RegistryError> {
    if let Some(metadata) = metadata {
        if let Some(trigger) = &metadata.trigger
            && trigger != "fetcher"
            && trigger != "crawler"
        {
            return Err(RegistryError::Invalid(
                "trigger must be fetcher or crawler".into(),
            ));
        }
        validate_optional_uri(metadata.ips_uri.as_ref(), "ips_uri", &["https://"])?;
    }
    Ok(())
}

/// Parses and validates a Signature Agent Card JSON value.
///
/// # Errors
///
/// Returns an error if the card is malformed or violates draft constraints.
pub fn parse_signature_agent_card_value(
    value: serde_json::Value,
    card_url: Option<&str>,
) -> Result<SignatureAgentCard, RegistryError> {
    let card: SignatureAgentCard = serde_json::from_value(value).map_err(RegistryError::Json)?;
    validate_signature_agent_card(&card, card_url)?;
    Ok(card)
}

/// Parses and validates a Signature Agent Card JSON string.
///
/// # Errors
///
/// Returns an error if the card is malformed or violates draft constraints.
pub fn parse_signature_agent_card(
    json: &str,
    card_url: Option<&str>,
) -> Result<SignatureAgentCard, RegistryError> {
    let card: SignatureAgentCard = serde_json::from_str(json).map_err(RegistryError::Json)?;
    validate_signature_agent_card(&card, card_url)?;
    Ok(card)
}

fn validate_signature_agent_card(
    card: &SignatureAgentCard,
    card_url: Option<&str>,
) -> Result<(), RegistryError> {
    if card.jwks_uri.is_some() && card.jwks.is_some() {
        return Err(RegistryError::Invalid(
            "card must not contain both jwks and jwks_uri".into(),
        ));
    }
    if card.jwks_uri.is_none() && card.jwks.is_none() {
        return Err(RegistryError::Invalid(
            "card must contain either jwks or jwks_uri".into(),
        ));
    }
    if let Some(expected) = card_url {
        match &card.client_id {
            None => {
                return Err(RegistryError::Invalid(
                    "client_id is required when card URL is known".into(),
                ));
            }
            Some(actual) if expected != actual => {
                return Err(RegistryError::Invalid(
                    "client_id must match the card URL".into(),
                ));
            }
            Some(_) => {}
        }
    }

    validate_optional_uri(card.client_id.as_ref(), "client_id", &["https://"])?;
    validate_optional_uri(
        card.client_uri.as_ref(),
        "client_uri",
        &["http://", "https://"],
    )?;
    validate_optional_uri(
        card.logo_uri.as_ref(),
        "logo_uri",
        &["http://", "https://", "data:"],
    )?;
    validate_contacts(card.contacts.as_ref())?;
    validate_optional_uri(card.jwks_uri.as_ref(), "jwks_uri", &["https://"])?;
    validate_optional_uri(card.ips_uri.as_ref(), "ips_uri", &["https://"])?;
    validate_web_bot_auth(card.web_bot_auth.as_ref())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    struct RegistryVector {
        registry_txt: String,
        signature_agent_cards: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    struct CardVector {
        url: String,
        card: serde_json::Value,
        valid: bool,
        error: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    struct SignatureAgentVector {
        header: String,
        entries: Vec<SignatureAgentEntry>,
    }

    #[test]
    fn parses_signature_agent_vectors() {
        let vectors: Vec<SignatureAgentVector> = serde_json::from_str(include_str!(
            "../../../packages/web-bot-auth/test/test_data/web_bot_auth_signature_agent_v2.json"
        ))
        .unwrap();

        for vector in vectors {
            let parsed = parse_signature_agent_header(&vector.header).unwrap();
            assert!(matches!(parsed, SignatureAgentHeader::Current { .. }));
            assert_eq!(parsed.entries(), vector.entries.as_slice());
        }
    }

    #[test]
    fn rejects_empty_signature_agent() {
        let error = parse_signature_agent_header("").unwrap_err().to_string();
        assert!(error.contains("must not be empty"));
    }

    #[test]
    fn parses_signature_agent_field_lines_without_reviving_replaced_members() {
        let headers = vec![
            r#"a="https://old.example", b="http://replaced.example""#.into(),
            r#"a="https://ignored.example";unknown, b="https://new.example""#.into(),
        ];
        let parsed = parse_signature_agent_headers(&headers).unwrap();
        assert_eq!(
            parsed.entries(),
            &[SignatureAgentEntry {
                label: "b".into(),
                uri: "https://new.example".into(),
                discovery_type: None,
            }]
        );
    }

    #[test]
    fn rejects_mixed_legacy_and_dictionary_field_lines() {
        for headers in [
            vec![
                r#""https://legacy.example""#.into(),
                r#"a="https://current.example""#.into(),
            ],
            vec![
                r#"a="https://current.example""#.into(),
                r#""https://legacy.example""#.into(),
            ],
        ] {
            assert!(parse_signature_agent_headers(&headers).is_err());
        }
    }

    #[test]
    fn ignores_removed_discovery_types() {
        let parsed = parse_signature_agent_header(
            r#"a="https://example.com";type=directory, b="https://example.com";type=jwks_uri"#,
        )
        .unwrap();
        assert!(parsed.entries().is_empty());
    }

    #[test]
    fn rejects_https_signature_agent_without_an_authority() {
        for header in [
            r#"sig1="https:signature-agent.test""#,
            r#"sig1="https://\\signature-agent.test";type=cimd"#,
            r#""https:///signature-agent.test""#,
        ] {
            let error = parse_signature_agent_header(header)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("Signature-Agent must name a host"),
                "{header}: {error}"
            );
        }
    }

    #[test]
    fn accepts_legacy_signature_agent() {
        let parsed = parse_signature_agent_header("\"HTTPS://signature-agent.test\"").unwrap();
        assert!(matches!(parsed, SignatureAgentHeader::Legacy { .. }));
        assert_eq!(parsed.entries().len(), 1);
        assert_eq!(parsed.entries()[0].label, "");
        assert_eq!(parsed.entries()[0].uri, "HTTPS://signature-agent.test");
        assert_eq!(parsed.entries()[0].discovery_type, None);
    }

    #[test]
    fn parses_registry_vectors() {
        let vectors: Vec<RegistryVector> = serde_json::from_str(include_str!(
            "../../../packages/web-bot-auth/test/test_data/web_bot_auth_registry_v1.json"
        ))
        .unwrap();

        for vector in vectors {
            assert_eq!(
                parse_registry(&vector.registry_txt).unwrap(),
                vector.signature_agent_cards
            );
        }
    }

    #[test]
    fn rejects_invalid_registry_vectors() {
        for (registry, expected_error) in [
            (
                "http://example.com/bot\n",
                "registry entries must use https",
            ),
            (
                "data:application/json,{\"client_name\":\"Inline Bot\"}\n",
                "inline signature agent cards are not supported",
            ),
        ] {
            let error = parse_registry(registry).unwrap_err().to_string();
            assert!(error.contains(expected_error));
        }
    }

    #[test]
    fn rejects_invalid_https_url() {
        let error = parse_registry("https://\n").unwrap_err().to_string();
        assert!(error.contains("registry entries must use https"));
    }

    #[test]
    fn validates_card_vectors() {
        let vectors: Vec<CardVector> = serde_json::from_str(include_str!(
            "../../../packages/web-bot-auth/test/test_data/web_bot_auth_signature_agent_card_v1.json"
        ))
        .unwrap();

        for vector in vectors {
            let parsed = parse_signature_agent_card_value(vector.card, Some(&vector.url));
            if vector.valid {
                parsed.unwrap();
            } else {
                let error = parsed.unwrap_err().to_string();
                assert!(error.contains(&vector.error.unwrap()));
            }
        }
    }

    #[test]
    fn validates_card_constraints_and_uri_hygiene() {
        let missing_keys = parse_signature_agent_card(
            r#"{"client_id":"https://example.com/bot"}"#,
            Some("https://example.com/bot"),
        )
        .unwrap_err()
        .to_string();
        assert!(missing_keys.contains("card must contain either jwks or jwks_uri"));

        let missing_client_id = parse_signature_agent_card(
            r#"{"jwks_uri":"https://example.com/jwks.json"}"#,
            Some("https://example.com/bot"),
        )
        .unwrap_err()
        .to_string();
        assert!(missing_client_id.contains("client_id is required when card URL is known"));

        let with_ips = parse_signature_agent_card(
            r#"{"jwks_uri":"https://example.com/jwks.json","ips_uri":"https://example.com/ips.json"}"#,
            None,
        )
        .unwrap();
        assert_eq!(
            with_ips.ips_uri.as_deref(),
            Some("https://example.com/ips.json")
        );

        for bad_uri in [
            "http://example.com/ips.json",
            "https://example.com/has space",
            "https://[::1/bad",
        ] {
            let json =
                format!(r#"{{"jwks_uri":"https://example.com/jwks.json","ips_uri":"{bad_uri}"}}"#);
            assert!(
                parse_signature_agent_card(&json, None).is_err(),
                "{bad_uri}"
            );
        }
    }

    #[test]
    fn data_scheme_is_case_insensitive() {
        let card = parse_signature_agent_card(
            r#"{"jwks_uri":"https://example.com/jwks.json","logo_uri":"DATA:image/png;base64,AAAA"}"#,
            None,
        )
        .unwrap();
        assert_eq!(card.logo_uri.as_deref(), Some("DATA:image/png;base64,AAAA"));

        let error = parse_registry("DATA:application/json,{}\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("inline signature agent cards are not supported"));
    }

    #[test]
    fn contacts_need_an_rfc3986_scheme() {
        for contact in ["1x:abc", "+x:abc", "a b:c", ":abc", "mailto:"] {
            let json = format!(
                r#"{{"jwks_uri":"https://example.com/jwks.json","contacts":["{contact}"]}}"#
            );
            assert!(
                parse_signature_agent_card(&json, None).is_err(),
                "{contact}"
            );
        }
        for contact in ["mailto:bot@example.com", "tel:+1-555-0100", "x-a.b+c:d"] {
            let json = format!(
                r#"{{"jwks_uri":"https://example.com/jwks.json","contacts":["{contact}"]}}"#
            );
            parse_signature_agent_card(&json, None).unwrap();
        }
    }
}
