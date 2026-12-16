// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-Present Datadog, Inc.

use base64::Engine as _;
use reqwest::StatusCode;
use reqwest::blocking::{Client, Response};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use url::{Host, Url};

/// How long to wait for a single request to macos-signing-service before
/// giving up, so a hung connection can't block the CLI forever.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Replacement text for occurrences of the authorization value in error messages.
const REDACTED: &str = "[REDACTED]";

/// The public leaf certificate for a signing certificate, as returned by
/// `GET /signer/macos/certificates/{cert_id}`. The issuing chain is not part of this
/// response — `settings::build` resolves it itself from the leaf, via
/// `apple_codesign`'s `chain_apple_certificates()`.
#[derive(Debug, Clone, Deserialize)]
pub struct Certificate {
    /// PEM-encoded leaf certificate.
    pub certificate_pem: String,
    /// Which kind of Developer ID certificate this is: `"application"` (Mach-O
    /// binaries, bundles, `.dmg`) or `"installer"` (`.pkg`). Callers must
    /// check this against the artifact they're signing before proceeding —
    /// macOS rejects a signature made with the wrong certificate type.
    pub cert_type: String,
    /// The Vault Transit key version whose public key corresponds to
    /// `certificate_pem`'s public key. Pass this back as `sign_digest`'s
    /// `key_version` argument as a freshness precondition: macos-signing-service
    /// rejects the sign request with 409 Conflict if the certificate has
    /// since been rotated to a different key version, rather than silently
    /// signing with a key that no longer matches it.
    pub key_version: i64,
}

/// A signature produced over a caller-supplied digest, as returned by
/// `POST /signer/macos/certificates/{cert_id}/sign`.
#[derive(Debug, Clone, Deserialize)]
pub struct DigestSignature {
    /// Base64-encoded raw PKCS#1v1.5 signature bytes.
    pub signature: String,
}

#[derive(Debug, Serialize)]
struct SignDigestRequest<'a> {
    digest: &'a str,
    /// Freshness precondition, not a key selector; see `Certificate::key_version`.
    #[serde(skip_serializing_if = "Option::is_none")]
    key_version: Option<i64>,
}

/// Speaks to macos-signing-service's JSON:API-shaped HTTP surface on behalf
/// of a caller holding a pre-fetched OIDC token from an issuer
/// macos-signing-service trusts.
pub struct SigningServiceClient {
    http: Client,
    base_url: Url,
    oidc_token: String,
}

impl SigningServiceClient {
    /// Builds a client against `base_url`, authenticated with `oidc_token`.
    ///
    /// `base_url` must be HTTPS, unless it points at a local loopback
    /// address (to allow testing against a local mock server): plaintext
    /// HTTP would otherwise leak `oidc_token` to anyone on the network path.
    pub fn new(base_url: &str, oidc_token: &str) -> anyhow::Result<Self> {
        let base_url = Self::parse_base_url(base_url)?;

        // Disable redirects: reqwest keeps the Authorization header on a same-host
        // redirect, which would leak `oidc_token` if an HTTPS endpoint ever
        // redirected to plaintext HTTP.
        let http = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        Ok(Self {
            http,
            base_url,
            oidc_token: oidc_token.to_owned(),
        })
    }

    /// Fetches the public leaf certificate for `cert_id`.
    pub fn get_certificate(&self, cert_id: &str) -> anyhow::Result<Certificate> {
        let response = self
            .http
            .get(self.certificate_url(cert_id, &[])?)
            .bearer_auth(&self.oidc_token)
            .send()?;

        self.attributes(self.body(response)?)
    }

    /// Signs `digest` (raw bytes, not base64) with `cert_id`'s private key,
    /// returning the raw signature bytes. `key_version`, when supplied, pins
    /// the request to the key version the caller last observed from
    /// `get_certificate`; see `Certificate::key_version`.
    pub fn sign_digest(
        &self,
        cert_id: &str,
        digest: &[u8],
        key_version: Option<i64>,
    ) -> anyhow::Result<Vec<u8>> {
        let url = self.certificate_url(cert_id, &["sign"])?;
        let request = SignDigestRequest {
            digest: &base64::engine::general_purpose::STANDARD.encode(digest),
            key_version,
        };

        let response = self
            .http
            .post(url)
            .bearer_auth(&self.oidc_token)
            .json(&request)
            .send()?;

        if response.status() == StatusCode::CONFLICT {
            anyhow::bail!(
                "macos-signing-service rejected signing for \"{cert_id}\": the certificate was \
                 rotated since it was fetched; re-fetch the certificate and retry"
            );
        }

        let signature: DigestSignature = self.attributes(self.body(response)?)?;

        Ok(base64::engine::general_purpose::STANDARD.decode(signature.signature)?)
    }

    /// Extracts and deserializes the `data.attributes` object of a JSON:API
    /// envelope into `T`.
    fn attributes<T: DeserializeOwned>(&self, body: Value) -> anyhow::Result<T> {
        let attributes = body
            .get("data")
            .and_then(|data| data.get("attributes"))
            .ok_or_else(|| anyhow::anyhow!("response is missing data.attributes"))?;

        serde_json::from_value(attributes.clone()).map_err(|err| {
            anyhow::anyhow!(
                "macos-signing-service returned unexpected attributes: {}",
                Self::redact_token(&err.to_string(), &self.oidc_token)
            )
        })
    }

    /// Returns `response`'s parsed JSON body, or an error including the
    /// response text with the authorization value redacted (unlike
    /// `error_for_status`, which discards the body).
    fn body(&self, response: Response) -> anyhow::Result<Value> {
        let status = response.status();
        let text = response.text()?;

        if !status.is_success() {
            let text = Self::redact_token(&text, &self.oidc_token);
            anyhow::bail!("macos-signing-service returned {status}: {text}");
        }

        serde_json::from_str(&text).map_err(|err| {
            anyhow::anyhow!(
                "macos-signing-service returned invalid JSON: {}",
                Self::redact_token(&err.to_string(), &self.oidc_token)
            )
        })
    }

    /// Replaces every occurrence of `token` (and a preceding `Bearer ` scheme
    /// prefix, matched ASCII case-insensitively) with [`REDACTED`]. Returns
    /// `text` unchanged when `token` is empty.
    fn redact_token(text: &str, token: &str) -> String {
        if token.is_empty() {
            return text.to_owned();
        }

        const BEARER_PREFIX: &[u8] = b"bearer ";
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;

        for (start, _) in text.match_indices(token) {
            let prefix = &text[cursor..start];
            let redact_start = if prefix.len() >= BEARER_PREFIX.len()
                && prefix.as_bytes()[prefix.len() - BEARER_PREFIX.len()..]
                    .eq_ignore_ascii_case(BEARER_PREFIX)
            {
                start - BEARER_PREFIX.len()
            } else {
                start
            };
            out.push_str(&text[cursor..redact_start]);
            out.push_str(REDACTED);
            cursor = start + token.len();
        }

        out.push_str(&text[cursor..]);
        out
    }

    /// Returns `{base_url}/signer/macos/certificates/{cert_id}/{suffix...}`,
    /// with `cert_id` as exactly one percent-encoded path segment.
    ///
    /// `cert_id` can't change the authority, query, fragment or path depth:
    /// `%`, `?`, `#` and other reserved bytes are percent-encoded, so a
    /// server that decodes the path once sees the ID verbatim. IDs that
    /// would be ambiguous after that one decode are rejected instead:
    /// empty, `.`, `..` (dot segments), `/` and `\\` (separators, often
    /// decoded or normalized by proxies) and control characters. A server
    /// or proxy that decodes the path more than once is not defended.
    fn certificate_url(&self, cert_id: &str, suffix: &[&str]) -> anyhow::Result<Url> {
        Self::validate_cert_id(cert_id)?;

        let mut url = self.base_url.clone();
        url.path_segments_mut()
            .map_err(|()| anyhow::anyhow!("service URL can't have a path"))?
            .pop_if_empty()
            .extend(["signer", "macos", "certificates", cert_id])
            .extend(suffix);

        Ok(url)
    }

    /// Rejects certificate IDs that can't be sent as a single unambiguous
    /// path segment; see [`Self::certificate_url`].
    fn validate_cert_id(cert_id: &str) -> anyhow::Result<()> {
        if cert_id.is_empty() {
            anyhow::bail!("certificate ID must not be empty");
        }
        if cert_id == "." || cert_id == ".." {
            anyhow::bail!("certificate ID {cert_id:?} is a dot path segment");
        }
        if cert_id.contains(['/', '\\']) || cert_id.chars().any(char::is_control) {
            anyhow::bail!(
                "certificate ID {cert_id:?} must not contain path separators or control characters"
            );
        }
        Ok(())
    }

    /// Parses `base_url` and rejects it unless it is HTTPS or targets a
    /// local loopback address; see [`Self::new`]. Also rejects credentials,
    /// a query or a fragment, which request paths would otherwise be
    /// appended around ambiguously. A path prefix is kept, with or without
    /// trailing slashes.
    fn parse_base_url(base_url: &str) -> anyhow::Result<Url> {
        let mut parsed = Url::parse(base_url)
            .map_err(|err| anyhow::anyhow!("\"{base_url}\" is not a valid URL: {err}"))?;

        if parsed.cannot_be_a_base()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            anyhow::bail!(
                "\"{base_url}\" must be a plain service URL, without credentials, query or fragment"
            );
        }

        let trimmed = parsed.path().trim_end_matches('/').to_owned();
        parsed.set_path(&trimmed);

        if parsed.scheme() == "https" {
            return Ok(parsed);
        }

        let is_loopback = match parsed.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            Some(Host::Domain(domain)) => domain == "localhost",
            None => false,
        };

        if is_loopback {
            return Ok(parsed);
        }

        anyhow::bail!(
            "\"{base_url}\" must use HTTPS: macos-signing-service requires an encrypted \
             connection so the OIDC bearer token isn't sent in plaintext"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn get_certificate_parses_jsonapi_envelope() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/signer/macos/certificates/cert1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "type": "certificate",
                    "id": "cert1",
                    "attributes": {
                        "certificate_pem": "leaf-pem",
                        "cert_type": "application",
                        "not_after": "2030-01-01T00:00:00Z",
                        "key_version": 2,
                    },
                },
            })))
            .mount(&server)
            .await;

        let base_url = server.uri();
        let certificate = tokio::task::spawn_blocking(move || {
            SigningServiceClient::new(&base_url, "token")
                .unwrap()
                .get_certificate("cert1")
        })
        .await
        .unwrap()
        .unwrap();

        assert_eq!(certificate.certificate_pem, "leaf-pem");
        assert_eq!(certificate.cert_type, "application");
        assert_eq!(certificate.key_version, 2);
    }

    #[tokio::test]
    async fn sign_digest_sends_base64_digest_and_key_version_and_decodes_response() {
        let server = MockServer::start().await;
        let digest = b"fixed-size-sha256-digest-------";
        let signature = b"raw-signature-bytes";

        Mock::given(method("POST"))
            .and(path("/signer/macos/certificates/cert1/sign"))
            .and(body_json(json!({
                "digest": base64::engine::general_purpose::STANDARD.encode(digest),
                "key_version": 2,
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "type": "signature",
                    "id": "cert1",
                    "attributes": {
                        "signature": base64::engine::general_purpose::STANDARD.encode(signature),
                        "key_version": 2,
                    },
                },
            })))
            .mount(&server)
            .await;

        let base_url = server.uri();
        let digest = digest.to_vec();
        let result = tokio::task::spawn_blocking(move || {
            SigningServiceClient::new(&base_url, "token")
                .unwrap()
                .sign_digest("cert1", &digest, Some(2))
        })
        .await
        .unwrap()
        .unwrap();

        assert_eq!(result, signature);
    }

    #[tokio::test]
    async fn sign_digest_omits_key_version_when_not_pinned() {
        let server = MockServer::start().await;
        let digest = b"fixed-size-sha256-digest-------";
        let signature = b"raw-signature-bytes";

        Mock::given(method("POST"))
            .and(path("/signer/macos/certificates/cert1/sign"))
            .and(body_json(json!({
                "digest": base64::engine::general_purpose::STANDARD.encode(digest),
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "type": "signature",
                    "id": "cert1",
                    "attributes": {
                        "signature": base64::engine::general_purpose::STANDARD.encode(signature),
                        "key_version": 1,
                    },
                },
            })))
            .mount(&server)
            .await;

        let base_url = server.uri();
        let digest = digest.to_vec();
        let result = tokio::task::spawn_blocking(move || {
            SigningServiceClient::new(&base_url, "token")
                .unwrap()
                .sign_digest("cert1", &digest, None)
        })
        .await
        .unwrap()
        .unwrap();

        assert_eq!(result, signature);
    }

    #[test]
    fn new_rejects_non_https_urls_other_than_loopback() {
        let err = match SigningServiceClient::new("http://signing.example.com", "token") {
            Ok(_) => panic!("expected a non-HTTPS, non-loopback URL to be rejected"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("HTTPS"));
    }

    #[test]
    fn new_accepts_http_to_loopback_for_local_testing() {
        assert!(SigningServiceClient::new("http://127.0.0.1:8080", "token").is_ok());
        assert!(SigningServiceClient::new("http://localhost:8080", "token").is_ok());
    }

    #[tokio::test]
    async fn sign_digest_reports_a_stale_key_version_clearly() {
        let server = MockServer::start().await;
        let digest = b"fixed-size-sha256-digest-------";

        Mock::given(method("POST"))
            .and(path("/signer/macos/certificates/cert1/sign"))
            .respond_with(ResponseTemplate::new(409))
            .mount(&server)
            .await;

        let base_url = server.uri();
        let digest = digest.to_vec();
        let err = tokio::task::spawn_blocking(move || {
            SigningServiceClient::new(&base_url, "token")
                .unwrap()
                .sign_digest("cert1", &digest, Some(1))
        })
        .await
        .unwrap()
        .unwrap_err();

        assert!(err.to_string().contains("rotated"));
    }

    /// Calls `get_certificate` and `sign_digest` for `cert_id` against a
    /// catch-all mock at `server_path`, returning each call's outcome and
    /// the raw path and query of every request the server received.
    async fn route(server_path: &str, cert_id: &str) -> (bool, bool, Vec<String>) {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let base_url = format!("{}{server_path}", server.uri());
        let cert_id = cert_id.to_owned();
        let (get_rejected, sign_rejected) = tokio::task::spawn_blocking(move || {
            let client = SigningServiceClient::new(&base_url, "token").unwrap();
            let get = client.get_certificate(&cert_id).unwrap_err().to_string();
            let sign = client
                .sign_digest(&cert_id, b"digest", None)
                .unwrap_err()
                .to_string();
            (!get.contains("500"), !sign.contains("500"))
        })
        .await
        .unwrap();

        let requests = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .map(|request| {
                let mut target = format!("{} {}", request.method, request.url.path());
                if let Some(query) = request.url.query() {
                    target.push('?');
                    target.push_str(query);
                }
                target
            })
            .collect();

        (get_rejected, sign_rejected, requests)
    }

    #[tokio::test]
    async fn cert_ids_are_sent_as_one_encoded_path_segment() {
        for (cert_id, encoded) in [
            ("cert1", "cert1"),
            ("my_cert-1.v2~", "my_cert-1.v2~"),
            ("a?b=c", "a%3Fb=c"),
            ("a#frag", "a%23frag"),
            ("%2e%2e", "%252e%252e"),
            ("..%2Fadmin", "..%252Fadmin"),
            ("...", "..."),
            ("a b", "a%20b"),
        ] {
            let (get_rejected, sign_rejected, requests) = route("", cert_id).await;
            assert!(!get_rejected && !sign_rejected, "{cert_id:?} was rejected");
            assert_eq!(
                requests,
                [
                    format!("GET /signer/macos/certificates/{encoded}"),
                    format!("POST /signer/macos/certificates/{encoded}/sign"),
                ],
                "{cert_id:?}"
            );
        }
    }

    #[tokio::test]
    async fn ambiguous_cert_ids_are_rejected_without_any_request() {
        for cert_id in ["", ".", "..", "a/b", "../x", "a\\b", "a\nb", "a\0b"] {
            let (get_rejected, sign_rejected, requests) = route("", cert_id).await;
            assert!(get_rejected && sign_rejected, "{cert_id:?} was accepted");
            assert!(requests.is_empty(), "{cert_id:?} sent {requests:?}");
        }
    }

    #[tokio::test]
    async fn base_url_path_prefix_is_kept_with_or_without_trailing_slash() {
        for (prefix, expected) in [
            ("", ""),
            ("/", ""),
            ("/api", "/api"),
            ("/api/", "/api"),
            ("/a/b/", "/a/b"),
            ("//", ""),
            ("/api//", "/api"),
            ("/api///", "/api"),
        ] {
            let (_, _, requests) = route(prefix, "cert1").await;
            assert_eq!(
                requests,
                [
                    format!("GET {expected}/signer/macos/certificates/cert1"),
                    format!("POST {expected}/signer/macos/certificates/cert1/sign"),
                ],
                "{prefix:?}"
            );
        }
    }

    #[test]
    fn new_rejects_base_urls_with_credentials_query_or_fragment() {
        for base_url in [
            "https://user@signing.example.com",
            "https://user:pass@signing.example.com",
            "https://signing.example.com/?x=1",
            "https://signing.example.com/#frag",
        ] {
            assert!(
                SigningServiceClient::new(base_url, "token").is_err(),
                "{base_url} was accepted"
            );
        }
    }

    async fn get_certificate_error(token: &str, response: ResponseTemplate) -> String {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/signer/macos/certificates/cert1"))
            .respond_with(response)
            .mount(&server)
            .await;

        let base_url = server.uri();
        let token = token.to_owned();
        tokio::task::spawn_blocking(move || {
            SigningServiceClient::new(&base_url, &token)
                .unwrap()
                .get_certificate("cert1")
                .unwrap_err()
                .to_string()
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn error_text_omits_authorization_value() {
        let token = "example-oidc-token-12345";

        let single = get_certificate_error(
            token,
            ResponseTemplate::new(401).set_body_string(format!("rejected: {token}")),
        )
        .await;
        assert!(!single.contains(token), "{single}");
        assert!(single.contains("rejected: [REDACTED]"), "{single}");

        let repeated = get_certificate_error(
            token,
            ResponseTemplate::new(403).set_body_string(format!("first {token}, second {token}")),
        )
        .await;
        assert!(!repeated.contains(token), "{repeated}");
        assert!(
            repeated.contains("first [REDACTED], second [REDACTED]"),
            "{repeated}"
        );

        let bearer = get_certificate_error(
            token,
            ResponseTemplate::new(401)
                .set_body_string(format!("Authorization: Bearer {token} / bearer {token}")),
        )
        .await;
        assert!(!bearer.contains(token), "{bearer}");
        assert!(!bearer.contains("Bearer"), "{bearer}");
        assert!(!bearer.contains("bearer"), "{bearer}");
        assert!(
            bearer.contains("Authorization: [REDACTED] / [REDACTED]"),
            "{bearer}"
        );

        let json_body = get_certificate_error(
            token,
            ResponseTemplate::new(500).set_body_json(json!({
                "error": format!("invalid credential {token}"),
                "header": format!("Bearer {token}"),
            })),
        )
        .await;
        assert!(!json_body.contains(token), "{json_body}");
        assert!(!json_body.contains("Bearer"), "{json_body}");
        assert!(json_body.contains("[REDACTED]"), "{json_body}");

        // Multi-byte UTF-8 text before a Bearer prefix or token is preserved cleanly.
        let utf8_before_bearer = get_certificate_error(
            token,
            ResponseTemplate::new(500)
                .set_body_string(format!("ééééBearer {token} and éééé{token}")),
        )
        .await;
        assert_eq!(
            utf8_before_bearer,
            "macos-signing-service returned 500 Internal Server Error: éééé[REDACTED] and éééé[REDACTED]"
        );

        // sign_digest non-409 errors go through the same redaction path.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/signer/macos/certificates/cert1/sign"))
            .respond_with(
                ResponseTemplate::new(500)
                    .set_body_string(format!("sign failed for Bearer {token}")),
            )
            .mount(&server)
            .await;
        let base_url = server.uri();
        let sign_err = tokio::task::spawn_blocking(move || {
            SigningServiceClient::new(&base_url, token)
                .unwrap()
                .sign_digest("cert1", b"fixed-size-sha256-digest-------", Some(1))
                .unwrap_err()
                .to_string()
        })
        .await
        .unwrap();
        assert!(!sign_err.contains(token), "{sign_err}");
        assert!(!sign_err.contains("Bearer"), "{sign_err}");
        assert!(
            sign_err.contains("sign failed for [REDACTED]"),
            "{sign_err}"
        );
    }

    #[tokio::test]
    async fn empty_token_leaves_short_error_text_unchanged() {
        let err = get_certificate_error(
            "",
            ResponseTemplate::new(401).set_body_string("Bearer missing credential"),
        )
        .await;

        assert_eq!(
            err,
            "macos-signing-service returned 401 Unauthorized: Bearer missing credential"
        );
    }

    #[tokio::test]
    async fn short_error_text_and_conflict_message_are_unchanged() {
        let err = get_certificate_error(
            "token",
            ResponseTemplate::new(401).set_body_string("unauthorized"),
        )
        .await;
        assert_eq!(
            err,
            "macos-signing-service returned 401 Unauthorized: unauthorized"
        );

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/signer/macos/certificates/cert1/sign"))
            .respond_with(ResponseTemplate::new(409).set_body_string("rotated with token-value"))
            .mount(&server)
            .await;

        let base_url = server.uri();
        let conflict = tokio::task::spawn_blocking(move || {
            SigningServiceClient::new(&base_url, "token-value")
                .unwrap()
                .sign_digest("cert1", b"fixed-size-sha256-digest-------", Some(1))
                .unwrap_err()
                .to_string()
        })
        .await
        .unwrap();

        assert_eq!(
            conflict,
            "macos-signing-service rejected signing for \"cert1\": the certificate was rotated \
             since it was fetched; re-fetch the certificate and retry"
        );
    }

    #[tokio::test]
    async fn json_parse_errors_omit_authorization_value() {
        let token = "example-oidc-token-67890";

        // Non-JSON 200 response carrying a token-bearing body.
        let non_json_body = format!("<html>Bearer {token}</html>");
        let non_json_err = get_certificate_error(
            token,
            ResponseTemplate::new(200).set_body_string(non_json_body),
        )
        .await;
        assert!(non_json_err.contains("invalid JSON"), "{non_json_err}");
        assert!(!non_json_err.contains(token), "{non_json_err}");

        // JSON response whose typed attribute deserialization echoes a
        // token-bearing field value.
        let attr_err = get_certificate_error(
            token,
            ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "type": "certificate",
                    "id": "cert1",
                    "attributes": {
                        "certificate_pem": "leaf-pem",
                        "cert_type": "application",
                        "key_version": format!("Bearer {token}"),
                    },
                },
            })),
        )
        .await;
        assert!(attr_err.contains("unexpected attributes"), "{attr_err}");
        assert!(!attr_err.contains(token), "{attr_err}");
        assert!(!attr_err.contains("Bearer"), "{attr_err}");
        assert!(attr_err.contains("[REDACTED]"), "{attr_err}");
    }

    #[test]
    fn reqwest_errors_omit_authorization_value() {
        let token = "example-oidc-token-reqwest";

        // Transport error against an unbound local port.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let transport_err = SigningServiceClient::new(&format!("http://{addr}"), token)
            .unwrap()
            .get_certificate("cert1")
            .unwrap_err()
            .to_string();
        assert!(!transport_err.contains(token), "{transport_err}");

        // Invalid header value error from a token containing a newline.
        let bad_token = "example-oidc-token\nsecond-line";
        let header_err = SigningServiceClient::new(&format!("http://{addr}"), bad_token)
            .unwrap()
            .get_certificate("cert1")
            .unwrap_err()
            .to_string();
        assert!(!header_err.contains("example-oidc-token"), "{header_err}");
        assert!(!header_err.contains("second-line"), "{header_err}");
    }
}
