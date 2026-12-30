// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-Present Datadog, Inc.

mod bundle;
mod bundle_links;
mod client;
mod dmg;
mod macho;
#[cfg(target_os = "macos")]
mod script;
mod settings;
mod signer;

use crate::client::SigningServiceClient;
use crate::settings::PreserveMetadata;
use crate::signer::RemoteKeyInfoSigner;
use apple_codesign::{PathType, UnifiedSigner};
use clap::{Parser, Subcommand};
use std::env;
use std::path::{Path, PathBuf};
use x509_certificate::CapturedX509Certificate;

/// Token is env-var only (never a flag) so it can't leak via shell history or `ps`.
const SIGNING_SERVICE_TOKEN_ENV_VAR: &str = "MACOS_SIGNING_SERVICE_TOKEN";

/// Signs macOS artifacts using a Developer ID certificate whose private key
/// is held by macos-signing-service; only digests and signatures cross the
/// network.
#[derive(Parser)]
struct Cli {
    /// Base URL of macos-signing-service, e.g. `https://macos-signing-service.example`.
    // clap forbids combining `global` with `required`, so this can't be a
    // plain `String` despite always being needed — presence is checked by
    // hand in `main` instead, once the subcommand has also been parsed.
    #[arg(long, env = "MACOS_SIGNING_SERVICE_URL", global = true)]
    service_url: Option<String>,

    /// ID of the certificate to sign with, as registered with macos-signing-service.
    #[arg(long, global = true)]
    cert_id: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign a Mach-O binary, `.app` bundle, `.pkg` installer, `.dmg` disk
    /// image, or a script or other standalone file (macOS only). The entity
    /// type is inferred from `input`, the same way `rcodesign sign` does;
    /// any other regular file is signed as a standalone file.
    Sign {
        /// Path to the unsigned Mach-O binary, bundle directory, `.pkg`, `.dmg`,
        /// or script.
        input: PathBuf,
        /// Path to write the signed output to. Defaults to signing `input` in place.
        output: Option<PathBuf>,
        /// CodeDirectory identifier for a standalone Mach-O, script or `.dmg`;
        /// no effect on bundles or `.pkg`. See `settings::build`.
        #[arg(long)]
        identifier: Option<String>,

        /// Code signature flag to set, e.g. `runtime` for the hardened
        /// runtime. May be repeated. Valid values: host, hard, kill,
        /// expires, library, runtime, linker-signed.
        #[arg(long = "code-signature-flags", value_name = "FLAG")]
        code_signature_flags: Vec<String>,

        /// Path to an XML plist file containing entitlements to embed in
        /// the signature.
        #[arg(long = "entitlements-xml-file", value_name = "PATH")]
        entitlements_xml_file: Option<PathBuf>,

        /// Metadata categories to preserve from an existing non-linker-signed
        /// Mach-O signature. Accepts a comma-separated list and may be
        /// repeated. Only supported for Mach-O binaries and bundles.
        #[arg(
            long = "preserve-metadata",
            value_name = "CATEGORY",
            value_delimiter = ','
        )]
        preserve_metadata: Vec<PreserveMetadata>,

        /// URL of the RFC 3161 time-stamp server to use, or `none` to sign
        /// without a secure timestamp. Mirrors `rcodesign sign`'s
        /// `--timestamp-url`.
        #[arg(long = "timestamp-url", default_value = settings::DEFAULT_TIMESTAMP_URL)]
        timestamp_url: String,
    },
}

/// Requires that `value` was supplied, since `global = true` prevents clap
/// from enforcing that itself (see `service_url`/`cert_id`'s doc comments on
/// `Cli`).
fn require<T>(value: Option<T>, message: &'static str) -> anyhow::Result<T> {
    value.ok_or_else(|| anyhow::anyhow!(message))
}

/// Requires that `cert_type` (from `Certificate::cert_type`) matches the kind
/// of Developer ID certificate `input` needs: `.pkg` installers need an
/// "installer" certificate, everything else (Mach-O binaries, bundles,
/// `.dmg`, scripts and other standalone files) needs an "application"
/// certificate. `is_standalone` (from `is_standalone_file`) wins over the
/// extension, so a script named `*.pkg` still needs an "application"
/// certificate. macOS rejects a signature made with the wrong certificate
/// type, so this is checked up front rather than surfacing as a confusing
/// failure later.
fn require_matching_cert_type(
    cert_type: &str,
    input: &Path,
    is_standalone: bool,
) -> anyhow::Result<()> {
    let is_pkg = !is_standalone
        && input
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("pkg"));
    let expected = if is_pkg { "installer" } else { "application" };

    if cert_type != expected {
        anyhow::bail!(
            "cert-id's certificate type is \"{cert_type}\", but signing \"{}\" requires an \
             \"{expected}\" certificate",
            input.display()
        );
    }

    Ok(())
}

/// Whether `input` is a regular file that is not a Mach-O, `.dmg`, `.pkg`
/// or zip: a script or other file whose signature goes in extended
/// attributes. Zip archives stay rejected, as `rcodesign` can't sign them.
fn is_standalone_file_for_type(input: &Path, path_type: PathType) -> bool {
    input.is_file() && path_type == PathType::Other
}

/// Rejects `--preserve-metadata` for artifact types other than Mach-O binaries
/// and bundles, before any token lookup or network request.
fn validate_preserve_metadata(
    preserve_metadata: &[PreserveMetadata],
    path_type: PathType,
) -> anyhow::Result<()> {
    if !preserve_metadata.is_empty() && !matches!(path_type, PathType::MachO | PathType::Bundle) {
        anyhow::bail!("--preserve-metadata is only supported for Mach-O binaries and bundles");
    }
    Ok(())
}

/// Requires that the signing-service token env var was set, surfacing
/// `token_lookup`'s absence as an actionable error instead of clap's default
/// "environment variable not found" message.
fn require_token(token_lookup: Result<String, env::VarError>) -> anyhow::Result<String> {
    token_lookup.map_err(|_| anyhow::anyhow!("{SIGNING_SERVICE_TOKEN_ENV_VAR} must be set"))
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let Command::Sign {
        input,
        output,
        identifier,
        code_signature_flags,
        entitlements_xml_file,
        preserve_metadata,
        timestamp_url,
    } = cli.command;

    // Checked first, so this fails without a token or any network call.
    let path_type = PathType::from_path(&input)?;
    let is_standalone = is_standalone_file_for_type(&input, path_type);
    #[cfg(not(target_os = "macos"))]
    if is_standalone {
        anyhow::bail!(
            "signing \"{}\" requires macOS: scripts and other non-Mach-O files are signed with \
             com.apple.cs.* extended attributes, which only macOS supports",
            input.display()
        );
    }
    validate_preserve_metadata(&preserve_metadata, path_type)?;
    let preserve_metadata =
        PreserveMetadata::expand(&preserve_metadata, path_type == PathType::Bundle);
    dmg::validate_if_dmg(&input)?;

    let service_url = require(
        cli.service_url,
        "--service-url (or MACOS_SIGNING_SERVICE_URL) is required",
    )?;
    let cert_id = require(cli.cert_id, "--cert-id is required")?;
    let token = require_token(env::var(SIGNING_SERVICE_TOKEN_ENV_VAR))?;

    let client = SigningServiceClient::new(&service_url, &token)?;
    let certificate = client.get_certificate(&cert_id)?;
    let leaf = CapturedX509Certificate::from_pem(certificate.certificate_pem.as_bytes())?;
    let signer = RemoteKeyInfoSigner::new(&cert_id, leaf.clone(), certificate.key_version, client);

    require_matching_cert_type(&certificate.cert_type, &input, is_standalone)?;

    let entitlements_xml = entitlements_xml_file
        .map(std::fs::read_to_string)
        .transpose()?;
    let settings = settings::build(
        &signer,
        leaf,
        identifier.as_deref(),
        &code_signature_flags,
        entitlements_xml.as_deref(),
        &preserve_metadata,
        &timestamp_url,
    )?;

    #[cfg(target_os = "macos")]
    if is_standalone {
        return script::sign(&settings, &input, output.as_deref().unwrap_or(&input));
    }

    bundle_links::validate_links(&input)?;

    let destination = output.as_deref().unwrap_or(&input);
    match path_type {
        PathType::MachO => macho::sign_macho(settings, &input, destination, &preserve_metadata),
        PathType::Bundle => bundle::sign_bundle(settings, &input, destination, &preserve_metadata),
        _ => {
            UnifiedSigner::new(settings).sign_path(&input, destination)?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_rejects_missing() {
        let err = require::<String>(None, "value is required").unwrap_err();
        assert_eq!(err.to_string(), "value is required");
    }

    #[test]
    fn require_accepts_present() {
        let value = require(Some("value"), "unused").unwrap();
        assert_eq!(value, "value");
    }

    #[test]
    fn require_token_rejects_missing() {
        let err = require_token(Err(env::VarError::NotPresent)).unwrap_err();
        assert!(err.to_string().contains(SIGNING_SERVICE_TOKEN_ENV_VAR));
    }

    #[test]
    fn require_token_accepts_present() {
        let token = require_token(Ok("secret-token".to_string())).unwrap();
        assert_eq!(token, "secret-token");
    }

    #[test]
    fn is_standalone_file_accepts_a_script() {
        let dir = tempfile::TempDir::new().unwrap();
        let script = dir.path().join("hello.sh");
        std::fs::write(&script, "#!/bin/sh\necho hello\n").unwrap();

        let path_type = PathType::from_path(&script).unwrap();
        assert!(is_standalone_file_for_type(&script, path_type));
    }

    #[test]
    fn is_standalone_file_rejects_other_paths() {
        let dir = tempfile::TempDir::new().unwrap();
        let zip = dir.path().join("archive.zip");
        std::fs::write(&zip, b"PK\x03\x04").unwrap();
        let missing = dir.path().join("missing");

        for path in [dir.path(), missing.as_path(), zip.as_path()] {
            assert!(!is_standalone_file_for_type(
                path,
                PathType::from_path(path).unwrap()
            ));
        }
    }

    #[test]
    fn cli_parses_and_rejects_preserve_metadata_flags() {
        let parse = |extra: &[&str]| {
            let mut args = vec![
                "macos-code-signer",
                "--service-url",
                "https://signing.example",
                "--cert-id",
                "cert1",
                "sign",
            ];
            args.extend_from_slice(extra);
            args.push("tool");
            Cli::try_parse_from(args).map(|cli| {
                let Command::Sign {
                    preserve_metadata, ..
                } = cli.command;
                preserve_metadata
            })
        };

        assert_eq!(
            parse(&[
                "--preserve-metadata=identifier,entitlements,flags",
                "--preserve-metadata",
                "runtime,launch-constraints",
                "--preserve-metadata=library-constraints",
            ])
            .unwrap(),
            PreserveMetadata::ALL.to_vec()
        );
        assert_eq!(
            parse(&["--preserve-metadata", "all"]).unwrap(),
            vec![PreserveMetadata::All]
        );
        let err = parse(&["--preserve-metadata=requirements"])
            .expect_err("unknown --preserve-metadata category should be rejected");
        assert!(err.to_string().contains("requirements"));
    }

    #[test]
    fn validate_preserve_metadata_allows_macho_and_bundle_and_rejects_other_types() {
        let preserve = [PreserveMetadata::Flags];

        for allowed in [PathType::Other, PathType::Dmg, PathType::Xar] {
            assert!(validate_preserve_metadata(&[], allowed).is_ok());
        }
        for supported in [PathType::MachO, PathType::Bundle] {
            assert!(validate_preserve_metadata(&preserve, supported).is_ok());
        }
        for unsupported in [PathType::Other, PathType::Dmg, PathType::Xar, PathType::Zip] {
            let err = validate_preserve_metadata(&preserve, unsupported).unwrap_err();
            assert!(
                err.to_string().contains(
                    "--preserve-metadata is only supported for Mach-O binaries and bundles"
                )
            );
        }
    }

    #[test]
    fn require_matching_cert_type_accepts_application_cert_for_non_pkg() {
        assert!(
            require_matching_cert_type("application", &PathBuf::from("hello.app"), false).is_ok()
        );
    }

    #[test]
    fn require_matching_cert_type_accepts_installer_cert_for_pkg() {
        assert!(
            require_matching_cert_type("installer", &PathBuf::from("hello.pkg"), false).is_ok()
        );
    }

    #[test]
    fn require_matching_cert_type_rejects_application_cert_for_pkg() {
        let err = require_matching_cert_type("application", &PathBuf::from("hello.pkg"), false)
            .unwrap_err();
        assert!(err.to_string().contains("installer"));
    }

    #[test]
    fn require_matching_cert_type_requires_application_cert_for_a_standalone_pkg() {
        let input = PathBuf::from("fake.pkg");

        assert!(require_matching_cert_type("application", &input, true).is_ok());
        let err = require_matching_cert_type("installer", &input, true).unwrap_err();
        assert!(err.to_string().contains("application"));
    }

    #[test]
    fn require_matching_cert_type_rejects_installer_cert_for_non_pkg() {
        let err = require_matching_cert_type("installer", &PathBuf::from("hello.app"), false)
            .unwrap_err();
        assert!(err.to_string().contains("application"));
    }
}
