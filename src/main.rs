// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-Present Datadog, Inc.

mod bundle_links;
mod client;
mod dmg;
mod input;
#[cfg(target_os = "macos")]
mod script;
mod settings;
mod signer;

use crate::client::SigningServiceClient;
use crate::input::{
    PreparedEntry, PreparedInput, escape_single_line, format_error_line, format_signed_line,
    prepare_inputs, report_preflight_failures, require_matching_cert_type,
};
use crate::signer::RemoteKeyInfoSigner;
use anyhow::Context as _;
use apple_codesign::{SigningSettings, UnifiedSigner};
use clap::{Parser, Subcommand};
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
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
    /// Sign one or more Mach-O binaries, `.app` bundles, `.pkg` installers,
    /// `.dmg` disk images, or scripts and other standalone files (macOS only).
    /// The entity type is inferred from each input, the same way `rcodesign sign`
    /// does; any other regular file is signed as a standalone file.
    Sign {
        /// Paths to the unsigned Mach-O binaries, bundle directories, `.pkg`
        /// installers, `.dmg` disk images, or scripts.
        #[arg(required = true, value_name = "INPUT")]
        inputs: Vec<PathBuf>,

        /// Path to write the signed output to. Only allowed with a single
        /// input; defaults to signing each input in place.
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,

        /// Continue signing remaining inputs after an error, exiting non-zero
        /// if any input failed.
        #[arg(long = "continue")]
        continue_on_error: bool,

        /// CodeDirectory identifier for standalone Mach-O, script, and `.dmg`
        /// inputs. When given, it applies to every standalone Mach-O, script,
        /// or `.dmg` input; otherwise each input derives its own. Bundles still
        /// take their identifier from `CFBundleIdentifier` in `Info.plist`, and
        /// `.pkg` files have no identifier. See `settings::build`.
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

/// Requires that the signing-service token env var was set, surfacing
/// `token_lookup`'s absence as an actionable error instead of clap's default
/// "environment variable not found" message.
fn require_token(token_lookup: Result<String, env::VarError>) -> anyhow::Result<String> {
    token_lookup.map_err(|_| anyhow::anyhow!("{SIGNING_SERVICE_TOKEN_ENV_VAR} must be set"))
}

/// Signs a single prepared input using `settings`.
fn sign_input(
    settings: &SigningSettings<'_>,
    input: &PreparedInput,
    output: Option<&Path>,
) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    if input.kind.is_standalone() {
        return script::sign(settings, &input.path, output.unwrap_or(&input.path));
    }

    // Re-validate immediately before signing to narrow the TOCTOU window
    // between batch preflight and per-input signing.
    dmg::validate_if_dmg(&input.path)?;
    bundle_links::validate_links(&input.path)?;

    let unified_signer = UnifiedSigner::new(settings.clone());
    match output {
        Some(output) => unified_signer.sign_path(&input.path, output)?,
        None => unified_signer.sign_path_in_place(&input.path)?,
    }

    Ok(())
}

fn run() -> anyhow::Result<bool> {
    let cli = Cli::parse();
    let Command::Sign {
        inputs,
        output,
        continue_on_error,
        identifier,
        code_signature_flags,
        entitlements_xml_file,
        timestamp_url,
    } = cli.command;

    // Validate invocation-level options first, before reading the token or
    // contacting the signing service.
    if output.is_some() && inputs.len() > 1 {
        anyhow::bail!(
            "--output can only be used with a single input (got {} inputs)",
            inputs.len()
        );
    }
    let entitlements_xml = entitlements_xml_file
        .as_deref()
        .map(|path| {
            std::fs::read_to_string(path)
                .with_context(|| format!("failed to read entitlements file \"{}\"", path.display()))
        })
        .transpose()?;
    settings::validate_local_options(
        &code_signature_flags,
        entitlements_xml.as_deref(),
        &timestamp_url,
    )?;

    // Run all per-input local checks before reading the token or making any
    // network call.
    let prepared = prepare_inputs(inputs, continue_on_error, entitlements_xml.is_some())?;

    // If no inputs are ready (either a fail-fast preflight error or all inputs
    // failed under --continue), report the error(s) and exit non-zero without
    // reading the token or contacting the service.
    let Some(first_ready) = prepared.iter().find_map(|entry| match entry {
        PreparedEntry::Ready(input) => Some(input),
        PreparedEntry::Failed { .. } => None,
    }) else {
        report_preflight_failures(&prepared);
        return Ok(false);
    };

    // Any `Err` returned here comes from shared setup before the signing loop
    // runs, so surface any retained preflight errors before propagating it.
    let result = (|| -> anyhow::Result<bool> {
        let service_url = require(
            cli.service_url,
            "--service-url (or MACOS_SIGNING_SERVICE_URL) is required",
        )?;
        let cert_id = require(cli.cert_id, "--cert-id is required")?;
        let token = require_token(env::var(SIGNING_SERVICE_TOKEN_ENV_VAR))?;

        let client = SigningServiceClient::new(&service_url, &token)?;
        let certificate = client.get_certificate(&cert_id)?;
        let leaf = CapturedX509Certificate::from_pem(certificate.certificate_pem.as_bytes())?;
        require_matching_cert_type(&certificate.cert_type, &first_ready.path, first_ready.kind)?;
        let signer =
            RemoteKeyInfoSigner::new(&cert_id, leaf.clone(), certificate.key_version, client);

        let settings = settings::build(
            &signer,
            leaf,
            identifier.as_deref(),
            &code_signature_flags,
            entitlements_xml.as_deref(),
            &timestamp_url,
        )?;

        let mut all_succeeded = true;
        for entry in &prepared {
            match entry {
                PreparedEntry::Failed { path, err } => {
                    eprintln!("{}", format_error_line(path, err));
                    all_succeeded = false;
                }
                PreparedEntry::Ready(input) => {
                    match sign_input(&settings, input, output.as_deref()) {
                        Ok(()) => {
                            eprintln!("{}", format_signed_line(&input.path));
                        }
                        Err(err) => {
                            eprintln!("{}", format_error_line(&input.path, &err));
                            all_succeeded = false;
                            if !continue_on_error {
                                break;
                            }
                        }
                    }
                }
            }
        }

        Ok(all_succeeded)
    })();

    if result.is_err() {
        report_preflight_failures(&prepared);
    }
    result
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("Error: {}", escape_single_line(&format!("{err:#}")));
            ExitCode::FAILURE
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
    fn cli_parses_multiple_inputs_and_flags() {
        let cli = Cli::try_parse_from([
            "macos-code-signer",
            "--service-url",
            "https://example.test",
            "--cert-id",
            "cert",
            "sign",
            "--continue",
            "--identifier",
            "com.example.id",
            "a",
            "b",
            "c",
        ])
        .unwrap();
        let Command::Sign {
            inputs,
            output,
            continue_on_error,
            identifier,
            ..
        } = cli.command;
        assert_eq!(
            inputs,
            vec![PathBuf::from("a"), PathBuf::from("b"), PathBuf::from("c")]
        );
        assert!(output.is_none());
        assert!(continue_on_error);
        assert_eq!(identifier.as_deref(), Some("com.example.id"));
    }

    #[test]
    fn cli_parses_output_flag_with_single_input() {
        let cli = Cli::try_parse_from(["macos-code-signer", "sign", "--output", "signed/a", "a"])
            .unwrap();
        let Command::Sign {
            inputs,
            output,
            continue_on_error,
            ..
        } = cli.command;
        assert_eq!(inputs, vec![PathBuf::from("a")]);
        assert_eq!(output.as_deref(), Some(Path::new("signed/a")));
        assert!(!continue_on_error);
    }

    #[test]
    fn cli_rejects_sign_with_no_inputs() {
        assert!(Cli::try_parse_from(["macos-code-signer", "sign"]).is_err());
    }
}
