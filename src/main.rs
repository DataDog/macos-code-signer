// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-Present Datadog, Inc.

mod bundle_links;
mod client;
mod dmg;
#[cfg(target_os = "macos")]
mod script;
mod settings;
mod signer;

use crate::client::SigningServiceClient;
use crate::signer::RemoteKeyInfoSigner;
use apple_codesign::{PathType, SigningSettings, UnifiedSigner};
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

/// An input path that has passed all local pre-signing checks.
struct PreparedInput {
    path: PathBuf,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    is_standalone: bool,
    expected_cert_type: &'static str,
}

/// Outcome of local preflight checks for one input path.
enum PreparedEntry {
    Ready(PreparedInput),
    Failed { path: PathBuf, err: anyhow::Error },
}

/// Kind of Developer ID certificate `input` needs: `.pkg` installers need an
/// "installer" certificate, everything else (Mach-O binaries, bundles,
/// `.dmg`, scripts and other standalone files) needs an "application"
/// certificate. `is_standalone` (from `is_standalone_file`) wins over the
/// extension, so a script named `*.pkg` still needs an "application"
/// certificate.
fn expected_cert_type(input: &Path, is_standalone: bool) -> &'static str {
    let is_pkg = !is_standalone
        && input
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("pkg"));
    if is_pkg { "installer" } else { "application" }
}

/// Requires that all valid inputs need the same certificate type. Rejects mixed
/// batches (such as a `.pkg` alongside application inputs) before reading the
/// token or calling the signing service.
fn require_uniform_cert_type(entries: &[PreparedEntry]) -> anyhow::Result<()> {
    let mut ready = entries.iter().filter_map(|entry| match entry {
        PreparedEntry::Ready(input) => Some(input),
        PreparedEntry::Failed { .. } => None,
    });
    let Some(first) = ready.next() else {
        return Ok(());
    };
    for input in ready {
        if input.expected_cert_type != first.expected_cert_type {
            anyhow::bail!(
                "cannot mix inputs requiring different certificate types: \"{}\" requires an \
                 \"{}\" certificate, but \"{}\" requires an \"{}\" certificate",
                first.path.display(),
                first.expected_cert_type,
                input.path.display(),
                input.expected_cert_type,
            );
        }
    }
    Ok(())
}

/// Requires that `cert_type` (from `Certificate::cert_type`) matches the kind
/// of Developer ID certificate `input` needs. macOS rejects a signature made
/// with the wrong certificate type, so this is checked up front rather than
/// surfacing as a confusing failure later.
fn require_matching_cert_type(
    cert_type: &str,
    input: &Path,
    is_standalone: bool,
) -> anyhow::Result<()> {
    let expected = expected_cert_type(input, is_standalone);

    if cert_type != expected {
        anyhow::bail!(
            "cert-id's certificate type is \"{cert_type}\", but signing \"{}\" requires an \
             \"{expected}\" certificate",
            input.display()
        );
    }

    Ok(())
}

/// Runs all local preflight checks for a single input path.
fn prepare_one_input(path: PathBuf) -> anyhow::Result<PreparedInput> {
    let is_standalone = is_standalone_file(&path)?;
    #[cfg(not(target_os = "macos"))]
    if is_standalone {
        anyhow::bail!(
            "signing \"{}\" requires macOS: scripts and other non-Mach-O files are signed with \
             com.apple.cs.* extended attributes, which only macOS supports",
            path.display()
        );
    }
    dmg::validate_if_dmg(&path)?;
    bundle_links::validate_links(&path)?;
    let expected_cert_type = expected_cert_type(&path, is_standalone);
    Ok(PreparedInput {
        path,
        is_standalone,
        expected_cert_type,
    })
}

/// Validates CLI input/output constraints and runs all local checks on every
/// input before reading the token or making any network request.
///
/// Invocation-level errors (`--output` with multiple inputs, or mixed
/// certificate types across valid inputs) always fail immediately. Per-input
/// preflight errors fail immediately unless `continue_on_error` is true, in
/// which case they are recorded alongside valid inputs so remaining inputs can
/// still be signed.
fn prepare_inputs(
    inputs: Vec<PathBuf>,
    output: Option<&Path>,
    continue_on_error: bool,
) -> anyhow::Result<Vec<PreparedEntry>> {
    if output.is_some() && inputs.len() > 1 {
        anyhow::bail!(
            "--output can only be used with a single input (got {} inputs)",
            inputs.len()
        );
    }

    let mut prepared = Vec::with_capacity(inputs.len());
    for path in inputs {
        match prepare_one_input(path.clone()) {
            Ok(input) => prepared.push(PreparedEntry::Ready(input)),
            Err(err) if continue_on_error => prepared.push(PreparedEntry::Failed { path, err }),
            Err(err) => return Err(err),
        }
    }

    require_uniform_cert_type(&prepared)?;
    Ok(prepared)
}

/// Whether `input` is a regular file that is not a Mach-O, `.dmg`, `.pkg`
/// or zip: a script or other file whose signature goes in extended
/// attributes. Zip archives stay rejected, as `rcodesign` can't sign them.
fn is_standalone_file(input: &Path) -> anyhow::Result<bool> {
    Ok(input.is_file() && PathType::from_path(input)? == PathType::Other)
}

/// Requires that the signing-service token env var was set, surfacing
/// `token_lookup`'s absence as an actionable error instead of clap's default
/// "environment variable not found" message.
fn require_token(token_lookup: Result<String, env::VarError>) -> anyhow::Result<String> {
    token_lookup.map_err(|_| anyhow::anyhow!("{SIGNING_SERVICE_TOKEN_ENV_VAR} must be set"))
}

/// Prints any per-input preflight failures retained under `--continue`.
fn report_preflight_failures(entries: &[PreparedEntry]) {
    for entry in entries {
        if let PreparedEntry::Failed { path, err } = entry {
            eprintln!("error signing {}: {err:#}", path.display());
        }
    }
}

/// Signs a single prepared input using `settings`.
fn sign_input(
    settings: &SigningSettings<'_>,
    input: &PreparedInput,
    output: Option<&Path>,
) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    if input.is_standalone {
        return script::sign(settings, &input.path, output.unwrap_or(&input.path));
    }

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

    // Checked first, so local errors fail without a token or any network call.
    let prepared = prepare_inputs(inputs, output.as_deref(), continue_on_error)?;

    // With --continue, if every input failed preflight, report each error and
    // exit non-zero without reading the token or contacting the service.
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
        require_matching_cert_type(
            &certificate.cert_type,
            &first_ready.path,
            first_ready.is_standalone,
        )?;
        let signer =
            RemoteKeyInfoSigner::new(&cert_id, leaf.clone(), certificate.key_version, client);

        let entitlements_xml = entitlements_xml_file
            .map(std::fs::read_to_string)
            .transpose()?;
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
                    eprintln!("error signing {}: {err:#}", path.display());
                    all_succeeded = false;
                }
                PreparedEntry::Ready(input) => {
                    match sign_input(&settings, input, output.as_deref()) {
                        Ok(()) => {
                            eprintln!("signed {}", input.path.display());
                        }
                        Err(err) => {
                            eprintln!("error signing {}: {err:#}", input.path.display());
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
            eprintln!("Error: {err:#}");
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
    fn is_standalone_file_accepts_a_script() {
        let dir = tempfile::TempDir::new().unwrap();
        let script = dir.path().join("hello.sh");
        std::fs::write(&script, "#!/bin/sh\necho hello\n").unwrap();

        assert!(is_standalone_file(&script).unwrap());
    }

    #[test]
    fn is_standalone_file_rejects_other_paths() {
        let dir = tempfile::TempDir::new().unwrap();
        let zip = dir.path().join("archive.zip");
        std::fs::write(&zip, b"PK\x03\x04").unwrap();

        assert!(!is_standalone_file(dir.path()).unwrap());
        assert!(!is_standalone_file(&dir.path().join("missing")).unwrap());
        assert!(!is_standalone_file(&zip).unwrap());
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

    #[test]
    fn prepare_inputs_rejects_output_with_multiple_inputs() {
        for continue_on_error in [false, true] {
            let err = prepare_inputs(
                vec![PathBuf::from("a"), PathBuf::from("b")],
                Some(Path::new("out")),
                continue_on_error,
            )
            .err()
            .unwrap();
            assert!(err.to_string().contains("--output"), "{err}");
            assert!(err.to_string().contains("single input"), "{err}");
        }
    }

    #[test]
    fn prepare_inputs_accepts_output_with_single_input() {
        let prepared =
            prepare_inputs(vec![PathBuf::from("a")], Some(Path::new("out")), false).unwrap();
        assert_eq!(prepared.len(), 1);
    }

    #[test]
    fn prepare_inputs_rejects_mixed_pkg_and_application_inputs() {
        for continue_on_error in [false, true] {
            let err = prepare_inputs(
                vec![PathBuf::from("hello"), PathBuf::from("app.pkg")],
                None,
                continue_on_error,
            )
            .err()
            .unwrap();
            let msg = err.to_string();
            assert!(msg.contains("cannot mix"), "{msg}");
            assert!(msg.contains("application"), "{msg}");
            assert!(msg.contains("installer"), "{msg}");
        }
    }

    #[test]
    fn prepare_inputs_accepts_multiple_pkgs() {
        let prepared = prepare_inputs(
            vec![PathBuf::from("a.pkg"), PathBuf::from("b.pkg")],
            None,
            false,
        )
        .unwrap();
        assert_eq!(prepared.len(), 2);
        assert!(prepared.iter().all(|entry| matches!(
            entry,
            PreparedEntry::Ready(input) if input.expected_cert_type == "installer"
        )));
    }

    #[cfg(unix)]
    #[test]
    fn prepare_inputs_records_preflight_failures_only_with_continue() {
        let dir = tempfile::TempDir::new().unwrap();
        let bad_bundle = dir.path().join("Bad.app");
        std::fs::create_dir_all(bad_bundle.join("Contents")).unwrap();
        std::os::unix::fs::symlink("../../outside", bad_bundle.join("Contents/escape")).unwrap();
        let good = dir.path().join("hello");

        let err = prepare_inputs(vec![bad_bundle.clone(), good.clone()], None, false)
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("resolves outside bundle root"),
            "{err}"
        );

        let entries = prepare_inputs(vec![bad_bundle.clone(), good.clone()], None, true).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(matches!(
            &entries[0],
            PreparedEntry::Failed { path, err }
                if path == &bad_bundle && err.to_string().contains("resolves outside bundle root")
        ));
        assert!(matches!(
            &entries[1],
            PreparedEntry::Ready(input) if input.path == good
        ));

        // Mixed cert types among remaining valid inputs still fail immediately with --continue.
        let pkg = dir.path().join("app.pkg");
        let err = prepare_inputs(vec![bad_bundle, good, pkg], None, true)
            .err()
            .unwrap();
        assert!(err.to_string().contains("cannot mix"), "{err}");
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
