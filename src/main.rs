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
use anyhow::Context as _;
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

/// Signable input classification derived from filesystem content via
/// `apple_codesign::PathType`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InputKind {
    MachO,
    Dmg,
    Bundle,
    Xar,
    Standalone,
}

impl InputKind {
    /// Kind of Developer ID certificate this input needs: XAR/`.pkg` installers
    /// need an "installer" certificate, while Mach-O binaries, bundles, `.dmg`
    /// disk images, and standalone files need an "application" certificate.
    fn expected_cert_type(self) -> &'static str {
        match self {
            Self::Xar => "installer",
            Self::MachO | Self::Dmg | Self::Bundle | Self::Standalone => "application",
        }
    }

    fn is_standalone(self) -> bool {
        matches!(self, Self::Standalone)
    }
}

/// An input path that has passed all local pre-signing checks.
struct PreparedInput {
    path: PathBuf,
    canonical_path: PathBuf,
    kind: InputKind,
}

/// Outcome of local preflight checks for one input path.
enum PreparedEntry {
    Ready(PreparedInput),
    Failed { path: PathBuf, err: anyhow::Error },
}

/// Classifies an input path by its content, rejecting missing paths, non-file
/// non-directory entries, and unsupported zip archives during local preflight.
fn classify_input(path: &Path) -> anyhow::Result<InputKind> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("failed to access \"{}\"", path.display()))?;
    if !metadata.is_file() && !metadata.is_dir() {
        anyhow::bail!(
            "unsupported input \"{}\": expected a regular file or bundle directory",
            path.display()
        );
    }

    match PathType::from_path(path)? {
        PathType::MachO => Ok(InputKind::MachO),
        PathType::Dmg => Ok(InputKind::Dmg),
        PathType::Bundle => Ok(InputKind::Bundle),
        PathType::Xar => Ok(InputKind::Xar),
        PathType::Zip => anyhow::bail!(
            "unsupported input \"{}\": zip archives cannot be signed",
            path.display()
        ),
        PathType::Other if metadata.is_file() => Ok(InputKind::Standalone),
        PathType::Other => anyhow::bail!(
            "unsupported input \"{}\": expected a regular file or bundle directory",
            path.display()
        ),
    }
}

/// Rejects duplicate canonical input paths and inputs nested inside another
/// input's directory (for example a bundle and a file inside that bundle).
/// Checks every resolvable input path (including inputs that failed another
/// preflight check under `--continue`), while leaving unresolvable paths as
/// individual per-input failures.
fn require_distinct_non_overlapping_paths(entries: &[PreparedEntry]) -> anyhow::Result<()> {
    let mut resolved: Vec<(&Path, std::borrow::Cow<'_, Path>)> = entries
        .iter()
        .filter_map(|entry| match entry {
            PreparedEntry::Ready(input) => Some((
                input.path.as_path(),
                std::borrow::Cow::Borrowed(input.canonical_path.as_path()),
            )),
            PreparedEntry::Failed { path, .. } => std::fs::canonicalize(path)
                .ok()
                .map(|canonical| (path.as_path(), std::borrow::Cow::Owned(canonical))),
        })
        .collect();
    if resolved.len() < 2 {
        return Ok(());
    }

    // Component-order sorting places duplicates and descendants directly after
    // their ancestor path.
    resolved.sort_by(|(_, a), (_, b)| a.cmp(b));

    let (mut ancestor_path, mut ancestor_canonical) = (resolved[0].0, &resolved[0].1);
    for (path, canonical) in &resolved[1..] {
        if canonical == ancestor_canonical {
            anyhow::bail!(
                "duplicate input path: \"{}\" and \"{}\" refer to the same path",
                ancestor_path.display(),
                path.display(),
            );
        }
        if canonical.starts_with(ancestor_canonical) {
            anyhow::bail!(
                "overlapping input paths: \"{}\" is nested inside \"{}\"",
                path.display(),
                ancestor_path.display(),
            );
        }
        ancestor_path = path;
        ancestor_canonical = canonical;
    }

    Ok(())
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
    let first_cert_type = first.kind.expected_cert_type();
    for input in ready {
        let cert_type = input.kind.expected_cert_type();
        if cert_type != first_cert_type {
            anyhow::bail!(
                "cannot mix inputs requiring different certificate types: \"{}\" requires an \
                 \"{first_cert_type}\" certificate, but \"{}\" requires an \"{cert_type}\" certificate",
                first.path.display(),
                input.path.display(),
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
    kind: InputKind,
) -> anyhow::Result<()> {
    let expected = kind.expected_cert_type();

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
fn prepare_one_input(path: PathBuf, has_entitlements: bool) -> anyhow::Result<PreparedInput> {
    let kind = classify_input(&path)?;
    #[cfg(not(target_os = "macos"))]
    if kind.is_standalone() {
        anyhow::bail!(
            "signing \"{}\" requires macOS: scripts and other non-Mach-O files are signed with \
             com.apple.cs.* extended attributes, which only macOS supports",
            path.display()
        );
    }
    if has_entitlements && kind.is_standalone() {
        anyhow::bail!(
            "entitlements are not supported when signing \"{}\": macOS ignores them on scripts \
             and other non-Mach-O files",
            path.display()
        );
    }
    if matches!(kind, InputKind::Dmg) {
        dmg::validate_if_dmg(&path)?;
    }
    if matches!(kind, InputKind::Bundle) {
        bundle_links::validate_links(&path)?;
    }
    let canonical_path = std::fs::canonicalize(&path)
        .with_context(|| format!("failed to resolve \"{}\"", path.display()))?;
    Ok(PreparedInput {
        path,
        canonical_path,
        kind,
    })
}

/// Runs all local preflight checks on every input before reading the token or
/// making any network request.
///
/// Invocation-level errors (duplicate/nested paths, or mixed certificate types
/// across valid inputs) return `Err`. Per-input preflight errors stop
/// immediately and return a single `PreparedEntry::Failed` when
/// `continue_on_error` is false, or are recorded alongside valid inputs when
/// `continue_on_error` is true so remaining inputs can still be signed.
fn prepare_inputs(
    inputs: Vec<PathBuf>,
    continue_on_error: bool,
    has_entitlements: bool,
) -> anyhow::Result<Vec<PreparedEntry>> {
    let mut prepared = Vec::with_capacity(inputs.len());
    for path in inputs {
        match prepare_one_input(path.clone(), has_entitlements) {
            Ok(input) => prepared.push(PreparedEntry::Ready(input)),
            Err(err) if continue_on_error => prepared.push(PreparedEntry::Failed { path, err }),
            Err(err) => return Ok(vec![PreparedEntry::Failed { path, err }]),
        }
    }

    require_distinct_non_overlapping_paths(&prepared)?;
    require_uniform_cert_type(&prepared)?;
    Ok(prepared)
}

/// Escapes carriage returns and line feeds so per-input status lines stay on
/// a single line even for paths with newlines or multiline service errors.
fn escape_single_line(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Formats the single-line stderr status message for a signed input.
fn format_signed_line(path: &Path) -> String {
    format!("signed {}", escape_single_line(&path.display().to_string()))
}

/// Formats the single-line stderr error message for a failed input.
fn format_error_line(path: &Path, err: &anyhow::Error) -> String {
    format!(
        "error signing {}: {}",
        escape_single_line(&path.display().to_string()),
        escape_single_line(&format!("{err:#}")),
    )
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
            eprintln!("{}", format_error_line(path, err));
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

    /// Writes a minimal 64-bit little-endian Mach-O magic header so
    /// `PathType::from_path` classifies the file as `PathType::MachO` on any OS.
    fn write_macho_stub(path: &Path) -> PathBuf {
        std::fs::write(path, [0xcf, 0xfa, 0xed, 0xfe]).unwrap();
        path.to_path_buf()
    }

    /// Writes a minimal XAR magic header so `PathType::from_path` classifies
    /// the file as `PathType::Xar` on any OS.
    fn write_xar_stub(path: &Path) -> PathBuf {
        std::fs::write(path, b"xar!").unwrap();
        path.to_path_buf()
    }

    #[test]
    fn classify_input_detects_types_by_content_not_extension() {
        let dir = tempfile::TempDir::new().unwrap();
        let script = dir.path().join("fake.pkg");
        std::fs::write(&script, "#!/bin/sh\necho hello\n").unwrap();
        let macho_named_pkg = write_macho_stub(&dir.path().join("binary.pkg"));
        let xar_named_other = write_xar_stub(&dir.path().join("installer.bin"));
        let bundle = dir.path().join("App.app");
        std::fs::create_dir(&bundle).unwrap();

        let script_kind = classify_input(&script).unwrap();
        assert_eq!(script_kind, InputKind::Standalone);
        assert_eq!(script_kind.expected_cert_type(), "application");

        let macho_kind = classify_input(&macho_named_pkg).unwrap();
        assert_eq!(macho_kind, InputKind::MachO);
        assert_eq!(macho_kind.expected_cert_type(), "application");

        let xar_kind = classify_input(&xar_named_other).unwrap();
        assert_eq!(xar_kind, InputKind::Xar);
        assert_eq!(xar_kind.expected_cert_type(), "installer");

        let bundle_kind = classify_input(&bundle).unwrap();
        assert_eq!(bundle_kind, InputKind::Bundle);
        assert_eq!(bundle_kind.expected_cert_type(), "application");
    }

    #[test]
    fn classify_input_rejects_missing_paths_and_zips() {
        let dir = tempfile::TempDir::new().unwrap();
        let missing = dir.path().join("missing.pkg");
        let zip = dir.path().join("archive.zip");
        std::fs::write(&zip, b"PK\x03\x04").unwrap();

        let missing_err = classify_input(&missing).unwrap_err();
        assert!(
            missing_err.to_string().contains("failed to access"),
            "{missing_err}"
        );

        let zip_err = classify_input(&zip).unwrap_err();
        assert!(
            zip_err
                .to_string()
                .contains("zip archives cannot be signed"),
            "{zip_err}"
        );
    }

    #[test]
    fn require_matching_cert_type_accepts_application_cert_for_non_pkg() {
        assert!(
            require_matching_cert_type(
                "application",
                &PathBuf::from("hello.app"),
                InputKind::Bundle
            )
            .is_ok()
        );
    }

    #[test]
    fn require_matching_cert_type_accepts_installer_cert_for_pkg() {
        assert!(
            require_matching_cert_type("installer", &PathBuf::from("hello.pkg"), InputKind::Xar)
                .is_ok()
        );
    }

    #[test]
    fn require_matching_cert_type_rejects_application_cert_for_pkg() {
        let err =
            require_matching_cert_type("application", &PathBuf::from("hello.pkg"), InputKind::Xar)
                .unwrap_err();
        assert!(err.to_string().contains("installer"));
    }

    #[test]
    fn require_matching_cert_type_requires_application_cert_for_a_standalone_pkg() {
        let input = PathBuf::from("fake.pkg");

        assert!(require_matching_cert_type("application", &input, InputKind::Standalone).is_ok());
        let err =
            require_matching_cert_type("installer", &input, InputKind::Standalone).unwrap_err();
        assert!(err.to_string().contains("application"));
    }

    #[test]
    fn require_matching_cert_type_rejects_installer_cert_for_non_pkg() {
        let err =
            require_matching_cert_type("installer", &PathBuf::from("hello.app"), InputKind::Bundle)
                .unwrap_err();
        assert!(err.to_string().contains("application"));
    }

    #[test]
    fn prepare_inputs_rejects_mixed_pkg_and_application_inputs() {
        let dir = tempfile::TempDir::new().unwrap();
        let macho = write_macho_stub(&dir.path().join("hello"));
        let pkg = write_xar_stub(&dir.path().join("app.pkg"));
        for continue_on_error in [false, true] {
            let err = prepare_inputs(vec![macho.clone(), pkg.clone()], continue_on_error, false)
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
        let dir = tempfile::TempDir::new().unwrap();
        let a = write_xar_stub(&dir.path().join("a.pkg"));
        let b = write_xar_stub(&dir.path().join("b.pkg"));
        let prepared = prepare_inputs(vec![a, b], false, false).unwrap();
        assert_eq!(prepared.len(), 2);
        assert!(prepared.iter().all(|entry| matches!(
            entry,
            PreparedEntry::Ready(input) if input.kind.expected_cert_type() == "installer"
        )));
    }

    #[test]
    fn prepare_inputs_rejects_duplicate_and_nested_inputs() {
        let dir = tempfile::TempDir::new().unwrap();
        let bundle = dir.path().join("App.app");
        let nested = bundle.join("Contents/MacOS/App");
        std::fs::create_dir_all(nested.parent().unwrap()).unwrap();
        write_macho_stub(&nested);
        let sibling = write_macho_stub(&dir.path().join("App.app-helper"));

        // Sibling with matching name prefix is allowed.
        let ok = prepare_inputs(vec![bundle.clone(), sibling], false, false).unwrap();
        assert_eq!(ok.len(), 2);

        // Duplicate canonical path (including via `.`) fails in both modes.
        let dup_alias = dir.path().join(".").join("App.app");
        for continue_on_error in [false, true] {
            let err = prepare_inputs(
                vec![bundle.clone(), dup_alias.clone()],
                continue_on_error,
                false,
            )
            .err()
            .unwrap();
            assert!(err.to_string().contains("duplicate input path"), "{err}");
        }

        // Input nested inside another input's directory fails in both modes.
        for continue_on_error in [false, true] {
            let err = prepare_inputs(
                vec![bundle.clone(), nested.clone()],
                continue_on_error,
                false,
            )
            .err()
            .unwrap();
            assert!(err.to_string().contains("nested inside"), "{err}");
        }

        // Under --continue, a nested script that fails another preflight check
        // (such as entitlements on scripts) is still caught as overlapping.
        let nested_script = bundle.join("Contents/Resources/run.sh");
        std::fs::create_dir_all(nested_script.parent().unwrap()).unwrap();
        std::fs::write(&nested_script, "#!/bin/sh\necho hi\n").unwrap();
        let err = prepare_inputs(vec![bundle.clone(), nested_script], true, true)
            .err()
            .unwrap();
        assert!(err.to_string().contains("nested inside"), "{err}");
    }

    #[test]
    fn prepare_inputs_records_missing_pkg_and_zip_as_preflight_failures_with_continue() {
        let dir = tempfile::TempDir::new().unwrap();
        let macho = write_macho_stub(&dir.path().join("tool"));
        let missing_pkg = dir.path().join("missing.pkg");
        let zip = dir.path().join("archive.zip");
        std::fs::write(&zip, b"PK\x03\x04").unwrap();

        let fail_fast =
            prepare_inputs(vec![macho.clone(), missing_pkg.clone()], false, false).unwrap();
        assert_eq!(fail_fast.len(), 1);
        assert!(matches!(
            &fail_fast[0],
            PreparedEntry::Failed { path, err }
                if path == &missing_pkg && err.to_string().contains("failed to access")
        ));

        let entries = prepare_inputs(
            vec![macho.clone(), missing_pkg.clone(), zip.clone()],
            true,
            false,
        )
        .unwrap();
        assert_eq!(entries.len(), 3);
        assert!(matches!(
            &entries[0],
            PreparedEntry::Ready(input) if input.path == macho && input.kind == InputKind::MachO
        ));
        assert!(matches!(
            &entries[1],
            PreparedEntry::Failed { path, err }
                if path == &missing_pkg && err.to_string().contains("failed to access")
        ));
        assert!(matches!(
            &entries[2],
            PreparedEntry::Failed { path, err }
                if path == &zip && err.to_string().contains("zip archives cannot be signed")
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn prepare_inputs_rejects_entitlements_for_standalone_script() {
        let dir = tempfile::TempDir::new().unwrap();
        let macho = write_macho_stub(&dir.path().join("tool"));
        let script = dir.path().join("run.sh");
        std::fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();

        let fail_fast = prepare_inputs(vec![macho.clone(), script.clone()], false, true).unwrap();
        assert_eq!(fail_fast.len(), 1);
        assert!(matches!(
            &fail_fast[0],
            PreparedEntry::Failed { path, err }
                if path == &script && err.to_string().contains("entitlements are not supported")
        ));

        let entries = prepare_inputs(vec![macho.clone(), script.clone()], true, true).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(matches!(
            &entries[0],
            PreparedEntry::Ready(input) if input.path == macho
        ));
        assert!(matches!(
            &entries[1],
            PreparedEntry::Failed { path, err }
                if path == &script && err.to_string().contains("entitlements are not supported")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn prepare_inputs_records_preflight_failures_only_with_continue() {
        let dir = tempfile::TempDir::new().unwrap();
        let bad_bundle = dir.path().join("Bad.app");
        std::fs::create_dir_all(bad_bundle.join("Contents")).unwrap();
        std::os::unix::fs::symlink("../../outside", bad_bundle.join("Contents/escape")).unwrap();
        let good = write_macho_stub(&dir.path().join("hello"));

        let fail_fast =
            prepare_inputs(vec![bad_bundle.clone(), good.clone()], false, false).unwrap();
        assert_eq!(fail_fast.len(), 1);
        assert!(matches!(
            &fail_fast[0],
            PreparedEntry::Failed { path, err }
                if path == &bad_bundle && err.to_string().contains("resolves outside bundle root")
        ));

        let entries = prepare_inputs(vec![bad_bundle.clone(), good.clone()], true, false).unwrap();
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
        let pkg = write_xar_stub(&dir.path().join("app.pkg"));
        let err = prepare_inputs(vec![bad_bundle, good, pkg], true, false)
            .err()
            .unwrap();
        assert!(err.to_string().contains("cannot mix"), "{err}");
    }

    #[test]
    fn status_line_formatters_escape_line_breaks() {
        let path = Path::new("dir/bad\nname\r.sh");
        let signed = format_signed_line(path);
        assert_eq!(signed, "signed dir/bad\\nname\\r.sh");
        assert!(!signed.contains('\n') && !signed.contains('\r'));

        let err = anyhow::anyhow!("first line\nsecond line\r\nthird line");
        let failed = format_error_line(path, &err);
        assert_eq!(
            failed,
            "error signing dir/bad\\nname\\r.sh: first line\\nsecond line\\r\\nthird line"
        );
        assert!(!failed.contains('\n') && !failed.contains('\r'));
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
