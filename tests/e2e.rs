// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-Present Datadog, Inc.

//! End-to-end tests: run the `macos-code-signer` binary against an
//! in-process mock of macos-signing-service.
//!
//! Signing and verification need the macOS developer tools, so those tests
//! only build on macOS. Error cases run everywhere.

mod common;

use common::mock_service::{APPLICATION_CERT_ID, INSTALLER_CERT_ID, MockService};
use common::{run_err, sign_command};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// Writes a minimal 64-bit Mach-O magic header so preflight classifies the
/// file as a Mach-O binary on any OS.
fn write_macho_stub(path: &Path) -> PathBuf {
    std::fs::write(path, [0xcf, 0xfa, 0xed, 0xfe]).unwrap();
    path.to_path_buf()
}

/// Writes a minimal XAR magic header so preflight classifies the file as a
/// `.pkg`/XAR installer on any OS.
fn write_xar_stub(path: &Path) -> PathBuf {
    std::fs::write(path, b"xar!").unwrap();
    path.to_path_buf()
}

#[test]
fn fails_without_a_token() {
    let dir = TempDir::new().unwrap();
    let input = write_macho_stub(&dir.path().join("hello"));
    let mut command = sign_command("http://127.0.0.1:1", APPLICATION_CERT_ID);
    command
        .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
        .arg(&input);

    let stderr = run_err(&mut command);

    assert!(
        stderr.contains("MACOS_SIGNING_SERVICE_TOKEN must be set"),
        "{stderr}"
    );
}

#[test]
fn rejects_a_non_https_service_url() {
    let dir = TempDir::new().unwrap();
    let input = write_macho_stub(&dir.path().join("hello"));
    let mut command = sign_command("http://signing.example", APPLICATION_CERT_ID);
    command.arg(&input);

    let stderr = run_err(&mut command);

    assert!(stderr.contains("must use HTTPS"), "{stderr}");
}

#[tokio::test]
async fn rejects_an_application_cert_for_a_pkg() {
    let service = MockService::start().await;
    let dir = TempDir::new().unwrap();
    let pkg = write_xar_stub(&dir.path().join("test.pkg"));
    let mut command = sign_command(&service.url(), APPLICATION_CERT_ID);
    command.arg(&pkg);

    let stderr = run_err(&mut command);

    assert!(
        stderr.contains(r#"requires an "installer" certificate"#),
        "{stderr}"
    );
}

#[tokio::test]
async fn rejects_an_installer_cert_for_a_macho() {
    let service = MockService::start().await;
    let dir = TempDir::new().unwrap();
    let macho = write_macho_stub(&dir.path().join("hello"));
    let mut command = sign_command(&service.url(), INSTALLER_CERT_ID);
    command.arg(&macho);

    let stderr = run_err(&mut command);

    assert!(
        stderr.contains(r#"requires an "application" certificate"#),
        "{stderr}"
    );
}

#[tokio::test]
async fn reports_401_for_a_wrong_token() {
    let service = MockService::start().await;
    let dir = TempDir::new().unwrap();
    let input = write_macho_stub(&dir.path().join("hello"));
    let mut command = sign_command(&service.url(), APPLICATION_CERT_ID);
    command
        .env("MACOS_SIGNING_SERVICE_TOKEN", "wrong-token")
        .arg(&input);

    let stderr = run_err(&mut command);

    assert!(stderr.contains("401"), "{stderr}");
}

#[tokio::test]
async fn reports_401_for_an_unknown_cert_id() {
    let service = MockService::start().await;
    let dir = TempDir::new().unwrap();
    let input = write_macho_stub(&dir.path().join("hello"));
    let mut command = sign_command(&service.url(), "unknown-cert");
    command.arg(&input);

    let stderr = run_err(&mut command);

    assert!(stderr.contains("401"), "{stderr}");
}

#[tokio::test]
async fn rejects_an_unknown_code_signature_flag() {
    let service = MockService::start().await;
    let dir = TempDir::new().unwrap();
    let input = write_macho_stub(&dir.path().join("hello"));
    let mut command = sign_command(&service.url(), APPLICATION_CERT_ID);
    command
        .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
        .args(["--code-signature-flags", "not-a-flag"])
        .arg(&input);

    let stderr = run_err(&mut command);

    assert!(
        stderr.contains("unknown code signature flag: not-a-flag"),
        "{stderr}"
    );
    assert_eq!(service.request_count().await, 0);
}

#[tokio::test]
async fn rejects_invalid_local_options_before_token_or_network() {
    let service = MockService::start().await;
    let dir = TempDir::new().unwrap();
    let input = write_macho_stub(&dir.path().join("hello"));

    // Unreadable entitlements file fails before reading the token or making a request.
    let missing_plist = dir.path().join("missing.plist");
    let stderr = run_err(
        sign_command(&service.url(), APPLICATION_CERT_ID)
            .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
            .arg("--entitlements-xml-file")
            .arg(&missing_plist)
            .arg(&input),
    );
    assert!(
        stderr.contains("failed to read entitlements file"),
        "{stderr}"
    );

    // Malformed entitlements XML fails before reading the token or making a request.
    let bad_plist = dir.path().join("bad.plist");
    std::fs::write(&bad_plist, "<plist><broken").unwrap();
    let stderr = run_err(
        sign_command(&service.url(), APPLICATION_CERT_ID)
            .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
            .arg("--entitlements-xml-file")
            .arg(&bad_plist)
            .arg(&input),
    );
    assert!(!stderr.contains("MACOS_SIGNING_SERVICE_TOKEN"), "{stderr}");

    // Valid XML with a non-DER-encodable value (<real>) fails before token/network.
    let real_plist = dir.path().join("real.plist");
    std::fs::write(
        &real_plist,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.example.weight</key><real>1.5</real></dict></plist>
"#,
    )
    .unwrap();
    let stderr = run_err(
        sign_command(&service.url(), APPLICATION_CERT_ID)
            .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
            .arg("--entitlements-xml-file")
            .arg(&real_plist)
            .arg(&input),
    );
    assert!(!stderr.contains("MACOS_SIGNING_SERVICE_TOKEN"), "{stderr}");

    // Invalid timestamp URL and non-http(s) scheme both fail before token/network.
    for bad_url in ["://not-a-url", "ftp://127.0.0.1:1"] {
        let stderr = run_err(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
                .args(["--timestamp-url", bad_url])
                .arg(&input),
        );
        assert!(!stderr.contains("MACOS_SIGNING_SERVICE_TOKEN"), "{stderr}");
    }
    assert_eq!(service.request_count().await, 0);
}

#[tokio::test]
async fn escapes_newlines_in_preflight_errors_in_default_and_continue_modes() {
    let service = MockService::start().await;
    let dir = TempDir::new().unwrap();
    let newline_path = dir.path().join("missing\ninput");
    let escaped_path = newline_path.display().to_string().replace('\n', "\\n");

    for extra_args in [&[][..], &["--continue"][..]] {
        let stderr = run_err(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
                .args(extra_args)
                .arg(&newline_path),
        );
        let lines: Vec<&str> = stderr.lines().collect();
        assert_eq!(lines.len(), 1, "{stderr}");
        assert!(
            lines[0].starts_with(&format!("error signing {escaped_path}:")),
            "{stderr}"
        );
        assert!(lines[0].contains("failed to access"), "{stderr}");
    }
    assert_eq!(service.request_count().await, 0);
}

#[tokio::test]
async fn rejects_duplicate_and_nested_inputs_before_token_or_network() {
    let service = MockService::start().await;
    let dir = TempDir::new().unwrap();
    let bundle = dir.path().join("App.app");
    let nested = bundle.join("Contents/MacOS/App");
    std::fs::create_dir_all(nested.parent().unwrap()).unwrap();
    write_macho_stub(&nested);

    let stderr = run_err(
        sign_command(&service.url(), APPLICATION_CERT_ID)
            .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
            .arg(&nested)
            .arg(&nested),
    );
    assert!(stderr.contains("duplicate input path"), "{stderr}");

    let stderr = run_err(
        sign_command(&service.url(), APPLICATION_CERT_ID)
            .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
            .arg(&bundle)
            .arg(&nested),
    );
    assert!(stderr.contains("nested inside"), "{stderr}");

    // Under --continue, a parent directory plus a nested script that fails the
    // entitlements preflight check is still rejected as overlapping before
    // token lookup or any network request.
    let nested_script = bundle.join("Contents/Resources/run.sh");
    std::fs::create_dir_all(nested_script.parent().unwrap()).unwrap();
    std::fs::write(&nested_script, "#!/bin/sh\necho hi\n").unwrap();
    let entitlements = dir.path().join("entitlements.plist");
    std::fs::write(
        &entitlements,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>
"#,
    )
    .unwrap();
    let stderr = run_err(
        sign_command(&service.url(), APPLICATION_CERT_ID)
            .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
            .arg("--continue")
            .arg("--entitlements-xml-file")
            .arg(&entitlements)
            .arg(&bundle)
            .arg(&nested_script),
    );
    assert!(stderr.contains("nested inside"), "{stderr}");
    assert!(!stderr.contains("MACOS_SIGNING_SERVICE_TOKEN"), "{stderr}");
    assert_eq!(service.request_count().await, 0);
}

#[tokio::test]
async fn rejects_missing_paths_and_zips_before_token_or_network() {
    let service = MockService::start().await;
    let dir = TempDir::new().unwrap();
    let missing_a = dir.path().join("missing_a");
    let missing_b = dir.path().join("missing_b.pkg");
    let zip = dir.path().join("archive.zip");
    std::fs::write(&zip, b"PK\x03\x04").unwrap();

    // Missing path fails in preflight without needing a token or network call.
    let stderr = run_err(
        sign_command(&service.url(), APPLICATION_CERT_ID)
            .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
            .arg(&missing_a),
    );
    assert!(stderr.contains("failed to access"), "{stderr}");

    // Batch of only missing paths under --continue reports each error without token/network.
    let stderr = run_err(
        sign_command(&service.url(), APPLICATION_CERT_ID)
            .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
            .arg("--continue")
            .arg(&missing_a)
            .arg(&missing_b),
    );
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(lines.len(), 2, "{stderr}");
    assert!(
        lines[0].starts_with(&format!("error signing {}:", missing_a.display())),
        "{stderr}"
    );
    assert!(
        lines[1].starts_with(&format!("error signing {}:", missing_b.display())),
        "{stderr}"
    );

    // Unsupported zip archive fails in preflight without needing a token or network call.
    let stderr = run_err(
        sign_command(&service.url(), APPLICATION_CERT_ID)
            .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
            .arg(&zip),
    );
    assert!(stderr.contains("zip archives cannot be signed"), "{stderr}");
    assert_eq!(service.request_count().await, 0);
}

#[tokio::test]
async fn rejects_output_with_multiple_inputs() {
    let service = MockService::start().await;
    let mut command = sign_command(&service.url(), APPLICATION_CERT_ID);
    command
        .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
        .args(["--output", "out", "first", "second"]);

    let stderr = run_err(&mut command);

    assert!(stderr.contains("--output"), "{stderr}");
    assert!(stderr.contains("single input"), "{stderr}");
    assert_eq!(service.request_count().await, 0);
}

#[tokio::test]
async fn rejects_mixed_pkg_and_application_inputs_before_any_request() {
    let service = MockService::start().await;
    let dir = TempDir::new().unwrap();
    let macho = write_macho_stub(&dir.path().join("hello"));
    let pkg = write_xar_stub(&dir.path().join("test.pkg"));
    let mut command = sign_command(&service.url(), APPLICATION_CERT_ID);
    command
        .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
        .arg(&macho)
        .arg(&pkg);

    let stderr = run_err(&mut command);

    assert!(stderr.contains("cannot mix"), "{stderr}");
    assert!(stderr.contains("application"), "{stderr}");
    assert!(stderr.contains("installer"), "{stderr}");
    assert_eq!(service.request_count().await, 0);
}

#[cfg(not(target_os = "macos"))]
#[test]
fn rejects_a_script_off_macos() {
    let dir = TempDir::new().unwrap();
    let script = dir.path().join("hello.sh");
    std::fs::write(&script, "#!/bin/sh\necho hello\n").unwrap();
    // No service runs: the error comes before any network call.
    let mut command = sign_command("https://127.0.0.1:1", APPLICATION_CERT_ID);
    command.arg(&script);

    let stderr = run_err(&mut command);

    assert!(stderr.contains("requires macOS"), "{stderr}");
}

#[cfg(target_os = "macos")]
mod macos {
    use super::common::artifacts::{self, BUNDLE_IDENTIFIER};
    use super::common::mock_service::{CERT_PEM, KEY_PEM};
    use super::common::{run, run_ok};
    use super::*;
    use apple_codesign::{
        Blob, CodeDirectoryBlob, CodeSignatureFlags, SettingsScope, SigningSettings, UnifiedSigner,
    };
    use apple_xar::reader::XarReader;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use x509_certificate::{CapturedX509Certificate, InMemorySigningKeyPair};

    /// Signing authority `codesign` reports for the E2E fixture certificate.
    const AUTHORITY: &str = "Authority=Developer ID Application: Example (E2ETEST123)\n";

    /// `codesign --verify --deep --strict`, panicking on failure. Also checks
    /// that the signature is made with the fixture certificate: `--verify`
    /// alone accepts an ad-hoc signature.
    fn codesign_verify(path: &Path) {
        run_ok(
            Command::new("codesign")
                .args(["--verify", "--deep", "--strict", "--verbose=2"])
                .arg(path),
        );
        let details = codesign_details(path);
        assert!(details.contains(AUTHORITY), "{details}");
    }

    /// `codesign -dvvv` output (it prints to stderr).
    fn codesign_details(path: &Path) -> String {
        let (output, stderr) = run(Command::new("codesign").arg("-dvvv").arg(path));
        assert!(output.status.success(), "codesign -dvvv failed: {stderr}");
        stderr
    }

    /// Checks a `.pkg` signature cryptographically. `pkgutil --check-signature`
    /// reports a self-signed certificate as untrusted whether or not the
    /// signature is valid, so it is only used to check that macOS sees one.
    fn pkg_verify(path: &Path) {
        let output = Command::new("pkgutil")
            .arg("--check-signature")
            .arg(path)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("Status: signed by untrusted certificate"),
            "{stdout}"
        );

        let mut xar = XarReader::new(fs::File::open(path).unwrap()).unwrap();
        assert!(xar.verify_table_of_contents_checksum().unwrap());
        assert!(xar.verify_rsa_checksum_signature().unwrap());
        assert!(xar.verify_cms_signature().unwrap());

        let (_, certificates) = xar.rsa_signature().unwrap().unwrap();
        let expected = CapturedX509Certificate::from_pem(CERT_PEM.as_bytes()).unwrap();
        assert_eq!(
            certificates[0].constructed_data(),
            expected.constructed_data()
        );
    }

    /// Path for the signed copy of `input`, with the same file name.
    fn signed_path(dir: &Path, input: &Path) -> PathBuf {
        let signed_dir = dir.join("signed");
        fs::create_dir_all(&signed_dir).unwrap();
        signed_dir.join(input.file_name().unwrap())
    }

    /// Signs a fresh artifact to an output path and another one in place,
    /// then checks both with `verify`.
    async fn assert_signs(build: fn(&Path) -> PathBuf, cert_id: &str, verify: fn(&Path)) {
        let service = MockService::start().await;

        let dir = TempDir::new().unwrap();
        let input = build(dir.path());
        let output = signed_path(dir.path(), &input);
        run_ok(
            sign_command(&service.url(), cert_id)
                .arg("--output")
                .arg(&output)
                .arg(&input),
        );
        verify(&output);

        let dir = TempDir::new().unwrap();
        let input = build(dir.path());
        run_ok(sign_command(&service.url(), cert_id).arg(&input));
        verify(&input);
    }

    // The default Mach-O and bundle inputs are ad-hoc signed on arm64, like
    // any freshly built binary, so these also check that the ad-hoc
    // signature is replaced.
    #[tokio::test]
    async fn signs_a_macho() {
        assert_signs(artifacts::macho, APPLICATION_CERT_ID, codesign_verify).await;
    }

    #[tokio::test]
    async fn signs_an_unsigned_macho() {
        assert_signs(
            artifacts::unsigned_macho,
            APPLICATION_CERT_ID,
            codesign_verify,
        )
        .await;
    }

    #[tokio::test]
    async fn signs_an_app_bundle() {
        assert_signs(artifacts::app_bundle, APPLICATION_CERT_ID, codesign_verify).await;
    }

    #[tokio::test]
    async fn signs_an_unsigned_app_bundle() {
        assert_signs(
            artifacts::unsigned_app_bundle,
            APPLICATION_CERT_ID,
            codesign_verify,
        )
        .await;
    }

    #[tokio::test]
    async fn signs_a_dmg() {
        assert_signs(artifacts::dmg, APPLICATION_CERT_ID, codesign_verify).await;
    }

    #[tokio::test]
    async fn resigns_a_signed_dmg() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::dmg(dir.path());

        for identifier in ["com.example.first", "com.example.second"] {
            run_ok(
                sign_command(&service.url(), APPLICATION_CERT_ID)
                    .args(["--identifier", identifier])
                    .arg(&input),
            );

            codesign_verify(&input);
            let details = codesign_details(&input);
            assert!(
                details.contains(&format!("Identifier={identifier}\n")),
                "{details}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_dmg_with_inconsistent_signature_offset() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::dmg(dir.path());

        // Patch `code_signature_offset` (bytes 296..304 of the 512-byte koly
        // trailer) to a nonzero offset that does not match the plist end.
        let mut bytes = fs::read(&input).unwrap();
        let cs_offset_pos = bytes.len() - 512 + 296;
        bytes[cs_offset_pos..cs_offset_pos + 8].copy_from_slice(&16u64.to_be_bytes());
        fs::write(&input, &bytes).unwrap();

        let stderr = run_err(sign_command(&service.url(), APPLICATION_CERT_ID).arg(&input));
        assert!(stderr.contains("code_signature_offset"), "{stderr}");
        assert_eq!(fs::read(&input).unwrap(), bytes);

        let output = dir.path().join("out").join("signed.dmg");
        let stderr = run_err(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .arg("--output")
                .arg(&output)
                .arg(&input),
        );
        assert!(stderr.contains("code_signature_offset"), "{stderr}");
        assert!(!output.exists());
        assert_eq!(fs::read(&input).unwrap(), bytes);
    }

    #[tokio::test]
    async fn signs_a_pkg() {
        assert_signs(artifacts::pkg, INSTALLER_CERT_ID, pkg_verify).await;
    }

    /// `codesign_verify`, plus a check that the signature is stored in
    /// extended attributes.
    fn script_verify(path: &Path) {
        codesign_verify(path);
        let details = codesign_details(path);
        assert!(details.contains("Format=generic\n"), "{details}");
    }

    #[tokio::test]
    async fn signs_a_script() {
        assert_signs(artifacts::script, APPLICATION_CERT_ID, script_verify).await;
    }

    /// Empty executable file at `dir/__init__.py`.
    fn empty_file(dir: &Path) -> PathBuf {
        let path = dir.join("__init__.py");
        fs::write(&path, b"").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// `script_verify`, plus a check that there is no code slot.
    fn empty_file_verify(path: &Path) {
        script_verify(path);
        let details = codesign_details(path);
        assert!(details.contains(" hashes=0+2 "), "{details}");
    }

    #[tokio::test]
    async fn signs_an_empty_file() {
        assert_signs(empty_file, APPLICATION_CERT_ID, empty_file_verify).await;
    }

    /// `codesign -dv` output for `path`, signed or not.
    fn codesign_describe(path: &Path) -> String {
        run(Command::new("codesign").arg("-dv").arg(path)).1
    }

    // The linker only ad-hoc signs on arm64.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn generates_ad_hoc_signed_inputs() {
        let dir = TempDir::new().unwrap();

        for input in [
            artifacts::macho(dir.path()),
            artifacts::app_bundle(dir.path()),
        ] {
            let stderr = codesign_describe(&input);
            assert!(stderr.contains("Signature=adhoc"), "{stderr}");
        }
    }

    #[test]
    fn generates_unsigned_inputs() {
        for build in [
            artifacts::unsigned_macho,
            artifacts::unsigned_app_bundle,
            artifacts::dmg,
            artifacts::script,
        ] {
            let dir = TempDir::new().unwrap();
            let stderr = codesign_describe(&build(dir.path()));
            assert!(
                stderr.contains("code object is not signed at all"),
                "{stderr}"
            );
        }

        let dir = TempDir::new().unwrap();
        let pkg = artifacts::pkg(dir.path());
        let mut xar = XarReader::new(fs::File::open(pkg).unwrap()).unwrap();
        assert!(xar.rsa_signature().unwrap().is_none());
        assert!(xar.cms_signature().unwrap().is_none());
    }

    /// The CodeDirectory lines of `codesign -dvvv`, which identify what was
    /// signed and how, but not when.
    fn code_directory_lines(details: &str) -> Vec<&str> {
        details
            .lines()
            .filter(|line| {
                [
                    "Identifier=",
                    "CodeDirectory ",
                    "Hash type=",
                    "Hash choices=",
                    "CDHash=",
                ]
                .iter()
                .any(|prefix| line.starts_with(prefix))
            })
            .collect()
    }

    #[tokio::test]
    async fn matches_local_signing_with_the_same_key() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::macho(dir.path());
        let identifier = "com.example.parity";

        let remote = dir.path().join("hello-remote");
        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--identifier", identifier])
                .arg("--output")
                .arg(&remote)
                .arg(&input),
        );

        let local = dir.path().join("hello-local");
        let key = InMemorySigningKeyPair::from_pkcs8_pem(KEY_PEM).unwrap();
        let certificate = CapturedX509Certificate::from_pem(CERT_PEM.as_bytes()).unwrap();
        let mut settings = SigningSettings::default();
        settings.set_signing_key(&key, certificate);
        settings.set_binary_identifier(SettingsScope::Main, identifier);
        UnifiedSigner::new(settings)
            .sign_path(&input, &local)
            .unwrap();

        let remote_details = codesign_details(&remote);
        let local_details = codesign_details(&local);
        let remote_lines = code_directory_lines(&remote_details);
        assert_eq!(remote_lines.len(), 5, "{remote_details}");
        assert_eq!(remote_lines, code_directory_lines(&local_details));
    }

    #[tokio::test]
    async fn sets_the_identifier_of_a_macho() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::macho(dir.path());

        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--identifier", "com.example.custom"])
                .arg(&input),
        );

        let details = codesign_details(&input);
        assert!(
            details.contains("Identifier=com.example.custom\n"),
            "{details}"
        );
    }

    #[tokio::test]
    async fn sets_the_identifier_of_a_dmg() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::dmg(dir.path());

        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--identifier", "com.example.custom"])
                .arg(&input),
        );

        let details = codesign_details(&input);
        assert!(
            details.contains("Identifier=com.example.custom\n"),
            "{details}"
        );
    }

    #[tokio::test]
    async fn sets_the_identifier_of_a_script() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::script(dir.path());

        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--identifier", "com.example.custom"])
                .arg(&input),
        );

        let details = codesign_details(&input);
        assert!(
            details.contains("Identifier=com.example.custom\n"),
            "{details}"
        );
        script_verify(&input);
    }

    // A file is signed as a script by content, not extension, so a plain
    // text `.pkg` needs an application certificate.
    #[tokio::test]
    async fn signs_a_plain_text_pkg_as_a_script() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = dir.path().join("fake.pkg");
        fs::write(&input, "#!/bin/sh\necho hello\n").unwrap();

        let stderr = run_err(sign_command(&service.url(), INSTALLER_CERT_ID).arg(&input));
        assert!(
            stderr.contains(r#"requires an "application" certificate"#),
            "{stderr}"
        );

        run_ok(sign_command(&service.url(), APPLICATION_CERT_ID).arg(&input));
        script_verify(&input);
    }

    #[tokio::test]
    async fn replaces_an_existing_script_signature() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::script(dir.path());
        run_ok(Command::new("codesign").args(["-s", "-"]).arg(&input));

        for identifier in ["com.example.first", "com.example.second"] {
            run_ok(
                sign_command(&service.url(), APPLICATION_CERT_ID)
                    .args(["--identifier", identifier])
                    .arg(&input),
            );

            script_verify(&input);
            let details = codesign_details(&input);
            assert!(
                details.contains(&format!("Identifier={identifier}\n")),
                "{details}"
            );
        }
    }

    /// The CodeDirectory `codesign` stored on a signed script.
    fn script_code_directory(path: &Path) -> CodeDirectoryBlob<'static> {
        let data = xattr::get(path, "com.apple.cs.CodeDirectory")
            .unwrap()
            .expect("a CodeDirectory attribute");
        CodeDirectoryBlob::from_blob_bytes(&data)
            .unwrap()
            .to_owned()
    }

    // There is no library signer for scripts to compare against, and the
    // CodeDirectory does not depend on the key, so compare with Apple's.
    async fn assert_matches_the_apple_codesign_layout(build: fn(&Path) -> PathBuf) {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = build(dir.path());
        let identifier = "com.example.parity";

        let apple = dir.path().join("apple");
        fs::copy(&input, &apple).unwrap();
        // Apple's default digest set differs between macOS versions (SHA-1
        // plus SHA-256 on some), so pin it to the SHA-256 the CLI uses.
        run_ok(
            Command::new("codesign")
                .args(["-s", "-", "--digest-algorithm=sha256"])
                .args(["-o", "runtime", "-i", identifier])
                .arg(&apple),
        );

        let remote = dir.path().join("remote");
        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--identifier", identifier])
                .args(["--code-signature-flags", "runtime"])
                .arg("--output")
                .arg(&remote)
                .arg(&input),
        );

        let apple = script_code_directory(&apple);
        let remote = script_code_directory(&remote);
        assert_eq!(remote.version, apple.version);
        assert_eq!(remote.ident, apple.ident);
        assert_eq!(remote.code_limit, apple.code_limit);
        assert_eq!(remote.page_size, apple.page_size);
        assert_eq!(remote.digest_type, apple.digest_type);
        let digests = |cd: &CodeDirectoryBlob| {
            cd.code_digests
                .iter()
                .map(|digest| digest.data.to_vec())
                .collect::<Vec<_>>()
        };
        assert_eq!(digests(&remote), digests(&apple));
        assert_eq!(
            remote.slot_digests().keys().collect::<Vec<_>>(),
            apple.slot_digests().keys().collect::<Vec<_>>()
        );
        assert_eq!(remote.flags, apple.flags - CodeSignatureFlags::ADHOC);
    }

    #[tokio::test]
    async fn matches_the_apple_codesign_layout_for_a_script() {
        assert_matches_the_apple_codesign_layout(artifacts::script).await;
    }

    #[tokio::test]
    async fn matches_the_apple_codesign_layout_for_an_empty_file() {
        assert_matches_the_apple_codesign_layout(empty_file).await;
    }

    #[tokio::test]
    async fn takes_a_bundle_identifier_from_info_plist() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::app_bundle(dir.path());

        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--identifier", "com.example.ignored"])
                .arg(&input),
        );

        let details = codesign_details(&input);
        assert!(
            details.contains(&format!("Identifier={BUNDLE_IDENTIFIER}\n")),
            "{details}"
        );
    }

    #[tokio::test]
    async fn sets_the_hardened_runtime_flag() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::macho(dir.path());

        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--code-signature-flags", "runtime"])
                .arg(&input),
        );

        let details = codesign_details(&input);
        assert!(details.contains("(runtime)"), "{details}");
        codesign_verify(&input);
    }

    #[tokio::test]
    async fn sets_the_hardened_runtime_flag_of_a_script() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::script(dir.path());

        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--code-signature-flags", "runtime"])
                .arg(&input),
        );

        let details = codesign_details(&input);
        assert!(details.contains("flags=0x10000(runtime)"), "{details}");
        script_verify(&input);
    }

    #[tokio::test]
    async fn embeds_entitlements() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::macho(dir.path());
        let entitlements = dir.path().join("entitlements.plist");
        fs::write(
            &entitlements,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.security.cs.allow-jit</key>
	<true/>
</dict>
</plist>
"#,
        )
        .unwrap();

        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .arg("--entitlements-xml-file")
                .arg(&entitlements)
                .arg(&input),
        );

        let (output, stderr) = run(Command::new("codesign")
            .args(["-d", "--entitlements", "-"])
            .arg(&input));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stderr}");
        assert!(
            stdout.contains("com.apple.security.cs.allow-jit"),
            "{stdout}"
        );
    }

    #[tokio::test]
    async fn rejects_entitlements_for_a_script() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let macho = artifacts::unsigned_macho(dir.path());
        let script = artifacts::script(dir.path());
        let entitlements = dir.path().join("entitlements.plist");
        fs::write(
            &entitlements,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>
"#,
        )
        .unwrap();

        // Fail-fast: a later script with entitlements fails during preflight before
        // touching an earlier Mach-O or making any network request.
        let stderr = run_err(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
                .arg("--entitlements-xml-file")
                .arg(&entitlements)
                .arg(&macho)
                .arg(&script),
        );
        assert!(
            stderr.contains("entitlements are not supported"),
            "{stderr}"
        );
        assert_eq!(service.request_count().await, 0);
        assert!(
            codesign_describe(&macho).contains("code object is not signed at all"),
            "{}",
            codesign_describe(&macho)
        );

        // With --continue: signs the Mach-O with entitlements, reports the script error, exits non-zero.
        let stderr = run_err(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .arg("--continue")
                .arg("--entitlements-xml-file")
                .arg(&entitlements)
                .arg(&macho)
                .arg(&script),
        );
        assert_eq!(service.certificate_fetch_count().await, 1);
        codesign_verify(&macho);
        let (output, ent_stderr) = run(Command::new("codesign")
            .args(["-d", "--entitlements", "-"])
            .arg(&macho));
        assert!(output.status.success(), "{ent_stderr}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("com.apple.security.cs.allow-jit")
        );
        let lines: Vec<&str> = stderr.lines().collect();
        assert_eq!(lines.len(), 2, "{stderr}");
        assert_eq!(lines[0], format!("signed {}", macho.display()));
        assert!(
            lines[1].starts_with(&format!("error signing {}:", script.display())),
            "{stderr}"
        );
        assert!(
            lines[1].contains("entitlements are not supported"),
            "{stderr}"
        );
    }

    #[tokio::test]
    async fn reports_a_certificate_rotated_since_it_was_fetched() {
        let service = MockService::start_rotated().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::macho(dir.path());

        let stderr = run_err(sign_command(&service.url(), APPLICATION_CERT_ID).arg(&input));

        assert!(stderr.contains("rotated"), "{stderr}");
    }

    #[tokio::test]
    async fn signs_an_app_bundle_with_internal_links() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let bundle = artifacts::app_bundle(dir.path());
        let resources = bundle.join("Contents/Resources");
        fs::create_dir_all(resources.join("Versions/A")).unwrap();
        fs::write(resources.join("Versions/A/data.txt"), b"hello").unwrap();
        symlink("A", resources.join("Versions/Current")).unwrap();
        symlink("Versions/Current/data.txt", resources.join("data.txt")).unwrap();

        run_ok(sign_command(&service.url(), APPLICATION_CERT_ID).arg(&bundle));
        codesign_verify(&bundle);
    }

    #[tokio::test]
    async fn rejects_a_bundle_with_an_executable_linking_outside() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let outside = artifacts::unsigned_macho(dir.path());
        let outside_before = fs::read(&outside).unwrap();
        let bundle = artifacts::unsigned_app_bundle(dir.path());
        let executable = bundle.join("Contents/MacOS/TestApp");
        fs::remove_file(&executable).unwrap();
        symlink(&outside, &executable).unwrap();

        let stderr = run_err(sign_command(&service.url(), APPLICATION_CERT_ID).arg(&bundle));
        assert!(stderr.contains("Contents/MacOS/TestApp"), "{stderr}");
        assert!(stderr.contains("resolves outside bundle root"), "{stderr}");
        assert_eq!(fs::read(&outside).unwrap(), outside_before);
        assert!(!bundle.join("Contents/_CodeSignature").exists());

        let output = dir.path().join("signed/TestApp.app");
        let stderr = run_err(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .arg("--output")
                .arg(&output)
                .arg(&bundle),
        );
        assert!(stderr.contains("Contents/MacOS/TestApp"), "{stderr}");
        assert!(stderr.contains("resolves outside bundle root"), "{stderr}");
        assert_eq!(fs::read(&outside).unwrap(), outside_before);
        assert!(!output.exists());
    }

    #[tokio::test]
    async fn signs_machos_and_scripts_in_one_call_with_one_certificate_fetch() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();

        let macho_a = dir.path().join("tool_a");
        fs::rename(artifacts::unsigned_macho(dir.path()), &macho_a).unwrap();
        let macho_b = dir.path().join("tool_b");
        fs::rename(artifacts::unsigned_macho(dir.path()), &macho_b).unwrap();
        let script_a = dir.path().join("first.sh");
        fs::rename(artifacts::script(dir.path()), &script_a).unwrap();
        let script_b = dir.path().join("second.sh");
        fs::rename(artifacts::script(dir.path()), &script_b).unwrap();

        let (output, stderr) = run(sign_command(&service.url(), APPLICATION_CERT_ID)
            .arg(&macho_a)
            .arg(&macho_b)
            .arg(&script_a)
            .arg(&script_b));
        assert!(output.status.success(), "sign failed: {stderr}");
        assert_eq!(service.certificate_fetch_count().await, 1);

        codesign_verify(&macho_a);
        codesign_verify(&macho_b);
        script_verify(&script_a);
        script_verify(&script_b);

        // Without --identifier, each input derives its own identifier independently.
        assert!(
            codesign_details(&macho_a).contains("Identifier=tool_a\n"),
            "{}",
            codesign_details(&macho_a)
        );
        assert!(
            codesign_details(&macho_b).contains("Identifier=tool_b\n"),
            "{}",
            codesign_details(&macho_b)
        );
        assert!(
            codesign_details(&script_a).contains("Identifier=first\n"),
            "{}",
            codesign_details(&script_a)
        );
        assert!(
            codesign_details(&script_b).contains("Identifier=second\n"),
            "{}",
            codesign_details(&script_b)
        );

        let lines: Vec<&str> = stderr.lines().collect();
        assert_eq!(
            lines,
            vec![
                format!("signed {}", macho_a.display()),
                format!("signed {}", macho_b.display()),
                format!("signed {}", script_a.display()),
                format!("signed {}", script_b.display()),
            ]
        );

        // With an explicit --identifier, every input receives that identifier.
        let batch_service = MockService::start().await;
        run_ok(
            sign_command(&batch_service.url(), APPLICATION_CERT_ID)
                .args(["--identifier", "com.example.batch"])
                .arg(&macho_a)
                .arg(&script_a),
        );
        assert_eq!(batch_service.certificate_fetch_count().await, 1);
        assert!(
            codesign_details(&macho_a).contains("Identifier=com.example.batch\n"),
            "{}",
            codesign_details(&macho_a)
        );
        assert!(
            codesign_details(&script_a).contains("Identifier=com.example.batch\n"),
            "{}",
            codesign_details(&script_a)
        );
    }

    #[tokio::test]
    async fn rejects_real_pkg_mixed_with_macho_before_any_request() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let macho = artifacts::unsigned_macho(dir.path());
        let pkg = artifacts::pkg(dir.path());

        let stderr = run_err(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .arg(&macho)
                .arg(&pkg),
        );

        assert!(stderr.contains("cannot mix"), "{stderr}");
        assert_eq!(service.request_count().await, 0);
        assert!(
            codesign_describe(&macho).contains("code object is not signed at all"),
            "{}",
            codesign_describe(&macho)
        );
    }

    #[tokio::test]
    async fn stops_on_first_error_by_default_and_continues_with_continue_flag() {
        // Default behavior: a signing-time error on the second input stops
        // immediately and leaves the remaining input unsigned.
        let service = MockService::start_failing_sign_request(2).await;
        let dir = TempDir::new().unwrap();
        let first = dir.path().join("first");
        fs::rename(artifacts::unsigned_macho(dir.path()), &first).unwrap();
        let second = dir.path().join("second");
        fs::rename(artifacts::unsigned_macho(dir.path()), &second).unwrap();
        let last = dir.path().join("last");
        fs::rename(artifacts::unsigned_macho(dir.path()), &last).unwrap();

        let stderr = run_err(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .arg(&first)
                .arg(&second)
                .arg(&last),
        );
        assert_eq!(service.certificate_fetch_count().await, 1);
        codesign_verify(&first);
        assert!(
            codesign_describe(&second).contains("code object is not signed at all"),
            "{}",
            codesign_describe(&second)
        );
        assert!(
            codesign_describe(&last).contains("code object is not signed at all"),
            "{}",
            codesign_describe(&last)
        );
        let lines: Vec<&str> = stderr.lines().collect();
        assert_eq!(lines.len(), 2, "{stderr}");
        assert_eq!(lines[0], format!("signed {}", first.display()));
        assert!(
            lines[1].starts_with(&format!("error signing {}:", second.display())),
            "{stderr}"
        );
        assert!(lines[1].contains("simulated signing failure"), "{stderr}");

        // With --continue: keeps signing remaining inputs after the signing-time
        // error and exits non-zero.
        let continue_service = MockService::start_failing_sign_request(2).await;
        let dir = TempDir::new().unwrap();
        let first = dir.path().join("first");
        fs::rename(artifacts::unsigned_macho(dir.path()), &first).unwrap();
        let second = dir.path().join("second");
        fs::rename(artifacts::unsigned_macho(dir.path()), &second).unwrap();
        let last = dir.path().join("last");
        fs::rename(artifacts::unsigned_macho(dir.path()), &last).unwrap();

        let stderr = run_err(
            sign_command(&continue_service.url(), APPLICATION_CERT_ID)
                .arg("--continue")
                .arg(&first)
                .arg(&second)
                .arg(&last),
        );
        assert_eq!(continue_service.certificate_fetch_count().await, 1);
        codesign_verify(&first);
        assert!(
            codesign_describe(&second).contains("code object is not signed at all"),
            "{}",
            codesign_describe(&second)
        );
        codesign_verify(&last);
        let lines: Vec<&str> = stderr.lines().collect();
        assert_eq!(lines.len(), 3, "{stderr}");
        assert_eq!(lines[0], format!("signed {}", first.display()));
        assert!(
            lines[1].starts_with(&format!("error signing {}:", second.display())),
            "{stderr}"
        );
        assert!(lines[1].contains("simulated signing failure"), "{stderr}");
        assert_eq!(lines[2], format!("signed {}", last.display()));
    }

    #[tokio::test]
    async fn continues_past_missing_pkg_without_mixed_cert_error() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let valid_macho = artifacts::unsigned_macho(dir.path());
        let missing_pkg = dir.path().join("missing.pkg");

        let stderr = run_err(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .arg("--continue")
                .arg(&valid_macho)
                .arg(&missing_pkg),
        );
        assert_eq!(service.certificate_fetch_count().await, 1);
        codesign_verify(&valid_macho);
        assert!(!stderr.contains("cannot mix"), "{stderr}");

        let lines: Vec<&str> = stderr.lines().collect();
        assert_eq!(lines.len(), 2, "{stderr}");
        assert_eq!(lines[0], format!("signed {}", valid_macho.display()));
        assert!(
            lines[1].starts_with(&format!("error signing {}:", missing_pkg.display())),
            "{stderr}"
        );
        assert!(lines[1].contains("failed to access"), "{stderr}");
    }

    #[tokio::test]
    async fn continues_past_a_preflight_failure_when_continue_is_set() {
        let dir = TempDir::new().unwrap();
        let bad_dmg = artifacts::dmg(dir.path());
        let mut bad_dmg_bytes = fs::read(&bad_dmg).unwrap();
        let cs_offset_pos = bad_dmg_bytes.len() - 512 + 296;
        bad_dmg_bytes[cs_offset_pos..cs_offset_pos + 8].copy_from_slice(&16u64.to_be_bytes());
        fs::write(&bad_dmg, &bad_dmg_bytes).unwrap();

        let valid_macho = dir.path().join("valid_tool");
        fs::rename(artifacts::unsigned_macho(dir.path()), &valid_macho).unwrap();
        let valid_script = artifacts::script(dir.path());

        // Without --continue: a later preflight failure prevents modifying earlier
        // inputs and makes zero network requests.
        let fail_fast_service = MockService::start().await;
        let stderr = run_err(
            sign_command(&fail_fast_service.url(), APPLICATION_CERT_ID)
                .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
                .arg(&valid_macho)
                .arg(&bad_dmg),
        );
        assert!(stderr.contains("code_signature_offset"), "{stderr}");
        assert_eq!(fail_fast_service.request_count().await, 0);
        assert_eq!(fs::read(&bad_dmg).unwrap(), bad_dmg_bytes);
        assert!(
            codesign_describe(&valid_macho).contains("code object is not signed at all"),
            "{}",
            codesign_describe(&valid_macho)
        );

        // With --continue when every input fails preflight: reports error without token or network.
        let all_bad_service = MockService::start().await;
        let stderr = run_err(
            sign_command(&all_bad_service.url(), APPLICATION_CERT_ID)
                .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
                .arg("--continue")
                .arg(&bad_dmg),
        );
        assert_eq!(all_bad_service.request_count().await, 0);
        let lines: Vec<&str> = stderr.lines().collect();
        assert_eq!(lines.len(), 1, "{stderr}");
        assert!(
            lines[0].starts_with(&format!("error signing {}:", bad_dmg.display())),
            "{stderr}"
        );
        assert!(lines[0].contains("code_signature_offset"), "{stderr}");

        // With --continue when shared setup fails (e.g. missing token): reports retained
        // preflight errors alongside the setup error, with zero network requests.
        let setup_fail_service = MockService::start().await;
        let stderr = run_err(
            sign_command(&setup_fail_service.url(), APPLICATION_CERT_ID)
                .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
                .arg("--continue")
                .arg(&bad_dmg)
                .arg(&valid_macho),
        );
        assert_eq!(setup_fail_service.request_count().await, 0);
        assert!(
            stderr.contains(&format!("error signing {}:", bad_dmg.display())),
            "{stderr}"
        );
        assert!(stderr.contains("code_signature_offset"), "{stderr}");
        assert!(
            stderr.contains("MACOS_SIGNING_SERVICE_TOKEN must be set"),
            "{stderr}"
        );
        assert!(
            codesign_describe(&valid_macho).contains("code object is not signed at all"),
            "{}",
            codesign_describe(&valid_macho)
        );

        // With --continue alongside valid inputs: signs valid inputs, reports all inputs, exits non-zero.
        let continue_service = MockService::start().await;
        let stderr = run_err(
            sign_command(&continue_service.url(), APPLICATION_CERT_ID)
                .arg("--continue")
                .arg(&bad_dmg)
                .arg(&valid_macho)
                .arg(&valid_script),
        );
        assert_eq!(continue_service.certificate_fetch_count().await, 1);
        assert_eq!(fs::read(&bad_dmg).unwrap(), bad_dmg_bytes);
        codesign_verify(&valid_macho);
        script_verify(&valid_script);

        let lines: Vec<&str> = stderr.lines().collect();
        assert_eq!(lines.len(), 3, "{stderr}");
        assert!(
            lines[0].starts_with(&format!("error signing {}:", bad_dmg.display())),
            "{stderr}"
        );
        assert!(lines[0].contains("code_signature_offset"), "{stderr}");
        assert_eq!(lines[1], format!("signed {}", valid_macho.display()));
        assert_eq!(lines[2], format!("signed {}", valid_script.display()));
    }
}
