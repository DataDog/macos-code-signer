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
use tempfile::TempDir;

#[test]
fn fails_without_a_token() {
    let mut command = sign_command("http://127.0.0.1:1", APPLICATION_CERT_ID);
    command
        .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
        .arg("hello");

    let stderr = run_err(&mut command);

    assert!(
        stderr.contains("MACOS_SIGNING_SERVICE_TOKEN must be set"),
        "{stderr}"
    );
}

#[test]
fn rejects_a_non_https_service_url() {
    let mut command = sign_command("http://signing.example", APPLICATION_CERT_ID);
    command.arg("hello");

    let stderr = run_err(&mut command);

    assert!(stderr.contains("must use HTTPS"), "{stderr}");
}

#[tokio::test]
async fn rejects_an_application_cert_for_a_pkg() {
    let service = MockService::start().await;
    let dir = TempDir::new().unwrap();
    let mut command = sign_command(&service.url(), APPLICATION_CERT_ID);
    command.arg(dir.path().join("test.pkg"));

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
    let mut command = sign_command(&service.url(), INSTALLER_CERT_ID);
    command.arg(dir.path().join("hello"));

    let stderr = run_err(&mut command);

    assert!(
        stderr.contains(r#"requires an "application" certificate"#),
        "{stderr}"
    );
}

#[tokio::test]
async fn reports_401_for_a_wrong_token() {
    let service = MockService::start().await;
    let mut command = sign_command(&service.url(), APPLICATION_CERT_ID);
    command
        .env("MACOS_SIGNING_SERVICE_TOKEN", "wrong-token")
        .arg("hello");

    let stderr = run_err(&mut command);

    assert!(stderr.contains("401"), "{stderr}");
}

#[tokio::test]
async fn reports_401_for_an_unknown_cert_id() {
    let service = MockService::start().await;
    let mut command = sign_command(&service.url(), "unknown-cert");
    command.arg("hello");

    let stderr = run_err(&mut command);

    assert!(stderr.contains("401"), "{stderr}");
}

#[tokio::test]
async fn rejects_an_unknown_code_signature_flag() {
    let service = MockService::start().await;
    let mut command = sign_command(&service.url(), APPLICATION_CERT_ID);
    command
        .args(["--code-signature-flags", "not-a-flag"])
        .arg("hello");

    let stderr = run_err(&mut command);

    assert!(
        stderr.contains("unknown code signature flag: not-a-flag"),
        "{stderr}"
    );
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
                .arg(&input)
                .arg(&output),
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
                .arg(&input)
                .arg(&output),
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
                .arg(&input)
                .arg(&remote),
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
                .arg(&input)
                .arg(&remote),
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

    /// Writes a minimal XML entitlements plist enabling `allow-jit` under `dir`.
    fn write_allow_jit_entitlements(dir: &Path) -> PathBuf {
        let entitlements = dir.join("entitlements.plist");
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
        entitlements
    }

    /// Runs `codesign -d --entitlements -` on `path` and returns its stdout.
    fn codesign_entitlements(path: &Path) -> String {
        let (output, stderr) = run(Command::new("codesign")
            .args(["-d", "--entitlements", "-"])
            .arg(path));
        assert!(output.status.success(), "{stderr}");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// Asserts that `codesign -d --entitlements -` reports `allow-jit` as true.
    fn assert_has_allow_jit_entitlement(path: &Path) {
        let stdout = codesign_entitlements(path);
        assert!(
            stdout.contains("com.apple.security.cs.allow-jit")
                && (stdout.contains("[Bool] true") || stdout.contains("<true/>")),
            "{stdout}"
        );
    }

    #[tokio::test]
    async fn embeds_entitlements() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::macho(dir.path());
        let entitlements = write_allow_jit_entitlements(dir.path());

        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .arg("--entitlements-xml-file")
                .arg(&entitlements)
                .arg(&input),
        );

        assert_has_allow_jit_entitlement(&input);
    }

    #[tokio::test]
    async fn embeds_entitlements_on_a_script() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::script(dir.path());
        let entitlements = write_allow_jit_entitlements(dir.path());

        let (output, stderr) = run(sign_command(&service.url(), APPLICATION_CERT_ID)
            .args(["--code-signature-flags", "runtime"])
            .args(["--identifier", "com.example.entitled"])
            .arg("--entitlements-xml-file")
            .arg(&entitlements)
            .arg(&input));

        assert!(output.status.success(), "{stderr}");
        assert!(stderr.is_empty(), "{stderr}");
        script_verify(&input);

        let details = codesign_details(&input);
        assert!(
            details.contains("Identifier=com.example.entitled\n"),
            "{details}"
        );
        assert!(details.contains("flags=0x10000(runtime)"), "{details}");
        assert!(details.contains("hashes=1+5"), "{details}");

        assert_has_allow_jit_entitlement(&input);

        // On macOS 15+, Apple `codesign --entitlements` omits entitlements on
        // scripts by default unless `--force-library-entitlements` is passed,
        // and with `--force-library-entitlements` it also writes DER
        // entitlements (slot 7, `com.apple.cs.CodeEntitlementDER`). This tool
        // writes XML entitlements only (slot 5, `com.apple.cs.CodeEntitlements`),
        // so assert the slots and xattrs directly.
        let code_directory = script_code_directory(&input);
        let non_empty_slots: Vec<_> = code_directory
            .slot_digests()
            .iter()
            .filter(|(_, digest)| !digest.is_null())
            .map(|(slot, _)| *slot)
            .collect();
        assert_eq!(
            non_empty_slots,
            vec![
                apple_codesign::CodeSigningSlot::RequirementSet,
                apple_codesign::CodeSigningSlot::Entitlements,
            ]
        );
        assert!(
            !code_directory
                .slot_digests()
                .contains_key(&apple_codesign::CodeSigningSlot::EntitlementsDer)
        );

        let mut cs_xattrs: Vec<_> = xattr::list(&input)
            .unwrap()
            .map(|name| name.to_string_lossy().into_owned())
            .filter(|name| name.starts_with("com.apple.cs."))
            .collect();
        cs_xattrs.sort();
        assert_eq!(
            cs_xattrs,
            vec![
                "com.apple.cs.CodeDirectory",
                "com.apple.cs.CodeEntitlements",
                "com.apple.cs.CodeRequirements",
                "com.apple.cs.CodeSignature",
            ]
        );
    }

    #[tokio::test]
    async fn embeds_entitlements_on_an_empty_file() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = empty_file(dir.path());
        let entitlements = write_allow_jit_entitlements(dir.path());

        let (output, stderr) = run(sign_command(&service.url(), APPLICATION_CERT_ID)
            .arg("--entitlements-xml-file")
            .arg(&entitlements)
            .arg(&input));

        assert!(output.status.success(), "{stderr}");
        assert!(stderr.is_empty(), "{stderr}");
        script_verify(&input);

        let details = codesign_details(&input);
        assert!(details.contains("hashes=0+5"), "{details}");

        assert_has_allow_jit_entitlement(&input);
    }

    #[tokio::test]
    async fn removes_entitlements_when_resigning_a_script_without_them() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let input = artifacts::script(dir.path());
        let entitlements = write_allow_jit_entitlements(dir.path());

        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .arg("--entitlements-xml-file")
                .arg(&entitlements)
                .arg(&input),
        );
        assert!(
            xattr::get(&input, "com.apple.cs.CodeEntitlements")
                .unwrap()
                .is_some()
        );

        let (output, stderr) = run(sign_command(&service.url(), APPLICATION_CERT_ID).arg(&input));
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.is_empty(), "{stderr}");
        script_verify(&input);

        assert!(
            xattr::get(&input, "com.apple.cs.CodeEntitlements")
                .unwrap()
                .is_none()
        );
        let entitlements_stdout = codesign_entitlements(&input);
        assert!(entitlements_stdout.is_empty(), "{entitlements_stdout}");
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
                .arg(&bundle)
                .arg(&output),
        );
        assert!(stderr.contains("Contents/MacOS/TestApp"), "{stderr}");
        assert!(stderr.contains("resolves outside bundle root"), "{stderr}");
        assert_eq!(fs::read(&outside).unwrap(), outside_before);
        assert!(!output.exists());
    }
}
