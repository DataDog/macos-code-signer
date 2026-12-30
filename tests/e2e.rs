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

#[test]
fn rejects_an_unknown_preserve_metadata_category() {
    let mut command = sign_command("https://127.0.0.1:1", APPLICATION_CERT_ID);
    command
        .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
        .args(["--preserve-metadata=requirements"])
        .arg("hello");

    let stderr = run_err(&mut command);

    assert!(stderr.contains("requirements"), "{stderr}");
}

#[test]
fn rejects_preserve_metadata_for_non_macho_input() {
    // No service runs and no token is set: rejected before token or network use.
    let assert_rejected = |cert_id: &str, input: &std::path::Path| {
        let mut command = sign_command("https://127.0.0.1:1", cert_id);
        command
            .env_remove("MACOS_SIGNING_SERVICE_TOKEN")
            .args(["--preserve-metadata=flags"])
            .arg(input);

        let stderr = run_err(&mut command);

        assert!(
            stderr
                .contains("--preserve-metadata is only supported for Mach-O binaries and bundles"),
            "{}: {stderr}",
            input.display()
        );
    };

    let dir = TempDir::new().unwrap();
    let pkg = dir.path().join("sample.pkg");
    std::fs::write(&pkg, b"xar!placeholder").unwrap();
    assert_rejected(INSTALLER_CERT_ID, &pkg);

    #[cfg(target_os = "macos")]
    {
        let script = dir.path().join("hello.sh");
        std::fs::write(&script, "#!/bin/sh\necho hello\n").unwrap();
        assert_rejected(APPLICATION_CERT_ID, &script);
    }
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
        Blob, CodeDirectoryBlob, CodeSignatureFlags, MachFile, SettingsScope, SigningSettings,
        UnifiedSigner,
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
        let input = artifacts::script(dir.path());
        let entitlements = dir.path().join("entitlements.plist");
        fs::write(
            &entitlements,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>
"#,
        )
        .unwrap();

        let stderr = run_err(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .arg("--entitlements-xml-file")
                .arg(&entitlements)
                .arg(&input),
        );

        assert!(
            stderr.contains("entitlements are not supported"),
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
                .arg(&bundle)
                .arg(&output),
        );
        assert!(stderr.contains("Contents/MacOS/TestApp"), "{stderr}");
        assert!(stderr.contains("resolves outside bundle root"), "{stderr}");
        assert_eq!(fs::read(&outside).unwrap(), outside_before);
        assert!(!output.exists());
    }

    const PRIOR_ENTITLEMENT: &str = "com.apple.security.app-sandbox";
    const NEW_ENTITLEMENT: &str = "com.apple.security.cs.allow-jit";
    const MAIN_REL: &str = "Contents/MacOS/TestApp";
    const HELPER_REL: &str = "Contents/Helpers/helper";
    const FRAMEWORK_REL: &str = "Contents/Frameworks/Helper.framework/Versions/A/Helper";

    fn subdir(root: &Path, name: &str) -> PathBuf {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_entitlements_plist(path: &Path, key: &str) {
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>{key}</key><true/></dict></plist>
"#
        );
        fs::write(path, xml).unwrap();
    }

    fn adhoc_sign_with_metadata(path: &Path, ident: Option<&str>, entitlements: &Path) {
        let mut cmd = Command::new("codesign");
        cmd.args(["-f", "-s", "-", "-o", "runtime,kill"]);
        if let Some(ident) = ident {
            cmd.args(["-i", ident]);
        }
        cmd.arg("--entitlements").arg(entitlements).arg(path);
        run_ok(&mut cmd);
    }

    fn codesign_entitlements_output(path: &Path) -> String {
        let (output, stderr) = run(Command::new("codesign")
            .args(["-d", "--entitlements", "-"])
            .arg(path));
        assert!(
            output.status.success(),
            "codesign -d --entitlements failed: {stderr}"
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn assert_codesign_state(
        path: &Path,
        expected_ident: &str,
        expected_flags: &str,
        expected_entitlement: Option<&str>,
    ) {
        let details = codesign_details(path);
        assert!(
            details.contains(&format!("Identifier={expected_ident}\n")),
            "{}: {details}",
            path.display()
        );
        assert!(
            details.contains(&format!("flags={expected_flags}")),
            "{}: {details}",
            path.display()
        );
        let ent = codesign_entitlements_output(path);
        match expected_entitlement {
            Some(key) => {
                assert!(ent.contains(key), "{}: {ent}", path.display());
                if key == NEW_ENTITLEMENT {
                    assert!(
                        !ent.contains(PRIOR_ENTITLEMENT),
                        "{}: {ent}",
                        path.display()
                    );
                }
            }
            None => assert!(
                ent.trim().is_empty(),
                "expected no entitlements on {}, got: {ent}",
                path.display()
            ),
        }
    }

    fn assert_macho_cleared(path: &Path, expected_slices: usize, expected_ident: Option<&str>) {
        let data = fs::read(path).unwrap();
        let mach = MachFile::parse(&data).unwrap();
        let slices: Vec<_> = mach.iter_macho().collect();
        assert_eq!(slices.len(), expected_slices, "{}", path.display());
        for slice in slices {
            let sig = slice.code_signature().unwrap().unwrap();
            let cd = sig.code_directory().unwrap().unwrap();
            if let Some(ident) = expected_ident {
                assert_eq!(cd.ident, ident, "{}", path.display());
            }
            assert_eq!(cd.flags, CodeSignatureFlags::empty(), "{}", path.display());
            assert!(sig.entitlements().unwrap().is_none(), "{}", path.display());
            assert!(
                sig.entitlements_der().unwrap().is_none(),
                "{}",
                path.display()
            );
        }
        assert!(codesign_details(path).contains("flags=0x0(none)"));
        assert!(codesign_entitlements_output(path).trim().is_empty());
    }

    fn sign_target(service: &MockService, dir: &Path, input: &Path, in_place: bool) -> PathBuf {
        let mut cmd = sign_command(&service.url(), APPLICATION_CERT_ID);
        cmd.arg(input);
        let target = if in_place {
            input.to_path_buf()
        } else {
            let output = signed_path(dir, input);
            cmd.arg(&output);
            output
        };
        run_ok(&mut cmd);
        target
    }

    fn build_universal_macho(dir: &Path, name: &str) -> PathBuf {
        let src = dir.join("universal.c");
        fs::write(&src, "int main(void) { return 0; }\n").unwrap();
        let arm64 = dir.join("slice-arm64");
        let x86_64 = dir.join("slice-x86_64");
        let output = dir.join(name);

        for (arch, out) in [("arm64", &arm64), ("x86_64", &x86_64)] {
            run_ok(
                Command::new("cc")
                    .args(["-arch", arch])
                    .arg(&src)
                    .arg("-o")
                    .arg(out),
            );
        }
        run_ok(
            Command::new("lipo")
                .args(["-create"])
                .arg(&arm64)
                .arg(&x86_64)
                .arg("-output")
                .arg(&output),
        );
        output
    }

    fn build_bundle_with_nested_binaries(dir: &Path, prior_entitlements: &Path) -> PathBuf {
        let app = artifacts::app_bundle(dir);

        // Nested Mach-O helper outside the main executable.
        let helpers_dir = app.join("Contents/Helpers");
        fs::create_dir_all(&helpers_dir).unwrap();
        let helper_build = TempDir::new().unwrap();
        let helper = helpers_dir.join("helper");
        fs::copy(artifacts::macho(helper_build.path()), &helper).unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
        adhoc_sign_with_metadata(
            &helper,
            Some("com.example.nested-helper"),
            prior_entitlements,
        );

        // Nested versioned framework with internal symlinks.
        let framework = app.join("Contents/Frameworks/Helper.framework");
        let version_a = framework.join("Versions/A");
        let resources_dir = version_a.join("Resources");
        fs::create_dir_all(&resources_dir).unwrap();
        let lib_src = helper_build.path().join("helper.c");
        fs::write(&lib_src, "int helper_fn(void) { return 42; }\n").unwrap();
        run_ok(
            Command::new("cc")
                .arg("-dynamiclib")
                .arg(&lib_src)
                .arg("-o")
                .arg(version_a.join("Helper")),
        );
        fs::write(
            resources_dir.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
	<key>CFBundleExecutable</key><string>Helper</string>
	<key>CFBundleIdentifier</key><string>com.example.e2etest.helper</string>
	<key>CFBundlePackageType</key><string>FMWK</string>
	<key>CFBundleVersion</key><string>1.0</string>
</dict></plist>
"#,
        )
        .unwrap();
        for (target, link) in [
            ("A", "Versions/Current"),
            ("Versions/Current/Helper", "Helper"),
            ("Versions/Current/Resources", "Resources"),
        ] {
            std::os::unix::fs::symlink(target, framework.join(link)).unwrap();
        }
        adhoc_sign_with_metadata(&version_a, None, prior_entitlements);
        adhoc_sign_with_metadata(&app, None, prior_entitlements);
        app
    }

    #[tokio::test]
    async fn drops_prior_metadata_from_macho_and_universal_signatures() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let prior_entitlements = dir.path().join("prior.plist");
        write_entitlements_plist(&prior_entitlements, PRIOR_ENTITLEMENT);

        for in_place in [false, true] {
            let sub = subdir(dir.path(), if in_place { "in-place" } else { "output" });
            let input = artifacts::macho(&sub);
            adhoc_sign_with_metadata(&input, Some("com.example.old"), &prior_entitlements);

            let target = sign_target(&service, &sub, &input, in_place);
            codesign_verify(&target);
            assert_macho_cleared(&target, 1, Some("hello"));
        }

        let univ_dir = subdir(dir.path(), "universal");
        let input = build_universal_macho(&univ_dir, "universal-hello");
        adhoc_sign_with_metadata(&input, Some("com.example.old"), &prior_entitlements);
        let output = sign_target(&service, &univ_dir, &input, false);
        codesign_verify(&output);
        assert_macho_cleared(&output, 2, Some("universal-hello"));
    }

    #[tokio::test]
    async fn drops_prior_metadata_from_bundle_and_nested_macho() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let prior_entitlements = dir.path().join("prior.plist");
        write_entitlements_plist(&prior_entitlements, PRIOR_ENTITLEMENT);

        for in_place in [false, true] {
            let sub = subdir(dir.path(), if in_place { "in-place" } else { "output" });
            let input = build_bundle_with_nested_binaries(&sub, &prior_entitlements);
            let bundle = sign_target(&service, &sub, &input, in_place);

            codesign_verify(&bundle);
            for rel in [MAIN_REL, HELPER_REL, FRAMEWORK_REL] {
                assert_macho_cleared(&bundle.join(rel), 1, None);
            }

            let framework = bundle.join("Contents/Frameworks/Helper.framework");
            for (link, target) in [
                ("Versions/Current", "A"),
                ("Helper", "Versions/Current/Helper"),
                ("Resources", "Versions/Current/Resources"),
            ] {
                assert_eq!(
                    fs::read_link(framework.join(link)).unwrap(),
                    Path::new(target)
                );
            }
        }
    }

    #[tokio::test]
    async fn drops_prior_metadata_through_internal_absolute_bundle_symlink() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let prior_entitlements = dir.path().join("prior.plist");
        write_entitlements_plist(&prior_entitlements, PRIOR_ENTITLEMENT);

        let src_dir = subdir(dir.path(), "src");
        let app = build_bundle_with_nested_binaries(&src_dir, &prior_entitlements);
        let framework = app.join("Contents/Frameworks/Helper.framework");
        let helper_link = framework.join("Helper");
        fs::remove_file(&helper_link).unwrap();
        let abs_target = framework.join("Versions/A/Helper");
        std::os::unix::fs::symlink(&abs_target, &helper_link).unwrap();
        adhoc_sign_with_metadata(&app, None, &prior_entitlements);

        let output = sign_target(&service, dir.path(), &app, false);
        codesign_verify(&output);
        for rel in [MAIN_REL, HELPER_REL, FRAMEWORK_REL] {
            assert_macho_cleared(&output.join(rel), 1, None);
        }

        let out_link = output.join("Contents/Frameworks/Helper.framework/Helper");
        let link_target = fs::read_link(&out_link).unwrap();
        assert!(
            !link_target.is_absolute(),
            "expected relative link target in output, got {}",
            link_target.display()
        );
        assert_eq!(
            fs::canonicalize(&out_link).unwrap(),
            fs::canonicalize(output.join(FRAMEWORK_REL)).unwrap()
        );
    }

    #[tokio::test]
    async fn explicit_cli_options_override_prior_and_preserved_metadata() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let prior_entitlements = dir.path().join("prior.plist");
        write_entitlements_plist(&prior_entitlements, PRIOR_ENTITLEMENT);
        let new_entitlements = dir.path().join("new.plist");
        write_entitlements_plist(&new_entitlements, NEW_ENTITLEMENT);

        for preserve in [false, true] {
            let sub = subdir(dir.path(), if preserve { "preserve" } else { "default" });
            let macho = artifacts::macho(&sub);
            adhoc_sign_with_metadata(&macho, Some("com.example.prior"), &prior_entitlements);

            let mut cmd = sign_command(&service.url(), APPLICATION_CERT_ID);
            if preserve {
                cmd.args(["--preserve-metadata=identifier,flags,entitlements"]);
            }
            run_ok(
                cmd.args([
                    "--identifier",
                    "com.example.cli",
                    "--code-signature-flags",
                    "runtime",
                ])
                .arg("--entitlements-xml-file")
                .arg(&new_entitlements)
                .arg(&macho),
            );
            codesign_verify(&macho);
            assert_codesign_state(
                &macho,
                "com.example.cli",
                "0x10000(runtime)",
                Some(NEW_ENTITLEMENT),
            );
        }

        let bundle_dir = subdir(dir.path(), "bundle");
        let bundle = build_bundle_with_nested_binaries(&bundle_dir, &prior_entitlements);
        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--code-signature-flags", "runtime"])
                .arg("--entitlements-xml-file")
                .arg(&new_entitlements)
                .arg(&bundle),
        );
        codesign_verify(&bundle);
        assert_codesign_state(
            &bundle.join(MAIN_REL),
            BUNDLE_IDENTIFIER,
            "0x10000(runtime)",
            Some(NEW_ENTITLEMENT),
        );
        for rel in [HELPER_REL, FRAMEWORK_REL] {
            assert_macho_cleared(&bundle.join(rel), 1, None);
        }
    }

    #[tokio::test]
    async fn preserves_selected_metadata_on_macho_and_ignores_linker_signed() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let prior_entitlements = dir.path().join("prior.plist");
        write_entitlements_plist(&prior_entitlements, PRIOR_ENTITLEMENT);

        // Thin Mach-O: comma-separated and repeated --preserve-metadata keeps requested categories.
        let thin_dir = subdir(dir.path(), "thin");
        let thin = artifacts::macho(&thin_dir);
        adhoc_sign_with_metadata(&thin, Some("com.example.prior"), &prior_entitlements);
        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args([
                    "--preserve-metadata=flags,entitlements",
                    "--preserve-metadata",
                    "identifier",
                ])
                .arg(&thin),
        );
        codesign_verify(&thin);
        assert_codesign_state(
            &thin,
            "com.example.prior",
            "0x10200(kill,runtime)",
            Some(PRIOR_ENTITLEMENT),
        );

        // Universal Mach-O: preserves identifier and runtime across both slices, drops kill and entitlements.
        let univ_dir = subdir(dir.path(), "universal");
        let univ = build_universal_macho(&univ_dir, "universal-hello");
        adhoc_sign_with_metadata(&univ, Some("com.example.univ"), &prior_entitlements);
        let output = signed_path(&univ_dir, &univ);
        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--preserve-metadata=identifier,runtime"])
                .arg(&univ)
                .arg(&output),
        );
        codesign_verify(&output);
        let data = fs::read(&output).unwrap();
        let mach = MachFile::parse(&data).unwrap();
        let slices: Vec<_> = mach.iter_macho().collect();
        assert_eq!(slices.len(), 2);
        for slice in slices {
            let sig = slice.code_signature().unwrap().unwrap();
            let cd = sig.code_directory().unwrap().unwrap();
            assert_eq!(cd.ident, "com.example.univ");
            assert_eq!(cd.flags, CodeSignatureFlags::RUNTIME);
            assert!(cd.runtime.is_some_and(|v| v != 0));
            assert!(sig.entitlements().unwrap().is_none());
            assert!(sig.entitlements_der().unwrap().is_none());
        }

        // Genuine arm64 linker-signed Mach-O ignores --preserve-metadata.
        let linker_dir = subdir(dir.path(), "linker");
        let src = linker_dir.join("linker.c");
        fs::write(&src, "int main(void) { return 0; }\n").unwrap();
        let orig = linker_dir.join("orig-name");
        run_ok(
            Command::new("cc")
                .args(["-arch", "arm64"])
                .arg(&src)
                .arg("-o")
                .arg(&orig),
        );
        let renamed = linker_dir.join("renamed-tool");
        fs::rename(&orig, &renamed).unwrap();
        let linker_data = fs::read(&renamed).unwrap();
        let linker_mach = MachFile::parse(&linker_data).unwrap();
        let linker_sig = linker_mach
            .nth_macho(0)
            .unwrap()
            .code_signature()
            .unwrap()
            .unwrap();
        let linker_cd = linker_sig.code_directory().unwrap().unwrap();
        assert!(linker_cd.flags.contains(CodeSignatureFlags::LINKER_SIGNED));
        assert_eq!(linker_cd.ident, "orig-name");

        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--preserve-metadata=identifier,flags,runtime,entitlements"])
                .arg(&renamed),
        );
        codesign_verify(&renamed);
        assert_macho_cleared(&renamed, 1, Some("renamed-tool"));
    }

    #[tokio::test]
    async fn preserves_selected_metadata_on_bundle_and_nested_macho() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let prior_entitlements = dir.path().join("prior.plist");
        write_entitlements_plist(&prior_entitlements, PRIOR_ENTITLEMENT);
        let new_entitlements = dir.path().join("new.plist");
        write_entitlements_plist(&new_entitlements, NEW_ENTITLEMENT);

        type ExpectedBinary<'a> = (&'a str, &'a str, &'a str, Option<&'a str>);
        let cases: &[(&str, &[&str], bool, [ExpectedBinary<'_>; 3])] = &[
            (
                "flags-ident",
                &["--preserve-metadata=identifier,flags"],
                false,
                [
                    (MAIN_REL, BUNDLE_IDENTIFIER, "0x10200(kill,runtime)", None),
                    (
                        HELPER_REL,
                        "com.example.nested-helper",
                        "0x10200(kill,runtime)",
                        None,
                    ),
                    (
                        FRAMEWORK_REL,
                        "com.example.e2etest.helper",
                        "0x10200(kill,runtime)",
                        None,
                    ),
                ],
            ),
            (
                "entitlements",
                &["--preserve-metadata=entitlements"],
                true,
                [
                    (
                        MAIN_REL,
                        BUNDLE_IDENTIFIER,
                        "0x0(none)",
                        Some(NEW_ENTITLEMENT),
                    ),
                    (HELPER_REL, "helper", "0x0(none)", Some(PRIOR_ENTITLEMENT)),
                    (
                        FRAMEWORK_REL,
                        "com.example.e2etest.helper",
                        "0x0(none)",
                        None,
                    ),
                ],
            ),
            (
                "all",
                &["--preserve-metadata", "all"],
                false,
                [
                    (
                        MAIN_REL,
                        BUNDLE_IDENTIFIER,
                        "0x10200(kill,runtime)",
                        Some(PRIOR_ENTITLEMENT),
                    ),
                    (
                        HELPER_REL,
                        "helper",
                        "0x10200(kill,runtime)",
                        Some(PRIOR_ENTITLEMENT),
                    ),
                    (
                        FRAMEWORK_REL,
                        "com.example.e2etest.helper",
                        "0x10200(kill,runtime)",
                        None,
                    ),
                ],
            ),
        ];

        for &(name, args, pass_new_entitlements, expected) in cases {
            let sub = subdir(dir.path(), name);
            let bundle = build_bundle_with_nested_binaries(&sub, &prior_entitlements);
            let mut cmd = sign_command(&service.url(), APPLICATION_CERT_ID);
            cmd.args(args);
            if pass_new_entitlements {
                cmd.arg("--entitlements-xml-file").arg(&new_entitlements);
            }
            run_ok(cmd.arg(&bundle));
            codesign_verify(&bundle);

            for (rel, ident, flags, ent) in expected {
                assert_codesign_state(&bundle.join(rel), ident, flags, ent);
            }
        }
    }

    #[tokio::test]
    async fn preserve_metadata_identifier_respects_bundle_main_executables_and_universal_slices() {
        let service = MockService::start().await;
        let dir = TempDir::new().unwrap();
        let prior_entitlements = dir.path().join("prior.plist");
        write_entitlements_plist(&prior_entitlements, PRIOR_ENTITLEMENT);

        // Part 1: top-level and nested bundle main executables signed with prior
        // identifiers differing from Info.plist still receive their CFBundleIdentifier,
        // while standalone nested helpers keep their preserved identifiers.
        let sub = subdir(dir.path(), "bundle-ident");
        let bundle = build_bundle_with_nested_binaries(&sub, &prior_entitlements);
        adhoc_sign_with_metadata(
            &bundle.join("Contents/Frameworks/Helper.framework/Versions/A"),
            Some("com.example.old-framework"),
            &prior_entitlements,
        );
        adhoc_sign_with_metadata(&bundle, Some("com.example.old-main"), &prior_entitlements);
        assert_codesign_state(
            &bundle.join(MAIN_REL),
            "com.example.old-main",
            "0x10202(adhoc,kill,runtime)",
            Some(PRIOR_ENTITLEMENT),
        );
        assert_codesign_state(
            &bundle.join(FRAMEWORK_REL),
            "com.example.old-framework",
            "0x10202(adhoc,kill,runtime)",
            None,
        );

        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--preserve-metadata=identifier"])
                .arg(&bundle),
        );
        codesign_verify(&bundle);
        assert_codesign_state(&bundle.join(MAIN_REL), BUNDLE_IDENTIFIER, "0x0(none)", None);
        assert_codesign_state(
            &bundle.join(FRAMEWORK_REL),
            "com.example.e2etest.helper",
            "0x0(none)",
            None,
        );
        assert_codesign_state(
            &bundle.join(HELPER_REL),
            "com.example.nested-helper",
            "0x0(none)",
            None,
        );

        // Part 2: a universal nested helper with a linker-signed arm64 slice and
        // an explicitly signed x86_64 slice preserves only the non-linker-signed
        // slice identifier (PathMultiArchIndex) without applying it to the
        // linker-signed slice.
        let mixed_sub = subdir(dir.path(), "mixed-universal");
        let mixed_bundle = build_bundle_with_nested_binaries(&mixed_sub, &prior_entitlements);
        let slice_dir = subdir(dir.path(), "slices");
        let src = slice_dir.join("helper.c");
        fs::write(&src, "int main(void) { return 0; }\n").unwrap();
        let arm64_orig = slice_dir.join("orig-arm64");
        run_ok(
            Command::new("cc")
                .args(["-arch", "arm64"])
                .arg(&src)
                .arg("-o")
                .arg(&arm64_orig),
        );
        let x86_slice = slice_dir.join("x86-slice");
        run_ok(
            Command::new("cc")
                .args(["-arch", "x86_64"])
                .arg(&src)
                .arg("-o")
                .arg(&x86_slice),
        );
        adhoc_sign_with_metadata(
            &x86_slice,
            Some("com.example.custom-x86_64"),
            &prior_entitlements,
        );
        let univ_helper = mixed_bundle.join("Contents/Helpers/universal-helper");
        run_ok(
            Command::new("lipo")
                .args(["-create"])
                .arg(&arm64_orig)
                .arg(&x86_slice)
                .arg("-output")
                .arg(&univ_helper),
        );
        fs::set_permissions(&univ_helper, fs::Permissions::from_mode(0o755)).unwrap();

        run_ok(
            sign_command(&service.url(), APPLICATION_CERT_ID)
                .args(["--preserve-metadata=identifier"])
                .arg(&mixed_bundle),
        );
        for arch in ["arm64", "x86_64"] {
            run_ok(
                Command::new("codesign")
                    .args(["--verify", "--strict", "--arch", arch])
                    .arg(&univ_helper),
            );
        }
        let univ_data = fs::read(&univ_helper).unwrap();
        let univ_mach = MachFile::parse(&univ_data).unwrap();
        let slices: Vec<_> = univ_mach.iter_macho().collect();
        assert_eq!(slices.len(), 2);
        const CPU_TYPE_X86_64: u32 = 0x0100_0007;
        const CPU_TYPE_ARM64: u32 = 0x0100_000c;
        let mut seen = Vec::new();
        for slice in slices {
            let cd = slice
                .code_signature()
                .unwrap()
                .unwrap()
                .code_directory()
                .unwrap()
                .unwrap();
            seen.push((slice.macho.header.cputype(), cd.ident.into_owned()));
        }
        seen.sort();
        assert_eq!(
            seen,
            vec![
                (CPU_TYPE_X86_64, "com.example.custom-x86_64".to_owned()),
                (CPU_TYPE_ARM64, "universal-helper".to_owned()),
            ]
        );
    }
}
