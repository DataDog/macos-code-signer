// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-Present Datadog, Inc.

//! Local Mach-O signature metadata clearing and staged Mach-O signing.
//!
//! Upstream `apple-codesign` does not currently provide an option to re-sign
//! without importing metadata from an existing embedded signature. This module
//! clears embedded Mach-O SuperBlobs in place and stages the binary before
//! delegating to `UnifiedSigner` so only caller-supplied settings are embedded.

use apple_codesign::{
    CodeSigningMagic, MachFile, SettingsScope, SigningSettings, UnifiedSigner, create_superblob,
};
use std::ffi::OsStr;
use std::path::Path;

/// Creates a private temporary staging directory removed automatically on drop.
pub(crate) fn create_staging_dir() -> anyhow::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("macos-code-signer-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    Ok(builder.tempdir()?)
}

/// Writes `data` to `dst` and copies permissions from `src`.
pub(crate) fn write_staged_file(src: &Path, dst: &Path, data: &[u8]) -> anyhow::Result<()> {
    std::fs::write(dst, data)?;
    std::fs::set_permissions(dst, std::fs::metadata(src)?.permissions())?;
    Ok(())
}

/// Replaces any temporary staging path in `err` with the caller's `input` path.
pub(crate) fn rewrite_staged_error(
    err: impl std::fmt::Display,
    staged_path: &Path,
    input: &Path,
) -> anyhow::Error {
    let mut message = err.to_string();
    let input_display = input.display().to_string();
    let staged_display = staged_path.display().to_string();
    if let Ok(canonical) = std::fs::canonicalize(staged_path) {
        let canonical_display = canonical.display().to_string();
        if canonical_display != staged_display {
            message = message.replace(&canonical_display, &input_display);
        }
    }
    message = message.replace(&staged_display, &input_display);
    anyhow::anyhow!("{message}")
}

/// Clears embedded code signature metadata from every signed slice of a thin
/// or universal Mach-O binary by replacing each SuperBlob in place with an
/// empty zero-padded SuperBlob.
///
/// Load commands, segment boundaries, platform targeting, and any embedded
/// `__TEXT,__info_plist` section remain intact.
pub(crate) fn strip_macho_signature_metadata(data: &mut [u8]) -> anyhow::Result<()> {
    let empty_superblob =
        create_superblob(CodeSigningMagic::EmbeddedSignature, std::iter::empty())?;
    let base_ptr = data.as_ptr() as usize;

    let ranges = {
        let mach = MachFile::parse(data)?;
        let mut ranges = Vec::new();
        for macho in mach.iter_macho() {
            let Some(sig_data) = macho.find_signature_data()? else {
                continue;
            };
            let len = sig_data.signature_data.len();
            if len < empty_superblob.len() {
                continue;
            }
            let start = (sig_data.signature_data.as_ptr() as usize)
                .checked_sub(base_ptr)
                .filter(|&s| s.checked_add(len).is_some_and(|end| end <= data.len()))
                .ok_or_else(|| anyhow::anyhow!("Mach-O signature slice out of bounds"))?;
            ranges.push((start, start + len));
        }
        ranges
    };

    for (start, end) in ranges {
        let slot = &mut data[start..end];
        slot.fill(0);
        slot[..empty_superblob.len()].copy_from_slice(&empty_superblob);
    }

    Ok(())
}

/// Signs a standalone Mach-O binary from a private staging copy whose prior
/// embedded signature metadata has been cleared.
pub(crate) fn sign_macho(
    mut settings: SigningSettings<'_>,
    input: &Path,
    output: &Path,
) -> anyhow::Result<()> {
    let mut data = std::fs::read(input)?;
    strip_macho_signature_metadata(&mut data)?;

    if settings.binary_identifier(SettingsScope::Main).is_none() {
        let identifier = apple_codesign::path_identifier(input)?;
        settings.set_binary_identifier(SettingsScope::Main, identifier);
    }

    let staging = create_staging_dir()?;
    let file_name = input.file_name().unwrap_or_else(|| OsStr::new("binary"));
    let staged_file = staging.path().join(file_name);
    write_staged_file(input, &staged_file, &data)?;

    UnifiedSigner::new(settings)
        .sign_path(&staged_file, output)
        .map_err(|err| rewrite_staged_error(err, &staged_file, input))?;

    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use apple_codesign::environment_constraints::EncodedEnvironmentConstraints;
    use apple_codesign::macho_builder::MachOBuilder;
    use apple_codesign::{CodeSignatureFlags, MachOSigner, UniversalBinaryBuilder};
    use x509_certificate::{CapturedX509Certificate, InMemorySigningKeyPair};

    const TEST_CERT_PEM: &str = include_str!("../tests/fixtures/test-cert.pem");
    const TEST_KEY_PEM: &str = include_str!("../tests/fixtures/test-key.pem");
    pub(crate) const MH_EXECUTE: u32 = 0x2;

    const OLD_ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>
"#;

    pub(crate) const PRIOR_FLAGS: CodeSignatureFlags = CodeSignatureFlags::RUNTIME
        .union(CodeSignatureFlags::FORCE_KILL)
        .union(CodeSignatureFlags::FORCE_HARD);

    #[derive(Debug, Eq, PartialEq)]
    pub(crate) struct SliceMeta {
        pub(crate) ident: String,
        pub(crate) flags: CodeSignatureFlags,
        pub(crate) runtime: Option<u32>,
        pub(crate) entitlement: Option<&'static str>,
        pub(crate) has_entitlements_der: bool,
        pub(crate) launch_constraints: (bool, bool, bool),
        pub(crate) has_library: bool,
    }

    pub(crate) fn cleared(ident: &str) -> SliceMeta {
        SliceMeta {
            ident: ident.to_owned(),
            flags: CodeSignatureFlags::empty(),
            runtime: None,
            entitlement: None,
            has_entitlements_der: false,
            launch_constraints: (false, false, false),
            has_library: false,
        }
    }

    pub(crate) fn inspect_slices(binary: &[u8]) -> Vec<SliceMeta> {
        let mach = MachFile::parse(binary).unwrap();
        mach.iter_macho()
            .map(|slice| {
                let sig = slice.code_signature().unwrap().unwrap();
                let cd = sig.code_directory().unwrap().unwrap();
                let entitlement = sig.entitlements().unwrap().map(|e| {
                    let xml = e.as_str();
                    if xml.contains("app-sandbox") {
                        "app-sandbox"
                    } else if xml.contains("allow-jit") {
                        "allow-jit"
                    } else {
                        panic!("unexpected entitlements XML: {xml}")
                    }
                });
                SliceMeta {
                    ident: cd.ident.into_owned(),
                    flags: cd.flags,
                    runtime: cd.runtime.filter(|&v| v != 0),
                    entitlement,
                    has_entitlements_der: sig.entitlements_der().unwrap().is_some(),
                    launch_constraints: (
                        sig.launch_constraints_self().unwrap().is_some(),
                        sig.launch_constraints_parent().unwrap().is_some(),
                        sig.launch_constraints_responsible().unwrap().is_some(),
                    ),
                    has_library: sig.library_constraints().unwrap().is_some(),
                }
            })
            .collect()
    }

    pub(crate) fn sign_with_all_prior_metadata(unsigned: &[u8]) -> Vec<u8> {
        let mut prior = SigningSettings::default();
        prior.set_binary_identifier(SettingsScope::Main, "com.example.prior");
        prior.set_code_signature_flags(SettingsScope::Main, PRIOR_FLAGS);
        prior.set_runtime_version(SettingsScope::Main, "13.2.0".parse().unwrap());
        prior
            .set_entitlements_xml(SettingsScope::Main, OLD_ENTITLEMENTS)
            .unwrap();
        let constraint = EncodedEnvironmentConstraints::default();
        prior.set_launch_constraints_self(SettingsScope::Main, constraint.clone());
        prior.set_launch_constraints_parent(SettingsScope::Main, constraint.clone());
        prior.set_launch_constraints_responsible(SettingsScope::Main, constraint.clone());
        prior.set_library_constraints(SettingsScope::Main, constraint);

        sign_bytes(unsigned, &prior)
    }

    pub(crate) fn sign_bytes(unsigned: &[u8], settings: &SigningSettings<'_>) -> Vec<u8> {
        let mut signed = Vec::new();
        MachOSigner::new(unsigned)
            .unwrap()
            .write_signed_binary(settings, &mut signed)
            .unwrap();
        signed
    }

    fn resign_via_sign_macho(
        input_bytes: &[u8],
        configure: impl FnOnce(&mut SigningSettings<'_>),
    ) -> Vec<u8> {
        let dir = tempfile::TempDir::new().unwrap();
        let input = dir.path().join("default-tool");
        let output = dir.path().join("signed-tool");
        std::fs::write(&input, input_bytes).unwrap();

        let key = InMemorySigningKeyPair::from_pkcs8_pem(TEST_KEY_PEM).unwrap();
        let cert = CapturedX509Certificate::from_pem(TEST_CERT_PEM.as_bytes()).unwrap();
        let mut settings = SigningSettings::default();
        settings.set_signing_key(&key, cert);
        configure(&mut settings);

        sign_macho(settings, &input, &output).unwrap();
        std::fs::read(&output).unwrap()
    }

    fn build_universal(slices: &[&[u8]]) -> Vec<u8> {
        let mut builder = UniversalBinaryBuilder::default();
        for slice in slices {
            builder.add_binary(slice).unwrap();
        }
        let mut out = Vec::new();
        builder.write(&mut out).unwrap();
        out
    }

    #[test]
    fn create_staging_dir_is_private_and_removed_on_drop() {
        let staged_path = {
            let staging = create_staging_dir().unwrap();
            let path = staging.path().to_path_buf();
            assert!(path.is_dir());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700);
            }
            path
        };

        assert!(!staged_path.exists());
    }

    #[test]
    fn rewrite_staged_error_replaces_canonical_path_before_raw_path() {
        #[cfg(unix)]
        let check = |staged: &Path| {
            let canonical = std::fs::canonicalize(staged).unwrap();
            let err = rewrite_staged_error(
                format!("failed to read {}", canonical.display()),
                staged,
                Path::new("/caller/tool"),
            );
            assert_eq!(err.to_string(), "failed to read /caller/tool");
            canonical
        };

        #[cfg(unix)]
        {
            let dir = tempfile::TempDir::new().unwrap();
            let real_dir = dir.path().join("real");
            std::fs::create_dir(&real_dir).unwrap();
            std::fs::write(real_dir.join("tool"), b"").unwrap();
            let link_dir = dir.path().join("link");
            std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
            check(&link_dir.join("tool"));
        }

        #[cfg(target_os = "macos")]
        {
            let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
            let staged = dir.path().join("tool");
            std::fs::write(&staged, b"").unwrap();
            let canonical = check(&staged);
            assert!(
                canonical
                    .display()
                    .to_string()
                    .ends_with(&staged.display().to_string())
            );
        }
    }

    #[test]
    fn drops_prior_metadata_by_default_and_leaves_unsigned_unchanged() {
        let arm64 = MachOBuilder::new_aarch64(MH_EXECUTE).write_macho().unwrap();
        let x86_64 = MachOBuilder::new_x86_64(MH_EXECUTE).write_macho().unwrap();

        let mut unsigned_copy = arm64.clone();
        strip_macho_signature_metadata(&mut unsigned_copy).unwrap();
        assert_eq!(unsigned_copy, arm64);

        let thin = sign_with_all_prior_metadata(&arm64);
        assert_eq!(
            inspect_slices(&resign_via_sign_macho(&thin, |_| {})),
            vec![cleared("default-tool")]
        );

        let universal = sign_with_all_prior_metadata(&build_universal(&[&arm64, &x86_64]));
        assert_eq!(
            inspect_slices(&resign_via_sign_macho(&universal, |_| {})),
            vec![cleared("default-tool"), cleared("default-tool")]
        );
    }
}
