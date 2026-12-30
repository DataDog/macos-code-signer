// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-Present Datadog, Inc.

//! Local Mach-O signature metadata filtering and staged Mach-O signing.
//!
//! Upstream `apple-codesign` does not currently provide an option to control
//! metadata imported from an existing embedded signature. This module rewrites
//! embedded Mach-O SuperBlobs in place and stages the filtered binary before
//! delegating to `UnifiedSigner` so only caller-supplied settings and
//! explicitly requested `--preserve-metadata` categories are embedded.

use crate::settings::PreserveMetadata;
use apple_codesign::cryptography::DigestType;
use apple_codesign::{
    Blob, CodeDirectoryBlob, CodeDirectoryVersion, CodeSignatureFlags, CodeSigningMagic,
    CodeSigningSlot, EmbeddedSignature, MachFile, SettingsScope, SigningSettings, UnifiedSigner,
    create_superblob,
};
use std::borrow::Cow;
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

const PRESERVED_SLOTS: &[(PreserveMetadata, &[CodeSigningSlot])] = &[
    (
        PreserveMetadata::Entitlements,
        &[CodeSigningSlot::Entitlements],
    ),
    (
        PreserveMetadata::LaunchConstraints,
        &[
            CodeSigningSlot::LaunchConstraintsSelf,
            CodeSigningSlot::LaunchConstraintsParent,
            CodeSigningSlot::LaunchConstraintsResponsibleProcess,
        ],
    ),
    (
        PreserveMetadata::LibraryConstraints,
        &[CodeSigningSlot::LibraryConstraints],
    ),
];

/// Builds a minimal SuperBlob keeping only the concrete categories in
/// `preserve` for a single slice, along with its preserved identifier when
/// requested. Returns `None` for the SuperBlob when an empty SuperBlob should
/// be written (including for every `LINKER_SIGNED` slice).
fn build_filtered_superblob(
    sig: &EmbeddedSignature<'_>,
    preserve: &[PreserveMetadata],
) -> anyhow::Result<(Option<Vec<u8>>, Option<String>)> {
    let orig_cd = sig.code_directory()?;
    if orig_cd
        .as_ref()
        .is_some_and(|cd| cd.flags.contains(CodeSignatureFlags::LINKER_SIGNED))
    {
        return Ok((None, None));
    }

    let mut blobs: Vec<(CodeSigningSlot, Vec<u8>)> = Vec::new();
    let mut preserved_ident = None;

    if let Some(cd) = orig_cd.as_deref() {
        let mut kept_flags = CodeSignatureFlags::empty();
        if preserve.contains(&PreserveMetadata::Flags) {
            kept_flags |= cd.flags - CodeSignatureFlags::ADHOC - CodeSignatureFlags::LINKER_SIGNED;
        }
        if preserve.contains(&PreserveMetadata::Runtime) {
            kept_flags |= cd.flags & CodeSignatureFlags::RUNTIME;
        }

        // Filter out 0 so v0x20500 CodeDirectories without hardened runtime do
        // not import a `0.0.0` runtime override.
        let kept_runtime = preserve
            .contains(&PreserveMetadata::Runtime)
            .then(|| cd.runtime.filter(|&v| v != 0))
            .flatten();

        let kept_ident = if preserve.contains(&PreserveMetadata::Identifier) && !cd.ident.is_empty()
        {
            preserved_ident = Some(cd.ident.to_string());
            cd.ident.as_ref()
        } else {
            ""
        };

        if !kept_ident.is_empty() || !kept_flags.is_empty() || kept_runtime.is_some() {
            let version = if kept_runtime.is_some() {
                CodeDirectoryVersion::SupportsRuntime as u32
            } else {
                CodeDirectoryVersion::Initial as u32
            };
            let filtered_cd = CodeDirectoryBlob {
                version,
                flags: kept_flags,
                // Non-zero power-of-two page_size and non-zero digest_size are
                // required by apple-codesign's CodeDirectoryBlob parser.
                digest_size: 32,
                digest_type: DigestType::Sha256,
                page_size: 4096,
                runtime: kept_runtime,
                ident: Cow::Borrowed(kept_ident),
                ..Default::default()
            };
            blobs.push((CodeSigningSlot::CodeDirectory, filtered_cd.to_blob_bytes()?));
        }
    }

    for &(category, slots) in PRESERVED_SLOTS {
        if preserve.contains(&category) {
            for &slot in slots {
                if let Some(entry) = sig.find_slot(slot) {
                    blobs.push((slot, entry.data.to_vec()));
                }
            }
        }
    }

    let superblob = if blobs.is_empty() {
        None
    } else {
        Some(create_superblob(
            CodeSigningMagic::EmbeddedSignature,
            blobs.iter(),
        )?)
    };
    Ok((superblob, preserved_ident))
}

/// Filters embedded code signature metadata from every signed slice of a thin
/// or universal Mach-O binary by rewriting each SuperBlob in place.
///
/// Load commands, segment boundaries, platform targeting, and any embedded
/// `__TEXT,__info_plist` section remain intact. `preserve` expects concrete
/// categories expanded via [`PreserveMetadata::expand`]:
/// - When `preserve` is empty, every signed slice is replaced with a
///   zero-padded empty SuperBlob.
/// - When `preserve` is non-empty, `LINKER_SIGNED` slices are still cleared
///   (matching Apple `codesign`), and non-linker-signed slices receive a
///   minimal SuperBlob containing only the requested categories.
///
/// Returns `(slice_index, identifier)` pairs for each non-linker-signed slice
/// whose identifier was preserved.
pub(crate) fn filter_macho_signature_metadata(
    data: &mut [u8],
    preserve: &[PreserveMetadata],
) -> anyhow::Result<Vec<(usize, String)>> {
    let empty_superblob =
        create_superblob(CodeSigningMagic::EmbeddedSignature, std::iter::empty())?;
    let base_ptr = data.as_ptr() as usize;

    let mut preserved_identifiers = Vec::new();
    let replacements = {
        let mach = MachFile::parse(data)?;
        let mut replacements = Vec::new();

        for (index, macho) in mach.iter_macho().enumerate() {
            let Some(sig_data) = macho.find_signature_data()? else {
                continue;
            };
            let len = sig_data.signature_data.len();
            if len < empty_superblob.len() {
                anyhow::bail!(
                    "Mach-O code signature slot is smaller than an empty SuperBlob ({len} bytes)"
                );
            }
            let start = (sig_data.signature_data.as_ptr() as usize)
                .checked_sub(base_ptr)
                .filter(|&s| s.checked_add(len).is_some_and(|end| end <= data.len()))
                .ok_or_else(|| anyhow::anyhow!("Mach-O signature slice out of bounds"))?;

            let replacement = if !preserve.is_empty()
                && let Some(sig) = macho.code_signature()?
            {
                let (superblob, ident) = build_filtered_superblob(&sig, preserve)?;
                if let Some(ident) = ident {
                    preserved_identifiers.push((index, ident));
                }
                superblob
            } else {
                None
            };

            if let Some(ref bytes) = replacement
                && bytes.len() > len
            {
                anyhow::bail!("filtered Mach-O signature exceeds original signature size");
            }
            replacements.push((start, start + len, replacement));
        }

        replacements
    };

    for (start, end, replacement) in replacements {
        let bytes = replacement.as_deref().unwrap_or(&empty_superblob);
        let slot = &mut data[start..end];
        slot.fill(0);
        slot[..bytes.len()].copy_from_slice(bytes);
    }

    Ok(preserved_identifiers)
}

/// Signs a standalone Mach-O binary from a private staging copy whose prior
/// embedded signature metadata has been filtered according to `preserve`.
pub(crate) fn sign_macho(
    mut settings: SigningSettings<'_>,
    input: &Path,
    output: &Path,
    preserve: &[PreserveMetadata],
) -> anyhow::Result<()> {
    let mut data = std::fs::read(input)?;
    let preserved_identifiers = filter_macho_signature_metadata(&mut data, preserve)?;

    // Set the default file-name identifier before UnifiedSigner imports
    // settings so filtered CodeDirectory blobs written for flags or runtime
    // never overwrite the identifier with an empty string. When Identifier is
    // preserved and --identifier was not passed, assign each non-linker-signed
    // slice's identifier under MultiArchIndex so it outranks Main.
    if settings.binary_identifier(SettingsScope::Main).is_none() {
        let identifier = apple_codesign::path_identifier(input)?;
        settings.set_binary_identifier(SettingsScope::Main, identifier);
        for (index, ident) in preserved_identifiers {
            settings.set_binary_identifier(SettingsScope::MultiArchIndex(index), ident);
        }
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
    use apple_codesign::{MachOSigner, UniversalBinaryBuilder};
    use x509_certificate::{CapturedX509Certificate, InMemorySigningKeyPair};

    const TEST_CERT_PEM: &str = include_str!("../tests/fixtures/test-cert.pem");
    const TEST_KEY_PEM: &str = include_str!("../tests/fixtures/test-key.pem");
    pub(crate) const MH_EXECUTE: u32 = 0x2;
    const PRIOR_RUNTIME_NIBBLES: u32 = 0x000d_0200; // 13.2.0

    const OLD_ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>
"#;

    const NEW_ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>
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

    fn all_preserved() -> SliceMeta {
        SliceMeta {
            ident: "com.example.prior".to_owned(),
            flags: PRIOR_FLAGS,
            runtime: Some(PRIOR_RUNTIME_NIBBLES),
            entitlement: Some("app-sandbox"),
            has_entitlements_der: true,
            launch_constraints: (true, true, true),
            has_library: true,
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

    pub(crate) fn sign_linker_signed(unsigned: &[u8]) -> Vec<u8> {
        let mut prior = SigningSettings::default();
        prior.set_binary_identifier(SettingsScope::Main, "a.out");
        prior.set_code_signature_flags(SettingsScope::Main, CodeSignatureFlags::FORCE_KILL);
        prior
            .set_entitlements_xml(SettingsScope::Main, OLD_ENTITLEMENTS)
            .unwrap();
        let mut signed = sign_bytes(unsigned, &prior);

        // Patch CodeDirectory flags in place because MachOSigner always clears LINKER_SIGNED.
        let base_ptr = signed.as_ptr() as usize;
        let offsets: Vec<usize> = {
            let mach = MachFile::parse(&signed).unwrap();
            mach.iter_macho()
                .map(|m| {
                    let sig = m.code_signature().unwrap().unwrap();
                    let cd = sig.find_slot(CodeSigningSlot::CodeDirectory).unwrap();
                    (cd.data.as_ptr() as usize) - base_ptr + 12
                })
                .collect()
        };
        let linker_flags = (CodeSignatureFlags::ADHOC
            | CodeSignatureFlags::LINKER_SIGNED
            | CodeSignatureFlags::FORCE_KILL)
            .bits()
            .to_be_bytes();
        for offset in offsets {
            signed[offset..offset + 4].copy_from_slice(&linker_flags);
        }
        signed
    }

    fn resign_via_sign_macho(
        input_bytes: &[u8],
        preserve: &[PreserveMetadata],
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

        sign_macho(settings, &input, &output, preserve).unwrap();
        std::fs::read(&output).unwrap()
    }

    pub(crate) fn build_universal(slices: &[&[u8]]) -> Vec<u8> {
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

    /// Overwrites `datasize` in the first `LC_CODE_SIGNATURE` (0x1d) load command
    /// of a 64-bit little-endian Mach-O binary.
    pub(crate) fn set_lc_code_signature_datasize(macho: &mut [u8], new_size: u32) {
        const LC_CODE_SIGNATURE: u32 = 0x1d;
        let ncmds = u32::from_le_bytes(macho[16..20].try_into().unwrap()) as usize;
        let mut off = 32; // sizeof(mach_header_64)
        for _ in 0..ncmds {
            let cmd = u32::from_le_bytes(macho[off..off + 4].try_into().unwrap());
            let cmdsize = u32::from_le_bytes(macho[off + 4..off + 8].try_into().unwrap()) as usize;
            if cmd == LC_CODE_SIGNATURE {
                macho[off + 12..off + 16].copy_from_slice(&new_size.to_le_bytes());
                return;
            }
            off += cmdsize;
        }
        panic!("LC_CODE_SIGNATURE load command not found");
    }

    #[test]
    fn filter_macho_rejects_undersized_code_signature_slot() {
        let unsigned = MachOBuilder::new_aarch64(MH_EXECUTE).write_macho().unwrap();
        let mut undersized = sign_with_all_prior_metadata(&unsigned);
        set_lc_code_signature_datasize(&mut undersized, 8);

        for preserve in [&[][..], &[PreserveMetadata::Flags][..]] {
            let mut copy = undersized.clone();
            let err = filter_macho_signature_metadata(&mut copy, preserve).unwrap_err();
            assert!(
                err.to_string().contains("smaller than an empty SuperBlob"),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn drops_prior_metadata_by_default_and_leaves_unsigned_unchanged() {
        let arm64 = MachOBuilder::new_aarch64(MH_EXECUTE).write_macho().unwrap();
        let x86_64 = MachOBuilder::new_x86_64(MH_EXECUTE).write_macho().unwrap();

        let mut unsigned_copy = arm64.clone();
        assert!(
            filter_macho_signature_metadata(&mut unsigned_copy, &[PreserveMetadata::Identifier])
                .unwrap()
                .is_empty()
        );
        assert_eq!(unsigned_copy, arm64);

        let thin = sign_with_all_prior_metadata(&arm64);
        assert_eq!(
            inspect_slices(&resign_via_sign_macho(&thin, &[], |_| {})),
            vec![cleared("default-tool")]
        );

        let universal = sign_with_all_prior_metadata(&build_universal(&[&arm64, &x86_64]));
        assert_eq!(
            inspect_slices(&resign_via_sign_macho(&universal, &[], |_| {})),
            vec![cleared("default-tool"), cleared("default-tool")]
        );
    }

    #[test]
    fn preserves_each_category_individually_and_in_combinations() {
        let unsigned = MachOBuilder::new_aarch64(MH_EXECUTE).write_macho().unwrap();
        let binary = sign_with_all_prior_metadata(&unsigned);
        let resign = |preserve: &[PreserveMetadata]| {
            inspect_slices(&resign_via_sign_macho(&binary, preserve, |_| {}))
                .pop()
                .unwrap()
        };

        // Flags only keeps non-adhoc/non-linker flags while dropping the custom runtime version.
        let mut flags_only = resign(&[PreserveMetadata::Flags]);
        assert_ne!(flags_only.runtime, Some(PRIOR_RUNTIME_NIBBLES));
        flags_only.runtime = None;
        assert_eq!(
            flags_only,
            SliceMeta {
                flags: PRIOR_FLAGS,
                ..cleared("default-tool")
            }
        );

        let cases: &[(&[PreserveMetadata], SliceMeta)] = &[
            (
                &[PreserveMetadata::Identifier],
                cleared("com.example.prior"),
            ),
            (
                &[PreserveMetadata::Entitlements],
                SliceMeta {
                    entitlement: Some("app-sandbox"),
                    has_entitlements_der: true,
                    ..cleared("default-tool")
                },
            ),
            (
                &[PreserveMetadata::Runtime],
                SliceMeta {
                    flags: CodeSignatureFlags::RUNTIME,
                    runtime: Some(PRIOR_RUNTIME_NIBBLES),
                    ..cleared("default-tool")
                },
            ),
            (
                &[PreserveMetadata::LaunchConstraints],
                SliceMeta {
                    launch_constraints: (true, true, true),
                    ..cleared("default-tool")
                },
            ),
            (
                &[PreserveMetadata::LibraryConstraints],
                SliceMeta {
                    has_library: true,
                    ..cleared("default-tool")
                },
            ),
            (
                &[
                    PreserveMetadata::Flags,
                    PreserveMetadata::Runtime,
                    PreserveMetadata::Entitlements,
                ],
                SliceMeta {
                    flags: PRIOR_FLAGS,
                    runtime: Some(PRIOR_RUNTIME_NIBBLES),
                    entitlement: Some("app-sandbox"),
                    has_entitlements_der: true,
                    ..cleared("default-tool")
                },
            ),
            (&PreserveMetadata::ALL, all_preserved()),
        ];
        for (preserve, expected) in cases {
            assert_eq!(&resign(preserve), expected, "{preserve:?}");
        }
    }

    #[test]
    fn filter_macho_drops_zero_runtime_version() {
        let unsigned = MachOBuilder::new_aarch64(MH_EXECUTE).write_macho().unwrap();
        let mut binary = sign_with_all_prior_metadata(&unsigned);

        // Replace the SuperBlob with a v0x20500 CodeDirectory carrying literal runtime=0
        // and no RUNTIME flag (as produced by Apple codesign on newer toolchains).
        let zero_rt_cd = CodeDirectoryBlob {
            version: CodeDirectoryVersion::SupportsRuntime as u32,
            flags: CodeSignatureFlags::FORCE_KILL,
            digest_size: 32,
            digest_type: DigestType::Sha256,
            page_size: 4096,
            runtime: Some(0),
            ident: Cow::Borrowed("com.example.plain"),
            ..Default::default()
        };
        let blobs = [(
            CodeSigningSlot::CodeDirectory,
            zero_rt_cd.to_blob_bytes().unwrap(),
        )];
        let zero_rt_superblob =
            create_superblob(CodeSigningMagic::EmbeddedSignature, blobs.iter()).unwrap();
        let (start, end) = {
            let base_ptr = binary.as_ptr() as usize;
            let mach = MachFile::parse(&binary).unwrap();
            let sig_data = mach
                .nth_macho(0)
                .unwrap()
                .find_signature_data()
                .unwrap()
                .unwrap();
            let start = (sig_data.signature_data.as_ptr() as usize) - base_ptr;
            (start, start + sig_data.signature_data.len())
        };
        binary[start..end].fill(0);
        binary[start..start + zero_rt_superblob.len()].copy_from_slice(&zero_rt_superblob);

        let read_cd = |bytes: &[u8]| -> Option<(String, Option<u32>)> {
            let mach = MachFile::parse(bytes).unwrap();
            let sig = mach
                .nth_macho(0)
                .unwrap()
                .code_signature()
                .unwrap()
                .unwrap();
            sig.code_directory()
                .unwrap()
                .map(|cd| (cd.ident.into_owned(), cd.runtime))
        };

        assert_eq!(
            read_cd(&binary),
            Some(("com.example.plain".to_owned(), Some(0)))
        );

        let mut runtime_only = binary.clone();
        filter_macho_signature_metadata(&mut runtime_only, &[PreserveMetadata::Runtime]).unwrap();
        assert_eq!(read_cd(&runtime_only), None);

        filter_macho_signature_metadata(
            &mut binary,
            &[PreserveMetadata::Identifier, PreserveMetadata::Runtime],
        )
        .unwrap();
        assert_eq!(
            read_cd(&binary),
            Some(("com.example.plain".to_owned(), None))
        );
    }

    #[test]
    fn explicit_cli_options_override_preserved_metadata() {
        let unsigned = MachOBuilder::new_aarch64(MH_EXECUTE).write_macho().unwrap();
        let binary = sign_with_all_prior_metadata(&unsigned);
        let all = PreserveMetadata::expand(&[PreserveMetadata::All], false);

        let overridden = &inspect_slices(&resign_via_sign_macho(&binary, &all, |s| {
            s.set_binary_identifier(SettingsScope::Main, "com.example.cli");
            s.set_code_signature_flags(SettingsScope::Main, CodeSignatureFlags::FORCE_HARD);
            s.set_entitlements_xml(SettingsScope::Main, NEW_ENTITLEMENTS)
                .unwrap();
        }))[0];
        assert_eq!(overridden.ident, "com.example.cli");
        assert_eq!(overridden.flags, CodeSignatureFlags::FORCE_HARD);
        assert_eq!(overridden.entitlement, Some("allow-jit"));
        assert!(overridden.has_entitlements_der);
    }

    #[test]
    fn ignores_preserve_metadata_on_linker_signed_slices() {
        let all = PreserveMetadata::expand(&[PreserveMetadata::All], false);
        let arm64 =
            sign_linker_signed(&MachOBuilder::new_aarch64(MH_EXECUTE).write_macho().unwrap());
        let mut copy = arm64.clone();
        assert!(
            filter_macho_signature_metadata(&mut copy, &all)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            inspect_slices(&resign_via_sign_macho(&arm64, &all, |_| {})),
            vec![cleared("default-tool")]
        );

        let x86_64 = sign_with_all_prior_metadata(
            &MachOBuilder::new_x86_64(MH_EXECUTE).write_macho().unwrap(),
        );
        let universal = build_universal(&[&arm64, &x86_64]);
        assert_eq!(
            inspect_slices(&resign_via_sign_macho(&universal, &all, |_| {})),
            vec![cleared("default-tool"), all_preserved()]
        );
    }
}
