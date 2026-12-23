// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-Present Datadog, Inc.

//! Private temporary bundle staging before signing.
//!
//! Copies a bundle tree without following symlinks and filters prior embedded
//! Mach-O signature metadata on staged binaries so `UnifiedSigner` embeds only
//! caller-supplied settings and explicitly requested `--preserve-metadata`
//! categories across the main executable and nested Mach-O files.

use crate::macho::{
    create_staging_dir, filter_macho_signature_metadata, rewrite_staged_error, write_staged_file,
};
use crate::settings::PreserveMetadata;
use apple_codesign::{BundleSigner, SettingsScope, SigningSettings, UnifiedSigner};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Resolves the top-level directory name of a bundle path so `DirectoryBundle`
/// preserves extension-based bundle type detection when staged.
fn bundle_dir_name(input: &Path) -> anyhow::Result<OsString> {
    let name = match input.file_name() {
        Some(name) => Some(name.to_os_string()),
        None => std::fs::canonicalize(input)?
            .file_name()
            .map(std::ffi::OsStr::to_os_string),
    };
    name.ok_or_else(|| anyhow::anyhow!("cannot determine bundle name for {}", input.display()))
}

/// Rewrites an internal absolute symlink target into a relative path from
/// `rel_dir` inside the bundle using `bundle_links::resolve_link`, so staged
/// symlinks stay local to the staging directory and remain valid in the signed
/// output after staging is removed.
#[cfg(unix)]
fn stage_symlink_target(
    target: PathBuf,
    canonical_root: &Path,
    rel_dir: &Path,
    entry_rel: &Path,
) -> anyhow::Result<PathBuf> {
    if !target.is_absolute() {
        return Ok(target);
    }
    let resolved = crate::bundle_links::resolve_link(
        canonical_root,
        &canonical_root.join(rel_dir),
        &target,
        entry_rel,
    )?;
    let target_rel = resolved.strip_prefix(canonical_root).map_err(|_| {
        anyhow::anyhow!(
            "unsupported bundle layout: link \"{}\" resolves outside bundle root (target \"{}\")",
            entry_rel.display(),
            target.display()
        )
    })?;

    let from: Vec<_> = rel_dir.components().collect();
    let to: Vec<_> = target_rel.components().collect();
    let common = from.iter().zip(&to).take_while(|(a, b)| a == b).count();

    let mut rel = PathBuf::new();
    for _ in common..from.len() {
        rel.push("..");
    }
    for comp in &to[common..] {
        rel.push(comp.as_os_str());
    }
    if rel.as_os_str().is_empty() {
        rel.push(".");
    }
    Ok(rel)
}

/// Copies `src_dir` into `dst_dir` without following symlinks and filters prior
/// embedded signature metadata on regular Mach-O files according to `preserve`.
/// When `PreserveMetadata::Identifier` is requested, records each preserved
/// identifier alongside its bundle-relative path for `SettingsScope::Path`.
fn stage_bundle_tree(
    src_dir: &Path,
    dst_dir: &Path,
    canonical_root: &Path,
    rel_dir: &Path,
    preserve: &[PreserveMetadata],
    preserved_identifiers: &mut Vec<(String, String)>,
) -> anyhow::Result<()> {
    std::fs::create_dir(dst_dir)?;

    for entry in std::fs::read_dir(src_dir)? {
        let entry = entry?;
        let src = entry.path();
        let file_name = entry.file_name();
        let dst = dst_dir.join(&file_name);
        let entry_rel = rel_dir.join(&file_name);
        let file_type = entry.file_type()?;

        if file_type.is_symlink() {
            let target = std::fs::read_link(&src)?;
            #[cfg(unix)]
            {
                let staged_target =
                    stage_symlink_target(target, canonical_root, rel_dir, &entry_rel)?;
                std::os::unix::fs::symlink(staged_target, &dst)?;
            }
            #[cfg(not(unix))]
            {
                let _ = (target, canonical_root, rel_dir, entry_rel);
                anyhow::bail!(
                    "symlinks inside bundles are only supported on Unix: {}",
                    src.display()
                );
            }
        } else if file_type.is_dir() {
            stage_bundle_tree(
                &src,
                &dst,
                canonical_root,
                &entry_rel,
                preserve,
                preserved_identifiers,
            )?;
        } else if file_type.is_file() {
            if apple_codesign::path_is_macho(&src)? {
                let mut data = std::fs::read(&src)?;
                // Leave non-Mach-O resources with colliding magic bytes intact
                // for UnifiedSigner to handle.
                if let Ok(idents) = filter_macho_signature_metadata(&mut data, preserve)
                    && let Some((_, ident)) = idents.into_iter().next()
                {
                    let rel_key = entry_rel
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/");
                    preserved_identifiers.push((rel_key, ident));
                }
                write_staged_file(&src, &dst, &data)?;
            } else {
                std::fs::copy(&src, &dst)?;
            }
        } else {
            anyhow::bail!("unsupported file type in bundle: {}", src.display());
        }
    }

    Ok(())
}

/// Signs a bundle from a private staging copy whose Mach-O files have had
/// prior embedded signature metadata filtered according to `preserve`.
pub(crate) fn sign_bundle(
    mut settings: SigningSettings<'_>,
    input: &Path,
    output: &Path,
    preserve: &[PreserveMetadata],
) -> anyhow::Result<()> {
    // Validate the bundle before staging to avoid copying invalid directories.
    BundleSigner::new_from_path(input)?;

    let canonical_root = std::fs::canonicalize(input)?;
    let staging = create_staging_dir()?;
    let staged_root = staging.path().join(bundle_dir_name(input)?);
    let mut preserved_identifiers = Vec::new();
    stage_bundle_tree(
        input,
        &staged_root,
        &canonical_root,
        Path::new(""),
        preserve,
        &mut preserved_identifiers,
    )?;

    for (rel_path, ident) in preserved_identifiers {
        settings.set_binary_identifier(SettingsScope::Path(rel_path), ident);
    }

    UnifiedSigner::new(settings)
        .sign_path(&staged_root, output)
        .map_err(|err| rewrite_staged_error(err, &staged_root, input))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::tests::{
        MH_EXECUTE, PRIOR_FLAGS, inspect_slices, sign_with_all_prior_metadata,
    };
    use apple_codesign::MachFile;
    use apple_codesign::macho_builder::MachOBuilder;

    #[test]
    fn stage_bundle_tree_replicates_layout_and_filters_macho_metadata() {
        let src_parent = tempfile::TempDir::new().unwrap();
        let src_bundle = src_parent.path().join("Sample.app");
        let helpers_dir = src_bundle.join("Contents/Helpers");
        let macos_dir = src_bundle.join("Contents/MacOS");
        let versions_dir = src_bundle.join("Contents/Frameworks/Helper.framework/Versions");
        std::fs::create_dir_all(&helpers_dir).unwrap();
        std::fs::create_dir_all(&macos_dir).unwrap();
        std::fs::create_dir_all(versions_dir.join("A")).unwrap();
        std::fs::write(src_bundle.join("Contents/Info.plist"), "<plist/>").unwrap();

        let unsigned = MachOBuilder::new_aarch64(MH_EXECUTE).write_macho().unwrap();
        let signed = sign_with_all_prior_metadata(&unsigned);
        let src_macho = helpers_dir.join("helper");
        std::fs::write(&src_macho, &signed).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&src_macho, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::os::unix::fs::symlink("A", versions_dir.join("Current")).unwrap();
            std::os::unix::fs::symlink("nonexistent-target", src_bundle.join("Contents/dangling"))
                .unwrap();
            std::os::unix::fs::symlink(&src_macho, macos_dir.join("abs-helper")).unwrap();
            std::os::unix::fs::symlink(
                src_bundle.join("Contents/missing-internal"),
                macos_dir.join("abs-dangling"),
            )
            .unwrap();
            std::os::unix::fs::symlink(
                src_bundle.join("Contents/missing/../Helpers/helper"),
                macos_dir.join("abs-dotdot-missing"),
            )
            .unwrap();
        }

        let canonical_root = std::fs::canonicalize(&src_bundle).unwrap();
        let staging = tempfile::TempDir::new().unwrap();
        let dst = staging.path().join("Default.app");
        let mut ids = Vec::new();
        stage_bundle_tree(
            &src_bundle,
            &dst,
            &canonical_root,
            Path::new(""),
            &[],
            &mut ids,
        )
        .unwrap();
        assert!(ids.is_empty());

        assert_eq!(
            std::fs::read_to_string(dst.join("Contents/Info.plist")).unwrap(),
            "<plist/>"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::read_link(
                    dst.join("Contents/Frameworks/Helper.framework/Versions/Current")
                )
                .unwrap(),
                Path::new("A")
            );
            assert_eq!(
                std::fs::read_link(dst.join("Contents/dangling")).unwrap(),
                Path::new("nonexistent-target")
            );
            assert_eq!(
                std::fs::read_link(dst.join("Contents/MacOS/abs-helper")).unwrap(),
                Path::new("../Helpers/helper")
            );
            assert_eq!(
                std::fs::read_link(dst.join("Contents/MacOS/abs-dangling")).unwrap(),
                Path::new("../missing-internal")
            );
            assert_eq!(
                std::fs::read_link(dst.join("Contents/MacOS/abs-dotdot-missing")).unwrap(),
                Path::new("../Helpers/helper")
            );
            // Reading through the rewritten symlink observes the stripped staged Mach-O.
            let via_link = std::fs::read(dst.join("Contents/MacOS/abs-helper")).unwrap();
            let via_mach = MachFile::parse(&via_link).unwrap();
            let via_sig = via_mach
                .nth_macho(0)
                .unwrap()
                .code_signature()
                .unwrap()
                .unwrap();
            assert!(via_sig.code_directory().unwrap().is_none());
            let mode = std::fs::metadata(dst.join("Contents/Helpers/helper"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);
        }

        let staged_bytes = std::fs::read(dst.join("Contents/Helpers/helper")).unwrap();
        let staged_mach = MachFile::parse(&staged_bytes).unwrap();
        let staged_sig = staged_mach
            .nth_macho(0)
            .unwrap()
            .code_signature()
            .unwrap()
            .unwrap();
        assert!(staged_sig.code_directory().unwrap().is_none());
        assert!(staged_sig.entitlements().unwrap().is_none());
        assert_eq!(
            inspect_slices(&std::fs::read(&src_macho).unwrap())[0].entitlement,
            Some("app-sandbox")
        );

        // Selective preserve staging: collects preserved identifier and keeps only requested fields.
        let dst_preserved = staging.path().join("Preserved.app");
        let mut ids = Vec::new();
        stage_bundle_tree(
            &src_bundle,
            &dst_preserved,
            &canonical_root,
            Path::new(""),
            &[PreserveMetadata::Identifier, PreserveMetadata::Flags],
            &mut ids,
        )
        .unwrap();
        assert_eq!(
            ids,
            vec![(
                "Contents/Helpers/helper".to_owned(),
                "com.example.prior".to_owned(),
            )]
        );
        let staged_meta =
            &inspect_slices(&std::fs::read(dst_preserved.join("Contents/Helpers/helper")).unwrap())
                [0];
        assert_eq!(staged_meta.ident, "com.example.prior");
        assert_eq!(staged_meta.flags, PRIOR_FLAGS);
        assert!(staged_meta.entitlement.is_none());
    }

    #[test]
    fn sign_bundle_reports_input_path_instead_of_staging_dir_on_error() {
        let dir = tempfile::TempDir::new().unwrap();
        let bundle = dir.path().join("NoId.app");
        let contents = bundle.join("Contents");
        std::fs::create_dir_all(&contents).unwrap();
        std::fs::write(
            contents.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundlePackageType</key><string>APPL</string></dict></plist>"#,
        )
        .unwrap();

        let output = dir.path().join("Out.app");
        let err = sign_bundle(SigningSettings::default(), &bundle, &output, &[]).unwrap_err();
        let message = err.to_string();

        assert!(
            message.contains(&bundle.display().to_string()),
            "expected caller path {} in error: {message}",
            bundle.display()
        );
        assert!(
            !message.contains("macos-code-signer-"),
            "unexpected staging path in error: {message}"
        );
    }
}
