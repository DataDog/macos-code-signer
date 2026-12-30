// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-Present Datadog, Inc.

//! Pre-signing validation for bundle directory layouts.

use anyhow::Context;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Upper bound on symlink expansions when resolving a link target.
/// Matches the typical POSIX `SYMLOOP_MAX` limit to catch symlink loops.
const MAX_SYMLINK_HOPS: usize = 40;

enum OwnedComponent {
    Prefix(OsString),
    RootDir,
    CurDir,
    ParentDir,
    Normal(OsString),
}

/// Validates that every symlink inside a bundle directory resolves within the
/// canonicalized bundle root.
///
/// Non-directory inputs (Mach-O binaries, `.dmg`, `.pkg`, standalone files,
/// or missing paths) are ignored. Real subdirectories are walked recursively;
/// directory symlinks have their targets validated without recursing into
/// them.
///
/// Dangling symlinks are resolved step by step: existing symlink components
/// are followed up to `MAX_SYMLINK_HOPS`, and non-existent trailing components
/// are normalized lexically. A dangling symlink is accepted if its resolved
/// path stays inside the bundle root, and rejected if it resolves outside.
/// Symlink loops are rejected.
pub fn validate_links(path: &Path) -> anyhow::Result<()> {
    if !path.is_dir() {
        return Ok(());
    }

    let root = fs::canonicalize(path)
        .with_context(|| format!("failed to resolve bundle root \"{}\"", path.display()))?;
    let mut dirs = VecDeque::from([(root.clone(), PathBuf::new())]);

    while let Some((dir, rel_dir)) = dirs.pop_front() {
        let mut entries = Vec::new();
        for entry in fs::read_dir(&dir)
            .with_context(|| format!("failed to read bundle directory \"{}\"", dir.display()))?
        {
            entries.push(entry.with_context(|| {
                format!(
                    "failed to read entry in bundle directory \"{}\"",
                    dir.display()
                )
            })?);
        }
        entries.sort_by_key(|entry| entry.file_name());

        for entry in entries {
            let file_type = entry
                .file_type()
                .with_context(|| format!("failed to inspect \"{}\"", entry.path().display()))?;
            let rel_path = rel_dir.join(entry.file_name());

            if file_type.is_symlink() {
                let entry_path = entry.path();
                let raw_target = fs::read_link(&entry_path).with_context(|| {
                    format!("failed to read symlink \"{}\"", entry_path.display())
                })?;
                let resolved = resolve_link(&root, &dir, &raw_target, &rel_path)?;
                if !resolved.starts_with(&root) {
                    anyhow::bail!(
                        "unsupported bundle layout: link \"{}\" resolves outside bundle root (target \"{}\")",
                        rel_path.display(),
                        raw_target.display()
                    );
                }
            } else if file_type.is_dir() {
                dirs.push_back((entry.path(), rel_path));
            }
        }
    }

    Ok(())
}

/// Prepends the components of `path` to the front of `queue` in order.
fn push_front_components(queue: &mut VecDeque<OwnedComponent>, path: &Path) {
    let components: Vec<OwnedComponent> = path
        .components()
        .map(|component| match component {
            Component::Prefix(prefix) => OwnedComponent::Prefix(prefix.as_os_str().to_os_string()),
            Component::RootDir => OwnedComponent::RootDir,
            Component::CurDir => OwnedComponent::CurDir,
            Component::ParentDir => OwnedComponent::ParentDir,
            Component::Normal(part) => OwnedComponent::Normal(part.to_os_string()),
        })
        .collect();

    for component in components.into_iter().rev() {
        queue.push_front(component);
    }
}

/// Resolves `raw_target` starting from `link_parent` (a canonical directory
/// inside `root`), expanding existing symlink components step by step and
/// normalizing any remaining non-existent components lexically.
pub(crate) fn resolve_link(
    root: &Path,
    link_parent: &Path,
    raw_target: &Path,
    link_display: &Path,
) -> anyhow::Result<PathBuf> {
    let mut current = link_parent.to_path_buf();
    let mut remaining = VecDeque::new();
    push_front_components(&mut remaining, raw_target);
    let mut hops: usize = 1;

    while let Some(component) = remaining.pop_front() {
        match component {
            OwnedComponent::Prefix(prefix) => {
                current = PathBuf::from(prefix);
            }
            OwnedComponent::RootDir => {
                current = PathBuf::from(std::path::MAIN_SEPARATOR_STR);
            }
            OwnedComponent::CurDir => {}
            OwnedComponent::ParentDir => {
                current.pop();
            }
            OwnedComponent::Normal(part) => {
                let candidate = current.join(&part);
                match fs::symlink_metadata(&candidate) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            anyhow::bail!(
                                "unsupported bundle layout: link \"{}\" exceeds maximum symlink depth (target \"{}\")",
                                link_display.display(),
                                raw_target.display()
                            );
                        }
                        let next_target = fs::read_link(&candidate).with_context(|| {
                            format!("failed to read symlink \"{}\"", candidate.display())
                        })?;
                        push_front_components(&mut remaining, &next_target);
                    }
                    Ok(_) => {
                        current = candidate;
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                    {
                        current = candidate;
                    }
                    Err(err)
                        if err.kind() == io::ErrorKind::PermissionDenied
                            && !candidate.starts_with(root) =>
                    {
                        anyhow::bail!(
                            "unsupported bundle layout: link \"{}\" resolves outside bundle root (target \"{}\")",
                            link_display.display(),
                            raw_target.display()
                        );
                    }
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("failed to inspect \"{}\"", candidate.display())
                        });
                    }
                }
            }
        }
    }

    Ok(current)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn make_bundle(dir: &Path) -> PathBuf {
        let bundle = dir.join("TestApp.app");
        fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
        bundle
    }

    #[test]
    fn ignores_non_directory_paths() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("binary");
        fs::write(&file, b"data").unwrap();

        validate_links(&file).unwrap();
        validate_links(&dir.path().join("missing")).unwrap();
    }

    #[test]
    fn accepts_internal_relative_link() {
        let dir = TempDir::new().unwrap();
        let bundle = make_bundle(dir.path());
        fs::create_dir_all(bundle.join("Contents/Helpers")).unwrap();
        fs::write(bundle.join("Contents/Helpers/helper"), b"bin").unwrap();
        symlink("../Helpers/helper", bundle.join("Contents/MacOS/helper")).unwrap();

        validate_links(&bundle).unwrap();
    }

    #[test]
    fn accepts_framework_style_layout() {
        let dir = TempDir::new().unwrap();
        let bundle = make_bundle(dir.path());
        let framework = bundle.join("Contents/Frameworks/Foo.framework");
        let version_a = framework.join("Versions/A");
        fs::create_dir_all(version_a.join("Resources")).unwrap();
        fs::write(version_a.join("Foo"), b"lib").unwrap();
        fs::write(version_a.join("Resources/Info.plist"), b"<plist/>").unwrap();

        symlink("A", framework.join("Versions/Current")).unwrap();
        symlink("Versions/Current/Foo", framework.join("Foo")).unwrap();
        symlink("Versions/Current/Resources", framework.join("Resources")).unwrap();

        validate_links(&bundle).unwrap();
    }

    #[test]
    fn rejects_absolute_link_resolving_outside_bundle() {
        let dir = TempDir::new().unwrap();
        let outside = dir.path().join("outside");
        fs::write(&outside, b"bin").unwrap();
        let bundle = make_bundle(dir.path());
        let link = bundle.join("Contents/MacOS/TestApp");
        symlink(&outside, &link).unwrap();

        let err = validate_links(&bundle).unwrap_err().to_string();
        assert!(err.contains("Contents/MacOS/TestApp"), "{err}");
        assert!(err.contains(&outside.display().to_string()), "{err}");
        assert!(err.contains("resolves outside bundle root"), "{err}");
    }

    #[test]
    fn rejects_relative_link_resolving_outside_bundle() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("outside"), b"bin").unwrap();
        let bundle = make_bundle(dir.path());
        let target = "../../../outside";
        symlink(target, bundle.join("Contents/MacOS/TestApp")).unwrap();

        let err = validate_links(&bundle).unwrap_err().to_string();
        assert!(err.contains("Contents/MacOS/TestApp"), "{err}");
        assert!(err.contains(target), "{err}");
        assert!(err.contains("resolves outside bundle root"), "{err}");
    }

    #[test]
    fn rejects_link_chain_leaving_bundle_root() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("outside"), b"bin").unwrap();
        let bundle = make_bundle(dir.path());
        symlink("second", bundle.join("Contents/first")).unwrap();
        symlink("../../outside", bundle.join("Contents/second")).unwrap();

        let err = validate_links(&bundle).unwrap_err().to_string();
        assert!(err.contains("Contents/first"), "{err}");
        assert!(err.contains("resolves outside bundle root"), "{err}");
    }

    #[test]
    fn rejects_link_to_bundle_parent() {
        let dir = TempDir::new().unwrap();
        let bundle = make_bundle(dir.path());
        symlink("..", bundle.join("parent")).unwrap();

        let err = validate_links(&bundle).unwrap_err().to_string();
        assert!(err.contains("parent"), "{err}");
        assert!(err.contains(".."), "{err}");
        assert!(err.contains("resolves outside bundle root"), "{err}");
    }

    #[test]
    fn rejects_sibling_with_matching_name_prefix() {
        let dir = TempDir::new().unwrap();
        let sibling = dir.path().join("TestApp.app-other");
        fs::create_dir_all(&sibling).unwrap();
        fs::write(sibling.join("file"), b"data").unwrap();
        let bundle = make_bundle(dir.path());
        symlink("../TestApp.app-other/file", bundle.join("link")).unwrap();

        let err = validate_links(&bundle).unwrap_err().to_string();
        assert!(err.contains("link"), "{err}");
        assert!(err.contains("resolves outside bundle root"), "{err}");
    }

    #[test]
    fn accepts_dangling_internal_link() {
        let dir = TempDir::new().unwrap();
        let bundle = make_bundle(dir.path());
        symlink("missing/file", bundle.join("Contents/dangling")).unwrap();
        symlink("../missing", bundle.join("Contents/MacOS/dangling")).unwrap();

        validate_links(&bundle).unwrap();
    }

    #[test]
    fn rejects_dangling_link_resolving_outside_bundle() {
        let dir = TempDir::new().unwrap();
        let bundle = make_bundle(dir.path());
        symlink("../../missing", bundle.join("Contents/dangling")).unwrap();

        let err = validate_links(&bundle).unwrap_err().to_string();
        assert!(err.contains("Contents/dangling"), "{err}");
        assert!(err.contains("../../missing"), "{err}");
        assert!(err.contains("resolves outside bundle root"), "{err}");
    }

    #[test]
    fn rejects_dangling_absolute_link_outside_bundle() {
        let dir = TempDir::new().unwrap();
        let bundle = make_bundle(dir.path());
        let target = dir.path().join("nonexistent/outside");
        symlink(&target, bundle.join("Contents/dangling")).unwrap();

        let err = validate_links(&bundle).unwrap_err().to_string();
        assert!(err.contains("Contents/dangling"), "{err}");
        assert!(err.contains(&target.display().to_string()), "{err}");
        assert!(err.contains("resolves outside bundle root"), "{err}");
    }

    #[test]
    fn rejects_symlink_loop() {
        let dir = TempDir::new().unwrap();
        let bundle = make_bundle(dir.path());
        symlink("b", bundle.join("Contents/a")).unwrap();
        symlink("a", bundle.join("Contents/b")).unwrap();

        let err = validate_links(&bundle).unwrap_err().to_string();
        assert!(err.contains("Contents/a"), "{err}");
        assert!(err.contains("maximum symlink depth"), "{err}");
    }
}
