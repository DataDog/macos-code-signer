// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-Present Datadog, Inc.

//! Signs standalone non-Mach-O files, such as scripts, the way Apple
//! `codesign` does: the CodeDirectory, requirement set, optional entitlements
//! and CMS signature are each stored in a `com.apple.cs.*` extended
//! attribute of the file, which `codesign -dv` reports as `Format=generic`.

use anyhow::Context as _;
use apple_codesign::{
    CodeDirectoryBlob, CodeDirectoryVersion, CodeRequirements, CodeSignatureFlags, CodeSigningSlot,
    EmbeddedSignature, EmbeddedSignatureBuilder, EntitlementsBlob, RequirementSetBlob,
    RequirementType, SettingsScope, SigningSettings, derive_designated_requirements,
    path_identifier,
};
use std::borrow::Cow;
use std::path::Path;

/// Prefix of every extended attribute macOS code signing uses.
const XATTR_PREFIX: &str = "com.apple.cs.";
const CODE_DIRECTORY_XATTR: &str = "com.apple.cs.CodeDirectory";
const CODE_ENTITLEMENTS_XATTR: &str = "com.apple.cs.CodeEntitlements";
const CODE_REQUIREMENTS_XATTR: &str = "com.apple.cs.CodeRequirements";
const CODE_SIGNATURE_XATTR: &str = "com.apple.cs.CodeSignature";

/// Signature components, each written to its own extended attribute.
struct Components {
    code_directory: Vec<u8>,
    requirements: Vec<u8>,
    entitlements: Option<Vec<u8>>,
    /// Raw CMS DER, with no blob header.
    cms: Vec<u8>,
}

/// Signs the file at `input` and writes it to `output`, or in place when
/// both are the same file. The identifier defaults to the file name without
/// its extension, like Apple `codesign` with a signing certificate.
pub fn sign(settings: &SigningSettings, input: &Path, output: &Path) -> anyhow::Result<()> {
    let identifier = match settings.binary_identifier(SettingsScope::Main) {
        Some(identifier) => identifier.to_owned(),
        None => path_identifier(input)?,
    };

    if !is_same_file(input, output)? {
        if let Some(parent) = output.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(input, output).with_context(|| {
            format!("failed to copy {} to {}", input.display(), output.display())
        })?;
    }

    let content = std::fs::read(output)?;
    let components = create_components(settings, &identifier, &content)?;
    write_xattrs(output, &components)
        .with_context(|| format!("failed to write the signature of {}", output.display()))
}

/// Whether `input` and `output` name the same existing file.
fn is_same_file(input: &Path, output: &Path) -> anyhow::Result<bool> {
    Ok(output.exists() && std::fs::canonicalize(input)? == std::fs::canonicalize(output)?)
}

/// Builds the signature components for `content`, signed with the settings'
/// signing key.
fn create_components(
    settings: &SigningSettings,
    identifier: &str,
    content: &[u8],
) -> anyhow::Result<Components> {
    let (signing_key, signing_cert) = settings
        .signing_key()
        .context("no signing key configured")?;

    let digest_type = settings.digest_type(SettingsScope::Main);
    let mut flags = settings
        .code_signature_flags(SettingsScope::Main)
        .unwrap_or_else(CodeSignatureFlags::empty);
    flags -= CodeSignatureFlags::ADHOC;

    // One hash over the whole file, or none for an empty file, with a page
    // size of 1 (serialized as log2 0), as Apple writes.
    let code_digests = if content.is_empty() {
        Vec::new()
    } else {
        vec![digest_type.digest_data(content)?.into()]
    };
    let mut code_directory = CodeDirectoryBlob {
        flags,
        code_limit: u32::try_from(content.len()).context("file is too large to sign")?,
        digest_size: digest_type.hash_len()? as u8,
        digest_type,
        page_size: 1,
        team_name: settings.team_id().map(|team| Cow::Owned(team.to_owned())),
        ident: Cow::Owned(identifier.to_owned()),
        code_digests,
        ..Default::default()
    };
    // Apple writes at least 0x20100, whose scatter offset apple-codesign
    // serializes as 0.
    code_directory.adjust_version(None);
    code_directory.version = code_directory
        .version
        .max(CodeDirectoryVersion::SupportsScatter as u32);

    let mut requirements = CodeRequirements::default();
    requirements.push(derive_designated_requirements(
        signing_cert,
        settings.certificate_chain(),
        Some(identifier.to_owned()),
    )?);
    let mut requirement_set = RequirementSetBlob::default();
    requirements.add_to_requirement_set(&mut requirement_set, RequirementType::Designated)?;

    let entitlements_xml = settings.entitlements_xml(SettingsScope::Main)?;

    // The builder fills the special slot digests (requirement set and
    // optional entitlements) and the CMS code directory hash attributes.
    let mut builder = EmbeddedSignatureBuilder::default();
    builder.add_blob(CodeSigningSlot::RequirementSet, requirement_set.into())?;
    if let Some(entitlements) = &entitlements_xml {
        builder.add_blob(
            CodeSigningSlot::Entitlements,
            EntitlementsBlob::from_string(entitlements).into(),
        )?;
    }
    builder.add_code_directory(CodeSigningSlot::CodeDirectory, code_directory)?;
    builder.create_cms_signature(
        signing_key,
        signing_cert,
        settings.time_stamp_url(),
        settings.certificate_chain().iter().cloned(),
        settings.signing_time(),
    )?;
    let superblob = builder.create_superblob()?;

    let signature = EmbeddedSignature::from_bytes(&superblob)?;
    let slot_data = |slot| {
        signature
            .find_slot(slot)
            .map(|entry| entry.data.to_vec())
            .with_context(|| format!("signature has no {slot:?} slot"))
    };
    let entitlements = entitlements_xml
        .is_some()
        .then(|| slot_data(CodeSigningSlot::Entitlements))
        .transpose()?;
    Ok(Components {
        code_directory: slot_data(CodeSigningSlot::CodeDirectory)?,
        requirements: slot_data(CodeSigningSlot::RequirementSet)?,
        entitlements,
        cms: signature
            .signature_data()?
            .context("signature has no CMS data")?
            .to_vec(),
    })
}

/// Replaces any existing code signing attributes of `path` with
/// `components`. Other extended attributes are kept.
fn write_xattrs(path: &Path, components: &Components) -> std::io::Result<()> {
    for name in xattr::list_deref(path)? {
        if name.to_string_lossy().starts_with(XATTR_PREFIX) {
            xattr::remove_deref(path, &name)?;
        }
    }

    xattr::set_deref(path, CODE_DIRECTORY_XATTR, &components.code_directory)?;
    xattr::set_deref(path, CODE_REQUIREMENTS_XATTR, &components.requirements)?;
    if let Some(entitlements) = &components.entitlements {
        xattr::set_deref(path, CODE_ENTITLEMENTS_XATTR, entitlements)?;
    }
    xattr::set_deref(path, CODE_SIGNATURE_XATTR, &components.cms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apple_codesign::Blob;
    use sha2::{Digest as _, Sha256};
    use tempfile::TempDir;
    use x509_certificate::{CapturedX509Certificate, InMemorySigningKeyPair};

    const TEST_CERT_PEM: &str = include_str!("../tests/fixtures/test-cert.pem");
    const TEST_KEY_PEM: &str = include_str!("../tests/fixtures/test-key.pem");
    const SCRIPT: &[u8] = b"#!/bin/sh\necho hello\n";

    fn test_key() -> (InMemorySigningKeyPair, CapturedX509Certificate) {
        (
            InMemorySigningKeyPair::from_pkcs8_pem(TEST_KEY_PEM).unwrap(),
            CapturedX509Certificate::from_pem(TEST_CERT_PEM.as_bytes()).unwrap(),
        )
    }

    /// Parses the CodeDirectory written to `path`.
    fn read_code_directory(path: &Path) -> CodeDirectoryBlob<'static> {
        let data = xattr::get(path, CODE_DIRECTORY_XATTR).unwrap().unwrap();
        CodeDirectoryBlob::from_blob_bytes(&data)
            .unwrap()
            .to_owned()
    }

    fn write_script(dir: &TempDir) -> std::path::PathBuf {
        let path = dir.path().join("hello.sh");
        std::fs::write(&path, SCRIPT).unwrap();
        path
    }

    #[test]
    fn signs_with_a_whole_file_code_directory() {
        let (key, cert) = test_key();
        let mut settings = SigningSettings::default();
        settings.set_signing_key(&key, cert);
        settings.set_code_signature_flags(
            SettingsScope::Main,
            CodeSignatureFlags::RUNTIME | CodeSignatureFlags::ADHOC,
        );
        let dir = TempDir::new().unwrap();
        let path = write_script(&dir);

        sign(&settings, &path, &path).unwrap();

        let code_directory = read_code_directory(&path);
        assert_eq!(code_directory.version, 0x20100);
        assert_eq!(code_directory.ident, "hello");
        assert_eq!(code_directory.code_limit as usize, SCRIPT.len());
        assert_eq!(code_directory.page_size, 1);
        assert_eq!(code_directory.flags, CodeSignatureFlags::RUNTIME);
        assert_eq!(code_directory.code_digests.len(), 1);
        assert_eq!(
            code_directory.code_digests[0].data.as_ref(),
            Sha256::digest(SCRIPT).as_slice()
        );
        assert!(
            code_directory
                .slot_digests()
                .contains_key(&CodeSigningSlot::RequirementSet)
        );
        assert!(
            !xattr::get(&path, CODE_SIGNATURE_XATTR)
                .unwrap()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn signs_an_empty_file_with_no_code_slot() {
        let (key, cert) = test_key();
        let mut settings = SigningSettings::default();
        settings.set_signing_key(&key, cert);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("__init__.py");
        std::fs::write(&path, b"").unwrap();

        sign(&settings, &path, &path).unwrap();

        let data = xattr::get(&path, CODE_DIRECTORY_XATTR).unwrap().unwrap();
        let code_directory = CodeDirectoryBlob::from_blob_bytes(&data).unwrap();
        assert_eq!(code_directory.version, 0x20100);
        assert_eq!(code_directory.code_limit, 0);
        assert_eq!(code_directory.page_size, 1);
        assert!(code_directory.code_digests.is_empty());
        // The hash offset points at the end of the blob: no code slots.
        let hash_offset = u32::from_be_bytes(data[16..20].try_into().unwrap());
        assert_eq!(hash_offset as usize, data.len());
    }

    #[test]
    fn writes_a_designated_requirement_with_the_identifier() {
        let (key, cert) = test_key();
        let mut settings = SigningSettings::default();
        settings.set_signing_key(&key, cert);
        settings.set_binary_identifier(SettingsScope::Main, "com.example.script");
        let dir = TempDir::new().unwrap();
        let path = write_script(&dir);

        sign(&settings, &path, &path).unwrap();

        let data = xattr::get(&path, CODE_REQUIREMENTS_XATTR).unwrap().unwrap();
        let requirement_set = RequirementSetBlob::from_blob_bytes(&data).unwrap();
        let designated = requirement_set
            .requirements
            .get(&RequirementType::Designated)
            .expect("a designated requirement")
            .parse_expressions()
            .unwrap()
            .to_string();
        assert!(
            designated.contains("identifier \"com.example.script\""),
            "{designated}"
        );
        assert_eq!(read_code_directory(&path).ident, "com.example.script");
    }

    #[test]
    fn replaces_stale_signature_attributes() {
        let (key, cert) = test_key();
        let mut settings = SigningSettings::default();
        settings.set_signing_key(&key, cert);
        let dir = TempDir::new().unwrap();
        let path = write_script(&dir);
        xattr::set(&path, "com.apple.cs.CodeEntitlements", b"stale").unwrap();
        xattr::set(&path, "com.example.keep", b"keep").unwrap();

        sign(&settings, &path, &path).unwrap();

        let names: Vec<_> = xattr::list(&path)
            .unwrap()
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        assert!(
            !names.contains(&"com.apple.cs.CodeEntitlements".to_owned()),
            "{names:?}"
        );
        assert_eq!(
            xattr::get(&path, "com.example.keep").unwrap().as_deref(),
            Some(&b"keep"[..])
        );
    }

    #[test]
    fn leaves_the_input_untouched_when_signing_to_an_output_path() {
        let (key, cert) = test_key();
        let mut settings = SigningSettings::default();
        settings.set_signing_key(&key, cert);
        let dir = TempDir::new().unwrap();
        let input = write_script(&dir);
        let output = dir.path().join("signed").join("hello.sh");

        sign(&settings, &input, &output).unwrap();

        assert_eq!(std::fs::read(&output).unwrap(), SCRIPT);
        assert_eq!(read_code_directory(&output).ident, "hello");
        assert!(xattr::get(&input, CODE_DIRECTORY_XATTR).unwrap().is_none());
    }

    #[test]
    fn embeds_entitlements() {
        let (key, cert) = test_key();
        let mut settings = SigningSettings::default();
        settings.set_signing_key(&key, cert);
        settings
            .set_entitlements_xml(
                SettingsScope::Main,
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>"#,
            )
            .unwrap();
        let dir = TempDir::new().unwrap();
        let path = write_script(&dir);

        sign(&settings, &path, &path).unwrap();

        let entitlements_data = xattr::get(&path, CODE_ENTITLEMENTS_XATTR)
            .unwrap()
            .expect("a CodeEntitlements attribute");
        let blob = EntitlementsBlob::from_blob_bytes(&entitlements_data).unwrap();
        assert_eq!(
            blob.as_str(),
            settings
                .entitlements_xml(SettingsScope::Main)
                .unwrap()
                .unwrap()
        );
        assert!(
            blob.as_str().contains("com.apple.security.cs.allow-jit"),
            "{}",
            blob.as_str()
        );

        let code_directory = read_code_directory(&path);
        assert_eq!(code_directory.ident, "hello");
        let slot_digest = code_directory
            .slot_digests()
            .get(&CodeSigningSlot::Entitlements)
            .expect("CodeDirectory slot 5 digest");
        assert_eq!(
            slot_digest.data.as_ref(),
            Sha256::digest(&entitlements_data).as_slice()
        );
        assert!(
            !code_directory
                .slot_digests()
                .contains_key(&CodeSigningSlot::EntitlementsDer)
        );
        assert!(
            xattr::get(&path, "com.apple.cs.CodeEntitlementDER")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn embeds_entitlements_on_an_empty_file() {
        let (key, cert) = test_key();
        let mut settings = SigningSettings::default();
        settings.set_signing_key(&key, cert);
        settings
            .set_entitlements_xml(
                SettingsScope::Main,
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>"#,
            )
            .unwrap();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("__init__.py");
        std::fs::write(&path, b"").unwrap();

        sign(&settings, &path, &path).unwrap();

        let entitlements_data = xattr::get(&path, CODE_ENTITLEMENTS_XATTR)
            .unwrap()
            .expect("a CodeEntitlements attribute");
        let blob = EntitlementsBlob::from_blob_bytes(&entitlements_data).unwrap();
        assert_eq!(
            blob.as_str(),
            settings
                .entitlements_xml(SettingsScope::Main)
                .unwrap()
                .unwrap()
        );

        let code_directory = read_code_directory(&path);
        assert_eq!(code_directory.code_limit, 0);
        assert!(code_directory.code_digests.is_empty());
        let slot_digest = code_directory
            .slot_digests()
            .get(&CodeSigningSlot::Entitlements)
            .expect("CodeDirectory slot 5 digest");
        assert_eq!(
            slot_digest.data.as_ref(),
            Sha256::digest(&entitlements_data).as_slice()
        );
        assert!(
            !code_directory
                .slot_digests()
                .contains_key(&CodeSigningSlot::EntitlementsDer)
        );
        assert!(
            xattr::get(&path, "com.apple.cs.CodeEntitlementDER")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn replaces_entitlements_when_resigning() {
        let (key, cert) = test_key();
        let dir = TempDir::new().unwrap();
        let path = write_script(&dir);

        let mut settings_a = SigningSettings::default();
        settings_a.set_signing_key(&key, cert.clone());
        settings_a
            .set_entitlements_xml(
                SettingsScope::Main,
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>"#,
            )
            .unwrap();
        sign(&settings_a, &path, &path).unwrap();
        let entitlements_a = xattr::get(&path, CODE_ENTITLEMENTS_XATTR).unwrap().unwrap();

        let mut settings_b = SigningSettings::default();
        settings_b.set_signing_key(&key, cert);
        settings_b
            .set_entitlements_xml(
                SettingsScope::Main,
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.cs.allow-unsigned-executable-memory</key><true/></dict></plist>"#,
            )
            .unwrap();
        sign(&settings_b, &path, &path).unwrap();

        let entitlements_b = xattr::get(&path, CODE_ENTITLEMENTS_XATTR)
            .unwrap()
            .expect("an updated CodeEntitlements attribute");
        assert_ne!(entitlements_b, entitlements_a);
        let blob = EntitlementsBlob::from_blob_bytes(&entitlements_b).unwrap();
        assert!(
            blob.as_str()
                .contains("com.apple.security.cs.allow-unsigned-executable-memory"),
            "{}",
            blob.as_str()
        );
        assert!(
            !blob.as_str().contains("com.apple.security.cs.allow-jit"),
            "{}",
            blob.as_str()
        );

        let code_directory = read_code_directory(&path);
        let slot_digest = code_directory
            .slot_digests()
            .get(&CodeSigningSlot::Entitlements)
            .expect("CodeDirectory slot 5 digest");
        assert_eq!(
            slot_digest.data.as_ref(),
            Sha256::digest(&entitlements_b).as_slice()
        );
    }

    #[test]
    fn embeds_entitlements_when_signing_to_an_output_path() {
        let (key, cert) = test_key();
        let mut settings = SigningSettings::default();
        settings.set_signing_key(&key, cert);
        settings
            .set_entitlements_xml(
                SettingsScope::Main,
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>"#,
            )
            .unwrap();
        let dir = TempDir::new().unwrap();
        let input = write_script(&dir);
        let output = dir.path().join("signed").join("hello.sh");

        sign(&settings, &input, &output).unwrap();

        let entitlements_data = xattr::get(&output, CODE_ENTITLEMENTS_XATTR)
            .unwrap()
            .expect("a CodeEntitlements attribute on output");
        let blob = EntitlementsBlob::from_blob_bytes(&entitlements_data).unwrap();
        assert!(
            blob.as_str().contains("com.apple.security.cs.allow-jit"),
            "{}",
            blob.as_str()
        );
        let slot_digest = read_code_directory(&output)
            .slot_digests()
            .get(&CodeSigningSlot::Entitlements)
            .expect("CodeDirectory slot 5 digest")
            .data
            .to_vec();
        assert_eq!(slot_digest, Sha256::digest(&entitlements_data).as_slice());

        assert!(xattr::get(&input, CODE_DIRECTORY_XATTR).unwrap().is_none());
        assert!(
            xattr::get(&input, CODE_ENTITLEMENTS_XATTR)
                .unwrap()
                .is_none()
        );
    }
}
