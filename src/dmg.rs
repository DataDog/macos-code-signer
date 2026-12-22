// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-Present Datadog, Inc.

//! Validation for UDIF `.dmg` disk image `koly` trailers before signing.
//!
//! `apple-codesign` only checks the `koly` magic before signing a `.dmg`:
//! - It casts the 64-bit plist end offset to a 32-bit `code_limit`, so images
//!   whose plist ends past `u32::MAX` wrap silently.
//! - It digests `[0, code_signature_offset)` when `code_signature_offset` is
//!   nonzero, or `[0, trailer_offset)` when it is 0, while setting `code_limit`
//!   and writing the signature at the plist end offset. Any mismatch makes the
//!   digested range disagree with `code_limit` and the written signature.
//! - It does not check `header_size` or verify that fork, plist, and signature
//!   ranges stay before the trailer using checked arithmetic.

use apple_codesign::dmg::{KolyTrailer, path_is_dmg};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

/// Expected size of a UDIF `koly` trailer, in bytes.
const KOLY_SIZE: u64 = 512;

/// Expected magic bytes at the start of a UDIF `koly` trailer.
const KOLY_MAGIC: &[u8; 4] = b"koly";

/// Validates the `koly` trailer when `path` is a `.dmg` disk image.
/// Non-DMG paths return `Ok(())`.
pub fn validate_if_dmg(path: &Path) -> anyhow::Result<()> {
    if !path.is_file() || !path_is_dmg(path)? {
        return Ok(());
    }
    validate_path(path)
}

/// Opens `path` and validates its 512-byte `koly` trailer.
fn validate_path(path: &Path) -> anyhow::Result<()> {
    let mut file = File::open(path)
        .map_err(|err| anyhow::anyhow!("failed to open \"{}\": {err}", path.display()))?;
    validate_reader(&mut file).map_err(|err| anyhow::anyhow!("\"{}\": {err}", path.display()))
}

/// Reads and validates the 512-byte `koly` trailer at the end of `reader`.
fn validate_reader<R: Read + Seek>(reader: &mut R) -> anyhow::Result<()> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    let trailer_offset = file_len.checked_sub(KOLY_SIZE).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid DMG trailer: file size ({file_len}) is smaller than {KOLY_SIZE} bytes"
        )
    })?;

    reader.seek(SeekFrom::Start(trailer_offset))?;
    let mut trailer_bytes = [0u8; KOLY_SIZE as usize];
    reader.read_exact(&mut trailer_bytes)?;

    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing)? != 0 {
        anyhow::bail!("invalid DMG trailer: unexpected data after koly trailer");
    }

    if &trailer_bytes[..4] != KOLY_MAGIC {
        anyhow::bail!("invalid DMG trailer: signature magic is not \"koly\"");
    }

    let koly = KolyTrailer::read_from(&mut Cursor::new(&trailer_bytes)).map_err(|err| {
        anyhow::anyhow!("invalid DMG trailer: failed to parse koly header: {err}")
    })?;

    validate_trailer(&koly, file_len)
}

/// Validates a parsed `KolyTrailer` against `file_len`.
fn validate_trailer(koly: &KolyTrailer, file_len: u64) -> anyhow::Result<()> {
    let trailer_offset = file_len.checked_sub(KOLY_SIZE).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid DMG trailer: file size ({file_len}) is smaller than {KOLY_SIZE} bytes"
        )
    })?;

    if &koly.signature != KOLY_MAGIC {
        anyhow::bail!("invalid DMG trailer: signature magic is not \"koly\"");
    }

    if koly.header_size != KOLY_SIZE as u32 {
        anyhow::bail!(
            "invalid DMG trailer: header_size is {}, expected {KOLY_SIZE}",
            koly.header_size
        );
    }

    checked_range_end(
        "data_fork",
        koly.data_fork_offset,
        koly.data_fork_length,
        trailer_offset,
    )?;
    checked_range_end(
        "rsrc_fork",
        koly.rsrc_fork_offset,
        koly.rsrc_fork_length,
        trailer_offset,
    )?;
    let offset_after_plist = checked_range_end(
        "plist",
        koly.plist_offset,
        koly.plist_length,
        trailer_offset,
    )?;

    if u32::try_from(offset_after_plist).is_err() {
        anyhow::bail!(
            "invalid DMG trailer: plist end offset ({offset_after_plist}) exceeds 32-bit code limit ({})",
            u32::MAX
        );
    }

    if koly.code_signature_offset == 0 {
        if koly.code_signature_size != 0 {
            anyhow::bail!(
                "invalid DMG trailer: code_signature_size is {}, expected 0 when code_signature_offset is 0",
                koly.code_signature_size
            );
        }
        if offset_after_plist != trailer_offset {
            anyhow::bail!(
                "invalid DMG trailer: plist end offset ({offset_after_plist}) does not match trailer offset ({trailer_offset})"
            );
        }
    } else {
        if koly.code_signature_offset != offset_after_plist {
            anyhow::bail!(
                "invalid DMG trailer: code_signature_offset ({}) does not equal plist end offset ({offset_after_plist})",
                koly.code_signature_offset
            );
        }
        if koly.code_signature_size == 0 {
            anyhow::bail!(
                "invalid DMG trailer: code_signature_size is 0 while code_signature_offset is {}",
                koly.code_signature_offset
            );
        }
        checked_range_end(
            "code_signature",
            koly.code_signature_offset,
            koly.code_signature_size,
            trailer_offset,
        )?;
    }

    Ok(())
}

/// Computes `offset + length` with checked arithmetic and ensures it does not
/// exceed `limit`.
fn checked_range_end(name: &str, offset: u64, length: u64, limit: u64) -> anyhow::Result<u64> {
    let end = offset.checked_add(length).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid DMG trailer: {name} range ({offset} + {length}) exceeds maximum 64-bit offset"
        )
    })?;
    if end > limit {
        anyhow::bail!(
            "invalid DMG trailer: {name} range end ({end}) exceeds trailer offset ({limit})"
        );
    }
    Ok(end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    /// Serializes the fields used in validation into a 512-byte big-endian
    /// UDIF `koly` trailer.
    fn encode_trailer(koly: &KolyTrailer) -> [u8; KOLY_SIZE as usize] {
        let mut buf = [0u8; KOLY_SIZE as usize];
        buf[0..4].copy_from_slice(&koly.signature);
        buf[4..8].copy_from_slice(&koly.version.to_be_bytes());
        buf[8..12].copy_from_slice(&koly.header_size.to_be_bytes());
        buf[12..16].copy_from_slice(&koly.flags.to_be_bytes());
        buf[16..24].copy_from_slice(&koly.running_data_fork_offset.to_be_bytes());
        buf[24..32].copy_from_slice(&koly.data_fork_offset.to_be_bytes());
        buf[32..40].copy_from_slice(&koly.data_fork_length.to_be_bytes());
        buf[40..48].copy_from_slice(&koly.rsrc_fork_offset.to_be_bytes());
        buf[48..56].copy_from_slice(&koly.rsrc_fork_length.to_be_bytes());
        buf[216..224].copy_from_slice(&koly.plist_offset.to_be_bytes());
        buf[224..232].copy_from_slice(&koly.plist_length.to_be_bytes());
        buf[296..304].copy_from_slice(&koly.code_signature_offset.to_be_bytes());
        buf[304..312].copy_from_slice(&koly.code_signature_size.to_be_bytes());
        buf
    }

    /// Builds a valid unsigned `KolyTrailer` and its matching total file size.
    fn valid_unsigned_trailer() -> (KolyTrailer, u64) {
        let koly = KolyTrailer {
            signature: *KOLY_MAGIC,
            version: 4,
            header_size: KOLY_SIZE as u32,
            flags: 1,
            running_data_fork_offset: 0,
            data_fork_offset: 0,
            data_fork_length: 1024,
            rsrc_fork_offset: 0,
            rsrc_fork_length: 0,
            segment_number: 1,
            segment_count: 1,
            segment_id: [0; 4],
            data_fork_digest_type: 2,
            data_fork_digest_size: 32,
            data_fork_digest: [0; 32],
            plist_offset: 1024,
            plist_length: 512,
            reserved1: [0; 8],
            code_signature_offset: 0,
            code_signature_size: 0,
            reserved2: [0; 5],
            main_digest_type: 2,
            main_digest_size: 32,
            main_digest: [0; 32],
            image_variant: 1,
            sector_count: 2,
        };
        let file_len = 1024 + 512 + KOLY_SIZE;
        (koly, file_len)
    }

    /// Builds a valid signed `KolyTrailer` and its matching total file size.
    fn valid_signed_trailer() -> (KolyTrailer, u64) {
        let (mut koly, _) = valid_unsigned_trailer();
        koly.code_signature_offset = koly.plist_offset + koly.plist_length;
        koly.code_signature_size = 384;
        let file_len = koly.code_signature_offset + koly.code_signature_size + KOLY_SIZE;
        (koly, file_len)
    }

    /// Builds an in-memory DMG buffer with `koly` placed in its final 512 bytes.
    fn build_dmg_bytes(koly: &KolyTrailer, file_len: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; file_len as usize];
        let start = (file_len - KOLY_SIZE) as usize;
        bytes[start..].copy_from_slice(&encode_trailer(koly));
        bytes
    }

    /// Seekable reader backed by virtual zero bytes followed by a 512-byte
    /// trailer, for testing file sizes at or above 4 GiB without allocating them.
    struct SparseTrailerReader {
        file_len: u64,
        trailer: [u8; KOLY_SIZE as usize],
        pos: u64,
    }

    impl SparseTrailerReader {
        fn new(koly: &KolyTrailer, file_len: u64) -> Self {
            Self {
                file_len,
                trailer: encode_trailer(koly),
                pos: 0,
            }
        }
    }

    impl Read for SparseTrailerReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.file_len {
                return Ok(0);
            }
            let trailer_start = self.file_len - KOLY_SIZE;
            let remaining = (self.file_len - self.pos) as usize;
            let count = buf.len().min(remaining);
            for (i, slot) in buf[..count].iter_mut().enumerate() {
                let offset = self.pos + i as u64;
                *slot = if offset >= trailer_start {
                    self.trailer[(offset - trailer_start) as usize]
                } else {
                    0
                };
            }
            self.pos += count as u64;
            Ok(count)
        }
    }

    impl Seek for SparseTrailerReader {
        fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
            let next = match style {
                SeekFrom::Start(offset) => offset,
                SeekFrom::End(delta) => self
                    .file_len
                    .checked_add_signed(delta)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before 0"))?,
                SeekFrom::Current(delta) => self
                    .pos
                    .checked_add_signed(delta)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before 0"))?,
            };
            self.pos = next;
            Ok(self.pos)
        }
    }

    #[test]
    fn accepts_valid_unsigned_dmg_trailer() {
        let (koly, file_len) = valid_unsigned_trailer();
        let bytes = build_dmg_bytes(&koly, file_len);
        validate_reader(&mut Cursor::new(&bytes)).unwrap();
    }

    #[test]
    fn accepts_valid_signed_dmg_trailer() {
        let (koly, file_len) = valid_signed_trailer();
        let bytes = build_dmg_bytes(&koly, file_len);
        validate_reader(&mut Cursor::new(&bytes)).unwrap();
    }

    #[test]
    fn accepts_dmg_with_plist_end_at_u32_max() {
        let (mut koly, _) = valid_unsigned_trailer();
        koly.data_fork_length = u32::MAX as u64 - 512;
        koly.plist_offset = koly.data_fork_length;
        koly.plist_length = 512;
        let file_len = u32::MAX as u64 + KOLY_SIZE;

        let mut reader = SparseTrailerReader::new(&koly, file_len);
        validate_reader(&mut reader).unwrap();
    }

    #[test]
    fn rejects_dmg_with_plist_end_beyond_u32() {
        let (mut koly, _) = valid_unsigned_trailer();
        koly.data_fork_length = u32::MAX as u64;
        koly.plist_offset = koly.data_fork_length;
        koly.plist_length = 1;
        let file_len = (u32::MAX as u64) + 1 + KOLY_SIZE;

        let mut reader = SparseTrailerReader::new(&koly, file_len);
        let err = validate_reader(&mut reader).unwrap_err();
        assert!(err.to_string().contains("plist end offset"), "{err}");
        assert!(err.to_string().contains("32-bit code limit"), "{err}");
    }

    #[test]
    fn rejects_dmg_with_inconsistent_signature_offset() {
        let (mut koly, file_len) = valid_signed_trailer();
        koly.code_signature_offset -= 16;
        let bytes = build_dmg_bytes(&koly, file_len);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("code_signature_offset"), "{err}");
    }

    #[test]
    fn rejects_dmg_with_nonzero_signature_size_when_offset_is_zero() {
        let (mut koly, file_len) = valid_unsigned_trailer();
        koly.code_signature_size = 128;
        let bytes = build_dmg_bytes(&koly, file_len);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("code_signature_size"), "{err}");
    }

    #[test]
    fn rejects_dmg_with_zero_signature_size_when_offset_is_nonzero() {
        let (mut koly, file_len) = valid_signed_trailer();
        koly.code_signature_size = 0;
        let bytes = build_dmg_bytes(&koly, file_len);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("code_signature_size"), "{err}");
    }

    #[test]
    fn rejects_unsigned_dmg_with_gap_between_plist_and_trailer() {
        let (koly, file_len) = valid_unsigned_trailer();
        let bytes = build_dmg_bytes(&koly, file_len + 64);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("plist end offset"), "{err}");
    }

    #[test]
    fn rejects_dmg_with_data_fork_past_trailer() {
        let (mut koly, file_len) = valid_unsigned_trailer();
        koly.data_fork_length = file_len;
        let bytes = build_dmg_bytes(&koly, file_len);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("data_fork"), "{err}");
    }

    #[test]
    fn rejects_dmg_with_rsrc_fork_past_trailer() {
        let (mut koly, file_len) = valid_unsigned_trailer();
        koly.rsrc_fork_offset = 1024;
        koly.rsrc_fork_length = 1024;
        let bytes = build_dmg_bytes(&koly, file_len);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("rsrc_fork"), "{err}");
    }

    #[test]
    fn rejects_dmg_with_plist_past_trailer() {
        let (mut koly, file_len) = valid_unsigned_trailer();
        koly.plist_length = 1024;
        let bytes = build_dmg_bytes(&koly, file_len);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("plist"), "{err}");
    }

    #[test]
    fn rejects_dmg_with_signature_range_past_trailer() {
        let (mut koly, file_len) = valid_signed_trailer();
        koly.code_signature_size += 1;
        let bytes = build_dmg_bytes(&koly, file_len);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("code_signature"), "{err}");
    }

    #[test]
    fn rejects_dmg_with_range_exceeding_u64() {
        let (mut koly, file_len) = valid_unsigned_trailer();
        koly.plist_offset = u64::MAX;
        koly.plist_length = 1;
        let bytes = build_dmg_bytes(&koly, file_len);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("plist"), "{err}");

        let (mut koly, file_len) = valid_unsigned_trailer();
        koly.data_fork_offset = u64::MAX - 4;
        koly.data_fork_length = 8;
        let bytes = build_dmg_bytes(&koly, file_len);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("data_fork"), "{err}");

        let (mut koly, file_len) = valid_signed_trailer();
        koly.code_signature_size = u64::MAX;
        let bytes = build_dmg_bytes(&koly, file_len);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("code_signature"), "{err}");
    }

    #[test]
    fn rejects_truncated_dmg_file() {
        let short = vec![0u8; (KOLY_SIZE - 1) as usize];
        let err = validate_reader(&mut Cursor::new(&short)).unwrap_err();
        assert!(err.to_string().contains("smaller than 512 bytes"), "{err}");

        let empty: Vec<u8> = vec![];
        let err = validate_reader(&mut Cursor::new(&empty)).unwrap_err();
        assert!(err.to_string().contains("smaller than 512 bytes"), "{err}");
    }

    #[test]
    fn rejects_dmg_with_wrong_magic() {
        let (mut koly, file_len) = valid_unsigned_trailer();
        koly.signature = *b"nope";
        let bytes = build_dmg_bytes(&koly, file_len);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("signature magic"), "{err}");
    }

    #[test]
    fn rejects_dmg_with_invalid_header_size() {
        let (mut koly, file_len) = valid_unsigned_trailer();
        koly.header_size = 256;
        let bytes = build_dmg_bytes(&koly, file_len);

        let err = validate_reader(&mut Cursor::new(&bytes)).unwrap_err();
        assert!(err.to_string().contains("header_size"), "{err}");
    }

    #[test]
    fn validate_if_dmg_ignores_non_dmg_paths() {
        let dir = tempfile::TempDir::new().unwrap();
        let script = dir.path().join("hello.sh");
        std::fs::write(&script, "#!/bin/sh\necho hello\n").unwrap();

        assert!(validate_if_dmg(&script).is_ok());
        assert!(validate_if_dmg(dir.path()).is_ok());
        assert!(validate_if_dmg(&dir.path().join("missing.dmg")).is_ok());
    }
}
