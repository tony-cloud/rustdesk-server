//! Strict, bounded ZIP32 reader (Stored + Deflate) with zero external zip crate dependencies.
//!
//! Defends against ZIP bombs, path traversal, duplicate entries, symlinks/directories,
//! trailing junk, and oversized entries.

use flate2::{read::DeflateDecoder, Crc};
use std::{
    collections::{BTreeMap, HashMap},
    io::Read,
};

const SIG_LOCAL_HEADER: u32 = 0x0403_4b50;
const SIG_CENTRAL_DIR: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const MAX_EOCD_SEARCH: usize = 65_535 + 22;

fn le_u16(data: &[u8], offset: usize) -> Result<u16, &'static str> {
    let slice = data.get(offset..offset + 2).ok_or("invalid_zip")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(data: &[u8], offset: usize) -> Result<u32, &'static str> {
    let slice = data.get(offset..offset + 4).ok_or("invalid_zip")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn find_eocd(data: &[u8]) -> Result<usize, &'static str> {
    if data.len() < 22 {
        return Err("invalid_zip");
    }
    let start = data.len().saturating_sub(MAX_EOCD_SEARCH);
    for pos in (start..=data.len() - 22).rev() {
        if le_u32(data, pos)? == SIG_EOCD {
            let comment_len = usize::from(le_u16(data, pos + 20)?);
            if pos + 22 + comment_len == data.len() {
                return Ok(pos);
            }
        }
    }
    Err("invalid_zip")
}

struct ZipEntry<'a> {
    raw: &'a [u8],
    method: u16,
    uncompressed_size: u64,
    expected_crc: u32,
}

pub(crate) struct ZipEntries<'a>(BTreeMap<&'a str, ZipEntry<'a>>);

impl<'a> ZipEntries<'a> {
    /// Indexes an archive without decompressing or copying any entries.
    pub(crate) fn parse(data: &'a [u8], entry_count: usize) -> Result<Self, &'static str> {
        let eocd = find_eocd(data)?;
        let disk_num = le_u16(data, eocd + 4)?;
        let cd_disk = le_u16(data, eocd + 6)?;
        let disk_entries = le_u16(data, eocd + 8)?;
        let total_entries = le_u16(data, eocd + 10)?;
        let cd_size = le_u32(data, eocd + 12)? as usize;
        let cd_offset = le_u32(data, eocd + 16)? as usize;

        if disk_num != 0
            || cd_disk != 0
            || disk_entries != total_entries
            || usize::from(total_entries) != entry_count
        {
            return Err("invalid_zip");
        }
        let cd_end = cd_offset.checked_add(cd_size).ok_or("invalid_zip")?;
        if cd_end > eocd {
            return Err("invalid_zip");
        }

        let mut out = BTreeMap::new();
        let mut cursor = cd_offset;
        for _ in 0..total_entries {
            if cursor + 46 > cd_end || le_u32(data, cursor)? != SIG_CENTRAL_DIR {
                return Err("invalid_zip");
            }
            let version_made_by = le_u16(data, cursor + 4)?;
            let flags = le_u16(data, cursor + 8)?;
            let method = le_u16(data, cursor + 10)?;
            let expected_crc = le_u32(data, cursor + 16)?;
            let compressed_size = le_u32(data, cursor + 20)? as usize;
            let uncompressed_size = u64::from(le_u32(data, cursor + 24)?);
            let name_len = usize::from(le_u16(data, cursor + 28)?);
            let extra_len = usize::from(le_u16(data, cursor + 30)?);
            let comment_len = usize::from(le_u16(data, cursor + 32)?);
            let external_attrs = le_u32(data, cursor + 38)?;
            let local_offset = le_u32(data, cursor + 42)? as usize;

            // Reject encrypted entries
            if flags & 0x0001 != 0 {
                return Err("invalid_zip");
            }

            // Reject non-regular files (directories, symlinks, devices) when Unix mode bits are set
            let creator_host = version_made_by >> 8;
            if creator_host == 3 {
                let unix_mode = (external_attrs >> 16) & 0o170_000;
                if unix_mode != 0 && unix_mode != 0o100_000 {
                    return Err("invalid_zip");
                }
            }
            // Reject DOS directory bit
            if external_attrs & 0x10 != 0 {
                return Err("invalid_zip");
            }

            let name_start = cursor + 46;
            let name_end = name_start.checked_add(name_len).ok_or("invalid_zip")?;
            let next_cursor = name_end
                .checked_add(extra_len)
                .and_then(|v| v.checked_add(comment_len))
                .ok_or("invalid_zip")?;
            if next_cursor > cd_end {
                return Err("invalid_zip");
            }
            let name = std::str::from_utf8(data.get(name_start..name_end).ok_or("invalid_zip")?)
                .map_err(|_| "invalid_zip")?;

            if name.is_empty()
                || name.contains('/')
                || name.contains('\\')
                || name == "."
                || name == ".."
            {
                return Err("invalid_zip");
            }
            if out.contains_key(name) {
                return Err("invalid_zip");
            }

            // Validate local file header
            if local_offset + 30 > cd_offset || le_u32(data, local_offset)? != SIG_LOCAL_HEADER {
                return Err("invalid_zip");
            }
            let local_name_len = usize::from(le_u16(data, local_offset + 26)?);
            let local_extra_len = usize::from(le_u16(data, local_offset + 28)?);
            let local_name_start = local_offset + 30;
            let local_name_end = local_name_start
                .checked_add(local_name_len)
                .ok_or("invalid_zip")?;
            let local_name = data
                .get(local_name_start..local_name_end)
                .ok_or("invalid_zip")?;
            if local_name != name.as_bytes() {
                return Err("invalid_zip");
            }
            let data_start = local_name_end
                .checked_add(local_extra_len)
                .ok_or("invalid_zip")?;
            let data_end = data_start
                .checked_add(compressed_size)
                .ok_or("invalid_zip")?;
            if data_end > cd_offset {
                return Err("invalid_zip");
            }
            let raw = &data[data_start..data_end];

            out.insert(
                name,
                ZipEntry {
                    raw,
                    method,
                    uncompressed_size,
                    expected_crc,
                },
            );
            cursor = next_cursor;
        }

        if cursor != cd_end {
            return Err("invalid_zip");
        }
        Ok(Self(out))
    }

    pub(crate) fn size(&self, name: &str) -> Result<u64, &'static str> {
        Ok(self.0.get(name).ok_or("invalid_zip")?.uncompressed_size)
    }

    pub(crate) fn extract(&self, name: &str, limit: u64) -> Result<Vec<u8>, &'static str> {
        let &ZipEntry {
            raw,
            method,
            uncompressed_size,
            expected_crc,
        } = self.0.get(name).ok_or("invalid_zip")?;
        if uncompressed_size > limit {
            return Err("invalid_zip");
        }
        let content = match method {
            METHOD_STORED => {
                if raw.len() as u64 != uncompressed_size {
                    return Err("invalid_zip");
                }
                raw.to_vec()
            }
            METHOD_DEFLATE => {
                let mut decoder = DeflateDecoder::new(raw).take(uncompressed_size + 1);
                let mut decoded =
                    Vec::with_capacity(uncompressed_size.min(4 * 1024 * 1024) as usize);
                decoder
                    .read_to_end(&mut decoded)
                    .map_err(|_| "invalid_zip")?;
                if decoded.len() as u64 != uncompressed_size {
                    return Err("invalid_zip");
                }
                decoded
            }
            _ => return Err("invalid_zip"),
        };

        let mut crc = Crc::new();
        crc.update(&content);
        if crc.sum() != expected_crc {
            return Err("invalid_zip");
        }
        Ok(content)
    }
}

/// Extracts an exact allowlist of regular top-level files with size and CRC checks.
pub fn extract_exact_entries(
    data: &[u8],
    allowed: &HashMap<String, u64>,
) -> Result<BTreeMap<String, Vec<u8>>, &'static str> {
    let entries = ZipEntries::parse(data, allowed.len())?;
    allowed
        .iter()
        .map(|(name, limit)| Ok((name.clone(), entries.extract(name, *limit)?)))
        .collect()
}

/// Builds a minimal ZIP32 archive (Deflate compressed) from `(name, bytes)` entries.
/// Primarily used by tests and offline tooling.
pub fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use flate2::{write::DeflateEncoder, Compression};
    use std::io::Write;

    let mut archive = Vec::new();
    let mut central = Vec::new();

    for &(name, content) in entries {
        let local_offset = archive.len() as u32;
        let mut crc = Crc::new();
        crc.update(content);
        let crc_val = crc.sum();

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(content).expect("deflate write");
        let compressed = encoder.finish().expect("deflate finish");

        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len() as u16;
        let comp_len = compressed.len() as u32;
        let uncomp_len = content.len() as u32;

        // Local file header
        archive.extend_from_slice(&SIG_LOCAL_HEADER.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes()); // version needed
        archive.extend_from_slice(&0u16.to_le_bytes()); // flags
        archive.extend_from_slice(&METHOD_DEFLATE.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes()); // mod time
        archive.extend_from_slice(&0u16.to_le_bytes()); // mod date
        archive.extend_from_slice(&crc_val.to_le_bytes());
        archive.extend_from_slice(&comp_len.to_le_bytes());
        archive.extend_from_slice(&uncomp_len.to_le_bytes());
        archive.extend_from_slice(&name_len.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes()); // extra len
        archive.extend_from_slice(name_bytes);
        archive.extend_from_slice(&compressed);

        // Central directory header
        central.extend_from_slice(&SIG_CENTRAL_DIR.to_le_bytes());
        central.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // Unix + 2.0
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&METHOD_DEFLATE.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc_val.to_le_bytes());
        central.extend_from_slice(&comp_len.to_le_bytes());
        central.extend_from_slice(&uncomp_len.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&(0o100_755u32 << 16).to_le_bytes()); // regular file mode
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = archive.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    archive.extend_from_slice(&central);

    // End of central directory
    archive.extend_from_slice(&SIG_EOCD.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&count.to_le_bytes());
    archive.extend_from_slice(&count.to_le_bytes());
    archive.extend_from_slice(&cd_size.to_le_bytes());
    archive.extend_from_slice(&cd_offset.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes()); // comment len

    archive
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_rejections() {
        let zip = build_zip(&[("VERSION", b"v1.1.16-tony.2\n"), ("hbbs", b"binary-bytes")]);
        let mut allowed = HashMap::new();
        allowed.insert("VERSION".to_string(), 128);
        allowed.insert("hbbs".to_string(), 1024);

        let files = extract_exact_entries(&zip, &allowed).unwrap();
        assert_eq!(files["VERSION"], b"v1.1.16-tony.2\n");
        assert_eq!(files["hbbs"], b"binary-bytes");

        // Size limit exceeded
        let mut tiny = allowed.clone();
        tiny.insert("hbbs".to_string(), 4);
        assert_eq!(extract_exact_entries(&zip, &tiny), Err("invalid_zip"));

        // Extra / unexpected entry
        let extra = build_zip(&[
            ("VERSION", b"v1.1.16-tony.2\n"),
            ("hbbs", b"binary-bytes"),
            ("evil", b"x"),
        ]);
        assert_eq!(extract_exact_entries(&extra, &allowed), Err("invalid_zip"));

        // Path traversal rejected
        let traversal = build_zip(&[("../hbbs", b"x"), ("VERSION", b"v1.1.16-tony.2\n")]);
        assert_eq!(
            extract_exact_entries(&traversal, &allowed),
            Err("invalid_zip")
        );

        // Corrupted CRC rejected
        let mut bad_crc = zip.clone();
        let len = bad_crc.len();
        bad_crc[len - 40] ^= 0xff;
        assert_eq!(
            extract_exact_entries(&bad_crc, &allowed),
            Err("invalid_zip")
        );
    }
}
