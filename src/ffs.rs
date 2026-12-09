/*
 * Copyright (c) 2026 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
//! Finds readable Firmware File System (FFS) files by GUID in a firmware image.
//! The walker follows nested volumes and LZMA-compressed sections and reports encapsulations it cannot decode.
//! See UEFI PI Volume 3 for firmware volume, file, and section layouts.

use std::collections::HashSet;
use std::io;
use std::ops::Range;

use anyhow::{bail, ensure, Context, Result};

use crate::num::read_le;
use crate::util::{decode_guid, encode_guid};

/// `gLzmaCustomDecompressGuid`, the GUIDed section that OVMF wraps its PEI and DXE volumes in.
const LZMA_CUSTOM_DECOMPRESS: &str = "EE4E5898-3914-4259-9D6E-DC7BD79403CF";

// Byte offsets of EFI_FIRMWARE_VOLUME_HEADER fields defined in UEFI PI Volume 3.
pub(crate) mod fv_header {
    use super::Range;

    pub(crate) const ZERO_VECTOR: Range<usize> = 0..16;
    pub(crate) const FILE_SYSTEM_GUID: Range<usize> = 16..32;
    pub(crate) const FV_LENGTH: Range<usize> = 32..40;
    pub(crate) const SIGNATURE: Range<usize> = 40..44;
    pub(crate) const ATTRIBUTES: Range<usize> = 44..48;
    pub(crate) const HEADER_LENGTH: Range<usize> = 48..50;
    #[cfg(test)]
    pub(crate) const CHECKSUM: Range<usize> = 50..52;
    pub(crate) const EXT_HEADER_OFFSET: Range<usize> = 52..54;
    pub(crate) const REVISION: usize = 55;
    pub(crate) const SIGNATURE_VALUE: &[u8] = b"_FVH";
}

const FFS2_GUID: [u8; 16] = hex_literal::hex!("78E58C8C3D8A1C4F9935896185C32DD3");
const FFS3_GUID: [u8; 16] = hex_literal::hex!("7AC07354CB3DCA4DBD6F1E9689E7349A");
const FV_MIN_HEADER_LEN: usize = 0x48;
const EFI_FVB2_ERASE_POLARITY: u32 = 0x0000_0800;
const FV_EXT_HEADER_SIZE: Range<usize> = 16..20;

const FFS_HEADER_LEN: usize = 24;
const FFS_HEADER2_LEN: usize = 32;
const FFS_NAME: Range<usize> = 0..16;
#[cfg(test)]
const FFS_HEADER_CHECKSUM: usize = 16;
const FFS_FILE_CHECKSUM: usize = 17;
const FFS_TYPE: usize = 18;
const FFS_ATTRIBUTES: usize = 19;
const FFS_SIZE: Range<usize> = 20..23;
const FFS_STATE: usize = 23;
const FFS_EXTENDED_SIZE: Range<usize> = FFS_HEADER_LEN..FFS_HEADER2_LEN;

const SECTION_HEADER_LEN: usize = 4;
const SECTION_HEADER2_LEN: usize = 8;
const SECTION_SIZE: Range<usize> = 0..3;
const SECTION_TYPE: usize = 3;
const SECTION_EXTENDED_SIZE: usize = SECTION_HEADER_LEN;
const COMPRESSION_TYPE: usize = 4;
const COMPRESSION_PAYLOAD_OFFSET: usize = 5;
const GUIDED_SECTION_DEFINITION_GUID: Range<usize> = 0..16;
const GUIDED_SECTION_DATA_OFFSET: usize = 16;
const GUIDED_SECTION_ATTRIBUTES: usize = 18;
const GUIDED_SECTION_HEADER_LEN: usize = 20;
const LZMA_UNPACKED_SIZE: Range<usize> = 5..13;

// The file type, attributes, and state determine how an FFS file payload is interpreted.
const FV_FILETYPE_RAW: u8 = 0x01;
const FV_FILETYPE_FFS_PAD: u8 = 0xF0;
const FFS_ATTRIB_LARGE_FILE: u8 = 0x01;
const FFS_ATTRIB_CHECKSUM: u8 = 0x40;
const FFS_FIXED_CHECKSUM: u8 = 0xAA;
const EFI_FILE_DATA_VALID: u8 = 0x04;
const EFI_FILE_MARKED_FOR_UPDATE: u8 = 0x08;

// Only encapsulation sections can expose additional firmware volumes or nested section streams.
const EFI_SECTION_COMPRESSION: u8 = 0x01;
const EFI_SECTION_GUID_DEFINED: u8 = 0x02;
const EFI_SECTION_FIRMWARE_VOLUME_IMAGE: u8 = 0x17;
const EFI_NOT_COMPRESSED: u8 = 0x00;
const EFI_GUIDED_SECTION_PROCESSING_REQUIRED: u16 = 0x01;

/// Bounds the recursion through encapsulation sections and nested volumes.
const MAX_NESTING: usize = 8;

/// Bounds the total size of all decompressed sections; OVMF's DXE volume decompresses to 12-16 MiB.
const MAX_DECOMPRESSED: usize = 64 << 20;

/// The FFS files found in a firmware image.
pub(crate) struct FileNames {
    /// GUIDs stored in the same mixed-endian EFI byte order as in FFS headers.
    names: HashSet<[u8; 16]>,

    /// Encapsulation sections that could not be decoded and might hide additional files.
    skipped: Vec<String>,
}

/// Whether a firmware image ships an FFS file.
#[derive(Debug, PartialEq)]
pub(crate) enum Presence {
    /// A readable file with this GUID was found.
    Found,

    /// No match was found and no recognized encapsulation was left undecoded.
    Absent,

    /// The file was not found, but it may be inside one of these encapsulation sections that could not be decoded.
    Unknown(Vec<String>),
}

// A positive match does not require the rest of the firmware to be decodable.
impl FileNames {
    /// Distinguishes a definite negative result from an incomplete search.
    pub(crate) fn presence(&self, guid: &[u8; 16]) -> Presence {
        if self.names.contains(guid) {
            Presence::Found
        } else if self.skipped.is_empty() {
            Presence::Absent
        } else {
            Presence::Unknown(self.skipped.clone())
        }
    }
}

/// Returns the names of all FFS files in the firmware volumes laid out back to back at the start of `region`.
pub(crate) fn file_names(region: &[u8]) -> Result<FileNames> {
    file_names_within(region, MAX_DECOMPRESSED)
}

/// Walks `region` with one shared decompression budget across all volumes and nested sections.
fn file_names_within(region: &[u8], decompression_budget: usize) -> Result<FileNames> {
    let mut walker = Walker {
        lzma: encode_guid(LZMA_CUSTOM_DECOMPRESS)?,
        decompression_budget,
        files: FileNames {
            names: HashSet::new(),
            skipped: Vec::new(),
        },
    };
    walker.volumes(region, 0)?;
    Ok(walker.files)
}

/// Carries the accumulated search results and resource limits across recursive walk calls.
struct Walker {
    /// The supported LZMA extraction GUID in the byte order used by a GUID-defined section.
    lzma: [u8; 16],

    /// The number of bytes that may still be decompressed.
    decompression_budget: usize,

    /// Matches and unsupported sections accumulated across all visited volumes.
    files: FileNames,
}

// The walk alternates between volumes of files and files containing sections.
impl Walker {
    /// Reads consecutive firmware volumes without scanning their contents for stray header signatures.
    fn volumes(&mut self, mut region: &[u8], depth: usize) -> Result<()> {
        ensure!(
            depth <= MAX_NESTING,
            "Firmware volumes are nested too deeply"
        );

        // Whatever follows the last volume (alignment padding) is not part of any volume.
        while region.get(fv_header::SIGNATURE) == Some(fv_header::SIGNATURE_VALUE) {
            // FvLength is measured from the start of the volume and includes its header.
            let len = read_le::<u64>(region, fv_header::FV_LENGTH.start, "firmware volume length")?;
            let volume = usize::try_from(len)
                .ok()
                .filter(|&len| len >= FV_MIN_HEADER_LEN)
                .and_then(|len| region.get(..len))
                .with_context(|| format!("Invalid firmware volume length {len:#x}"))?;
            self.files(volume, depth)?;
            region = &region[volume.len()..];
        }
        Ok(())
    }

    /// Walks the FFS files in one volume after validating the header fields used by DXE to recognize it.
    fn files(&mut self, volume: &[u8], depth: usize) -> Result<()> {
        // Flash erase polarity defines both the free-space byte and the interpretation of file state bits.
        let attributes = read_le::<u32>(
            volume,
            fv_header::ATTRIBUTES.start,
            "firmware volume attributes",
        )?;
        let erase_polarity = attributes & EFI_FVB2_ERASE_POLARITY != 0;
        let erase_byte = if erase_polarity { 0xFF } else { 0x00 };

        // HeaderLength covers the base header and block map and must be even for the 16-bit checksum.
        let header_len = read_le::<u16>(
            volume,
            fv_header::HEADER_LENGTH.start,
            "firmware volume header length",
        )? as usize;
        ensure!(
            header_len >= FV_MIN_HEADER_LEN
                && header_len <= volume.len()
                && header_len.is_multiple_of(2),
            "Invalid firmware volume header length {header_len:#x}"
        );
        ensure!(
            volume[fv_header::FILE_SYSTEM_GUID] == FFS2_GUID
                || volume[fv_header::FILE_SYSTEM_GUID] == FFS3_GUID,
            "Unsupported firmware volume filesystem GUID"
        );
        ensure!(
            fv_header_sum(&volume[..header_len]) == 0,
            "Invalid firmware volume header checksum"
        );

        // An extended header occupies space after the base header and shifts where file enumeration begins.
        let ext_header = read_le::<u16>(
            volume,
            fv_header::EXT_HEADER_OFFSET.start,
            "firmware volume extended header offset",
        )? as usize;
        let mut offset = if ext_header == 0 {
            header_len
        } else {
            ensure!(
                ext_header >= header_len,
                "Invalid firmware volume extended header offset {ext_header:#x}"
            );

            // The extension starts with a 16-byte volume name GUID followed by a four-byte size.
            let ext_size = read_le::<u32>(
                volume,
                ext_header + FV_EXT_HEADER_SIZE.start,
                "firmware volume extended header size",
            )? as usize;
            ensure!(
                ext_size >= FV_EXT_HEADER_SIZE.end,
                "Invalid firmware volume extended header size {ext_size:#x}"
            );
            ext_header
                .checked_add(ext_size)
                .filter(|&end| end <= volume.len())
                .context("Firmware volume extended header exceeds volume length")?
        };
        loop {
            // Files are 8-byte aligned relative to the start of the volume.
            offset = offset.next_multiple_of(8);
            let Some(header) = volume.get(offset..offset + FFS_HEADER_LEN) else {
                break;
            };
            // Free space fills with the volume's erase polarity byte.
            if header.iter().all(|&b| b == erase_byte) {
                break;
            }

            // A large-file header carries an eight-byte ExtendedSize instead of using the normal three-byte Size.
            let (file_type, attributes) = (header[FFS_TYPE], header[FFS_ATTRIBUTES]);
            let (size, header_len) = if attributes & FFS_ATTRIB_LARGE_FILE != 0 {
                (
                    read_le::<u64>(
                        volume,
                        offset + FFS_EXTENDED_SIZE.start,
                        "FFS file extended size",
                    )?,
                    FFS_HEADER2_LEN,
                )
            } else {
                (u24(&header[FFS_SIZE]) as u64, FFS_HEADER_LEN)
            };

            // The inclusive file size must cover the entire header and bound the payload within this volume.
            let full_header = volume
                .get(offset..offset + header_len)
                .with_context(|| format!("Truncated FFS file header at offset {offset:#x}"))?;
            let body = usize::try_from(size)
                .ok()
                .filter(|&size| size >= header_len)
                .and_then(|size| volume.get(offset + header_len..offset.checked_add(size)?))
                .with_context(|| {
                    format!("Invalid FFS file size {size:#x} at offset {offset:#x}")
                })?;

            // Skip deleted, unfinalized, or integrity-failing files the way EDK2 FfsFindNextFile does.
            if ffs_file_is_active(full_header, body, erase_polarity) {
                self.files
                    .names
                    .insert(header[FFS_NAME].try_into().unwrap());

                // RAW and padding payloads are not sequences of PI section headers.
                if file_type != FV_FILETYPE_RAW && file_type != FV_FILETYPE_FFS_PAD {
                    self.sections(body, depth)?;
                }
            }
            offset += header_len + body.len();
        }
        Ok(())
    }

    /// Follows encapsulation sections that can expose another section stream or nested firmware volume.
    fn sections(&mut self, mut buf: &[u8], depth: usize) -> Result<()> {
        ensure!(
            depth <= MAX_NESTING,
            "Firmware sections are nested too deeply"
        );
        while buf.len() >= SECTION_HEADER_LEN {
            // An all-ones 24-bit size signals that a 32-bit extended section size follows the common header.
            let (size, header_len) = match u24(&buf[SECTION_SIZE]) {
                0xFF_FFFF => (
                    read_le::<u32>(buf, SECTION_EXTENDED_SIZE, "section extended size")? as usize,
                    SECTION_HEADER2_LEN,
                ),
                size => (size, SECTION_HEADER_LEN),
            };
            let section = buf
                .get(..size)
                .filter(|_| size >= header_len)
                .with_context(|| format!("Invalid firmware section size {size:#x}"))?;
            let payload = &section[header_len..];
            match buf[SECTION_TYPE] {
                EFI_SECTION_COMPRESSION => {
                    // The compression header stores the uncompressed length first and the compression type in byte 4.
                    let compression = *payload
                        .get(COMPRESSION_TYPE)
                        .context("Truncated compression section")?;
                    if compression == EFI_NOT_COMPRESSED {
                        self.sections(&payload[COMPRESSION_PAYLOAD_OFFSET..], depth + 1)?;
                    } else {
                        self.files
                            .skipped
                            .push(format!("compression section of type {compression:#x}"));
                    }
                }
                EFI_SECTION_GUID_DEFINED => {
                    // The extraction GUID selects a handler only when the processing-required flag is set.
                    let guid: &[u8; 16] = payload
                        .get(GUIDED_SECTION_DEFINITION_GUID)
                        .and_then(|guid| guid.try_into().ok())
                        .context("Truncated GUIDed section")?;
                    let data_offset = read_le::<u16>(
                        payload,
                        GUIDED_SECTION_DATA_OFFSET,
                        "GUIDed section data offset",
                    )? as usize;
                    let attributes = read_le::<u16>(
                        payload,
                        GUIDED_SECTION_ATTRIBUTES,
                        "GUIDed section attributes",
                    )?;

                    // DataOffset is relative to the common section header and must not point into either header.
                    let data = section
                        .get(data_offset..)
                        .filter(|_| data_offset >= header_len + GUIDED_SECTION_HEADER_LEN)
                        .context("Invalid GUIDed section data offset")?;
                    if attributes & EFI_GUIDED_SECTION_PROCESSING_REQUIRED == 0 {
                        self.sections(data, depth + 1)?;
                    } else if guid == &self.lzma {
                        let decompressed = self.lzma_decompress(data)?;
                        self.sections(&decompressed, depth + 1)?;
                    } else {
                        self.files
                            .skipped
                            .push(format!("GUIDed section {}", decode_guid(guid)));
                    }
                }
                // A volume image section begins with a new firmware volume header rather than another section header.
                EFI_SECTION_FIRMWARE_VOLUME_IMAGE => self.volumes(payload, depth + 1)?,
                _ => {}
            }

            // Sections are 4-byte aligned relative to the start of the enclosing payload.
            buf = buf.get(size.next_multiple_of(4)..).unwrap_or_default();
        }
        Ok(())
    }

    /// Decompresses an LZMA stream, failing once the remaining decompression budget is exhausted.
    fn lzma_decompress(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let budget = self.decompression_budget;

        // The header declares the unpacked size in bytes 5..13, or all ones if an end marker terminates the stream.
        let declared = read_le::<u64>(data, LZMA_UNPACKED_SIZE.start, "LZMA unpacked size")?;
        if declared != u64::MAX && declared > budget as u64 {
            bail!("LZMA section declares {declared:#x} bytes, more than the {budget:#x} left to decompress");
        }

        // Limit both decoder memory and emitted output because a stream can omit its unpacked size.
        let mut output = LimitedWriter {
            data: Vec::new(),
            limit: budget,
        };
        let options = lzma_rs::decompress::Options {
            memlimit: Some(budget),
            ..Default::default()
        };
        lzma_rs::lzma_decompress_with_options(&mut &data[..], &mut output, &options).with_context(
            || format!("Failed to decompress an LZMA section within {budget:#x} bytes"),
        )?;

        // Charge the output before descending so nested streams cannot each consume a fresh budget.
        self.decompression_budget -= output.data.len();
        Ok(output.data)
    }
}

/// A writer that fails instead of growing past `limit` bytes.
struct LimitedWriter {
    /// Decompressed bytes written so far.
    data: Vec<u8>,

    /// Maximum total bytes that may be buffered.
    limit: usize,
}

// The decoder writes incrementally, allowing the output limit to apply before allocation grows.
impl io::Write for LimitedWriter {
    /// Refuses a chunk in full if appending it would exceed the output budget.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.limit - self.data.len() {
            return Err(io::Error::other("decompression budget exhausted"));
        }
        self.data.extend_from_slice(buf);
        Ok(buf.len())
    }

    /// The in-memory buffer has nothing to flush.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Decodes the three-byte little-endian sizes used by standard PI file and section headers.
fn u24(bytes: &[u8]) -> usize {
    bytes[0] as usize | (bytes[1] as usize) << 8 | (bytes[2] as usize) << 16
}

/// Sums little-endian 16-bit words of a firmware volume header including its checksum word, which totals zero when valid.
pub(crate) fn fv_header_sum(header: &[u8]) -> u16 {
    header.chunks_exact(2).fold(0u16, |sum, word| {
        sum.wrapping_add(u16::from_le_bytes([word[0], word[1]]))
    })
}

/// Returns whether an FFS file is readable (`EFI_FILE_DATA_VALID` or `EFI_FILE_MARKED_FOR_UPDATE`) with valid header and data checksums.
fn ffs_file_is_active(header: &[u8], body: &[u8], erase_polarity: bool) -> bool {
    // Flash programming flips bits away from the erased value, so normalize polarity before decoding state transitions.
    let state = if erase_polarity {
        !header[FFS_STATE]
    } else {
        header[FFS_STATE]
    };

    // State bits accumulate across writes, and the highest set bit identifies the most recent transition.
    let highest_bit = if state == 0 {
        0
    } else {
        1u8 << (7 - state.leading_zeros())
    };
    if !matches!(
        highest_bit,
        EFI_FILE_DATA_VALID | EFI_FILE_MARKED_FOR_UPDATE
    ) {
        return false;
    }

    // UEFI PI Vol 3 §3.2.3.1: header checksum sums every header byte except Checksum.File (17) and State (23).
    let header_sum = header
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != FFS_FILE_CHECKSUM && i != FFS_STATE)
        .fold(0u8, |acc, (_, &b)| acc.wrapping_add(b));
    if header_sum != 0 {
        return false;
    }

    // PI requires either a zero-sum payload checksum or the fixed marker when data checksums are disabled.
    let attributes = header[FFS_ATTRIBUTES];
    let file_checksum = header[FFS_FILE_CHECKSUM];
    if attributes & FFS_ATTRIB_CHECKSUM != 0 {
        let body_sum = body
            .iter()
            .fold(file_checksum, |acc, &b| acc.wrapping_add(b));
        body_sum == 0
    } else {
        file_checksum == FFS_FIXED_CHECKSUM
    }
}

// Small synthetic PI images isolate format rules without relying on a particular OVMF binary.
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a standard section with a 24-bit size that includes its common header.
    pub(crate) fn section(section_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut section =
            ((SECTION_HEADER_LEN + payload.len()) as u32).to_le_bytes()[SECTION_SIZE].to_vec();
        section.push(section_type);
        section.extend_from_slice(payload);
        section
    }

    /// Builds a firmware volume holding one active file per `(name, sections)` pair.
    pub(crate) fn volume(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
        // Use an FFS2 volume with erase polarity one so free space and alignment bytes are all ones.
        let mut volume = vec![0u8; FV_MIN_HEADER_LEN];
        volume[fv_header::FILE_SYSTEM_GUID].copy_from_slice(&FFS2_GUID);
        volume[fv_header::SIGNATURE].copy_from_slice(fv_header::SIGNATURE_VALUE);
        volume[fv_header::ATTRIBUTES].copy_from_slice(&EFI_FVB2_ERASE_POLARITY.to_le_bytes());
        volume[fv_header::HEADER_LENGTH].copy_from_slice(&(FV_MIN_HEADER_LEN as u16).to_le_bytes());
        for (name, sections) in files {
            // Encode an aligned driver file whose header is valid without a body checksum.
            volume.resize(volume.len().next_multiple_of(8), 0xFF);
            let start = volume.len();
            volume.extend(encode_guid(name).unwrap());
            // IntegrityCheck (Header placeholder, File=FFS_FIXED_CHECKSUM), Type (DRIVER), Attributes
            volume.extend([0, FFS_FIXED_CHECKSUM, 0x07, 0]);
            volume.extend(
                &((FFS_HEADER_LEN + sections.len()) as u32).to_le_bytes()[..FFS_SIZE.len()],
            );
            // State = !0x07 (HEADER_CONSTRUCTION | HEADER_VALID | DATA_VALID) for erase polarity 1
            volume.push(0xF8);

            // Set the header checksum independently of the mutable state and payload checksum bytes.
            let sum = volume[start..start + FFS_HEADER_LEN]
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != FFS_FILE_CHECKSUM && i != FFS_STATE)
                .fold(0u8, |acc, (_, &b)| acc.wrapping_add(b));
            volume[start + FFS_HEADER_CHECKSUM] = 0u8.wrapping_sub(sum);
            volume.extend(sections);
        }

        // Leave an erased file header at the end so the walker can recognize the free space.
        volume.extend([0xFF; FFS_HEADER_LEN]);
        let len = volume.len() as u64;
        volume[fv_header::FV_LENGTH].copy_from_slice(&len.to_le_bytes());
        set_fv_checksum(&mut volume);
        volume
    }

    /// Recomputes the 16-bit header checksum after a test mutates a firmware volume header field.
    fn set_fv_checksum(volume: &mut [u8]) {
        volume[fv_header::CHECKSUM].fill(0);
        let checksum = 0u16.wrapping_sub(fv_header_sum(&volume[..FV_MIN_HEADER_LEN]));
        volume[fv_header::CHECKSUM].copy_from_slice(&checksum.to_le_bytes());
    }

    /// Accepts FFS3 and checks that an invalid header checksum and an unsupported filesystem GUID fail independently.
    #[test]
    fn file_names_require_a_supported_filesystem_and_valid_volume_checksum() {
        let mut fv = volume(&[]);
        fv[fv_header::FILE_SYSTEM_GUID].copy_from_slice(&FFS3_GUID);
        set_fv_checksum(&mut fv);
        assert!(file_names(&fv).is_ok());

        fv[fv_header::CHECKSUM.start] ^= 1;
        let error = file_names(&fv).err().unwrap();
        assert!(error.to_string().contains("header checksum"), "{error}");

        // Repair the checksum so only the filesystem GUID can cause the next rejection.
        fv[fv_header::FILE_SYSTEM_GUID].fill(0);
        set_fv_checksum(&mut fv);
        let error = file_names(&fv).err().unwrap();
        assert!(error.to_string().contains("filesystem GUID"), "{error}");
    }

    /// Wraps `volume` the way OVMF's FVMAIN_COMPACT wraps its DXE volume.
    pub(crate) fn lzma_compressed_volume(name: &str, volume: &[u8]) -> Vec<u8> {
        // OVMF compresses the whole FV image section, not just its firmware volume payload.
        let mut compressed = Vec::new();
        lzma_rs::lzma_compress(
            &mut &section(EFI_SECTION_FIRMWARE_VOLUME_IMAGE, volume)[..],
            &mut compressed,
        )
        .unwrap();

        // The stream starts after the four-byte common header and twenty-byte GUID-defined header.
        let mut guided = encode_guid(LZMA_CUSTOM_DECOMPRESS).unwrap().to_vec();
        guided.extend(24u16.to_le_bytes()); // DataOffset
        guided.extend(EFI_GUIDED_SECTION_PROCESSING_REQUIRED.to_le_bytes());
        guided.extend(compressed);
        self::volume(&[(name, section(EFI_SECTION_GUID_DEFINED, &guided))])
    }

    /// Checks that one walk visits a compressed child volume and a top-level sibling volume.
    #[test]
    fn file_names_include_files_in_compressed_nested_volumes() {
        const OUTER: &str = "9E21FD93-9C72-4C15-8C4B-E77F1DB2D792";
        const INNER: &str = "D6A2CB7F-6A18-4E2F-B43B-9920A733700A";
        const SECOND_VOLUME: &str = "11111111-2222-3333-4444-555555555555";
        let inner = volume(&[(INNER, section(0x10, b"PE"))]);
        let mut region = lzma_compressed_volume(OUTER, &inner);
        region.extend(volume(&[(SECOND_VOLUME, Vec::new())]));
        region.extend([0xFF; 16]);

        let files = file_names(&region).unwrap();
        assert!(files.skipped.is_empty());
        for name in [OUTER, INNER, SECOND_VOLUME] {
            assert!(
                files.names.contains(&encode_guid(name).unwrap()),
                "{name} not found"
            );
        }
    }

    /// Keeps distinct diagnostics for unsupported standard compression and GUID-defined extraction.
    #[test]
    fn file_names_report_the_sections_they_cannot_decode() {
        let mut tiano = section(EFI_SECTION_COMPRESSION, &[0, 0, 0, 0, 1, 0, 0, 0]);
        let mut guided = encode_guid("A31280AD-481E-41B6-95E8-127F4C984779")
            .unwrap()
            .to_vec();
        guided.extend(24u16.to_le_bytes()); // DataOffset
        guided.extend(EFI_GUIDED_SECTION_PROCESSING_REQUIRED.to_le_bytes());
        tiano.extend(section(EFI_SECTION_GUID_DEFINED, &guided));
        let files =
            file_names(&volume(&[("D6A2CB7F-6A18-4E2F-B43B-9920A733700A", tiano)])).unwrap();
        assert_eq!(
            files.skipped,
            [
                "compression section of type 0x1",
                "GUIDed section A31280AD-481E-41B6-95E8-127F4C984779"
            ]
        );
    }

    /// Rejects an extended file size that cannot be added to the file offset safely.
    #[test]
    fn file_names_reject_a_large_file_whose_size_overflows() {
        let mut region = volume(&[("D6A2CB7F-6A18-4E2F-B43B-9920A733700A", vec![0; 8])]);
        let file = FV_MIN_HEADER_LEN;
        region[file..][FFS_ATTRIBUTES] = FFS_ATTRIB_LARGE_FILE;
        region[file..][FFS_EXTENDED_SIZE].copy_from_slice(&u64::MAX.to_le_bytes());
        let error = file_names(&region).err().unwrap();
        assert!(
            error.to_string().contains("Invalid FFS file size"),
            "{error}"
        );
    }

    /// Exercises the output limit both with and without a size declared in the LZMA header.
    #[test]
    fn lzma_decompression_is_bounded() {
        let walker = |budget| Walker {
            lzma: [0; 16],
            decompression_budget: budget,
            files: FileNames {
                names: HashSet::new(),
                skipped: Vec::new(),
            },
        };
        // lzma_rs writes an unknown unpacked size and terminates the stream with an end marker.
        let mut compressed = Vec::new();
        lzma_rs::lzma_compress(&mut &[0u8; 0x1000][..], &mut compressed).unwrap();
        assert_eq!(
            walker(0x1000).lzma_decompress(&compressed).unwrap().len(),
            0x1000
        );
        assert!(walker(0xFFF).lzma_decompress(&compressed).is_err());

        // The second stream must fail even though each stream fits the original budget on its own.
        let mut cumulative = walker(0x1800);
        cumulative.lzma_decompress(&compressed).unwrap();
        assert!(cumulative.lzma_decompress(&compressed).is_err());

        // An oversized declaration must fail before the decoder consumes the stream.
        compressed[LZMA_UNPACKED_SIZE].copy_from_slice(&(1u64 << 40).to_le_bytes());
        let error = walker(MAX_DECOMPRESSED)
            .lzma_decompress(&compressed)
            .unwrap_err();
        assert!(error.to_string().contains("declares"), "{error}");
    }

    /// Rejects a normal file whose declared payload crosses its volume boundary.
    #[test]
    fn file_names_reject_a_file_that_overruns_its_volume() {
        let mut region = volume(&[("D6A2CB7F-6A18-4E2F-B43B-9920A733700A", section(0x10, b"PE"))]);
        region[FV_MIN_HEADER_LEN..][FFS_SIZE.start] = 0xF0;
        assert!(file_names(&region).is_err());
    }

    /// Checks that skipped sections weaken negative evidence without invalidating a positive match.
    #[test]
    fn presence_returns_found_even_when_other_sections_were_skipped() {
        const PRESENT: &str = "D6A2CB7F-6A18-4E2F-B43B-9920A733700A";
        const MISSING: &str = "F0E6A44F-7195-41C3-AC64-54F202CD0A21";
        let tiano = section(EFI_SECTION_COMPRESSION, &[0, 0, 0, 0, 1, 0, 0, 0]);
        let files = file_names(&volume(&[(PRESENT, tiano)])).unwrap();
        let present_guid = encode_guid(PRESENT).unwrap();
        let missing_guid = encode_guid(MISSING).unwrap();

        assert_eq!(files.presence(&present_guid), Presence::Found);
        assert_eq!(
            files.presence(&missing_guid),
            Presence::Unknown(vec!["compression section of type 0x1".to_string()])
        );

        // The same missing name is definitely absent once no encapsulation is left undecoded.
        let clean = file_names(&volume(&[(PRESENT, section(0x10, b"PE"))])).unwrap();
        assert_eq!(clean.presence(&present_guid), Presence::Found);
        assert_eq!(clean.presence(&missing_guid), Presence::Absent);
    }

    /// Rejects header sizes and data offsets that would overlap required metadata.
    #[test]
    fn ffs_rejects_invalid_header_and_guided_data_offsets() {
        const FILE: &str = "D6A2CB7F-6A18-4E2F-B43B-9920A733700A";

        // The base header cannot declare a length smaller than the minimum supported layout.
        let mut small_hdr = volume(&[(FILE, section(0x10, b"PE"))]);
        small_hdr[fv_header::HEADER_LENGTH].copy_from_slice(&0x20u16.to_le_bytes());
        assert!(file_names(&small_hdr).is_err());

        // The extended header cannot start inside the base header.
        let mut bad_ext = volume(&[(FILE, section(0x10, b"PE"))]);
        bad_ext[fv_header::EXT_HEADER_OFFSET].copy_from_slice(&0x20u16.to_le_bytes());
        set_fv_checksum(&mut bad_ext);
        assert!(file_names(&bad_ext).is_err());

        // The extended header must hold at least its volume name and size fields.
        let mut small_ext = volume(&[(FILE, section(0x10, b"PE"))]);
        small_ext[fv_header::EXT_HEADER_OFFSET]
            .copy_from_slice(&(FV_MIN_HEADER_LEN as u16).to_le_bytes());
        set_fv_checksum(&mut small_ext);
        small_ext[FV_MIN_HEADER_LEN..][FV_EXT_HEADER_SIZE].copy_from_slice(&12u32.to_le_bytes());
        assert!(file_names(&small_ext).is_err());

        // Even a passthrough section cannot point its data into its own header.
        let mut guided = encode_guid("A31280AD-481E-41B6-95E8-127F4C984779")
            .unwrap()
            .to_vec();
        guided.extend(0u16.to_le_bytes()); // DataOffset = 0
        guided.extend(0u16.to_le_bytes()); // PROCESSING_REQUIRED = 0
        let err = file_names(&volume(&[(
            FILE,
            section(EFI_SECTION_GUID_DEFINED, &guided),
        )]))
        .err()
        .unwrap();
        assert!(
            err.to_string()
                .contains("Invalid GUIDed section data offset"),
            "{err}"
        );
    }

    /// Recovers an inner file after skipping an FV extension and unwrapping two passthrough sections.
    #[test]
    fn ffs_handles_uncompressed_and_passthrough_guided_sections_and_extended_fv_header() {
        const OUTER: &str = "9E21FD93-9C72-4C15-8C4B-E77F1DB2D792";
        const INNER: &str = "D6A2CB7F-6A18-4E2F-B43B-9920A733700A";

        // Nest INNER inside EFI_NOT_COMPRESSED inside a non-processing GUIDed section.
        let inner_fv = section(
            EFI_SECTION_FIRMWARE_VOLUME_IMAGE,
            &volume(&[(INNER, section(0x10, b"PE"))]),
        );
        let mut not_compressed_payload = (inner_fv.len() as u32).to_le_bytes().to_vec();
        not_compressed_payload.push(EFI_NOT_COMPRESSED);
        not_compressed_payload.extend(&inner_fv);
        let comp_sec = section(EFI_SECTION_COMPRESSION, &not_compressed_payload);

        // An unknown GUID needs no extraction handler if the section clears the processing-required flag.
        let mut guided_payload = encode_guid("A31280AD-481E-41B6-95E8-127F4C984779")
            .unwrap()
            .to_vec();
        guided_payload.extend(24u16.to_le_bytes()); // DataOffset = 4 + 20
        guided_payload.extend(0u16.to_le_bytes()); // PROCESSING_REQUIRED = 0
        guided_payload.extend(&comp_sec);
        let guided_sec = section(EFI_SECTION_GUID_DEFINED, &guided_payload);

        // Build an outer FV with a 24-byte extended header starting at FV_MIN_HEADER_LEN.
        let mut fv = vec![0u8; FV_MIN_HEADER_LEN];
        fv[fv_header::FILE_SYSTEM_GUID].copy_from_slice(&FFS2_GUID);
        fv[fv_header::SIGNATURE].copy_from_slice(fv_header::SIGNATURE_VALUE);
        fv[fv_header::ATTRIBUTES].copy_from_slice(&EFI_FVB2_ERASE_POLARITY.to_le_bytes());
        fv[fv_header::HEADER_LENGTH].copy_from_slice(&(FV_MIN_HEADER_LEN as u16).to_le_bytes());
        fv[fv_header::EXT_HEADER_OFFSET].copy_from_slice(&(FV_MIN_HEADER_LEN as u16).to_le_bytes());
        let mut ext = vec![0u8; 24];
        ext[FV_EXT_HEADER_SIZE].copy_from_slice(&24u32.to_le_bytes());
        fv.extend(ext);

        // Place the outer file after the extension so starting at HeaderLength would not find it.
        let file_start = fv.len();
        fv.extend(encode_guid(OUTER).unwrap());
        fv.extend([0, FFS_FIXED_CHECKSUM, 0x07, 0]);
        fv.extend(&((FFS_HEADER_LEN + guided_sec.len()) as u32).to_le_bytes()[..FFS_SIZE.len()]);
        fv.push(0xF8);
        let sum = fv[file_start..file_start + FFS_HEADER_LEN]
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != FFS_FILE_CHECKSUM && i != FFS_STATE)
            .fold(0u8, |acc, (_, &b)| acc.wrapping_add(b));
        fv[file_start + FFS_HEADER_CHECKSUM] = 0u8.wrapping_sub(sum);
        fv.extend(&guided_sec);
        fv.extend([0xFF; FFS_HEADER_LEN]);
        let len = fv.len() as u64;
        fv[fv_header::FV_LENGTH].copy_from_slice(&len.to_le_bytes());
        set_fv_checksum(&mut fv);

        let files = file_names(&fv).unwrap();
        let inner_guid = encode_guid(INNER).unwrap();
        assert_eq!(files.presence(&inner_guid), Presence::Found);
    }

    /// Checks that deleted files and files failing integrity checks do not contribute names.
    #[test]
    fn deleted_and_corrupt_ffs_files_are_ignored() {
        const ACTIVE: &str = "D6A2CB7F-6A18-4E2F-B43B-9920A733700A";
        const DELETED: &str = "F0E6A44F-7195-41C3-AC64-54F202CD0A21";
        const NESTED: &str = "11111111-2222-3333-4444-555555555555";
        let active_guid = encode_guid(ACTIVE).unwrap();
        let deleted_guid = encode_guid(DELETED).unwrap();
        let nested_guid = encode_guid(NESTED).unwrap();

        // A deleted outer file must neither record its own GUID nor walk its nested volume.
        let nested_sec = section(
            EFI_SECTION_FIRMWARE_VOLUME_IMAGE,
            &volume(&[(NESTED, section(0x10, b"PE"))]),
        );
        let mut deleted_fv = volume(&[(DELETED, nested_sec), (ACTIVE, section(0x10, b"PE"))]);
        // Set EFI_FILE_DELETED (0x10) under erase polarity 1: !(0x07 | 0x10) = 0xE8.
        deleted_fv[FV_MIN_HEADER_LEN..][FFS_STATE] = 0xE8;
        let files = file_names(&deleted_fv).unwrap();
        assert_eq!(files.presence(&deleted_guid), Presence::Absent);
        assert_eq!(files.presence(&nested_guid), Presence::Absent);
        assert_eq!(files.presence(&active_guid), Presence::Found);

        // Corrupt header checksum must cause the file to be skipped while keeping later files.
        let mut bad_hdr = volume(&[(DELETED, section(0x10, b"PE")), (ACTIVE, Vec::new())]);
        bad_hdr[FV_MIN_HEADER_LEN..][FFS_HEADER_CHECKSUM] ^= 0x01;
        let files = file_names(&bad_hdr).unwrap();
        assert_eq!(files.presence(&deleted_guid), Presence::Absent);
        assert_eq!(files.presence(&active_guid), Presence::Found);

        // Corrupt fixed file checksum must cause the file to be skipped.
        let mut bad_fixed = volume(&[(DELETED, section(0x10, b"PE"))]);
        bad_fixed[FV_MIN_HEADER_LEN..][FFS_FILE_CHECKSUM] = 0x00;
        assert_eq!(
            file_names(&bad_fixed).unwrap().presence(&deleted_guid),
            Presence::Absent
        );

        // Valid FFS_ATTRIB_CHECKSUM file is accepted, while a flipped body byte skips it.
        let mut checked = volume(&[(ACTIVE, section(0x10, b"PE"))]);
        let start = FV_MIN_HEADER_LEN;
        checked[start..][FFS_ATTRIBUTES] |= FFS_ATTRIB_CHECKSUM;
        let body_start = start + FFS_HEADER_LEN;
        let body_end = body_start + SECTION_HEADER_LEN + b"PE".len();
        let body_sum = checked[body_start..body_end]
            .iter()
            .fold(0u8, |acc, &b| acc.wrapping_add(b));
        checked[start..][FFS_FILE_CHECKSUM] = 0u8.wrapping_sub(body_sum);
        checked[start..][FFS_HEADER_CHECKSUM] = 0;
        let hdr_sum = checked[start..start + FFS_HEADER_LEN]
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != FFS_FILE_CHECKSUM && i != FFS_STATE)
            .fold(0u8, |acc, (_, &b)| acc.wrapping_add(b));
        checked[start..][FFS_HEADER_CHECKSUM] = 0u8.wrapping_sub(hdr_sum);
        assert_eq!(
            file_names(&checked).unwrap().presence(&active_guid),
            Presence::Found
        );
        checked[body_start + SECTION_HEADER_LEN] ^= 0xFF;
        assert_eq!(
            file_names(&checked).unwrap().presence(&active_guid),
            Presence::Absent
        );
    }

    /// Checks that an update-in-progress file stays readable until deleted if its checksum is valid.
    #[test]
    fn marked_for_update_ffs_files_are_accepted_when_checksum_valid() {
        const OUTER: &str = "F0E6A44F-7195-41C3-AC64-54F202CD0A21";
        const NESTED: &str = "11111111-2222-3333-4444-555555555555";
        let outer_guid = encode_guid(OUTER).unwrap();
        let nested_guid = encode_guid(NESTED).unwrap();

        let nested_sec = section(
            EFI_SECTION_FIRMWARE_VOLUME_IMAGE,
            &volume(&[(NESTED, section(0x10, b"PE"))]),
        );
        let mut fv = volume(&[(OUTER, nested_sec)]);
        // Set EFI_FILE_MARKED_FOR_UPDATE (0x08) under erase polarity 1: !(0x07 | 0x08) = 0xF0.
        fv[FV_MIN_HEADER_LEN..][FFS_STATE] = 0xF0;
        let files = file_names(&fv).unwrap();
        assert_eq!(files.presence(&outer_guid), Presence::Found);
        assert_eq!(files.presence(&nested_guid), Presence::Found);

        // Checksum validation still applies to marked-for-update files.
        fv[FV_MIN_HEADER_LEN..][FFS_HEADER_CHECKSUM] ^= 0x01;
        let files = file_names(&fv).unwrap();
        assert_eq!(files.presence(&outer_guid), Presence::Absent);
        assert_eq!(files.presence(&nested_guid), Presence::Absent);
    }
}
