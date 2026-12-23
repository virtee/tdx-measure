/*
 * Copyright (c) 2026 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
//! Reads the authenticated UEFI variable store in OVMF's Configuration Firmware Volume (CFV).
//! The parser checks the CFV layout that OVMF validates before copying it into the runtime store.
//! Lookups follow EDK2's variable record precedence to determine which stored value is visible at boot.

use std::ops::Range;

use anyhow::{ensure, Context, Result};

use crate::ffs::{fv_header, fv_header_sum};
use crate::num::read_le;
use crate::util::{encode_guid, utf16_encode};

// The outer FV GUID identifies system NV data, while the inner store GUID selects the authenticated record layout.
const EFI_AUTHENTICATED_VARIABLE: &str = "AAF32C78-947B-439A-A180-2E144EC37792";
const EFI_SYSTEM_NV_DATA_FV: &str = "FFF12B8D-7696-4C8B-A985-2747075B4F50";

const FV_ATTRIBUTES: u32 = 0x4FEFF;
const FV_REVISION: u8 = 2;

/// `EMU_FV_HEADER_LENGTH` required by `EmuVariableFvbRuntimeDxe::ValidateFvHeader()`.
const FV_HEADER_LEN: usize = 0x48;
const VARIABLE_STORE_HEADER_LEN: usize = 28;
const VARIABLE_STORE_FORMATTED: u8 = 0x5A;
const VARIABLE_STORE_HEALTHY: u8 = 0xFE;
const AUTHENTICATED_VARIABLE_HEADER_LEN: usize = 60;
const VARIABLE_DATA: u16 = 0x55AA;
const STORE_SIGNATURE: Range<usize> = 0..16;
const STORE_SIZE: Range<usize> = 16..20;
const STORE_FORMAT: usize = 20;
const STORE_STATE: usize = 21;
const VARIABLE_START_ID: Range<usize> = 0..2;
const VARIABLE_STATE: usize = 2;
const VARIABLE_ATTRIBUTES: Range<usize> = 4..8;
const VARIABLE_NAME_SIZE: usize = 36;
const VARIABLE_DATA_SIZE: Range<usize> = 40..44;
const VARIABLE_VENDOR_GUID: Range<usize> = 44..60;

/// A fully written variable record that is visible to lookup.
pub(crate) const VAR_ADDED: u8 = 0x3F;

/// The previous record remains a fallback until its replacement has been fully written.
pub(crate) const VAR_ADDED_IN_DELETED_TRANSITION: u8 = 0x3E;

/// The variable states `PlatformValidateNvVarStore()` accepts: header valid only, added, deleted, in deleted transition, and deleted while in deleted transition.
const VALID_VARIABLE_STATES: [u8; 5] =
    [0x7F, VAR_ADDED, 0x3D, VAR_ADDED_IN_DELETED_TRANSITION, 0x3C];

/// The authenticated variable store at the start of the CFV.
pub(crate) struct VariableStore<'a> {
    /// Variable records in physical flash order, which determines lookup precedence.
    variables: Vec<Variable<'a>>,
}

// Parse records independently of lookup so malformed records cannot go unnoticed when no caller queries them.
impl<'a> VariableStore<'a> {
    /// Parses the CFV using the same validation checks that `PlatformValidateNvVarStore()` enforces before `PlatformInitEmuVariableNvStore()` copies it.
    pub(crate) fn parse(cfv: &'a [u8]) -> Result<Self> {
        let records = variable_records(cfv)?;
        let mut variables = Vec::new();
        let mut offset = 0;
        while offset < records.len() {
            let rest = &records[offset..];

            // After the final record, the rest of the declared store must still be erased flash.
            if rest.get(VARIABLE_START_ID) != Some(&VARIABLE_DATA.to_le_bytes()[..]) {
                ensure!(
                    rest.iter().all(|&b| b == 0xFF),
                    "The variable store is not erased after its variables"
                );
                break;
            }
            let (variable, len) = Variable::parse(rest)
                .with_context(|| format!("Invalid variable at offset {offset:#x}"))?;
            variables.push(variable);

            // EDK2 aligns each next record to four bytes and requires the intervening bytes to remain erased.
            let padded_len = len
                .checked_next_multiple_of(4)
                .with_context(|| format!("Variable alignment overflows at offset {offset:#x}"))?;
            let padding = rest.get(len..padded_len).with_context(|| {
                format!("The variable padding at offset {offset:#x} exceeds the variable store")
            })?;
            ensure!(
                padding.iter().all(|&b| b == 0xFF),
                "The padding after the variable at offset {offset:#x} is not erased"
            );
            offset += padded_len;
        }
        Ok(Self { variables })
    }

    /// Looks a variable up like `FindVariableEx()`: the first added copy, else the copy in deleted transition.
    /// Fails when there is no added copy and multiple in-transition copies carry different payloads, because `FindVariableEx()` returns the last one whereas an initialization-time `Reclaim()` promotes the first one.
    pub(crate) fn get(&self, vendor: &[u8; 16], name: &str) -> Result<Option<&'a [u8]>> {
        // The vendor GUID namespaces the UTF-16 variable name, so matching the name alone is insufficient.
        let encoded = utf16_encode(name);
        let candidates = self
            .variables
            .iter()
            .filter(|v| v.vendor == vendor && v.name == encoded);

        // A committed replacement always takes precedence over a record marked for deletion.
        if let Some(added) = candidates.clone().find(|v| v.state == VAR_ADDED) {
            return Ok(Some(added.data));
        }
        let mut transitions = candidates
            .filter(|v| v.state == VAR_ADDED_IN_DELETED_TRANSITION)
            .map(|v| v.data);
        let Some(first) = transitions.next() else {
            return Ok(None);
        };

        // With no committed copy, differing payloads make lookup and reclaim observably disagree.
        for other in transitions {
            ensure!(
                other == first,
                "Ambiguous variable {name:?} in the CFV: multiple VAR_IN_DELETED_TRANSITION copies \
                 with different payloads; FindVariableEx() keeps the last whereas Reclaim() keeps the first"
            );
        }
        Ok(Some(first))
    }

    /// Returns the names of any active `BootOrder` or `Boot####` variables under `EFI_GLOBAL_VARIABLE`.
    pub(crate) fn boot_variable_names(&self) -> Result<Vec<String>> {
        let global_vendor = encode_guid("8BE4DF61-93CA-11D2-AA0D-00E098032B8C")?;
        let mut names = Vec::new();
        for variable in &self.variables {
            if !matches!(variable.state, VAR_ADDED | VAR_ADDED_IN_DELETED_TRANSITION)
                || variable.vendor != global_vendor.as_slice()
            {
                continue;
            }
            let utf16: Vec<u16> = variable
                .name
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect();
            let name = String::from_utf16_lossy(&utf16);
            let is_boot_var = name == "BootOrder"
                || name.strip_prefix("Boot").is_some_and(|hex| {
                    hex.len() == 4
                        && hex
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
                });
            if is_boot_var && !names.contains(&name) {
                names.push(name);
            }
        }
        Ok(names)
    }
}

/// Returns the variable records of the CFV after validating its firmware volume header and variable store header.
fn variable_records(cfv: &[u8]) -> Result<&[u8]> {
    // The supported OVMF layout places the variable store immediately after its fixed-size FV header.
    let (header, store) = cfv
        .split_at_checked(FV_HEADER_LEN)
        .context("Invalid firmware volume header length")?;
    let fv_len = read_le::<u64>(header, fv_header::FV_LENGTH.start, "firmware volume length")?;
    let header_len = read_le::<u16>(
        header,
        fv_header::HEADER_LENGTH.start,
        "firmware volume header length",
    )? as usize;
    ensure!(
        header_len == FV_HEADER_LEN,
        "Unsupported OVMF CFV firmware volume header length {header_len:#x}"
    );
    ensure!(
        header[fv_header::ZERO_VECTOR].iter().all(|&b| b == 0)
            && header[fv_header::FILE_SYSTEM_GUID] == encode_guid(EFI_SYSTEM_NV_DATA_FV)?
            && &header[fv_header::SIGNATURE] == fv_header::SIGNATURE_VALUE
            && read_le::<u32>(
                header,
                fv_header::ATTRIBUTES.start,
                "firmware volume attributes",
            )? == FV_ATTRIBUTES
            && header[fv_header::REVISION] == FV_REVISION
            && fv_len == cfv.len() as u64,
        "Invalid firmware volume header"
    );

    // The FV checksum is the wrapping sum of all 16-bit header words including the checksum word.
    ensure!(
        fv_header_sum(header) == 0,
        "Invalid firmware volume header checksum"
    );

    // StoreSize includes the store header and can be smaller than the surrounding firmware volume.
    let store_header = store
        .first_chunk::<VARIABLE_STORE_HEADER_LEN>()
        .context("Invalid variable store size")?;
    let store_size =
        read_le::<u32>(store_header, STORE_SIZE.start, "variable store size")? as usize;
    ensure!(
        store_header[STORE_SIGNATURE] == encode_guid(EFI_AUTHENTICATED_VARIABLE)?,
        "Not an authenticated variable store"
    );
    ensure!(
        store_header[STORE_FORMAT] == VARIABLE_STORE_FORMATTED
            && store_header[STORE_STATE] == VARIABLE_STORE_HEALTHY,
        "The variable store is not formatted and healthy"
    );
    store
        .get(VARIABLE_STORE_HEADER_LEN..store_size)
        .context("Invalid variable store size")
}

/// A variable record of the store, in any state.
struct Variable<'a> {
    /// Flash state byte distinguishing live records from deleted or interrupted writes.
    state: u8,

    /// Vendor GUID borrowed in its on-disk EFI byte order.
    vendor: &'a [u8],

    /// UTF-16LE name without its terminating NUL.
    name: &'a [u8],

    /// Payload bytes excluding alignment padding after the record.
    data: &'a [u8],
}

// Borrow names and payloads directly from the CFV after validating the full record slice.
impl<'a> Variable<'a> {
    /// Parses the `AUTHENTICATED_VARIABLE_HEADER` at the start of `record` along with its name and data.
    /// Returns the variable and its unpadded byte length.
    fn parse(record: &'a [u8]) -> Result<(Self, usize)> {
        let header = record
            .first_chunk::<AUTHENTICATED_VARIABLE_HEADER_LEN>()
            .context("The variable header exceeds the variable store")?;
        let state = header[VARIABLE_STATE];
        let attributes = read_le::<u32>(header, VARIABLE_ATTRIBUTES.start, "variable attributes")?;

        // EDK2's NameSizeOfVariable()/DataSizeOfVariable() treat Attributes == 0xFFFFFFFF as zero lengths, whereas PlatformValidateNvVarStore() uses the raw sizes, so reject erased attributes to prevent divergence.
        ensure!(
            attributes != u32::MAX,
            "Variable has erased attributes (0xffffffff)"
        );

        // The authenticated header places metadata before NameSize, DataSize, and VendorGuid.
        let name_size = read_le::<u32>(header, VARIABLE_NAME_SIZE, "variable name size")? as usize;
        let data_size =
            read_le::<u32>(header, VARIABLE_DATA_SIZE.start, "variable data size")? as usize;
        let len = AUTHENTICATED_VARIABLE_HEADER_LEN
            .checked_add(name_size)
            .and_then(|n| n.checked_add(data_size))
            .context("The variable size overflows")?;

        // The name and payload are adjacent in the store, with alignment padding only after the record.
        let (name, data) = record
            .get(AUTHENTICATED_VARIABLE_HEADER_LEN..len)
            .context("The variable exceeds the variable store")?
            .split_at(name_size);
        ensure!(
            VALID_VARIABLE_STATES.contains(&state),
            "Invalid variable state {state:#x}"
        );

        // Only active records are inspected by FindVariableEx(), while interrupted writes (0x7F) and deleted records (0x3D, 0x3C) may retain unwritten 0xFF name bytes.
        let name = if matches!(state, VAR_ADDED | VAR_ADDED_IN_DELETED_TRANSITION) {
            // FindVariableEx() compares NameSize bytes, so a name that is not one NUL-terminated UTF-16LE string would not match its text unambiguously.
            name.strip_suffix(&[0, 0])
                .filter(|name| {
                    let (chunks, remainder) = name.as_chunks::<2>();
                    remainder.is_empty() && chunks.iter().all(|&c| c != [0, 0])
                })
                .context("Invalid variable name")?
        } else {
            &[]
        };
        let variable = Self {
            state,
            vendor: &header[VARIABLE_VENDOR_GUID],
            name,
            data,
        };
        Ok((variable, len))
    }
}

// Small synthetic variable stores isolate CFV format checks from measurement policy.
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const VENDOR: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C";

    /// Builds a variable record whose UTF-16LE name includes the terminating NUL counted in NameSize.
    pub(crate) fn variable(state: u8, vendor: &str, name: &str, data: &[u8]) -> Vec<u8> {
        let name: Vec<u8> = utf16_encode(name).into_iter().chain([0, 0]).collect();
        raw_variable(state, vendor, &name, data)
    }

    /// Builds a variable record from raw name bytes so tests can represent interrupted writes and malformed names.
    fn raw_variable(state: u8, vendor: &str, name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut variable = VARIABLE_DATA.to_le_bytes().to_vec();
        variable.extend([state, 0]);
        // Attributes, MonotonicCount, TimeStamp, PubKeyIndex
        variable.extend([0u8; 4 + 8 + 16 + 4]);
        variable.extend((name.len() as u32).to_le_bytes());
        variable.extend((data.len() as u32).to_le_bytes());
        variable.extend(encode_guid(vendor).unwrap());
        variable.extend(name);
        variable.extend(data);
        variable.resize(variable.len().next_multiple_of(4), 0xFF);
        variable
    }

    /// Builds a CFV that `PlatformValidateNvVarStore()` accepts.
    pub(crate) fn cfv(variables: &[Vec<u8>]) -> Vec<u8> {
        let size = 0x400 + VARIABLE_STORE_HEADER_LEN;
        let mut cfv = vec![0u8; FV_HEADER_LEN];
        cfv[fv_header::FILE_SYSTEM_GUID]
            .copy_from_slice(&encode_guid(EFI_SYSTEM_NV_DATA_FV).unwrap());
        cfv[fv_header::FV_LENGTH].copy_from_slice(&((FV_HEADER_LEN + size) as u64).to_le_bytes());
        cfv[fv_header::SIGNATURE].copy_from_slice(fv_header::SIGNATURE_VALUE);
        cfv[fv_header::ATTRIBUTES].copy_from_slice(&FV_ATTRIBUTES.to_le_bytes());
        cfv[fv_header::HEADER_LENGTH].copy_from_slice(&(FV_HEADER_LEN as u16).to_le_bytes());
        cfv[fv_header::REVISION] = FV_REVISION;

        // Compute the FV checksum before appending the variable store, which the checksum does not cover.
        let sum = fv_header_sum(&cfv);
        cfv[fv_header::CHECKSUM].copy_from_slice(&sum.wrapping_neg().to_le_bytes());
        cfv.extend(encode_guid(EFI_AUTHENTICATED_VARIABLE).unwrap());
        cfv.extend((size as u32).to_le_bytes());
        // Format, State, Reserved, Reserved1
        cfv.extend([
            VARIABLE_STORE_FORMATTED,
            VARIABLE_STORE_HEALTHY,
            0,
            0,
            0,
            0,
            0,
            0,
        ]);
        cfv.extend(variables.concat());
        cfv.resize(FV_HEADER_LEN + size, 0xFF);
        cfv
    }

    /// Rejects malformed CFVs before interpreting their variable records.
    #[test]
    fn cfv_that_platform_validate_nv_var_store_rejects_is_rejected() {
        let kek = variable(VAR_ADDED, VENDOR, "KEK", b"kek");
        assert!(VariableStore::parse(&cfv(std::slice::from_ref(&kek))).is_ok());
        let corrupt = |offset: usize, byte: u8| {
            let mut cfv = cfv(std::slice::from_ref(&kek));
            cfv[offset] = byte;
            VariableStore::parse(&cfv).is_err()
        };
        let store = FV_HEADER_LEN;
        let variable = store + VARIABLE_STORE_HEADER_LEN;
        assert!(corrupt(fv_header::ZERO_VECTOR.start, 1), "zero vector");
        assert!(corrupt(fv_header::REVISION, 1), "revision");
        // Byte 56 is the first zero byte of the block map, so changing it breaks only the header checksum.
        assert!(corrupt(fv_header::REVISION + 1, 1), "checksum");
        assert!(corrupt(store + STORE_FORMAT, 0), "store format");
        assert!(corrupt(store + STORE_STATE, 0), "store state");
        assert!(corrupt(variable + VARIABLE_STATE, 0x3B), "variable state");
        assert!(corrupt(variable + kek.len() - 1, 0), "variable padding");
        assert!(corrupt(variable + kek.len() + 8, 0), "free space");
    }

    /// Rejects active records whose names are not a single NUL-terminated UTF-16LE string.
    #[test]
    fn variable_names_that_are_not_one_nul_terminated_string_are_rejected() {
        for name in [&b"d\0"[..], b"d\0\0\0b\0\0\0", b"d\0b\0\0"] {
            let store = cfv(&[raw_variable(VAR_ADDED, VENDOR, name, b"db")]);
            let error = VariableStore::parse(&store).err().unwrap();
            assert!(
                format!("{error:#}").contains("Invalid variable name"),
                "{name:?}: {error:#}"
            );
        }
    }

    /// Allows erased name bytes in record states that firmware never matches by name.
    #[test]
    fn header_valid_only_and_deleted_records_tolerate_erased_names() {
        let erased = [0xFFu8; 6];
        let store_bytes = cfv(&[
            raw_variable(0x7F, VENDOR, &erased, &[0xFF; 4]),
            raw_variable(0x3D, VENDOR, &erased, b"old"),
            variable(VAR_ADDED, VENDOR, "KEK", b"live"),
        ]);
        let store = VariableStore::parse(&store_bytes).unwrap();
        let vendor = encode_guid(VENDOR).unwrap();
        assert_eq!(store.get(&vendor, "KEK").unwrap(), Some(&b"live"[..]));
    }

    /// Checks that lookup isolates vendor namespaces and prefers a fully added copy over transition records.
    #[test]
    fn get_matches_vendor_and_find_variable_ex_state_precedence() {
        const OTHER_VENDOR: &str = "D719B2CB-3D3A-4596-A3BC-DAD00E67656F";
        let store_bytes = cfv(&[
            variable(VAR_ADDED_IN_DELETED_TRANSITION, VENDOR, "A", b"same-trans"),
            variable(VAR_ADDED_IN_DELETED_TRANSITION, VENDOR, "A", b"same-trans"),
            variable(VAR_ADDED_IN_DELETED_TRANSITION, VENDOR, "C", b"first-trans"),
            variable(VAR_ADDED_IN_DELETED_TRANSITION, VENDOR, "C", b"last-trans"),
            variable(VAR_ADDED_IN_DELETED_TRANSITION, VENDOR, "B", b"old-trans-1"),
            variable(VAR_ADDED_IN_DELETED_TRANSITION, VENDOR, "B", b"old-trans-2"),
            variable(VAR_ADDED, VENDOR, "B", b"first-added"),
            variable(VAR_ADDED, VENDOR, "B", b"second-added"),
            variable(VAR_ADDED, OTHER_VENDOR, "B", b"other-vendor"),
        ]);
        let store = VariableStore::parse(&store_bytes).unwrap();
        let vendor = encode_guid(VENDOR).unwrap();
        let other = encode_guid(OTHER_VENDOR).unwrap();

        assert_eq!(store.get(&vendor, "A").unwrap(), Some(&b"same-trans"[..]));
        let err = store.get(&vendor, "C").unwrap_err();
        assert!(err.to_string().contains("Ambiguous variable"), "{err}");
        assert_eq!(store.get(&vendor, "B").unwrap(), Some(&b"first-added"[..]));
        assert_eq!(store.get(&other, "B").unwrap(), Some(&b"other-vendor"[..]));
        assert_eq!(store.get(&other, "A").unwrap(), None);
    }

    /// Exercises header and bounds checks across the FV, variable store, and variable record layers.
    #[test]
    fn rejects_invalid_fv_or_store_headers_and_truncated_variables() {
        let base = cfv(&[]);
        let with_recomputed_checksum = |mut bytes: Vec<u8>| {
            bytes[fv_header::CHECKSUM].fill(0);
            let sum = fv_header_sum(&bytes[..FV_HEADER_LEN]);
            bytes[fv_header::CHECKSUM].copy_from_slice(&sum.wrapping_neg().to_le_bytes());
            bytes
        };

        // Wrong FileSystemGuid, _FVH signature, attributes, odd header_len, and store GUID.
        for (offset, byte, label) in [
            (fv_header::FILE_SYSTEM_GUID.start, 0x00, "FileSystemGuid"),
            (fv_header::SIGNATURE.start, b'X', "_FVH signature"),
            (fv_header::ATTRIBUTES.start, 0x00, "FV attributes"),
            (fv_header::HEADER_LENGTH.start, 0x49, "odd header_len"),
            (
                FV_HEADER_LEN + STORE_SIGNATURE.start,
                0x00,
                "non-authenticated store GUID",
            ),
        ] {
            let mut bad = base.clone();
            bad[offset] = byte;
            if offset < FV_HEADER_LEN {
                bad = with_recomputed_checksum(bad);
            }
            assert!(VariableStore::parse(&bad).is_err(), "{label} should fail");
        }

        // Variable store size exceeding CFV length.
        let mut oversized_store = base.clone();
        oversized_store[FV_HEADER_LEN..][STORE_SIZE].copy_from_slice(&0xFFFFu32.to_le_bytes());
        assert!(VariableStore::parse(&oversized_store).is_err());

        // Variable claiming more bytes than the variable store contains.
        let mut bad_var = variable(VAR_ADDED, VENDOR, "KEK", b"kek");
        bad_var[VARIABLE_DATA_SIZE].copy_from_slice(&0xFFFFu32.to_le_bytes());
        assert!(VariableStore::parse(&cfv(&[bad_var])).is_err());

        // Variable whose 4-byte aligned padding extends past the declared variable store size (67-byte record in a 95-byte store aligns to 96).
        let unaligned_var = variable(VAR_ADDED, VENDOR, "db", b"x");
        let mut unaligned_store = cfv(&[unaligned_var]);
        let store_size = (VARIABLE_STORE_HEADER_LEN + 67) as u32;
        unaligned_store[FV_HEADER_LEN..][STORE_SIZE].copy_from_slice(&store_size.to_le_bytes());

        // Place a non-erased byte right after the declared store size as PlatformValidateNvVarStore() would see.
        unaligned_store[FV_HEADER_LEN + store_size as usize] = 0x00;
        let err = VariableStore::parse(&unaligned_store).err().unwrap();
        assert!(
            format!("{err:#}").contains("padding") && format!("{err:#}").contains("exceeds"),
            "{err:#}"
        );

        // Variable with erased Attributes (0xFFFFFFFF) is rejected before using its raw NameSize/DataSize.
        let mut erased_attrs = variable(VAR_ADDED, VENDOR, "db", b"payload");
        erased_attrs[VARIABLE_ATTRIBUTES].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = VariableStore::parse(&cfv(&[erased_attrs])).err().unwrap();
        assert!(format!("{err:#}").contains("erased attributes"), "{err:#}");

        // Reject a checksum-valid CFV with a nonstandard HeaderLength (0x50 instead of 0x48) because EmuVariableFvbRuntimeDxe::ValidateFvHeader() ignores the store and initializes an empty one.
        let kek = variable(VAR_ADDED, VENDOR, "KEK", b"kek");
        let store_part = cfv(&[kek])[FV_HEADER_LEN..].to_vec();
        let nonstandard_header_len = 0x50;
        let mut nonstandard = vec![0u8; nonstandard_header_len];
        nonstandard[fv_header::FILE_SYSTEM_GUID]
            .copy_from_slice(&encode_guid(EFI_SYSTEM_NV_DATA_FV).unwrap());
        nonstandard[fv_header::FV_LENGTH]
            .copy_from_slice(&((nonstandard_header_len + store_part.len()) as u64).to_le_bytes());
        nonstandard[fv_header::SIGNATURE].copy_from_slice(fv_header::SIGNATURE_VALUE);
        nonstandard[fv_header::ATTRIBUTES].copy_from_slice(&FV_ATTRIBUTES.to_le_bytes());
        nonstandard[fv_header::HEADER_LENGTH]
            .copy_from_slice(&(nonstandard_header_len as u16).to_le_bytes());
        nonstandard[fv_header::REVISION] = FV_REVISION;
        let sum = fv_header_sum(&nonstandard);
        nonstandard[fv_header::CHECKSUM].copy_from_slice(&sum.wrapping_neg().to_le_bytes());
        nonstandard.extend(store_part);
        assert!(
            VariableStore::parse(&nonstandard).is_err(),
            "nonstandard FV HeaderLength 0x50 must be rejected"
        );
    }
}
