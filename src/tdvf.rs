/*
 * Copyright (c) 2025 Phala Network
 * Copyright (c) 2025 Tinfoil Inc
 * Copyright (c) 2025 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
use anyhow::{anyhow, bail, ensure, Context, Result};
use log::{debug, warn};
use sha2::{Digest, Sha384};
use std::cell::OnceCell;

use crate::num::read_le;
use crate::secure_boot;
use crate::util::{
    debug_print_log, encode_guid, measure_log, measure_sha384, read_file_data, utf16_encode,
};
use crate::{BootMode, Machine, OVMF_BOOT_EVENTS_VERSION, OVMF_SMBIOS_VERSION};

const PAGE_SIZE: u64 = 0x1000;
const MR_EXTEND_GRANULARITY: usize = 0x100;

/// QEMU fw_cfg BootMenu value: little-endian UINT16 = 0 (boot menu disabled).
const FW_CFG_BOOT_MENU_DISABLED: [u8; 2] = [0x00, 0x00];
/// QEMU fw_cfg bootorder content for direct boot via linuxboot_dma.
const FW_CFG_BOOTORDER: &[u8] = b"/rom@genroms/linuxboot_dma.bin\0";

const ATTRIBUTE_MR_EXTEND: u32 = 0x00000001;
const ATTRIBUTE_PAGE_AUG: u32 = 0x00000002;

const TDVF_SECTION_BFV: u32 = 0x00;
const TDVF_SECTION_TD_CFV: u32 = 0x01;
const TDVF_SECTION_TD_HOB: u32 = 0x02;
const TDVF_SECTION_TEMP_MEM: u32 = 0x03;

#[derive(Debug)]
pub(crate) struct TdvfSection {
    data_offset: u32,
    raw_data_size: u32,
    memory_address: u64,
    memory_data_size: u64,
    sec_type: u32,
    attributes: u32,
}

/// The order in which the host adds the pages of a TDVF section to the TD and extends them into MRTD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PageAddOrder {
    /// Add all pages of a section before extending any of them, as the KVM of the TDX 1.0 host stack does.
    TwoPass,
    /// Extend each page right after adding it, as upstream KVM does.
    SinglePass,
}

#[derive(Debug)]
pub(crate) struct Tdvf {
    fw: Vec<u8>,
    sections: Vec<TdvfSection>,
    secure_boot_supported: OnceCell<bool>,
}

/// Measures an EFI variable event.
fn measure_tdx_efi_variable(
    vendor_guid: &str,
    var_name: &str,
    var_data: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    data.extend_from_slice(&encode_guid(vendor_guid)?);
    data.extend_from_slice(&(var_name.len() as u64).to_le_bytes());

    // Include variable data size
    let data_size = var_data.map_or(0, |d| d.len()) as u64;
    data.extend_from_slice(&data_size.to_le_bytes());

    // Add variable name (UTF-16 encoded)
    data.extend(utf16_encode(var_name));

    // Add variable data if present
    if let Some(var_data) = var_data {
        data.extend_from_slice(var_data);
    }

    Ok(measure_sha384(&data))
}

/// The boot-services separator is an `EV_SEPARATOR` event with a four-zero-byte payload that marks the transition from firmware setup to booting the selected target.
/// It is distinct from the earlier separator after the Secure Boot variables and does not signal `ExitBootServices()`.
/// OVMF releases before upstream 2024.11 measure the boot-services separator into RTMR0 instead of RTMR1.
/// A missing version is an error because assuming either layout can produce a digest that does not match the guest's attestation report.
pub(crate) fn ovmf_measures_separator_in_rtmr0(ovmf_version: Option<(u16, u8)>) -> Result<bool> {
    let version = ovmf_version
        .context("OVMF version is required to determine boot-services separator placement")?;
    Ok(version < crate::OVMF_BOOT_SERVICES_SEPARATOR_RTMR1_VERSION)
}

/// The host decides in which order the pages of a TDVF section are added to the TD and extended into MRTD, and the OVMF version tells which host the firmware runs on.
/// OVMF releases before upstream 2024.11 booted only on the TDX 1.0 host stack in our tests, which adds all pages of a section before extending them.
/// Later releases run on upstream KVM, which extends each page right after adding it.
/// A missing version is an error because assuming either order can produce a digest that does not match the guest's attestation report.
pub(crate) fn page_add_order(ovmf_version: Option<(u16, u8)>) -> Result<PageAddOrder> {
    let version = ovmf_version.context(
        "OVMF version is required to determine the order in which the host added the TDVF pages",
    )?;
    Ok(if version < crate::OVMF_SINGLE_PASS_PAGE_ADD_VERSION {
        PageAddOrder::TwoPass
    } else {
        PageAddOrder::SinglePass
    })
}

/// OVMF releases before upstream 2025.05 register one boot entry, while 2025.05 and later register two.
fn ovmf_exposes_single_boot_entry(ovmf_version: Option<(u16, u8)>) -> bool {
    !matches!(ovmf_version, Some(v) if v >= OVMF_BOOT_EVENTS_VERSION)
}

/// OVMF releases from upstream 2025.05 onward measure the fw_cfg BootMenu and bootorder items into RTMR0.
fn ovmf_exposes_fw_cfg_measurement(ovmf_version: Option<(u16, u8)>) -> bool {
    matches!(ovmf_version, Some(version) if version >= crate::OVMF_FW_CFG_VERSION)
}

/// OVMF releases from upstream 2025.05 onward measure the SMBIOS table into RTMR0.
pub fn ovmf_exposes_smbios_measurement(ovmf_version: Option<(u16, u8)>) -> bool {
    matches!(ovmf_version, Some(version) if version >= OVMF_SMBIOS_VERSION)
}

/// Returns the RTMR0 digest of the filtered SMBIOS table, or `None` if this OVMF version doesn't measure it.
/// Errors if the OVMF version requires it but no `smbios` path was provided in metadata.json.
fn measure_smbios(machine: &Machine) -> Result<Option<Vec<u8>>> {
    if !ovmf_exposes_smbios_measurement(machine.ovmf_version) {
        return Ok(None);
    }

    match machine.smbios {
        Some(smbios_path) => {
            let raw = read_file_data(smbios_path)?;
            // SmbiosMeasurementDxe blanks volatile fields before hashing; reproduce that filter to match the TD event log digest.
            let filtered = crate::smbios::filter_smbios_table(&raw);
            Ok(Some(measure_sha384(&filtered)))
        }
        None => {
            let (major, minor) = machine.ovmf_version.unwrap_or_default();
            bail!(
                "The used OVMF version {major}.{minor:02} measures SMBIOS but path to smbios binary was not provided in metadata.json");
        }
    }
}

/// Returns the BootOrder variable bytes OVMF creates for direct boot.
pub fn direct_boot_boot_order_bytes(ovmf_version: Option<(u16, u8)>) -> Vec<u8> {
    if ovmf_exposes_single_boot_entry(ovmf_version) {
        vec![0x00, 0x00]
    } else {
        vec![0x00, 0x00, 0x01, 0x00]
    }
}

/// Returns the Boot#### variable payloads (in BootOrder sequence) OVMF creates for direct boot.
pub fn direct_boot_boot_variable_payloads(ovmf_version: Option<(u16, u8)>) -> Result<Vec<Vec<u8>>> {
    if ovmf_exposes_single_boot_entry(ovmf_version) {
        // OVMF 2025.02: single Boot0000 entry (UiApp).
        let boot0000_hex = "090100002c0055006900410070007000000004071400c9bdb87cebf8344faaea3ee4af6516a10406140021aa2c4614760345836e8ab6f46623317fff0400";
        let boot0000 = hex::decode(boot0000_hex).context("Failed to decode boot0000 hex string")?;
        Ok(vec![boot0000])
    } else {
        // OVMF releases based on upstream 2025.05: Boot0000 (BootManagerMenuApp) and Boot0001 (EFI Firmware Setup).
        let boot0000_hex = "090100002c0042006f006f0074004d0061006e0061006700650072004d0065006e007500410070007000000004071400c9bdb87cebf8344faaea3ee4af6516a104061400dc5bc2eef267954db1d5f81b2039d11d7fff0400";
        let boot0000 = hex::decode(boot0000_hex).context("Failed to decode boot0000 hex string")?;

        let boot0001_hex = "010100002c0045004600490020004600690072006d007700610072006500200053006500740075007000000004071400c9bdb87cebf8344faaea3ee4af6516a10406140021aa2c4614760345836e8ab6f46623317fff0400";
        let boot0001 = hex::decode(boot0001_hex).context("Failed to decode boot0001 hex string")?;

        Ok(vec![boot0000, boot0001])
    }
}

/// Returns (boot_order_bytes, boot_entry_numbers) for the given boot mode.
/// For direct boot, returns simulated BootOrder bytes (OVMF-version-dependent) and an empty entry list.
/// For indirect and UKI boot, reads the boot order file and parses the UINT16 entry numbers.
fn parse_boot_order(machine: &Machine) -> Result<(Vec<u8>, Vec<u16>)> {
    match machine.boot_mode {
        BootMode::Direct => {
            let ovmf_version = machine.ovmf_version.ok_or_else(|| {
                anyhow!("OVMF version is required for direct boot boot-order measurement")
            })?;
            Ok((direct_boot_boot_order_bytes(Some(ovmf_version)), Vec::new()))
        }
        BootMode::Indirect | BootMode::Uki => {
            let mode = match machine.boot_mode {
                BootMode::Uki => "UKI boot",
                _ => "indirect boot",
            };
            let boot_order = machine
                .boot_order
                .filter(|path| !path.is_empty())
                .ok_or_else(|| anyhow!("Boot order file is required for {mode}"))?;
            let boot_order_data = read_file_data(boot_order)?;

            // Validate and parse boot order data
            if boot_order_data.len() % 2 != 0 {
                bail!("BootOrder data length must be even (array of UINT16s)");
            }

            let mut boot_entries = Vec::new();
            for chunk in boot_order_data.chunks(2) {
                let entry_num = u16::from_le_bytes([chunk[0], chunk[1]]);
                boot_entries.push(entry_num);
            }

            Ok((boot_order_data, boot_entries))
        }
    }
}

const MEDIA_DEVICE_PATH: u8 = 0x04;
const MEDIA_FILEPATH_DP: u8 = 0x04;
const END_DEVICE_PATH_TYPE: u8 = 0x7F;
const END_INSTANCE_DEVICE_PATH_SUBTYPE: u8 = 0x01;
const END_ENTIRE_DEVICE_PATH_SUBTYPE: u8 = 0xFF;

/// Returns the file path that an `EFI_LOAD_OPTION` (`Boot####` variable) names in its first device path instance, joining `MEDIA_FILEPATH_DP` nodes with `/` as gnu-efi's `DevicePathToStr` prints them, or `None` when it names no file.
/// The options OVMF generates start firmware applications (`FvFile()`) or devices, so only OS, `fbx64.efi`, or manual entries name a file.
fn load_option_file_path(option: &[u8]) -> Result<Option<String>> {
    let file_path_list_len = read_le::<u16>(option, 4, "FilePathListLength")? as usize;
    // The description is a NUL-terminated UTF-16 string.
    let mut offset = 6;
    while read_le::<u16>(option, offset, "Description")? != 0 {
        offset += 2;
    }
    offset += 2;
    let end = offset
        .checked_add(file_path_list_len)
        .context("FilePathList length overflows")?;
    let path = option
        .get(offset..end)
        .context("FilePathList extends beyond the load option")?;

    let mut file_path: Option<String> = None;
    let mut in_first_instance = true;
    let mut node = 0;
    while node < path.len() {
        let len = read_le::<u16>(path, node + 2, "device path node length")? as usize;
        ensure!(len >= 4, "Invalid device path node length {len}");
        let next = node
            .checked_add(len)
            .filter(|&n| n <= path.len())
            .context("Device path node overruns the FilePathList")?;
        let data = &path[node + 4..next];
        match (path[node], path[node + 1]) {
            (MEDIA_DEVICE_PATH, MEDIA_FILEPATH_DP) if in_first_instance => {
                let name: Vec<u16> = data
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .copied()
                    .map(u16::from_le_bytes)
                    .take_while(|&c| c != 0)
                    .collect();
                let name = String::from_utf16_lossy(&name);
                file_path = Some(match file_path {
                    Some(prefix) => format!("{prefix}/{name}"),
                    None => name,
                });
            }
            (END_DEVICE_PATH_TYPE, END_INSTANCE_DEVICE_PATH_SUBTYPE) => in_first_instance = false,
            (END_DEVICE_PATH_TYPE, END_ENTIRE_DEVICE_PATH_SUBTYPE) => return Ok(file_path),
            _ => {}
        }
        node = next;
    }
    bail!("Device path has no end node")
}

/// Returns whether shim, started from `file_path`, runs `fbx64.efi`, matching shim's case-insensitive `\EFI\BOOT\BOOT*.EFI` check.
fn is_removable_media_path(file_path: &str) -> bool {
    let path = file_path.to_ascii_uppercase();
    [
        "\\EFI\\BOOT\\BOOT",
        "\\EFI\\BOOT\\/BOOT",
        "EFI\\BOOT\\BOOT",
        "EFI\\BOOT\\/BOOT",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
        && path.ends_with(".EFI")
}

/// Returns whether `file_path` names Ubuntu's installed shim (`\EFI\ubuntu\shimx64.efi`).
fn is_installed_shim_path(file_path: &str) -> bool {
    let mut parts = file_path
        .split(['\\', '/'])
        .filter(|segment| !segment.is_empty());
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(efi), Some(ubuntu), Some(shim), None)
            if efi.eq_ignore_ascii_case("EFI")
                && ubuntu.eq_ignore_ascii_case("ubuntu")
                && shim.eq_ignore_ascii_case("shimx64.efi")
    )
}

/// What a `Boot####` load option starts in Ubuntu's indirect boot chain.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LoadOptionTarget {
    /// No file path (device/firmware entry) or the removable-media loader (`\EFI\BOOT\BOOT*.EFI`), which runs `fbx64.efi`.
    Fallback,
    /// Ubuntu's installed shim (`\EFI\ubuntu\shimx64.efi`), booted directly without fallback.
    InstalledShim,
    /// Another EFI file whose boot chain tdx-measure does not model.
    Unsupported(String),
}

/// Classifies what a `Boot####` load option starts from its first device path instance.
pub(crate) fn classify_load_option(option: &[u8]) -> Result<LoadOptionTarget> {
    match load_option_file_path(option)? {
        None => Ok(LoadOptionTarget::Fallback),
        Some(path) if is_removable_media_path(&path) => Ok(LoadOptionTarget::Fallback),
        Some(path) if is_installed_shim_path(&path) => Ok(LoadOptionTarget::InstalledShim),
        Some(path) => Ok(LoadOptionTarget::Unsupported(path)),
    }
}

/// Returns whether OVMF starts shim as the removable-media loader through this boot option so that shim runs `fbx64.efi`.
pub fn load_option_starts_fallback(option: &[u8]) -> Result<bool> {
    Ok(load_option_file_path(option)?.is_none_or(|path| is_removable_media_path(&path)))
}

/// Returns whether shim booted through its fallback, given the path to a captured BootCurrent variable and the `path_boot_xxxx` directory.
pub(crate) fn boot_current_starts_fallback(
    path_boot_xxxx: &str,
    boot_current: &str,
) -> Result<bool> {
    let data = fs_err::read(boot_current)?;
    let boot_entry_num = u16::from_le_bytes(
        data.as_slice()
            .try_into()
            .with_context(|| format!("BootCurrent in {boot_current} must be a UINT16"))?,
    );
    ensure!(
        !path_boot_xxxx.is_empty(),
        "indirect.boot_current requires boot_config.path_boot_xxxx with Boot{boot_entry_num:04X}.bin"
    );
    let path = format!("{path_boot_xxxx}/Boot{boot_entry_num:04X}.bin");
    let option = fs_err::read(&path)?;
    match classify_load_option(&option).with_context(|| format!("Failed to parse {path}"))? {
        LoadOptionTarget::Fallback => Ok(true),
        LoadOptionTarget::InstalledShim => Ok(false),
        LoadOptionTarget::Unsupported(target) => bail!(
            "BootCurrent (Boot{boot_entry_num:04X}) starts {target:?}, not the installed Ubuntu shim or \
             the removable-media loader; tdx-measure does not model that boot chain"
        ),
    }
}

/// Returns the BootOrder data and Boot#### payloads that OVMF measures on indirect boot.
/// On a shim fallback boot, entries created by `fbx64.efi` are excluded because they did not exist when OVMF measured RTMR0.
fn measured_boot_options(
    machine: &Machine,
    boot_entries: &[u16],
    shim_fallback: bool,
) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut boot_order_data = Vec::new();
    let mut boot_options = Vec::new();
    for &boot_entry_num in boot_entries {
        let boot_data = load_boot_variable_if_exists(boot_entry_num, machine)?;
        if shim_fallback && boot_data.is_none() {
            warn!(
                "Boot{boot_entry_num:04X} is in BootOrder but not captured in path_boot_xxxx; it stays in the \
                 measured BootOrder, although shim's fallback may have created it"
            );
        }
        if let (true, Some(data)) = (shim_fallback, &boot_data) {
            // fbx64.efi creates options from BOOTX64.CSV, which names the installed shim, not the removable-media
            // loader; an option naming the latter existed when OVMF measured the boot variables.
            if !load_option_starts_fallback(data)
                .with_context(|| format!("Failed to parse Boot{boot_entry_num:04X}"))?
            {
                debug!("Boot{boot_entry_num:04X} is created by shim's fallback; not measured");
                continue;
            }
        }
        boot_order_data.extend_from_slice(&boot_entry_num.to_le_bytes());
        boot_options.extend(boot_data);
    }
    Ok((boot_order_data, boot_options))
}

/// Loads a captured `Boot####` file when present, skipping missing captures and propagating other I/O errors.
fn load_boot_variable_if_exists(boot_entry_num: u16, machine: &Machine) -> Result<Option<Vec<u8>>> {
    let path_boot_xxxx = machine
        .path_boot_xxxx
        .filter(|path| !path.is_empty())
        .with_context(|| {
            format!(
                "A nonempty Boot variable directory is required to load Boot{boot_entry_num:04X}.bin"
            )
        })?;
    let filename = format!("{}/Boot{:04X}.bin", path_boot_xxxx, boot_entry_num);
    match fs_err::read(&filename) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            warn!("Skipping boot variable measurement: {filename} not found");
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

impl Tdvf {
    pub fn parse(fw: Vec<u8>) -> Result<Tdvf> {
        const TDX_METADATA_OFFSET_GUID: &str = "e47a6535-984a-4798-865e-4685a7bf8ec2";
        const TABLE_FOOTER_GUID: &str = "96b582de-1fb2-45f7-baea-a366c55a082d";
        const BYTES_AFTER_TABLE_FOOTER: usize = 32;

        let offset = fw.len() - BYTES_AFTER_TABLE_FOOTER;
        let encoded_footer_guid = encode_guid(TABLE_FOOTER_GUID)?;
        let guid = &fw[offset - 16..offset];

        if guid != encoded_footer_guid {
            bail!("Failed to parse TDVF metadata: Invalid footer GUID");
        }

        let tables_len =
            u16::from_le_bytes(fw[offset - 18..offset - 16].try_into().unwrap()) as usize;
        if tables_len == 0 || tables_len > offset - 18 {
            bail!("Failed to parse TDVF metadata: Invalid tables length");
        }
        let tables = &fw[offset - 18 - tables_len..offset - 18];
        let mut offset = tables.len();

        let mut data: Option<&[u8]> = None;
        let encoded_guid = encode_guid(TDX_METADATA_OFFSET_GUID)?;
        loop {
            if offset < 18 {
                break;
            }
            let guid = &tables[offset - 16..offset];
            let entry_len = read_le::<u16>(tables, offset - 18, "entry length")? as usize;
            if entry_len > offset - 18 {
                bail!("Failed to parse TDVF metadata: Invalid entry length");
            }
            if guid == encoded_guid {
                data = Some(&tables[offset - 18 - entry_len..offset - 18]);
                break;
            }
            offset -= entry_len;
        }

        let data = data.context("Failed to parse TDVF metadata: Missing TDVF metadata")?;

        let tdvf_meta_offset =
            u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap()) as usize;
        let tdvf_meta_offset = fw.len() - tdvf_meta_offset;
        let tdvf_meta_desc = &fw[tdvf_meta_offset..tdvf_meta_offset + 16];

        if &tdvf_meta_desc[..4] != b"TDVF" {
            bail!("Failed to parse TDVF metadata: Invalid TDVF descriptor");
        }
        let tdvf_version = u32::from_le_bytes(tdvf_meta_desc[8..12].try_into().unwrap());
        if tdvf_version != 1 {
            bail!("Failed to parse TDVF metadata: Unsupported TDVF version");
        }
        let num_sections = u32::from_le_bytes(tdvf_meta_desc[12..16].try_into().unwrap()) as usize;

        let mut sections = Vec::new();
        for i in 0..num_sections {
            let sec_offset = tdvf_meta_offset + 16 + 32 * i;
            let sec_data = &fw[sec_offset..sec_offset + 32];
            let s = TdvfSection {
                data_offset: u32::from_le_bytes(sec_data[0..4].try_into().unwrap()),
                raw_data_size: u32::from_le_bytes(sec_data[4..8].try_into().unwrap()),
                memory_address: u64::from_le_bytes(sec_data[8..16].try_into().unwrap()),
                memory_data_size: u64::from_le_bytes(sec_data[16..24].try_into().unwrap()),
                sec_type: u32::from_le_bytes(sec_data[24..28].try_into().unwrap()),
                attributes: u32::from_le_bytes(sec_data[28..32].try_into().unwrap()),
            };

            if !s.memory_address.is_multiple_of(PAGE_SIZE) {
                bail!("Failed to parse TDVF metadata: Section memory address not aligned");
            }
            if s.memory_data_size < s.raw_data_size as u64 {
                bail!("Failed to parse TDVF metadata: Section memory data size less than raw");
            }
            if !s.memory_data_size.is_multiple_of(PAGE_SIZE) {
                bail!("Failed to parse TDVF metadata: Section memory data size not aligned");
            }
            if s.attributes & ATTRIBUTE_MR_EXTEND != 0
                && s.raw_data_size as u64 > s.memory_data_size
            {
                bail!("Failed to parse TDVF metadata: Section raw data size less than memory");
            }

            sections.push(s);
        }

        Ok(Tdvf {
            fw,
            sections,
            // Defer the BFV scan so callers that only need TDVF metadata or other measurements avoid that work.
            secure_boot_supported: OnceCell::new(),
        })
    }

    /// Computes MRTD from the TDVF sections, adding and extending their pages in the given order.
    pub fn mrtd(&self, order: PageAddOrder) -> Result<Vec<u8>> {
        let mut h = Sha384::new();

        let mem_page_add = |h: &mut Sha384, s: &TdvfSection, page: u64| {
            if s.attributes & ATTRIBUTE_PAGE_AUG == 0 {
                let mut buf = [0u8; 128];
                buf[..12].copy_from_slice(b"MEM.PAGE.ADD");
                let gpa = s.memory_address + page * PAGE_SIZE;
                buf[16..24].copy_from_slice(&gpa.to_le_bytes());
                h.update(buf);
            }
        };

        let mr_extend = |h: &mut Sha384, s: &TdvfSection, page: u64| {
            if s.attributes & ATTRIBUTE_MR_EXTEND != 0 {
                for i in 0..(PAGE_SIZE as usize / MR_EXTEND_GRANULARITY) {
                    let mut buf = [0u8; 128];
                    buf[..9].copy_from_slice(b"MR.EXTEND");
                    let gpa =
                        s.memory_address + page * PAGE_SIZE + (i * MR_EXTEND_GRANULARITY) as u64;
                    buf[16..24].copy_from_slice(&gpa.to_le_bytes());
                    h.update(buf);

                    let chunk_offset = s.data_offset as usize
                        + (page * PAGE_SIZE) as usize
                        + i * MR_EXTEND_GRANULARITY;
                    h.update(&self.fw[chunk_offset..chunk_offset + MR_EXTEND_GRANULARITY]);
                }
            }
        };

        for s in &self.sections {
            let num_pages = s.memory_data_size / PAGE_SIZE;
            match order {
                PageAddOrder::TwoPass => {
                    for page in 0..num_pages {
                        mem_page_add(&mut h, s, page);
                    }
                    for page in 0..num_pages {
                        mr_extend(&mut h, s, page);
                    }
                }
                PageAddOrder::SinglePass => {
                    for page in 0..num_pages {
                        mem_page_add(&mut h, s, page);
                        mr_extend(&mut h, s, page);
                    }
                }
            }
        }
        Ok(h.finalize().to_vec())
    }

    /// Computes the predicted RTMR0 value by extending the event digests in firmware order.
    /// `shim_fallback` tells whether shim boots through its fallback (`fbx64.efi`), see [`Machine::detect_shim_fallback`].
    pub fn rtmr0(&self, machine: &Machine, shim_fallback: bool) -> Result<Vec<u8>> {
        let rtmr0_log = self.build_rtmr0_log(machine, shim_fallback)?;
        debug_print_log("RTMR0", &rtmr0_log);
        Ok(measure_log(&rtmr0_log))
    }

    /// Builds the ordered event digests for RTMR0 without extending them into a register value.
    fn build_rtmr0_log(&self, machine: &Machine, shim_fallback: bool) -> Result<Vec<Vec<u8>>> {
        let separator_in_rtmr0 = ovmf_measures_separator_in_rtmr0(machine.ovmf_version)?;
        // Calculate measurement of the TD Hand-Off Block (TD-HOB)
        let memory_size = machine
            .memory_size
            .context("Memory size is required to build the TD hand-off block")?;
        let td_hob_hash = self.measure_td_hob(memory_size)?;

        // Read Configuration Firmware Volume (CFV) section.
        let cfv = self
            .section_data(TDVF_SECTION_TD_CFV)
            .context("Failed to find CFV section")?;

        // The raw CFV is measured separately from the later events for the variables that DXE derives from it.
        let cfv_hash = measure_sha384(cfv);

        // Build ACPI tables
        let tables = machine.build_tables()?;
        let acpi_tables_hash = measure_sha384(&tables.tables);
        let acpi_rsdp_hash = measure_sha384(&tables.rsdp);
        let acpi_loader_hash = measure_sha384(&tables.loader);

        // Compute RTMR0 log
        let mut rtmr0_log = vec![td_hob_hash, cfv_hash];

        if ovmf_exposes_fw_cfg_measurement(machine.ovmf_version) {
            rtmr0_log.push(measure_sha384(&FW_CFG_BOOT_MENU_DISABLED));

            if machine.boot_mode.is_direct() {
                rtmr0_log.push(measure_sha384(FW_CFG_BOOTORDER));
            }
        }

        let secure_variables = secure_boot::measured_variables(self.supports_secure_boot()?, cfv)?;
        for variable in &secure_variables {
            rtmr0_log.push(measure_tdx_efi_variable(
                variable.vendor,
                variable.name,
                variable.data,
            )?);
        }

        rtmr0_log.append(&mut vec![
            measure_sha384(&[0x00, 0x00, 0x00, 0x00]), // Separator
            acpi_loader_hash,
            acpi_rsdp_hash,
            acpi_tables_hash,
        ]);

        if let Some(smbios_hash) = measure_smbios(machine)? {
            rtmr0_log.push(smbios_hash);
        }

        // Load boot order data and entries
        let (boot_order_data, boot_entries) = parse_boot_order(machine)?;

        let (boot_order_data, boot_options) = match machine.boot_mode {
            BootMode::Direct => (
                boot_order_data,
                direct_boot_boot_variable_payloads(machine.ovmf_version)?,
            ),
            BootMode::Indirect | BootMode::Uki => {
                measured_boot_options(machine, &boot_entries, shim_fallback)?
            }
        };

        rtmr0_log.push(measure_sha384(&boot_order_data));
        for boot_data in boot_options {
            rtmr0_log.push(measure_sha384(&boot_data));
        }

        // Record the boot-services separator when firmware measures it into RTMR0.
        if separator_in_rtmr0 {
            rtmr0_log.push(measure_sha384(&[0x00, 0x00, 0x00, 0x00]));
        }

        // Add SbatLevel for indirect boot; each shim instance measures it, and fbx64.efi starts a second one.
        if machine.boot_mode.is_indirect() {
            let shim_runs = if shim_fallback { 2 } else { 1 };
            for _ in 0..shim_runs {
                rtmr0_log.push(measure_tdx_efi_variable(
                    "605DAB50-E046-4300-ABB6-3DD810DD8B23",
                    "SbatLevel",
                    Some(b"sbat,1,2021030218\n"),
                )?);
            }
        }

        Ok(rtmr0_log)
    }

    fn measure_td_hob(&self, memory_size: u64) -> Result<Vec<u8>> {
        let mut memory_acceptor = MemoryAcceptor::new(0, memory_size);
        let mut td_hob = Vec::new();

        let mut td_hob_base_addr = 0x809000u64;
        for s in &self.sections {
            if let TDVF_SECTION_TD_HOB | TDVF_SECTION_TEMP_MEM = s.sec_type {
                memory_acceptor.accept(s.memory_address, s.memory_address + s.memory_data_size);
            }
            if s.sec_type == TDVF_SECTION_TD_HOB {
                td_hob_base_addr = s.memory_address;
            }
        }

        td_hob.extend_from_slice(&[0x01, 0x00]); // HobType
        td_hob.extend_from_slice(&56u16.to_le_bytes()); // HobLength
        td_hob.extend_from_slice(&[0u8; 4]); // Reserved
        td_hob.extend_from_slice(&9u32.to_le_bytes()); // Version
        td_hob.extend_from_slice(&[0u8; 4]); // BootMode
        td_hob.extend_from_slice(&[0u8; 8]); // EfiMemoryTop
        td_hob.extend_from_slice(&[0u8; 8]); // EfiMemoryBottom
        td_hob.extend_from_slice(&[0u8; 8]); // EfiFreeMemoryTop
        td_hob.extend_from_slice(&[0u8; 8]); // EfiFreeMemoryBottom
        td_hob.extend_from_slice(&[0u8; 8]); // EfiEndOfHobList (placeholder)

        let mut add_memory_resource_hob = |resource_type: u8, start: u64, length: u64| {
            td_hob.extend_from_slice(&[0x03, 0x00]); // HobType
            td_hob.extend_from_slice(&48u16.to_le_bytes()); // HobLength
            td_hob.extend_from_slice(&[0u8; 4]); // Reserved
            td_hob.extend_from_slice(&[0u8; 16]); // Owner
            td_hob.extend_from_slice(&resource_type.to_le_bytes());
            td_hob.extend_from_slice(&[0u8; 3]); // Padding for resource type
            td_hob.extend_from_slice(&7u32.to_le_bytes()); // ResourceAttribute
            td_hob.extend_from_slice(&start.to_le_bytes());
            td_hob.extend_from_slice(&length.to_le_bytes());
        };

        let (_, last_start, last_end) = memory_acceptor.ranges.pop().expect("No ranges");

        for (accepted, start, end) in memory_acceptor.ranges {
            if accepted {
                add_memory_resource_hob(0x00, start, end - start);
            } else {
                add_memory_resource_hob(0x07, start, end - start);
            }
        }

        if memory_size >= 0xB0000000 {
            add_memory_resource_hob(0x07, last_start, 0x80000000u64 - last_start);
            add_memory_resource_hob(0x07, 0x100000000, last_end - 0x80000000u64);
        } else {
            add_memory_resource_hob(0x07, last_start, last_end - last_start);
        }

        let end_of_hob_list = td_hob_base_addr + td_hob.len() as u64 + 8;
        td_hob[48..56].copy_from_slice(&end_of_hob_list.to_le_bytes());

        Ok(measure_sha384(&td_hob))
    }

    /// Reports whether the firmware was built with Secure Boot support rather than whether that support is enabled by the variable store.
    /// Caches successful detection on this TDVF instance so later queries can skip walking and decompressing the BFV.
    pub(crate) fn supports_secure_boot(&self) -> Result<bool> {
        if let Some(&supported) = self.secure_boot_supported.get() {
            return Ok(supported);
        }
        let supported = secure_boot::detect_secure_boot_support(
            self.section_data(TDVF_SECTION_BFV)
                .context("Failed to find BFV section")?,
        )?;

        // Leave the cell empty if detection fails because an unreadable BFV does not establish either capability result.
        Ok(*self.secure_boot_supported.get_or_init(|| supported))
    }

    /// Fails if the firmware's CFV preloads `BootOrder` or `Boot####` variables.
    /// TDVF copies the CFV variable store into memory even when `NvVars` persistence is disabled, so preloaded boot options can cause OVMF to boot directly instead of via shim's fallback.
    pub(crate) fn ensure_cfv_has_no_boot_options(&self) -> Result<()> {
        let cfv = self
            .section_data(TDVF_SECTION_TD_CFV)
            .context("Failed to find TD CFV section")?;
        let store = crate::varstore::VariableStore::parse(cfv)
            .context("Failed to parse the UEFI variable store in the CFV")?;
        let boot_vars = store.boot_variable_names()?;
        ensure!(
            boot_vars.is_empty(),
            "The firmware's CFV preloads boot variables ({}), so shim fallback cannot be inferred safely; \
             set indirect.shim_fallback explicitly or use a firmware without preloaded boot options",
            boot_vars.join(", ")
        );
        Ok(())
    }

    /// Returns the firmware bytes of the first TDVF section of the given type.
    fn section_data(&self, sec_type: u32) -> Result<&[u8]> {
        let section = self
            .sections
            .iter()
            .find(|s| s.sec_type == sec_type)
            .with_context(|| format!("TDVF section of type {sec_type} does not exist"))?;
        let start = section.data_offset as usize;
        let end = start
            .checked_add(section.raw_data_size as usize)
            .with_context(|| format!("TDVF section of type {sec_type} end offset overflows"))?;
        self.fw.get(start..end).with_context(|| {
            format!("TDVF section of type {sec_type} extends beyond firmware data")
        })
    }
}

struct MemoryAcceptor {
    ranges: Vec<(bool, u64, u64)>,
}

impl MemoryAcceptor {
    fn new(start: u64, size: u64) -> Self {
        Self {
            ranges: vec![(false, start, start + size)],
        }
    }

    fn accept(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }

        let mut new_ranges = Vec::new();

        for &(is_accepted, range_start, range_end) in &self.ranges {
            if is_accepted || range_end <= start || range_start >= end {
                new_ranges.push((is_accepted, range_start, range_end));
            } else {
                if range_start < start {
                    new_ranges.push((false, range_start, start));
                }
                if range_end > end {
                    new_ranges.push((false, end, range_end));
                }
            }
        }
        new_ranges.push((true, start, end));
        new_ranges.sort_by_key(|&(_, start, _)| start);
        self.ranges = new_ranges;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn zero_section_firmware() -> Vec<u8> {
        let mut firmware = b"TDVF".to_vec();
        firmware.extend_from_slice(&16u32.to_le_bytes());
        firmware.extend_from_slice(&1u32.to_le_bytes());
        firmware.extend_from_slice(&0u32.to_le_bytes());
        firmware.resize(24, 0);
        firmware.extend_from_slice(&96u32.to_le_bytes());
        firmware.extend_from_slice(&4u16.to_le_bytes());
        firmware.extend_from_slice(&hex::decode("35657ae44a989847865e4685a7bf8ec2").unwrap());
        firmware.extend_from_slice(&22u16.to_le_bytes());
        firmware.extend_from_slice(&hex::decode("de82b596b21ff745baeaa366c55a082d").unwrap());
        firmware.resize(96, 0);
        firmware
    }

    #[test]
    fn zero_section_firmware_measures_empty_mrtd() {
        let tdvf = Tdvf::parse(zero_section_firmware()).unwrap();
        assert!(tdvf.sections.is_empty());
        assert_eq!(
            tdvf.mrtd(PageAddOrder::SinglePass).unwrap(),
            Sha384::digest([]).to_vec()
        );
    }

    #[test]
    fn page_add_order_follows_the_ovmf_version() {
        assert_eq!(
            page_add_order(Some((2024, 2))).unwrap(),
            PageAddOrder::TwoPass
        );
        assert_eq!(
            page_add_order(Some((2024, 8))).unwrap(),
            PageAddOrder::TwoPass
        );
        assert_eq!(
            page_add_order(Some((2024, 11))).unwrap(),
            PageAddOrder::SinglePass
        );
        assert_eq!(
            page_add_order(Some((2025, 2))).unwrap(),
            PageAddOrder::SinglePass
        );
        let err = page_add_order(None).unwrap_err();
        assert!(
            err.to_string().contains("OVMF version is required"),
            "{err}"
        );
    }

    #[test]
    fn page_add_order_selects_when_pages_are_extended() {
        // One measured section of two pages, each filled with a different byte.
        let fw = [
            vec![0x11; PAGE_SIZE as usize],
            vec![0x22; PAGE_SIZE as usize],
        ]
        .concat();
        let tdvf = Tdvf {
            fw: fw.clone(),
            sections: vec![TdvfSection {
                data_offset: 0,
                raw_data_size: 2 * PAGE_SIZE as u32,
                memory_address: 0x10000,
                memory_data_size: 2 * PAGE_SIZE,
                sec_type: 0,
                attributes: ATTRIBUTE_MR_EXTEND,
            }],
            secure_boot_supported: OnceCell::new(),
        };

        // Write out the TDH.MEM.PAGE.ADD and TDH.MR.EXTEND records of one page as the TDX module hashes them.
        let page_add = |page: usize| {
            let mut record = [0u8; 128];
            record[..12].copy_from_slice(b"MEM.PAGE.ADD");
            record[16..24].copy_from_slice(&(0x10000 + page as u64 * PAGE_SIZE).to_le_bytes());
            record.to_vec()
        };
        let extend = |page: usize| {
            let mut records = Vec::new();
            for chunk in 0..PAGE_SIZE as usize / MR_EXTEND_GRANULARITY {
                let offset = page * PAGE_SIZE as usize + chunk * MR_EXTEND_GRANULARITY;
                let mut record = [0u8; 128];
                record[..9].copy_from_slice(b"MR.EXTEND");
                record[16..24].copy_from_slice(&(0x10000 + offset as u64).to_le_bytes());
                records.extend_from_slice(&record);
                records.extend_from_slice(&fw[offset..offset + MR_EXTEND_GRANULARITY]);
            }
            records
        };

        // Upstream KVM extends each page right after adding it.
        let single_pass = [page_add(0), extend(0), page_add(1), extend(1)].concat();
        assert_eq!(
            tdvf.mrtd(PageAddOrder::SinglePass).unwrap(),
            Sha384::digest(single_pass).to_vec()
        );

        // The KVM of the TDX 1.0 host stack adds both pages before extending them.
        let two_pass = [page_add(0), page_add(1), extend(0), extend(1)].concat();
        assert_eq!(
            tdvf.mrtd(PageAddOrder::TwoPass).unwrap(),
            Sha384::digest(two_pass).to_vec()
        );
    }

    /// Boot options captured in a TD booting the Ubuntu 24.04 cloud image with OVMF without Secure Boot support.
    const UI_APP_OPTION: &str = "090100002c0055006900410070007000000004071400c9bdb87cebf8344faaea3ee4af6516a10406140021aa2c4614760345836e8ab6f46623317fff0400";
    /// A PCI device path, followed by optional data.
    const MISC_DEVICE_OPTION: &str = "010000001600550045004600490020004d006900730063002000440065007600690063006500000002010c00d041030a000000000101060000017fff04004eac0881119f594d850ee21a522c59b2";
    /// HD(1,GPT,...)/\EFI\ubuntu\shimx64.efi, created by fbx64.efi.
    const UBUNTU_OPTION: &str = "0100000062005500620075006e0074007500000004012a000f00000000280000000000000050030000000000a790ea0a7c0a2e449b54fc530089e27a0202040434005c004500460049005c007500620075006e00740075005c007300680069006d007800360034002e0065006600690000007fff0400";

    /// Builds a minimal synthetic TDVF firmware containing a BFV (with DxeCore and optionally SecureBootConfigDxe)
    /// and an empty valid CFV.
    pub(crate) fn synthetic_tdvf_image(secure_boot_supported: bool) -> (Vec<u8>, Vec<TdvfSection>) {
        synthetic_tdvf_image_with_cfv_vars(secure_boot_supported, &[])
    }

    pub(crate) fn synthetic_tdvf_image_with_cfv_vars(
        secure_boot_supported: bool,
        cfv_vars: &[Vec<u8>],
    ) -> (Vec<u8>, Vec<TdvfSection>) {
        let mut files = vec![(
            "D6A2CB7F-6A18-4E2F-B43B-9920A733700A",
            crate::ffs::tests::section(0x10, b"PE"),
        )];
        if secure_boot_supported {
            files.push((
                "F0E6A44F-7195-41C3-AC64-54F202CD0A21",
                crate::ffs::tests::section(0x10, b"PE"),
            ));
        }
        let bfv = crate::ffs::tests::volume(&files);
        let cfv = crate::varstore::tests::cfv(cfv_vars);
        let mut fw = bfv.clone();
        let cfv_offset = fw.len() as u32;
        fw.extend_from_slice(&cfv);
        let sections = vec![
            TdvfSection {
                data_offset: 0,
                raw_data_size: bfv.len() as u32,
                memory_address: 0,
                memory_data_size: bfv.len() as u64,
                sec_type: TDVF_SECTION_BFV,
                attributes: 0,
            },
            TdvfSection {
                data_offset: cfv_offset,
                raw_data_size: cfv.len() as u32,
                memory_address: 0,
                memory_data_size: cfv.len() as u64,
                sec_type: TDVF_SECTION_TD_CFV,
                attributes: 0,
            },
        ];
        (fw, sections)
    }

    pub(crate) fn synthetic_tdvf(fw: Vec<u8>, sections: Vec<TdvfSection>) -> Tdvf {
        Tdvf {
            fw,
            sections,
            secure_boot_supported: OnceCell::new(),
        }
    }

    /// Returns a load option naming a file by the given `MEDIA_FILEPATH_DP` nodes, on no particular device.
    fn file_path_option(nodes: &[&str]) -> Vec<u8> {
        let mut path = Vec::new();
        for node in nodes {
            let name: Vec<u8> = node
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            path.extend([MEDIA_DEVICE_PATH, MEDIA_FILEPATH_DP]);
            path.extend((4 + name.len() as u16).to_le_bytes());
            path.extend(name);
        }
        path.extend([END_DEVICE_PATH_TYPE, END_ENTIRE_DEVICE_PATH_SUBTYPE, 4, 0]);
        let mut option = 1u32.to_le_bytes().to_vec();
        option.extend((path.len() as u16).to_le_bytes());
        option.extend([b'x', 0, 0, 0]);
        option.extend(path);
        option
    }

    #[test]
    fn boot_options_name_the_file_path_of_their_file_nodes() {
        for (option, file_path) in [
            (hex::decode(UI_APP_OPTION).unwrap(), None),
            (hex::decode(MISC_DEVICE_OPTION).unwrap(), None),
            (
                hex::decode(UBUNTU_OPTION).unwrap(),
                Some(r"\EFI\ubuntu\shimx64.efi"),
            ),
            (
                file_path_option(&[r"\EFI\BOOT\", "BOOTX64.EFI"]),
                Some(r"\EFI\BOOT\/BOOTX64.EFI"),
            ),
        ] {
            assert_eq!(
                load_option_file_path(&option).unwrap().as_deref(),
                file_path
            );
        }
        let truncated = hex::decode(UBUNTU_OPTION).unwrap();
        assert!(load_option_file_path(&truncated[..truncated.len() - 4]).is_err());

        let option = |path_nodes: &[u8]| {
            let mut option = vec![1, 0, 0, 0];
            option.extend((path_nodes.len() as u16).to_le_bytes());
            option.extend([b'x', 0, 0, 0]);
            option.extend(path_nodes);
            option
        };
        // A PCI node whose length overruns the FilePathList, or with no end node.
        assert!(load_option_file_path(&option(&[1, 1, 7, 0, 0, 0])).is_err());
        assert!(load_option_file_path(&option(&[1, 1, 6, 0, 0, 0])).is_err());

        // A MEDIA_FILEPATH_DP in a second device-path instance (after END_INSTANCE 0x7F/0x01) does not identify the
        // boot image, so it must be ignored when classifying FilePathList[0].
        let mut second_instance_file = vec![1, 1, 6, 0, 0, 0]; // PCI node (instance 1)
        second_instance_file.extend([0x7F, 0x01, 4, 0]); // END_INSTANCE
        second_instance_file.extend([0x04, 0x04, 8, 0, b'a', 0, 0, 0]); // MEDIA_FILEPATH_DP (instance 2)
        second_instance_file.extend([0x7F, 0xFF, 4, 0]); // END_ENTIRE
        assert_eq!(
            load_option_file_path(&option(&second_instance_file)).unwrap(),
            None
        );
        assert!(load_option_starts_fallback(&option(&second_instance_file)).unwrap());

        // Instance 0 is removable-media loader, instance 1 is auxiliary file path.
        let removable_utf16: Vec<u8> = r"\EFI\BOOT\BOOTX64.EFI"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut two_instance_removable = vec![MEDIA_DEVICE_PATH, MEDIA_FILEPATH_DP];
        two_instance_removable.extend((4 + removable_utf16.len() as u16).to_le_bytes());
        two_instance_removable.extend(removable_utf16);
        two_instance_removable.extend([
            0x7F, 0x01, 4, 0, // END_INSTANCE
            0x04, 0x04, 8, 0, b'b', 0, 0, 0, // MEDIA_FILEPATH_DP (instance 2)
            0x7F, 0xFF, 4, 0, // END_ENTIRE
        ]);
        assert_eq!(
            load_option_file_path(&option(&two_instance_removable))
                .unwrap()
                .as_deref(),
            Some(r"\EFI\BOOT\BOOTX64.EFI")
        );
        assert!(load_option_starts_fallback(&option(&two_instance_removable)).unwrap());

        // Trailing truncated bytes after a MEDIA_FILEPATH_DP node must still fail validation.
        let mut truncated_after_file = vec![0x04, 0x04, 8, 0, b'a', 0, 0, 0];
        truncated_after_file.extend([1, 1, 6, 0]); // claims 6 bytes, only 4 present
        assert!(load_option_file_path(&option(&truncated_after_file)).is_err());
    }

    #[test]
    fn shim_falls_back_when_started_from_the_removable_media_path() {
        for (path, removable) in [
            (r"\EFI\BOOT\BOOTX64.EFI", true),
            (r"\efi\boot\bootx64.efi", true),
            (r"EFI\BOOT\BOOTX64.EFI", true),
            (r"\EFI\BOOT\/BOOTX64.EFI", true),
            (r"\EFI\BOOT\BOOTX64.EFI.bak", false),
            (r"\EFI\BOOT\fbx64.efi", false),
            (r"\EFI\ubuntu\shimx64.efi", false),
        ] {
            assert_eq!(is_removable_media_path(path), removable, "{path}");
        }
        for (option, target) in [
            (
                hex::decode(MISC_DEVICE_OPTION).unwrap(),
                LoadOptionTarget::Fallback,
            ),
            (
                file_path_option(&[r"\EFI\BOOT\BOOTX64.EFI"]),
                LoadOptionTarget::Fallback,
            ),
            (
                hex::decode(UBUNTU_OPTION).unwrap(),
                LoadOptionTarget::InstalledShim,
            ),
            (
                file_path_option(&[r"\EFI\ubuntu\", "shimx64.efi"]),
                LoadOptionTarget::InstalledShim,
            ),
            (
                file_path_option(&[r"\EFI\ubuntu\grubx64.efi"]),
                LoadOptionTarget::Unsupported(r"\EFI\ubuntu\grubx64.efi".to_string()),
            ),
        ] {
            assert_eq!(classify_load_option(&option).unwrap(), target);
            assert_eq!(
                load_option_starts_fallback(&option).unwrap(),
                target == LoadOptionTarget::Fallback
            );
        }
    }

    #[test]
    fn boot_current_tells_whether_shim_falls_back() {
        let dir = tempfile::tempdir().unwrap();
        let path_boot_xxxx = dir.path().to_str().unwrap();
        for (num, option) in [
            (2, hex::decode(MISC_DEVICE_OPTION).unwrap()),
            (3, hex::decode(UBUNTU_OPTION).unwrap()),
            (4, file_path_option(&[r"\EFI\BOOT\BOOTX64.EFI"])),
            (5, file_path_option(&[r"\EFI\ubuntu\grubx64.efi"])),
        ] {
            std::fs::write(dir.path().join(format!("Boot{num:04X}.bin")), option).unwrap();
        }
        let boot_current = dir.path().join("BootCurrent.bin");
        let boot_current_path = boot_current.to_str().unwrap();
        for (num, fallback) in [(2u16, true), (3, false), (4, true)] {
            std::fs::write(&boot_current, num.to_le_bytes()).unwrap();
            assert_eq!(
                boot_current_starts_fallback(path_boot_xxxx, boot_current_path).unwrap(),
                fallback
            );
        }
        // An unsupported EFI loader named by BootCurrent must be rejected rather than treated as shim.
        std::fs::write(&boot_current, 5u16.to_le_bytes()).unwrap();
        let err = boot_current_starts_fallback(path_boot_xxxx, boot_current_path).unwrap_err();
        assert!(err.to_string().contains("grubx64.efi"), "{err}");
        assert!(boot_current_starts_fallback("", boot_current_path).is_err());
        std::fs::write(&boot_current, 1u16.to_le_bytes()).unwrap();
        assert!(boot_current_starts_fallback(path_boot_xxxx, boot_current_path).is_err());

        for bad in [&[][..], &[0x02], &[0x02, 0x00, 0x00, 0x00]] {
            std::fs::write(&boot_current, bad).unwrap();
            assert!(
                boot_current_starts_fallback(path_boot_xxxx, boot_current_path).is_err(),
                "len {}",
                bad.len()
            );
        }
    }

    #[test]
    fn shim_fallback_boot_measures_only_the_firmware_boot_options() {
        let dir = tempfile::tempdir().unwrap();
        let removable = file_path_option(&[r"\EFI\BOOT\BOOTX64.EFI"]);
        for (num, option) in [
            (0, hex::decode(UI_APP_OPTION).unwrap()),
            (1, hex::decode(MISC_DEVICE_OPTION).unwrap()),
            (3, hex::decode(UBUNTU_OPTION).unwrap()),
            (4, removable.clone()),
        ] {
            std::fs::write(dir.path().join(format!("Boot{num:04X}.bin")), option).unwrap();
        }
        let path = dir.path().to_str().unwrap();
        let machine = Machine {
            path_boot_xxxx: Some(path),
            boot_mode: BootMode::Indirect,
            ..dummy_machine(None)
        };
        // Boot0002 has no capture and stays in the boot order.
        let entries = [3, 0, 1, 4, 2];

        let (order, options) = measured_boot_options(&machine, &entries, true).unwrap();
        assert_eq!(order, [0, 0, 1, 0, 4, 0, 2, 0]);
        assert_eq!(
            options,
            [
                hex::decode(UI_APP_OPTION).unwrap(),
                hex::decode(MISC_DEVICE_OPTION).unwrap(),
                removable,
            ]
        );

        let (order, options) = measured_boot_options(&machine, &entries, false).unwrap();
        assert_eq!(order, [3, 0, 0, 0, 1, 0, 4, 0, 2, 0]);
        assert_eq!(options.len(), 4);
    }

    #[test]
    fn load_boot_variable_propagates_non_not_found_io_errors() {
        let dir = tempfile::tempdir().unwrap();
        // A directory at Boot0000.bin triggers a non-NotFound I/O error on read.
        std::fs::create_dir(dir.path().join("Boot0000.bin")).unwrap();
        let path = dir.path().to_str().unwrap();
        let machine = Machine {
            path_boot_xxxx: Some(path),
            boot_mode: BootMode::Indirect,
            ..dummy_machine(None)
        };
        assert!(load_boot_variable_if_exists(0, &machine).is_err());

        // An empty path_boot_xxxx is rejected without probing the filesystem root.
        let empty = Machine {
            path_boot_xxxx: Some(""),
            boot_mode: BootMode::Indirect,
            ..dummy_machine(None)
        };
        assert!(load_boot_variable_if_exists(0, &empty).is_err());
    }

    fn dummy_machine(ovmf_version: Option<&str>) -> Machine<'static> {
        Machine::builder()
            .cpu_count(4)
            .memory_size(0x80000000)
            .firmware("")
            .kernel_cmdline("")
            .acpi_tables("")
            .rsdp("")
            .table_loader("")
            .boot_order("")
            .path_boot_xxxx("")
            .boot_mode(BootMode::Direct)
            .metadata_path(std::path::Path::new(""))
            .create_acpi_table(false)
            .maybe_ovmf_version(ovmf_version.and_then(crate::parse_ovmf_version))
            .build()
    }

    #[test]
    fn separator_moves_to_rtmr1_from_ovmf_2024_11() {
        // Check real package versions and an upstream tag so the placement rule is exercised with parsed inputs.
        for version in [
            "2024.02-3+tdx1.0",
            "2024.02-2ubuntu0.10",
            "edk2-stable202408",
        ] {
            let parsed = crate::parse_ovmf_version(version)
                .unwrap_or_else(|| panic!("{version} should parse as an OVMF version"));
            assert!(
                ovmf_measures_separator_in_rtmr0(Some(parsed)).unwrap(),
                "{version} should measure the separator into RTMR0"
            );
        }

        // Include the first release with the fix to catch an off-by-one error at the cutoff.
        for version in [
            "edk2-stable202411",
            "2025.02-3ubuntu2.2",
            "2025.11-3ubuntu7.2",
        ] {
            let parsed = crate::parse_ovmf_version(version)
                .unwrap_or_else(|| panic!("{version} should parse as an OVMF version"));
            assert!(
                !ovmf_measures_separator_in_rtmr0(Some(parsed)).unwrap(),
                "{version} should measure the separator into RTMR1"
            );
        }

        // An unknown version is rejected because either layout could mispredict RTMR0 and RTMR1.
        assert!(ovmf_measures_separator_in_rtmr0(None).is_err());
    }

    #[test]
    fn indirect_boot_places_pre_2024_11_separator_before_sbat_level() {
        let dir = tempfile::tempdir().unwrap();
        let acpi = dir.path().join("acpi_tables.bin");
        let rsdp = dir.path().join("rsdp.bin");
        let loader = dir.path().join("table_loader.bin");
        let boot_order = dir.path().join("BootOrder.bin");
        std::fs::write(&acpi, b"acpi").unwrap();
        std::fs::write(&rsdp, b"rsdp").unwrap();
        std::fs::write(&loader, b"loader").unwrap();
        std::fs::write(&boot_order, []).unwrap();

        let (fw, sections) = synthetic_tdvf_image(false);
        let tdvf = synthetic_tdvf(fw, sections);

        let acpi_s = acpi.to_str().unwrap();
        let rsdp_s = rsdp.to_str().unwrap();
        let loader_s = loader.to_str().unwrap();
        let boot_order_s = boot_order.to_str().unwrap();
        let boot_dir_s = dir.path().to_str().unwrap();

        let build_indirect = |ver: &str| {
            Machine::builder()
                .cpu_count(4)
                .memory_size(0x80000000)
                .firmware("")
                .kernel_cmdline("")
                .acpi_tables(acpi_s)
                .rsdp(rsdp_s)
                .table_loader(loader_s)
                .boot_order(boot_order_s)
                .path_boot_xxxx(boot_dir_s)
                .boot_mode(BootMode::Indirect)
                .metadata_path(dir.path())
                .create_acpi_table(false)
                .maybe_ovmf_version(crate::parse_ovmf_version(ver))
                .build()
        };

        let old_log = tdvf
            .build_rtmr0_log(&build_indirect("2024.02-3+tdx1.0"), false)
            .unwrap();
        let new_log = tdvf
            .build_rtmr0_log(&build_indirect("edk2-stable202411"), false)
            .unwrap();
        let fallback_log = tdvf
            .build_rtmr0_log(&build_indirect("edk2-stable202411"), true)
            .unwrap();

        let separator = measure_sha384(&[0x00, 0x00, 0x00, 0x00]);
        let sbat = measure_tdx_efi_variable(
            "605DAB50-E046-4300-ABB6-3DD810DD8B23",
            "SbatLevel",
            Some(b"sbat,1,2021030218\n"),
        )
        .unwrap();

        // Inspect the end of each log to verify that SbatLevel stays last and only the older layout puts the boot-services separator immediately before it.
        assert_eq!(old_log.len(), new_log.len() + 1);
        assert_eq!(old_log[old_log.len() - 2], separator);
        assert_eq!(old_log[old_log.len() - 1], sbat);
        assert_eq!(new_log[new_log.len() - 1], sbat);
        assert_ne!(new_log[new_log.len() - 2], separator);

        // Shim fallback runs a second shim instance, so SbatLevel is measured twice.
        assert_eq!(fallback_log.len(), new_log.len() + 1);
        assert_eq!(fallback_log[fallback_log.len() - 2], sbat);
        assert_eq!(fallback_log[fallback_log.len() - 1], sbat);
    }

    #[test]
    fn direct_boot_appends_pre_2024_11_separator_to_rtmr0() {
        let dir = tempfile::tempdir().unwrap();
        let acpi = dir.path().join("acpi_tables.bin");
        let rsdp = dir.path().join("rsdp.bin");
        let loader = dir.path().join("table_loader.bin");
        std::fs::write(&acpi, b"acpi").unwrap();
        std::fs::write(&rsdp, b"rsdp").unwrap();
        std::fs::write(&loader, b"loader").unwrap();

        let (fw, sections) = synthetic_tdvf_image(false);
        let tdvf = synthetic_tdvf(fw, sections);

        let acpi_s = acpi.to_str().unwrap();
        let rsdp_s = rsdp.to_str().unwrap();
        let loader_s = loader.to_str().unwrap();

        let build_direct = |ver: &str| {
            Machine::builder()
                .cpu_count(4)
                .memory_size(0x80000000)
                .firmware("")
                .kernel_cmdline("")
                .acpi_tables(acpi_s)
                .rsdp(rsdp_s)
                .table_loader(loader_s)
                .boot_order("")
                .path_boot_xxxx("")
                .boot_mode(BootMode::Direct)
                .metadata_path(dir.path())
                .create_acpi_table(false)
                .maybe_ovmf_version(crate::parse_ovmf_version(ver))
                .build()
        };

        let old_log = tdvf
            .build_rtmr0_log(&build_direct("2024.02-3+tdx1.0"), false)
            .unwrap();
        let new_log = tdvf
            .build_rtmr0_log(&build_direct("edk2-stable202411"), false)
            .unwrap();
        let separator = measure_sha384(&[0x00, 0x00, 0x00, 0x00]);

        // Compare the entire shared prefix because matching the last digest alone would miss changes to earlier events.
        assert_eq!(old_log.len(), new_log.len() + 1);
        assert_eq!(old_log[..new_log.len()], new_log[..]);
        assert_eq!(old_log.last().unwrap(), &separator);
        assert_ne!(new_log.last().unwrap(), &separator);

        // Anchor the pre-2024.11 event sequence and fixed digests against the live OVMF 2024.02-3+tdx1.0
        // TD tdeventlog captured in virtee/tdx-measure#52 (16 vCPU, 2 GiB direct boot).
        assert_eq!(old_log.len(), 14);
        let mut replayed = old_log;
        replayed[0] = hex::decode(
            "0b8772e5b0b41b83e6044a68397e02f49fb47066b4fbe4917ea2c45c64f323fdacbb37948f821ebaf8bc9c938ba8a749",
        )
        .unwrap(); // TD HOB
        replayed[1] = hex::decode(
            "344bc51c980ba621aaa00da3ed7436f7d6e549197dfe699515dfa2c6583d95e6412af21c097d473155875ffd561d6790",
        )
        .unwrap(); // CFV
        replayed[8] = hex::decode(
            "0d4918ff1fcb99109c4cb8b309631367b59469413113e6d660659393457c3af4f888a4b0e463834606bdb819abc46a8a",
        )
        .unwrap(); // table-loader
        replayed[9] = hex::decode(
            "a1e33da609f196fa72ca8471279c9217c4f862c70be7595dc11a600180d1c2c955a9ac451b815412a18deac82dbc20f2",
        )
        .unwrap(); // RSDP
        replayed[10] = hex::decode(
            "32de6177d2bdd3c5f8107a9445e7c2e383ed779f24aa8ea3c574dd1bee19cf243c26867e9bc9b1195a4a0cb5d75bc5d9",
        )
        .unwrap(); // ACPI tables
        assert_eq!(
            hex::encode(measure_log(&replayed)),
            "e964af9f1f839315e19b8011f0299c2f9eedd1a7286c1f115d50520efa87e0dd60f483bb50db3e47e27301737ea319f7",
            "pre-2024.11 direct RTMR0 event sequence must reproduce the live TD capture"
        );
    }

    #[test]
    fn load_boot_variable_skips_missing_and_propagates_read_errors() {
        let dir = tempfile::tempdir().unwrap();
        let boot_dir = dir.path().to_str().unwrap();

        // Create a readable capture for Boot0000 and leave Boot0001 absent.
        std::fs::write(dir.path().join("Boot0000.bin"), b"payload").unwrap();

        // A directory at Boot0002's path triggers a read error regardless of file permissions.
        std::fs::create_dir(dir.path().join("Boot0002.bin")).unwrap();

        let machine = Machine {
            path_boot_xxxx: Some(boot_dir),
            ..dummy_machine(None)
        };

        // Reading Boot0000 returns the captured bytes unchanged.
        assert_eq!(
            load_boot_variable_if_exists(0, &machine)
                .unwrap()
                .as_deref(),
            Some(&b"payload"[..])
        );

        // Reading the missing Boot0001 capture returns None.
        assert_eq!(load_boot_variable_if_exists(1, &machine).unwrap(), None);

        // Reading Boot0002 propagates the directory read error to the caller.
        let error = load_boot_variable_if_exists(2, &machine).unwrap_err();
        assert!(error.to_string().contains("Boot0002.bin"), "{error}");
    }

    #[test]
    fn uki_boot_excludes_sbat_level_and_fw_cfg_bootorder_from_rtmr0() {
        let dir = tempfile::tempdir().unwrap();
        let acpi = dir.path().join("acpi_tables.bin");
        let rsdp = dir.path().join("rsdp.bin");
        let loader = dir.path().join("table_loader.bin");
        let boot_order = dir.path().join("BootOrder.bin");
        let smbios = dir.path().join("smbios.bin");
        std::fs::write(&acpi, b"acpi").unwrap();
        std::fs::write(&rsdp, b"rsdp").unwrap();
        std::fs::write(&loader, b"loader").unwrap();
        std::fs::write(&boot_order, [0u8, 0]).unwrap();
        std::fs::write(
            dir.path().join("Boot0000.bin"),
            hex::decode(UI_APP_OPTION).unwrap(),
        )
        .unwrap();
        // Minimal valid SMBIOS 3.0 entry point + End-of-Table structure (type 127).
        let mut smbios_bytes = vec![0u8; 32];
        smbios_bytes[0..5].copy_from_slice(b"_SM3_");
        smbios_bytes[6] = 24;
        smbios_bytes[12..16].copy_from_slice(&4u32.to_le_bytes());
        smbios_bytes[24..28].copy_from_slice(&[127, 4, 0, 0]);
        std::fs::write(&smbios, &smbios_bytes).unwrap();

        let (fw, sections) = synthetic_tdvf_image(false);
        let tdvf = synthetic_tdvf(fw, sections);

        let acpi_s = acpi.to_str().unwrap();
        let rsdp_s = rsdp.to_str().unwrap();
        let loader_s = loader.to_str().unwrap();
        let boot_dir_s = dir.path().to_str().unwrap();
        let smbios_s = smbios.to_str().unwrap();
        let boot_order_s = boot_order.to_str().unwrap();

        let build = |boot_mode: BootMode, has_boot_order: bool| {
            Machine::builder()
                .cpu_count(4)
                .memory_size(0x80000000)
                .firmware("")
                .kernel_cmdline("")
                .acpi_tables(acpi_s)
                .rsdp(rsdp_s)
                .table_loader(loader_s)
                .boot_order(if has_boot_order { boot_order_s } else { "" })
                .path_boot_xxxx(boot_dir_s)
                .smbios(smbios_s)
                .boot_mode(boot_mode)
                .metadata_path(dir.path())
                .create_acpi_table(false)
                .maybe_ovmf_version(crate::parse_ovmf_version("edk2-stable202505"))
                .build()
        };

        let uki_machine = build(BootMode::Uki, true);
        let indirect_machine = build(BootMode::Indirect, true);
        let uki_log = tdvf.build_rtmr0_log(&uki_machine, false).unwrap();
        let indirect_log = tdvf.build_rtmr0_log(&indirect_machine, false).unwrap();

        let sbat = measure_tdx_efi_variable(
            "605DAB50-E046-4300-ABB6-3DD810DD8B23",
            "SbatLevel",
            Some(b"sbat,1,2021030218\n"),
        )
        .unwrap();
        let fw_cfg_bootorder = measure_sha384(FW_CFG_BOOTORDER);
        let ui_app_hash = measure_sha384(&hex::decode(UI_APP_OPTION).unwrap());

        // UKI RTMR0 matches indirect RTMR0 without the trailing SbatLevel, excludes FW_CFG_BOOTORDER,
        // and measures BootOrder + Boot0000 from disk.
        assert_eq!(indirect_log.len(), uki_log.len() + 1);
        assert_eq!(indirect_log[..uki_log.len()], uki_log[..]);
        assert_eq!(indirect_log.last().unwrap(), &sbat);
        assert!(!uki_log.contains(&sbat));
        assert!(!uki_log.contains(&fw_cfg_bootorder));
        assert_eq!(uki_log.last().unwrap(), &ui_app_hash);

        // Missing BootOrder on UKI boot reports a UKI-specific diagnostic.
        let missing_order = build(BootMode::Uki, false);
        let err = parse_boot_order(&missing_order).unwrap_err().to_string();
        assert!(err.contains("UKI boot"), "unexpected error: {err}");
    }

    #[test]
    fn parse_boot_order_ovmf_2025_02_returns_single_entry() {
        for ver in ["2025.02-3ubuntu2.2", "2025.02-3ubuntu2"] {
            let m = dummy_machine(Some(ver));
            let (data, entries) = parse_boot_order(&m).unwrap();
            assert_eq!(
                data,
                vec![0x00, 0x00],
                "OVMF {ver} should have single-entry BootOrder"
            );
            assert!(entries.is_empty());
            assert!(ovmf_exposes_single_boot_entry(crate::parse_ovmf_version(
                ver
            )));
        }
    }

    #[test]
    fn parse_boot_order_ovmf_2025_05_and_later_returns_two_entries() {
        for version in ["edk2-stable202505", "2025.11-3ubuntu7"] {
            let m = dummy_machine(Some(version));
            let (data, entries) = parse_boot_order(&m).unwrap();
            assert_eq!(
                data,
                vec![0x00, 0x00, 0x01, 0x00],
                "OVMF {version} should have two-entry BootOrder"
            );
            assert!(entries.is_empty());
            assert!(!ovmf_exposes_single_boot_entry(crate::parse_ovmf_version(
                version
            )));
        }
        assert!(ovmf_exposes_single_boot_entry(None));
    }

    #[test]
    fn parse_boot_order_none_ovmf_version_errors_for_direct_boot() {
        let m = dummy_machine(None);
        let err = parse_boot_order(&m).unwrap_err();
        assert!(
            err.to_string().contains("OVMF version is required"),
            "expected OVMF-version-required error, got: {err}",
        );
    }

    #[test]
    fn indirect_boot_variable_loads_if_exists() {
        let directory = tempfile::tempdir().unwrap();
        let mut machine = dummy_machine(None);
        machine.boot_mode = BootMode::Indirect;
        machine.path_boot_xxxx = Some(directory.path().to_str().unwrap());

        assert_eq!(load_boot_variable_if_exists(0, &machine).unwrap(), None);

        std::fs::write(directory.path().join("Boot0000.bin"), []).unwrap();
        assert_eq!(
            load_boot_variable_if_exists(0, &machine).unwrap(),
            Some(Vec::<u8>::new())
        );
    }

    #[test]
    fn indirect_boot_variable_rejects_empty_directory() {
        let mut machine = dummy_machine(None);
        machine.boot_mode = BootMode::Indirect;
        machine.path_boot_xxxx = Some("");

        let error = load_boot_variable_if_exists(1, &machine).unwrap_err();
        assert_eq!(
            error.to_string(),
            "A nonempty Boot variable directory is required to load Boot0001.bin"
        );
    }

    #[test]
    fn parse_boot_order_rejects_empty_path_for_indirect_boot() {
        let mut machine = dummy_machine(None);
        machine.boot_mode = BootMode::Indirect;
        machine.boot_order = Some("");

        let error = parse_boot_order(&machine).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Boot order file is required for indirect boot"
        );
    }

    #[test]
    fn direct_boot_boot_variables_match_ovmf_version() {
        let boot0000_old = hex::decode(
            "090100002c0055006900410070007000000004071400c9bdb87cebf8344faaea3ee4af6516a10406140021aa2c4614760345836e8ab6f46623317fff0400"
        ).unwrap();

        let boot0000_new = hex::decode(
            "090100002c0042006f006f0074004d0061006e0061006700650072004d0065006e007500410070007000000004071400c9bdb87cebf8344faaea3ee4af6516a104061400dc5bc2eef267954db1d5f81b2039d11d7fff0400"
        ).unwrap();
        let boot0001_new = hex::decode(
            "010100002c0045004600490020004600690072006d007700610072006500200053006500740075007000000004071400c9bdb87cebf8344faaea3ee4af6516a10406140021aa2c4614760345836e8ab6f46623317fff0400"
        ).unwrap();

        let expected = vec![
            (Some("2025.02-3ubuntu2.2"), vec![boot0000_old.clone()]),
            (
                Some("2025.11-3ubuntu7"),
                vec![boot0000_new.clone(), boot0001_new.clone()],
            ),
            (None, vec![boot0000_old]),
        ];

        for (version, expected_payloads) in expected {
            let actual =
                direct_boot_boot_variable_payloads(version.and_then(crate::parse_ovmf_version))
                    .unwrap();
            assert_eq!(
                actual, expected_payloads,
                "OVMF version mismatch for {version:?}"
            );
        }
    }

    // The threshold is (2025, 5); 2025.02 must not trigger fw_cfg measurement.
    #[test]
    fn fw_cfg_version_boundary_is_exactly_2025_05() {
        assert!(!ovmf_exposes_fw_cfg_measurement(crate::parse_ovmf_version(
            "edk2-stable202502"
        )));
        assert!(ovmf_exposes_fw_cfg_measurement(crate::parse_ovmf_version(
            "edk2-stable202505"
        )));
        assert!(ovmf_exposes_fw_cfg_measurement(crate::parse_ovmf_version(
            "2025.11-3ubuntu7"
        )));
        assert!(!ovmf_exposes_fw_cfg_measurement(crate::parse_ovmf_version(
            ""
        )));
    }

    // The threshold is (2025, 05); 2025.02 must not trigger SMBIOS measurement.
    #[test]
    fn smbios_version_boundary_is_exactly_2025_05() {
        assert!(!ovmf_exposes_smbios_measurement(crate::parse_ovmf_version(
            "edk2-stable202502"
        )));
        assert!(ovmf_exposes_smbios_measurement(crate::parse_ovmf_version(
            "edk2-stable202505"
        )));
        assert!(ovmf_exposes_smbios_measurement(crate::parse_ovmf_version(
            "2025.11-3ubuntu7"
        )));
        assert!(!ovmf_exposes_smbios_measurement(None));
    }

    #[test]
    fn measure_smbios_returns_none_when_ovmf_predates_measurement() {
        let m = dummy_machine(Some("edk2-stable202502"));
        assert!(measure_smbios(&m).unwrap().is_none());
    }

    #[test]
    fn measure_smbios_errors_when_required_but_missing() {
        let m = dummy_machine(Some("edk2-stable202505"));
        let err = measure_smbios(&m).unwrap_err();
        assert!(
            err.to_string()
                .contains("path to smbios binary was not provided in metadata.json"),
            "unexpected error: {err}"
        );
    }

    // A configured but unreadable smbios path must propagate as an Error.
    #[test]
    fn measure_smbios_propagates_read_error_for_missing_file() {
        let m = Machine::builder()
            .cpu_count(4)
            .memory_size(0x80000000)
            .firmware("")
            .kernel_cmdline("")
            .acpi_tables("")
            .rsdp("")
            .table_loader("")
            .boot_order("")
            .path_boot_xxxx("")
            .maybe_smbios(Some("/nonexistent/path/smbios.bin"))
            .boot_mode(BootMode::Direct)
            .metadata_path(std::path::Path::new(""))
            .create_acpi_table(false)
            .maybe_ovmf_version(crate::parse_ovmf_version("edk2-stable202505"))
            .build();

        let err = measure_smbios(&m).unwrap_err();
        assert!(
            err.to_string()
                .contains("Failed to load file /nonexistent/path/smbios.bin"),
            "unexpected error: {err}"
        );
    }
}
