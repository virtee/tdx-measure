/*
 * Copyright (c) 2025 Phala Network
 * Copyright (c) 2025 Tinfoil Inc
 * SPDX-License-Identifier: Apache-2.0
 */
use crate::util::utf16_encode;
use crate::{
    measure_log, measure_sha384,
    tdvf::{classify_load_option, LoadOptionTarget},
    util::{authenticode_sha384_hash, debug_print_log, read_file_data},
};
use anyhow::{bail, ensure, Context, Result};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Root directory on the ESP scanned by `fbx64.efi` for per-vendor `BOOTX64.CSV`/`BOOT.CSV` files.
const EFI_DIR_PATH: &str = "/boot/efi/EFI";
/// The removable-media loader that OVMF starts when no boot option names a file: shim, which runs `fbx64.efi` next
/// to it to create the boot options from `BOOTX64.CSV` and start the first of them.
const FALLBACK_SHIM_PATH: &str = "/boot/efi/EFI/BOOT/BOOTX64.EFI";
const FALLBACK_PATH: &str = "/boot/efi/EFI/BOOT/fbx64.efi";
/// The boot entries that `fbx64.efi` creates for the installed shim; it starts the first one.
const FALLBACK_CSV_PATH: &str = "/boot/efi/EFI/ubuntu/BOOTX64.CSV";
/// The installed shim, relative to the directory of `FALLBACK_CSV_PATH`.
const INSTALLED_SHIM: &str = "shimx64.efi";
/// Where the ESP is mounted in the guest filesystem.
pub(crate) const ESP_PATH: &str = "/boot/efi";
/// Where OVMF without Secure Boot support saves the UEFI variables, including the boot options, on the ESP.
const NV_VARS_PATH: &str = "/boot/efi/NvVars";
/// Identifies the guest OS, see os-release(5).
const OS_RELEASE_PATH: &str = "/etc/os-release";
/// The `ID` and `VERSION_ID` of the only guest OS whose indirect boot tdx-measure models.
/// Later Ubuntu releases measure boot events that tdx-measure does not model yet.
const SUPPORTED_GUEST_OS: (&str, &str) = ("ubuntu", "24.04");

const DEFAULT_BLOCK_SIZE: u64 = 512;
/// `sizeof (EFI_PARTITION_TABLE_HEADER)`, the part of the GPT header that is measured.
const GPT_HEADER_SIZE: usize = 92;
/// `sizeof (EFI_PARTITION_ENTRY)`
const GPT_ENTRY_MIN_SIZE: usize = 128;
/// Bounds the partition entries read from the disk; 16 MiB fits up to 128 Ki entries of 128 bytes.
const GPT_ENTRIES_MAX_SIZE: usize = 16 << 20;

/// Extracts Linux major and minor device numbers from a `st_rdev` value (matching glibc `sys/sysmacros.h`).
#[cfg(target_os = "linux")]
fn linux_dev_major_minor(rdev: u64) -> (u32, u32) {
    let major = (((rdev >> 8) & 0xfff) | ((rdev >> 32) & 0xffff_f000)) as u32;
    let minor = ((rdev & 0xff) | ((rdev >> 12) & 0xffff_ff00)) as u32;
    (major, minor)
}

/// Where the boot chain (GPT, shim, grub and initrd) of an indirect-boot TD is read from.
#[derive(Debug, Clone, Copy)]
pub enum BootDisk<'a> {
    /// A qcow2 disk image, read with guestfish.
    Qcow2(&'a str),
    /// The disk of the running TD, to measure from inside it: `device` is its raw boot disk (e.g. `/dev/vda`), and `root` is where its root filesystem with the ESP at `boot/efi` is mounted (e.g. `/`).
    Local { device: &'a str, root: &'a str },
}

impl BootDisk<'_> {
    /// Resolves a guest-absolute `path` under `root`, rejecting `..` traversal and symlink escapes outside `root` (including paths derived from the `BOOT_IMAGE` cmdline suffix).
    fn local_path(root: &str, path: &str) -> Result<PathBuf> {
        let mut joined = PathBuf::from(root);
        for component in Path::new(path).components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(part) => joined.push(part),
                Component::ParentDir | Component::Prefix(_) => {
                    bail!("Guest path {path:?} must not escape rootfs {root:?}");
                }
            }
        }
        let canonical_root = fs_err::canonicalize(root)?;
        let mut ancestor = joined.as_path();
        while !ancestor.exists() && fs::symlink_metadata(ancestor).is_err() {
            ancestor = ancestor.parent().with_context(|| {
                format!("Guest path {path:?} has no existing ancestor under {root:?}")
            })?;
        }
        let canonical_ancestor = fs_err::canonicalize(ancestor)?;
        ensure!(
            canonical_ancestor.starts_with(&canonical_root),
            "Guest path {path:?} escapes rootfs {root:?}"
        );
        Ok(joined)
    }

    /// Reads a file, given its absolute path in the guest filesystem.
    pub(crate) fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        match *self {
            BootDisk::Qcow2(qcow2_path) => guestfish_download(qcow2_path, path),
            BootDisk::Local { root, .. } => Ok(fs_err::read(Self::local_path(root, path)?)?),
        }
    }

    /// Returns whether a regular file exists, given its absolute path in the guest filesystem.
    fn is_file(&self, path: &str) -> Result<bool> {
        match *self {
            BootDisk::Qcow2(qcow2_path) => guestfish_test(qcow2_path, "is-file", path),
            BootDisk::Local { root, .. } => Ok(Self::local_path(root, path)?.is_file()),
        }
    }

    /// Lists `<vendor>/<file>` entries under `/boot/efi/EFI` so fallback validation can detect competing CSVs.
    fn list_efi_files(&self) -> Result<Vec<String>> {
        match *self {
            BootDisk::Qcow2(qcow2_path) => guestfish_list_efi_files(qcow2_path),
            BootDisk::Local { root, .. } => {
                let efi_dir = Self::local_path(root, EFI_DIR_PATH)?;
                let mut entries = Vec::new();
                for dir_entry in fs_err::read_dir(&efi_dir)? {
                    let dir_entry = dir_entry?;
                    let dir_name = dir_entry.file_name().to_string_lossy().into_owned();
                    let sub_guest = format!("{EFI_DIR_PATH}/{dir_name}");
                    let sub_path = Self::local_path(root, &sub_guest)?;
                    if !sub_path.is_dir() {
                        continue;
                    }
                    for child in fs_err::read_dir(&sub_path)? {
                        let child = child?;
                        let child_name = child.file_name().to_string_lossy().into_owned();
                        entries.push(format!("{dir_name}/{child_name}"));
                    }
                }
                Ok(entries)
            }
        }
    }

    /// Returns whether a directory exists, given its absolute path in the guest filesystem.
    pub(crate) fn is_dir(&self, path: &str) -> Result<bool> {
        match *self {
            BootDisk::Qcow2(qcow2_path) => guestfish_test(qcow2_path, "is-dir", path),
            BootDisk::Local { root, .. } => Ok(Self::local_path(root, path)?.is_dir()),
        }
    }

    /// Reads `len` bytes at byte `offset` of the raw disk.
    fn read_device(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        match *self {
            BootDisk::Qcow2(qcow2_path) => guestfish_pread_device(qcow2_path, offset, len),
            BootDisk::Local { device, .. } => {
                let mut file = fs_err::File::open(device)?;
                file.seek(SeekFrom::Start(offset))?;
                let mut data = vec![0; len];
                file.read_exact(&mut data).with_context(|| {
                    format!("Failed to read {len} bytes at {offset} from {device}")
                })?;
                Ok(data)
            }
        }
    }

    /// Returns the logical block size of the raw disk, which places the GPT.
    /// A qcow2 image or regular file uses 512-byte blocks; a local Linux block device reports its own via `/sys/dev/block/<major>:<minor>/queue/logical_block_size`.
    fn block_size(&self) -> Result<u64> {
        let BootDisk::Local { device, .. } = *self else {
            return Ok(DEFAULT_BLOCK_SIZE);
        };
        #[cfg(target_os = "linux")]
        {
            let meta = fs_err::metadata(device)?;
            if !meta.file_type().is_block_device() {
                return Ok(DEFAULT_BLOCK_SIZE);
            }
            let (major, minor) = linux_dev_major_minor(meta.rdev());
            let sysfs = format!("/sys/dev/block/{major}:{minor}/queue/logical_block_size");
            if !Path::new(&sysfs).is_file() {
                return Ok(DEFAULT_BLOCK_SIZE);
            }
            let block_size = fs_err::read_to_string(&sysfs)?
                .trim()
                .parse()
                .with_context(|| format!("Invalid logical block size in {sysfs}"))?;
            ensure!(
                block_size >= 512 && u64::is_power_of_two(block_size),
                "Invalid logical block size {block_size} in {sysfs}"
            );
            Ok(block_size)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = device;
            Ok(DEFAULT_BLOCK_SIZE)
        }
    }

    /// Returns whether the ESP holds a saved non-fallback boot option in OVMF's `NvVars` store.
    pub fn has_saved_boot_option(&self) -> Result<bool> {
        if !self.is_file(NV_VARS_PATH)? {
            return Ok(false);
        }
        let data = self
            .read_file(NV_VARS_PATH)
            .with_context(|| format!("Failed to read {NV_VARS_PATH}"))?;
        nv_vars_has_saved_boot_option(&data)
            .with_context(|| format!("Failed to parse {NV_VARS_PATH}"))
    }

    /// Fails unless the disk holds Ubuntu 24.04, the only guest OS whose indirect boot tdx-measure models.
    pub fn ensure_supported_guest_os(&self) -> Result<()> {
        let location = match *self {
            BootDisk::Qcow2(qcow2_path) => qcow2_path,
            BootDisk::Local { root, .. } => root,
        };
        let os_release = self
            .read_file(OS_RELEASE_PATH)
            .with_context(|| format!("Failed to identify the guest OS in {location}"))?;
        ensure_supported_os_release(&String::from_utf8_lossy(&os_release))
            .with_context(|| format!("Unsupported guest OS in {location}"))
    }
}

/// Reads `len` bytes at byte `offset` of the raw disk in the disk image using `program`.
fn guestfish_pread_device_with(
    program: &str,
    qcow2_path: &str,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>> {
    let output = Command::new(program)
        .args([
            "--ro",
            "-a",
            qcow2_path,
            "run",
            ":",
            "pread-device",
            "/dev/sda",
            &len.to_string(),
            &offset.to_string(),
        ])
        .output()
        .with_context(|| format!("Failed to read {len} bytes at {offset} from {qcow2_path}"))?;
    if !output.status.success() {
        bail!(
            "Failed to read {len} bytes at {offset} from {qcow2_path}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    ensure!(
        output.stdout.len() == len,
        "Failed to read {len} bytes at {offset} from {qcow2_path}: got {} bytes",
        output.stdout.len()
    );
    Ok(output.stdout)
}

/// Reads `len` bytes at byte `offset` of the raw disk in the disk image.
fn guestfish_pread_device(qcow2_path: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
    guestfish_pread_device_with("guestfish", qcow2_path, offset, len)
}

/// Runs a boolean guestfish predicate (`is-file`, `is-dir`) against a path in the disk image.
fn guestfish_test(qcow2_path: &str, test: &str, path: &str) -> Result<bool> {
    let output = Command::new("guestfish")
        .args(["--ro", "-a", qcow2_path, "-i", test, path])
        .output()
        .with_context(|| format!("Failed to check for {path}"))?;
    if !output.status.success() {
        bail!(
            "Failed to check for {path}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    match String::from_utf8_lossy(&output.stdout).trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => bail!("Unexpected guestfish {test} output for {path}: {other}"),
    }
}

/// `EFI_GLOBAL_VARIABLE` GUID (`8BE4DF61-93CA-11D2-AA0D-00E098032B8C`) in EFI mixed-endian byte order.
const EFI_GLOBAL_VARIABLE_GUID: [u8; 16] = [
    0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C,
];
/// `EFI_LOAD_OPTION.Attributes` flags (UEFI spec section 3.1.3).
const LOAD_OPTION_ACTIVE: u32 = 0x0000_0001;
const LOAD_OPTION_CATEGORY: u32 = 0x0000_1F00;
const LOAD_OPTION_CATEGORY_BOOT: u32 = 0x0000_0000;

/// Parses an EDK2 `SerializeVariablesLib` (`NvVars`) store and returns whether `BootOrder` starts an active
/// boot-category `Boot####` entry that does not boot through shim's removable-media fallback.
///
/// An empty store contains no variables and returns `Ok(false)`.
pub(crate) fn nv_vars_has_saved_boot_option(data: &[u8]) -> Result<bool> {
    let mut pos = 0;
    let mut boot_order: Option<Vec<u16>> = None;
    let mut boot_options: HashMap<u16, &[u8]> = HashMap::new();

    while pos < data.len() {
        let take = |pos: &mut usize, len: usize, field: &str| -> Result<&[u8]> {
            let end = pos
                .checked_add(len)
                .filter(|&end| end <= data.len())
                .with_context(|| format!("Truncated NvVars while reading {field}"))?;
            let slice = &data[*pos..end];
            *pos = end;
            Ok(slice)
        };
        let take_u32 = |pos: &mut usize, field: &str| -> Result<u32> {
            let bytes = take(pos, 4, field)?;
            Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
        };

        let name_size = take_u32(&mut pos, "VariableNameSize")? as usize;
        ensure!(
            name_size >= 2 && name_size.is_multiple_of(2),
            "Invalid NvVars VariableNameSize {name_size}"
        );
        let name_bytes = take(&mut pos, name_size, "VariableName")?;
        let name_u16: Vec<u16> = name_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        let Some((&0, name_body)) = name_u16.split_last() else {
            bail!("NvVars VariableName is not NUL-terminated");
        };
        let name =
            String::from_utf16(name_body).context("Invalid UTF-16 in NvVars VariableName")?;

        let guid = take(&mut pos, 16, "VendorGuid")?;
        let _attributes = take_u32(&mut pos, "Attributes")?;
        let data_size = take_u32(&mut pos, "DataSize")? as usize;
        let value = take(&mut pos, data_size, "Data")?;

        if guid != EFI_GLOBAL_VARIABLE_GUID {
            continue;
        }
        if name == "BootOrder" {
            ensure!(
                value.len().is_multiple_of(2),
                "BootOrder in NvVars has odd byte length {}",
                value.len()
            );
            boot_order = Some(
                value
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .copied()
                    .map(u16::from_le_bytes)
                    .collect(),
            );
        } else if let Some(hex_num) = name.strip_prefix("Boot") {
            if hex_num.len() == 4
                && hex_num
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
            {
                let num = u16::from_str_radix(hex_num, 16).unwrap();
                boot_options.insert(num, value);
            }
        }
    }

    let Some(order) = boot_order else {
        return Ok(false);
    };
    let mut first_active: Option<(u16, LoadOptionTarget)> = None;
    let mut saved_non_fallback: Option<u16> = None;
    for num in order {
        let Some(&option) = boot_options.get(&num) else {
            continue;
        };
        ensure!(
            option.len() >= 4,
            "Boot{num:04X} in NvVars is shorter than EFI_LOAD_OPTION.Attributes"
        );
        let attrs = u32::from_le_bytes(option[0..4].try_into().unwrap());
        let target = classify_load_option(option)
            .with_context(|| format!("Failed to parse Boot{num:04X} in NvVars"))?;
        if saved_non_fallback.is_none() && !matches!(target, LoadOptionTarget::Fallback) {
            saved_non_fallback = Some(num);
        }
        if first_active.is_none()
            && attrs & LOAD_OPTION_ACTIVE != 0
            && (attrs & LOAD_OPTION_CATEGORY) == LOAD_OPTION_CATEGORY_BOOT
        {
            first_active = Some((num, target));
        }
    }
    match first_active {
        Some((_, LoadOptionTarget::InstalledShim)) => Ok(true),
        Some((num, LoadOptionTarget::Unsupported(path))) => bail!(
            "Boot{num:04X} in NvVars starts {path:?}, not the installed Ubuntu shim or the removable-media loader; \
             tdx-measure does not model that boot chain"
        ),
        Some((_, LoadOptionTarget::Fallback)) | None => {
            if let Some(other) = saved_non_fallback {
                bail!(
                    "Unsupported mixed persisted boot options in NvVars: OVMF would start shim's fallback, \
                     but Boot{other:04X} is already saved in BootOrder and measured into RTMR0 before booting"
                );
            }
            Ok(false)
        }
    }
}
/// Fails unless `os_release`, the contents of an os-release(5) file, names the guest OS that indirect boot measurement supports.
fn ensure_supported_os_release(os_release: &str) -> Result<()> {
    let field = |key: &str| {
        os_release.lines().find_map(|line| {
            let value = line.trim().strip_prefix(key)?.strip_prefix('=')?;
            Some(value.trim().trim_matches(['"', '\'']))
        })
    };
    let id = field("ID").unwrap_or_default();
    let version_id = field("VERSION_ID").unwrap_or_default();
    let (supported_id, supported_version_id) = SUPPORTED_GUEST_OS;
    ensure!(
        id == supported_id && version_id == supported_version_id,
        "Indirect boot measurement supports only Ubuntu {supported_version_id} guests, not {} \
         (ID={id:?}, VERSION_ID={version_id:?}), since later Ubuntu releases measure boot events that tdx-measure \
         does not model yet",
        field("PRETTY_NAME").unwrap_or("an unidentified OS"),
    );
    Ok(())
}

/// Helper function to download a file using guestfish
fn guestfish_download(qcow2_path: &str, source_path: &str) -> Result<Vec<u8>> {
    // Create a temporary directory for the extracted files
    let temp_dir = std::env::temp_dir().join("tdx_bootloader_extract");
    std::fs::create_dir_all(&temp_dir)?;

    // Create a temporary file path
    let dest_path = temp_dir.join("extracted_file");

    // Download the file using guestfish
    let output = Command::new("guestfish")
        .args([
            "--ro",
            "-a",
            qcow2_path,
            "-i",
            "download",
            source_path,
            dest_path.to_str().unwrap(),
        ])
        .output()
        .context(format!("Failed to extract {}", source_path))?;

    if !output.status.success() {
        bail!(
            "Failed to extract {}: {}",
            source_path,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // Read the extracted file
    let data = std::fs::read(&dest_path).context(format!(
        "Failed to read extracted {}",
        dest_path.to_str().unwrap()
    ))?;

    // Cleanup
    let _ = std::fs::remove_dir_all(&temp_dir);

    Ok(data)
}

/// Extracts GPT event data in the format used by EV_EFI_GPT_EVENT from a raw-disk reader.
fn extract_gpt_event_data_from(
    block_size: u64,
    mut read_device: impl FnMut(u64, usize) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    // Extract GPT header from LBA 1 (skip MBR at LBA 0).
    let gpt_header =
        read_device(block_size, GPT_HEADER_SIZE).context("Failed to extract GPT header")?;

    ensure!(gpt_header.len() == GPT_HEADER_SIZE, "Truncated GPT header");
    ensure!(
        &gpt_header[0..8] == b"EFI PART",
        "Invalid GPT signature at LBA 1, taking {block_size}-byte logical blocks"
    );

    // Read partition entry info from GPT header, checking bounds as EDK2's PartitionDxe does before reading the entries.
    let partition_entry_lba = u64::from_le_bytes(gpt_header[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(gpt_header[80..84].try_into().unwrap()) as usize;
    let entry_size = u32::from_le_bytes(gpt_header[84..88].try_into().unwrap()) as usize;
    ensure!(num_entries > 0, "GPT has no partition entries");
    ensure!(
        entry_size >= GPT_ENTRY_MIN_SIZE && entry_size.is_power_of_two(),
        "Invalid GPT partition entry size {entry_size}"
    );
    let entries_offset = partition_entry_lba
        .checked_mul(block_size)
        .with_context(|| format!("Invalid GPT partition entry LBA {partition_entry_lba}"))?;
    let entries_size = num_entries
        .checked_mul(entry_size)
        .filter(|&size| size <= GPT_ENTRIES_MAX_SIZE)
        .with_context(|| {
            format!("GPT partition entries too large: {num_entries} entries of {entry_size} bytes")
        })?;
    // Read whole blocks, which hold all partition entries.
    let entries_length = entries_size.next_multiple_of(block_size as usize);

    let all_entries =
        read_device(entries_offset, entries_length).context("Failed to extract GPT entries")?;
    ensure!(
        all_entries.len() == entries_length,
        "Truncated GPT partition entries: got {} bytes, expected {entries_length}",
        all_entries.len()
    );

    // Filter valid partition entries (non-zero PartitionTypeGUID).
    let mut valid_entries = Vec::new();
    for i in 0..num_entries {
        let entry_offset = i * entry_size;
        let entry = &all_entries[entry_offset..entry_offset + entry_size];

        // Check if PartitionTypeGUID is non-zero (first 16 bytes).
        if !entry[0..16].iter().all(|&b| b == 0) {
            valid_entries.push(entry.to_vec());
        }
    }

    // Build the EFI_GPT_DATA structure: GPT header (92B), NumberOfPartitions (UINT64), and valid partition entries.
    let mut gpt_event_data = Vec::new();
    gpt_event_data.extend_from_slice(&gpt_header[0..GPT_HEADER_SIZE]);
    let num_valid_partitions = valid_entries.len() as u64;
    gpt_event_data.extend_from_slice(&num_valid_partitions.to_le_bytes());
    for entry in valid_entries {
        gpt_event_data.extend_from_slice(&entry);
    }

    Ok(gpt_event_data)
}

/// Extracts GPT event data in the format used by EV_EFI_GPT_EVENT.
pub(crate) fn extract_gpt_event_data(disk: &BootDisk) -> Result<Vec<u8>> {
    extract_gpt_event_data_from(disk.block_size()?, |offset, len| {
        disk.read_device(offset, len)
    })
}

/// Extracts the kernel version from the command line BOOT_IMAGE parameter.
fn extract_kernel_version_from_cmdline(cmdline: &str) -> Result<String> {
    // Look for BOOT_IMAGE parameter
    for param in cmdline.split_whitespace() {
        if let Some(boot_image) = param.strip_prefix("BOOT_IMAGE=") {
            // Extract version from vmlinuz filename, e.g. /vmlinuz-6.8.0-60-generic -> 6.8.0-60-generic.
            if let Some(version_start) = boot_image.find("vmlinuz-") {
                let version = &boot_image[version_start + 8..]; // Skip "vmlinuz-"
                if !version.is_empty() {
                    ensure!(
                        !version.contains(['/', '\\', '\0']) && !version.contains(".."),
                        "Invalid kernel version in BOOT_IMAGE: {version:?}"
                    );
                    return Ok(version.to_string());
                }
            }
        }
    }
    bail!(
        "Could not extract kernel version from command line: {}",
        cmdline
    );
}

fn build_rtmr1_indirect_log(
    gpt_hash: Vec<u8>,
    fallback_hashes: &[Vec<u8>],
    shim_hash: Vec<u8>,
    grub_hash: Vec<u8>,
    separator_in_rtmr0: bool,
) -> Vec<Vec<u8>> {
    let mut rtmr1_log = vec![measure_sha384(b"Calling EFI Application from Boot Option")];
    // OVMF measures the boot-services separator into RTMR0 before upstream 2024.11 and into RTMR1 starting with upstream 2024.11.
    if !separator_in_rtmr0 {
        rtmr1_log.push(measure_sha384(&[0x00, 0x00, 0x00, 0x00])); // Separator
    }
    rtmr1_log.push(gpt_hash);
    rtmr1_log.extend_from_slice(fallback_hashes);
    rtmr1_log.push(shim_hash);
    rtmr1_log.push(grub_hash);
    rtmr1_log.push(measure_sha384(b"Exit Boot Services Invocation"));
    rtmr1_log.push(measure_sha384(b"Exit Boot Services Returned with Success"));
    rtmr1_log
}

/// Validated fallback PE hashes measured into RTMR1 during a shim fallback boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FallbackChain {
    hashes: Vec<Vec<u8>>,
}

/// Lists paths relative to `/boot/efi/EFI` inside the disk image.
fn guestfish_list_efi_files(qcow2_path: &str) -> Result<Vec<String>> {
    let output = Command::new("guestfish")
        .args(["--ro", "-a", qcow2_path, "-i", "find", EFI_DIR_PATH])
        .output()
        .with_context(|| format!("Failed to list {EFI_DIR_PATH}"))?;
    if !output.status.success() {
        bail!(
            "Failed to list {EFI_DIR_PATH}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_string)
        .collect())
}

/// Validates `EFI/ubuntu/BOOTX64.CSV`, ensures no competing fallback CSV exists in another vendor directory,
/// and hashes `BOOTX64.EFI` and `fbx64.efi` from `disk`.
/// Run during shared indirect-boot preparation so every image-backed fallback measurement
/// (RTMR0, RTMR1, RTMR2) verifies the fallback chain before emitting doubled events.
pub(crate) fn read_fallback_chain(disk: &BootDisk) -> Result<FallbackChain> {
    read_fallback_chain_with(|| disk.list_efi_files(), |path| disk.read_file(path))
}

/// Fails if any non-`BOOT`, non-`ubuntu` directory under `/boot/efi/EFI` holds a `BOOTX64.CSV` or `BOOT.CSV`.
/// `fbx64.efi` scans every non-`BOOT` directory under `\EFI\`, so another directory's CSV could run first.
fn ensure_no_competing_fallback_csv(efi_entries: &[String]) -> Result<()> {
    for entry in efi_entries {
        let trimmed = entry.trim().trim_start_matches('/');
        let mut parts = trimmed.split('/');
        let (Some(dir), Some(file), None) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if dir.eq_ignore_ascii_case("BOOT") || dir.eq_ignore_ascii_case("ubuntu") {
            continue;
        }
        if file.eq_ignore_ascii_case("BOOTX64.CSV") || file.eq_ignore_ascii_case("BOOT.CSV") {
            bail!(
                "Competing fallback CSV {EFI_DIR_PATH}/{dir}/{file} found; \
                 fbx64.efi scans every non-BOOT directory under EFI, so tdx-measure cannot assume \
                 {FALLBACK_CSV_PATH} supplies the first boot entry"
            );
        }
    }
    Ok(())
}

fn read_fallback_chain_with(
    list_efi_files: impl FnOnce() -> Result<Vec<String>>,
    mut read_file: impl FnMut(&str) -> Result<Vec<u8>>,
) -> Result<FallbackChain> {
    ensure_no_competing_fallback_csv(&list_efi_files()?)?;
    let csv = read_file(FALLBACK_CSV_PATH)
        .with_context(|| format!("Shim's fallback boot needs {FALLBACK_CSV_PATH}"))?;
    ensure_fallback_starts_installed_shim(&csv)
        .with_context(|| format!("Unsupported {FALLBACK_CSV_PATH}"))?;
    let mut hashes = Vec::with_capacity(2);
    for path in [FALLBACK_SHIM_PATH, FALLBACK_PATH] {
        let data = read_file(path).with_context(|| format!("Shim's fallback boot needs {path}"))?;
        let hash = authenticode_sha384_hash(&data)
            .with_context(|| format!("Failed to compute the hash of {path}"))?;
        hashes.push(hash);
    }
    Ok(FallbackChain { hashes })
}

/// Main function to measure RTMR1 from the boot disk.
/// With `shim_fallback`, OVMF starts `BOOTX64.EFI`, which starts `fbx64.efi`, which starts the installed shim;
/// pass an already validated [`FallbackChain`] to avoid re-reading the fallback files from `disk`.
pub fn measure_rtmr1_from_disk(
    disk: &BootDisk,
    separator_in_rtmr0: bool,
    shim_fallback: bool,
    fallback_chain: Option<&FallbackChain>,
) -> Result<Vec<u8>> {
    // Extract bootloader files
    let gpt_data = extract_gpt_event_data(disk)?;
    let shim_data = disk.read_file("/boot/efi/EFI/ubuntu/shimx64.efi")?;
    let grub_data = disk.read_file("/boot/efi/EFI/ubuntu/grubx64.efi")?;

    // Compute hashes of the bootloader components
    let gpt_hash = measure_sha384(&gpt_data);
    let shim_hash = authenticode_sha384_hash(&shim_data).context("Failed to compute shim hash")?;
    let grub_hash = authenticode_sha384_hash(&grub_data).context("Failed to compute grub hash")?;

    let loaded_fallback;
    let fallback_hashes: &[Vec<u8>] = if shim_fallback {
        match fallback_chain {
            Some(chain) => &chain.hashes,
            None => {
                loaded_fallback = read_fallback_chain(disk)?;
                &loaded_fallback.hashes
            }
        }
    } else {
        &[]
    };

    let rtmr1_log = build_rtmr1_indirect_log(
        gpt_hash,
        fallback_hashes,
        shim_hash,
        grub_hash,
        separator_in_rtmr0,
    );

    debug_print_log("RTMR1", &rtmr1_log);
    Ok(measure_log(&rtmr1_log))
}

/// Fails unless `fbx64.efi` starts the installed shim without arguments, given its `BOOTX64.CSV`, since RTMR1 and RTMR2 measure that shim and the Grub and kernel it starts by default.
/// Like shim's `try_boot_csv`, the file is UTF-16LE with an optional BOM and holds `file,label,arguments,comment` lines, skipping lines with an empty file or label.
fn ensure_fallback_starts_installed_shim(csv: &[u8]) -> Result<()> {
    ensure!(csv.len().is_multiple_of(2), "Not UTF-16");
    let csv: Vec<u16> = csv
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .take_while(|&c| c != 0)
        .collect();
    let csv = String::from_utf16_lossy(csv.strip_prefix(&[0xfeff]).unwrap_or(&csv));
    for line in csv.split(['\r', '\n']).filter(|line| !line.is_empty()) {
        let mut fields = line.split(',');
        let file = fields.next().unwrap_or_default();
        let label = fields
            .next()
            .with_context(|| format!("Malformed line {line:?}"))?;
        let arguments = fields.next().unwrap_or_default();
        if file.is_empty() || label.is_empty() {
            continue;
        }
        ensure!(
            file.eq_ignore_ascii_case(INSTALLED_SHIM) && arguments.is_empty(),
            "fbx64.efi would start {file:?} with arguments {arguments:?}, not {INSTALLED_SHIM}"
        );
        return Ok(());
    }
    bail!("No boot entry")
}

/// Builds the RTMR2 event log for indirect boot, measuring the MOK variables twice on shim fallback before the command line and initrd.
fn build_rtmr2_indirect_log(
    mok_list: &[u8],
    mok_list_x: &[u8],
    mok_list_trusted: &[u8],
    cmdline: &str,
    initrd: &[u8],
    shim_fallback: bool,
) -> Vec<Vec<u8>> {
    let mok_events = [
        measure_sha384(mok_list),
        measure_sha384(mok_list_x),
        measure_sha384(mok_list_trusted),
    ];
    let mut rtmr2_log = mok_events.to_vec();
    if shim_fallback {
        rtmr2_log.extend_from_slice(&mok_events);
    }
    rtmr2_log.push(measure_sha384(&utf16_encode(cmdline)));
    rtmr2_log.push(measure_sha384(initrd));
    rtmr2_log
}

/// Measures RTMR2 using actual MOK variable data extracted from shim.
/// Each shim instance measures the MOK variables, so they appear twice with `shim_fallback`.
pub fn measure_rtmr2_from_disk(
    disk: &BootDisk,
    cmdline: &str,
    ref_mok_list: &str,
    ref_mok_list_trusted: &str,
    ref_mok_list_x: &str,
    shim_fallback: bool,
) -> Result<Vec<u8>> {
    // Extract reference MOK variables
    let ref_mok_list_data = read_file_data(ref_mok_list)?;
    let ref_mok_list_trusted_data = read_file_data(ref_mok_list_trusted)?;
    let ref_mok_list_x_data = read_file_data(ref_mok_list_x)?;

    // Extract kernel version from command line and construct initrd path
    let kernel_version = extract_kernel_version_from_cmdline(cmdline)?;
    let initrd_path = format!("/boot/initrd.img-{}", kernel_version);

    // Extract initrd
    let initrd_data = disk.read_file(&initrd_path)?;

    let rtmr2_log = build_rtmr2_indirect_log(
        &ref_mok_list_data,
        &ref_mok_list_x_data,
        &ref_mok_list_trusted_data,
        cmdline,
        &initrd_data,
        shim_fallback,
    );

    debug_print_log("RTMR2", &rtmr2_log);
    Ok(measure_log(&rtmr2_log))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn serialize_nv_var(name: &str, guid: &[u8; 16], attrs: u32, value: &[u8]) -> Vec<u8> {
        let mut name_bytes = utf16(name);
        name_bytes.extend_from_slice(&[0, 0]);
        let mut out = Vec::new();
        out.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&name_bytes);
        out.extend_from_slice(guid);
        out.extend_from_slice(&attrs.to_le_bytes());
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value);
        out
    }

    fn synthetic_load_option(attrs: u32, file_path: Option<&str>) -> Vec<u8> {
        let mut dp = Vec::new();
        if let Some(path) = file_path {
            let mut path_bytes = utf16(path);
            path_bytes.extend_from_slice(&[0, 0]);
            dp.extend_from_slice(&[0x04, 0x04]);
            dp.extend_from_slice(&((4 + path_bytes.len()) as u16).to_le_bytes());
            dp.extend_from_slice(&path_bytes);
        } else {
            dp.extend_from_slice(&[0x01, 0x01, 0x06, 0x00, 0x00, 0x00]); // PCI node
        }
        dp.extend_from_slice(&[0x7F, 0xFF, 0x04, 0x00]); // End entire device path
        let mut opt = Vec::new();
        opt.extend_from_slice(&attrs.to_le_bytes());
        opt.extend_from_slice(&(dp.len() as u16).to_le_bytes());
        opt.extend_from_slice(&[0, 0]); // empty UTF-16 description
        opt.extend_from_slice(&dp);
        opt
    }

    #[test]
    fn nv_vars_requires_saved_non_fallback_boot_option() {
        let g = &EFI_GLOBAL_VARIABLE_GUID;
        let other_guid = [0u8; 16];
        let ui_app = synthetic_load_option(LOAD_OPTION_ACTIVE | 0x0100, None);
        let disk_opt = synthetic_load_option(LOAD_OPTION_ACTIVE, None);
        let shim_opt = synthetic_load_option(LOAD_OPTION_ACTIVE, Some(r"\EFI\ubuntu\shimx64.efi"));
        let inactive_shim = synthetic_load_option(0, Some(r"\EFI\ubuntu\shimx64.efi"));

        // An empty NvVars store must not be treated as proof of a persisted boot option.
        assert!(!nv_vars_has_saved_boot_option(&[]).unwrap());

        // Non-boot variables alone do not suppress fallback.
        let non_boot = serialize_nv_var("MTC", &other_guid, 7, &[1, 0, 0, 0]);
        assert!(!nv_vars_has_saved_boot_option(&non_boot).unwrap());

        // Only firmware/removable-media entries in BootOrder still fall back.
        let mut ovmf_only = Vec::new();
        ovmf_only.extend(serialize_nv_var("Boot0000", g, 7, &ui_app));
        ovmf_only.extend(serialize_nv_var("Boot0002", g, 7, &disk_opt));
        ovmf_only.extend(serialize_nv_var(
            "BootOrder",
            g,
            7,
            &[0x00, 0x00, 0x02, 0x00],
        ));
        assert!(!nv_vars_has_saved_boot_option(&ovmf_only).unwrap());

        // A saved active shim option in BootOrder (even after CATEGORY_APP entries) selects no-fallback.
        let mut with_shim = ovmf_only.clone();
        with_shim.extend(serialize_nv_var("Boot0004", g, 7, &shim_opt));
        with_shim.extend(serialize_nv_var(
            "BootOrder",
            g,
            7,
            &[0x00, 0x00, 0x04, 0x00, 0x02, 0x00],
        ));
        assert!(nv_vars_has_saved_boot_option(&with_shim).unwrap());

        // An explicit removable-media loader entry alone still falls back.
        let removable_opt =
            synthetic_load_option(LOAD_OPTION_ACTIVE, Some(r"\EFI\BOOT\BOOTX64.EFI"));
        let mut removable_only = Vec::new();
        removable_only.extend(serialize_nv_var("Boot0002", g, 7, &removable_opt));
        removable_only.extend(serialize_nv_var("BootOrder", g, 7, &[0x02, 0x00]));
        assert!(!nv_vars_has_saved_boot_option(&removable_only).unwrap());

        // An active entry pointing at an unsupported bootloader target is rejected.
        let grub_opt = synthetic_load_option(LOAD_OPTION_ACTIVE, Some(r"\EFI\ubuntu\grubx64.efi"));
        let mut grub_first = Vec::new();
        grub_first.extend(serialize_nv_var("Boot0004", g, 7, &grub_opt));
        grub_first.extend(serialize_nv_var("BootOrder", g, 7, &[0x04, 0x00]));
        let err = nv_vars_has_saved_boot_option(&grub_first).unwrap_err();
        assert!(err.to_string().contains("grubx64.efi"), "{err}");

        // Mixed persisted states where OVMF would start fallback while BootOrder already holds
        // a saved non-fallback option (inactive or ordered after fallback) are rejected because
        // OVMF measures that pre-existing option into RTMR0 before booting.
        let mut inactive = Vec::new();
        inactive.extend(serialize_nv_var("Boot0004", g, 7, &inactive_shim));
        inactive.extend(serialize_nv_var("Boot0002", g, 7, &disk_opt));
        inactive.extend(serialize_nv_var(
            "BootOrder",
            g,
            7,
            &[0x04, 0x00, 0x02, 0x00],
        ));
        let err = nv_vars_has_saved_boot_option(&inactive).unwrap_err();
        assert!(err.to_string().contains("mixed persisted"), "{err}");

        let mut disk_first = Vec::new();
        disk_first.extend(serialize_nv_var("Boot0002", g, 7, &disk_opt));
        disk_first.extend(serialize_nv_var("Boot0004", g, 7, &shim_opt));
        disk_first.extend(serialize_nv_var(
            "BootOrder",
            g,
            7,
            &[0x02, 0x00, 0x04, 0x00],
        ));
        let err = nv_vars_has_saved_boot_option(&disk_first).unwrap_err();
        assert!(err.to_string().contains("mixed persisted"), "{err}");

        let mut removable_first = Vec::new();
        removable_first.extend(serialize_nv_var("Boot0002", g, 7, &removable_opt));
        removable_first.extend(serialize_nv_var("Boot0004", g, 7, &shim_opt));
        removable_first.extend(serialize_nv_var(
            "BootOrder",
            g,
            7,
            &[0x02, 0x00, 0x04, 0x00],
        ));
        let err = nv_vars_has_saved_boot_option(&removable_first).unwrap_err();
        assert!(err.to_string().contains("mixed persisted"), "{err}");

        // Truncated NvVars fails cleanly.
        assert!(nv_vars_has_saved_boot_option(&[0x04, 0x00]).is_err());
        assert!(nv_vars_has_saved_boot_option(&with_shim[..with_shim.len() - 1]).is_err());
    }

    #[test]
    fn only_ubuntu_24_04_guests_are_supported() {
        // /usr/lib/os-release of the Ubuntu 24.04 cloud image release-20261017, to which /etc/os-release links.
        let noble = "PRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n\
                     VERSION=\"24.04.5 LTS (Noble Numbat)\"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\n\
                     UBUNTU_CODENAME=noble\n";
        ensure_supported_os_release(noble).unwrap();
        ensure_supported_os_release("ID='ubuntu'\nVERSION_ID=24.04\n").unwrap();

        let resolute = noble
            .replace("24.04.5 LTS", "26.04 LTS")
            .replace("\"24.04\"", "\"26.04\"");
        let err = ensure_supported_os_release(&resolute).unwrap_err();
        assert!(
            err.to_string()
                .contains("supports only Ubuntu 24.04 guests, not Ubuntu 26.04 LTS"),
            "unexpected error: {err}"
        );
        for os_release in [
            "ID=debian\nVERSION_ID=\"24.04\"\n",
            "ID_LIKE=ubuntu\nVERSION_ID=\"24.04\"\n",
            "ID=ubuntu\nVERSION=\"24.04.5 LTS (Noble Numbat)\"\n",
            "",
        ] {
            assert!(
                ensure_supported_os_release(os_release).is_err(),
                "accepted {os_release:?}"
            );
        }
    }

    #[test]
    fn fallback_must_start_the_installed_shim_without_arguments() {
        // Ubuntu 24.04's /usr/lib/shim/BOOTX64.CSV (shim-signed 1.58+15.8-0ubuntu1), which grub-install copies to the ESP.
        let ubuntu = hex::decode("7300680069006d007800360034002e006500660069002c007500620075006e00740075002c002c0054006800690073002000690073002000740068006500200062006f006f007400200065006e00740072007900200066006f00720020007500620075006e00740075000a00").unwrap();
        ensure_fallback_starts_installed_shim(&ubuntu).unwrap();
        ensure_fallback_starts_installed_shim(&utf16("\u{feff}shimx64.efi,ubuntu,,\n")).unwrap();
        ensure_fallback_starts_installed_shim(&utf16("\r\n,skipped,,\nSHIMX64.EFI,ubuntu"))
            .unwrap();
        for csv in [
            utf16("grubx64.efi,ubuntu,,\n"),
            utf16("shimx64.efi,ubuntu,\\EFI\\ubuntu\\mmx64.efi,\n"),
            utf16("shimx64.efi\n"),
            utf16("\u{feff}\r\n"),
            vec![b's'],
        ] {
            assert!(ensure_fallback_starts_installed_shim(&csv).is_err());
        }
    }

    #[test]
    fn read_fallback_chain_validates_csv_and_required_loaders() {
        let pe = crate::pe_kernel::synthetic_pe_kernel();
        let valid_csv = utf16("shimx64.efi,ubuntu,,\n");
        let grub_csv = utf16("grubx64.efi,ubuntu,,\n");
        let ubuntu_only = || {
            Ok(vec![
                "BOOT".to_string(),
                "BOOT/BOOTX64.EFI".to_string(),
                "BOOT/BOOTX64.CSV".to_string(),
                "ubuntu".to_string(),
                "ubuntu/BOOTX64.CSV".to_string(),
            ])
        };

        let chain = read_fallback_chain_with(ubuntu_only, |path| match path {
            FALLBACK_CSV_PATH => Ok(valid_csv.clone()),
            FALLBACK_SHIM_PATH | FALLBACK_PATH => Ok(pe.clone()),
            other => bail!("unexpected path {other}"),
        })
        .unwrap();
        assert_eq!(chain.hashes.len(), 2);

        // Competing BOOTX64.CSV or BOOT.CSV in another non-BOOT vendor directory is rejected.
        for competing in ["debian/BOOTX64.CSV", "custom/boot.csv"] {
            let err = read_fallback_chain_with(
                || {
                    Ok(vec![
                        "ubuntu/BOOTX64.CSV".to_string(),
                        competing.to_string(),
                    ])
                },
                |path| match path {
                    FALLBACK_CSV_PATH => Ok(valid_csv.clone()),
                    _ => Ok(pe.clone()),
                },
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("Competing fallback CSV"),
                "{competing}: {err:#}"
            );
        }

        // CSV starting grubx64.efi instead of shimx64.efi is rejected.
        let err = read_fallback_chain_with(ubuntu_only, |path| match path {
            FALLBACK_CSV_PATH => Ok(grub_csv.clone()),
            _ => Ok(pe.clone()),
        })
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("grubx64.efi"),
            "unexpected error: {err:#}"
        );

        // Missing fbx64.efi or BOOTX64.EFI is rejected.
        for missing in [FALLBACK_SHIM_PATH, FALLBACK_PATH] {
            let err = read_fallback_chain_with(ubuntu_only, |path| match path {
                p if p == missing => bail!("not found"),
                FALLBACK_CSV_PATH => Ok(valid_csv.clone()),
                _ => Ok(pe.clone()),
            })
            .unwrap_err();
            assert!(
                err.to_string().contains(missing),
                "unexpected error for {missing}: {err:#}"
            );
        }
    }

    #[test]
    fn indirect_boot_mok_read_errors_are_reported() {
        let directory = tempfile::tempdir().unwrap();

        let empty_path = directory.path().join("empty.bin");
        std::fs::write(&empty_path, []).unwrap();
        let empty_arg = empty_path.to_str().unwrap();

        let missing_path = directory.path().join("missing.bin");
        let missing_arg = missing_path.to_str().unwrap();

        let directory_as_file = directory.path().to_str().unwrap();

        // Both missing paths and existing unreadable paths (such as a directory) must fail for every MOK input.
        for bad_path in [missing_arg, directory_as_file] {
            let expected_prefix = format!("Failed to load file {bad_path}:");
            for (mok_list, mok_list_trusted, mok_list_x) in [
                (bad_path, empty_arg, empty_arg),
                (empty_arg, bad_path, empty_arg),
                (empty_arg, empty_arg, bad_path),
            ] {
                let err = measure_rtmr2_from_disk(
                    &BootDisk::Qcow2("unused.qcow2"),
                    "BOOT_IMAGE=/vmlinuz-test",
                    mok_list,
                    mok_list_trusted,
                    mok_list_x,
                    false,
                )
                .unwrap_err();
                assert!(err.to_string().starts_with(&expected_prefix), "{err}");
            }
        }

        // Present empty MOK files must pass MOK loading and proceed to command-line parsing.
        let err = measure_rtmr2_from_disk(
            &BootDisk::Qcow2("unused.qcow2"),
            "",
            empty_arg,
            empty_arg,
            empty_arg,
            false,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Could not extract kernel version from command line"),
            "{err}"
        );
    }

    #[test]
    fn indirect_rtmr1_log_omits_separator_when_measured_in_rtmr0() {
        // Use synthetic digests to test event ordering independently of disk extraction and Authenticode hashing.
        let gpt = measure_sha384(b"gpt");
        let shim = measure_sha384(b"shim");
        let grub = measure_sha384(b"grub");
        let mut expected = vec![
            measure_sha384(b"Calling EFI Application from Boot Option"),
            measure_sha384(&[0u8; 4]),
            gpt.clone(),
            shim.clone(),
            grub.clone(),
            measure_sha384(b"Exit Boot Services Invocation"),
            measure_sha384(b"Exit Boot Services Returned with Success"),
        ];

        assert_eq!(
            build_rtmr1_indirect_log(gpt.clone(), &[], shim.clone(), grub.clone(), false),
            expected,
            "the boot-services separator belongs after the EFI application marker"
        );

        // Remove the separator at its expected position so the RTMR0 case must preserve every other RTMR1 event in order.
        expected.remove(1);
        assert_eq!(
            build_rtmr1_indirect_log(gpt, &[], shim, grub, true),
            expected,
            "only the boot-services separator should be omitted from RTMR1"
        );
    }

    #[test]
    fn indirect_rtmr1_log_inserts_fallback_binaries_between_gpt_and_installed_shim() {
        let gpt = measure_sha384(b"gpt");
        let bootx64 = measure_sha384(b"BOOTX64.EFI");
        let fbx64 = measure_sha384(b"fbx64.efi");
        let shim = measure_sha384(b"shim");
        let grub = measure_sha384(b"grub");

        let log = build_rtmr1_indirect_log(
            gpt.clone(),
            &[bootx64.clone(), fbx64.clone()],
            shim.clone(),
            grub.clone(),
            false,
        );
        assert_eq!(
            log,
            vec![
                measure_sha384(b"Calling EFI Application from Boot Option"),
                measure_sha384(&[0x00, 0x00, 0x00, 0x00]),
                gpt,
                bootx64,
                fbx64,
                shim,
                grub,
                measure_sha384(b"Exit Boot Services Invocation"),
                measure_sha384(b"Exit Boot Services Returned with Success"),
            ]
        );
    }

    #[test]
    fn indirect_rtmr2_log_doubles_mok_events_on_shim_fallback() {
        let normal = build_rtmr2_indirect_log(
            b"list",
            b"listx",
            b"trusted",
            "root=/dev/vda",
            b"initrd",
            false,
        );
        let fallback = build_rtmr2_indirect_log(
            b"list",
            b"listx",
            b"trusted",
            "root=/dev/vda",
            b"initrd",
            true,
        );

        let mok = [
            measure_sha384(b"list"),
            measure_sha384(b"listx"),
            measure_sha384(b"trusted"),
        ];
        let tail = [
            measure_sha384(&utf16_encode("root=/dev/vda")),
            measure_sha384(b"initrd"),
        ];
        assert_eq!(normal, [mok.as_slice(), tail.as_slice()].concat());
        assert_eq!(
            fallback,
            [mok.as_slice(), mok.as_slice(), tail.as_slice()].concat()
        );
    }

    #[test]
    fn gpt_headers_with_invalid_or_truncated_data_are_rejected() {
        let mut valid_header = vec![0u8; GPT_HEADER_SIZE];
        valid_header[0..8].copy_from_slice(b"EFI PART");
        valid_header[72..80].copy_from_slice(&2u64.to_le_bytes());
        valid_header[80..84].copy_from_slice(&4u32.to_le_bytes());
        valid_header[84..88].copy_from_slice(&128u32.to_le_bytes());

        // Truncated GPT header must be rejected before slicing.
        let err =
            extract_gpt_event_data_from(DEFAULT_BLOCK_SIZE, |_, _| Ok(vec![0u8; 4])).unwrap_err();
        assert!(err.to_string().contains("Truncated GPT header"), "{err}");

        // Invalid signature must be rejected.
        let mut bad_sig = valid_header.clone();
        bad_sig[0..8].copy_from_slice(b"NOTAGPT!");
        assert!(
            extract_gpt_event_data_from(DEFAULT_BLOCK_SIZE, |_, _| Ok(bad_sig.clone())).is_err()
        );

        // Invalid entry count, entry size, and overflowing LBA/array size must be rejected.
        for (entry_lba, num_entries, entry_size) in [
            (2u64, 0u32, 128u32),
            (2, 4, 64),
            (2, 4, 136),
            (2, u32::MAX, 128),
            (u64::MAX, 4, 128),
        ] {
            let mut header = vec![0u8; GPT_HEADER_SIZE];
            header[0..8].copy_from_slice(b"EFI PART");
            header[72..80].copy_from_slice(&entry_lba.to_le_bytes());
            header[80..84].copy_from_slice(&num_entries.to_le_bytes());
            header[84..88].copy_from_slice(&entry_size.to_le_bytes());
            assert!(
                extract_gpt_event_data_from(DEFAULT_BLOCK_SIZE, |offset, _| {
                    if offset == DEFAULT_BLOCK_SIZE {
                        Ok(header.clone())
                    } else {
                        Ok(vec![0u8; 512])
                    }
                })
                .is_err(),
                "({entry_lba}, {num_entries}, {entry_size})"
            );
        }

        // Truncated partition entries array must be rejected rather than silently dropping entries.
        let err = extract_gpt_event_data_from(DEFAULT_BLOCK_SIZE, |offset, _| {
            if offset == DEFAULT_BLOCK_SIZE {
                Ok(valid_header.clone())
            } else {
                Ok(vec![0u8; 128])
            }
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("Truncated GPT partition entries"),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn guestfish_pread_device_requires_exact_byte_count() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let make_stub = |name: &str, body: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };

        // Stub verifies the exact guestfish invocation and emits the requested byte count.
        let exact = make_stub(
            "guestfish-exact",
            r#"test "$1" = "--ro" && test "$2" = "-a" && test "$3" = "disk.qcow2" && test "$4" = "run" && test "$5" = ":" && test "$6" = "pread-device" && test "$7" = "/dev/sda" && test "$8" = "8" && test "$9" = "512" || exit 2
printf '12345678'"#,
        );
        let data =
            guestfish_pread_device_with(exact.to_str().unwrap(), "disk.qcow2", 512, 8).unwrap();
        assert_eq!(data, b"12345678");

        // Short read must fail with a byte-count diagnostic.
        let short = make_stub("guestfish-short", "printf '1234'");
        let err =
            guestfish_pread_device_with(short.to_str().unwrap(), "disk.qcow2", 512, 8).unwrap_err();
        assert!(err.to_string().contains("got 4 bytes"), "{err}");

        // Over-long read must also fail with a byte-count diagnostic.
        let long = make_stub("guestfish-long", "printf '123456789'");
        let err =
            guestfish_pread_device_with(long.to_str().unwrap(), "disk.qcow2", 512, 8).unwrap_err();
        assert!(err.to_string().contains("got 9 bytes"), "{err}");

        // Non-zero guestfish exit must propagate stderr.
        let failing = make_stub("guestfish-fail", "echo 'boom' >&2; exit 1");
        let err = guestfish_pread_device_with(failing.to_str().unwrap(), "disk.qcow2", 512, 8)
            .unwrap_err();
        assert!(err.to_string().contains("boom"), "{err}");
    }

    #[test]
    fn local_boot_disk_reads_the_gpt_and_the_files_of_the_running_td() {
        let dir = tempfile::tempdir().unwrap();
        let esp = dir.path().join("boot/efi/EFI/ubuntu");
        std::fs::create_dir_all(&esp).unwrap();
        std::fs::write(esp.join("shimx64.efi"), b"shim").unwrap();

        // GPT header at LBA 1 and 4 partition entries of 128 bytes at LBA 2; entries 0 and 2 are used.
        let mut raw = vec![0u8; 512 * 3];
        raw[512..520].copy_from_slice(b"EFI PART");
        raw[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        raw[512 + 80..512 + 84].copy_from_slice(&4u32.to_le_bytes());
        raw[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        raw[1024] = 0xaa;
        raw[1024 + 256] = 0xbb;
        let device = dir.path().join("disk.img");
        std::fs::write(&device, &raw).unwrap();

        let disk = BootDisk::Local {
            device: device.to_str().unwrap(),
            root: dir.path().to_str().unwrap(),
        };
        assert_eq!(
            disk.read_file("/boot/efi/EFI/ubuntu/shimx64.efi").unwrap(),
            b"shim"
        );
        assert!(!disk.has_saved_boot_option().unwrap());
        std::fs::write(dir.path().join("boot/efi/NvVars"), b"").unwrap();
        assert!(!disk.has_saved_boot_option().unwrap());
        let mut nv_vars = Vec::new();
        nv_vars.extend(serialize_nv_var(
            "Boot0004",
            &EFI_GLOBAL_VARIABLE_GUID,
            7,
            &synthetic_load_option(LOAD_OPTION_ACTIVE, Some(r"\EFI\ubuntu\shimx64.efi")),
        ));
        nv_vars.extend(serialize_nv_var(
            "BootOrder",
            &EFI_GLOBAL_VARIABLE_GUID,
            7,
            &[0x04, 0x00],
        ));
        std::fs::write(dir.path().join("boot/efi/NvVars"), &nv_vars).unwrap();
        assert!(disk.has_saved_boot_option().unwrap());

        let gpt = extract_gpt_event_data(&disk).unwrap();
        assert_eq!(gpt.len(), 92 + 8 + 2 * 128);
        assert_eq!(gpt[..92], raw[512..604]);
        assert_eq!(gpt[92..100], 2u64.to_le_bytes());
        assert_eq!((gpt[100], gpt[228]), (0xaa, 0xbb));
    }

    #[test]
    fn local_boot_disk_reads_gpt_with_4k_logical_sectors() {
        let dir = tempfile::tempdir().unwrap();
        let sector = 4096usize;
        // MBR at LBA 0 (0..4096), GPT header at LBA 1 (4096..8192), 4 entries of 128B at LBA 2 (8192..12288).
        let mut raw = vec![0u8; sector * 3];
        raw[sector..sector + 8].copy_from_slice(b"EFI PART");
        raw[sector + 72..sector + 80].copy_from_slice(&2u64.to_le_bytes());
        raw[sector + 80..sector + 84].copy_from_slice(&4u32.to_le_bytes());
        raw[sector + 84..sector + 88].copy_from_slice(&128u32.to_le_bytes());
        raw[sector * 2] = 0x11;
        raw[sector * 2 + 128 * 3] = 0x22;
        let device = dir.path().join("disk-4k.img");
        std::fs::write(&device, &raw).unwrap();

        let disk = BootDisk::Local {
            device: device.to_str().unwrap(),
            root: dir.path().to_str().unwrap(),
        };
        let gpt =
            extract_gpt_event_data_from(sector as u64, |offset, len| disk.read_device(offset, len))
                .unwrap();
        assert_eq!(gpt.len(), 92 + 8 + 2 * 128);
        assert_eq!(gpt[..92], raw[sector..sector + 92]);
        assert_eq!(gpt[92..100], 2u64.to_le_bytes());
        assert_eq!((gpt[100], gpt[228]), (0x11, 0x22));
    }

    #[test]
    #[cfg(unix)]
    fn local_boot_disk_checks_the_guest_os_of_its_rootfs() {
        let dir = tempfile::tempdir().unwrap();
        let disk = BootDisk::Local {
            device: "/dev/null",
            root: dir.path().to_str().unwrap(),
        };
        assert!(disk.ensure_supported_guest_os().is_err());

        // Like Ubuntu, /etc/os-release links to /usr/lib/os-release.
        std::fs::create_dir_all(dir.path().join("usr/lib")).unwrap();
        std::fs::create_dir_all(dir.path().join("etc")).unwrap();
        std::os::unix::fs::symlink("../usr/lib/os-release", dir.path().join("etc/os-release"))
            .unwrap();
        let os_release = dir.path().join("usr/lib/os-release");
        std::fs::write(&os_release, "ID=ubuntu\nVERSION_ID=\"24.04\"\n").unwrap();
        disk.ensure_supported_guest_os().unwrap();

        std::fs::write(&os_release, "ID=ubuntu\nVERSION_ID=\"26.04\"\n").unwrap();
        let err = disk.ensure_supported_guest_os().unwrap_err();
        assert!(
            format!("{err:#}").contains("supports only Ubuntu 24.04 guests"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn local_path_enforces_rootfs_containment_and_boot_image_validation() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("rootfs");
        std::fs::create_dir_all(root.join("boot")).unwrap();
        let secret = outer.path().join("secret");
        std::fs::write(&secret, b"outside").unwrap();

        let disk = BootDisk::Local {
            device: "/dev/null",
            root: root.to_str().unwrap(),
        };

        // Parent-directory traversal must be rejected before touching the filesystem.
        for bad_path in [
            "/boot/../../secret",
            "/../secret",
            "/boot/initrd.img-../../secret",
        ] {
            assert!(disk.read_file(bad_path).is_err(), "{bad_path}");
            assert!(disk.is_file(bad_path).is_err(), "{bad_path}");
        }

        // Symlinks inside rootfs pointing outside rootfs must also be rejected.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret, root.join("boot/initrd.img-escape")).unwrap();
            let err = disk.read_file("/boot/initrd.img-escape").unwrap_err();
            assert!(err.to_string().contains("escapes rootfs"), "{err}");
            assert!(disk.is_file("/boot/initrd.img-escape").is_err());

            std::os::unix::fs::symlink(outer.path(), root.join("boot/outside")).unwrap();
            assert!(disk.is_file("/boot/outside/nonexistent").is_err());
        }

        // BOOT_IMAGE kernel version suffixes containing traversal or separators must be rejected.
        assert_eq!(
            extract_kernel_version_from_cmdline(
                "BOOT_IMAGE=/vmlinuz-6.8.0-60-generic root=/dev/vda"
            )
            .unwrap(),
            "6.8.0-60-generic"
        );
        for bad_cmdline in [
            "BOOT_IMAGE=/vmlinuz-../../etc/passwd",
            "BOOT_IMAGE=/vmlinuz-6.8.0/evil",
            "BOOT_IMAGE=/vmlinuz-6.8.0\\evil",
        ] {
            assert!(
                extract_kernel_version_from_cmdline(bad_cmdline).is_err(),
                "{bad_cmdline}"
            );
        }
    }

    #[test]
    fn regular_file_named_like_block_device_uses_default_block_size() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("vda");
        std::fs::write(&file, vec![0u8; 512]).unwrap();
        let disk = BootDisk::Local {
            device: file.to_str().unwrap(),
            root: "/",
        };
        assert_eq!(disk.block_size().unwrap(), DEFAULT_BLOCK_SIZE);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_dev_major_minor_decodes_extended_device_numbers() {
        // Standard makedev(major, minor):
        let makedev = |major: u64, minor: u64| -> u64 {
            ((major & 0xfff) << 8)
                | ((major & !0xfff) << 32)
                | (minor & 0xff)
                | ((minor & !0xff) << 12)
        };
        for (major, minor) in [(8, 0), (253, 1), (259, 65536), (4096, 1_048_575)] {
            assert_eq!(
                linux_dev_major_minor(makedev(major, minor)),
                (major as u32, minor as u32)
            );
        }
    }
}
