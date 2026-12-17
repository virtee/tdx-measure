/*
 * Copyright (c) 2025 Phala Network
 * Copyright (c) 2025 Tinfoil Inc
 * SPDX-License-Identifier: Apache-2.0
 */
use crate::util::utf16_encode;
use crate::{
    measure_log, measure_sha384,
    util::{authenticode_sha384_hash, debug_print_log, read_file_data},
};
use anyhow::{bail, ensure, Context, Result};
use std::process::Command;

/// Identifies the guest OS, see os-release(5).
const OS_RELEASE_PATH: &str = "/etc/os-release";
/// The `ID` and `VERSION_ID` of the only guest OS whose indirect boot tdx-measure models.
/// Later Ubuntu releases measure boot events that tdx-measure does not model yet.
const SUPPORTED_GUEST_OS: (&str, &str) = ("ubuntu", "24.04");

/// Fails unless the disk image holds Ubuntu 24.04, the only guest OS whose indirect boot tdx-measure models.
pub fn ensure_supported_guest_os(qcow2_path: &str) -> Result<()> {
    let os_release = guestfish_download(qcow2_path, OS_RELEASE_PATH)
        .with_context(|| format!("Failed to identify the guest OS in {qcow2_path}"))?;
    ensure_supported_os_release(&String::from_utf8_lossy(&os_release))
        .with_context(|| format!("Unsupported guest OS in {qcow2_path}"))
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

/// Extracts GPT event data in the format used by EV_EFI_GPT_EVENT
fn extract_gpt_event_data(qcow2_path: &str) -> Result<Vec<u8>> {
    // Extract GPT header from LBA 1 (skip MBR at LBA 0)
    let output = Command::new("guestfish")
        .args([
            "--ro",
            "-a",
            qcow2_path,
            "run",
            ":",
            "pread-device",
            "/dev/sda",
            "512",
            "512", // Read LBA 1 (GPT header)
        ])
        .output()
        .context("Failed to extract GPT header")?;

    if !output.status.success() {
        bail!(
            "Failed to extract GPT header: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let gpt_header = output.stdout;

    // Parse GPT header
    if gpt_header.len() < 92 {
        bail!("GPT header too short");
    }

    // Check GPT signature
    if &gpt_header[0..8] != b"EFI PART" {
        bail!("Invalid GPT signature");
    }

    // Read partition entry info from GPT header
    let partition_entry_lba = u64::from_le_bytes(gpt_header[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(gpt_header[80..84].try_into().unwrap()) as usize;
    let entry_size = u32::from_le_bytes(gpt_header[84..88].try_into().unwrap()) as usize;

    // Calculate how many sectors we need to read for all partition entries
    let entries_size = num_entries * entry_size;
    let sectors_needed = entries_size.div_ceil(512); // Round up to sector boundary

    // Extract partition entries
    let entries_offset = partition_entry_lba * 512;
    let entries_length = sectors_needed * 512;

    let output = Command::new("guestfish")
        .args([
            "--ro",
            "-a",
            qcow2_path,
            "run",
            ":",
            "pread-device",
            "/dev/sda",
            &entries_length.to_string(),
            &entries_offset.to_string(),
        ])
        .output()
        .context("Failed to extract GPT entries")?;

    if !output.status.success() {
        bail!(
            "Failed to extract GPT entries: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let all_entries = output.stdout;

    // Filter valid partition entries (non-zero PartitionTypeGUID)
    let mut valid_entries = Vec::new();
    for i in 0..num_entries {
        let entry_offset = i * entry_size;
        if entry_offset + entry_size > all_entries.len() {
            break;
        }

        let entry = &all_entries[entry_offset..entry_offset + entry_size];

        // Check if PartitionTypeGUID is non-zero (first 16 bytes)
        let is_valid = !entry[0..16].iter().all(|&b| b == 0);

        if is_valid {
            valid_entries.push(entry.to_vec());
        }
    }

    // Build the EFI_GPT_DATA structure:
    // 1. GPT Header (92 bytes)
    // 2. NumberOfPartitions (8 bytes as UINT64)
    // 3. Valid partition entries (128 bytes each)
    let mut gpt_event_data = Vec::new();

    // Add GPT header (92 bytes)
    gpt_event_data.extend_from_slice(&gpt_header[0..92]);

    // Add NumberOfPartitions as 64-bit value
    let num_valid_partitions = valid_entries.len() as u64;
    gpt_event_data.extend_from_slice(&num_valid_partitions.to_le_bytes());

    // Add valid partition entries
    for entry in valid_entries {
        gpt_event_data.extend_from_slice(&entry);
    }

    Ok(gpt_event_data)
}

/// Extracts the kernel version from the command line BOOT_IMAGE parameter
fn extract_kernel_version_from_cmdline(cmdline: &str) -> Result<String> {
    // Look for BOOT_IMAGE parameter
    for param in cmdline.split_whitespace() {
        if param.starts_with("BOOT_IMAGE=") {
            let boot_image = param.strip_prefix("BOOT_IMAGE=").unwrap();
            // Extract version from vmlinuz filename
            // Example: /vmlinuz-6.8.0-60-generic -> 6.8.0-60-generic
            if let Some(version_start) = boot_image.find("vmlinuz-") {
                let version = &boot_image[version_start + 8..]; // Skip "vmlinuz-"
                if !version.is_empty() {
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
    rtmr1_log.push(shim_hash);
    rtmr1_log.push(grub_hash);
    rtmr1_log.push(measure_sha384(b"Exit Boot Services Invocation"));
    rtmr1_log.push(measure_sha384(b"Exit Boot Services Returned with Success"));
    rtmr1_log
}

/// Main function to measure RTMR1 from a qcow2 disk image
pub fn measure_rtmr1_from_qcow2(qcow2_path: &str, separator_in_rtmr0: bool) -> Result<Vec<u8>> {
    // Extract bootloader files
    let gpt_data = extract_gpt_event_data(qcow2_path)?;
    let shim_data = guestfish_download(qcow2_path, "/boot/efi/EFI/ubuntu/shimx64.efi")?;
    let grub_data = guestfish_download(qcow2_path, "/boot/efi/EFI/ubuntu/grubx64.efi")?;

    // Compute hashes of the bootloader components
    let gpt_hash = measure_sha384(&gpt_data);
    let shim_hash = authenticode_sha384_hash(&shim_data).context("Failed to compute shim hash")?;
    let grub_hash = authenticode_sha384_hash(&grub_data).context("Failed to compute grub hash")?;

    let rtmr1_log = build_rtmr1_indirect_log(gpt_hash, shim_hash, grub_hash, separator_in_rtmr0);

    debug_print_log("RTMR1", &rtmr1_log);
    Ok(measure_log(&rtmr1_log))
}

/// Measures RTMR2 using actual MOK variable data extracted from shim
pub fn measure_rtmr2_from_qcow2(
    qcow2_path: &str,
    cmdline: &str,
    ref_mok_list: &str,
    ref_mok_list_trusted: &str,
    ref_mok_list_x: &str,
) -> Result<Vec<u8>> {
    // Extract reference MOK variables
    let ref_mok_list_data = read_file_data(ref_mok_list)?;
    let ref_mok_list_trusted_data = read_file_data(ref_mok_list_trusted)?;
    let ref_mok_list_x_data = read_file_data(ref_mok_list_x)?;

    // Extract kernel version from command line and construct initrd path
    let kernel_version = extract_kernel_version_from_cmdline(cmdline)?;
    let initrd_path = format!("/boot/initrd.img-{}", kernel_version);

    // Extract initrd
    let initrd_data = guestfish_download(qcow2_path, &initrd_path)?;

    // Compute RTMR2 log
    let rtmr2_log = vec![
        measure_sha384(&ref_mok_list_data),
        measure_sha384(&ref_mok_list_x_data),
        measure_sha384(&ref_mok_list_trusted_data),
        measure_sha384(&utf16_encode(cmdline)),
        measure_sha384(&initrd_data),
    ];

    debug_print_log("RTMR2", &rtmr2_log);
    Ok(measure_log(&rtmr2_log))
}

#[cfg(test)]
mod tests {
    use super::*;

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
                let err = measure_rtmr2_from_qcow2(
                    "unused.qcow2",
                    "BOOT_IMAGE=/vmlinuz-test",
                    mok_list,
                    mok_list_trusted,
                    mok_list_x,
                )
                .unwrap_err();
                assert!(err.to_string().starts_with(&expected_prefix), "{err}");
            }
        }

        // Present empty MOK files must pass MOK loading and proceed to command-line parsing.
        let err = measure_rtmr2_from_qcow2("unused.qcow2", "", empty_arg, empty_arg, empty_arg)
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
            build_rtmr1_indirect_log(gpt.clone(), shim.clone(), grub.clone(), false),
            expected,
            "the boot-services separator belongs after the EFI application marker"
        );

        // Remove the separator at its expected position so the RTMR0 case must preserve every other RTMR1 event in order.
        expected.remove(1);
        assert_eq!(
            build_rtmr1_indirect_log(gpt, shim, grub, true),
            expected,
            "only the boot-services separator should be omitted from RTMR1"
        );
    }
}
