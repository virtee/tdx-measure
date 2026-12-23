/*
 * Copyright (c) 2025 Phala Network
 * Copyright (c) 2025 Tinfoil Inc
 * SPDX-License-Identifier: Apache-2.0
 */
use crate::{
    measure_log, measure_sha384, util::authenticode_sha384_hash, util::debug_print_log,
    OVMF_NAMED_BLOBS_VERSION, QEMU_LOWMEM_THRESHOLD, QEMU_NO_CGS_KERNEL_PATCH_VERSION,
    QEMU_UNPATCHED_KERNEL_COPY_VERSION,
};
use anyhow::{bail, Context, Result};
use fs_err as fs;

/// Parameters needed to patch the Linux setup header's ramdisk fields.
struct InitrdPatch {
    size: u32,
    mem_size: u64,
    acpi_data_size: u32,
}

/// Patches the kernel image as qemu does.
/// Mirrors QEMU's x86_load_linux: https://github.com/qemu/qemu/blob/v9.2.0/hw/i386/x86-common.c.
fn patch_kernel(kernel_data: &[u8], initrd: Option<InitrdPatch>) -> Result<Vec<u8>> {
    const MIN_KERNEL_LENGTH: usize = 0x1000;
    if kernel_data.len() < MIN_KERNEL_LENGTH {
        bail!("the kernel image is too short");
    }

    let mut kd = kernel_data.to_vec();

    let protocol = u16::from_le_bytes(kd[0x206..0x208].try_into().unwrap());

    let (real_addr, cmdline_addr) = if protocol < 0x200 || (kd[0x211] & 0x01) == 0 {
        (0x90000_u32, 0x9a000_u32)
    } else {
        (0x10000_u32, 0x20000_u32)
    };

    if protocol >= 0x200 {
        kd[0x210] = 0xb0; // type_of_loader = Qemu v0
    }
    if protocol >= 0x201 {
        kd[0x211] |= 0x80; // loadflags |= CAN_USE_HEAP
        let heap_end_ptr = cmdline_addr - real_addr - 0x200;
        kd[0x224..0x228].copy_from_slice(&heap_end_ptr.to_le_bytes());
    }
    if protocol >= 0x202 {
        kd[0x228..0x22C].copy_from_slice(&cmdline_addr.to_le_bytes());
    } else {
        kd[0x20..0x22].copy_from_slice(&0xa33f_u16.to_le_bytes());
        let offset = (cmdline_addr - real_addr) as u16;
        kd[0x22..0x24].copy_from_slice(&offset.to_le_bytes());
    }

    if let Some(initrd) = initrd {
        if protocol < 0x200 {
            bail!("the kernel image is too old for ramdisk");
        }
        let mut initrd_max = if protocol >= 0x20c {
            let xlf = u16::from_le_bytes(kd[0x236..0x238].try_into().unwrap());
            if (xlf & 0x40) != 0 {
                u32::MAX
            } else {
                0x37ffffff
            }
        } else if protocol >= 0x203 {
            let max = u32::from_le_bytes(kd[0x22c..0x230].try_into().unwrap());
            if max == 0 {
                0x37ffffff
            } else {
                max
            }
        } else {
            0x37ffffff
        };

        let lowmem = if initrd.mem_size < QEMU_LOWMEM_THRESHOLD {
            QEMU_LOWMEM_THRESHOLD
        } else {
            0x80000000
        };
        let below_4g_mem_size = if initrd.mem_size >= lowmem {
            lowmem as u32
        } else {
            initrd.mem_size as u32
        };

        // QEMU places the initrd below `below_4g_mem_size - acpi_data_size`.
        // Use checked subtraction to avoid u32 underflow when memory <= acpi_data_size.
        // For example, "4B" or "0x4" parses as 4 bytes.
        let Some(max_initrd_addr) = below_4g_mem_size
            .checked_sub(initrd.acpi_data_size)
            .and_then(|available| available.checked_sub(1))
        else {
            bail!(
                "insufficient memory ({} bytes) to load initrd",
                initrd.mem_size
            );
        };
        initrd_max = initrd_max.min(max_initrd_addr);
        if initrd.size >= initrd_max {
            bail!("initrd is too large");
        }

        let initrd_addr = (initrd_max - initrd.size) & !4095;
        kd[0x218..0x21C].copy_from_slice(&initrd_addr.to_le_bytes());
        kd[0x21C..0x220].copy_from_slice(&initrd.size.to_le_bytes());
    }
    Ok(kd)
}

/// Whether the kernel OVMF measures carries QEMU's header patch.
///
/// QEMU 10.0 and later expose an unpatched copy as `etc/boot/kernel`, but only OVMF versions that support named `fw_cfg` files (upstream 2025.02 and later) load that file.
/// Older OVMF releases read the kernel from predefined `fw_cfg` entries, and QEMU releases before 10.2 patch that image for Intel TDX guests.
/// The OVMF version is required only for QEMU 10.0 and 10.1.
pub fn measured_kernel_is_patched(
    qemu_release: (u32, u32),
    ovmf_version: Option<(u16, u8)>,
) -> Result<bool> {
    if qemu_release < QEMU_UNPATCHED_KERNEL_COPY_VERSION {
        return Ok(true);
    }
    if qemu_release >= QEMU_NO_CGS_KERNEL_PATCH_VERSION {
        return Ok(false);
    }
    let ovmf = ovmf_version.context(
        "OVMF version required for direct boot RTMR1 measurement with QEMU 10.0 or 10.1",
    )?;
    Ok(ovmf < OVMF_NAMED_BLOBS_VERSION)
}

/// Apply the setup-header patch only when OVMF measures the patched image.
fn maybe_patch_kernel(
    kernel_data: Vec<u8>,
    initrd_path: Option<&str>,
    mem_size: Option<u64>,
    acpi_data_size: u32,
    patch_header: bool,
) -> Result<Vec<u8>> {
    // Leave the kernel unchanged when OVMF would measure an image without QEMU's setup-header patch.
    if !patch_header {
        return Ok(kernel_data);
    }

    // QEMU patches the ramdisk fields whenever -initrd is given, even for a zero-byte file.
    // Guest memory size is only needed to compute the ramdisk placement address.
    let initrd = match initrd_path {
        Some(path) => {
            let mem_size =
                mem_size.context("Memory size is required to patch the kernel header")?;
            let size = u32::try_from(
                fs::metadata(path)
                    .context("Failed to stat initrd file")?
                    .len(),
            )
            .context("Initrd file too large")?;
            Some(InitrdPatch {
                size,
                mem_size,
                acpi_data_size,
            })
        }
        None => None,
    };

    // Patch the kernel header (and ramdisk fields when an initrd is provided).
    patch_kernel(&kernel_data, initrd).context("Failed to patch kernel")
}

fn build_rtmr1_direct_log(kernel_hash: Vec<u8>, separator_in_rtmr0: bool) -> Vec<Vec<u8>> {
    let mut rtmr1_log = vec![
        kernel_hash,
        measure_sha384(b"Calling EFI Application from Boot Option"),
    ];
    // OVMF measures the boot-services separator into RTMR0 before upstream 2024.11 and into RTMR1 starting with upstream 2024.11.
    if !separator_in_rtmr0 {
        rtmr1_log.push(measure_sha384(&[0x00, 0x00, 0x00, 0x00])); // Separator
    }
    rtmr1_log.push(measure_sha384(b"Exit Boot Services Invocation"));
    rtmr1_log.push(measure_sha384(b"Exit Boot Services Returned with Success"));
    rtmr1_log
}

pub(crate) fn measure_rtmr1_direct(
    kernel_path: &str,
    initrd_path: Option<&str>,
    mem_size: Option<u64>,
    acpi_data_size: u32,
    patch_header: bool,
    separator_in_rtmr0: bool,
) -> Result<Vec<u8>> {
    let kernel_data = fs::read(kernel_path).context("Failed to read kernel file")?;

    let kd = maybe_patch_kernel(
        kernel_data,
        initrd_path,
        mem_size,
        acpi_data_size,
        patch_header,
    )?;
    let kernel_hash = authenticode_sha384_hash(&kd).context("Failed to compute kernel hash")?;

    let rtmr1_log = build_rtmr1_direct_log(kernel_hash, separator_in_rtmr0);

    debug_print_log("RTMR1", &rtmr1_log);
    Ok(measure_log(&rtmr1_log))
}

/// OVMF releases before upstream 2025.08 append "initrd=initrd" to the kernel command line, while 2025.08 and later prefix it.
/// See: https://github.com/tianocore/edk2/commit/a2ac0fea49996ab484c1a8761c234cc354f5a760.
fn ovmf_appends_initrd_cmdline(ovmf_version: (u16, u8)) -> bool {
    ovmf_version < crate::OVMF_INITRD_PREFIX_VERSION
}

/// Measures RTMR2 for direct boot from file paths.
pub(crate) fn measure_rtmr2_direct(
    initrd_path: Option<&str>,
    kernel_cmdline: Option<&str>,
    ovmf_version: (u16, u8),
) -> Result<Vec<u8>> {
    // Reads our initrd file
    let initrd_data = initrd_path
        .map(fs::read)
        .transpose()
        .context("Failed to read initrd file")?
        // OVMF treats InitrdSize == 0 as absent for RTMR2 (no initrd=initrd or digest), unlike QEMU's presence-based kernel-header patching.
        .filter(|data| !data.is_empty());
    let kernel_cmdline = kernel_cmdline.unwrap_or("");

    let cmdline: String = if initrd_data.is_none() {
        kernel_cmdline.to_string()
    } else if ovmf_appends_initrd_cmdline(ovmf_version) {
        format!("{} initrd=initrd", kernel_cmdline)
    } else {
        format!("initrd=initrd {}", kernel_cmdline)
    };

    // Compute RTMR2 log
    let mut rtmr2_log = Vec::new();
    if !cmdline.is_empty() {
        rtmr2_log.push(crate::util::measure_cmdline(&cmdline));
    }
    if let Some(initrd_data) = initrd_data {
        rtmr2_log.push(measure_sha384(&initrd_data));
    }

    debug_print_log("RTMR2", &rtmr2_log);
    Ok(measure_log(&rtmr2_log))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe_kernel::synthetic_pe_kernel;
    use std::io::Write;
    use tempfile::NamedTempFile;

    const RAMDISK_IMAGE: std::ops::Range<usize> = 0x218..0x21c;
    const RAMDISK_SIZE: std::ops::Range<usize> = 0x21c..0x220;

    fn write_temp_initrd(content: &[u8]) -> NamedTempFile {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(content).unwrap();
        f
    }

    /// A kernel image whose setup header announces boot protocol 2.12, so QEMU's patch writes into it.
    fn protocol_2_12_kernel() -> Vec<u8> {
        let mut kernel = vec![0u8; 0x1000];
        kernel[0x206..0x208].copy_from_slice(&0x020c_u16.to_le_bytes());
        kernel
    }

    // The threshold is (2025, 8); 2025.02/2025.05 must still append, 2025.08+ must prefix.
    #[test]
    fn initrd_prefix_version_boundary_is_exactly_2025_08() {
        assert!(ovmf_appends_initrd_cmdline((2025, 2)));
        assert!(ovmf_appends_initrd_cmdline((2025, 5)));
        assert!(!ovmf_appends_initrd_cmdline((2025, 8)));
        assert!(!ovmf_appends_initrd_cmdline((2025, 11)));
    }

    #[test]
    fn measure_rtmr2_direct_prefix_and_append_produce_different_measurements() {
        let initrd_content = b"initrd content";
        let temp = write_temp_initrd(initrd_content);
        let initrd_path = Some(temp.path().to_str().expect("UTF-8 initrd path"));

        let cmdline: &str = "root=/dev/sda1 console=ttyS0";

        // The upstream stable 2025.08 release prepends "initrd=initrd".
        let result_prefix_upstream =
            measure_rtmr2_direct(initrd_path, Some(cmdline), (2025, 8)).unwrap();

        // Later upstream releases have the same behavior.
        let result_prefix_later_upstream =
            measure_rtmr2_direct(initrd_path, Some(cmdline), (2025, 11)).unwrap();

        // Earlier upstream release appends "initrd=initrd".
        let result_append_earlier_upstream =
            measure_rtmr2_direct(initrd_path, Some(cmdline), (2025, 2)).unwrap();

        let expected_log = vec![
            crate::util::measure_cmdline("initrd=initrd root=/dev/sda1 console=ttyS0"),
            measure_sha384(initrd_content),
        ];
        assert_eq!(
            result_prefix_upstream,
            measure_log(&expected_log),
            "prefix path produced unexpected RTMR2"
        );
        assert_eq!(
            result_prefix_later_upstream, result_prefix_upstream,
            "later upstream release should preserve the upstream prefix behavior"
        );

        // Verify append result matches expected cmdline "root=/dev/sda1 console=ttyS0 initrd=initrd".
        let expected_log_append = vec![
            crate::util::measure_cmdline("root=/dev/sda1 console=ttyS0 initrd=initrd"),
            measure_sha384(initrd_content),
        ];
        assert_eq!(
            result_append_earlier_upstream,
            measure_log(&expected_log_append),
            "append path produced unexpected RTMR2"
        );

        // Prefix-path OVMF with empty or omitted cmdline produces "initrd=initrd ".
        let result_prefix_empty_cmdline =
            measure_rtmr2_direct(initrd_path, Some(""), (2025, 8)).unwrap();
        let result_prefix_omitted_cmdline =
            measure_rtmr2_direct(initrd_path, None, (2025, 8)).unwrap();

        // Append-path OVMF with empty or omitted cmdline produces " initrd=initrd".
        let result_append_empty = measure_rtmr2_direct(initrd_path, Some(""), (2025, 2)).unwrap();
        let result_append_omitted = measure_rtmr2_direct(initrd_path, None, (2025, 2)).unwrap();

        let expected_prefix_empty = vec![
            crate::util::measure_cmdline("initrd=initrd "),
            measure_sha384(initrd_content),
        ];
        let expected_append_empty = vec![
            crate::util::measure_cmdline(" initrd=initrd"),
            measure_sha384(initrd_content),
        ];
        assert_eq!(
            result_prefix_empty_cmdline,
            measure_log(&expected_prefix_empty),
            "prefix path with empty cmdline produced unexpected RTMR2"
        );
        assert_eq!(
            result_prefix_omitted_cmdline, result_prefix_empty_cmdline,
            "omitted cmdline should match empty cmdline for prefix path"
        );
        assert_eq!(
            result_append_empty,
            measure_log(&expected_append_empty),
            "append path with empty cmdline produced unexpected RTMR2"
        );
        assert_eq!(
            result_append_omitted, result_append_empty,
            "omitted cmdline should match empty cmdline for append path"
        );
    }

    #[test]
    fn measure_rtmr2_direct_without_initrd_measures_only_unmodified_cmdline() {
        // Check both sides of the OVMF version boundary to catch whitespace trimming or rewriting of a caller-supplied initrd argument.
        for ovmf_version in [(2025, 2), (2025, 5), (2025, 8), (2025, 11)] {
            for cmdline in [
                None,
                Some(""),
                Some(" "),
                Some("root=/dev/sda1 console=ttyS0"),
                Some("initrd=custom  "),
            ] {
                let result = measure_rtmr2_direct(None, cmdline, ovmf_version).unwrap();
                let expected = match cmdline {
                    None | Some("") => vec![0u8; 48],
                    Some(text) => measure_log(&[crate::util::measure_cmdline(text)]),
                };
                assert_eq!(result, expected);
            }
        }
    }

    #[test]
    fn measure_rtmr2_direct_empty_initrd_matches_absent_initrd() {
        // A supplied zero-byte initrd file must neither add an initrd event nor change the command line on either side of the OVMF version boundary.
        let initrd = write_temp_initrd(b"");
        let initrd_path = initrd.path().to_str().expect("UTF-8 initrd path");
        for ovmf_version in [(2025, 2), (2025, 5), (2025, 8), (2025, 11)] {
            for cmdline in [
                None,
                Some(""),
                Some(" "),
                Some("root=/dev/sda1 console=ttyS0"),
            ] {
                let result =
                    measure_rtmr2_direct(Some(initrd_path), cmdline, ovmf_version).unwrap();
                let expected = measure_rtmr2_direct(None, cmdline, ovmf_version).unwrap();
                assert_eq!(result, expected);
            }
        }
    }

    #[test]
    fn measure_rtmr2_direct_errors_when_supplied_initrd_is_unreadable() {
        // A failed initrd file read must not be treated as an omitted initrd or a successfully read empty file.
        let err = measure_rtmr2_direct(Some("/nonexistent-initrd"), None, (2025, 5)).unwrap_err();
        assert!(format!("{err:#}").contains("Failed to read initrd file"));
    }

    #[test]
    fn measured_kernel_patch_policy_matches_qemu_and_ovmf_boundaries() {
        // Before QEMU 10.0, OVMF measures the patched kernel because QEMU exposes it only through predefined fw_cfg entries.
        // With QEMU 10.0 and 10.1, OVMF 2025.02 and later prefer the unpatched etc/boot/kernel file, while older OVMF measures the patched image from predefined fw_cfg entries.
        // From QEMU 10.2 onward, the kernel image from predefined fw_cfg entries is also unpatched for Intel TDX guests.
        let cases = [
            ((9, 2), (2024, 11), true),
            ((9, 2), (2025, 2), true),
            ((9, 2), (2025, 11), true),
            ((10, 0), (2024, 11), true),
            ((10, 0), (2025, 2), false),
            ((10, 0), (2025, 11), false),
            ((10, 1), (2024, 11), true),
            ((10, 1), (2025, 2), false),
            ((10, 1), (2025, 11), false),
            ((10, 2), (2024, 11), false),
            ((10, 2), (2025, 2), false),
            ((10, 2), (2025, 11), false),
            ((11, 0), (2024, 11), false),
            ((11, 0), (2025, 2), false),
            ((11, 0), (2025, 11), false),
        ];

        for (qemu_release, ovmf_version, expected_patched) in cases {
            assert_eq!(
                measured_kernel_is_patched(qemu_release, Some(ovmf_version)).unwrap(),
                expected_patched,
                "unexpected patch decision for QEMU {qemu_release:?} and OVMF {ovmf_version:?}"
            );
        }
    }

    #[test]
    fn patch_kernel_low_memory_boundary() {
        let mut kernel = vec![0; 0x1000];
        kernel[0x206..0x208].copy_from_slice(&0x20c_u16.to_le_bytes());
        kernel[0x236..0x238].copy_from_slice(&0x40_u16.to_le_bytes());

        for (memory_size, expected_initrd_addr) in [
            (QEMU_LOWMEM_THRESHOLD - 1, 0xaffd_6000_u32),
            (QEMU_LOWMEM_THRESHOLD, 0x7ffd_6000_u32),
            (QEMU_LOWMEM_THRESHOLD + 1, 0x7ffd_6000_u32),
        ] {
            let patched = patch_kernel(
                &kernel,
                Some(InitrdPatch {
                    size: 0x1000,
                    mem_size: memory_size,
                    acpi_data_size: 0x28000,
                }),
            )
            .unwrap();
            let initrd_addr = u32::from_le_bytes(patched[0x218..0x21c].try_into().unwrap());
            assert_eq!(initrd_addr, expected_initrd_addr);
        }
    }

    #[test]
    fn patch_kernel_small_memory_boundaries() {
        let mut kernel = vec![0; 0x1000];
        kernel[0x206..0x208].copy_from_slice(&0x20c_u16.to_le_bytes());
        kernel[0x236..0x238].copy_from_slice(&0x40_u16.to_le_bytes());
        let initrd = write_temp_initrd(&[1]);
        let initrd_path = Some(initrd.path().to_str().expect("UTF-8 initrd path"));

        // QEMU's PC_FW_DATA reserves exactly 160 KiB (0x28000 bytes) at the top of low RAM: 128 KiB for ACPI tables and 32 KiB for other BIOS data.
        let acpi_size = 0x28000_u32;

        // Vary only the guest RAM size while keeping the kernel, one-byte initrd, firmware budget, and QEMU version fixed.
        let patch_with_memory = |memory_size| {
            maybe_patch_kernel(
                kernel.clone(),
                initrd_path,
                Some(u64::from(memory_size)),
                acpi_size,
                true,
            )
        };

        // Below 160 KiB, subtracting the firmware reservation would underflow.
        for memory_size in [0, acpi_size - 1] {
            let err = patch_with_memory(memory_size).unwrap_err();
            assert!(format!("{err:#}").contains("insufficient memory"));
        }

        // At exactly 160 KiB, the reservation fits but subtracting one from zero would underflow.
        let err = patch_with_memory(acpi_size).unwrap_err();
        assert!(format!("{err:#}").contains("insufficient memory"));

        // With one or two bytes left, the placement limit exists but the one-byte initrd is too large.
        for memory_size in [acpi_size + 1, acpi_size + 2] {
            let err = patch_with_memory(memory_size).unwrap_err();
            assert!(format!("{err:#}").contains("initrd is too large"));
        }

        // With three bytes left, the one-byte initrd passes the size check and its address rounds down to zero.
        let patched = patch_with_memory(acpi_size + 3).unwrap();
        assert_eq!(
            u32::from_le_bytes(patched[0x218..0x21c].try_into().unwrap()),
            0
        );
        assert_eq!(
            u32::from_le_bytes(patched[0x21c..0x220].try_into().unwrap()),
            1
        );

        // With more room, the initrd address rounds down to a nonzero 4 KiB boundary.
        let patched = patch_kernel(
            &kernel,
            Some(InitrdPatch {
                size: 0x1000,
                mem_size: (acpi_size + 0x2002).into(),
                acpi_data_size: acpi_size,
            }),
        )
        .unwrap();
        assert_eq!(
            u32::from_le_bytes(patched[0x218..0x21c].try_into().unwrap()),
            0x1000
        );

        // Without an initrd, placement is skipped; a zero-byte initrd still checks available memory.
        assert!(patch_kernel(&kernel, None).is_ok());
        let empty_initrd_err = patch_kernel(
            &kernel,
            Some(InitrdPatch {
                size: 0,
                mem_size: 0,
                acpi_data_size: acpi_size,
            }),
        )
        .unwrap_err();
        assert!(format!("{empty_initrd_err:#}").contains("insufficient memory"));
    }

    #[test]
    fn maybe_patch_kernel_without_initrd_preserves_ramdisk_fields() {
        let mut kernel = synthetic_pe_kernel();
        // Set LOADED_HIGH in loadflags so QEMU uses the 0x10000/0x20000 high-load addresses.
        kernel[0x211] = 0x01;
        // Seed ramdisk_image and ramdisk_size with nonzero sentinels to detect unwanted writes.
        kernel[RAMDISK_IMAGE].copy_from_slice(&[1, 2, 3, 4]);
        kernel[RAMDISK_SIZE].copy_from_slice(&[5, 6, 7, 8]);

        // These expectations mirror QEMU's x86_load_linux: https://github.com/qemu/qemu/blob/v9.2.0/hw/i386/x86-common.c.
        let patched = maybe_patch_kernel(kernel, None, None, 0x28000, true).unwrap();
        assert_eq!(&patched[RAMDISK_IMAGE], &[1, 2, 3, 4]);
        assert_eq!(&patched[RAMDISK_SIZE], &[5, 6, 7, 8]);
        assert_eq!(patched[0x210], 0xb0);
        assert_eq!(patched[0x211], 0x81);
        assert_eq!(&patched[0x224..0x228], &0xfe00_u32.to_le_bytes());
        assert_eq!(&patched[0x228..0x22c], &0x20000_u32.to_le_bytes());
    }

    #[test]
    fn maybe_patch_kernel_supplied_initrd_patches_ramdisk_fields_including_zero_size() {
        let mut kernel = synthetic_pe_kernel();
        // Select protocol 2.03 so initrd_addr_max, rather than xloadflags, controls placement.
        kernel[0x206..0x208].copy_from_slice(&0x203_u16.to_le_bytes());
        // Nonzero ramdisk_image/ramdisk_size sentinels must be overwritten, even for an empty initrd.
        kernel[RAMDISK_IMAGE].copy_from_slice(&[1, 2, 3, 4]);
        kernel[RAMDISK_SIZE].copy_from_slice(&[5, 6, 7, 8]);
        // Set initrd_addr_max explicitly to pin the page-aligned addresses asserted below.
        kernel[0x22c..0x230].copy_from_slice(&0x37ffffff_u32.to_le_bytes());

        for (size, expected_addr) in [(0u32, 0x37fff000_u32), (4096, 0x37ffe000)] {
            let initrd = write_temp_initrd(&vec![0u8; size as usize]);
            let initrd_path = Some(initrd.path().to_str().expect("UTF-8 initrd path"));
            let patched = maybe_patch_kernel(
                kernel.clone(),
                initrd_path,
                Some(0xb000_0000),
                0x28000,
                true,
            )
            .unwrap();
            assert_eq!(
                &patched[RAMDISK_IMAGE],
                &expected_addr.to_le_bytes(),
                "ramdisk address for a {size}-byte initrd"
            );
            assert_eq!(
                &patched[RAMDISK_SIZE],
                &size.to_le_bytes(),
                "ramdisk size for a {size}-byte initrd"
            );
        }
    }

    #[test]
    fn maybe_patch_kernel_requires_guest_memory_for_empty_initrd() {
        let initrd = write_temp_initrd(b"");
        let initrd_path = Some(initrd.path().to_str().expect("UTF-8 initrd path"));
        let error = maybe_patch_kernel(synthetic_pe_kernel(), initrd_path, None, 0x28000, true)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Memory size is required to patch the kernel header"
        );
    }

    #[test]
    fn maybe_patch_kernel_rejects_empty_initrd_for_old_protocol() {
        let mut kernel = synthetic_pe_kernel();
        // A zero version models a pre-2.00 kernel, which cannot accept an initrd.
        kernel[0x206..0x208].fill(0);
        // Clear LOADED_HIGH in loadflags to keep the simulated legacy header consistent.
        kernel[0x211] = 0;
        let initrd = write_temp_initrd(b"");
        let initrd_path = Some(initrd.path().to_str().expect("UTF-8 initrd path"));
        let error = maybe_patch_kernel(kernel.clone(), initrd_path, Some(0xb000_0000), 0, true)
            .unwrap_err();
        assert!(format!("{error:#}").contains("the kernel image is too old for ramdisk"));
        assert!(maybe_patch_kernel(kernel, None, None, 0, true).is_ok());
    }

    #[test]
    fn maybe_patch_kernel_respects_ovmf_version_for_qemu_10_0() {
        let kernel = vec![1u8, 2, 3, 4];
        // The unpatched path needs neither a readable initrd nor a memory size.
        let out = maybe_patch_kernel(
            kernel.clone(),
            Some("/nonexistent"),
            None,
            0,
            measured_kernel_is_patched((10, 0), Some((2025, 2))).unwrap(),
        )
        .unwrap();
        assert_eq!(out, kernel);

        // The same QEMU release needs memory with an older OVMF.
        let err = maybe_patch_kernel(
            kernel,
            Some("/nonexistent"),
            None,
            0,
            measured_kernel_is_patched((10, 0), Some((2024, 11))).unwrap(),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "Memory size is required to patch the kernel header"
        );
    }

    #[test]
    fn unpatched_kernel_skips_initrd_and_memory_checks() {
        // Deliberately too short to patch.
        let kernel = vec![1u8, 2, 3, 4];
        for initrd_path in [None, Some("/nonexistent")] {
            let out = maybe_patch_kernel(kernel.clone(), initrd_path, None, 0, false).unwrap();
            assert_eq!(out, kernel);
        }
    }

    #[test]
    fn direct_runtime_rtmr1_extends_the_qemu9_patched_kernel_digest() {
        let mut kernel = synthetic_pe_kernel();
        // Set LOADED_HIGH in loadflags so QEMU uses the 0x10000/0x20000 high-load addresses.
        kernel[0x211] = 0x01;
        let mut kernel_file = NamedTempFile::new().unwrap();
        kernel_file.write_all(&kernel).unwrap();
        let kernel_path = kernel_file.path().to_str().expect("UTF-8 kernel path");
        let empty_initrd = write_temp_initrd(b"");
        let initrd_path = empty_initrd.path().to_str().expect("UTF-8 initrd path");

        // Build the expected QEMU 9 patched header bytes directly instead of calling maybe_patch_kernel.
        kernel[0x210] = 0xb0;
        kernel[0x211] = 0x81;
        kernel[0x224..0x228].copy_from_slice(&0xfe00_u32.to_le_bytes());
        kernel[0x228..0x22c].copy_from_slice(&0x20000_u32.to_le_bytes());
        kernel[RAMDISK_IMAGE].copy_from_slice(&0x7000_u32.to_le_bytes());

        // Use the directly computed kernel digest to check that the RTMR1 entry point extends it before the EFI events.
        let expected_events = [
            authenticode_sha384_hash(&kernel).unwrap(),
            measure_sha384(b"Calling EFI Application from Boot Option"),
            measure_sha384(&[0u8; 4]),
            measure_sha384(b"Exit Boot Services Invocation"),
            measure_sha384(b"Exit Boot Services Returned with Success"),
        ];
        let measured = measure_rtmr1_direct(
            kernel_path,
            Some(initrd_path),
            Some(0x30000),
            0x28000,
            true,
            false,
        )
        .unwrap();
        assert_eq!(measured, measure_log(&expected_events));
    }

    #[test]
    fn maybe_patch_kernel_differs_between_qemu_10_1_and_10_2_with_ovmf_before_2025_02() {
        let initrd = write_temp_initrd(&[0u8; 4096]);
        let initrd_path = Some(initrd.path().to_str().unwrap());
        let kernel = protocol_2_12_kernel();
        let ovmf = (2024, 11);

        let on_10_1 = maybe_patch_kernel(
            kernel.clone(),
            initrd_path,
            Some(0x8000_0000),
            0x28000,
            measured_kernel_is_patched((10, 1), Some(ovmf)).unwrap(),
        )
        .unwrap();
        let on_10_2 = maybe_patch_kernel(
            kernel.clone(),
            initrd_path,
            Some(0x8000_0000),
            0x28000,
            measured_kernel_is_patched((10, 2), Some(ovmf)).unwrap(),
        )
        .unwrap();

        // QEMU 10.1 patches the header (type_of_loader = Qemu v0, the initrd's size), 10.2 does not.
        assert_eq!(on_10_1[0x210], 0xb0);
        assert_eq!(on_10_1[0x21C..0x220], 4096_u32.to_le_bytes());
        assert_eq!(on_10_2, kernel);
        assert_ne!(on_10_1, on_10_2);
    }

    #[test]
    fn direct_rtmr1_log_omits_separator_when_measured_in_rtmr0() {
        // Use a synthetic kernel digest to test event ordering independently of kernel loading and patching.
        let kernel_hash = measure_sha384(b"kernel");
        let mut expected = vec![
            kernel_hash.clone(),
            measure_sha384(b"Calling EFI Application from Boot Option"),
            measure_sha384(&[0u8; 4]),
            measure_sha384(b"Exit Boot Services Invocation"),
            measure_sha384(b"Exit Boot Services Returned with Success"),
        ];

        assert_eq!(
            build_rtmr1_direct_log(kernel_hash.clone(), false),
            expected,
            "the boot-services separator belongs after the EFI application marker"
        );

        // Remove the separator at its expected position so the RTMR0 case must preserve every other RTMR1 event in order.
        expected.remove(2);
        assert_eq!(
            build_rtmr1_direct_log(kernel_hash, true),
            expected,
            "only the boot-services separator should be omitted from RTMR1"
        );
    }

    #[test]
    fn pre_2024_11_direct_rtmr1_replays_live_td_event_log() {
        // Live OVMF 2024.02-3+tdx1.0 TD tdeventlog captured in virtee/tdx-measure#52:
        // kernel PE Authenticode digest (Entry 12) followed by EFI action events without a separator.
        let kernel_digest = hex::decode(
            "b26d6a43babd6051f0e73c594a1a4b7e6d9e54769e375233c42f7612b1d324b2e3ece599e6cbf5e377af1439f333f983",
        )
        .unwrap();
        let log = build_rtmr1_direct_log(kernel_digest, true);
        assert_eq!(log.len(), 4);
        assert_eq!(
            hex::encode(measure_log(&log)),
            "80afb8f7c8dc5ad12658d8fd4660c355cd25aaa054272233f6c08af9584d760098ac8d1ed589ff159bb1f7966a10f661",
            "pre-2024.11 direct RTMR1 must reproduce the live TD capture"
        );
    }
}
