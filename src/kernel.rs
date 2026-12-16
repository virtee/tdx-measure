/*
 * Copyright (c) 2025 Phala Network
 * Copyright (c) 2025 Tinfoil Inc
 * SPDX-License-Identifier: Apache-2.0
 */
use crate::{
    measure_log, measure_sha384, util::authenticode_sha384_hash, util::debug_print_log,
    QEMU_NO_KERNEL_PATCH_VERSION,
};
use anyhow::{bail, Context, Result};
use fs_err as fs;

/// Patches the kernel image as qemu does.
fn patch_kernel(
    kernel_data: &[u8],
    initrd_size: u32,
    mem_size: u64,
    acpi_data_size: u32,
) -> Result<Vec<u8>> {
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

    if initrd_size > 0 {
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

        let lowmem = if mem_size < 0xb0000000 {
            0xb0000000
        } else {
            0x80000000
        };
        let below_4g_mem_size = if mem_size >= lowmem {
            lowmem as u32
        } else {
            mem_size as u32
        };

        if initrd_max >= below_4g_mem_size - acpi_data_size {
            initrd_max = below_4g_mem_size - acpi_data_size - 1;
        }
        if initrd_size >= initrd_max {
            bail!("initrd is too large");
        }

        let initrd_addr = (initrd_max - initrd_size) & !4095;
        kd[0x218..0x21C].copy_from_slice(&initrd_addr.to_le_bytes());
        kd[0x21C..0x220].copy_from_slice(&initrd_size.to_le_bytes());
    }
    Ok(kd)
}

/// QEMU releases before 10.0 patch the kernel header during direct boot; 10.0 and later do not.
fn qemu_patches_kernel_header(qemu_release: (u32, u32)) -> bool {
    qemu_release < QEMU_NO_KERNEL_PATCH_VERSION
}

/// Measures a QEMU-patched TDX kernel image from file paths (for direct boot).
/// Optionally patches the kernel image based on the QEMU release.
fn maybe_patch_kernel(
    kernel_data: Vec<u8>,
    initrd_path: &str,
    mem_size: u64,
    acpi_data_size: u32,
    qemu_release: (u32, u32),
) -> Result<Vec<u8>> {
    // Check if the kernel needs to be patched based on the QEMU release.
    if !qemu_patches_kernel_header(qemu_release) {
        return Ok(kernel_data);
    }

    // Determine the size of the initrd file.
    let initrd_size = u32::try_from(
        fs::metadata(initrd_path)
            .context("Failed to stat initrd file")?
            .len(),
    )
    .context("Initrd file too large")?;

    // Patch the kernel with the initrd size, memory size, and ACPI data size.
    patch_kernel(&kernel_data, initrd_size, mem_size, acpi_data_size)
        .context("Failed to patch kernel")
}

pub(crate) fn measure_rtmr1_direct(
    kernel_path: &str,
    initrd_path: &str,
    mem_size: u64,
    acpi_data_size: u32,
    qemu_release: (u32, u32),
) -> Result<Vec<u8>> {
    let kernel_data = fs::read(kernel_path).context("Failed to read kernel file")?;

    let kd = maybe_patch_kernel(
        kernel_data,
        initrd_path,
        mem_size,
        acpi_data_size,
        qemu_release,
    )?;
    let kernel_hash = authenticode_sha384_hash(&kd).context("Failed to compute kernel hash")?;

    // Compute RTMR1 log
    let rtmr1_log = vec![
        kernel_hash,
        measure_sha384(b"Calling EFI Application from Boot Option"),
        measure_sha384(&[0x00, 0x00, 0x00, 0x00]), // Separator
        measure_sha384(b"Exit Boot Services Invocation"),
        measure_sha384(b"Exit Boot Services Returned with Success"),
    ];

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
    initrd_path: &str,
    kernel_cmdline: &str,
    ovmf_version: (u16, u8),
) -> Result<Vec<u8>> {
    // Reads our initrd file
    let initrd_data = fs::read(initrd_path).context("Failed to read initrd file")?;

    let cmdline: String = if ovmf_appends_initrd_cmdline(ovmf_version) {
        format!("{} initrd=initrd", kernel_cmdline)
    } else {
        format!("initrd=initrd {}", kernel_cmdline)
    };

    // Compute RTMR2 log
    let rtmr2_log = vec![
        crate::util::measure_cmdline(&cmdline),
        measure_sha384(&initrd_data),
    ];

    debug_print_log("RTMR2", &rtmr2_log);
    Ok(measure_log(&rtmr2_log))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn write_temp_initrd(content: &[u8]) -> NamedTempFile {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(content).unwrap();
        f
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
        let initrd_path = temp.path().to_str().unwrap();

        let cmdline: &str = "root=/dev/sda1 console=ttyS0";

        // The upstream stable 2025.08 release prepends "initrd=initrd".
        let result_prefix_upstream = measure_rtmr2_direct(initrd_path, cmdline, (2025, 8)).unwrap();

        // Later upstream releases have the same behavior.
        let result_prefix_later_upstream =
            measure_rtmr2_direct(initrd_path, cmdline, (2025, 11)).unwrap();

        // Earlier upstream release appends "initrd=initrd".
        let result_append_earlier_upstream =
            measure_rtmr2_direct(initrd_path, cmdline, (2025, 2)).unwrap();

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

        // Prefix-path OVMF with empty cmdline produces "initrd=initrd ".
        let result_prefix_empty_cmdline = measure_rtmr2_direct(initrd_path, "", (2025, 8)).unwrap();

        // Append-path OVMF with empty cmdline produces " initrd=initrd".
        let result_append_empty = measure_rtmr2_direct(initrd_path, "", (2025, 2)).unwrap();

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
            result_append_empty,
            measure_log(&expected_append_empty),
            "append path with empty cmdline produced unexpected RTMR2"
        );
    }

    #[test]
    fn qemu_patches_kernel_header_before_version_10() {
        assert!(qemu_patches_kernel_header((9, 2)));
        assert!(!qemu_patches_kernel_header((10, 0)));
        assert!(!qemu_patches_kernel_header((10, 1)));
        assert!(!qemu_patches_kernel_header((10, 2)));
        assert!(!qemu_patches_kernel_header((11, 0)));
    }

    #[test]
    fn maybe_patch_kernel_skips_patch_for_qemu_10_and_later() {
        let kernel = vec![1u8, 2, 3, 4];
        // QEMU 10.0 and later returns the kernel unchanged without touching the initrd path.
        let out = maybe_patch_kernel(kernel.clone(), "/nonexistent", 0, 0, (10, 0)).unwrap();
        assert_eq!(out, kernel);
    }
}
