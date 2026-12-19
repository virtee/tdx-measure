// SPDX-License-Identifier: Apache-2.0

//! Direct-boot RTMR1 regression test against independently verified digests.
//!
//! The kernel is Ubuntu's signed `vmlinuz-6.17.0-40-generic` (sha256 `745a5057...`), fetched by `tests/fetch_kernel.sh`.
//! The expected RTMR1 values were not computed by this crate:
//!
//! - `UNPATCHED` is RTMR[1] read from a real TD (its quote and its CCEL agree) that booted this kernel directly with QEMU `1:10.1.0+ds-5ubuntu2.6` and `ovmf 2025.02-8ubuntu3`, on a Xeon Gold 6542Y.
//! - `PATCHED` is RTMR[1] for the same kernel with QEMU's setup-header patch for a 3200000-byte initrd and 0xb0000000 bytes of memory, measured by an independent Python implementation (its own Authenticode hash and its own port of `x86_load_linux` in QEMU's `hw/i386/x86-common.c`), which also gives `UNPATCHED` for the unpatched file.
//!
//! The patch depends on the initrd's size, not its contents, so the initrd here is a file of zeros of that size; RTMR1 does not hash it.

use std::io::Write;
use std::path::{Path, PathBuf};

use tdx_measure::Machine;

const UNPATCHED: &str = "861958e9209f9198d7cfed7dda80e173836890777c79a8016cdbb3ec283891e1f2ed9b2ec78db7fc2e7dbe1a280e8748";
const PATCHED: &str = "db706408460758382bbd342aefeb73c99dc919562b698809b45e74c5fd51bd14924fd5429dc7c8488438336787aa67f1";
const INITRD_SIZE: usize = 3_200_000;

fn kernel() -> PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("direct-boot-kernel")
        .join("vmlinuz");
    assert!(
        path.is_file(),
        "{} is missing: run tests/fetch_kernel.sh",
        path.display()
    );
    path
}

/// RTMR1 of a direct boot of the fixture kernel, as `--runtime-only` measures it.
fn rtmr1(qemu_release: (u32, u32), ovmf_version: (u16, u8)) -> String {
    let kernel = kernel();
    let mut initrd = tempfile::NamedTempFile::new().expect("create initrd");
    initrd
        .write_all(&vec![0u8; INITRD_SIZE])
        .expect("write initrd");
    let machine = Machine::builder()
        .cpu_count(1)
        .memory_size(0)
        .firmware("")
        .kernel_cmdline("")
        .acpi_tables("")
        .rsdp("")
        .table_loader("")
        .boot_order("")
        .path_boot_xxxx("")
        .direct_boot(true)
        .metadata_path(Path::new(""))
        .create_acpi_table(false)
        .kernel(kernel.to_str().unwrap())
        .initrd(initrd.path().to_str().unwrap())
        .ovmf_version(ovmf_version)
        .qemu_release(qemu_release)
        .build();
    let measurements = machine.measure_runtime().expect("measure RTMR1");
    hex::encode(measurements.rtmr1)
}

#[test]
fn rtmr1_matches_a_real_td_with_qemu_10_1_and_ovmf_2025_02() {
    assert_eq!(rtmr1((10, 1), (2025, 2)), UNPATCHED);
}

#[test]
fn rtmr1_is_patched_with_qemu_10_1_and_ovmf_2024_11() {
    assert_eq!(rtmr1((10, 1), (2024, 11)), PATCHED);
}

#[test]
fn rtmr1_is_unpatched_with_qemu_10_2_and_ovmf_2024_11() {
    assert_eq!(rtmr1((10, 2), (2024, 11)), UNPATCHED);
}

#[test]
fn rtmr1_is_patched_with_qemu_9_2() {
    assert_eq!(rtmr1((9, 2), (2025, 2)), PATCHED);
}
