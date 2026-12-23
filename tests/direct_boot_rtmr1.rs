// SPDX-License-Identifier: Apache-2.0

//! Direct-boot RTMR1 regression test against independently verified digests.

#[path = "support/direct_boot_kernel.rs"]
mod fixture;

use fixture::{PATCHED, UNPATCHED};
use std::path::Path;
use tdx_measure::{BootMode, Machine};

/// Measure only RTMR1 for a direct boot of the fixture kernel.
fn rtmr1(qemu_release: (u32, u32), ovmf_version: (u16, u8)) -> String {
    let kernel = fixture::kernel(Path::new(env!("CARGO_MANIFEST_DIR")));
    let initrd = fixture::initrd();
    let machine = Machine::builder()
        .memory_size(fixture::MEMORY_SIZE)
        .boot_mode(BootMode::Direct)
        .metadata_path(Path::new(""))
        .create_acpi_table(false)
        .kernel(kernel.to_str().unwrap())
        .initrd(initrd.path().to_str().unwrap())
        .ovmf_version(ovmf_version)
        .qemu_release(qemu_release)
        .build();
    hex::encode(machine.measure_rtmr1().expect("measure RTMR1"))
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
