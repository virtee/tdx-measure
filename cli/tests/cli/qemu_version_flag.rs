// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! CLI-level tests for `--qemu-version` validation.
//!
//! These focus on argument validation and do not require KVM or Docker.

use super::helpers::{run, run_full, run_with_metadata};

/// `--platform-only` does not require `--qemu-version` or `--distribution`.
/// It may fail for unrelated reasons (missing OVMF fixture) but NOT on version validation.
#[test]
fn platform_only_does_not_require_qemu_version() {
    let out = run(&["--ovmf-version", "edk2-stable202502"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("--distribution or --qemu-version is required"),
        "--platform-only should not demand QEMU version; stderr: {stderr}",
    );
}

/// Full direct-boot measurement without `--qemu-version` and without `--distribution` is rejected.
#[test]
fn full_measurement_without_qemu_version_or_distribution_is_rejected() {
    let out = run_full(&[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "expected failure, got success");
    assert!(
        stderr.contains("--distribution or --qemu-version is required for direct boot"),
        "stderr missing requirement message: {stderr}",
    );
}

/// An explicit official `--qemu-version` does not require `--distribution`.
#[test]
fn explicit_qemu_version_does_not_require_distribution() {
    let out = run_full(&[
        "--qemu-version",
        "10.2.1",
        "--ovmf-version",
        "edk2-stable202502",
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("--distribution or --qemu-version is required"),
        "explicit version should satisfy the requirement: {stderr}",
    );
    assert!(
        !stderr.contains("is invalid"),
        "official release version should be accepted: {stderr}",
    );
}

/// An unparseable `--qemu-version` is rejected before any measurement is attempted.
#[test]
fn invalid_qemu_version_is_rejected() {
    for version in ["bogus-not-a-version", ""] {
        let out = run_full(&["--qemu-version", version]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "expected failure for '{version}'");
        assert!(
            stderr.contains("is invalid"),
            "stderr missing rejection message for '{version}': {stderr}",
        );
    }
}

/// A distribution package version is rejected with a hint to pass its upstream QEMU release instead.
#[test]
fn distribution_package_qemu_version_is_rejected() {
    let out = run_full(&[
        "--qemu-version",
        "1:10.2.1+ds-1ubuntu4",
        "--distribution",
        "ubuntu:26.04",
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "expected failure, got success");
    assert!(
        stderr.contains("official QEMU release version") && stderr.contains("10.2.1"),
        "stderr missing upstream-version hint: {stderr}",
    );
}

/// RTMR1 needs the QEMU minor version to select the measured kernel.
#[test]
fn rtmr1_rejects_major_only_qemu_version_before_checking_boot_files() {
    let directory = tempfile::tempdir().unwrap();
    let metadata = directory.path().join("metadata.json");
    std::fs::write(&metadata, r#"{"direct":{}}"#).unwrap();

    let out = run_with_metadata(
        &metadata,
        &["--measurements", "rtmr1"],
        &["--qemu-version", "10"],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "expected failure, got success");
    assert!(
        stderr.contains("is invalid"),
        "stderr missing rejection message: {stderr}",
    );
    assert!(!stderr.contains("direct.kernel"), "{stderr}");
    assert!(!stderr.contains("direct.initrd"), "{stderr}");
}

/// A QEMU release is enough for `--create-acpi-tables` to reach metadata validation without starting a Docker build.
#[test]
fn create_acpi_tables_with_a_qemu_version_reaches_metadata_validation() {
    let directory = tempfile::tempdir().unwrap();
    let metadata = directory.path().join("metadata.json");
    std::fs::write(&metadata, "{}").unwrap();

    let out = run_with_metadata(
        &metadata,
        &["--measurements", "rtmr0"],
        &[
            "--qemu-version",
            "10.2.1",
            "--ovmf-version",
            "edk2-stable202502",
            "--create-acpi-tables",
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "expected failure, got success");
    assert!(
        stderr.contains("Error calculating RTMR0: provide in metadata.json: boot_config.bios"),
        "{stderr}"
    );
}
