// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! CLI-level tests for `--qemu-version` validation.
//!
//! These focus on argument validation and do not require KVM.
//! Some invocations may attempt to spawn Docker (e.g. archive-tip resolution for `--qemu-version ""`), but assertions only cover the validation/error messages.

use super::helpers::{run, run_full, run_with_metadata};

/// `--qemu-version ""` without `--distribution` is rejected.
#[test]
fn empty_qemu_version_without_distribution_is_rejected() {
    let out = run_full(&["--qemu-version", ""]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "expected failure, got success");
    assert!(
        stderr.contains("--distribution is required when --qemu-version is empty"),
        "stderr missing distribution-required message: {stderr}",
    );
}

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
    assert!(
        !stderr.contains("--distribution is required when --qemu-version is empty"),
        "--platform-only should not trigger archive-tip validation; stderr: {stderr}",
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

/// `--qemu-version ""` with `--platform-only` (no `--create-acpi-tables`) skips version resolution entirely.
#[test]
fn platform_only_with_explicit_empty_qemu_version_skips_validation() {
    let out = run(&["--qemu-version", "", "--ovmf-version", "edk2-stable202502"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("--distribution is required when --qemu-version is empty"),
        "--platform-only should skip archive-tip validation; stderr: {stderr}",
    );
}

/// `--qemu-version ""` with `--distribution` does not trigger the archive-tip validation error, since `--distribution` alone already satisfies it.
#[test]
fn empty_qemu_version_with_distribution_is_accepted() {
    let out = run_full(&["--qemu-version", "", "--distribution", "ubuntu:26.04"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("--distribution is required when --qemu-version is empty"),
        "--distribution alone should satisfy the archive-tip requirement; stderr: {stderr}",
    );
    assert!(
        !stderr.contains("Error calculating "),
        "placeholder metadata should pass CLI file validation; stderr: {stderr}",
    );
}

/// RTMR1 alone cannot use QEMU package overrides that require ACPI generation.
#[test]
fn rtmr1_archive_tip_error_suggests_only_usable_flags() {
    let out = run_full(&["--measurements", "rtmr1", "--qemu-version", ""]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("--distribution"), "{stderr}");
    assert!(stderr.contains("--qemu-version 10.2"), "{stderr}");
    assert!(!stderr.contains("--qemu-source"), "{stderr}");
    assert!(!stderr.contains("--qemu-base-image"), "{stderr}");
}

/// An explicit non-empty `--qemu-version` does not require `--distribution`.
#[test]
fn explicit_qemu_version_does_not_require_distribution() {
    let out = run_full(&[
        "--qemu-version",
        "1:10.2.1+ds-1ubuntu4",
        "--ovmf-version",
        "edk2-stable202502",
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("--distribution is required"),
        "explicit version should not demand --distribution: {stderr}",
    );
    assert!(
        !stderr.contains("--distribution or --qemu-version is required"),
        "explicit version should satisfy the requirement: {stderr}",
    );
    assert!(
        !stderr.contains("Error calculating "),
        "placeholder metadata should pass CLI file validation; stderr: {stderr}",
    );
}

/// An unparseable `--qemu-version` is rejected before any measurement is attempted.
#[test]
fn invalid_qemu_version_is_rejected() {
    let out = run_full(&["--qemu-version", "bogus-not-a-version"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "expected failure, got success");
    assert!(
        stderr.contains("is invalid"),
        "stderr missing rejection message: {stderr}",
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
        stderr.contains("expected a major and minor version"),
        "stderr missing rejection message: {stderr}",
    );
    assert!(!stderr.contains("direct.kernel"), "{stderr}");
    assert!(!stderr.contains("direct.initrd"), "{stderr}");
}
