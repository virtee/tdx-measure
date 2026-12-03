// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! CLI-level tests for the `--ovmf-version` flag.
//!
//! Spawns the `tdx-measure` binary and asserts on validation behavior.
//! No Docker or KVM required.

use super::helpers::{run, run_full, run_runtime_only, run_with_metadata, workspace_root};

#[path = "../../../tests/support/direct_boot_kernel.rs"]
mod fixture;

/// An unrecognized OVMF version is rejected with a clear error.
#[test]
fn invalid_ovmf_version_is_rejected() {
    let out = run(&["--ovmf-version", "2025.11-ubuntu7"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "expected failure, got success");
    assert!(
        stderr.contains("is invalid"),
        "stderr missing rejection message: {stderr}",
    );
}

/// An explicit Ubuntu OVMF package version is accepted with a distribution.
#[test]
fn valid_ovmf_version_with_distribution_is_accepted() {
    let out = run(&[
        "--distribution",
        "ubuntu:26.04",
        "--ovmf-version",
        "2025.02-8ubuntu3",
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "valid OVMF version should be accepted; stderr: {stderr}",
    );
}

#[test]
fn stable_tag_ovmf_version_is_accepted() {
    let out = run(&["--ovmf-version", "edk2-stable202502"]);
    assert!(out.status.success(), "stable tag should be accepted");
}

/// Omitting --ovmf-version uses the distribution default without error.
#[test]
fn omitted_ovmf_version_uses_distribution_default() {
    let out = run(&["--distribution", "ubuntu:25.04"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "omitting --ovmf-version with a supported distro should succeed; stderr: {stderr}",
    );
}

/// An invalid explicit OVMF version is rejected even when distribution defaults are valid.
#[test]
fn invalid_ovmf_version_override_is_not_masked_by_distribution_default() {
    let out = run(&[
        "--distribution",
        "ubuntu:26.04",
        "--ovmf-version",
        "2025.11-ubuntu7",
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "expected failure, got success");
    assert!(
        stderr.contains("is invalid"),
        "stderr missing rejection message: {stderr}",
    );
}

/// Running --runtime-only without --ovmf-version or --distribution fails because RTMR1 needs the OVMF version to place the boot-services separator.
/// Direct-boot RTMR2 also needs the OVMF version to determine initrd command-line ordering.
#[test]
fn missing_ovmf_version_in_runtime_mode_is_rejected() {
    let out = run_runtime_only(&["--qemu-version", "10.2"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "expected failure without --ovmf-version; stderr: {stderr}",
    );
    assert!(
        stderr.contains("--distribution or --ovmf-version is required"),
        "stderr missing OVMF requirement message: {stderr}",
    );
    assert!(
        stderr.contains("boot-services separator placement"),
        "{stderr}"
    );
}

/// Full direct boot measurement requires an OVMF version even after QEMU validation passes.
#[test]
fn full_measurement_without_ovmf_version_is_rejected() {
    let out = run_full(&["--qemu-version", "10.2"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "expected failure without --ovmf-version for full measurement; stderr: {stderr}",
    );
    assert!(
        stderr.contains("--distribution or --ovmf-version is required"),
        "stderr missing OVMF requirement message: {stderr}",
    );
}

/// Running --platform-only without --ovmf-version or --distribution is rejected.
/// RTMR0 boot entries differ by OVMF version, so the version is always required for direct boot.
#[test]
fn platform_only_without_ovmf_version_is_rejected() {
    let out: std::process::Output = run(&[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "expected failure without --ovmf-version for platform-only direct boot; stderr: {stderr}",
    );
    assert!(
        stderr.contains("--distribution or --ovmf-version is required"),
        "stderr missing OVMF requirement message: {stderr}",
    );
}

/// QEMU 10.1 exposes both kernel copies. The OVMF override determines which one is measured.
#[test]
fn rtmr1_only_uses_the_kernel_selected_by_the_ovmf_override() {
    let directory = tempfile::tempdir().unwrap();
    let metadata = directory.path().join("metadata.json");
    let initrd = fixture::initrd();
    let config = serde_json::json!({
        "boot_config": {"memory": format!("{}B", fixture::MEMORY_SIZE)},
        "direct": {"kernel": fixture::kernel(workspace_root()), "initrd": initrd.path()}
    });
    std::fs::write(&metadata, config.to_string()).unwrap();

    for (ovmf, expected) in [
        ("edk2-stable202411", fixture::PATCHED),
        ("2025.02-8ubuntu3", fixture::UNPATCHED),
    ] {
        let output = run_with_metadata(
            &metadata,
            &["--measurements", "rtmr1", "--json"],
            &[
                "--distribution",
                "ubuntu:26.04",
                "--qemu-version",
                "1:10.1.0+ds-5ubuntu2.6",
                "--ovmf-version",
                ovmf,
            ],
        );
        assert!(
            output.status.success(),
            "{ovmf}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let actual: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(actual, serde_json::json!({"rtmr1": expected}), "{ovmf}");
    }
}

#[test]
fn rtmr2_only_requires_ovmf_without_requiring_qemu() {
    let directory = tempfile::tempdir().unwrap();
    let metadata = directory.path().join("metadata.json");
    std::fs::write(&metadata, r#"{"direct":{}}"#).unwrap();
    let out = run_with_metadata(&metadata, &["--measurements", "rtmr2"], &[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        stderr.contains("--distribution or --ovmf-version is required"),
        "{stderr}"
    );
    assert!(!stderr.contains("--qemu-version"), "{stderr}");
}
