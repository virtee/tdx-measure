// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! CLI-level tests for indirect-boot metadata.

use super::helpers::{cli, workspace_root};
use std::path::Path;
use std::process::Command;

/// Builds indirect-boot test metadata, omitting `qcow2` for `None` so the CLI can distinguish it from an explicitly empty string.
/// `shim_fallback` is omitted for `None` as well, so that the CLI detects the shim fallback.
fn indirect_boot_metadata(
    bios: &Path,
    acpi_tables: &Path,
    boot_order: &Path,
    boot_dir: &Path,
    qcow2: Option<&str>,
    shim_fallback: Option<bool>,
) -> serde_json::Value {
    let mut metadata = serde_json::json!({
        "boot_config": {
            "memory": "16G",
            "bios": bios,
            "acpi_tables": acpi_tables,
            "boot_order": boot_order,
            "path_boot_xxxx": boot_dir,
        },
        "indirect": {},
    });
    if let Some(qcow2) = qcow2 {
        metadata["indirect"]["qcow2"] = qcow2.into();
    }
    if let Some(shim_fallback) = shim_fallback {
        metadata["indirect"]["shim_fallback"] = shim_fallback.into();
    }
    metadata
}

/// Omitted and empty `indirect.qcow2` values succeed for MRTD and RTMR0 (with explicit `shim_fallback`) and fail for RTMR1 and RTMR2 with the matching validation error.
#[test]
fn optional_qcow2_accepted_for_mrtd_rtmr0_and_rejected_for_rtmr1_rtmr2() {
    let dir = tempfile::tempdir().unwrap();

    // Use matching firmware, ACPI, and SMBIOS inputs so MRTD and RTMR0 can be measured without a disk image.
    let platform_fixture = workspace_root().join("tests/fixtures/upstream-edk2-202505");
    let shared_tables = workspace_root().join("tests/fixtures/q35-32vcpu-16g-tables");
    let bios = platform_fixture.join("OVMF-edk2-stable202505.fd");
    let acpi_tables = shared_tables.join("acpi_tables.bin");
    let smbios = shared_tables.join("smbios_tables.bin");
    let ovmf_version = "edk2-stable202505";

    // An empty boot order supplies the capture without requiring any Boot#### entries.
    let boot_order = dir.path().join("BootOrder.bin");
    std::fs::write(&boot_order, []).unwrap();

    // Use the same empty file for `mok_list`, `mok_list_trusted`, and `mok_list_x` because RTMR2 validation checks the paths, not the capture contents.
    let mok_capture = tempfile::NamedTempFile::new().unwrap();

    // Test omission and an explicit empty string separately because each runtime register reports a different diagnostic for each case.
    for (case, qcow2) in [("omitted", None), ("empty", Some(""))] {
        let metadata_file = tempfile::NamedTempFile::new().unwrap();
        let mut metadata = indirect_boot_metadata(
            &bios,
            &acpi_tables,
            &boot_order,
            dir.path(),
            qcow2,
            Some(false),
        );

        // This firmware measures the SMBIOS table into RTMR0.
        metadata["boot_config"]["smbios"] = serde_json::json!(smbios);

        // Supply the other required RTMR2 inputs so the disk image is the only validation failure.
        let indirect = &mut metadata["indirect"];
        indirect["cmdline"] = serde_json::json!("BOOT_IMAGE=/vmlinuz-test");
        for field in ["mok_list", "mok_list_trusted", "mok_list_x"] {
            indirect[field] = serde_json::json!(mok_capture.path());
        }
        std::fs::write(metadata_file.path(), metadata.to_string()).unwrap();

        // Check that the CLI actually returns MRTD and RTMR0 without a disk image, not just that it accepts the metadata.
        let mrtd_rtmr0 = Command::new(cli())
            .arg(metadata_file.path())
            .args([
                "--measurements",
                "mrtd,rtmr0",
                "--ovmf-version",
                ovmf_version,
                "--json",
            ])
            .output()
            .expect("spawn tdx-measure");
        assert!(
            mrtd_rtmr0.status.success(),
            "{case} qcow2 should succeed for MRTD and RTMR0, stderr: {}",
            String::from_utf8_lossy(&mrtd_rtmr0.stderr)
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&mrtd_rtmr0.stdout).expect("parse MRTD and RTMR0 JSON");
        assert!(parsed["mrtd"].is_string() && parsed["rtmr0"].is_string());

        // Match the expected validation reason to the omitted or empty disk image field.
        let reason = match qcow2 {
            None => "provide in metadata.json: indirect.qcow2",
            Some(_) => "indirect.qcow2 must not be empty",
        };

        // Reuse the same metadata and measure RTMR1 and RTMR2 separately so neither can hide a missing disk image check in the other.
        for (selector, register) in [("rtmr1", "RTMR1"), ("rtmr2", "RTMR2")] {
            let output = Command::new(cli())
                .arg(metadata_file.path())
                .args(["--measurements", selector, "--ovmf-version", ovmf_version])
                .output()
                .expect("spawn tdx-measure");
            assert!(
                !output.status.success(),
                "{case} qcow2 must fail for {register}"
            );

            // Ignore the outer error prefix but require the full diagnostic for the selected register.
            let stderr = String::from_utf8_lossy(&output.stderr);
            let expected = format!("Error calculating {register} in indirect boot: {reason}");
            assert!(
                stderr
                    .lines()
                    .any(|line| line.strip_prefix("Error: ").unwrap_or(line) == expected),
                "{case} qcow2 unexpected stderr for {register}: {stderr}"
            );
        }
    }
}

/// On firmware without Secure Boot support, measuring RTMR0 without an image asks for `shim_fallback` (or `boot_current`).
/// Empty `qcow2` and `boot_current` strings count as unset.
#[test]
fn rtmr0_without_image_asks_for_shim_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let platform_fixture = workspace_root().join("tests/fixtures/upstream-edk2-202505");
    let bios = platform_fixture.join("OVMF-edk2-stable202505.fd");
    let acpi_tables = workspace_root().join("tests/fixtures/q35-32vcpu-16g-tables/acpi_tables.bin");
    let boot_order = dir.path().join("BootOrder.bin");
    std::fs::write(&boot_order, []).unwrap();

    for (name, qcow2, boot_current) in [
        ("omitted", None, None),
        ("empty qcow2", Some(""), None),
        ("empty boot_current", None, Some("")),
    ] {
        let metadata_file = tempfile::NamedTempFile::new().unwrap();
        let mut metadata =
            indirect_boot_metadata(&bios, &acpi_tables, &boot_order, dir.path(), qcow2, None);
        if let Some(bc) = boot_current {
            metadata["indirect"]["boot_current"] = bc.into();
        }
        std::fs::write(metadata_file.path(), metadata.to_string()).unwrap();

        let out = Command::new(cli())
            .arg(metadata_file.path())
            .args([
                "--measurements",
                "mrtd,rtmr0",
                "--boot-mode",
                "indirect",
                "--ovmf-version",
                "edk2-stable202411",
            ])
            .output()
            .expect("spawn tdx-measure");

        assert!(!out.status.success(), "{name}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(
                "provide indirect.qcow2, or set indirect.boot_current or indirect.shim_fallback"
            ),
            "{name}: unexpected stderr: {stderr}"
        );
    }
}

/// Measuring MRTD and RTMR0 without `qcow2` succeeds when `indirect.shim_fallback` is set or on Secure-Boot-capable firmware.
#[test]
fn rtmr0_without_image_succeeds_with_override_or_secure_boot_firmware() {
    let dir = tempfile::tempdir().unwrap();
    let fixtures = workspace_root().join("tests/fixtures");
    let plain_bios = fixtures.join("upstream-edk2-202505/OVMF-edk2-stable202505.fd");
    let secure_boot_bios =
        fixtures.join("upstream-edk2-202511-secure-boot/OVMF-edk2-stable202511.fd");
    let acpi_tables = fixtures.join("q35-32vcpu-16g-tables/acpi_tables.bin");
    let boot_order = dir.path().join("BootOrder.bin");
    std::fs::write(&boot_order, []).unwrap();

    for (label, bios, shim_fallback) in [
        ("explicit true", &plain_bios, Some(true)),
        ("explicit false", &plain_bios, Some(false)),
        ("secure-boot firmware", &secure_boot_bios, None),
    ] {
        let metadata_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            metadata_file.path(),
            indirect_boot_metadata(
                bios,
                &acpi_tables,
                &boot_order,
                dir.path(),
                None,
                shim_fallback,
            )
            .to_string(),
        )
        .unwrap();

        let out = Command::new(cli())
            .arg(metadata_file.path())
            .args([
                "--measurements",
                "mrtd,rtmr0",
                "--boot-mode",
                "indirect",
                "--ovmf-version",
                "edk2-stable202411",
            ])
            .output()
            .expect("spawn tdx-measure");

        assert!(
            out.status.success(),
            "{label}: expected success, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Without `boot_config`, RTMR1 and RTMR2 cannot detect the shim fallback from the firmware, so they require `indirect.shim_fallback`.
#[test]
fn rtmr1_rtmr2_without_firmware_ask_for_shim_fallback() {
    // The other inputs are present, so the only error is the firmware that detecting the shim fallback needs.
    let dir = tempfile::tempdir().unwrap();
    let inputs: Vec<String> = ["disk.qcow2", "MokList", "MokListTrusted", "MokListX"]
        .iter()
        .map(|name| {
            let path = dir.path().join(name);
            std::fs::write(&path, []).unwrap();
            path.display().to_string()
        })
        .collect();
    let metadata_file = tempfile::NamedTempFile::new().unwrap();
    let metadata = serde_json::json!({
        "indirect": {
            "qcow2": inputs[0],
            "cmdline": "BOOT_IMAGE=/vmlinuz-6.8.0-31-generic",
            "mok_list": inputs[1],
            "mok_list_trusted": inputs[2],
            "mok_list_x": inputs[3],
            "sbat_level": ""
        }
    });
    std::fs::write(metadata_file.path(), metadata.to_string()).unwrap();

    let out = Command::new(cli())
        .arg(metadata_file.path())
        .args([
            "--measurements",
            "rtmr1,rtmr2",
            "--boot-mode",
            "indirect",
            "--ovmf-version",
            "edk2-stable202505",
        ])
        .output()
        .expect("spawn tdx-measure");

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "provide in metadata.json: boot_config.bios (or set indirect.boot_current or indirect.shim_fallback)"
        ),
        "unexpected stderr: {stderr}"
    );
}

/// `--distribution` selects the host's QEMU and OVMF, so it does not restrict indirect boot to Ubuntu 24.04 guests.
/// The guest OS is checked in the disk image instead, which this measurement of MRTD and RTMR0 omits.
#[test]
fn indirect_boot_accepts_ubuntu_26_04_host_distribution() {
    let dir = tempfile::tempdir().unwrap();
    let platform_fixture = workspace_root().join("tests/fixtures/upstream-edk2-202505");
    let bios = platform_fixture.join("OVMF-edk2-stable202505.fd");
    let acpi_tables = workspace_root().join("tests/fixtures/q35-32vcpu-16g-tables/acpi_tables.bin");
    let boot_order = dir.path().join("BootOrder.bin");
    std::fs::write(&boot_order, []).unwrap();

    let metadata_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        metadata_file.path(),
        indirect_boot_metadata(
            &bios,
            &acpi_tables,
            &boot_order,
            dir.path(),
            None,
            Some(false),
        )
        .to_string(),
    )
    .unwrap();

    let out = Command::new(cli())
        .arg(metadata_file.path())
        .args([
            "--measurements",
            "mrtd,rtmr0",
            "--distribution",
            "ubuntu:26.04",
            "--ovmf-version",
            "edk2-stable202411",
        ])
        .output()
        .expect("spawn tdx-measure");

    assert!(
        out.status.success(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
