// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! CLI-level tests for `metadata.json` without a boot section, where the boot mode falls back to direct boot.

use std::process::Command;

use super::helpers::{cli, direct_boot_metadata};

/// Writes a copy of `upstream-edk2-202505`, which has no boot section, with absolute paths under `boot_config`
/// so it can be run from a temporary metadata file.
fn platform_only_metadata_without_boot_section() -> tempfile::NamedTempFile {
    let fixture = direct_boot_metadata();
    let dir = fixture.parent().unwrap();
    let mut metadata: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&fixture).unwrap()).unwrap();
    let boot_config = metadata["boot_config"].as_object_mut().unwrap();
    for key in ["bios", "acpi_tables", "smbios"] {
        let path = dir.join(boot_config[key].as_str().unwrap());
        boot_config[key] = path.display().to_string().into();
    }

    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), metadata.to_string()).unwrap();
    file
}

#[test]
fn full_measurement_without_boot_section_fails() {
    let metadata_file = platform_only_metadata_without_boot_section();

    let out = Command::new(cli())
        .arg(metadata_file.path())
        .output()
        .expect("spawn tdx-measure");

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr
            .contains("Direct boot mode specified but no direct boot configuration found in JSON"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn runtime_only_without_boot_section_fails() {
    let metadata_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(metadata_file.path(), "{}").unwrap();

    let out = Command::new(cli())
        .arg(metadata_file.path())
        .arg("--runtime-only")
        .output()
        .expect("spawn tdx-measure");

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr
            .contains("Direct boot mode specified but no direct boot configuration found in JSON"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn platform_only_without_boot_section_defaults_to_direct_boot() {
    let fixture_dir = direct_boot_metadata().parent().unwrap().to_path_buf();
    if !fixture_dir.join("OVMF-edk2-stable202505.fd").is_file() {
        eprintln!(
            "skipping: upstream-edk2-202505 fixture firmware missing — run tests/fetch_fixtures.sh"
        );
        return;
    }

    let expected: serde_json::Value = serde_json::from_reader(
        std::fs::File::open(fixture_dir.join("expected.json")).expect("read expected.json"),
    )
    .expect("parse expected.json");
    let metadata_file = platform_only_metadata_without_boot_section();

    let out = Command::new(cli())
        .arg(metadata_file.path())
        .args([
            "--platform-only",
            "--ovmf-version",
            "edk2-stable202505",
            "--json",
        ])
        .output()
        .expect("spawn tdx-measure");

    assert!(
        out.status.success(),
        "expected --platform-only without a boot section to default to direct boot; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let actual: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse JSON output");
    assert_eq!(actual["rtmr0"], expected["rtmr0"]);
}

#[test]
fn create_acpi_tables_is_rejected_for_uki_boot() {
    let fixture = direct_boot_metadata();
    let dir = fixture.parent().unwrap();
    let mut metadata: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&fixture).unwrap()).unwrap();
    let boot_config = metadata["boot_config"].as_object_mut().unwrap();
    for key in ["bios", "acpi_tables", "smbios"] {
        let path = dir.join(boot_config[key].as_str().unwrap());
        boot_config[key] = path.display().to_string().into();
    }
    metadata["uki"] = serde_json::json!({ "qcow2": "/nonexistent.qcow2" });

    let metadata_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(metadata_file.path(), metadata.to_string()).unwrap();

    let out = Command::new(cli())
        .arg(metadata_file.path())
        .args([
            "--platform-only",
            "--create-acpi-tables",
            "--distribution",
            "ubuntu:26.04",
        ])
        .output()
        .expect("spawn tdx-measure");

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--create-acpi-tables is not valid with UKI boot"),
        "unexpected stderr: {stderr}"
    );
}
