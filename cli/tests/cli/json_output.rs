// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! Verify that `--json` produces a single JSON object on stdout while diagnostics remain visible on stderr.
//! Tests of `write_measurements_output` alone cannot detect output from tracing, transcript generation, or Docker subprocesses.

use super::helpers::{cli, workspace_root};
use serde_json::json;
use std::fs;
use std::process::{Command, Output};

/// Parse all of stdout so that diagnostics before or after the JSON object fail the test.
/// The selected register must be the only field and contain a hex-encoded 48-byte digest.
fn assert_single_register(output: &Output, register: &str) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON stdout");
    assert_eq!(value.as_object().unwrap().len(), 1);

    // Check the digest format rather than its value because these tests exercise output routing, not measurement correctness.
    assert_eq!(
        hex::decode(value[register].as_str().unwrap())
            .unwrap()
            .len(),
        48
    );
}

/// Generating an RTMR2 transcript must send both the confirmation and enabled debug logs to stderr.
#[test]
fn transcript_notice_and_debug_logs_stay_on_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let metadata = dir.path().join("metadata.json");
    let transcript = dir.path().join("transcript.txt");

    // RTMR2 needs no kernel or firmware image, and the command line gives us a recognizable value to find in the transcript.
    fs::write(dir.path().join("initrd"), b"test initrd").unwrap();
    fs::write(
        &metadata,
        r#"{"direct":{"initrd":"initrd","cmdline":"quiet"}}"#,
    )
    .unwrap();

    // Enable debug logging only in the child process so parallel tests keep their own log settings.
    let output = Command::new(cli())
        .env("RUST_LOG", "tdx_measure::machine=debug")
        .arg(metadata)
        .args([
            "--measurements",
            "rtmr2",
            "--ovmf-version",
            "edk2-stable202502",
            "--json",
            "--transcript",
        ])
        .arg(&transcript)
        .output()
        .unwrap();

    assert_single_register(&output, "rtmr2");

    // Clean stdout alone would also pass if the CLI silently dropped both diagnostics.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Transcript written to"), "{stderr}");
    assert!(stderr.contains("DEBUG"), "{stderr}");
    assert!(fs::read_to_string(transcript).unwrap().contains("quiet"));
}

/// Generating the ACPI tables must keep the Docker build and run output out of the JSON output.
#[cfg(unix)]
#[test]
fn acpi_generation_keeps_docker_diagnostics_on_stderr() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let docker = dir.path().join("docker");
    let fixtures = workspace_root().join("tests/fixtures");

    // The stub writes to stdout, and its `run` also puts tables into the mounted output directory.
    fs::write(
        &docker,
        format!(
            r#"#!/bin/sh
case "$1" in
    buildx) exit 0 ;;
    build) echo 'Building QEMU' ;;
    run)
        echo 'Running QEMU'
        for arg in "$@"; do
            case "$arg" in *:/output) /bin/cp '{}' "${{arg%:/output}}/acpi_tables.bin" ;; esac
        done ;;
    *) exit 1 ;;
esac
"#,
            fixtures
                .join("canonical-defaults/acpi_tables.bin")
                .display()
        ),
    )
    .unwrap();
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o700)).unwrap();

    // TCG, so the test needs no KVM.
    let metadata = dir.path().join("metadata.json");
    let config = json!({
        "boot_config": {
            "cpus": 1,
            "memory": "2048M",
            "bios": fixtures.join("OVMF.fd"),
            "acpi_tables": "acpi_tables.bin",
            "qemu": {"machine": "q35", "accel": "tcg"}
        },
        "direct": {}
    });
    fs::write(&metadata, config.to_string()).unwrap();

    // Restrict the CLI's search path to the stub so this test cannot invoke the host's Docker installation.
    let output = Command::new(cli())
        .env("PATH", dir.path())
        .arg(metadata)
        .args([
            "--measurements",
            "rtmr0",
            "--distribution",
            "ubuntu:26.04",
            "--ovmf-version",
            "edk2-stable202502",
            "--create-acpi-tables",
            "--json",
        ])
        .output()
        .unwrap();

    assert_single_register(&output, "rtmr0");

    // The build and run commands configure their output streams separately.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Building QEMU"), "{stderr}");
    assert!(stderr.contains("Running QEMU"), "{stderr}");
}

/// A missing boot variable must trigger a warning on stderr without interrupting RTMR0 measurement.
#[test]
fn skipped_boot_variable_warning_stays_on_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let metadata = dir.path().join("metadata.json");
    let fixtures = workspace_root().join("tests/fixtures");
    // Point BootOrder at Boot0001 in the temporary directory but omit its file to trigger a recoverable warning.
    fs::write(dir.path().join("BootOrder.bin"), 1u16.to_le_bytes()).unwrap();
    let config = json!({
        "boot_config": {
            "bios": fixtures.join("OVMF.fd"),
            "memory": "2048M",
            "acpi_tables": fixtures.join("canonical-defaults/acpi_tables.bin"),
            "boot_order": "BootOrder.bin",
            "path_boot_xxxx": "."
        },
        // OVMF.fd lacks Secure Boot support, so RTMR0 needs to know whether shim booted through its fallback.
        "indirect": {"shim_fallback": false}
    });
    fs::write(&metadata, config.to_string()).unwrap();
    let output = Command::new(cli())
        .env("RUST_LOG", "warn")
        .arg(metadata)
        .args([
            "--measurements",
            "rtmr0",
            "--ovmf-version",
            "edk2-stable202502",
            "--json",
        ])
        .output()
        .unwrap();

    assert_single_register(&output, "rtmr0");

    // Match the missing entry as well as the warning so an unrelated diagnostic cannot satisfy the test.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Skipping boot variable measurement"),
        "{stderr}"
    );
    assert!(stderr.contains("Boot0001.bin"), "{stderr}");
}
