// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! CLI-level tests for the conditional `--runtime-only` direct-boot memory requirement.

use super::helpers::run_with_metadata;
use std::process::Output;

#[path = "../../../tests/support/pe_kernel.rs"]
mod pe_kernel;
use pe_kernel::synthetic_pe_kernel;

/// Writes a direct-boot metadata file with optional `boot_config.memory` and runs `--runtime-only --json`.
fn run_runtime_only_json(
    dir: &std::path::Path,
    memory: Option<&str>,
    extra_args: &[&str],
) -> Output {
    let mut metadata = serde_json::json!({
        "direct": {
            "kernel": "vmlinuz",
            "initrd": "initrd.img"
        }
    });
    if let Some(memory) = memory {
        metadata["boot_config"] = serde_json::json!({ "memory": memory });
    }
    let metadata_path = dir.join("metadata.json");
    std::fs::write(&metadata_path, serde_json::to_vec(&metadata).unwrap()).unwrap();

    run_with_metadata(&metadata_path, &["--runtime-only", "--json"], extra_args)
}

/// Decodes a 48-byte hex-encoded measurement field from JSON output.
fn decode_digest(json: &serde_json::Value, field: &str) -> [u8; 48] {
    let encoded = json[field]
        .as_str()
        .unwrap_or_else(|| panic!("expected a {field} string"));
    let mut digest = [0; 48];
    hex::decode_to_slice(encoded, &mut digest)
        .unwrap_or_else(|err| panic!("expected a 48-byte {field} digest: {err}"));
    digest
}

/// Verifies a successful CLI run and returns its decoded `(rtmr1, rtmr2)` digests.
fn runtime_digests(output: &Output) -> ([u8; 48], [u8; 48]) {
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse tdx-measure JSON output");
    (decode_digest(&json, "rtmr1"), decode_digest(&json, "rtmr2"))
}

#[test]
fn runtime_only_direct_boot_qemu_under_10_requires_and_honors_memory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("vmlinuz"), synthetic_pe_kernel()).unwrap();
    std::fs::write(dir.path().join("initrd.img"), vec![0xab; 0x1000]).unwrap();

    let qemu9_args = [
        "--qemu-version",
        "1:9.2.1+ds-1ubuntu4",
        "--ovmf-version",
        "edk2-stable202505",
    ];

    // Omitted memory on QEMU < 10 fails before producing a measurement.
    let omitted_q9 = run_runtime_only_json(dir.path(), None, &qemu9_args);
    assert!(
        !omitted_q9.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&omitted_q9.stderr)
    );
    let omitted_q9_stderr = String::from_utf8_lossy(&omitted_q9.stderr);
    assert!(
        omitted_q9_stderr.contains("boot_config.memory is required to patch the kernel header"),
        "expected missing-memory error, got: {omitted_q9_stderr}"
    );
    assert!(omitted_q9.stdout.is_empty());

    // Explicit 1G vs 4G memory on QEMU < 10 changes RTMR1 without changing RTMR2.
    let (high_rtmr1, high_rtmr2) =
        runtime_digests(&run_runtime_only_json(dir.path(), Some("4G"), &qemu9_args));
    let (low_rtmr1, low_rtmr2) =
        runtime_digests(&run_runtime_only_json(dir.path(), Some("1G"), &qemu9_args));
    assert_ne!(low_rtmr1, high_rtmr1);
    assert_eq!(low_rtmr2, high_rtmr2);
}

#[test]
fn runtime_only_direct_boot_qemu_10_2_allows_omitted_memory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("vmlinuz"), synthetic_pe_kernel()).unwrap();
    std::fs::write(dir.path().join("initrd.img"), vec![0xab; 0x1000]).unwrap();

    let qemu10_args = [
        "--qemu-version",
        "1:10.2.1+ds-1ubuntu4",
        "--ovmf-version",
        "edk2-stable202505",
    ];

    // Omitted memory on QEMU >= 10.2 is allowed and matches explicit 1G memory.
    let omitted_digests = runtime_digests(&run_runtime_only_json(dir.path(), None, &qemu10_args));
    let low_mem_digests =
        runtime_digests(&run_runtime_only_json(dir.path(), Some("1G"), &qemu10_args));
    assert_eq!(omitted_digests, low_mem_digests);
}

#[test]
fn runtime_only_reports_missing_memory_alongside_missing_boot_files() {
    let dir = tempfile::tempdir().unwrap();
    // Leave kernel and initrd absent so metadata validation fails.
    let out = run_runtime_only_json(
        dir.path(),
        None,
        &[
            "--qemu-version",
            "1:9.2.1+ds-1ubuntu4",
            "--ovmf-version",
            "edk2-stable202505",
        ],
    );
    assert!(!out.status.success(), "expected validation failure");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("boot_config.memory is required to patch the kernel header")
            && stderr.contains("direct.kernel")
            && stderr.contains("direct.initrd"),
        "expected errors for both missing memory and boot files: {stderr}"
    );
}

#[test]
fn runtime_only_qemu_10_1_memory_depends_on_ovmf() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("vmlinuz"), synthetic_pe_kernel()).unwrap();
    std::fs::write(dir.path().join("initrd.img"), vec![0xab; 0x1000]).unwrap();

    let run = |ovmf, memory| {
        run_runtime_only_json(
            dir.path(),
            memory,
            &["--qemu-version", "10.1", "--ovmf-version", ovmf],
        )
    };
    let missing = run("edk2-stable202411", None);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("boot_config.memory is required"));
    let (patched, _) = runtime_digests(&run("edk2-stable202411", Some("1G")));
    let (unpatched, _) = runtime_digests(&run("edk2-stable202502", None));
    assert_ne!(patched, unpatched);
}
