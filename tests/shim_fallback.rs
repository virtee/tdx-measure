// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! Checks indirect-boot measurements, with and without shim's fallback boot, against the MRTD and RTMR values of live
//! TDs booting the Ubuntu 24.04 cloud image; see tests/fixtures/shim-fallback/SOURCE-OF-TRUTH.md.
//! Gated behind `#[ignore]` because it needs:
//!
//!   - guestfish, which tdx-measure uses to read the boot chain from the disk image
//!   - the cloud image and the other inputs prepared by tests/fetch_fixtures.sh --shim-fallback (which also needs qemu-img)
//!   - the firmware built by tests/fetch_fixtures.sh
//!   - the CLI built in release mode
//!
//! Run locally with:
//!   $ ./tests/fetch_fixtures.sh && ./tests/fetch_fixtures.sh --shim-fallback
//!   $ cargo build --release && cargo test --release --test shim_fallback -- --ignored --nocapture

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("shim-fallback")
}

fn cli_binary() -> PathBuf {
    // Both crates share the workspace target dir, so the CLI lands at $CARGO_MANIFEST_DIR/target/release/tdx-measure.
    // Fall back to PATH lookup if not pre-built.
    let candidate = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("release")
        .join("tdx-measure");
    if candidate.is_file() {
        candidate
    } else {
        PathBuf::from("tdx-measure")
    }
}

/// Each case is a recorded boot, with the shim fallback mode that tdx-measure must detect from the firmware and the disk image.
const CASES: [(&str, &str); 3] = [
    // Firmware without Secure Boot support and a fresh disk image, whose ESP lacks NvVars.
    (
        "first-boot",
        "Shim fallback boot: true (firmware Secure Boot support: false)",
    ),
    // The same firmware and a disk image whose ESP holds the NvVars that the first boot saved.
    (
        "later-boot",
        "Shim fallback boot: false (firmware Secure Boot support: false)",
    ),
    // Firmware with Secure Boot support, which keeps no boot options, so every boot falls back.
    (
        "secure-boot-firmware",
        "Shim fallback boot: true (firmware Secure Boot support: true)",
    ),
];

#[test]
#[ignore]
fn measurements_match_live_tds() {
    let image = fixture_dir().join("ubuntu-24.04-server-cloudimg-amd64.img");
    assert!(
        image.is_file() && fixture_dir().join("later-boot.qcow2").is_file(),
        "shim-fallback fixture inputs missing — run `tests/fetch_fixtures.sh --shim-fallback`"
    );

    for (case, detected) in CASES {
        let dir = fixture_dir().join(case);
        let out = Command::new(cli_binary())
            .arg(dir.join("metadata.json"))
            .args([
                "--boot-mode",
                "indirect",
                "--ovmf-version",
                "edk2-stable202511",
                "--json",
            ])
            .output()
            .expect("spawn tdx-measure");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{case} failed, stderr: {stderr}");
        assert!(
            stderr.contains(detected),
            "{case} did not log {detected:?}, stderr: {stderr}"
        );

        let actual: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("parse tdx-measure JSON");
        let expected: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("expected.json")).expect("read expected.json"),
        )
        .expect("parse expected.json");
        assert_eq!(actual, expected, "measurement mismatch for {case}");
    }

    assert_empty_nvvars_falls_back();
}

/// Verifies that an empty `/boot/efi/NvVars` file is not treated as a persisted boot option.
fn assert_empty_nvvars_falls_back() {
    let empty_overlay = fixture_dir().join("empty-nvvars.qcow2");
    assert!(
        empty_overlay.is_file(),
        "empty-nvvars.qcow2 missing — run `tests/fetch_fixtures.sh --shim-fallback`"
    );

    let first_boot = fixture_dir().join("first-boot");
    let mut metadata: serde_json::Value = serde_json::from_slice(
        &std::fs::read(first_boot.join("metadata.json")).expect("read first-boot metadata.json"),
    )
    .expect("parse first-boot metadata.json");

    // Resolve paths relative to first-boot/ so the temporary metadata file can live anywhere.
    for (section, keys) in [
        (
            "boot_config",
            &[
                "bios",
                "acpi_tables",
                "boot_order",
                "path_boot_xxxx",
                "smbios",
            ][..],
        ),
        (
            "indirect",
            &["mok_list", "mok_list_trusted", "mok_list_x", "sbat_level"][..],
        ),
    ] {
        let obj = metadata[section].as_object_mut().unwrap();
        for key in keys {
            let rel = obj[*key].as_str().unwrap();
            obj.insert(
                (*key).to_string(),
                first_boot.join(rel).display().to_string().into(),
            );
        }
    }
    metadata["indirect"]["qcow2"] = empty_overlay.display().to_string().into();

    let metadata_file = tempfile::NamedTempFile::new().expect("create temp metadata");
    std::fs::write(metadata_file.path(), metadata.to_string()).expect("write temp metadata");

    let out = Command::new(cli_binary())
        .arg(metadata_file.path())
        .args([
            "--boot-mode",
            "indirect",
            "--ovmf-version",
            "edk2-stable202511",
            "--json",
        ])
        .output()
        .expect("spawn tdx-measure");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "empty-nvvars failed, stderr: {stderr}"
    );
    let expected_log = "Shim fallback boot: true (firmware Secure Boot support: false)";
    assert!(
        stderr.contains(expected_log),
        "empty-nvvars did not log {expected_log:?}, stderr: {stderr}"
    );

    let actual: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse tdx-measure JSON");
    let expected: serde_json::Value = serde_json::from_slice(
        &std::fs::read(first_boot.join("expected.json")).expect("read first-boot expected.json"),
    )
    .expect("parse first-boot expected.json");
    assert_eq!(actual, expected, "measurement mismatch for empty-nvvars");
}
