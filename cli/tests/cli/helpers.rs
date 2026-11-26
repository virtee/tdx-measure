// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Path to the `tdx-measure` CLI binary built by Cargo for this test run.
pub fn cli() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tdx-measure"))
}

/// Workspace root containing shared test fixtures.
pub fn workspace_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cli crate lives under workspace root")
}

/// A direct-boot fixture that ships a captured `acpi_tables.bin` and `smbios_tables.bin`, letting a `--platform-only` measurement run without having to generate the ACPI tables or extract the SMBIOS tables from inside a TD.
pub fn direct_boot_metadata() -> PathBuf {
    workspace_root()
        .join("tests")
        .join("fixtures")
        .join("upstream-edk2-202505")
        .join("metadata.json")
}

/// Run the CLI with `--platform-only --direct-boot true` plus additional args.
pub fn run(args: &[&str]) -> Output {
    run_with_metadata(
        &direct_boot_metadata(),
        &["--platform-only", "--direct-boot", "true"],
        args,
    )
}

/// Runs the CLI against `metadata` with `mode` flags followed by `args`.
pub(super) fn run_with_metadata(metadata: &Path, mode: &[&str], args: &[&str]) -> Output {
    Command::new(cli())
        .arg(metadata)
        .args(mode)
        .args(args)
        .output()
        .expect("spawn tdx-measure")
}

/// Run the CLI with `--direct-boot true` (no `--platform-only`) plus additional args.
/// Used to test validation paths that only fire during full measurement.
pub fn run_full(args: &[&str]) -> Output {
    run_with_runtime_metadata(true, &["--direct-boot", "true"], args)
}

/// Run the CLI with `--runtime-only --direct-boot true` plus additional args.
pub fn run_runtime_only(args: &[&str]) -> Output {
    run_with_runtime_metadata(false, &["--runtime-only", "--direct-boot", "true"], args)
}

fn run_with_runtime_metadata(include_boot_config: bool, mode: &[&str], args: &[&str]) -> Output {
    let directory = tempfile::tempdir().expect("create temporary CLI fixture directory");
    let kernel = "kernel";
    let initrd = "initrd";
    std::fs::write(directory.path().join(kernel), []).expect("create kernel placeholder");
    std::fs::write(directory.path().join(initrd), []).expect("create initrd placeholder");
    let mut metadata = serde_json::json!({"direct": {"kernel": kernel, "initrd": initrd}});
    if include_boot_config {
        let bios = "bios.fd";
        let acpi_tables = "acpi_tables.bin";
        std::fs::write(directory.path().join(bios), []).expect("create bios placeholder");
        std::fs::write(directory.path().join(acpi_tables), [])
            .expect("create acpi_tables placeholder");
        metadata["boot_config"] = serde_json::json!({
            "bios": bios,
            "memory": "2G",
            "acpi_tables": acpi_tables,
        });
    }
    let metadata_path = directory.path().join("metadata.json");
    std::fs::write(&metadata_path, metadata.to_string()).expect("write temporary CLI metadata");

    run_with_metadata(&metadata_path, mode, args)
}
