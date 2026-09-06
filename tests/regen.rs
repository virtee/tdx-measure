//! Slow integration tests that drive `--create-acpi-tables` end-to-end through
//! Docker and assert the resulting bytes are identical to each fixture's
//! checked-in `acpi_tables.bin`. Gated behind `#[ignore]` because they need:
//!
//!   - Docker (with buildx)
//!   - Internet (to fetch the official QEMU release tarball on first build of the image)
//!   - A few minutes to compile QEMU
//!
//! For the `canonical-defaults` fixture (no `qemu` block in metadata.json) the
//! tool falls through to the Canonical direct-boot args, which hardcode
//! `-accel kvm -cpu host`. That path additionally needs KVM on the host, so it
//! is skipped on KVM-less runners. The other fixtures pin `accel: "tcg"` in
//! their metadata.json and therefore run anywhere x86_64 Docker images run.
//!
//! Run locally with:
//!   $ cargo test --release --test regen -- --ignored --nocapture

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

// The generator uses a shared Docker image tag and container name.
static GENERATOR_LOCK: Mutex<()> = Mutex::new(());

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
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

fn fixtures_to_regen() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fixtures_dir()
        .read_dir()
        .expect("tests/fixtures missing")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.join("metadata.json").is_file())
        .collect();
    out.sort();
    out
}

/// Reads `boot_config.acpi_tables` from a fixture's metadata.json, the path of the captured tables relative to the fixture.
/// Several runtime-captured fixtures share one copy of their tables outside their own directory.
fn fixture_acpi_tables(fixture: &Path) -> PathBuf {
    let raw = std::fs::read_to_string(fixture.join("metadata.json")).unwrap();
    let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let acpi_tables = json["boot_config"]["acpi_tables"]
        .as_str()
        .expect("boot_config.acpi_tables required");
    fixture.join(acpi_tables)
}

/// Reads `boot_config.qemu.accel` from a fixture's metadata.json, defaulting to
/// `"kvm"` if the block is absent (the Canonical-fallback path).
fn fixture_accel(fixture: &Path) -> String {
    let raw = std::fs::read_to_string(fixture.join("metadata.json")).unwrap();
    let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    json["boot_config"]["qemu"]["accel"]
        .as_str()
        .unwrap_or("kvm")
        .to_string()
}

/// Distribution used for a fixture that has no `distribution` file.
const DEFAULT_DISTRIBUTION: &str = "ubuntu:26.04";

/// Returns the `--distribution` a fixture is regenerated with, which selects the QEMU the dumper builds.
/// A fixture pins it in an optional one-line `distribution` file, because its `acpi_tables.bin` only reproduces under the QEMU that produced it.
fn fixture_distribution(fixture: &Path) -> String {
    match std::fs::read_to_string(fixture.join("distribution")) {
        Ok(raw) => raw.trim().to_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => DEFAULT_DISTRIBUTION.to_string(),
        Err(e) => panic!("read {}/distribution: {e}", fixture.display()),
    }
}

fn host_has_kvm() -> bool {
    Path::new("/dev/kvm").exists()
}

/// `upstream-edk2-<YYYYMM>` fixtures pin their own versioned firmware built from the matching `edk2-stableYYYYMM` tag (see tests/fixtures/README.md).
/// Every other fixture uses the shared `OVMF.fd`, built from the Ubuntu `2025.02-3ubuntu2.2` package pinned in tests/fetch_fixtures.sh.
fn ovmf_version_for_fixture(name: &str) -> String {
    match name.strip_prefix("upstream-edk2-") {
        // `upstream-edk2-<YYYYMM>-secure-boot` measures the Secure Boot build of the same tag.
        Some(suffix) => format!(
            "edk2-stable{}",
            suffix.strip_suffix("-secure-boot").unwrap_or(suffix)
        ),
        None => "2025.02-3ubuntu2.2".to_string(),
    }
}

#[test]
#[ignore = "needs Docker + buildx + several minutes; run with --ignored"]
fn create_acpi_tables_reproduces_each_fixture_byte_for_byte() {
    let _guard = GENERATOR_LOCK.lock().unwrap();
    let cli = cli_binary();
    assert!(
        cli.exists() || which("tdx-measure"),
        "build the CLI first: (cd cli && cargo build --release)",
    );

    for fixture in fixtures_to_regen() {
        let name = fixture.file_name().unwrap().to_string_lossy().into_owned();
        let accel = fixture_accel(&fixture);
        if accel == "kvm" && !host_has_kvm() {
            eprintln!("skipping {name}: needs /dev/kvm (accel=kvm in metadata)");
            continue;
        }

        // The tool writes the regenerated tables to the path that metadata.json declares.
        let captured = fixture_acpi_tables(&fixture);
        let expected_bytes = std::fs::read(&captured).expect("read captured acpi_tables.bin");

        // Move the captured file aside so the tool can write a fresh one in
        // its place; the comparison happens after.
        let stash = captured.with_extension("bin.stash");
        std::fs::rename(&captured, &stash).expect("stash captured bytes");

        let distro = fixture_distribution(&fixture);
        let ovmf_version = ovmf_version_for_fixture(&name);

        let status = Command::new(&cli)
            .arg(fixture.join("metadata.json"))
            .args(["--platform-only", "--boot-mode", "direct"])
            .args([
                "--distribution",
                &distro,
                "--ovmf-version",
                &ovmf_version,
                "--create-acpi-tables",
            ])
            .status();

        // Always restore the captured copy, even on error.
        if !captured.exists() {
            // Re-stash so the post-comparison can fail meaningfully.
            std::fs::rename(&stash, &captured).expect("restore captured bytes");
            panic!(
                "{name}: --create-acpi-tables didn't produce acpi_tables.bin (status={status:?})"
            );
        }
        let regenerated = std::fs::read(&captured).expect("read regenerated acpi_tables.bin");
        // Replace the just-generated file with the captured one so subsequent
        // test runs see a stable working tree.
        std::fs::rename(&stash, &captured).expect("restore captured bytes");

        assert_eq!(
            regenerated.len(),
            expected_bytes.len(),
            "{name}: regenerated len differs (got {}, expected {})",
            regenerated.len(),
            expected_bytes.len(),
        );
        assert!(
            regenerated == expected_bytes,
            "{name}: regenerated acpi_tables.bin differs from checked-in fixture",
        );
    }
}

#[test]
#[ignore = "needs Docker + buildx + several minutes; run with --ignored"]
fn qemu_8_1_generates_acpi_and_platform_measurements() {
    let _guard = GENERATOR_LOCK.lock().unwrap();
    let bios = fixtures_dir()
        .join("OVMF.fd")
        .canonicalize()
        .expect("fetch the shared firmware first: ./tests/fetch_ovmf.sh");
    let dir = tempfile::tempdir().unwrap();
    let metadata_path = dir.path().join("metadata.json");
    let metadata = serde_json::json!({
        "boot_config": {
            "cpus": 2,
            "memory": "1G",
            "bios": bios,
            "acpi_tables": "acpi_tables.bin",
            "qemu": {
                "machine": "pc-q35-8.1,hpet=off,confidential-guest-support=tdx",
                "cpu": "Skylake-Server,phys-bits=46",
                "accel": "tcg",
                "objects": ["tdx-guest,id=tdx"],
                "devices": ["virtio-rng-pci"],
                "serial": "stdio"
            }
        },
        "direct": {"kernel": "/dev/null", "initrd": "/dev/null", "cmdline": ""}
    });
    std::fs::write(&metadata_path, serde_json::to_vec(&metadata).unwrap()).unwrap();
    let measurements_path = dir.path().join("measurements.json");
    let status = Command::new(cli_binary())
        .arg(&metadata_path)
        .args(["--platform-only", "--boot-mode", "direct", "--json-file"])
        .arg(&measurements_path)
        .args([
            "--qemu-version",
            "8.1.3",
            "--ovmf-version",
            "2025.02-3ubuntu2",
            "--create-acpi-tables",
        ])
        .status()
        .expect("invoke CLI; build it first with cargo build --release");
    assert!(status.success(), "QEMU 8.1.3 ACPI generation failed");

    let tables = std::fs::read(dir.path().join("acpi_tables.bin")).unwrap();
    for signature in [b"DSDT", b"FACP", b"APIC", b"RSDT"] {
        assert!(
            tables.windows(4).any(|bytes| bytes == signature),
            "generated tables missing {signature:?}"
        );
    }
    let measurements: serde_json::Value =
        serde_json::from_slice(&std::fs::read(measurements_path).unwrap()).unwrap();
    for register in ["mrtd", "rtmr0"] {
        let value = measurements[register].as_str().unwrap();
        assert_eq!(value.len(), 96, "{register} must contain SHA-384 hex");
        assert!(value.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}

fn which(prog: &str) -> bool {
    Command::new("which")
        .arg(prog)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
