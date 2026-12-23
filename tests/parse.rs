//! Walks `tests/fixtures/<name>/` and asserts the tool reproduces the captured
//! `expected.json` measurement for each metadata.json + acpi_tables.bin pair.
//!
//! These are integration tests: they exercise the public library API end-to-end
//! (parse metadata, derive `rsdp`/`table_loader` from the ACPI blob, compute the
//! TD HOB, CFV, and ACPI event-log digests, fold into RTMR0) but stay entirely
//! in-process. No docker, no KVM. They run anywhere `cargo test` runs.
//!
//! New fixtures are picked up automatically by globbing the fixtures dir; see
//! tests/fixtures/README.md for the on-disk layout and tests/regen_fixtures.sh
//! for how the bytes were produced.

use std::path::{Path, PathBuf};

use tdx_measure::{ovmf_exposes_smbios_measurement, parse_ovmf_version, ImageConfig, Machine};

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn ovmf_path() -> PathBuf {
    fixtures_dir().join("OVMF.fd")
}

/// The OVMF version string to pass to `Machine::builder().ovmf_version(...)` for a given fixture.
/// `upstream-edk2-<YYYYMM>` fixtures pin their own versioned firmware built from the matching `edk2-stableYYYYMM` tag (see tests/fixtures/README.md).
/// Every other fixture uses the shared `OVMF.fd`, built from the Ubuntu `2025.02-3ubuntu2.2` package pinned in tests/fetch_ovmf.sh.
fn ovmf_version_for_fixture(name: &str) -> String {
    match name.strip_prefix("upstream-edk2-") {
        Some(suffix) => format!("edk2-stable{suffix}"),
        None => "2025.02-3ubuntu2.2".to_string(),
    }
}

/// Returns each `<fixture>/` under `tests/fixtures/` that ships a
/// `metadata.json`. Bare files (OVMF.fd, README) are skipped.
fn discover_fixtures() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fixtures_dir()
        .read_dir()
        .expect("tests/fixtures missing")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.join("metadata.json").is_file())
        .collect();
    out.sort();
    assert!(!out.is_empty(), "no fixtures found under tests/fixtures/");
    out
}

#[derive(Debug, serde::Deserialize)]
struct Expected {
    mrtd: String,
    rtmr0: String,
}

/// Reads metadata.json and returns the parsed config plus its path, for the caller to resolve fixture-relative fields and build a Machine to `measure_platform()` on.
fn machine_for(fixture: &Path) -> (ImageConfig, PathBuf) {
    let raw = std::fs::read_to_string(fixture.join("metadata.json")).expect("read metadata.json");
    let cfg: ImageConfig = serde_json::from_str(&raw).expect("parse metadata.json");
    (cfg, fixture.join("metadata.json"))
}

#[test]
fn shared_ovmf_present() {
    assert!(
        ovmf_path().is_file(),
        "tests/fixtures/OVMF.fd missing — run `tests/fetch_ovmf.sh`"
    );
}

#[test]
fn measure_platform_matches_expected_json_for_every_fixture() {
    for fixture in discover_fixtures() {
        let name = fixture.file_name().unwrap().to_string_lossy().into_owned();
        let expected: Expected = serde_json::from_reader(
            std::fs::File::open(fixture.join("expected.json")).expect("read expected.json"),
        )
        .expect("parse expected.json");

        let (cfg, metadata_path) = machine_for(&fixture);
        let bc = cfg.boot_config.as_ref().expect("boot_config required");

        // Resolve fixture-relative paths the same way the CLI does, so fixtures shipping their own OVMF.fd are measured against the firmware they declare.
        let parent = metadata_path.parent().unwrap();
        let acpi = parent.join(bc.acpi_tables.as_deref().expect("acpi_tables required"));
        let bios = parent.join(bc.bios.as_deref().expect("bios required"));

        if !bios.is_file() {
            panic!(
                "firmware file missing for {name}: {} — run `tests/fetch_ovmf.sh`",
                bios.display()
            );
        }

        let bios_str = bios.display().to_string();
        let acpi_str = acpi.display().to_string();
        let ovmf_version = ovmf_version_for_fixture(&name);
        let ovmf_version = parse_ovmf_version(&ovmf_version)
            .unwrap_or_else(|| panic!("invalid ovmf version for {name}: {ovmf_version}"));

        // Upstream OVMF only measures SMBIOS from 2025.05 onward; resolve the fixture's smbios path the same way the CLI does, so fixtures that predate SMBIOS measurement still succeed without one.
        let smbios_str = ovmf_exposes_smbios_measurement(Some(ovmf_version))
            .then(|| {
                bc.smbios
                    .as_ref()
                    .map(|p| parent.join(p).display().to_string())
            })
            .flatten();

        for acpi_override in [None, Some("")] {
            let machine = Machine::builder()
                .maybe_cpu_count(bc.cpus)
                .memory_size(cfg.memory_size().expect("memory_size"))
                .firmware(bios_str.as_str())
                .acpi_tables(acpi_str.as_str())
                .maybe_rsdp(acpi_override)
                .maybe_table_loader(acpi_override)
                .maybe_smbios(smbios_str.as_deref())
                .direct_boot(true)
                .metadata_path(&metadata_path)
                .create_acpi_table(false)
                .ovmf_version(ovmf_version)
                .build();

            let measurements = machine.measure_platform().unwrap_or_else(|err| {
                panic!(
                    "measure_platform failed for {name} with ACPI override {acpi_override:?}: {err:#}"
                )
            });
            assert_eq!(
                hex::encode(&measurements.mrtd),
                expected.mrtd,
                "mrtd mismatch for {name} with ACPI override {acpi_override:?}"
            );
            assert_eq!(
                hex::encode(&measurements.rtmr0),
                expected.rtmr0,
                "rtmr0 mismatch for {name} with ACPI override {acpi_override:?}"
            );
        }
    }
}
