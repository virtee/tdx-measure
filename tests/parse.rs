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
//!
//! The direct-runtime cases separately check RTMR2 from metadata and captured
//! expectations without requiring a kernel image or full event logs.
//! The tdvf-before-202411 case checks MRTD, RTMR0, RTMR1 and RTMR2 against a live TD
//! capture with OVMF 2024.02-3+tdx1.0 and needs the kernel and initrd downloaded by
//! tests/fetch_fixtures.sh.

use std::path::{Path, PathBuf};

#[path = "support/pe_kernel.rs"]
mod pe_kernel;

use sha2::{Digest, Sha384};
use tdx_measure::{
    ovmf_exposes_smbios_measurement, parse_ovmf_version, BootMode, ImageConfig, Machine,
    MeasurementSelection, TdxMeasurements,
};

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

const DIRECT_RUNTIME_CASES: [&str; 3] = ["no-initrd", "empty-initrd", "invalid-initrd"];

#[derive(Debug, serde::Deserialize)]
struct DirectRuntimeExpected {
    rtmr2: String,
    rtmr2_events: Vec<String>,
}

/// Loads pinned RTMR2 expectations for a direct-runtime fixture case.
fn direct_runtime_expected(fixture: &Path, case: &str) -> DirectRuntimeExpected {
    serde_json::from_reader(
        std::fs::File::open(fixture.join(format!("expected-{case}.json")))
            .expect("read runtime expectations"),
    )
    .expect("parse runtime expectations")
}

/// Extends ordered SHA-384 event digests from an initial all-zero RTMR2.
fn replay_event_digests(digests: &[String]) -> String {
    let mut replayed = vec![0u8; 48];
    for digest in digests {
        let digest = hex::decode(digest).expect("SHA-384 event digest");
        assert_eq!(digest.len(), 48);
        replayed = Sha384::new()
            .chain_update(&replayed)
            .chain_update(digest)
            .finalize()
            .to_vec();
    }
    hex::encode(replayed)
}

#[test]
fn direct_runtime_rtmr2_matches_expected_json() {
    let fixture = fixtures_dir().join("direct-runtime");
    let initrd_dir = tempfile::tempdir().expect("create temporary initrd directory");

    // Recreate the captured initrd inputs at runtime so only metadata and digests need to be checked in.
    std::fs::write(initrd_dir.path().join("empty-initrd.img"), b"")
        .expect("write temporary empty initrd");
    std::fs::write(initrd_dir.path().join("invalid-initrd.img"), [0u8; 2])
        .expect("write temporary invalid initrd");
    for case in DIRECT_RUNTIME_CASES {
        let metadata_path = fixture.join(format!("metadata-{case}.json"));
        let config: ImageConfig = serde_json::from_reader(
            std::fs::File::open(&metadata_path).expect("read runtime metadata"),
        )
        .expect("parse runtime metadata");
        let expected = direct_runtime_expected(&fixture, case);

        // Check that the recorded event sequence reconstructs the captured register before measuring from inputs.
        assert_eq!(
            replay_event_digests(&expected.rtmr2_events),
            expected.rtmr2,
            "replayed RTMR2 for {case}"
        );
        let direct = config.direct.as_ref().expect("direct config required");
        let initrd = direct
            .initrd
            .as_ref()
            .map(|path| initrd_dir.path().join(path));
        let machine = Machine::builder()
            .maybe_initrd(
                initrd
                    .as_ref()
                    .map(|path| path.to_str().expect("UTF-8 initrd path")),
            )
            .maybe_kernel_cmdline(direct.cmdline.as_deref())
            .boot_mode(BootMode::Direct)
            .metadata_path(&metadata_path)
            .create_acpi_table(false)
            // The captured firmware predates the OVMF change from appending to prefixing the initrd argument.
            .ovmf_version((2025, 2))
            .build();
        // Check the public measurement path against the same captured RTMR2 without using the recorded event digests as inputs.
        assert_eq!(
            hex::encode(machine.measure_rtmr2().unwrap()),
            expected.rtmr2,
            "RTMR2 mismatch for {case}"
        );
    }
}

#[derive(Debug, serde::Deserialize)]
struct RuntimeCaptureExpected {
    mrtd: String,
    rtmr0: String,
    rtmr0_events: Vec<String>,
    rtmr1: String,
    rtmr1_events: Vec<String>,
    rtmr2: String,
    rtmr2_events: Vec<String>,
}

#[test]
fn tdvf_before_202411_matches_live_td_capture() {
    let fixture = fixtures_dir().join("tdvf-before-202411");
    let metadata_path = fixture.join("metadata-runtime.json");
    let config: ImageConfig = serde_json::from_reader(
        std::fs::File::open(&metadata_path).expect("read runtime metadata"),
    )
    .expect("parse runtime metadata");
    let expected: RuntimeCaptureExpected = serde_json::from_reader(
        std::fs::File::open(fixture.join("expected.json")).expect("read expected.json"),
    )
    .expect("parse expected.json");

    // Check that the recorded event sequences reconstruct the captured registers before measuring from inputs.
    assert_eq!(
        replay_event_digests(&expected.rtmr0_events),
        expected.rtmr0,
        "replayed RTMR0"
    );
    assert_eq!(
        replay_event_digests(&expected.rtmr1_events),
        expected.rtmr1,
        "replayed RTMR1"
    );
    assert_eq!(
        replay_event_digests(&expected.rtmr2_events),
        expected.rtmr2,
        "replayed RTMR2"
    );

    let boot_config = config.boot_config.as_ref().expect("boot_config required");
    let direct = config.direct.as_ref().expect("direct config required");
    let bios = fixture.join(boot_config.bios.as_deref().expect("bios required"));
    assert!(
        bios.is_file(),
        "{} missing — run `tests/fetch_fixtures.sh`",
        bios.display()
    );
    // tests/fetch_fixtures.sh downloads the kernel and initrd.
    let kernel = fixture.join(direct.kernel.as_deref().expect("kernel required"));
    let initrd = fixture.join(direct.initrd.as_deref().expect("initrd required"));
    let acpi_path = fixture.join(
        boot_config
            .acpi_tables
            .as_deref()
            .expect("acpi_tables required"),
    );
    for input in [&kernel, &initrd] {
        assert!(
            input.is_file(),
            "{} missing — run `tests/fetch_fixtures.sh`",
            input.display()
        );
    }

    let machine = Machine::builder()
        .maybe_cpu_count(boot_config.cpus)
        .memory_size(config.memory_size().expect("memory size"))
        .firmware(bios.to_str().expect("UTF-8 firmware path"))
        .acpi_tables(acpi_path.to_str().expect("UTF-8 ACPI path"))
        .kernel(kernel.to_str().expect("UTF-8 kernel path"))
        .initrd(initrd.to_str().expect("UTF-8 initrd path"))
        .maybe_kernel_cmdline(direct.cmdline.as_deref())
        .boot_mode(BootMode::Direct)
        .metadata_path(&metadata_path)
        .create_acpi_table(false)
        // The capture ran QEMU 8.2.2, which writes the initrd size and load address into the kernel setup header before OVMF hashes the kernel.
        .qemu_release((8, 2))
        // An OVMF version before 2024.11 also selects the page order of the capture's host stack, which adds all pages of a TDVF section before extending them.
        .ovmf_version(parse_ovmf_version("2024.02-3+tdx1.0").expect("OVMF version"))
        .build();
    // Check the public measurement path against the captured registers without using the recorded event digests as inputs.
    assert_eq!(
        hex::encode(machine.measure_mrtd().unwrap()),
        expected.mrtd,
        "MRTD must reproduce the live TD capture"
    );
    assert_eq!(
        hex::encode(machine.measure_rtmr0().unwrap()),
        expected.rtmr0,
        "RTMR0 must reproduce the live TD capture"
    );
    assert_eq!(
        hex::encode(machine.measure_rtmr1().unwrap()),
        expected.rtmr1,
        "RTMR1 must reproduce the live TD capture"
    );
    // This firmware appends `initrd=initrd` to the command line that RTMR2 measures before the initrd.
    assert_eq!(
        hex::encode(machine.measure_rtmr2().unwrap()),
        expected.rtmr2,
        "RTMR2 must reproduce the live TD capture"
    );
}

/// Reads metadata.json and returns the parsed config plus its path, for the caller to resolve fixture-relative fields and build a Machine to measure platform registers on.
fn machine_for(fixture: &Path) -> (ImageConfig, PathBuf) {
    let raw = std::fs::read_to_string(fixture.join("metadata.json")).expect("read metadata.json");
    let cfg: ImageConfig = serde_json::from_str(&raw).expect("parse metadata.json");
    (cfg, fixture.join("metadata.json"))
}

#[test]
fn shared_ovmf_present() {
    assert!(
        ovmf_path().is_file(),
        "tests/fixtures/OVMF.fd missing — run `tests/fetch_fixtures.sh`"
    );
    assert!(
        fixtures_dir().join("OVMF-2024.02-3+tdx1.0.fd").is_file(),
        "tests/fixtures/OVMF-2024.02-3+tdx1.0.fd missing — run `tests/fetch_fixtures.sh`"
    );
}

struct PlatformFixture {
    name: String,
    expected: Expected,
    metadata_path: PathBuf,
    cpu_count: Option<u8>,
    memory_size: u64,
    bios: String,
    acpi: String,
    smbios: Option<String>,
    ovmf_version: (u16, u8),
}

impl PlatformFixture {
    fn load(fixture: &Path) -> Self {
        let name = fixture.file_name().unwrap().to_string_lossy().into_owned();
        let expected: Expected = serde_json::from_reader(
            std::fs::File::open(fixture.join("expected.json")).expect("read expected.json"),
        )
        .expect("parse expected.json");

        let (cfg, metadata_path) = machine_for(fixture);
        let bc = cfg.boot_config.as_ref().expect("boot_config required");

        // Resolve fixture-relative paths the same way the CLI does, so fixtures shipping their own OVMF.fd are measured against the firmware they declare.
        let parent = metadata_path.parent().unwrap();
        let acpi = parent.join(bc.acpi_tables.as_deref().expect("acpi_tables required"));
        let bios = parent.join(bc.bios.as_deref().expect("bios required"));

        if !bios.is_file() {
            panic!(
                "firmware file missing for {name}: {} — run `tests/fetch_fixtures.sh`",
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

        Self {
            name,
            expected,
            metadata_path,
            cpu_count: bc.cpus,
            memory_size: cfg.memory_size().expect("memory_size"),
            bios: bios_str,
            acpi: acpi_str,
            smbios: smbios_str,
            ovmf_version,
        }
    }

    fn machine<'a>(&'a self, acpi_override: Option<&'a str>) -> Machine<'a> {
        Machine::builder()
            .maybe_cpu_count(self.cpu_count)
            .memory_size(self.memory_size)
            .firmware(self.bios.as_str())
            .acpi_tables(self.acpi.as_str())
            .maybe_rsdp(acpi_override)
            .maybe_table_loader(acpi_override)
            .maybe_smbios(self.smbios.as_deref())
            .boot_mode(BootMode::Direct)
            .metadata_path(&self.metadata_path)
            .create_acpi_table(false)
            .ovmf_version(self.ovmf_version)
            .build()
    }
}

/// Measures MRTD and RTMR0 of `fixture` the way the CLI does.
/// `firmware` overrides `boot_config.bios` with another file in the fixture directory.
fn measure_fixture(fixture: &Path, firmware: Option<&str>) -> anyhow::Result<TdxMeasurements> {
    let mut fixture = PlatformFixture::load(fixture);
    if let Some(firmware) = firmware {
        let bios = fixture.metadata_path.parent().unwrap().join(firmware);
        if !bios.is_file() {
            panic!(
                "firmware file missing for {}: {} — run `tests/fetch_fixtures.sh`",
                fixture.name,
                bios.display()
            );
        }
        fixture.bios = bios.display().to_string();
    }
    fixture
        .machine(None)
        .measure_selected(MeasurementSelection::PLATFORM)
}

#[test]
fn measure_platform_matches_expected_json_for_every_fixture() {
    for path in discover_fixtures() {
        let fixture = PlatformFixture::load(&path);
        let name = &fixture.name;

        // Missing and explicitly empty overrides should both derive RSDP and the table loader from the captured ACPI tables.
        for acpi_override in [None, Some("")] {
            let machine = fixture.machine(acpi_override);
            let measurements = machine
                .measure_selected(MeasurementSelection::PLATFORM)
                .unwrap_or_else(|err| {
                    panic!(
                        "platform measurement failed for {name} with ACPI override {acpi_override:?}: {err:#}"
                    )
                });
            assert_eq!(
                hex::encode(&measurements.mrtd),
                fixture.expected.mrtd,
                "mrtd mismatch for {name} with ACPI override {acpi_override:?}"
            );
            assert_eq!(
                hex::encode(&measurements.rtmr0),
                fixture.expected.rtmr0,
                "rtmr0 mismatch for {name} with ACPI override {acpi_override:?}"
            );
        }
    }
}

#[test]
fn measure_selected_matches_expected_registers_for_every_fixture() {
    let initrd_dir = tempfile::tempdir().expect("create temporary initrd directory");
    let initrd_path = initrd_dir.path().join("initrd.img");
    std::fs::write(&initrd_path, b"test initrd").expect("write temporary initrd");

    for path in discover_fixtures() {
        let fixture = PlatformFixture::load(&path);
        let name = &fixture.name;
        let mut machine = fixture.machine(None);
        machine.initrd = Some(initrd_path.to_str().unwrap());

        // The fixtures record only platform digests, so use the standalone RTMR2 method as the reference for this synthetic initrd.
        let expected_mrtd = hex::decode(&fixture.expected.mrtd).expect("decode expected MRTD");
        let expected_rtmr0 = hex::decode(&fixture.expected.rtmr0).expect("decode expected RTMR0");
        let expected_rtmr2 = machine
            .measure_rtmr2()
            .unwrap_or_else(|err| panic!("standalone RTMR2 failed for {name}: {err:#}"));

        // Exercise all eight combinations of the three registers this fixture setup can measure.
        for mrtd in [false, true] {
            for rtmr0 in [false, true] {
                for rtmr2 in [false, true] {
                    let selection = MeasurementSelection {
                        mrtd,
                        rtmr0,
                        rtmr1: false,
                        rtmr2,
                    };
                    let selected = machine.measure_selected(selection).unwrap_or_else(|err| {
                        panic!("measure_selected failed for {name} with {selection:?}: {err:#}")
                    });

                    // Skipped registers must have no bytes, rather than a digest of empty input.
                    for (register, enabled, actual, reference) in [
                        ("MRTD", mrtd, selected.mrtd, expected_mrtd.as_slice()),
                        ("RTMR0", rtmr0, selected.rtmr0, expected_rtmr0.as_slice()),
                        ("RTMR1", false, selected.rtmr1, &[]),
                        ("RTMR2", rtmr2, selected.rtmr2, expected_rtmr2.as_slice()),
                    ] {
                        assert_eq!(
                            actual,
                            if enabled { reference } else { &[] },
                            "{register} mismatch for {name} with {selection:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn platform_measurements_read_current_firmware() {
    let fixture = fixtures_dir().join("canonical-defaults");
    let (config, metadata_path) = machine_for(&fixture);
    let boot_config = config.boot_config.as_ref().unwrap();
    let acpi = fixture.join(boot_config.acpi_tables.as_deref().unwrap());
    let firmware_a = ovmf_path();
    let firmware_b = fixtures_dir()
        .join("upstream-edk2-202502")
        .join("OVMF-edk2-stable202502.fd");
    let directory = tempfile::tempdir().unwrap();
    let firmware = directory.path().join("firmware.fd");
    std::fs::copy(&firmware_a, &firmware).unwrap();

    let mut machine = Machine::builder()
        .maybe_cpu_count(boot_config.cpus)
        .memory_size(config.memory_size().unwrap())
        .firmware(firmware.to_str().unwrap())
        .acpi_tables(acpi.to_str().unwrap())
        .boot_mode(BootMode::Direct)
        .metadata_path(&metadata_path)
        .create_acpi_table(false)
        .ovmf_version((2025, 2))
        .build();

    // Replace the bytes at the same path to catch stale firmware cached by path.
    let first = machine
        .measure_selected(MeasurementSelection::PLATFORM)
        .unwrap();
    std::fs::copy(&firmware_b, &firmware).unwrap();
    let second = machine
        .measure_selected(MeasurementSelection::PLATFORM)
        .unwrap();
    assert_ne!(first.mrtd, second.mrtd);
    assert_ne!(first.rtmr0, second.rtmr0);

    // Point the same machine at the original image and expect its original digests.
    machine.firmware = firmware_a.to_str();
    let third = machine
        .measure_selected(MeasurementSelection::PLATFORM)
        .unwrap();
    assert_eq!(first.mrtd, third.mrtd);
    assert_eq!(first.rtmr0, third.rtmr0);

    // A missing file must fail the current call without preventing a successful retry.
    machine.firmware = firmware.to_str();
    std::fs::remove_file(&firmware).unwrap();
    assert!(machine
        .measure_selected(MeasurementSelection::PLATFORM)
        .is_err());
    std::fs::copy(&firmware_a, &firmware).unwrap();
    let restored = machine
        .measure_selected(MeasurementSelection::PLATFORM)
        .unwrap();
    assert_eq!(restored.mrtd, first.mrtd);
    assert_eq!(restored.rtmr0, first.rtmr0);

    machine.firmware = None;
    for result in [machine.measure_mrtd(), machine.measure_rtmr0()] {
        assert_eq!(
            result.unwrap_err().to_string(),
            "Firmware path is required for MRTD and RTMR0"
        );
    }
}

#[test]
fn measure_selected_mrtd_and_rtmr1_matches_individual_digests() {
    let fixture = fixtures_dir().join("canonical-defaults");
    let expected: Expected = serde_json::from_reader(
        std::fs::File::open(fixture.join("expected.json")).expect("read expected.json"),
    )
    .expect("parse expected.json");
    let (config, metadata_path) = machine_for(&fixture);
    let firmware = ovmf_path();

    let directory = tempfile::tempdir().expect("create temporary runtime directory");
    let kernel = directory.path().join("vmlinuz");
    let initrd = directory.path().join("initrd.img");
    std::fs::write(&kernel, pe_kernel::synthetic_pe_kernel()).expect("write synthetic kernel");
    std::fs::write(&initrd, vec![0xab; 0x1000]).expect("write temporary initrd");
    let missing_qcow2 = directory.path().join("missing.qcow2");

    // Leave ACPI and the kernel command line unset to verify MRTD and RTMR1 do not need those RTMR0 and RTMR2 inputs.
    let mut machine = Machine::builder()
        .memory_size(config.memory_size().expect("memory_size"))
        .firmware(firmware.to_str().unwrap())
        .kernel(kernel.to_str().unwrap())
        .initrd(initrd.to_str().unwrap())
        .boot_mode(BootMode::Direct)
        .metadata_path(&metadata_path)
        .create_acpi_table(false)
        .qemu_release((9, 2))
        .ovmf_version((2024, 11))
        .build();

    let selected = machine
        .measure_selected(MeasurementSelection {
            mrtd: true,
            rtmr0: false,
            rtmr1: true,
            rtmr2: false,
        })
        .unwrap();

    assert_eq!(hex::encode(&selected.mrtd), expected.mrtd);
    assert_eq!(selected.mrtd, machine.measure_mrtd().unwrap());
    assert_eq!(selected.rtmr1.len(), 48);
    assert_eq!(selected.rtmr1, machine.measure_rtmr1().unwrap());
    assert!(selected.rtmr0.is_empty());
    assert!(selected.rtmr2.is_empty());

    // Omitting OVMF makes the page order of MRTD and the separator placement of RTMR0 and RTMR1 ambiguous.
    // The indirect boot disk does not exist, so the version check must fail before any boot input is read.
    machine.ovmf_version = None;
    machine.qcow2 = Some(missing_qcow2.to_str().unwrap());
    for boot_mode in [BootMode::Direct, BootMode::Indirect] {
        machine.boot_mode = boot_mode;
        for result in [
            machine.measure_mrtd(),
            machine.measure_rtmr0(),
            machine.measure_rtmr1(),
        ] {
            let error = result.unwrap_err();
            assert!(
                error
                    .root_cause()
                    .to_string()
                    .contains("OVMF version is required"),
                "{error:#}"
            );
        }
    }
}

#[test]
fn direct_rtmr1_places_separator_at_ovmf_2024_11_cutoff() {
    let directory = tempfile::tempdir().unwrap();
    let kernel = directory.path().join("vmlinuz");
    std::fs::write(&kernel, pe_kernel::synthetic_pe_kernel()).unwrap();
    // QEMU 10.2 leaves the synthetic kernel unpatched, so only the OVMF version varies between cases.
    let mut machine = Machine::builder()
        .kernel(kernel.to_str().unwrap())
        .boot_mode(BootMode::Direct)
        .metadata_path(directory.path())
        .create_acpi_table(false)
        .qemu_release((10, 2))
        .build();
    let selection = MeasurementSelection {
        rtmr1: true,
        ..MeasurementSelection::default()
    };

    // The expected digests were computed offline with Node.js by extending a zeroed RTMR1 with the kernel's Authenticode digest and the ordered SHA-384 event digests.
    // Starting with OVMF 2024.11, RTMR1 includes the separator digest for four zero bytes immediately after the EFI application event.
    for (version, expected) in [
        (
            (2024, 8),
            "3e6bff2aa8dec5f149e8710c9fa873bd87c2db372ad79286cd1139273679a4dd8f4eac4ef2722ddd8070f7a9f45e5372",
        ),
        (
            (2024, 11),
            "ff23556bb6fbe26121447491685064de188f9614dbbbe9b3dd17f5af8d24b742108f7cbf3f286499439b9e9240a4acaf",
        ),
    ] {
        machine.ovmf_version = Some(version);

        // Check each public entry point against the fixed digest because both can agree while choosing the wrong layout.
        let individual = machine.measure_rtmr1().unwrap();
        let selected = machine.measure_selected(selection).unwrap();
        assert_eq!(hex::encode(individual), expected, "RTMR1 for {version:?}");
        assert_eq!(
            hex::encode(selected.rtmr1),
            expected,
            "selected RTMR1 for {version:?}"
        );
    }
}

#[test]
fn measure_matches_all_selected_registers() {
    let fixture = PlatformFixture::load(&fixtures_dir().join("canonical-defaults"));
    let directory = tempfile::tempdir().expect("create temporary runtime directory");
    let kernel = directory.path().join("vmlinuz");
    let initrd = directory.path().join("initrd.img");
    std::fs::write(&kernel, pe_kernel::synthetic_pe_kernel()).expect("write synthetic kernel");
    std::fs::write(&initrd, b"test initrd").expect("write temporary initrd");

    let mut machine = fixture.machine(None);
    machine.kernel = Some(kernel.to_str().unwrap());
    machine.initrd = Some(initrd.to_str().unwrap());
    machine.qemu_release = Some((10, 2));

    let measured = machine.measure().expect("measure all registers");
    let selected = machine
        .measure_selected(MeasurementSelection::ALL)
        .expect("measure explicitly selected registers");

    // Anchor platform digests to the fixture's captured expected values as well as comparing both APIs.
    assert_eq!(hex::encode(&measured.mrtd), fixture.expected.mrtd);
    assert_eq!(hex::encode(&measured.rtmr0), fixture.expected.rtmr0);

    for (register, actual, expected) in [
        ("MRTD", measured.mrtd, selected.mrtd),
        ("RTMR0", measured.rtmr0, selected.rtmr0),
        ("RTMR1", measured.rtmr1, selected.rtmr1),
        ("RTMR2", measured.rtmr2, selected.rtmr2),
    ] {
        assert_eq!(actual.len(), 48, "{register} digest length");
        assert_eq!(actual, expected, "{register} digest mismatch");
    }
}

/// `upstream-edk2-202511-secure-boot` measures a setup-mode copy of `OVMF-edk2-stable202511.ms.fd`.
/// The key-enrolled firmware has a PK, so Secure Boot is enforced and RTMR0 would gain EV_EFI_VARIABLE_AUTHORITY events that tdx-measure does not model.
#[test]
fn secure_boot_enabled_firmware_is_rejected() {
    let fixture = fixtures_dir().join("upstream-edk2-202511-secure-boot");
    let err = measure_fixture(&fixture, Some("OVMF-edk2-stable202511.ms.fd"))
        .expect_err("firmware with an enrolled PK must be rejected");
    assert!(
        format!("{err:#}").contains("Secure Boot is enabled by the firmware"),
        "unexpected error: {err:#}"
    );
}
