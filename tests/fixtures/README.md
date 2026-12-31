# tdx-measure test fixtures

The platform fixtures cover different QEMU shapes.
The integration tests at `tests/parse.rs` walk directories containing `metadata.json` and re-run the measurement pipeline against the bytes inside.
The (slower, gated) tests at `tests/regen.rs` additionally drive `--create-acpi-tables` end-to-end to make sure the dumper still produces those exact bytes.
Separate direct-runtime tests use the captured RTMR2 expectations and case-specific metadata described below.
The `tdvf-before-202411` test checks MRTD, RTMR0, RTMR1 and RTMR2 against a live TD capture with OVMF `2024.02-3+tdx1.0`.

## On-disk layout

```
tests/fixtures/
├── OVMF.fd                      # shared firmware blob; fetched locally, not committed
├── OVMF-2024.02-3+tdx1.0.fd     # firmware of tdvf-before-202411; fetched locally, not committed
├── canonical-defaults/
│   ├── metadata.json            # input config (cpu / memory / qemu block / ...)
│   ├── acpi_tables.bin          # the ACPI blob the tool produces for this shape
│   ├── expected.json            # { mrtd, rtmr0 } expected from --platform-only
│   └── distribution             # optional; --distribution used to regenerate this fixture
├── q35-with-hpet/
│   └── … (same layout)
├── q35-32vcpu-16g-tables/
│   ├── SOURCE-OF-TRUTH.md        # capture provenance and the fixtures that share these tables
│   ├── acpi_tables.bin           # ACPI tables captured in live TDs of the upstream-edk2 fixtures
│   └── smbios_tables.bin         # SMBIOS tables captured in the same TDs, measured into RTMR0 from edk2-stable202505 on
├── upstream-edk2-202502/
│   ├── OVMF-edk2-stable202502.fd # versioned firmware; built locally, not committed
│   └── metadata.json, expected.json, SOURCE-OF-TRUTH.md (tables in ../q35-32vcpu-16g-tables)
├── upstream-edk2-202505/
│   ├── OVMF-edk2-stable202505.fd # versioned firmware; built locally, not committed
│   └── metadata.json, expected.json, SOURCE-OF-TRUTH.md (tables in ../q35-32vcpu-16g-tables)
├── direct-runtime/
│   ├── SOURCE-OF-TRUTH.md        # runtime capture provenance and guest configuration
│   ├── metadata-<case>.json      # direct-boot inputs for each initrd case
│   └── expected-<case>.json      # captured RTMR2 and event digests
├── tdvf-before-202411/
│   ├── SOURCE-OF-TRUTH.md        # live TD capture provenance, host stack and QEMU command
│   ├── metadata-runtime.json     # captured TD shape and direct-boot inputs
│   ├── acpi_tables.bin           # ACPI tables captured in the TD
│   ├── expected.json             # captured MRTD/RTMR0/RTMR1/RTMR2 and event digests
│   ├── vmlinuz-7.0.0-38-generic  # guest kernel downloaded by tests/fetch_fixtures.sh; not committed
│   └── initrd.img-7.0.0-38-generic # guest initrd downloaded by tests/fetch_fixtures.sh; not committed
├── upstream-edk2-202511/
│   ├── OVMF-edk2-stable202511.fd # Firmware from edk2-stable202511 without Secure Boot support; built locally, not committed.
│   └── … (same layout as upstream-edk2-202505)
├── upstream-edk2-202511-secure-boot/
│   ├── OVMF-edk2-stable202511.fd    # Firmware from edk2-stable202511 with Secure Boot support in setup mode; built locally, not committed.
│   ├── OVMF-edk2-stable202511.ms.fd # Firmware from edk2-stable202511 with Secure Boot support and enrolled keys (including PK); built locally, not committed.
│   └── … (same layout as upstream-edk2-202505)
├── shim-fallback/               # indirect boot, checked by tests/shim_fallback.rs instead of tests/parse.rs
│   ├── captures/                # UEFI variables and SMBIOS table captured in the TDs
│   ├── first-boot/              # metadata.json, expected.json { mrtd, rtmr0, rtmr1, rtmr2 }
│   ├── later-boot/              # (same layout)
│   ├── secure-boot-firmware/    # (same layout)
│   ├── SOURCE-OF-TRUTH.md
│   ├── ubuntu-24.04-server-cloudimg-amd64.img # downloaded by tests/fetch_fixtures.sh --shim-fallback; not committed
│   └── later-boot.qcow2         # overlay of the image with NvVars, created by tests/fetch_fixtures.sh --shim-fallback; not committed
└── README.md                    # (this file)
```

`metadata.json` is the fixture input.
The committed fixtures describe direct-boot platforms for MRTD/RTMR0 measurement and ACPI regeneration.
Their metadata omits the `direct` section because those operations do not use a kernel, initrd, or runtime command line.
The platform measurement, ACPI regeneration, and platform-only CLI integration tests select direct boot explicitly.
The platform measurement calls in `tests/regen_fixtures.sh` rely on the CLI default of direct boot when metadata has no `indirect` section.

CLI version-validation tests for full and runtime-only measurement use separate temporary metadata with placeholder files rather than reusing a committed platform fixture.
The placeholder files satisfy regular-file checks so validation reaches the intended stage without computing real runtime measurements.

During integration tests, paths in `boot_config.bios`, `boot_config.acpi_tables`, and `boot_config.smbios` are resolved relative to the fixture directory.
The shared `tests/fixtures/OVMF.fd` file is downloaded by `tests/fetch_fixtures.sh` from the pinned Ubuntu OVMF package.
It is intentionally not committed to the repository.
The `tdvf-before-202411` fixture points `bios` at `../OVMF-2024.02-3+tdx1.0.fd`.
`tests/fetch_fixtures.sh` downloads that file from Canonical's `ppa:kobuk-team/tdx-release` `2024.02-3+tdx1.0` package and verifies its pinned digest; it is not committed either.
It also downloads the guest kernel of the `tdvf-before-202411` capture from the pinned Ubuntu `linux-image-7.0.0-38-generic` package and its initrd from the pinned Ubuntu cloud image release.
The `upstream-edk2-202502` and `upstream-edk2-202505` fixtures each use their own versioned firmware file, `OVMF-edk2-stable202502.fd` and `OVMF-edk2-stable202505.fd` respectively.
`upstream-edk2-202511` and `upstream-edk2-202511-secure-boot` both use `OVMF-edk2-stable202511.fd`, built without and with `SECURE_BOOT_ENABLE`.
For the Secure Boot build, the Dockerfile enrolls keys with `virt-fw-vars` the way Ubuntu builds `OVMF.inteltdx.ms.fd`, keeps that result as `OVMF-edk2-stable202511.ms.fd`, and moves `OVMF-edk2-stable202511.fd` to setup mode (`--delete PK --set-false SecureBootEnable`).
`tests/fetch_fixtures.sh` builds these files with `tests/Dockerfile.edk2-ovmf-build` from the pinned EDK2 commit.
The build also pins its Ubuntu package snapshot and Debian patch archive, and verifies the resulting firmware SHA-256 digest.
All firmware files are local test prerequisites.
They are created or validated by `tests/fetch_fixtures.sh`.
The test suite does not build them automatically.
Run that script once after checking out the repository, or again whenever its pinned inputs change.
Each fixture is regenerated with `--distribution` read from its optional one-line `distribution` file, or `ubuntu:26.04` when there is none.
The distribution selects the QEMU release the dumper builds, so a fixture captured from a TD running another QEMU must pin the matching distribution.
`canonical-defaults` pins `ubuntu:25.04` (QEMU 9.2.1), the upstream release of the kobuk-team/tdx-release PPA QEMU that Canonical's direct-boot reference is built against.
The `upstream-edk2-202502`, `upstream-edk2-202505` and both `upstream-edk2-202511*` fixtures read their captured tables from `q35-32vcpu-16g-tables/`, which their live TDs reproduced byte for byte, instead of committing copies.
Upstream OVMF only measures the SMBIOS table into RTMR0 from `edk2-stable202505` onward, so `upstream-edk2-202502` does not set `boot_config.smbios`.

The direct-boot kernel `tests/fixtures/direct-boot-kernel/vmlinuz` (Ubuntu's signed `vmlinuz-6.17.0-40-generic`) is downloaded by `tests/fetch_kernel.sh` from the pinned Ubuntu package and is not committed either; `tests/direct_boot_rtmr1.rs` checks its RTMR1 against independently verified digests.

When the QEMU pin or fixture metadata changes, use `tests/regen_fixtures.sh` to refresh tool-generated fixture data.
The script preserves captured ACPI tables and compares the two `upstream-edk2-202511*` fixtures' predicted MRTD and RTMR0 against their live-TD `expected.json` files without rewriting them.
Update those live-TD digests only from a new capture.

## Current shapes

The fixtures fall into two flavours depending on where the ground-truth bytes in `acpi_tables.bin` came from:

- **tool-generated** — `acpi_tables.bin` is what `tdx-measure --create-acpi-tables` produced for the configuration in `metadata.json`.
  The parse test catches measurement-pipeline drift (different RTMR0 from the same input bytes); the regen test catches dumper self-inconsistency.
  Both fixtures here move together if the dumper has a latent bug, so they don't prove correctness against an external oracle.

- **runtime-captured** — `acpi_tables.bin` was extracted from a live TD via the in-guest `extract_config_files.py` script (reads `/sys/firmware/qemu_fw_cfg/by_name/etc/acpi/tables/raw`).
  These bytes are what the firmware actually saw; the regen test against them proves that the patched-QEMU dumper produces the same output as a runtime TD would.

| Fixture | Source | Coverage |
|---|---|---|
| `canonical-defaults` | tool-generated | The Canonical direct-boot args used when no `boot_config.qemu` block is present (`hpet=off,smm=off,pic=off`, `-cpu host -accel kvm`). Pins the Canonical-defaults reference RTMR0. |
| `q35-with-hpet` | tool-generated | A generic q35 with HPET on, a handful of `virtio-*-pci` devices, and `accel: "tcg"` so the regen test runs without KVM. Exercises the larger-table-set path of `derive_table_loader` (HPET adds an extra `AddChecksum` + an extra RSDT pointer). |
| `runtime-capture` | runtime-captured | Bytes extracted from a live Intel TDX guest (Tinfoil cvmimage, 8 vCPU / 16 GiB, q35 with HPET and a typical set of `virtio-scsi` / `e1000` / `vhost-vsock` devices). The regen test against this fixture is the only one that catches drift between our patched-QEMU dumper and what an actual TD exposes at runtime. |
| `upstream-edk2-202502` | runtime-captured | Bytes extracted from a live Intel TDX guest (32 vCPU / 16 GiB, q35 with `kernel_irqchip=split`) booted with `-bios OVMF-edk2-stable202502.fd`; see `SOURCE-OF-TRUTH.md` for the exact QEMU command. `acpi_tables.bin` was extracted in-guest via `extract_config_files.py` and is shared in `q35-32vcpu-16g-tables/`. Exercises MRTD/CFV measurement against a real OVMF binary built from upstream EDK2. |
| `upstream-edk2-202505` | runtime-captured | Bytes extracted from a live Intel TDX guest (32 vCPU / 16 GiB, q35 with `kernel_irqchip=split`) booted with `-bios OVMF-edk2-stable202505.fd`; see `SOURCE-OF-TRUTH.md` for the exact QEMU command. `acpi_tables.bin` and `smbios_tables.bin` were both extracted in-guest via `extract_config_files.py` and are shared in `q35-32vcpu-16g-tables/`. `edk2-stable202505` is the first upstream release that measures the SMBIOS table into RTMR0, registers two direct-boot entries (`Boot0000` BootManagerMenuApp + `Boot0001` EFI Firmware Setup) instead of one, and measures the fw_cfg `BootMenu`/`bootorder` items into RTMR0, so this fixture is the only one exercising all three of those measurement paths for direct boot. |
| `direct-runtime` | runtime-captured | RTMR2 and ordered CCEL event digests captured from a live Ubuntu 24.04 Intel TDX guest (1 vCPU / 16 GiB, QEMU 8.1.90 with Intel TDX patches, pre-`edk2-stable202508` OVMF) for `no-initrd`, `empty-initrd`, and `invalid-initrd`; see `SOURCE-OF-TRUTH.md` for the capture configuration. Omits `metadata.json` and `acpi_tables.bin` so `tests/regen_fixtures.sh` skips it; temporary empty/invalid initrd files are generated at test runtime. |
| `upstream-edk2-202511` | runtime-captured | The ACPI and SMBIOS tables in `q35-32vcpu-16g-tables/`, captured again with the same `ubuntu:26.04` TD shape (32 vCPU / 16 GiB, q35 with `kernel_irqchip=split`) with `-bios OVMF-edk2-stable202511.fd` built without Secure Boot support; see `SOURCE-OF-TRUTH.md` for live Ubuntu 26.04 TDREPORT verification. Pairs with `upstream-edk2-202511-secure-boot` to verify MRTD and RTMR0 changes from Secure Boot firmware. |
| `upstream-edk2-202511-secure-boot` | runtime-captured | The same `metadata.json` and shared tables as `upstream-edk2-202511`, measured with the Secure Boot build of `edk2-stable202511` in setup mode (`KEK`, `db`, `dbx` populated); see `SOURCE-OF-TRUTH.md` for live Ubuntu 26.04 TDREPORT verification. `tests/parse.rs` checks that the key-enrolled `OVMF-edk2-stable202511.ms.fd` is rejected. |
| `tdvf-before-202411` | runtime-captured | MRTD, RTMR0, RTMR1, RTMR2 and the ordered CCEL event digests of the RTMRs captured from a live Intel TDX guest (4 vCPU / 2 GiB, Ubuntu 24.04 host with the 6.8.0-1028-intel kernel and QEMU 8.2.2 from `ppa:kobuk-team/tdx-release`) booted with `OVMF-2024.02-3+tdx1.0.fd`; see `SOURCE-OF-TRUTH.md`. This firmware measures the boot-services separator into RTMR0 instead of RTMR1. The test reproduces the four registers from the captured ACPI tables and the downloaded kernel and initrd with `Machine::measure_mrtd()`, `Machine::measure_rtmr0()`, `Machine::measure_rtmr1()` and `Machine::measure_rtmr2()`, computing MRTD with the two-pass page order that tdx-measure selects for OVMF before 2024.11, because the KVM of this host stack adds all pages of a TDVF section before extending them. Omits `metadata.json` so platform discovery and `tests/regen_fixtures.sh` skip it; `tests/fetch_fixtures.sh` downloads its kernel and initrd. |
| `shim-fallback` | runtime-captured | Indirect boot of the Ubuntu 24.04 cloud image in live TDs (32 vCPU / 16 GiB, the `upstream-edk2-202505` shape), in three cases: the first boot and a later boot with `edk2-stable202511` without Secure Boot support, and a boot with its Secure Boot build. `expected.json` holds the MRTD and RTMR0-2 of each TDREPORT, and `captures/` the boot variables, MOK variables, `SbatLevel` and SMBIOS table captured in the TDs. Reuses `q35-32vcpu-16g-tables/acpi_tables.bin`, which the TDs had. `tests/shim_fallback.rs` measures each case with the shim fallback detected from the firmware and the disk image; see `SOURCE-OF-TRUTH.md`. |

Adding a new tool-generated fixture: `mkdir tests/fixtures/<name>/` + a new `metadata.json`, then `tests/regen_fixtures.sh` populates the rest.

Adding a new runtime-captured fixture: drop in the externally-extracted `acpi_tables.bin` first, then write `metadata.json` describing the QEMU shape that produced it, and a `distribution` file naming the distribution whose QEMU release the TD ran.
`tests/regen_fixtures.sh` will then verify the dumper's round-trip on it (i.e. the regen output must equal the externally-captured bytes); if you change the dumper and the runtime-captured fixture starts failing, that's the dumper drifting from real-TD behaviour.

## Direct-runtime cases

`direct-runtime` covers `no-initrd`, `empty-initrd`, and `invalid-initrd`.
Each case has `metadata-<case>.json` and `expected-<case>.json`.
Case-specific metadata names keep these runtime-only inputs out of platform fixture discovery and ACPI regeneration.

The metadata preserves the captured command line and initrd filenames (`empty-initrd.img`, `invalid-initrd.img`).
It intentionally omits the kernel: the direct-runtime test in `tests/parse.rs` only measures RTMR2 and needs no kernel image.
That test generates the zero-byte `empty-initrd.img` and two-byte `invalid-initrd.img` (`\x00\x00`) files in a temporary directory at runtime rather than loading committed binaries.
It selects the pre-2025.08 OVMF behavior (`ovmf_version: (2025, 2)`), which appends ` initrd=initrd` only for a nonempty initrd.

`expected-<case>.json` pins the replayed `rtmr2` value from the capture and the ordered RTMR2 digests as `rtmr2_events`.
The integration test replays these saved digests and compares the computed RTMR2 against the pinned value; the full event logs are not needed.
These are runtime ground truth, not output to regenerate with the measurement tool; see `direct-runtime/SOURCE-OF-TRUTH.md` for the capture configuration.

- Absent and zero-byte initrds produce the same RTMR2, containing only the command-line event for this nonempty command line.
- The invalid initrd is still measured as bytes: RTMR2 extends the modified command-line digest followed by the initrd digest, irrespective of whether Linux can unpack it.
- The `src/kernel.rs` regression test uses a small synthetic PE kernel and a temporary empty initrd file to cover RTMR1 separately.
  The kernel is generated at test runtime by the shared `synthetic_pe_kernel()` helper in `tests/support/pe_kernel.rs` and written to a temporary file, not checked into the repository.
  The test checks that RTMR1 extends the Authenticode digest of the expected QEMU 9 kernel header for an empty initrd.
  Separate header tests cover absent and nonempty initrds and the QEMU and OVMF versions that bypass patching.

The synthetic-kernel test does not reproduce the kernel hashes from the live guest.
These tests require no firmware, real kernel image, Docker, or KVM:

```bash
cargo test --test parse direct_runtime
cargo test --lib kernel::tests::direct_runtime
```

## Refresh / setup

```bash
# One-time on a fresh checkout (needs jq, wget and dpkg-deb; also builds the versioned upstream-edk2 fixtures via Docker):
./tests/fetch_fixtures.sh
./tests/fetch_kernel.sh

# Build the release CLI before regenerating fixtures or running tests that invoke the binary:
cargo build --release

# When the QEMU pin or a fixture's metadata.json changes (needs jq + Docker):
./tests/regen_fixtures.sh

# Fast tests (any host, once the fixtures above are fetched/built):
cargo test --release --test parse

# Slow tests (needs Docker + buildx; KVM optional, only used by canonical-defaults):
cargo test --release --test regen -- --ignored --nocapture

# Indirect-boot tests (needs wget, python3, qemu-img and guestfish; KVM optional, it only speeds up guestfish):
./tests/fetch_fixtures.sh --shim-fallback
cargo test --release --test shim_fallback -- --ignored --nocapture
```

The regen suite also has a QEMU 8.1 smoke test. It uses temporary metadata with `pc-q35-8.1` and TCG, builds the official QEMU `8.1.3` release selected only by `--qemu-version`, measures with the shared `OVMF.fd` (`--ovmf-version 2025.02-3ubuntu2`), and requires ACPI output plus MRTD/RTMR0 calculation to succeed:

```bash
cargo build --release
cargo test --release --test regen qemu_8_1 -- --ignored --nocapture
```

This is a compatibility test, not a comparison against a vendor's QEMU 8.1 tree with Intel TDX patches or a runtime-captured measurement.
