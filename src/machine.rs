/*
 * Copyright (c) 2025 Phala Network
 * Copyright (c) 2025 Tinfoil Inc
 * Copyright (c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
use crate::docker::QemuPkg;
use crate::tdvf::{ovmf_measures_separator_in_rtmr0, page_add_order, Tdvf};
use crate::{image, kernel, TdxMeasurements};
use anyhow::{Context, Result};
use fs_err as fs;
use log::debug;
use std::path::Path;

/// Measurements to compute.
/// Skipped measurement registers are returned as empty vectors.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MeasurementSelection {
    pub mrtd: bool,
    pub rtmr0: bool,
    pub rtmr1: bool,
    pub rtmr2: bool,
}

impl MeasurementSelection {
    /// Selects all four TDX measurement registers.
    pub const ALL: Self = Self {
        mrtd: true,
        rtmr0: true,
        rtmr1: true,
        rtmr2: true,
    };

    /// Selects the platform registers (`MRTD` and `RTMR0`).
    pub const PLATFORM: Self = Self {
        mrtd: true,
        rtmr0: true,
        rtmr1: false,
        rtmr2: false,
    };

    /// Selects the runtime registers (`RTMR1` and `RTMR2`).
    pub const RUNTIME: Self = Self {
        mrtd: false,
        rtmr0: false,
        rtmr1: true,
        rtmr2: true,
    };
}

/// The guest boot mode to use when computing TD measurements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMode {
    /// Direct kernel boot (`-kernel` with optional `-initrd`).
    Direct,
    /// Indirect boot through UEFI firmware and bootloader in a QCOW2 disk image.
    Indirect,
}

impl BootMode {
    /// Returns `true` if the guest boots directly.
    pub const fn is_direct(self) -> bool {
        matches!(self, Self::Direct)
    }

    /// Returns `true` if the guest boots indirectly.
    pub const fn is_indirect(self) -> bool {
        matches!(self, Self::Indirect)
    }
}

#[derive(Debug, bon::Builder)]
pub struct Machine<'a> {
    pub cpu_count: Option<u8>,
    pub memory_size: Option<u64>,
    pub qcow2: Option<&'a str>,
    pub firmware: Option<&'a str>,
    pub kernel: Option<&'a str>,
    pub initrd: Option<&'a str>,
    pub kernel_cmdline: Option<&'a str>,
    pub acpi_tables: Option<&'a str>,
    pub rsdp: Option<&'a str>,
    pub table_loader: Option<&'a str>,
    pub boot_order: Option<&'a str>,
    pub path_boot_xxxx: Option<&'a str>,
    pub smbios: Option<&'a str>,
    pub mok_list: Option<&'a str>,
    pub mok_list_trusted: Option<&'a str>,
    pub mok_list_x: Option<&'a str>,
    pub sbat_level: Option<&'a str>,
    pub boot_mode: BootMode,
    pub metadata_path: &'a Path,
    pub create_acpi_table: bool,
    pub qemu_release: Option<(u32, u32)>,
    pub qemu_pkg: Option<QemuPkg<'a>>,
    pub ovmf_version: Option<(u16, u8)>,
}

/// Validated runtime inputs required to compute RTMR1.
enum Rtmr1Inputs<'a> {
    Direct {
        kernel: &'a str,
        initrd: Option<&'a str>,
        memory_size: Option<u64>,
        patch_header: bool,
    },
    Indirect {
        qcow2: &'a str,
    },
}

impl Rtmr1Inputs<'_> {
    /// Computes RTMR1 using the measurement routine for the selected boot mode.
    fn measure(self, ovmf_version: Option<(u16, u8)>) -> Result<Vec<u8>> {
        let separator_in_rtmr0 = ovmf_measures_separator_in_rtmr0(ovmf_version)?;
        match self {
            Self::Direct {
                kernel,
                initrd,
                memory_size,
                patch_header,
            } => kernel::measure_rtmr1_direct(
                kernel,
                initrd,
                memory_size,
                0x28000,
                patch_header,
                separator_in_rtmr0,
            ),
            Self::Indirect { qcow2 } => image::measure_rtmr1_from_qcow2(qcow2, separator_in_rtmr0),
        }
    }
}

/// Validated runtime inputs required to compute RTMR2.
enum Rtmr2Inputs<'a> {
    Direct {
        initrd: Option<&'a str>,
        cmdline: Option<&'a str>,
        ovmf_version: (u16, u8),
    },
    Indirect {
        qcow2: &'a str,
        cmdline: &'a str,
        mok_list: &'a str,
        mok_list_trusted: &'a str,
        mok_list_x: &'a str,
    },
}

impl Rtmr2Inputs<'_> {
    /// Computes RTMR2 using the measurement routine for the selected boot mode.
    fn measure(self) -> Result<Vec<u8>> {
        match self {
            Self::Direct {
                initrd,
                cmdline,
                ovmf_version,
            } => kernel::measure_rtmr2_direct(initrd, cmdline, ovmf_version),
            Self::Indirect {
                qcow2,
                cmdline,
                mok_list,
                mok_list_trusted,
                mok_list_x,
            } => image::measure_rtmr2_from_qcow2(
                qcow2,
                cmdline,
                mok_list,
                mok_list_trusted,
                mok_list_x,
            ),
        }
    }
}

impl Machine<'_> {
    pub fn measure(&self) -> Result<TdxMeasurements> {
        self.measure_selected(MeasurementSelection::ALL)
    }

    /// Computes selected measurement registers, reading and parsing TDVF once per call when needed.
    /// An empty selection performs no input reads and returns empty measurements.
    pub fn measure_selected(&self, selection: MeasurementSelection) -> Result<TdxMeasurements> {
        debug!("measuring machine: {self:#?}, selection: {selection:?}");
        let mut measurements = TdxMeasurements {
            mrtd: vec![],
            rtmr0: vec![],
            rtmr1: vec![],
            rtmr2: vec![],
        };

        // Measure platform
        if let Some(context) = match (selection.mrtd, selection.rtmr0) {
            (true, true) => Some("Failed to measure MRTD and RTMR0"),
            (true, false) => Some("Failed to measure MRTD"),
            (false, true) => Some("Failed to measure RTMR0"),
            (false, false) => None,
        } {
            let tdvf = self.tdvf().context(context)?;
            if selection.mrtd {
                measurements.mrtd = page_add_order(self.ovmf_version)
                    .and_then(|order| tdvf.mrtd(order))
                    .context("Failed to measure MRTD")?;
            }
            if selection.rtmr0 {
                self.ensure_ovmf_version_for_separator()
                    .context("Failed to measure RTMR0")?;
                // RTMR0 depends on the shim of the guest too, so check the guest OS whenever the disk image is given.
                self.check_guest_os()?;
                measurements.rtmr0 = tdvf.rtmr0(self).context("Failed to measure RTMR0")?;
            }
        }
        let rtmr1_inputs = selection
            .rtmr1
            .then(|| self.rtmr1_inputs())
            .transpose()
            .context("Failed to measure RTMR1")?;
        let rtmr2_inputs = selection
            .rtmr2
            .then(|| self.rtmr2_inputs())
            .transpose()
            .context("Failed to measure RTMR2")?;
        // Unless RTMR0 already did, check the guest OS before RTMR1 and RTMR2 read the boot files from the disk image.
        if !selection.rtmr0 && (rtmr1_inputs.is_some() || rtmr2_inputs.is_some()) {
            if rtmr1_inputs.is_some() {
                self.ensure_ovmf_version_for_separator()
                    .context("Failed to measure RTMR1")?;
            }
            self.check_guest_os()?;
        }
        if let Some(inputs) = rtmr1_inputs {
            measurements.rtmr1 = inputs
                .measure(self.ovmf_version)
                .context("Failed to measure RTMR1")?;
        }
        if let Some(inputs) = rtmr2_inputs {
            measurements.rtmr2 = inputs.measure().context("Failed to measure RTMR2")?;
        }
        Ok(measurements)
    }

    /// Computes MRTD by reading and parsing the configured firmware once.
    /// Requires an OVMF version to determine the order in which the host added the TDVF pages.
    pub fn measure_mrtd(&self) -> Result<Vec<u8>> {
        let order = page_add_order(self.ovmf_version)?;
        self.tdvf()?.mrtd(order).context("Failed to compute MRTD")
    }

    /// Computes RTMR0 by reading and parsing the configured firmware once.
    /// Requires an OVMF version to determine boot-services separator placement.
    pub fn measure_rtmr0(&self) -> Result<Vec<u8>> {
        let tdvf = self.tdvf()?;
        self.ensure_ovmf_version_for_separator()?;
        self.check_guest_os()?;
        tdvf.rtmr0(self).context("Failed to compute RTMR0")
    }

    /// Computes RTMR1 for the configured boot mode.
    /// Requires an OVMF version to determine boot-services separator placement.
    /// Direct boot with QEMU 10.0 or 10.1 requires the OVMF version to select the measured kernel.
    /// For a patched direct-boot kernel, supplying an initrd requires `memory_size` to calculate its placement address.
    pub fn measure_rtmr1(&self) -> Result<Vec<u8>> {
        let inputs = self.rtmr1_inputs()?;
        self.ensure_ovmf_version_for_separator()?;
        self.check_guest_os()?;
        inputs.measure(self.ovmf_version)
    }

    /// Computes RTMR2 for the configured boot mode.
    pub fn measure_rtmr2(&self) -> Result<Vec<u8>> {
        let inputs = self.rtmr2_inputs()?;
        self.check_guest_os()?;
        inputs.measure()
    }

    fn tdvf(&self) -> Result<Tdvf> {
        let firmware = self
            .firmware
            .context("Firmware path is required for MRTD and RTMR0")?;
        let fw_data = fs::read(firmware)?;
        Tdvf::parse(fw_data).context("Failed to parse TDVF metadata")
    }

    fn rtmr1_inputs(&self) -> Result<Rtmr1Inputs<'_>> {
        match self.boot_mode {
            BootMode::Direct => {
                let kernel_path = self
                    .kernel
                    .ok_or_else(|| anyhow::anyhow!("Kernel path required for direct boot"))?;
                let qemu_release = self.qemu_release.ok_or_else(|| {
                    anyhow::anyhow!("QEMU version required for direct boot RTMR1 measurement")
                })?;
                Ok(Rtmr1Inputs::Direct {
                    kernel: kernel_path,
                    initrd: self.initrd,
                    memory_size: self.memory_size,
                    patch_header: kernel::measured_kernel_is_patched(
                        qemu_release,
                        self.ovmf_version,
                    )?,
                })
            }
            BootMode::Indirect => {
                let qcow2_path = self
                    .qcow2
                    .ok_or_else(|| anyhow::anyhow!("Qcow2 path required for indirect boot"))?;
                Ok(Rtmr1Inputs::Indirect { qcow2: qcow2_path })
            }
        }
    }

    fn rtmr2_inputs(&self) -> Result<Rtmr2Inputs<'_>> {
        match self.boot_mode {
            BootMode::Direct => {
                let ovmf_version = self.ovmf_version.ok_or_else(|| {
                    anyhow::anyhow!("OVMF version required for direct boot RTMR2 measurement")
                })?;
                Ok(Rtmr2Inputs::Direct {
                    initrd: self.initrd,
                    cmdline: self.kernel_cmdline,
                    ovmf_version,
                })
            }
            BootMode::Indirect => {
                let qcow2_path = self
                    .qcow2
                    .ok_or_else(|| anyhow::anyhow!("Qcow2 path required for indirect boot"))?;
                let kernel_cmdline = self
                    .kernel_cmdline
                    .context("Kernel command line required for indirect boot")?;
                let mok_list_path = self
                    .mok_list
                    .ok_or_else(|| anyhow::anyhow!("MOK list path required for indirect boot"))?;
                let mok_list_trusted_path = self.mok_list_trusted.ok_or_else(|| {
                    anyhow::anyhow!("MOK list trusted path required for indirect boot")
                })?;
                let mok_list_x_path = self
                    .mok_list_x
                    .ok_or_else(|| anyhow::anyhow!("MOK list X path required for indirect boot"))?;

                Ok(Rtmr2Inputs::Indirect {
                    qcow2: qcow2_path,
                    cmdline: kernel_cmdline,
                    mok_list: mok_list_path,
                    mok_list_trusted: mok_list_trusted_path,
                    mok_list_x: mok_list_x_path,
                })
            }
        }
    }

    /// Fails if the OVMF version is missing, so that RTMR0 and RTMR1 report it before the disk image is probed for the guest OS.
    fn ensure_ovmf_version_for_separator(&self) -> Result<()> {
        ovmf_measures_separator_in_rtmr0(self.ovmf_version).map(drop)
    }

    /// Fails unless the disk image of indirect boot, when given, holds a supported guest OS.
    fn check_guest_os(&self) -> Result<()> {
        match self.qcow2.filter(|path| !path.is_empty()) {
            Some(qcow2_path) if self.boot_mode.is_indirect() => {
                image::ensure_supported_guest_os(qcow2_path)
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe_kernel::synthetic_pe_kernel;
    use crate::QEMU_LOWMEM_THRESHOLD;

    /// Runtime paths for checking input validation before reading any files.
    fn direct_boot_machine() -> Machine<'static> {
        Machine::builder()
            .boot_mode(BootMode::Direct)
            .metadata_path(Path::new(""))
            .create_acpi_table(false)
            .kernel("kernel")
            .initrd("initrd")
            .ovmf_version((2025, 5))
            .build()
    }

    #[test]
    fn boot_mode_helpers_reflect_variant() {
        assert!(BootMode::Direct.is_direct());
        assert!(!BootMode::Direct.is_indirect());
        assert!(!BootMode::Indirect.is_direct());
        assert!(BootMode::Indirect.is_indirect());
    }

    #[test]
    fn indirect_boot_rtmr1_and_rtmr2_require_qcow2() {
        let mut machine = direct_boot_machine();
        machine.boot_mode = BootMode::Indirect;
        assert_eq!(
            machine.measure_rtmr1().unwrap_err().to_string(),
            "Qcow2 path required for indirect boot"
        );
        assert_eq!(
            machine.measure_rtmr2().unwrap_err().to_string(),
            "Qcow2 path required for indirect boot"
        );
    }

    #[test]
    fn direct_rtmr1_requires_ovmf_only_for_qemu_10_0_and_10_1() {
        let mut machine = direct_boot_machine();
        machine.ovmf_version = None;
        for release in [(10, 0), (10, 1)] {
            machine.qemu_release = Some(release);
            // Missing firmware information must fail before reading the kernel file.
            let error = machine.measure_rtmr1().unwrap_err();
            assert!(error
                .to_string()
                .contains("OVMF version required for direct boot RTMR1"));
        }
        for release in [(9, 2), (10, 2)] {
            machine.qemu_release = Some(release);
            assert!(machine.rtmr1_inputs().is_ok());
        }
    }

    #[test]
    fn direct_rtmr1_requires_qemu_release() {
        let error = direct_boot_machine().measure_rtmr1().unwrap_err();
        assert_eq!(
            error.to_string(),
            "QEMU version required for direct boot RTMR1 measurement"
        );
    }

    #[test]
    fn measure_runtime_checks_missing_mok_path_before_reading_disk() {
        let directory = tempfile::tempdir().unwrap();
        let qcow2 = directory.path().join("missing.qcow2");
        let machine = Machine::builder()
            .boot_mode(BootMode::Indirect)
            .metadata_path(directory.path())
            .create_acpi_table(false)
            .qcow2(qcow2.to_str().unwrap())
            .kernel_cmdline("")
            .mok_list_trusted("MokListTrustedRT")
            .mok_list_x("MokListXRT")
            .ovmf_version((2024, 11))
            .build();

        let error = machine
            .measure_selected(MeasurementSelection::RUNTIME)
            .unwrap_err();
        assert_eq!(error.to_string(), "Failed to measure RTMR2");
        assert_eq!(
            error.root_cause().to_string(),
            "MOK list path required for indirect boot"
        );
    }

    #[test]
    fn measure_runtime_requires_memory_only_for_kernel_patching() {
        let dir = tempfile::tempdir().unwrap();
        let kernel_path = dir.path().join("vmlinuz");
        let initrd_path = dir.path().join("initrd.img");
        std::fs::write(&kernel_path, synthetic_pe_kernel()).unwrap();
        std::fs::write(&initrd_path, vec![0xab; 0x1000]).unwrap();
        let kernel_str = kernel_path.to_str().unwrap();
        let initrd_str = initrd_path.to_str().unwrap();

        let measure = |memory_size: Option<u64>, qemu_release: (u32, u32)| {
            Machine::builder()
                .maybe_memory_size(memory_size)
                .boot_mode(BootMode::Direct)
                .metadata_path(dir.path())
                .create_acpi_table(false)
                .kernel(kernel_str)
                .initrd(initrd_str)
                .ovmf_version((2025, 5))
                .qemu_release(qemu_release)
                .build()
                .measure_selected(MeasurementSelection::RUNTIME)
        };

        // On QEMU < 10, memory is required and changes RTMR1 when it changes the patched initrd address.
        let error = measure(None, (9, 2)).unwrap_err();
        assert!(format!("{error:#}").contains("Memory size is required to patch the kernel header"));
        let at_threshold_q9 = measure(Some(QEMU_LOWMEM_THRESHOLD), (9, 2)).unwrap();
        let low_mem_q9 = measure(Some(QEMU_LOWMEM_THRESHOLD - 1), (9, 2)).unwrap();
        assert_ne!(low_mem_q9.rtmr1, at_threshold_q9.rtmr1);
        assert_eq!(at_threshold_q9.rtmr2, low_mem_q9.rtmr2);

        // On QEMU >= 10.2, the kernel header is not patched, so memory size does not affect RTMR1.
        let omitted_q10 = measure(None, (10, 2)).unwrap();
        let low_mem_q10 = measure(Some(QEMU_LOWMEM_THRESHOLD - 1), (10, 2)).unwrap();
        assert_eq!(omitted_q10.rtmr1, low_mem_q10.rtmr1);
    }

    #[test]
    fn measure_runtime_without_initrd_omits_memory_requirement_and_produces_zero_rtmr2() {
        let dir = tempfile::tempdir().unwrap();
        let kernel_path = dir.path().join("vmlinuz");
        std::fs::write(&kernel_path, synthetic_pe_kernel()).unwrap();
        let kernel_str = kernel_path.to_str().unwrap();

        let measure = |memory_size: Option<u64>, qemu_release: (u32, u32)| {
            Machine::builder()
                .maybe_memory_size(memory_size)
                .boot_mode(BootMode::Direct)
                .metadata_path(dir.path())
                .create_acpi_table(false)
                .kernel(kernel_str)
                .ovmf_version((2025, 5))
                .qemu_release(qemu_release)
                .build()
                .measure_selected(MeasurementSelection::RUNTIME)
                .unwrap()
        };

        // Without an initrd, QEMU < 10 still patches non-ramdisk header fields without using guest memory.
        let omitted_q9 = measure(None, (9, 2));
        let low_mem_q9 = measure(Some(QEMU_LOWMEM_THRESHOLD - 1), (9, 2));
        assert_eq!(omitted_q9.rtmr1, low_mem_q9.rtmr1);
        assert_eq!(omitted_q9.rtmr2, vec![0u8; 48]);

        // QEMU >= 10.2 leaves the kernel untouched, so RTMR1 differs from QEMU < 10 while RTMR2 stays all zero.
        let omitted_q10 = measure(None, (10, 2));
        assert_ne!(omitted_q9.rtmr1, omitted_q10.rtmr1);
        assert_eq!(omitted_q10.rtmr2, vec![0u8; 48]);
    }

    #[test]
    fn measure_selected_empty_selection_does_not_read_inputs() {
        let machine = direct_boot_machine();
        let measurements = machine
            .measure_selected(MeasurementSelection::default())
            .unwrap();
        assert!(measurements.mrtd.is_empty());
        assert!(measurements.rtmr0.is_empty());
        assert!(measurements.rtmr1.is_empty());
        assert!(measurements.rtmr2.is_empty());
    }

    #[test]
    fn measure_selected_runtime_registers_need_only_their_own_inputs() {
        let directory = tempfile::tempdir().unwrap();
        let kernel = directory.path().join("vmlinuz");
        let initrd = directory.path().join("initrd");
        fs::write(&kernel, synthetic_pe_kernel()).unwrap();
        fs::write(&initrd, b"test initrd").unwrap();

        let direct_boot = || {
            Machine::builder()
                .boot_mode(BootMode::Direct)
                .metadata_path(directory.path())
                .create_acpi_table(false)
                .initrd(initrd.to_str().unwrap())
        };
        let rtmr1_only = direct_boot()
            .kernel(kernel.to_str().unwrap())
            .qemu_release((10, 2))
            .ovmf_version((2024, 11))
            .build();
        let rtmr2_only = direct_boot().ovmf_version((2025, 5)).build();

        for (case, machine, selection, expected_rtmr1, expected_rtmr2) in [
            (
                "RTMR1 only",
                &rtmr1_only,
                MeasurementSelection {
                    rtmr1: true,
                    ..MeasurementSelection::default()
                },
                rtmr1_only.measure_rtmr1().expect("standalone RTMR1"),
                vec![],
            ),
            (
                "RTMR2 only",
                &rtmr2_only,
                MeasurementSelection {
                    rtmr2: true,
                    ..MeasurementSelection::default()
                },
                vec![],
                rtmr2_only.measure_rtmr2().expect("standalone RTMR2"),
            ),
        ] {
            let measurements = machine
                .measure_selected(selection)
                .unwrap_or_else(|error| panic!("{case}: {error:#}"));
            assert!(measurements.mrtd.is_empty(), "{case}: unexpected MRTD");
            assert!(measurements.rtmr0.is_empty(), "{case}: unexpected RTMR0");
            assert_eq!(measurements.rtmr1, expected_rtmr1, "{case}: RTMR1");
            assert_eq!(measurements.rtmr2, expected_rtmr2, "{case}: RTMR2");
            assert_eq!(
                measurements.rtmr1.len() + measurements.rtmr2.len(),
                48,
                "{case}"
            );
        }
    }

    #[test]
    fn measure_selected_errors_identify_registers_and_measure_delegates() {
        let machine = direct_boot_machine();
        for (selection, expected) in [
            (
                MeasurementSelection::PLATFORM,
                "Failed to measure MRTD and RTMR0",
            ),
            (
                MeasurementSelection {
                    mrtd: true,
                    ..MeasurementSelection::default()
                },
                "Failed to measure MRTD",
            ),
            (
                MeasurementSelection {
                    rtmr0: true,
                    ..MeasurementSelection::default()
                },
                "Failed to measure RTMR0",
            ),
            (
                MeasurementSelection {
                    rtmr1: true,
                    ..MeasurementSelection::default()
                },
                "Failed to measure RTMR1",
            ),
            (
                MeasurementSelection {
                    rtmr2: true,
                    ..MeasurementSelection::default()
                },
                "Failed to measure RTMR2",
            ),
        ] {
            assert_eq!(
                machine.measure_selected(selection).unwrap_err().to_string(),
                expected
            );
        }
        let selected_error = machine
            .measure_selected(MeasurementSelection::ALL)
            .unwrap_err();
        assert_eq!(
            format!("{:#}", machine.measure().unwrap_err()),
            format!("{selected_error:#}")
        );
    }
}
