/*
 * Copyright (c) 2025 Phala Network
 * Copyright (c) 2025 Tinfoil Inc
 * Copyright (c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
use crate::docker::QemuPkg;
use crate::tdvf::Tdvf;
use crate::{image, kernel, TdxMeasurements};
use anyhow::{Context, Result};
use fs_err as fs;
use log::debug;
use std::path::Path;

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
    pub direct_boot: bool,
    pub metadata_path: &'a Path,
    pub create_acpi_table: bool,
    pub qemu_release: Option<(u32, u32)>,
    pub qemu_pkg: Option<QemuPkg<'a>>,
    pub ovmf_version: Option<(u16, u8)>,
}

impl Machine<'_> {
    pub fn measure(&self) -> Result<TdxMeasurements> {
        debug!("measuring machine: {self:#?}");

        // Measure platform
        let firmware = self
            .firmware
            .context("Firmware path is required for MRTD and RTMR0")?;
        let fw_data = fs::read(firmware)?;
        let tdvf = Tdvf::parse(&fw_data).context("Failed to parse TDVF metadata")?;
        let mrtd = tdvf.mrtd().context("Failed to compute MR TD")?;
        let rtmr0 = tdvf.rtmr0(self).context("Failed to compute RTMR0")?;

        // Direct boot
        let (rtmr1, rtmr2) = if self.direct_boot {
            let kernel_path = self
                .kernel
                .ok_or_else(|| anyhow::anyhow!("Kernel path required for direct boot"))?;
            let initrd_path = self
                .initrd
                .ok_or_else(|| anyhow::anyhow!("Initrd path required for direct boot"))?;

            let ovmf_version = self.ovmf_version.ok_or_else(|| {
                anyhow::anyhow!("OVMF version required for direct boot RTMR2 measurement")
            })?;

            let qemu_release = self.qemu_release.ok_or_else(|| {
                anyhow::anyhow!("QEMU version required for direct boot RTMR1 measurement")
            })?;
            (
                kernel::measure_rtmr1_direct(
                    kernel_path,
                    initrd_path,
                    self.memory_size,
                    0x28000,
                    qemu_release,
                    ovmf_version,
                )?,
                kernel::measure_rtmr2_direct(initrd_path, self.kernel_cmdline, ovmf_version)?,
            )
        } else {
            // Indirect boot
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

            (
                image::measure_rtmr1_from_qcow2(qcow2_path)?,
                image::measure_rtmr2_from_qcow2(
                    qcow2_path,
                    kernel_cmdline,
                    mok_list_path,
                    mok_list_trusted_path,
                    mok_list_x_path,
                )?,
            )
        };

        Ok(TdxMeasurements {
            mrtd,
            rtmr0,
            rtmr1,
            rtmr2,
        })
    }

    pub fn measure_platform(&self) -> Result<TdxMeasurements> {
        let firmware = self
            .firmware
            .context("Firmware path is required for MRTD and RTMR0")?;
        let fw_data = fs::read(firmware)?;
        let tdvf = Tdvf::parse(&fw_data).context("Failed to parse TDVF metadata")?;
        let mrtd = tdvf.mrtd().context("Failed to compute MR TD")?;
        let rtmr0 = tdvf.rtmr0(self).context("Failed to compute RTMR0")?;

        Ok(TdxMeasurements {
            mrtd,
            rtmr0,
            rtmr1: vec![],
            rtmr2: vec![],
        })
    }

    pub fn measure_runtime(&self) -> Result<TdxMeasurements> {
        // Direct boot
        let (rtmr1, rtmr2) = if self.direct_boot {
            let kernel_path = self
                .kernel
                .ok_or_else(|| anyhow::anyhow!("Kernel path required for direct boot"))?;
            let initrd_path = self
                .initrd
                .ok_or_else(|| anyhow::anyhow!("Initrd path required for direct boot"))?;

            let ovmf_version = self.ovmf_version.ok_or_else(|| {
                anyhow::anyhow!("OVMF version required for direct boot RTMR2 measurement")
            })?;

            let qemu_release = self.qemu_release.ok_or_else(|| {
                anyhow::anyhow!("QEMU version required for direct boot RTMR1 measurement")
            })?;
            // WARN : Careful, when measuring the runtime only, we only compute the measurement for memory size > 0xb0000000
            (
                kernel::measure_rtmr1_direct(
                    kernel_path,
                    initrd_path,
                    Some(0xb0000000),
                    0x28000,
                    qemu_release,
                    ovmf_version,
                )?,
                kernel::measure_rtmr2_direct(initrd_path, self.kernel_cmdline, ovmf_version)?,
            )
        } else {
            // Indirect boot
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

            (
                image::measure_rtmr1_from_qcow2(qcow2_path)?,
                image::measure_rtmr2_from_qcow2(
                    qcow2_path,
                    kernel_cmdline,
                    mok_list_path,
                    mok_list_trusted_path,
                    mok_list_x_path,
                )?,
            )
        };

        Ok(TdxMeasurements {
            mrtd: vec![],
            rtmr0: vec![],
            rtmr1,
            rtmr2,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A direct-boot `Machine` with no `firmware`/`acpi_tables` fixtures, since `measure_runtime` never reads them.
    fn direct_boot_machine(qemu_release: Option<(u32, u32)>) -> Machine<'static> {
        Machine::builder()
            .cpu_count(1)
            .memory_size(0)
            .firmware("")
            .kernel_cmdline("")
            .acpi_tables("")
            .rsdp("")
            .table_loader("")
            .boot_order("")
            .path_boot_xxxx("")
            .direct_boot(true)
            .metadata_path(Path::new(""))
            .create_acpi_table(false)
            .kernel("kernel")
            .initrd("initrd")
            .ovmf_version((2025, 5))
            .maybe_qemu_release(qemu_release)
            .build()
    }

    #[test]
    fn measure_runtime_errors_without_qemu_release() {
        let err = direct_boot_machine(None).measure_runtime().unwrap_err();
        assert!(
            err.to_string()
                .contains("QEMU version required for direct boot RTMR1 measurement"),
            "unexpected error: {err}",
        );
    }
}
