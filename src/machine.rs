/*
 * Copyright (c) 2025 Phala Network
 * Copyright (c) 2025 Tinfoil Inc
 * Copyright (c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
use crate::image::BootDisk;
use crate::tdvf::{
    boot_current_starts_fallback, ovmf_measures_separator_in_rtmr0, page_add_order, Tdvf,
};
use crate::{image, kernel, uki, TdxMeasurements};
use anyhow::{bail, ensure, Context, Result};
use fs_err as fs;
use log::{debug, info, warn};
use std::path::Path;
use std::sync::Mutex;

/// Why shim fallback detection without Secure Boot support needs the disk image.
const NV_VARS_NEED_DISK: &str = "The firmware lacks Secure Boot support, so whether shim boots through its \
    fallback depends on NvVars on the ESP of the disk image; provide indirect.qcow2, or set indirect.boot_current \
    or indirect.shim_fallback";
/// Why shim fallback cannot be told from the disk of the running TD without Secure Boot support.
const LOCAL_NV_VARS_UNKNOWN: &str = "Set indirect.boot_current or indirect.shim_fallback to measure from inside \
    the TD: the firmware lacks Secure Boot support, so whether shim boots through its fallback depends on NvVars on \
    the ESP, which OVMF has already saved during this boot";
const NV_VARS_FIRST_BOOT_ONLY: &str =
    "the firmware lacks Secure Boot support, so only the first boot of a disk \
    goes through shim's fallback. Set indirect.shim_fallback to choose the boot to measure";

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
    /// Boot through a Unified Kernel Image (systemd-stub) that OVMF starts from the boot disk.
    Uki,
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

    /// Returns `true` if the guest boots through a Unified Kernel Image.
    pub const fn is_uki(self) -> bool {
        matches!(self, Self::Uki)
    }
}

#[derive(Debug, bon::Builder)]
pub struct Machine<'a> {
    pub cpu_count: Option<u8>,
    pub memory_size: Option<u64>,
    pub qcow2: Option<&'a str>,
    /// The raw boot disk of the running TD (e.g. `/dev/vda`), to measure indirect boot from inside it instead of
    /// from `qcow2`.
    pub disk: Option<&'a str>,
    /// Where the root filesystem of `disk` is mounted; `/` when omitted.
    pub rootfs: Option<&'a str>,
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
    /// Overrides whether shim boots through its fallback on indirect boot, see [`Machine::detect_shim_fallback`].
    pub shim_fallback: Option<bool>,
    /// The BootCurrent variable captured in the TD, which tells whether shim booted through its fallback.
    pub boot_current: Option<&'a str>,
    pub boot_mode: BootMode,
    pub metadata_path: &'a Path,
    pub create_acpi_table: bool,
    pub qemu_release: Option<(u32, u32)>,
    /// Official QEMU release used to generate ACPI tables when `create_acpi_table` is set.
    pub qemu_version: Option<&'a str>,
    pub ovmf_version: Option<(u16, u8)>,
    /// Cached UKI metadata populated during measurement so callers (e.g. `--transcript`) do not re-read the disk.
    /// `Mutex` keeps `Machine` `Sync` while allowing each measurement or boot-disk change to refresh the cache.
    #[builder(skip)]
    pub(crate) uki_info: Mutex<Option<(UkiCacheKey, uki::UkiInfo)>>,
}

/// Identifies the boot disk a cached [`uki::UkiInfo`] came from so mutating `qcow2`/`disk`/`rootfs` invalidates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UkiCacheKey {
    Qcow2(String),
    Local { device: String, root: String },
}

impl UkiCacheKey {
    fn from_disk(disk: &BootDisk<'_>) -> Self {
        match disk {
            BootDisk::Qcow2(path) => Self::Qcow2((*path).to_string()),
            BootDisk::Local { device, root } => Self::Local {
                device: (*device).to_string(),
                root: (*root).to_string(),
            },
        }
    }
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
        disk: BootDisk<'a>,
    },
}

impl Rtmr1Inputs<'_> {
    /// Computes RTMR1 using the measurement routine for the selected boot mode.
    /// `shim_fallback` tells whether shim boots through its fallback on indirect boot.
    fn measure(
        self,
        ovmf_version: Option<(u16, u8)>,
        shim_fallback: bool,
        fallback_chain: Option<&image::FallbackChain>,
    ) -> Result<Vec<u8>> {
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
            Self::Indirect { disk } => image::measure_rtmr1_from_disk(
                &disk,
                separator_in_rtmr0,
                shim_fallback,
                fallback_chain,
            ),
        }
    }
}

/// Validated indirect-boot fallback state shared across RTMR0, RTMR1, and RTMR2.
#[derive(Debug)]
struct PreparedIndirectBoot<T = image::FallbackChain> {
    shim_fallback: bool,
    fallback_chain: Option<T>,
}

/// Validated runtime inputs required to compute RTMR2.
enum Rtmr2Inputs<'a> {
    Direct {
        initrd: Option<&'a str>,
        cmdline: Option<&'a str>,
        ovmf_version: (u16, u8),
    },
    Indirect {
        disk: BootDisk<'a>,
        cmdline: &'a str,
        mok_list: &'a str,
        mok_list_trusted: &'a str,
        mok_list_x: &'a str,
    },
}

impl Rtmr2Inputs<'_> {
    /// Computes RTMR2 using the measurement routine for the selected boot mode.
    /// `shim_fallback` tells whether shim boots through its fallback on indirect boot.
    fn measure(self, shim_fallback: bool) -> Result<Vec<u8>> {
        match self {
            Self::Direct {
                initrd,
                cmdline,
                ovmf_version,
            } => kernel::measure_rtmr2_direct(initrd, cmdline, ovmf_version),
            Self::Indirect {
                disk,
                cmdline,
                mok_list,
                mok_list_trusted,
                mok_list_x,
            } => image::measure_rtmr2_from_disk(
                &disk,
                cmdline,
                mok_list,
                mok_list_trusted,
                mok_list_x,
                shim_fallback,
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
        let tdvf = match (selection.mrtd, selection.rtmr0) {
            (true, true) => Some("Failed to measure MRTD and RTMR0"),
            (true, false) => Some("Failed to measure MRTD"),
            (false, true) => Some("Failed to measure RTMR0"),
            (false, false) => None,
        }
        .map(|context| self.tdvf().context(context))
        .transpose()?;
        // Shim's fallback changes RTMR0, RTMR1 and RTMR2 on indirect boot, so prepare it at most once.
        let mut prepared_indirect: Option<PreparedIndirectBoot> = None;
        if let Some(tdvf) = &tdvf {
            if selection.mrtd {
                measurements.mrtd = page_add_order(self.ovmf_version)
                    .and_then(|order| tdvf.mrtd(order))
                    .context("Failed to measure MRTD")?;
            }
            if selection.rtmr0 {
                self.ensure_ovmf_version_for_separator()
                    .context("Failed to measure RTMR0")?;
                let prepared = self.prepare_indirect_boot(Some(tdvf))?;
                let fallback = prepared.shim_fallback;
                prepared_indirect = Some(prepared);
                measurements.rtmr0 = tdvf
                    .rtmr0(self, fallback)
                    .context("Failed to measure RTMR0")?;
            }
        }
        if self.boot_mode.is_uki() {
            if selection.rtmr1 {
                self.boot_disk().context("Failed to measure RTMR1")?;
            }
            if selection.rtmr2 {
                self.boot_disk().context("Failed to measure RTMR2")?;
            }
            if selection.rtmr1 || selection.rtmr2 {
                // RTMR1 and RTMR2 of UKI boot come from the same UKI, so read it once and compute only the requested registers.
                self.measure_uki_rtmrs(selection.rtmr1, selection.rtmr2, &mut measurements)
                    .context("Failed to measure the UKI")?;
            }
            return Ok(measurements);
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
        if rtmr1_inputs.is_some() || rtmr2_inputs.is_some() {
            let prepared = match prepared_indirect {
                Some(prepared) => prepared,
                None => {
                    if rtmr1_inputs.is_some() {
                        self.ensure_ovmf_version_for_separator()
                            .context("Failed to measure RTMR1")?;
                    }
                    self.prepare_indirect_boot(tdvf.as_ref())?
                }
            };
            if let Some(inputs) = rtmr1_inputs {
                measurements.rtmr1 = inputs
                    .measure(
                        self.ovmf_version,
                        prepared.shim_fallback,
                        prepared.fallback_chain.as_ref(),
                    )
                    .context("Failed to measure RTMR1")?;
            }
            if let Some(inputs) = rtmr2_inputs {
                measurements.rtmr2 = inputs
                    .measure(prepared.shim_fallback)
                    .context("Failed to measure RTMR2")?;
            }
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
        let prepared = self.prepare_indirect_boot(Some(&tdvf))?;
        tdvf.rtmr0(self, prepared.shim_fallback)
            .context("Failed to compute RTMR0")
    }

    /// Computes RTMR1 for the configured boot mode.
    /// Requires an OVMF version to determine boot-services separator placement.
    /// Direct boot with QEMU 10.0 or 10.1 requires the OVMF version to select the measured kernel.
    /// For a patched direct-boot kernel, supplying an initrd requires `memory_size` to calculate its placement address.
    pub fn measure_rtmr1(&self) -> Result<Vec<u8>> {
        if self.boot_mode.is_uki() {
            let mut measurements = TdxMeasurements {
                mrtd: vec![],
                rtmr0: vec![],
                rtmr1: vec![],
                rtmr2: vec![],
            };
            self.measure_uki_rtmrs(true, false, &mut measurements)?;
            return Ok(measurements.rtmr1);
        }
        let inputs = self.rtmr1_inputs()?;
        self.ensure_ovmf_version_for_separator()?;
        let prepared = self.prepare_indirect_boot(None)?;
        inputs.measure(
            self.ovmf_version,
            prepared.shim_fallback,
            prepared.fallback_chain.as_ref(),
        )
    }

    /// Computes RTMR2 for the configured boot mode.
    pub fn measure_rtmr2(&self) -> Result<Vec<u8>> {
        if self.boot_mode.is_uki() {
            let mut measurements = TdxMeasurements {
                mrtd: vec![],
                rtmr0: vec![],
                rtmr1: vec![],
                rtmr2: vec![],
            };
            self.measure_uki_rtmrs(false, true, &mut measurements)?;
            return Ok(measurements.rtmr2);
        }
        let inputs = self.rtmr2_inputs()?;
        let prepared = self.prepare_indirect_boot(None)?;
        inputs.measure(prepared.shim_fallback)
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
            BootMode::Indirect => Ok(Rtmr1Inputs::Indirect {
                disk: self.boot_disk()?,
            }),
            BootMode::Uki => unreachable!("UKI RTMR1 is handled by measure_uki_rtmrs"),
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
                let disk = self.boot_disk()?;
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
                    disk,
                    cmdline: kernel_cmdline,
                    mok_list: mok_list_path,
                    mok_list_trusted: mok_list_trusted_path,
                    mok_list_x: mok_list_x_path,
                })
            }
            BootMode::Uki => unreachable!("UKI RTMR2 is handled by measure_uki_rtmrs"),
        }
    }

    /// Fails if the OVMF version is missing, so that RTMR0 and RTMR1 report it before the disk image is probed for the shim fallback or the guest OS.
    fn ensure_ovmf_version_for_separator(&self) -> Result<()> {
        ovmf_measures_separator_in_rtmr0(self.ovmf_version).map(drop)
    }

    /// Detects shim fallback and validates the guest OS and fallback boot chain for every
    /// disk-backed indirect-boot measurement (RTMR0, RTMR1, RTMR2).
    /// Preserves RTMR0's image-less mode when neither `qcow2` nor `disk` is set.
    fn prepare_indirect_boot(&self, tdvf: Option<&Tdvf>) -> Result<PreparedIndirectBoot> {
        self.prepare_indirect_boot_with(
            tdvf,
            |disk| disk.ensure_supported_guest_os(),
            image::read_fallback_chain,
        )
    }

    fn prepare_indirect_boot_with<T>(
        &self,
        tdvf: Option<&Tdvf>,
        check_guest_os: impl FnOnce(&BootDisk<'_>) -> Result<()>,
        read_fallback_chain: impl FnOnce(&BootDisk<'_>) -> Result<T>,
    ) -> Result<PreparedIndirectBoot<T>> {
        if !self.boot_mode.is_indirect() {
            return Ok(PreparedIndirectBoot {
                shim_fallback: false,
                fallback_chain: None,
            });
        }
        let shim_fallback = self.detect_shim_fallback(tdvf)?;
        let has_boot_disk = [self.qcow2, self.disk]
            .into_iter()
            .flatten()
            .any(|path| !path.is_empty());
        let fallback_chain = if has_boot_disk {
            let disk = self.boot_disk()?;
            check_guest_os(&disk)?;
            if shim_fallback {
                Some(read_fallback_chain(&disk)?)
            } else {
                None
            }
        } else {
            None
        };
        Ok(PreparedIndirectBoot {
            shim_fallback,
            fallback_chain,
        })
    }

    /// Returns where the boot chain is read from on indirect and UKI boot.
    fn boot_disk(&self) -> Result<BootDisk<'_>> {
        let mode = match self.boot_mode {
            BootMode::Uki => "UKI boot",
            _ => "indirect boot",
        };
        match (
            self.qcow2.filter(|p| !p.is_empty()),
            self.disk.filter(|p| !p.is_empty()),
        ) {
            (Some(qcow2), None) => Ok(BootDisk::Qcow2(qcow2)),
            (None, Some(device)) => Ok(BootDisk::Local {
                device,
                root: self.rootfs.filter(|p| !p.is_empty()).unwrap_or("/"),
            }),
            (Some(_), Some(_)) => bail!("Set either qcow2 or disk for {mode}, not both"),
            (None, None) => {
                bail!("Qcow2 path (or the disk, inside the TD) required for {mode}")
            }
        }
    }

    fn cache_uki_info(&self, disk: &BootDisk<'_>, info: uki::UkiInfo) {
        *self.uki_info.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((UkiCacheKey::from_disk(disk), info));
    }

    /// Measures the requested RTMR1 and RTMR2 of UKI boot into `measurements` from one read of the UKI, and refreshes what [`Self::uki_info`] returns.
    /// Only RTMR1 reads the GPT and depends on the boot-services separator, so RTMR2 alone needs neither.
    fn measure_uki_rtmrs(
        &self,
        rtmr1: bool,
        rtmr2: bool,
        measurements: &mut TdxMeasurements,
    ) -> Result<()> {
        // Check the OVMF version before reading the disk.
        let separator_in_rtmr0 = rtmr1
            .then(|| ovmf_measures_separator_in_rtmr0(self.ovmf_version))
            .transpose()?;
        let disk = self.boot_disk()?;
        let uki = uki::read(&disk)?;
        self.cache_uki_info(&disk, uki.info());
        if let Some(separator_in_rtmr0) = separator_in_rtmr0 {
            measurements.rtmr1 = uki.rtmr1(&disk, separator_in_rtmr0)?;
        }
        if rtmr2 {
            measurements.rtmr2 = uki.rtmr2();
        }
        Ok(())
    }

    /// Reads what tdx-measure measures from the UKI on UKI boot, `None` for other boot modes.
    /// Reuses metadata captured by the most recent measurement of the current boot disk when available.
    pub fn uki_info(&self) -> Result<Option<uki::UkiInfo>> {
        if !self.boot_mode.is_uki() {
            return Ok(None);
        }
        let disk = self.boot_disk()?;
        let key = UkiCacheKey::from_disk(&disk);
        if let Some((cached_key, info)) = self
            .uki_info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            if *cached_key == key {
                return Ok(Some(info.clone()));
            }
        }
        let info = uki::read_info(&disk)?;
        self.cache_uki_info(&disk, info.clone());
        Ok(Some(info))
    }

    /// Resolves whether shim boots through its fallback for this machine.
    pub fn resolve_shim_fallback(&self) -> Result<bool> {
        self.detect_shim_fallback(None)
    }

    /// Returns whether shim boots through its fallback on indirect boot.
    ///
    /// OVMF measures and starts the boot options it holds when the TD starts.
    /// Unless one of them names the installed shim, OVMF starts `EFI/BOOT/BOOTX64.EFI`, which runs `fbx64.efi` to create the boot options and start the installed shim.
    /// OVMF keeps boot options across boots only in `NvVars` on the ESP, and only when built without Secure Boot support (`NvVarsFileLib`).
    /// Shim therefore falls back:
    /// - on every boot with firmware built with Secure Boot support, even when Secure Boot is disabled, and
    /// - otherwise, on the first boot while the ESP has no `NvVars`.
    ///
    /// A captured BootCurrent tells it for the boot it is captured from: shim fell back iff the boot option it names
    /// names no file, so OVMF started the removable-media loader, or names that loader itself. Inside a running TD, it
    /// is the only way to tell without Secure Boot support, since OVMF has already saved `NvVars` during the boot.
    ///
    /// `tdvf` is the parsed firmware when the caller already has it.
    pub(crate) fn detect_shim_fallback(&self, tdvf: Option<&Tdvf>) -> Result<bool> {
        if !self.boot_mode.is_indirect() {
            return Ok(false);
        }
        if let Some(shim_fallback) = self.shim_fallback {
            info!("Shim fallback boot (configured): {shim_fallback}");
            return Ok(shim_fallback);
        }
        if let Some(boot_current) = self.boot_current.filter(|p| !p.is_empty()) {
            let shim_fallback =
                boot_current_starts_fallback(self.path_boot_xxxx.unwrap_or(""), boot_current)?;
            info!("Shim fallback boot (from BootCurrent): {shim_fallback}");
            return Ok(shim_fallback);
        }
        let parsed_tdvf;
        let tdvf = match tdvf {
            Some(tdvf) => tdvf,
            None => {
                let firmware = self.firmware.filter(|path| !path.is_empty()).context(
                    "The firmware is required to tell whether shim boots through its fallback; \
                     provide boot_config.bios, or set indirect.boot_current or indirect.shim_fallback",
                )?;
                let fw_data = fs::read(firmware)?;
                parsed_tdvf = Tdvf::parse(fw_data).context("Failed to parse TDVF metadata")?;
                &parsed_tdvf
            }
        };
        let secure_boot_supported = tdvf.supports_secure_boot()?;
        // TDVF copies the CFV variable store into memory even when NvVars persistence is disabled,
        // so preloaded BootOrder/Boot#### options in the CFV invalidate automatic fallback detection.
        tdvf.ensure_cfv_has_no_boot_options()?;
        let shim_fallback = shim_falls_back(secure_boot_supported, || {
            let disk = self.boot_disk().context(NV_VARS_NEED_DISK)?;
            ensure!(
                !matches!(disk, BootDisk::Local { .. }),
                LOCAL_NV_VARS_UNKNOWN
            );
            let has_saved_option = disk.has_saved_boot_option()?;
            warn!(
                "Measuring the {} boot of the disk image, as its ESP {} a saved boot option in NvVars: {NV_VARS_FIRST_BOOT_ONLY}",
                if has_saved_option { "second or later" } else { "first" },
                if has_saved_option { "has" } else { "lacks" },
            );
            Ok(has_saved_option)
        })?;
        info!(
            "Shim fallback boot: {shim_fallback} (firmware Secure Boot support: {secure_boot_supported})"
        );
        Ok(shim_fallback)
    }
}

/// Decides whether shim boots through its fallback when nothing overrides it, see [`Machine::detect_shim_fallback`].
///
/// `esp_has_nv_vars` probes the ESP; it is called only for firmware without Secure Boot support.
fn shim_falls_back(
    secure_boot_supported: bool,
    esp_has_nv_vars: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    Ok(secure_boot_supported || !esp_has_nv_vars()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe_kernel::synthetic_pe_kernel;
    use crate::tdvf::tests::{synthetic_tdvf, synthetic_tdvf_image};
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
    fn shim_fallback_follows_the_boot_mode_and_the_override() {
        assert!(!direct_boot_machine().detect_shim_fallback(None).unwrap());

        let indirect = |shim_fallback| Machine {
            boot_mode: BootMode::Indirect,
            shim_fallback,
            ..direct_boot_machine()
        };
        assert!(indirect(Some(true)).detect_shim_fallback(None).unwrap());
        assert!(!indirect(Some(false)).detect_shim_fallback(None).unwrap());
        // Detection needs the firmware, which RTMR1 and RTMR2 do not need otherwise.
        let err = indirect(None).detect_shim_fallback(None).unwrap_err();
        assert!(
            err.to_string().contains(
                "provide boot_config.bios, or set indirect.boot_current or indirect.shim_fallback"
            ),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn prepare_indirect_boot_validates_fallback_chain_only_when_image_backed() {
        let mut machine = Machine {
            boot_mode: BootMode::Indirect,
            shim_fallback: Some(true),
            qcow2: Some("guest.qcow2"),
            ..direct_boot_machine()
        };

        // Image-backed fallback measurements run both guest OS and fallback-chain validation.
        let prepared = machine
            .prepare_indirect_boot_with(None, |_| Ok(()), |disk| Ok(format!("checked:{disk:?}")))
            .unwrap();
        assert!(prepared.shim_fallback);
        assert_eq!(
            prepared.fallback_chain.as_deref(),
            Some("checked:Qcow2(\"guest.qcow2\")")
        );

        // An unsupported CSV or missing fallback loader fails shared preparation for RTMR0/RTMR2 too.
        let err = machine
            .prepare_indirect_boot_with(
                None,
                |_| Ok(()),
                |_| Err::<(), _>(anyhow::anyhow!("Unsupported BOOTX64.CSV")),
            )
            .unwrap_err();
        assert!(err.to_string().contains("Unsupported BOOTX64.CSV"), "{err}");

        // Without a disk image (RTMR0 image-less mode), neither disk probe runs.
        machine.qcow2 = None;
        let prepared = machine
            .prepare_indirect_boot_with(
                None,
                |_| panic!("guest OS must not be checked without an image"),
                |_| -> Result<()> { panic!("fallback chain must not be checked without an image") },
            )
            .unwrap();
        assert!(prepared.shim_fallback);
        assert!(prepared.fallback_chain.is_none());

        // Without fallback, only the guest OS is checked when an image is given.
        machine.qcow2 = Some("guest.qcow2");
        machine.shim_fallback = Some(false);
        let prepared = machine
            .prepare_indirect_boot_with(
                None,
                |_| Ok(()),
                |_| -> Result<()> { panic!("fallback chain must not be checked without fallback") },
            )
            .unwrap();
        assert!(!prepared.shim_fallback);
        assert!(prepared.fallback_chain.is_none());
    }

    #[test]
    fn detect_shim_fallback_uses_parsed_tdvf_secure_boot_support() {
        let indirect = Machine {
            boot_mode: BootMode::Indirect,
            shim_fallback: None,
            qcow2: None,
            ..direct_boot_machine()
        };

        // Secure-Boot-capable firmware always falls back without needing a disk image.
        let (sb_fw, sb_sections) = synthetic_tdvf_image(true);
        let sb_tdvf = synthetic_tdvf(sb_fw, sb_sections);
        assert!(indirect.detect_shim_fallback(Some(&sb_tdvf)).unwrap());

        // Firmware whose CFV preloads BootOrder/Boot#### options is rejected instead of unconditionally assuming fallback.
        let preloaded_boot_order = crate::varstore::tests::variable(
            crate::varstore::VAR_ADDED,
            "8BE4DF61-93CA-11D2-AA0D-00E098032B8C",
            "BootOrder",
            &[0x00, 0x00],
        );
        let (preloaded_fw, preloaded_sections) =
            crate::tdvf::tests::synthetic_tdvf_image_with_cfv_vars(true, &[preloaded_boot_order]);
        let preloaded_tdvf = synthetic_tdvf(preloaded_fw, preloaded_sections);
        let err = indirect
            .detect_shim_fallback(Some(&preloaded_tdvf))
            .unwrap_err();
        assert!(
            err.to_string().contains("preloads boot variables")
                && err.to_string().contains("BootOrder"),
            "unexpected error: {err}"
        );

        // Non-Secure-Boot firmware needs a disk image to inspect NvVars when shim_fallback is unset.
        let (plain_fw, plain_sections) = synthetic_tdvf_image(false);
        let plain_tdvf = synthetic_tdvf(plain_fw, plain_sections);
        let err = indirect
            .detect_shim_fallback(Some(&plain_tdvf))
            .unwrap_err();
        assert!(
            err.to_string().contains(
                "provide indirect.qcow2, or set indirect.boot_current or indirect.shim_fallback"
            ),
            "unexpected error: {err}"
        );

        // Inside a running TD (local disk), NvVars cannot distinguish first vs later boot on non-SB firmware,
        // while SB-capable firmware still knows every boot falls back.
        let local = Machine {
            disk: Some("/dev/vda"),
            ..indirect
        };
        assert!(local.detect_shim_fallback(Some(&sb_tdvf)).unwrap());
        let err = local.detect_shim_fallback(Some(&plain_tdvf)).unwrap_err();
        assert!(
            err.to_string().contains(LOCAL_NV_VARS_UNKNOWN),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn boot_disk_is_the_qcow2_or_the_disk_of_the_running_td() {
        let indirect = |qcow2, disk, rootfs| Machine {
            boot_mode: BootMode::Indirect,
            qcow2,
            disk,
            rootfs,
            ..direct_boot_machine()
        };
        assert!(matches!(
            indirect(Some("a.qcow2"), None, None).boot_disk().unwrap(),
            BootDisk::Qcow2("a.qcow2")
        ));
        assert!(matches!(
            indirect(Some("a.qcow2"), Some(""), None)
                .boot_disk()
                .unwrap(),
            BootDisk::Qcow2("a.qcow2")
        ));
        assert!(matches!(
            indirect(Some(""), Some("/dev/vda"), None)
                .boot_disk()
                .unwrap(),
            BootDisk::Local {
                device: "/dev/vda",
                root: "/"
            }
        ));
        assert!(matches!(
            indirect(None, Some("/dev/vda"), Some(""))
                .boot_disk()
                .unwrap(),
            BootDisk::Local {
                device: "/dev/vda",
                root: "/"
            }
        ));
        assert!(matches!(
            indirect(None, Some("/dev/vda"), Some("/mnt"))
                .boot_disk()
                .unwrap(),
            BootDisk::Local {
                device: "/dev/vda",
                root: "/mnt"
            }
        ));
        assert!(indirect(Some("a.qcow2"), Some("/dev/vda"), None)
            .boot_disk()
            .is_err());
        assert!(indirect(None, None, None).boot_disk().is_err());
        assert!(indirect(None, Some(""), None).boot_disk().is_err());
    }

    #[test]
    fn detect_shim_fallback_uses_boot_current_before_firmware() {
        let dir = tempfile::tempdir().unwrap();
        // Boot0002: MISC_DEVICE_OPTION (no file -> fallback); Boot0003: UBUNTU_OPTION (installed shim -> no fallback).
        let misc = hex::decode(
            "010000001600550045004600490020004d006900730063002000440065007600690063006500000002010c00d041030a000000000101060000017fff04004eac0881119f594d850ee21a522c59b2",
        )
        .unwrap();
        let ubuntu = hex::decode(
            "0100000062005500620075006e0074007500000004012a000f00000000280000000000000050030000000000a790ea0a7c0a2e449b54fc530089e27a0202040434005c004500460049005c007500620075006e00740075005c007300680069006d007800360034002e0065006600690000007fff0400",
        )
        .unwrap();
        std::fs::write(dir.path().join("Boot0002.bin"), &misc).unwrap();
        std::fs::write(dir.path().join("Boot0003.bin"), &ubuntu).unwrap();
        let path_boot_xxxx = dir.path().to_str().unwrap();
        let boot_current = dir.path().join("BootCurrent.bin");
        let boot_current_str = boot_current.to_str().unwrap();

        let make = |shim_fallback, boot_current| Machine {
            boot_mode: BootMode::Indirect,
            firmware: None,
            path_boot_xxxx: Some(path_boot_xxxx),
            shim_fallback,
            boot_current,
            ..direct_boot_machine()
        };

        std::fs::write(&boot_current, 2u16.to_le_bytes()).unwrap();
        assert!(make(None, Some(boot_current_str))
            .detect_shim_fallback(None)
            .unwrap());

        std::fs::write(&boot_current, 3u16.to_le_bytes()).unwrap();
        assert!(!make(None, Some(boot_current_str))
            .detect_shim_fallback(None)
            .unwrap());

        // Explicit shim_fallback takes precedence over boot_current.
        assert!(make(Some(true), Some(boot_current_str))
            .detect_shim_fallback(None)
            .unwrap());

        // Empty boot_current is treated as unset and falls through to the missing-firmware error.
        let err = make(None, Some("")).detect_shim_fallback(None).unwrap_err();
        assert!(
            err.to_string().contains("indirect.boot_current"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn shim_falls_back_with_secure_boot_support_or_without_nv_vars() {
        // Firmware with Secure Boot support never keeps boot options, so the ESP is not probed.
        assert!(shim_falls_back(true, || panic!("probed the ESP")).unwrap());
        assert!(shim_falls_back(false, || Ok(false)).unwrap());
        assert!(!shim_falls_back(false, || Ok(true)).unwrap());
        assert!(shim_falls_back(false, || anyhow::bail!("no ESP")).is_err());
    }

    #[test]
    fn machine_can_be_shared_across_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Machine<'static>>();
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
            "Qcow2 path (or the disk, inside the TD) required for indirect boot"
        );
        assert_eq!(
            machine.measure_rtmr2().unwrap_err().to_string(),
            "Qcow2 path (or the disk, inside the TD) required for indirect boot"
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

    #[test]
    fn uki_boot_disk_errors_name_uki_boot() {
        let uki = |qcow2, disk| Machine {
            boot_mode: BootMode::Uki,
            qcow2,
            disk,
            ..direct_boot_machine()
        };
        assert!(uki(None, None)
            .boot_disk()
            .unwrap_err()
            .to_string()
            .contains("UKI boot"));
        assert!(uki(Some("a.qcow2"), Some("/dev/vda"))
            .boot_disk()
            .unwrap_err()
            .to_string()
            .contains("UKI boot"));
    }

    #[test]
    fn uki_rtmr2_alone_does_not_read_the_gpt() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = crate::uki::tests::bzimage("6.12.0");
        let image = crate::uki::tests::uki_with_kernel(
            &kernel,
            &[(b".cmdline", b"console=ttyS0", 13), (b".initrd", b"rd", 2)],
        );
        let uki_file = dir.path().join("boot/efi/EFI/BOOT/BOOTX64.EFI");
        std::fs::create_dir_all(uki_file.parent().unwrap()).unwrap();
        std::fs::write(&uki_file, &image).unwrap();

        // The boot disk does not exist, so only RTMR1, which measures its GPT, can fail on it.
        // RTMR2 does not depend on the boot-services separator either, so it needs no OVMF version.
        let missing_device = dir.path().join("missing.img");
        let machine = Machine {
            boot_mode: BootMode::Uki,
            disk: Some(missing_device.to_str().unwrap()),
            rootfs: Some(dir.path().to_str().unwrap()),
            ovmf_version: None,
            ..direct_boot_machine()
        };
        let expected = crate::measure_log(&[
            crate::util::measure_cmdline("console=ttyS0"),
            crate::measure_sha384(b"rd"),
        ]);
        let rtmr2_only = MeasurementSelection {
            mrtd: false,
            rtmr0: false,
            rtmr1: false,
            rtmr2: true,
        };
        let measured = machine.measure_selected(rtmr2_only).unwrap();
        assert_eq!(measured.rtmr2, expected);
        assert!(measured.rtmr1.is_empty());
        assert_eq!(machine.measure_rtmr2().unwrap(), expected);

        let machine = Machine {
            ovmf_version: Some((2025, 11)),
            ..machine
        };
        let rtmr1_only = MeasurementSelection {
            rtmr1: true,
            rtmr2: false,
            ..rtmr2_only
        };
        let err = machine.measure_selected(rtmr1_only).unwrap_err();
        assert!(format!("{err:#}").contains("missing.img"), "{err:#}");
    }

    #[test]
    fn uki_info_is_cached_after_runtime_measurement() {
        let dir = tempfile::tempdir().unwrap();
        let mut raw = vec![0u8; 512 * 3];
        raw[512..520].copy_from_slice(b"EFI PART");
        raw[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        raw[512 + 80..512 + 84].copy_from_slice(&4u32.to_le_bytes());
        raw[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        raw[1024] = 0xaa;
        let device = dir.path().join("disk.img");
        std::fs::write(&device, &raw).unwrap();

        let kernel = crate::uki::tests::bzimage("6.12.0");
        let image = crate::uki::tests::uki_with_kernel(
            &kernel,
            &[(b".cmdline", b"console=ttyS0", 13), (b".initrd", b"rd", 2)],
        );
        let uki_file = dir.path().join("boot/efi/EFI/BOOT/BOOTX64.EFI");
        std::fs::create_dir_all(uki_file.parent().unwrap()).unwrap();
        std::fs::write(&uki_file, &image).unwrap();

        let machine = Machine {
            boot_mode: BootMode::Uki,
            disk: Some(device.to_str().unwrap()),
            rootfs: Some(dir.path().to_str().unwrap()),
            ..direct_boot_machine()
        };
        machine
            .measure_selected(MeasurementSelection::RUNTIME)
            .unwrap();

        // Remove the UKI from disk: uki_info() must still succeed from its cache without re-reading.
        std::fs::remove_file(&uki_file).unwrap();
        let info = machine.uki_info().unwrap().expect("cached UkiInfo");
        assert_eq!(info.stub_version, "255.4");
        assert_eq!(info.kernel_version.as_deref(), Some("6.12.0"));
        assert_eq!(info.cmdline.as_deref(), Some("console=ttyS0"));
        assert_eq!(info.initrd_size, Some(2));
        assert!(direct_boot_machine().uki_info().unwrap().is_none());

        // Replacing the UKI and measuring again must refresh the cached metadata.
        let kernel2 = crate::uki::tests::bzimage("6.14.0");
        let image2 = crate::uki::tests::uki_with_kernel(
            &kernel2,
            &[(b".cmdline", b"quiet", 5), (b".initrd", b"initrd-2", 8)],
        );
        std::fs::write(&uki_file, &image2).unwrap();
        machine
            .measure_selected(MeasurementSelection::RUNTIME)
            .unwrap();
        let refreshed = machine.uki_info().unwrap().expect("refreshed UkiInfo");
        assert_eq!(refreshed.kernel_version.as_deref(), Some("6.14.0"));
        assert_eq!(refreshed.cmdline.as_deref(), Some("quiet"));
        assert_eq!(refreshed.initrd_size, Some(8));

        // Switching public boot-disk fields (e.g. rootfs) must invalidate the old cache even before re-measuring.
        let dir2 = tempfile::tempdir().unwrap();
        let kernel3 = crate::uki::tests::bzimage("6.15.0");
        let image3 = crate::uki::tests::uki_with_kernel(
            &kernel3,
            &[(b".cmdline", b"ro", 2), (b".initrd", b"rd3", 3)],
        );
        let uki_file2 = dir2.path().join("boot/efi/EFI/BOOT/BOOTX64.EFI");
        std::fs::create_dir_all(uki_file2.parent().unwrap()).unwrap();
        std::fs::write(&uki_file2, &image3).unwrap();

        let mut machine = machine;
        machine.rootfs = Some(dir2.path().to_str().unwrap());
        let switched = machine.uki_info().unwrap().expect("switched UkiInfo");
        assert_eq!(switched.kernel_version.as_deref(), Some("6.15.0"));
        assert_eq!(switched.cmdline.as_deref(), Some("ro"));
        assert_eq!(switched.initrd_size, Some(3));
    }
}
