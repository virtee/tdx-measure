/*
 * Copyright (c) 2025 Phala Network
 * Copyright (c) 2025 Tinfoil Inc
 * Copyright (c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */

use anyhow::{anyhow, Context, Result};
use clap::{Parser, ValueEnum};
use fs_err as fs;
use std::path::{Path, PathBuf};
use tdx_measure::{
    measured_kernel_is_patched, parse_memory_size, parse_ovmf_version, parse_qemu_version,
    resolve_qemu_archive_version, BootMode, ImageConfig, Machine, MeasurementSelection, QemuPkg,
    TdxMeasurements, SUPPORTED_DISTRIBUTIONS,
};

mod transcript;
#[cfg(test)]
use transcript::generate_transcript;
use transcript::generate_transcript_with_machine;

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// Path to metadata json file
    metadata: PathBuf,

    /// Override the boot mode inferred from metadata.
    #[arg(long, value_enum)]
    boot_mode: Option<CliBootMode>,

    /// Output JSON
    #[arg(long)]
    json: bool,

    /// Output JSON to file
    #[arg(long)]
    json_file: Option<PathBuf>,

    /// Comma-separated measurements to calculate (default: all).
    #[arg(long, value_enum, value_delimiter = ',', conflicts_with_all = ["platform_only", "runtime_only"])]
    measurements: Option<Vec<Measurement>>,

    /// Compute MRTD and RTMR0 only
    #[arg(long, conflicts_with_all = ["measurements", "runtime_only"])]
    platform_only: bool,

    /// Compute RTMR1 and RTMR2 only
    #[arg(long, conflicts_with_all = ["measurements", "platform_only"])]
    runtime_only: bool,

    /// Write a human-readable transcript of metadata for the selected measurements to a file
    #[arg(long)]
    transcript: Option<PathBuf>,

    /// Select distribution defaults for QEMU and OVMF.
    /// Supported: ubuntu:25.04, ubuntu:26.04.
    #[arg(long)]
    distribution: Option<String>,

    /// Select or override the QEMU source-package version.
    /// Must name the major and minor version (e.g. "10.2" or "1:10.2.1+ds-1ubuntu4");
    /// a major version alone, such as "10", is rejected.
    /// Pins the version fetched and compiled in Docker for --create-acpi-tables.
    /// Pass "" to fetch the latest package version for the base image's release.
    /// During direct boot, QEMU may modify the kernel's setup header before OVMF measures the kernel into RTMR[1].
    /// For Intel TDX guests, QEMU versions before 10.0 modify the measured kernel, while 10.2 and later leave it unchanged.
    /// With QEMU 10.0 or 10.1, the result depends on --ovmf-version.
    #[arg(long)]
    qemu_version: Option<String>,

    /// QEMU package source: main | ppa:<OWNER>/<NAME> (only used with --create-acpi-tables).
    #[arg(long, requires_all = ["create_acpi_tables", "qemu_base_image"])]
    qemu_source: Option<String>,

    /// Base OCI image used to build QEMU (only used with --create-acpi-tables).
    #[arg(long, requires_all = ["create_acpi_tables", "qemu_source"])]
    qemu_base_image: Option<String>,

    /// Select or override the OVMF version (accepted: edk2-stableYYYYMM or YYYY.MM-N[ubuntuN[.N]][+SUFFIX]).
    /// Only these OVMF package version patterns are supported, not the general Debian version grammar, so for example 2024.02-3.1 is rejected.
    /// Boot-services separator: upstream OVMF before 2024.11 measures it into RTMR0; upstream OVMF starting with 2024.11 measures it into RTMR1.
    /// MRTD page order: upstream OVMF before 2024.11 runs on the TDX 1.0 host stack, which adds all pages of a TDVF section before extending them; later releases run on upstream KVM, which extends each page right after adding it.
    /// MRTD, RTMR0 and RTMR1 require an explicit OVMF version or a distribution default in either boot mode.
    /// Boot#### entries: upstream OVMF 2025.05 and later measure two EV_EFI_VARIABLE_BOOT events into RTMR0.
    /// fw_cfg measurement: upstream OVMF 2025.05 and later add EV_PLATFORM_CONFIG_FLAGS events for FW_CFG.BootMenu and FW_CFG.bootorder into RTMR0.
    /// SMBIOS measurement: upstream OVMF 2025.05 and later add EV_EFI_HANDOFF_TABLES for the SMBIOS table into RTMR0.
    /// Determines initrd cmdline ordering: upstream OVMF 2025.08 and later prefix "initrd=initrd" rather than appending.
    /// During direct boot with QEMU 10.0 or 10.1, OVMF versions before upstream 2025.02 measure the kernel with QEMU's setup-header changes into RTMR[1].
    /// Upstream OVMF 2025.02 and later measure the unmodified copy instead.
    #[arg(long)]
    ovmf_version: Option<String>,

    /// Generate ACPI tables for direct boot when RTMR0 is selected.
    /// Requires --distribution or both --qemu-source and --qemu-base-image.
    #[arg(long)]
    create_acpi_tables: bool,
}

/// Guest boot modes accepted by `--boot-mode`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum CliBootMode {
    Direct,
    Indirect,
    Uki,
}

/// Converts a CLI `--boot-mode` value into the library `BootMode`.
impl From<CliBootMode> for BootMode {
    fn from(mode: CliBootMode) -> Self {
        match mode {
            CliBootMode::Direct => Self::Direct,
            CliBootMode::Indirect => Self::Indirect,
            CliBootMode::Uki => Self::Uki,
        }
    }
}

/// Individual TDX measurement registers accepted by `--measurements`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum Measurement {
    Mrtd,
    Rtmr0,
    Rtmr1,
    Rtmr2,
}

/// Converts CLI selector flags into the active set of measurement registers.
impl From<&Cli> for MeasurementSelection {
    fn from(cli: &Cli) -> Self {
        // Clap rejects combining an explicit list with either preset flag, so select exactly the listed registers.
        if let Some(measurements) = &cli.measurements {
            return Self {
                mrtd: measurements.contains(&Measurement::Mrtd),
                rtmr0: measurements.contains(&Measurement::Rtmr0),
                rtmr1: measurements.contains(&Measurement::Rtmr1),
                rtmr2: measurements.contains(&Measurement::Rtmr2),
            };
        }

        // Without an explicit list, each preset flag excludes the other pair, and neither flag means all four registers.
        Self {
            mrtd: !cli.runtime_only,
            rtmr0: !cli.runtime_only,
            rtmr1: !cli.platform_only,
            rtmr2: !cli.platform_only,
        }
    }
}

/// Metadata values and metadata-relative paths resolved from `metadata.json`.
struct ResolvedBootInputs {
    cpu_count: Option<u8>,
    memory: Option<String>,
    firmware: Option<String>,
    cmdline: Option<String>,
    acpi_tables: Option<String>,
    rsdp: Option<String>,
    table_loader: Option<String>,
    boot_order: Option<String>,
    path_boot_xxxx: Option<String>,
    smbios: Option<String>,
    // Direct boot specific
    kernel: Option<String>,
    initrd: Option<String>,
    // Indirect boot specific
    qcow2: Option<String>,
    boot_current: Option<String>,
    disk: Option<String>,
    rootfs: Option<String>,
    mok_list: Option<String>,
    mok_list_trusted: Option<String>,
    mok_list_x: Option<String>,
    sbat_level: Option<String>,
    shim_fallback: Option<bool>,
}

impl ResolvedBootInputs {
    /// Extracts optional boot settings and resolves relative paths against `metadata_path`'s directory.
    /// Empty path strings are preserved so downstream validation can distinguish them from omitted fields.
    fn new(metadata_path: &Path, image_config: &ImageConfig) -> Result<Self> {
        // Resolve relative paths against the metadata directory without turning empty paths into directory paths.
        let parent_dir = metadata_path.parent().unwrap_or(".".as_ref());
        let resolve_path = |path: Option<&str>| {
            path.map(|path| {
                if path.is_empty() {
                    String::new()
                } else {
                    parent_dir.join(path).display().to_string()
                }
            })
        };

        // Look up the optional configuration for each boot mode.
        let boot_config = image_config.boot_config.as_ref();
        let direct_boot = image_config.direct_boot();
        let indirect_boot = image_config.indirect_boot();
        let boot_disk = image_config.boot_disk();

        // Collect shared and mode-specific settings without choosing a boot mode here.
        Ok(Self {
            cpu_count: boot_config.and_then(|boot| boot.cpus),
            memory: boot_config.and_then(|boot| boot.memory.clone()),
            firmware: resolve_path(boot_config.and_then(|boot| boot.bios.as_deref())),
            cmdline: image_config.cmdline()?.map(str::to_string),
            acpi_tables: resolve_path(boot_config.and_then(|boot| boot.acpi_tables.as_deref())),
            rsdp: resolve_path(boot_config.and_then(|boot| boot.rsdp.as_deref())),
            table_loader: resolve_path(boot_config.and_then(|boot| boot.table_loader.as_deref())),
            boot_order: resolve_path(boot_config.and_then(|boot| boot.boot_order.as_deref())),
            path_boot_xxxx: resolve_path(
                boot_config.and_then(|boot| boot.path_boot_xxxx.as_deref()),
            ),
            smbios: resolve_path(boot_config.and_then(|boot| boot.smbios.as_deref())),
            kernel: resolve_path(direct_boot.and_then(|direct| direct.kernel.as_deref())),
            initrd: resolve_path(direct_boot.and_then(|direct| direct.initrd.as_deref())),
            qcow2: resolve_path(boot_disk.and_then(|disk| disk.qcow2.as_deref())),
            boot_current: resolve_path(
                indirect_boot.and_then(|indirect| indirect.boot_current.as_deref()),
            ),
            disk: resolve_path(boot_disk.and_then(|disk| disk.disk.as_deref())),
            rootfs: resolve_path(boot_disk.and_then(|disk| disk.rootfs.as_deref())),
            mok_list: resolve_path(indirect_boot.and_then(|indirect| indirect.mok_list.as_deref())),
            mok_list_trusted: resolve_path(
                indirect_boot.and_then(|indirect| indirect.mok_list_trusted.as_deref()),
            ),
            mok_list_x: resolve_path(
                indirect_boot.and_then(|indirect| indirect.mok_list_x.as_deref()),
            ),
            sbat_level: resolve_path(
                indirect_boot.and_then(|indirect| indirect.sbat_level.as_deref()),
            ),
            shim_fallback: indirect_boot.and_then(|indirect| indirect.shim_fallback),
        })
    }

    /// Constructs a `Machine` borrowing the resolved paths and prepared version settings.
    #[allow(clippy::too_many_arguments)]
    fn build_machine<'a>(
        &'a self,
        memory_size: Option<u64>,
        boot_mode: BootMode,
        metadata_path: &'a Path,
        create_acpi_table: bool,
        qemu_release: Option<(u32, u32)>,
        qemu_pkg: Option<QemuPkg<'a>>,
        ovmf_version: Option<(u16, u8)>,
    ) -> Machine<'a> {
        Machine::builder()
            .maybe_cpu_count(self.cpu_count)
            .maybe_memory_size(memory_size)
            .maybe_firmware(self.firmware.as_deref())
            .maybe_kernel_cmdline(self.cmdline.as_deref())
            .maybe_acpi_tables(self.acpi_tables.as_deref())
            .maybe_rsdp(self.rsdp.as_deref())
            .maybe_table_loader(self.table_loader.as_deref())
            .maybe_boot_order(self.boot_order.as_deref())
            .maybe_path_boot_xxxx(self.path_boot_xxxx.as_deref())
            .maybe_smbios(self.smbios.as_deref())
            .maybe_kernel(self.kernel.as_deref())
            .maybe_initrd(self.initrd.as_deref())
            .maybe_qcow2(self.qcow2.as_deref())
            .maybe_boot_current(self.boot_current.as_deref())
            .maybe_disk(self.disk.as_deref())
            .maybe_rootfs(self.rootfs.as_deref())
            .maybe_mok_list(self.mok_list.as_deref())
            .maybe_mok_list_trusted(self.mok_list_trusted.as_deref())
            .maybe_mok_list_x(self.mok_list_x.as_deref())
            .maybe_sbat_level(self.sbat_level.as_deref())
            .maybe_shim_fallback(self.shim_fallback)
            .boot_mode(boot_mode)
            .metadata_path(metadata_path)
            .create_acpi_table(create_acpi_table)
            .maybe_qemu_release(qemu_release)
            .maybe_qemu_pkg(qemu_pkg)
            .maybe_ovmf_version(ovmf_version)
            .build()
    }
}

/// The QEMU source, version, and base image overrides given on the command line.
/// Grouped into one struct so these three same-typed `Option<&str>` values are set and read by name, not by position.
struct QemuOverrides<'a> {
    pub version: Option<&'a str>,
    pub source: Option<&'a str>,
    pub base_image: Option<&'a str>,
}

/// Resolves the QEMU source, version, and base image to fetch/build for a given distribution, applying pinned per-distribution defaults and honoring any explicit overrides.
fn qemu_pkg_for<'a>(
    distribution: &'a str,
    qemu_overrides: QemuOverrides<'a>,
) -> Result<QemuPkg<'a>> {
    if distribution.is_empty() {
        // Case 1: no --distribution given, so every QEMU parameter must come from an explicit override.
        let source = qemu_overrides.source.ok_or_else(|| {
            anyhow!("--qemu-source is required when --distribution is not specified")
        })?;
        let version = qemu_overrides.version.unwrap_or("");
        let base_image = qemu_overrides.base_image.ok_or_else(|| {
            anyhow!("--qemu-base-image is required when --distribution is not specified")
        })?;
        Ok(QemuPkg {
            source,
            version,
            base_image,
        })
    } else {
        let def = SUPPORTED_DISTRIBUTIONS.find(distribution).ok_or_else(|| {
            anyhow!(
                "unsupported distribution: {distribution}. Supported: {}",
                SUPPORTED_DISTRIBUTIONS.join(", ")
            )
        })?;

        // Case 2: --distribution given and a field has no override -> use that distribution's pinned default.
        // Case 3: --distribution given and a field has an override -> the override wins for that field.
        Ok(QemuPkg {
            source: qemu_overrides.source.unwrap_or(def.qemu_source),
            version: qemu_overrides.version.unwrap_or(def.qemu_default_version),
            base_image: qemu_overrides.base_image.unwrap_or(def.qemu_base_image),
        })
    }
}

/// Indicates whether no QEMU version is needed, a version has been parsed, or the archive tip must be resolved later.
#[derive(Debug)]
enum QemuVersionSelection<'a> {
    NotNeeded,
    Known {
        version: &'a str,
        release: (u32, u32),
    },
    ArchiveTip(QemuPkg<'a>),
}

/// Parses a QEMU package version string into its (major, minor) release, returning a CLI-formatted error on failure.
fn parse_qemu_release(version: &str) -> Result<(u32, u32)> {
    parse_qemu_version(version).ok_or_else(|| {
        anyhow!(
            "QEMU version '{version}' is invalid; expected a major and minor version, like '10.2' or '1:10.2.1+ds-1ubuntu4'"
        )
    })
}

/// Selects and parses a QEMU version or prepares a package for a deferred archive-tip lookup.
/// A non-empty `--qemu-version` overrides the distribution's pinned default.
/// An empty `--qemu-version` requests the archive tip for direct-boot RTMR1 or ACPI generation; other selections skip this lookup.
/// Returns `NotNeeded` when neither a known version nor an archive-tip lookup applies.
/// The caller validates `create_acpi_table` before calling, so `true` implies direct boot with RTMR0 selected.
fn resolve_qemu_version_from_cli(
    config: &Cli,
    selection: MeasurementSelection,
    boot_mode: BootMode,
    create_acpi_table: bool,
) -> Result<QemuVersionSelection<'_>> {
    let qemu_version_flag = config.qemu_version.as_deref();
    let distribution = config.distribution.as_deref();
    let qemu_source = config.qemu_source.as_deref();
    let qemu_base_image = config.qemu_base_image.as_deref();

    // Direct-boot RTMR1 measurement requires either a version or a distribution.
    if boot_mode.is_direct()
        && selection.rtmr1
        && qemu_version_flag.is_none()
        && distribution.is_none()
    {
        return Err(anyhow!(
            "--distribution or --qemu-version is required for direct boot measurement. \
             Supported distributions: {}",
            SUPPORTED_DISTRIBUTIONS.join(", ")
        ));
    }

    // An explicit empty string means "resolve the current archive tip" rather than "no version".
    if qemu_version_flag == Some("") {
        if !(create_acpi_table || (boot_mode.is_direct() && selection.rtmr1)) {
            return Ok(QemuVersionSelection::NotNeeded);
        }

        // Clap only allows source and base image overrides with ACPI generation.
        if distribution.is_none() && qemu_source.is_none() && qemu_base_image.is_none() {
            let hint = if create_acpi_table {
                "Provide --distribution or both --qemu-source and --qemu-base-image to resolve the QEMU archive tip."
            } else {
                "--distribution is required when --qemu-version is empty (archive tip). Alternatively, pass an explicit version such as --qemu-version 10.2."
            };
            return Err(anyhow!(
                "{hint} Supported distributions: {}",
                SUPPORTED_DISTRIBUTIONS.join(", ")
            ));
        }

        // Without --distribution, both --qemu-source and --qemu-base-image must be given together.
        if distribution.is_none() && (qemu_source.is_none() || qemu_base_image.is_none()) {
            let missing = match (qemu_source.is_none(), qemu_base_image.is_none()) {
                (true, false) => "--qemu-source",
                (false, true) => "--qemu-base-image",
                _ => "--qemu-source and --qemu-base-image",
            };
            return Err(anyhow!(
                "If --distribution is omitted, {missing} is also required. \
                 Supported distributions: {}",
                SUPPORTED_DISTRIBUTIONS.join(", ")
            ));
        }

        // Prepare the package for a later lookup, applying distribution defaults to any unset source or base image.
        return qemu_pkg_for(
            distribution.unwrap_or(""),
            QemuOverrides {
                version: Some(""),
                source: qemu_source,
                base_image: qemu_base_image,
            },
        )
        .map(QemuVersionSelection::ArchiveTip);
    }

    let version = qemu_version_flag.or_else(|| {
        distribution
            .and_then(|d| SUPPORTED_DISTRIBUTIONS.find(d))
            .map(|def| def.qemu_default_version)
    });
    match version {
        Some(version) => Ok(QemuVersionSelection::Known {
            version,
            release: parse_qemu_release(version)?,
        }),
        None => Ok(QemuVersionSelection::NotNeeded),
    }
}

/// Builds the QEMU package handed to the ACPI table build, pinned to `resolved_version`.
/// Returns `None` when `create_acpi_table` is false and relies on the caller to validate that flag.
fn qemu_pkg_for_acpi_generation<'a>(
    config: &'a Cli,
    create_acpi_table: bool,
    resolved_version: Option<&'a str>,
) -> Result<Option<QemuPkg<'a>>> {
    if !create_acpi_table {
        return Ok(None);
    }
    qemu_pkg_for(
        config.distribution.as_deref().unwrap_or(""),
        QemuOverrides {
            version: resolved_version,
            source: config.qemu_source.as_deref(),
            base_image: config.qemu_base_image.as_deref(),
        },
    )
    .map(Some)
}

/// Owned counterpart of `QemuPkg` holding resolved QEMU package parameters across CLI stages.
struct ResolvedQemuPkg {
    source: String,
    version: String,
    base_image: String,
}

impl ResolvedQemuPkg {
    /// Borrows the owned QEMU package fields as a `QemuPkg` view for `Machine`.
    fn as_qemu_pkg(&self) -> QemuPkg<'_> {
        QemuPkg {
            source: &self.source,
            version: &self.version,
            base_image: &self.base_image,
        }
    }
}

/// Output formatting and destination options extracted from CLI flags.
struct OutputOptions<'a> {
    transcript: Option<&'a Path>,
    json: bool,
    json_file: Option<&'a Path>,
}

/// Validated and resolved inputs prepared from CLI flags and image metadata for measurement, transcript generation, and output stages.
struct PreparedInputs<'a> {
    metadata_path: &'a Path,
    selection: MeasurementSelection,
    boot_inputs: ResolvedBootInputs,
    memory_size: Option<u64>,
    boot_mode: BootMode,
    create_acpi_table: bool,
    qemu_release: Option<(u32, u32)>,
    qemu_pkg: Option<ResolvedQemuPkg>,
    ovmf_version: Option<(u16, u8)>,
    output: OutputOptions<'a>,
}

/// Specifies what kind of metadata value or filesystem object an `InputRequirement` expects.
enum RequirementKind {
    /// Any present JSON value satisfies the requirement.
    Present,
    /// The JSON string must be present and nonempty.
    NonEmpty,
    /// The path must point to an existing, readable regular file.
    File,
    /// The path must point to an existing, readable regular file or block device.
    Device,
    /// The path must name a valid output file destination and must not be an existing directory.
    OutputFile,
    /// The path must point to an existing, accessible directory.
    Directory,
}

/// Pairs a `metadata.json` field name with its resolved string representation and expected `RequirementKind`.
struct InputRequirement<'a> {
    field: &'static str,
    value: Option<&'a str>,
    kind: RequirementKind,
}

/// Checks `inputs` for a given measurement `context` and appends categorized diagnostics to `error_msgs`.
fn validate_requirements(context: &str, inputs: &[InputRequirement<'_>], error_msgs: &mut String) {
    let mut missing = Vec::new();
    let mut empty = Vec::new();
    let mut missing_files = Vec::new();
    let mut missing_directories = Vec::new();
    let mut path_errors = Vec::new();

    for input in inputs {
        let Some(value) = input.value else {
            missing.push(input.field);
            continue;
        };
        match input.kind {
            RequirementKind::Present => {}
            RequirementKind::NonEmpty => {
                if value.is_empty() {
                    empty.push(input.field);
                }
            }
            RequirementKind::File => {
                if value.is_empty() {
                    empty.push(input.field);
                } else {
                    match std::fs::metadata(value) {
                        Ok(meta) if meta.is_file() => {
                            if let Err(err) = std::fs::File::open(value) {
                                path_errors.push(format!(
                                    "cannot read file {} ({value}): {err}",
                                    input.field
                                ));
                            }
                        }
                        Ok(meta) if meta.is_dir() => {
                            path_errors.push(format!(
                                "{} must be a regular file, not a directory ({value})",
                                input.field
                            ));
                        }
                        Ok(_) => {
                            path_errors
                                .push(format!("{} must be a regular file ({value})", input.field));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            missing_files.push(format!("{} ({value})", input.field));
                        }
                        Err(err) => {
                            path_errors
                                .push(format!("cannot access {} ({value}): {err}", input.field));
                        }
                    }
                }
            }
            RequirementKind::Device => {
                if value.is_empty() {
                    empty.push(input.field);
                } else {
                    match std::fs::metadata(value) {
                        Ok(meta) if meta.is_file() || is_block_device(&meta) => {
                            if let Err(err) = std::fs::File::open(value) {
                                path_errors
                                    .push(format!("cannot read {} ({value}): {err}", input.field));
                            }
                        }
                        Ok(_) => {
                            path_errors.push(format!(
                                "{} must be a block device or a regular file ({value})",
                                input.field
                            ));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            missing_files.push(format!("{} ({value})", input.field));
                        }
                        Err(err) => {
                            path_errors
                                .push(format!("cannot access {} ({value}): {err}", input.field));
                        }
                    }
                }
            }
            RequirementKind::OutputFile => {
                if value.is_empty() {
                    empty.push(input.field);
                } else if value.ends_with(std::path::is_separator) {
                    path_errors.push(format!(
                        "{} must name an output file, not a directory ({value})",
                        input.field
                    ));
                } else {
                    match std::fs::metadata(value) {
                        Ok(meta) if meta.is_file() => {}
                        Ok(meta) if meta.is_dir() => {
                            path_errors.push(format!(
                                "{} must name an output file, not a directory ({value})",
                                input.field
                            ));
                        }
                        Ok(_) => {
                            path_errors.push(format!(
                                "{} must name a regular output file ({value})",
                                input.field
                            ));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            if Path::new(value).file_name().is_none() {
                                path_errors.push(format!(
                                    "{} must name an output file ({value})",
                                    input.field
                                ));
                            }
                        }
                        Err(err) => {
                            path_errors
                                .push(format!("cannot access {} ({value}): {err}", input.field));
                        }
                    }
                }
            }
            RequirementKind::Directory => {
                if value.is_empty() {
                    empty.push(input.field);
                } else {
                    match std::fs::metadata(value) {
                        Ok(meta) if meta.is_dir() => {
                            if let Err(err) = std::fs::read_dir(value) {
                                path_errors.push(format!(
                                    "cannot read directory {} ({value}): {err}",
                                    input.field
                                ));
                            }
                        }
                        Ok(meta) if meta.is_file() => {
                            path_errors.push(format!(
                                "{} must be a directory, not a file ({value})",
                                input.field
                            ));
                        }
                        Ok(_) => {
                            path_errors
                                .push(format!("{} must be a directory ({value})", input.field));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            missing_directories.push(format!("{} ({value})", input.field));
                        }
                        Err(err) => {
                            path_errors
                                .push(format!("cannot access {} ({value}): {err}", input.field));
                        }
                    }
                }
            }
        }
    }

    if !missing.is_empty() {
        error_msgs.push_str(&format!(
            "Error calculating {context}: provide in metadata.json: {}\n",
            missing.join(", ")
        ));
    }
    for field in empty {
        error_msgs.push_str(&format!(
            "Error calculating {context}: {field} must not be empty\n"
        ));
    }
    if !missing_files.is_empty() {
        let label = if missing_files.len() == 1 {
            "file does not exist"
        } else {
            "files do not exist"
        };
        error_msgs.push_str(&format!(
            "Error calculating {context}: {label}: {}\n",
            missing_files.join(", ")
        ));
    }
    if !missing_directories.is_empty() {
        let label = if missing_directories.len() == 1 {
            "directory does not exist"
        } else {
            "directories do not exist"
        };
        error_msgs.push_str(&format!(
            "Error calculating {context}: {label}: {}\n",
            missing_directories.join(", ")
        ));
    }
    for err in path_errors {
        error_msgs.push_str(&format!("Error calculating {context}: {err}\n"));
    }
}

/// Validates metadata inputs required to compute MRTD.
fn validate_mrtd_inputs(paths: &ResolvedBootInputs, error_msgs: &mut String) {
    validate_requirements(
        "MRTD",
        &[InputRequirement {
            field: "boot_config.bios",
            value: paths.firmware.as_deref(),
            kind: RequirementKind::File,
        }],
        error_msgs,
    );
}

/// Validates metadata inputs required to compute RTMR0 and parses `boot_config.memory` when present.
fn validate_rtmr0_inputs(
    paths: &ResolvedBootInputs,
    boot_mode: BootMode,
    create_acpi_table: bool,
    error_msgs: &mut String,
) -> Option<u64> {
    let cpus = paths.cpu_count.map(|value| value.to_string());
    let mut inputs = vec![
        InputRequirement {
            field: "boot_config.bios",
            value: paths.firmware.as_deref(),
            kind: RequirementKind::File,
        },
        InputRequirement {
            field: "boot_config.memory",
            value: paths.memory.as_deref(),
            kind: RequirementKind::NonEmpty,
        },
        InputRequirement {
            field: "boot_config.acpi_tables",
            value: paths.acpi_tables.as_deref(),
            kind: if boot_mode.is_direct() && create_acpi_table {
                RequirementKind::OutputFile
            } else {
                RequirementKind::File
            },
        },
    ];
    match boot_mode {
        BootMode::Direct => {
            if create_acpi_table {
                inputs.push(InputRequirement {
                    field: "boot_config.cpus (when using --create-acpi-tables)",
                    value: cpus.as_deref(),
                    kind: RequirementKind::Present,
                });
            }
        }
        // OVMF measures the captured BootOrder and Boot#### variables on indirect and UKI boot.
        BootMode::Indirect | BootMode::Uki => {
            inputs.extend([
                InputRequirement {
                    field: "boot_config.boot_order",
                    value: paths.boot_order.as_deref(),
                    kind: RequirementKind::File,
                },
                InputRequirement {
                    field: "boot_config.path_boot_xxxx",
                    value: paths.path_boot_xxxx.as_deref(),
                    kind: RequirementKind::Directory,
                },
            ]);

            if boot_mode.is_indirect() {
                // RTMR0 checks the guest OS on a given boot disk, so the disk must be readable.
                let has_boot_disk = [paths.qcow2.as_deref(), paths.disk.as_deref()]
                    .into_iter()
                    .flatten()
                    .any(|path| !path.is_empty());
                if has_boot_disk {
                    inputs.extend(boot_disk_requirements(paths, BootDiskSection::Indirect));
                }
                // A given BootCurrent capture tells the shim fallback, unless shim_fallback overrides it.
                let boot_current = paths
                    .boot_current
                    .as_deref()
                    .filter(|path| !path.is_empty());
                if let (None, Some(boot_current)) = (paths.shim_fallback, boot_current) {
                    inputs.push(InputRequirement {
                        field: "indirect.boot_current",
                        value: Some(boot_current),
                        kind: RequirementKind::File,
                    });
                }
            }
        }
    }
    validate_requirements("RTMR0", &inputs, error_msgs);

    let memory_size = match paths.memory.as_deref() {
        Some(raw) if !raw.is_empty() => match parse_memory_size(raw) {
            Ok(size) => Some(size),
            Err(err) => {
                error_msgs.push_str(&format!(
                    "Error calculating RTMR0: boot_config.memory ({raw}) is invalid: {err}\n"
                ));
                None
            }
        },
        _ => None,
    };

    if boot_mode.is_direct()
        && !create_acpi_table
        && paths.acpi_tables.as_deref().is_some_and(|path| {
            !path.is_empty()
                && matches!(
                    std::fs::metadata(path),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                )
        })
    {
        error_msgs.push_str("Hint: use --create-acpi-tables to generate boot_config.acpi_tables\n");
    }

    memory_size
}

/// Validate guest RAM only when direct-boot RTMR1 needs to place the ramdisk in a patched kernel header.
fn validate_rtmr1_memory(
    selection: MeasurementSelection,
    boot_mode: BootMode,
    has_initrd: bool,
    qemu_release: (u32, u32),
    ovmf_version: Option<(u16, u8)>,
    memory: Option<&str>,
) -> Result<Option<u64>> {
    if !selection.rtmr1 || boot_mode.is_indirect() {
        return Ok(None);
    }
    // Even without an initrd, QEMU 10.0 and 10.1 need the OVMF version to select the kernel.
    if !measured_kernel_is_patched(qemu_release, ovmf_version)? || !has_initrd {
        return Ok(None);
    }

    match memory {
        None => Err(anyhow!(
            "Error calculating RTMR1 in direct boot: boot_config.memory is required to patch the kernel header"
        )),
        Some("") => Err(anyhow!(
            "Error calculating RTMR1 in direct boot: boot_config.memory must not be empty"
        )),
        Some(raw) => parse_memory_size(raw).map(Some).map_err(|err| {
            anyhow!(
                "Error calculating RTMR1 in direct boot: boot_config.memory ({raw}) is invalid: {err}"
            )
        }),
    }
}

/// Returns what detecting the shim fallback of indirect boot reads for RTMR1 and RTMR2, which need none of it otherwise.
/// `indirect.shim_fallback` needs nothing, `indirect.boot_current` needs the Boot#### capture it names, and otherwise the firmware tells.
/// RTMR0 reads the firmware and the Boot#### captures anyway, and also the disk image when the firmware lacks Secure Boot support, which only measuring tells.
fn shim_fallback_requirements(paths: &ResolvedBootInputs) -> Vec<InputRequirement<'_>> {
    if paths.shim_fallback.is_some() {
        return vec![];
    }
    // An empty BootCurrent path counts as unset, as when measuring.
    match paths
        .boot_current
        .as_deref()
        .filter(|path| !path.is_empty())
    {
        Some(boot_current) => vec![
            InputRequirement {
                field: "indirect.boot_current",
                value: Some(boot_current),
                kind: RequirementKind::File,
            },
            InputRequirement {
                field: "boot_config.path_boot_xxxx (with indirect.boot_current)",
                value: paths.path_boot_xxxx.as_deref(),
                kind: RequirementKind::Directory,
            },
        ],
        None => vec![InputRequirement {
            field: "boot_config.bios (or set indirect.boot_current or indirect.shim_fallback)",
            value: paths.firmware.as_deref(),
            kind: RequirementKind::File,
        }],
    }
}

/// Validates metadata inputs required to compute RTMR1 for the selected boot mode.
fn validate_rtmr1_inputs(paths: &ResolvedBootInputs, boot_mode: BootMode, error_msgs: &mut String) {
    match boot_mode {
        BootMode::Direct => {
            let mut inputs = vec![InputRequirement {
                field: "direct.kernel",
                value: paths.kernel.as_deref(),
                kind: RequirementKind::File,
            }];
            if let Some(initrd) = paths.initrd.as_deref() {
                inputs.push(InputRequirement {
                    field: "direct.initrd",
                    value: Some(initrd),
                    kind: RequirementKind::File,
                });
            }
            validate_requirements("RTMR1 in direct boot", &inputs, error_msgs);
        }
        BootMode::Indirect => {
            let mut inputs = boot_disk_requirements(paths, BootDiskSection::Indirect);
            inputs.extend(shim_fallback_requirements(paths));
            validate_requirements("RTMR1 in indirect boot", &inputs, error_msgs);
        }
        BootMode::Uki => {
            validate_requirements(
                "RTMR1 in UKI boot",
                &boot_disk_requirements(paths, BootDiskSection::Uki),
                error_msgs,
            );
        }
    }
}

/// Returns whether `meta` describes a block device.
fn is_block_device(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        meta.file_type().is_block_device()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

/// Returns the requirements for the boot disk of indirect or UKI boot (`section`): the `disk` and its optional `rootfs` inside the TD, the `qcow2` otherwise.
fn boot_disk_requirements(
    paths: &ResolvedBootInputs,
    section: BootDiskSection,
) -> Vec<InputRequirement<'_>> {
    let [qcow2_field, disk_field, rootfs_field] = match section {
        BootDiskSection::Indirect => ["indirect.qcow2", "indirect.disk", "indirect.rootfs"],
        BootDiskSection::Uki => ["uki.qcow2", "uki.disk", "uki.rootfs"],
    };
    match paths.disk.as_deref().filter(|disk| !disk.is_empty()) {
        Some(disk) => {
            let mut inputs = vec![InputRequirement {
                field: disk_field,
                value: Some(disk),
                kind: RequirementKind::Device,
            }];
            if let Some(rootfs) = paths.rootfs.as_deref().filter(|rootfs| !rootfs.is_empty()) {
                inputs.push(InputRequirement {
                    field: rootfs_field,
                    value: Some(rootfs),
                    kind: RequirementKind::Directory,
                });
            }
            inputs
        }
        None => vec![InputRequirement {
            field: qcow2_field,
            value: paths.qcow2.as_deref(),
            kind: RequirementKind::File,
        }],
    }
}

/// The `metadata.json` section that holds the boot disk.
#[derive(Clone, Copy)]
enum BootDiskSection {
    Indirect,
    Uki,
}

/// Validates metadata inputs required to compute RTMR2 for the selected boot mode.
fn validate_rtmr2_inputs(paths: &ResolvedBootInputs, boot_mode: BootMode, error_msgs: &mut String) {
    match boot_mode {
        BootMode::Direct => {
            // QEMU direct boot works without -initrd, so a missing initrd is valid.
            if let Some(initrd) = paths.initrd.as_deref() {
                validate_requirements(
                    "RTMR2 in direct boot",
                    &[InputRequirement {
                        field: "direct.initrd",
                        value: Some(initrd),
                        kind: RequirementKind::File,
                    }],
                    error_msgs,
                );
            }
        }
        BootMode::Indirect => {
            let mut inputs = vec![InputRequirement {
                field: "indirect.cmdline",
                value: paths.cmdline.as_deref(),
                kind: RequirementKind::NonEmpty,
            }];
            inputs.extend(boot_disk_requirements(paths, BootDiskSection::Indirect));
            inputs.extend([
                InputRequirement {
                    field: "indirect.mok_list",
                    value: paths.mok_list.as_deref(),
                    kind: RequirementKind::File,
                },
                InputRequirement {
                    field: "indirect.mok_list_trusted",
                    value: paths.mok_list_trusted.as_deref(),
                    kind: RequirementKind::File,
                },
                InputRequirement {
                    field: "indirect.mok_list_x",
                    value: paths.mok_list_x.as_deref(),
                    kind: RequirementKind::File,
                },
            ]);
            inputs.extend(shim_fallback_requirements(paths));
            validate_requirements("RTMR2 in indirect boot", &inputs, error_msgs);
        }
        // The kernel, the initrd and the command line come from the UKI on the boot disk.
        BootMode::Uki => {
            validate_requirements(
                "RTMR2 in UKI boot",
                &boot_disk_requirements(paths, BootDiskSection::Uki),
                error_msgs,
            );
        }
    }
}

/// Validates CLI options and metadata inputs, resolves file paths, OVMF version, and QEMU package/version, and packages the results into `PreparedInputs` for downstream stages.
/// CLI option checks fail fast before checking metadata files on disk.
/// Metadata and file-existence errors are then collected into a single report.
/// Any Docker archive-tip fetch for `--qemu-version ""` runs last, only after all CLI and metadata checks pass.
/// The archive-tip resolver is injected so tests can stub out Docker.
fn prepare_measurement_inputs<'a>(
    config: &'a Cli,
    image_config: &ImageConfig,
    resolve_tip: impl FnOnce(&QemuPkg) -> Result<String>,
) -> Result<PreparedInputs<'a>> {
    let selection = MeasurementSelection::from(config);
    // Validate the configuration
    image_config
        .validate()
        .map_err(|e| anyhow!("Invalid image configuration: {}", e))?;

    // Determine boot mode: CLI flag overrides JSON configuration, defaults to direct boot.
    let boot_mode = match config.boot_mode {
        Some(mode) => mode.into(),
        None if image_config.indirect_boot().is_some() => BootMode::Indirect,
        None if image_config.uki_boot().is_some() => BootMode::Uki,
        None => BootMode::Direct,
    };

    // Validate boot mode configuration for runtime measurements.
    if selection.rtmr1 || selection.rtmr2 {
        match (
            boot_mode,
            image_config.direct_boot(),
            image_config.indirect_boot(),
            image_config.uki_boot(),
        ) {
            (BootMode::Direct, None, _, _) => {
                return Err(anyhow!(
                    "Direct boot mode specified but no direct boot configuration found in JSON"
                ))
            }
            (BootMode::Indirect, _, None, _) => {
                return Err(anyhow!(
                    "Indirect boot mode specified but no indirect boot configuration found in JSON"
                ))
            }
            (BootMode::Uki, _, _, None) => {
                return Err(anyhow!(
                    "UKI boot mode specified but no uki boot configuration found in JSON"
                ))
            }
            _ => {}
        }
    }

    let create_acpi_table = config.create_acpi_tables;
    let qemu_source = config.qemu_source.as_deref();
    let qemu_base_image = config.qemu_base_image.as_deref();

    // Validate --distribution
    let distribution = config.distribution.as_deref();
    if let Some(distro) = distribution {
        if SUPPORTED_DISTRIBUTIONS.find(distro).is_none() {
            return Err(anyhow!(
                "Unsupported distribution '{}'. Supported distributions: {}",
                distro,
                SUPPORTED_DISTRIBUTIONS.join(", ")
            ));
        }
    }

    // If both --ovmf-version and --distribution are given, --ovmf-version takes precedence over the distribution's default OVMF version.
    let ovmf_version: Option<(u16, u8)> = if let Some(ver) = config.ovmf_version.as_deref() {
        Some(parse_ovmf_version(ver).ok_or_else(|| anyhow!(
            "OVMF version '{}' is invalid. Use OVMF upstream version tag in the format edk2-stableYYYYMM or a Debian/Ubuntu package version tag in the format YYYY.MM-N[ubuntuN[.N]][+SUFFIX]",
            ver
        ))?)
    } else if let Some(distro) = distribution {
        let default = SUPPORTED_DISTRIBUTIONS
            .default_ovmf_version(distro)
            .ok_or_else(|| anyhow!("no default OVMF version for distribution '{}'", distro))?;
        Some(parse_ovmf_version(default).ok_or_else(|| anyhow!(
            "Distribution default OVMF version '{}' for '{}' is invalid. Use OVMF upstream version tag in the format edk2-stableYYYYMM or a Debian/Ubuntu package version tag in the format YYYY.MM-N[ubuntuN[.N]][+SUFFIX]",
            default,
            distro
        ))?)
    } else {
        None
    };

    // Validate --qemu-source and --qemu-base-image
    if let Some(src) = qemu_source {
        let valid_ppa = src
            .strip_prefix("ppa:")
            .and_then(|rest| rest.split_once('/'))
            .map(|(owner, name)| !owner.is_empty() && !name.is_empty())
            .unwrap_or(false);
        if src != "main" && !valid_ppa {
            return Err(anyhow!(
                "--qemu-source must be 'main' or 'ppa:<OWNER>/<NAME>' (got '{src}')"
            ));
        }
    }
    if let Some(img) = qemu_base_image {
        let valid = match img.split_once("@sha256:") {
            Some((_, digest)) => {
                digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit())
            }
            None => false,
        };
        if !valid {
            return Err(anyhow!(
                "--qemu-base-image must be a full reference including a 64-char sha256 digest (e.g. ubuntu:26.04@sha256:...) (got '{img}')"
            ));
        }
    }

    // Check usage of --create-acpi-tables flag
    if create_acpi_table {
        // Only RTMR0 uses the generated ACPI tables.
        if !selection.rtmr0 {
            return Err(anyhow!(
                "--create-acpi-tables has no effect unless RTMR0 is computed"
            ));
        }

        // Validate that --create-acpi-tables is only used with direct boot.
        match boot_mode {
            BootMode::Direct => {}
            BootMode::Indirect => {
                return Err(anyhow!(
                    "--create-acpi-tables is not valid with indirect boot"
                ))
            }
            BootMode::Uki => {
                return Err(anyhow!("--create-acpi-tables is not valid with UKI boot"))
            }
        }
        // Validate that --create-acpi-tables is only used with a supported distribution or both --qemu-source and --qemu-base-image.
        if distribution.is_none() && (qemu_source.is_none() || qemu_base_image.is_none()) {
            return Err(anyhow!("--create-acpi-tables requires --distribution or both --qemu-source and --qemu-base-image"));
        }
    }

    // Select the QEMU version before checking metadata files so CLI errors are reported first.
    let qemu_version_selection =
        resolve_qemu_version_from_cli(config, selection, boot_mode, create_acpi_table)?;

    // Both boot modes need the OVMF version to place the boot-services separator when calculating RTMR0 or RTMR1.
    if ovmf_version.is_none() && (selection.rtmr0 || selection.rtmr1) {
        return Err(anyhow!(
            "--distribution or --ovmf-version is required to calculate RTMR0 or RTMR1 because OVMF version determines the boot-services separator placement. \
             Supported distributions: {}",
            SUPPORTED_DISTRIBUTIONS.join(", ")
        ));
    }
    // Direct-boot RTMR2 needs the OVMF version to determine the position of the initrd argument.
    if ovmf_version.is_none() && boot_mode.is_direct() && selection.rtmr2 {
        return Err(anyhow!(
            "--distribution or --ovmf-version is required for direct boot measurement. \
             Supported distributions: {}",
            SUPPORTED_DISTRIBUTIONS.join(", ")
        ));
    }
    // MRTD needs the OVMF version to choose the order in which the host added the TDVF pages.
    if ovmf_version.is_none() && selection.mrtd {
        return Err(anyhow!(
            "--distribution or --ovmf-version is required to calculate MRTD because OVMF version determines the order in which the host added the TDVF pages. \
             Supported distributions: {}",
            SUPPORTED_DISTRIBUTIONS.join(", ")
        ));
    }

    // Resolve metadata paths and collect missing or invalid input errors into a single report.
    let boot_inputs = ResolvedBootInputs::new(&config.metadata, image_config)?;
    let mut error_msgs = String::new();

    // Check platform measurement inputs.
    if selection.mrtd {
        validate_mrtd_inputs(&boot_inputs, &mut error_msgs);
    }
    let rtmr0_validated_memory_size = if selection.rtmr0 {
        validate_rtmr0_inputs(&boot_inputs, boot_mode, create_acpi_table, &mut error_msgs)
    } else {
        None
    };

    // Check runtime measurement inputs.
    let known_version_rtmr1_memory_size = if selection.rtmr1 {
        validate_rtmr1_inputs(&boot_inputs, boot_mode, &mut error_msgs);

        // A known QEMU release lets us report memory errors alongside the other metadata errors.
        match qemu_version_selection {
            QemuVersionSelection::Known { release, .. } => {
                match validate_rtmr1_memory(
                    selection,
                    boot_mode,
                    boot_inputs.initrd.is_some(),
                    release,
                    ovmf_version,
                    boot_inputs.memory.as_deref(),
                ) {
                    Ok(size) => size,
                    Err(err) => {
                        error_msgs.push_str(&format!("{err}\n"));
                        None
                    }
                }
            }
            _ => None,
        }
    } else {
        None
    };
    if selection.rtmr2 {
        validate_rtmr2_inputs(&boot_inputs, boot_mode, &mut error_msgs);
    }

    if !error_msgs.is_empty() {
        return Err(anyhow!(error_msgs.trim_end().to_owned()));
    }

    // Keep the full version for pinning the ACPI build and its release for the kernel-patching decision.
    let (resolved_qemu_version, qemu_release, rtmr1_memory_size) = match qemu_version_selection {
        QemuVersionSelection::NotNeeded => (None, None, None),
        QemuVersionSelection::Known { version, release } => (
            Some(version.to_owned()),
            Some(release),
            known_version_rtmr1_memory_size,
        ),
        QemuVersionSelection::ArchiveTip(pkg) => {
            // Run the Docker archive-tip lookup only after all CLI and metadata checks pass.
            let version =
                resolve_tip(&pkg).context("Failed to resolve QEMU archive tip version")?;
            let release = parse_qemu_release(&version)?;
            // Validate RTMR1 memory now that the archive tip's QEMU release is known.
            let memory_size = validate_rtmr1_memory(
                selection,
                boot_mode,
                boot_inputs.initrd.is_some(),
                release,
                ovmf_version,
                boot_inputs.memory.as_deref(),
            )?;
            (Some(version), Some(release), memory_size)
        }
    };

    // When ACPI tables will actually be generated, resolve the full QEMU package (applying distribution defaults) up front so `Machine` receives concrete values instead of raw overrides.
    let qemu_pkg =
        qemu_pkg_for_acpi_generation(config, create_acpi_table, resolved_qemu_version.as_deref())?;

    // Both validators parse the same configured guest memory size when they require it.
    let memory_size = if selection.rtmr0 {
        rtmr0_validated_memory_size
    } else {
        rtmr1_memory_size
    };

    Ok(PreparedInputs {
        metadata_path: &config.metadata,
        selection,
        boot_inputs,
        memory_size,
        boot_mode,
        create_acpi_table,
        qemu_release,
        qemu_pkg: qemu_pkg.map(|pkg| ResolvedQemuPkg {
            source: pkg.source.to_owned(),
            version: pkg.version.to_owned(),
            base_image: pkg.base_image.to_owned(),
        }),
        ovmf_version,
        output: OutputOptions {
            transcript: config.transcript.as_deref(),
            json: config.json,
            json_file: config.json_file.as_deref(),
        },
    })
}

/// Builds the `Machine` from prepared inputs and computes the selected TDX measurements.
#[cfg(test)]
fn compute_measurements(inputs: &PreparedInputs<'_>) -> Result<TdxMeasurements> {
    // Calculate selected measurements.
    prepared_machine(inputs).measure_selected(inputs.selection)
}

/// Builds the machine described by the prepared inputs.
fn prepared_machine<'a>(inputs: &'a PreparedInputs<'_>) -> Machine<'a> {
    let qemu_pkg = inputs.qemu_pkg.as_ref().map(ResolvedQemuPkg::as_qemu_pkg);
    inputs.boot_inputs.build_machine(
        inputs.memory_size,
        inputs.boot_mode,
        inputs.metadata_path,
        inputs.create_acpi_table,
        inputs.qemu_release,
        qemu_pkg,
        inputs.ovmf_version,
    )
}

/// Formats selected measurements for plain-text CLI output.
fn format_measurements_text(
    measurements: &TdxMeasurements,
    selection: MeasurementSelection,
) -> String {
    let mut output = String::from("Machine measurements:");
    if selection.mrtd {
        output.push_str(&format!("\nMRTD: {}", hex::encode(&measurements.mrtd)));
    }
    if selection.rtmr0 {
        output.push_str(&format!("\nRTMR0: {}", hex::encode(&measurements.rtmr0)));
    }
    if selection.rtmr1 {
        output.push_str(&format!("\nRTMR1: {}", hex::encode(&measurements.rtmr1)));
    }
    if selection.rtmr2 {
        output.push_str(&format!("\nRTMR2: {}", hex::encode(&measurements.rtmr2)));
    }
    output
}

/// Writes computed TDX measurements to `writer` and optionally writes them as JSON to a file.
fn write_measurements_output(
    measurements: &TdxMeasurements,
    selection: MeasurementSelection,
    output: &OutputOptions<'_>,
    writer: &mut impl std::io::Write,
) -> Result<()> {
    let json_output = serde_json::to_string_pretty(measurements)?;

    if output.json {
        writeln!(writer, "{json_output}")?;
    } else {
        writeln!(
            writer,
            "{}",
            format_measurements_text(measurements, selection)
        )?;
    }

    if let Some(json_file) = output.json_file {
        fs::write(json_file, json_output).context("Failed to write measurements to file")?;
    }

    Ok(())
}

/// Keep stdout available for measurement output while honoring RUST_LOG target filters.
fn init_logging() {
    use tracing_subscriber::{filter::Targets, prelude::*};

    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_owned());
    let targets = filter.parse::<Targets>().unwrap_or_else(|error| {
        eprintln!("Ignoring invalid RUST_LOG filter: {error}");
        Targets::default()
    });
    tracing_subscriber::registry()
        .with(targets)
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .init();
}

fn main() -> Result<()> {
    init_logging();

    let cli = Cli::parse();
    let metadata = fs::read_to_string(&cli.metadata).context("Failed to read image metadata")?;
    let image_config: ImageConfig =
        serde_json::from_str(&metadata).context("Failed to parse image metadata")?;

    let inputs = prepare_measurement_inputs(&cli, &image_config, resolve_qemu_archive_version)?;
    let machine = prepared_machine(&inputs);
    let measurements = machine.measure_selected(inputs.selection)?;

    // Generate transcript (if requested).
    if let Some(transcript_path) = inputs.output.transcript {
        generate_transcript_with_machine(transcript_path, &inputs, &machine)?;
    }

    // Output results
    write_measurements_output(
        &measurements,
        inputs.selection,
        &inputs.output,
        &mut std::io::stdout().lock(),
    )
}

#[cfg(test)]
#[path = "../../tests/support/pe_kernel.rs"]
mod pe_kernel;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirements_report_missing_before_invalid_values() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let mut errors = String::new();
        validate_requirements(
            "RTMR2 in indirect boot",
            &[
                InputRequirement {
                    field: "indirect.qcow2",
                    value: Some(directory),
                    kind: RequirementKind::File,
                },
                InputRequirement {
                    field: "indirect.mok_list",
                    value: None,
                    kind: RequirementKind::File,
                },
                InputRequirement {
                    field: "indirect.cmdline",
                    value: Some(""),
                    kind: RequirementKind::NonEmpty,
                },
            ],
            &mut errors,
        );
        assert_eq!(
            errors,
            format!(
                "Error calculating RTMR2 in indirect boot: provide in metadata.json: indirect.mok_list\n\
                 Error calculating RTMR2 in indirect boot: indirect.cmdline must not be empty\n\
                 Error calculating RTMR2 in indirect boot: indirect.qcow2 must be a regular file, not a directory ({directory})\n"
            )
        );
    }

    #[test]
    fn requirements_accept_valid_values_and_generated_paths() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        let file = file.to_str().unwrap();
        let generated = Path::new(directory).join("src/missing-acpi-for-validation.bin");
        assert!(!generated.exists());
        let mut errors = String::new();
        validate_requirements(
            "RTMR0",
            &[
                InputRequirement {
                    field: "boot_config.bios",
                    value: Some(file),
                    kind: RequirementKind::File,
                },
                InputRequirement {
                    field: "boot_config.path_boot_xxxx",
                    value: Some(directory),
                    kind: RequirementKind::Directory,
                },
                InputRequirement {
                    field: "boot_config.acpi_tables",
                    value: generated.to_str(),
                    kind: RequirementKind::OutputFile,
                },
                InputRequirement {
                    field: "indirect.cmdline",
                    value: Some("console=ttyS0"),
                    kind: RequirementKind::NonEmpty,
                },
            ],
            &mut errors,
        );
        assert_eq!(errors, "");
    }

    #[test]
    fn requirements_distinguish_missing_values_from_empty_paths() {
        let mut errors = String::new();
        validate_requirements(
            "RTMR0",
            &[
                InputRequirement {
                    field: "boot_config.bios",
                    value: Some(""),
                    kind: RequirementKind::File,
                },
                InputRequirement {
                    field: "boot_config.path_boot_xxxx",
                    value: Some(""),
                    kind: RequirementKind::Directory,
                },
                InputRequirement {
                    field: "boot_config.acpi_tables",
                    value: None,
                    kind: RequirementKind::OutputFile,
                },
            ],
            &mut errors,
        );
        assert_eq!(
            errors,
            "Error calculating RTMR0: provide in metadata.json: boot_config.acpi_tables\n\
             Error calculating RTMR0: boot_config.bios must not be empty\n\
             Error calculating RTMR0: boot_config.path_boot_xxxx must not be empty\n"
        );
    }

    #[test]
    fn requirements_distinguish_missing_swapped_and_unreadable_paths() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        let missing_file = Path::new(directory).join("src/missing-file-for-validation.bin");
        let missing_dir = Path::new(directory).join("src/missing-dir-for-validation");
        let invalid_parent = file.join("child");
        assert!(!missing_file.exists());
        assert!(!missing_dir.exists());

        let mut errors = String::new();
        validate_requirements(
            "RTMR0",
            &[
                InputRequirement {
                    field: "boot_config.bios",
                    value: missing_file.to_str(),
                    kind: RequirementKind::File,
                },
                InputRequirement {
                    field: "boot_config.path_boot_xxxx",
                    value: missing_dir.to_str(),
                    kind: RequirementKind::Directory,
                },
                InputRequirement {
                    field: "boot_config.acpi_tables",
                    value: Some(directory),
                    kind: RequirementKind::File,
                },
                InputRequirement {
                    field: "boot_config.boot_order",
                    value: invalid_parent.to_str(),
                    kind: RequirementKind::File,
                },
                InputRequirement {
                    field: "boot_config.path_boot_xxxx",
                    value: file.to_str(),
                    kind: RequirementKind::Directory,
                },
            ],
            &mut errors,
        );

        assert!(errors.contains(&format!(
            "Error calculating RTMR0: file does not exist: boot_config.bios ({})",
            missing_file.display()
        )));
        assert!(errors.contains(&format!(
            "Error calculating RTMR0: directory does not exist: boot_config.path_boot_xxxx ({})",
            missing_dir.display()
        )));
        assert!(errors.contains(&format!(
            "Error calculating RTMR0: boot_config.acpi_tables must be a regular file, not a directory ({directory})"
        )));
        assert!(errors.contains(&format!(
            "Error calculating RTMR0: cannot access boot_config.boot_order ({}):",
            invalid_parent.display()
        )));
        assert!(errors.contains(&format!(
            "Error calculating RTMR0: boot_config.path_boot_xxxx must be a directory, not a file ({})",
            file.display()
        )));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let temp = tempfile::tempdir().unwrap();
            let unreadable_file = temp.path().join("unreadable.bin");
            let unreadable_dir = temp.path().join("unreadable-dir");
            std::fs::write(&unreadable_file, b"data").unwrap();
            std::fs::create_dir(&unreadable_dir).unwrap();
            std::fs::set_permissions(&unreadable_file, std::fs::Permissions::from_mode(0o000))
                .unwrap();
            std::fs::set_permissions(&unreadable_dir, std::fs::Permissions::from_mode(0o000))
                .unwrap();

            // Root bypasses DAC permission bits; only assert when open/read_dir actually fail.
            if std::fs::File::open(&unreadable_file).is_err()
                && std::fs::read_dir(&unreadable_dir).is_err()
            {
                let mut perm_errors = String::new();
                validate_requirements(
                    "RTMR0",
                    &[
                        InputRequirement {
                            field: "boot_config.bios",
                            value: unreadable_file.to_str(),
                            kind: RequirementKind::File,
                        },
                        InputRequirement {
                            field: "boot_config.path_boot_xxxx",
                            value: unreadable_dir.to_str(),
                            kind: RequirementKind::Directory,
                        },
                    ],
                    &mut perm_errors,
                );
                assert!(
                    perm_errors.contains("cannot read file boot_config.bios"),
                    "{perm_errors}"
                );
                assert!(
                    perm_errors.contains("cannot read directory boot_config.path_boot_xxxx"),
                    "{perm_errors}"
                );
            }

            std::fs::set_permissions(&unreadable_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            std::fs::set_permissions(&unreadable_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
    }

    fn parse_cli(flags: &[&str]) -> Cli {
        Cli::parse_from(
            ["tdx-measure", "metadata.json"]
                .into_iter()
                .chain(flags.iter().copied()),
        )
    }

    fn validate_metadata(metadata: serde_json::Value, flags: &[&str]) -> Result<()> {
        validate_metadata_with_tip_resolver(metadata, flags, no_docker)
    }

    fn validate_metadata_with_tip_resolver(
        metadata: serde_json::Value,
        flags: &[&str],
        resolve_tip: impl FnOnce(&QemuPkg) -> Result<String>,
    ) -> Result<()> {
        let config = parse_cli(flags);
        let image_config = serde_json::from_value(metadata).unwrap();
        prepare_measurement_inputs(&config, &image_config, resolve_tip).map(|_| ())
    }

    /// Shorthand for constructing `QemuOverrides` from three plain `Option<&str>` values in tests.
    fn qemu_overrides<'a>(
        version: Option<&'a str>,
        source: Option<&'a str>,
        base_image: Option<&'a str>,
    ) -> QemuOverrides<'a> {
        QemuOverrides {
            version,
            source,
            base_image,
        }
    }

    #[test]
    fn qemu_pkg_for_known_distros_returns_pinned_defaults() {
        let p = qemu_pkg_for("ubuntu:25.04", qemu_overrides(None, None, None)).unwrap();
        assert_eq!(p.source, "ppa:kobuk-team/tdx-release");
        assert_eq!(p.version, "1:9.2.1+ds-1ubuntu4+tdx2.0~ppa2");
        assert!(p.base_image.contains("@sha256:"));

        let p = qemu_pkg_for("ubuntu:26.04", qemu_overrides(None, None, None)).unwrap();
        assert_eq!(p.source, "main");
        assert_eq!(p.version, "1:10.2.1+ds-1ubuntu4");
        assert!(p.base_image.contains("@sha256:"));
    }

    #[test]
    fn qemu_pkg_for_rejects_unknown_distro() {
        assert!(qemu_pkg_for("debian:12", qemu_overrides(None, None, None)).is_err());
    }

    #[test]
    fn qemu_pkg_for_honors_version_override() {
        let p = qemu_pkg_for(
            "ubuntu:26.04",
            qemu_overrides(Some("1:10.3.0-1ubuntu1"), None, None),
        )
        .unwrap();
        assert_eq!(p.source, "main");
        assert_eq!(p.version, "1:10.3.0-1ubuntu1");

        // Even an empty override (caller asked for "latest") wins over the pin.
        let p = qemu_pkg_for("ubuntu:26.04", qemu_overrides(Some(""), None, None)).unwrap();
        assert_eq!(p.version, "");
    }

    #[test]
    fn qemu_pkg_for_honors_source_and_base_image_overrides() {
        let p = qemu_pkg_for(
            "ubuntu:26.04",
            qemu_overrides(
                Some("1:10.3.0-1ubuntu1"),
                Some("ppa:my-team/my-ppa"),
                Some("ubuntu:26.04@sha256:abc123"),
            ),
        )
        .unwrap();
        assert_eq!(p.source, "ppa:my-team/my-ppa");
        assert_eq!(p.version, "1:10.3.0-1ubuntu1");
        assert_eq!(p.base_image, "ubuntu:26.04@sha256:abc123");
    }

    #[test]
    fn qemu_pkg_for_without_distribution_requires_source_and_base_image() {
        // Missing both source and base_image
        assert!(qemu_pkg_for("", qemu_overrides(None, None, None)).is_err());
        // Missing base_image
        assert!(qemu_pkg_for("", qemu_overrides(Some("1.0"), Some("main"), None)).is_err());
        // Missing source
        assert!(qemu_pkg_for(
            "",
            qemu_overrides(Some("1.0"), None, Some("img@sha256:abc"))
        )
        .is_err());
        // All provided - should succeed
        let p = qemu_pkg_for(
            "",
            qemu_overrides(Some("1.0"), Some("main"), Some("ubuntu:26.04@sha256:abc")),
        )
        .unwrap();
        assert_eq!(p.source, "main");
        assert_eq!(p.version, "1.0");
        assert_eq!(p.base_image, "ubuntu:26.04@sha256:abc");
    }

    /// Archive-tip resolver stub for paths that must never run the Docker fetcher.
    fn no_docker(_: &QemuPkg) -> Result<String> {
        unreachable!("must not hit Docker")
    }

    /// A `Cli` with every flag unset, to be customised with struct-update syntax.
    /// Built directly rather than via `Cli::parse_from` so tests can exercise flag combinations that clap would reject.
    fn base_cli() -> Cli {
        Cli {
            metadata: PathBuf::from("metadata.json"),
            boot_mode: None,
            json: false,
            json_file: None,
            measurements: None,
            platform_only: false,
            runtime_only: false,
            transcript: None,
            distribution: None,
            qemu_version: None,
            qemu_source: None,
            qemu_base_image: None,
            ovmf_version: None,
            create_acpi_tables: false,
        }
    }

    #[test]
    fn resolve_qemu_version_requires_distribution_or_version_for_direct_boot() {
        let err = resolve_qemu_version_from_cli(
            &base_cli(),
            MeasurementSelection::ALL,
            BootMode::Direct,
            false,
        )
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("required for direct boot measurement"));
    }

    #[test]
    fn resolve_qemu_version_direct_boot_requirement_bypassed_by_platform_only() {
        // Platform-only leaves RTMR1 unselected, so no error is raised even with no flag or distribution.
        let config = base_cli();
        let version = resolve_qemu_version_from_cli(
            &config,
            MeasurementSelection::PLATFORM,
            BootMode::Direct,
            false,
        )
        .unwrap();
        assert!(matches!(version, QemuVersionSelection::NotNeeded));
    }

    #[test]
    fn resolve_qemu_version_direct_boot_requirement_bypassed_by_indirect_boot() {
        // Indirect boot does not require a QEMU version even with no flag or distribution.
        let config = base_cli();
        let version = resolve_qemu_version_from_cli(
            &config,
            MeasurementSelection::ALL,
            BootMode::Indirect,
            false,
        )
        .unwrap();
        assert!(matches!(version, QemuVersionSelection::NotNeeded));
    }

    #[test]
    fn resolve_qemu_version_explicit_version_always_wins() {
        // Pair an explicit QEMU 10 version with ubuntu:25.04 (pinned to QEMU 9) so both `version` and `release` prove the override won.
        let config = Cli {
            qemu_version: Some("1:10.3.0-1ubuntu1".into()),
            distribution: Some("ubuntu:25.04".into()),
            ..base_cli()
        };
        let version = resolve_qemu_version_from_cli(
            &config,
            MeasurementSelection::ALL,
            BootMode::Direct,
            false,
        )
        .unwrap();
        assert!(matches!(
            version,
            QemuVersionSelection::Known {
                version: "1:10.3.0-1ubuntu1",
                release: (10, 3),
            }
        ));

        // Still wins even without a distribution or direct boot.
        let config = Cli {
            qemu_version: Some("1.2.3".into()),
            ..base_cli()
        };
        let version = resolve_qemu_version_from_cli(
            &config,
            MeasurementSelection::ALL,
            BootMode::Indirect,
            false,
        )
        .unwrap();
        assert!(matches!(
            version,
            QemuVersionSelection::Known {
                version: "1.2.3",
                release: (1, 2),
            }
        ));
    }

    #[test]
    fn resolve_qemu_version_falls_back_to_distribution_default() {
        let expected = SUPPORTED_DISTRIBUTIONS
            .find("ubuntu:26.04")
            .unwrap()
            .qemu_default_version;
        let expected_release = parse_qemu_version(expected).unwrap();
        let config = Cli {
            distribution: Some("ubuntu:26.04".into()),
            ..base_cli()
        };
        let version = resolve_qemu_version_from_cli(
            &config,
            MeasurementSelection::ALL,
            BootMode::Indirect,
            false,
        )
        .unwrap();
        assert!(matches!(
            version,
            QemuVersionSelection::Known { version, release } if version == expected && release == expected_release
        ));
    }

    #[test]
    fn resolve_qemu_version_falls_back_to_none_for_unknown_distribution() {
        let config = Cli {
            distribution: Some("debian:12".into()),
            ..base_cli()
        };
        let version = resolve_qemu_version_from_cli(
            &config,
            MeasurementSelection::ALL,
            BootMode::Indirect,
            false,
        )
        .unwrap();
        assert!(matches!(version, QemuVersionSelection::NotNeeded));
    }

    #[test]
    fn resolve_qemu_version_empty_flag_skipped_outside_direct_boot_measurement() {
        let config = Cli {
            qemu_version: Some(String::new()),
            ..base_cli()
        };
        let version = resolve_qemu_version_from_cli(
            &config,
            MeasurementSelection::PLATFORM,
            BootMode::Direct,
            false,
        )
        .unwrap();
        assert!(matches!(version, QemuVersionSelection::NotNeeded));

        let version = resolve_qemu_version_from_cli(
            &config,
            MeasurementSelection::ALL,
            BootMode::Indirect,
            false,
        )
        .unwrap();
        assert!(matches!(version, QemuVersionSelection::NotNeeded));
    }

    #[test]
    fn resolve_qemu_version_acpi_requires_archive_tip_configuration() {
        // Call the resolver directly to check that ACPI-only QEMU use still validates an archive-tip request even though CLI validation would reject the missing package configuration first.
        let config = Cli {
            qemu_version: Some(String::new()),
            ..base_cli()
        };
        let selection = MeasurementSelection {
            rtmr0: true,
            ..MeasurementSelection::default()
        };
        let error =
            resolve_qemu_version_from_cli(&config, selection, BootMode::Direct, true).unwrap_err();
        assert!(error
            .to_string()
            .contains("--qemu-source and --qemu-base-image"));
    }

    #[test]
    fn resolve_qemu_version_empty_flag_requires_distribution_without_acpi_generation() {
        let config = Cli {
            qemu_version: Some(String::new()),
            ..base_cli()
        };
        let err = resolve_qemu_version_from_cli(
            &config,
            MeasurementSelection::ALL,
            BootMode::Direct,
            false,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("--distribution is required when --qemu-version is empty"),
            "{err}"
        );
    }

    #[test]
    fn resolve_qemu_version_empty_flag_without_distribution_requires_both_source_and_base_image() {
        let config = Cli {
            qemu_version: Some(String::new()),
            qemu_base_image: Some("ubuntu:26.04@sha256:abc".into()),
            ..base_cli()
        };
        let err = resolve_qemu_version_from_cli(
            &config,
            MeasurementSelection::ALL,
            BootMode::Direct,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--qemu-source"));

        let config = Cli {
            qemu_version: Some(String::new()),
            qemu_source: Some("main".into()),
            ..base_cli()
        };
        let err = resolve_qemu_version_from_cli(
            &config,
            MeasurementSelection::ALL,
            BootMode::Direct,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--qemu-base-image"));
    }

    #[test]
    fn known_qemu_version_reaches_prepared_inputs_without_archive_lookup() {
        const VERSION: &str = "1:9.2.1+ds-1ubuntu4";
        let config = parse_cli(&[
            "--create-acpi-tables",
            "--distribution",
            "ubuntu:26.04",
            "--qemu-version",
            VERSION,
        ]);
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        let image_config = serde_json::from_value(serde_json::json!({
            "boot_config": {"bios": file, "memory": "2G", "cpus": 1, "acpi_tables": file},
            "direct": {"kernel": file, "initrd": file}
        }))
        .unwrap();

        let prepared = prepare_measurement_inputs(&config, &image_config, no_docker).unwrap();

        assert_eq!(prepared.qemu_release, Some((9, 2)));
        let pkg = prepared.qemu_pkg.expect("expected resolved ACPI QEMU pkg");
        assert_eq!(pkg.version, VERSION);
    }

    #[test]
    fn platform_only_acpi_build_receives_resolved_archive_tip() {
        // The stubbed archive tip differs from the distribution pin so the test can detect an unintended fallback.
        const STUB_TIP: &str = "1:99.0.0+ds-0ubuntu1";
        let pinned = SUPPORTED_DISTRIBUTIONS
            .find("ubuntu:26.04")
            .unwrap()
            .qemu_default_version;
        assert_ne!(STUB_TIP, pinned);

        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        let image_config: ImageConfig = serde_json::from_value(serde_json::json!({
            "boot_config": {"bios": file, "memory": "2G", "cpus": 1, "acpi_tables": file},
            "direct": {}
        }))
        .unwrap();

        for selector in [&["--platform-only"][..], &["--measurements", "rtmr0"][..]] {
            let mut flags: Vec<_> = selector
                .iter()
                .copied()
                .chain(["--create-acpi-tables", "--distribution", "ubuntu:26.04"])
                .collect();
            let pinned_config = parse_cli(&flags);
            let pinned_prepared =
                prepare_measurement_inputs(&pinned_config, &image_config, no_docker).unwrap();
            assert_eq!(pinned_prepared.qemu_pkg.unwrap().version, pinned);

            flags.extend(["--qemu-version", ""]);
            let tip_config = parse_cli(&flags);
            let mut resolver_calls = 0;
            let prepared = prepare_measurement_inputs(&tip_config, &image_config, |pkg| {
                resolver_calls += 1;
                assert_eq!(pkg.version, "", "tip resolution must not be pinned");
                Ok(STUB_TIP.to_string())
            })
            .unwrap();
            assert_eq!(resolver_calls, 1);
            assert_eq!(prepared.qemu_release, Some((99, 0)));

            let pkg = prepared
                .qemu_pkg
                .expect("ACPI build package missing for --create-acpi-tables");
            assert_eq!(pkg.version, STUB_TIP);
        }
    }

    #[test]
    fn platform_missing_and_invalid_inputs_are_reported_separately() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        let error = validate_metadata(
            serde_json::json!({
                "boot_config": {
                    "acpi_tables": directory,
                    "boot_order": directory,
                    "path_boot_xxxx": file
                },
                "indirect": {}
            }),
            &["--platform-only", "--ovmf-version", "edk2-stable202411"],
        )
        .err()
        .unwrap()
        .to_string();

        assert!(
            error.contains("Error calculating MRTD: provide in metadata.json: boot_config.bios")
        );
        assert!(error.contains(
            "Error calculating RTMR0: provide in metadata.json: boot_config.bios, boot_config.memory"
        ));
        assert!(error.contains(&format!(
            "Error calculating RTMR0: boot_config.acpi_tables must be a regular file, not a directory ({directory})"
        )));
        assert!(error.contains(&format!(
            "Error calculating RTMR0: boot_config.boot_order must be a regular file, not a directory ({directory})"
        )));
        assert!(error.contains(&format!(
            "Error calculating RTMR0: boot_config.path_boot_xxxx must be a directory, not a file ({})",
            file.display()
        )));
    }

    #[test]
    fn platform_invalid_firmware_is_checked_for_both_measurements() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        let error = validate_metadata(
            serde_json::json!({
                "boot_config": {"bios": directory, "memory": "2G", "acpi_tables": file},
                "direct": {}
            }),
            &["--platform-only", "--ovmf-version", "edk2-stable202502"],
        )
        .err()
        .unwrap()
        .to_string();

        assert_eq!(
            error,
            format!(
                "Error calculating MRTD: boot_config.bios must be a regular file, not a directory ({directory})\n\
                 Error calculating RTMR0: boot_config.bios must be a regular file, not a directory ({directory})"
            )
        );
    }

    #[test]
    fn runtime_only_ignores_unused_invalid_memory_while_platform_collects_it() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");

        // Direct-boot `--runtime-only` with QEMU >= 10.2 does not use `boot_config.memory` and should not fail on it.
        assert!(validate_metadata(
            serde_json::json!({
                "boot_config": {"memory": "not-a-memory-size"},
                "direct": {"kernel": file, "initrd": file}
            }),
            &[
                "--runtime-only",
                "--qemu-version",
                "1:10.2.1+ds-1ubuntu4",
                "--ovmf-version",
                "edk2-stable202505",
            ],
        )
        .is_ok());

        // Platform measurement collects an invalid `boot_config.memory` alongside other missing inputs.
        let error = validate_metadata(
            serde_json::json!({
                "boot_config": {"memory": "not-a-memory-size", "acpi_tables": file},
                "direct": {}
            }),
            &["--platform-only", "--ovmf-version", "edk2-stable202502"],
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("Error calculating MRTD: provide in metadata.json: boot_config.bios")
        );
        assert!(error.contains(
            "Error calculating RTMR0: boot_config.memory (not-a-memory-size) is invalid: Unknown memory size suffix"
        ));
    }

    #[test]
    fn missing_cpus_mentions_acpi_generation() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        let error = validate_metadata(
            serde_json::json!({
                "boot_config": {"bios": file, "memory": "2G", "acpi_tables": file},
                "direct": {}
            }),
            &[
                "--platform-only",
                "--create-acpi-tables",
                "--distribution",
                "ubuntu:26.04",
            ],
        )
        .err()
        .unwrap()
        .to_string();

        assert_eq!(
            error,
            "Error calculating RTMR0: provide in metadata.json: boot_config.cpus (when using --create-acpi-tables)"
        );
    }

    #[test]
    fn direct_boot_missing_acpi_file_suggests_generation_or_existing_path() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        let acpi_file = Path::new(directory).join("src/missing-acpi-for-validation.bin");
        assert!(!acpi_file.exists());
        let error = validate_metadata(
            serde_json::json!({
                "boot_config": {"bios": file, "memory": "2G", "acpi_tables": acpi_file},
                "direct": {}
            }),
            &["--platform-only", "--ovmf-version", "edk2-stable202502"],
        )
        .err()
        .unwrap()
        .to_string();

        assert_eq!(
            error,
            format!(
                "Error calculating RTMR0: file does not exist: boot_config.acpi_tables ({})\n\
                 Hint: use --create-acpi-tables to generate boot_config.acpi_tables",
                acpi_file.display()
            )
        );
    }

    #[test]
    fn direct_runtime_missing_and_invalid_files_are_reported_separately() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let error = validate_metadata(
            serde_json::json!({"direct": {"initrd": directory}}),
            &["--runtime-only", "--distribution", "ubuntu:26.04"],
        )
        .err()
        .unwrap()
        .to_string();

        assert_eq!(
            error,
            format!(
                "Error calculating RTMR1 in direct boot: provide in metadata.json: direct.kernel\n\
                 Error calculating RTMR1 in direct boot: direct.initrd must be a regular file, not a directory ({directory})\n\
                 Error calculating RTMR2 in direct boot: direct.initrd must be a regular file, not a directory ({directory})"
            )
        );

        let error = validate_metadata(
            serde_json::json!({"direct": {"kernel": directory}}),
            &["--runtime-only", "--distribution", "ubuntu:26.04"],
        )
        .err()
        .unwrap()
        .to_string();
        assert_eq!(
            error,
            format!(
                "Error calculating RTMR1 in direct boot: direct.kernel must be a regular file, not a directory ({directory})"
            )
        );
    }

    #[test]
    fn direct_runtime_reports_version_requirements_before_missing_inputs() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        for metadata in [
            serde_json::json!({"direct": {}}),
            serde_json::json!({"direct": {"kernel": file, "initrd": file}}),
        ] {
            for selector in [
                vec![],
                vec!["--runtime-only"],
                vec!["--measurements", "rtmr1,rtmr2"],
            ] {
                let error = validate_metadata(metadata.clone(), &selector)
                    .err()
                    .unwrap()
                    .to_string();
                assert!(
                    error.starts_with("--distribution or --qemu-version is required"),
                    "{selector:?}: {error}"
                );

                let mut flags = selector;
                flags.extend(["--qemu-version", "1:10.2.1+ds-1ubuntu4"]);
                let error = validate_metadata(metadata.clone(), &flags)
                    .err()
                    .unwrap()
                    .to_string();
                assert!(
                    error.contains("--distribution or --ovmf-version is required"),
                    "{flags:?}: {error}"
                );
            }
        }
    }

    #[test]
    fn qemu_version_errors_are_reported_before_missing_files() {
        let missing =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("src/missing-validation-input.bin");
        assert!(!missing.exists());
        for (version, expected) in [
            (
                "",
                "--distribution is required when --qemu-version is empty",
            ),
            ("invalid", "QEMU version 'invalid' is invalid"),
        ] {
            for selector in [
                vec!["--ovmf-version", "edk2-stable202505"],
                vec!["--measurements", "rtmr1"],
            ] {
                let mut flags = selector;
                flags.extend(["--qemu-version", version]);
                let error = validate_metadata(
                    serde_json::json!({
                        "boot_config": {"bios": missing},
                        "direct": {"kernel": missing, "initrd": missing}
                    }),
                    &flags,
                )
                .err()
                .unwrap()
                .to_string();
                assert!(error.starts_with(expected), "{error}");
                assert!(!error.contains("does not exist"), "{error}");
            }
        }
    }

    #[test]
    fn direct_platform_only_requires_ovmf_version() {
        let error = validate_metadata(serde_json::json!({}), &["--platform-only"])
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("--distribution or --ovmf-version is required"));
    }

    #[test]
    fn direct_rtmr1_only_uses_ovmf_to_choose_the_measured_kernel() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        let metadata = serde_json::json!({"direct": {"kernel": file, "initrd": file}});
        let flags = ["--measurements", "rtmr1", "--qemu-version", "10.1"];
        let error = validate_metadata(metadata.clone(), &flags).unwrap_err();
        assert!(error
            .to_string()
            .contains("boot-services separator placement"));

        let no_initrd = serde_json::json!({"direct": {"kernel": file}});
        let error = validate_metadata(no_initrd, &flags).unwrap_err();
        assert!(error
            .to_string()
            .contains("boot-services separator placement"));

        let mut flags = flags.to_vec();
        flags.extend(["--ovmf-version", "edk2-stable202411"]);
        let error = validate_metadata(metadata.clone(), &flags).unwrap_err();
        assert!(error.to_string().contains("boot_config.memory is required"));
        flags[5] = "edk2-stable202502";
        validate_metadata(metadata.clone(), &flags).unwrap();
        validate_metadata(
            metadata,
            &[
                "--measurements",
                "rtmr1",
                "--qemu-version",
                "10.2",
                "--ovmf-version",
                "edk2-stable202411",
            ],
        )
        .unwrap();
    }

    #[test]
    fn direct_rtmr1_archive_tip_checks_the_resolved_minor_version() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        let metadata = serde_json::json!({"direct": {"kernel": file, "initrd": file}});
        let flags = [
            "--measurements",
            "rtmr1",
            "--distribution",
            "ubuntu:26.04",
            "--qemu-version",
            "",
            "--ovmf-version",
            "edk2-stable202411",
        ];
        let error =
            validate_metadata_with_tip_resolver(metadata.clone(), &flags, |_| Ok("10.1".into()))
                .unwrap_err();
        assert!(error.to_string().contains("boot_config.memory is required"));
        validate_metadata_with_tip_resolver(metadata, &flags, |_| Ok("10.2".into())).unwrap();
    }

    #[test]
    fn direct_rtmr0_requires_ovmf_version() {
        let error = validate_metadata(serde_json::json!({}), &["--measurements", "rtmr0"])
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("--distribution or --ovmf-version is required"));
    }

    #[test]
    fn indirect_runtime_missing_empty_and_invalid_inputs_are_distinct() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let mut metadata = serde_json::json!({
            "indirect": {"mok_list": directory}
        });
        let flags = ["--runtime-only", "--ovmf-version", "edk2-stable202411"];
        let error = validate_metadata(metadata.clone(), &flags)
            .err()
            .unwrap()
            .to_string();

        assert!(error.contains(
            "Error calculating RTMR1 in indirect boot: provide in metadata.json: indirect.qcow2"
        ));
        assert!(error.contains(
            "Error calculating RTMR2 in indirect boot: provide in metadata.json: indirect.cmdline, indirect.qcow2, indirect.mok_list_trusted, indirect.mok_list_x"
        ));
        assert!(error.contains(&format!(
            "Error calculating RTMR2 in indirect boot: indirect.mok_list must be a regular file, not a directory ({directory})"
        )));
        assert!(!error.contains("indirect.cmdline must not be empty"));

        metadata["indirect"]["cmdline"] = serde_json::json!("");
        metadata["indirect"]["qcow2"] = serde_json::json!(directory);
        let error = validate_metadata(metadata, &flags)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(
            "Error calculating RTMR2 in indirect boot: indirect.cmdline must not be empty"
        ));
        assert!(!error.contains("provide in metadata.json: indirect.cmdline"));
        assert!(error.contains(&format!(
            "Error calculating RTMR1 in indirect boot: indirect.qcow2 must be a regular file, not a directory ({directory})"
        )));
        assert!(error.contains(&format!(
            "Error calculating RTMR2 in indirect boot: indirect.qcow2 must be a regular file, not a directory ({directory})"
        )));
        assert!(error.contains(&format!(
            "Error calculating RTMR2 in indirect boot: indirect.mok_list must be a regular file, not a directory ({directory})"
        )));
    }

    #[test]
    fn generated_acpi_tables_require_a_valid_output_path() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        let acpi_file = Path::new(directory).join("src/missing-acpi-for-validation.bin");
        assert!(!acpi_file.exists());
        let mut metadata = serde_json::json!({
            "boot_config": {
                "bios": file,
                "memory": "2G",
                "cpus": 1,
                "acpi_tables": acpi_file
            },
            "direct": {}
        });

        assert!(validate_metadata(
            metadata.clone(),
            &[
                "--platform-only",
                "--create-acpi-tables",
                "--distribution",
                "ubuntu:26.04"
            ]
        )
        .is_ok());

        let archive_tip_flags = [
            "--platform-only",
            "--create-acpi-tables",
            "--distribution",
            "ubuntu:26.04",
            "--qemu-version",
            "",
        ];
        let trailing_slash = Path::new(directory).join("src/missing-acpi-output-dir/");
        assert!(!trailing_slash.exists());
        let trailing_slash = trailing_slash.to_str().unwrap();
        for (path, expected) in [
            (
                "",
                "Error calculating RTMR0: boot_config.acpi_tables must not be empty".to_owned(),
            ),
            (
                directory,
                format!(
                    "Error calculating RTMR0: boot_config.acpi_tables must name an output file, not a directory ({directory})"
                ),
            ),
            (
                trailing_slash,
                format!(
                    "Error calculating RTMR0: boot_config.acpi_tables must name an output file, not a directory ({trailing_slash})"
                ),
            ),
        ] {
            metadata["boot_config"]["acpi_tables"] = serde_json::json!(path);
            assert_eq!(
                validate_metadata(metadata.clone(), &archive_tip_flags)
                    .unwrap_err()
                    .to_string(),
                expected
            );
        }

        metadata["boot_config"]
            .as_object_mut()
            .unwrap()
            .remove("acpi_tables");
        let error = validate_metadata(
            metadata,
            &[
                "--platform-only",
                "--create-acpi-tables",
                "--distribution",
                "ubuntu:26.04",
            ],
        )
        .err()
        .unwrap()
        .to_string();
        assert_eq!(
            error,
            "Error calculating RTMR0: provide in metadata.json: boot_config.acpi_tables"
        );
    }

    #[test]
    fn archive_tip_is_not_fetched_when_ovmf_version_is_missing() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        let base_image =
            "ubuntu:26.04@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let error = validate_metadata_with_tip_resolver(
            serde_json::json!({
                "boot_config": {"bios": file, "memory": "2G", "cpus": 1, "acpi_tables": file},
                "direct": {"kernel": file, "initrd": file}
            }),
            &[
                "--create-acpi-tables",
                "--qemu-source",
                "main",
                "--qemu-base-image",
                base_image,
                "--qemu-version",
                "",
            ],
            no_docker,
        )
        .err()
        .unwrap()
        .to_string();

        assert!(
            error.contains("--distribution or --ovmf-version is required"),
            "{error}"
        );
    }

    #[test]
    fn archive_tip_is_not_fetched_when_metadata_inputs_are_missing() {
        let missing =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("src/missing-validation-input.bin");
        assert!(!missing.exists());

        let error = validate_metadata_with_tip_resolver(
            serde_json::json!({
                "boot_config": {"bios": missing, "memory": "2G", "acpi_tables": missing},
                "direct": {"kernel": missing, "initrd": missing}
            }),
            &["--distribution", "ubuntu:26.04", "--qemu-version", ""],
            no_docker,
        )
        .err()
        .unwrap()
        .to_string();

        assert!(
            error.contains("Error calculating MRTD: file does not exist"),
            "{error}"
        );
        assert!(
            error.contains("Error calculating RTMR1 in direct boot: files do not exist"),
            "{error}"
        );

        let error = validate_metadata_with_tip_resolver(
            serde_json::json!({
                "boot_config": {"bios": missing, "memory": "2G", "acpi_tables": missing},
                "direct": {}
            }),
            &[
                "--platform-only",
                "--create-acpi-tables",
                "--distribution",
                "ubuntu:26.04",
                "--qemu-version",
                "",
            ],
            no_docker,
        )
        .err()
        .unwrap()
        .to_string();

        assert!(
            error.contains("boot_config.cpus (when using --create-acpi-tables)"),
            "{error}"
        );
        assert!(
            error.contains("Error calculating MRTD: file does not exist"),
            "{error}"
        );
    }

    #[test]
    fn archive_tip_is_fetched_after_cli_and_metadata_checks_pass() {
        const STUB_TIP: &str = "1:99.0.0+ds-0ubuntu1";
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        let acpi_file = Path::new(directory).join("src/missing-acpi-for-validation.bin");
        assert!(!acpi_file.exists());

        let config = parse_cli(&[
            "--create-acpi-tables",
            "--distribution",
            "ubuntu:26.04",
            "--qemu-version",
            "",
        ]);
        let image_config = serde_json::from_value(serde_json::json!({
            "boot_config": {
                "bios": file,
                "memory": "2G",
                "cpus": 1,
                "acpi_tables": acpi_file
            },
            "direct": {"kernel": file, "initrd": file}
        }))
        .unwrap();

        let mut resolver_calls = 0;
        let prepared = prepare_measurement_inputs(&config, &image_config, |pkg| {
            resolver_calls += 1;
            assert_eq!(pkg.version, "");
            Ok(STUB_TIP.to_string())
        })
        .unwrap();

        assert_eq!(resolver_calls, 1);
        assert_eq!(prepared.qemu_release, Some((99, 0)));
        let pkg = prepared.qemu_pkg.expect("expected resolved ACPI QEMU pkg");
        assert_eq!(pkg.version, STUB_TIP);
    }

    #[test]
    fn create_acpi_tables_with_indirect_boot_fails_fast_before_metadata_checks() {
        for flags in [
            &["--create-acpi-tables"][..],
            &["--create-acpi-tables", "--distribution", "ubuntu:26.04"][..],
        ] {
            let error = validate_metadata(serde_json::json!({"indirect": {}}), flags)
                .err()
                .unwrap()
                .to_string();

            assert_eq!(
                error,
                "--create-acpi-tables is not valid with indirect boot"
            );
        }
    }

    #[test]
    fn rtmr0_and_rtmr1_report_memory_errors_independently() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        let metadata = serde_json::json!({
            "boot_config": {"bios": file, "memory": "invalid", "acpi_tables": file},
            "direct": {"kernel": file, "initrd": file}
        });
        let rtmr0_error =
            "Error calculating RTMR0: boot_config.memory (invalid) is invalid: Unknown memory size suffix";
        let rtmr1_error =
            "Error calculating RTMR1 in direct boot: boot_config.memory (invalid) is invalid: Unknown memory size suffix";
        for (version, expected) in [
            (
                "1:9.2.1+ds-1ubuntu4",
                format!("{rtmr0_error}\n{rtmr1_error}"),
            ),
            ("", rtmr0_error.to_owned()),
        ] {
            let flags = [
                "--measurements",
                "rtmr0,rtmr1",
                "--distribution",
                "ubuntu:26.04",
                "--qemu-version",
                version,
            ];
            let error = validate_metadata(metadata.clone(), &flags).unwrap_err();
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn runtime_only_direct_boot_qemu_under_10_validates_and_parses_memory() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        let qemu9_flags = [
            "--runtime-only",
            "--qemu-version",
            "1:9.2.1+ds-1ubuntu4",
            "--ovmf-version",
            "edk2-stable202505",
        ];

        // Valid configured memory is parsed for QEMU < 10.
        let config = parse_cli(&qemu9_flags);
        let valid_metadata: ImageConfig = serde_json::from_value(serde_json::json!({
            "boot_config": {"memory": "2G"},
            "direct": {"kernel": file, "initrd": file}
        }))
        .unwrap();
        let prepared = prepare_measurement_inputs(&config, &valid_metadata, no_docker).unwrap();
        assert_eq!(prepared.memory_size, Some(2 << 30));

        // Omitted memory is rejected for QEMU < 10.
        let error = validate_metadata(
            serde_json::json!({
                "direct": {"kernel": file, "initrd": file}
            }),
            &qemu9_flags,
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            error,
            "Error calculating RTMR1 in direct boot: boot_config.memory is required to patch the kernel header"
        );

        // Explicit empty memory is rejected with an empty-value diagnostic.
        let error = validate_metadata(
            serde_json::json!({
                "boot_config": {"memory": ""},
                "direct": {"kernel": file, "initrd": file}
            }),
            &qemu9_flags,
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            error,
            "Error calculating RTMR1 in direct boot: boot_config.memory must not be empty"
        );

        // Invalid memory is collected alongside other missing direct-boot RTMR1 inputs.
        let error = validate_metadata(
            serde_json::json!({
                "boot_config": {"memory": "not-a-memory-size"},
                "direct": {"initrd": file}
            }),
            &qemu9_flags,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains(
            "Error calculating RTMR1 in direct boot: provide in metadata.json: direct.kernel"
        ));
        assert!(error.contains(
            "Error calculating RTMR1 in direct boot: boot_config.memory (not-a-memory-size) is invalid: Unknown memory size suffix"
        ));
    }

    #[test]
    fn runtime_only_ignores_memory_for_qemu_10_2_and_indirect_boot() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        let qemu10_config = parse_cli(&[
            "--runtime-only",
            "--qemu-version",
            "1:10.2.1+ds-1ubuntu4",
            "--ovmf-version",
            "edk2-stable202505",
        ]);

        // Direct-boot --runtime-only with QEMU >= 10.2 ignores omitted and invalid memory.
        for metadata in [
            serde_json::json!({
                "direct": {"kernel": file, "initrd": file}
            }),
            serde_json::json!({
                "boot_config": {"memory": "not-a-memory-size"},
                "direct": {"kernel": file, "initrd": file}
            }),
        ] {
            let image_config: ImageConfig = serde_json::from_value(metadata).unwrap();
            let prepared =
                prepare_measurement_inputs(&qemu10_config, &image_config, no_docker).unwrap();
            assert_eq!(prepared.memory_size, None);
        }

        // Indirect-boot --runtime-only ignores omitted and invalid boot_config.memory.
        let indirect_config = parse_cli(&["--runtime-only", "--ovmf-version", "edk2-stable202411"]);
        for metadata in [
            serde_json::json!({
                "indirect": {
                    "cmdline": "BOOT_IMAGE=/vmlinuz-test",
                    "qcow2": file,
                    "mok_list": file,
                    "mok_list_trusted": file,
                    "mok_list_x": file,
                    "shim_fallback": false
                }
            }),
            serde_json::json!({
                "boot_config": {"memory": "not-a-memory-size"},
                "indirect": {
                    "cmdline": "BOOT_IMAGE=/vmlinuz-test",
                    "qcow2": file,
                    "mok_list": file,
                    "mok_list_trusted": file,
                    "mok_list_x": file,
                    "shim_fallback": false
                }
            }),
        ] {
            let image_config: ImageConfig = serde_json::from_value(metadata).unwrap();
            let prepared =
                prepare_measurement_inputs(&indirect_config, &image_config, no_docker).unwrap();
            assert_eq!(prepared.memory_size, None);
        }
    }

    #[test]
    fn runtime_only_archive_tip_validates_memory_when_the_kernel_is_patched() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        let missing_metadata: ImageConfig = serde_json::from_value(serde_json::json!({
            "direct": {"kernel": file, "initrd": file}
        }))
        .unwrap();
        let valid_metadata: ImageConfig = serde_json::from_value(serde_json::json!({
            "boot_config": {"memory": "2G"},
            "direct": {"kernel": file, "initrd": file}
        }))
        .unwrap();
        let invalid_metadata: ImageConfig = serde_json::from_value(serde_json::json!({
            "boot_config": {"memory": "not-a-memory-size"},
            "direct": {"kernel": file, "initrd": file}
        }))
        .unwrap();

        for selector in [&["--runtime-only"][..], &["--measurements", "rtmr1"][..]] {
            let tip_flags: Vec<_> = selector
                .iter()
                .copied()
                .chain(["--distribution", "ubuntu:26.04", "--qemu-version", ""])
                .collect();
            let tip_config = parse_cli(&tip_flags);

            // When the archive tip resolves to QEMU < 10, memory is required and validated.
            let error = prepare_measurement_inputs(&tip_config, &missing_metadata, |_| {
                Ok("1:9.2.1+ds-1ubuntu4".to_string())
            })
            .err()
            .unwrap()
            .to_string();
            assert_eq!(
                error,
                "Error calculating RTMR1 in direct boot: boot_config.memory is required to patch the kernel header"
            );

            let prepared = prepare_measurement_inputs(&tip_config, &valid_metadata, |_| {
                Ok("1:9.2.1+ds-1ubuntu4".to_string())
            })
            .unwrap();
            assert_eq!(prepared.memory_size, Some(2 << 30));

            let error = prepare_measurement_inputs(&tip_config, &invalid_metadata, |_| {
                Ok("1:9.2.1+ds-1ubuntu4".to_string())
            })
            .err()
            .unwrap()
            .to_string();
            assert_eq!(
                error,
                "Error calculating RTMR1 in direct boot: boot_config.memory (not-a-memory-size) is invalid: Unknown memory size suffix"
            );

            // When the archive tip resolves to QEMU >= 10.2, omitted and invalid memory are ignored.
            for metadata in [&missing_metadata, &invalid_metadata] {
                let prepared = prepare_measurement_inputs(&tip_config, metadata, |_| {
                    Ok("1:10.2.1+ds-1ubuntu4".to_string())
                })
                .unwrap();
                assert_eq!(prepared.memory_size, None);
            }
        }
    }

    #[test]
    fn measurements_selectors_are_mutually_exclusive() {
        for flags in [
            vec!["--measurements", "mrtd", "--platform-only"],
            vec!["--measurements", "rtmr2", "--runtime-only"],
            vec!["--platform-only", "--runtime-only"],
        ] {
            let error =
                Cli::try_parse_from(["tdx-measure", "metadata.json"].into_iter().chain(flags))
                    .err()
                    .expect("conflicting selectors must be rejected");
            assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn measurements_reject_invalid_and_empty_values() {
        for value in ["foo", "mrtd,foo", "", "mrtd,", ",rtmr0", "MRTD"] {
            let error =
                Cli::try_parse_from(["tdx-measure", "metadata.json", "--measurements", value])
                    .err()
                    .expect("invalid measurement must be rejected");
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::InvalidValue,
                "{value:?}"
            );
        }
        assert!(Cli::try_parse_from(["tdx-measure", "metadata.json", "--measurements"]).is_err());
    }

    #[test]
    fn measurements_defaults_aliases_and_explicit_selections() {
        for (flags, expected) in [
            (
                vec![],
                MeasurementSelection {
                    mrtd: true,
                    rtmr0: true,
                    rtmr1: true,
                    rtmr2: true,
                },
            ),
            (
                vec!["--platform-only"],
                MeasurementSelection {
                    mrtd: true,
                    rtmr0: true,
                    rtmr1: false,
                    rtmr2: false,
                },
            ),
            (
                vec!["--runtime-only"],
                MeasurementSelection {
                    mrtd: false,
                    rtmr0: false,
                    rtmr1: true,
                    rtmr2: true,
                },
            ),
            (
                vec!["--measurements", "mrtd"],
                MeasurementSelection {
                    mrtd: true,
                    rtmr0: false,
                    rtmr1: false,
                    rtmr2: false,
                },
            ),
            (
                vec!["--measurements", "rtmr0"],
                MeasurementSelection {
                    mrtd: false,
                    rtmr0: true,
                    rtmr1: false,
                    rtmr2: false,
                },
            ),
            (
                vec!["--measurements", "rtmr1"],
                MeasurementSelection {
                    mrtd: false,
                    rtmr0: false,
                    rtmr1: true,
                    rtmr2: false,
                },
            ),
            (
                vec!["--measurements", "rtmr2"],
                MeasurementSelection {
                    mrtd: false,
                    rtmr0: false,
                    rtmr1: false,
                    rtmr2: true,
                },
            ),
            (
                vec!["--measurements", "rtmr2,mrtd,rtmr2"],
                MeasurementSelection {
                    mrtd: true,
                    rtmr0: false,
                    rtmr1: false,
                    rtmr2: true,
                },
            ),
            (
                vec!["--measurements", "rtmr2,rtmr1,rtmr0,mrtd"],
                MeasurementSelection {
                    mrtd: true,
                    rtmr0: true,
                    rtmr1: true,
                    rtmr2: true,
                },
            ),
        ] {
            let cli = Cli::try_parse_from(
                ["tdx-measure", "metadata.json"]
                    .into_iter()
                    .chain(flags.iter().copied()),
            )
            .unwrap();
            let selection = MeasurementSelection::from(&cli);
            assert_eq!(selection, expected, "{flags:?}");
        }
    }

    fn with_prepared_inputs<R>(
        metadata: serde_json::Value,
        flags: &[&str],
        inspect: impl FnOnce(PreparedInputs<'_>) -> R,
    ) -> Result<R> {
        let config = parse_cli(flags);
        let image_config = serde_json::from_value(metadata).unwrap();
        let inputs = prepare_measurement_inputs(&config, &image_config, no_docker)?;
        Ok(inspect(inputs))
    }

    #[test]
    fn measurements_report_only_selected_missing_inputs() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        for (measurement, metadata, expected) in [
            (
                "mrtd",
                serde_json::json!({}),
                "Error calculating MRTD: provide in metadata.json: boot_config.bios",
            ),
            (
                "rtmr0",
                serde_json::json!({"boot_config": {"bios": file}}),
                "Error calculating RTMR0: provide in metadata.json: boot_config.memory, boot_config.acpi_tables",
            ),
            (
                "rtmr1",
                serde_json::json!({"direct": {}}),
                "Error calculating RTMR1 in direct boot: provide in metadata.json: direct.kernel",
            ),
            (
                "rtmr0",
                serde_json::json!({
                    "boot_config": {"bios": file, "memory": "2G", "acpi_tables": file},
                    "indirect": {}
                }),
                "Error calculating RTMR0: provide in metadata.json: boot_config.boot_order, boot_config.path_boot_xxxx",
            ),
            (
                "rtmr1",
                serde_json::json!({"indirect": {}}),
                "Error calculating RTMR1 in indirect boot: provide in metadata.json: indirect.qcow2, boot_config.bios (or set indirect.boot_current or indirect.shim_fallback)",
            ),
            (
                "rtmr2",
                serde_json::json!({"indirect": {
                    "qcow2": file, "mok_list": file, "mok_list_trusted": file, "mok_list_x": file,
                    "shim_fallback": false
                }}),
                "Error calculating RTMR2 in indirect boot: provide in metadata.json: indirect.cmdline",
            ),
        ] {
            let error = validate_metadata(
                metadata,
                &[
                    "--measurements",
                    measurement,
                    "--ovmf-version",
                    "edk2-stable202502",
                    "--qemu-version",
                    "10.2.1",
                ],
            )
            .err()
            .unwrap()
            .to_string();
            assert_eq!(error, expected, "{measurement}");
        }
    }

    #[test]
    fn measurements_indirect_runtime_errors_match_inferred_and_explicit_boot_mode() {
        for mut flags in [
            vec!["--runtime-only"],
            vec!["--runtime-only", "--boot-mode", "indirect"],
            vec!["--measurements", "rtmr1,rtmr2"],
        ] {
            flags.extend(["--ovmf-version", "edk2-stable202411"]);
            let error = validate_metadata(serde_json::json!({"indirect": {}}), &flags)
                .err()
                .unwrap()
                .to_string();
            assert_eq!(
                error,
                "Error calculating RTMR1 in indirect boot: provide in metadata.json: indirect.qcow2, boot_config.bios (or set indirect.boot_current or indirect.shim_fallback)\n\
                 Error calculating RTMR2 in indirect boot: provide in metadata.json: indirect.cmdline, indirect.qcow2, indirect.mok_list, indirect.mok_list_trusted, indirect.mok_list_x, boot_config.bios (or set indirect.boot_current or indirect.shim_fallback)"
            );
        }
    }

    #[test]
    fn measurements_accept_minimal_inputs_for_each_register() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        for (metadata, flags, boot_mode) in [
            (
                serde_json::json!({"boot_config": {"bios": file}}),
                vec![
                    "--measurements",
                    "mrtd",
                    "--ovmf-version",
                    "edk2-stable202411",
                ],
                BootMode::Direct,
            ),
            (
                serde_json::json!({"boot_config": {"bios": file, "memory": "2G", "acpi_tables": file}}),
                vec![
                    "--measurements",
                    "rtmr0",
                    "--ovmf-version",
                    "edk2-stable202502",
                ],
                BootMode::Direct,
            ),
            (
                serde_json::json!({"direct": {"kernel": file}}),
                vec!["--measurements", "rtmr1", "--distribution", "ubuntu:26.04"],
                BootMode::Direct,
            ),
            (
                serde_json::json!({"direct": {}}),
                vec![
                    "--measurements",
                    "rtmr2",
                    "--ovmf-version",
                    "edk2-stable202502",
                ],
                BootMode::Direct,
            ),
            (
                serde_json::json!({"boot_config": {
                "bios": file, "memory": "2G", "acpi_tables": file,
                "boot_order": file, "path_boot_xxxx": directory
            }, "indirect": {}}),
                vec![
                    "--measurements",
                    "rtmr0",
                    "--ovmf-version",
                    "edk2-stable202411",
                ],
                BootMode::Indirect,
            ),
            (
                serde_json::json!({"indirect": {"qcow2": file, "shim_fallback": false}}),
                vec![
                    "--measurements",
                    "rtmr1",
                    "--ovmf-version",
                    "edk2-stable202411",
                ],
                BootMode::Indirect,
            ),
            (
                serde_json::json!({"indirect": {
                    "qcow2": file, "cmdline": "console=ttyS0",
                    "mok_list": file, "mok_list_trusted": file, "mok_list_x": file,
                    "shim_fallback": false
                }}),
                vec!["--measurements", "rtmr2"],
                BootMode::Indirect,
            ),
        ] {
            with_prepared_inputs(metadata, &flags, |inputs| {
                assert_eq!(inputs.boot_mode, boot_mode);
                assert!(inputs.qemu_pkg.is_none());
                if !inputs.selection.rtmr0 {
                    assert!(inputs.memory_size.is_none());
                    assert!(inputs.boot_inputs.acpi_tables.is_none());
                }
            })
            .unwrap_or_else(|error| panic!("{flags:?}: {error:#}"));
        }
    }

    #[test]
    fn measurements_accept_omitted_or_null_direct_initrd() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        for direct in [
            serde_json::json!({"kernel": file}),
            serde_json::json!({"kernel": file, "initrd": null}),
        ] {
            for selector in [
                vec!["--measurements", "rtmr1"],
                vec!["--measurements", "rtmr2"],
                vec!["--measurements", "rtmr1,rtmr2"],
                vec!["--runtime-only"],
            ] {
                for qemu_version in ["9.2.4", "10.2.1"] {
                    let flags: Vec<_> = selector
                        .iter()
                        .copied()
                        .chain([
                            "--qemu-version",
                            qemu_version,
                            "--ovmf-version",
                            "edk2-stable202505",
                        ])
                        .collect();
                    // Omitted or null initrd does not require boot_config.memory even on QEMU < 10.
                    for metadata in [
                        serde_json::json!({"direct": direct}),
                        serde_json::json!({
                            "boot_config": {"memory": "not-a-memory-size"},
                            "direct": direct
                        }),
                    ] {
                        with_prepared_inputs(metadata, &flags, |inputs| {
                            assert!(inputs.boot_inputs.initrd.is_none());
                            assert_eq!(inputs.memory_size, None);
                        })
                        .unwrap_or_else(|error| panic!("{flags:?}: {error:#}"));
                    }
                }
            }

            // An archive tip resolving to QEMU < 10 also skips boot_config.memory when initrd is omitted.
            let tip_config = parse_cli(&[
                "--runtime-only",
                "--distribution",
                "ubuntu:26.04",
                "--qemu-version",
                "",
            ]);
            let image_config: ImageConfig =
                serde_json::from_value(serde_json::json!({"direct": direct})).unwrap();
            let prepared = prepare_measurement_inputs(&tip_config, &image_config, |_| {
                Ok("1:9.2.1+ds-1ubuntu4".to_string())
            })
            .unwrap();
            assert!(prepared.boot_inputs.initrd.is_none());
            assert_eq!(prepared.memory_size, None);
        }
    }

    #[test]
    fn rtmr0_and_rtmr1_require_ovmf_version_in_both_boot_modes() {
        for metadata in [
            serde_json::json!({"direct": {}}),
            serde_json::json!({"indirect": {}}),
        ] {
            for measurement in ["rtmr0", "rtmr1"] {
                let error = validate_metadata(
                    metadata.clone(),
                    &["--measurements", measurement, "--qemu-version", "10.2.1"],
                )
                .unwrap_err();
                assert!(error
                    .to_string()
                    .contains("boot-services separator placement"));
            }
        }
    }

    #[test]
    fn measurements_runtime_versions_are_required_only_when_consumed() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        for (measurement, metadata, required_flag) in [
            (
                "rtmr1",
                serde_json::json!({"direct": {"kernel": file, "initrd": file}}),
                "--qemu-version",
            ),
            (
                "rtmr1",
                serde_json::json!({"direct": {"kernel": file}}),
                "--qemu-version",
            ),
            (
                "rtmr2",
                serde_json::json!({"direct": {"initrd": file}}),
                "--ovmf-version",
            ),
            ("rtmr2", serde_json::json!({"direct": {}}), "--ovmf-version"),
        ] {
            let error = validate_metadata(metadata, &["--measurements", measurement])
                .err()
                .unwrap()
                .to_string();
            assert!(
                error.contains(&format!("--distribution or {required_flag} is required")),
                "{error}"
            );
        }

        with_prepared_inputs(
            serde_json::json!({"direct": {"initrd": file}}),
            &[
                "--measurements",
                "rtmr2",
                "--qemu-version",
                "",
                "--ovmf-version",
                "edk2-stable202502",
            ],
            |inputs| {
                assert_eq!(inputs.qemu_release, None);
                assert!(inputs.qemu_pkg.is_none());
            },
        )
        .unwrap();
    }

    #[test]
    fn boot_mode_rejects_invalid_values_and_removed_flag() {
        for (flags, expected) in [
            (
                &["--boot-mode", "true"][..],
                clap::error::ErrorKind::InvalidValue,
            ),
            (
                &["--direct-boot", "true"][..],
                clap::error::ErrorKind::UnknownArgument,
            ),
        ] {
            let error = Cli::try_parse_from(
                ["tdx-measure", "metadata.json"]
                    .into_iter()
                    .chain(flags.iter().copied()),
            )
            .err()
            .expect("invalid boot mode options must be rejected");
            assert_eq!(error.kind(), expected);
        }
    }

    #[test]
    fn measurements_validate_boot_mode_and_cli_overrides() {
        for (metadata, flags, message) in [
            (
                serde_json::json!({"direct": {}, "indirect": {}}),
                vec!["--measurements", "mrtd"],
                "Specify only one of direct, indirect and uki boot",
            ),
            (
                serde_json::json!({}),
                vec!["--measurements", "rtmr2"],
                "Direct boot mode specified but no direct boot configuration found",
            ),
            (
                serde_json::json!({"indirect": {}}),
                vec!["--measurements", "rtmr1", "--boot-mode", "direct"],
                "Direct boot mode specified but no direct boot configuration found",
            ),
            (
                serde_json::json!({"direct": {}}),
                vec!["--measurements", "rtmr2", "--boot-mode", "indirect"],
                "Indirect boot mode specified but no indirect boot configuration found",
            ),
            (
                serde_json::json!({"direct": {}}),
                vec!["--measurements", "rtmr2", "--boot-mode", "uki"],
                "UKI boot mode specified but no uki boot configuration found",
            ),
        ] {
            let error = validate_metadata(metadata, &flags)
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains(message), "{error}");
        }
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        for (metadata, value, expected) in [
            ("indirect", "direct", BootMode::Direct),
            ("direct", "indirect", BootMode::Indirect),
            ("direct", "uki", BootMode::Uki),
        ] {
            with_prepared_inputs(
                serde_json::json!({"boot_config": {"bios": file}, (metadata): {}}),
                &[
                    "--measurements",
                    "mrtd",
                    "--boot-mode",
                    value,
                    "--ovmf-version",
                    "edk2-stable202411",
                ],
                |inputs| assert_eq!(inputs.boot_mode, expected),
            )
            .unwrap();
        }
    }

    #[test]
    fn measurements_acpi_generation_requires_direct_boot_and_rtmr0() {
        let error = validate_metadata(
            serde_json::json!({"indirect": {}}),
            &[
                "--measurements",
                "rtmr0",
                "--create-acpi-tables",
                "--distribution",
                "ubuntu:26.04",
            ],
        )
        .err()
        .unwrap()
        .to_string();
        assert_eq!(
            error,
            "--create-acpi-tables is not valid with indirect boot"
        );

        for selector in [
            vec!["--measurements", "mrtd"],
            vec!["--measurements", "rtmr1"],
            vec!["--measurements", "rtmr2"],
            vec!["--runtime-only"],
        ] {
            let flags: Vec<_> = selector
                .into_iter()
                .chain(["--create-acpi-tables", "--distribution", "ubuntu:26.04"])
                .collect();
            for metadata in [
                serde_json::json!({"direct": {}}),
                serde_json::json!({"indirect": {}}),
            ] {
                let error = validate_metadata(metadata, &flags)
                    .err()
                    .unwrap()
                    .to_string();
                assert_eq!(
                    error,
                    "--create-acpi-tables has no effect unless RTMR0 is computed"
                );
            }
        }
    }

    #[test]
    fn measurements_acpi_generation_reports_all_missing_platform_fields() {
        let error = validate_metadata(
            serde_json::json!({}),
            &[
                "--measurements",
                "rtmr0",
                "--create-acpi-tables",
                "--distribution",
                "ubuntu:26.04",
            ],
        )
        .err()
        .unwrap()
        .to_string();
        assert_eq!(
            error,
            "Error calculating RTMR0: provide in metadata.json: boot_config.bios, boot_config.memory, boot_config.acpi_tables, boot_config.cpus (when using --create-acpi-tables)"
        );
    }

    #[test]
    fn measurements_reject_missing_acpi_file_for_either_boot_mode() {
        let directory = env!("CARGO_MANIFEST_DIR");
        let file = Path::new(directory).join("src/main.rs");
        let missing = Path::new(directory).join("src/missing-acpi-for-validation.bin");
        assert!(!missing.exists());
        let metadata = serde_json::json!({"boot_config": {
            "bios": file, "memory": "2G", "acpi_tables": missing,
            "boot_order": file, "path_boot_xxxx": directory
        }});
        for (boot_mode, expected) in [
            (
                "direct",
                format!(
                    "Error calculating RTMR0: file does not exist: boot_config.acpi_tables ({})\n\
                     Hint: use --create-acpi-tables to generate boot_config.acpi_tables",
                    missing.display()
                ),
            ),
            (
                "indirect",
                format!(
                    "Error calculating RTMR0: file does not exist: boot_config.acpi_tables ({})",
                    missing.display()
                ),
            ),
        ] {
            let error = validate_metadata(
                metadata.clone(),
                &[
                    "--measurements",
                    "rtmr0",
                    "--boot-mode",
                    boot_mode,
                    "--ovmf-version",
                    "edk2-stable202502",
                ],
            )
            .err()
            .unwrap()
            .to_string();
            assert_eq!(error, expected);
        }
    }

    #[test]
    fn measurements_reject_empty_missing_and_directory_file_paths() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing.bin");
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        for (boot_mode, measurement, section, field) in [
            (BootMode::Direct, "mrtd", "boot_config", "bios"),
            (BootMode::Direct, "rtmr0", "boot_config", "bios"),
            (BootMode::Direct, "rtmr0", "boot_config", "acpi_tables"),
            (BootMode::Indirect, "rtmr0", "boot_config", "acpi_tables"),
            (BootMode::Indirect, "rtmr0", "boot_config", "boot_order"),
            (BootMode::Direct, "rtmr1", "direct", "kernel"),
            (BootMode::Direct, "rtmr1", "direct", "initrd"),
            (BootMode::Direct, "rtmr2", "direct", "initrd"),
            (BootMode::Indirect, "rtmr1", "indirect", "qcow2"),
            (BootMode::Indirect, "rtmr2", "indirect", "qcow2"),
            (BootMode::Indirect, "rtmr2", "indirect", "mok_list"),
            (BootMode::Indirect, "rtmr2", "indirect", "mok_list_trusted"),
            (BootMode::Indirect, "rtmr2", "indirect", "mok_list_x"),
            (BootMode::Uki, "rtmr0", "boot_config", "boot_order"),
            (BootMode::Uki, "rtmr1", "uki", "qcow2"),
            (BootMode::Uki, "rtmr2", "uki", "qcow2"),
        ] {
            for (invalid, expected_reason) in [
                (serde_json::json!(""), "must not be empty"),
                (serde_json::json!(missing), "file does not exist"),
                (
                    serde_json::json!(directory.path()),
                    "must be a regular file, not a directory",
                ),
            ] {
                let mut metadata = serde_json::json!({"boot_config": {
                    "bios": file, "memory": "2G", "acpi_tables": file,
                    "boot_order": file, "path_boot_xxxx": directory.path()
                }});
                match boot_mode {
                    BootMode::Direct => {
                        metadata["direct"] = serde_json::json!({"kernel": file, "initrd": file});
                    }
                    BootMode::Indirect => {
                        metadata["indirect"] = serde_json::json!({
                            "qcow2": file, "cmdline": "console=ttyS0",
                            "mok_list": file, "mok_list_trusted": file, "mok_list_x": file
                        });
                    }
                    BootMode::Uki => {
                        metadata["uki"] = serde_json::json!({"qcow2": file});
                    }
                }
                metadata[section][field] = invalid.clone();
                let error = validate_metadata(
                    metadata,
                    &[
                        "--measurements",
                        measurement,
                        "--ovmf-version",
                        "edk2-stable202502",
                        "--qemu-version",
                        "10.2.1",
                    ],
                )
                .err()
                .unwrap()
                .to_string();
                assert!(
                    error.contains(&format!("{section}.{field}")),
                    "{measurement}, {invalid}: {error}"
                );
                assert!(error.contains(expected_reason), "{error}");
                assert!(!error.contains("provide in metadata.json"), "{error}");
            }
        }
    }

    #[test]
    fn indirect_rtmr1_and_rtmr2_need_the_firmware_boot_current_or_shim_fallback() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/missing.fd");
        let metadata = |boot_config: serde_json::Value, shim_fallback: Option<bool>| {
            let mut metadata = serde_json::json!({
                "boot_config": boot_config,
                "indirect": {
                    "qcow2": file, "cmdline": "console=ttyS0",
                    "mok_list": file, "mok_list_trusted": file, "mok_list_x": file
                }
            });
            if let Some(shim_fallback) = shim_fallback {
                metadata["indirect"]["shim_fallback"] = serde_json::json!(shim_fallback);
            }
            metadata
        };
        for measurement in ["rtmr1", "rtmr2"] {
            let flags = [
                "--measurements",
                measurement,
                "--ovmf-version",
                "edk2-stable202411",
            ];
            let context = format!(
                "Error calculating {} in indirect boot",
                measurement.to_uppercase()
            );

            // Detecting the shim fallback reads the firmware, unless shim_fallback chooses the boot.
            let error = validate_metadata(metadata(serde_json::json!({}), None), &flags)
                .unwrap_err()
                .to_string();
            assert_eq!(
                error,
                format!("{context}: provide in metadata.json: boot_config.bios (or set indirect.boot_current or indirect.shim_fallback)")
            );
            let error =
                validate_metadata(metadata(serde_json::json!({"bios": missing}), None), &flags)
                    .unwrap_err()
                    .to_string();
            assert_eq!(
                error,
                format!(
                    "{context}: file does not exist: boot_config.bios (or set indirect.boot_current or indirect.shim_fallback) ({})",
                    missing.display()
                )
            );

            validate_metadata(metadata(serde_json::json!({"bios": file}), None), &flags).unwrap();
            validate_metadata(metadata(serde_json::json!({}), Some(true)), &flags).unwrap();

            // A captured BootCurrent tells the shim fallback from the Boot#### capture that it names instead of the firmware.
            let mut with_boot_current = metadata(serde_json::json!({}), None);
            with_boot_current["indirect"]["boot_current"] = serde_json::json!(file);
            let error = validate_metadata(with_boot_current.clone(), &flags)
                .unwrap_err()
                .to_string();
            assert_eq!(
                error,
                format!("{context}: provide in metadata.json: boot_config.path_boot_xxxx (with indirect.boot_current)")
            );
            with_boot_current["boot_config"]["path_boot_xxxx"] =
                serde_json::json!(Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
            validate_metadata(with_boot_current, &flags).unwrap();
        }
    }

    #[test]
    fn indirect_rtmr0_checks_a_given_disk_image() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let missing = directory.join("missing.qcow2");
        let flags = [
            "--measurements",
            "rtmr0",
            "--ovmf-version",
            "edk2-stable202411",
        ];
        let metadata = |qcow2: Option<&Path>| {
            let mut metadata = serde_json::json!({
                "boot_config": {"bios": file, "memory": "2G", "acpi_tables": file,
                    "boot_order": file, "path_boot_xxxx": directory},
                "indirect": {}
            });
            if let Some(qcow2) = qcow2 {
                metadata["indirect"]["qcow2"] = serde_json::json!(qcow2);
            }
            metadata
        };

        // RTMR0 reads the guest OS from a given disk image, so a missing one is reported upfront.
        let error = validate_metadata(metadata(Some(&missing)), &flags)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            format!(
                "Error calculating RTMR0: file does not exist: indirect.qcow2 ({})",
                missing.display()
            )
        );

        // Without a disk image, there is no guest OS to check.
        validate_metadata(metadata(None), &flags).unwrap();
        validate_metadata(metadata(Some(Path::new(""))), &flags).unwrap();

        // The disk of the running TD is checked the same way.
        let mut with_disk = metadata(None);
        with_disk["indirect"]["disk"] = serde_json::json!(missing);
        let error = validate_metadata(with_disk, &flags)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            format!(
                "Error calculating RTMR0: file does not exist: indirect.disk ({})",
                missing.display()
            )
        );
    }

    #[test]
    fn measurements_reject_empty_boot_variable_directory() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        let error = validate_metadata(
            serde_json::json!({
                "boot_config": {"bios": file, "memory": "2G", "acpi_tables": file,
                    "boot_order": file, "path_boot_xxxx": ""},
                "indirect": {}
            }),
            &[
                "--measurements",
                "rtmr0",
                "--ovmf-version",
                "edk2-stable202411",
            ],
        )
        .err()
        .unwrap()
        .to_string();
        assert_eq!(
            error,
            "Error calculating RTMR0: boot_config.path_boot_xxxx must not be empty"
        );
    }

    #[test]
    fn measurements_preserve_explicit_memory_and_empty_direct_cmdline() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
        for (memory, expected) in [("0B", 0), ("2G", 0x80000000), ("0xb0000000", 0xb0000000)] {
            with_prepared_inputs(
                serde_json::json!({
                    "boot_config": {"cpus": 0, "memory": memory},
                    "direct": {"kernel": file, "initrd": file, "cmdline": ""}
                }),
                &[
                    "--measurements",
                    "rtmr1,rtmr2",
                    "--distribution",
                    "ubuntu:25.04",
                ],
                |inputs| {
                    let machine = inputs.boot_inputs.build_machine(
                        inputs.memory_size,
                        BootMode::Direct,
                        Path::new("metadata.json"),
                        false,
                        inputs.qemu_release,
                        None,
                        inputs.ovmf_version,
                    );
                    assert_eq!(machine.cpu_count, Some(0));
                    assert_eq!(machine.memory_size, Some(expected));
                    assert_eq!(machine.kernel_cmdline, Some(""));
                },
            )
            .unwrap();
        }
        // RTMR2 alone does not consume boot_config.memory, so invalid memory values are ignored.
        for memory in ["", "0", "invalid"] {
            assert!(validate_metadata(
                serde_json::json!({
                    "boot_config": {"memory": memory},
                    "direct": {"initrd": file}
                }),
                &[
                    "--measurements",
                    "rtmr2",
                    "--ovmf-version",
                    "edk2-stable202502"
                ]
            )
            .is_ok());
            // Direct-boot RTMR1 with QEMU < 10 rejects explicit empty or invalid boot_config.memory.
            assert!(validate_metadata(
                serde_json::json!({
                    "boot_config": {"memory": memory},
                    "direct": {"kernel": file, "initrd": file}
                }),
                &["--measurements", "rtmr1", "--distribution", "ubuntu:25.04"]
            )
            .is_err());
        }
    }

    #[test]
    fn measurements_run_selected_registers_and_filter_json_and_transcripts() {
        let directory = tempfile::tempdir().unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures");
        let firmware = fixtures.join("OVMF.fd");
        let expected_platform: serde_json::Value = serde_json::from_slice(
            &fs::read(fixtures.join("canonical-defaults/expected.json")).unwrap(),
        )
        .unwrap();
        let initrd = directory.path().join("initrd.bin");
        fs::write(&initrd, b"inline test initrd").unwrap();
        let mut standalone_rtmr2 = Vec::new();

        for (selector, expect_mrtd, expect_rtmr2) in [
            ("mrtd", true, false),
            ("rtmr2", false, true),
            ("rtmr2,mrtd,rtmr2", true, true),
        ] {
            let mut config =
                Cli::parse_from(["tdx-measure", "metadata.json", "--measurements", selector]);
            let mut metadata = serde_json::json!({});
            if expect_mrtd {
                metadata["boot_config"] = serde_json::json!({"bios": firmware});
                config.ovmf_version = Some("edk2-stable202502".to_string());
            }
            if expect_rtmr2 {
                metadata["direct"] = serde_json::json!({"initrd": initrd});
                config.ovmf_version = Some("edk2-stable202502".to_string());
                config.qemu_version = Some(String::new());
            }
            config.json_file = Some(directory.path().join("measurements.json"));
            config.transcript = Some(directory.path().join("transcript.txt"));
            let image_config = serde_json::from_value(metadata).unwrap();
            let inputs = prepare_measurement_inputs(&config, &image_config, no_docker).unwrap();
            assert_eq!(
                inputs.selection,
                MeasurementSelection {
                    mrtd: expect_mrtd,
                    rtmr0: false,
                    rtmr1: false,
                    rtmr2: expect_rtmr2,
                }
            );
            let measurements = compute_measurements(&inputs).unwrap();
            assert!(measurements.rtmr0.is_empty());
            assert!(measurements.rtmr1.is_empty());
            let mut expected = serde_json::Map::new();
            if expect_mrtd {
                assert_eq!(
                    hex::encode(&measurements.mrtd),
                    expected_platform["mrtd"].as_str().unwrap()
                );
                expected.insert(
                    "mrtd".to_string(),
                    serde_json::json!(hex::encode(&measurements.mrtd)),
                );
            } else {
                assert!(measurements.mrtd.is_empty());
            }
            if expect_rtmr2 {
                assert_eq!(measurements.rtmr2.len(), 48);
                if standalone_rtmr2.is_empty() {
                    standalone_rtmr2 = measurements.rtmr2.clone();
                } else {
                    assert_eq!(measurements.rtmr2, standalone_rtmr2);
                }
                expected.insert(
                    "rtmr2".to_string(),
                    serde_json::json!(hex::encode(&measurements.rtmr2)),
                );
            } else {
                assert!(measurements.rtmr2.is_empty());
            }
            let transcript_path = inputs.output.transcript.unwrap();
            generate_transcript(transcript_path, &inputs).unwrap();
            let transcript = fs::read_to_string(transcript_path).unwrap();
            assert!(!transcript.contains("=== ACPI Tables ==="));
            assert!(!transcript.contains("=== Boot Variables ==="));
            assert_eq!(
                transcript.contains("=== Kernel Command Line ==="),
                expect_rtmr2
            );
            for json in [false, true] {
                let output = OutputOptions {
                    transcript: inputs.output.transcript,
                    json,
                    json_file: inputs.output.json_file,
                };
                let mut stdout = Vec::new();
                write_measurements_output(&measurements, inputs.selection, &output, &mut stdout)
                    .unwrap();
                if json {
                    let stdout_json: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
                    assert_eq!(stdout_json, serde_json::Value::Object(expected.clone()));
                } else {
                    let stdout_text = String::from_utf8(stdout).unwrap();
                    assert!(stdout_text.starts_with("Machine measurements:"));
                    assert_eq!(stdout_text.contains("\nMRTD: "), expect_mrtd);
                    assert!(!stdout_text.contains("\nRTMR0: "));
                    assert!(!stdout_text.contains("\nRTMR1: "));
                    assert_eq!(stdout_text.contains("\nRTMR2: "), expect_rtmr2);
                }
                let file_json: serde_json::Value =
                    serde_json::from_slice(&fs::read(output.json_file.unwrap()).unwrap()).unwrap();
                assert_eq!(file_json, serde_json::Value::Object(expected.clone()));
            }
        }
    }

    #[test]
    fn measurements_run_direct_runtime_with_absent_or_empty_initrd() {
        let directory = tempfile::tempdir().unwrap();
        let metadata_path = directory.path().join("metadata.json");
        fs::write(
            directory.path().join("kernel.bin"),
            pe_kernel::synthetic_pe_kernel(),
        )
        .unwrap();
        fs::write(directory.path().join("empty-initrd.bin"), b"").unwrap();
        let absent_initrd: ImageConfig = serde_json::from_value(serde_json::json!({
            "direct": {"kernel": "kernel.bin"}
        }))
        .unwrap();
        let empty_initrd_no_memory: ImageConfig = serde_json::from_value(serde_json::json!({
            "direct": {"kernel": "kernel.bin", "initrd": "empty-initrd.bin"}
        }))
        .unwrap();
        let empty_initrd_with_memory: ImageConfig = serde_json::from_value(serde_json::json!({
            "boot_config": {"memory": "2G"},
            "direct": {"kernel": "kernel.bin", "initrd": "empty-initrd.bin"}
        }))
        .unwrap();
        let mut results = Vec::new();

        for (qemu_version, ovmf_version, patched) in [
            ("9.2.4", "edk2-stable202505", true),
            ("10.1", "edk2-stable202411", true),
            ("10.1", "edk2-stable202502", false),
            ("10.2.1", "edk2-stable202411", false),
        ] {
            let config = Cli::parse_from([
                "tdx-measure",
                metadata_path.to_str().unwrap(),
                "--runtime-only",
                "--qemu-version",
                qemu_version,
                "--ovmf-version",
                ovmf_version,
            ]);
            let inputs = prepare_measurement_inputs(&config, &absent_initrd, no_docker).unwrap();
            let measurements = compute_measurements(&inputs).unwrap();
            assert!(measurements.mrtd.is_empty());
            assert!(measurements.rtmr0.is_empty());
            assert_eq!(measurements.rtmr1.len(), 48);
            assert_eq!(measurements.rtmr2, vec![0u8; 48]);

            if patched {
                // Even a zero-byte initrd patches ramdisk_image and requires boot_config.memory.
                let error = prepare_measurement_inputs(&config, &empty_initrd_no_memory, no_docker)
                    .err()
                    .unwrap()
                    .to_string();
                assert_eq!(
                    error,
                    "Error calculating RTMR1 in direct boot: boot_config.memory is required to patch the kernel header"
                );
                let empty_initrd_inputs =
                    prepare_measurement_inputs(&config, &empty_initrd_with_memory, no_docker)
                        .unwrap();
                let empty_initrd_measurements = compute_measurements(&empty_initrd_inputs).unwrap();
                assert_eq!(empty_initrd_measurements.rtmr2, measurements.rtmr2);
                assert_ne!(empty_initrd_measurements.rtmr1, measurements.rtmr1);
            } else {
                // An unpatched kernel needs no memory with either initrd input.
                let empty_initrd_inputs =
                    prepare_measurement_inputs(&config, &empty_initrd_no_memory, no_docker)
                        .unwrap();
                let empty_initrd_measurements = compute_measurements(&empty_initrd_inputs).unwrap();
                assert_eq!(empty_initrd_measurements.rtmr2, measurements.rtmr2);
                assert_eq!(empty_initrd_measurements.rtmr1, measurements.rtmr1);
            }
            results.push(measurements);
        }

        assert_eq!(results[0].rtmr1, results[1].rtmr1);
        assert_ne!(results[1].rtmr1, results[2].rtmr1);
        assert_eq!(results[2].rtmr1, results[3].rtmr1);
    }

    #[test]
    fn platform_selection_measures_both_registers() {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures/canonical-defaults");
        let metadata_path = fixture.join("metadata.json");
        let config = Cli::parse_from([
            "tdx-measure",
            metadata_path.to_str().unwrap(),
            "--platform-only",
            "--ovmf-version",
            "2025.02-3ubuntu2.2",
        ]);
        let metadata = serde_json::from_slice(&fs::read(&metadata_path).unwrap()).unwrap();
        let inputs = prepare_measurement_inputs(&config, &metadata, no_docker).unwrap();
        let expected: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.join("expected.json")).unwrap()).unwrap();

        let measurements = compute_measurements(&inputs).unwrap();
        assert_eq!(
            hex::encode(&measurements.mrtd),
            expected["mrtd"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(&measurements.rtmr0),
            expected["rtmr0"].as_str().unwrap()
        );
        assert!(measurements.rtmr1.is_empty());
        assert!(measurements.rtmr2.is_empty());
    }

    #[test]
    fn measurements_dispatch_errors_identify_the_selected_register() {
        for (selector, expected) in [
            ("mrtd", "MRTD"),
            ("rtmr0", "RTMR0"),
            ("rtmr1", "RTMR1"),
            ("rtmr2", "RTMR2"),
        ] {
            let config =
                Cli::parse_from(["tdx-measure", "metadata.json", "--measurements", selector]);
            let image_config = serde_json::from_value(serde_json::json!({})).unwrap();
            let inputs = PreparedInputs {
                metadata_path: &config.metadata,
                selection: MeasurementSelection::from(&config),
                boot_inputs: ResolvedBootInputs::new(&config.metadata, &image_config).unwrap(),
                memory_size: None,
                boot_mode: BootMode::Direct,
                create_acpi_table: false,
                qemu_release: None,
                qemu_pkg: None,
                ovmf_version: None,
                output: OutputOptions {
                    transcript: None,
                    json: false,
                    json_file: None,
                },
            };
            assert_eq!(
                compute_measurements(&inputs).unwrap_err().to_string(),
                format!("Failed to measure {expected}")
            );
        }
    }

    #[test]
    fn measurements_transcript_requires_only_selected_metadata() {
        let directory = tempfile::tempdir().unwrap();
        for (selector, boot_mode, expected_error) in [
            ("mrtd", BootMode::Direct, None),
            ("rtmr1", BootMode::Direct, None),
            ("rtmr2", BootMode::Direct, None),
            (
                "rtmr0",
                BootMode::Direct,
                Some("boot_config.acpi_tables is required"),
            ),
            (
                "rtmr2",
                BootMode::Indirect,
                Some("indirect.cmdline is required"),
            ),
        ] {
            let config =
                Cli::parse_from(["tdx-measure", "metadata.json", "--measurements", selector]);
            let image_config = serde_json::from_value(serde_json::json!({})).unwrap();
            let inputs = PreparedInputs {
                metadata_path: &config.metadata,
                selection: MeasurementSelection::from(&config),
                boot_inputs: ResolvedBootInputs::new(&config.metadata, &image_config).unwrap(),
                memory_size: None,
                boot_mode,
                create_acpi_table: false,
                qemu_release: None,
                qemu_pkg: None,
                ovmf_version: None,
                output: OutputOptions {
                    transcript: None,
                    json: false,
                    json_file: None,
                },
            };
            let transcript = directory
                .path()
                .join(format!("{selector}-{boot_mode:?}.txt"));
            let result = generate_transcript(&transcript, &inputs);
            if let Some(message) = expected_error {
                assert!(result.unwrap_err().to_string().contains(message));
                assert!(!transcript.exists());
            } else {
                result.unwrap();
                let text = fs::read_to_string(transcript).unwrap();
                assert!(text.contains("=== TDX Metadata Transcript ==="));
                assert!(!text.contains("=== ACPI Tables ==="));
                assert_eq!(
                    text.contains("=== Kernel Command Line ==="),
                    selector == "rtmr2"
                );
            }
        }
    }

    #[test]
    fn indirect_boot_inputs_accept_the_disk_of_the_running_td() {
        let directory = tempfile::tempdir().unwrap();
        let disk = directory.path().join("disk.img");
        std::fs::write(&disk, []).unwrap();
        let inputs = |disk: &Path, rootfs: &Path| {
            let image_config: ImageConfig = serde_json::from_value(serde_json::json!({
                "indirect": { "disk": disk, "rootfs": rootfs, "shim_fallback": false }
            }))
            .unwrap();
            ResolvedBootInputs::new(Path::new("metadata.json"), &image_config).unwrap()
        };

        // A readable disk and a rootfs directory replace indirect.qcow2.
        let mut errors = String::new();
        validate_rtmr1_inputs(
            &inputs(&disk, directory.path()),
            BootMode::Indirect,
            &mut errors,
        );
        assert!(errors.is_empty(), "{errors}");

        // A missing disk and a rootfs that is not a directory are reported.
        let mut errors = String::new();
        validate_rtmr1_inputs(
            &inputs(&directory.path().join("missing.img"), &disk),
            BootMode::Indirect,
            &mut errors,
        );
        assert!(
            errors.contains("file does not exist: indirect.disk"),
            "{errors}"
        );
        assert!(
            errors.contains("indirect.rootfs must be a directory, not a file"),
            "{errors}"
        );
    }
}
