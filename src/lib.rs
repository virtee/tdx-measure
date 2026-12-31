/*
 * Copyright (c) 2025 Phala Network
 * Copyright (c) 2025 Tinfoil Inc
 * Copyright (c) 2025 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_human_bytes as hex_bytes;

pub use docker::{resolve_qemu_archive_version, QemuPkg};
pub use kernel::measured_kernel_is_patched;
pub use machine::{BootMode, Machine, MeasurementSelection};
pub use tdvf::{
    direct_boot_boot_order_bytes, direct_boot_boot_variable_payloads, load_option_starts_fallback,
    ovmf_exposes_smbios_measurement,
};
pub use uki::UkiInfo;

use util::{measure_log, measure_sha384};

mod acpi;
mod docker;
mod ffs;
mod image;
mod kernel;
mod machine;
mod num;
mod qemu_sanitize;
mod secure_boot;
mod smbios;
mod tdvf;
mod uki;
mod util;
mod varstore;

#[cfg(test)]
#[path = "../tests/support/pe_kernel.rs"]
mod pe_kernel;

/// The upstream release that moved the boot-services separator from RTMR0 to RTMR1.
pub const OVMF_BOOT_SERVICES_SEPARATOR_RTMR1_VERSION: (u16, u8) = (2024, 11);

/// The first upstream release whose MRTD tdx-measure computes with the page order of upstream KVM, which extends each TDVF page into MRTD right after adding it.
/// Earlier TDVF booted only on the TDX 1.0 host stack in our tests, and its KVM adds all pages of a TDVF section before extending them.
pub const OVMF_SINGLE_PASS_PAGE_ADD_VERSION: (u16, u8) = (2024, 11);

/// The upstream release that introduced the second direct-boot Boot#### event.
pub const OVMF_BOOT_EVENTS_VERSION: (u16, u8) = (2025, 5);

/// The upstream release that introduced fw_cfg (BootMenu + bootorder) measurement into RTMR0.
pub const OVMF_FW_CFG_VERSION: (u16, u8) = (2025, 5);

/// The upstream release that introduced SMBIOS table measurement into RTMR0.
pub const OVMF_SMBIOS_VERSION: (u16, u8) = (2025, 5);

/// The upstream release that changed initrd command-line ordering.
pub const OVMF_INITRD_PREFIX_VERSION: (u16, u8) = (2025, 8);

/// QEMU's low-memory split threshold (2.75 GiB) used when patching the kernel header for RTMR1.
pub(crate) const QEMU_LOWMEM_THRESHOLD: u64 = 0xb000_0000;

/// The QEMU release (major, minor) that exposes an unpatched copy of the kernel during direct boot.
///
/// QEMU 10.0 exposes the unpatched copy as the fw_cfg file `etc/boot/kernel` (qemu f2594d928444, "x86/loader: expose unpatched kernel").
/// The kernel image read from predefined `fw_cfg` entries rather than from the named file `etc/boot/kernel` still carries QEMU's setup-header patch for Intel TDX guests in releases before [`QEMU_NO_CGS_KERNEL_PATCH_VERSION`].
/// Which of the two OVMF measures depends on [`OVMF_NAMED_BLOBS_VERSION`].
pub const QEMU_UNPATCHED_KERNEL_COPY_VERSION: (u32, u32) = (10, 0);

/// The QEMU release (major, minor) that stops patching the kernel image supplied through predefined `fw_cfg` entries for all confidential guests, including Intel TDX guests (qemu a7542a38f399, "x86/loader: Don't update kernel header for CoCo VMs", first in v10.2.0).
/// Before this release, QEMU skipped the patch only for AMD SEV guests.
pub const QEMU_NO_CGS_KERNEL_PATCH_VERSION: (u32, u32) = (10, 2);

/// The upstream OVMF release that prefers to load the kernel from QEMU's `etc/boot/*` named files rather than from predefined `fw_cfg` entries.
/// EDK II commit `20df7c42bd44` ("OvmfPkg/QemuKernelLoaderFsDxe: add support for named blobs") first shipped in `edk2-stable202502`.
pub const OVMF_NAMED_BLOBS_VERSION: (u16, u8) = (2025, 2);

/// Parses a QEMU package version string into its (major, minor) release.
///
/// Both components are required: QEMU's direct-boot behaviour can change in a minor release.
pub fn parse_qemu_version(version: &str) -> Option<(u32, u32)> {
    // Strip a Debian epoch prefix (e.g. "1:10.2.1+ds-1ubuntu4" -> "10.2.1+ds-1ubuntu4").
    // If present, the epoch must contain one or more ASCII digits.
    let ver = match version.split_once(':') {
        Some((epoch, release)) => {
            if epoch.is_empty() || !epoch.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            release
        }
        None => version,
    };
    let mut parts = ver.split('.');
    let major = parts.next()?.parse().ok()?;
    // The minor component ends at its first non-digit (e.g. "2+ds-1ubuntu4" in "10.2+ds-1ubuntu4").
    let minor = parts
        .next()?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    Some((major, minor))
}

/// Package metadata for a single supported distribution.
pub struct DistributionDef {
    pub name: &'static str,
    pub qemu_source: &'static str,
    pub qemu_default_version: &'static str,
    pub qemu_base_image: &'static str,
    pub ovmf_default_version: &'static str,
}

/// The complete, authoritative set of distributions this tool supports.
/// Use `SUPPORTED_DISTRIBUTIONS` (the crate-level constant of this type) to validate CLI input, build error messages, and look up package metadata.
pub struct SupportedDistributions(&'static [DistributionDef]);

impl SupportedDistributions {
    /// Iterates over all supported distribution name strings.
    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0.iter().map(|d| d.name)
    }

    /// Joins all distribution names with `sep` (e.g. `", "`).
    pub fn join(&self, sep: &str) -> String {
        self.names().collect::<Vec<_>>().join(sep)
    }

    /// Returns the distribution definition for `name`, or `None` if not supported.
    pub fn find(&self, name: &str) -> Option<&'static DistributionDef> {
        self.0.iter().find(|d| d.name == name)
    }

    /// Return the default OVMF version for a given supported distribution.
    pub fn default_ovmf_version(&self, distribution: &str) -> Option<&'static str> {
        self.find(distribution).map(|def| def.ovmf_default_version)
    }
}

/// Single source of truth for every distribution this tool supports.
/// All data (names, source selectors, pinned versions, OCI base images) lives here.
pub const SUPPORTED_DISTRIBUTIONS: SupportedDistributions = SupportedDistributions(&[
    DistributionDef {
        name: "ubuntu:25.04",
        qemu_source: "ppa:kobuk-team/tdx-release",
        qemu_default_version: "1:9.2.1+ds-1ubuntu4+tdx2.0~ppa2",
        qemu_base_image:
            "ubuntu:25.04@sha256:27771fb7b40a58237c98e8d3e6b9ecdd9289cec69a857fccfb85ff36294dac20",
        ovmf_default_version: "2025.02-3ubuntu2.2",
    },
    DistributionDef {
        name: "ubuntu:26.04",
        qemu_source: "main",
        qemu_default_version: "1:10.2.1+ds-1ubuntu4",
        qemu_base_image:
            "ubuntu:26.04@sha256:f3d28607ddd78734bb7f71f117f3c6706c666b8b76cbff7c9ff6e5718d46ff64",
        ovmf_default_version: "2025.11-3ubuntu7.2",
    },
]);

/// Parses the OVMF release as `(year, month)` from the provided version string.
///
/// - Upstream OVMF tags use `edk2-stableYYYYMM`, such as `edk2-stable202511`.
/// - Ubuntu OVMF package versions use `YYYY.MM-NubuntuN[.N][+SUFFIX]`, such as `2025.11-3ubuntu7.1`.
/// - Debian-style OVMF package versions use `YYYY.MM-N[+SUFFIX]`, such as `2024.02-3+tdx1.0`.
///
/// These package formats cover the Ubuntu archive and Canonical TDX PPA builds and are not the general Debian version grammar.
/// Other valid Debian versions, such as the non-maintainer upload `2024.02-3.1` or the backport `2024.02-3~bpo12+1`, are rejected.
/// In both package formats, the revision and any suffix are validated but do not affect the returned release.
/// Returns `None` if the tag does not match a supported format or contains an invalid month.
pub fn parse_ovmf_version(version: &str) -> Option<(u16, u8)> {
    if let Some(release) = version.strip_prefix("edk2-stable") {
        // The first four digits encode the year and the last two encode the month.
        return parse_ovmf_release(release.get(..4)?, release.get(4..)?);
    }

    // The part before '-' carries the upstream release we want to extract.
    let (release, package_revision) = version.split_once('-')?;
    let package_revision = strip_ovmf_local_suffix(package_revision)?;

    let debian_revision = if let Some((debian, ubuntu)) = package_revision.split_once("ubuntu") {
        // Ubuntu revisions can include dotted numeric updates such as '7.1'.
        if !ubuntu.split('.').all(is_ascii_decimal) {
            return None;
        }
        debian
    } else {
        package_revision
    };

    // Both Ubuntu and Debian-style package tags require a numeric Debian revision.
    if !is_ascii_decimal(debian_revision) {
        return None;
    }

    // The package release prefix must be exactly YYYY.MM.
    let (year_text, month_text) = release.split_once('.')?;
    parse_ovmf_release(year_text, month_text)
}

fn is_ascii_decimal(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|character| character.is_ascii_digit())
}

fn parse_ovmf_release(year_text: &str, month_text: &str) -> Option<(u16, u8)> {
    if year_text.len() != 4
        || month_text.len() != 2
        || !is_ascii_decimal(year_text)
        || !is_ascii_decimal(month_text)
    {
        return None;
    }

    let year = year_text.parse().ok()?;
    let month: u8 = month_text.parse().ok()?;
    (1..=12).contains(&month).then_some((year, month))
}

fn strip_ovmf_local_suffix(package_revision: &str) -> Option<&str> {
    // Split off a local suffix such as the PPA's '+tdx1.0' before parsing the package revision.
    // A local suffix must contain only non-empty, dot-separated ASCII alphanumeric segments.
    match package_revision.split_once('+') {
        Some((revision, suffix)) => {
            for segment in suffix.split('.') {
                if segment.is_empty()
                    || !segment
                        .chars()
                        .all(|character| character.is_ascii_alphanumeric())
                {
                    return None;
                }
            }
            Some(revision)
        }
        None => Some(package_revision),
    }
}

/// Contains all the measurement values for TDX.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TdxMeasurements {
    #[serde(with = "hex_bytes")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mrtd: Vec<u8>,
    #[serde(with = "hex_bytes")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rtmr0: Vec<u8>,
    #[serde(with = "hex_bytes")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rtmr1: Vec<u8>,
    #[serde(with = "hex_bytes")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rtmr2: Vec<u8>,
}

/// Common boot configuration (platform-specific)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootConfig {
    pub cpus: Option<u8>,
    pub memory: Option<String>,
    pub bios: Option<String>,
    pub acpi_tables: Option<String>,
    pub rsdp: Option<String>,
    pub table_loader: Option<String>,
    pub boot_order: Option<String>,
    pub path_boot_xxxx: Option<String>,
    pub smbios: Option<String>,
    pub qemu: Option<QemuShape>,
}

/// QEMU command-line pass-through consumed by the ACPI dumper.
/// Device-ordering matters. See README for the field-by-field schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QemuShape {
    pub machine: String,
    #[serde(default = "default_cpu")]
    pub cpu: String,
    #[serde(default = "default_accel")]
    pub accel: String,
    #[serde(default)]
    pub globals: Vec<String>,
    #[serde(default)]
    pub objects: Vec<String>,
    #[serde(default)]
    pub numas: Vec<String>,
    #[serde(default)]
    pub acpi_tables: Vec<String>,
    #[serde(default)]
    pub chardevs: Vec<String>,
    #[serde(default)]
    pub netdevs: Vec<String>,
    #[serde(default)]
    pub blockdevs: Vec<String>,
    #[serde(default)]
    pub drives: Vec<String>,
    #[serde(default)]
    pub devices: Vec<String>,
    #[serde(default)]
    pub fw_cfg: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_serial")]
    pub serial: Option<String>,
}

fn default_cpu() -> String {
    "host".to_string()
}
fn default_accel() -> String {
    "kvm".to_string()
}

// Rejects anything other than "stdio".
fn deserialize_serial<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value: Option<String> = Option::deserialize(deserializer)?;
    match value {
        Some(s) if s != "stdio" => Err(serde::de::Error::custom(format!(
            "unsupported value {s:?} for `serial`: only \"stdio\" is currently supported"
        ))),
        other => Ok(other),
    }
}

/// Direct boot specific information
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectBoot {
    pub kernel: Option<String>,
    pub initrd: Option<String>,
    pub cmdline: Option<String>,
}

/// The disk that indirect and UKI boot read the boot chain from: a disk image on the host, or the boot disk of the
/// running TD
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BootDiskConfig {
    /// Guest disk image, to measure on the host
    #[serde(default)]
    pub qcow2: Option<String>,
    /// Raw boot disk of the running TD (e.g. `/dev/vda`), to measure inside it instead of `qcow2`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<String>,
    /// Where the root filesystem of `disk` is mounted; `/` when omitted
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs: Option<String>,
}

impl BootDiskConfig {
    /// Validate that at most one of `qcow2` and `disk` is given for `mode`.
    /// Neither is fine for `--platform-only`; the measurements that need the disk report its absence.
    fn validate(&self, mode: &str) -> Result<(), String> {
        let set = |p: &Option<String>| p.as_deref().is_some_and(|p| !p.is_empty());
        if set(&self.qcow2) && set(&self.disk) {
            Err(format!("Cannot specify both qcow2 and disk for {mode}"))
        } else {
            Ok(())
        }
    }
}

/// Indirect boot specific information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndirectBoot {
    #[serde(flatten)]
    pub boot_disk: BootDiskConfig,
    pub cmdline: Option<String>,
    pub mok_list: Option<String>,
    pub mok_list_trusted: Option<String>,
    pub mok_list_x: Option<String>,
    pub sbat_level: Option<String>,
    /// Whether shim boots through its fallback (`fbx64.efi`); detected from the firmware and the ESP when omitted
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shim_fallback: Option<bool>,
    /// BootCurrent variable captured in the TD, which tells whether shim booted through its fallback
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_current: Option<String>,
}

/// Boot through a Unified Kernel Image (systemd-stub) that OVMF starts as `EFI/BOOT/BOOTX64.EFI` on the ESP; the
/// kernel, the initrd and the command line are read from its sections
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UkiBoot {
    #[serde(flatten)]
    pub boot_disk: BootDiskConfig,
}

/// Complete image configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_config: Option<BootConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct: Option<DirectBoot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub indirect: Option<IndirectBoot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uki: Option<UkiBoot>,
}

impl ImageConfig {
    /// Validate that at most one boot mode is specified, and that indirect and UKI boot name at most one disk
    pub fn validate(&self) -> Result<(), String> {
        match (&self.direct, &self.indirect, &self.uki) {
            (_, None, None) => Ok(()),
            (None, Some(indirect), None) => indirect.boot_disk.validate("indirect boot"),
            (None, None, Some(uki)) => uki.boot_disk.validate("UKI boot"),
            _ => Err("Specify only one of direct, indirect and uki boot".to_string()),
        }
    }

    /// Check if this is direct boot mode
    pub fn is_direct_boot(&self) -> bool {
        self.direct.is_some()
    }

    /// Get direct boot info
    pub fn direct_boot(&self) -> Option<&DirectBoot> {
        self.direct.as_ref()
    }

    /// Get indirect boot info
    pub fn indirect_boot(&self) -> Option<&IndirectBoot> {
        self.indirect.as_ref()
    }

    /// Get UKI boot info
    pub fn uki_boot(&self) -> Option<&UkiBoot> {
        self.uki.as_ref()
    }

    /// The disk that indirect or UKI boot reads the boot chain from, if configured
    pub fn boot_disk(&self) -> Option<&BootDiskConfig> {
        match (&self.indirect, &self.uki) {
            (Some(indirect), _) => Some(&indirect.boot_disk),
            (None, Some(uki)) => Some(&uki.boot_disk),
            (None, None) => None,
        }
    }

    /// Get command line regardless of boot mode
    pub fn cmdline(&self) -> Result<Option<&str>> {
        match (&self.direct, &self.indirect, &self.uki) {
            (Some(direct), None, None) => Ok(direct.cmdline.as_deref()),
            (None, Some(indirect), None) => Ok(indirect.cmdline.as_deref()),
            (None, None, _) => Ok(None),
            _ => Err(anyhow!("Specify only one of direct, indirect and uki boot")),
        }
    }

    /// Get CPU count from boot config
    pub fn cpu_count(&self) -> Result<u8> {
        let boot_config = self
            .boot_config
            .as_ref()
            .ok_or_else(|| anyhow!("Boot config not found"))?;

        boot_config
            .cpus
            .ok_or_else(|| anyhow!("boot_config.cpus not found"))
    }

    /// Get memory size from boot config
    pub fn memory_size(&self) -> Result<u64> {
        let boot_config = self
            .boot_config
            .as_ref()
            .ok_or_else(|| anyhow!("Boot config not found"))?;

        let memory = boot_config
            .memory
            .as_deref()
            .ok_or_else(|| anyhow!("boot_config.memory not found"))?;
        parse_memory_size(memory)
    }
}

/// Parse a memory size from a `0x`-prefixed hexadecimal byte count or a decimal number with a unit suffix (`B`, `K`, `M`, `G`, `T`).
pub fn parse_memory_size(s: &str) -> Result<u64> {
    let s = s.trim();

    if s.is_empty() {
        return Err(anyhow!("Empty memory size"));
    }
    if let Some(hex_str) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u64::from_str_radix(hex_str, 16)
            .map_err(|e| anyhow!("Invalid hexadecimal value: {}", e));
    }

    if s.chars().all(|c| c.is_ascii_digit()) {
        return Err(anyhow!(
            "Memory size '{s}' requires a unit suffix (B, K, M, G, T) or 0x hex prefix"
        ));
    }
    let len = s.len();
    let (num_part, suffix) = match s.chars().last().unwrap() {
        'b' | 'B' => (&s[0..len - 1], 1u64),
        'k' | 'K' => (&s[0..len - 1], 1024u64),
        'm' | 'M' => (&s[0..len - 1], 1024u64 * 1024),
        'g' | 'G' => (&s[0..len - 1], 1024u64 * 1024 * 1024),
        't' | 'T' => (&s[0..len - 1], 1024u64 * 1024 * 1024 * 1024),
        _ => return Err(anyhow!("Unknown memory size suffix")),
    };

    let num = num_part.parse::<u64>()?;
    num.checked_mul(suffix)
        .ok_or_else(|| anyhow!("Memory size overflow"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns true if `image` ends with `@sha256:` followed by exactly 64 hex characters.
    fn has_pinned_digest(image: &str) -> bool {
        match image.split_once("@sha256:") {
            Some((_, digest)) => {
                digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit())
            }
            None => false,
        }
    }

    #[test]
    fn indirect_boot_accepts_at_most_one_of_qcow2_and_disk() {
        let config = |qcow2: Option<&str>, disk: Option<&str>| {
            let indirect = serde_json::json!({
                "qcow2": qcow2,
                "disk": disk,
                "cmdline": "",
                "mok_list": "",
                "mok_list_trusted": "",
                "mok_list_x": "",
                "sbat_level": "",
            });
            serde_json::from_value::<ImageConfig>(serde_json::json!({ "indirect": indirect }))
                .unwrap()
        };
        assert!(config(Some("a.qcow2"), None).validate().is_ok());
        assert!(config(None, Some("/dev/vda")).validate().is_ok());
        assert!(config(Some("a.qcow2"), Some("/dev/vda"))
            .validate()
            .is_err());
        assert!(config(None, None).validate().is_ok());
        assert!(config(Some(""), Some("/dev/vda")).validate().is_ok());
        assert!(config(Some("a.qcow2"), Some("")).validate().is_ok());
    }

    #[test]
    fn image_config_validates_uki_boot() {
        let parse = |val: serde_json::Value| serde_json::from_value::<ImageConfig>(val).unwrap();
        let uki = parse(serde_json::json!({ "uki": { "qcow2": "guest.qcow2" } }));
        assert!(uki.validate().is_ok());
        assert_eq!(
            uki.boot_disk().and_then(|d| d.qcow2.as_deref()),
            Some("guest.qcow2")
        );
        assert!(uki.uki_boot().is_some());

        // Reject both qcow2 and disk under uki.
        let both_disks =
            parse(serde_json::json!({ "uki": { "qcow2": "guest.qcow2", "disk": "/dev/vda" } }));
        assert!(both_disks.validate().unwrap_err().contains("UKI boot"));

        // Reject multiple boot sections.
        let both_modes = parse(serde_json::json!({
            "direct": { "kernel": "vmlinuz", "initrd": "initrd", "cmdline": "" },
            "uki": { "qcow2": "guest.qcow2" }
        }));
        assert!(both_modes
            .validate()
            .unwrap_err()
            .contains("Specify only one"));
    }

    #[test]
    fn supported_distributions_find_returns_well_formed_definition_for_every_entry() {
        for name in SUPPORTED_DISTRIBUTIONS.names() {
            let def = SUPPORTED_DISTRIBUTIONS.find(name).unwrap();
            assert_eq!(def.name, name);
            assert!(
                def.qemu_source == "main" || def.qemu_source.starts_with("ppa:"),
                "qemu_source for {name} must be 'main' or 'ppa:<owner>/<name>', got '{}'",
                def.qemu_source
            );
            assert!(
                !def.qemu_default_version.is_empty(),
                "qemu_default_version for {name} must not be empty"
            );
            assert!(
                has_pinned_digest(def.qemu_base_image),
                "qemu_base_image for {name} must include a 64-char sha256 digest, got '{}'",
                def.qemu_base_image
            );
            assert!(
                !def.ovmf_default_version.is_empty(),
                "ovmf_default_version for {name} must not be empty"
            );
        }
    }

    #[test]
    fn supported_distributions_find_returns_none_for_unknown() {
        assert!(SUPPORTED_DISTRIBUTIONS.find("fedora:40").is_none());
    }

    #[test]
    fn supported_distributions_join_uses_separator() {
        assert_eq!(
            SUPPORTED_DISTRIBUTIONS.join(", "),
            "ubuntu:25.04, ubuntu:26.04"
        );
        assert_eq!(
            SUPPORTED_DISTRIBUTIONS.join("|"),
            "ubuntu:25.04|ubuntu:26.04"
        );
    }

    #[test]
    fn supported_distributions_names_iterates() {
        let names: Vec<_> = SUPPORTED_DISTRIBUTIONS.names().collect();
        assert!(names.contains(&"ubuntu:25.04"));
        assert!(names.contains(&"ubuntu:26.04"));
        assert_eq!(names.len(), 2);
    }

    #[test]
    fn default_ovmf_version_returns_none_for_unknown_distro() {
        assert_eq!(
            SUPPORTED_DISTRIBUTIONS.default_ovmf_version("fedora:40"),
            None
        );
    }

    #[test]
    fn parses_upstream_stable_tag_and_ubuntu_ovmf_versions() {
        assert_eq!(parse_ovmf_version("edk2-stable202511"), Some((2025, 11)));
        assert_eq!(parse_ovmf_version("2025.11-3ubuntu7.1"), Some((2025, 11)));
    }

    #[test]
    fn parses_debian_and_ppa_ovmf_versions() {
        assert_eq!(parse_ovmf_version("2024.02-3+tdx1.0"), Some((2024, 2)));
        assert_eq!(
            parse_ovmf_version("2025.02-3ubuntu2+tdx1.0"),
            Some((2025, 2))
        );
        assert_eq!(parse_ovmf_version("2024.02-2"), Some((2024, 2)));
        assert_eq!(parse_ovmf_version("2024.02-3+ubuntu"), Some((2024, 2)));
    }

    #[test]
    fn rejects_ambiguous_ovmf_version_names() {
        for version in [
            "2025",
            "2025.11",
            "2025.13",
            "edk2-stable2025.11",
            "2025.11-ubuntu7",
            "v2025.11",
            "2025.11-3ubuntu",
            "2025.11-3ubuntu7.",
            "2025.11-3ubuntu7.x",
            "2025.11-3ubuntu7ubuntu1",
            "2024.02-3+",
            "2024.02-+tdx1.0",
            "2024.02-3+tdx1.",
            "2024.02-3+tdx 1.0",
            "2024.02-3+tdx1.0+1",
            // Valid Debian versions outside the supported OVMF package patterns.
            "2024.02-3.1",
            "2024.02-3~bpo12+1",
        ] {
            assert_eq!(
                parse_ovmf_version(version),
                None,
                "unexpectedly accepted {version}"
            );
        }
    }

    #[test]
    fn default_ovmf_version_returns_value_for_known_distros() {
        for name in SUPPORTED_DISTRIBUTIONS.names() {
            assert!(
                SUPPORTED_DISTRIBUTIONS.default_ovmf_version(name).is_some(),
                "expected Some for known distro '{name}', got None"
            );
        }
    }

    #[test]
    fn every_distribution_default_ovmf_version_is_parseable() {
        for name in SUPPORTED_DISTRIBUTIONS.names() {
            let def_ver = SUPPORTED_DISTRIBUTIONS.default_ovmf_version(name).unwrap();
            assert!(
                parse_ovmf_version(def_ver).is_some(),
                "default OVMF version '{def_ver}' for {name} is not parseable"
            );
        }
    }

    #[test]
    fn boot_config_smbios_field_is_optional_in_json() {
        // Without the smbios key the field must deserialize to None.
        let without: BootConfig = serde_json::from_str(
            r#"{"cpus":2,"memory":"4G","bios":"OVMF.fd","acpi_tables":"acpi.bin"}"#,
        )
        .expect("deserialize without smbios");
        assert!(without.smbios.is_none());

        // With the smbios key the field must round-trip correctly.
        let with: BootConfig = serde_json::from_str(
            r#"{"cpus":2,"memory":"4G","bios":"OVMF.fd","acpi_tables":"acpi.bin","smbios":"smbios_tables.bin"}"#,
        ).expect("deserialize with smbios");
        assert_eq!(with.smbios.as_deref(), Some("smbios_tables.bin"));
    }

    #[test]
    fn direct_boot_rejects_unknown_fields() {
        let error = serde_json::from_str::<ImageConfig>(
            r#"{"direct":{"kernal":"vmlinuz","initrd":"initrd.img"}}"#,
        )
        .unwrap_err();

        assert!(error.to_string().contains("unknown field `kernal`"));
    }

    #[test]
    fn parses_qemu_versions_with_epoch() {
        assert_eq!(
            parse_qemu_version("1:9.2.1+ds-1ubuntu4+tdx2.0~ppa2"),
            Some((9, 2))
        );
        assert_eq!(parse_qemu_version("1:10.2.1+ds-1ubuntu4"), Some((10, 2)));
        assert_eq!(parse_qemu_version("1:10.1.0+ds-5ubuntu2.6"), Some((10, 1)));
    }

    #[test]
    fn parses_plain_qemu_versions() {
        assert_eq!(parse_qemu_version("9.2.1"), Some((9, 2)));
        assert_eq!(parse_qemu_version("10.0"), Some((10, 0)));
        assert_eq!(parse_qemu_version("10.10.0"), Some((10, 10)));
    }

    #[test]
    fn parses_qemu_package_versions_without_epoch() {
        // The minor component ends at the first non-digit of a Debian package version.
        assert_eq!(parse_qemu_version("10.2+ds-1ubuntu4"), Some((10, 2)));
        assert_eq!(parse_qemu_version("10.1.0+ds-5ubuntu2.6"), Some((10, 1)));
    }

    #[test]
    fn rejects_qemu_versions_with_invalid_epochs() {
        for version in [":10.2", "garbage:10.2", "+1:10.2", "1:2:10.2"] {
            assert_eq!(parse_qemu_version(version), None, "accepted {version}");
        }
    }

    #[test]
    fn rejects_unparseable_qemu_versions() {
        assert_eq!(parse_qemu_version("unknown"), None);
        assert_eq!(parse_qemu_version(""), None);
        // A major version alone does not say which minor release's behaviour applies.
        assert_eq!(parse_qemu_version("10"), None);
        assert_eq!(parse_qemu_version("1:10"), None);
        assert_eq!(parse_qemu_version("10.x"), None);
    }

    #[test]
    fn indirect_boot_omitted_qcow2_serializes_as_null() {
        let omitted: IndirectBoot = serde_json::from_str(
            r#"{"cmdline":"","mok_list":"a","mok_list_trusted":"b","mok_list_x":"c","sbat_level":"d"}"#,
        )
        .expect("deserialize without qcow2");
        // An omitted qcow2 still serializes as null, as it did before it moved into BootDiskConfig.
        let serialized = serde_json::to_value(&omitted).expect("serialize without qcow2");
        assert_eq!(serialized.get("qcow2"), Some(&serde_json::Value::Null));
    }

    #[test]
    fn every_distribution_default_qemu_version_is_parseable() {
        for name in SUPPORTED_DISTRIBUTIONS.names() {
            let def = SUPPORTED_DISTRIBUTIONS.find(name).unwrap();
            assert!(
                parse_qemu_version(def.qemu_default_version).is_some(),
                "default QEMU version '{}' for {name} is not parseable",
                def.qemu_default_version
            );
        }
    }

    #[test]
    fn cmdline_distinguishes_omitted_boot_modes_from_conflicting_modes() {
        let omitted: ImageConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(omitted.cmdline().unwrap(), None);

        let direct: ImageConfig =
            serde_json::from_str(r#"{"direct": {"cmdline": "console=ttyS0"}}"#).unwrap();
        assert_eq!(direct.cmdline().unwrap(), Some("console=ttyS0"));

        let both: ImageConfig = serde_json::from_str(r#"{"direct": {}, "indirect": {}}"#).unwrap();
        assert_eq!(
            both.cmdline().unwrap_err().to_string(),
            "Specify only one of direct, indirect and uki boot"
        );
    }

    #[test]
    fn parse_memory_size_accepts_suffixed_decimal_and_hex() {
        assert_eq!(parse_memory_size("0B").unwrap(), 0);
        assert_eq!(parse_memory_size("4B").unwrap(), 4);
        assert_eq!(parse_memory_size("4b").unwrap(), 4);
        assert_eq!(parse_memory_size("2K").unwrap(), 2 * 1024);
        assert_eq!(parse_memory_size("2k").unwrap(), 2 * 1024);
        assert_eq!(parse_memory_size("512M").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_memory_size("512m").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_memory_size(" 2M ").unwrap(), 2 * 1024 * 1024);
        assert_eq!(parse_memory_size("2G").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_memory_size("2g").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_memory_size("1T").unwrap(), 1024 * 1024 * 1024 * 1024);
        assert_eq!(parse_memory_size("1t").unwrap(), 1024 * 1024 * 1024 * 1024);
        assert_eq!(parse_memory_size("0xb0000000").unwrap(), 0xb000_0000);
        assert_eq!(parse_memory_size("0X4").unwrap(), 4);
        assert_eq!(parse_memory_size("0XFF").unwrap(), 255);
    }

    #[test]
    fn parse_memory_size_rejects_unitless_decimal_and_invalid_inputs() {
        for raw in ["4", "2048"] {
            let err = parse_memory_size(raw).unwrap_err().to_string();
            assert!(
                err.contains("requires a unit suffix"),
                "unexpected error for {raw}: {err}"
            );
        }
        assert!(parse_memory_size("")
            .unwrap_err()
            .to_string()
            .contains("Empty"));
        assert!(parse_memory_size("0x").is_err());
        // Suffix with no leading number.
        assert!(parse_memory_size("B").is_err());
        // Unsupported unit suffix.
        assert!(parse_memory_size("1P")
            .unwrap_err()
            .to_string()
            .contains("Unknown memory size suffix"));
        // Fractional decimal values are not supported.
        assert!(parse_memory_size("1.5G").is_err());
        assert!(parse_memory_size("not-a-memory-size")
            .unwrap_err()
            .to_string()
            .contains("Unknown memory size suffix"));
        assert!(parse_memory_size("16777216T")
            .unwrap_err()
            .to_string()
            .contains("Memory size overflow"));
        assert!(parse_memory_size("18446744073709551616T").is_err());
    }
}
