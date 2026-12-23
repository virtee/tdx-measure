/*
 * Copyright (c) 2026 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
//! Boot through a Unified Kernel Image (UKI): systemd-stub with the kernel, the initrd and the command line in
//! its PE sections, started by OVMF as the removable-media loader `EFI/BOOT/BOOTX64.EFI`.
//!
//! OVMF measures the UKI into RTMR1. systemd-stub 252.3 to 255 measures nothing into the RTMRs itself: it loads the
//! `.linux` section with `LoadImage`, which OVMF measures into RTMR1, passes `.cmdline` as its load options and
//! `.initrd` through `LINUX_EFI_INITRD_MEDIA_GUID`, and the kernel EFI stub measures both into RTMR2.
//! This covers veLinux and Debian 12 (systemd 252) as well as Ubuntu 24.04 (systemd 255).
use crate::image::{extract_gpt_event_data, BootDisk, ESP_PATH};
use crate::util::{
    authenticode_sha384_hash, debug_print_log, measure_cmdline, measure_log, measure_sha384,
};
use anyhow::{bail, ensure, Context, Result};
use log::{info, warn};
use object::pe::{ImageDosHeader, ImageNtHeaders64, ImageSectionHeader};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader};
use object::LittleEndian as LE;
use std::fmt;

/// The UKI, which OVMF starts from the boot option it creates for the boot disk.
pub(crate) const UKI_PATH: &str = "/boot/efi/EFI/BOOT/BOOTX64.EFI";

/// The first systemd-stub release modelled here: earlier ones pass `.cmdline` to the kernel without
/// `mangle_stub_cmdline`.
const FIRST_SUPPORTED_STUB: StubVersion = StubVersion {
    major: 252,
    minor: 3,
};

/// The last systemd-stub major release modelled here: 256 and later measure the UKI sections into the RTMRs themselves.
const LAST_SUPPORTED_STUB_MAJOR: u32 = 255;

/// The first systemd-stub release whose `mangle_stub_cmdline` trims trailing spaces after turning control characters
/// into spaces (252.3 to 252.5 only turn control characters into spaces).
const FIRST_TRAILING_TRIM_STUB: StubVersion = StubVersion {
    major: 252,
    minor: 6,
};

/// The first systemd-stub release whose `mangle_stub_cmdline` also trims leading whitespace and treats DEL as
/// whitespace.
const FIRST_TRIMMING_STUB: StubVersion = StubVersion {
    major: 255,
    minor: 0,
};

/// A systemd-stub version as `.sdmagic` reports it, e.g. 252.39 for `252.39-1~deb12u2`; the minor version is the
/// systemd-stable point release, 0 when there is none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct StubVersion {
    major: u32,
    minor: u32,
}

impl StubVersion {
    /// Parses the version from `.sdmagic`, e.g. 255.4 from `#### LoaderInfo: systemd-stub 255.4-1ubuntu8.18 ####`.
    fn from_sdmagic(sdmagic: &[u8]) -> Result<Self> {
        let sdmagic = String::from_utf8_lossy(sdmagic);
        let unexpected = || format!("Unexpected systemd-stub version in .sdmagic: {sdmagic:?}");
        let version = sdmagic
            .split_once("systemd-stub ")
            .map(|(_, rest)| rest)
            .with_context(|| format!("Unexpected .sdmagic: {sdmagic:?}"))?;
        let leading_number = |s: &str| -> Option<(u32, usize)> {
            let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
            Some((s[..end].parse().ok()?, end))
        };
        let (major, end) = leading_number(version).with_context(unexpected)?;
        let minor = match version[end..].strip_prefix('.') {
            Some(rest) => leading_number(rest).with_context(unexpected)?.0,
            None => 0,
        };
        Ok(Self { major, minor })
    }

    /// Returns the command line this systemd-stub version passes to the kernel for `.cmdline`: up to the first NUL and
    /// without the characters UCS-2 cannot hold (`xstrn8_to_16`), then mangled by `mangle_stub_cmdline`.
    /// 252.3 to 252.5 only turn control characters (`<= 0x1F`) into spaces; 252.6 to 254.x also trim trailing spaces;
    /// from 255.0 on, it counts DEL and spaces as whitespace and trims leading and trailing whitespace, but its
    /// leading-whitespace loop matches the terminating NUL (`c <= 0x20`), so an empty or all-whitespace `.cmdline`
    /// reads past the buffer and is rejected.
    fn mangle_cmdline(self, section: &[u8]) -> Result<String> {
        let end = section
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(section.len());
        let cmdline =
            std::str::from_utf8(&section[..end]).context(".cmdline is not valid UTF-8")?;
        let chars: Vec<char> = cmdline.chars().filter(|&c| c <= '\u{ffff}').collect();

        if self < FIRST_TRAILING_TRIM_STUB {
            return Ok(chars
                .into_iter()
                .map(|c| if c <= '\x1f' { ' ' } else { c })
                .collect());
        }

        if self < FIRST_TRIMMING_STUB {
            let cmdline: String = chars
                .into_iter()
                .map(|c| if c <= '\x1f' { ' ' } else { c })
                .collect();
            return Ok(cmdline.trim_end_matches(' ').to_string());
        }

        let is_space = |c: char| c <= ' ' || c == '\x7f';
        let Some(start) = chars.iter().position(|&c| !is_space(c)) else {
            bail!(
                "systemd-stub {self}'s mangle_stub_cmdline skips the terminating NUL on an empty or \
                 all-whitespace .cmdline and reads past the buffer, making RTMR2 unpredictable"
            );
        };
        let end = chars.iter().rposition(|&c| !is_space(c)).unwrap() + 1;
        Ok(chars[start..end]
            .iter()
            .map(|&c| if is_space(c) { ' ' } else { c })
            .collect())
    }
}

impl fmt::Display for StubVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// The first Linux release whose EFI stub measures the command line and the initrd into the TDX RTMRs.
const FIRST_RTMR_KERNEL: (u32, u32) = (6, 9);

/// The largest section tdx-measure reads, far above any kernel or initrd, so that a corrupt `VirtualSize` fails
/// instead of allocating up to 4 GiB.
const MAX_SECTION_SIZE: u32 = 1 << 30;

/// Sections from which systemd-stub builds extra initrds that it combines with `.initrd` into the initrd the kernel
/// measures, which tdx-measure does not model.
///
/// Other sections are accepted on purpose, because the supported systemd-stub releases measure nothing into the RTMRs
/// themselves and only `.linux`, `.cmdline` and `.initrd` change what OVMF and the kernel measure:
/// - `.dtb` is installed as a devicetree configuration table, which changes neither the command line nor the initrd.
/// - `.ucode`, `.dtbauto` and `.profile` are only processed by systemd-stub 256 and later, which is not supported.
/// - `.splash`, `.osrel`, `.uname` and `.sbat` are only displayed or read as metadata.
const UNSUPPORTED_SECTIONS: [&[u8]; 2] = [b".pcrsig", b".pcrpkey"];

/// What tdx-measure reads from a UKI, to report it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UkiInfo {
    /// The systemd-stub version from `.sdmagic`, e.g. `255.4`.
    pub stub_version: String,
    /// The kernel EFI stub version, i.e. the image version of `.linux`, e.g. `1.0`.
    pub kernel_stub_version: String,
    /// The kernel version string from the setup header of `.linux`, if it has one.
    pub kernel_version: Option<String>,
    /// The command line that systemd-stub passes to the kernel, which the kernel measures into RTMR2; `None` when the
    /// UKI has no `.cmdline`.
    pub cmdline: Option<String>,
    /// The size of the initrd, which the kernel measures into RTMR2; `None` when the UKI has no `.initrd`.
    pub initrd_size: Option<usize>,
}

/// The UKI and what systemd-stub passes to the kernel, read from its sections.
#[derive(Debug)]
pub(crate) struct Uki {
    /// The UKI PE image, which OVMF measures.
    image: Vec<u8>,
    stub_version: StubVersion,
    /// The kernel EFI image from `.linux`.
    kernel: Vec<u8>,
    /// `MajorImageVersion` and `MinorImageVersion` of `kernel`.
    kernel_stub_version: (u16, u16),
    kernel_version: Option<String>,
    /// The initrd from `.initrd` that the kernel loads; systemd-stub registers none without it.
    initrd: Option<Vec<u8>>,
    /// The kernel command line from `.cmdline` as systemd-stub mangles it; the kernel gets no load options without it.
    cmdline: Option<String>,
}

impl Uki {
    /// Reads the UKI that OVMF starts from `disk`.
    fn read(disk: &BootDisk) -> Result<Self> {
        Self::ensure_no_stub_extras(disk)?;
        let image = disk.read_file(UKI_PATH)?;
        Self::parse(image).with_context(|| format!("Failed to parse the UKI {UKI_PATH}"))
    }

    fn parse(image: Vec<u8>) -> Result<Self> {
        let data = image.as_slice();
        let sections = pe_sections(data).context("Failed to parse the UKI PE headers")?;
        // Like systemd-stub's locate_sections: the last section whose name starts with `name`.
        let find_section = |name: &[u8]| sections.iter().rev().find(|s| s.name.starts_with(name));
        let section = |name: &[u8]| -> Result<Option<Vec<u8>>> {
            find_section(name)
                .map(|s| section_data(data, s))
                .transpose()
        };

        let sdmagic = section(b".sdmagic")?
            .context("The UKI has no .sdmagic section; only systemd-stub UKIs are supported")?;
        let version = StubVersion::from_sdmagic(&sdmagic)?;
        ensure!(
            version >= FIRST_SUPPORTED_STUB && version.major <= LAST_SUPPORTED_STUB_MAJOR,
            "Unsupported systemd-stub version {version}; supported versions are {FIRST_SUPPORTED_STUB} to {LAST_SUPPORTED_STUB_MAJOR}.x"
        );
        // Check header presence without reading or allocating unsupported section contents.
        for name in UNSUPPORTED_SECTIONS {
            ensure!(
                find_section(name).is_none(),
                "UKIs with a {} section are not supported",
                String::from_utf8_lossy(name)
            );
        }

        let kernel = section(b".linux")?.context("The UKI has no .linux section")?;
        let kernel_header = pe_nt_headers(&kernel)
            .context("Failed to parse the PE headers of the .linux section")?
            .0
            .optional_header();
        let kernel_stub_version = (
            kernel_header.major_image_version(),
            kernel_header.minor_image_version(),
        );
        // systemd-stub starts kernels older than EFI stub 1.0 through the EFI handover protocol instead of LoadImage.
        ensure!(
            kernel_stub_version.0 >= 1,
            "The kernel in the UKI is too old: its EFI stub version {}.{} lacks LINUX_EFI_INITRD_MEDIA_GUID",
            kernel_stub_version.0,
            kernel_stub_version.1
        );
        let kernel_version = kernel_version(&kernel);

        // systemd-stub passes `.cmdline` when its VirtualSize is not 0, even if it holds only NULs: the kernel then
        // gets and measures an empty command line.
        let cmdline = section(b".cmdline")?
            .filter(|cmdline| !cmdline.is_empty())
            .map(|cmdline| version.mangle_cmdline(&cmdline))
            .transpose()?;
        let initrd = section(b".initrd")?.filter(|initrd| !initrd.is_empty());
        // With `noinitrd`, the kernel EFI stub neither loads nor measures the initrd. Rather than port how the kernel
        // parses and truncates its command line, which changes across releases, reject any command line that may
        // have it.
        ensure!(
            initrd.is_none() || !cmdline.as_deref().is_some_and(|c| c.contains("noinitrd")),
            "UKIs with both an .initrd section and noinitrd in .cmdline are not supported"
        );
        Ok(Self {
            image,
            stub_version: version,
            kernel,
            kernel_stub_version,
            kernel_version,
            initrd,
            cmdline,
        })
    }

    pub(crate) fn info(&self) -> UkiInfo {
        UkiInfo {
            stub_version: self.stub_version.to_string(),
            kernel_stub_version: format!(
                "{}.{}",
                self.kernel_stub_version.0, self.kernel_stub_version.1
            ),
            kernel_version: self.kernel_version.clone(),
            cmdline: self.cmdline.clone(),
            initrd_size: self.initrd.as_ref().map(Vec::len),
        }
    }

    /// Fails when systemd-stub would extend the command line or the initrd with files from the ESP: addons, credentials
    /// and system extensions, from `<UKI>.extra.d` or the ESP-wide `loader` directories.
    fn ensure_no_stub_extras(disk: &BootDisk) -> Result<()> {
        for dir in [
            format!("{UKI_PATH}.extra.d"),
            format!("{ESP_PATH}/loader/addons"),
            format!("{ESP_PATH}/loader/credentials"),
        ] {
            ensure!(
                !disk.is_dir(&dir)?,
                "{dir} is not supported: systemd-stub would extend the kernel command line or the initrd with its files"
            );
        }
        Ok(())
    }
}

fn pe_nt_headers(data: &[u8]) -> Result<(&ImageNtHeaders64, u64)> {
    let dos = ImageDosHeader::parse(data)?;
    let mut offset = dos.nt_headers_offset().into();
    let (nt_headers, _) = ImageNtHeaders64::parse(data, &mut offset)?;
    Ok((nt_headers, offset))
}

fn pe_sections(data: &[u8]) -> Result<&[ImageSectionHeader]> {
    let (nt_headers, offset) = pe_nt_headers(data)?;
    let table = nt_headers.sections(data, offset)?;
    Ok(table.iter().as_slice())
}

/// Returns the section as loaded in memory, where systemd-stub reads it: `VirtualSize` bytes, zero-filled past the
/// data in the file.
fn section_data(data: &[u8], section: &ImageSectionHeader) -> Result<Vec<u8>> {
    let name = String::from_utf8_lossy(section.raw_name());
    let virtual_size = section.virtual_size.get(LE);
    ensure!(
        virtual_size <= MAX_SECTION_SIZE,
        "Invalid {name} section: VirtualSize {virtual_size:#x} exceeds {MAX_SECTION_SIZE:#x}"
    );
    let mut bytes = section
        .pe_data(data)
        .with_context(|| format!("Invalid {name} section"))?
        .to_vec();
    bytes.resize(virtual_size as usize, 0);
    Ok(bytes)
}

/// Returns the kernel version string of an x86 bzImage, e.g. `6.8.0-147-generic (buildd@...) #...`: the setup header,
/// marked by `HdrS`, points to it with `kernel_version`, less 0x200.
fn kernel_version(kernel: &[u8]) -> Option<String> {
    if kernel.get(0x202..0x206)? != b"HdrS" {
        return None;
    }
    let offset = u16::from_le_bytes(kernel.get(0x20e..0x210)?.try_into().ok()?);
    if offset == 0 {
        return None;
    }
    let version = kernel.get(usize::from(offset) + 0x200..)?;
    let end = version.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&version[..end]).into_owned())
}

/// Returns whether a kernel of `version` measures the command line and the initrd into the TDX RTMRs, as upstream
/// Linux does from 6.9 on; `None` when the version is not `<major>.<minor>...`.
fn kernel_measures_into_rtmrs(version: &str) -> Option<bool> {
    let mut numbers = version
        .split(|c: char| !c.is_ascii_digit())
        .map(str::parse::<u32>);
    let major = numbers.next()?.ok()?;
    let minor = numbers.next()?.ok()?;
    Some((major, minor) >= FIRST_RTMR_KERNEL)
}

/// Logs what systemd-stub and the kernel measure, and warns when the kernel may not measure into the RTMRs.
fn log_uki(info: &UkiInfo) {
    info!(
        "UKI: systemd-stub {}, kernel EFI stub {}, kernel {}",
        info.stub_version,
        info.kernel_stub_version,
        info.kernel_version
            .as_deref()
            .unwrap_or("of unknown version")
    );
    match &info.cmdline {
        Some(cmdline) => info!("UKI command line measured into RTMR2: {cmdline:?}"),
        None => info!("The UKI has no .cmdline section; the kernel measures no command line"),
    }
    match info.initrd_size {
        Some(size) => info!("UKI initrd measured into RTMR2: {size} bytes"),
        None => info!("The UKI has no .initrd section; the kernel measures no initrd"),
    }
    let (major, minor) = FIRST_RTMR_KERNEL;
    match info
        .kernel_version
        .as_deref()
        .map(|v| (v, kernel_measures_into_rtmrs(v)))
    {
        Some((_, Some(true))) => {}
        Some((version, Some(false))) => warn!(
            "The kernel {version} predates Linux {major}.{minor}, whose EFI stub measures the command line and the \
             initrd into the TDX RTMRs; RTMR2 is right only if it backports that, as Ubuntu 24.04's 6.8 and \
             veLinux's 6.6.63 kernels do"
        ),
        _ => warn!(
            "Cannot read the kernel version from the UKI; RTMR2 is right only if its EFI stub measures the command \
             line and the initrd into the TDX RTMRs, as Linux {major}.{minor} and later do"
        ),
    }
}

fn rtmr1_log(
    separator_in_rtmr0: bool,
    gpt_hash: Vec<u8>,
    uki_hash: Vec<u8>,
    kernel_hash: Vec<u8>,
) -> Vec<Vec<u8>> {
    let mut log = vec![measure_sha384(b"Calling EFI Application from Boot Option")];
    // OVMF before upstream 2024.11 measures the separator into RTMR0 instead.
    if !separator_in_rtmr0 {
        log.push(measure_sha384(&[0x00, 0x00, 0x00, 0x00]));
    }
    log.extend([
        gpt_hash,
        uki_hash,
        kernel_hash,
        measure_sha384(b"Exit Boot Services Invocation"),
        measure_sha384(b"Exit Boot Services Returned with Success"),
    ]);
    log
}

/// Reads what tdx-measure measures from the UKI on the boot disk.
pub(crate) fn read_info(disk: &BootDisk) -> Result<UkiInfo> {
    Ok(Uki::read(disk)?.info())
}

/// Reads the UKI that OVMF starts from `disk` and logs what systemd-stub and the kernel measure.
/// The caller computes only the registers it needs from the result, so the UKI is read once.
pub(crate) fn read(disk: &BootDisk) -> Result<Uki> {
    let uki = Uki::read(disk)?;
    log_uki(&uki.info());
    Ok(uki)
}

impl Uki {
    /// Computes RTMR1, which also needs the GPT of `disk`: OVMF measures the GPT, the UKI and the kernel it loads.
    pub(crate) fn rtmr1(&self, disk: &BootDisk, separator_in_rtmr0: bool) -> Result<Vec<u8>> {
        let gpt_hash = measure_sha384(&extract_gpt_event_data(disk)?);
        let uki_hash =
            authenticode_sha384_hash(&self.image).context("Failed to compute the UKI hash")?;
        let kernel_hash =
            authenticode_sha384_hash(&self.kernel).context("Failed to compute the kernel hash")?;
        let rtmr1_log = rtmr1_log(separator_in_rtmr0, gpt_hash, uki_hash, kernel_hash);
        debug_print_log("RTMR1", &rtmr1_log);
        Ok(measure_log(&rtmr1_log))
    }

    /// Computes RTMR2 from the UKI alone: the kernel EFI stub measures its load options, then the initrd it loads.
    pub(crate) fn rtmr2(&self) -> Vec<u8> {
        let rtmr2_log: Vec<_> = self
            .cmdline
            .as_deref()
            .map(measure_cmdline)
            .into_iter()
            .chain(self.initrd.as_deref().map(measure_sha384))
            .collect();
        debug_print_log("RTMR2", &rtmr2_log);
        measure_log(&rtmr2_log)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hex_literal::hex;

    const SDMAGIC: &[u8] = b"#### LoaderInfo: systemd-stub 255.4-1ubuntu8.18 ####\0";
    /// Ubuntu 24.04's systemd-stub.
    const UBUNTU_STUB: StubVersion = StubVersion {
        major: 255,
        minor: 4,
    };
    /// The systemd-stub of veLinux and Debian 12.
    const VELINUX_STUB: StubVersion = StubVersion {
        major: 252,
        minor: 39,
    };

    /// Builds a PE32+ image with the given sections; `major_image_version` is the EFI stub version for kernels.
    /// Like real images, it keeps all data in sections and pads their raw data to 8 bytes.
    pub(crate) fn pe(major_image_version: u16, sections: &[(&[u8], &[u8], u32)]) -> Vec<u8> {
        const HEADERS: usize = 0x40 + 4 + 20 + 240;
        let table_end = HEADERS + 40 * sections.len();
        let mut data = vec![0u8; table_end];
        data[..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        data[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        data[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        data[coff + 2..coff + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        data[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        let opt = coff + 20;
        data[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        data[opt + 44..opt + 46].copy_from_slice(&major_image_version.to_le_bytes());
        data[opt + 60..opt + 64].copy_from_slice(&(table_end as u32).to_le_bytes());
        data[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        for (i, (name, bytes, virtual_size)) in sections.iter().enumerate() {
            let header = HEADERS + 40 * i;
            let offset = data.len() as u32;
            data[header..header + name.len()].copy_from_slice(name);
            let raw_size = bytes.len().next_multiple_of(8);
            data[header + 8..header + 12].copy_from_slice(&virtual_size.to_le_bytes());
            data[header + 16..header + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
            data[header + 20..header + 24].copy_from_slice(&offset.to_le_bytes());
            data.extend_from_slice(bytes);
            data.resize(offset as usize + raw_size, 0);
        }
        data
    }

    fn uki(kernel_stub_version: u16, extra: &[(&[u8], &[u8], u32)]) -> Vec<u8> {
        uki_with_kernel(&pe(kernel_stub_version, &[]), extra)
    }

    pub(crate) fn uki_with_kernel(kernel: &[u8], extra: &[(&[u8], &[u8], u32)]) -> Vec<u8> {
        let mut sections: Vec<(&[u8], &[u8], u32)> = vec![
            (b".sdmagic", SDMAGIC, SDMAGIC.len() as u32),
            (b".linux", kernel, kernel.len() as u32),
        ];
        sections.extend_from_slice(extra);
        pe(0, &sections)
    }

    /// Builds a kernel with EFI stub version 1.0 and an x86 setup header that points to `version`.
    /// A `.setup` section holds everything after the PE headers, so that the image hashes like a real kernel.
    pub(crate) fn bzimage(version: &str) -> Vec<u8> {
        let section_start = pe(1, &[(b".setup", &[], 0)]).len();
        let mut setup = vec![0u8; 0x280 - section_start];
        setup[0x202 - section_start..0x206 - section_start].copy_from_slice(b"HdrS");
        setup[0x20e - section_start..0x210 - section_start].copy_from_slice(&0x80u16.to_le_bytes());
        setup.extend_from_slice(version.as_bytes());
        setup.push(0);
        pe(1, &[(b".setup", &setup, setup.len() as u32)])
    }

    #[test]
    fn parses_the_sections_systemd_stub_passes_to_the_kernel() {
        let parsed = Uki::parse(uki(
            1,
            &[
                (b".cmdline", b" console=ttyS0\nquiet \n\0junk", 26),
                // VirtualSize past the file data is zero-filled, as when loaded in memory.
                (b".initrd", b"initrd", 8),
            ],
        ))
        .unwrap();
        assert_eq!(parsed.kernel, pe(1, &[]));
        assert_eq!(parsed.cmdline.as_deref(), Some("console=ttyS0 quiet"));
        assert_eq!(parsed.initrd.as_deref(), Some(&b"initrd\0\0"[..]));

        let parsed = Uki::parse(uki(1, &[])).unwrap();
        assert!(parsed.cmdline.is_none() && parsed.initrd.is_none());
    }

    #[test]
    fn rejects_what_systemd_stub_or_the_kernel_measure_differently() {
        let err = |data: Vec<u8>| Uki::parse(data).unwrap_err().to_string();
        assert!(err(pe(0, &[])).contains(".sdmagic"));
        assert!(err(pe(0, &[(b".sdmagic", SDMAGIC, SDMAGIC.len() as u32)])).contains(".linux"));
        for (sdmagic, version) in [
            (&b"#### LoaderInfo: systemd-stub 256.5 ####"[..], "256.5"),
            (b"#### LoaderInfo: systemd-stub 252.2-1 ####", "252.2"),
            (b"#### LoaderInfo: systemd-stub 252 ####", "252.0"),
        ] {
            let kernel = pe(1, &[]);
            let data = pe(
                0,
                &[
                    (b".sdmagic", sdmagic, sdmagic.len() as u32),
                    (b".linux", &kernel, kernel.len() as u32),
                ],
            );
            assert!(err(data).contains(&format!("version {version}")));
        }
        assert!(err(uki(1, &[(b".pcrsig", b"{}", 2)])).contains(".pcrsig"));
        // systemd-stub matches section name prefixes.
        assert!(err(uki(1, &[(b".pcrsigx", b"{}", 2)])).contains(".pcrsig"));
        // Unsupported sections are rejected by header presence without allocating VirtualSize bytes.
        assert!(err(uki(1, &[(b".pcrpkey", b"k", u32::MAX)])).contains(".pcrpkey"));
        assert!(err(uki(0, &[])).contains("EFI stub version 0"));
        assert!(err(uki(1, &[(b".cmdline", b"\xff", 1)])).contains("UTF-8"));
    }

    #[test]
    fn sections_that_change_no_measurement_are_accepted() {
        let measured = [
            (&b".cmdline"[..], &b"console=ttyS0"[..], 13),
            (b".initrd", b"initrd", 6),
        ];
        let plain = Uki::parse(uki(1, &measured)).unwrap();
        for name in [
            &b".dtb"[..],
            b".ucode",
            b".dtbauto",
            b".profile",
            b".splash",
            b".osrel",
            b".uname",
            b".sbat",
        ] {
            let name_text = String::from_utf8_lossy(name);
            let parsed = Uki::parse(uki(1, &[measured[0], (name, b"data", 4), measured[1]]))
                .unwrap_or_else(|err| panic!("{name_text} should be accepted: {err:#}"));
            assert_eq!(parsed.cmdline, plain.cmdline, "{name_text}");
            assert_eq!(parsed.initrd, plain.initrd, "{name_text}");
            assert_eq!(parsed.rtmr2(), plain.rtmr2(), "{name_text}");
        }
    }

    #[test]
    fn sections_are_located_like_systemd_stub() {
        let parsed = Uki::parse(uki(
            1,
            &[
                (b".cmdline", b"first", 5),
                (b".cmdline", b"second", 6),
                (b".initrd", b"first", 5),
                (b".initrdx", b"second", 6),
            ],
        ))
        .unwrap();
        assert_eq!(parsed.cmdline.as_deref(), Some("second"));
        assert_eq!(parsed.initrd.as_deref(), Some(&b"second"[..]));
    }

    #[test]
    fn noinitrd_with_an_initrd_is_rejected() {
        let parse = |cmdline: &[u8], initrd: &[u8]| {
            Uki::parse(uki(
                1,
                &[
                    (b".cmdline", cmdline, cmdline.len() as u32),
                    (b".initrd", initrd, initrd.len() as u32),
                ],
            ))
        };
        for cmdline in [
            &b"console=ttyS0 noinitrd"[..],
            b"a=\"x noinitrd\"",
            b"xnoinitrd",
        ] {
            let err = parse(cmdline, b"initrd").unwrap_err().to_string();
            assert!(err.contains("noinitrd"), "unexpected error: {err}");
        }
        // Without an initrd, noinitrd changes nothing.
        assert!(parse(b"console=ttyS0 noinitrd", b"")
            .unwrap()
            .initrd
            .is_none());
        assert!(parse(b"console=ttyS0 nomodeset", b"initrd")
            .unwrap()
            .initrd
            .is_some());
    }

    #[test]
    fn an_all_nul_or_whitespace_cmdline_handling_depends_on_stub_version() {
        // Before 255.0, systemd-stub passes L"" as the load options, 2 bytes that the kernel EFI stub measures.
        let legacy_sdmagic = b"#### LoaderInfo: systemd-stub 252.39-1~deb12u2 ####\0";
        let kernel = pe(1, &[]);
        let legacy_uki = |cmdline: &[u8]| {
            pe(
                0,
                &[
                    (b".sdmagic", legacy_sdmagic, legacy_sdmagic.len() as u32),
                    (b".linux", &kernel, kernel.len() as u32),
                    (b".cmdline", cmdline, cmdline.len() as u32),
                ],
            )
        };
        let parsed = Uki::parse(legacy_uki(b"\0\0\0")).unwrap();
        assert_eq!(parsed.cmdline.as_deref(), Some(""));
        assert_eq!(measure_cmdline(""), measure_sha384(&[0, 0]));

        // From 255.0 on, mangle_stub_cmdline's leading-whitespace loop skips the terminating NUL,
        // so an all-NUL or all-whitespace .cmdline reads adjacent memory and must be rejected.
        for bad in [&b"\0\0\0"[..], b" \t\n "] {
            let err = Uki::parse(uki(1, &[(b".cmdline", bad, bad.len() as u32)]))
                .unwrap_err()
                .to_string();
            assert!(err.contains("mangle_stub_cmdline"), "{bad:?}: {err}");
        }

        // Without VirtualSize, systemd-stub passes no load options regardless of stub version.
        let parsed = Uki::parse(uki(1, &[(b".cmdline", b"", 0)])).unwrap();
        assert!(parsed.cmdline.is_none());
    }

    #[test]
    fn sections_larger_than_the_limit_are_rejected() {
        for name in [&b".initrd"[..], b".cmdline"] {
            let err = Uki::parse(uki(1, &[(name, b"x", u32::MAX)]))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("VirtualSize 0xffffffff"),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn the_kernel_version_is_read_from_the_setup_header() {
        let version = "6.8.0-147-generic (buildd@lcy02-amd64-001) #147-Ubuntu SMP";
        let parsed = Uki::parse(uki_with_kernel(&bzimage(version), &[])).unwrap();
        assert_eq!(parsed.kernel_version.as_deref(), Some(version));
        assert_eq!(parsed.info().kernel_stub_version, "1.0");
        assert_eq!(parsed.info().stub_version, "255.4");
        // A kernel without a setup header, or whose header does not point to a version, has none.
        assert!(kernel_version(&pe(1, &[])).is_none());
        let mut kernel = bzimage(version);
        kernel[0x20e..0x210].fill(0);
        assert!(kernel_version(&kernel).is_none());

        assert_eq!(kernel_measures_into_rtmrs(version), Some(false));
        assert_eq!(kernel_measures_into_rtmrs("6.6.63-velinux"), Some(false));
        assert_eq!(kernel_measures_into_rtmrs("6.9.0"), Some(true));
        assert_eq!(kernel_measures_into_rtmrs("6.12.1 (x)"), Some(true));
        assert_eq!(kernel_measures_into_rtmrs("7.0"), Some(true));
        assert_eq!(kernel_measures_into_rtmrs("6"), None);
        assert_eq!(kernel_measures_into_rtmrs("linux"), None);
    }

    #[test]
    fn measures_a_uki_on_the_boot_disk_of_the_running_td() {
        let dir = tempfile::tempdir().unwrap();
        // GPT header at LBA 1 and 4 partition entries of 128 bytes at LBA 2; entry 0 is used.
        let mut raw = vec![0u8; 512 * 3];
        raw[512..520].copy_from_slice(b"EFI PART");
        raw[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        raw[512 + 80..512 + 84].copy_from_slice(&4u32.to_le_bytes());
        raw[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        raw[1024] = 0xaa;
        let device = dir.path().join("disk.img");
        std::fs::write(&device, &raw).unwrap();
        let disk = BootDisk::Local {
            device: device.to_str().unwrap(),
            root: dir.path().to_str().unwrap(),
        };

        let kernel = bzimage("6.8.0-147-generic");
        let image = uki_with_kernel(
            &kernel,
            &[
                (b".cmdline", b"console=ttyS0\n", 14),
                (b".initrd", b"initrd", 6),
            ],
        );
        let esp = dir.path().join("boot/efi/EFI/BOOT");
        std::fs::create_dir_all(&esp).unwrap();
        std::fs::write(esp.join("BOOTX64.EFI"), &image).unwrap();

        let uki = read(&disk).unwrap();
        let (rtmr1, rtmr2, info) = (uki.rtmr1(&disk, false).unwrap(), uki.rtmr2(), uki.info());
        let expected_rtmr1_log = vec![
            measure_sha384(b"Calling EFI Application from Boot Option"),
            measure_sha384(&[0x00, 0x00, 0x00, 0x00]),
            measure_sha384(&extract_gpt_event_data(&disk).unwrap()),
            authenticode_sha384_hash(&image).unwrap(),
            authenticode_sha384_hash(&kernel).unwrap(),
            measure_sha384(b"Exit Boot Services Invocation"),
            measure_sha384(b"Exit Boot Services Returned with Success"),
        ];
        assert_eq!(rtmr1, measure_log(&expected_rtmr1_log));
        assert_eq!(
            rtmr2,
            measure_log(&[measure_cmdline("console=ttyS0"), measure_sha384(b"initrd")])
        );
        // The wiring above shares the GPT, Authenticode and extend helpers with tdx-measure, so also pin the final values.
        // They were computed independently with Python's hashlib from the bytes this test writes: the GPT event data as UEFI_GPT_DATA from the TCG PC Client PFP spec, the PE images by the steps in "Calculating the PE Image Hash" of the PE/COFF spec, and each register as a SHA-384 extend chain.
        assert_eq!(
            rtmr1,
            hex!("d005f5466c8f28eaf5f0250cd72e7c5a9353cad05a11298f4d84045ce63bd429df7c7de217ad4438d3b2e15a03c9f3bb")
        );
        assert_eq!(
            rtmr2,
            hex!("65c7075860c3437a49c2c220f481410ef5b090b9bae9d7ccf557334ceab1ad5355da0e67670b21d01d2dd4146a156a23")
        );
        let expected_info = UkiInfo {
            stub_version: "255.4".to_string(),
            kernel_stub_version: "1.0".to_string(),
            kernel_version: Some("6.8.0-147-generic".to_string()),
            cmdline: Some("console=ttyS0".to_string()),
            initrd_size: Some(6),
        };
        assert_eq!(info, expected_info);
        assert_eq!(read_info(&disk).unwrap(), expected_info);

        // The kernel measures nothing into RTMR2 without .cmdline and .initrd.
        std::fs::write(esp.join("BOOTX64.EFI"), uki_with_kernel(&kernel, &[])).unwrap();
        assert_eq!(read(&disk).unwrap().rtmr2(), measure_log(&[]));
    }

    #[test]
    fn stub_version_is_read_from_sdmagic() {
        let version = |s: &str| StubVersion::from_sdmagic(s.as_bytes()).map_err(|e| e.to_string());
        let v = |major, minor| Ok(StubVersion { major, minor });
        assert_eq!(
            version("#### LoaderInfo: systemd-stub 252.39-1~deb12u2 ####"),
            v(252, 39)
        );
        assert_eq!(
            version("#### LoaderInfo: systemd-stub 255.4-1ubuntu8.18 ####\0"),
            v(255, 4)
        );
        assert_eq!(version("#### LoaderInfo: systemd-stub 255 ####"), v(255, 0));
        assert_eq!(
            version("#### LoaderInfo: systemd-stub 256~rc1 ####"),
            v(256, 0)
        );
        assert!(version("#### LoaderInfo: systemd-boot 255 ####")
            .unwrap_err()
            .contains("Unexpected .sdmagic"));
        assert!(version("#### LoaderInfo: systemd-stub 255.x ####")
            .unwrap_err()
            .contains("Unexpected systemd-stub version"));
    }

    #[test]
    fn stub_version_mangles_the_cmdline_like_systemd_stub() {
        let cmdline = |s: &str, version: StubVersion| version.mangle_cmdline(s.as_bytes()).unwrap();
        for version in [UBUNTU_STUB, FIRST_TRIMMING_STUB] {
            assert_eq!(cmdline("\t a\x7fb\r\nc  \n", version), "a b  c");
            assert_eq!(
                cmdline("root=/dev/vda1 \u{1F600}x\u{e9}", version),
                "root=/dev/vda1 x\u{e9}"
            );
            for empty_or_ws in ["", "\0", " \n ", "\t\x7f"] {
                let err = version
                    .mangle_cmdline(empty_or_ws.as_bytes())
                    .unwrap_err()
                    .to_string();
                assert!(
                    err.contains("mangle_stub_cmdline"),
                    "{version} {empty_or_ws:?}: {err}"
                );
            }
        }

        // 252.3..=252.5 only turn control characters into spaces without trimming trailing spaces.
        for version in [
            FIRST_SUPPORTED_STUB,
            StubVersion {
                major: 252,
                minor: 5,
            },
        ] {
            assert_eq!(cmdline("\t a\x7fb\r\nc  \n", version), "  a\x7fb  c   ");
            assert_eq!(
                cmdline("root=/dev/vda1 \u{1F600}x\u{e9}", version),
                "root=/dev/vda1 x\u{e9}"
            );
            assert_eq!(cmdline(" \n ", version), "   ");
        }

        // 252.6..255.0 keep leading whitespace and DEL, and trim trailing spaces.
        let pre_255 = StubVersion {
            major: 254,
            minor: 9,
        };
        for version in [FIRST_TRAILING_TRIM_STUB, VELINUX_STUB, pre_255] {
            assert_eq!(cmdline("\t a\x7fb\r\nc  \n", version), "  a\x7fb  c");
            assert_eq!(
                cmdline("root=/dev/vda1 \u{1F600}x\u{e9}", version),
                "root=/dev/vda1 x\u{e9}"
            );
            assert_eq!(cmdline(" \n ", version), "");
        }
    }

    #[test]
    fn the_uki_stub_version_selects_how_the_cmdline_is_mangled() {
        let cmdline = |stub: &[u8]| {
            let sdmagic = [&b"#### LoaderInfo: systemd-stub "[..], stub, b" ####"].concat();
            let kernel = pe(1, &[]);
            let data = pe(
                0,
                &[
                    (b".sdmagic", &sdmagic, sdmagic.len() as u32),
                    (b".linux", &kernel, kernel.len() as u32),
                    (b".cmdline", b" console=ttyS0\n", 15),
                ],
            );
            Uki::parse(data).unwrap().cmdline.unwrap()
        };
        assert_eq!(cmdline(b"252.3"), " console=ttyS0 ");
        assert_eq!(cmdline(b"252.5"), " console=ttyS0 ");
        assert_eq!(cmdline(b"252.6"), " console=ttyS0");
        assert_eq!(cmdline(b"252.39-1~deb12u2"), " console=ttyS0");
        assert_eq!(cmdline(b"253"), " console=ttyS0");
        assert_eq!(cmdline(b"254.5"), " console=ttyS0");
        assert_eq!(cmdline(b"255"), "console=ttyS0");
        assert_eq!(cmdline(b"255.1"), "console=ttyS0");
        assert_eq!(cmdline(b"255.4-1ubuntu8.18"), "console=ttyS0");
    }

    #[test]
    fn rtmr2_matches_a_ukis_cmdline_measured_by_the_kernel() {
        // LoadOptions event of a TD booting a UKI built by ukify with this --cmdline.
        let cmdline = UBUNTU_STUB
            .mangle_cmdline(b"console=tty1 console=ttyS0 root=LABEL=cloudimg-rootfs")
            .unwrap();
        assert_eq!(
            measure_cmdline(&cmdline),
            hex!("4b1567a74ed3432e2c71a6502b1e389c2c772d37b10ba7f08002fddb74768ee7ecd8d00d76caae9f8bf9bc0619163428")
        );
    }

    #[test]
    fn stub_extras_on_the_esp_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let disk = BootDisk::Local {
            device: "",
            root: dir.path().to_str().unwrap(),
        };
        Uki::ensure_no_stub_extras(&disk).unwrap();
        for extra in [
            "boot/efi/EFI/BOOT/BOOTX64.EFI.extra.d",
            "boot/efi/loader/addons",
            "boot/efi/loader/credentials",
        ] {
            let path = dir.path().join(extra);
            std::fs::create_dir_all(&path).unwrap();
            let err = Uki::ensure_no_stub_extras(&disk).unwrap_err().to_string();
            assert!(
                err.contains(&format!("/{extra}")),
                "unexpected error: {err}"
            );
            std::fs::remove_dir(&path).unwrap();
        }
    }

    #[test]
    fn rtmr1_log_replays_a_td_event_log() {
        // Events of a TD booting a UKI with OVMF that measures the separator into RTMR0.
        let log = rtmr1_log(
            true,
            hex!("5d7fe23090f44f45bbb63e63f9ae60d099946cc00bcec7a5cd3863e80912c32f769a62bfe6b29d5852c4d0cddf0211bf").to_vec(),
            hex!("02ba6c74123a88c7fac4ed26f6e5083dbc8dbb904b654a7cc917662fae6f809c774e4024f2969efcd882868d89d8eb42").to_vec(),
            hex!("7c26f0d3ba4a7ffc7e4d8c8f90ed5ca4efb83dbed8030cf14109afe03b644e02c481b427e8fe8e349465db5bef06c79c").to_vec(),
        );
        assert_eq!(log.len(), 6);
        assert_eq!(
            measure_log(&log),
            hex!("deeb70b97fe67faa43088e780c82583d1b969e9254ea8f7dd8ae433036842b1af7483d05473f19e200af517b9e497d4b")
        );
    }

    #[test]
    fn unsigned_trailing_overlay_changes_uki_rtmr1() {
        let dir = tempfile::tempdir().unwrap();
        let mut raw = vec![0u8; 512 * 3];
        raw[512..520].copy_from_slice(b"EFI PART");
        raw[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        raw[512 + 80..512 + 84].copy_from_slice(&4u32.to_le_bytes());
        raw[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        let device = dir.path().join("disk.img");
        std::fs::write(&device, &raw).unwrap();
        let disk = BootDisk::Local {
            device: device.to_str().unwrap(),
            root: dir.path().to_str().unwrap(),
        };

        // Modifying trailing overlay bytes on an unsigned UKI changes RTMR1.
        let kernel = bzimage("6.8.0-147-generic");
        let mut uki_a = uki_with_kernel(&kernel, &[]);
        uki_a.extend_from_slice(b"OVERLAY-A");
        let mut uki_b = uki_with_kernel(&kernel, &[]);
        uki_b.extend_from_slice(b"OVERLAY-B");
        assert_ne!(
            Uki::parse(uki_a).unwrap().rtmr1(&disk, false).unwrap(),
            Uki::parse(uki_b).unwrap().rtmr1(&disk, false).unwrap()
        );

        // Modifying trailing overlay bytes on an unsigned embedded .linux kernel changes RTMR1.
        let mut kernel_a = kernel.clone();
        kernel_a.extend_from_slice(b"KTAIL-A");
        let mut kernel_b = kernel;
        kernel_b.extend_from_slice(b"KTAIL-B");
        assert_ne!(
            Uki::parse(uki_with_kernel(&kernel_a, &[]))
                .unwrap()
                .rtmr1(&disk, false)
                .unwrap(),
            Uki::parse(uki_with_kernel(&kernel_b, &[]))
                .unwrap()
                .rtmr1(&disk, false)
                .unwrap()
        );
    }
}
