/*
 * Copyright (c) 2025 Phala Network
 * Copyright (c) 2025 Tinfoil Inc
 * Copyright (c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
//! This module provides functionality to load ACPI tables for QEMU from files.

use anyhow::{anyhow, bail, Context, Result};
use log::info;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::docker::{
    build_docker_image, run_docker_container, write_build_context, ReadOnlyMount, OVMF_IN_CONTAINER,
};
use crate::qemu_sanitize::{
    adapt_to_host, join_props, sanitize_blockdevs, sanitize_chardev, sanitize_device,
    sanitize_drive, sanitize_machine, sanitize_netdev, sanitize_object, split_props,
    supplied_block_names, vhost_user_chardevs, Host,
};
use crate::util::read_file_data;
use crate::{ImageConfig, Machine, QemuShape};

const LDR_LENGTH: usize = 4096;
/// Container directory the `-acpitable` input files are mounted under.
const ACPITABLE_INPUTS_IN_CONTAINER: &str = "/acpitable-inputs";
const FIXED_STRING_LEN: usize = 56;

pub struct Tables {
    pub tables: Vec<u8>,
    pub rsdp: Vec<u8>,
    pub loader: Vec<u8>,
}

impl Machine<'_> {
    pub fn build_tables(&self) -> Result<Tables> {
        if self.boot_mode.is_direct() && self.create_acpi_table {
            let qemu_version = self
                .qemu_version
                .context("QEMU version not resolved for ACPI generation")?;
            generate_acpi_tables(self.metadata_path, qemu_version)?;
        }

        let acpi_tables = self
            .acpi_tables
            .context("ACPI tables path is required to load ACPI tables")?;
        let tables = read_file_data(acpi_tables)?;

        let rsdp: Vec<u8> = if let Some(rsdp) = self.rsdp.filter(|path| !path.is_empty()) {
            read_file_data(rsdp)?
        } else {
            let (rsdt_offset, _rsdt_csum, _rsdt_len) = find_acpi_table(&tables, "RSDT")?;

            // Generate RSDP
            let mut rsdp = Vec::with_capacity(20);
            rsdp.extend_from_slice(b"RSD PTR "); // Signature
            rsdp.push(0x00); // Checksum placeholder
            rsdp.extend_from_slice(b"BOCHS "); // OEM ID
            rsdp.push(0x00); // Revision
            rsdp.extend_from_slice(&rsdt_offset.to_le_bytes()); // RSDT Address
            rsdp
        };

        let loader: Vec<u8> =
            if let Some(table_loader) = self.table_loader.filter(|path| !path.is_empty()) {
                read_file_data(table_loader)?
            } else {
                derive_table_loader(&tables)?
            };

        Ok(Tables {
            tables,
            rsdp,
            loader,
        })
    }
}

/// `(signature, offset, csum_offset, length)` where `csum_offset` is the byte offset of the table's `Checksum` field (header offset 9).
type AcpiTableEntry = ([u8; 4], u32, u32, u32);

/// Walks the concatenated ACPI tables blob exposed by QEMU via `etc/acpi/tables`
/// and returns one entry per System Description Table found in it, in file order.
fn list_acpi_tables(tables: &[u8]) -> Result<Vec<AcpiTableEntry>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= tables.len() {
        let sig: [u8; 4] = tables[off..off + 4].try_into().unwrap();
        if !sig.iter().all(|b| (32..127).contains(b)) {
            break;
        }
        let len = u32::from_le_bytes(tables[off + 4..off + 8].try_into().unwrap()) as usize;
        if len < 8 || off + len > tables.len() {
            bail!("ACPI table at offset {off:#x} has invalid length {len}");
        }
        out.push((sig, off as u32, (off + 9) as u32, len as u32));
        off += len;
    }
    Ok(out)
}

/// Build the QEMU table-loader blob (`etc/table-loader`) from a concatenated ACPI
/// tables image. The command order mirrors what QEMU's `acpi_build` emits today:
///   Allocate rsdp + Allocate tables
///   AddChecksum DSDT
///   AddPtr FACP→FACS, FACP→DSDT (4-byte), FACP→DSDT (8-byte X_DSDT)
///   AddChecksum FACP
///   AddChecksum {APIC, HPET, MCFG, WAET, ...} in file order
///   AddPtr RSDT→entry_i for each 4-byte entry (one per non-DSDT table)
///   AddChecksum RSDT
///   AddPtr RSDP→RSDT, AddChecksum RSDP
fn derive_table_loader(tables: &[u8]) -> Result<Vec<u8>> {
    const TABLES_FILE: &str = "etc/acpi/tables";
    const RSDP_FILE: &str = "etc/acpi/rsdp";

    let list = list_acpi_tables(tables)?;

    let find = |sig: &str| -> Result<(u32, u32, u32)> {
        list.iter()
            .find(|(s, ..)| s.as_slice() == sig.as_bytes())
            .map(|&(_, off, csum, len)| (off, csum, len))
            .ok_or_else(|| anyhow!("Required ACPI table missing: {sig}"))
    };
    let (dsdt_offset, dsdt_csum, dsdt_len) = find("DSDT")?;
    let (facp_offset, facp_csum, facp_len) = find("FACP")?;
    let (rsdt_offset, rsdt_csum, rsdt_len) = find("RSDT")?;

    let mut loader = TableLoader::new();
    loader.append(LoaderCmd::Allocate {
        file: RSDP_FILE,
        alignment: 16,
        zone: 2,
    });
    loader.append(LoaderCmd::Allocate {
        file: TABLES_FILE,
        alignment: 64,
        zone: 1,
    });
    loader.append(LoaderCmd::AddChecksum {
        file: TABLES_FILE,
        result_offset: dsdt_csum,
        start: dsdt_offset,
        length: dsdt_len,
    });
    for ptr_offset in [36u32, 40] {
        loader.append(LoaderCmd::AddPtr {
            pointer_file: TABLES_FILE,
            pointee_file: TABLES_FILE,
            pointer_offset: facp_offset + ptr_offset,
            pointer_size: 4,
        });
    }
    loader.append(LoaderCmd::AddPtr {
        pointer_file: TABLES_FILE,
        pointee_file: TABLES_FILE,
        pointer_offset: facp_offset + 140,
        pointer_size: 8,
    });
    loader.append(LoaderCmd::AddChecksum {
        file: TABLES_FILE,
        result_offset: facp_csum,
        start: facp_offset,
        length: facp_len,
    });
    // Non-DSDT/FACP/RSDT secondary tables in their file order, e.g. APIC, HPET,
    // MCFG, WAET. FACS lives in the same blob but has no Checksum slot and is
    // wired to FACP via the FIRMWARE_CTRL pointer above, so skip it here.
    for (sig, off, csum, len) in &list {
        if matches!(sig.as_slice(), b"FACS" | b"DSDT" | b"FACP" | b"RSDT") {
            continue;
        }
        loader.append(LoaderCmd::AddChecksum {
            file: TABLES_FILE,
            result_offset: *csum,
            start: *off,
            length: *len,
        });
    }
    // RSDT lists every non-DSDT table; emit one 4-byte AddPtr per entry slot.
    const RSDT_HEADER_LEN: u32 = 36;
    if rsdt_len < RSDT_HEADER_LEN || !(rsdt_len - RSDT_HEADER_LEN).is_multiple_of(4) {
        bail!("Malformed RSDT length: {rsdt_len}");
    }
    let rsdt_entries = (rsdt_len - RSDT_HEADER_LEN) / 4;
    for i in 0..rsdt_entries {
        loader.append(LoaderCmd::AddPtr {
            pointer_file: TABLES_FILE,
            pointee_file: TABLES_FILE,
            pointer_offset: rsdt_offset + RSDT_HEADER_LEN + i * 4,
            pointer_size: 4,
        });
    }
    loader.append(LoaderCmd::AddChecksum {
        file: TABLES_FILE,
        result_offset: rsdt_csum,
        start: rsdt_offset,
        length: rsdt_len,
    });
    loader.append(LoaderCmd::AddPtr {
        pointer_file: RSDP_FILE,
        pointee_file: TABLES_FILE,
        pointer_offset: 16,
        pointer_size: 4,
    });
    loader.append(LoaderCmd::AddChecksum {
        file: RSDP_FILE,
        result_offset: 8,
        start: 0,
        length: 20,
    });

    if loader.buffer.len() < LDR_LENGTH {
        loader.buffer.resize(LDR_LENGTH, 0);
    }
    Ok(loader.buffer)
}

/// An enum to represent the different QEMU loader commands in a type-safe way.
#[derive(Debug)]
enum LoaderCmd<'a> {
    Allocate {
        file: &'a str,
        alignment: u32,
        zone: u8,
    },
    AddPtr {
        pointer_file: &'a str,
        pointee_file: &'a str,
        pointer_offset: u32,
        pointer_size: u8,
    },
    AddChecksum {
        file: &'a str,
        result_offset: u32,
        start: u32,
        length: u32,
    },
}

/// Builder for QEMU-specific loader commands that instruct firmware how to load and patch ACPI tables.
struct TableLoader {
    /// Buffer containing serialized QEMU loader commands
    buffer: Vec<u8>,
}

impl TableLoader {
    fn new() -> Self {
        Self {
            buffer: Vec::with_capacity(LDR_LENGTH),
        }
    }

    /// Appends a fixed-length, null-padded string to the data buffer.
    fn append_fixed_string(data: &mut Vec<u8>, s: &str) {
        let mut s_bytes = s.as_bytes().to_vec();
        s_bytes.resize(FIXED_STRING_LEN, 0);
        data.extend_from_slice(&s_bytes);
    }

    fn append(&mut self, cmd: LoaderCmd) {
        match cmd {
            LoaderCmd::Allocate {
                file,
                alignment,
                zone,
            } => {
                self.buffer.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
                Self::append_fixed_string(&mut self.buffer, file);
                self.buffer.extend_from_slice(&alignment.to_le_bytes());
                self.buffer.push(zone);
                self.buffer.resize(self.buffer.len() + 63, 0); // Padding
            }
            LoaderCmd::AddPtr {
                pointer_file,
                pointee_file,
                pointer_offset,
                pointer_size,
            } => {
                self.buffer.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]);
                Self::append_fixed_string(&mut self.buffer, pointer_file);
                Self::append_fixed_string(&mut self.buffer, pointee_file);
                self.buffer.extend_from_slice(&pointer_offset.to_le_bytes());
                self.buffer.push(pointer_size);
                self.buffer.resize(self.buffer.len() + 7, 0); // Padding
            }
            LoaderCmd::AddChecksum {
                file,
                result_offset,
                start,
                length,
            } => {
                self.buffer.extend_from_slice(&[0x03, 0x00, 0x00, 0x00]);
                Self::append_fixed_string(&mut self.buffer, file);
                self.buffer.extend_from_slice(&result_offset.to_le_bytes());
                self.buffer.extend_from_slice(&start.to_le_bytes());
                self.buffer.extend_from_slice(&length.to_le_bytes());
                self.buffer.resize(self.buffer.len() + 56, 0); // Padding
            }
        }
    }
}

/// Searches for an ACPI table with the given signature and returns its offset,
/// checksum offset, and length.
fn find_acpi_table(tables: &[u8], signature: &str) -> Result<(u32, u32, u32)> {
    if signature.len() != 4 {
        bail!("Signature must be 4 characters long, but got '{signature}'");
    }

    let sig_bytes = signature.as_bytes();

    let mut offset = 0;
    while offset < tables.len() {
        // Ensure there's enough space for a table header
        if offset + 8 > tables.len() {
            bail!("Table not found: {signature}");
        }

        let tbl_sig = &tables[offset..offset + 4];
        let tbl_len_bytes: [u8; 4] = tables[offset + 4..offset + 8].try_into().unwrap();
        let tbl_len = u32::from_le_bytes(tbl_len_bytes) as usize;

        if tbl_sig == sig_bytes {
            // Found the table
            return Ok((offset as u32, (offset + 9) as u32, tbl_len as u32));
        }

        if tbl_len == 0 {
            // Invalid table length, stop searching
            bail!("Found table with zero length at offset {offset}");
        }
        // Move to the next table
        offset += tbl_len;
    }

    bail!("Table not found: {signature}");
}

/// Builds the QEMU command line that the patched in-container QEMU will run to dump `etc/acpi/tables`.
/// When `qemu` is `Some(_)`, the command is built from the block plus the measurement-related core flags, a normalized `-machine` value (`smm=off` / `pic=off` added when absent, rejected when `=on`).
/// When `qemu` is `None`, the script falls back to the Canonical direct-boot defaults so Intel's reference scenario keeps working unchanged.
fn build_qemu_args(qemu: Option<&QemuShape>, cpus: u8, memory: &str) -> Result<Vec<OsString>> {
    let mut args: Vec<OsString> = Vec::new();
    let mut blockdevs = Vec::new();
    let mut removable_chardevs = HashSet::new();
    let push = |args: &mut Vec<OsString>, k: &str, v: &str| {
        args.push(k.into());
        args.push(v.into());
    };

    match qemu {
        Some(q) => {
            push(&mut args, "-accel", &q.accel);
            push(&mut args, "-m", memory);
            push(&mut args, "-smp", &format!("{cpus},maxcpus={cpus}"));
            push(&mut args, "-cpu", &q.cpu);
            args.push("-no-reboot".into());
            args.push("-nodefaults".into());
            push(&mut args, "-vga", "none");
            args.push("-nographic".into());
            push(&mut args, "-bios", OVMF_IN_CONTAINER);
            push(&mut args, "-L", "/usr/share/seabios");
            push(&mut args, "-L", "/usr/lib/ipxe/qemu");

            let (machine, cgs_id) = sanitize_machine(&q.machine)?;
            push(&mut args, "-machine", machine.as_str());

            for v in &q.globals {
                push(&mut args, "-global", v);
            }
            for v in &q.objects {
                if let Some(obj) = sanitize_object(v, cgs_id.as_deref())? {
                    push(&mut args, "-object", &obj);
                }
            }
            for v in &q.numas {
                push(&mut args, "-numa", v);
            }
            for v in &q.acpi_tables {
                push(&mut args, "-acpitable", v);
            }

            let supplied_nodes = supplied_block_names(&q.blockdevs, &q.drives)?;
            let mut devices: Vec<String> = Vec::new();
            for v in &q.devices {
                if let Some(device) =
                    sanitize_device(v, &supplied_nodes, &mut blockdevs, &mut removable_chardevs)?
                {
                    devices.push(device);
                }
            }

            vhost_user_chardevs(&q.netdevs, &mut removable_chardevs)?;
            for v in &q.chardevs {
                // An empty result means the chardev was released by a device rewrite and must not be emitted at all.
                let cdev = sanitize_chardev(v, &removable_chardevs)?;
                if !cdev.is_empty() {
                    push(&mut args, "-chardev", &cdev);
                }
            }
            for v in &q.netdevs {
                push(&mut args, "-netdev", &sanitize_netdev(v)?);
            }

            let sanitized = sanitize_blockdevs(&q.blockdevs, &q.machine)?;
            for v in sanitized.iter().chain(&blockdevs) {
                push(&mut args, "-blockdev", v);
            }

            for v in &q.drives {
                push(&mut args, "-drive", &sanitize_drive(v)?);
            }
            for v in &devices {
                push(&mut args, "-device", v);
            }
            for v in &q.fw_cfg {
                push(&mut args, "-fw_cfg", v);
            }
            if let Some(serial) = &q.serial {
                push(&mut args, "-serial", serial.as_str());
            }
        }
        None => {
            // Canonical direct-boot defaults: minimal args from
            // https://github.com/canonical/tdx/blob/3.3/guest-tools/direct-boot/boot_direct.sh#L54
            push(&mut args, "-accel", "kvm");
            push(&mut args, "-m", memory);
            push(&mut args, "-smp", &cpus.to_string());
            push(&mut args, "-cpu", "host");
            push(
                &mut args,
                "-machine",
                "q35,kernel-irqchip=split,hpet=off,smm=off,pic=off",
            );
            push(&mut args, "-bios", OVMF_IN_CONTAINER);
            args.push("-nographic".into());
            args.push("-nodefaults".into());
            push(&mut args, "-serial", "stdio");
        }
    }
    Ok(args)
}

/// Resolves a metadata-relative path against `metadata_path`'s parent.
fn resolve_metadata_path(metadata_path: &Path, path: &str) -> PathBuf {
    metadata_path.parent().unwrap_or(Path::new(".")).join(path)
}

/// Parses `boot_config.memory` and formats it as an explicit byte-suffixed `-m` argument for QEMU.
fn format_qemu_memory_arg(raw: &str) -> Result<String> {
    let bytes = crate::parse_memory_size(raw)
        .with_context(|| format!("Invalid boot_config.memory ({raw})"))?;
    Ok(format!("{bytes}B"))
}

/// Points the files an `-acpitable` reads at the container paths they will be mounted under.
/// Both `file=` and `data=` name host files, as a `:`-separated list, which QEMU opens inside the container.
/// Each file is resolved like the other metadata paths and returned with its container path, for a read-only mount.
fn stage_acpitable_inputs(
    acpi_tables: &[String],
    metadata_path: &Path,
) -> Result<(Vec<String>, Vec<ReadOnlyMount>)> {
    let mut mounts = Vec::new();
    let mut tables = Vec::with_capacity(acpi_tables.len());
    for spec in acpi_tables {
        let mut props = Vec::new();
        for prop in split_props(spec) {
            let Some((key @ ("file" | "data"), paths)) = prop.split_once('=') else {
                props.push(prop);
                continue;
            };
            let mut staged = Vec::new();
            for path in paths.split(':') {
                let host = resolve_metadata_path(metadata_path, path)
                    .canonicalize()
                    .with_context(|| format!("-acpitable {key}= input not found: {path}"))?;
                let name = host.file_name().and_then(OsStr::to_str).unwrap_or("table");
                let container = format!("{ACPITABLE_INPUTS_IN_CONTAINER}/{}-{name}", mounts.len());
                staged.push(container.clone());
                mounts.push((host, container));
            }
            props.push(format!("{key}={}", staged.join(":")));
        }
        tables.push(join_props(props));
    }
    Ok((tables, mounts))
}

/// Generates ACPI tables for direct boot by building and running a
/// patched-QEMU Docker container. The patched QEMU writes the
/// `etc/acpi/tables` blob it would have exposed via fw_cfg to
/// `boot_config.acpi_tables` and exits before TD entry.
/// `qemu_version` is an official QEMU release (e.g. `10.2.1`) built from the upstream tarball.
pub fn generate_acpi_tables(metadata_path: &Path, qemu_version: &str) -> Result<()> {
    let raw_metadata = fs_err::read_to_string(metadata_path)
        .context("Failed to read metadata.json for ACPI generation")?;
    let image_config: ImageConfig = serde_json::from_str(&raw_metadata)
        .context("Failed to parse metadata.json for ACPI generation")?;
    let boot_config = image_config
        .boot_config
        .as_ref()
        .context("boot_config is required to generate ACPI tables")?;
    let cpus = image_config.cpu_count()?;
    let memory_raw = boot_config
        .memory
        .as_deref()
        .filter(|memory| !memory.is_empty())
        .context("boot_config.memory is required to generate ACPI tables")?;
    let qemu_memory = format_qemu_memory_arg(memory_raw)?;
    let bios_path = boot_config
        .bios
        .as_deref()
        .filter(|path| !path.is_empty())
        .context("boot_config.bios is required to generate ACPI tables")?;
    let acpi_tables = boot_config
        .acpi_tables
        .as_deref()
        .filter(|path| !path.is_empty())
        .context("boot_config.acpi_tables is required to generate ACPI tables")?;
    let bios = resolve_metadata_path(metadata_path, bios_path)
        .canonicalize()
        .with_context(|| format!("Failed to resolve BIOS path: {bios_path}"))?;
    let acpi_tables_target = resolve_metadata_path(metadata_path, acpi_tables);
    let acpi_tables_dir = acpi_tables_target.parent().with_context(|| {
        format!(
            "acpi_tables has no parent dir: {}",
            acpi_tables_target.display()
        )
    })?;
    fs_err::create_dir_all(acpi_tables_dir)?;
    let acpi_tables_name = acpi_tables_target
        .file_name()
        .and_then(OsStr::to_str)
        .context("acpi_tables path must end with a filename")?;
    info!(
        "ACPI gen config: cpus={}, memory={}, bios={}, target={}",
        cpus,
        qemu_memory,
        bios.display(),
        acpi_tables_target.display()
    );

    // The QEMU arguments are validated before the image is built, so a metadata error surfaces before a multi-minute build.
    let (qemu, acpitable_inputs) = match &boot_config.qemu {
        Some(q) => {
            let (acpi_tables, mounts) = stage_acpitable_inputs(&q.acpi_tables, metadata_path)?;
            let staged = QemuShape {
                acpi_tables,
                ..q.clone()
            };
            (Some(adapt_to_host(&staged, &Host::detect())?), mounts)
        }
        None => (None, Vec::new()),
    };
    let qemu_args = build_qemu_args(qemu.as_ref(), cpus, &qemu_memory)?;
    if let (Some(requested), Some(q)) = (&boot_config.qemu, &qemu) {
        // The effective value is what QEMU actually receives.
        // It determines the ACPI tables used for measurement.
        let effective_machine = qemu_args
            .iter()
            .zip(qemu_args.iter().skip(1))
            .find(|(k, _)| *k == "-machine")
            .map(|(_, v)| v.to_string_lossy());
        info!(
            "QEMU config: requested_machine='{}', effective_machine='{}', cpu='{}', accel='{}'",
            requested.machine,
            effective_machine.as_deref().unwrap_or("?"),
            q.cpu,
            q.accel,
        );
    }

    // Stage the Dockerfile and QEMU release key into a temp build context so `docker build` finds them.
    let build_ctx = tempfile::tempdir().context("Failed to create docker build context")?;
    write_build_context(build_ctx.path())?;
    build_docker_image(build_ctx.path(), qemu_version, acpi_tables_name)?;

    // Bind-mounted output dir must be writable by the container's non-root `qemu-user`.
    use std::os::unix::fs::PermissionsExt;
    let output_dir = tempfile::tempdir().context("Failed to create ACPI output dir")?;
    fs_err::set_permissions(output_dir.path(), std::fs::Permissions::from_mode(0o777))?;

    // The canonical direct-boot defaults always use KVM.
    let need_kvm = qemu.as_ref().map(|q| q.accel == "kvm").unwrap_or(true);
    let need_vhost_vsock = boot_config.qemu.is_some();

    run_docker_container(
        &bios,
        output_dir.path(),
        &acpitable_inputs,
        &qemu_args,
        need_kvm,
        need_vhost_vsock,
    )?;

    // Move the produced ACPI tables into place; `fs::copy` would inherit the
    // container's restrictive 0600 from the source, so widen to 0644 after.
    let produced = output_dir.path().join(acpi_tables_name);
    if !produced.exists() {
        bail!(
            "ACPI tables not found in container output: {}",
            produced.display()
        );
    }
    fs_err::copy(&produced, &acpi_tables_target)?;
    fs_err::set_permissions(&acpi_tables_target, std::fs::Permissions::from_mode(0o644))?;
    info!("ACPI tables written to: {}", acpi_tables_target.display());

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds an 8-byte ACPI table header with the given signature and length.
    /// Body bytes (if any) are caller-appended.
    fn header(sig: &[u8; 4], len: u32) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(sig);
        h.extend_from_slice(&len.to_le_bytes());
        h
    }

    /// Concatenates a list of (sig, padded_body_len) into a blob shaped like
    /// `etc/acpi/tables`. Each entry becomes `<8-byte header><(len-8) zeros>`.
    fn build_blob(tables: &[(&[u8; 4], u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(sig, len) in tables {
            out.extend(header(sig, len));
            out.resize(out.len() + (len as usize - 8), 0);
        }
        out
    }

    #[test]
    fn find_acpi_table_returns_offsets_and_csum_for_each_table() {
        // Minimal Canonical-defaults table set, no HPET; 4-entry RSDT (len=36+16).
        let blob = build_blob(&[
            (b"FACS", 64),
            (b"DSDT", 200),
            (b"FACP", 244),
            (b"APIC", 144),
            (b"MCFG", 60),
            (b"WAET", 40),
            (b"RSDT", 52),
        ]);

        // Spot-check three tables. csum is the offset of the table's
        // 9th byte (header layout: 4-byte sig, 4-byte length, 1-byte revision,
        // 1-byte checksum -> checksum lives at offset+9).
        let (off, csum, len) = find_acpi_table(&blob, "DSDT").unwrap();
        assert_eq!(off, 64);
        assert_eq!(csum, 73);
        assert_eq!(len, 200);

        let (off, _, len) = find_acpi_table(&blob, "FACP").unwrap();
        assert_eq!(off, 264);
        assert_eq!(len, 244);

        let (off, _, _) = find_acpi_table(&blob, "RSDT").unwrap();
        assert_eq!(off, 64 + 200 + 244 + 144 + 60 + 40); // = 752
    }

    #[test]
    fn list_acpi_tables_walks_blob_and_stops_at_padding() {
        let blob = build_blob(&[(b"FACS", 64), (b"DSDT", 100), (b"FACP", 244), (b"RSDT", 40)]);
        let list = list_acpi_tables(&blob).unwrap();
        let sigs: Vec<&[u8]> = list.iter().map(|(s, ..)| s.as_slice()).collect();
        assert_eq!(sigs, [b"FACS".as_slice(), b"DSDT", b"FACP", b"RSDT"]);

        // Padding region (zeros) after the last table must terminate the walk,
        // not be treated as a malformed table.
        let mut blob_padded = blob.clone();
        blob_padded.resize(blob.len() + 4096, 0);
        let list2 = list_acpi_tables(&blob_padded).unwrap();
        assert_eq!(list2.len(), 4);
    }

    /// Decodes one 128-byte QEMU loader command, returning a tuple shaped like
    /// (cmd_type, file_or_ptr_file, optional_pointee_file, payload_u32s).
    /// Used to assert the byte layout of `derive_table_loader` without re-
    /// implementing the encoder.
    fn decode_loader_cmd(cmd: &[u8]) -> (u32, String, Option<String>, Vec<u32>) {
        assert_eq!(cmd.len(), 128);
        let kind = u32::from_le_bytes(cmd[0..4].try_into().unwrap());
        let read_str = |off: usize| -> String {
            let s = &cmd[off..off + FIXED_STRING_LEN];
            let end = s.iter().position(|b| *b == 0).unwrap_or(s.len());
            std::str::from_utf8(&s[..end]).unwrap().to_string()
        };
        match kind {
            // Allocate: file + alignment + zone
            1 => {
                let file = read_str(4);
                let align = u32::from_le_bytes(cmd[60..64].try_into().unwrap());
                let zone = cmd[64] as u32;
                (1, file, None, vec![align, zone])
            }
            // AddPtr: pointer_file + pointee_file + offset + size
            2 => {
                let ptr_file = read_str(4);
                let ptee_file = read_str(60);
                let ptr_off = u32::from_le_bytes(cmd[116..120].try_into().unwrap());
                let ptr_size = cmd[120] as u32;
                (2, ptr_file, Some(ptee_file), vec![ptr_off, ptr_size])
            }
            // AddChecksum: file + result_offset + start + length
            3 => {
                let file = read_str(4);
                let result = u32::from_le_bytes(cmd[60..64].try_into().unwrap());
                let start = u32::from_le_bytes(cmd[64..68].try_into().unwrap());
                let length = u32::from_le_bytes(cmd[68..72].try_into().unwrap());
                (3, file, None, vec![result, start, length])
            }
            other => panic!("unknown loader cmd type {other}"),
        }
    }

    fn split_cmds(loader: &[u8]) -> Vec<&[u8]> {
        assert!(loader.len() >= LDR_LENGTH);
        loader
            .as_chunks::<128>()
            .0
            .iter()
            .take_while(|chunk| u32::from_le_bytes(chunk[0..4].try_into().unwrap()) != 0)
            .map(|chunk| chunk.as_slice())
            .collect()
    }

    #[test]
    fn derive_table_loader_emits_canonical_no_hpet_layout() {
        let blob = build_blob(&[
            (b"FACS", 64),
            (b"DSDT", 100),
            (b"FACP", 244),
            (b"APIC", 144),
            (b"MCFG", 60),
            (b"WAET", 40),
            (b"RSDT", 52), // header (36) + 4 × 4-byte entries
        ]);
        let loader = derive_table_loader(&blob).unwrap();
        let cmds: Vec<_> = split_cmds(&loader)
            .into_iter()
            .map(decode_loader_cmd)
            .collect();

        // Expected command sequence per the docstring on derive_table_loader.
        // Allocate rsdp + Allocate tables + AddChecksum DSDT + 3×AddPtr FACP + AddChecksum FACP
        // + AddChecksum APIC + AddChecksum MCFG + AddChecksum WAET + 4×AddPtr RSDT
        // + AddChecksum RSDT + AddPtr RSDP + AddChecksum RSDP = 17 commands.
        assert_eq!(cmds.len(), 17);
        assert_eq!(cmds[0].0, 1); // Allocate
        assert_eq!(cmds[0].1, "etc/acpi/rsdp");
        assert_eq!(cmds[1].0, 1);
        assert_eq!(cmds[1].1, "etc/acpi/tables");
        assert_eq!(cmds[2].0, 3); // AddChecksum DSDT
        assert_eq!(cmds[2].3, vec![64 + 9, 64, 100]);

        // 3 AddPtr at facp+36, facp+40, facp+140 (offsets relative to the
        // FACP base in the concatenated blob)
        let facp_off = 64 + 100;
        for (i, &expected_off) in [36u32, 40, 140].iter().enumerate() {
            let cmd = &cmds[3 + i];
            assert_eq!(cmd.0, 2);
            assert_eq!(cmd.3[0], facp_off + expected_off);
        }
        // 4 RSDT pointers (no HPET) at rsdt+36/+40/+44/+48
        let rsdt_off = 64 + 100 + 244 + 144 + 60 + 40;
        for (i, expected_off) in (36u32..36 + 4 * 4).step_by(4).enumerate() {
            let cmd = &cmds[10 + i];
            assert_eq!(cmd.0, 2);
            assert_eq!(cmd.3[0], rsdt_off + expected_off);
        }
        // RSDT checksum, then the final RSDP wiring + checksum.
        assert_eq!(cmds[14].0, 3); // AddChecksum RSDT
        assert_eq!(cmds[14].1, "etc/acpi/tables");
        assert_eq!(cmds[15].0, 2); // AddPtr rsdp+16 -> tables
        assert_eq!(cmds[15].1, "etc/acpi/rsdp");
        assert_eq!(cmds[15].3, vec![16, 4]);
        assert_eq!(cmds[16].0, 3); // AddChecksum rsdp
        assert_eq!(cmds[16].1, "etc/acpi/rsdp");
        assert_eq!(cmds[16].3, vec![8, 0, 20]);

        // Buffer must be padded to LDR_LENGTH (4096).
        assert_eq!(loader.len(), LDR_LENGTH);
    }

    #[test]
    fn derive_table_loader_with_hpet_adds_an_extra_addchecksum_and_rsdt_ptr() {
        // Same shape with HPET in the mix. RSDT now has 5 entries (FACP, APIC,
        // HPET, MCFG, WAET) so length = 36 + 5*4 = 56. Regression case for the
        // pre-rewrite code that hardcoded 4 RSDT entries.
        let blob = build_blob(&[
            (b"FACS", 64),
            (b"DSDT", 100),
            (b"FACP", 244),
            (b"APIC", 144),
            (b"HPET", 56),
            (b"MCFG", 60),
            (b"WAET", 40),
            (b"RSDT", 56),
        ]);
        let loader = derive_table_loader(&blob).unwrap();
        let cmds: Vec<_> = split_cmds(&loader)
            .into_iter()
            .map(decode_loader_cmd)
            .collect();

        // 17 + 2 commands now: one extra AddChecksum HPET + one extra AddPtr RSDT entry.
        assert_eq!(cmds.len(), 19);
        // Count AddChecksums in `etc/acpi/tables` (i.e. tables blob, not rsdp).
        let checksum_tables: Vec<_> = cmds
            .iter()
            .filter(|c| c.0 == 3 && c.1 == "etc/acpi/tables")
            .collect();
        // DSDT + FACP + APIC + HPET + MCFG + WAET + RSDT = 7
        assert_eq!(checksum_tables.len(), 7);
        // Count RSDT-entry AddPtrs (5 vs the 4 the old code emitted).
        let rsdt_off = 64 + 100 + 244 + 144 + 56 + 60 + 40;
        let rsdt_ptrs: Vec<_> = cmds
            .iter()
            .filter(|c| {
                c.0 == 2
                    && c.1 == "etc/acpi/tables"
                    && c.3[0] >= rsdt_off + 36
                    && c.3[0] < rsdt_off + 36 + 5 * 4
            })
            .collect();
        assert_eq!(rsdt_ptrs.len(), 5);
    }

    #[test]
    fn build_qemu_args_canonical_fallback_matches_dstack_reference() {
        // Canonical direct-boot args from the upstream `dstack`-derived flow.
        // Pinned because the Canonical-defaults scenario depends on this exact order.
        let args = build_qemu_args(None, 4, "2048M").unwrap();
        let expected: Vec<&str> = vec![
            "-accel",
            "kvm",
            "-m",
            "2048M",
            "-smp",
            "4",
            "-cpu",
            "host",
            "-machine",
            "q35,kernel-irqchip=split,hpet=off,smm=off,pic=off",
            "-bios",
            OVMF_IN_CONTAINER,
            "-nographic",
            "-nodefaults",
            "-serial",
            "stdio",
        ];
        let got: Vec<&str> = args.iter().map(|s| s.to_str().unwrap()).collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn build_qemu_args_qemu_block_passes_fields_verbatim_and_in_documented_order() {
        // Driven through the public metadata.json contract so JSON field-name and `#[serde(default)]` regressions are caught alongside flag-mapping and ordering regressions.
        // Every backend here is already container-safe, so each value must survive verbatim.
        let config: ImageConfig = serde_json::from_str(
            r#"{
            "boot_config": {
                "cpus": 8,
                "memory": "16384M",
                "bios": "OVMF.fd",
                "acpi_tables": "tables.bin",
                "qemu": {
                    "machine": "q35,kernel_irqchip=split,smm=off,pic=off",
                    "cpu": "Skylake-Server,phys-bits=46",
                    "accel": "tcg",
                    "globals": ["q35-pcihost.pci-hole64-size=4096G"],
                    "objects": ["memory-backend-ram,id=mem0,size=16384M"],
                    "numas": ["node,nodeid=0,cpus=0-3"],
                    "acpi_tables": ["sig=SSDT,data=foo"],
                    "chardevs": ["null,id=char0"],
                    "netdevs": ["hubport,id=net0,hubid=0"],
                    "blockdevs": ["node-name=root,driver=null-co,size=1G"],
                    "drives": ["driver=null-co,if=none,id=drive0"],
                    "devices": [
                        "e1000,netdev=net0,bus=pcie.0,addr=0x2,romfile=",
                        "virtio-rng-pci"
                    ],
                    "fw_cfg": ["name=opt/ovmf/X-PciMmio64Mb,string=262144"],
                    "serial": "stdio"
                }
            }
        }"#,
        )
        .unwrap();
        let boot_config = config.boot_config.unwrap();
        let args = build_qemu_args(
            boot_config.qemu.as_ref(),
            boot_config.cpus.unwrap(),
            boot_config.memory.as_deref().unwrap(),
        )
        .unwrap()
        .into_iter()
        .map(|s| s.into_string().unwrap())
        .collect::<Vec<_>>();

        // Core flags first, then -machine, then the user lists in emission order: -global / -object / -numa / -acpitable / -chardev / -netdev / -blockdev / -drive / -device / -fw_cfg / -serial.
        assert_eq!(
            args,
            vec![
                "-accel",
                "tcg",
                "-m",
                "16384M",
                "-smp",
                "8,maxcpus=8",
                "-cpu",
                "Skylake-Server,phys-bits=46",
                "-no-reboot",
                "-nodefaults",
                "-vga",
                "none",
                "-nographic",
                "-bios",
                OVMF_IN_CONTAINER,
                "-L",
                "/usr/share/seabios",
                "-L",
                "/usr/lib/ipxe/qemu",
                "-machine",
                "q35,kernel_irqchip=split,smm=off,pic=off",
                "-global",
                "q35-pcihost.pci-hole64-size=4096G",
                "-object",
                "memory-backend-ram,id=mem0,size=16384M",
                "-numa",
                "node,nodeid=0,cpus=0-3",
                "-acpitable",
                "sig=SSDT,data=foo",
                "-chardev",
                "null,id=char0",
                // Every netdev collapses to a restricted user one, since no backend shapes the tables.
                "-netdev",
                "user,id=net0,restrict=on",
                "-blockdev",
                "driver=null-co,node-name=root",
                "-drive",
                "driver=null-co,if=none,id=drive0",
                "-device",
                "e1000,netdev=net0,bus=pcie.0,addr=0x2,romfile=",
                "-device",
                "virtio-rng-pci",
                "-fw_cfg",
                "name=opt/ovmf/X-PciMmio64Mb,string=262144",
                "-serial",
                "stdio",
            ]
        );
    }

    #[test]
    fn build_qemu_args_normalizes_machine_appending_smm_and_pic_off() {
        let shape = QemuShape {
            machine: "q35,kernel_irqchip=split,memory-backend=mem0".into(),
            cpu: "host".into(),
            accel: "kvm".into(),
            globals: vec![],
            objects: vec![],
            numas: vec![],
            acpi_tables: vec![],
            chardevs: vec![],
            blockdevs: vec![],
            drives: vec![],
            netdevs: vec![],
            devices: vec![],
            fw_cfg: vec![],
            serial: Some("stdio".to_string()),
        };
        let args = build_qemu_args(Some(&shape), 4, "8192M")
            .unwrap()
            .into_iter()
            .map(|s| s.into_string().unwrap())
            .collect::<Vec<_>>();

        // smm=off and pic=off must be appended to the machine value.
        let machine_arg = args
            .iter()
            .zip(args.iter().skip(1))
            .find(|(k, _)| k.as_str() == "-machine")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert_eq!(
            machine_arg,
            "q35,kernel_irqchip=split,memory-backend=mem0,smm=off,pic=off"
        );
    }

    #[test]
    fn build_qemu_args_does_not_duplicate_existing_smm_or_pic() {
        let shape = QemuShape {
            machine: "q35,smm=off,pic=off".into(),
            cpu: "host".into(),
            accel: "kvm".into(),
            globals: vec![],
            objects: vec![],
            numas: vec![],
            acpi_tables: vec![],
            chardevs: vec![],
            blockdevs: vec![],
            drives: vec![],
            netdevs: vec![],
            devices: vec![],
            fw_cfg: vec![],
            serial: Some("stdio".to_string()),
        };
        let args = build_qemu_args(Some(&shape), 2, "4096M")
            .unwrap()
            .into_iter()
            .map(|s| s.into_string().unwrap())
            .collect::<Vec<_>>();

        // smm=off and pic=off are already present — must not be duplicated.
        let machine_arg = args
            .iter()
            .zip(args.iter().skip(1))
            .find(|(k, _)| k.as_str() == "-machine")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert_eq!(machine_arg, "q35,smm=off,pic=off");
    }

    #[test]
    fn build_qemu_args_errors_on_smm_on_or_pic_on() {
        // QEMU uses last-wins semantics, so duplicates where the last value is =on must also error.
        for machine in [
            "q35,smm=on",
            "q35,pic=on",
            "q35,smm=on,pic=on",
            "q35,smm=off,smm=on",
            "q35,pic=off,pic=on",
        ] {
            let shape = QemuShape {
                machine: machine.into(),
                cpu: "host".into(),
                accel: "kvm".into(),
                globals: vec![],
                objects: vec![],
                numas: vec![],
                acpi_tables: vec![],
                chardevs: vec![],
                blockdevs: vec![],
                drives: vec![],
                netdevs: vec![],
                devices: vec![],
                fw_cfg: vec![],
                serial: Some("stdio".to_string()),
            };
            assert!(
                build_qemu_args(Some(&shape), 2, "4096M").is_err(),
                "expected error for machine={machine}"
            );
        }
    }

    #[test]
    fn build_qemu_args_smm_pic_last_wins_off_is_accepted() {
        // Duplicates where the last value is =off should succeed (QEMU last-wins).
        for machine in ["q35,smm=on,smm=off", "q35,pic=on,pic=off"] {
            let shape = QemuShape {
                machine: machine.into(),
                cpu: "host".into(),
                accel: "kvm".into(),
                globals: vec![],
                objects: vec![],
                numas: vec![],
                acpi_tables: vec![],
                chardevs: vec![],
                blockdevs: vec![],
                drives: vec![],
                netdevs: vec![],
                devices: vec![],
                fw_cfg: vec![],
                serial: Some("stdio".to_string()),
            };
            assert!(
                build_qemu_args(Some(&shape), 2, "4096M").is_ok(),
                "expected success for machine={machine}"
            );
        }
    }

    #[test]
    fn build_qemu_args_handles_trailing_comma_and_empty_machine() {
        // Trailing comma: should not produce a double comma.
        let shape = QemuShape {
            machine: "q35,".into(),
            cpu: "host".into(),
            accel: "kvm".into(),
            globals: vec![],
            objects: vec![],
            numas: vec![],
            acpi_tables: vec![],
            chardevs: vec![],
            blockdevs: vec![],
            drives: vec![],
            netdevs: vec![],
            devices: vec![],
            fw_cfg: vec![],
            serial: Some("stdio".to_string()),
        };
        let args = build_qemu_args(Some(&shape), 2, "4096M")
            .unwrap()
            .into_iter()
            .map(|s| s.into_string().unwrap())
            .collect::<Vec<_>>();
        let machine_arg = args
            .iter()
            .zip(args.iter().skip(1))
            .find(|(k, _)| k.as_str() == "-machine")
            .map(|(_, v)| v.as_str())
            .unwrap();
        // Trailing comma means no extra comma inserted before smm=off.
        assert_eq!(machine_arg, "q35,smm=off,pic=off");
        assert!(!machine_arg.contains(",,"));

        // Empty machine string: appends defaults without a leading comma.
        let shape_empty = QemuShape {
            machine: "".into(),
            cpu: "host".into(),
            accel: "kvm".into(),
            globals: vec![],
            objects: vec![],
            numas: vec![],
            acpi_tables: vec![],
            chardevs: vec![],
            blockdevs: vec![],
            drives: vec![],
            netdevs: vec![],
            devices: vec![],
            fw_cfg: vec![],
            serial: Some("stdio".to_string()),
        };
        let args = build_qemu_args(Some(&shape_empty), 2, "4096M")
            .unwrap()
            .into_iter()
            .map(|s| s.into_string().unwrap())
            .collect::<Vec<_>>();
        let machine_arg = args
            .iter()
            .zip(args.iter().skip(1))
            .find(|(k, _)| k.as_str() == "-machine")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert_eq!(machine_arg, "smm=off,pic=off");
    }

    #[test]
    fn qemu_shape_rejects_non_stdio_serial_at_deserialization() {
        // Only "-serial stdio" is supported for now; other chardevs are rejected by serde until a future release adds support for them.
        let json = r#"{"machine": "q35", "serial": "chardev:serial0"}"#;
        assert!(serde_json::from_str::<QemuShape>(json).is_err());
    }

    #[test]
    fn qemu_shape_serial_defaults_to_none() {
        let json = r#"{"machine": "q35"}"#;
        let shape: QemuShape = serde_json::from_str(json).unwrap();
        assert_eq!(shape.serial, None);
    }

    #[test]
    fn build_qemu_args_omits_serial_flag_when_not_provided() {
        let shape = QemuShape {
            machine: "q35".into(),
            cpu: "host".into(),
            accel: "kvm".into(),
            globals: vec![],
            objects: vec![],
            numas: vec![],
            acpi_tables: vec![],
            chardevs: vec![],
            blockdevs: vec![],
            drives: vec![],
            netdevs: vec![],
            devices: vec![],
            fw_cfg: vec![],
            serial: None,
        };
        let args = build_qemu_args(Some(&shape), 2, "4096M")
            .unwrap()
            .into_iter()
            .map(|s| s.into_string().unwrap())
            .collect::<Vec<_>>();
        assert!(!args.iter().any(|a| a == "-serial"));
    }

    #[test]
    fn format_qemu_memory_arg_parses_and_normalizes_memory_sizes() {
        assert_eq!(format_qemu_memory_arg("2G").unwrap(), "2147483648B");
        assert_eq!(format_qemu_memory_arg("0xb0000000").unwrap(), "2952790016B");
        assert_eq!(format_qemu_memory_arg("1024B").unwrap(), "1024B");
        assert!(format_qemu_memory_arg("2048").is_err());
        assert!(format_qemu_memory_arg("").is_err());
    }

    #[test]
    fn build_qemu_args_rewrites_host_backends_and_keeps_frontend_order() {
        // End-to-end lock-in of the container-safety rewrites, driven through the public metadata.json contract.
        // A production-style shape with a host `vhost-user` netdev + `socket` chardev, plus a container-safe drive/blockdev the user authored themselves.
        let config: ImageConfig = serde_json::from_str(
            r#"{
            "boot_config": {
                "cpus": 4,
                "memory": "8G",
                "bios": "OVMF.fd",
                "acpi_tables": "tables.bin",
                "qemu": {
                    "machine": "q35",
                    "cpu": "host",
                    "accel": "kvm",
                    "objects": ["memory-backend-ram,id=mem0,size=8G"],
                    "numas": [
                        "node,nodeid=0,cpus=0-1",
                        "node,nodeid=1,cpus=2-3"
                    ],
                    "acpi_tables": ["sig=SSDT,data=foo"],
                    "chardevs": ["socket,id=char0,path=/tmp/qemu.sock,server=on,wait=off"],
                    "netdevs": ["vhost-user,chardev=char0,id=net0"],
                    "blockdevs": ["node-name=root,driver=null-co,size=1G"],
                    "drives": ["driver=null-co,if=none,id=drive0"],
                    "devices": [
                        "virtio-net-pci,netdev=net0",
                        "virtio-blk,drive=drive0"
                    ]
                }
            }
        }"#,
        )
        .unwrap();
        let boot_config = config.boot_config.unwrap();
        let args = build_qemu_args(
            boot_config.qemu.as_ref(),
            boot_config.cpus.unwrap(),
            boot_config.memory.as_deref().unwrap(),
        )
        .unwrap()
        .into_iter()
        .map(|s| s.into_string().unwrap())
        .collect::<Vec<_>>();

        assert_eq!(
            args,
            vec![
                "-accel",
                "kvm",
                "-m",
                "8G",
                "-smp",
                "4,maxcpus=4",
                "-cpu",
                "host",
                "-no-reboot",
                "-nodefaults",
                "-vga",
                "none",
                "-nographic",
                "-bios",
                OVMF_IN_CONTAINER,
                "-L",
                "/usr/share/seabios",
                "-L",
                "/usr/lib/ipxe/qemu",
                // `q35` gains `smm=off` (no confidential-guest-support in the dumper).
                "-machine",
                "q35,smm=off,pic=off",
                "-object",
                "memory-backend-ram,id=mem0,size=8G",
                "-numa",
                "node,nodeid=0,cpus=0-1",
                "-numa",
                "node,nodeid=1,cpus=2-3",
                "-acpitable",
                "sig=SSDT,data=foo",
                // The host `socket` chardev is dropped entirely: only the netdev referenced it, and the netdev is now a self-contained `user`. vhost-user netdev dropped, replaced by self-contained SLIRP so the referencing `virtio-net-pci,netdev=net0` still resolves.
                "-netdev",
                "user,id=net0,restrict=on",
                "-blockdev",
                "driver=null-co,node-name=root",
                "-drive",
                "driver=null-co,if=none,id=drive0",
                "-device",
                "virtio-net-pci,netdev=net0",
                "-device",
                "virtio-blk,drive=drive0",
            ]
        );
    }

    #[test]
    fn stage_acpitable_inputs_mounts_every_table_file_read_only() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["ssdt.aml", "a.dat", "b.dat"] {
            fs_err::write(dir.path().join(name), b"x").unwrap();
        }
        let metadata = dir.path().join("metadata.json");

        let (tables, mounts) = stage_acpitable_inputs(
            &[
                "sig=SSDT,file=ssdt.aml".to_string(),
                "sig=OEM1,oem_id=X,data=a.dat:b.dat".to_string(),
                "sig=OEM2,rev=1".to_string(),
            ],
            &metadata,
        )
        .unwrap();

        // Both `file=` and `data=` name host files, so every path in either list is rewritten to its mount point.
        assert_eq!(
            tables,
            vec![
                "sig=SSDT,file=/acpitable-inputs/0-ssdt.aml",
                "sig=OEM1,oem_id=X,data=/acpitable-inputs/1-a.dat:/acpitable-inputs/2-b.dat",
                "sig=OEM2,rev=1",
            ]
        );
        let host = |name: &str| dir.path().canonicalize().unwrap().join(name);
        assert_eq!(
            mounts,
            vec![
                (host("ssdt.aml"), "/acpitable-inputs/0-ssdt.aml".to_string()),
                (host("a.dat"), "/acpitable-inputs/1-a.dat".to_string()),
                (host("b.dat"), "/acpitable-inputs/2-b.dat".to_string()),
            ]
        );

        // A missing table file is reported here, not by QEMU inside the container.
        let err = stage_acpitable_inputs(&["file=missing.aml".to_string()], &metadata)
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing.aml"), "unexpected error: {err}");
    }

    #[test]
    fn build_qemu_args_substitutes_host_image_backends_for_container_safe_ones() {
        // Regression cover for the reported failure mode: a metadata block copied verbatim from a real launch references host images, which the dumper container cannot open ("Could not open '...': No such file or directory").
        // Topology must survive; only the backings are swapped.
        let config: ImageConfig = serde_json::from_str(
            r#"{
            "boot_config": {
                "cpus": 4,
                "memory": "16G",
                "bios": "OVMF.fd",
                "acpi_tables": "tables.bin",
                "qemu": {
                    "machine": "q35,kernel_irqchip=split,memory-backend=mem0",
                    "cpu": "host",
                    "accel": "kvm",
                    "objects": ["memory-backend-ram,id=mem0,size=16G"],
                    "chardevs": ["socket,id=mon0,path=/var/run/qemu/mon.sock,server=on,wait=off"],
                    "blockdevs": [
                        "node-name=f0,driver=file,filename=cloudimg.qcow2",
                        "node-name=root,driver=qcow2,file=f0"
                    ],
                    "drives": [
                        "file=resolute-server-cloudimg-amd64.img,if=none,id=virtio-disk0",
                        "file=user-data.img,if=none,id=cloud-init,format=raw"
                    ],
                    "devices": [
                        "virtio-blk-pci,drive=virtio-disk0",
                        "virtio-blk-pci,drive=cloud-init"
                    ]
                }
            }
        }"#,
        )
        .unwrap();
        let boot_config = config.boot_config.unwrap();
        let args = build_qemu_args(
            boot_config.qemu.as_ref(),
            boot_config.cpus.unwrap(),
            boot_config.memory.as_deref().unwrap(),
        )
        .unwrap()
        .into_iter()
        .map(|s| s.into_string().unwrap())
        .collect::<Vec<_>>();
        let tail: Vec<&str> = args
            .iter()
            .skip_while(|a| *a != "-chardev")
            .map(String::as_str)
            .collect();

        assert_eq!(
            tail,
            vec![
                // The host monitor socket is kept, because a chardev id may still be referenced by a device, but its host `path=` is swapped for a null backend that always opens inside the container.
                "-chardev",
                "null,id=mon0",
                // The whole node graph collapses: each node keeps only its `node-name`, which is all a `-device ...,drive=` reference resolves against.
                "-blockdev",
                "driver=null-co,node-name=f0",
                "-blockdev",
                "driver=null-co,node-name=root",
                // `if=`/`id=` survive so the referencing devices still resolve; `format=raw` must be dropped, since QEMU rejects it next to an explicit `driver=`.
                "-drive",
                "driver=null-co,if=none,id=virtio-disk0",
                "-drive",
                "driver=null-co,if=none,id=cloud-init",
                "-device",
                "virtio-blk-pci,drive=virtio-disk0",
                "-device",
                "virtio-blk-pci,drive=cloud-init",
            ]
        );
    }

    #[test]
    fn qemu_block_rejects_missing_machine_and_defaults_the_rest() {
        // `machine` is the only required field, so a block without it must be rejected rather than silently dumping tables for a default machine type that does not match the measured guest.
        let err = serde_json::from_str::<ImageConfig>(
            r#"{
            "boot_config": {
                "cpus": 1,
                "memory": "1G",
                "bios": "OVMF.fd",
                "acpi_tables": "tables.bin",
                "qemu": { "cpu": "host" }
            }
        }"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("machine"), "unexpected error: {err}");

        // Every other field defaults, and the documented defaults for `cpu` and `accel` are what a TDX host would use.
        let config: ImageConfig = serde_json::from_str(
            r#"{
            "boot_config": {
                "cpus": 1,
                "memory": "1G",
                "bios": "OVMF.fd",
                "acpi_tables": "tables.bin",
                "qemu": { "machine": "q35" }
            }
        }"#,
        )
        .unwrap();
        let qemu = config.boot_config.unwrap().qemu.unwrap();
        assert_eq!(qemu.cpu, "host");
        assert_eq!(qemu.accel, "kvm");
        assert_eq!(qemu.serial, None);
        assert!(qemu.devices.is_empty());
    }

    #[test]
    fn build_qemu_args_sanitizes_a_libvirt_shape_written_in_json() {
        // libvirt writes every QAPI-fied option as JSON, so a block transcribed from a libvirt-managed TD arrives in that syntax throughout.
        // Reading only the flat form made `-netdev`/`-blockdev` fail outright on their "missing" id/node-name, and let a `vhost-user-blk-pci` reach the container untouched, where QEMU then died on a vhost-user socket that exists only on the real host.
        let config: ImageConfig = serde_json::from_str(
            r#"{
            "boot_config": {
                "cpus": 4,
                "memory": "8G",
                "bios": "OVMF.fd",
                "acpi_tables": "tables.bin",
                "qemu": {
                    "machine": "pc-q35-8.1,confidential-guest-support=lsec0,hpet=off",
                    "objects": [
                        "{\"qom-type\":\"memory-backend-file\",\"id\":\"ram-node0\",\"mem-path\":\"/dev/hugepages\",\"size\":8589934592}",
                        "{\"qom-type\":\"tdx-guest\",\"id\":\"lsec0\"}"
                    ],
                    "chardevs": [
                        "socket,id=charnet0,path=/var/run/ovs/vhu0,server=on",
                        "socket,id=chr-vu-disk0,path=/var/tmp/vhost0"
                    ],
                    "netdevs": ["{\"type\":\"vhost-user\",\"chardev\":\"charnet0\",\"queues\":16,\"id\":\"hostnet0\"}"],
                    "blockdevs": ["{\"driver\":\"file\",\"filename\":\"/g.qcow2\",\"node-name\":\"n1\"}"],
                    "devices": [
                        "{\"driver\":\"vhost-user-blk-pci\",\"chardev\":\"chr-vu-disk0\",\"id\":\"disk0\",\"bus\":\"pci.4\",\"addr\":\"0x1\"}",
                        "{\"driver\":\"virtio-net-pci\",\"netdev\":\"hostnet0\",\"id\":\"net0\",\"mac\":\"00:16:3e:56:bc:a0\",\"tx_queue_size\":1024}"
                    ]
                }
            }
        }"#,
        )
        .unwrap();
        let boot_config = config.boot_config.unwrap();
        let args = build_qemu_args(
            boot_config.qemu.as_ref(),
            boot_config.cpus.unwrap(),
            boot_config.memory.as_deref().unwrap(),
        )
        .unwrap()
        .into_iter()
        .map(|s| s.into_string().unwrap())
        .collect::<Vec<_>>();

        assert_eq!(
            args,
            vec![
                "-accel",
                "kvm",
                "-m",
                "8G",
                "-smp",
                "4,maxcpus=4",
                "-cpu",
                "host",
                "-no-reboot",
                "-nodefaults",
                "-vga",
                "none",
                "-nographic",
                "-bios",
                OVMF_IN_CONTAINER,
                "-L",
                "/usr/share/seabios",
                "-L",
                "/usr/lib/ipxe/qemu",
                "-machine",
                "pc-q35-8.1,hpet=off,smm=off,pic=off",
                // The JSON `memory-backend-file` loses its host `mem-path`, and the `tdx-guest` object goes with the `confidential-guest-support=` that referenced it.
                "-object",
                "memory-backend-ram,id=ram-node0,size=8589934592",
                // Both host socket chardevs were released by the rewrites below, so neither is emitted at all.
                "-netdev",
                "user,id=hostnet0,restrict=on",
                "-blockdev",
                "driver=null-co,node-name=n1",
                "-blockdev",
                "driver=null-co,node-name=acpi-disk0",
                // A rewritten device stays in the syntax it arrived in, keeping the PCI slot that decides the ACPI topology.
                "-device",
                r#"{"addr":"0x1","bus":"pci.4","drive":"acpi-disk0","driver":"virtio-blk-pci","id":"disk0"}"#,
                // The NIC loses only the tx_queue_size its rewritten `user` peer would reject.
                "-device",
                r#"{"driver":"virtio-net-pci","id":"net0","mac":"00:16:3e:56:bc:a0","netdev":"hostnet0"}"#,
            ]
        );
    }
}
