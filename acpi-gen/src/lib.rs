/*
 * Copyright (c) 2025 Phala Network
 * Copyright (c) 2025 Tinfoil Inc
 * Copyright (c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
//! Generates the ACPI tables a TD sees, for `tdx-measure` to measure into RTMR0.
//! The tables are dumped by an official QEMU release, built and run in Docker from `Dockerfile.qemu`, with the device topology described by `boot_config.qemu` in `metadata.json`.

use anyhow::{bail, Context, Result};
use log::info;
use serde::Deserialize;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use tdx_measure::parse_memory_size;

mod docker;
mod qemu_sanitize;

use docker::{
    build_docker_image, run_docker_container, write_build_context, ReadOnlyMount, OVMF_IN_CONTAINER,
};
use qemu_sanitize::{
    adapt_to_host, join_props, sanitize_blockdevs, sanitize_chardev, sanitize_device,
    sanitize_drive, sanitize_machine, sanitize_netdev, sanitize_object, split_props,
    supplied_block_names, vhost_user_chardevs, Host,
};

/// Container directory the `-acpitable` input files are mounted under.
const ACPITABLE_INPUTS_IN_CONTAINER: &str = "/acpitable-inputs";

/// The part of `metadata.json` that shapes the generated ACPI tables.
#[derive(Debug, Deserialize)]
struct Metadata {
    boot_config: Option<BootConfig>,
}

/// The `boot_config` fields the generator reads; the measurement-only fields are ignored.
#[derive(Debug, Deserialize)]
struct BootConfig {
    cpus: Option<u8>,
    memory: Option<String>,
    bios: Option<String>,
    acpi_tables: Option<String>,
    qemu: Option<QemuShape>,
}

/// QEMU command-line pass-through consumed by the ACPI dumper.
/// Device-ordering matters. See README for the field-by-field schema.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
struct QemuShape {
    machine: String,
    #[serde(default = "default_cpu")]
    cpu: String,
    #[serde(default = "default_accel")]
    accel: String,
    #[serde(default)]
    globals: Vec<String>,
    #[serde(default)]
    objects: Vec<String>,
    #[serde(default)]
    numas: Vec<String>,
    #[serde(default)]
    acpi_tables: Vec<String>,
    #[serde(default)]
    chardevs: Vec<String>,
    #[serde(default)]
    netdevs: Vec<String>,
    #[serde(default)]
    blockdevs: Vec<String>,
    #[serde(default)]
    drives: Vec<String>,
    #[serde(default)]
    devices: Vec<String>,
    #[serde(default)]
    fw_cfg: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_serial")]
    serial: Option<String>,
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
    let bytes =
        parse_memory_size(raw).with_context(|| format!("Invalid boot_config.memory ({raw})"))?;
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
    let metadata: Metadata = serde_json::from_str(&raw_metadata)
        .context("Failed to parse metadata.json for ACPI generation")?;
    let boot_config = metadata
        .boot_config
        .as_ref()
        .context("boot_config is required to generate ACPI tables")?;
    let cpus = boot_config
        .cpus
        .context("boot_config.cpus is required to generate ACPI tables")?;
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

    #[test]
    fn qemu_to_metadata_output_is_read_field_for_field() {
        // `QemuShape` ignores unknown keys, so a field the converter names differently only shows up as a difference here.
        let argv = [
            "qemu-system-x86_64",
            "-accel",
            "kvm",
            "-machine",
            "q35,kernel_irqchip=split,confidential-guest-support=tdx",
            "-cpu",
            "host",
            "-smp",
            "4",
            "-m",
            "2G",
            "-nodefaults",
            "-vga",
            "none",
            "-serial",
            "stdio",
            "-bios",
            "OVMF.fd",
            "-kernel",
            "vmlinuz",
            "-initrd",
            "initrd.img",
            "-append",
            "console=ttyS0",
            "-global",
            "ICH9-LPC.disable_s3=1",
            "-object",
            "tdx-guest,id=tdx",
            "-numa",
            "node,nodeid=0",
            "-acpitable",
            "file=extra.aml",
            "-chardev",
            "socket,id=c0,path=/tmp/s",
            "-netdev",
            "user,id=n0",
            "-blockdev",
            r#"{"driver":"file","filename":"d.raw","node-name":"f0"}"#,
            "-drive",
            "file=data.raw,if=none,id=d1",
            "-device",
            "virtio-net-pci,netdev=n0",
            "-fw_cfg",
            "name=opt/x,string=y",
        ];
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../scripts/qemu_to_metadata.py"
        );
        let mut child = std::process::Command::new("python3")
            .args([script, "--strict", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("python3 must be on PATH to run the converter");
        let capture: Vec<u8> = argv
            .iter()
            .flat_map(|arg| [arg.as_bytes(), b"\0"].concat())
            .collect();
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), &capture).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );

        let emitted: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let metadata: Metadata = serde_json::from_value(emitted.clone()).unwrap();
        let boot_config = metadata.boot_config.unwrap();
        let qemu = boot_config.qemu.unwrap();
        assert_eq!(
            serde_json::to_value(&qemu).unwrap(),
            emitted["boot_config"]["qemu"]
        );
        build_qemu_args(
            Some(&qemu),
            boot_config.cpus.unwrap(),
            boot_config.memory.as_deref().unwrap(),
        )
        .unwrap();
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
        let config: Metadata = serde_json::from_str(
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
    fn build_qemu_args_rewrites_host_backends_and_keeps_frontend_order() {
        // End-to-end lock-in of the container-safety rewrites, driven through the public metadata.json contract.
        // A production-style shape with a host `vhost-user` netdev + `socket` chardev, plus a container-safe drive/blockdev the user authored themselves.
        let config: Metadata = serde_json::from_str(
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
        let config: Metadata = serde_json::from_str(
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
        let err = serde_json::from_str::<Metadata>(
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
        let config: Metadata = serde_json::from_str(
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
        let config: Metadata = serde_json::from_str(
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

    #[test]
    fn format_qemu_memory_arg_parses_and_normalizes_memory_sizes() {
        assert_eq!(format_qemu_memory_arg("2G").unwrap(), "2147483648B");
        assert_eq!(format_qemu_memory_arg("0xb0000000").unwrap(), "2952790016B");
        assert_eq!(format_qemu_memory_arg("1024B").unwrap(), "1024B");
        assert!(format_qemu_memory_arg("2048").is_err());
        assert!(format_qemu_memory_arg("").is_err());
    }
}
