/*
 * Copyright (c) 2026 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
//! Generic Docker primitives used to build and run the patched-QEMU container.

use anyhow::{bail, Context, Result};
use log::{info, warn};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const DOCKERFILE_QEMU: &str = include_str!("../Dockerfile.qemu");
/// OpenPGP key that signs official QEMU release tarballs; `Dockerfile.qemu` verifies the download against it.
const QEMU_RELEASE_KEY: &str = include_str!("../qemu-release-key.asc");
const CONTAINER_NAME: &str = "acpi-tables-generator";
const ACPI_TABLES_IMAGE_NAME: &str = "acpi-tables-generator";
pub(crate) const OVMF_IN_CONTAINER: &str = "/usr/share/ovmf/OVMF.fd";

/// Returns the host's `kvm` group id, if the group exists.
fn kvm_group_id() -> Option<String> {
    let out = Command::new("getent")
        .args(["group", "kvm"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout)
        .ok()?
        .lines()
        .next()
        .and_then(|line| line.split(':').nth(2).map(str::to_owned))
}

/// The groups that own `/dev/kvm` and `/dev/vhost-vsock`, so the container can open them.
/// udev rules may assign either device to a group other than `kvm`, which is only the fallback.
fn device_group_ids() -> Vec<String> {
    use std::os::unix::fs::MetadataExt;
    let mut gids: Vec<String> = Vec::new();
    for device in ["/dev/kvm", "/dev/vhost-vsock"] {
        if let Ok(metadata) = fs_err::metadata(device) {
            // Root's group is never handed to the container.
            let gid = metadata.gid().to_string();
            if metadata.gid() != 0 && !gids.contains(&gid) {
                gids.push(gid);
            }
        }
    }
    if gids.is_empty() {
        gids.extend(kvm_group_id());
    }
    gids
}

/// `docker build --progress` needs BuildKit; without buildx the legacy builder fails on the unknown flag.
fn ensure_buildx() -> Result<()> {
    let status = Command::new("docker")
        .args(["buildx", "version"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("Failed to invoke `docker`")?;
    if !status.success() {
        bail!(
            "docker buildx is not installed; install docker-buildx-plugin from Docker's repository, \
             or docker-buildx on Ubuntu and Debian"
        );
    }
    Ok(())
}

/// Writes `Dockerfile.qemu` and the QEMU release key into a docker build context directory.
pub(crate) fn write_build_context(dir: &Path) -> Result<()> {
    fs_err::write(dir.join("Dockerfile.qemu"), DOCKERFILE_QEMU)?;
    fs_err::write(dir.join("qemu-release-key.asc"), QEMU_RELEASE_KEY)?;
    Ok(())
}

/// Builds the patched-QEMU image from the official `qemu_version` release tarball.
pub(crate) fn build_docker_image(
    dockerfile_dir: &Path,
    qemu_version: &str,
    acpi_tables_name: &str,
) -> Result<()> {
    ensure_buildx()?;
    info!("Building Docker image: {ACPI_TABLES_IMAGE_NAME} (QEMU {qemu_version})");
    let status = Command::new("docker")
        .stdout(std::io::stderr())
        .arg("build")
        .args(["--progress", "plain", "--tag", ACPI_TABLES_IMAGE_NAME])
        .arg("--build-arg")
        .arg(format!("QEMU_VERSION={qemu_version}"))
        .arg("--build-arg")
        .arg(format!("ACPI_TABLES_NAME={acpi_tables_name}"))
        .arg("--file")
        .arg(dockerfile_dir.join("Dockerfile.qemu"))
        .arg(dockerfile_dir)
        .status()
        .context("Failed to invoke `docker build`")?;
    if !status.success() {
        bail!("docker build failed (exit {status})");
    }
    Ok(())
}

/// A host file and the container path it is bind-mounted at read-only.
pub(crate) type ReadOnlyMount = (PathBuf, String);

pub(crate) fn run_docker_container(
    bios: &Path,
    output_dir: &Path,
    inputs: &[ReadOnlyMount],
    qemu_args: &[OsString],
    need_kvm: bool,
    need_vhost_vsock: bool,
) -> Result<()> {
    info!("Running QEMU container to generate ACPI tables...");
    // The Dockerfile skips `subdir('pc-bios')` in QEMU's meson build (the option ROMs aren't needed to dump ACPI tables and adding them ~doubles image size).
    // As a result QEMU prints "rom: file kvmvapic.bin … No such file or directory" (and similar for `linuxboot_dma.bin` if a PCI NIC is in play).
    // Harmless - the ACPI dump runs before any ROM would be loaded.
    warn!(
        "NOTE: harmless ROM-file errors (kvmvapic.bin, linuxboot_dma.bin, ...) from QEMU are expected; \
         pc-bios is skipped in the patched build."
    );

    let mut cmd = Command::new("docker");
    cmd.stdout(std::io::stderr());
    cmd.args(["run", "--rm", "--name", CONTAINER_NAME]);

    for gid in device_group_ids() {
        cmd.arg("--group-add").arg(gid);
    }
    if need_kvm {
        if !Path::new("/dev/kvm").exists() {
            bail!(
                "the Canonical direct-boot arguments use KVM, but the host has no /dev/kvm \
                 (describe the TD in the qemu block to generate with TCG)"
            );
        }
        cmd.args(["--device", "/dev/kvm:/dev/kvm"]);
    }
    if need_vhost_vsock && Path::new("/dev/vhost-vsock").exists() {
        cmd.args(["--device", "/dev/vhost-vsock:/dev/vhost-vsock"]);
    }
    cmd.arg("-v")
        .arg(format!("{}:{OVMF_IN_CONTAINER}:ro", bios.display()));
    cmd.arg("-v")
        .arg(format!("{}:/output", output_dir.display()));
    for (host, container) in inputs {
        cmd.arg("-v")
            .arg(format!("{}:{container}:ro", host.display()));
    }
    cmd.arg(ACPI_TABLES_IMAGE_NAME);
    cmd.args(qemu_args);

    let status = cmd.status().context("Failed to invoke `docker run`")?;
    if !status.success() {
        bail!("QEMU execution failed (exit {status})");
    }
    Ok(())
}
