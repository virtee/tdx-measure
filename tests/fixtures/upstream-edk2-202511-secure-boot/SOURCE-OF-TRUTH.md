# `upstream-edk2-202511-secure-boot` fixture source of truth

This fixture records the MRTD and RTMR0 of a live Intel TDX guest booted with `OVMF-edk2-stable202511.fd`, built with Secure Boot support (`SECURE_BOOT_ENABLE=TRUE`) in setup mode (Secure Boot disabled; `KEK`, `db`, and `dbx` populated), and the configuration used to test them.
The test configuration `metadata.json` and measurement expectations `expected.json` are committed to the repository, and the captured `acpi_tables.bin` and `smbios_tables.bin` are shared with other fixtures in [`../q35-32vcpu-16g-tables`](../q35-32vcpu-16g-tables/SOURCE-OF-TRUTH.md).
The required firmware binaries, `OVMF-edk2-stable202511.fd` and `OVMF-edk2-stable202511.ms.fd`, are not committed and must be built locally before using the fixture.

The ACPI and SMBIOS tables of the guest were captured by running [`extract_config_files.py`](../../../scripts/extract_config_files.py) inside the guest:

- `acpi_tables.bin` contains the raw QEMU `fw_cfg` ACPI tables payload copied out of `/sys/firmware/qemu_fw_cfg/by_name/etc/acpi/tables/raw`.
- `smbios_tables.bin` contains the SMBIOS tables copied out of `/sys/firmware/dmi/tables/DMI`.
  Upstream OVMF measures SMBIOS into RTMR0 starting with `edk2-stable202505`, so this file is an input to the fixture's RTMR0 calculation.

Both files were byte-identical to the shared ones in `../q35-32vcpu-16g-tables`, which this fixture uses.
`expected.json` holds the MRTD and RTMR0 that the guest reported, which `tests/parse.rs` checks.
`tests/regen_fixtures.sh` preserves the captured tables and checks the predicted measurements against `expected.json` without overwriting it.
The optional `tests/regen.rs` integration test re-runs `--create-acpi-tables` and asserts byte-equality against the captured `acpi_tables.bin`.

The accompanying `metadata.json` is identical to `../upstream-edk2-202511/metadata.json`, and `tests/parse.rs` checks that `OVMF-edk2-stable202511.ms.fd` (with `PK` enrolled and Secure Boot enabled) is rejected.
Its QEMU device list is retained from the existing regeneration configuration (`virtio-rng-pci`), not the capture command's cloud-init `virtio-blk-pci` device.

## Prepare the firmware before using this fixture

Run the following command from the repository root before running measurement tests, refreshing expectations, or using the QEMU command below:

```bash
tests/fetch_fixtures.sh
```

The script requires `jq` and Docker for the versioned firmware build.
Its default mode also downloads the shared Ubuntu firmware and the inputs of other fixtures, requiring `wget` and `dpkg-deb`.
It builds this fixture's TDX-capable UEFI firmware from pinned EDK II sources for `edk2-stable202511` with `SECURE_BOOT_ENABLE=TRUE`, using the same build flags as Ubuntu's `OVMF.inteltdx.ms.fd`, and enrolls keys the way Ubuntu's `debian/rules` does to produce `OVMF-edk2-stable202511.ms.fd`:

```bash
virt-fw-vars --input OVMF.fd --output OVMF.ms.fd \
  --enroll-cert debian/PkKek-1-Ubuntu.pem --set-dbx debian/DBXUpdate-2025-10-16.amd64.bin
```

It then derives `OVMF-edk2-stable202511.fd` in setup mode (Secure Boot disabled, which `tdx-measure` supports without unmodeled `EV_EFI_VARIABLE_AUTHORITY` events):

```bash
virt-fw-vars --input OVMF.ms.fd --output OVMF.fd --delete PK --set-false SecureBootEnable
```

Both binaries are written under `tests/fixtures/upstream-edk2-202511-secure-boot/` and verified against pinned SHA-256 digests.
The firmware is built locally, not extracted from the capture guest or supplied as a committed binary.
The measurement tests use the firmware contents to calculate MRTD and the firmware-related contributions to RTMR0, so the binary must match the firmware used for the capture.

## Guest configuration used for the capture

The tables and measurements were captured from an Ubuntu 26.04 Server TDX guest with 32 vCPUs and 16 GiB RAM, using KVM acceleration and host CPU passthrough.
The guest image, the guest configuration, and the QEMU command are those of the `upstream-edk2-202505` capture, with this fixture's setup-mode firmware and the SMBIOS processor ID pinned as described below.

### Host CPU

The capture ran on a 5th Gen Intel Xeon Scalable (Emerald Rapids) host, whose CPUID signature is `0xC06F2`.
Unless overridden with `-smbios type=4,...`, QEMU with `-cpu host` copies the host CPU signature into the SMBIOS type 4 `ProcessorId` field.
OVMF does not blank `ProcessorId` before measuring SMBIOS into RTMR0, so the expected RTMR0 depends on the host CPU model.

The QEMU command below therefore pins the value with `-smbios type=4,processor-id=0x1fa9fbff000806f8`, the Sapphire Rapids value (CPUID signature `0x806F8`) in `../q35-32vcpu-16g-tables/smbios_tables.bin`.
With it, the captured `smbios_tables.bin` is byte-identical to that file, and the TD reports the MRTD and RTMR0 in `expected.json`.

### Firmware and guest images

- QEMU: `10.2.1` (`1:10.2.1+ds-1ubuntu3.4`), installed from the Ubuntu 26.04 archive in an `ubuntu:26.04` container on an Ubuntu 24.04 host running Linux `7.0.0-31-generic` with Intel TDX enabled.
- Firmware: `OVMF-edk2-stable202511.fd` (setup-mode Secure Boot build), built locally by `tests/fetch_fixtures.sh` as described above, rather than included in the repository.
- Guest disk: [`ubuntu-26.04-server-cloudimg-amd64.img`](https://cloud-images.ubuntu.com/releases/resolute/release-20261016/ubuntu-26.04-server-cloudimg-amd64.img) from Canonical's dated `release-20261016` build, with SHA-256 `5645d0318ad21f643ebb1ac4567514620e9893380b07b0201fda163baa5b7eb5`.
  - The dated release identifies the image used for this capture rather than Canonical's changing `current` image.
    If that release becomes unavailable, the committed tables and this `expected.json` remain the authoritative references for the tests.
- Guest image preparation and creation of the cloud-init disk `user-data.img` followed the [Ubuntu Server TD guest image guide](https://ubuntu.com/server/docs/how-to/virtualisation/intel-tdx/#create-a-guest-image).
  So that the capture ran without logging in, `user-data.yaml` also wrote `extract_config_files.py` to the guest, and a cloud-init `runcmd` ran it as root and read the measurement registers.
- `vmlinuz-7.0.0-38-generic` and `initrd.img-7.0.0-38-generic` were extracted from that guest disk using `sudo python3 scripts/extract_kernel_initrd.py ubuntu-26.04-server-cloudimg-amd64.img`, following the **Ubuntu 26.04** kernel section of the root [README](../../../README.md).

The extractor attaches the image through NBD and mounts its partitions read-only; both extracted files come from the guest image, not the host.

### QEMU launch command

The full command is included for reference, with paths relative to the repository root.
After the firmware preparation step, the locally built firmware is located in the fixture folder.
The kernel, initrd, guest disk, and cloud-init disk images must be prepared separately and placed in the repository root.
The kernel and initrd are needed to boot the TD and extract its ACPI and SMBIOS tables, but are not inputs to the fixture's MRTD and RTMR0 calculations.

```bash
qemu-system-x86_64 -accel kvm \
  -m 16G -smp 32 \
  -cpu host \
  -smbios type=4,processor-id=0x1fa9fbff000806f8 \
  -object '{"qom-type":"tdx-guest","id":"tdx","quote-generation-socket":{"type":"vsock","cid":"2","port":"4050"}}' \
  -object memory-backend-ram,id=mem0,size=16G \
  -machine q35,kernel_irqchip=split,confidential-guest-support=tdx,memory-backend=mem0 \
  -bios tests/fixtures/upstream-edk2-202511-secure-boot/OVMF-edk2-stable202511.fd \
  -nographic \
  -nodefaults \
  -vga none \
  -kernel vmlinuz-7.0.0-38-generic \
  -initrd initrd.img-7.0.0-38-generic \
  -append "root=/dev/sda1 console=ttyS0" \
  -hda ubuntu-26.04-server-cloudimg-amd64.img \
  -drive file=user-data.img,if=none,id=cloud-init,format=raw \
  -device virtio-blk-pci,drive=cloud-init \
  -serial stdio
```

- `-smbios type=4,processor-id=0x1fa9fbff000806f8` pins the SMBIOS processor ID to the Sapphire Rapids value of the `upstream-edk2-202505` capture (see [Host CPU](#host-cpu)).
- `-bios` points to the setup-mode Secure Boot build of `edk2-stable202511`, so `SecureBoot` is measured as `00` and `KEK`, `db`, and `dbx` are measured with their enrolled payloads.
- `q35,kernel_irqchip=split` selects the Q35 machine with a split interrupt controller implementation.
- `confidential-guest-support=tdx` associates the machine with the `tdx-guest` object, and `memory-backend=mem0` selects its 16 GiB RAM backend.
- The TDX object's quote-generation socket points to a service at vsock CID 2, port 4050.
- `-nodefaults` disables automatic default devices, `-vga none` disables VGA, and `-nographic` with `-serial stdio` provides a terminal-based serial console.
- `-kernel`, `-initrd`, and `-append` select direct kernel boot, with `/dev/sda1` as the root filesystem and `ttyS0` as the kernel console.
- `-hda` attaches the guest system disk, while the cloud-init disk is attached separately as a raw image through `virtio-blk-pci`.

## Live TD verification

The capture of the TD started with the command above showed:

- `acpi_tables.bin` (131,072 bytes, SHA-256 `f88505c537b0bf07456c7256d03ac673c30c10944b4dd966eafbf1f5f2a69c25`) is byte-identical to `../q35-32vcpu-16g-tables/acpi_tables.bin`.
- `smbios_tables.bin` (398 bytes, SHA-256 `4928ffef0d30a63e0f338e77a30be9247612b0134fa92fa7d85687921b690f8b`) is byte-identical to `../q35-32vcpu-16g-tables/smbios_tables.bin`.
- The MRTD and RTMR0 that the guest read from `/sys/class/misc/tdx_guest/measurements/mrtd:sha384` and `rtmr0:sha384` are the ones in `expected.json`.
  The TDREPORT read through `/dev/tdx_guest` and the RTMR0 replayed from the CCEL event log agree with them.
