# `shim-fallback` fixture source of truth

This fixture tests indirect-boot measurement, with and without shim's fallback boot, against live Intel TDX guests booting the Ubuntu 24.04 cloud image.
Each case directory holds the `metadata.json` that tdx-measure measures and the `expected.json` with the MRTD and RTMR0-2 values read from the TDREPORT of the live TD.
`tests/shim_fallback.rs` runs the CLI on each case, with the shim fallback detected from the firmware and the disk image, and compares its output to `expected.json`.

| Case | Firmware | Disk image | Shim falls back | RTMR1 events | RTMR2 events |
|---|---|---|---|---|---|
| `first-boot` | `../upstream-edk2-202511/OVMF-edk2-stable202511.fd`, without Secure Boot support | Fresh cloud image, whose ESP lacks `NvVars` | Yes | 9 | 8 |
| `later-boot` | Same as `first-boot` | `later-boot.qcow2`, whose ESP holds `NvVars` as after the first boot | No | 7 | 5 |
| `secure-boot-firmware` | `../upstream-edk2-202511-secure-boot/OVMF-edk2-stable202511.fd`, with Secure Boot support in setup mode | Fresh cloud image | Yes, on every boot | 9 | 8 |

On a fallback boot, RTMR1 additionally measures `EFI/BOOT/BOOTX64.EFI` and `fbx64.efi`, RTMR2 measures the MOK variables a second time, and RTMR0 measures `SbatLevel` a second time and only the boot options that OVMF generated.

Only `captures/`, the case directories, and this file are committed.
`captures/` holds the UEFI variables and the SMBIOS table captured in the TDs, which `metadata.json` names.
The firmware and the ACPI tables come from other fixtures.

## Prepare the inputs before using this fixture

Run the following commands from the repository root:

```bash
tests/fetch_fixtures.sh
tests/fetch_fixtures.sh --shim-fallback
cargo build --release
cargo test --release --test shim_fallback -- --ignored --nocapture
```

`tests/fetch_fixtures.sh` builds the `edk2-stable202511` firmware with and without Secure Boot support, see `../upstream-edk2-202511-secure-boot/SOURCE-OF-TRUTH.md`.
`tests/fetch_fixtures.sh --shim-fallback` requires `wget`, `python3`, `qemu-img` and `guestfish`.
It downloads [`ubuntu-24.04-server-cloudimg-amd64.img`](https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img) from Canonical's dated `release-20261017` build and verifies its SHA-256 digest (`04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`).
The dated release identifies the image used for the capture rather than Canonical's changing `current` image, and Canonical keeps the dated Ubuntu 24.04 releases back to `release-20240423`.
It also creates `later-boot.qcow2`, an overlay of the image whose `/boot/efi/NvVars` is an EDK2 `SerializeVariablesLib` store built from the captured `BootOrder` and `Boot0000`–`Boot0004` variables, and `empty-nvvars.qcow2`, an overlay with an empty `/boot/efi/NvVars` so `tests/shim_fallback.rs` verifies that an empty store is not treated as a saved boot option.
The first boot changes none of the files that indirect boot measures, so the overlay stands for the disk after its first boot.
Measuring the disk of the live TD after its first boot, which holds the `NvVars` that OVMF saved, gives the same values.

## Guest configuration used for the capture

- Host: Intel Xeon Gold 5520+ (Emerald Rapids, CPUID `0x000c06f2`), with QEMU `1:10.2.1+ds-1ubuntu3.4` from Ubuntu 26.04 (`resolute-updates`).
  QEMU ran in an `ubuntu:26.04@sha256:f3d28607ddd78734bb7f71f117f3c6706c666b8b76cbff7c9ff6e5718d46ff64` container with access to `/dev/kvm`.
- Firmware: the two `OVMF-edk2-stable202511.fd` builds above, built locally by `tests/fetch_fixtures.sh`.
- Guest disk: a copy-on-write overlay of the cloud image above, one for each firmware.
  It boots Ubuntu 24.04.5 LTS with `shim-signed 1.58+15.8-0ubuntu1`, `grub-efi-amd64-signed 1.202.5+2.12-1ubuntu7.3` and kernel `6.8.0-147-generic`.
- The cloud-init disk `user-data.img` was created with `cloud-localds` as in the [Ubuntu Server TD guest image guide](https://ubuntu.com/server/docs/how-to/virtualisation/intel-tdx/#create-a-guest-image).
  Besides the root password of the guide, its user data disables `growpart` and `resize_rootfs`, so that the first boot leaves the GPT unchanged.
  It also installs a script that cloud-init runs on every boot to capture the inputs and the TDREPORT, print them to the serial console, and power off.

### QEMU launch command

```bash
qemu-system-x86_64 -accel kvm \
  -smp 32 \
  -m 16G \
  -cpu host \
  -object '{"qom-type":"tdx-guest","id":"tdx"}' \
  -object memory-backend-ram,id=mem0,size=16G \
  -machine q35,kernel_irqchip=split,confidential-guest-support=tdx,memory-backend=mem0 \
  -bios tests/fixtures/upstream-edk2-202511/OVMF-edk2-stable202511.fd \
  -nographic \
  -nodefaults \
  -vga none \
  -drive file=disk.qcow2,if=none,id=virtio-disk0 \
  -device virtio-blk-pci,drive=virtio-disk0 \
  -drive file=user-data.img,if=ide,index=0,format=raw \
  -serial stdio
```

- The `secure-boot-firmware` case uses `-bios tests/fixtures/upstream-edk2-202511-secure-boot/OVMF-edk2-stable202511.fd` instead.
- As in the Ubuntu guide, the TD boots the disk image through OVMF and shim, without `-kernel`.
- The boot disk is the only PCI device that the command adds, like the cloud-init disk of the `upstream-edk2-202505` capture, so the TD has the same ACPI tables.
  For that, the cloud-init disk is attached to the built-in AHCI controller instead of `virtio-blk-pci`.
- OVMF tries the boot options it generates in PCI order, so it starts the boot disk at `00:01.0` first.
  If a boot option before it failed to start, such as a cloud-init disk at `00:01.0`, OVMF would measure RTMR1 events that tdx-measure does not model.

### Captured inputs

The capture script ran [`extract_config_files.py`](../../../scripts/extract_config_files.py) in the guest, and read the TDREPORT through `/dev/tdx_guest` (`TDX_CMD_GET_REPORT0`) and the CCEL from `/sys/firmware/acpi/tables/data/CCEL`.
The cloud image ships `linux-modules` without `linux-modules-extra`, so the script first loaded `tsm.ko`, `tdx-guest.ko` and `qemu_fw_cfg.ko` from `linux-modules-extra-6.8.0-147-generic_6.8.0-147.147_amd64.deb`.
Loading them changes nothing that the boot measures.

`captures/` holds the following files, which were identical in every boot of both firmwares:

- `BootOrder.bin` (`0004,0000,0001,0002,0003`) and `Boot0000.bin` to `Boot0004.bin`:
  `BootManagerMenuApp`, `EFI Firmware Setup`, `UEFI Misc Device` (the boot disk), `UEFI QEMU HARDDISK QM00001 ` (the cloud-init disk), and `Ubuntu` (`HD(15,GPT,...)/\EFI\ubuntu\shimx64.efi`, on the ESP), which `fbx64.efi` created on the first fallback boot.
  On a fallback boot tdx-measure leaves out `Boot0004`, since OVMF measured the boot options before `fbx64.efi` created it.
- `MokListRT.bin`, `MokListTrustedRT.bin`, `MokListXRT.bin` and `SbatLevelRT.bin`, read from `/sys/firmware/efi/mok-variables/`.
- `smbios_tables.bin`, which differs from `../q35-32vcpu-16g-tables/smbios_tables.bin` only in the SMBIOS Type 4 `ProcessorID` of the capture host (`0x000c06f2`).
  SMBIOS measurement does not filter that field, so RTMR0 depends on the CPU of the host.

The captured ACPI tables are byte-identical to `../q35-32vcpu-16g-tables/acpi_tables.bin` (`sha256=f88505c537b0bf07456c7256d03ac673c30c10944b4dd966eafbf1f5f2a69c25`), which `metadata.json` names, and `metadata.json` lets tdx-measure derive the RSDP and table loader.
The kernel command line in `metadata.json` is the `/proc/cmdline` of the guest.

## Live TD verification

Each `expected.json` holds the MRTD and RTMR0-2 from the TDREPORT of the boot below.
Replaying the CC event log (CCEL) of each boot gives the same RTMR values.

- `first-boot`: the first boot of a fresh overlay with the firmware without Secure Boot support.
  OVMF started `Boot0002`, shim fell back, and `fbx64.efi` created `Boot0004`.
- `later-boot`: the second boot of the same overlay, whose ESP then held the `NvVars` that OVMF saved during the first boot.
  OVMF started `Boot0004`, the installed shim.
  A third boot gave the same values.
- `secure-boot-firmware`: the first boot of a fresh overlay with the firmware with Secure Boot support.
  The second boot of the same overlay gave the same values, since OVMF keeps no boot options with this firmware and shim fell back again.
