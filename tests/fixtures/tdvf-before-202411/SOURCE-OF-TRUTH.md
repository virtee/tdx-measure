# `tdvf-before-202411` fixture source of truth

These MRTD, RTMR0, RTMR1 and RTMR2 expectations (`expected.json`) were read from a live Intel TDX guest booted with OVMF `2024.02-3+tdx1.0`, the `edk2-stable202402` build in Canonical's `ppa:kobuk-team/tdx-release` for Ubuntu 24.04, together with the ordered digests of each RTMR in its CCEL (TDX event log).
The replayed CCEL digests reproduce the registers that the guest read from `/sys/class/misc/tdx_guest/measurements` and from its TDREPORT in the same boot.
This firmware measures the boot-services separator into RTMR0 instead of RTMR1, so RTMR0 has 14 events ending with that separator and RTMR1 has none.

The presence of this `SOURCE-OF-TRUTH.md` file marks the fixture as runtime-captured, and omitting `metadata.json` keeps platform fixture discovery and `tests/regen_fixtures.sh` from touching this directory.
The `tdvf_before_202411_matches_live_td_capture` test in `tests/parse.rs` replays `rtmr0_events`, `rtmr1_events` and `rtmr2_events` against `rtmr0`, `rtmr1` and `rtmr2`.
It then asserts that `Machine::measure_mrtd()`, `Machine::measure_rtmr0()`, `Machine::measure_rtmr1()` and `Machine::measure_rtmr2()` reproduce the four registers from the captured inputs, deriving the RSDP and table loader from the ACPI tables as the CLI does.
To replace these expectations, re-capture them from a live TD; do NOT regenerate `expected.json` with `tdx-measure`.

## Inputs

- `metadata-runtime.json` records the TD shape and the direct-boot inputs.
- `acpi_tables.bin` (SHA-256 `8bf4318ac525939715896f4257c529049c6ac3c08e2410a287398fa9c4841186`) is the file that `extract_config_files.py` wrote in the guest.
- The kernel `vmlinuz-7.0.0-38-generic` (SHA-256 `9f55ef7253055a9cf68f8a04323c93dead2fca617386d842fbde9ca7b178b27e`) comes from the Ubuntu 26.04 `linux-image-7.0.0-38-generic` 7.0.0-38.38 package.
  `tests/fetch_tdvf_before_202411_runtime.sh` downloads it into this directory; it is not committed.
- The initrd `initrd.img-7.0.0-38-generic` (72108666 bytes, SHA-256 `3c74ee3cb4b9fbaa7ae05ca812b9325d385f56b8f3f6fd4ab983aa603df4590d`) is the one in the guest image.
  Ubuntu publishes it with the image in the `unpacked/` directory of the cloud image release 20261016, from which `tests/fetch_tdvf_before_202411_runtime.sh` downloads it into this directory; it is not committed.
  cloud-images.ubuntu.com keeps dated releases only for a limited time, so once that release is gone the fixture has to be captured again.

## Host and guest configuration used for the capture

- Host: Ubuntu 24.04 with `linux-image-6.8.0-1028-intel` 6.8.0-1028.35, booted with `kvm_intel.tdx=1`, and `qemu-system-x86` 2:8.2.2+ds-0ubuntu1.4+tdx1.1, both installed from Canonical's `ppa:kobuk-team/tdx-release`, with TDX module 1.5 (build 744, build date 2024-04-07).
- Firmware: `tests/fixtures/OVMF-2024.02-3+tdx1.0.fd` (Canonical TDX PPA `2024.02-3+tdx1.0`, SHA-256 `d0161803695d45108d105a4a56441595f00742ba177a6ba92ae6c3c288289dca`), fetched by `tests/fetch_ovmf.sh`.
- Guest: a qcow2 overlay on the Ubuntu 26.04 Server cloud image `ubuntu-26.04-server-cloudimg-amd64.img` of release 20261016 (SHA-256 `5645d0318ad21f643ebb1ac4567514620e9893380b07b0201fda163baa5b7eb5`), with its `7.0.0-38-generic` kernel and initrd, 4 vCPUs and 2 GiB of memory.
- The guest ran [`extract_config_files.py`](../../../scripts/extract_config_files.py) from cloud-init, read the registers from `/sys/class/misc/tdx_guest/measurements` and the TDREPORT, and copied `/sys/firmware/acpi/tables/data/CCEL`.

The TD was started from a directory laid out like the repository root:

```bash
qemu-system-x86_64 -accel kvm -m 2G -smp 4 -cpu host \
  -object '{"qom-type":"tdx-guest","id":"tdx"}' \
  -machine q35,kernel_irqchip=split,confidential-guest-support=tdx,hpet=off \
  -bios tests/fixtures/OVMF-2024.02-3+tdx1.0.fd \
  -nographic -nodefaults -vga none \
  -kernel vmlinuz-7.0.0-38-generic -initrd initrd.img-7.0.0-38-generic \
  -append "root=/dev/sda1 console=ttyS0" \
  -hda ubuntu-26.04-server-cloudimg-amd64.img \
  -drive file=user-data.img,if=none,id=cloud-init,format=raw \
  -device virtio-blk-pci,drive=cloud-init \
  -serial stdio
```

On a Linux 7.0 host with upstream KVM, this firmware hung before its console came up under QEMU 9.2.1 and 10.2, so a re-capture needs the host packages above.

## MRTD

The KVM of this host stack adds all pages of a TDVF section before extending them.
tdx-measure uses that order for OVMF before upstream 2024.11, which booted only on this host stack in our tests, so the OVMF version alone selects it.
With the interleaved order of upstream KVM, `tdx-measure` would compute `3491d438652cde331546683a37120504e961d02d871002f621fe51357df20c848406e485b625f2fd27bf3de32f49da70` for this firmware instead.
