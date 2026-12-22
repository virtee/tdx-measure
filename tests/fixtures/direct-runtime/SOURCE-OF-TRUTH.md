# `direct-runtime` fixture source of truth

These RTMR2 expectations (`expected-<case>.json`) were extracted from the guest CCEL (TDX event log) of a live Intel TDX guest across three direct-boot `-initrd` cases (`no-initrd`, `empty-initrd`, and `invalid-initrd`) and verified by replaying the ordered RTMR2 event digests.

The presence of this `SOURCE-OF-TRUTH.md` file marks the fixture as runtime-captured, and omitting `metadata.json` and `acpi_tables.bin` keeps platform fixture discovery and `tests/regen_fixtures.sh` from touching this directory.
The `direct_runtime_rtmr2_matches_expected_json` test in `tests/parse.rs` replays `rtmr2_events` against `rtmr2` and asserts that `Machine::measure_rtmr2()` reproduces `rtmr2` for all three cases.
To replace these expectations, re-capture the CCEL from a live TD; do NOT regenerate `expected-<case>.json` with `tdx-measure`.

## Guest configuration used for the capture

- Ubuntu 24.04 Server TDX guest (QCOW2 overlay backed by Canonical's `ubuntu-24.04-server-cloudimg-amd64.img`), Ubuntu 24.04 kernel (`vmlinuz-6.8.0-147-generic` for the initial capture, re-verified with `vmlinuz-6.8.0-155-generic`)
- QEMU 8.1.90 with Intel TDX patches, 1 vCPU, 16 GiB RAM
- `q35,hpet=off,kernel_irqchip=split,confidential-guest-support=tdx`
- Pre-`edk2-stable202508` TDX OVMF (`tests/fixtures/OVMF.fd`, Ubuntu `2025.02-3ubuntu2`, SHA-256 `9e807cb2cd4313406a3aa4becc0836671a5c64ca7bdc08a45e15260184b446bf`, fetched via `./tests/fetch_fixtures.sh --download-only`), which appends ` initrd=initrd` to the command line only when `InitrdSize > 0`
- Direct-boot `-initrd` inputs: omitted (`no-initrd`), a zero-byte file (`empty-initrd`), and a two-byte `\x00\x00` file (`invalid-initrd`)

The accompanying `metadata-<case>.json` files record the captured `direct.cmdline` and initrd filenames without `direct.kernel`; `tests/parse.rs` generates the temporary empty and invalid initrd files at runtime.

## Reproducing the RTMR2 ground truth

RTMR2 for direct boot depends only on the `-append` command line, the `-initrd` file contents, a pre-`edk2-stable202508` TDX OVMF (which appends ` initrd=initrd` when `InitrdSize > 0`), and a Linux kernel EFI stub that supports CC measurements.
Device topology, memory size, and ACPI/SMBIOS configuration do not affect RTMR2.

### Prepare firmware, guest image, kernel, and initrd inputs

1. Fetch a compatible pre-`edk2-stable202508` TDX OVMF binary from the repository root:

   ```bash
   ./tests/fetch_fixtures.sh --download-only
   ```

   This writes `tests/fixtures/OVMF.fd` (Ubuntu `2025.02-3ubuntu2`).
   Running `./tests/fetch_fixtures.sh` without flags also builds `tests/fixtures/upstream-edk2-202502/OVMF-edk2-stable202502.fd`.
   Any other pre-`edk2-stable202508` TDX OVMF build (such as the Ubuntu 24.04 `ovmf` package from Canonical's TDX PPA) exhibits the same RTMR2 append behavior.

2. Prepare an Ubuntu TDX guest image and kernel:

   - Any Ubuntu TDX guest disk image and Linux kernel whose EFI stub supports CC measurements (upstream Linux 6.9+, or an Ubuntu 24.04 `6.8.0` kernel with the backport) reproduces the same RTMR2 values; RTMR2 does not hash the kernel binary or disk contents.
   - Download Canonical's Ubuntu 24.04 Server cloud image (`ubuntu-24.04-server-cloudimg-amd64.img` from [Canonical Cloud Images](https://cloud-images.ubuntu.com/releases/noble/release/)) and prepare the TD guest disk following the [Ubuntu Server TD guest image guide](https://ubuntu.com/server/docs/how-to/virtualisation/intel-tdx/#create-a-guest-image) or Canonical's [TDX guest image instructions](https://github.com/canonical/tdx/tree/main?tab=readme-ov-file#5-create-td-image).
     You can also use the Ubuntu 26.04 cloud image workflow documented in the root [README](../../../README.md).
   - Extract the `vmlinuz-*` kernel from the guest image using [`extract_kernel_initrd.py`](../../../scripts/extract_kernel_initrd.py) (`sudo apt install python3-apt qemu-utils` and `sudo python3 scripts/extract_kernel_initrd.py <guest-image>`).

3. Generate the two synthetic `-initrd` files:

   ```bash
   touch empty-initrd.img
   printf '\x00\x00' > invalid-initrd.img
   ```

### Minimal QEMU launch example

Boot a TDX-capable Linux guest image and kernel with the recorded `-append` string from `metadata-<case>.json`:

```bash
qemu-system-x86_64 -accel kvm -no-reboot \
  -cpu host -smp 1 -m 16G \
  -object '{"qom-type":"tdx-guest","id":"tdx"}' \
  -object memory-backend-ram,id=ram1,size=16G \
  -machine q35,hpet=off,kernel_irqchip=split,confidential-guest-support=tdx,memory-backend=ram1 \
  -bios tests/fixtures/OVMF.fd \
  -nographic -nodefaults -vga none \
  -chardev stdio,id=mux,mux=on,signal=off \
  -device virtio-serial,romfile= \
  -device virtconsole,chardev=mux \
  -serial chardev:mux \
  -drive file=<td-guest-image.qcow2>,if=virtio,format=qcow2 \
  -kernel <vmlinuz> \
  -append "root=/dev/vda1 ro console=hvc0 earlyprintk=ttyS0 earlyprintk l1tf=off nokaslr efi=debug mce=off accept_memory=lazy crashkernel=1G-4G:256M,4G-64G:384M,64G-:512M"
```

If the guest image does not already have login credentials configured, attach your cloud-init seed disk as well (for example `-drive file=seed.img,if=virtio,format=raw`).

Run three boots varying only `-initrd`:

- `no-initrd`: omit `-initrd` (as shown above).
- `empty-initrd`: add `-initrd empty-initrd.img`.
- `invalid-initrd`: add `-initrd invalid-initrd.img`.

Inside each booted TD, read the guest CCEL event log (from `/sys/firmware/acpi/tables/CCEL` and `/sys/firmware/acpi/tables/data/CCEL`) with a TDX event-log parser and record the ordered RTMR2 SHA-384 event digests and replayed RTMR2 value in `expected-<case>.json`.
