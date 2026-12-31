# tdx-measure

## Scope
Command-line tool and Rust library to calculate expected measurement of an Intel TDX guest VM for confidential computing.

The `tdx-measure` tool takes a set of image binaries and platform config files as an input and outputs the corresponding TDX measurements.
This makes it possible to exhaustively publish all images and config files that uniquely identify a TDX workload on a machine, making TD environments transparent and auditable.

Currently, the tool is able to pre-calculate measurements for the boot chains from the Canonical's Intel TDX [repo](https://github.com/canonical/tdx) for Ubuntu 25.04, and from [Ubuntu's Intel TDX setup guide](https://ubuntu.com/server/docs/how-to/virtualisation/intel-tdx/) for Ubuntu 26.04.
In particular, the measurement calculation was validated for TDs using Ubuntu 25.04 or Ubuntu 26.04 as guest OS running on the corresponding Ubuntu version as host OS.
The building and execution of `tdx-measure` was validated on Ubuntu 25.04 and Ubuntu 26.04.

### Acknowledgment
This project is a fork of dstack-mr from the [Dstack-TEE/dstack](https://github.com/Dstack-TEE/dstack) repository.

## Usage

```tdx-measure [OPTIONS] <METADATA>```

### Arguments:
`<METADATA>` Path to metadata json file (see format lower down)

### Options
```
      --boot-mode <BOOT_MODE>               Override the boot mode inferred from metadata [possible values: direct, indirect, uki]
      --json                                Output JSON
      --json-file <JSON_FILE>               Output JSON to file
      --measurements <MEASUREMENTS>         Calculate only the listed measurements (comma-separated: mrtd,rtmr0,rtmr1,rtmr2)
      --platform-only                       Compute MRTD and RTMR0 only
      --runtime-only                        Compute RTMR1 and RTMR2 only
      --transcript <TRANSCRIPT>             Write a human-readable transcript of metadata for the selected measurements to a file
      --distribution <DISTRIBUTION>         Set distribution, which brings default QEMU version, QEMU source, QEMU base image, and OVMF versions.
      --qemu-version <QEMU_VERSION>         If provided with --distribution, overwrite distribution default.
                                            Without --distribution, set the QEMU version.
      --qemu-source <QEMU_SOURCE>           If provided with --distribution, overwrite distribution default.
                                            Without --distribution, set the QEMU source.
                                            QEMU package source: main | ppa:<OWNER>/<NAME>
                                            Must be paired with --qemu-base-image
      --qemu-base-image <QEMU_BASE_IMAGE>   If provided with --distribution, overwrite distribution default.
                                            Without --distribution, set the QEMU base OCI image.
                                            Full reference including digest, e.g. ubuntu:26.04@sha256:...
                                            Must be paired with --qemu-source
      --ovmf-version <OVMF_VERSION>         Select or override the OVMF version (accepted: edk2-stableYYYYMM or YYYY.MM-N[ubuntuN[.N]][+SUFFIX])
      --create-acpi-tables                  Dynamically generate ACPI tables.
                                            Only valid with direct boot and RTMR0 selected
                                            Requires --distribution or both --qemu-source and --qemu-base-image.
  -h, --help                                Print help
  -V, --version                             Print version
```

MRTD depends on the order in which the host adds the pages of each TDVF section to the TD and extends them into MRTD, so tdx-measure derives that order from the OVMF version.
In our tests, upstream OVMF before 2024.11 booted only on the TDX 1.0 host stack (Ubuntu 24.04 with the packages from Canonical's `ppa:kobuk-team/tdx-release`), whose KVM adds all pages of a section before extending them, so tdx-measure uses that order for those releases.
For later releases, it follows upstream KVM, which extends each page right after adding it.

`--measurements`, `--platform-only`, and `--runtime-only` are mutually exclusive.
With no selector, all four measurements are calculated.
`--platform-only` is equivalent to `--measurements mrtd,rtmr0`, and `--runtime-only` is equivalent to `--measurements rtmr1,rtmr2`.
Text and JSON output contain only the selected measurements.
The CLI writes diagnostics and transcript notices to stderr so that `--json` produces a single JSON object on stdout.

```sh
tdx-measure metadata.json --measurements mrtd --ovmf-version edk2-stable202505 --json
tdx-measure metadata.json --measurements rtmr2 --ovmf-version edk2-stable202505
tdx-measure metadata.json --measurements mrtd,rtmr2 --distribution ubuntu:25.04
```

### Required Inputs

For each selected measurement, provide the metadata and version options listed below.
Metadata fields that none of the selected measurements use may be omitted.

| Measurement | Required metadata | Version requirements |
| --- | --- | --- |
| MRTD | <ul><li>Direct, indirect, and UKI boot: <code>boot_config.bios</code></li></ul> | <ul><li>Direct, indirect, and UKI boot: OVMF version (via <code>--distribution</code> or <code>--ovmf-version</code>)</li></ul> |
| RTMR0 | <ul><li>Direct, indirect, and UKI boot: <code>boot_config.bios</code>, <code>boot_config.memory</code>, <code>boot_config.acpi_tables</code>, plus <code>boot_config.smbios</code> for OVMF 2025.05 or later</li><li>Indirect and UKI boot also need: <code>boot_config.boot_order</code>, <code>boot_config.path_boot_xxxx</code></li><li>Indirect boot with firmware without Secure Boot support also needs: <code>indirect.qcow2</code>, <code>indirect.boot_current</code> or <code>indirect.shim_fallback</code> (see <a href="#shim-fallback-boot">Shim fallback boot</a>)</li></ul> | <ul><li>Direct, indirect, and UKI boot: OVMF version (via <code>--distribution</code> or <code>--ovmf-version</code>)</li></ul> |
| RTMR1 | <ul><li>Direct boot: <code>direct.kernel</code>; optional <code>direct.initrd</code> (when supplied and OVMF measures a patched kernel, also set <code>boot_config.memory</code> to the guest's configured RAM size)</li><li>Indirect boot: <code>indirect.qcow2</code> or <code>indirect.disk</code> (mutually exclusive; use <code>indirect.disk</code> inside the TD), plus <code>boot_config.bios</code> unless <code>indirect.shim_fallback</code> or <code>indirect.boot_current</code> (with <code>boot_config.path_boot_xxxx</code>) is set</li><li>UKI boot: <code>uki.qcow2</code> or <code>uki.disk</code> (mutually exclusive; use <code>uki.disk</code> inside the TD)</li></ul> | <ul><li>Direct, indirect, and UKI boot: OVMF version (via <code>--distribution</code> or <code>--ovmf-version</code>)</li><li>Direct boot also needs: QEMU version (via <code>--distribution</code> or <code>--qemu-version</code>)</li></ul> |
| RTMR2 | <ul><li>Direct boot: <code>direct</code> section (may be empty); optional <code>direct.initrd</code> and <code>direct.cmdline</code> (defaults to an empty command line)</li><li>Indirect boot: <code>indirect.qcow2</code> or <code>indirect.disk</code> (mutually exclusive; use <code>indirect.disk</code> inside the TD), nonempty <code>indirect.cmdline</code> (including a <code>BOOT_IMAGE</code> entry that identifies the kernel version), <code>indirect.mok_list</code>, <code>indirect.mok_list_trusted</code>, <code>indirect.mok_list_x</code>, plus <code>boot_config.bios</code> unless <code>indirect.shim_fallback</code> or <code>indirect.boot_current</code> (with <code>boot_config.path_boot_xxxx</code>) is set</li><li>UKI boot: <code>uki.qcow2</code> or <code>uki.disk</code> (mutually exclusive; use <code>uki.disk</code> inside the TD)</li></ul> | <ul><li>Direct boot: OVMF version (via <code>--distribution</code> or <code>--ovmf-version</code>)</li><li>Indirect and UKI boot: no version flag required</li></ul> |

Once you know which inputs your measurements require, use the following rules to set file paths and determine what the tool can derive or look up for you:

- Direct-boot RTMR1 requires a QEMU version with both major and minor components.
  OVMF measures a patched kernel with QEMU before 10.0, or with QEMU 10.0 or 10.1 and OVMF before upstream 2025.02.
- Optional `direct.initrd`: Omit `direct.initrd` or set it to `null` when QEMU is launched without `-initrd`.
  When OVMF measures a patched kernel, omitting the initrd preserves the ramdisk address and size and still applies the other setup-header changes.
  Supplying a file, including a zero-byte file, requires `boot_config.memory` to patch the ramdisk fields.
  When OVMF measures the unpatched kernel, RTMR1 ignores guest memory and initrd size.
  When supplied, the initrd path must identify an existing file; an empty path is not treated as omission.
  Omitting `direct.initrd` does not relax the QEMU or OVMF version requirements.
- Direct-boot RTMR2 without initrd or command line: An absent or zero-byte initrd contributes neither an `initrd=initrd` argument nor an initrd digest.
  Only a nonempty resulting command line is measured.
  If `direct.cmdline` is also omitted or empty, no events are extended and RTMR2 remains 48 zero bytes (so the `direct` section may be empty).
  A nonempty initrd still adds the version-dependent argument and contributes its digest, even when `direct.cmdline` is empty.
- QEMU version lookup: An empty `--qemu-version` resolves the archive tip only when calculating direct-boot RTMR1 or [generating ACPI tables](#generating-acpi-tables).
- File paths: Input paths must point to existing files or directories.
  Omit optional paths instead of setting them to empty strings.
  When [generating ACPI tables](#generating-acpi-tables) (direct boot with RTMR0 selected), `boot_config.acpi_tables` is a nonempty output path instead of an input path and `boot_config.cpus` is required.
- ACPI defaults: If you omit `boot_config.rsdp` or `boot_config.table_loader`, the tool derives the missing data from the ACPI tables, whether prebuilt or generated.

### Direct Boot

> **Supported distributions:** Ubuntu 25.04, Ubuntu 26.04

#### Metadata

Create `metadata.json` file with the below metadata:

```
{
  "boot_config": {
    "cpus": 16,
    "memory": "2G",
    "bios": "[path to OVMF.fd]",
    "acpi_tables": "[path to acpi_tables.bin]",
    "rsdp": "[path to rsdp.bin]",
    "table_loader": "[path to table_loader.bin]",
    "smbios": "[path to smbios_tables.bin]"
  },
  "direct": {
    "kernel": "[path to vmlinuz]",
    "initrd": "[path to initrd]",
    "cmdline": "root=/dev/sda1 console=ttyS0"
  }
}
```

#### Metadata Field Descriptions

- `boot_config`: Platform configuration used to compute MRTD and RTMR[0]
  - `cpus`: Number of virtual CPUs allocated to the TD.
  - `memory`: The amount of memory allocated to the TD (e.g., "2G" for 2 gigabytes).
  - `bios`: Path to file (e.g., `OVMF.fd`) containing a virtual BIOS, which is used to boot the TD image.
    - **Ubuntu 25.04**: To use the OVMF binary shipped with Ubuntu 25.04, follow [these instructions](https://github.com/canonical/tdx/tree/main?tab=readme-ov-file#4-setup-host-os) and retrieve the file from `/usr/share/ovmf/OVMF.fd`.
    - **Ubuntu 26.04**: The packaged OVMF image for Intel TDX (`/usr/share/ovmf/OVMF.inteltdx.ms.fd`) enforces Secure Boot.
      `tdx-measure` does not yet support firmware that enforces Secure Boot (see [Secure Boot section](#secure-boot)).
      Use one of the following options to create an OVMF image that does not enforce Secure Boot:

      <details>
      <summary><b><a id="remove-pk-from-ubuntu-2604_ovmf"></a>(1) Disable Secure Boot enforcement by removing <code>PK</code></b></summary>

      1. Install [`virt-fw-vars`](https://gitlab.com/kraxel/virt-firmware) from Ubuntu's Universe repository:
          ```bash
          sudo apt install python3-virt-firmware
          ```

      2. Remove `PK` from the variable store in a copy of the packaged firmware, leaving the original image unchanged:
          ```bash
          virt-fw-vars -i /usr/share/ovmf/OVMF.inteltdx.ms.fd -o OVMF.fd --delete PK
          ```

          This command leaves the stored `SecureBootEnable` setting unchanged.
          Without an enrolled `PK`, OVMF starts in Setup Mode and sets `SecureBoot` to `0x00`, so it does not enforce Secure Boot signature checks.
          OVMF still measures the remaining `KEK`, `db` and `dbx` values into `RTMR[0]`.

      </details>

      <details>
      <summary><b><a id="building-ovmf-from-source-ubuntu-2604"></a>(2) Build OVMF without Secure Boot support from source</b></summary>

      1. Install build dependencies (skip if already installed):
          ```bash
          sudo apt install build-essential nasm acpica-tools uuid-dev
          ```

      2. Download and extract the edk2 source used by Ubuntu 26.04.
          Note that we use the version `2025.11-3ubuntu7.2`, which was the current stable release for Ubuntu 26.04 (Resolute Raccoon) at the time of writing.
          Please check [the edk2 package in Ubuntu page](https://launchpad.net/ubuntu/+source/edk2/) for the newest stable release.
          If a newer version is used, we recommend adjusting the following commands accordingly.
          ```bash
          wget https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/edk2/2025.11-3ubuntu7.2/edk2_2025.11.orig.tar.xz
          wget https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/edk2/2025.11-3ubuntu7.2/edk2_2025.11-3ubuntu7.2.debian.tar.xz
          wget https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/edk2/2025.11-3ubuntu7.2/edk2_2025.11-3ubuntu7.2.dsc
          dpkg-source -x edk2_2025.11-3ubuntu7.2.dsc
          ```

      3. Build OVMF by mirroring the `build-ovmf-inteltdx-ms` target in `debian/rules`, with the single change of `-DSECURE_BOOT_ENABLE=FALSE` instead of `TRUE`:
          ```bash
          cd edk2-2025.11
          make -C BaseTools
          source edksetup.sh
          DEB_VERSION=$(dpkg-parsechangelog -l debian/changelog -S Version)
          SOURCE_DATE_EPOCH=$(dpkg-parsechangelog -l debian/changelog -S Timestamp)
          RELEASE_DATE=$(date -d@"$SOURCE_DATE_EPOCH" "+%m/%d/%Y")
          VENDOR="$(lsb_release -is) distribution of EDK II"
          build -p OvmfPkg/IntelTdx/IntelTdxX64.dsc -a X64 -t GCC5 -b RELEASE \
            -DCC_MEASUREMENT_ENABLE=TRUE -DNETWORK_HTTP_BOOT_ENABLE=TRUE \
            -DNETWORK_IP6_ENABLE=TRUE -DNETWORK_TLS_ENABLE \
            -DTPM2_ENABLE=TRUE -DFD_SIZE_4MB \
            -DBUILD_SHELL=FALSE -DSECURE_BOOT_ENABLE=FALSE -DSMM_REQUIRE=FALSE \
            --pcd PcdFirmwareVendor=L"$VENDOR\0" \
            --pcd PcdFirmwareVersionString=L"$DEB_VERSION\0" \
            --pcd PcdFirmwareReleaseDateString=L"$RELEASE_DATE\0"
          ```

          The resulting `OVMF.fd` is at `Build/IntelTdx/RELEASE_GCC5/FV/OVMF.fd`.

      4. Verify the existence of the OVMF binary:
          ```bash
          ls Build/IntelTdx/RELEASE_GCC5/FV/OVMF.fd
          ```

      </details>

  - `acpi_tables`: Path to a file containing ACPI tables, which describe the hardware configuration and device tree that the TD uses to discover and configure hardware.
    By using the `--create-acpi-tables` flag of the `tdx-measure` tool, the ACPI tables are generated automatically and stored to a file at the path provided by `acpi_tables`.
    Alternatively, a file containing the ACPI tables can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.
  - `rsdp`: Path to a file containing a Root System Description Pointer (RSDP), which is an ACPI data structure that provides the address of the RSDT/XSDT table.
    By using the `--create-acpi-tables` flag of the `tdx-measure` tool, the ACPI tables are generated automatically and the RSDP is derived from these tables automatically.
    In this case, this flag is not needed.
    Alternatively, a file containing the RSDP can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.
    In this case, the extracted file can be provided with this flag.
  - `table_loader`: Path to a file containing a ACPI table loader, which contains QEMU-specific commands for loading and patching ACPI tables.
    By using the `--create-acpi-tables` flag of the `tdx-measure` tool, the ACPI tables are generated automatically and the ACPI table loader is derived from these tables automatically.
    In this case, this flag is not needed.
    Alternatively, `table_loader.bin` can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.
    In this case, the extracted file can be provided with this flag.
  - `smbios` *(optional)*: Path to file (e.g., `smbios_tables.bin`) containing the SMBIOS table, which describes the platform's hardware and firmware inventory.
    The file can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.
    Required from OVMF 2025.05 onwards, since that release measures the SMBIOS table into `RTMR[0]`; without it, the tool's `RTMR[0]` prediction will not match for those OVMF versions.
    With `-cpu host`, the SMBIOS processor information (type 4) contains the host CPU signature, which is measured. Extract the file on a host with the same CPU model as the target, or pin the value with QEMU's `-smbios type=4,processor-id=...` option on both.
  - `qemu` *(optional)*: Generic QEMU shape descriptor consumed by `--create-acpi-tables`.
    When present, the QEMU command is built from this block plus a minimal set of measurement-related core flags (`-smp ... -m ... -bios ... -nodefaults -vga none -nographic -no-reboot`).
    When absent, the tool falls back to the Canonical direct-boot args (see Canonical's [`boot_direct.sh`](https://github.com/canonical/tdx/blob/a599cf54510ec81667cedfb183e4da9f96be536d/guest-tools/direct-boot/boot_direct.sh#L54-L68)).
    If your TD configuration does not match Canonical's, you need to provide the QEMU shape matching your TD configuration, otherwise the tool's `RTMR[0]` prediction will not match the value measured by a real TD.
    The dumper is an ordinary VM in a container that bind-mounts only the BIOS and the `acpi_tables` input files, so the fields marked *(rewritten)* below are not passed through verbatim: they are substituted with self-contained equivalents, and each substitution or drop is logged as a warning.
    The whole block is checked before the dumper image is built, so a rejected entry is reported right away.
    This lets a block be copied verbatim from a real launch, because ACPI describes device topology rather than disk contents or backend state.
    Fields:
    - `machine` *(required when block is present, rewritten)*: value passed to `-machine`, e.g. `"q35,kernel_irqchip=split,memory-backend=mem0"`.
      `confidential-guest-support=` is dropped, because the dumper does not create a TDX guest object; the object the dropped property referred to is removed from `objects` as well, so nothing is left dangling.
      `smm=off` and `pic=off` are appended when omitted.
      When duplicates exist, QEMU last-wins semantics apply: only the final value of each flag is checked, so `smm=on,smm=off` is accepted (effective value `off`) while `smm=off,smm=on` is rejected (effective value `on`).
    - `cpu` *(optional, default `"host"`)*: value passed verbatim to `-cpu`.
      Use a named model with an explicit `phys-bits=N` (e.g. `"Skylake-Server,phys-bits=46"`) to make the run independent of the host CPU.
    - `accel` *(optional, default `"kvm"`)*: value passed verbatim to `-accel`.
      Use `"tcg"` to skip KVM (CI runners without `/dev/kvm`, ARM hosts via x86 emulation, …).
      Without `/dev/kvm`, `"kvm"` falls back to TCG: `-cpu host` becomes `max`, KVM-only CPU properties are dropped and `phys-bits` is set from CPUID.
      Without `/dev/vhost-vsock`, a `vhost-vsock-pci` device is replaced by a `qemu-xhci` controller in the same PCI slot.
      With it, the device gets a random `guest-cid`, because the TD keeps its own CID while it runs.
      Neither changes the ACPI tables, so they can be generated inside a TD whose kernel does not expose them.
    - `globals`: list of strings, each emitted as `-global <value>`.
    - `objects` *(rewritten)*: list of strings, each emitted as `-object <value>`.
      Both the flat `key=value` syntax and the JSON syntax QEMU accepts are understood, since a `tdx-guest` needs JSON to express a nested `quote-generation-socket`.
      In the flat syntax the type may be the leading bare token or an explicit `qom-type=`, and a repeated property takes its last value, as in QEMU.
      The same applies to `netdevs` (`type=`) and `devices` (`driver=`).
      A `memory-backend-file` or `memory-backend-memfd` entry becomes a plain `memory-backend-ram` with the same `id` and `size`, since `mem-path` names a host path and memfd/hugetlb support is host-specific, while only `id` and `size` shape the tables.
      Such an entry without `id` or `size` is rejected, because neither can be inferred.
      The entry that `machine` referred to through `confidential-guest-support=` is dropped, because removing that property leaves nothing pointing at it and it only describes a TD the dumper does not create.
      `secret`, `secret_keyring` and `tls-creds-*` entries are dropped, because they hold host credentials, and every chardev, netdev or block backend that could reference them is collapsed as described below.
      A `thread-context` entry is dropped too, because it pins host CPUs and its only consumer, a memory backend's `prealloc-context=`, is removed by the rewrite above.
      An `rng-random` or `rng-egd` entry becomes `rng-builtin` with the same `id`, since it reads a host entropy device or daemon, while the referencing `virtio-rng` frontend only needs some backend.
      Every other object type is passed through verbatim.
    - `numas`: list of strings, each emitted as `-numa <value>`.
      The value is any `-numa` sub-type (`node`, `dist`, `cpu`, `hmat-lb`, `hmat-cache`), e.g. `"node,nodeid=0,cpus=0-3,memdev=mem0"`.
      A `memdev=` reference resolves against `objects` regardless of the order the two are emitted in.
    - `acpi_tables`: list of strings, each emitted as `-acpitable <value>`.
      This adds an extra table to the ones QEMU generates, and is distinct from the top-level `boot_config.acpi_tables`, which is a path to the dumped table blob.
      The files named by `file=` or `data=` (a `:`-separated list) are resolved relative to `metadata.json`, like the other paths, and are mounted read-only into the container with their paths rewritten to match.
    - `chardevs` *(rewritten)*: list of strings, each emitted as `-chardev <value>`.
      Every entry becomes `null,id=<id>`, since no chardev backend shapes the tables, while sockets, files, ptys and fds all depend on the host, and a listening socket would block the dumper waiting for a client.
      The `id` is preserved so a referencing device still resolves, and so is `mux=`, so a chardev shared by several frontends still realizes.
      An entry left unreferenced by a `devices` or `netdevs` rewrite is dropped entirely.
      An entry without `id` is rejected, because nothing else identifies it.
    - `netdevs` *(rewritten)*: list of strings, each emitted as `-netdev <value>`.
      Every entry becomes `user,id=<id>,restrict=on`, since no netdev backend shapes the tables, while `vhost-user`, `tap`, `vhost-vdpa`, `bridge` and client sockets all depend on the host, and even `user` can through `smb=`, `tftp=` or `hostfwd=`.
      The `id` is preserved so a referencing `-device ...,netdev=<id>` still resolves, and `restrict=on` keeps the dumper off the network.
      An entry without `id` is rejected, because nothing else identifies it.
    - `blockdevs` *(rewritten)*: list of strings, each emitted as `-blockdev <value>`.
      Every entry is collapsed to `driver=null-co,node-name=<original>`, so `node-name` is required and an entry without one is rejected.
      QEMU separates the block backend (`-blockdev`) from the guest-visible hardware (`-device`), which binds to a backend only by `node-name`, so the dumper does not need to reproduce the original node graph; collapsing every entry also removes each host-specific property (`filename`, `aio`, `cache.*`, `locking`, `server.*`, …) without having to enumerate them.
      An entry used as firmware storage through `-machine pflash0=`/`pflash1=` is rejected instead, because an empty backing cannot stand in for firmware; the dumper expects TDVF to come from the `bios` field.
    - `drives` *(rewritten)*: list of strings, each emitted as `-drive <value>`.
      `-drive` is the legacy syntax that carries backend and frontend in one string, so an entry is rewritten whenever it has any property other than the frontend ones QEMU defines for it (`id`, `if`, `bus`, `unit`, `index`, `media`, `read-only`), whether its backing is named by `file=`, by nested `file.*` options or by a `driver=` with its own options.
      The rewrite keeps only those frontend properties and replaces the backing with `driver=null-co`, because the backend options (`format`, `aio`, `cache`, `l2-cache-size`, …) depend on the replaced driver and `null-co` rejects them.
      An entry with only frontend properties, such as an empty CD-ROM drive, is passed through verbatim.
      An `if=pflash` entry is rejected instead, because QEMU ignores `-bios` once pflash is configured and an empty backing cannot stand in for firmware; the dumper expects TDVF to come from the `bios` field.
    - `devices` *(rewritten)*: list of strings, each emitted as `-device <value>`.
      **Order is part of the API contract**: QEMU's PCI auto-slot assignment iterates `-device` arguments in command-line order and picks the lowest free slot, so `devices` must be authored in the same order as the reference launch you are mirroring.
      A `slot=N` argument on a `pcie-root-port` is only a hint and shifts if the slot is already taken by an earlier auto-assigned device.
      Order within `globals` / `objects` / `netdevs` / `fw_cfg` does not influence the ACPI tables.
      A `vhost-user-blk-pci`, `vhost-user-scsi-pci` or `vhost-user-rng-pci` frontend becomes its emulated `virtio-*` equivalent and loses its `chardev=` reference.
      A `-transitional` or `-non-transitional` suffix is carried over to the replacement, so the guest-visible interface is unchanged.
      The device itself is kept, so the PCI topology the tables describe is unchanged; the block frontend additionally gets a synthesized `null-co` backend, and the socket chardev it used is dropped.
      A SCSI frontend also loses `bootindex`, `boot_tpgt` and `t10_pi`, which `virtio-scsi-pci` does not define.
      The synthesized backend is named `acpi-<device id>` (or `acpi-virtio-disk` without an id), with a numeric suffix when a `blockdevs` node name, a `drives` id or an earlier synthesized backend already uses the name.
      Every `virtio-net-pci` variant loses `tx_queue_size`, which QEMU caps at 256 for the `user` peer every netdev becomes; the queue size does not shape the tables.
      A `vfio-*`, `vhost-scsi*`, `vhost-vdpa*` or other `vhost-user-*` device is rejected, because it needs host hardware or a backend process, and QEMU has no self-contained equivalent to substitute without changing the PCI topology.
      Every other device type is passed through verbatim.
    - `fw_cfg`: list of strings, each emitted as `-fw_cfg <value>`.
    - `serial` *(optional)*: value passed to `-serial`.
      When omitted, no `-serial` flag is emitted.
      **Only `"stdio"` is currently supported**; the field is rejected at parse time if set to anything else.

The boot section selects the boot mode when `--boot-mode` is omitted: `direct`, `indirect`, or [`uki`](#uki-boot); specify at most one.
Without one, only platform measurements (`mrtd`, `rtmr0`) work, defaulting to direct boot unless `--boot-mode` overrides it.

- `direct`: Direct boot specific configuration used to compute RTMR[1] and RTMR[2].
  The following list is complete; any other key causes a metadata parse error.
  - `kernel`: Path to file (e.g., `vmlinuz`) of kernel image, which will be directly loaded and executed by OVMF.
    - **Ubuntu 25.04**: The file can be obtained by following [these instructions](https://github.com/canonical/tdx/tree/main/guest-tools/direct-boot#prerequisites).
    - **Ubuntu 26.04**: Download the TD guest cloud image and extract the kernel and initrd from it:
        ```bash
        wget https://cloud-images.ubuntu.com/resolute/current/resolute-server-cloudimg-amd64.img
        sudo apt install python3-apt qemu-utils
        sudo python3 scripts/extract_kernel_initrd.py resolute-server-cloudimg-amd64.img
        ```
        > **Note:** The extractor connects the image to an NBD device and mounts its partitions read-only, so it requires root privileges but does not use or need access to the host kernel image.
        > It automatically disconnects the NBD device and preserves ownership of extracted files for the user who invoked `sudo`.
        > If the loaded NBD module cannot expose enough image partitions, the extractor reports the required `modprobe` commands.
  - `initrd` *(optional)*: Path to file (e.g., `initrd.img`) of initial RAM disk, which is a temporary root filesystem loaded into memory during boot, containing drivers and tools needed to mount the actual root filesystem.
    Omit it or set it to `null` when no initrd is supplied to QEMU.
    - **Ubuntu 25.04**: The file can be obtained by following [these instructions](https://github.com/canonical/tdx/tree/main/guest-tools/direct-boot#prerequisites).
    - **Ubuntu 26.04**: Use the same guest image and [`extract_kernel_initrd.py`](scripts/extract_kernel_initrd.py) script as described for `kernel` above.
  - `cmdline`: Kernel command line parameters.
    These parameters specify the kernel command line arguments that are passed to QEMU using the `-append` option.

Note: For direct boot, `boot_order` and `path_boot_xxxx` do not need to be specified in the metadata file, as there is only one standardized BootOrder variable and a corresponding Boot#### UEFI variable.
These are calculated by the tool automatically.

#### Generating ACPI tables

When `--create-acpi-tables` is passed, the tool builds a small Docker image that patches QEMU to dump `etc/acpi/tables` and exits before TD entry.
This requires a working `docker` (with buildx) and, when `accel: "kvm"` is in effect, KVM on the host.

The three parameters that control QEMU — version (`--qemu-version`), package source (`--qemu-source`), and base OCI image (`--qemu-base-image`) — can be supplied in one of three ways:

- **Distribution only** (`--distribution`): all three values are resolved from a known-good pin for the given distribution (`1:9.2.1+ds-1ubuntu4+tdx2.0~ppa2` for `ubuntu:25.04`, `1:10.2.1+ds-1ubuntu4` for `ubuntu:26.04`), so the same metadata and CLI flags always produce the same ACPI bytes regardless of when the run happens.
- **Distribution with overrides**: `--distribution` sets the defaults and individual flags (`--qemu-version`, `--qemu-source`, `--qemu-base-image`) override specific values — useful, for example, to validate a Stable Release Update (a post-release Ubuntu bug-fix package) or to fetch the latest QEMU published for the base image's release (e.g., `resolute` for `ubuntu:26.04`) by passing `""` for `--qemu-version`.
- **Explicit parameters only**: omit `--distribution` and supply `--qemu-source` and `--qemu-base-image` directly; in this case `--qemu-version` is also available but optional.

The following examples illustrate the common invocation patterns:

```
# Use distribution's pinned QEMU version (default):
--distribution ubuntu:26.04 --create-acpi-tables

# Override with an explicit QEMU version:
--distribution ubuntu:26.04 --create-acpi-tables --qemu-version '1:10.2.1+ds-1ubuntu5'

# Fetch the latest QEMU for the distribution's release:
--distribution ubuntu:26.04 --create-acpi-tables --qemu-version ""

# Without --distribution, provide explicit QEMU parameters:
--qemu-source main --qemu-base-image 'ubuntu:26.04@sha256:...' --create-acpi-tables
```

#### Generating metadata from a QEMU command line

Use [`qemu_to_metadata.py`](scripts/qemu_to_metadata.py) to generate a `metadata.json`
from a running QEMU process or a saved QEMU launch command.

For a VM running on this machine:

```bash
./scripts/qemu_to_metadata.py --pid 12345 -o metadata.json
```

For a VM running on another host:

```bash
ssh tdx-host cat /proc/12345/cmdline | ./scripts/qemu_to_metadata.py --stdin -o metadata.json
```

For a saved command line or launch script:

```bash
./scripts/qemu_to_metadata.py -f launch-td.sh -o metadata.json
```

A `/proc/<pid>/cmdline` capture is preferred because the kernel has already
separated its arguments. Shell command files are also supported, but quoting,
variables, and unquoted spaces may prevent exact reconstruction.

Review all warnings after conversion. Fields that cannot be read from the QEMU
command are left out of `metadata.json` and reported as warnings. `rsdp` and
`table_loader` are then derived from `acpi_tables`. Add the other reported
fields (for example `smbios` for OVMF 2025.05 and later, or the indirect-boot
files dumped from the TD) before measurement. Use `--strict` to fail when the
command contains unsupported options, such as an explicit `-smp` CPU topology
or a non-disk device that boots ahead of the disk.

For an indirect boot, the converter takes `indirect.qcow2` from the disk
device with the lowest `bootindex`. Without a `bootindex`, it uses an image only
when exactly one is qcow2 (a `.qcow2` file, `format=qcow2`, or a qcow2
`-blockdev`), so a raw cloud-init seed is never taken for the guest image.

### Indirect Boot

> **Supported distributions:** Ubuntu 24.04

The guest OS must be Ubuntu 24.04, since later Ubuntu releases measure boot events that `tdx-measure` does not model yet.
Whenever `qcow2`, or `disk` inside the TD, is given, `tdx-measure` checks the `/etc/os-release` of its root filesystem and rejects any other guest OS.
The host distribution (`--distribution`) does not matter for this check.
Earlier versions did not check the guest OS, so indirect-boot measurements with a `qcow2` or `disk` that holds another guest OS now fail.

#### Metadata

Create `metadata.json` file with the below metadata:

```
{
  "boot_config": {
    "cpus": 32,
    "memory": "10G",
    "bios": "[path to OVMF.fd]",
    "acpi_tables": "[path to acpi_tables.bin]",
    "rsdp": "[path to rsdp.bin]",
    "table_loader": "[path to table_loader.bin]",
    "boot_order": "[path to BootOrder.bin]",
    "path_boot_xxxx": "[path to directory containing Bootxxxx.bin files]"
  },
  "indirect": {
    "qcow2": "[path to tdx-guest-ubuntu-24.04-generic.qcow2]",
    "cmdline": "console=ttyS0 root=/dev/vda1",
    "mok_list": "[path to MokList.bin]",
    "mok_list_trusted": "[path to MokListTrusted.bin]",
    "mok_list_x": "[path to MokListX.bin]",
    "sbat_level": "[path to SbatLevel.bin]",
    "shim_fallback": false
  }
}
```

#### Metadata Field Descriptions

- `boot_config`: Platform configuration used to compute MRTD and RTMR[0]
  - `cpus`: Number of virtual CPUs allocated to the TD.
  - `memory`: The amount of memory allocated to the TD (e.g., "2G" for 2 gigabytes).
  - `bios`: Path to file (e.g., `OVMF.fd`) containing a virtual BIOS, which is used to boot the TD image.
    The file can be obtained by setting up the host OS following [these instructions](https://github.com/canonical/tdx/tree/main?tab=readme-ov-file#4-setup-host-os) and retrieving it from `/usr/share/ovmf/OVMF.fd`.
    For firmware built with Secure Boot support, see [Secure Boot](#secure-boot).
  - `acpi_tables`: Path to file containing ACPI tables, which describe the hardware configuration and device tree that the TD uses to discover and configure hardware.
    The file can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.
  - `rsdp`: Path to file containing a Root System Description Pointer (RSDP), which is an ACPI data structure that provides the address of the RSDT/XSDT table.
    The file can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.
  - `table_loader`: Path to file containing a ACPI table loader, which contains QEMU-specific commands for loading and patching ACPI tables.
    The file can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.
  - `boot_order`: Path to file containing a UEFI BootOrder variable, which specifies the order in which the firmware attempts to boot from different boot options.
    The file can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.
  - `path_boot_xxxx`: Path to directory containing files (e.g., `Boot0000.bin`, `Boot0001.bin`, `Boot0002.bin`) for each Boot#### UEFI variables.
    Each variable defines a specific boot option with its device path and description.
    These files can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.

- `indirect`: Indirect boot specific configuration used to compute RTMR[1] and RTMR[2]
  - `qcow2`: Path to guest OS disk image in QCOW2 format.
    The image contains the guest filesystem with the bootloader chain (e.g., SHIM and Grub) and a kernel.
    The image can be created by following [these instructions](https://github.com/canonical/tdx/tree/main?tab=readme-ov-file#5-create-td-image).
    `MRTD` does not require `qcow2`, but `RTMR[1]` and `RTMR[2]` do.
    For `RTMR[0]`, `qcow2` is required only when `shim_fallback` and `boot_current` are omitted and the firmware was built without Secure Boot support.
    In that case, `tdx-measure` checks the image's `NvVars` to detect a [shim fallback boot](#shim-fallback-boot).
  - `disk`: Instead of `qcow2`, the boot disk of the running TD (e.g. `/dev/vda`), to [measure inside the TD](#measuring-inside-the-td).
    Set at most one of `qcow2` and `disk`; only `--platform-only` can omit both, see [Shim fallback boot](#shim-fallback-boot) for when `shim_fallback` is required.
  - `rootfs` (optional, with `disk`): The directory where the TD mounts the root filesystem holding `/boot` and `/boot/efi`. Defaults to `/`.
  - `boot_current` (optional): Path to file containing the UEFI BootCurrent variable of the boot to measure, which tells whether [shim fell back](#shim-fallback-boot).
    The file and the Boot#### file it names can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside that TD.
  - `cmdline`: Kernel command line parameters.
    These parameters can be obtained by executing `cat /proc/cmdline` inside a TD, which is configured identically to the target configuration.
  - `mok_list`: Path to file containing a Machine Owner Key (MOK) list for Secure Boot.
    Contains user-enrolled keys that supplement the vendor-provided Secure Boot keys.
    The file can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.
  - `mok_list_trusted`: Path to file containing a MOK trusted list.
    Contains additional trusted keys for Secure Boot verification.
    The file can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.
  - `mok_list_x`: Path to file containing a MOK blacklist (forbidden keys).
    Contains keys that have been explicitly revoked and should not be trusted.
    The file can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.
  - `sbat_level`: Path to file containing a SBAT (Secure Boot Advanced Targeting) revocation list.
    Used to revoke specific bootloader versions without revoking their signing keys.
    The file can be extracted by running the [`extract_config_files.py`](scripts/extract_config_files.py) script inside a TD, which is configured identically to the target configuration.
  - `shim_fallback` (optional boolean): Set to `true` to calculate expected measurements for a shim fallback boot, or `false` for a boot without fallback.
    See [Shim fallback boot](#shim-fallback-boot) for automatic detection and when to set this field explicitly.

#### Shim fallback boot

In Ubuntu's indirect boot chain, shim is the UEFI bootloader that starts GRUB.
A shim fallback boot is an alternate way to reach the installed shim when OVMF has no boot option that points to it.
The fallback path changes the expected RTMR values because it runs additional EFI programs and changes which events are measured.

##### When fallback occurs

OVMF starts the installed shim (`EFI/ubuntu/shimx64.efi`) directly only if one of its boot options names it.
Otherwise, OVMF starts the removable-media loader `EFI/BOOT/BOOTX64.EFI`, a copy of shim that runs `fbx64.efi`.
The fallback program creates boot options from `EFI/ubuntu/BOOTX64.CSV` and starts the installed shim.

Whether the boot option persists depends on how OVMF was built:

- **With Secure Boot support:** OVMF does not save boot options across boots in `NvVars`, so fallback occurs on every boot, even when Secure Boot is disabled.
- **Without Secure Boot support:** OVMF saves boot options in `NvVars` on the EFI System Partition (ESP), so fallback occurs until a usable boot option is saved, typically on the first boot of a fresh image.

##### What changes in the measurements

- **`RTMR[0]`:** A fallback boot measures `SbatLevel` twice and measures only the boot options OVMF generated.
  When calculating expected values, `tdx-measure` excludes captured options that name a file from `boot_order` and `path_boot_xxxx`, because those captures include options created later by `fbx64.efi`.
- **`RTMR[1]`:** A fallback boot adds measurements of `BOOTX64.EFI` and `fbx64.efi`.
- **`RTMR[2]`:** A fallback boot measures the MOK variables twice.

`MRTD` does not depend on the boot path.
For fallback measurements that use the disk image, `tdx-measure` requires `EFI/ubuntu/BOOTX64.CSV` to specify that `fbx64.efi` starts `shimx64.efi` without arguments.

##### Automatic detection and overrides

To measure a boot that already happened, set `boot_current` to its captured BootCurrent variable: shim fell back if and only if the boot option that OVMF started names no file, or names the removable-media loader `\EFI\BOOT\BOOTX64.EFI` itself, because the options that `fbx64.efi` creates name the installed shim.
The Boot#### capture that BootCurrent names must be in `boot_config.path_boot_xxxx`.

When `shim_fallback` and `boot_current` are omitted, `tdx-measure` checks the firmware specified by `boot_config.bios`.
If the firmware was built with Secure Boot support, the tool predicts fallback without inspecting the disk for `NvVars`.
Otherwise, the tool needs `indirect.qcow2` and predicts fallback if `/boot/efi/NvVars` is absent or contains no saved non-fallback boot option.
The tool warns when detection depends on `NvVars`, because the predicted measurements then depend on the disk image's current boot state.

Set `shim_fallback` explicitly to bypass detection, for example, to `false` for subsequent boots of a disk with a saved boot option.
Without `shim_fallback` or `boot_current`, `RTMR[1]` and `RTMR[2]` need `boot_config.bios`, which they do not use otherwise, and `RTMR[0]` needs `indirect.qcow2` when the firmware lacks Secure Boot support (see [Required Inputs](#required-inputs)).

If the verifier needs to accept both the first boot and later boots with a saved boot option, calculate expected values with `shim_fallback` set to `true` and to `false`.
If the verifier expects only one of those boot paths, accept only the corresponding values.
For firmware built with Secure Boot support, only the fallback reference values are needed.

##### Upgrading

- Earlier versions always calculated measurements for a boot without fallback, so expected values may change for fallback boots.
  Set `shim_fallback: false` to reproduce the earlier values.
- Indirect-boot `RTMR[1]` and `RTMR[2]` now need `boot_config.bios` unless `shim_fallback` or `boot_current` is set.

#### Measuring inside the TD

A TD can compute its own expected RTMRs from its boot disk, e.g. to check them against its event log or TDREPORT without access to the host.
Copy the `OVMF.fd` that the host starts the TD with, the `tdx-measure` binary, and `scripts/extract_config_files.py` into a working directory inside the TD, then run the extractor as root in an empty `config/` subdirectory:

```bash
mkdir config && cd config
sudo python3 ../extract_config_files.py
```

The script extracts the files into the current directory, including `BootCurrent.bin` and `smbios_tables.bin`, and prints the candidate boot disk backing `/boot/efi` (verify that it matches the disk OVMF booted from before setting `disk`).
Its `acpi_tables.bin` requires the `qemu_fw_cfg` kernel module (e.g. in Ubuntu's `linux-modules-extra` package).
Then write the [metadata](#metadata-1) with `disk` set to the printed boot disk, `boot_current` to `BootCurrent.bin`, `path_boot_xxxx` to the directory of the extracted files, `smbios` to `smbios_tables.bin` (required for OVMF 2025.05 or later), `cmdline` from `/proc/cmdline`, and `memory` matching QEMU's `-m`:

```
{
  "boot_config": {
    "cpus": 2,
    "memory": "4G",
    "bios": "OVMF.fd",
    "acpi_tables": "config/acpi_tables.bin",
    "rsdp": "config/rsdp.bin",
    "table_loader": "config/table_loader.bin",
    "smbios": "config/smbios_tables.bin",
    "boot_order": "config/BootOrder.bin",
    "path_boot_xxxx": "config"
  },
  "indirect": {
    "disk": "/dev/vda",
    "boot_current": "config/BootCurrent.bin",
    "cmdline": "[contents of /proc/cmdline]",
    "mok_list": "config/MokListRT.bin",
    "mok_list_trusted": "config/MokListTrustedRT.bin",
    "mok_list_x": "config/MokListXRT.bin",
    "sbat_level": "config/SbatLevelRT.bin"
  }
}
```

```bash
cd .. && sudo tdx-measure metadata.json --ovmf-version <OVMF version> --json
```

Inside the TD, `/boot/efi/NvVars` tells nothing about the running boot, since OVMF writes it during the boot, so tdx-measure requires `boot_current` or `shim_fallback` with `disk`.
The measurement matches the running boot only while the files it measured are unchanged: the GPT of `disk` (e.g. cloud-init's `growpart` rewrites it on the first boot), shim, Grub, the kernel and the initrd.

### UKI Boot

A Unified Kernel Image (UKI) bundles systemd-stub with the kernel (`.linux` section), the initrd (`.initrd`) and the kernel command line (`.cmdline`), e.g. as built by `ukify`.
OVMF starts it as the removable-media loader `EFI/BOOT/BOOTX64.EFI` on the ESP, systemd-stub starts the kernel, and the kernel EFI stub measures the command line and the initrd.
tdx-measure reads the UKI from the disk and its sections, so `metadata.json` only names the disk:

```
{
  "boot_config": { ... as for indirect boot ... },
  "uki": {
    "qcow2": "[path to the disk image with the UKI as /boot/efi/EFI/BOOT/BOOTX64.EFI]"
  }
}
```

- `uki`: UKI boot specific configuration used to compute RTMR[1] and RTMR[2]
  - `qcow2`: Path to guest OS disk image in QCOW2 format, whose ESP is mounted at `/boot/efi`.
  - `disk`, `rootfs`: Instead of `qcow2`, as for [indirect boot](#measuring-inside-the-td); `extract_config_files.py` prints the boot disk inside the TD.

`RTMR[1]` holds the GPT, the UKI and the kernel; `RTMR[2]` holds the command line as systemd-stub passes it and the initrd.
tdx-measure logs the systemd-stub, kernel EFI stub and kernel versions it reads from the UKI, the command line and the initrd size, and `--transcript` includes them.
How systemd-stub mangles `.cmdline` depends on its version, which tdx-measure reads from the `.sdmagic` section:

| systemd-stub | Distributions | `.cmdline` as passed to the kernel |
|---|---|---|
| 252.3 to 252.5 | Early systemd 252 | Control characters turned into spaces (trailing spaces preserved) |
| 252.6 to 254.x | veLinux, Debian 12 (252.39) | Control characters turned into spaces, trailing spaces trimmed |
| 255.0 to 255.x | Ubuntu 24.04 (255.4) | Control characters and DEL turned into spaces, leading and trailing whitespace trimmed (empty or all-whitespace `.cmdline` rejected) |

Like systemd-stub, tdx-measure uses the last section whose name starts with the expected one, e.g. `.initrdX` after `.initrd`.
`RTMR[0]` is measured as for indirect boot, without `SbatLevel`.
Only this layout is supported: the UKI is the removable-media loader `EFI/BOOT/BOOTX64.EFI` on the ESP of the boot disk, which OVMF starts from the boot option it creates for the disk.
UKIs that systemd-boot starts, e.g. from `EFI/Linux`, or that a boot option starts from another path are not, since the boot chain and its measurements differ.

tdx-measure fails rather than mispredict for:
- systemd-stub before 252.3, which passes `.cmdline` unmangled, and 256 or later, which measures the UKI sections into the RTMRs itself.
- `.pcrsig*` / `.pcrpkey*` sections, `EFI/BOOT/BOOTX64.EFI.extra.d`, `loader/addons` and `loader/credentials` on the ESP, from which systemd-stub extends the command line or the initrd.
- Kernels whose EFI stub predates version 1.0, which systemd-stub starts through the EFI handover protocol.
- An `.initrd` section with `noinitrd` anywhere in the command line, with which the kernel may ignore the initrd.
- Sections whose `VirtualSize` exceeds 1 GiB.

Other sections are accepted, e.g. `.dtb`, which systemd-stub installs as a devicetree without changing the command line or the initrd, and `.ucode`, `.dtbauto` and `.profile`, which only systemd-stub 256 and later process.

The kernel EFI stub must measure into the TDX RTMRs: Linux 6.9 and later do, and so do Ubuntu 24.04's 6.8 kernels (validated with 6.8.0-51 and 6.8.0-147) and veLinux's 6.6.63 kernel, which backports it; upstream 6.6.y kernels do not.
tdx-measure reads the kernel version from the setup header of `.linux` and warns, without failing, when it is older than 6.9 or unknown, since the version alone cannot tell whether a distribution backported the measurement.
The prediction also assumes that OVMF starts the UKI from the boot option it creates for the disk, which passes no load options: systemd-stub would otherwise use them as the command line, unless Secure Boot is enabled.

### Secure Boot

OVMF can be built with Secure Boot support (`SECURE_BOOT_ENABLE`).
Such firmware enforces Secure Boot only if a Platform Key (`PK`) is enrolled and the stored `SecureBootEnable` setting is either absent (enabled by default) or starts with `0x01`.
OVMF derives the one-byte `SecureBoot` status at boot: `0x01` means enforcement is active, and `0x00` means it is not.

Removing `PK` from the firmware image before boot leaves `SecureBootEnable` unchanged.
Without an enrolled `PK`, OVMF enters Setup Mode and derives `SecureBoot = 0x00`.
Setting `SecureBootEnable` to `0x00` instead disables enforcement without removing `PK`.

`tdx-measure` supports firmware built with Secure Boot support only as long as it does not enforce Secure Boot.
In this case, OVMF measures the derived `SecureBoot` status and the variable-store values for `PK`, `KEK`, `db`, `dbx` and, if nonempty, `dbt` into `RTMR[0]`.
Removing `PK` does not remove `KEK`, `db` or `dbx`, so OVMF still measures their remaining values.
For firmware that enforces Secure Boot, the tool reports an error, because image verification then adds `EV_EFI_VARIABLE_AUTHORITY` events to `RTMR[0]`, which the tool does not model yet.

To tell whether the firmware was built with Secure Boot support, the tool looks for `SecureBootConfigDxe` in the firmware volumes, so it must be able to decode them.
It decodes uncompressed and LZMA-compressed (`gLzmaCustomDecompressGuid`, the OVMF default) sections, and reports an error for firmware compressed otherwise, e.g., with Tiano, Brotli or `gLzmaF86CustomDecompressGuid`.
For firmware built without Secure Boot support, the variables are measured as absent.
The tool reports an error if the variable store of such firmware contains a non-empty value for any of them, because OVMF `edk2-stable202511` and later load that store even without Secure Boot support.

### Transcript

The transcript flag makes it possible to generate a human-readable transcript from the different binary configuration files.
The command line tool `iasl` needs to be installed in order to disassembled the ACPI tables and include its representation in the transcript.
Transcripts include ACPI and boot-variable details only when RTMR0 is selected, and the command line, UKI details, and indirect-boot MOK/SBAT details only when RTMR2 is selected.
`indirect.sbat_level` is optional and is used only for the transcript, not for measurement.
MRTD-only and RTMR1-only transcripts contain the transcript header without unrelated metadata sections.

## Prerequisite

### Install Rust

[If not already done] Install Rust dependency, install Rust, activate it in the current shell, and test the installation:
```
sudo apt update
sudo apt install build-essential
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
cargo --version
```
See [Rust's installation documentation](https://www.rust-lang.org/tools/install) for more detailed information.

### Install jq

> [!NOTE]
> This prerequisite is only required when generating ACPI tables in Direct Mode with `--create-acpi-tables`.

[If not already done] Install jq with the following command:
```
sudo apt-get install jq
```

### Install Docker

> [!NOTE]
> This prerequisite is only required when generating ACPI tables in Direct Mode with `--create-acpi-tables`.

> [!NOTE]
> See [Docker's installation documentation](https://docs.docker.com/engine/install/ubuntu/) and [Docker's post-installation steps](https://docs.docker.com/engine/install/linux-postinstall/) for more detailed information.

[If not already done] Install Docker with the following steps:

1. Add Docker's official GPG key:
    ```
    sudo apt update
    sudo apt install ca-certificates curl
    sudo install -m 0755 -d /etc/apt/keyrings
    sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    sudo chmod a+r /etc/apt/keyrings/docker.asc
    ```

2. Add Docker's package repository:
    ```
    sudo tee /etc/apt/sources.list.d/docker.sources <<EOF
    Types: deb
    URIs: https://download.docker.com/linux/ubuntu
    Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
    Components: stable
    Signed-By: /etc/apt/keyrings/docker.asc
    EOF
    ```

3. Install the Docker packages:
    ```
    sudo apt update
    sudo apt install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    ```

4. Manage Docker as a non-root user:
    ```
    sudo groupadd docker
    sudo usermod -aG docker $USER
    ```

    - Log out and log back in so that your group membership is re-evaluated.
    - Alternatively, execute the following command to activate the changes to groups:
        ```
        newgrp docker
        ```

## Build the project

The two crates (`tdx-measure` library at the repo root and `tdx-measure-cli` under `cli/`) form a single cargo workspace, so one command builds both and the binary lands in the shared `target/` directory:

```
cargo build --release
```

On success, the CLI build result is located at `target/release/tdx-measure`.

## Install the CLI tool

```
cargo install --path cli
```

## Run the tests

- **Rust tests:** Set up the [firmware fixtures](tests/fixtures/README.md#refresh--setup), build the release CLI with `cargo build --release`, then run `cargo test --release` from the repository root.
- **Fixture regeneration tests:** Build the release CLI with `cargo build --release`, then see the [fixture guide](tests/fixtures/README.md#refresh--setup) for the opt-in suite and its Docker requirements.
- **Python helper tests:** See [Python tests](tests/python/README.md) for dependencies and the pytest command.

## Info

### Boot Methods
Canonical repo offer two boot options:

1) Direct Boot:
With this method, `OVMF` (the TDVF or virtual firmware) directly boots the kernel image.
In this mode, the `kernel`, optional `initrd` and the kernel `cmdline` are directly supplied to `qemu`.

2) Indirect Boot:
With this method, `tdvirsh` is used to run TDs, the boot chain is more complex and involves `OVMF`, a `SHIM`, `Grub`, and finally the `kernel`+`initrd` image.

3) [UKI Boot](#uki-boot):
`OVMF` starts a Unified Kernel Image on the ESP, whose systemd-stub starts the `kernel` with the `initrd` and the `cmdline` it embeds.

### What goes in the measurements

TDX attestation reports expose 4 measurement registers (MR).

The first one, `MRTD`, represent the measurements for the TD virtual firmware binary (TDVF, specifically OVMF.fd in our case).

Three other runtime measurement registers (`RTMR`) correspond to different boot stages and vary depending on the boot chain.

`RTMR[0]` contains firmware configuration and platform-specific measurements:
- **Direct, indirect, and UKI boot:**
  - The TD HOB, which describes the memory accessible to the TD.
  - The configuration firmware volume (CFV), which holds the firmware's initial UEFI variable store.
  - [Upstream OVMF 2025.05 and later] The `BootMenu` fw_cfg item (see [Known Limitations](#known-limitations)).
  - The Secure Boot variables `SecureBoot`, `PK`, `KEK`, `db`, `dbx` and, if present, `dbt`, as initialized from the variable store in the CFV.
    They are all empty for OVMF built without Secure Boot support (see [Secure Boot](#secure-boot)).
  - The separator after the Secure Boot variables.
  - The ACPI table-loader commands, RSDP, and ACPI tables, which describe the virtual hardware.
  - [Upstream OVMF 2025.05 and later] The SMBIOS table.
  - [Upstream OVMF before 2024.11] The boot-services separator.
    This `EV_SEPARATOR` event marks the transition from firmware setup to booting the selected target.
- **Direct boot only:**
  - [Upstream OVMF 2025.05 and later] The `bootorder` fw_cfg item.
  - Boot variables (`BootOrder` and `Boot####` entries) generated by the tool, with one boot entry before upstream OVMF 2025.05 and two from 2025.05 on.
- **Indirect and UKI boot:**
  - Boot variables (`BootOrder` and `Boot####` entries) read from the supplied files.
- **Indirect boot only:**
  - The [SbatLevel](https://github.com/rhboot/shim/blob/main/SbatLevel_Variable.txt) variable, twice on a [shim fallback boot](#shim-fallback-boot).

`RTMR[1]` contains measurements of:
- **Direct, indirect, and UKI boot:**
  - The `EV_EFI_ACTION` events "Calling EFI Application from Boot Option", "Exit Boot Services Invocation", and "Exit Boot Services Returned with Success".
  - [Upstream OVMF 2024.11 and later] The boot-services separator.
- **Direct boot only:**
  - The kernel, unchanged or with QEMU's setup-header patch as described below.
- **Indirect boot only:**
  - The GUID Partition Table (GPT).
  - [On a [shim fallback boot](#shim-fallback-boot)] `BOOTX64.EFI` and `fbx64.efi`.
  - `shim`.
  - `grub`.
- **[UKI boot](#uki-boot) only:**
  - The GUID Partition Table (GPT).
  - The UKI.
  - The kernel in the UKI.

For direct boot, the QEMU and OVMF versions determine whether `RTMR[1]` reflects the original kernel or the kernel with QEMU's setup-header patch.
QEMU 10.0 [makes the unpatched kernel available as `etc/boot/kernel`](https://gitlab.com/qemu-project/qemu/-/commit/f2594d928444), but OVMF only [prefers that copy starting with upstream 2025.02](https://github.com/tianocore/edk2/commit/20df7c42bd44).
QEMU 10.2 [stops patching the traditional kernel blob for confidential guests](https://gitlab.com/qemu-project/qemu/-/commit/a7542a38f399), so the OVMF version no longer matters for this choice.
When QEMU patches the kernel's setup header and an initrd is supplied, even an empty one, the ramdisk fields depend on the VM memory size and the initrd size.
The following table summarizes the patching rules:

| QEMU version | OVMF version | Kernel measured |
| --- | --- | --- |
| Before 10.0 | Any | Patched |
| 10.0 or 10.1 | Before upstream 2025.02 | Patched |
| 10.0 or 10.1 | Upstream 2025.02 or later | Unpatched |
| 10.2 or later | Any | Unpatched |

`RTMR[2]` contains measurements of:
- **Direct, indirect, and UKI boot:**
  - The kernel command line (`cmdline`).
  - The initial RAM disk (`initrd`).
- **Direct boot only:**
  - An absent or empty initrd contributes neither a digest nor an `initrd=initrd` argument.
  - With a nonempty initrd, upstream OVMF before 2025.08 appends `initrd=initrd` to the command line, while 2025.08 and later prefix it.
  - The resulting command line is measured only if it is nonempty.
- **Indirect boot only:**
  - The machine owner key [(MOK) variables](https://github.com/rhboot/shim/blob/main/MokVars.txt) `MokList`, `MokListX`, and `MokListTrusted`, measured before the command line, and twice on a [shim fallback boot](#shim-fallback-boot).
  - The supplied command line is measured, and the initrd is extracted from the guest disk image using the kernel version in the command line's `BOOT_IMAGE` entry.
- **[UKI boot](#uki-boot) only:**
  - The command line and the initrd come from the UKI, and each is measured only if the UKI contains it.

### Known Limitations

Starting with OVMF 2025.05, up to six `fw_cfg` items are measured into `RTMR[0]` when they are present on the machine: `etc/extra-pci-roots`, `BootMenu`, `etc/boot-menu-wait`, `etc/reserved-memory-end`, `opt/ovmf/X-PciMmio64Mb`, and `bootorder`.
At the moment, the project only reproduces the `BootMenu` and `bootorder` measurements, since QEMU populates these two by default.
The remaining four items are only populated when non-default QEMU flags are used, for example by listing `opt/ovmf/X-PciMmio64Mb` in the `fw_cfg` field of a custom QEMU shape, and reproducing them is planned for a future release.
If your VM configuration populates any of those four items, the tool's `RTMR[0]` prediction will not match the value measured by a real TD.
