# `q35-32vcpu-16g-tables` source of truth

This directory holds the ACPI and SMBIOS tables of an Intel TDX guest with 32 vCPUs and 16 GiB of memory on a q35 machine with `kernel_irqchip=split`.
Several runtime-captured fixtures share them instead of each committing a copy:

- `acpi_tables.bin` (131,072 bytes, SHA-256 `f88505c537b0bf07456c7256d03ac673c30c10944b4dd966eafbf1f5f2a69c25`) is the raw QEMU `fw_cfg` ACPI tables payload copied out of `/sys/firmware/qemu_fw_cfg/by_name/etc/acpi/tables/raw`.
  `upstream-edk2-202502`, `upstream-edk2-202505`, `upstream-edk2-202511` and `upstream-edk2-202511-secure-boot` use it.
- `smbios_tables.bin` (398 bytes, SHA-256 `4928ffef0d30a63e0f338e77a30be9247612b0134fa92fa7d85687921b690f8b`) holds the SMBIOS tables copied out of `/sys/firmware/dmi/tables/DMI`.
  `upstream-edk2-202505`, `upstream-edk2-202511` and `upstream-edk2-202511-secure-boot` use it, because upstream OVMF measures SMBIOS into RTMR0 from `edk2-stable202505` onward.

[`extract_config_files.py`](../../../scripts/extract_config_files.py) captured both files in the live TDs of those fixtures, which all produced these exact tables.
The `SOURCE-OF-TRUTH.md` of each fixture describes its capture.

The directory has no `metadata.json`, so `tests/parse.rs`, `tests/regen.rs` and `tests/regen_fixtures.sh` do not treat it as a fixture.
`tests/regen_fixtures.sh` leaves the tables alone because every fixture that uses them is runtime-captured, and `tests/regen.rs` restores `acpi_tables.bin` after checking that `--create-acpi-tables` reproduces it.
To replace the tables, capture them again from a live TD; do NOT regenerate `acpi_tables.bin` via `tdx-measure --create-acpi-tables`.
