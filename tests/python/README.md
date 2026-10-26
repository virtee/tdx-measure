<!--
Copyright (c) 2026 Intel Corporation
SPDX-License-Identifier: Apache-2.0
-->

# Python tests

This directory contains tests for the Python helpers in [`scripts/`](../../scripts), separate from Cargo's Rust integration tests.

## Run the suite

On Ubuntu, install the dependencies below and run pytest from the repository root:

```bash
sudo apt install python3-apt python3-pytest
/usr/bin/python3 -m pytest tests/python -q
```

## Test scripts

When adding a test script, add a section below with a link to the file, what it covers, any special requirements, and a command to run it on its own.

### `test_extract_kernel_initrd.py`

[`test_extract_kernel_initrd.py`](test_extract_kernel_initrd.py) covers the [kernel and initrd extractor](../../scripts/extract_kernel_initrd.py): Debian version ordering, kernel/initrd selection, file extraction, NBD device and mount handling, and CLI behavior.
The tests mock disk operations and do not require QEMU, root privileges, or a real disk image.

The interpreter must be able to import both `pytest` and `apt_pkg`, which the extractor imports at load time.
Ubuntu's system Python is the simplest option with the packages above.
A virtual environment created from the system Python with `--system-site-packages` also works, but an isolated environment does not see the system's `apt_pkg` by default.

Run just this test script from the repository root:

```bash
/usr/bin/python3 -m pytest tests/python/test_extract_kernel_initrd.py -q
```

### `test_extract_config_files.py`

[`test_extract_config_files.py`](test_extract_config_files.py) covers the [configuration file extractor](../../scripts/extract_config_files.py): `BootCurrent` and referenced `Boot####` extraction and validation, plus ESP boot-disk resolution for in-guest measurement.
The tests mock filesystem and sysfs lookups and do not require root privileges or a running TD; any Python 3 interpreter with `pytest` works.

Run just this test script from the repository root:

```bash
/usr/bin/python3 -m pytest tests/python/test_extract_config_files.py -q
```

[`qemu_to_metadata.py`](../../scripts/qemu_to_metadata.py), the QEMU command-line to `metadata.json` converter, is standard library only too, so CI runs its tests on 3.10 as well.
Its golden test reads `tests/fixtures/runtime-capture/metadata.json`, which keeps the converter honest against a shape that a real TD produced:

```bash
python3 -m pytest tests/python/test_qemu_to_metadata.py -q
```

The Rust side of that contract runs as part of `cargo test`.
The converter's output is fed back through `ImageConfig` by [`tests/qemu_to_metadata.rs`](../qemu_to_metadata.rs), and through `QemuShape` by `qemu_to_metadata_output_is_read_field_for_field` in [`acpi-gen/src/lib.rs`](../../acpi-gen/src/lib.rs), so a key the two sides disagree on fails the build.
