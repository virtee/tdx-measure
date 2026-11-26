// SPDX-License-Identifier: Apache-2.0

//! Shared direct-boot kernel fixture and independently verified RTMR1 digests.
//!
//! The kernel is Ubuntu's signed `vmlinuz-6.17.0-40-generic` (sha256 `745a5057...`), fetched by `tests/fetch_kernel.sh`.
//! The expected RTMR1 values were not computed by this crate:
//!
//! - `UNPATCHED` is RTMR[1] read from a real TD (its quote and its CCEL agree) that booted this kernel directly with QEMU `1:10.1.0+ds-5ubuntu2.6` and `ovmf 2025.02-8ubuntu3`, on a Xeon Gold 6542Y.
//! - `PATCHED` is RTMR[1] for the same kernel with QEMU's setup-header patch for a 3200000-byte initrd and 0xb0000000 bytes of memory, measured by an independent Python implementation (its own Authenticode hash and its own port of `x86_load_linux` in QEMU's `hw/i386/x86-common.c`), which also gives `UNPATCHED` for the unpatched file.
//!
//! The patch depends on the initrd's size, not its contents, so the initrd here is a file of zeros of that size; RTMR1 does not hash it.

use std::path::{Path, PathBuf};

pub const UNPATCHED: &str = "861958e9209f9198d7cfed7dda80e173836890777c79a8016cdbb3ec283891e1f2ed9b2ec78db7fc2e7dbe1a280e8748";
pub const PATCHED: &str = "db706408460758382bbd342aefeb73c99dc919562b698809b45e74c5fd51bd14924fd5429dc7c8488438336787aa67f1";
pub const MEMORY_SIZE: u64 = 0xb000_0000;
const INITRD_SIZE: u64 = 3_200_000;

/// Locate the pinned Ubuntu kernel from either test crate.
pub fn kernel(workspace: &Path) -> PathBuf {
    let path = workspace
        .join("tests")
        .join("fixtures")
        .join("direct-boot-kernel")
        .join("vmlinuz");
    assert!(
        path.is_file(),
        "{} is missing: run tests/fetch_kernel.sh",
        path.display()
    );
    path
}

/// Create a zero-filled initrd of the size used to compute the reference digest.
pub fn initrd() -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().expect("create initrd");
    file.as_file().set_len(INITRD_SIZE).expect("size initrd");
    file
}
