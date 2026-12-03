// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

/// Builds a minimal PE32+ image whose Authenticode hash covers the Linux boot protocol 0x20c setup header.
pub(crate) fn synthetic_pe_kernel() -> Vec<u8> {
    let mut image = vec![0u8; 0x1000];
    // Place the PE header at 0x300, after the Linux setup fields, so both headers can coexist in the fixture.
    image[0x3c..0x40].copy_from_slice(&0x300_u32.to_le_bytes());
    image[0x206..0x208].copy_from_slice(&0x20c_u16.to_le_bytes());
    image[0x236..0x238].copy_from_slice(&0x40_u16.to_le_bytes());
    image[0x300..0x304].copy_from_slice(b"PE\0\0");
    // Use the PE32+ optional header size for a header with 16 data-directory entries.
    image[0x314..0x316].copy_from_slice(&0xf0_u16.to_le_bytes());
    // Set the optional header magic to PE32+.
    image[0x318..0x31a].copy_from_slice(&0x20b_u16.to_le_bytes());
    // Set SizeOfHeaders to cover the whole fixture so the patched initrd address affects the Authenticode hash.
    image[0x354..0x358].copy_from_slice(&0x1000_u32.to_le_bytes());
    image
}
