// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

//! Integration-test entry point for CLI-level tests.

#[path = "cli/helpers.rs"]
mod helpers;

#[path = "cli/boot_config.rs"]
mod boot_config;

#[path = "cli/distribution_flag.rs"]
mod distribution_flag;

#[path = "cli/indirect_boot.rs"]
mod indirect_boot;

#[path = "cli/ovmf_version_flag.rs"]
mod ovmf_version_flag;

#[path = "cli/qemu_flags.rs"]
mod qemu_flags;

#[path = "cli/qemu_version_flag.rs"]
mod qemu_version_flag;
#[path = "cli/runtime_only_memory.rs"]
mod runtime_only_memory;
#[path = "cli/smbios.rs"]
mod smbios;

#[path = "cli/json_output.rs"]
mod json_output;
