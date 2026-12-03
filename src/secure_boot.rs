/*
 * Copyright (c) 2026 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
//! Predicts which Secure Boot variable events TDVF measures into RTMR0 from the OVMF build and its initial variable store.
//!
//! TdTcg2Dxe measures `SecureBoot`, `PK`, `KEK`, `db`, and `dbx` in that order, using empty data for absent variables.
//! It then measures `dbt` only if its payload is non-empty.
//!
//! Without `SECURE_BOOT_ENABLE`, OVMF uses a null `AuthVariableLib` and releases before `edk2-stable202511` start with an empty store.
//! Starting with `edk2-stable202511`, `EmuVariableFvbRuntimeDxe` copies the CFV even without Secure Boot support.
//! Because empty values measure the same as absent variables, builds without Secure Boot support reject only non-empty values for these variables.
//!
//! With `SECURE_BOOT_ENABLE`, `PlatformPei` or `PeilessStartupLib` calls `PlatformInitEmuVariableNvStore()` to initialize the store from the CFV.
//! `AuthVariableLibInitialize()` then derives the `SecureBoot` value from the initialized store.
//! Enforced Secure Boot is rejected because image verification adds `EV_EFI_VARIABLE_AUTHORITY` events that `tdx-measure` does not model.

use anyhow::{bail, ensure, Context, Result};
use log::info;

use crate::ffs::{self, Presence};
use crate::util::encode_guid;
use crate::varstore::VariableStore;

// A UEFI variable's vendor GUID is part of both its lookup key and its event payload.
const EFI_GLOBAL_VARIABLE: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C";
const EFI_IMAGE_SECURITY_DATABASE: &str = "D719B2CB-3D3A-4596-A3BC-DAD00E67656F";
const EFI_SECURE_BOOT_ENABLE_DISABLE: &str = "F0A30BC7-AF08-4556-99C4-001009C93A44";

/// `MdeModulePkg/Core/Dxe/DxeMain.inf`, present in every firmware that boots.
const DXE_CORE: &str = "D6A2CB7F-6A18-4E2F-B43B-9920A733700A";

/// `SecurityPkg/VariableAuthenticated/SecureBootConfigDxe`, which OVMF ships exactly when built with `SECURE_BOOT_ENABLE`.
const SECURE_BOOT_CONFIG_DXE: &str = "F0E6A44F-7195-41C3-AC64-54F202CD0A21";

const SECURE_BOOT: (&str, &str) = (EFI_GLOBAL_VARIABLE, "SecureBoot");
const PK: (&str, &str) = (EFI_GLOBAL_VARIABLE, "PK");

/// `mVariableType` of TdTcg2Dxe as (vendor GUID, name), measured whether or not they exist.
const SECURE_VARIABLES: [(&str, &str); 5] = [
    SECURE_BOOT,
    PK,
    (EFI_GLOBAL_VARIABLE, "KEK"),
    (EFI_IMAGE_SECURITY_DATABASE, "db"),
    (EFI_IMAGE_SECURITY_DATABASE, "dbx"),
];

/// Measured after the mandatory variables, but only when non-empty.
const DBT: (&str, &str) = (EFI_IMAGE_SECURITY_DATABASE, "dbt");
const SECURE_BOOT_ENABLE_VARIABLE: (&str, &str) =
    (EFI_SECURE_BOOT_ENABLE_DISABLE, "SecureBootEnable");
const SECURE_BOOT_ENABLE: u8 = 1;

/// A variable measured as `EV_EFI_VARIABLE_DRIVER_CONFIG`; `data` is `None` when it does not exist.
#[derive(Debug, PartialEq)]
pub(crate) struct MeasuredVariable<'a> {
    /// Vendor GUID included in the EFI variable event payload.
    pub vendor: &'static str,

    /// Variable name that TDVF serializes as UTF-16LE.
    pub name: &'static str,

    /// Boot-time measured value, which may be derived rather than copied verbatim from the CFV.
    pub data: Option<&'a [u8]>,
}

// The identifiers are static and stored payloads borrow directly from the CFV slice.
impl<'a> MeasuredVariable<'a> {
    /// Combines a variable identity with its boot-time measurement payload.
    fn new((vendor, name): (&'static str, &'static str), data: Option<&'a [u8]>) -> Self {
        Self { vendor, name, data }
    }
}

/// Returns whether the firmware is built with `SECURE_BOOT_ENABLE` (`PcdSecureBootSupported`), given its TDVF BFV section.
pub(crate) fn detect_secure_boot_support(bfv: &[u8]) -> Result<bool> {
    // Walk the firmware volumes in the BFV to collect file GUIDs, since OVMF identifies its DXE modules by GUID.
    let files = ffs::file_names(bfv).context("Failed to list the files in the firmware volumes")?;

    // Require the DXE core as evidence that the scan reached DXE files before interpreting a missing driver.
    ensure!(
        files.presence(&encode_guid(DXE_CORE)?) == Presence::Found,
        "Failed to find the DXE core in the firmware volumes; they may use an unsupported compression"
    );

    // OVMF includes SecureBootConfigDxe only in builds with Secure Boot support, but an undecoded section could hide it.
    match files.presence(&encode_guid(SECURE_BOOT_CONFIG_DXE)?) {
        Presence::Found => Ok(true),
        Presence::Absent => {
            info!("Firmware is built without Secure Boot support (no SecureBootConfigDxe)");
            Ok(false)
        }
        Presence::Unknown(skipped) => bail!(
            "Failed to tell whether the firmware supports Secure Boot: its firmware volumes contain sections \
             that tdx-measure cannot decode ({})",
            skipped.join(", ")
        ),
    }
}

/// Returns the Secure Boot variables in measurement order.
/// Uses the caller's Secure Boot support check instead of scanning the firmware again.
/// Returns an error when Secure Boot is enabled because tdx-measure cannot reproduce the RTMR0 events that record which authorities allowed EFI images to load.
pub(crate) fn measured_variables<'a>(
    secure_boot_supported: bool,
    cfv: &'a [u8],
) -> Result<Vec<MeasuredVariable<'a>>> {
    let variables = derive_variables(secure_boot_supported, cfv)?;

    // Log presence and byte length without dumping key material.
    for variable in &variables {
        match &variable.data {
            Some(data) => info!(
                "Measuring Secure Boot variable {} ({} bytes)",
                variable.name,
                data.len()
            ),
            None => info!("Measuring Secure Boot variable {} as absent", variable.name),
        }
    }
    Ok(variables)
}

/// Combines OVMF build-time Secure Boot support with the initial CFV store to derive what DXE measures.
fn derive_variables<'a>(
    secure_boot_supported: bool,
    cfv: &'a [u8],
) -> Result<Vec<MeasuredVariable<'a>>> {
    let store =
        VariableStore::parse(cfv).context("Failed to parse the UEFI variable store in the CFV")?;
    if !secure_boot_supported {
        // Absent-variable measurements are independent of OVMF release only if no measured variable carries a non-empty value.
        ensure_cfv_stores_no_nonempty_measured_variable(&store)?;
        return Ok(SECURE_VARIABLES
            .map(|variable| MeasuredVariable::new(variable, None))
            .into());
    }

    // AuthVariableLibInitialize() uses PK presence to distinguish user mode from setup mode.
    let user_mode = stored(&store, PK)?.is_some();

    // AuthVariableLibInitialize() honors SecureBootEnable only in user mode, and creates it as enabled there if missing.
    let secure_boot_enable = match stored(&store, SECURE_BOOT_ENABLE_VARIABLE)? {
        Some(data) => data.first() == Some(&SECURE_BOOT_ENABLE),
        None => true,
    };

    // Enforced Secure Boot adds authority events depending on which EFI images are verified.
    ensure!(
        !(user_mode && secure_boot_enable),
        "Secure Boot is enabled by the firmware: its variable store enrolls a Platform Key (PK). \
         Image verification then measures EV_EFI_VARIABLE_AUTHORITY events into RTMR0, which tdx-measure does not model. \
         Use a firmware without an enrolled PK, e.g. `virt-fw-vars -i OVMF.fd -o OVMF.nopk.fd --delete PK`"
    );
    info!(
        "Firmware supports Secure Boot, which is disabled (PK enrolled: {user_mode}, SecureBootEnable: {secure_boot_enable})"
    );

    // TdTcg2Dxe emits the five mandatory variables in a fixed order even when their payloads are absent.
    let mut variables = Vec::new();
    for variable in SECURE_VARIABLES {
        // AuthVariableLibInitialize() sets SecureBoot itself rather than loading it from the store.
        let data = if variable == SECURE_BOOT {
            Some(&[0][..])
        } else {
            stored(&store, variable)?
        };
        variables.push(MeasuredVariable::new(variable, data));
    }

    // EDK2 GetVariable2() returns EFI_UNSUPPORTED for a zero-length payload, so TDVF skips empty dbt.
    if let Some(dbt) = stored(&store, DBT)?.filter(|dbt| !dbt.is_empty()) {
        variables.push(MeasuredVariable::new(DBT, Some(dbt)));
    }
    Ok(variables)
}

/// Firmware without Secure Boot support starts with an empty variable store before edk2-stable202511 and loads the CFV in later releases.
/// Empty variables produce the same measurements as absent variables, so only non-empty ones are rejected instead of depending on the version.
fn ensure_cfv_stores_no_nonempty_measured_variable(store: &VariableStore) -> Result<()> {
    // Include the optional timestamp database because copying the store can cause its event to be emitted.
    let mut names = Vec::new();
    for variable in SECURE_VARIABLES.into_iter().chain([DBT]) {
        if stored(store, variable)?.is_some_and(|data| !data.is_empty()) {
            names.push(variable.1);
        }
    }
    ensure!(
        names.is_empty(),
        "The firmware has no Secure Boot support, but its variable store stores a non-empty {}. \
         Whether they are measured depends on the firmware version (edk2-stable202511 and later load them), \
         which tdx-measure does not model. Use a firmware whose variable store does not store them",
        names.join(", ")
    );
    Ok(())
}

/// Returns the data of a variable that the CFV stores.
fn stored<'a>(store: &VariableStore<'a>, (vendor, name): (&str, &str)) -> Result<Option<&'a [u8]>> {
    store.get(&encode_guid(vendor)?, name)
}

// Synthetic BFVs and CFVs let each policy test vary build support and stored variables independently.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffs::tests::{lzma_compressed_volume, section, volume};
    use crate::varstore::tests::{cfv, variable};
    use crate::varstore::{VAR_ADDED, VAR_ADDED_IN_DELETED_TRANSITION};

    const SECURE_BOOT_SUPPORTED: bool = true;
    const SECURE_BOOT_UNSUPPORTED: bool = false;

    /// Builds a minimal compressed BFV containing DXE Core and optionally SecureBootConfigDxe.
    fn firmware(secure_boot_support: bool) -> Vec<u8> {
        let mut files = vec![(DXE_CORE, section(0x10, b"PE"))];
        if secure_boot_support {
            files.push((SECURE_BOOT_CONFIG_DXE, section(0x10, b"PE")));
        }
        lzma_compressed_volume("9E21FD93-9C72-4C15-8C4B-E77F1DB2D792", &volume(&files))
    }

    /// Projects measured variables into `(vendor, name, data)` tuples for compact test assertions.
    fn entries<'a>(
        variables: &[MeasuredVariable<'a>],
    ) -> Vec<(&'static str, &'static str, Option<&'a [u8]>)> {
        variables
            .iter()
            .map(|v| (v.vendor, v.name, v.data))
            .collect()
    }

    /// Checks that builds without Secure Boot support measure the five standard variables as absent and tolerate empty stored records.
    #[test]
    fn firmware_without_secure_boot_support_measures_no_variables() {
        // Empty SecureBoot and dbt records give the same events as absent ones, so they are accepted.
        let store = cfv(&[
            variable(VAR_ADDED, EFI_GLOBAL_VARIABLE, "Lang", b"eng"),
            variable(VAR_ADDED, EFI_GLOBAL_VARIABLE, "SecureBoot", &[]),
            variable(VAR_ADDED, EFI_IMAGE_SECURITY_DATABASE, "dbt", &[]),
        ]);

        // Run detection and derivation together to verify that a build without the driver produces absent variable payloads.
        let variables = measured_variables(
            detect_secure_boot_support(&firmware(SECURE_BOOT_UNSUPPORTED)).unwrap(),
            &store,
        )
        .unwrap();

        // Check that TDVF still measures these five variables in this order, with an empty payload for each absent variable.
        assert_eq!(
            entries(&variables),
            [
                (EFI_GLOBAL_VARIABLE, "SecureBoot", None),
                (EFI_GLOBAL_VARIABLE, "PK", None),
                (EFI_GLOBAL_VARIABLE, "KEK", None),
                (EFI_IMAGE_SECURITY_DATABASE, "db", None),
                (EFI_IMAGE_SECURITY_DATABASE, "dbx", None),
            ]
        );
    }

    /// Rejects non-empty Secure Boot variables in a CFV whose firmware lacks Secure Boot support.
    #[test]
    fn firmware_without_secure_boot_support_but_stored_variables_is_rejected() {
        // edk2-stable202511 and later copy the CFV into the variable store even without Secure Boot support.
        for (vendor, name) in [
            (EFI_GLOBAL_VARIABLE, "SecureBoot"),
            (EFI_IMAGE_SECURITY_DATABASE, "dbt"),
        ] {
            let store = cfv(&[variable(VAR_ADDED, vendor, name, b"x")]);
            let error = measured_variables(
                detect_secure_boot_support(&firmware(SECURE_BOOT_UNSUPPORTED)).unwrap(),
                &store,
            )
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("stores a non-empty {name}")),
                "{error}"
            );
        }
    }

    /// Checks that setup mode derives `SecureBoot = 0x00` and preserves the stored signature databases.
    #[test]
    fn secure_boot_capable_firmware_measures_secure_boot_disabled_and_the_stored_keys() {
        let store = cfv(&[
            variable(0x3C, EFI_IMAGE_SECURITY_DATABASE, "db", b"deleted"),
            variable(
                VAR_ADDED_IN_DELETED_TRANSITION,
                EFI_IMAGE_SECURITY_DATABASE,
                "db",
                b"old",
            ),
            variable(VAR_ADDED, EFI_IMAGE_SECURITY_DATABASE, "db", b"db"),
            // An unambiguous VAR_IN_DELETED_TRANSITION copy is still active when no VAR_ADDED copy exists.
            variable(
                VAR_ADDED_IN_DELETED_TRANSITION,
                EFI_GLOBAL_VARIABLE,
                "KEK",
                b"kek",
            ),
            variable(VAR_ADDED, EFI_IMAGE_SECURITY_DATABASE, "dbt", b"dbt"),
        ]);

        // Run detection and derivation together to verify that finding the driver makes the stored keys eligible for measurement.
        let variables = measured_variables(
            detect_secure_boot_support(&firmware(SECURE_BOOT_SUPPORTED)).unwrap(),
            &store,
        )
        .unwrap();
        assert_eq!(
            entries(&variables),
            [
                (EFI_GLOBAL_VARIABLE, "SecureBoot", Some(&[0][..])),
                (EFI_GLOBAL_VARIABLE, "PK", None),
                (EFI_GLOBAL_VARIABLE, "KEK", Some(&b"kek"[..])),
                (EFI_IMAGE_SECURITY_DATABASE, "db", Some(&b"db"[..])),
                (EFI_IMAGE_SECURITY_DATABASE, "dbx", None),
                (EFI_IMAGE_SECURITY_DATABASE, "dbt", Some(&b"dbt"[..])),
            ]
        );
    }

    /// Rejects differing transition payloads when lookup and reclaim would disagree on the visible value.
    #[test]
    fn ambiguous_duplicate_transition_records_are_rejected() {
        let store = cfv(&[
            variable(
                VAR_ADDED_IN_DELETED_TRANSITION,
                EFI_GLOBAL_VARIABLE,
                "KEK",
                b"first",
            ),
            variable(
                VAR_ADDED_IN_DELETED_TRANSITION,
                EFI_GLOBAL_VARIABLE,
                "KEK",
                b"second",
            ),
        ]);
        let error = measured_variables(SECURE_BOOT_SUPPORTED, &store).unwrap_err();
        assert!(error.to_string().contains("Ambiguous variable"), "{error}");
    }

    /// Checks that an enrolled PK enforces Secure Boot unless `SecureBootEnable` is explicitly zero.
    #[test]
    fn enrolled_platform_key_is_rejected_unless_secure_boot_enable_is_off() {
        let pk = variable(VAR_ADDED, EFI_GLOBAL_VARIABLE, "PK", b"pk");

        // Assume a capable build so this test isolates how PK and SecureBootEnable affect the effective policy.
        let error =
            measured_variables(SECURE_BOOT_SUPPORTED, &cfv(std::slice::from_ref(&pk))).unwrap_err();
        assert!(
            error.to_string().contains("Secure Boot is enabled"),
            "{error}"
        );

        let disabled = variable(
            VAR_ADDED,
            EFI_SECURE_BOOT_ENABLE_DISABLE,
            "SecureBootEnable",
            &[0],
        );
        let store = cfv(&[pk, disabled]);
        let variables = measured_variables(SECURE_BOOT_SUPPORTED, &store).unwrap();
        assert_eq!(
            entries(&variables)[..2],
            [
                (EFI_GLOBAL_VARIABLE, "SecureBoot", Some(&[0][..])),
                (EFI_GLOBAL_VARIABLE, "PK", Some(&b"pk"[..])),
            ]
        );
    }

    /// Checks that a zero-length `dbt` variable does not emit the optional sixth event.
    #[test]
    fn empty_dbt_is_skipped() {
        let store = cfv(&[variable(VAR_ADDED, EFI_IMAGE_SECURITY_DATABASE, "dbt", &[])]);

        // Assume a capable build to exercise the rule that an empty dbt is omitted even when the variable exists.
        let variables = measured_variables(SECURE_BOOT_SUPPORTED, &store).unwrap();
        assert_eq!(
            entries(&variables),
            [
                (EFI_GLOBAL_VARIABLE, "SecureBoot", Some(&[0][..])),
                (EFI_GLOBAL_VARIABLE, "PK", None),
                (EFI_GLOBAL_VARIABLE, "KEK", None),
                (EFI_IMAGE_SECURITY_DATABASE, "db", None),
                (EFI_IMAGE_SECURITY_DATABASE, "dbx", None),
            ]
        );
    }

    /// Rejects firmware where an undecodable section prevents proving `SecureBootConfigDxe` is absent.
    #[test]
    fn firmware_with_undecoded_sections_and_no_secure_boot_config_dxe_is_rejected() {
        // A PE32 section, then an EFI_STANDARD_COMPRESSION section
        let mut dxe = section(0x10, b"PE32");
        dxe.extend(section(0x01, &[0, 0, 0, 0, 1, 0, 0, 0]));
        let error = detect_secure_boot_support(&volume(&[(DXE_CORE, dxe)])).unwrap_err();
        assert!(error.to_string().contains("cannot decode"), "{error}");
    }

    /// Rejects a firmware walk that did not find DXE Core.
    #[test]
    fn firmware_without_a_dxe_core_is_rejected() {
        let region = volume(&[(SECURE_BOOT_CONFIG_DXE, section(0x10, b"PE"))]);
        assert!(detect_secure_boot_support(&region).is_err());
    }
}
