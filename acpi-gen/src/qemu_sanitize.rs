/*
 * Copyright (c) 2026 Intel Corporation
 * SPDX-License-Identifier: Apache-2.0
 */
//! Rewrites a TD's QEMU shape into one the containerized ACPI dumper can run.
//! Host-specific backends (vhost-user sockets, host images, memory-backend files) are replaced with self-contained equivalents, while the frontends that shape the ACPI tables are kept.

use crate::QemuShape;
use anyhow::{anyhow, bail, Context, Result};
use log::warn;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

/// Enforces Intel TDX constraints on `smm` and `pic` in a QEMU `-machine` string.
/// Mirrors QEMU's tdx_kvm_init(): https://github.com/qemu/qemu/blob/2d3df8abca265c9bcc9e438d691d561592060998/target/i386/kvm/tdx.c#L679-L700
/// If absent, defaults to =off; if explicitly set to =on, returns an error.
fn enforce_tdx_smm_pic(machine: &str) -> Result<String> {
    let mut out = machine.to_owned();
    for flag in ["smm", "pic"] {
        // Use the last occurrence - QEMU uses last-wins semantics for duplicate keys.
        let existing = out
            .split(',')
            .filter_map(|part| {
                let (k, v) = part.split_once('=')?;
                (k == flag).then_some(v)
            })
            .next_back();
        match existing {
            Some("off") => {}
            Some(value) => bail!("Intel TDX requires {flag}=off in the qemu.machine field of metadata.json; got {flag}={value}"),
            None => {
                if !out.is_empty() && !out.ends_with(',') {
                    out.push(',');
                }
                out.push_str(&format!("{flag}=off"));
            }
        }
    }
    Ok(out)
}

/// Split a QEMU option string into its properties.
pub(crate) fn split_props(spec: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = spec.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            ',' if chars.peek() == Some(&',') => {
                chars.next();
                current.push(',');
            }
            ',' => out.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    out.push(current);

    out
}

/// Re-escape embedded commas and rejoin properties into a QEMU option string.
pub(crate) fn join_props(props: impl IntoIterator<Item = String>) -> String {
    props
        .into_iter()
        .filter(|p| !p.chars().all(|c| c == ','))
        .map(|p| p.replace(',', ",,"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Extract the value of a comma-separated `key=value` property, if present.
/// QEMU lets the last occurrence of a repeated key win, so the search runs from the end.
fn prop_value(spec: &str, key: &str) -> Option<String> {
    split_props(spec).into_iter().rev().find_map(|part| {
        part.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
            .map(str::to_string)
    })
}

/// True when the first property of a flat option string is a bare value, which QEMU reads as the option's implied type key.
fn has_bare_head(spec: &str) -> bool {
    split_props(spec).first().is_some_and(|p| !p.contains('='))
}

/// Return the QOM/driver type of a flat QEMU option string.
/// QEMU accepts it either as the leading bare token or as the named `type_key` property.
fn head_type(spec: &str, type_key: &str) -> String {
    if has_bare_head(spec) {
        return split_props(spec).swap_remove(0);
    }
    prop_value(spec, type_key).unwrap_or_default()
}

// QEMU accepts a JSON object wherever it accepts a flat property list, and libvirt writes every QAPI-fied option that way.
// The type that the flat syntax usually spells as the leading bare token is a named property there, and the name differs per option.
// The flat syntax accepts the same named property too, because the bare token is only an implied form of it.
const OBJECT_TYPE_KEY: &str = "qom-type";
const NETDEV_TYPE_KEY: &str = "type";
const DEVICE_TYPE_KEY: &str = "driver";
const CHARDEV_TYPE_KEY: &str = "backend";

/// True when an option string is written in QEMU's JSON syntax.
fn is_json_spec(spec: &str) -> bool {
    spec.trim_start().starts_with('{')
}

fn json_props(spec: &str) -> Result<serde_json::Map<String, Value>> {
    let value: Value = serde_json::from_str(spec)
        .with_context(|| format!("{spec:?} starts with '{{' but is not valid JSON"))?;
    match value {
        Value::Object(props) => Ok(props),
        _ => bail!("{spec:?} is valid JSON but not an object"),
    }
}

/// Render properties back as JSON, for a spec the sanitizer had to change.
///
/// Property order within one option is not significant to QEMU, unlike the order of the `-device` arguments themselves, so a spec that survives untouched is still passed through as its original text.
fn dump_json_props(props: serde_json::Map<String, Value>) -> String {
    Value::Object(props).to_string()
}

/// A JSON value QEMU would have accepted as a flat property value.
fn json_scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Extract a property from an option string in either syntax.
fn spec_prop(spec: &str, key: &str) -> Result<Option<String>> {
    if !is_json_spec(spec) {
        return Ok(prop_value(spec, key));
    }
    Ok(json_props(spec)?.get(key).and_then(json_scalar))
}

/// Extract the QOM/driver type from an option string in either syntax.
fn spec_head_type(spec: &str, type_key: &str) -> Result<String> {
    if !is_json_spec(spec) {
        return Ok(head_type(spec, type_key));
    }
    Ok(json_props(spec)?
        .get(type_key)
        .and_then(json_scalar)
        .unwrap_or_default())
}

/// Remove a property from an option string in either syntax.
fn spec_remove_prop(spec: &str, key: &str) -> Result<String> {
    if !is_json_spec(spec) {
        return Ok(join_props(split_props(spec).into_iter().filter(|part| {
            !part
                .strip_prefix(key)
                .is_some_and(|rest| rest.starts_with('='))
        })));
    }
    let mut props = json_props(spec)?;
    // Re-serializing reorders keys, so an untouched spec is returned verbatim.
    if props.remove(key).is_none() {
        return Ok(spec.to_string());
    }
    Ok(dump_json_props(props))
}

/// Replace the QOM/driver type of an option string in either syntax.
fn spec_replace_head_type(spec: &str, type_key: &str, new_type: &str) -> Result<String> {
    if !is_json_spec(spec) {
        if has_bare_head(spec) {
            return Ok(match spec.split_once(',') {
                Some((_, properties)) => format!("{new_type},{properties}"),
                None => new_type.to_string(),
            });
        }
        // Every occurrence is replaced, so an earlier duplicate cannot resurface as the effective type.
        return Ok(join_props(split_props(spec).into_iter().map(
            |part| match part.split_once('=') {
                Some((key, _)) if key == type_key => format!("{type_key}={new_type}"),
                _ => part,
            },
        )));
    }
    let mut props = json_props(spec)?;
    props.insert(type_key.to_string(), Value::String(new_type.to_string()));
    Ok(dump_json_props(props))
}

/// Append a property to an option string in either syntax, unless it is present.
fn spec_add_prop_if_missing(spec: &str, key: &str, value: &str) -> Result<String> {
    if !is_json_spec(spec) {
        return Ok(match prop_value(spec, key) {
            Some(_) => spec.to_string(),
            None => format!("{spec},{key}={value}"),
        });
    }
    let mut props = json_props(spec)?;
    props
        .entry(key.to_string())
        .or_insert_with(|| Value::String(value.to_string()));
    Ok(dump_json_props(props))
}

/// Prepare a TD's `-machine` value for the non-TDX ACPI dumper.
/// `confidential-guest-support=` is dropped (its id is returned so the referenced object can be dropped too), then the TDX `smm`/`pic` constraints are enforced.
pub(crate) fn sanitize_machine(machine: &str) -> Result<(String, Option<String>)> {
    let mut cgs_id = None;
    let stripped = machine
        .split(',')
        .filter(|t| match t.strip_prefix("confidential-guest-support=") {
            Some(id) => {
                cgs_id = Some(id.to_string());
                false
            }
            None => true,
        })
        .collect::<Vec<_>>()
        .join(",");

    Ok((enforce_tdx_smm_pic(&stripped)?, cgs_id))
}

/// The properties of an `-object` that the sanitizer needs, from either accepted syntax.
struct ObjectSpec {
    qom_type: String,
    id: Option<String>,
    size: Option<String>,
}

/// Parse an `-object` value written either as a flat `key=value` list or as JSON.
fn parse_object(v: &str) -> Result<ObjectSpec> {
    let qom_type = spec_head_type(v, OBJECT_TYPE_KEY)?;
    if qom_type.is_empty() {
        bail!("-object {v:?} is missing the required 'qom-type' property");
    }

    // `size` is a number in the JSON form and a possibly suffixed string in the flat one, so it is carried as text either way and handed back to QEMU unchanged.
    Ok(ObjectSpec {
        qom_type,
        id: spec_prop(v, "id")?,
        size: spec_prop(v, "size")?,
    })
}

/// Rewrites or drops an `-object` that depends on host state the dumper container does not have.
/// Only the id is ever logged for a dropped object, because a `secret` can hold the credential itself in `data=`.
pub(crate) fn sanitize_object(v: &str, cgs_id: Option<&str>) -> Result<Option<String>> {
    let spec = parse_object(v)?;
    let id = spec.id.as_deref().unwrap_or("?");

    // `sanitize_machine` removed the `confidential-guest-support=` that pointed here, so this object now has nothing referring to it and only describes a TD the dumper does not create.
    if cgs_id.is_some() && cgs_id == spec.id.as_deref() {
        warn!(
            "dropping -object {} id={id}: the machine no longer references it",
            spec.qom_type
        );
        return Ok(None);
    }

    match spec.qom_type.as_str() {
        "memory-backend-ram" | "memory-backend-file" | "memory-backend-memfd" => {
            let (Some(id), Some(size)) = (spec.id, spec.size) else {
                bail!("-object {v:?} is missing the required 'id' or 'size' property");
            };

            let ram = format!("memory-backend-ram,id={id},size={size}");
            if ram != v {
                warn!(
                    "-object {} id={id} depends on host memory settings that are irrelevant to the ACPI tables; substituting {ram:?}",
                    spec.qom_type
                );
            }
            Ok(Some(ram))
        }
        // Credentials and their consumers live on the host and do not affect the ACPI topology.
        // Every option that could reference them is collapsed elsewhere (chardevs, netdevs, blockdevs, drive backends), so nothing is left dangling.
        // A thread-context pins host CPUs, and its only consumer, a memory backend's `prealloc-context=`, is dropped by the rewrite above.
        "secret" | "secret_keyring" | "tls-creds-anon" | "tls-creds-psk" | "tls-creds-x509"
        | "thread-context" => {
            warn!(
                "dropping host-only -object {} id={id}: it cannot be recreated inside the ACPI dumper container",
                spec.qom_type
            );
            Ok(None)
        }
        // A random number backend reads a host device or daemon, while the `virtio-rng` frontend that shapes the tables only needs some backend under the same id.
        "rng-random" | "rng-egd" => {
            let Some(id) = spec.id else {
                bail!("-object {v:?} is missing the required 'id' property");
            };
            warn!(
                "-object {} id={id} reads a host entropy source; substituting rng-builtin",
                spec.qom_type
            );
            Ok(Some(format!("rng-builtin,id={id}")))
        }
        _ => Ok(Some(v.to_string())),
    }
}

/// Collapses every network backend to a self-contained, restricted user-mode one.
/// No backend type affects the ACPI tables, and even `user` can depend on the host through `smb=`, `tftp=` or `hostfwd=`, so none is kept.
pub(crate) fn sanitize_netdev(v: &str) -> Result<String> {
    let ty = spec_head_type(v, NETDEV_TYPE_KEY)?;
    let Some(id) = spec_prop(v, "id")? else {
        bail!("-netdev {v:?} is missing the required 'id' property");
    };

    let user = format!("user,id={id},restrict=on");
    if user != v {
        warn!("-netdev {ty} id={id} is replaced with {user:?} inside the ACPI dumper container");
    }
    Ok(user)
}

/// Drops a released chardev and collapses every other one to a null backend.
/// No backend type affects the ACPI tables, while sockets, files, ptys and fds all depend on the host, and a listening socket would block the dumper waiting for a client.
/// An empty result means the chardev must not be emitted at all.
pub(crate) fn sanitize_chardev(v: &str, removed_chardevs: &HashSet<String>) -> Result<String> {
    let Some(id) = spec_prop(v, "id")? else {
        bail!("-chardev {v:?} is missing the required 'id' property");
    };

    if removed_chardevs.contains(&id) {
        return Ok(String::new());
    }

    let null = null_chardev(v, &id)?;
    if null != v {
        warn!(
            "-chardev {} id={id} is replaced with {null:?} inside the ACPI dumper container",
            spec_head_type(v, CHARDEV_TYPE_KEY)?
        );
    }
    Ok(null)
}

/// Build the null backend that stands in for a host-dependent chardev.
/// `mux` is kept, because a chardev shared by several frontends only realizes when it is multiplexed.
fn null_chardev(v: &str, id: &str) -> Result<String> {
    Ok(match spec_prop(v, "mux")? {
        Some(mux) => format!("null,id={id},mux={mux}"),
        None => format!("null,id={id}"),
    })
}

/// Build the dummy block backend that every substituted node collapses to.
fn null_co_blockdev(node_name: &str) -> String {
    format!("driver=null-co,node-name={node_name}")
}

/// The `-drive` properties that describe the guest-visible frontend, taken from QEMU's legacy drive options.
/// Every other property configures the backend, and which ones a backend accepts depends on its block driver, so they are dropped together with the backing.
const DRIVE_FRONTEND_KEYS: &[&str] = &[
    "id",
    "if",
    "bus",
    "unit",
    "index",
    "media",
    "read-only",
    "readonly",
];

/// Rewrites a `-drive` whose backing lives on the host into a self-contained `null-co` backing.
/// A backing can be named by `file=`, by nested `file.*` options, or by an explicit `driver=` with its own options, so any property outside the frontend set counts.
pub(crate) fn sanitize_drive(v: &str) -> Result<String> {
    if spec_prop(v, "if")?.as_deref() == Some("pflash") {
        bail!("-drive {v:?} is firmware storage (if=pflash), {FIRMWARE_FROM_BIOS}");
    }

    let is_frontend = |key: &str| DRIVE_FRONTEND_KEYS.contains(&key);
    let is_backend =
        |key: &str, value: &str| !is_frontend(key) && (key, value) != ("driver", "null-co");

    let has_backend = if is_json_spec(v) {
        json_props(v)?
            .iter()
            .any(|(k, val)| is_backend(k, json_scalar(val).as_deref().unwrap_or("")))
    } else {
        split_props(v).iter().filter(|p| !p.is_empty()).any(|p| {
            let (k, val) = p.split_once('=').unwrap_or((p, ""));
            is_backend(k, val)
        })
    };
    if !has_backend {
        return Ok(v.to_string());
    }

    let what = match (spec_prop(v, "file")?, spec_prop(v, "id")?) {
        (Some(file), _) => format!("host image {file:?}"),
        (None, Some(id)) => format!("a host-specific backing for drive {id:?}"),
        (None, None) => "a host-specific backing".to_string(),
    };
    warn!(
        "-drive references {what}, which is unavailable inside the ACPI dumper \
         container; substituting an empty null-co backing"
    );

    if is_json_spec(v) {
        let mut props = json_props(v)?;
        props.retain(|k, _| is_frontend(k));
        props.insert("driver".into(), Value::String("null-co".into()));
        return Ok(dump_json_props(props));
    }
    let frontend = split_props(v)
        .into_iter()
        .filter(|p| p.split_once('=').is_some_and(|(k, _)| is_frontend(k)));
    Ok(join_props(
        std::iter::once("driver=null-co".to_string()).chain(frontend),
    ))
}

/// Returns the block node names and drive ids the user's `-blockdev`s and `-drive`s already claim.
/// QEMU keeps node names and drive ids in one namespace, so a synthesized node must avoid both.
pub(crate) fn supplied_block_names(
    blockdevs: &[String],
    drives: &[String],
) -> Result<HashSet<String>> {
    let mut names = HashSet::new();
    for v in blockdevs {
        names.extend(spec_prop(v, "node-name")?);
    }
    for v in drives {
        names.extend(spec_prop(v, "id")?);
        names.extend(spec_prop(v, "node-name")?);
    }
    Ok(names)
}

/// Picks a node name for a synthesized backend that neither a supplied name nor an earlier synthesized node uses.
fn unique_node_name(base: &str, supplied: &HashSet<String>, synthesized: &[String]) -> String {
    let taken = |name: &str| {
        supplied.contains(name) || synthesized.iter().any(|b| *b == null_co_blockdev(name))
    };
    let mut name = base.to_string();
    let mut n = 1;
    while taken(&name) {
        name = format!("{base}-{n}");
        n += 1;
    }
    name
}

/// Why firmware storage cannot be sanitized like other block backends.
/// QEMU loads `-bios` only when no pflash is configured, and an empty backing cannot stand in for the firmware either.
const FIRMWARE_FROM_BIOS: &str = "which cannot be substituted with an empty backing; \
     the ACPI dumper expects TDVF to be loaded through the 'bios' field instead";

/// Collapses every `-blockdev` to a dummy `null-co` node of the same `node-name`.
pub(crate) fn sanitize_blockdevs(blockdevs: &[String], machine: &str) -> Result<Vec<String>> {
    let firmware_nodes: HashSet<String> = ["pflash0", "pflash1"]
        .iter()
        .filter_map(|key| prop_value(machine, key))
        .collect();

    blockdevs
        .iter()
        .map(|spec| {
            let node = spec_prop(spec, "node-name")?.ok_or_else(|| {
                anyhow!("-blockdev {spec:?} has no 'node-name'; the ACPI dumper substitutes block backends by node name, so every -blockdev must be named")
            })?;

            if firmware_nodes.contains(&node) {
                bail!(
                    "-blockdev node {node:?} is used as firmware storage by -machine \
                     pflash0=/pflash1=, {FIRMWARE_FROM_BIOS}"
                );
            }

            let null = null_co_blockdev(&node);
            if null != *spec {
                warn!(
                    "-blockdev node {node:?} is replaced with an empty null-co backing inside the ACPI dumper container"
                );
            }
            Ok(null)
        })
        .collect()
}

/// Suffixes QEMU appends to a virtio PCI device type to pin its legacy/modern interface.
/// The bare type is what the sanitizer matches on, and the suffix is carried over to the replacement so the guest-visible interface is unchanged.
const VIRTIO_PCI_VARIANTS: &[&str] = &["-non-transitional", "-transitional"];

/// Splits a device type into its base type and its virtio PCI variant suffix, if any.
fn split_virtio_variant(ty: &str) -> (&str, &str) {
    VIRTIO_PCI_VARIANTS
        .iter()
        .find_map(|suffix| ty.strip_suffix(suffix).map(|base| (base, *suffix)))
        .unwrap_or((ty, ""))
}

/// Returns why a device cannot run in the dumper container, when it needs a host resource that QEMU has no self-contained stand-in for.
/// Dropping such a device instead could change the PCI topology the tables describe.
fn unsupported_device_reason(base: &str) -> Option<&'static str> {
    if base.starts_with("vfio-") {
        Some("a host device assigned through VFIO")
    } else if base.starts_with("vhost-scsi") {
        Some("a host vhost-scsi target")
    } else if base.starts_with("vhost-vdpa") {
        Some("a host vDPA device")
    } else if base.starts_with("vhost-user-") {
        Some("a vhost-user backend process")
    } else {
        None
    }
}

/// Replaces a vhost-user frontend with the equivalent in-QEMU virtio device.
/// `supplied_nodes` holds the names from `supplied_block_names`, which a synthesized block node must not reuse.
pub(crate) fn sanitize_device(
    v: &str,
    supplied_nodes: &HashSet<String>,
    blockdevs: &mut Vec<String>,
    removable_chardevs: &mut HashSet<String>,
) -> Result<Option<String>> {
    let mut release_chardev = |v: &str| -> Result<()> {
        if let Some(chardev) = spec_prop(v, "chardev")? {
            removable_chardevs.insert(chardev);
        }
        Ok(())
    };
    let ty = spec_head_type(v, DEVICE_TYPE_KEY)?;
    let (base, variant) = split_virtio_variant(&ty);
    let id = spec_prop(v, "id")?;
    let replace = |v: &str, new_base: &str, drop: &[&str]| -> Result<String> {
        let new_type = format!("{new_base}{variant}");
        warn!(
            "-device {ty} id={} needs a vhost-user backend that is unavailable inside the ACPI dumper container; substituting {new_type}",
            id.as_deref().unwrap_or("?")
        );
        let mut device = spec_replace_head_type(v, DEVICE_TYPE_KEY, &new_type)?;
        for key in drop {
            device = spec_remove_prop(&device, key)?;
        }
        Ok(device)
    };

    match base {
        "vhost-user-blk-pci" => {
            let base_name = format!("acpi-{}", id.as_deref().unwrap_or("virtio-disk"));
            let node_name = unique_node_name(&base_name, supplied_nodes, blockdevs);

            release_chardev(v)?;
            blockdevs.push(null_co_blockdev(&node_name));

            let device = replace(
                v,
                "virtio-blk-pci",
                &[
                    "chardev",
                    "inflight-migration",
                    "skip-get-vring-base-on-force-shutdown",
                ],
            )?;
            Ok(Some(spec_add_prop_if_missing(&device, "drive", &node_name)?))
        }

        // virtio-scsi-pci has no boot properties, since its disks carry their own `bootindex`, and no T10 PI support.
        "vhost-user-scsi-pci" => {
            release_chardev(v)?;
            Ok(Some(replace(
                v,
                "virtio-scsi-pci",
                &["chardev", "bootindex", "boot_tpgt", "t10_pi"],
            )?))
        }

        "vhost-user-rng-pci" => {
            release_chardev(v)?;
            Ok(Some(replace(v, "virtio-rng-pci", &["chardev"])?))
        }

        "virtio-net-pci" => {
            // QEMU caps tx_queue_size at 256 unless the peer is vhost-user or vhost-vdpa, and `sanitize_netdev` turns every peer into `user`.
            // The queue size does not affect the ACPI topology, so it is dropped rather than clamped.
            if spec_prop(v, "tx_queue_size")?.is_none() {
                return Ok(Some(v.to_string()));
            }
            warn!(
                "-device {ty} id={} drops tx_queue_size, which the user-mode peer used inside the ACPI dumper container caps at 256",
                id.as_deref().unwrap_or("?")
            );
            Ok(Some(spec_remove_prop(v, "tx_queue_size")?))
        }

        "vhost-vsock-pci" => {
            if spec_prop(v, "vhostfd")?.is_none() {
                return Ok(Some(v.to_string()));
            }
            warn!(
                "-device {ty} id={} drops vhostfd, a host file descriptor; the container opens /dev/vhost-vsock itself",
                id.as_deref().unwrap_or("?")
            );
            Ok(Some(spec_remove_prop(v, "vhostfd")?))
        }

        _ => match unsupported_device_reason(base) {
            Some(reason) => bail!(
                "-device {ty} cannot be reproduced by the ACPI dumper: it needs {reason}, \
                 which is unavailable inside the container, and QEMU has no self-contained \
                 equivalent to substitute without changing the PCI topology the ACPI tables describe"
            ),
            None => Ok(Some(v.to_string())),
        },
    }
}

/// Records the chardevs referenced by vhost-user netdevs as removable.
pub(crate) fn vhost_user_chardevs(
    netdevs: &[String],
    removable_chardevs: &mut HashSet<String>,
) -> Result<()> {
    for v in netdevs {
        if spec_head_type(v, NETDEV_TYPE_KEY)? != "vhost-user" {
            continue;
        }
        if let Some(chardev) = spec_prop(v, "chardev")? {
            removable_chardevs.insert(chardev);
        }
    }
    Ok(())
}

/// What the host running the dumper container offers to QEMU.
pub(crate) struct Host {
    pub kvm: bool,
    pub vhost_vsock: bool,
    /// The physical address width from CPUID, which `-cpu host` passes on to a KVM guest.
    pub phys_bits: Option<u32>,
}

impl Host {
    pub(crate) fn detect() -> Self {
        Host {
            kvm: Path::new("/dev/kvm").exists(),
            vhost_vsock: Path::new("/dev/vhost-vsock").exists(),
            phys_bits: cpuid_phys_bits(),
        }
    }
}

/// Physical address width reported by CPUID leaf 0x8000_0008; inside a TD this is the TD's own width.
fn cpuid_phys_bits() -> Option<u32> {
    #[cfg(target_arch = "x86_64")]
    {
        // `__cpuid` is unsafe on older toolchains only, and every x86_64 CPU has the instruction.
        #[allow(unused_unsafe)]
        let max_leaf = unsafe { std::arch::x86_64::__cpuid(0x8000_0000) }.eax;
        if max_leaf >= 0x8000_0008 {
            #[allow(unused_unsafe)]
            let leaf = unsafe { std::arch::x86_64::__cpuid(0x8000_0008) };
            return Some(leaf.eax & 0xff);
        }
    }
    None
}

/// Adapts `qemu` to a host without `/dev/kvm` or `/dev/vhost-vsock`, such as a TD, keeping the ACPI tables the same.
pub(crate) fn adapt_to_host(qemu: &QemuShape, host: &Host) -> Result<QemuShape> {
    let mut adapted = qemu.clone();
    if adapted.accel.split(',').next() == Some("kvm") && !host.kvm {
        let cpu = tcg_cpu_model(&adapted.cpu, host.phys_bits);
        warn!(
            "/dev/kvm not found: generating with TCG and -cpu {cpu:?} instead of KVM and -cpu {:?}",
            adapted.cpu
        );
        adapted.accel = "tcg".to_string();
        adapted.cpu = cpu;
    }
    for device in &mut adapted.devices {
        let ty = spec_head_type(device, DEVICE_TYPE_KEY)?;
        if split_virtio_variant(&ty).0 != "vhost-vsock-pci" {
            continue;
        }
        if host.vhost_vsock {
            // A CID is unique per host, so the TD's own is taken whenever that TD is running.
            *device = set_guest_cid(device, random_guest_cid())?;
        } else {
            let placeholder = slot_placeholder(device)?;
            warn!(
                "/dev/vhost-vsock not found: replacing {device:?} with {placeholder:?}, which occupies the same PCI slot"
            );
            *device = placeholder;
        }
    }
    Ok(adapted)
}

/// CPU properties that only exist under KVM, which TCG rejects.
const KVM_ONLY_CPU_PROPS: &[&str] = &[
    "host-phys-bits",
    "host-cache-info",
    "migratable",
    "kvm=",
    "kvm-",
    "kvmclock",
    "hv-",
];

/// Turns a KVM `-cpu` value into one TCG accepts without changing the ACPI tables.
/// `host` becomes `max` and KVM-only properties are dropped.
/// The physical address width KVM would use is set explicitly, because QEMU sizes the 64-bit PCI window in the DSDT from it.
fn tcg_cpu_model(cpu: &str, host_phys_bits: Option<u32>) -> String {
    let mut tokens = cpu.split(',');
    let model = tokens.next().unwrap_or("host");
    let props: Vec<&str> = tokens.collect();
    let value_of = |key: &str| {
        props
            .iter()
            .rev()
            .find_map(|p| p.strip_prefix(key)?.strip_prefix('='))
    };
    let passes_host_width = matches!(model, "host" | "max")
        && value_of("phys-bits").is_none()
        && !matches!(value_of("host-phys-bits"), Some("off" | "false" | "no"));
    let limit = value_of("host-phys-bits-limit")
        .and_then(|l| l.parse::<u32>().ok())
        .filter(|&l| l != 0);

    let mut out = vec![if model == "host" { "max" } else { model }.to_string()];
    out.extend(
        props
            .iter()
            .filter(|p| {
                let name = p.trim_start_matches(['+', '-']);
                !KVM_ONLY_CPU_PROPS.iter().any(|k| name.starts_with(k))
            })
            .map(|p| p.to_string()),
    );
    if passes_host_width {
        if let Some(bits) = host_phys_bits {
            out.push(format!("phys-bits={}", limit.map_or(bits, |l| bits.min(l))));
        }
    }
    out.join(",")
}

/// A backend-free `qemu-xhci` controller at the `bus`/`addr` of `device`.
/// The DSDT describes a slot by whether it is occupied, not by what occupies it, so dropping the device would change the tables.
fn slot_placeholder(device: &str) -> Result<String> {
    let mut placeholder = "qemu-xhci".to_string();
    for key in ["bus", "addr", "multifunction", "id"] {
        if let Some(value) = spec_prop(device, key)? {
            placeholder.push_str(&format!(",{key}={value}"));
        }
    }
    Ok(placeholder)
}

/// A random CID in the range open to guests; 0-2 and 0xFFFF_FFFF are reserved.
fn random_guest_cid() -> u32 {
    use std::hash::{BuildHasher, RandomState};
    let random = RandomState::new().hash_one(std::process::id());
    3 + (random % u64::from(u32::MAX - 4)) as u32
}

/// Replaces the `guest-cid` of a device that has one; QEMU takes it as a number in the JSON syntax.
fn set_guest_cid(device: &str, cid: u32) -> Result<String> {
    if spec_prop(device, "guest-cid")?.is_none() {
        return Ok(device.to_string());
    }
    if !is_json_spec(device) {
        return Ok(format!(
            "{},guest-cid={cid}",
            spec_remove_prop(device, "guest-cid")?
        ));
    }
    let mut props = json_props(device)?;
    props.insert("guest-cid".to_string(), Value::from(cid));
    Ok(dump_json_props(props))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(accel: &str, cpu: &str, devices: &[&str]) -> QemuShape {
        serde_json::from_value(serde_json::json!({
            "machine": "q35", "accel": accel, "cpu": cpu, "devices": devices
        }))
        .unwrap()
    }

    #[test]
    fn tcg_cpu_model_drops_kvm_properties_and_pins_the_host_width() {
        let cpu = "host,host-cache-info=on,l3-cache=off,migratable=on,+kvm-pv-eoi,pmu=off";
        assert_eq!(
            tcg_cpu_model(cpu, Some(46)),
            "max,l3-cache=off,pmu=off,phys-bits=46"
        );
        assert_eq!(
            tcg_cpu_model("host,host-phys-bits-limit=40", Some(46)),
            "max,phys-bits=40"
        );
        // An explicit width, and a named model that does not pass the host's through, are left alone.
        assert_eq!(
            tcg_cpu_model("host,host-phys-bits=off,phys-bits=40", Some(46)),
            "max,phys-bits=40"
        );
        assert_eq!(tcg_cpu_model("Skylake-Server", Some(46)), "Skylake-Server");
    }

    #[test]
    fn adapt_to_host_replaces_what_the_host_lacks() {
        let qemu = shape(
            "kvm",
            "host",
            &[
                "virtio-blk-pci,drive=d0",
                "vhost-vsock-pci,guest-cid=3,id=vsock0,bus=pcie.0,addr=0x5",
                r#"{"driver":"vhost-vsock-pci-non-transitional","guest-cid":4,"multifunction":true,"addr":"0x6.0"}"#,
            ],
        );

        let bare = Host {
            kvm: false,
            vhost_vsock: false,
            phys_bits: Some(52),
        };
        let adapted = adapt_to_host(&qemu, &bare).unwrap();
        assert_eq!(adapted.accel, "tcg");
        assert_eq!(adapted.cpu, "max,phys-bits=52");
        assert_eq!(
            adapted.devices,
            [
                "virtio-blk-pci,drive=d0",
                "qemu-xhci,bus=pcie.0,addr=0x5,id=vsock0",
                "qemu-xhci,addr=0x6.0,multifunction=true",
            ]
        );

        let full = Host {
            kvm: true,
            vhost_vsock: true,
            phys_bits: Some(52),
        };
        let adapted = adapt_to_host(&qemu, &full).unwrap();
        assert_eq!(
            (adapted.accel.as_str(), adapted.cpu.as_str()),
            ("kvm", "host")
        );
        assert_eq!(adapted.devices[0], qemu.devices[0]);
        for (device, cid) in [(&adapted.devices[1], "3"), (&adapted.devices[2], "4")] {
            let random: u32 = spec_prop(device, "guest-cid")
                .unwrap()
                .unwrap()
                .parse()
                .unwrap();
            assert!((3..u32::MAX).contains(&random), "{random}");
            assert_ne!(random.to_string(), cid);
        }
        assert!(adapted.devices[1].contains("id=vsock0,bus=pcie.0,addr=0x5"));
        assert!(
            adapted.devices[2].starts_with('{') && !adapted.devices[2].contains(r#""guest-cid":""#)
        );
    }

    #[test]
    fn sanitize_machine_drops_tdx_support_and_enforces_smm_pic_off() {
        // `confidential-guest-support` names a TDX guest object the dumper does not create, and a TDX guest never runs SMM.
        // The dropped id is reported back so the caller can drop the now-unreferenced object too.
        assert_eq!(
            sanitize_machine("q35,confidential-guest-support=tdx,kernel_irqchip=split").unwrap(),
            (
                "q35,kernel_irqchip=split,smm=off,pic=off".to_string(),
                Some("tdx".to_string())
            )
        );
        // An explicit `smm=on` is rejected, since a real TD launch cannot have it.
        assert!(sanitize_machine("q35,smm=on,pic=off").is_err());
        // Already-off stays put, and no duplicate token is appended.
        assert_eq!(
            sanitize_machine("q35,smm=off,pic=off").unwrap(),
            ("q35,smm=off,pic=off".to_string(), None)
        );
        // Absent entirely, both are appended.
        assert_eq!(
            sanitize_machine("pc").unwrap(),
            ("pc,smm=off,pic=off".to_string(), None)
        );
    }

    #[test]
    fn sanitize_object_normalizes_memory_backends_to_plain_ram() {
        // `memory-backend-file` names a host path (`mem-path`) and `memory-backend-memfd` needs host memfd/hugetlb support; neither is available in the dumper container.
        // Only id and size shape the tables.
        assert_eq!(
            sanitize_object(
                "memory-backend-file,id=mem0,size=16G,mem-path=/dev/hugepages,share=on",
                None
            )
            .unwrap(),
            Some("memory-backend-ram,id=mem0,size=16G".to_string())
        );
        assert_eq!(
            sanitize_object("memory-backend-memfd,id=mem0,size=8G,hugetlb=on", None).unwrap(),
            Some("memory-backend-ram,id=mem0,size=8G".to_string())
        );
        // Already plain RAM: normalized down to the two properties that matter.
        assert_eq!(
            sanitize_object("memory-backend-ram,id=mem0,size=4G,prealloc=on", None).unwrap(),
            Some("memory-backend-ram,id=mem0,size=4G".to_string())
        );
        // Unrelated object types are passed through untouched.
        assert_eq!(
            sanitize_object("iothread,id=io0", None).unwrap(),
            Some("iothread,id=io0".to_string())
        );
    }

    #[test]
    fn sanitize_object_understands_the_json_form() {
        // QEMU accepts a JSON object wherever it accepts a flat one, and the reference TDX launch uses JSON for `tdx-guest` because a nested `quote-generation-socket` cannot be expressed flatly.
        // Parsing only the flat form would let a JSON `memory-backend-file` through with its `mem-path` intact, which is exactly the host reference the rewrite exists to remove.
        assert_eq!(
            sanitize_object(
                r#"{"qom-type":"memory-backend-file","id":"mem0","size":17179869184,"mem-path":"/dev/hugepages"}"#,
                None,
            ).unwrap(),
            Some("memory-backend-ram,id=mem0,size=17179869184".to_string())
        );
        // A size written as a string survives just as one written as a number.
        assert_eq!(
            sanitize_object(
                r#"{"qom-type":"memory-backend-ram","id":"mem0","size":"16G"}"#,
                None,
            )
            .unwrap(),
            Some("memory-backend-ram,id=mem0,size=16G".to_string())
        );
        // Anything else keeps its original JSON text, since re-encoding could lose nested values.
        let iothread = r#"{"qom-type":"iothread","id":"io0"}"#;
        assert_eq!(
            sanitize_object(iothread, None).unwrap(),
            Some(iothread.to_string())
        );
        // Malformed JSON is reported instead of being passed to QEMU as an opaque blob.
        assert!(sanitize_object(r#"{"qom-type":"iothread""#, None).is_err());
        // A JSON object with no type cannot be classified, so it is rejected rather than guessed at.
        assert!(sanitize_object(r#"{"id":"io0"}"#, None).is_err());
    }

    #[test]
    fn sanitize_object_drops_the_object_the_machine_no_longer_references() {
        // `sanitize_machine` removes `confidential-guest-support=tdx`, which leaves the `tdx-guest` object with nothing pointing at it while it still describes a TD the dumper never creates.
        let tdx = r#"{"qom-type":"tdx-guest","id":"tdx","quote-generation-socket":{"type":"vsock","cid":"2","port":"4050"}}"#;
        assert_eq!(sanitize_object(tdx, Some("tdx")).unwrap(), None);
        assert_eq!(
            sanitize_object("tdx-guest,id=tdx", Some("tdx")).unwrap(),
            None
        );
        // Only the referenced id is dropped; unrelated objects are untouched.
        assert_eq!(
            sanitize_object("iothread,id=io0", Some("tdx")).unwrap(),
            Some("iothread,id=io0".to_string())
        );
        // Without a reference to remove, nothing is dropped on the strength of the type alone.
        assert_eq!(
            sanitize_object("tdx-guest,id=tdx", None).unwrap(),
            Some("tdx-guest,id=tdx".to_string())
        );
    }

    #[test]
    fn sanitize_object_drops_host_only_secrets() {
        // Credentials, and the TLS objects that read them, only exist on the host and never shape the tables.
        for spec in [
            "secret_keyring,id=sk0,serial=1234",
            "tls-creds-x509,id=tls0,dir=/etc/pki/qemu,endpoint=client,passwordid=sec0",
            "tls-creds-psk,id=tls1,dir=/etc/pki/psk,endpoint=server",
            "tls-creds-anon,id=tls2,endpoint=server",
            "thread-context,id=tc0,cpu-affinity=0-3",
        ] {
            assert_eq!(sanitize_object(spec, None).unwrap(), None, "{spec}");
        }
        assert_eq!(
            sanitize_object(
                r#"{"qom-type":"secret","id":"masterKey0","file":"/host/master-key.aes"}"#,
                None,
            )
            .unwrap(),
            None
        );
        assert_eq!(
            sanitize_object("secret,id=masterKey0,file=/host/master-key.aes", None).unwrap(),
            None
        );
    }

    #[test]
    fn sanitize_object_replaces_host_entropy_sources_with_the_builtin_one() {
        // The virtio-rng frontend references its backend by id, so the id survives.
        assert_eq!(
            sanitize_object("rng-random,id=rng0,filename=/dev/hwrng", None).unwrap(),
            Some("rng-builtin,id=rng0".to_string())
        );
        assert_eq!(
            sanitize_object(
                r#"{"qom-type":"rng-egd","id":"rng1","chardev":"egd0"}"#,
                None
            )
            .unwrap(),
            Some("rng-builtin,id=rng1".to_string())
        );
        assert!(sanitize_object("rng-random,filename=/dev/hwrng", None).is_err());
    }

    #[test]
    fn sanitize_netdev_collapses_every_backend_to_self_contained_slirp() {
        // The id is preserved so a referencing `-device ...,netdev=<id>` still resolves; `restrict=on` keeps the dumper from touching the network.
        assert_eq!(
            sanitize_netdev("vhost-user,chardev=char0,id=net0,queues=4").unwrap(),
            "user,id=net0,restrict=on".to_string()
        );
        // Every other backend reaches into the host as well, and none of them shapes the tables.
        for spec in [
            "tap,id=net0,fd=42,vhost=on,vhostfd=43",
            "vhost-vdpa,id=net0,vhostdev=/dev/vhost-vdpa-0",
            "bridge,id=net0,br=br0",
            "stream,id=net0,server=off,addr.type=inet,addr.host=10.0.0.1,addr.port=1234",
            "socket,id=net0,connect=10.0.0.1:1234",
            "hubport,id=net0,hubid=0",
            "user,id=net0,smb=/srv/share,hostfwd=tcp::2222-:22",
        ] {
            assert_eq!(
                sanitize_netdev(spec).unwrap(),
                "user,id=net0,restrict=on",
                "{spec}"
            );
        }
        // An already-restricted user netdev is passed through as is.
        assert_eq!(
            sanitize_netdev("user,id=net0,restrict=on").unwrap(),
            "user,id=net0,restrict=on"
        );
    }

    #[test]
    fn sanitize_device_replaces_vhost_user_frontends_and_releases_their_chardevs() {
        // Every vhost-user frontend is backed by a host socket chardev.
        // The frontend must survive (it shapes the PCI topology the tables describe) while its chardev is released for removal.
        let cases = [
            (
                "vhost-user-blk-pci,chardev=char0,id=disk0",
                "virtio-blk-pci",
                "char0",
            ),
            (
                "vhost-user-scsi-pci,chardev=char1,id=scsi0",
                "virtio-scsi-pci",
                "char1",
            ),
            (
                "vhost-user-rng-pci,chardev=char2,id=rng0",
                "virtio-rng-pci",
                "char2",
            ),
        ];

        for (input, expected_type, expected_chardev) in cases {
            let mut blockdevs = Vec::new();
            let mut removable = HashSet::new();

            let device = sanitize_device(input, &HashSet::new(), &mut blockdevs, &mut removable)
                .unwrap()
                .expect("frontend must be kept so the PCI topology is preserved");

            assert_eq!(
                head_type(&device, DEVICE_TYPE_KEY),
                expected_type,
                "input: {input}"
            );
            assert!(
                prop_value(&device, "chardev").is_none(),
                "the host chardev reference must be dropped: {device}"
            );
            assert!(
                removable.contains(expected_chardev),
                "{input} must release {expected_chardev} for removal, otherwise the \
                 host socket chardev survives into the dumper arguments"
            );
        }
    }

    #[test]
    fn sanitize_device_gives_vhost_user_blk_a_null_co_backing() {
        let mut blockdevs = Vec::new();
        let mut removable = HashSet::new();

        let device = sanitize_device(
            "vhost-user-blk-pci,chardev=char0,id=disk0,inflight-migration=on",
            &HashSet::new(),
            &mut blockdevs,
            &mut removable,
        )
        .unwrap()
        .unwrap();

        // Unlike scsi/rng, a blk frontend needs a drive to realize against.
        assert_eq!(prop_value(&device, "drive"), Some("acpi-disk0".to_string()));
        assert_eq!(blockdevs, vec!["driver=null-co,node-name=acpi-disk0"]);
        // vhost-user-only properties are not understood by virtio-blk-pci.
        assert!(prop_value(&device, "inflight-migration").is_none());
    }

    #[test]
    fn sanitize_device_gives_each_synthesized_block_node_a_unique_name() {
        let mut blockdevs = Vec::new();
        let mut removable = HashSet::new();
        let supplied = supplied_block_names(
            &["driver=file,filename=/a.img,node-name=acpi-disk0".to_string()],
            &["if=none,id=acpi-virtio-disk".to_string()],
        )
        .unwrap();

        let mut drive_of = |spec: &str| {
            let device = sanitize_device(spec, &supplied, &mut blockdevs, &mut removable)
                .unwrap()
                .unwrap();
            prop_value(&device, "drive").unwrap()
        };

        // Devices without an id share a fallback base name, and the supplied drive id already claims it.
        assert_eq!(
            drive_of("vhost-user-blk-pci,chardev=c0"),
            "acpi-virtio-disk-1"
        );
        assert_eq!(
            drive_of("vhost-user-blk-pci,chardev=c1"),
            "acpi-virtio-disk-2"
        );
        // An explicit id can still collide with a supplied node name.
        assert_eq!(
            drive_of("vhost-user-blk-pci,chardev=c2,id=disk0"),
            "acpi-disk0-1"
        );
        assert_eq!(
            blockdevs,
            vec![
                "driver=null-co,node-name=acpi-virtio-disk-1",
                "driver=null-co,node-name=acpi-virtio-disk-2",
                "driver=null-co,node-name=acpi-disk0-1",
            ]
        );
    }

    #[test]
    fn flat_specs_may_name_their_type_explicitly() {
        // QEMU reads the leading bare token as an implied type key, so the key may also be written out.
        assert_eq!(
            sanitize_object(
                "qom-type=memory-backend-file,id=mem0,size=1G,mem-path=/host/ram",
                None
            )
            .unwrap(),
            Some("memory-backend-ram,id=mem0,size=1G".to_string())
        );
        assert_eq!(
            sanitize_netdev("type=vhost-user,id=net0,chardev=char0").unwrap(),
            "user,id=net0,restrict=on"
        );

        let mut blockdevs = Vec::new();
        let mut removable = HashSet::new();
        let device = sanitize_device(
            "id=rng0,driver=vhost-user-rng-pci,chardev=char1,bus=pcie.0",
            &HashSet::new(),
            &mut blockdevs,
            &mut removable,
        )
        .unwrap()
        .unwrap();
        // The type is replaced where it was written, so the other properties keep their places.
        assert_eq!(device, "id=rng0,driver=virtio-rng-pci,bus=pcie.0");
        assert!(removable.contains("char1"));
    }

    #[test]
    fn repeated_properties_resolve_to_the_last_one_like_qemu() {
        assert_eq!(
            sanitize_object("memory-backend-ram,id=mem0,size=1G,size=2G", None).unwrap(),
            Some("memory-backend-ram,id=mem0,size=2G".to_string())
        );
    }

    #[test]
    fn sanitize_device_leaves_self_contained_devices_untouched() {
        let mut blockdevs = Vec::new();
        let mut removable = HashSet::new();

        assert_eq!(
            sanitize_device(
                "virtio-net-pci,netdev=net0",
                &HashSet::new(),
                &mut blockdevs,
                &mut removable
            )
            .unwrap(),
            Some("virtio-net-pci,netdev=net0".to_string())
        );
        assert!(blockdevs.is_empty());
        assert!(removable.is_empty());
    }

    #[test]
    fn sanitize_device_drops_tx_queue_size_for_every_virtio_net_variant() {
        let mut blockdevs = Vec::new();
        let mut removable = HashSet::new();

        // Every peer becomes `user`, which caps tx_queue_size at 256, while rx_queue_size stays valid up to 1024.
        for ty in [
            "virtio-net-pci",
            "virtio-net-pci-transitional",
            "virtio-net-pci-non-transitional",
        ] {
            assert_eq!(
                sanitize_device(
                    &format!("{ty},netdev=net0,rx_queue_size=1024,tx_queue_size=1024"),
                    &HashSet::new(),
                    &mut blockdevs,
                    &mut removable
                )
                .unwrap()
                .unwrap(),
                format!("{ty},netdev=net0,rx_queue_size=1024")
            );
        }
    }

    #[test]
    fn sanitize_device_removes_host_vsock_file_descriptor() {
        let mut blockdevs = Vec::new();
        let mut removable = HashSet::new();
        let device = sanitize_device(
            "vhost-vsock-pci-non-transitional,id=vsock0,guest-cid=4,vhostfd=39",
            &HashSet::new(),
            &mut blockdevs,
            &mut removable,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            device,
            "vhost-vsock-pci-non-transitional,id=vsock0,guest-cid=4"
        );
    }

    #[test]
    fn sanitize_device_keeps_the_virtio_pci_variant_of_a_vhost_user_frontend() {
        let cases = [
            (
                "vhost-user-blk-pci-transitional,chardev=c0,id=disk0",
                "virtio-blk-pci-transitional,id=disk0,drive=acpi-disk0",
            ),
            (
                "vhost-user-scsi-pci-non-transitional,chardev=c1,id=scsi0",
                "virtio-scsi-pci-non-transitional,id=scsi0",
            ),
        ];
        for (input, expected) in cases {
            let mut blockdevs = Vec::new();
            let mut removable = HashSet::new();
            assert_eq!(
                sanitize_device(input, &HashSet::new(), &mut blockdevs, &mut removable)
                    .unwrap()
                    .unwrap(),
                expected
            );
            assert_eq!(removable.len(), 1, "{input} must release its chardev");
        }
    }

    #[test]
    fn sanitize_device_drops_vhost_user_scsi_properties_virtio_scsi_rejects() {
        // libvirt emits `bootindex` for a boot disk behind vhost-user-scsi, which virtio-scsi-pci does not define.
        let mut blockdevs = Vec::new();
        let mut removable = HashSet::new();
        assert_eq!(
            sanitize_device(
                "vhost-user-scsi-pci,chardev=c0,id=scsi0,bootindex=1,boot_tpgt=0,t10_pi=on,num_queues=4",
                &HashSet::new(),
                &mut blockdevs,
                &mut removable,
            )
            .unwrap()
            .unwrap(),
            "virtio-scsi-pci,id=scsi0,num_queues=4"
        );
    }

    #[test]
    fn sanitize_device_rejects_devices_that_need_host_hardware_or_backends() {
        // Dropping these could change the PCI topology, and QEMU has nothing self-contained to stand in for them.
        for spec in [
            "vfio-pci,host=0000:17:00.0,id=hostdev0",
            "vhost-scsi-pci,wwpn=naa.500140512345678,id=scsi0",
            "vhost-vdpa-device-pci,vhostdev=/dev/vhost-vdpa-0",
            "vhost-user-fs-pci,chardev=c0,tag=fs0",
            r#"{"driver":"vhost-user-gpu-pci","chardev":"c1"}"#,
        ] {
            let err = sanitize_device(spec, &HashSet::new(), &mut Vec::new(), &mut HashSet::new())
                .unwrap_err()
                .to_string();
            assert!(err.contains("cannot be reproduced"), "{spec}: {err}");
        }
    }

    #[test]
    fn sanitize_device_understands_the_json_form() {
        // libvirt writes every QAPI-fied option as JSON, so a command line copied from a libvirt-managed TD reaches this code as JSON throughout.
        // Reading only the flat form let a `vhost-user-blk-pci` through untouched, and the dumper container then failed trying to open a vhost-user socket that only exists on the real host.
        let mut blockdevs = Vec::new();
        let mut removable = HashSet::new();

        let device = sanitize_device(
            r#"{"driver":"vhost-user-blk-pci","chardev":"char0","id":"disk0","bus":"pci.4","addr":"0x1"}"#,
            &HashSet::new(), &mut blockdevs,
            &mut removable,
        )
        .unwrap()
        .expect("frontend must be kept so the PCI topology is preserved");

        // The rewrite stays in the JSON syntax it arrived in, and the slot assignment survives.
        assert_eq!(
            spec_head_type(&device, DEVICE_TYPE_KEY).unwrap(),
            "virtio-blk-pci"
        );
        assert_eq!(spec_prop(&device, "addr").unwrap().as_deref(), Some("0x1"));
        assert_eq!(
            spec_prop(&device, "drive").unwrap().as_deref(),
            Some("acpi-disk0")
        );
        assert_eq!(spec_prop(&device, "chardev").unwrap(), None);
        assert_eq!(blockdevs, vec!["driver=null-co,node-name=acpi-disk0"]);
        assert!(removable.contains("char0"));
    }

    #[test]
    fn sanitize_netdev_and_blockdev_understand_the_json_form() {
        assert_eq!(
            sanitize_netdev(r#"{"type":"vhost-user","chardev":"charnet0","id":"hostnet0"}"#)
                .unwrap(),
            "user,id=hostnet0,restrict=on"
        );

        // A JSON netdev must release its chardev too, or the host socket survives.
        let mut removable = HashSet::new();
        vhost_user_chardevs(
            &[r#"{"type":"vhost-user","chardev":"charnet0","id":"hostnet0"}"#.to_string()],
            &mut removable,
        )
        .unwrap();
        assert!(removable.contains("charnet0"));

        assert_eq!(
            sanitize_blockdevs(
                &[r#"{"driver":"file","filename":"/var/lib/guest.qcow2","node-name":"libvirt-1-storage"}"#.to_string()],
                "q35",
            )
            .unwrap(),
            vec!["driver=null-co,node-name=libvirt-1-storage"]
        );
    }

    #[test]
    fn json_specs_are_rejected_when_malformed_rather_than_passed_on() {
        // An opaque blob would reach QEMU inside the container and fail there, far from the metadata field that caused it.
        assert!(sanitize_netdev(r#"{"type":"vhost-user","id":"net0""#).is_err());
        assert!(sanitize_blockdevs(&[r#"{"driver":"file"}"#.to_string()], "q35").is_err());
    }

    #[test]
    fn sanitize_chardev_drops_released_ids_and_collapses_the_rest_to_null() {
        let released = HashSet::from(["char0".to_string()]);

        // Released by a vhost-user rewrite: nothing references it any more, so it collapses to the empty marker that suppresses emission.
        assert_eq!(
            sanitize_chardev("socket,id=char0,path=/tmp/vhost.sock", &released).unwrap(),
            ""
        );
        // Still referenced, but host-dependent: kept under its id as a null backend.
        assert_eq!(
            sanitize_chardev("socket,id=mon0,path=/var/run/mon.sock,server=on", &released).unwrap(),
            "null,id=mon0"
        );
        assert_eq!(
            sanitize_chardev("socket,id=mon0,fd=42,server=on", &released).unwrap(),
            "null,id=mon0"
        );
        assert_eq!(
            sanitize_chardev(
                "pty,id=serial0,logfile=/dev/fdset/0,logappend=on",
                &released
            )
            .unwrap(),
            "null,id=serial0"
        );
        // A multiplexed chardev serves several frontends, which only realize while the null stand-in stays multiplexed.
        assert_eq!(
            sanitize_chardev(
                "socket,id=mon0,path=/run/mon.sock,server=on,mux=on",
                &released
            )
            .unwrap(),
            "null,id=mon0,mux=on"
        );
        // A TCP socket names no path, but still connects to the host or blocks the dumper waiting for a client.
        assert_eq!(
            sanitize_chardev("socket,id=c2,host=10.0.0.1,port=4444,server=off", &released).unwrap(),
            "null,id=c2"
        );
        assert_eq!(
            sanitize_chardev("socket,id=c3,host=0.0.0.0,port=4444,server=on", &released).unwrap(),
            "null,id=c3"
        );
        assert_eq!(
            sanitize_chardev("pty,id=c4", &released).unwrap(),
            "null,id=c4"
        );
        // A null backend is already self-contained, so it is passed through untouched.
        assert_eq!(
            sanitize_chardev("null,id=c1", &released).unwrap(),
            "null,id=c1"
        );
        // A chardev without an id cannot be matched against a device reference, so it is rejected rather than silently dropped.
        assert!(sanitize_chardev("socket,path=/tmp/x.sock", &released).is_err());
    }

    #[test]
    fn sanitize_drive_only_rewrites_host_image_backings() {
        // Topology properties survive; `format=` must go, because QEMU rejects it next to an explicit `driver=`.
        assert_eq!(
            sanitize_drive("file=disk.img,if=none,id=d0,format=qcow2,media=disk").unwrap(),
            "driver=null-co,if=none,id=d0,media=disk"
        );
        // A bare `file=` leaves nothing behind, and must not emit a stray comma.
        assert_eq!(sanitize_drive("file=disk.img").unwrap(), "driver=null-co");
        // Drives that already have a self-contained backing are untouched.
        assert_eq!(
            sanitize_drive("driver=null-co,if=none,id=d0").unwrap(),
            "driver=null-co,if=none,id=d0"
        );
    }

    #[test]
    fn sanitize_drive_rejects_firmware_storage() {
        // A pflash drive overrides `-bios`, and an empty backing cannot hold the firmware.
        for spec in [
            "if=pflash,format=raw,unit=0,file=/usr/share/ovmf/OVMF.fd,readonly=on",
            r#"{"if":"pflash","file":"OVMF_VARS.fd"}"#,
        ] {
            let err = sanitize_drive(spec).unwrap_err().to_string();
            assert!(err.contains("'bios' field"), "{spec}: {err}");
        }
    }

    #[test]
    fn sanitize_drive_drops_every_backend_option() {
        // Options of the replaced backend are rejected by null-co, so only the frontend survives.
        assert_eq!(
            sanitize_drive(
                "file=disk.qcow2,if=none,id=d0,format=qcow2,l2-cache-size=2097152,aio=native,cache=none"
            )
            .unwrap(),
            "driver=null-co,if=none,id=d0"
        );
        // A backing named only through nested `file.*` options is still a host backing.
        assert_eq!(
            sanitize_drive(
                "if=none,id=d0,format=raw,file.driver=file,file.filename=/host/disk.img"
            )
            .unwrap(),
            "driver=null-co,if=none,id=d0"
        );
        // An empty frontend-only drive names no backing, so it is left alone.
        assert_eq!(
            sanitize_drive("if=ide,index=2,media=cdrom").unwrap(),
            "if=ide,index=2,media=cdrom"
        );
    }

    #[test]
    fn sanitize_drive_never_emits_a_malformed_spec() {
        // A trailing or doubled separator in the input must not survive into the rewrite: QEMU reads `,,` as an escaped comma, so leaving one behind silently corrupts the next property.
        assert_eq!(sanitize_drive("file=disk.img,").unwrap(), "driver=null-co");
        // `,,` is an escaped comma, so `file` here is the single value "disk.img,if=none" and removing it takes the whole thing.
        assert_eq!(
            sanitize_drive("file=disk.img,,if=none,id=d0").unwrap(),
            "driver=null-co,id=d0"
        );
        // A host path that legitimately contains an escaped comma is a single property and must be removed whole, not split into bogus ones.
        assert_eq!(
            sanitize_drive("file=my,,disk.img,if=none,id=d0").unwrap(),
            "driver=null-co,if=none,id=d0"
        );
        // An escaped comma inside a kept property is preserved verbatim, so the value QEMU finally parses is unchanged.
        assert_eq!(
            sanitize_drive("file=disk.img,if=none,id=d0,,x").unwrap(),
            "driver=null-co,if=none,id=d0,,x"
        );
        // Stray separators anywhere in the spec collapse away instead of leaving an empty property behind.
        // A leading or repeated separator matters as much as a trailing one: it must not survive as a bogus property that shifts everything after it.
        assert_eq!(
            sanitize_drive(",file=x,if=none").unwrap(),
            "driver=null-co,if=none"
        );
        assert_eq!(
            sanitize_drive(",,,file=x,if=none").unwrap(),
            "driver=null-co,if=none"
        );
        assert_eq!(
            sanitize_drive(",file=x,id=d0").unwrap(),
            "driver=null-co,id=d0"
        );
        for spec in [
            "file=x,,",
            ",file=x",
            "file=x,,if=none,",
            "file=x,format=raw,",
            "file=,",
            "format=raw,file=x,",
            ",file=x,if=none",
            ",,,file=x,if=none",
        ] {
            let got = sanitize_drive(spec).unwrap();
            assert!(
                !got.starts_with(',') && !got.ends_with(',') && !got.contains(",,"),
                "{spec:?} produced a malformed spec: {got:?}"
            );
        }
        // QEMU's own escaping reads `,,file=x,,` as the single unknown property `,file=x,`, which is not a frontend property, so it goes with the backing.
        assert_eq!(sanitize_drive(",,file=x,,").unwrap(), "driver=null-co");
        // A host path containing an escaped comma is still rewritten, because the sanitizer now splits exactly the way QEMU does.
        assert_eq!(
            sanitize_drive("file=/tmp/a,,b.img,if=none,id=d0").unwrap(),
            "driver=null-co,if=none,id=d0"
        );
    }

    #[test]
    fn sanitize_blockdevs_collapses_every_node_to_a_dummy_backing() {
        // ACPI describes the frontend, not the bytes behind it, so the whole node graph collapses instead of being rebuilt.
        // Each node keeps only its `node-name`, which is the sole thing a `-device ...,drive=` reference resolves against.
        let got = sanitize_blockdevs(
            &[
                "node-name=f0,driver=file,filename=cloudimg.qcow2,aio=native,cache.direct=on"
                    .to_string(),
                "node-name=root,driver=qcow2,file=f0".to_string(),
                "node-name=snap,driver=qcow2,backing=root".to_string(),
            ],
            "q35",
        )
        .unwrap();

        assert_eq!(
            got,
            vec![
                "driver=null-co,node-name=f0",
                "driver=null-co,node-name=root",
                "driver=null-co,node-name=snap",
            ]
        );
    }

    #[test]
    fn sanitize_blockdevs_collapses_self_contained_nodes_too() {
        // Collapsing unconditionally keeps the rule trivial to reason about, and a node that was already `null-co` loses nothing that shapes the tables.
        let got = sanitize_blockdevs(
            &[
                "node-name=root,driver=null-co,size=1G".to_string(),
                "node-name=over,driver=raw,file=root".to_string(),
            ],
            "q35",
        )
        .unwrap();

        assert_eq!(
            got,
            vec![
                "driver=null-co,node-name=root",
                "driver=null-co,node-name=over",
            ]
        );
    }

    #[test]
    fn sanitize_blockdevs_rejects_anonymous_nodes() {
        // QEMU auto-names an anonymous node unpredictably, so substituting one would break any `-device ...,drive=` that meant to reference it.
        let err = sanitize_blockdevs(&["driver=file,filename=/foo.img".to_string()], "q35")
            .unwrap_err()
            .to_string();

        assert!(err.contains("node-name"), "unexpected error: {err}");
    }

    #[test]
    fn sanitize_blockdevs_rejects_firmware_storage_nodes() {
        // A pflash node is not an ordinary disk: pointing it at an empty null-co backing fails with "combined size of system firmware exceeds 8388608 bytes".
        // TDVF is loaded through `-bios` here, so this can only mean the boot model changed and must be handled explicitly.
        for machine in ["q35,pflash0=fw", "q35,pflash1=fw"] {
            let err = sanitize_blockdevs(
                &["node-name=fw,driver=file,filename=OVMF_CODE.fd".to_string()],
                machine,
            )
            .unwrap_err()
            .to_string();

            assert!(err.contains("firmware"), "unexpected error: {err}");
        }

        // A node whose name merely resembles one is still an ordinary disk.
        assert!(sanitize_blockdevs(
            &["node-name=fw,driver=file,filename=disk.img".to_string()],
            "q35",
        )
        .is_ok());
    }
}
