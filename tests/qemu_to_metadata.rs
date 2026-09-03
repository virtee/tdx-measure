//! Keeps `scripts/qemu_to_metadata.py` in step with the metadata types it writes for.

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;
use tdx_measure::{parse_memory_size, ImageConfig};

/// A direct-boot command using every flag the converter carries into `qemu`.
const COMMAND: &[&str] = &[
    "qemu-system-x86_64",
    "-accel",
    "kvm",
    "-machine",
    "q35,kernel_irqchip=split,confidential-guest-support=tdx",
    "-cpu",
    "host",
    "-smp",
    "4",
    "-m",
    "1.5G",
    "-nodefaults",
    "-vga",
    "none",
    "-serial",
    "stdio",
    "-bios",
    "OVMF.fd",
    "-kernel",
    "vmlinuz",
    "-initrd",
    "initrd.img",
    "-append",
    "console=ttyS0",
    "-global",
    "ICH9-LPC.disable_s3=1",
    "-object",
    "tdx-guest,id=tdx",
    "-numa",
    "node,nodeid=0",
    "-acpitable",
    "file=extra.aml",
    "-chardev",
    "socket,id=c0,path=/tmp/s",
    "-netdev",
    "user,id=n0",
    "-blockdev",
    r#"{"driver":"file","filename":"d.raw","node-name":"f0"}"#,
    "-drive",
    "file=data.raw,if=none,id=d1",
    "-device",
    "virtio-net-pci,netdev=n0",
    "-fw_cfg",
    "name=opt/x,string=y",
];

fn convert(argv: &[&str]) -> Value {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/qemu_to_metadata.py");
    let mut child = Command::new("python3")
        .args([script, "--strict", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3 must be on PATH to run the converter");
    let capture: Vec<u8> = argv
        .iter()
        .flat_map(|arg| [arg.as_bytes(), b"\0"].concat())
        .collect();
    child.stdin.take().unwrap().write_all(&capture).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "converter failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("converter output is JSON")
}

#[test]
fn converter_output_round_trips_through_image_config() {
    let emitted = convert(COMMAND);
    let config: ImageConfig = serde_json::from_value(emitted.clone()).unwrap();
    config.validate().unwrap();
    assert_eq!(config.memory_size().unwrap(), 1536 << 20);

    // `QemuShape` ignores unknown keys, so a renamed or missing field only shows up as a difference here.
    let boot_config = config.boot_config.unwrap();
    let qemu = serde_json::to_value(boot_config.qemu.unwrap()).unwrap();
    assert_eq!(qemu, emitted["boot_config"]["qemu"]);
}

#[test]
fn converter_memory_spellings_parse() {
    for (spelling, bytes) in [
        ("1.5G", 1536u64 << 20),
        ("2048", 2048 << 20),
        ("0.5K", 512),
        ("1073741825B", 1073741825),
    ] {
        let mut argv = COMMAND.to_vec();
        let at = argv.iter().position(|arg| *arg == "-m").unwrap() + 1;
        argv[at] = spelling;
        let emitted = convert(&argv);
        let memory = emitted["boot_config"]["memory"].as_str().unwrap();
        assert_eq!(
            parse_memory_size(memory).unwrap(),
            bytes,
            "-m {spelling} -> {memory}"
        );
    }
}
