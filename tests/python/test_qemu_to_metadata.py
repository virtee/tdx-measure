# Copyright (c) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""Tests for `qemu_to_metadata.py`."""

import io
import importlib.util
import json
import os
import sys

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIXTURES = os.path.join(REPO_ROOT, "tests", "fixtures")


def _load_converter():
    """Import the converter by path; its `.py` name is not an importable module."""
    path = os.path.join(REPO_ROOT, "scripts", "qemu_to_metadata.py")
    spec = importlib.util.spec_from_file_location("qemu_to_metadata", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


q2m = _load_converter()


@pytest.fixture
def reporter():
    return q2m.Reporter()


def convert(argv, reporter=None):
    return q2m.convert(argv, reporter if reporter is not None else q2m.Reporter())


def qemu_block(argv, **kwargs):
    return convert(argv, **kwargs)["boot_config"]["qemu"]


MINIMAL = ["-machine", "q35", "-smp", "4", "-m", "2048M", "-bios", "OVMF.fd", "-nodefaults"]


# --------------------------------------------------------------------------- #
# Property splitting
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "spec,expected",
    [
        ("q35", ["q35"]),
        ("q35,smm=off", ["q35", "smm=off"]),
        # A doubled comma is QEMU's escape for a literal one, so this is two properties and not three.
        ("file=a,,b.img,if=none", ["file=a,b.img", "if=none"]),
        ("", [""]),
    ],
)
def test_split_props_honours_doubled_comma_escape(spec, expected):
    assert q2m.split_props(spec) == expected


def test_prop_value_reads_through_an_escaped_comma():
    assert q2m.prop_value("file=a,,b.img,if=none,id=d0", "id") == "d0"
    assert q2m.prop_value("file=a,,b.img,if=none", "file") == "a,b.img"
    assert q2m.prop_value("q35,smm=off", "accel") is None


def test_remove_prop_re_escapes_the_commas_it_keeps():
    assert q2m.remove_prop("file=a,,b.img,if=none,id=d0", "if") == "file=a,,b.img,id=d0"


# --------------------------------------------------------------------------- #
# Input handling
# --------------------------------------------------------------------------- #


AMBIGUOUS_ARGV = [
    "qemu-system-x86_64",
    "-machine",
    "q35",
    "-append",
    "root=/dev/sda1 console=ttyS0",
    "-fw_cfg",
    'name=opt/x,string={"a": "b"}',
    "-drive",
    "file=/var/lib/my dir/disk.img,if=none,id=d0",
]


def _capture(argv):
    return b"\0".join(part.encode() for part in argv) + b"\0"


def test_a_capture_round_trips_exactly(reporter):
    """A capture is already tokenized, so every argument must survive as-is.

    This is why `/proc/<pid>/cmdline` is the preferred input: none of the
    embedded spaces, quotes or braces above have to be guessed at.
    """
    assert q2m.parse_cmdline(_capture(AMBIGUOUS_ARGV), "test", reporter) == AMBIGUOUS_ARGV
    assert reporter.warnings == []


def test_a_shell_command_is_split(reporter):
    """A launch script is accepted, with quoting replayed by shlex."""
    text = """qemu-system-x86_64 \\
        -machine q35 \\
        -append "root=/dev/sda1 console=ttyS0" \\
        -fw_cfg 'name=opt/x,string={"a": "b"}' \\
        -drive "file=/var/lib/my dir/disk.img,if=none,id=d0"
"""
    assert q2m.parse_cmdline(text.encode(), "launch.sh", reporter) == AMBIGUOUS_ARGV


def test_splitting_a_shell_command_is_announced(reporter):
    """The user has to know the argv was reconstructed rather than observed."""
    q2m.parse_cmdline(b"qemu-system-x86_64 -machine q35\n", "launch.sh", reporter)
    assert any("re-split" in warning for warning in reporter.warnings)


def test_a_trailing_backslash_with_stray_whitespace_still_continues(reporter):
    """Shells reject this, but scripts in the wild carry it often enough."""
    text = "qemu-system-x86_64 \\  \n    -machine q35\n"
    assert q2m.parse_cmdline(text.encode(), "launch.sh", reporter) == [
        "qemu-system-x86_64",
        "-machine",
        "q35",
    ]


def test_comments_are_dropped_but_a_hash_inside_a_word_is_kept(reporter):
    text = (
        "# how this TD is launched\n"
        "qemu-system-x86_64 \\\n"
        "    -machine q35 \\  # the only machine we support\n"
        "    -drive file=/srv/img#1.qcow2,if=none,id=d0\n"
    )
    assert q2m.parse_cmdline(text.encode(), "launch.sh", reporter) == [
        "qemu-system-x86_64",
        "-machine",
        "q35",
        "-drive",
        "file=/srv/img#1.qcow2,if=none,id=d0",
    ]


def test_a_launcher_prefix_is_dropped(reporter):
    """In a /proc capture the wrapper has exec'd away; match that here."""
    text = "sudo -E taskset -c 0-7 qemu-system-x86_64 -machine q35\n"
    assert q2m.parse_cmdline(text.encode(), "launch.sh", reporter) == [
        "qemu-system-x86_64",
        "-machine",
        "q35",
    ]
    assert any("wrapper in front of QEMU" in warning for warning in reporter.warnings)


def test_an_unexpanded_variable_is_reported(reporter):
    """$IMG would otherwise be measured as a literal path."""
    q2m.parse_cmdline(
        b"qemu-system-x86_64 -machine q35 -drive file=$IMG,if=none,id=d0\n",
        "launch.sh",
        reporter,
    )
    assert any("shell variables" in warning for warning in reporter.warnings)


def test_an_unexpanded_variable_is_fatal_under_strict():
    reporter = q2m.Reporter(strict=True, stream=io.StringIO())
    with pytest.raises(q2m.ConversionError, match="shell variables"):
        q2m.parse_cmdline(b"qemu-system-x86_64 -m $MEM\n", "launch.sh", reporter)


def test_a_pipeline_is_reported(reporter):
    q2m.parse_cmdline(b"qemu-system-x86_64 -machine q35 | tee log\n", "launch.sh", reporter)
    assert any("compound shell command" in warning for warning in reporter.warnings)


def test_a_chained_command_cannot_override_the_qemu_options(reporter):
    argv = q2m.parse_cmdline(
        b"qemu-system-x86_64 -machine q35 ; echo -machine pc\n", "launch.sh", reporter
    )
    assert argv == ["qemu-system-x86_64", "-machine", "q35"]


def test_an_operator_glued_to_a_word_is_still_reported(reporter):
    """`&` after a value is a shell operator, not part of the value.

    Splitting on whitespace alone would fold it into the URL and measure a disk
    the guest never saw.
    """
    q2m.parse_cmdline(
        b"qemu-system-x86_64 -drive file=http://h/i.qcow2?a=1&b=2\n",
        "launch.sh",
        reporter,
    )
    assert any("compound shell command" in warning for warning in reporter.warnings)


def test_unbalanced_quotes_are_reported(reporter):
    with pytest.raises(q2m.ConversionError, match="Unbalanced quotes"):
        q2m.parse_cmdline(b'qemu-system-x86_64 -append "root=/dev/sda1\n', "launch.sh", reporter)


LIBVIRT_COMMAND = (
    "/usr/bin/qemu-system-x86_64 -machine pc-q35-8.1,kernel_irqchip=split,hpet=off "
    '-object {"qom-type":"tdx-guest","id":"tdx0","sept-ve-disable":true} '
    '-device {"driver":"virtio-net-pci","id":"net0","mac":"00:16:3e:56:bc:a0"} '
    '-netdev {"type":"vhost-user","chardev":"charnet0","queues":16,"id":"hostnet0"}\n'
)


def test_json_arguments_survive_a_shell_split(reporter):
    """libvirt logs JSON arguments unquoted; shell rules would gut them.

    Applying the shell's quoting to `{"qom-type":"tdx-guest"}` strips the
    JSON's own double quotes, and QEMU cannot parse what is left.
    """
    argv = q2m.parse_cmdline(LIBVIRT_COMMAND.encode(), "command", reporter)
    assert argv[4] == '{"qom-type":"tdx-guest","id":"tdx0","sept-ve-disable":true}'
    assert json.loads(argv[-1])["type"] == "vhost-user"


def test_json_arguments_reach_the_metadata_verbatim(reporter):
    shape = q2m.convert(
        q2m.parse_cmdline(LIBVIRT_COMMAND.encode(), "command", reporter), reporter
    )["boot_config"]["qemu"]
    for spec in shape["objects"] + shape["devices"] + shape["netdevs"]:
        # Anything the dumper is handed has to still be the JSON QEMU accepts.
        assert json.loads(spec)


def test_quoted_json_is_left_to_the_shell_rules(reporter):
    """Quoted JSON is ordinary shell input; only the unquoted form needs help."""
    command = "qemu-system-x86_64 -object \'{\"qom-type\":\"tdx-guest\"}\' -smp 4\n"
    argv = q2m.parse_cmdline(command.encode(), "command", reporter)
    assert argv[2] == '{"qom-type":"tdx-guest"}'
    assert argv[3:] == ["-smp", "4"]


def test_a_brace_inside_a_quoted_value_is_not_a_json_argument(reporter):
    command = 'qemu-system-x86_64 -append "systemd.setenv=A={b c}" -smp 4\n'
    argv = q2m.parse_cmdline(command.encode(), "command", reporter)
    assert argv[2] == "systemd.setenv=A={b c}"


def test_a_brace_run_may_hold_spaces_and_nesting(reporter):
    command = 'qemu-system-x86_64 -object {"a": {"b": 1}, "c": "x y"} -smp 4\n'
    assert q2m.parse_cmdline(command.encode(), "command", reporter)[2] == (
        '{"a": {"b": 1}, "c": "x y"}'
    )


def test_an_unclosed_brace_is_reported(reporter):
    with pytest.raises(q2m.ConversionError, match="closing brace"):
        q2m.parse_cmdline(b'qemu-system-x86_64 -object {"a": 1\n', "command", reporter)


def test_a_value_split_on_an_unquoted_space_is_diagnosed_once(reporter):
    """The one failure mode of shell input that cannot be repaired here."""
    command = (
        "qemu-system-x86_64 -machine q35 "
        "-smbios type=1,manufacturer=Some Corp,product=A B\n"
    )
    q2m.convert(q2m.parse_cmdline(command.encode(), "command", reporter), reporter)
    strays = [w for w in reporter.warnings if "stray argument" in w]
    assert len(strays) == 2
    assert sum("unquoted space" in warning for warning in strays) == 1


def test_empty_arguments_in_a_capture_keep_their_slot(reporter):
    """`-append ''` must not swallow the flag after it."""
    argv = q2m.parse_cmdline(b"qemu-system-x86_64\0-append\0\0-m\0002G\0", "test", reporter)
    assert argv == ["qemu-system-x86_64", "-append", "", "-m", "2G"]


def test_an_empty_capture_is_rejected(reporter):
    with pytest.raises(q2m.ConversionError, match="is empty"):
        q2m.parse_cmdline(b"\0", "test", reporter)


def _write_cmdline(root, pid, argv):
    directory = os.path.join(str(root), str(pid))
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, "cmdline"), "wb") as handle:
        handle.write(b"\0".join(part.encode() for part in argv) + b"\0")


def test_pid_mode_reads_a_fake_procfs(tmp_path, reporter):
    argv = ["qemu-system-x86_64", "-machine", "q35", "-smp", "4"]
    _write_cmdline(tmp_path, 4242, argv)
    assert q2m.read_pid_cmdline("4242", str(tmp_path), reporter) == argv
    assert reporter.warnings == []


def test_pid_mode_warns_when_the_process_is_not_qemu(tmp_path, reporter):
    _write_cmdline(tmp_path, 7, ["/usr/bin/sleep", "infinity"])
    q2m.read_pid_cmdline("7", str(tmp_path), reporter)
    assert any("does not look like a QEMU" in warning for warning in reporter.warnings)


def test_pid_mode_points_at_the_remote_recipe_when_the_process_is_gone(tmp_path, reporter):
    with pytest.raises(q2m.ConversionError) as excinfo:
        q2m.read_pid_cmdline("999999", str(tmp_path), reporter)
    message = str(excinfo.value)
    assert "no process with pid 999999" in message
    # The whole point of the error is telling the user what to do when the VM lives on a different machine.
    assert "ssh <host> cat /proc/<pid>/cmdline" in message


def test_pid_mode_reports_a_missing_procfs(tmp_path, reporter):
    missing = os.path.join(str(tmp_path), "nope")
    with pytest.raises(q2m.ConversionError) as excinfo:
        q2m.read_pid_cmdline("1", missing, reporter)
    assert "cannot work on this system" in str(excinfo.value)
    assert "ssh <host>" in str(excinfo.value)


def test_pid_auto_picks_the_only_qemu(tmp_path, reporter):
    _write_cmdline(tmp_path, 100, ["/usr/bin/sleep", "infinity"])
    _write_cmdline(tmp_path, 200, ["/usr/bin/qemu-system-x86_64", "-machine", "q35"])
    assert q2m.read_pid_cmdline("auto", str(tmp_path), reporter)[0].endswith("qemu-system-x86_64")


def test_pid_auto_refuses_to_guess_between_two_vms(tmp_path, reporter):
    _write_cmdline(tmp_path, 200, ["/usr/bin/qemu-system-x86_64", "-machine", "q35"])
    _write_cmdline(tmp_path, 300, ["/usr/bin/qemu-system-x86_64", "-machine", "pc"])
    with pytest.raises(q2m.ConversionError) as excinfo:
        q2m.read_pid_cmdline("auto", str(tmp_path), reporter)
    message = str(excinfo.value)
    assert "more than one" in message
    # Listing the candidates is what makes the error actionable.
    assert "200" in message and "300" in message


def test_pid_auto_reports_when_nothing_is_running(tmp_path, reporter):
    _write_cmdline(tmp_path, 100, ["/usr/bin/sleep", "infinity"])
    with pytest.raises(q2m.ConversionError, match="found no qemu-system"):
        q2m.read_pid_cmdline("auto", str(tmp_path), reporter)


# --------------------------------------------------------------------------- #
# Argument walking
# --------------------------------------------------------------------------- #


def test_walk_args_skips_the_emulator_binary(reporter):
    pairs = q2m.walk_args(["qemu-system-x86_64", "-machine", "q35"], reporter)
    assert pairs == [("-machine", "q35")]


def test_walk_args_recognizes_valueless_flags(reporter):
    pairs = q2m.walk_args(["-enable-kvm", "-machine", "q35", "-nographic"], reporter)
    assert pairs == [("-enable-kvm", None), ("-machine", "q35"), ("-nographic", None)]


def test_walk_args_accepts_the_equals_spelling(reporter):
    assert q2m.walk_args(["-machine=q35"], reporter) == [("-machine", "q35")]


def test_walk_args_treats_a_negative_number_as_a_value(reporter):
    assert q2m.walk_args(["-seed", "-1"], reporter) == [("-seed", "-1")]


# --------------------------------------------------------------------------- #
# Flag buckets
# --------------------------------------------------------------------------- #


def test_every_list_flag_lands_in_its_field():
    argv = MINIMAL + [
        "-global",
        "q35-pcihost.pci-hole64-size=4096G",
        "-object",
        "memory-backend-ram,id=mem0,size=2048M",
        "-numa",
        "node,nodeid=0,cpus=0-3,memdev=mem0",
        "-acpitable",
        "sig=SSDT,data=foo",
        "-chardev",
        "socket,id=char0,path=/run/vhost.sock",
        "-netdev",
        "vhost-user,chardev=char0,id=net0",
        "-blockdev",
        "node-name=root,driver=file,filename=disk.img",
        "-drive",
        "file=data.img,if=none,id=d0",
        "-device",
        "virtio-net-pci,netdev=net0",
        "-fw_cfg",
        "name=opt/ovmf/X-PciMmio64Mb,string=262144",
        "-serial",
        "stdio",
    ]
    block = qemu_block(argv)
    assert block["globals"] == ["q35-pcihost.pci-hole64-size=4096G"]
    assert block["objects"] == ["memory-backend-ram,id=mem0,size=2048M"]
    assert block["numas"] == ["node,nodeid=0,cpus=0-3,memdev=mem0"]
    assert block["acpi_tables"] == ["sig=SSDT,data=foo"]
    assert block["chardevs"] == ["socket,id=char0,path=/run/vhost.sock"]
    assert block["netdevs"] == ["vhost-user,chardev=char0,id=net0"]
    assert block["blockdevs"] == ["node-name=root,driver=file,filename=disk.img"]
    assert block["drives"] == ["file=data.img,if=none,id=d0"]
    assert block["devices"] == ["virtio-net-pci,netdev=net0"]
    assert block["fw_cfg"] == ["name=opt/ovmf/X-PciMmio64Mb,string=262144"]
    assert block["serial"] == "stdio"


def test_device_order_is_preserved_exactly():
    """PCI slots are auto-assigned in command-line order, so order is the API."""
    devices = [
        "e1000,netdev=net0,bus=pcie.0,addr=0x2,romfile=",
        "vhost-vsock-pci,guest-cid=99",
        "virtio-scsi-pci,id=scsi0",
        "virtio-scsi-pci,id=scsi1",
        "virtio-scsi-pci,id=scsi2",
    ]
    argv = list(MINIMAL)
    for device in devices:
        argv += ["-device", device]
    assert qemu_block(argv)["devices"] == devices


def test_host_backends_are_carried_over_untouched():
    """Container-safety rewrites belong to the Rust dumper, not to this script."""
    argv = MINIMAL + [
        "-netdev",
        "vhost-user,chardev=char0,id=net0",
        "-device",
        "vhost-user-blk-pci,chardev=char1,id=blk0",
        "-object",
        "memory-backend-file,id=mem0,size=2048M,mem-path=/dev/hugepages",
    ]
    block = qemu_block(argv)
    assert block["netdevs"] == ["vhost-user,chardev=char0,id=net0"]
    assert block["devices"] == ["vhost-user-blk-pci,chardev=char1,id=blk0"]
    assert block["objects"] == ["memory-backend-file,id=mem0,size=2048M,mem-path=/dev/hugepages"]


def test_json_object_syntax_survives_verbatim():
    spec = '{"qom-type":"tdx-guest","id":"tdx0","quote-generation-socket":{"type":"vsock"}}'
    assert qemu_block(MINIMAL + ["-object", spec])["objects"] == [spec]


def test_escaped_commas_in_a_value_survive_verbatim():
    spec = "file=/var/lib/my,,dir/disk.img,if=none,id=d0"
    assert qemu_block(MINIMAL + ["-drive", spec])["drives"] == [spec]


def test_dumper_supplied_flags_are_dropped_without_noise(reporter):
    convert(MINIMAL + ["-nographic", "-nodefaults", "-no-reboot", "-vga", "none"], reporter)
    assert not any(
        flag in warning
        for warning in reporter.warnings
        for flag in ("-nographic", "-nodefaults", "-no-reboot", "-vga")
    )


@pytest.mark.parametrize("value", ["std", "virtio"])
def test_a_vga_adapter_is_reported(value, reporter):
    """The dumper runs with `-vga none`, so only that value is redundant."""
    convert(MINIMAL + ["-vga", value], reporter)
    assert any(f"-vga {value}" in warning for warning in reporter.warnings)


def test_a_missing_nodefaults_is_reported(reporter):
    """The dumper always runs with `-nodefaults`, dropping QEMU's default devices."""
    convert([arg for arg in MINIMAL if arg != "-nodefaults"], reporter)
    assert any("no -nodefaults" in warning for warning in reporter.warnings)


def test_topology_flags_are_dropped_with_a_reason(reporter):
    convert(MINIMAL + ["-nic", "user,model=virtio"], reporter)
    assert any("-nic" in warning and "-netdev" in warning for warning in reporter.warnings)


@pytest.mark.parametrize(
    "flag,hint",
    [("-no-hpet", "hpet=off"), ("-no-acpi", "acpi=off")],
)
def test_table_removing_flags_point_at_their_machine_spelling(flag, hint, reporter):
    """Losing one of these silently would change the tables without a word."""
    convert(MINIMAL + [flag], reporter)
    assert any(flag in warning and hint in warning for warning in reporter.warnings)


@pytest.mark.parametrize("value", ["menu=on", "order=c,menu=yes", "menu=on,splash-time=0"])
def test_a_boot_menu_is_fatal_under_strict(value):
    """OVMF 2025.05+ measures the fw_cfg BootMenu item, and tdx-measure assumes it is off."""
    with pytest.raises(q2m.ConversionError, match="BootMenu"):
        convert(MINIMAL + ["-boot", value], q2m.Reporter(strict=True))


@pytest.mark.parametrize("value", ["c", "order=dc", "menu=off,strict=on"])
def test_boot_without_a_menu_is_dropped_with_a_note(value, reporter):
    """The boot order comes from the UEFI variables, so dropping it changes no measurement."""
    convert(MINIMAL + ["-boot", value], q2m.Reporter(strict=True))
    convert(MINIMAL + ["-boot", value], reporter)
    assert any("-boot" in warning and "UEFI variables" in warning for warning in reporter.warnings)


def test_smbios_flags_point_at_the_smbios_dump(reporter):
    """The SMBIOS table is measured from a dump, so the flag itself needs no `qemu` slot."""
    convert(MINIMAL + ["-smbios", "type=1,manufacturer=Acme"], q2m.Reporter(strict=True))
    convert(MINIMAL + ["-smbios", "type=1,manufacturer=Acme"], reporter)
    assert any(
        "-smbios" in warning and "`boot_config.smbios`" in warning
        for warning in reporter.warnings
    )


def test_host_runtime_flags_are_dropped_as_irrelevant(reporter):
    host = ["-daemonize", "-pidfile", "/run/q.pid", "-qmp", "unix:/run/q.sock"]
    convert(MINIMAL + host, reporter)
    for flag in ("-daemonize", "-pidfile", "-qmp"):
        assert any(
            flag in warning and "cannot change the guest's firmware tables" in warning
            for warning in reporter.warnings
        )


def test_strict_tolerates_the_audiodev_libvirt_adds_to_every_vm():
    """`-audiodev` is a host backend; the guest's audio hardware would be a separate `-device`."""
    command = LIBVIRT_COMMAND.rstrip("\n") + (
        ' -audiodev {"id":"audio1","driver":"none"} -smp 4 -m 2G -bios OVMF.fd -nodefaults\n'
    )
    reporter = q2m.Reporter(strict=True)
    convert(q2m.parse_cmdline(command.encode(), "command", reporter), reporter)
    assert any("-audiodev" in warning for warning in reporter.warnings)


def test_every_flag_has_exactly_one_category():
    categories = [
        q2m.LIST_FLAGS,
        q2m.HANDLED_FLAGS,
        q2m.DUMPER_SUPPLIED_FLAGS,
        q2m.TOPOLOGY_FLAGS,
        q2m.HOST_RUNTIME_FLAGS,
    ]
    flags = [flag for category in categories for flag in category]
    assert len(flags) == len(set(flags)) == len(q2m.FLAGS)
    # An instance, so state shadowing a handler (say `self.nodefaults = False`) is caught too.
    conversion = q2m._Conversion(q2m.Reporter(strict=False))
    for flag in q2m.HANDLED_FLAGS:
        assert callable(getattr(conversion, q2m._handler_name(flag), None)), flag
    with pytest.raises(ValueError, match="-usb is both topology and host"):
        q2m.build_flag_table(topology={"-usb": "reason"}, host={"-usb"})


def test_unknown_flags_warn_by_default(reporter):
    convert(MINIMAL + ["-frobnicate", "yes"], reporter)
    assert any("-frobnicate" in warning for warning in reporter.warnings)


def test_unknown_flags_are_fatal_under_strict():
    with pytest.raises(q2m.ConversionError, match="--strict"):
        convert(MINIMAL + ["-frobnicate", "yes"], q2m.Reporter(strict=True))


def test_strict_still_tolerates_a_purely_host_side_flag():
    """`-daemonize` cannot change the measurement, so it must not fail a build."""
    convert(MINIMAL + ["-daemonize"], q2m.Reporter(strict=True))


# --------------------------------------------------------------------------- #
# Machine, cpu and accelerator
# --------------------------------------------------------------------------- #


def test_missing_machine_is_an_error():
    with pytest.raises(q2m.ConversionError, match="no -machine"):
        convert(["-smp", "4", "-m", "2G"])


def test_accel_is_hoisted_out_of_the_machine_value():
    block = qemu_block(["-machine", "q35,accel=tcg,smm=off", "-smp", "4", "-m", "2G"])
    assert block["machine"] == "q35,smm=off"
    assert block["accel"] == "tcg"


def test_enable_kvm_becomes_the_accelerator():
    assert qemu_block(MINIMAL + ["-enable-kvm"])["accel"] == "kvm"


def test_explicit_accel_flag_wins_over_the_machine_property():
    block = qemu_block(["-machine", "q35,accel=tcg", "-accel", "kvm", "-smp", "4", "-m", "2G"])
    assert block["accel"] == "kvm"


def test_fields_absent_from_the_command_are_left_to_the_rust_defaults(reporter):
    """`cpu`/`accel` and every list default on the Rust side, so only what the command used is written."""
    block = qemu_block(MINIMAL + ["-device", "virtio-rng-pci"], reporter=reporter)
    assert block == {"machine": "q35", "devices": ["virtio-rng-pci"]}
    # `tdx-measure` falls back to `host`, which still warrants the warning.
    assert any("phys-bits" in warning for warning in reporter.warnings)


def test_cpu_host_is_flagged_as_host_dependent(reporter):
    convert(MINIMAL + ["-cpu", "host"], reporter)
    assert any("phys-bits" in warning for warning in reporter.warnings)


def test_repeating_a_scalar_flag_keeps_the_last_and_warns(reporter):
    block = convert(["-machine", "pc", "-machine", "q35", "-smp", "4", "-m", "2G"], reporter)
    assert block["boot_config"]["qemu"]["machine"] == "q35"
    assert any("more than once" in warning for warning in reporter.warnings)


def test_serial_is_omitted_when_the_command_has_none():
    assert "serial" not in qemu_block(MINIMAL)


# --------------------------------------------------------------------------- #
# smp / memory
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "value,expected",
    [
        ("8", 8),
        ("8,maxcpus=8", 8),
        ("cpus=8,maxcpus=8", 8),
        ("sockets=2,cores=4,threads=1", 8),
        ("sockets=2,cores=2,threads=2", 8),
        # An explicit `cpus=` beats the topology product it disagrees with.
        ("cpus=8,sockets=2,cores=8,threads=1", 8),
    ],
)
def test_smp_spellings_all_yield_the_cpu_count(value, expected):
    argv = ["-machine", "q35", "-smp", value, "-m", "2G"]
    assert convert(argv)["boot_config"]["cpus"] == expected


@pytest.mark.parametrize("value", ["4,sockets=2,cores=2,threads=1", "cpus=4,dies=2", "threads=2,cores=2"])
def test_smp_topology_is_reported(value, reporter):
    """The dumper runs a flat `-smp N,maxcpus=N`, which gets other APIC IDs than a laid-out topology."""
    argv = ["-machine", "q35", "-smp", value, "-m", "2G"]
    assert convert(argv, reporter)["boot_config"]["cpus"] == 4
    assert any("CPU topology" in warning for warning in reporter.warnings)
    with pytest.raises(q2m.ConversionError, match="CPU topology"):
        convert(argv, q2m.Reporter(strict=True))


def test_smp_warns_when_hotplug_slots_are_reserved(reporter):
    convert(["-machine", "q35", "-smp", "4,maxcpus=8", "-m", "2G"], reporter)
    assert any("maxcpus=8" in warning for warning in reporter.warnings)


def test_smp_beyond_the_metadata_field_width_is_reported(reporter):
    result = convert(["-machine", "q35", "-smp", "300", "-m", "2G"], reporter)
    assert "cpus" not in result["boot_config"]
    assert any("8-bit" in warning for warning in reporter.warnings)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("16384M", "16384M"),
        ("16G", "16G"),
        ("size=16G", "16G"),
        ("size=16G,slots=4,maxmem=32G", "16G"),
        # QEMU reads a bare number as mebibytes and `parse_memory_size` on the Rust side rejects one, so the unit has to be made explicit.
        ("2048", "2048M"),
    ],
)
def test_memory_spellings_all_yield_the_size(value, expected):
    result = convert(["-machine", "q35", "-smp", "4", "-m", value])
    assert result["boot_config"]["memory"] == expected


@pytest.mark.parametrize(
    "value,expected",
    [("1.5G", "1536M"), ("0.5T", "512G"), ("2.5", "2560K"), ("4096k", "4096k"), ("1073741825B", "1073741825B")],
)
def test_memory_is_normalized_for_parse_memory_size(value, expected):
    """`parse_memory_size` in src/lib.rs takes only an integer with a B/K/M/G/T suffix, or a hex byte count."""
    result = convert(["-machine", "q35", "-smp", "4", "-m", value])
    assert result["boot_config"]["memory"] == expected


@pytest.mark.parametrize("value", ["1.5B", "0", "2X", "0x800M"])
def test_memory_that_cannot_be_normalized_is_reported(value, reporter):
    result = convert(["-machine", "q35", "-smp", "4", "-m", value], reporter)
    assert "memory" not in result["boot_config"]
    assert any(repr(value) in warning for warning in reporter.warnings)


def test_memory_hotplug_is_reported(reporter):
    convert(["-machine", "q35", "-smp", "4", "-m", "size=16G,slots=4,maxmem=32G"], reporter)
    assert any("hotplug" in warning for warning in reporter.warnings)


# --------------------------------------------------------------------------- #
# Firmware
# --------------------------------------------------------------------------- #


def test_bios_comes_from_the_command():
    result = convert(MINIMAL)
    assert result["boot_config"]["bios"] == "OVMF.fd"


def test_a_missing_bios_is_reported(reporter):
    result = convert(["-machine", "q35", "-smp", "4", "-m", "2G"], reporter)
    assert "bios" not in result["boot_config"]
    assert any("no -bios" in warning for warning in reporter.warnings)


def test_pflash_firmware_is_reported_as_needing_a_bios(reporter):
    """The dumper rejects pflash backings, so this must not pass silently."""
    result = convert(
        ["-machine", "q35,pflash0=fw", "-smp", "4", "-m", "2G", "-pflash", "/usr/share/OVMF.fd"],
        reporter,
    )
    assert "bios" not in result["boot_config"]
    assert any("pflash" in warning and "-bios" in warning for warning in reporter.warnings)


def test_acpi_tables_points_at_the_dumper_output_path():
    """No QEMU flag can supply this: it is where --create-acpi-tables writes."""
    assert convert(MINIMAL)["boot_config"]["acpi_tables"] == q2m.DEFAULT_ACPI_TABLES


# --------------------------------------------------------------------------- #
# Boot mode
# --------------------------------------------------------------------------- #


def test_kernel_produces_a_direct_block():
    result = convert(
        MINIMAL + ["-kernel", "vmlinuz", "-initrd", "initrd.img", "-append", "root=/dev/sda1"]
    )
    assert result["direct"] == {
        "kernel": "vmlinuz",
        "initrd": "initrd.img",
        "cmdline": "root=/dev/sda1",
    }
    assert "indirect" not in result


def test_a_qcow2_produces_an_indirect_block():
    result = convert(MINIMAL + ["-drive", "file=/var/lib/guest.qcow2,if=none,id=d0"])
    assert result["indirect"] == {"qcow2": "/var/lib/guest.qcow2"}
    assert "direct" not in result


def test_a_blockdev_image_is_found_too():
    result = convert(MINIMAL + ["-blockdev", "node-name=root,driver=file,filename=guest.qcow2"])
    assert result["indirect"]["qcow2"] == "guest.qcow2"


def test_a_json_blockdev_image_is_found_too():
    """libvirt spells -blockdev in JSON, and the image has to be found there too."""
    result = convert(
        MINIMAL
        + ["-blockdev", '{"driver":"file","filename":"guest.qcow2","node-name":"root"}']
    )
    assert result["indirect"]["qcow2"] == "guest.qcow2"


def test_a_socket_backed_disk_still_produces_an_indirect_skeleton(reporter):
    """vhost-user disks name no image, but the guest still boots from one.

    Emitting nothing here would look like a TD with no boot source at all, when
    in truth only the image path is missing.
    """
    result = convert(
        MINIMAL
        + [
            "-chardev",
            "socket,id=vhost0,path=/var/tmp/vhost0",
            "-device",
            '{"driver":"vhost-user-blk-pci","chardev":"vhost0","id":"disk0"}',
        ],
        reporter,
    )
    assert result["indirect"] == {}
    assert "direct" not in result
    assert any("vhost-user-blk-pci" in warning for warning in reporter.warnings)


@pytest.mark.parametrize(
    "boot_device",
    [
        "virtio-blk-pci,drive=root,bootindex=1",
        '{"driver":"virtio-blk-pci","drive":"root-fmt","bootindex":1}',
    ],
)
def test_the_bootindex_picks_the_boot_disk(boot_device):
    """A data disk or a cloud-init seed listed first must not be taken for the boot disk."""
    result = convert(
        MINIMAL
        + [
            "-drive",
            "file=seed.img,if=none,id=seed",
            "-device",
            "virtio-blk-pci,drive=seed,bootindex=2",
            "-blockdev",
            '{"driver":"file","filename":"root.qcow2","node-name":"root"}',
            "-blockdev",
            '{"driver":"qcow2","file":"root","node-name":"root-fmt"}',
            "-device",
            boot_device,
        ]
    )
    assert result["indirect"]["qcow2"] == "root.qcow2"


def test_several_images_without_a_bootindex_are_not_guessed(reporter):
    result = convert(
        MINIMAL + ["-drive", "file=data.qcow2,id=d0", "-drive", "file=root.qcow2,id=d1"],
        reporter,
    )
    assert "qcow2" not in result["indirect"]
    assert any("several disk images" in warning for warning in reporter.warnings)


def test_a_raw_image_is_not_taken_for_the_guest_image_without_a_bootindex(reporter):
    """A cloud-init seed may be the only image named when the root disk is served over vhost-user."""
    result = convert(
        MINIMAL
        + [
            "-drive",
            "file=seed.img,format=raw,if=none,id=seed",
            "-device",
            "virtio-blk-pci,drive=seed",
            "-chardev",
            "socket,id=c0,path=/var/tmp/vhost0",
            "-device",
            '{"driver":"vhost-user-blk-pci","chardev":"c0","id":"disk0"}',
        ],
        reporter,
    )
    assert "qcow2" not in result["indirect"]
    assert any("no qcow2 image, only 'seed.img'" in warning for warning in reporter.warnings)


@pytest.mark.parametrize(
    "root,image",
    [
        (["-drive", "file=root.qcow2,if=none,id=root"], "root.qcow2"),
        (["-drive", "file=root.img,format=qcow2,if=none,id=root"], "root.img"),
        (
            [
                "-blockdev",
                '{"driver":"file","filename":"root.img","node-name":"file"}',
                "-blockdev",
                '{"driver":"qcow2","file":"file","node-name":"root"}',
            ],
            "root.img",
        ),
    ],
)
def test_a_lone_qcow2_image_is_taken_next_to_a_raw_seed(root, image):
    result = convert(MINIMAL + ["-drive", "file=seed.img,format=raw,if=none,id=seed"] + root)
    assert result["indirect"]["qcow2"] == image


def test_a_raw_boot_disk_named_by_its_bootindex_is_taken_with_a_warning(reporter):
    result = convert(
        MINIMAL + ["-drive", "file=root.raw,if=none,id=d0", "-device", "virtio-blk-pci,drive=d0,bootindex=1"],
        reporter,
    )
    assert result["indirect"]["qcow2"] == "root.raw"
    assert any("not marked as qcow2" in warning for warning in reporter.warnings)


def test_a_network_boot_ahead_of_the_disk_is_reported(reporter):
    argv = MINIMAL + [
        "-netdev",
        "user,id=n0",
        "-device",
        "virtio-net-pci,netdev=n0,bootindex=1",
        "-drive",
        "file=root.qcow2,if=none,id=d0",
        "-device",
        "virtio-blk-pci,drive=d0,bootindex=2",
    ]
    assert convert(argv, reporter)["indirect"]["qcow2"] == "root.qcow2"
    assert any(
        "boots first from virtio-net-pci (bootindex=1)" in warning for warning in reporter.warnings
    )
    with pytest.raises(q2m.ConversionError, match="not a disk"):
        convert(argv, q2m.Reporter(strict=True))


def test_a_boot_disk_without_an_image_is_not_replaced_by_a_data_disk(reporter):
    """A vhost-user boot disk names no file; the image of a data disk must not stand in."""
    result = convert(
        MINIMAL
        + [
            "-drive",
            "file=data.qcow2,if=none,id=d0",
            "-device",
            "virtio-blk-pci,drive=d0",
            "-chardev",
            "socket,id=c0,path=/var/tmp/vhost0",
            "-device",
            '{"driver":"vhost-user-blk-pci","chardev":"c0","id":"disk0","bootindex":1}',
        ],
        reporter,
    )
    assert "qcow2" not in result["indirect"]
    assert any("names no image file" in warning for warning in reporter.warnings)


def test_a_named_image_wins_over_the_skeleton():
    result = convert(
        MINIMAL
        + [
            "-drive",
            "file=/var/lib/guest.qcow2,if=none,id=d0",
            "-device",
            "virtio-blk-pci,drive=d0",
        ]
    )
    assert result["indirect"]["qcow2"] == "/var/lib/guest.qcow2"


def test_pflash_firmware_is_not_mistaken_for_a_guest_image():
    """OVMF is what `bios` is for; measuring it as the guest disk would be wrong."""
    result = convert(MINIMAL + ["-drive", "if=pflash,format=raw,file=/usr/share/OVMF.img"])
    assert "qcow2" not in result["indirect"]


def test_the_two_boot_modes_are_never_emitted_together(reporter):
    """`ImageConfig::validate` rejects a metadata file carrying both."""
    result = convert(MINIMAL + ["-kernel", "vmlinuz", "-drive", "file=g.qcow2,id=d0"], reporter)
    assert "direct" in result and "indirect" not in result
    assert any("both -kernel and a disk image" in warning for warning in reporter.warnings)


def test_no_kernel_always_means_indirect(reporter):
    """Anything without -kernel boots off a disk, named on the command or not."""
    result = convert(MINIMAL, reporter)
    assert "direct" not in result
    assert result["indirect"] == {}
    assert any("RTMR[1]" in warning for warning in reporter.warnings)


def test_an_indirect_boot_asks_for_the_uefi_boot_variables(reporter):
    """`parse_boot_order` refuses an indirect boot without a BootOrder file."""
    result = convert(MINIMAL, reporter)["boot_config"]
    assert "boot_order" not in result and "path_boot_xxxx" not in result
    assert any("BootOrder.bin" in warning for warning in reporter.warnings)


@pytest.mark.parametrize("argv", [MINIMAL, MINIMAL + ["-kernel", "vmlinuz", "-initrd", "initrd"]])
def test_fields_the_command_cannot_supply_are_left_out(argv, reporter):
    """`rsdp`/`table_loader` are then derived from `acpi_tables`, and a missing `smbios` gets a named error.

    A placeholder value would instead be opened as a file path.
    """
    result = convert(argv, reporter)
    assert {"rsdp", "table_loader", "smbios"}.isdisjoint(result["boot_config"])
    assert "TODO" not in json.dumps(result)
    assert any("`smbios`" in warning for warning in reporter.warnings)


def test_an_indirect_block_reports_the_fields_it_cannot_fill(reporter):
    indirect = convert(MINIMAL + ["-drive", "file=guest.qcow2,if=none,id=d0"], reporter)["indirect"]
    assert indirect == {"qcow2": "guest.qcow2"}
    assert any("MOK variables and SBAT level" in warning for warning in reporter.warnings)


def test_a_non_image_drive_is_not_taken_for_the_guest_image():
    """A LUN or a raw LV may well be the disk, but guessing it would be wrong."""
    result = convert(MINIMAL + ["-drive", "file=/dev/vg0/lv0,if=none,id=d0"])
    assert "qcow2" not in result["indirect"]


# --------------------------------------------------------------------------- #
# End to end
# --------------------------------------------------------------------------- #


def _command_for(metadata):
    """Rebuild the QEMU command line that a metadata file describes."""
    boot = metadata["boot_config"]
    block = boot["qemu"]
    argv = [
        "qemu-system-x86_64",
        "-machine",
        block["machine"],
        "-cpu",
        block["cpu"],
        "-accel",
        block["accel"],
        "-smp",
        f"{boot['cpus']},maxcpus={boot['cpus']}",
        "-m",
        boot["memory"],
        "-bios",
        boot["bios"],
        "-nodefaults",
        "-nographic",
        "-no-reboot",
    ]
    for flag, field in (
        ("-global", "globals"),
        ("-object", "objects"),
        ("-numa", "numas"),
        ("-acpitable", "acpi_tables"),
        ("-chardev", "chardevs"),
        ("-netdev", "netdevs"),
        ("-blockdev", "blockdevs"),
        ("-drive", "drives"),
        ("-device", "devices"),
        ("-fw_cfg", "fw_cfg"),
    ):
        for value in block.get(field, []):
            argv += [flag, value]
    return argv


def _without_empty_lists(block):
    """Drop empty lists, which `#[serde(default)]` makes indistinguishable from absent."""
    return {key: value for key, value in block.items() if value != []}


def test_round_trips_the_runtime_capture_fixture():
    """A real TD's shape must survive command line to metadata and back.

    `runtime-capture` is the one fixture whose ACPI bytes came out of a live
    guest, so pinning the converter against it is the closest thing here to a
    check against production input.
    The fixture predates the `numas` / `chardevs` / `blockdevs` / `drives`
    fields and simply omits them, so the comparison ignores empty lists:
    `#[serde(default)]` makes an absent list and an empty one the same input to
    `tdx-measure`.
    """
    with open(os.path.join(FIXTURES, "runtime-capture", "metadata.json"), encoding="utf-8") as f:
        expected = json.load(f)

    converted = convert(_command_for(expected))

    assert _without_empty_lists(converted["boot_config"]["qemu"]) == _without_empty_lists(
        expected["boot_config"]["qemu"]
    )
    for field in ("cpus", "memory", "bios", "acpi_tables"):
        assert converted["boot_config"][field] == expected["boot_config"][field]


def test_all_input_modes_produce_the_same_document(tmp_path):
    argv = ["qemu-system-x86_64"] + MINIMAL + ["-device", "virtio-rng-pci"]
    raw = b"\0".join(part.encode() for part in argv) + b"\0"

    capture_file = tmp_path / "qemu.cmdline"
    capture_file.write_bytes(raw)
    file_out = tmp_path / "file.json"
    assert q2m.main(["-f", str(capture_file), "-o", str(file_out)]) == 0

    procfs = tmp_path / "proc"
    _write_cmdline(procfs, 4242, argv)
    pid_out = tmp_path / "pid.json"
    assert q2m.main(["--pid", "4242", "--procfs-root", str(procfs), "-o", str(pid_out)]) == 0

    documents = [path.read_text(encoding="utf-8") for path in (file_out, pid_out)]
    assert documents[0] == documents[1]
    assert json.loads(documents[0])["boot_config"]["qemu"]["devices"] == ["virtio-rng-pci"]


def _fake_stdin(raw):
    class FakeStdin:
        buffer = type("Buffer", (), {"read": staticmethod(lambda: raw)})()

        @staticmethod
        def isatty():
            return False

    return FakeStdin()


def test_stdin_mode_reads_a_remote_capture(tmp_path, monkeypatch):
    """The `ssh host cat /proc/N/cmdline | ...` flow, which is the remote path."""
    argv = ["qemu-system-x86_64"] + MINIMAL
    raw = b"\0".join(part.encode() for part in argv) + b"\0"

    monkeypatch.setattr(sys, "stdin", _fake_stdin(raw))
    out = tmp_path / "metadata.json"
    assert q2m.main(["--stdin", "-o", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["boot_config"]["cpus"] == 4


def test_warnings_go_to_stderr_so_stdout_stays_valid_json(tmp_path, monkeypatch, capsys):
    argv = ["qemu-system-x86_64"] + MINIMAL + ["-daemonize"]
    raw = b"\0".join(part.encode() for part in argv) + b"\0"

    monkeypatch.setattr(sys, "stdin", _fake_stdin(raw))
    assert q2m.main(["--stdin"]) == 0
    captured = capsys.readouterr()
    # A bare `> metadata.json` redirect has to yield a parseable document.
    assert json.loads(captured.out)["boot_config"]["cpus"] == 4
    assert "-daemonize" in captured.err


def test_main_reports_a_failure_without_a_traceback(tmp_path, monkeypatch, capsys):
    argv = ["qemu-system-x86_64", "-smp", "4"]
    raw = b"\0".join(part.encode() for part in argv) + b"\0"

    monkeypatch.setattr(sys, "stdin", _fake_stdin(raw))
    assert q2m.main(["--stdin"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "no -machine" in captured.err


def test_a_launch_script_and_its_capture_convert_identically(tmp_path, capsys):
    """Both input formats have to describe the same VM, or one of them lies."""
    argv = ["qemu-system-x86_64", "-machine", "q35", "-smp", "4", "-m", "2G"]

    script = tmp_path / "launch.sh"
    script.write_text("sudo " + " ".join(argv) + "\n", encoding="utf-8")
    assert q2m.main(["-f", str(script)]) == 0
    from_script = json.loads(capsys.readouterr().out)

    capture = tmp_path / "qemu.cmdline"
    capture.write_bytes(b"\0".join(part.encode() for part in argv) + b"\0")
    assert q2m.main(["-f", str(capture)]) == 0
    assert json.loads(capsys.readouterr().out) == from_script
