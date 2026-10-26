#!/usr/bin/env python3
# Copyright (c) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""Translate a QEMU launch command into a tdx-measure metadata.json.

The preferred input is a `/proc/<pid>/cmdline` capture: the NUL-separated argv of a running QEMU, exactly as the kernel recorded it, so nothing about the original shell quoting has to be guessed.
A shell-style command -- a launch script, a systemd `ExecStart=`, a line pasted from a bug report -- is accepted too and re-split here; the format is detected from the content.

The capture need not be taken on this machine.
`--pid` reads one here, while `--file` and `--stdin` read one taken anywhere, so a VM on a remote host needs nothing installed there:

    ssh tdx-host cat /proc/12345/cmdline | ./qemu_to_metadata.py --stdin

The translation itself is verbatim: every value with a slot in the `boot_config.qemu` block is copied across byte for byte.
Making a host-specific backend safe to replay inside the ACPI dumper container (vhost-user to virtio, memory-backend-file to memory-backend-ram, host paths to null backings) is the Rust dumper's job, so those rewrite rules live in exactly one place.
"""

import argparse
from fractions import Fraction
import json
import os
import re
import shlex
import sys

# `boot_config.acpi_tables` is where `--create-acpi-tables` writes its output, so it is a destination rather than something the launch command can tell us.
DEFAULT_ACPI_TABLES = "acpi_tables.bin"

# Extensions that mark a `-drive`/`-blockdev` backing as a guest disk image, which is what distinguishes an indirect boot from a direct one.
DISK_SUFFIXES = (".qcow2", ".qcow", ".raw", ".img", ".vmdk", ".vdi", ".vhdx")
# Only a qcow2 image is taken for the boot disk without a `bootindex` saying so: a raw `.img` is just as often a cloud-init seed.
QCOW2_SUFFIX = ".qcow2"

# Device drivers that put a disk in front of the guest.
# Their backing may be a socket rather than a file, in which case the command says the guest boots from a disk without saying which one.
DISK_DRIVERS = frozenset(
    {
        "ide-hd",
        "nvme",
        "nvme-ns",
        "scsi-block",
        "scsi-disk",
        "scsi-hd",
        "vhost-user-blk",
        "vhost-user-blk-device",
        "vhost-user-blk-pci",
        "virtio-blk",
        "virtio-blk-ccw",
        "virtio-blk-device",
        "virtio-blk-pci",
    }
)

# `-flag value` is QEMU's dominant shape, so valueless flags are enumerated instead: anything not listed here consumes the token that follows it.
# This only describes how argv pairs up; how a flag is handled is decided by `FLAGS` below, so a flag can be in both.
VALUELESS_FLAGS = frozenset(
    {
        "-enable-kvm",
        "-nographic",
        "-nodefaults",
        "-no-reboot",
        "-no-shutdown",
        "-no-hpet",
        "-no-acpi",
        "-no-user-config",
        "-nodefconfig",
        "-snapshot",
        "-daemonize",
        "-S",
        "-version",
        "-full-screen",
        "-usb",
        "-win2k-hack",
        "-old-param",
        "-semihosting",
        "-nvram",
        "-qmp-pretty",
    }
)

# Flags whose value lands in a `QemuShape` list, in metadata field name terms.
LIST_FLAGS = {
    "-global": "globals",
    "-object": "objects",
    "-numa": "numas",
    "-acpitable": "acpi_tables",
    "-chardev": "chardevs",
    "-netdev": "netdevs",
    "-blockdev": "blockdevs",
    "-drive": "drives",
    "-device": "devices",
    "-fw_cfg": "fw_cfg",
}

# Flags the ACPI dumper supplies itself, so carrying them over would be noise.
# `build_qemu_args` in acpi-gen/src/lib.rs emits each of these unconditionally.
# It also emits `-nodefaults` and `-vga none`, but those are in `HANDLED_FLAGS`: their absence or another value does change the guest.
DUMPER_SUPPLIED_FLAGS = frozenset(
    {
        "-no-reboot",
        "-nographic",
        "-display",
    }
)

# Flags that do shape the guest but have no `QemuShape` slot, so dropping one silently would leave a metadata file that quietly measures something else.
TOPOLOGY_FLAGS = {
    "-nic": "shorthand for -netdev plus -device; rewrite it as the two explicit flags",
    "-net": "legacy networking; rewrite it as -netdev plus -device",
    "-cdrom": "shorthand for -drive; pass the equivalent -drive instead",
    "-hda": "shorthand for -drive; pass the equivalent -drive instead",
    "-hdb": "shorthand for -drive; pass the equivalent -drive instead",
    "-hdc": "shorthand for -drive; pass the equivalent -drive instead",
    "-hdd": "shorthand for -drive; pass the equivalent -drive instead",
    "-fda": "shorthand for -drive; pass the equivalent -drive instead",
    "-fdb": "shorthand for -drive; pass the equivalent -drive instead",
    "-usb": "USB controllers change the PCI topology; pass the equivalent -device",
    "-usbdevice": "shorthand for -device; pass the equivalent -device instead",
    "-watchdog": "shorthand for -device; pass the equivalent -device instead",
    "-soundhw": "shorthand for -device; pass the equivalent -device instead",
    # These two remove whole ACPI tables, so losing them would silently change the measurement.
    # Both have a -machine spelling that does survive.
    "-no-hpet": "it removes the HPET table; write it as hpet=off in -machine instead",
    "-no-acpi": "it disables ACPI entirely; write it as acpi=off in -machine instead",
}

# Flags that concern how QEMU is supervised rather than what the guest's firmware describes.
# None of them can change a table, so they are dropped with a one-line note rather than a diagnosis.
HOST_RUNTIME_FLAGS = frozenset(
    {
        "-D",
        "-S",
        "-add-fd",
        # A host audio backend; the guest's audio hardware is a separate -device. libvirt adds one to every VM.
        "-audiodev",
        "-chroot",
        "-d",
        "-daemonize",
        "-loadvm",
        "-mem-prealloc",
        "-mon",
        "-monitor",
        "-msg",
        "-name",
        "-no-shutdown",
        "-no-user-config",
        "-nodefconfig",
        "-overcommit",
        "-parallel",
        "-pidfile",
        "-qmp",
        "-qmp-pretty",
        "-rtc",
        "-runas",
        "-sandbox",
        "-seed",
        "-snapshot",
        "-spice",
        "-trace",
        "-uuid",
        "-version",
        "-vnc",
        "-watchdog-action",
        "-writeconfig",
    }
)

# Flags read by a `_Conversion` method of the same name, e.g. `-enable-kvm` by `_Conversion.enable_kvm`.
HANDLED_FLAGS = frozenset(
    {
        "-M",
        "-accel",
        "-append",
        "-bios",
        "-boot",
        "-cpu",
        "-enable-kvm",
        "-initrd",
        "-kernel",
        "-m",
        "-machine",
        "-nodefaults",
        "-pflash",
        "-serial",
        "-smbios",
        "-smp",
        "-vga",
    }
)


def build_flag_table(**categories):
    """Map every flag to its category and that category's detail, refusing a flag listed in two categories."""
    table = {}
    for category, flags in categories.items():
        details = flags if isinstance(flags, dict) else dict.fromkeys(flags)
        for flag, detail in details.items():
            if flag in table:
                raise ValueError(f"{flag} is both {table[flag][0]} and {category}")
            table[flag] = (category, detail)
    return table


# How each flag QEMU may be given is handled; a flag missing here is reported as unrecognized.
FLAGS = build_flag_table(
    list=LIST_FLAGS,
    handled=HANDLED_FLAGS,
    dumper=DUMPER_SUPPLIED_FLAGS,
    topology=TOPOLOGY_FLAGS,
    host=HOST_RUNTIME_FLAGS,
)


class ConversionError(Exception):
    """A failure that should reach the user as a message, not a traceback."""


class Reporter:
    """Collects diagnostics on stderr so stdout stays a clean JSON document."""

    def __init__(self, strict=False, stream=None):
        self.strict = strict
        self.stream = stream if stream is not None else sys.stderr
        self.warnings = []

    def warn(self, message):
        self.warnings.append(message)
        print(f"warning: {message}", file=self.stream)

    def unsupported(self, message):
        """Report something the command asked for that metadata cannot express."""
        if self.strict:
            raise ConversionError(f"{message} (refusing to continue under --strict)")
        self.warn(message)


def split_props(spec):
    """Split a QEMU option string on its property separators.

    QEMU escapes a literal comma by doubling it, so ``a=1,,2,b=3`` is two properties and not three.
    This mirrors ``split_props`` in ``acpi-gen/src/qemu_sanitize.rs``; the two must agree or a value that survives this script can still be misparsed by the dumper.
    """
    out = []
    current = []
    i = 0
    while i < len(spec):
        char = spec[i]
        if char == "," and i + 1 < len(spec) and spec[i + 1] == ",":
            current.append(",")
            i += 2
            continue
        if char == ",":
            out.append("".join(current))
            current = []
            i += 1
            continue
        current.append(char)
        i += 1
    out.append("".join(current))
    return out


def prop_value(spec, key):
    """Return the value of a ``key=value`` property, or ``None`` if absent."""
    prefix = key + "="
    for part in split_props(spec):
        if part.startswith(prefix):
            return part[len(prefix) :]
    return None


def remove_prop(spec, key):
    """Drop a ``key=value`` property, re-escaping the remaining commas."""
    prefix = key + "="
    kept = [part for part in split_props(spec) if not part.startswith(prefix)]
    return ",".join(part.replace(",", ",,") for part in kept)


def head_type(spec):
    """Return the leading bare token of an option string, e.g. ``q35`` or ``user``."""
    return split_props(spec)[0] if spec else ""


def spec_prop(spec, key):
    """Read a property out of an option string in either of QEMU's two spellings.

    QEMU accepts ``-device virtio-blk-pci,drive=d0`` and the JSON form libvirt prefers, ``-device {"driver":"virtio-blk-pci","drive":"d0"}``.
    Both are passed through untouched, so anything that inspects a value has to read both.
    """
    if spec.startswith("{"):
        try:
            parsed = json.loads(spec)
        except ValueError:
            return None
        value = parsed.get(key)
        return value if isinstance(value, str) else None
    return prop_value(spec, key)


REMOTE_RECIPE = (
    "capture the command line on the machine the VM runs on, and convert it here:\n"
    "    ssh <host> cat /proc/<pid>/cmdline | qemu_to_metadata.py --stdin\n"
    "    ssh <host> cat /proc/<pid>/cmdline > qemu.cmdline   # or capture once\n"
    "    qemu_to_metadata.py -f qemu.cmdline"
)


def parse_cmdline(raw, origin, reporter):
    """Turn a capture into an argv list, picking the format by content.

    A ``/proc/<pid>/cmdline`` capture is NUL-separated and already tokenized by the kernel, so it needs no interpretation and is the exact input.
    Anything else is treated as a shell-style command -- a launch script, a systemd ``ExecStart=``, a command pasted from a bug report -- and re-split here, which is a best effort rather than a faithful recovery of the original argv.
    The NUL is a reliable discriminator: the kernel terminates even a single-argument command line with one, and a shell command never contains one.
    """
    text = raw.decode("utf-8", errors="surrogateescape")
    if "\0" in text:
        # Only the terminator after the last argument is dropped: an empty argument such as `-append ''` must keep its slot.
        argv = text[:-1].split("\0") if text.endswith("\0") else text.split("\0")
    else:
        argv = parse_shell_command(text, origin, reporter)

    if not any(argv):
        raise ConversionError(f"{origin} is empty; there is no command to convert")
    return argv


def parse_shell_command(text, origin, reporter):
    """Re-split a shell-style QEMU command into argv.

    Only the quoting rules are replayed, by way of :mod:`shlex`; nothing is expanded, so a command that leans on the shell for anything more than line continuations cannot be reproduced exactly.
    Each such construct is reported rather than quietly mistranslated.
    """
    reporter.warn(
        f"{origin} is a shell command, not a /proc/<pid>/cmdline capture, so its "
        f"quoting is being re-split here; capture the running process for a "
        f"result that needs no interpretation"
    )

    try:
        argv = _shell_split(_prepare_for_shlex(text))
    except ValueError as err:
        raise ConversionError(
            f"cannot split {origin} into arguments: {err}. Unbalanced quotes are "
            f"the usual cause.\n" + REMOTE_RECIPE
        ) from None

    argv = _strip_launcher_prefix(argv, reporter)
    argv = _cut_at_shell_operator(argv, origin, reporter)
    _warn_about_unexpanded_shell(argv, origin, reporter)
    return argv


def _shell_split(text):
    """Split a prepared shell command, with :mod:`shlex` tuned for QEMU.

    ``punctuation_chars`` makes the lexer report ``|``/``&``/``;``/``<``/``>`` as the operators they are even when they abut a word, which is what lets :func:`_cut_at_shell_operator` notice a compound command instead of swallowing the operator into a value.
    """
    lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    # Comments have already been removed, by a rule shlex cannot express: it would also start one at a '#' inside a word, truncating a value such as `file=/srv/img#1.qcow2`.
    lexer.commenters = ""
    return list(lexer)


# A line continuation, as scripts in the wild write it: a real shell demands the backslash be the last character on the line, but a pasted command routinely carries trailing whitespace or a trailing comment after it.
CONTINUATION = re.compile(r"\\[^\S\n]*\n|\\[^\S\n]+#[^\n]*\n")


def _prepare_for_shlex(text):
    """Resolve, in one quote-aware pass, what the lexer alone would get wrong.

        Three constructs on a QEMU command line need deciding before the text is split, and all three turn on whether a character is quoted, so they share a single walk:

        * **line continuations**, which the shell removes outright but shlex turns into a stray newline token;
        * **comments**, which only start where a word does (see :func:`_shell_split`);
        * **unquoted JSON arguments**, which libvirt writes for every QAPI-fied option.
            The shell's rules would strip the JSON's own double quotes and leave ``{qom-type:tdx-guest}``, which QEMU cannot parse, so each run is re-quoted here and reaches shlex as one word that survives verbatim.
    """
    out = []
    quote = None
    index = 0
    while index < len(text):
        char = text[index]
        following = text[index + 1 : index + 2]

        if char == "\\" and quote != "'" and following:
            if quote is None:
                match = CONTINUATION.match(text, index)
                if match:
                    index = match.end()
                    continue
            elif following == "\n":
                index += 2  # a line continuation joins the two lines
                continue
            out.append(char + following)  # any other escape is shlex's business
            index += 2
            continue

        if quote:
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char == "#" and (index == 0 or text[index - 1].isspace()):
            newline = text.find("\n", index)
            if newline < 0:
                break
            index = newline  # keep the newline; it still separates two words
            continue
        elif char == "{":
            run, index = _read_braced(text, index)
            out.append(shlex.quote(run))
            continue

        out.append(char)
        index += 1

    if quote:
        raise ValueError(f"no closing {quote} quote")
    return "".join(out)


def _read_braced(text, start):
    """Return the ``{...}`` run starting at ``start``, verbatim, and its end.

    Finding the brace that closes a JSON argument means counting depth while ignoring braces inside its strings, which is not something shlex can do.
    """
    depth = 0
    quote = None
    index = start
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1], index + 1
        index += 1
    raise ValueError("no closing brace for a JSON argument")


def _strip_launcher_prefix(argv, reporter):
    """Drop a ``sudo``/``taskset``-style wrapper in front of the emulator.

    Launch scripts routinely run QEMU through a wrapper.
    In a ``/proc`` capture the wrapper has already exec'd away, so removing it here is what makes both input formats describe the same process.
    """
    for index, token in enumerate(argv):
        if os.path.basename(token).startswith("qemu-system"):
            if index:
                dropped = " ".join(argv[:index])
                reporter.warn(f"ignoring the wrapper in front of QEMU: {dropped}")
            return argv[index:]
    return argv


def _cut_at_shell_operator(argv, origin, reporter):
    """Keep only the QEMU invocation, so a command chained after it cannot override its options."""
    for index, token in enumerate(argv):
        if token in ("|", "&&", "||", ";", ">", ">>", "<", "&"):
            reporter.unsupported(
                f"{origin} is a compound shell command ({token!r}); converting only "
                f"the arguments before it"
            )
            return argv[:index]
    return argv


def _warn_about_unexpanded_shell(argv, origin, reporter):
    """Point out shell syntax that survived splitting and would be taken literally."""
    if any("$" in token or "`" in token for token in argv):
        reporter.unsupported(
            f"{origin} still contains shell variables or substitutions, which are "
            f"copied through literally; replace them with the values the VM was "
            f"actually launched with"
        )


def read_pid_cmdline(pid, procfs_root, reporter):
    """Read ``argv`` from a live QEMU process on this machine."""
    if not os.path.isdir(procfs_root):
        raise ConversionError(
            f"{procfs_root} does not exist, so --pid cannot work on this system.\n"
            + REMOTE_RECIPE
        )

    if pid == "auto":
        pid = _sole_qemu_pid(procfs_root)

    path = os.path.join(procfs_root, str(pid), "cmdline")
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except FileNotFoundError:
        raise ConversionError(
            f"no process with pid {pid} (nothing at {path}).\n" + REMOTE_RECIPE
        ) from None
    except PermissionError:
        raise ConversionError(
            f"not allowed to read {path}; the /proc mount is likely using "
            f"hidepid. Re-run with sudo, or use the capture-and-convert flow.\n"
            + REMOTE_RECIPE
        ) from None

    if not raw:
        raise ConversionError(
            f"pid {pid} has an empty command line; it is a kernel thread, or the "
            f"process exited while it was being read"
        )

    argv = parse_cmdline(raw, f"the command line of pid {pid}", reporter)
    _warn_unless_qemu(argv, f"pid {pid}", reporter)
    return argv


def _warn_unless_qemu(argv, origin, reporter):
    """Flag a capture that came from something other than a QEMU system emulator."""
    program = os.path.basename(argv[0])
    if not program.startswith("qemu-system"):
        reporter.warn(
            f"{origin} is {program!r}, which does not look like a QEMU system "
            f"emulator; check that you captured the right process"
        )


def _sole_qemu_pid(procfs_root):
    """Resolve ``--pid auto`` to the one running QEMU, or explain the ambiguity."""
    candidates = []
    def numerically(name):
        return int(name) if name.isdigit() else 0

    for entry in sorted(os.listdir(procfs_root), key=numerically):
        if not entry.isdigit():
            continue
        try:
            with open(os.path.join(procfs_root, entry, "cmdline"), "rb") as handle:
                argv0 = handle.read().split(b"\0", 1)[0]
        except (OSError, ValueError):
            continue
        if not argv0:
            continue
        program = os.path.basename(argv0.decode("utf-8", errors="surrogateescape"))
        if program.startswith("qemu-system"):
            candidates.append((entry, program))

    if not candidates:
        raise ConversionError(
            "--pid auto found no qemu-system-* process on this machine.\n" + REMOTE_RECIPE
        )
    if len(candidates) > 1:
        listed = "\n".join(f"    {pid}  {program}" for pid, program in candidates)
        raise ConversionError(
            "--pid auto found more than one qemu-system-* process; pass the one "
            f"you mean explicitly:\n{listed}"
        )
    return candidates[0][0]


def walk_args(argv, reporter):
    """Pair QEMU's ``-flag [value]`` arguments up, preserving their order."""
    # argv[0] is the emulator binary when the command came from a capture, and absent when the caller passed only flags.
    # Skipping any leading non-flag token covers both.
    index = 0
    if argv and not argv[0].startswith("-"):
        index = 1

    pairs = []
    explained = False
    while index < len(argv):
        token = argv[index]
        if not token.startswith("-"):
            message = f"ignoring stray argument {token!r}: it follows no flag"
            if not explained:
                # One command usually produces a run of these, all from the same cause, so the diagnosis is worth saying once and no more.
                message += (
                    ". A value holding an unquoted space, such as -smbios "
                    "type=1,manufacturer=Some Corp, splits into several when a "
                    "shell command is re-read; quote it, or convert a "
                    "/proc/<pid>/cmdline capture instead"
                )
                explained = True
            reporter.unsupported(message)
            index += 1
            continue

        # `-flag=value` is accepted by QEMU for a few options and costs nothing to support here.
        if "=" in token and token.split("=", 1)[0] in _known_flags():
            flag, value = token.split("=", 1)
            pairs.append((flag, value))
            index += 1
            continue

        if token in VALUELESS_FLAGS:
            pairs.append((token, None))
            index += 1
            continue

        if index + 1 < len(argv) and not _looks_like_flag(argv[index + 1]):
            pairs.append((token, argv[index + 1]))
            index += 2
            continue

        pairs.append((token, None))
        index += 1

    return pairs


def _looks_like_flag(token):
    """Decide whether a token starts a new option rather than being a value.

    A negative number is a value; ``-device`` is not.
    Values that genuinely start with a dash are vanishingly rare in QEMU options and always appear inside a ``key=value`` property, which this never sees.
    """
    if not token.startswith("-"):
        return False
    if len(token) == 1:
        return False
    return not token[1].isdigit()


def _known_flags():
    return FLAGS.keys() | VALUELESS_FLAGS


# The `-smp` properties that lay vCPUs out, as opposed to counting them.
SMP_TOPOLOGY_PROPS = ("drawers", "books", "sockets", "dies", "clusters", "modules", "cores", "threads")

# QEMU's size suffixes; a bare `-m` number is in mebibytes.
MEMORY_UNITS = {"": 1 << 20, "B": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40, "P": 1 << 50, "E": 1 << 60}
_MEMORY_SIZE = re.compile(r"(\d+(?:\.\d+)?)([BKMGTPE]?)", re.IGNORECASE)
# What `parse_memory_size` in src/lib.rs accepts besides a hex byte count.
_RUST_MEMORY_SIZE = re.compile(r"\d+[BKMGT]", re.IGNORECASE)


def normalize_memory_size(size):
    """Rewrite a QEMU memory size the way `parse_memory_size` in src/lib.rs reads it, or return ``None``.

    The Rust side takes only an integer with a B/K/M/G/T suffix, or a hex byte count, while QEMU also accepts fractions such as ``1.5G``.
    """
    if _RUST_MEMORY_SIZE.fullmatch(size):
        return size
    if size.isdigit() and int(size) > 0:
        # Rust rejects a bare number, so QEMU's implied mebibytes have to be spelled out.
        return f"{size}M"
    match = _MEMORY_SIZE.fullmatch(size)
    if match is None:
        return None
    number, unit = match.groups()
    total = Fraction(number) * MEMORY_UNITS[unit.upper()]
    if total.denominator != 1 or total == 0:
        return None
    total = int(total)
    for suffix in ("T", "G", "M", "K"):
        if total % MEMORY_UNITS[suffix] == 0:
            return f"{total // MEMORY_UNITS[suffix]}{suffix}"
    return f"{total}B"


def parse_smp(value, reporter):
    """Derive the vCPU count from a ``-smp`` value.

    The dumper always emits ``-smp N,maxcpus=N``, so only the count survives; anything else in the value is reported rather than silently discarded.
    """
    props = split_props(value)
    cpus = None
    if props and props[0] and "=" not in props[0]:
        cpus = _positive_int(props[0], "-smp", reporter)

    named = {}
    for part in props:
        if "=" in part:
            key, val = part.split("=", 1)
            named[key] = val

    if "cpus" in named:
        cpus = _positive_int(named["cpus"], "-smp cpus=", reporter)

    topology = [key for key in SMP_TOPOLOGY_PROPS if key in named]
    if topology:
        reporter.unsupported(
            f"-smp {value!r} sets a CPU topology ({', '.join(topology)}), but the "
            "dumper always runs -smp N,maxcpus=N, so the APIC IDs and the MADT "
            "may differ from the real TD"
        )

    if cpus is None and topology:
        product = 1
        for key in topology:
            factor = _positive_int(named[key], f"-smp {key}=", reporter)
            if factor is None:
                break
            product *= factor
        else:
            cpus = product

    if cpus is None:
        reporter.unsupported(f"could not read a vCPU count out of -smp {value!r}")
        return None

    maxcpus = named.get("maxcpus")
    if maxcpus is not None and maxcpus.isdigit() and int(maxcpus) != cpus:
        reporter.warn(
            f"-smp has maxcpus={maxcpus} but {cpus} present vCPUs; the ACPI "
            f"dumper always runs with maxcpus equal to the vCPU count, so the "
            f"generated tables will not describe the empty hotplug slots"
        )

    if cpus > 255:
        reporter.unsupported(
            f"-smp yields {cpus} vCPUs, which does not fit metadata's 8-bit `cpus` field"
        )
        return None
    return cpus


def parse_memory(value, reporter):
    """Derive the guest memory size from a ``-m`` value."""
    props = split_props(value)
    size = None
    if props and props[0] and "=" not in props[0]:
        size = props[0]

    named = {}
    for part in props:
        if "=" in part:
            key, val = part.split("=", 1)
            named[key] = val

    if "size" in named:
        size = named["size"]

    if size is None:
        reporter.unsupported(f"could not read a memory size out of -m {value!r}")
        return None

    if "slots" in named or "maxmem" in named:
        reporter.warn(
            "-m requests memory hotplug (slots=/maxmem=), which adds ACPI "
            "hotplug structures the dumper will not reproduce; only the base "
            f"size {size!r} is carried over"
        )

    normalized = normalize_memory_size(size)
    if normalized is None:
        reporter.unsupported(
            f"-m size {size!r} is not a whole number of bytes that tdx-measure can read"
        )
    return normalized


def _positive_int(text, what, reporter):
    try:
        parsed = int(text)
    except ValueError:
        reporter.unsupported(f"{what} value {text!r} is not a number")
        return None
    if parsed <= 0:
        reporter.unsupported(f"{what} value {text!r} is not positive")
        return None
    return parsed


def convert(argv, reporter):
    """Build the metadata document for a QEMU command line."""
    conversion = _Conversion(reporter)
    for flag, value in walk_args(argv, reporter):
        conversion.take(flag, value)
    return conversion.finish()


def _handler_name(flag):
    return flag.lstrip("-").replace("-", "_")


class _Conversion:
    """The state of one conversion, fed one flag at a time in command-line order."""

    def __init__(self, reporter):
        self.reporter = reporter
        self.shape = {
            "machine": None,
            "cpu": None,
            "accel": None,
            "globals": [],
            "objects": [],
            "numas": [],
            "acpi_tables": [],
            "chardevs": [],
            "netdevs": [],
            "blockdevs": [],
            "drives": [],
            "devices": [],
            "fw_cfg": [],
            "serial": None,
        }
        self.scalars = {"bios": None, "cpus": None, "memory": None}
        self.direct = {"kernel": None, "initrd": None, "cmdline": None}
        self.pflash_files = []
        self.saw_nodefaults = False

    def take(self, flag, value):
        category, detail = FLAGS.get(flag, (None, None))
        reporter = self.reporter
        if category == "list":
            if value is None:
                reporter.unsupported(f"{flag} has no value")
            else:
                self.shape[detail].append(value)
        elif category == "handled":
            getattr(self, _handler_name(flag))(flag, value)
        elif category == "dumper":
            pass
        elif category == "topology":
            reporter.unsupported(
                f"dropping {flag}: {detail}. It affects the guest, "
                f"so the generated tables may not match the real TD"
            )
        elif category == "host":
            reporter.warn(f"dropping {flag}: it cannot change the guest's firmware tables")
        else:
            reporter.unsupported(f"dropping unrecognized flag {flag}")

    def machine(self, flag, value):
        _set_once(self.shape, "machine", value, flag, self.reporter)
        _collect_pflash(value, self.pflash_files)

    M = machine

    def cpu(self, flag, value):
        _set_once(self.shape, "cpu", value, flag, self.reporter)

    def accel(self, flag, value):
        _set_once(self.shape, "accel", value, flag, self.reporter)

    def enable_kvm(self, flag, value):
        if self.shape["accel"] is None:
            self.shape["accel"] = "kvm"

    def serial(self, flag, value):
        _set_once(self.shape, "serial", value, flag, self.reporter)

    def smp(self, flag, value):
        if value is None:
            self.reporter.unsupported("-smp has no value")
        else:
            self.scalars["cpus"] = parse_smp(value, self.reporter)

    def m(self, flag, value):
        if value is None:
            self.reporter.unsupported("-m has no value")
        else:
            self.scalars["memory"] = parse_memory(value, self.reporter)

    def bios(self, flag, value):
        self.scalars["bios"] = value

    def pflash(self, flag, value):
        self.pflash_files.append(value)

    def kernel(self, flag, value):
        self.direct["kernel"] = value if value is not None else ""

    def initrd(self, flag, value):
        self.direct["initrd"] = value if value is not None else ""

    def append(self, flag, value):
        self.direct["cmdline"] = value if value is not None else ""

    def boot(self, flag, value):
        _check_boot(value, self.reporter)

    def smbios(self, flag, value):
        self.reporter.warn(
            "dropping -smbios: it has no `qemu` slot and does not change the "
            "ACPI tables; OVMF 2025.05 and later measure the SMBIOS table into "
            "RTMR[0] through `boot_config.smbios`, so dump that table from a TD "
            "launched with this command"
        )

    def nodefaults(self, flag, value):
        self.saw_nodefaults = True

    def vga(self, flag, value):
        # The dumper runs with `-vga none`, so any other adapter would be missing from the generated tables.
        # It is not rewritten as `-device`: `-vga` adapters are created during board init and take a different PCI slot.
        if value != "none":
            self.reporter.unsupported(
                f"dropping -vga {value}: the dumper always runs with -vga none, "
                f"so the generated tables may not match the real TD"
            )

    def finish(self):
        if not self.saw_nodefaults:
            # The dumper always runs with `-nodefaults`, so QEMU's implicit devices would be missing from the generated tables.
            self.reporter.unsupported(
                "the command has no -nodefaults, so QEMU adds default devices (such as "
                "a VGA adapter, a NIC and serial/parallel ports) that the dumper, which "
                "always runs with -nodefaults, leaves out; the generated tables may not "
                "match the real TD"
            )
        return _assemble(self.shape, self.scalars, self.direct, self.pflash_files, self.reporter)


def _check_boot(value, reporter):
    """Drop ``-boot``, which only reaches a measurement through its ``menu=`` setting."""
    # OVMF takes the boot order from the UEFI variables, so `order=`/`once=` cannot change a measurement.
    # The fw_cfg BootMenu item that `menu=` sets is measured into RTMR[0] by OVMF 2025.05 and later, and tdx-measure assumes it is off.
    menu = prop_value(value or "", "menu")
    if menu is not None and menu.lower() in ("on", "yes", "true", "y"):
        reporter.unsupported(
            f"dropping -boot {value}: menu={menu} sets the fw_cfg BootMenu item, "
            "which OVMF 2025.05 and later measure into RTMR[0] while tdx-measure "
            "assumes the boot menu is off, so RTMR[0] will not match for those "
            "OVMF versions"
        )
        return
    reporter.warn(
        "dropping -boot: OVMF takes the boot order from the UEFI variables, and "
        "the boot menu is off, which is what tdx-measure assumes"
    )


def _set_once(target, key, value, flag, reporter):
    if value is None:
        reporter.unsupported(f"{flag} has no value")
        return
    if target[key] is not None:
        reporter.warn(f"{flag} given more than once; keeping the last value {value!r}")
    target[key] = value


def _collect_pflash(machine, out):
    """Record firmware supplied through ``-machine pflash0=``/``pflash1=``."""
    if machine is None:
        return
    for key in ("pflash0", "pflash1"):
        node = prop_value(machine, key)
        if node is not None:
            out.append(node)


def _assemble(shape, scalars, direct, pflash_files, reporter):
    if shape["machine"] is None:
        raise ConversionError(
            "the command has no -machine, which metadata requires; add one, or "
            "drop the whole `qemu` block to fall back to the Canonical defaults"
        )

    # QEMU accepts the accelerator either as its own flag or as a machine property.
    # Metadata has one home for it, so the property is hoisted out.
    machine_accel = prop_value(shape["machine"], "accel")
    if machine_accel is not None:
        shape["machine"] = remove_prop(shape["machine"], "accel")
        if shape["accel"] is None:
            shape["accel"] = machine_accel

    # A missing `cpu`/`accel` is left out, and `tdx-measure` falls back to `host`/`kvm`.
    if shape["cpu"] in (None, "host"):
        reporter.warn(
            'cpu is "host", so the generated tables depend on the machine that '
            "runs the dumper; edit `qemu.cpu` to a named model with an explicit "
            'phys-bits (e.g. "Skylake-Server,phys-bits=46") for a reproducible '
            "result"
        )

    # Every list defaults to empty on the Rust side, so one the command never used is left out like any other absent field.
    qemu_block = _present(machine=shape["machine"], cpu=shape["cpu"], accel=shape["accel"])
    for field in (
        "globals",
        "objects",
        "numas",
        "acpi_tables",
        "chardevs",
        "netdevs",
        "blockdevs",
        "drives",
        "devices",
        "fw_cfg",
    ):
        if shape[field]:
            qemu_block[field] = shape[field]
    if shape["serial"] is not None:
        qemu_block["serial"] = shape["serial"]

    resolved_bios = scalars["bios"]
    if resolved_bios is None:
        if pflash_files:
            reporter.warn(
                "firmware comes from pflash "
                + ", ".join(repr(entry) for entry in pflash_files)
                + "; the ACPI dumper rejects pflash backings and loads firmware "
                "through -bios, so point `bios` at the TDVF/OVMF image yourself"
            )
        else:
            reporter.warn("the command has no -bios; add `bios` yourself")

    if scalars["cpus"] is None:
        reporter.warn("the command has no usable -smp; add `cpus` yourself")
    if scalars["memory"] is None:
        reporter.warn("the command has no usable -m; add `memory` yourself")

    key, block = _boot_mode(direct, shape, reporter)

    # Only values the command actually carries are emitted: a field the command cannot supply is left out and reported, so `tdx-measure` either derives it or names the missing field.
    boot_config = _present(
        cpus=scalars["cpus"],
        memory=scalars["memory"],
        bios=resolved_bios,
        acpi_tables=DEFAULT_ACPI_TABLES,
    )
    if key == "indirect":
        # RTMR[0] takes in the UEFI boot variables, which exist only for a disk boot and are held by the firmware rather than by the QEMU command.
        reporter.warn(
            "an indirect boot measures the UEFI boot variables, which no QEMU "
            "command carries; dump BootOrder.bin and the Boot####.bin files "
            "from the TD and add `boot_order` and `path_boot_xxxx`"
        )
    # OVMF 2025.05 and later measure the SMBIOS table into RTMR[0], and only the running TD can show what it holds.
    reporter.warn(
        "`smbios` cannot be read off a QEMU command; with OVMF 2025.05 or later, "
        "which measures the SMBIOS table into RTMR[0], add `smbios` pointing at "
        "the table dumped from the TD"
    )
    boot_config["qemu"] = qemu_block

    return {"boot_config": boot_config, key: block}


def _boot_mode(direct, shape, reporter):
    """Pick the boot block, which `ImageConfig::validate` requires to be singular."""
    disks = _disk_images(shape)

    if direct["kernel"] is not None:
        if disks:
            reporter.warn(
                "the command has both -kernel and a disk image "
                f"({disks[0]['image']!r}); emitting a `direct` block, since -kernel wins "
                "and metadata cannot hold both boot modes"
            )
        if direct["initrd"] is None:
            reporter.warn("the command has no -initrd; add `direct.initrd` yourself")
        return "direct", _present(
            kernel=direct["kernel"],
            initrd=direct["initrd"],
            cmdline=direct["cmdline"] if direct["cmdline"] is not None else "",
        )

    # Without -kernel the TD boots off a disk, so the boot mode is indirect even when the command does not say which image that disk holds: a vhost-user or host-managed backend serves it over a socket, and libvirt-style commands routinely name no image at all.
    # The block is emitted even when empty, since leaving it out would read as a TD with no boot source.
    missing = "its cmdline, MOK variables and SBAT level cannot be read from a QEMU command; add them yourself"
    if disks:
        image = _boot_image(disks, shape, reporter)
        if image is None:
            return "indirect", {}
        reporter.warn(
            f"treating {image!r} as the guest image and emitting an `indirect` block; {missing}"
        )
        return "indirect", {"qcow2": image}

    frontends = _disk_frontends(shape)
    if frontends:
        reporter.warn(
            f"the guest has a disk ({frontends[0]}) whose image the command does "
            f"not name; add `indirect.qcow2` pointing at the image the backend serves; {missing}"
        )
    else:
        reporter.warn(
            "the command has no -kernel and names no disk, so the `indirect` block "
            "is empty; RTMR[1] and RTMR[2] cannot be computed until "
            f"`indirect.qcow2` points at the guest image; {missing}"
        )
    return "indirect", {}


def _present(**fields):
    """Keep the fields that have a value, in the order given."""
    return {key: value for key, value in fields.items() if value is not None}


def _disk_images(shape):
    """Find guest disk images among the block backends, in command-line order.

    Each image comes with the ids a `-device ...,drive=` can name it by: the `-drive` id, or the `-blockdev` node-name together with any format node layered on it.
    An image counts as qcow2 when its name says so, or its `-drive format=` or a `-blockdev` format node layered on it does.
    """
    found = []
    for spec in shape["drives"]:
        if prop_value(spec, "if") == "pflash":
            # Firmware, not a guest image; `bios` carries that instead.
            continue
        candidate = prop_value(spec, "file")
        if candidate is None and "=" not in head_type(spec):
            # `-drive foo.qcow2` is accepted as shorthand for `file=foo.qcow2`.
            candidate = head_type(spec)
        if candidate and candidate.lower().endswith(DISK_SUFFIXES):
            found.append(
                {
                    "image": candidate,
                    "ids": {prop_value(spec, "id")} - {None},
                    "qcow2": candidate.lower().endswith(QCOW2_SUFFIX)
                    or prop_value(spec, "format") == "qcow2",
                }
            )
    for spec in shape["blockdevs"]:
        candidate = spec_prop(spec, "filename")
        if candidate and candidate.lower().endswith(DISK_SUFFIXES):
            found.append(
                {
                    "image": candidate,
                    "ids": {spec_prop(spec, "node-name")} - {None},
                    "qcow2": candidate.lower().endswith(QCOW2_SUFFIX),
                }
            )
    for spec in shape["blockdevs"]:
        child, node = spec_prop(spec, "file"), spec_prop(spec, "node-name")
        for disk in found:
            if child in disk["ids"] and node:
                disk["ids"].add(node)
                disk["qcow2"] |= spec_prop(spec, "driver") == "qcow2"
    return found


def _boot_image(disks, shape, reporter):
    """Pick the image the firmware boots from, or ``None`` when the command does not say.

    The disk frontend with the lowest `bootindex` wins; without any, only a lone qcow2 image is taken.
    """
    first = None
    booted = None
    for spec in shape["devices"]:
        index = _int_prop(spec, "bootindex")
        if index is None:
            continue
        drive = spec_prop(spec, "drive")
        driver = spec_prop(spec, "driver") or head_type(spec)
        if first is None or index < first[0]:
            first = (index, driver)
        if (drive is not None or driver in DISK_DRIVERS) and (booted is None or index < booted[0]):
            booted = (index, drive, driver)

    if first is not None and (booted is None or first[0] < booted[0]):
        reporter.unsupported(
            f"the firmware boots first from {first[1]} (bootindex={first[0]}), which "
            "is not a disk, while an indirect boot is measured from the guest's disk image"
        )

    if booted is not None:
        _, drive, driver = booted
        for disk in disks:
            if drive in disk["ids"]:
                if not disk["qcow2"]:
                    reporter.warn(
                        f"the boot disk image {disk['image']!r} is not marked as qcow2; "
                        "check that it is the guest image"
                    )
                return disk["image"]
        reporter.warn(
            f"the boot disk ({driver}) names no image file; add `indirect.qcow2` "
            "pointing at the image its backend serves"
        )
        return None

    qcow2 = [disk["image"] for disk in disks if disk["qcow2"]]
    if len(qcow2) == 1:
        return qcow2[0]
    if qcow2:
        names = ", ".join(repr(image) for image in qcow2)
        reporter.warn(
            f"the command names several disk images ({names}) and no bootindex picks "
            "one; add `indirect.qcow2` pointing at the boot disk"
        )
        return None
    names = ", ".join(repr(disk["image"]) for disk in disks)
    reporter.warn(
        f"the command names no qcow2 image, only {names}, which may be a cloud-init "
        "seed or a data disk rather than the guest image; if one of them is the "
        "boot disk, add `indirect.qcow2` pointing at it"
    )
    return None


def _int_prop(spec, key):
    """Read an integer property, which the JSON spelling carries as a number."""
    if spec.startswith("{"):
        try:
            value = json.loads(spec).get(key)
        except ValueError:
            return None
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        return int(value) if isinstance(value, str) and value.isdigit() else None
    value = prop_value(spec, key)
    return int(value) if value is not None and value.isdigit() else None


def _disk_frontends(shape):
    """Name the disks the guest sees, whatever is backing them on the host."""
    found = []
    for spec in shape["devices"]:
        driver = spec_prop(spec, "driver") or head_type(spec)
        if driver in DISK_DRIVERS:
            found.append(driver)
    return found


def build_parser():
    parser = argparse.ArgumentParser(
        prog="qemu_to_metadata.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Convert a QEMU launch command into a tdx-measure metadata.json. A "
            "NUL-separated /proc/<pid>/cmdline capture needs no interpretation "
            "and is the exact input; a shell-style command in a file is accepted "
            "too and re-split here. The format is detected from the content."
        ),
        epilog=(
            "examples:\n"
            "  # a VM running on this machine\n"
            "  qemu_to_metadata.py --pid auto -o metadata.json\n"
            "\n"
            "  # a VM running somewhere else: capture there, convert here\n"
            "  ssh tdx-host cat /proc/12345/cmdline | qemu_to_metadata.py --stdin\n"
            "\n"
            "  # or capture once and convert later\n"
            "  ssh tdx-host cat /proc/12345/cmdline > qemu.cmdline\n"
            "  qemu_to_metadata.py -f qemu.cmdline -o metadata.json\n"
            "\n"
            "  # a launch script, for a VM that is not running anywhere\n"
            "  qemu_to_metadata.py -f launch-td.sh -o metadata.json\n"
        ),
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "-f",
        "--file",
        metavar="FILE",
        help="read FILE: either a /proc/<pid>/cmdline capture or a "
        "shell-style qemu-system-* command",
    )
    source.add_argument(
        "--stdin",
        action="store_true",
        help="read the same from stdin",
    )
    source.add_argument(
        "--pid",
        metavar="PID",
        help="read /proc/PID/cmdline on this machine; PID may be 'auto' to pick "
        "the only running qemu-system-* process",
    )
    parser.add_argument(
        "-o", "--output", metavar="FILE", help="write to FILE instead of stdout"
    )
    parser.add_argument("--indent", type=int, default=4, help="JSON indent (default: 4)")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="fail instead of warning when the command asks for something "
        "metadata cannot express",
    )
    parser.add_argument(
        "--procfs-root",
        metavar="DIR",
        default="/proc",
        help=argparse.SUPPRESS,
    )
    return parser


def read_argv(options, reporter):
    """Resolve the chosen input mode into a QEMU argv list."""
    if options.pid is not None:
        return read_pid_cmdline(options.pid, options.procfs_root, reporter)

    if options.file is not None:
        try:
            with open(options.file, "rb") as handle:
                raw = handle.read()
        except FileNotFoundError:
            raise ConversionError(f"no such file: {options.file}") from None
        except IsADirectoryError:
            raise ConversionError(f"{options.file} is a directory, not a capture") from None
        argv = parse_cmdline(raw, options.file, reporter)
        _warn_unless_qemu(argv, options.file, reporter)
        return argv

    if options.stdin or not sys.stdin.isatty():
        argv = parse_cmdline(sys.stdin.buffer.read(), "stdin", reporter)
        _warn_unless_qemu(argv, "the capture on stdin", reporter)
        return argv

    raise ConversionError(
        "no command given. Use --pid for a VM running on this machine, or pass "
        "a /proc/<pid>/cmdline capture or a launch script with -f FILE or on "
        "stdin.\n" + REMOTE_RECIPE
    )


def main(argv=None):
    options = build_parser().parse_args(argv)
    reporter = Reporter(strict=options.strict)

    try:
        qemu_argv = read_argv(options, reporter)
        metadata = convert(qemu_argv, reporter)
    except ConversionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    document = json.dumps(metadata, indent=options.indent) + "\n"
    if options.output:
        with open(options.output, "w", encoding="utf-8") as handle:
            handle.write(document)
        print(f"wrote {options.output}", file=sys.stderr)
    else:
        sys.stdout.write(document)

    if reporter.warnings:
        print(
            f"\n{len(reporter.warnings)} warning(s); review the output before measuring",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
