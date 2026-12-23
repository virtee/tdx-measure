#!/usr/bin/env python3
# Copyright (c) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for extract_config_files.py."""

from __future__ import annotations

import os
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
import extract_config_files as ecf


class TestBootDisk:
    @staticmethod
    def _patch_esp(monkeypatch, *, st_dev, sys_path):
        real_stat = os.stat
        real_realpath = os.path.realpath
        monkeypatch.setattr(os.path, "ismount", lambda p: p == "/boot/efi")
        monkeypatch.setattr(
            os,
            "stat",
            lambda p, *a, **kw: SimpleNamespace(st_dev=st_dev)
            if str(p) == "/boot/efi"
            else real_stat(p, *a, **kw),
        )
        expected_sys = f"/sys/dev/block/{os.major(st_dev)}:{os.minor(st_dev)}"
        monkeypatch.setattr(
            os.path,
            "realpath",
            lambda p: str(sys_path) if str(p) == expected_sys else real_realpath(p),
        )

    def test_returns_none_when_not_a_mount(self, monkeypatch):
        monkeypatch.setattr(os.path, "ismount", lambda _: False)
        assert ecf.boot_disk("/boot/efi") is None

    def test_returns_whole_disk_from_partition_sysfs(self, tmp_path, monkeypatch):
        part_dir = tmp_path / "sys" / "block" / "vda" / "vda15"
        part_dir.mkdir(parents=True)
        (part_dir / "partition").write_text("15\n")

        self._patch_esp(monkeypatch, st_dev=os.makedev(253, 15), sys_path=part_dir)
        assert ecf.boot_disk("/boot/efi") == "/dev/vda"

    def test_returns_whole_disk_when_no_partition_file(self, tmp_path, monkeypatch):
        disk_dir = tmp_path / "sys" / "block" / "vda"
        disk_dir.mkdir(parents=True)

        self._patch_esp(monkeypatch, st_dev=os.makedev(253, 0), sys_path=disk_dir)
        assert ecf.boot_disk("/boot/efi") == "/dev/vda"

    def test_returns_none_when_sysfs_entry_missing(self, tmp_path, monkeypatch):
        missing = tmp_path / "nonexistent"
        self._patch_esp(monkeypatch, st_dev=os.makedev(253, 15), sys_path=missing)
        assert ecf.boot_disk("/boot/efi") is None


class TestExtractBootCurrent:
    def test_extracts_boot_entry_missing_from_boot_order(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        calls = []

        def fake_extract(var_name, output_file):
            calls.append(var_name)
            if var_name == "BootCurrent":
                Path(output_file).write_bytes(struct.pack("<H", 0x0004))
            else:
                Path(output_file).write_bytes(b"option")
            return True

        monkeypatch.setattr(ecf, "extract_boot_variable", fake_extract)
        extracted = ["BootOrder", "Boot0000"]
        ecf.extract_boot_current(extracted)

        assert calls == ["BootCurrent", "Boot0004"]
        assert extracted == ["BootOrder", "Boot0000", "Boot0004", "BootCurrent"]

    def test_skips_reextracting_boot_entry_already_present(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        calls = []

        def fake_extract(var_name, output_file):
            calls.append(var_name)
            Path(output_file).write_bytes(struct.pack("<H", 0x0003))
            return True

        monkeypatch.setattr(ecf, "extract_boot_variable", fake_extract)
        extracted = ["BootOrder", "Boot0003"]
        ecf.extract_boot_current(extracted)

        assert calls == ["BootCurrent"]
        assert extracted == ["BootOrder", "Boot0003", "BootCurrent"]

    @pytest.mark.parametrize("bad_payload", [b"", b"\x04", b"\x04\x00\x00\x00"])
    def test_handles_malformed_boot_current_without_raising(
        self, tmp_path, monkeypatch, bad_payload, capsys
    ):
        monkeypatch.chdir(tmp_path)
        calls = []

        def fake_extract(var_name, output_file):
            calls.append(var_name)
            Path(output_file).write_bytes(bad_payload)
            return True

        monkeypatch.setattr(ecf, "extract_boot_variable", fake_extract)
        extracted = ["BootOrder"]
        ecf.extract_boot_current(extracted)

        assert calls == ["BootCurrent"]
        assert extracted == ["BootOrder"]
        out = capsys.readouterr().out
        assert "unexpected size" in out
        assert "indirect.shim_fallback" in out

    def test_warns_and_omits_boot_current_when_referenced_entry_missing(
        self, tmp_path, monkeypatch, capsys
    ):
        monkeypatch.chdir(tmp_path)
        calls = []

        def fake_extract(var_name, output_file):
            calls.append(var_name)
            if var_name == "BootCurrent":
                Path(output_file).write_bytes(struct.pack("<H", 0x0004))
                return True
            return False

        monkeypatch.setattr(ecf, "extract_boot_variable", fake_extract)
        extracted = ["BootOrder", "Boot0000"]
        ecf.extract_boot_current(extracted)

        assert calls == ["BootCurrent", "Boot0004"]
        assert extracted == ["BootOrder", "Boot0000"]
        out = capsys.readouterr().out
        assert "Boot0004" in out
        assert "indirect.shim_fallback" in out
