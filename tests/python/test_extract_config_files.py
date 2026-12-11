#!/usr/bin/env python3
# Copyright (c) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for extract_config_files.py."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
import extract_config_files as ecf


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
