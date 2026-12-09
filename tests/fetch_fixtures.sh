#!/usr/bin/env bash
# Ensure the fixture inputs that the test suite needs but the repository does not commit are present.
#
# Usage: tests/fetch_fixtures.sh [--download-only|--build-only|--shim-fallback]
#   Download shared OVMF.fd (Ubuntu 25.04 edk2) and OVMF-2024.02-3+tdx1.0.fd (Canonical TDX PPA) to tests/fixtures/.
#   Download the guest kernel and initrd of the tdvf-before-202411 fixture to tests/fixtures/tdvf-before-202411/.
#   Build versioned OVMF-edk2-stableYYYYMM.fd images from edk2 tags via ./Dockerfile.edk2-ovmf-build.
#   Build OVMF with Secure Boot support and save the setup-mode OVMF-edk2-stableYYYYMM.fd and key-enrolled OVMF-edk2-stableYYYYMM.ms.fd in tests/fixtures/upstream-edk2-YYYYMM-secure-boot/.
#   Versions defined in the versions array below.
#   With no argument, both steps above run (the one-time local setup for the fast test suite).
#   --download-only skips the Docker-based versioned build, for CI jobs that must not depend on Docker.
#   --build-only skips the downloads, for a dedicated CI job that only builds versioned firmware.
#   --shim-fallback downloads the Ubuntu 24.04 cloud image and builds the NvVars overlays for tests/shim_fallback.rs in tests/fixtures/shim-fallback/.
#
# Requires wget and dpkg-deb for downloads, jq and Docker for versioned builds, and wget, python3, qemu-img and guestfish for --shim-fallback.
# Idempotent: skips work only when the target file and, for a versioned build, its validated build marker match.

set -euo pipefail

mode="${1:-all}"
case "$mode" in
    all|--download-only|--build-only|--shim-fallback) ;;
    *)
        echo "usage: $0 [--download-only|--build-only|--shim-fallback]" >&2
        exit 1
        ;;
esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"

# Require jq before building versioned firmware from the JSON table below.
if [[ "$mode" == "all" || "$mode" == "--build-only" ]] && ! command -v jq > /dev/null; then
    echo "jq is required; install it before running $0" >&2
    exit 1
fi

# Download a file and verify it against its pinned digest, taking path_in_deb out of the downloaded Debian package unless it is empty.
# The file appears at out only once its digest matches; if the download or the digest check fails, print how to obtain it manually.
ensure_download() {
    local url="$1"
    local path_in_deb="$2"
    local out="$3"
    local expected_sha256="$4"

    # Reuse the file only when its bytes match the pinned content.
    if [[ -f "$out" ]] \
       && [[ "$(sha256sum "$out" | awk '{print $1}')" == "$expected_sha256" ]]; then
        echo "$out already present and matches expected sha256"
        return 0
    fi

    # Stage the download next to the destination so that the file moves into place atomically.
    mkdir -p "$(dirname "$out")"
    local tmp_dir
    tmp_dir="$(mktemp -d "$(dirname "$out")/.fetch.XXXXXXXXXX")"
    trap 'rm -rf "$tmp_dir"' EXIT

    # Extract and verify the payload before installing it at the destination path.
    local file="$tmp_dir/download"
    local actual=""
    if wget -q "$url" -O "$file"; then
        if [[ -n "$path_in_deb" ]]; then
            dpkg-deb -x "$file" "$tmp_dir/extracted" || true
            file="$tmp_dir/extracted/$path_in_deb"
        fi
        if [[ -f "$file" ]]; then
            actual="$(sha256sum "$file" | awk '{print $1}')"
        fi
    fi

    # Reject a missing or changed payload before it can affect the fixture tests.
    if [[ "$actual" != "$expected_sha256" ]]; then
        {
            echo "failed to fetch $(basename "$out") (got sha256 '${actual:-none}', expected $expected_sha256)."
            echo "Obtain it manually:"
            if [[ -n "$path_in_deb" ]]; then
                echo "  1. download $url"
                echo "  2. dpkg-deb -x <package>.deb <dir>"
                echo "  3. cp <dir>/$path_in_deb $out"
                echo "  4. check that 'sha256sum $out' prints $expected_sha256"
            else
                echo "  1. download $url to $out"
                echo "  2. check that 'sha256sum $out' prints $expected_sha256"
            fi
        } >&2
        exit 1
    fi

    # Kernel packages install vmlinuz readable by root only.
    chmod 0644 "$file"
    mv -T -- "$file" "$out"
    echo "$out ready (sha256=$expected_sha256)"
    trap - EXIT
    rm -rf "$tmp_dir"
}

# Fetch the shared Ubuntu OVMF fixture and the firmware of the `tdvf-before-202411` fixture.
# OVMF-2024.02-3+tdx1.0.fd comes from Canonical's ppa:kobuk-team/tdx-release build `2024.02-3+tdx1.0` for noble; the Launchpad librarian URL stays valid after the PPA supersedes the package.
ensure_shared_ovmf_fixtures() {
    ensure_download \
        https://archive.ubuntu.com/ubuntu/pool/main/e/edk2/ovmf_2025.02-3ubuntu2_all.deb \
        usr/share/ovmf/OVMF.fd \
        "$here/fixtures/OVMF.fd" \
        9e807cb2cd4313406a3aa4becc0836671a5c64ca7bdc08a45e15260184b446bf
    ensure_download \
        https://launchpadlibrarian.net/737832988/ovmf_2024.02-3+tdx1.0_all.deb \
        usr/share/ovmf/OVMF.fd \
        "$here/fixtures/OVMF-2024.02-3+tdx1.0.fd" \
        d0161803695d45108d105a4a56441595f00742ba177a6ba92ae6c3c288289dca
}

# Fetch the guest kernel and initrd that the live TD of the `tdvf-before-202411` fixture booted.
# The Launchpad librarian URL of the Ubuntu 26.04 linux-image-7.0.0-38-generic 7.0.0-38.38 package stays valid after the archive supersedes it.
# The initrd exists only inside the guest image; Ubuntu publishes it with each cloud image release in unpacked/.
# cloud-images.ubuntu.com keeps a dated release only for a limited time, so once release-20261016 is gone the fixture has to be captured again.
ensure_tdvf_before_202411_inputs() {
    ensure_download \
        https://launchpadlibrarian.net/876144719/linux-image-7.0.0-38-generic_7.0.0-38.38_amd64.deb \
        boot/vmlinuz-7.0.0-38-generic \
        "$here/fixtures/tdvf-before-202411/vmlinuz-7.0.0-38-generic" \
        9f55ef7253055a9cf68f8a04323c93dead2fca617386d842fbde9ca7b178b27e
    ensure_download \
        https://cloud-images.ubuntu.com/releases/resolute/release-20261016/unpacked/ubuntu-26.04-server-cloudimg-amd64-initrd-generic \
        "" \
        "$here/fixtures/tdvf-before-202411/initrd.img-7.0.0-38-generic" \
        3c74ee3cb4b9fbaa7ae05ca812b9325d385f56b8f3f6fd4ab983aa603df4590d
}

# Prepare the uncommitted inputs of the `shim-fallback` fixture: the pinned Ubuntu 24.04 cloud image and NvVars overlays.
ensure_shim_fallback_inputs() {
    local dir="$here/fixtures/shim-fallback"
    local image="ubuntu-24.04-server-cloudimg-amd64.img"

    for tool in python3 qemu-img guestfish; do
        if ! command -v "$tool" > /dev/null; then
            echo "$tool is required for --shim-fallback; install it before running $0" >&2
            exit 1
        fi
    done

    # Download the dated release rather than Canonical's changing `current` image, and verify it before use.
    ensure_download \
        "https://cloud-images.ubuntu.com/releases/noble/release-20261017/$image" \
        "" \
        "$dir/$image" \
        04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94

    # The first boot with firmware without Secure Boot support saves BootOrder and Boot#### in EDK2's serialized NvVars store on the ESP.
    # Build a representative NvVars file from the captured boot variables and write it to later-boot.qcow2.
    # The overlays name the base image by a relative path, so the checkout can move.
    local nvvars
    nvvars="$(mktemp "$dir/NvVars.XXXXXX")"
    trap 'rm -f "$nvvars"' EXIT
    python3 - "$dir/captures" "$nvvars" << 'EOF'
import pathlib
import struct
import sys
import uuid

captures = pathlib.Path(sys.argv[1])
out = pathlib.Path(sys.argv[2])
efi_global_guid = uuid.UUID("8BE4DF61-93CA-11D2-AA0D-00E098032B8C").bytes_le
attrs = 0x7  # EFI_VARIABLE_NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS

buf = bytearray()
for name in ("Boot0000", "Boot0001", "Boot0002", "Boot0003", "Boot0004", "BootOrder"):
    value = (captures / f"{name}.bin").read_bytes()
    name_utf16 = (name + "\0").encode("utf-16-le")
    buf.extend(struct.pack("<I", len(name_utf16)))
    buf.extend(name_utf16)
    buf.extend(efi_global_guid)
    buf.extend(struct.pack("<II", attrs, len(value)))
    buf.extend(value)
out.write_bytes(buf)
EOF

    rm -f "$dir/later-boot.qcow2"
    (cd "$dir" && qemu-img create -q -f qcow2 -b "$image" -F qcow2 later-boot.qcow2)
    guestfish -a "$dir/later-boot.qcow2" -i upload "$nvvars" /boot/efi/NvVars
    rm -f "$nvvars"
    trap - EXIT
    echo "$dir/later-boot.qcow2 ready"

    # Also create an overlay with an empty NvVars store so tests verify that its presence alone does not disable fallback.
    rm -f "$dir/empty-nvvars.qcow2"
    (cd "$dir" && qemu-img create -q -f qcow2 -b "$image" -F qcow2 empty-nvvars.qcow2)
    guestfish -a "$dir/empty-nvvars.qcow2" -i touch /boot/efi/NvVars
    echo "$dir/empty-nvvars.qcow2 ready"
}

# Build one versioned upstream EDK2 OVMF fixture from fully pinned source and toolchain inputs.
ensure_versioned_ovmf_fixture() {
    local edk2_version="$1"
    local edk2_commit="$2"
    local ubuntu_snapshot="$3"
    local debian_patch_version="$4"
    local debian_patch_sha256="$5"
    local expected_firmware_sha256="$6"
    local build_with_secure_boot="$7"
    local expected_enrolled_sha256="$8"
    local fixture_suffix="${edk2_version#edk2-stable}"

    if [[ "$build_with_secure_boot" != "true" && "$build_with_secure_boot" != "false" ]]; then
        echo "invalid secure_boot setting for '$edk2_version'; expected true or false" >&2
        exit 1
    fi

    # Keep fixture directory names stable and reject unsupported release identifiers.
    if [[ "$fixture_suffix" == "$edk2_version" || ! "$fixture_suffix" =~ ^[0-9]{6}$ ]]; then
        echo "invalid edk2 version '$edk2_version'; expected the form edk2-stableYYYYMM" >&2
        exit 1
    fi

    # A Secure Boot build is a separate fixture of the same edk2 version; OVMF.fd is its setup-mode firmware and OVMF.ms.fd the key-enrolled one.
    local secure_boot_enable=FALSE
    if [[ "$build_with_secure_boot" == "true" ]]; then
        fixture_suffix+="-secure-boot"
        secure_boot_enable=TRUE
    fi

    local out_dir="$here/fixtures/upstream-edk2-${fixture_suffix}"
    local out="$out_dir/OVMF-${edk2_version}.fd"
    local enrolled_out="$out_dir/OVMF-${edk2_version}.ms.fd"
    local version_marker="$out_dir/.edk2-version"
    local build_input_sha256

    # Rebuild when Dockerfile changes alter any part of the reproducible build recipe.
    build_input_sha256="$(sha256sum "$here/Dockerfile.edk2-ovmf-build" | awk '{print $1}')"

    # Reuse a versioned firmware artifact only when every recorded input and output digest still matches.
    if [[ -f "$out" ]] && [[ -f "$version_marker" ]] \
        && [[ "$(awk -F= '$1 == "edk2_version" { print $2 }' "$version_marker")" == "$edk2_version" ]] \
        && [[ "$(awk -F= '$1 == "edk2_commit" { print $2 }' "$version_marker")" == "$edk2_commit" ]] \
        && [[ "$(awk -F= '$1 == "ubuntu_snapshot" { print $2 }' "$version_marker")" == "$ubuntu_snapshot" ]] \
        && [[ "$(awk -F= '$1 == "debian_patch_version" { print $2 }' "$version_marker")" == "$debian_patch_version" ]] \
        && [[ "$(awk -F= '$1 == "debian_patch_sha256" { print $2 }' "$version_marker")" == "$debian_patch_sha256" ]] \
        && [[ "$(awk -F= '$1 == "build_input_sha256" { print $2 }' "$version_marker")" == "$build_input_sha256" ]] \
        && [[ "$(awk -F= '$1 == "secure_boot" { print $2 }' "$version_marker")" == "$build_with_secure_boot" ]] \
        && [[ "$(awk -F= '$1 == "firmware_sha256" { print $2 }' "$version_marker")" == "$expected_firmware_sha256" ]] \
        && [[ "$(sha256sum "$out" | awk '{print $1}')" == "$expected_firmware_sha256" ]] \
        && { [[ "$build_with_secure_boot" != "true" ]] || { [[ -f "$enrolled_out" ]] && [[ "$(sha256sum "$enrolled_out" | awk '{print $1}')" == "$expected_enrolled_sha256" ]]; }; }; then
        echo "$out already present and matches validated build inputs"
        return 0
    fi

    if ! command -v docker > /dev/null; then
        echo "Docker is required to build $edk2_version; install it before running $0" >&2
        exit 1
    fi

    mkdir -p "$out_dir"
    local image_tag="tdx-measure-edk2-ovmf:${fixture_suffix}"

    # Pass every version-specific pin to the shared Dockerfile rather than relying on mutable defaults.
    docker build \
        --build-arg "EDK2_VERSION=${edk2_version}" \
        --build-arg "EDK2_COMMIT=${edk2_commit}" \
        --build-arg "UBUNTU_SNAPSHOT=${ubuntu_snapshot}" \
        --build-arg "DEBIAN_PATCH_VERSION=${debian_patch_version}" \
        --build-arg "DEBIAN_PATCH_SHA256=${debian_patch_sha256}" \
        --build-arg "SECURE_BOOT_ENABLE=${secure_boot_enable}" \
        --tag "$image_tag" \
        --file "$here/Dockerfile.edk2-ovmf-build" \
        "$repo"

    # Extract to a temporary directory and verify all digests before publishing files into the fixture directory.
    local tmp_out
    tmp_out="$(mktemp -d)"
    trap 'rm -rf "$tmp_out"' EXIT
    docker run --rm --user "$(id -u):$(id -g)" --volume "$tmp_out:/output" "$image_tag"

    # Ensure the newly built firmware is byte-for-byte identical to the accepted fixture artifact.
    local firmware_sha256
    firmware_sha256="$(sha256sum "$tmp_out/OVMF.fd" | awk '{print $1}')"
    if [[ "$firmware_sha256" != "$expected_firmware_sha256" ]]; then
        echo "$out sha256 mismatch: got $firmware_sha256, expected $expected_firmware_sha256" >&2
        exit 1
    fi

    # Verify the enrolled image separately because the rejection test uses it instead of the setup-mode image.
    if [[ "$build_with_secure_boot" == "true" ]]; then
        local enrolled_sha256
        enrolled_sha256="$(sha256sum "$tmp_out/OVMF.ms.fd" | awk '{print $1}')"
        if [[ "$enrolled_sha256" != "$expected_enrolled_sha256" ]]; then
            echo "$enrolled_out sha256 mismatch: got $enrolled_sha256, expected $expected_enrolled_sha256" >&2
            exit 1
        fi
    fi

    # Install the images only after all required digests match so a mismatch cannot leave a mixed pair.
    mv -f "$tmp_out/OVMF.fd" "$out"
    if [[ "$build_with_secure_boot" == "true" ]]; then
        mv -f "$tmp_out/OVMF.ms.fd" "$enrolled_out"
    fi
    trap - EXIT
    rm -rf "$tmp_out"

    # Record the complete verified identity required to reuse this generated artifact safely.
    {
        echo "edk2_version=$edk2_version"
        echo "edk2_commit=$edk2_commit"
        echo "ubuntu_snapshot=$ubuntu_snapshot"
        echo "debian_patch_version=$debian_patch_version"
        echo "debian_patch_sha256=$debian_patch_sha256"
        echo "build_input_sha256=$build_input_sha256"
        echo "secure_boot=$build_with_secure_boot"
        echo "firmware_sha256=$firmware_sha256"
    } > "$version_marker"
    echo "$out ready (built from $edk2_version, sha256=$firmware_sha256)"
}

# Download the shared firmware and the fixture-specific inputs before building every independently versioned upstream fixture.
if [[ "$mode" == "all" || "$mode" == "--download-only" ]]; then
    ensure_shared_ovmf_fixtures
    ensure_tdvf_before_202411_inputs
fi
if [[ "$mode" == "all" || "$mode" == "--build-only" ]]; then
    versioned_builds='[
        {
            "edk2_version": "edk2-stable202502",
            "edk2_commit": "fbe0805b2091393406952e84724188f8c1941837",
            "ubuntu_snapshot": "20260903T000000Z",
            "debian_patch_version": "2025.11-3ubuntu7",
            "debian_patch_sha256": "543fb34c9be9b4a2846dc76d59657f7d47469bf42adf6e0801c95714791b9cfe",
            "secure_boot": false,
            "expected_firmware_sha256": "b3a9f412e59dbaa4d183dbf270ffe9b4199c4c5d18530f581949825d22576f04",
            "expected_enrolled_sha256": ""
        },
        {
            "edk2_version": "edk2-stable202505",
            "edk2_commit": "6951dfe7d59d144a3a980bd7eda699db2d8554ac",
            "ubuntu_snapshot": "20260903T000000Z",
            "debian_patch_version": "2025.11-3ubuntu7",
            "debian_patch_sha256": "543fb34c9be9b4a2846dc76d59657f7d47469bf42adf6e0801c95714791b9cfe",
            "secure_boot": false,
            "expected_firmware_sha256": "1bb4c8406bc3311c7216930507d54c40085a351ffe5244698993b7f303448889",
            "expected_enrolled_sha256": ""
        },
        {
            "edk2_version": "edk2-stable202511",
            "edk2_commit": "46548b1adac82211d8d11da12dd914f41e7aa775",
            "ubuntu_snapshot": "20260903T000000Z",
            "debian_patch_version": "2025.11-3ubuntu7",
            "debian_patch_sha256": "543fb34c9be9b4a2846dc76d59657f7d47469bf42adf6e0801c95714791b9cfe",
            "secure_boot": false,
            "expected_firmware_sha256": "47b9df8e3bab0e5c5e940351013a597b11633a4af042da668b21abf829785772",
            "expected_enrolled_sha256": ""
        },
        {
            "edk2_version": "edk2-stable202511",
            "edk2_commit": "46548b1adac82211d8d11da12dd914f41e7aa775",
            "ubuntu_snapshot": "20260903T000000Z",
            "debian_patch_version": "2025.11-3ubuntu7",
            "debian_patch_sha256": "543fb34c9be9b4a2846dc76d59657f7d47469bf42adf6e0801c95714791b9cfe",
            "secure_boot": true,
            "expected_firmware_sha256": "17dd7c5a1c129e1f480b3b5b540df6324b3b888d4419ed2b6ec24d8636f70848",
            "expected_enrolled_sha256": "bc635804f2ebe3d66ecbbdec5907eab68437dffd92657a313f0eeaf2d324b6d3"
        }
    ]'

    # Extract each named build input in the argument order consumed by the build function.
    while read -r edk2_version edk2_commit ubuntu_snapshot debian_patch_version debian_patch_sha256 expected_firmware_sha256 build_with_secure_boot expected_enrolled_sha256; do
        ensure_versioned_ovmf_fixture "$edk2_version" "$edk2_commit" "$ubuntu_snapshot" "$debian_patch_version" "$debian_patch_sha256" "$expected_firmware_sha256" "$build_with_secure_boot" "$expected_enrolled_sha256"
    done < <(jq -r '.[] | [.edk2_version, .edk2_commit, .ubuntu_snapshot, .debian_patch_version, .debian_patch_sha256, .expected_firmware_sha256, .secure_boot, .expected_enrolled_sha256] | @tsv' <<< "$versioned_builds")
fi
if [[ "$mode" == "--shim-fallback" ]]; then
    ensure_shim_fallback_inputs
fi
