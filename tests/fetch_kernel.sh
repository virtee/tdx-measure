#!/usr/bin/env bash
# Ensure the direct-boot kernel fixture of tests/direct_boot_rtmr1.rs is present.
#
# Usage: tests/fetch_kernel.sh
#   Download Ubuntu's signed linux-image-6.17.0-40-generic package from a permanent Launchpad librarian URL and verify its pinned digest.
#   Extract vmlinuz to tests/fixtures/direct-boot-kernel/vmlinuz and verify the kernel's pinned digest.
#
# Idempotent: skips the download when the kernel is present with the pinned digest.

set -euo pipefail

# Resolve the fixture path relative to the script so it works from any directory.
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="$here/fixtures/direct-boot-kernel/vmlinuz"

# Pin the package to verify it before extraction and the kernel to verify the fixture independently.
deb_url=https://launchpadlibrarian.net/866077308/linux-image-6.17.0-40-generic_6.17.0-40.40_amd64.deb
deb_sha256=3d1cf651f39dc29412afbb33561136bebd6669421ac8b2fa420cad541fd6238d
kernel_sha256=745a5057e6dbccee61f5dc0bf527381280db707d76b166ccfcd68e1db5a732db

# Skip the download only if the existing fixture matches the pinned kernel digest.
if [[ -f "$out" ]] && [[ "$(sha256sum "$out" | awk '{print $1}')" == "$kernel_sha256" ]]; then
    echo "$out already present and matches expected sha256"
    exit 0
fi

# Stage both the download and extraction on the destination filesystem for an atomic rename.
out_dir="$(dirname "$out")"
mkdir -p "$out_dir"
tmp_dir="$(mktemp -d "$out_dir/.fetch-kernel.XXXXXXXXXX")"

# Clean up the staging directory on exit, including when a check fails.
trap 'rm -rf "$tmp_dir"' EXIT
tmp_deb="$tmp_dir/kernel.deb"
extract_dir="$tmp_dir/extracted"

# Verify the downloaded package before unpacking it.
wget --no-verbose "$deb_url" -O "$tmp_deb"
actual="$(sha256sum "$tmp_deb" | awk '{print $1}')"
if [[ "$actual" != "$deb_sha256" ]]; then
    echo "kernel package sha256 mismatch: got $actual, expected $deb_sha256" >&2
    exit 1
fi
dpkg-deb -x "$tmp_deb" "$extract_dir"
kernel="$extract_dir/boot/vmlinuz-6.17.0-40-generic"

# Move the kernel into place only after its digest matches so readers never see a partially copied fixture.
actual="$(sha256sum "$kernel" | awk '{print $1}')"
if [[ "$actual" != "$kernel_sha256" ]]; then
    echo "vmlinuz sha256 mismatch: got $actual, expected $kernel_sha256" >&2
    exit 1
fi
mv -T -- "$kernel" "$out"
echo "$out ready (sha256=$kernel_sha256)"
