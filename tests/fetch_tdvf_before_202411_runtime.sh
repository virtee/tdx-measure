#!/usr/bin/env bash
# Prepare the inputs of the tdvf-before-202411 fixture that are not committed.
#
# Usage: tests/fetch_tdvf_before_202411_runtime.sh
#   Download the guest kernel that the capture booted from its pinned Ubuntu package to tests/fixtures/tdvf-before-202411/ and verify its digest.
#   Download the guest initrd that the capture booted from its pinned Ubuntu cloud image release and verify its digest.
#
# Requires wget and dpkg-deb.
# The fixture firmware comes from tests/fetch_ovmf.sh.
# Idempotent: reuses the kernel and initrd when their digests match.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fixture="$here/fixtures/tdvf-before-202411"

[[ $# -eq 0 ]] || { echo "usage: $0" >&2; exit 1; }

# Stage downloads next to the destination so a file only appears once its digest matches.
tmp="$(mktemp -d "$fixture/.fetch.XXXXXXXXXX")"
trap 'rm -rf "$tmp"' EXIT

# Download url to out and verify sha256, taking member out of the Debian package when given.
fetch() {
    local url="$1" sha256="$2" out="$3" member="${4:-}"
    if [[ -f "$out" ]] && [[ "$(sha256sum "$out" | awk '{print $1}')" == "$sha256" ]]; then
        echo "$out already present and matches expected sha256"
        return 0
    fi
    local file="$tmp/download"
    wget -q "$url" -O "$file" || { echo "failed to download $url" >&2; exit 1; }
    if [[ -n "$member" ]]; then
        dpkg-deb -x "$file" "$tmp/extracted"
        file="$tmp/extracted/$member"
    fi
    local actual
    actual="$(sha256sum "$file" | awk '{print $1}')"
    if [[ "$actual" != "$sha256" ]]; then
        echo "$(basename "$out") sha256 mismatch: got $actual, expected $sha256" >&2
        exit 1
    fi
    # The kernel package installs vmlinuz readable by root only.
    chmod 0644 "$file"
    mv -T -- "$file" "$out"
    echo "$out ready (sha256=$sha256)"
}

# The Launchpad librarian URL of the Ubuntu 26.04 linux-image-7.0.0-38-generic 7.0.0-38.38 package stays valid after the archive supersedes it.
fetch https://launchpadlibrarian.net/876144719/linux-image-7.0.0-38-generic_7.0.0-38.38_amd64.deb \
    9f55ef7253055a9cf68f8a04323c93dead2fca617386d842fbde9ca7b178b27e \
    "$fixture/vmlinuz-7.0.0-38-generic" \
    boot/vmlinuz-7.0.0-38-generic

# The initrd exists only inside the guest image; Ubuntu publishes it with each cloud image release in unpacked/.
# cloud-images.ubuntu.com keeps a dated release only for a limited time, so once release-20261016 is gone the fixture has to be captured again.
fetch https://cloud-images.ubuntu.com/releases/resolute/release-20261016/unpacked/ubuntu-26.04-server-cloudimg-amd64-initrd-generic \
    3c74ee3cb4b9fbaa7ae05ca812b9325d385f56b8f3f6fd4ab983aa603df4590d \
    "$fixture/initrd.img-7.0.0-38-generic"
