#!/usr/bin/env bash
# Build a Yocto (Poky scarthgap) core-image-minimal for qemuarm64 with
# meta-edge-twin: the edge-agent-bin recipe and the kernel options for the
# eBPF probes.
#
#   TARBALL=dist/edge-twin-0.1.0-aarch64-linux-gnu.tar.gz scripts/yocto-image.sh
#
# TARBALL is the aarch64 release tarball (scripts/build-release.sh), used in
# place of the GitHub release download. Poky and meta-openembedded are cloned
# into build/. Uses the Yocto Project's public sstate mirror and hash
# equivalence server, so most of the build is downloaded. The image ends up in
# build/yocto-qemuarm64/tmp/deploy/images/qemuarm64; test it with
# scripts/image-test.sh yocto <that directory>.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
BRANCH=${YOCTO_BRANCH:-scarthgap}
BUILD=${BUILD:-$ROOT/build}
TARBALL=$(realpath "${TARBALL:?path to the aarch64 release tarball}")

[ -d "$BUILD/poky" ] || git clone --depth 1 -b "$BRANCH" https://github.com/yoctoproject/poky "$BUILD/poky"
[ -d "$BUILD/meta-openembedded" ] || git clone --depth 1 -b "$BRANCH" https://github.com/openembedded/meta-openembedded "$BUILD/meta-openembedded"

# CI-only layer: the boot-time test hook (inert unless the kernel command
# line has edgetest=), kept out of meta-edge-twin.
CI_LAYER=$BUILD/meta-edge-twin-ci
mkdir -p "$CI_LAYER/conf" "$CI_LAYER/recipes-test/edge-twin-test/files"
cat > "$CI_LAYER/conf/layer.conf" <<'CONF'
BBPATH .= ":${LAYERDIR}"
BBFILES += "${LAYERDIR}/recipes-*/*/*.bb"
BBFILE_COLLECTIONS += "edge-twin-ci"
BBFILE_PATTERN_edge-twin-ci = "^${LAYERDIR}/"
BBFILE_PRIORITY_edge-twin-ci = "8"
LAYERSERIES_COMPAT_edge-twin-ci = "scarthgap"
CONF
install -m 0755 scripts/image-test-guest.sh "$CI_LAYER/recipes-test/edge-twin-test/files/edgetest"
cat > "$CI_LAYER/recipes-test/edge-twin-test/edge-twin-test.bb" <<'RECIPE'
SUMMARY = "Boot-time test of the edge-twin gateway image (CI only)"
LICENSE = "MIT"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/MIT;md5=0835ade698e0bcf8506ecda2f7b4f302"
SRC_URI = "file://edgetest"
S = "${WORKDIR}"
inherit update-rc.d allarch
INITSCRIPT_NAME = "edgetest"
INITSCRIPT_PARAMS = "start 99 5 ."
do_install() {
    install -D -m 0755 ${WORKDIR}/edgetest ${D}${sysconfdir}/init.d/edgetest
}
RDEPENDS:${PN} = "edge-agent-bin iproute2 can-utils"
RECIPE

cd "$BUILD/poky"
set +u
# shellcheck disable=SC1091
source oe-init-build-env "$BUILD/yocto-qemuarm64" > /dev/null
set -u
for layer in "$BUILD/meta-openembedded/meta-oe" "$ROOT/deploy/yocto/meta-edge-twin" "$CI_LAYER"; do
  bitbake-layers show-layers | grep -q "$layer" || bitbake-layers add-layer "$layer"
done

cat > conf/auto.conf <<CONF
MACHINE = "qemuarm64"
IMAGE_FSTYPES = "ext4"
IMAGE_INSTALL:append = " edge-agent-bin edge-twin-test"
# The release tarball from this checkout instead of the GitHub release.
SRC_URI:pn-edge-agent-bin = "file://$TARBALL"
INHERIT += "rm_work"
BB_SIGNATURE_HANDLER = "OEEquivHash"
BB_HASHSERVE = "auto"
BB_HASHSERVE_UPSTREAM = "wss://hashserv.yoctoproject.org/ws"
SSTATE_MIRRORS ?= "file://.* http://sstate.yoctoproject.org/all/PATH;downloadfilename=PATH"
CONF

bitbake core-image-minimal
ls -la tmp/deploy/images/qemuarm64/ | grep -E 'Image|ext4'
