SUMMARY = "eBPF edge gateway agent (built from source)"
DESCRIPTION = "Builds the agent from source with meta-rust-bin. The eBPF object \
needs nightly Rust and bpf-linker, which Yocto does not provide, so it comes \
from the release tarball of the same version."
HOMEPAGE = "https://github.com/Y2marcos/ebpf-edge-twin"
LICENSE = "MIT & (MIT | GPL-2.0-only)"
LIC_FILES_CHKSUM = "file://LICENSE;md5=68a32fca84330208e936f9712c3d92bd"

EDGE_VERSION = "0.1.0"
PV = "${EDGE_VERSION}+git"
SRCREV = "${AUTOREV}"
EDGE_ARCH = "${@'aarch64' if d.getVar('TARGET_ARCH') == 'aarch64' else 'x86_64'}"
EDGE_DIR = "edge-twin-${EDGE_VERSION}-${EDGE_ARCH}-linux-gnu"

SRC_URI = "git://github.com/Y2marcos/ebpf-edge-twin.git;protocol=https;branch=main \
           https://github.com/Y2marcos/ebpf-edge-twin/releases/download/v${EDGE_VERSION}/${EDGE_DIR}.tar.gz;name=${EDGE_ARCH};subdir=release"
SRC_URI[aarch64.sha256sum] = "0000000000000000000000000000000000000000000000000000000000000000"
SRC_URI[x86_64.sha256sum] = "0000000000000000000000000000000000000000000000000000000000000000"

S = "${WORKDIR}/git"
COMPATIBLE_HOST = "(aarch64|x86_64).*-linux"

inherit cargo_bin systemd

# meta-rust-bin lets cargo fetch crates during do_compile.
do_compile[network] = "1"
EXTRA_CARGO_FLAGS = "--locked -p edge-agent"

SYSTEMD_SERVICE:${PN} = "edge-agent.service"
SYSTEMD_AUTO_ENABLE = "enable"

do_install:append() {
    rm -f ${D}${bindir}/edge-store
    install -D -m 0644 ${WORKDIR}/release/${EDGE_DIR}/lib/edge-agent/edge-probes ${D}${prefix}/lib/edge-agent/edge-probes
    install -D -m 0644 ${S}/deploy/agent.toml ${D}${sysconfdir}/edge-agent/agent.toml
    install -D -m 0644 ${S}/deploy/systemd/edge-agent.service ${D}${systemd_system_unitdir}/edge-agent.service
}

FILES:${PN} += "${prefix}/lib/edge-agent"
CONFFILES:${PN} = "${sysconfdir}/edge-agent/agent.toml"
INSANE_SKIP:${PN} += "arch"
