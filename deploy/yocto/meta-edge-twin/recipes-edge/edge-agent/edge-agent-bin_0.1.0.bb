SUMMARY = "eBPF edge gateway agent (prebuilt release)"
DESCRIPTION = "Captures SocketCAN traffic, kernel packet drops and out-of-policy \
syscalls with eBPF, keeps them in a flash-safe WAL and streams them to the \
edge-twin event store. Installs the release tarball built by CI: the agent \
binary (glibc 2.31 or newer) and the eBPF object for the target architecture."
HOMEPAGE = "https://github.com/Y2marcos/ebpf-edge-twin"
LICENSE = "MIT & (MIT | GPL-2.0-only)"
LIC_FILES_CHKSUM = "file://LICENSE;md5=68a32fca84330208e936f9712c3d92bd"

COMPATIBLE_HOST = "(aarch64|x86_64).*-linux"
EDGE_ARCH = "${@'aarch64' if d.getVar('TARGET_ARCH') == 'aarch64' else 'x86_64'}"
EDGE_DIR = "edge-twin-${PV}-${EDGE_ARCH}-linux-gnu"

SRC_URI = "https://github.com/Y2marcos/ebpf-edge-twin/releases/download/v${PV}/${EDGE_DIR}.tar.gz;name=${EDGE_ARCH}"
# Fill in from SHA256SUMS of the release.
SRC_URI[aarch64.sha256sum] = "0000000000000000000000000000000000000000000000000000000000000000"
SRC_URI[x86_64.sha256sum] = "0000000000000000000000000000000000000000000000000000000000000000"

S = "${WORKDIR}/${EDGE_DIR}"

inherit systemd

SYSTEMD_SERVICE:${PN} = "edge-agent.service"
SYSTEMD_AUTO_ENABLE = "enable"

do_configure[noexec] = "1"
do_compile[noexec] = "1"

do_install() {
    install -D -m 0755 ${S}/bin/edge-agent ${D}${bindir}/edge-agent
    # The agent's default probe path is /usr/lib/edge-agent/edge-probes on every multilib layout.
    install -D -m 0644 ${S}/lib/edge-agent/edge-probes ${D}${prefix}/lib/edge-agent/edge-probes
    install -D -m 0644 ${S}/etc/edge-agent/agent.toml ${D}${sysconfdir}/edge-agent/agent.toml
    install -D -m 0644 ${S}/systemd/edge-agent.service ${D}${systemd_system_unitdir}/edge-agent.service
}

FILES:${PN} += "${prefix}/lib/edge-agent"
CONFFILES:${PN} = "${sysconfdir}/edge-agent/agent.toml"
RPROVIDES:${PN} = "edge-agent"
RCONFLICTS:${PN} = "edge-agent"
# Prebuilt and stripped; the eBPF object is BPF bytecode, not a target ELF.
INSANE_SKIP:${PN} += "already-stripped arch ldflags buildpaths"
