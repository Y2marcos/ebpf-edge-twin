################################################################################
#
# edge-agent
#
################################################################################

EDGE_AGENT_VERSION = 0.1.0
EDGE_AGENT_SITE = $(call github,Y2marcos,ebpf-edge-twin,v$(EDGE_AGENT_VERSION))
EDGE_AGENT_LICENSE = MIT, MIT or GPL-2.0 (eBPF programs)
EDGE_AGENT_LICENSE_FILES = LICENSE
# A source tarball made from a local checkout (EDGE_AGENT_SITE=file://...,
# as scripts/buildroot-image.sh does) has no fixed hash.
ifneq ($(filter file://%,$(EDGE_AGENT_SITE)),)
BR_NO_CHECK_HASH_FOR += edge-agent-$(EDGE_AGENT_VERSION).tar.gz
endif
# Build the agent crate of the workspace (vendored crates come from the
# workspace Cargo.lock).
EDGE_AGENT_SUBDIR = crates/edge-agent

# The eBPF object needs nightly Rust and bpf-linker: take it from the release
# tarball, or from BR2_PACKAGE_EDGE_AGENT_PROBES_FILE.
ifeq ($(BR2_aarch64),y)
EDGE_AGENT_ARCH = aarch64
else
EDGE_AGENT_ARCH = x86_64
endif
EDGE_AGENT_PROBES_FILE = $(call qstrip,$(BR2_PACKAGE_EDGE_AGENT_PROBES_FILE))

ifeq ($(EDGE_AGENT_PROBES_FILE),)
EDGE_AGENT_RELEASE = edge-twin-$(EDGE_AGENT_VERSION)-$(EDGE_AGENT_ARCH)-linux-gnu
EDGE_AGENT_EXTRA_DOWNLOADS = \
	https://github.com/Y2marcos/ebpf-edge-twin/releases/download/v$(EDGE_AGENT_VERSION)/$(EDGE_AGENT_RELEASE).tar.gz
define EDGE_AGENT_INSTALL_PROBES
	mkdir -p $(@D)/release
	tar -xzf $(EDGE_AGENT_DL_DIR)/$(EDGE_AGENT_RELEASE).tar.gz -C $(@D)/release
	$(INSTALL) -D -m 0644 $(@D)/release/$(EDGE_AGENT_RELEASE)/lib/edge-agent/edge-probes \
		$(TARGET_DIR)/usr/lib/edge-agent/edge-probes
endef
else
define EDGE_AGENT_INSTALL_PROBES
	$(INSTALL) -D -m 0644 $(EDGE_AGENT_PROBES_FILE) $(TARGET_DIR)/usr/lib/edge-agent/edge-probes
endef
endif

define EDGE_AGENT_INSTALL_CONFIG
	$(INSTALL) -D -m 0644 $(@D)/deploy/agent.toml $(TARGET_DIR)/etc/edge-agent/agent.toml
endef
EDGE_AGENT_POST_INSTALL_TARGET_HOOKS += EDGE_AGENT_INSTALL_PROBES EDGE_AGENT_INSTALL_CONFIG

define EDGE_AGENT_INSTALL_INIT_SYSTEMD
	$(INSTALL) -D -m 0644 $(@D)/deploy/systemd/edge-agent.service \
		$(TARGET_DIR)/usr/lib/systemd/system/edge-agent.service
endef

$(eval $(cargo-package))
