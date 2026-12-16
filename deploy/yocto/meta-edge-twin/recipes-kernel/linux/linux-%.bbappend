# Kernel options the eBPF probes need: BTF, BPF syscall and JIT, TC
# classifiers (clsact), BTF tracepoints, CAN and vcan. Applies to any kernel
# recipe that supports configuration fragments (linux-yocto, linux-raspberrypi,
# linux-imx with kernel-yocto). Set EDGE_TWIN_KERNEL_FRAGMENT = "0" to skip.
FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
EDGE_TWIN_KERNEL_FRAGMENT ??= "1"
SRC_URI:append = "${@' file://edge-bpf.cfg' if d.getVar('EDGE_TWIN_KERNEL_FRAGMENT') == '1' else ''}"
# BTF generation runs pahole during the kernel build (pahole-native comes
# from meta-oe).
DEPENDS:append = "${@' pahole-native' if d.getVar('EDGE_TWIN_KERNEL_FRAGMENT') == '1' else ''}"
