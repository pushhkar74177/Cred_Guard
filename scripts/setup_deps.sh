#!/usr/bin/env bash
# Install the build + runtime dependencies for CredGuard. Run once, as root.
# Supports Arch Linux (pacman) and Debian/Ubuntu/Kali (apt).
set -e
if command -v pacman >/dev/null; then
	pacman -S --needed --noconfirm base-devel clang llvm libbpf bpf libelf iproute2 curl python gdb
elif command -v apt-get >/dev/null; then
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq
	apt-get install -y clang llvm libbpf-dev bpftool libelf-dev zlib1g-dev \
		gcc make pkg-config iproute2 curl python3 gdb
else
	echo "unsupported package manager: install clang, llvm, libbpf, bpftool, libelf, iproute2, curl, python3"
	exit 1
fi
echo
echo "Dependencies installed. Kernel checks:"
ls -l /sys/kernel/btf/vmlinux && echo "BTF present - good."
grep -qw bpf /sys/kernel/security/lsm && echo "BPF LSM active - good." \
	|| echo "BPF LSM NOT active: add 'bpf' to the lsm= boot parameter (README), or the agent uses its fallback."
