# CredGuard build.
#   make            - build the agent (bpf object, skeleton, daemon) and tools
#   make test       - build and run the C unit tests (no root, no kernel needed)
#   make tools      - build the benchmark client and attack helpers
#   make vmlinux    - regenerate bpf/vmlinux.h from the running kernel
#   make clean      - remove build artifacts
CLANG   ?= clang
CC      ?= gcc
BPFTOOL ?= bpftool

ARCH := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')

BPF_SRC := bpf/credguard.bpf.c
BPF_OBJ := build/credguard.bpf.o
SKEL    := build/credguard.skel.h
LIB_SRC := src/classify.c src/config.c src/fileid.c src/json.c
LIB_HDR := src/credguard.h src/classify.h src/config.h src/fileid.h src/json.h
APP     := build/credguard

CFLAGS  := -g -O2 -Wall -Wextra -Wno-unused-parameter
BPF_CFLAGS := -g -O2 -Wall -target bpf -D__TARGET_ARCH_$(ARCH) -Ibpf -Isrc

TESTS   := build/test_classify build/test_config build/test_misc

.PHONY: all clean vmlinux tools test
all: $(APP) tools

tools: build/imds_bench build/memread

build/imds_bench: tools/imds_bench.c | build
	$(CC) $(CFLAGS) $< -o $@

build/memread: tools/memread.c | build
	$(CC) $(CFLAGS) $< -o $@

# Regenerate kernel type definitions from the running kernel (run after moving
# to a new machine or kernel, e.g. WSL -> Arch Linux).
vmlinux:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

build:
	mkdir -p build

$(BPF_OBJ): $(BPF_SRC) bpf/vmlinux.h src/credguard.h | build
	$(CLANG) $(BPF_CFLAGS) -c $(BPF_SRC) -o $@

$(SKEL): $(BPF_OBJ)
	$(BPFTOOL) gen skeleton $(BPF_OBJ) > $@

$(APP): src/credguard.c $(LIB_SRC) $(LIB_HDR) $(SKEL) | build
	$(CC) $(CFLAGS) -Ibuild -Isrc src/credguard.c $(LIB_SRC) -o $@ -lbpf -lelf -lz

# Unit tests link only the pure-C modules: no BPF, no root.
build/test_%: tests/test_%.c tests/minitest.h $(LIB_SRC) $(LIB_HDR) | build
	$(CC) $(CFLAGS) -Isrc -Itests $< $(LIB_SRC) -o $@

test: $(TESTS)
	@fail=0; for t in $(TESTS); do ./$$t || fail=1; done; \
	python3 -m unittest -q aws/correlator/test_correlate.py 2>&1 | tail -1 | sed 's/^/correlator     /' ; \
	python3 -m unittest -q aws/correlator/test_correlate.py >/dev/null 2>&1 || fail=1; \
	if [ $$fail = 0 ]; then echo "ALL UNIT TESTS PASSED"; else echo "UNIT TESTS FAILED"; exit 1; fi

clean:
	rm -rf build
