CLANG ?= clang
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I. -Wall -Werror -Wno-missing-declarations

all: airlock_lsm.bpf.o

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > /tmp/airlock_vmlinux.h && mv /tmp/airlock_vmlinux.h $@

airlock_lsm.bpf.o: airlock_lsm.bpf.c vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

clean:
	rm -f *.o *.skel.h vmlinux.h
