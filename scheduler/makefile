CC := clang
HOST_CC := gcc
BPF_TARGET := bpf
BPF_ARCH := x86

LIBBPF_PREFIX := /usr/local
LIBBPF_INC := $(LIBBPF_PREFIX)/include
LIBBPF_LIB := $(LIBBPF_PREFIX)/lib

BPF_C := safesl_sched.bpf.c
BPF_O := safesl_sched.bpf.o
SKEL_H := safesl_sched.skel.h
LOADER_C := safesl_loader.c
LOADER := safesl_loader
DEPS := $(wildcard vmlinux.h sched_model.h src/sched_model.h)

.PHONY: all clean

all: $(LOADER)

$(BPF_O): $(BPF_C) $(DEPS)
	$(CC) -g -O2 -target $(BPF_TARGET) -D__TARGET_ARCH_$(BPF_ARCH) \
		-Wno-missing-declarations \
		-I$(LIBBPF_INC) -I. -Isrc -c $< -o $@

$(SKEL_H): $(BPF_O)
	bpftool gen skeleton $< > $@

$(LOADER): $(LOADER_C) $(SKEL_H)
	$(HOST_CC) -O2 -Wall -Wextra -I$(LIBBPF_INC) -I. $< \
		-L$(LIBBPF_LIB) -Wl,-rpath,$(LIBBPF_LIB) \
		-lbpf -lelf -lz -o $@

clean:
	rm -f $(BPF_O) $(SKEL_H) $(LOADER)