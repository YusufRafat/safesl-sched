CLANG ?= clang
CC ?= gcc
BPFTOOL ?= bpftool

ARCH := $(shell uname -m)
BPF_ARCH := x86

ifeq ($(ARCH),aarch64)
    BPF_ARCH := arm64
endif

CFLAGS := -g -O2
BPF_CFLAGS := -target bpf -D__TARGET_ARCH_$(BPF_ARCH) -O2 -g \
    -I/usr/include/$(shell $(CC) -print-multiarch)

LIBBPF_CFLAGS := $(shell pkg-config --cflags libbpf)
LIBBPF_LIBS := $(shell pkg-config --libs libbpf)

all: extractor

extractor.bpf.o: src/extractor.bpf.c vmlinux.h src/shared.h
	$(CLANG) $(BPF_CFLAGS) \
		-I. -Isrc \
		-c src/extractor.bpf.c \
		-o extractor.bpf.o

extractor.skel.h: extractor.bpf.o
	$(BPFTOOL) gen skeleton extractor.bpf.o > extractor.skel.h

extractor: src/main.c src/shared.h extractor.skel.h
	$(CC) $(CFLAGS) \
		-I. -Isrc \
		$(LIBBPF_CFLAGS) \
		src/main.c \
		-o extractor \
		$(LIBBPF_LIBS)
clean:
	rm -f extractor extractor.bpf.o extractor.skel.h

.PHONY: all clean
