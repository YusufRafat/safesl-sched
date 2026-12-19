ARCH := $(shell uname -m)
BPF_ARCH := x86

ifeq ($(ARCH),aarch64)
    BPF_ARCH := arm64
endif

CFLAGS := -O2
BPF_CFLAGS := -target bpf -D__TARGET_ARCH_$(BPF_ARCH) -O2 -g \
    -I/usr/include/$(shell gcc -print-multiarch)

extractor: src/main.c src/shared.h extractor.skel.h
	gcc $(CFLAGS) -I. src/main.c -o extractor $(shell pkg-config --libs libbpf)

extractor.bpf.o: src/extractor.bpf.c vmlinux.h src/shared.h
	clang $(BPF_CFLAGS) -I. -c src/extractor.bpf.c -o extractor.bpf.o

extractor.skel.h: extractor.bpf.o
	bpftool gen skeleton extractor.bpf.o > extractor.skel.h

clean:
	rm -f extractor extractor.bpf.o extractor.skel.h

.PHONY: clean
