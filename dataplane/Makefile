.PHONY: build clean

# Detect if docker is available
DOCKER := $(shell command -v docker 2> /dev/null)

build:
	@if [ -n "$(DOCKER)" ]; then \
		echo "Compiling eBPF inside Docker Alpine container..."; \
		sg docker -c "docker run --rm -v $$(pwd)/..:/workspace -w /workspace/dataplane alpine sh -c 'apk add --no-cache clang llvm elfutils-dev libbpf-dev linux-headers && clang -O2 -g -Wall -target bpf -c xdp_dummy.c -o xdp_dummy.o'"; \
	else \
		echo "Docker not found, attempting host compilation..."; \
		clang -O2 -g -Wall -target bpf -c xdp_dummy.c -o xdp_dummy.o; \
	fi

clean:
	rm -f *.o
