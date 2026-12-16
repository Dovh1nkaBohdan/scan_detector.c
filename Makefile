# SPDX-License-Identifier: BSD-3-Clause
# Another DPDK branch: make PKGCONF="pkg-config --with-path=<directory of libdpdk.pc>"
PKGCONF ?= pkg-config
CFLAGS += -O3 -std=c11 -D_GNU_SOURCE -DALLOW_EXPERIMENTAL_API -Wall -Wextra -Werror $(shell $(PKGCONF) --cflags libdpdk)
LDLIBS += $(shell $(PKGCONF) --libs libdpdk) -lm
SRC := src/classify.c src/datapath.c src/control.c src/main.c

all: build/scan_prefilter build/test_prefilter
build/scan_prefilter: $(SRC) src/prefilter.h
	@mkdir -p build && $(CC) $(CFLAGS) $(SRC) -o $@ $(LDFLAGS) $(LDLIBS)
build/test_prefilter: src/classify.c tests/test_prefilter.c src/prefilter.h
	@mkdir -p build && $(CC) $(CFLAGS) -Isrc src/classify.c tests/test_prefilter.c -o $@ $(LDFLAGS) $(LDLIBS)
test: build/test_prefilter
	./build/test_prefilter --no-huge --no-pci -m 512 -l 0 --log-level=lib.eal:error
clean:
	rm -rf build
.PHONY: all test clean
