APP := scan_detector
SRCS := scan_detector.c

PKGCONF ?= pkg-config

# ARCH=native  - для збірки на фізичному залізі (максимальна продуктивність,
#                використовує реальні AVX/SSE-розширення хоста).
# ARCH=generic - безпечний дефолт для VirtualBox/VMware: гіпервізор часто
#                маскує або емулює інший набір CPU-флагів, ніж у хоста, і
#                бінарник, зібраний з -march=native всередині VM, може
#                впасти з SIGILL при міграції на інший хост або якщо гість
#                отримав урізаний vCPU-профіль (типово для VirtualBox).
ARCH ?= generic
ifeq ($(ARCH),native)
	ARCH_FLAGS := -march=native
else
	ARCH_FLAGS :=
endif

# Стандартний спосіб збірки прикладних DPDK-застосунків через pkg-config,
# який сам DPDK встановлює як libdpdk.pc після `ninja install` / `meson install`.
CFLAGS += -O3 $(ARCH_FLAGS) -Wall -Wextra $(shell $(PKGCONF) --cflags libdpdk)
LDFLAGS += $(shell $(PKGCONF) --libs libdpdk)

.PHONY: all clean

all: $(APP)

$(APP): $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) -o $(APP) $(LDFLAGS)

clean:
	rm -f $(APP)
