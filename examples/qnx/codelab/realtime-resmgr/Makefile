# QNX SDP 8.0 / QNX Everywhere reproducible build configuration
# Target defaults to QEMU x86_64 (`gcc_ntox86_64`); override `QCC_TARGET=gcc_ntoaarch64le` for AArch64 hardware.

QCC_VERSION ?= 12.2.0
QCC_TARGET  ?= gcc_ntox86_64

CC   := qcc -V$(QCC_VERSION),$(QCC_TARGET)
CXX  := q++ -V$(QCC_VERSION),$(QCC_TARGET)
CFLAGS   := -O2 -Wall -Wextra -Werror -D_QNX_SOURCE
CXXFLAGS := -O2 -Wall -Wextra -Werror -std=gnu++20 -D_QNX_SOURCE

BUILD_DIR := build/$(QCC_TARGET)
RESMGR_BIN := $(BUILD_DIR)/qnx8_rt_resmgr
CLIENT_BIN := $(BUILD_DIR)/qnx8_telemetry_client

.PHONY: all clean qemu-image aarch64 audit

all: $(RESMGR_BIN) $(CLIENT_BIN)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(RESMGR_BIN): src/resmgr_server.c src/realtime_worker.c src/realtime_worker.h src/sensor_protocol.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Isrc src/resmgr_server.c src/realtime_worker.c -o $@

$(CLIENT_BIN): src/telemetry_client.cpp src/sensor_protocol.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -Isrc src/telemetry_client.cpp -o $@

aarch64:
	$(MAKE) QCC_VERSION=$(QCC_VERSION) QCC_TARGET=gcc_ntoaarch64le all

qemu-image:
	mkdir -p $(BUILD_DIR)/vm
	cd $(BUILD_DIR)/vm && mkqnximage --type=qemu --arch=x86_64 --build

audit:
	npx --prefix ../../../../packages/cli secureflow scan --dir . --config .secureflow.json --local --no-cache

clean:
	rm -rf build
