# QNX SDP 8.0 Real-Time Sensor Resource Manager Demo

Self-contained C/C++ reference sample for **QNX SDP 8.0 (QNX Everywhere)** demonstrating deterministic pulse-driven sampling, a `/dev/realtime/sensor` resource manager, C++ `devctl()` client IPC, and full SecureFlow CLI / policy / MCP auditing.

See the complete step-by-step codelab in [docs/qnx8-codelab.md](../../../../docs/qnx8-codelab.md).

## Files

- `src/sensor_protocol.h` — Fixed-size sample/snapshot structs, `PULSE_SAMPLE_TICK`, and `_IO_DEVCTL` commands (`DCMD_SENSOR_GET_SNAPSHOT`, `DCMD_SENSOR_SET_THRESHOLD`).
- `src/realtime_worker.c` / `src/realtime_worker.h` — `ChannelCreate`, `ConnectAttach`, `SIGEV_PULSE_INIT` + `CLOCK_MONOTONIC` periodic timer, `MsgReceivePulse`, `PTHREAD_PRIO_INHERIT`, and deterministic `/* secureflow:realtime */` sampling loop.
- `src/resmgr_server.c` — `/dev/realtime/sensor` resource manager validating `ctp->size` before `_IO_INPUT_PAYLOAD(msg)` and bounding `io_read()` offsets.
- `src/telemetry_client.cpp` — C++20 client reading snapshots and setting thresholds over `devctl()` and `read()`.
- `Makefile` — Reproducible `qcc` / `q++` build with pinned compiler/target (`-V12.2.0,gcc_ntox86_64` for QEMU x86_64 or `-V12.2.0,gcc_ntoaarch64le` for AArch64 hardware).
- `images/qnx8-qemu.build` — Bootable `[virtual=x86_64,bios]` `mkifs` image definition.
- `.secureflow.json` & `.secureflowignore` — Repository gate thresholds, policy scopes, and QNX custom rules.
- `lab/` — Intentionally flawed templates (`vulnerable_resmgr.c.template`, `unpinned.Makefile.template`) and `mcp-scan-request.json` for reproducing SecureFlow detections cleanly.

## Quick Commands

```bash
# 1. Source QNX SDP 8.0 environment (Linux/WSL2)
source ~/qnx800/qnxsdp-env.sh

# 2. Verify host + project with SecureFlow Doctor
secureflow doctor --qnx

# 3. Validate policy & ignore configuration
secureflow validate .secureflow.json

# 4. Build for QEMU x86_64 (or `make aarch64` for ARM64 target boards)
make

# 5. Audit everything cleanly offline
secureflow scan --dir . --config .secureflow.json --local --no-cache --format sarif -o qnx8.sarif
```
