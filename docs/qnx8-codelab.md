# QNX 8.0 (QNX Everywhere) End-to-End Codelab

This self-contained tutorial walks through setting up **QNX SDP 8.0** via **QNX Everywhere**, building and running a real-time C/C++ resource manager + periodic telemetry worker on **QEMU (`x86_64`)** or target hardware (**`aarch64le`** / **`x86_64`**) with **`qcc` / `q++`**, and auditing every source file, buildfile, policy gate, and MCP agent scan end-to-end with **SecureFlow**.

All sample source, image, build, policy, and lab files live in [`examples/qnx/codelab/realtime-resmgr/`](../examples/qnx/codelab/realtime-resmgr/README.md) under the repository's [MIT License](../LICENSE).

::: warning What Has Been Verified Locally vs. QNX Target Outputs

- **Executed & verified locally**: Every SecureFlow CLI command (`doctor`, `validate`, `scan`, SARIF output), policy config validation, custom QNX rules, real-time/driver static rules (`QNX-RT-*`, `QNX-API-*`, `QNX-MSG-*`, `QNX-IOCTL-*`, `QNX-BOUNDS-*`, `QNX-RES-*`, `QNX-BUILD-*`), MCP stdio JSON-RPC `scan_content`, VitePress docs build, and Vitest unit tests ran against the checked-in files in this repository.
- **Reference target runtime outputs**: Because CI/hosted runners do not include a QNX SDP 8.0 license or runtime kernel, the `qcc` compilation, `mkqnximage` QEMU boot logs, and target console sessions below show expected QNX 8.0 outputs derived from the official [QNX SDP 8.0 documentation][qcc].
  :::

---

## Architecture Overview

The demo implements a QNX Neutrino **resource manager** (`/dev/realtime/sensor`) paired with a **priority-driven periodic pulse worker** and a **C++20 `devctl()` client**:

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                    QNX 8.0 Target (QEMU x86_64 / Hardware)              │
│                                                                         │
│  POSIX Timer (CLOCK_MONOTONIC, 10 ms)                                   │
│    │  SIGEV_PULSE_INIT (prio 42, PULSE_SAMPLE_TICK)                     │
│    ▼                                                                    │
│  ChannelCreate(_NTO_CHF_FIXED_PRIORITY)                                 │
│    │  MsgReceivePulse() inside `/* secureflow:realtime */` loop         │
│    ▼                                                                    │
│  realtime_worker.c ──(PTHREAD_PRIO_INHERIT mutex)──▶ Static Ring Buffer │
│                                                           ▲             │
│                                                           │ snapshot    │
│  resmgr_server.c (/dev/realtime/sensor) ──────────────────┘             │
│    ▲  resmgr_attach / io_read (bounded) / io_devctl (ctp->size checked) │
│    │                                                                    │
│  telemetry_client.cpp (q++ C++20)                                       │
│    └─ open(), devctl(DCMD_SENSOR_SET_THRESHOLD / GET_SNAPSHOT), read()  │
└─────────────────────────────────────────────────────────────────────────┘
         ▲
         │ Audited offline by SecureFlow CLI / MCP / .secureflow.json
         ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  SecureFlow Audit Layer                                                 │
│  • `secureflow doctor --qnx`       (QNX_HOST / QNX_TARGET / qcc / QEMU) │
│  • `secureflow validate`           (.secureflow.json + .secureflowignore)│
│  • `secureflow scan --local`       (QNX-RT-*, QNX-IOCTL-*, QNX-BUILD-*) │
│  • `secureflow mcp`                (sandboxed scan_content JSON-RPC)    │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Code, QNX 8.0 Mechanics & SecureFlow Audit Mapping

Reviewers can trace every real-time QNX mechanism and corresponding SecureFlow rule directly to the checked-in source:

| File                                                                                                                                                              | Key Functions / Sections                                                                                             | QNX SDP 8.0 Real-Time / Kernel Mechanic                                                                                                                                                                                                                | SecureFlow Rules Exercised                                                                                                                                                                                                                  |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`src/sensor_protocol.h`](../examples/qnx/codelab/realtime-resmgr/src/sensor_protocol.h)                                                                          | `PULSE_SAMPLE_TICK`, `DCMD_SENSOR_GET_SNAPSHOT`, `DCMD_SENSOR_SET_THRESHOLD`, `sensor_sample_t`, `sensor_snapshot_t` | Microkernel `_PULSE_CODE_MINAVAIL` pulse code, typed `__DIOF`/`__DIOT` devctl macros, fixed-width zero-alloc IPC structs                                                                                                                               | Header hygiene & fixed `SENSOR_MAX_READ_BYTES` ceiling (`512`)                                                                                                                                                                              |
| [`src/realtime_worker.c`](../examples/qnx/codelab/realtime-resmgr/src/realtime_worker.c)                                                                          | `sensor_worker_loop()`, `realtime_worker_start()`, `realtime_worker_stop()`, `realtime_worker_get_snapshot()`        | `ChannelCreate(_NTO_CHF_FIXED_PRIORITY)`, `ConnectAttach(ND_LOCAL_NODE, ...)`, `SIGEV_PULSE_INIT` + `timer_create(CLOCK_MONOTONIC, ...)`, `MsgReceivePulse()`, `PTHREAD_PRIO_INHERIT` mutex, clean `timer_delete` + `ConnectDetach` + `ChannelDestroy` | `QNX-RT-001` (zero heap allocation inside `/* secureflow:realtime */`), `QNX-RT-002` (no blocking stdio/`sleep` on RT path), `QNX-API-001` (no removed QNX 7 `InterruptAttach`), `QNX-RES-001` (matched acquire/release)                    |
| [`src/resmgr_server.c`](../examples/qnx/codelab/realtime-resmgr/src/resmgr_server.c)                                                                              | `sensor_io_read()`, `sensor_io_devctl()`, `main()`                                                                   | `dispatch_create()`, `iofunc_func_init()`, `resmgr_attach("/dev/realtime/sensor")`, `dispatch_block()` / `dispatch_handler()`, `_IO_INPUT_PAYLOAD(msg)` with `ctp->size` validation, `resmgr_detach()` / `dispatch_destroy()`                          | `QNX-IOCTL-001` (`ctp->size` check before `_IO_INPUT_PAYLOAD`), `QNX-IOCTL-002` (does not trust `msg->i.nbytes` in `devctl`), `QNX-MSG-002` (avoids `ctp->info.msglen`), `QNX-BOUNDS-001`/`003` (`snprintf` & `nbytes` caps), `QNX-RES-001` |
| [`src/telemetry_client.cpp`](../examples/qnx/codelab/realtime-resmgr/src/telemetry_client.cpp)                                                                    | `query_snapshot()`, `update_threshold()`, `main()`                                                                   | C++20 user-space client invoking POSIX `open()`, typed `devctl()` IPC requests, and bounded `read()` on `/dev/realtime/sensor`                                                                                                                         | Clean C++ (`q++`) scan with zero unbounded string copies                                                                                                                                                                                    |
| [`Makefile`](../examples/qnx/codelab/realtime-resmgr/Makefile)                                                                                                    | `all`, `aarch64`, `qemu-image`, `audit`                                                                              | Explicit version + target flags `qcc -V12.2.0,gcc_ntox86_64` (`gcc_ntoaarch64le` for ARM64 boards) and `mkqnximage --type=qemu --arch=x86_64 --build`                                                                                                  | `QNX-BUILD-001`, `QNX-BUILD-002`, `QNX-BUILD-005`, `QNX8-REQUIRE-PINNED-TOOLCHAIN`                                                                                                                                                          |
| [`images/qnx8-qemu.build`](../examples/qnx/codelab/realtime-resmgr/images/qnx8-qemu.build)                                                                        | `.bootstrap`, `.script`                                                                                              | Bootable x86_64 `mkifs` image (`[virtual=x86_64,bios]`, `procnto-smp-instr`), auto-starting `qnx8_rt_resmgr` and running `qnx8_telemetry_client`                                                                                                       | `QNX-BUILD-004` (explicit `virtual=x86_64`), `QNX-SECRET-004` (no inline shadow hashes)                                                                                                                                                     |
| [`.secureflow.json`](../examples/qnx/codelab/realtime-resmgr/.secureflow.json) & [`.secureflowignore`](../examples/qnx/codelab/realtime-resmgr/.secureflowignore) | `gate`, `policyScopes`, `customRules`                                                                                | Strict gate thresholds (`MEDIUM` block on `src/**`), scoped policies, and custom regex rules (`QNX8-NO-LEGACY-ISR`, `QNX8-REQUIRE-PINNED-TOOLCHAIN`)                                                                                                   | Schema validation via `secureflow validate`                                                                                                                                                                                                 |
| [`lab/`](../examples/qnx/codelab/realtime-resmgr/lab/vulnerable_resmgr.c.template)                                                                                | `bad_realtime_loop()`, `bad_msg_loop()`, `bad_devctl()`                                                              | Deliberately flawed QNX 7/unbounded driver snippets and unpinned `Makefile` template (`*.template` ignored by default scans)                                                                                                                           | Reproduces `QNX-API-001`, `QNX-RT-001/002`, `QNX-MSG-001/002`, `QNX-IOCTL-001/002`, `QNX-BOUNDS-001/002/003`, `QNX-BUILD-001`                                                                                                               |

---

## Step 1: Set Up QNX SDP 8.0 via QNX Everywhere

1. Request a free non-commercial **QNX Everywhere** license and install **QNX Software Center** from [qnx.com/getqnx][getqnx] on a supported 64-bit x86 host (Ubuntu 22.04/24.04 LTS, RHEL 9, Windows 11, or WSL2 — see [QNX SDP 8.0 Toolchain](/qnx-toolchain)).
2. Install the `com.qnx.qnx800` baseline (for example into `~/qnx800` on Linux/WSL2 or `C:\qnx800` on Windows). Never pass `-myqnx.password` or `-addLicenseKey` on tracked command lines (`QNX-SECRET-001` flags inline CLI credentials).
3. Source the QNX SDP 8.0 environment in your shell:

```bash
# Linux / WSL2
source ~/qnx800/qnxsdp-env.sh
```

```bat
:: Windows
C:\qnx800\qnxsdp-env.bat
```

4. Confirm the toolchain version and compiler targets:

```bash
qcc -V
# Look for gcc_ntox86_64 (QEMU / x86_64 hardware) and gcc_ntoaarch64le (AArch64 hardware)
```

---

## Step 2: Verify the Host & Project with SecureFlow Doctor

Build or run the SecureFlow CLI from the repository root, or run `doctor` inside `examples/qnx/codelab/realtime-resmgr` where SecureFlow auto-detects the `Makefile` QNX marker (`qcc -V...`):

```bash
# Build the CLI workspace once
npm run cli:build

# Auto-detect QNX markers inside the demo directory
cd examples/qnx/codelab/realtime-resmgr
node ../../../../packages/cli/dist/index.js doctor --qnx
```

If QNX SDP 8.0 is **not** sourced yet (or QEMU is absent), `doctor` clearly reports missing host variables without failing unrelated repositories:

```text
⚠️  [WARN] QNX 8.0 Toolchain: QNX_HOST and QNX_TARGET are not set
   💡 Fix: Source qnxsdp-env.sh (Linux) or run qnxsdp-env.bat (Windows) from your QNX SDP 8.0 install directory (see docs/qnx-toolchain.md)
⚠️  [WARN] QNX Target: No QEMU system emulator on PATH and no --qnx-target given
   💡 Fix: Install QEMU for a virtual target, or pass --qnx-target=<host>[:port] to test a running target
```

Once `qnxsdp-env.sh` is sourced and `qemu-system-x86_64` (or `--qnx-target <ip>:22`) is available, both QNX checks report `[PASS]`.

::: tip Directory depth behavior
`secureflow doctor` scans up to 3 directories deep from the current working directory. The demo intentionally resides at `examples/qnx/codelab/realtime-resmgr/` (depth 4 from the Next.js monorepo root) so repository-wide Node.js diagnostics remain unaffected while running `doctor` inside `examples/qnx/codelab/realtime-resmgr/` triggers QNX auto-detection immediately.
:::

---

## Step 3: Build & Run the QNX 8.0 Component

### Option A — Build & Run in QEMU (`x86_64`, `gcc_ntox86_64`)

1. Ensure the compiler version listed by `qcc -V` (for example `12.2.0`) is selected in [`Makefile`](../examples/qnx/codelab/realtime-resmgr/Makefile):

```bash
cd examples/qnx/codelab/realtime-resmgr
make QCC_VERSION=12.2.0 QCC_TARGET=gcc_ntox86_64
```

This compiles both binaries with explicit versioned toolchain flags (`QNX-BUILD-001` & `QNX-BUILD-002` compliant):

- `build/gcc_ntox86_64/qnx8_rt_resmgr` (`qcc -V12.2.0,gcc_ntox86_64 -O2 -Wall -Wextra -Werror -D_QNX_SOURCE ...`)
- `build/gcc_ntox86_64/qnx8_telemetry_client` (`q++ -V12.2.0,gcc_ntox86_64 -O2 -Wall -Wextra -Werror -std=gnu++20 -D_QNX_SOURCE ...`)

2. Create a clean QEMU image workspace with [`mkqnximage`][mkqnximage] (or bake `images/qnx8-qemu.build` into your custom IFS), boot QNX 8.0, and run the binaries over SSH:

```bash
# Terminal 1: build and boot QNX 8.0 QEMU VM (architecture explicitly specified)
mkdir -p build/gcc_ntox86_64/vm && cd build/gcc_ntox86_64/vm
mkqnximage --type=qemu --arch=x86_64 --build
mkqnximage --run
```

```bash
# Terminal 2: verify target connectivity, copy binaries, start manager & query devctl()
cd examples/qnx/codelab/realtime-resmgr/build/gcc_ntox86_64/vm
TARGET_IP=$(mkqnximage --getip)
node ../../../../../../../packages/cli/dist/index.js doctor --qnx-target "${TARGET_IP}:22"

scp ../qnx8_rt_resmgr ../qnx8_telemetry_client qnxuser@"${TARGET_IP}":/tmp/
ssh qnxuser@"${TARGET_IP}" "/tmp/qnx8_rt_resmgr >/tmp/resmgr.log 2>&1 & sleep 1 && /tmp/qnx8_telemetry_client 3250"
mkqnximage --stop
```

**Expected reference target output inside QNX 8.0 QEMU** (when run under a licensed QNX SDP 8.0 environment):

```text
QNX 8.0 realtime sensor resource manager listening on /dev/realtime/sensor
Device: /dev/realtime/sensor
Samples: 100
Alerts: 47
Last Value (mV): 3172
Threshold (mV): 3250
Last Jitter (ns): 18400
Max |Jitter| (ns): 94200
POSIX read(): {"device":"/dev/realtime/sensor","period_ms":10,"samples":100,"alerts":47,"value_mv":3172,"threshold_mv":3250,"last_jitter_ns":18400,"max_abs_jitter_ns":94200}
```

### Option B — Cross-Compile & Run on AArch64 Hardware (`gcc_ntoaarch64le`)

1. Boot your ARM64 board using its QNX 8.0 Board Support Package (BSP).
2. Cross-compile cleanly with `make aarch64` (invoking `qcc -V12.2.0,gcc_ntoaarch64le` and `q++ -V12.2.0,gcc_ntoaarch64le`):

```bash
cd examples/qnx/codelab/realtime-resmgr
make aarch64 QCC_VERSION=12.2.0
scp build/gcc_ntoaarch64le/qnx8_rt_resmgr build/gcc_ntoaarch64le/qnx8_telemetry_client qnxuser@<board-ip>:/tmp/
```

3. Verify network reachability (`secureflow doctor --qnx-target <board-ip>:22`) and execute `/tmp/qnx8_rt_resmgr &` followed by `/tmp/qnx8_telemetry_client 3250`.

---

## Step 4: Audit End-to-End with SecureFlow CLI, Policies & MCP

Every step in this section runs offline without needing a QNX SDP license.

### 4.1 Validate Policy Gate & Ignore Rules

From the SecureFlow repository root:

```bash
node packages/cli/dist/index.js validate examples/qnx/codelab/realtime-resmgr/.secureflow.json --no-color
node packages/cli/dist/index.js validate examples/qnx/codelab/realtime-resmgr/.secureflowignore --no-color
```

Verified output:

```text
✅ [SecureFlow] Configuration validation passed.
   ✓ .secureflow.json is valid
✅ [SecureFlow] Configuration validation passed.
   ✓ .secureflowignore is valid
```

This enforces:

- `gate.paths`: blocks merges on `MEDIUM+` inside `**/src/**` and `HIGH+` inside `**/images/**`.
- `policyScopes`: enables QNX real-time and resource-manager rules across `**/*.c`, `**/*.cpp`, and `**/*.h`.
- `customRules`: adds `QNX8-NO-LEGACY-ISR` and `QNX8-REQUIRE-PINNED-TOOLCHAIN` with HTTPS policy references.

### 4.2 Scan the Clean Reference Component + Export SARIF

Inside this monorepo, pass `--dir examples/qnx/codelab/realtime-resmgr` so workspace discovery targets only the QNX demo folder (in a standalone copy with its own `.git` root, pass `--dir .`):

```bash
node packages/cli/dist/index.js scan \
  --dir examples/qnx/codelab/realtime-resmgr \
  --config examples/qnx/codelab/realtime-resmgr/.secureflow.json \
  --ignore-file examples/qnx/codelab/realtime-resmgr/.secureflowignore \
  --local --no-cache --verbose --no-color
```

Verified output:

```text
ℹ️  [SecureFlow] Loaded 2 custom security rule(s) from .../examples/qnx/codelab/realtime-resmgr/.secureflow.json
ℹ️  [SecureFlow] Loaded 4 ignore pattern(s) from ignore configuration
  ✓ scanned examples/qnx/codelab/realtime-resmgr/Makefile
  ✓ scanned examples/qnx/codelab/realtime-resmgr/images/qnx8-qemu.build
  ✓ scanned examples/qnx/codelab/realtime-resmgr/src/realtime_worker.c
  ✓ scanned examples/qnx/codelab/realtime-resmgr/src/resmgr_server.c
  ✓ scanned examples/qnx/codelab/realtime-resmgr/src/telemetry_client.cpp
  ...
ℹ️  [SecureFlow] Analyzed 13 file(s) (0 cached).
Findings by severity: critical: 0, high: 0, medium: 0, low: 0
✅ SecureFlow scan passed (13 file(s) in examples/qnx/codelab/realtime-resmgr).
```

Export the SARIF 2.1.0 artifact with a strict threshold gate:

```bash
node packages/cli/dist/index.js scan \
  --dir examples/qnx/codelab/realtime-resmgr \
  --config examples/qnx/codelab/realtime-resmgr/.secureflow.json \
  --local --no-cache --format sarif -o qnx8-codelab.sarif --fail-on medium
```

### 4.3 Reproduce Detections Using the Vulnerable Lab Templates

The [`lab/`](../examples/qnx/codelab/realtime-resmgr/lab/vulnerable_resmgr.c.template) directory ships `.template` files (skipped by normal repository scans so CI stays green) so you can watch SecureFlow catch real QNX 8.0 bugs before remediation:

1. Copy the lab files into an isolated scratch folder and scan:

```bash
mkdir -p /tmp/qnx8-vuln-lab/src
cp examples/qnx/codelab/realtime-resmgr/lab/vulnerable_resmgr.c.template /tmp/qnx8-vuln-lab/src/vulnerable_resmgr.c
cp examples/qnx/codelab/realtime-resmgr/lab/unpinned.Makefile.template /tmp/qnx8-vuln-lab/Makefile
cp examples/qnx/codelab/realtime-resmgr/.secureflow.json /tmp/qnx8-vuln-lab/.secureflow.json

cd /tmp/qnx8-vuln-lab && git init -q
node /path/to/SecureFlow/packages/cli/dist/index.js scan \
  --dir . --config .secureflow.json --local --no-cache --no-color
```

2. SecureFlow flags all planted defects cleanly (exit code `1`):
   - `QNX-RT-001` (`malloc` / `free` inside `/* secureflow:realtime */`)
   - `QNX-RT-002` (`printf`, `sleep`, and unbounded `MsgSendPulse` on a real-time path)
   - `QNX-API-001` + `QNX8-NO-LEGACY-ISR` (removed QNX 7 `InterruptAttach()`)
   - `QNX-MSG-001` (unchecked `MsgReceive()`) & `QNX-MSG-002` (`ctp->info.msglen`)
   - `QNX-IOCTL-001` (unchecked `_IO_INPUT_PAYLOAD(msg)`) & `QNX-IOCTL-002` (`msg->i.nbytes` in `devctl`)
   - `QNX-BOUNDS-001` (unbounded `memcpy`) & `QNX-BOUNDS-002` (`malloc(len + 1)` arithmetic overflow)
   - `QNX-BOUNDS-003` (`sprintf("%s", ...)` unbounded formatting)
   - `QNX-BUILD-001` + `QNX8-REQUIRE-PINNED-TOOLCHAIN` (`qcc -Vgcc_ntox86_64` missing compiler version)

### 4.4 Run the MCP Server Audit (`secureflow mcp`)

SecureFlow exposes `scan_content`, `export_sarif`, and threat intelligence tools over stdio JSON-RPC 2.0 with ArmorIQ intent verification (`ARMORIQ_PROOF_SIGNING_KEY` required; see [MCP Server Docs](/mcp-server)):

```bash
ARMORIQ_PROOF_SIGNING_KEY=codelab-local-signing-key-2213 \
node -e '
  const { spawnSync } = require("child_process");
  const fs = require("fs");
  const init = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "codelab", version: "1.0.0" } } });
  const call = fs.readFileSync("examples/qnx/codelab/realtime-resmgr/lab/mcp-scan-request.json", "utf8").replace(/\r?\n/g, " ");
  const out = spawnSync("node", ["packages/cli/dist/index.js", "mcp"], { input: init + "\n" + call + "\n", encoding: "utf8" });
  console.log(out.stdout);
'
```

Verified `scan_content` JSON-RPC result (`violationCount: 4`, source text scrubbed to `[source redacted]`):

```json
{
  "violationCount": 4,
  "results": [
    {
      "path": "src/resmgr_server.c",
      "violations": [
        { "line": 4, "severity": "MEDIUM", "ruleId": "QNX-IOCTL-002", "text": "[source redacted]" },
        { "line": 6, "severity": "HIGH", "ruleId": "QNX-IOCTL-001", "text": "[source redacted]" },
        { "line": 6, "severity": "HIGH", "ruleId": "QNX-BOUNDS-001", "text": "[source redacted]" },
        { "line": 7, "severity": "MEDIUM", "ruleId": "QNX-MSG-002", "text": "[source redacted]" }
      ]
    }
  ]
}
```

Re-running the same MCP request with the contents of [`examples/qnx/codelab/realtime-resmgr/src/resmgr_server.c`](../examples/qnx/codelab/realtime-resmgr/src/resmgr_server.c) returns `"violationCount": 0`.

---

## Step 5: CI Provenance Integration

Once your local walkthrough passes, wire the same pinned `qcc` build and SARIF scan into GitHub Actions using [`.github/workflows/qnx-build-verify.yml`](../.github/workflows/qnx-build-verify.yml) on a self-hosted QNX SDP 8.0 runner (`qnx-sdp-8`). See [QNX 8.0 Build Provenance](/qnx-build-provenance) for full CI details.

## Further Reading

- [QNX SDP 8.0 Toolchain Setup](/qnx-toolchain)
- [QNX 8.0 Build Provenance](/qnx-build-provenance)
- [Bound QNX Real-Time Paths](/policies/bound-qnx-real-time-paths)
- [Validate QNX Resource Manager Inputs](/policies/validate-qnx-resource-manager-inputs)
- [Enforce Bounds Checks in QNX Drivers](/policies/enforce-bounds-checks-in-qnx-drivers)

[getqnx]: https://qnx.com/getqnx
[qcc]: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/q/qcc.html
[mkqnximage]: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkqnximage.html
