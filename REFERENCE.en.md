# RASPilot — Reference

> 🇧🇷 [Versão em português](REFERENCE.md)

Detailed documentation for the current RASPilot state. For the quick
guide, see [README.en.md](README.en.md).

## Overview

RASPilot consists of:

- **CLI** (`main.py`): stages, checks and reports.
- **`RaspilotService`** (`service.py`): device, checks, session,
  cancellation and persistence orchestration.
- **Checks** (`checks/`): static, anti-root, anti-Frida, anti-hooking,
  anti-tampering, anti-emulator, anti-proxy/VPN and SSL pinning.
- **Sessions** (`sessions.py`): resumable state, sidecars, locks and
  resources.
- **MCP** (`mcp_server.py` + `mcp_api.py`): stdio/HTTP transport over the
  same service layer.
- **Instrumentation module** (`instrumentation/`): Xposed APK used to
  observe/neutralize without external injection.
- **Scripts** (`scripts/`): native/Java probes loaded through Frida.

No check depends on a specific app; everything uses the target package
and the connected device.

## Requirements

- Python **3.10+**
- `adb` and an authorized device
- `frida`/`frida-tools` on the host; root on the device for `frida-server`
- Optional: Android SDK + JDK (module)
- Optional: `apktool` 3.x, `zipalign`/`apksigner`, `keytool` (repack)
- Optional: Droid ASC (`requirements-static.txt`)
- Optional: `mcp` 2.x (`requirements-mcp.txt`)

## CLI

```bash
python main.py --package com.example.app [options]
```

### Stages

| Stage | Behavior |
|---|---|
| `static` | APK profile; no Frida/spawn |
| `detect` | Observation without bypass |
| `bypass` | Observation + bypass; requires `detect` in the same session |
| `full` | Complete pipeline (default) |
| `report` | Regenerate from saved state; no device |

### Flags

| Flag | Description |
|---|---|
| `--package` | Target package; may be omitted when resuming with `--session` |
| `--device-id` | ADB serial |
| `--wifi` | Address for `adb connect` |
| `--stage` | `static`, `detect`, `bypass`, `full` or `report` |
| `--only` | Run only the given checks (repeatable) |
| `--skip` | Skip the given checks |
| `--session` | Resume an existing session |
| `--state-dir` | Session directory |
| `--list-sessions` / `--show-session` | List/show a session and exit |
| `--output-dir` | Report directory (default `reports/`) |
| `--json-only` | JSON only |
| `--apk` | Local APK; skips `adb pull` |
| `--window` | Observation window (default 15s) |
| `--baseline-window` | Baseline window (default 5s) |
| `--no-baseline` | Skip the uninstrumented baseline |
| `--mode` | `detect`, `bypass` or `stealth` |
| `--no-java` | Do not load Java hooks |
| `--hook-method` | `frida`, `module` or `auto` |
| `--proxy-method` | `frida`, `module` or `auto` |
| `--emulator-method` | `frida`, `module` or `auto` |
| `--module-apk` | Prebuilt module APK |
| `--static-engine` | `auto`, `asc`, `builtin` or `off` |
| `--static-timeout` | Timeout per ASC query |
| `--java-timeout` | Java bridge timeout |
| `--js-runtime` | `qjs` or `v8` |
| `--avd` / `--avd-config` / `--avd-name` / `--avd-check` | Emulated environment |

### Anti-tampering and repack

| Flag | Description |
|---|---|
| `--tamper-method` | `auto`, `static`, `frida` or `repack` |
| `--tamper-allow-reinstall` | Authorizes destructive repack |
| `--tamper-variant` | `asset`, `dex`, `resource`, `manifest`, `gadget`, `all` |
| `--tamper-installer` | Simulated installer for repack |
| `--tamper-no-restore` | Do not reinstall the original APK |
| `--tamper-keep-artifacts` | Keep APKs/artifacts |
| `--tamper-timeout` | Timeout per repack operation |
| `--tamper-gadget` | Frida Gadget `.so`/`.so.xz` |
| `--tamper-gadget-port` | Gadget local port |
| `--tamper-gadget-mode` | `listen`, `wait` or `script` |
| `--tamper-gadget-script` | JS script for `script` mode |
| `--tamper-key` | Original keystore (preserves signer) |
| `--tamper-key-alias` / `--tamper-key-pass` / `--tamper-store-pass` | Key credentials |

## Sessions and state

Each run creates `~/.raspilot/sessions/<id>/` (or `--state-dir`).

```text
session.json    public state, no passwords/token
meta.json       lightweight index (listing)
progress.json   status/heartbeat (polling)
report.json     JSON report
summary.json    per-check summary
report.html     visual report
static.json     static profile
checks/         raw result per check
artifacts/      repack artifacts, when kept
secrets.json    keystore passwords (0600, internal)
```

Session files/directories are `0600`/`0700`. Passwords never enter
`session.json`, `--show-session` or MCP resources.

Status: `pending`, `running`, `succeeded`, `failed`, `cancelled`,
`interrupted`. A `running` session without a live owner becomes
`interrupted` on read.

Concurrency:

- per-session and per-device locks;
- `run_check`/`run_repack` refuse `pending`/`running` sessions;
- cancellation is idempotent and survives runner saves;
- `wait`/`wait_for_status` use `progress.json` instead of rereading the
  whole state every tick.

Config and errors:

- `state.config` is refreshed on resume/persist (immutable identity
  fields preserved);
- errors are scoped per run and do not poison later `error_code`;
- rerunning `static` with a different APK clears stale results/reports
  and does not regress a `full` session.

## Checks

### Static

- `auto` engine: Droid ASC when installed, byte-scan fallback; `builtin`
  forces bytes; `off` disables.
- Profile: DEX, native libs, manifest, resources, assets, JS/Hermes
  bundles, owners (`apk`, `library`, `third_party_sdk`, `unknown`),
  confidence and evidence.
- `effective` separates indication from context; library/SDK owners are
  downgraded.
- Cache keyed by APK hash; `_PROFILE_MEMO` is LRU-bounded.

### Anti-root

- Device: `su`, Magisk/KernelSU/APatch, `/data/adb/modules`,
  `/debug_ramdisk/su`, overlay/magic mount in `/proc/1/mountinfo`,
  `pm list packages -u`, busybox and props.
- App: strong checks (`su`, root manager, paths, `Runtime.exec`)
  separate from context (`ro.debuggable`, `ro.secure`, build type).
- Module/Frida bypass only counts neutralization correlated with an
  observed query; install-time events do not count.
- Death/crash uses `classify_failure`; instrumentation is not
  “protection resisted”.

### Anti-Frida

- Processes, ports (including the real stealth port), threads, libraries/
  memfd and native/Java probes.
- Detects `memcmp`/`strcmp`, `File.exists`, `Runtime.exec`,
  `Class.forName`, `ClassLoader`, maps/status, fd symlinks, dual-read
  maps, `dl_iterate_phdr`, RWX, netlink and `pread` `TracerPid`.
- Generic signals (`native_fd_symlink_scan`, isolated
  `dl_iterate_phdr`, tmp dir) do not sustain a verdict.
- Native + Java bypass phase; success requires neutralization/evidence,
  not just “app alive”.
- Agent death is `ERROR`/inconclusive, not app detection.

### Anti-hooking

- Frameworks, modules, processes, Java/native hooks and artifacts.
- Module or Frida.
- Strong/weak: `observed`-only is not success; real
  `neutralized`/mask is; `layer_incomplete` blocks success.
- Covers stack traces, `File.list/listFiles`, `Class.forName`,
  `File.exists`, exec, properties, package manager and listings.

### Anti-tampering

- Static: signatures, `SigningInfo`, `checkSignatures`,
  `getPackageInfo`, `MessageDigest`, CRC, Play Integrity and native.
- In-memory probe (module/Frida): only replaces/reports when the app
  reads signatures (`GET_SIGNATURES`/`GET_SIGNING_CERTIFICATES`/
  `signingInfo`).
- Covers API 33 `PackageInfoFlags`, `getInstalledPackages`,
  `getPackageArchiveInfo`, `getPackageInfoAsUser` and
  `checkSignatures` overloads.
- `tamper_installed` requires an installed hook + a real read; unknown
  liveness is inconclusive.
- Unsupported techniques become `SKIP` with a coverage gap.
- Repack is the separate destructive test (see below).

### SSL pinning

- Static: OkHttp, TrustManager, NSC, TrustKit, Conscrypt/BoringSSL,
  Flutter, WebView and pinning strings, with confidence/owner.
- Dynamic: `CertificatePinner`, TrustManager, WebView, Flutter, native
  custom verify and late-loaded modules.
- Evidence split: `tls_host_seen` (diagnostic) vs `pin_bypassed`
  (pin-specific). Only the latter sustains success.
- TLS/pinning errors in logcat block success.
- Weak/suspected pinning becomes `SKIP`, not “not detected”.
- Anti-Frida/instrumentation death is environment/inconclusive.

### Anti-proxy/VPN

- Java: `ProxySelector`, `Proxy`, `LinkProperties`,
  `NetworkCapabilities`, `VpnService`, `Settings`, `NetworkInterface`.
- Native/environment: `getifaddrs`, `/proc/net/route` with
  `tun`/`ppp`/`wg`, `http_proxy`/`https_proxy`.
- A query alone is indication; protection requires a reaction/verdict/
  real mask.
- Death is classified only by proxy/VPN categories.
- Apps that never query proxy/VPN stay `SKIP`.

### Anti-emulator

- Device: props, build, sensors, `/proc/cpuinfo`, `/sys/class/input`,
  `ro.hardware.egl`, `ro.build.characteristics`, ABI/ABI-list.
- App: decisive and secondary channels; a decisive query is indication,
  not detection.
- Adaptive mask: physical devices keep real values; clean profile only on
  AVD/emulator.
- Native `stat/open/openat/fdopen` and Java `Os.stat/access`, `File.*`.
- Unclassified death is inconclusive; post-window recheck.

### Repack (destructive)

Flow:

1. pull and copy original APKs (base + splits);
2. observe the original app;
3. re-signed content-identical control;
4. variants with changed content;
5. restore the original APK.

Variants:

- `asset`: marker asset.
- `dex`: harmless smali class.
- `resource`: resource in `resources.arsc`.
- `manifest`: meta-data in the manifest.
- `gadget`: Frida Gadget + config + provider; `listen`, `wait`,
  `script`.

Controls:

- `resigned`: same base, new signer (or `--tamper-key`).
- `rebuilt`: decoded/rebuilt without changes.
- `gadget-control`: provider/libs without loading the Gadget.

Guards:

- refuses an APK already contaminated by repack markers;
- in debug mode, refuses a control with the same certificate as the
  installed app;
- `--apk` requires `aapt2`, the correct package name and the full split
  set;
- any split signing failure aborts the build;
- `zipalign -p` + `-P 16` when supported, with verification;
- `rebuilt-dex` + `dex` share one decode;
- failed restore keeps artifacts.

`--tamper-allow-reinstall` is mandatory: uninstall wipes app data.

## MCP

stdio transport (default) or Streamable HTTP. The server uses the
official `mcp` 2.x SDK.

Tools:

| Tool | Purpose |
|---|---|
| `raspilot_start_assessment` | Create a session and start an assessment |
| `raspilot_status` / `raspilot_wait` | Status / wait |
| `raspilot_cancel` | Idempotent cancellation |
| `raspilot_list_sessions` | List sessions |
| `raspilot_get_report` / `raspilot_get_summary` | Report/summary |
| `raspilot_list_resources` | `raspilot://` URIs |
| `raspilot_run_check` | Run one check on the session |
| `raspilot_check_*` | Per-vector shortcuts |
| `raspilot_bypass_ssl_pinning` | SSL bypass |
| `raspilot_test_repack` | Two-step repack |

Resources: `raspilot://sessions`,
`raspilot://sessions/{id}/session.json`, `summary.json`, `report.json`,
`report.html`, `static.json` and `checks/{check}.json`. The served
`session.json` is sanitized (no passwords/token hash).

Contract:

- everything operates on `session_id`;
- explicit device (`device_id` or `RASPILOT_DEVICE`); otherwise
  `device_required`;
- repack without `confirmation` returns a token; with a token it runs
  once, bound to session/device/variants/gadget;
- per-tool timeouts; stable codes (`session_not_found`, `session_busy`,
  `invalid_session_state`, `confirmation_*`, `device_required`,
  `timeout`, `cancelled`, `check_error`, `connect_error`,
  `pipeline_error`).

## Reports

`report.json`:

- `metadata`: tool/version, timestamp, device, package, session id,
  `run.cli_args`, scripts, baseline, static.
- `summary`: status, detection and bypass per check.
- `execution_log`: what was attempted/found.
- `details`: full result per check, including evidence, observations,
  artifacts, coverage and logcat.

`report.html` uses the same document. `summary.json` is the short
automation-friendly version.

## Instrumentation

The module is an Xposed APK (`instrumentation/`) with layers:

- `HookShield`: anti-hook.
- `RootShield`: root.
- `TamperShield`: signature/integrity.
- `EmulatorShield`: emulator.
- `ProxyShield`: proxy/VPN.
- `TlsShield`: proxy/pinning CA in proxy bypass mode.
- `Evidence`: logcat events (`RASPilotModule: EVT|...`).

Build:

```bash
./instrumentation/setup_toolchain.sh
./instrumentation/build.sh --hook bypass --root bypass --tamper bypass \
  --emu off --proxy bypass --target com.example.app --label bypass
```

The phase mode is applied at runtime through
`persist.raspilot.module.config`. The APK is cached by source hash;
`observe`/`bypass`/`probe`/`mask` do not enter the key.

Coverage: Java `Class.forName`, `ClassLoader`, `File.exists` and
variants, `Runtime.exec`, `ProcessBuilder`, `SystemProperties`, package
manager/listings, stack traces, `File.list/listFiles`, telephony,
`Settings.Secure`, `NetworkCapabilities`, `ProxySelector`, `VpnService`
and TLS. Pure native code is not covered; the report exposes
`coverage.not_covered`.

## AVD

`--avd` starts the configured AVD, audits and stops it at the end.
`--avd-config` points to the JSON config; `--avd-check` validates the
environment without running the audit. Use an AVD for disposable
environments or emulator behavior.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The suite covers CLI, sessions, MCP, checks, reports, scripts and error
contracts. Tests that require Node/JS engine are skipped when the
runtime is unavailable.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `adb not found` | Install platform-tools and fix `PATH` |
| `UNAUTHORIZED` | Accept USB debugging |
| `frida-server did not respond` | Update `frida`/`frida-tools` and retry |
| `Static: timeout` | Increase `--static-timeout` or use `builtin` |
| `module build failed` | Install SDK/JDK or use `--module-apk` |
| `apktool not found` | Install 3.x and run `tools/setup_repack.sh` |
| MCP lists no tools | `pip install -r requirements-mcp.txt` |
| MCP `device_required` | Pass `device_id` or `RASPILOT_DEVICE` |
| Repack restore failed | Artifacts are kept; reinstall manually |

## Limitations

- Repack is destructive and does not cover server-side attestation/Play
  Integrity.
- Static analysis shows surface, not behavior.
- If the app blocks instrumentation, the check may become `ERROR`/`SKIP`
  with a reason instead of a verdict.
- Native coverage is partial; Flutter/Cronet/QUIC, native pinning and
  purely native checks may appear as gaps.
- Root/Magisk/Vector/LSPosed devices change the baseline; use a
  disposable device for reproducible results.
- Logcat is supporting evidence; the verdict comes from correlation with
  baseline/control.
