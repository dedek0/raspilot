# RASPilot — Reference

> 🇧🇷 [Versão em português](REFERENCE.pt.md)

Detailed documentation for the current RASPilot behavior. For the quick
guide, see [README.md](README.md).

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
and the connected device. The static profile comes exclusively from
Droid ASC.

## Requirements

- Python **3.10+**
- `adb` and an authorized device (not required for `static` with `--apk`)
- `frida`/`frida-tools` on the host; root on the device for `frida-server`
- **Droid ASC** (`droidasc`), mandatory and installed by
  `requirements.txt`
- Optional: Android SDK + JDK (module)
- Optional: `apktool` 3.x, `zipalign`/`apksigner`, `keytool` (repack)
- Optional: `mcp` 2.x (`requirements-mcp.txt`)

Droid ASC is a startup gate: when it is unavailable, CLI and MCP refuse
to run any stage with a single clear message (no traceback, no fallback
byte scan). The `static` stage remains usable without a device when an
APK is supplied through `--apk`.

## CLI

```bash
python main.py --package com.example.app [options]
```

The main `--help` shows only essential flags (`--package`, `--stage`,
`--device-id`, `--session`, `--apk`). All other flags remain available
for power users and are documented below.

### Stages

| Stage | Behavior |
|---|---|
| `static` | APK profile through Droid ASC; no Frida and no app spawn. Pulls the APK from the device unless `--apk` is given. |
| `basic` | Static profile + detection and bypass for every check. Repack is not run; the report records `"repack not executed: use --stage full"`. |
| `full` | Everything in `basic`, then the destructive repack test behind the confirmation gate. Default. |
| `report` | Action, not an analytical stage: regenerates JSON/HTML from saved state without a device. Requires `--session`. |

`detect` and `bypass` are internal phases of `basic`/`full` (and
`--mode` / per-check overrides), not user-facing stages. There is no
alias: a session created with the old `detect`/`bypass` stages is
refused on resume with a clear message to create a new session.

#### Destructive gate in `full`

The repack uninstalls/reinstalls the app and wipes its data. In `full`:

- CLI: prompts for confirmation before the repack step. Denial or EOF
  records an explicit `repack not executed: destructive confirmation ...`
  reason and keeps the rest of the report.
- MCP: `raspilot_start_assessment(stage="full")` runs checks and stops
  repack with an explicit reason; run the destructive step through the
  two-call `raspilot_test_repack` contract (request token, then confirm).
- `basic` never runs repack and records `repack not executed: use --stage
  full`.

### Flags

| Flag | Description |
|---|---|
| `--package` | Target package; may be omitted when resuming with `--session` |
| `--device-id` | ADB serial |
| `--wifi` | Address for `adb connect` |
| `--stage` | `static`, `basic`, `full` or `report` |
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
| `--mode` | `detect`, `bypass` or `stealth` (internal phase override) |
| `--no-java` | Do not load Java hooks |
| `--hook-method` | `frida`, `module` or `auto` |
| `--proxy-method` | `frida`, `module` or `auto` |
| `--emulator-method` | `frida`, `module` or `auto` |
| `--module-apk` | Prebuilt module APK |
| `--static-timeout` | Timeout per Droid ASC query |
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

`--tamper-method repack` requires `--tamper-allow-reinstall` for
non-static/non-report stages; `full` uses its own prompt/token gate.

## Sessions and state

Each run creates `~/.raspilot/sessions/<id>/` (or `--state-dir`).

```text
session.json         public state, no passwords/token
meta.json            lightweight index (listing)
progress.json        status/heartbeat (polling)
cancel.json          cross-process cancellation sidecar
pending_action.json  destructive confirmation state (token hash only)
report.json          JSON report
summary.json         per-check summary
report.html          visual report
static.json          static profile
checks/              raw result per check
artifacts/           repack artifacts, when kept
secrets.json         keystore passwords (0600, internal)
```

Session files/directories are `0600`/`0700`. Passwords never enter
`session.json`, `--show-session` or MCP resources.

Status: `pending`, `running`, `succeeded`, `succeeded_with_errors`,
`failed`, `cancelled`, `interrupted`. `succeeded_with_errors` exposes
`error_code="partial"`; a `running` session without a live owner becomes
`interrupted` on read. SIGTERM maps to `interrupted` and a terminal status
is always persisted.

Concurrency and lifecycle:

- per-session and per-device locks; for `--avd`, the device lock is
  acquired before booting the AVD so a second session fails fast;
- `run_check`/`run_repack` refuse `pending`/`running` sessions and
  cross-process `run_async` is guarded;
- cancellation is idempotent, lives in `cancel.json`, survives runner
  saves and is consumed/cleared on success;
- `wait`/`wait_for_status` use `progress.json` instead of rereading the
  whole state every tick, and reconcile an orphaned running session;
- per-check progress writes only the small metadata/progress sidecars,
  not the full `session.json`; cancellation checks read the sidecar;
- MCP timeouts request cooperative cancellation and clamp polling;
- `run_check`/`run_repack` on a cancelled session are refused.

Config and errors:

- `state.config` is refreshed on resume/persist (immutable identity
  fields preserved);
- errors are scoped per run (`run_id`) and do not poison later
  `error_code`;
- rerunning `static` with a different APK clears stale results/reports
  and does not regress a `basic`/`full` session.

## Verdict convention

This is a cross-vector contract. The summary of every check carries the
consolidated `status` plus separate `detection` and `bypass` verdicts,
so a consumer never needs to infer one from the other.

### Status and dual verdicts

- `status`: `OK` = protection worked / resisted; `FALHOU` = bypass won
  (or the app failed the check); `SKIP` = not exercised, inconclusive,
  weak evidence or coverage gap; `N/A` = no protection to bypass (always
  with a reason); `ERROR` = check did not execute.
- `detection.status`: `detected`, `indicated` (static/indirect),
  `suspected` (weak pinning evidence), `not_detected`, `inconclusive`,
  `not_applicable`.
- `bypass.status`: `bypassed`, `resisted`, `not_exercised` (protection
  exists but the bypass was not evaluated), `not_applicable` (no
  protection to bypass).
- `SKIP`/`ERROR` mean missing coverage or inconclusive measurement, never
  "protection absent". A generic death is not attributed to a vector
  without specific evidence.

### Contract rules

1. **Self-report is never bypass success.** Hook installation/loading
   logs (`hook_installed`, `hook_applied`, `observed`, "instalado",
   "carregado") do not prove the protection was defeated. Success
   requires a concrete neutralization or an app-visible detection
   correlation, and the app must remain demonstrably alive.
2. **Death needs an attributed RASP cause.** `classify_failure` with
   `is_rasp=True` may support "protection resisted"; instrumentation
   crash, start timeout, baseline death, operator-framework death and
   unclassified death are inconclusive (`None`), never `False`/"resisted".
   Vector-specific classification restricts the allowed categories
   (`ssl_pinning`: `tls`; `anti_proxy`: `proxy`/`vpn`).
3. **Query/read without reaction never defeats a bypass.** A proxy/VPN
   query, an emulator channel query or a filesystem probe is an
   indication, not protection. Secondary/context emulator channels never
   defeat a bypass, and a path reported as both masked and exposed is not
   double-counted.
4. **No protection → `N/A` with a reason.** Every check that finds no
   protection in the APK and no dynamic reaction sets
   `protection_detected=False`, `bypass_successful=None` and a
   `bypass_skipped_reason`/`verdict_reason`. It never reports `OK`
   ("protection worked") or `FALHOU` ("bypass won") on a clean app.
   Weak/suspected pinning becomes `SKIP`, not "not detected".
5. **Weak/generic signals stay context.** Generic scans
   (`module_dir_scan`, `fd_scan`, `native_dir_scan`,
   `native_fd_symlink_scan`, isolated `dl_iterate_phdr`, tmp dir,
   `native_read_tracerpid`, `native_pread_tracerpid`) do not sustain a
   verdict; library/SDK static owners are downgraded; logcat is
   supporting evidence.
6. **Unified `evidence_strength` vocabulary.**
   - SSL pinning (standalone and combined): `pin`, `tls_only`,
     `config_only`, `none`. Only `pin` (a pin-specific path exercised)
     sustains unpinning success; `tls_only`/`config_only`/`none` are
     inconclusive/not exercised.
   - Hook checks: `neutralized`, `observed`, `hook_applied`,
     `hook_installed`, `none`. Only `neutralized` sustains bypass
     success.
   - Proxy/emulator: `masked`, `observed`, `none`. A real mask or an
     observed reaction is required; queries/installed-only states do not
     count as a win.
7. **Repack/instrumentation self-report is not target detection.**
   Operator tool/module logcat tags are filtered from app evidence and
   vendor signal classification.

### Reference patterns per check

| Check | What counts toward protection | What counts toward bypass success | Inconclusive / N/A |
|---|---|---|---|
| `anti_root` | Strong static/dynamic root checks; a reaction observed with a real query | Neutralization correlated with an observed query; app demonstrably alive | Query/install-only, unattributed death, no protection (`N/A`) |
| `anti_frida` | High-confidence static anti-Frida evidence or observed dynamic detection signals | Concrete neutralization/detection correlated with the bypass, not load logs | Agent/application death (`ERROR`/inconclusive), no protection (`N/A`) |
| `anti_hooking` | Observed strong detection or static strong evidence | `neutralized` only; `layer_incomplete` blocks success; `observed`/`hook_installed`/`hook_applied` are not success | Unattributed death, blocked audit, no protection (`N/A`) |
| `anti_tampering` | Static integrity APIs or dynamic read of signatures; probe requires installed hook + real signature read | `tamper-applied` confirmation with the app surviving/usable; unsupported technique → `SKIP` coverage gap | Unknown liveness, blocked audit, no protection (`N/A`) |
| `ssl_pinning` | Confirmed static pinning (OkHttp, TrustManager, real NSC `<pin-set>`, TrustKit, Flutter, native, WebView) | Pin-specific evidence (`pin`) with app alive; generic TLS host is diagnostic only | `tls_only`/`config_only`/`none`, TLS errors blocking handshake, instrumentation/anti-Frida death, weak static (`SKIP`), no pinning (`N/A`) |
| `anti_proxy` | Query plus reaction/verdict/mask (Java, native, environment) | Real neutralization/mask correlated with an observed query; only proxy/VPN death counts as resistance | Query-only, root/other-vector death, no app proxy/VPN query (`N/A`) |
| `anti_emulator` | Decisive channel query/reaction or decisive static evidence | Decisive mask/neutralization; secondary channels never defeat; masked/exposed same path deduplicated; physical devices keep real values | Context signals, unclassified death, no protection (`N/A`) |

Unified observation rules also include: telephony arguments forwarded,
unknown-PID liveness stays `None`, emulator fingerprint context terms are
not threats, `virtual` input names are not physical-device markers, SSL
markers/host matching are narrow, weak static pinning promoted only with
dynamic pin evidence, and profile errors surfaced in results.

## Checks

### Static

- Droid ASC is the only engine; there is no `builtin`/`off`/byte-scan
  fallback.
- Profile: DEX, native libs, manifest, resources, assets, JS/Hermes
  bundles, owners (`apk`, `library`, `third_party_sdk`, `unknown`),
  confidence and evidence.
- `effective` separates indication from context; library/SDK owners are
  downgraded; profile errors are exposed in the vector view.
- Cache keyed by APK hash; `_PROFILE_MEMO` is LRU-bounded. Local profiles
  use `--stage static --apk <file>` (with `--package`).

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

- Processes, ports (including the real stealth port), threads,
  libraries/memfd and native/Java probes.
- Detects `memcmp`/`strcmp`, `File.exists`, `Runtime.exec`,
  `Class.forName`, `ClassLoader`, maps/status, fd symlinks, dual-read
  maps in a common address range, `dl_iterate_phdr`, RWX, netlink and
  `pread` `TracerPid`.
- Generic signals (`native_fd_symlink_scan`, isolated
  `dl_iterate_phdr`, tmp dir, read/pread TracerPid) do not sustain a
  verdict.
- Native + Java bypass phase; success requires neutralization/evidence,
  not just “app alive” or load self-reports.
- Agent death is `ERROR`/inconclusive, not app detection.
- `frida-server` is downloaded only after SHA-256 verification against
  the published release digest (or `RASPILOT_FRIDA_SHA256` override);
  cache entries are rechecked.

### Anti-hooking

- Frameworks, modules, processes, Java/native hooks and artifacts.
- Module or Frida; duplicate Java layer installation is avoided.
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
  Flutter, WebView and pinning strings, with confidence/owner. Real NSC
  `<pin-set>` is required; an empty config is not pinning. OkHttp
  `CertificatePinner` evidence requires configured pins.
- Dynamic: `CertificatePinner`, TrustManager, WebView, Flutter, native
  custom verify (`SSL_set_custom_verify`) and late-loaded modules.
- Evidence split: `tls_host_seen` (diagnostic) vs
  `pin_bypassed` (pin-specific). Only the latter sustains success.
- TLS/pinning errors in logcat block success; death is classified only
  with `allowed_categories=("tls",)`.
- Weak/suspected pinning becomes `SKIP`, not “not detected”;
  instrumentation/anti-Frida death is environment/inconclusive.

### Anti-proxy/VPN

- Java: `ProxySelector`, `Proxy`, `LinkProperties`,
  `NetworkCapabilities`, `VpnService`, `Settings`, `NetworkInterface`.
- Native/environment: `getifaddrs`, `/proc/net/route` with
  `tun`/`ppp`/`wg`, `http_proxy`/`https_proxy`.
- A query alone is indication; protection requires a reaction/verdict/
  real mask. Mask is emitted only for real values. `TRANSPORT_VPN` is
  resolved from the platform constant.
- Death is classified only by proxy/VPN categories; app-kill noise is
  filtered structurally (real stack/backtrace required).
- Apps that never query proxy/VPN are `N/A` with a reason.

### Anti-emulator

- Device: props, build, sensors, `/proc/cpuinfo`, `/sys/class/input`,
  `ro.hardware.egl`, `ro.build.characteristics`, ABI/ABI-list.
- App: decisive and secondary channels; a decisive query is indication,
  not detection. Context/fingerprint terms and `virtual` input names are
  not strong threats.
- Adaptive mask: physical devices keep real values; clean profile only
  on AVD/emulator.
- Native `stat/open/openat/fdopen` and Java `Os.stat/access`, `File.*`;
  file probes are batched into one adb shell call.
- Unclassified death is inconclusive; post-window recheck; secondary
  channels never defeat a bypass.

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

The `full` stage reaches repack only through the destructive gate (CLI
prompt or MCP token). `basic` never repacks. `--tamper-allow-reinstall`
is mandatory for standalone `--tamper-method repack`: uninstall wipes app
data.

## MCP

stdio transport (default) or Streamable HTTP. The server uses the
official `mcp` 2.x SDK. The server startup gate also requires Droid ASC;
without it, the server exits with the same clear message as the CLI.

Tools:

| Tool | Purpose |
|---|---|
| `raspilot_start_assessment` | Create a session and start a `static`, `basic` or `full` assessment |
| `raspilot_status` / `raspilot_wait` | Status / wait (poll clamped) |
| `raspilot_cancel` | Idempotent cancellation |
| `raspilot_list_sessions` | List sessions with pending action hints |
| `raspilot_get_report` / `raspilot_get_summary` | Saved report/summary (never generates) |
| `raspilot_generate_report` | Regenerate JSON/HTML from saved state, without device |
| `raspilot_list_resources` | `raspilot://` URIs |
| `raspilot_run_check` | Run one check on the session |
| `raspilot_check_*` | Per-vector shortcuts |
| `raspilot_bypass_ssl_pinning` | SSL bypass (requires detection phase done) |
| `raspilot_test_repack` | Two-step destructive repack |

Fields and validation:

- `raspilot_start_assessment(package_name, device_id?, stage="full",
  mode?, only?, skip?, timeout?)`: `package_name` validated; `stage` must
  be `static`, `basic` or `full`; `mode` is `detect`, `bypass` or
  `stealth`; `only`/`skip` items must be in `KNOWN_CHECKS` (`anti_root`,
  `anti_frida`, `anti_hooking`, `anti_tampering`, `anti_emulator`,
  `anti_proxy`, `ssl_pinning`); explicit `device_id` or
  `RASPILOT_DEVICE` is required on every start call (the device-less
  static path is CLI `--stage static --apk`).
- `raspilot_run_check(session_id, check, mode?, timeout?)`: preserves
  other results; `mode="bypass"` requires the session to have already
  reached `basic` or `full` (detection phase), otherwise
  `invalid_session_state`.
- `raspilot_test_repack(session_id, variants?, gadget?, confirmation?,
  timeout?)`: without confirmation returns a single-use token; with the
  token runs once, bound to session/device/variants/gadget. The app is
  uninstalled/reinstalled and data may be wiped.
- `raspilot_generate_report(session_id, write_html=True, timeout?)`
  regenerates reports without a device.

Resources: `raspilot://sessions`,
`raspilot://sessions/{id}/session.json`, `summary.json`, `report.json`,
`report.html`, `static.json` and `checks/{check}.json`. The served
`session.json` is sanitized (no passwords/token hash).

Error codes: `invalid_argument`, `asc_unavailable`, `session_not_found`,
`session_busy`, `invalid_session_state`, `confirmation_required`,
`confirmation_expired`, `confirmation_mismatch`, `invalid_confirmation`,
`device_required`, `device_mismatch`, `timeout`, `cancelled`,
`interrupted`, `partial`, `check_error`, `connect_error`,
`pipeline_error`, `internal_error`, `session_error`.

CLI equivalence:

```bash
python main.py --package com.example.app --stage static --apk ./app.apk
python main.py --package com.example.app --stage basic
python main.py --package com.example.app --stage full
python main.py --session <SESSION_ID> --stage report
```

## Reports

`report.json`:

- `metadata`: tool/version, timestamp, device, package, session id,
  `run.cli_args`, scripts, baseline, static, and repack outcome.
- `summary`: per-check `status`, `detection`, `bypass`, `evidence_strength`,
  skip reasons and coverage gaps.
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
- `ProxyShield` resolves `NetworkCapabilities.TRANSPORT_VPN` from the
  platform constant, with a documented literal fallback.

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

`--avd` starts the configured AVD, audits and stops it at the end. The
device/AVD lock is acquired before boot, so a second session on the same
emulator fails fast without paying the boot. `--avd-config` points to the
JSON config; `--avd-check` validates the environment without running the
audit. Use an AVD for disposable environments or emulator behavior.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The suite covers CLI, sessions, MCP, checks, reports, scripts, error
contracts, the WITHOUT-protection matrix and executable Node smoke tests
for the bypass JS. Tests that require Node/JS engine are skipped when the
runtime is unavailable.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `adb not found` | Install platform-tools and fix `PATH` |
| `UNAUTHORIZED` | Accept USB debugging |
| `droidasc` missing / `asc_unavailable` | `pip install -r requirements.txt`; Droid ASC is mandatory |
| `frida-server did not respond` | Update `frida`/`frida-tools` and retry |
| `Static: timeout` | Increase `--static-timeout` |
| Legacy-stage session refused | Create a new session with `--stage static`, `basic` or `full` |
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
  baseline/control and the check's own observation channels.
