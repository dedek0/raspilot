# ✈ RASPilot

> 🇧🇷 [Versão em português](README.pt.md)

**Android RASP audit autopilot.** RASPilot connects over ADB, runs
anti-root, anti-Frida, anti-hooking, anti-tampering, anti-emulator,
anti-proxy/VPN and SSL pinning checks, and produces JSON/HTML reports.
It also exposes everything as an **MCP** server for Claude Code,
OpenCode, Codex and other harnesses.

- [Quick start](#quick-start) · [Stages](#stages) · [Checks](#checks) ·
  [MCP](#mcp-server) · [Limitations](#limitations) ·
  [Full reference](REFERENCE.md)

## Requirements

- Python **3.10+**
- `adb` in `PATH` and an authorized device (`adb devices`)
- `frida`/`frida-tools` on the host; root on the device for `frida-server`
- **Droid ASC** (`droidasc`), installed by `requirements.txt`; it is
  mandatory for every stage and every check
- **Optional:** Android SDK + JDK for the instrumentation module
- **Optional:** `apktool`/`zipalign`/`apksigner` for repack

## Install

```bash
git clone https://github.com/dedek0/raspilot
cd raspilot

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# MCP server (optional)
pip install -r requirements-mcp.txt
```

Droid ASC is not an optional extra: if it is missing, CLI and MCP fail
fast with a clear message before running anything.

Check the device:

```bash
adb devices
```

## Quick start

Run the stages in order. The first stage can run locally from an APK file
without a device; `basic` and `full` need an authorized device and root
for `frida-server`.

```bash
# 1. Static APK profile (Droid ASC; no device with --apk)
python main.py --package com.example.app --stage static --apk ./app.apk

#... or pull the APK from the connected device
python main.py --package com.example.app --stage static

# 2. Static profile + detection + bypass of all checks (no repack)
python main.py --package com.example.app --stage basic

# 3. Basic + destructive repack test (prompts before uninstalling)
python main.py --package com.example.app --stage full

# Regenerate JSON/HTML from saved state, without a device
python main.py --session <SESSION_ID> --stage report
```

Useful examples:

```bash
# specific device
python main.py --package com.example.app --device-id emulator-5554 --stage basic

# resume an existing session
python main.py --session <SESSION_ID> --stage basic
```

### Main flags

The main help shows only the essential flags. Advanced options (check
selection, windows, methods, tooling paths and repack controls) are
documented in [REFERENCE.md](REFERENCE.md#cli).

| Flag | Purpose |
|---|---|
| `--package` | Target package |
| `--stage` | `static`, `basic`, `full` or `report` |
| `--device-id` | ADB serial |
| `--apk` | Local APK (skips `adb pull`) |
| `--session` | Resume an existing session |

## Stages

| Stage | What it does |
|---|---|
| `static` | Builds the APK profile through Droid ASC; no Frida and no app spawn. With `--apk`, no device is needed. |
| `basic` | Builds/reuses the static profile, then runs detection and bypass for every check. Repack is **not** run; the report records `"repack not executed: use --stage full"`. |
| `full` | Runs everything in `basic`, then offers the destructive repack test behind the confirmation gate. Without confirmation (or when denied on the CLI), repack is skipped with an explicit reason and the rest of the report is kept. |
| `report` | Action, not an analytical stage: regenerates JSON/HTML from saved state without a device. Requires `--session`. |

`detect` and `bypass` are internal phases, not user-facing stages. A
session created with the old `detect`/`bypass` stages is refused on
resume; create a new session with `static`, `basic` or `full`.

Each run creates a session under `~/.raspilot/sessions/<id>/`:

```text
session.json         public state (no secrets)
meta.json            lightweight listing index
progress.json        status/heartbeat for polling
cancel.json          cross-process cancellation flag
pending_action.json  destructive action confirmation state
report.json          JSON report
summary.json         per-check summary
report.html          visual report
static.json          static profile
checks/              raw result per check
artifacts/           repack artifacts, when kept
secrets.json         keystore passwords (0600, internal)
```

Sessions are resumable and use per-session/device locks. Terminal statuses
are `succeeded`, `succeeded_with_errors` (`error_code="partial"`), `failed`,
`cancelled` and `interrupted`; a session whose owner process disappears is
reconciled to `interrupted`. Repack confirmation uses a single-use token
bound to the payload, session and device.

## Checks

| Check | What it does |
|---|---|
| `static` | APK profile through Droid ASC: DEX, native libs, manifest, resources, bundles, owners/confidence |
| `anti_root` | Device root and app root checks; strong evidence separated from context |
| `anti_frida` | Frida/agent detection and app reaction; native + Java bypass when applicable |
| `anti_hooking` | Hooking frameworks/hooks and app reaction; module or Frida |
| `anti_tampering` | In-memory signature probe (module/Frida) with modern API coverage |
| `ssl_pinning` | Static/dynamic pinning (OkHttp, TrustManager, NSC, WebView, Flutter, native) |
| `anti_proxy` | Proxy/VPN detection (Java/native/environment); a query alone is not protection |
| `anti_emulator` | Emulator detection and adaptive mask; physical devices keep real values |
| `repack` | Destructive test: re-sign/reinstall with asset/dex/resource/manifest/gadget variants |

Reports separate **detection** and **bypass** per check. The unified
verdict convention is a contract: installation self-reports are not
bypass success, death only counts when attributed to RASP, queries without
a reaction never defeat a bypass, and an app without protection is `N/A`
with a reason. See [REFERENCE.md](REFERENCE.md#verdict-convention).

## Repack (destructive)

In `full`, repack runs after the checks only after explicit confirmation
(CLI prompt, or a single-use MCP token). It uninstalls and reinstalls the
app, and **app data is wiped**. Use a disposable device/AVD. Variants,
controls, host setup and standalone repack options are documented in
[REFERENCE.md](REFERENCE.md#repack-destructive).

## MCP server

```bash
python mcp_server.py                 # stdio
python mcp_server.py --transport streamable-http --host 127.0.0.1 --port 8000
```

stdio is the default transport. HTTP on a non-loopback host requires a
bearer token. Tools operate on `session_id`; each `raspilot_start_assessment`
call requires an explicit `device_id` or `RASPILOT_DEVICE` (for device-less
static profiles, use the CLI `--stage static --apk`). `stage` is
`static`, `basic` or `full`. Repack requires two calls (request + token),
and `raspilot_generate_report` regenerates reports without a device.
Config examples:
[examples/mcp/README.md](examples/mcp/README.md).

## Reports

- JSON/HTML in the report directory (default `reports/`).
- Stable copies in the session: `report.json`, `summary.json`, `report.html`.
- `metadata.session_id` identifies the session; `summary` carries status,
  `detection` and `bypass` verdicts, `evidence_strength`, and skip reasons
  per check; details include evidence, artifacts, coverage and logcat.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `adb not found` | Install platform-tools and add it to `PATH` |
| `UNAUTHORIZED` | Accept USB debugging on the device |
| `droidasc` missing / `asc_unavailable` | `pip install -r requirements.txt`; Droid ASC is mandatory |
| `frida-server did not respond` | `pip install -U frida frida-tools` and retry |
| `Static: timeout` | Increase the static timeout (advanced CLI options, see REFERENCE.md) |
| Legacy stage session refused | Create a new session with `--stage static`, `basic` or `full` |
| `module build failed` | Install SDK/JDK or use a prebuilt module APK (see REFERENCE.md) |
| `apktool not found` | Install apktool 3.x and run `./tools/setup_repack.sh` |
| MCP lists no tools | Confirm `pip install -r requirements-mcp.txt` |
| MCP `device_required` | Pass `device_id` or set `RASPILOT_DEVICE` |

## Limitations

- Repack is destructive and does not cover server-side attestation/Play Integrity.
- Static analysis shows surface, not behavior.
- The Java layer depends on the Frida bridge or the module; if the app
  blocks instrumentation, the check becomes `ERROR`/`SKIP` with a reason.
- Native coverage is partial; Flutter/Cronet/QUIC and native pinning may
  appear as a coverage gap.
- Logcat is supporting evidence, not a verdict.

## Development

```bash
pip install -r requirements-dev.txt
pytest -q
```

The suite covers CLI, sessions, MCP, checks, reports and scripts. Tests
that require Node/JS engine are skipped when the runtime is unavailable.

Full documentation (all flags, verdict contract, MCP tools, repack
controls): [REFERENCE.md](REFERENCE.md).
