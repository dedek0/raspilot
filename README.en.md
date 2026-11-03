# ✈ RASPilot

> 🇧🇷 [Versão em português](README.md)

**Android RASP audit autopilot.** RASPilot connects over ADB, runs
anti-root, anti-Frida, anti-hooking, anti-tampering, anti-emulator,
anti-proxy/VPN and SSL pinning checks, and produces JSON/HTML reports.
It also exposes everything as an **MCP** server for Claude Code,
OpenCode, Codex and other harnesses.

- [Quick start](#quick-start) · [Checks](#checks) · [MCP](#mcp-server) ·
  [Limitations](#limitations) · [Full reference](REFERENCE.en.md)

## Requirements

- Python **3.10+**
- `adb` in `PATH` and an authorized device (`adb devices`)
- `frida`/`frida-tools` on the host; root on the device for `frida-server`
- **Optional:** Android SDK + JDK for the instrumentation module
- **Optional:** `apktool`/`zipalign`/`apksigner` for repack
- **Optional:** Droid ASC for semantic static analysis

## Install

```bash
git clone https://github.com/dedek0/raspilot
cd raspilot

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# semantic static analysis (optional)
pip install -r requirements-static.txt

# MCP server (optional)
pip install -r requirements-mcp.txt
```

Check the device:

```bash
adb devices
```

## Quick start

```bash
# static APK profile
python main.py --package com.example.app --stage static

# detection without bypass (prints the session ID)
python main.py --package com.example.app --stage detect

# bypass on the same session
python main.py --session <SESSION_ID> --stage bypass

# full pipeline
python main.py --package com.example.app --stage full

# regenerate the report without a device
python main.py --session <SESSION_ID> --stage report
```

Useful examples:

```bash
# specific device / Wi-Fi ADB
python main.py --package com.example.app --device-id emulator-5554
python main.py --package com.example.app --wifi 192.168.0.10:5555

# one check or skip checks
python main.py --package com.example.app --only anti_proxy
python main.py --package com.example.app --skip anti_emulator ssl_pinning

# use the on-device module when a hooking framework is available
python main.py --package com.example.app \
  --hook-method module --proxy-method module --emulator-method module

# local APK, no device, static stage
python main.py --stage static --apk ./app.apk
```

### Main flags

| Flag | Purpose |
|---|---|
| `--package` | Target package |
| `--device-id` / `--wifi` | ADB serial or Wi-Fi address |
| `--stage` | `static`, `detect`, `bypass`, `full` or `report` |
| `--session` | Resume an existing session |
| `--state-dir` | Session directory (default `~/.raspilot/sessions`) |
| `--list-sessions` / `--show-session` | List or inspect a session |
| `--only` / `--skip` | Run or skip specific checks |
| `--window` | Observation window (default 15s) |
| `--output-dir` | Report directory (default `reports/`) |
| `--json-only` | JSON only, no HTML |
| `--apk` | Local APK (skips `adb pull`) |
| `--hook-method` / `--proxy-method` / `--emulator-method` | `auto`, `frida` or `module` |
| `--module-apk` | Use a prebuilt module APK |
| `--tamper-method repack` | Destructive repack test |
| `--tamper-allow-reinstall` | Confirms app data may be wiped |

Full table: [REFERENCE.en.md](REFERENCE.en.md#cli).

## Sessions and stages

Each run creates a session under `~/.raspilot/sessions/<id>/`:

```text
session.json    public state (no secrets)
meta.json       lightweight listing index
progress.json   status/heartbeat for polling
report.json     JSON report
summary.json    per-check summary
report.html     visual report
static.json     static profile
checks/         raw result per check
artifacts/      repack artifacts, when kept
secrets.json    keystore passwords (0600, internal)
```

Stages:

- `static`: APK profile, no Frida/spawn.
- `detect`: observation without bypass.
- `bypass`: observation + bypass; requires `detect` in the same session.
- `full`: complete pipeline.
- `report`: regenerate JSON/HTML from saved state, no device.

Sessions are resumable. State uses per-session/device locks, heartbeat,
idempotent cancellation and terminal statuses (`succeeded`, `failed`,
`cancelled`, `interrupted`). Repack uses a two-step confirmation with a
single-use token bound to the payload.

## Checks

| Check | What it does |
|---|---|
| `static` | APK profile: DEX, native libs, manifest, resources, bundles, owners/confidence |
| `anti_root` | Device root and app root checks; strong evidence separated from context |
| `anti_frida` | Frida/agent detection and app reaction; native + Java bypass when applicable |
| `anti_hooking` | Hooking frameworks/hooks and app reaction; module or Frida |
| `anti_tampering` | In-memory signature probe (module/Frida) with modern API coverage |
| `ssl_pinning` | Static/dynamic pinning (OkHttp, TrustManager, NSC, WebView, Flutter, native) |
| `anti_proxy` | Proxy/VPN detection (Java/native/environment); a query alone is not protection |
| `anti_emulator` | Emulator detection and adaptive mask; physical devices keep real values |
| `repack` | Destructive test: re-sign/reinstall with asset/dex/resource/manifest/gadget variants |

Verdicts separate **detection** and **bypass**. Weak evidence becomes
context/`SKIP`; a generic death is not attributed to a vector without
specific evidence. Coverage gaps and limitations are recorded in the
report.

## Repack (destructive)

Repack uninstalls and reinstalls the app; **app data is wiped**. Use a
disposable device/AVD.

```bash
python main.py --package com.example.app \
  --tamper-method repack --tamper-allow-reinstall \
  --tamper-variant dex --only anti_tampering
```

- Re-signed content-identical control + rebuilt control.
- Variants: `asset`, `dex`, `resource`, `manifest`, `gadget`.
- `--apk` requires `aapt2` and, for split apps, the full split set.
- `zipalign -p` (and `-P 16` when available) + alignment verification.
- Refuses a previously repacked baseline and a same-signer control.
- Restore reinstalls the original APK; a failed restore keeps artifacts.

Prepare the host with `./tools/setup_repack.sh`.

## MCP server

```bash
python mcp_server.py                 # stdio
python mcp_server.py --transport streamable-http --host 127.0.0.1 --port 8000
```

stdio is the default transport. HTTP on a non-loopback host requires a
bearer token. Tools operate on `session_id`; repack requires two calls
(request + confirmation). Config examples:
[examples/mcp/README.md](examples/mcp/README.md).

## Reports

- JSON/HTML under `--output-dir` (default `reports/`).
- Stable copies in the session: `report.json`, `summary.json`, `report.html`.
- `metadata.session_id` identifies the session; `summary` carries status,
  detection and bypass per check; details include evidence, artifacts,
  coverage and logcat.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `adb not found` | Install platform-tools and add it to `PATH` |
| `UNAUTHORIZED` | Accept USB debugging on the device |
| `frida-server did not respond` | `pip install -U frida frida-tools` and retry |
| `Static: timeout` | Increase `--static-timeout` or use `--static-engine builtin` |
| `module build failed` | Install SDK/JDK or use `--module-apk` |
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
