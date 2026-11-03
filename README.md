# ✈ RASPilot

> 🇺🇸 [English version](README.en.md)

**Piloto automático de auditoria RASP para Android.** O RASPilot conecta
via ADB, executa verificações anti-root, anti-Frida, anti-hooking,
anti-tampering, anti-emulador, anti-proxy/VPN e SSL pinning, e gera
relatórios JSON/HTML. Também expõe tudo como servidor **MCP** para Claude
Code, OpenCode, Codex e outros harnesses.

- [Uso rápido](#uso-rápido) · [Checks](#checks) · [MCP](#servidor-mcp) ·
  [Limitações](#limitações) · [Referência completa](REFERENCE.md)

## Requisitos

- Python **3.10+**
- `adb` no `PATH` e device autorizado (`adb devices`)
- `frida`/`frida-tools` no host; no device, root para o `frida-server`
- **Opcional:** Android SDK + JDK para o módulo de instrumentação
- **Opcional:** `apktool`/`zipalign`/`apksigner` para o repack
- **Opcional:** Droid ASC para análise estática semântica

## Instalação

```bash
git clone https://github.com/dedek0/raspilot
cd raspilot

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# análise estática semântica (opcional)
pip install -r requirements-static.txt

# servidor MCP (opcional)
pip install -r requirements-mcp.txt
```

Confira o device:

```bash
adb devices
```

## Uso rápido

```bash
# perfil estático do APK
python main.py --package com.example.app --stage static

# detecção sem bypass (imprime o ID da sessão)
python main.py --package com.example.app --stage detect

# bypass na mesma sessão
python main.py --session <SESSION_ID> --stage bypass

# pipeline completo
python main.py --package com.example.app --stage full

# regenerar relatório sem device
python main.py --session <SESSION_ID> --stage report
```

Exemplos úteis:

```bash
# device específico / Wi-Fi ADB
python main.py --package com.example.app --device-id emulator-5554
python main.py --package com.example.app --wifi 192.168.0.10:5555

# um check ou pular checks
python main.py --package com.example.app --only anti_proxy
python main.py --package com.example.app --skip anti_emulator ssl_pinning

# usar o módulo no device quando houver framework de hooking
python main.py --package com.example.app \
  --hook-method module --proxy-method module --emulator-method module

# APK local, sem device, para o estático
python main.py --stage static --apk ./app.apk
```

### Flags principais

| Flag | Para que serve |
|---|---|
| `--package` | Package do app alvo |
| `--device-id` / `--wifi` | Serial ADB ou endereço Wi-Fi |
| `--stage` | `static`, `detect`, `bypass`, `full` ou `report` |
| `--session` | Retoma uma sessão existente |
| `--state-dir` | Diretório das sessões (default `~/.raspilot/sessions`) |
| `--list-sessions` / `--show-session` | Lista ou mostra uma sessão |
| `--only` / `--skip` | Executa ou pula checks específicos |
| `--window` | Janela de observação (default 15s) |
| `--output-dir` | Diretório dos relatórios (default `reports/`) |
| `--json-only` | Gera só JSON, sem HTML |
| `--apk` | APK local (evita `adb pull`) |
| `--hook-method` / `--proxy-method` / `--emulator-method` | `auto`, `frida` ou `module` |
| `--module-apk` | Usa um APK do módulo já compilado |
| `--tamper-method repack` | Teste destrutivo de repack |
| `--tamper-allow-reinstall` | Confirma que os dados do app podem ser apagados |

A tabela completa está em [REFERENCE.md](REFERENCE.md#cli).

## Sessões e etapas

Cada execução cria uma sessão em `~/.raspilot/sessions/<id>/`:

```text
session.json    estado público (sem segredos)
meta.json       índice leve para listagem
progress.json   status/heartbeat para polling
report.json     relatório JSON
summary.json    resumo por check
report.html     relatório visual
static.json     perfil estático
checks/         resultado bruto de cada check
artifacts/      artefatos do repack, quando mantidos
secrets.json    senhas de keystore (0600, uso interno)
```

Etapas:

- `static`: perfil do APK, sem Frida/spawn.
- `detect`: observação, sem bypass.
- `bypass`: observação + bypass; exige `detect` na mesma sessão.
- `full`: pipeline completo.
- `report`: regenera JSON/HTML do estado salvo, sem device.

Sessões são retomáveis. O estado tem lock por sessão/device, heartbeat,
cancelamento idempotente e status terminal (`succeeded`, `failed`,
`cancelled`, `interrupted`). O repack usa confirmação em duas etapas com
token de uso único vinculado ao payload.

## Checks

| Check | O que faz |
|---|---|
| `static` | Perfil do APK: DEX, nativas, manifesto, recursos, bundles e owners/confiança |
| `anti_root` | Detecta root no device e checagens de root no app; separa evidência forte de contexto |
| `anti_frida` | Detecta Frida/agente e reação do app; bypass nativo + Java quando aplicável |
| `anti_hooking` | Detecta frameworks/hooks e reação do app; módulo ou Frida |
| `anti_tampering` | Sonda de assinatura em memória (módulo/Frida), com cobertura de APIs modernas |
| `ssl_pinning` | Pinning estático/dinâmico (OkHttp, TrustManager, NSC, WebView, Flutter, nativo) |
| `anti_proxy` | Detecção de proxy/VPN (Java/nativo/ambiente); consulta sozinha não é proteção |
| `anti_emulator` | Detecção de emulador e máscara adaptativa; device físico mantém valores reais |
| `repack` | Teste destrutivo: re-assina/reinstala, variantes asset/dex/resource/manifest/gadget |

Os vereditos separam **detecção** e **bypass**. Evidência fraca vira
contexto/`SKIP`; morte genérica não é atribuída a um vetor sem sinal
específico. Limitações e cobertura aparecem no relatório.

## Repack (destrutivo)

O repack desinstala e reinstala o app; **os dados são apagados**. Use um
device/AVD descartável.

```bash
python main.py --package com.example.app \
  --tamper-method repack --tamper-allow-reinstall \
  --tamper-variant dex --only anti_tampering
```

- Controle re-assinado sem alteração + controle rebuilt.
- Variantes: `asset`, `dex`, `resource`, `manifest`, `gadget`.
- `--apk` exige `aapt2` e, em apps com splits, o conjunto completo.
- `zipalign -p` (e `-P 16` quando disponível) + verificação de alinhamento.
- Recusa base já repackada e controle com o mesmo assinante.
- Restore reinstala o APK original; falha de restore preserva artefatos.

Prepare o host com `./tools/setup_repack.sh`.

## Servidor MCP

```bash
python mcp_server.py                 # stdio
python mcp_server.py --transport streamable-http --host 127.0.0.1 --port 8000
```

O transporte padrão é stdio. HTTP em host não-loopback exige bearer token.
As ferramentas operam por `session_id`; o repack exige duas chamadas
(pedido + confirmação). Exemplos de configuração em
[examples/mcp/README.md](examples/mcp/README.md).

## Relatórios

- JSON/HTML em `--output-dir` (default `reports/`).
- Cópia estável na sessão: `report.json`, `summary.json`, `report.html`.
- `metadata.session_id` identifica a sessão; `summary` traz status,
  detecção e bypass por check; os detalhes incluem evidências, artefatos,
  cobertura e logcat.

## Solução de problemas

| Sintoma | Solução |
|---|---|
| `adb não encontrado` | Instale platform-tools e coloque no `PATH` |
| `UNAUTHORIZED` | Aceite a depuração USB no aparelho |
| `frida-server não respondeu` | `pip install -U frida frida-tools` e rode de novo |
| `Estático: timeout` | Aumente `--static-timeout` ou use `--static-engine builtin` |
| `build do módulo falhou` | Instale SDK/JDK ou use `--module-apk` |
| `apktool não encontrado` | Instale apktool 3.x e rode `./tools/setup_repack.sh` |
| MCP não lista tools | Confirme `pip install -r requirements-mcp.txt` |
| MCP `device_required` | Passe `device_id` ou defina `RASPILOT_DEVICE` |

## Limitações

- O repack é destrutivo e não cobre attestation server-side/Play Integrity.
- A análise estática mostra superfície, não comportamento.
- A camada Java depende da bridge/Frida ou do módulo; se o app bloquear a
  instrumentação, o check vira `ERROR`/`SKIP` com motivo.
- Cobertura nativa é parcial; Flutter/Cronet/QUIC e pinning nativo podem
  aparecer como lacuna no relatório.
- O logcat é evidência de apoio, não veredito.

## Desenvolvimento

```bash
pip install -r requirements-dev.txt
pytest -q
```

A suíte cobre CLI, sessões, MCP, checks, relatórios e scripts. Testes que
dependem de Node/engine JS são pulados quando o runtime não existe.
