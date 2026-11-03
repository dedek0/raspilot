# RASPilot — Referência

> 🇺🇸 [English version](REFERENCE.en.md)

Documentação detalhada do estado atual do RASPilot. Para o guia rápido,
veja [README.md](README.md).

## Visão geral

O RASPilot é composto por:

- **CLI** (`main.py`): executa etapas, checks e relatórios.
- **`RaspilotService`** (`service.py`): orquestra device, checks,
  sessão, cancelamento e persistência.
- **Checks** (`checks/`): estático, anti-root, anti-Frida, anti-hooking,
  anti-tampering, anti-emulador, anti-proxy/VPN e SSL pinning.
- **Sessões** (`sessions.py`): estado retomável, sidecars, locks e
  recursos.
- **MCP** (`mcp_server.py` + `mcp_api.py`): transporte stdio/HTTP sobre a
  mesma camada de serviço.
- **Módulo de instrumentação** (`instrumentation/`): APK Xposed usado
  para observar/neutralizar sem injeção externa.
- **Scripts** (`scripts/`): sondas nativas/Java carregadas via Frida.

Nenhum check depende de um app específico; todos usam o pacote alvo e o
device conectado.

## Requisitos

- Python **3.10+**
- `adb` e device autorizado
- `frida`/`frida-tools` no host; root no device para o `frida-server`
- Opcional: Android SDK + JDK (módulo)
- Opcional: `apktool` 3.x, `zipalign`/`apksigner`, `keytool` (repack)
- Opcional: Droid ASC (`requirements-static.txt`)
- Opcional: `mcp` 2.x (`requirements-mcp.txt`)

## CLI

```bash
python main.py --package com.example.app [opções]
```

### Etapas

| Etapa | Comportamento |
|---|---|
| `static` | Perfil do APK; não abre Frida nem spawna o app |
| `detect` | Observação sem bypass |
| `bypass` | Observação + bypass; exige `detect` na mesma sessão |
| `full` | Pipeline completo (default) |
| `report` | Regenera relatório do estado salvo; não precisa de device |

### Flags

| Flag | Descrição |
|---|---|
| `--package` | Package alvo; pode ser omitido ao retomar com `--session` |
| `--device-id` | Serial ADB |
| `--wifi` | Endereço para `adb connect` |
| `--stage` | `static`, `detect`, `bypass`, `full` ou `report` |
| `--only` | Executa só os checks informados (repetível) |
| `--skip` | Pula checks informados |
| `--session` | Retoma sessão existente |
| `--state-dir` | Diretório das sessões |
| `--list-sessions` / `--show-session` | Lista/mostra sessão e sai |
| `--output-dir` | Diretório dos relatórios (default `reports/`) |
| `--json-only` | Só JSON |
| `--apk` | APK local; evita `adb pull` |
| `--window` | Janela de observação (default 15s) |
| `--baseline-window` | Janela do baseline (default 5s) |
| `--no-baseline` | Não executa baseline sem instrumentação |
| `--mode` | `detect`, `bypass` ou `stealth` |
| `--no-java` | Não carrega hooks Java |
| `--hook-method` | `frida`, `module` ou `auto` |
| `--proxy-method` | `frida`, `module` ou `auto` |
| `--emulator-method` | `frida`, `module` ou `auto` |
| `--module-apk` | APK do módulo já compilado |
| `--static-engine` | `auto`, `asc`, `builtin` ou `off` |
| `--static-timeout` | Timeout por consulta ASC |
| `--java-timeout` | Timeout da bridge Java |
| `--js-runtime` | `qjs` ou `v8` |
| `--avd` / `--avd-config` / `--avd-name` / `--avd-check` | Ambiente emulado |

### Anti-tampering e repack

| Flag | Descrição |
|---|---|
| `--tamper-method` | `auto`, `static`, `frida` ou `repack` |
| `--tamper-allow-reinstall` | Autoriza o repack destrutivo |
| `--tamper-variant` | `asset`, `dex`, `resource`, `manifest`, `gadget`, `all` |
| `--tamper-installer` | Instalador simulado no repack |
| `--tamper-no-restore` | Não reinstala o APK original |
| `--tamper-keep-artifacts` | Mantém APKs/artefatos |
| `--tamper-timeout` | Timeout por operação do repack |
| `--tamper-gadget` | `.so`/`.so.xz` do Frida Gadget |
| `--tamper-gadget-port` | Porta local do Gadget |
| `--tamper-gadget-mode` | `listen`, `wait` ou `script` |
| `--tamper-gadget-script` | Script JS do modo `script` |
| `--tamper-key` | Keystore original (preserva assinante) |
| `--tamper-key-alias` / `--tamper-key-pass` / `--tamper-store-pass` | Credenciais da chave |

## Sessões e estado

Cada execução cria `~/.raspilot/sessions/<id>/` (ou `--state-dir`).

```text
session.json    estado público, sem senhas/token
meta.json       índice leve (listagem)
progress.json   status/heartbeat (polling)
report.json     relatório JSON
summary.json    resumo por check
report.html     relatório visual
static.json     perfil estático
checks/         resultado bruto por check
artifacts/      artefatos do repack, quando mantidos
secrets.json    senhas de keystore (0600, interno)
```

Arquivos e diretórios de sessão são `0600`/`0700`. Senhas nunca vão para
`session.json`, `--show-session` ou recursos MCP.

Status: `pending`, `running`, `succeeded`, `failed`, `cancelled`,
`interrupted`. Um `running` sem processo dono vira `interrupted` na
leitura.

Concorrência:

- lock por sessão e por device;
- `run_check`/`run_repack` recusam sessão `pending`/`running`;
- cancelamento é idempotente e sobrevive a saves do runner;
- `wait`/`wait_for_status` usam `progress.json` e não releem o estado
  inteiro a cada tick.

Configuração e erros:

- `state.config` é atualizado em resume/persist (campos imutáveis de
  identidade são preservados);
- erros são escopados por execução e não contaminam `error_code` de runs
  seguintes;
- reexecutar `static` com APK diferente limpa resultados/relatórios
  antigos e não regride uma sessão `full`.

## Checks

### Estático

- Motor `auto`: Droid ASC quando instalado, fallback para varredura de
  bytes; `builtin` força bytes; `off` desabilita.
- Perfil: DEX, libs nativas, manifesto, recursos, assets, bundles JS/
  Hermes, owners (`apk`, `library`, `third_party_sdk`, `unknown`),
  confiança e evidências.
- `effective` separa indício de contexto; owners de biblioteca/SDK são
  rebaixados.
- Cache por hash do APK; `_PROFILE_MEMO` limitado por LRU.

### Anti-root

- Device: `su`, Magisk/KernelSU/APatch, `/data/adb/modules`,
  `/debug_ramdisk/su`, overlay/magic mount em `/proc/1/mountinfo`,
  `pm list packages -u`, busybox e props.
- App: checagens fortes (`su`, root manager, caminhos, `Runtime.exec`)
  separadas de contexto (`ro.debuggable`, `ro.secure`, build type).
- Bypass módulo/Frida só conta neutralização correlacionada a uma consulta
  observada; eventos de instalação não contam.
- Morte/crash usa `classify_failure`; instrumentação não é “proteção
  resistiu”.

### Anti-Frida

- Processos, portas (incluindo a porta stealth real), threads,
  bibliotecas/memfd e sondas nativas/Java.
- Detecta `memcmp`/`strcmp`, `File.exists`, `Runtime.exec`,
  `Class.forName`, `ClassLoader`, maps/status, fd symlinks, dual-read
  maps, `dl_iterate_phdr`, RWX, netlink e `pread` de `TracerPid`.
- Sinais genéricos (`native_fd_symlink_scan`, `dl_iterate_phdr` isolado,
  tmp dir) ficam fora do veredito.
- Bypass nativo + fase Java; sucesso exige neutralização/evidência, não
  apenas “app vivo”.
- Morte do agente é `ERROR`/inconclusiva, não detecção do app.

### Anti-hooking

- Frameworks, módulos, processos, hooks Java/nativos e artefatos.
- Módulo ou Frida.
- Strong/weak: `observed`-only não é sucesso; `neutralized`/máscara real
  é; `layer_incomplete` impede sucesso.
- Cobertura de stack trace, `File.list/listFiles`, `Class.forName`,
  `File.exists`, exec, propriedades, package manager e listagens.

### Anti-tampering

- Estático: assinatura, `SigningInfo`, `checkSignatures`,
  `getPackageInfo`, `MessageDigest`, CRC, Play Integrity e nativo.
- Sonda em memória (módulo/Frida): só substitui/relata quando o app lê
  assinatura (`GET_SIGNATURES`/`GET_SIGNING_CERTIFICATES`/`signingInfo`).
- Cobre API 33 `PackageInfoFlags`, `getInstalledPackages`,
  `getPackageArchiveInfo`, `getPackageInfoAsUser` e overloads de
  `checkSignatures`.
- `tamper_installed` exige hook instalado + leitura real; liveness
  desconhecida é inconclusiva.
- Técnicas sem suporte no probe viram `SKIP` com lacuna.
- Repack é o teste destrutivo separado (ver abaixo).

### SSL pinning

- Estático: OkHttp, TrustManager, NSC, TrustKit, Conscrypt/BoringSSL,
  Flutter, WebView e strings de pinning, com confiança/owner.
- Dinâmico: hooks de `CertificatePinner`, TrustManager, WebView,
  Flutter, native custom verify e módulos tardios.
- Evidência separada: `tls_host_seen` (diagnóstico) × `pin_bypassed`
  (pin-específico). Só o segundo sustenta sucesso.
- Erros TLS/pinning no logcat impedem sucesso.
- Pinning fraco/suspeito vira `SKIP`, não “não detectado”.
- Morte por anti-Frida/instrumentação é ambiente/inconclusiva.

### Anti-proxy/VPN

- Java: `ProxySelector`, `Proxy`, `LinkProperties`,
  `NetworkCapabilities`, `VpnService`, `Settings`, `NetworkInterface`.
- Nativo/ambiente: `getifaddrs`, `/proc/net/route` com `tun`/`ppp`/`wg`,
  `http_proxy`/`https_proxy`.
- Consulta sozinha é indício; proteção exige reação/veredito/máscara
  real.
- Morte é classificada só por categorias proxy/VPN.
- Apps que não consultam proxy/VPN ficam `SKIP`.

### Anti-emulador

- Device: props, build, sensores, `/proc/cpuinfo`, `/sys/class/input`,
  `ro.hardware.egl`, `ro.build.characteristics`, ABI/ABI-list.
- App: canais decisivos e secundários; consulta decisiva é indício, não
  detecção.
- Máscara adaptativa: device físico mantém valores reais; perfil clean só
  em AVD/emulador.
- Cobertura nativa `stat/open/openat/fdopen` e Java `Os.stat/access`,
  `File.*`.
- Morte não classificada é inconclusiva; rechecagem pós-janela.

### Repack (destrutivo)

Fluxo:

1. pull e cópia dos APKs originais (base + splits);
2. observação do app original;
3. controle re-assinado sem alteração de conteúdo;
4. variantes com conteúdo alterado;
5. restore do APK original.

Variantes:

- `asset`: asset marcador.
- `dex`: classe smali inofensiva.
- `resource`: recurso em `resources.arsc`.
- `manifest`: meta-data no manifesto.
- `gadget`: Frida Gadget + config + provider; modos `listen`, `wait`,
  `script`.

Controles:

- `resigned`: mesma base, assinante novo (ou `--tamper-key`).
- `rebuilt`: decodificado/reconstruído sem alteração.
- `gadget-control`: provider/libs sem carregar o Gadget.

Guardas:

- recusa APK já contaminado por marcadores de repack;
- no modo debug, recusa controle com o mesmo certificado do instalado;
- `--apk` exige `aapt2`, package name correto e conjunto completo de
  splits;
- falha de assinatura de qualquer split aborta o build;
- `zipalign -p` + `-P 16` quando suportado, com verificação;
- `rebuilt-dex` + `dex` compartilham uma decodificação;
- falha de restore preserva os artefatos.

`--tamper-allow-reinstall` é obrigatório: o uninstall apaga os dados.

## MCP

Transporte stdio (default) ou Streamable HTTP. O servidor usa o SDK
oficial `mcp` 2.x.

Ferramentas:

| Ferramenta | Uso |
|---|---|
| `raspilot_start_assessment` | Cria sessão e inicia assessment |
| `raspilot_status` / `raspilot_wait` | Status / espera |
| `raspilot_cancel` | Cancelamento idempotente |
| `raspilot_list_sessions` | Lista sessões |
| `raspilot_get_report` / `raspilot_get_summary` | Relatório/resumo |
| `raspilot_list_resources` | URIs `raspilot://` |
| `raspilot_run_check` | Executa um check na sessão |
| `raspilot_check_*` | Atalhos por vetor |
| `raspilot_bypass_ssl_pinning` | Bypass SSL |
| `raspilot_test_repack` | Repack em duas etapas |

Recursos: `raspilot://sessions`,
`raspilot://sessions/{id}/session.json`, `summary.json`, `report.json`,
`report.html`, `static.json` e `checks/{check}.json`. O `session.json`
servido é sanitizado (sem senhas/hash de token).

Contrato:

- tudo opera em `session_id`;
- device explícito (`device_id` ou `RASPILOT_DEVICE`); sem ele,
  `device_required`;
- repack sem `confirmation` devolve token; com token, executa uma única
  vez, vinculado a sessão/device/variantes/gadget;
- timeouts por ferramenta; códigos estáveis (`session_not_found`,
  `session_busy`, `invalid_session_state`, `confirmation_*`,
  `device_required`, `timeout`, `cancelled`, `check_error`,
  `connect_error`, `pipeline_error`).

## Relatórios

`report.json`:

- `metadata`: tool/versão, timestamp, device, package, session id,
  `run.cli_args`, scripts, baseline, static.
- `summary`: status, detecção e bypass por check.
- `execution_log`: trilha do que foi tentado/encontrado.
- `details`: resultado completo por check, incluindo evidências,
  observações, artefatos, cobertura e logcat.

`report.html` usa o mesmo documento. O `summary.json` é a versão curta
para automação.

## Instrumentação

O módulo é um APK Xposed (`instrumentation/`) com camadas:

- `HookShield`: anti-hook.
- `RootShield`: root.
- `TamperShield`: assinatura/integridade.
- `EmulatorShield`: emulador.
- `ProxyShield`: proxy/VPN.
- `TlsShield`: CA de proxy/pinning no modo proxy bypass.
- `Evidence`: eventos no logcat (`RASPilotModule: EVT|...`).

Build:

```bash
./instrumentation/setup_toolchain.sh
./instrumentation/build.sh --hook bypass --root bypass --tamper bypass \
  --emu off --proxy bypass --target com.example.app --label bypass
```

O modo de fase é aplicado em runtime por
`persist.raspilot.module.config`. O APK é cacheado por hash dos fontes;
`observe`/`bypass`/`probe`/`mask` não entram na chave.

Cobertura: Java `Class.forName`, `ClassLoader`, `File.exists` e
variantes, `Runtime.exec`, `ProcessBuilder`, `SystemProperties`,
package manager/listagens, stack trace, `File.list/listFiles`,
telefonia, `Settings.Secure`, `NetworkCapabilities`, `ProxySelector`,
`VpnService` e TLS. Código nativo puro não é coberto; o relatório expõe
`coverage.not_covered`.

## AVD

`--avd` sobe o AVD configurado, audita e encerra no final. `--avd-config`
aponta o JSON de configuração; `--avd-check` valida o ambiente sem rodar a
auditoria. Use AVD quando precisar de ambiente descartável ou de
comportamento de emulador.

## Testes

```bash
pip install -r requirements-dev.txt
pytest -q
```

A suíte cobre CLI, sessões, MCP, checks, relatórios, scripts e contratos
de erro. Testes que exigem Node/engine JS são pulados quando o runtime
não está disponível.

## Solução de problemas

| Sintoma | Solução |
|---|---|
| `adb não encontrado` | Instale platform-tools e ajuste o `PATH` |
| `UNAUTHORIZED` | Aceite a depuração USB |
| `frida-server não respondeu` | Atualize `frida`/`frida-tools` e tente de novo |
| `Estático: timeout` | Aumente `--static-timeout` ou use `builtin` |
| `build do módulo falhou` | Instale SDK/JDK ou use `--module-apk` |
| `apktool não encontrado` | Instale 3.x e rode `tools/setup_repack.sh` |
| MCP sem tools | `pip install -r requirements-mcp.txt` |
| MCP `device_required` | Passe `device_id` ou `RASPILOT_DEVICE` |
| Repack falhou no restore | Artefatos são preservados; reinstale manualmente |

## Limitações

- Repack é destrutivo e não cobre attestation server-side/Play Integrity.
- Estático mostra superfície, não comportamento.
- Se o app bloqueia a instrumentação, o check pode virar `ERROR`/`SKIP`
  com motivo, em vez de veredito.
- Cobertura nativa é parcial; Flutter/Cronet/QUIC, pinning nativo e
  verificações puramente nativas podem aparecer como lacuna.
- Dispositivos com root/Magisk/Vector/LSPosed mudam o baseline; use um
  device descartável para resultados reproduzíveis.
- O logcat é evidência de apoio; o veredito vem da correlação com
  baseline/controle.
