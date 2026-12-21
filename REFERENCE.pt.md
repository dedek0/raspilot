# RASPilot — Referência

> 🇺🇸 [English version](REFERENCE.md)

Documentação detalhada do comportamento atual do RASPilot. Para o guia
rápido, veja [README.pt.md](README.pt.md).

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
device conectado. O perfil estático vem exclusivamente do Droid ASC.

## Requisitos

- Python **3.10+**
- `adb` e device autorizado (não exigido em `static` com `--apk`)
- `frida`/`frida-tools` no host; root no device para o `frida-server`
- **Droid ASC** (`droidasc`), obrigatório e instalado por
  `requirements.txt`
- Opcional: Android SDK + JDK (módulo)
- Opcional: `apktool` 3.x, `zipalign`/`apksigner`, `keytool` (repack)
- Opcional: `mcp` 2.x (`requirements-mcp.txt`)

O Droid ASC é uma barreira de startup: quando indisponível, CLI e MCP
recusam qualquer etapa com uma única mensagem clara (sem traceback e sem
varredura de bytes de fallback). A etapa `static` continua utilizável sem
device quando o APK é fornecido via `--apk`.

## CLI

```bash
python main.py --package com.example.app [opções]
```

O `--help` principal mostra só as flags essenciais (`--package`,
`--stage`, `--device-id`, `--session`, `--apk`). As demais flags seguem
disponíveis para usuários avançados e estão documentadas abaixo.

### Etapas

| Etapa | Comportamento |
|---|---|
| `static` | Perfil do APK pelo Droid ASC; sem Frida e sem spawn do app. Puxa o APK do device, salvo com `--apk`. |
| `basic` | Perfil estático + detecção e bypass de todos os checks. Não roda repack; o relatório registra `"repack not executed: use --stage full"`. |
| `full` | Tudo do `basic` e depois o repack destrutivo atrás da trava de confirmação. Default. |
| `report` | Ação, não etapa analítica: regenera JSON/HTML do estado salvo sem device. Exige `--session`. |

`detect` e `bypass` são fases internas de `basic`/`full` (e de `--mode`
ou overrides por check), não etapas para o usuário. Não há alias: sessão
criada com as antigas etapas `detect`/`bypass` é recusada ao retomar com
mensagem clara para criar uma nova sessão.

#### Trava destrutiva no `full`

O repack desinstala/reinstala o app e apaga os dados. No `full`:

- CLI: pergunta confirmação antes da etapa de repack. Recusa ou EOF
  registra um motivo explícito `repack not executed: destructive
  confirmation ...` e mantém o restante do relatório.
- MCP: `raspilot_start_assessment(stage="full")` roda os checks e para o
  repack com motivo explícito; execute a etapa destrutiva pelo contrato de
  duas chamadas de `raspilot_test_repack` (pedir token, depois confirmar).
- `basic` nunca roda repack e registra `repack not executed: use --stage
  full`.

### Flags

| Flag | Descrição |
|---|---|
| `--package` | Package alvo; pode ser omitido ao retomar com `--session` |
| `--device-id` | Serial ADB |
| `--wifi` | Endereço para `adb connect` |
| `--stage` | `static`, `basic`, `full` ou `report` |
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
| `--mode` | `detect`, `bypass` ou `stealth` (override de fase interna) |
| `--no-java` | Não carrega hooks Java |
| `--hook-method` | `frida`, `module` ou `auto` |
| `--proxy-method` | `frida`, `module` ou `auto` |
| `--emulator-method` | `frida`, `module` ou `auto` |
| `--module-apk` | APK do módulo já compilado |
| `--static-timeout` | Timeout por consulta ao Droid ASC |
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

`--tamper-method repack` exige `--tamper-allow-reinstall` em etapas que
não sejam static/report; o `full` usa sua própria trava de prompt/token.

## Sessões e estado

Cada execução cria `~/.raspilot/sessions/<id>/` (ou `--state-dir`).

```text
session.json         estado público, sem senhas/token
meta.json            índice leve (listagem)
progress.json        status/heartbeat (polling)
cancel.json          sidecar de cancelamento entre processos
pending_action.json  estado de confirmação destrutiva (só hash do token)
report.json          relatório JSON
summary.json         resumo por check
report.html          relatório visual
static.json          perfil estático
checks/              resultado bruto por check
artifacts/           artefatos do repack, quando mantidos
secrets.json         senhas de keystore (0600, interno)
```

Arquivos e diretórios de sessão são `0600`/`0700`. Senhas nunca vão para
`session.json`, `--show-session` ou recursos MCP.

Status: `pending`, `running`, `succeeded`, `succeeded_with_errors`,
`failed`, `cancelled`, `interrupted`. `succeeded_with_errors` expõe
`error_code="partial"`; um `running` sem processo dono vira `interrupted`
na leitura. SIGTERM mapeia para `interrupted` e o status terminal é
sempre persistido.

Concorrência e ciclo de vida:

- lock por sessão e por device; com `--avd`, o lock do device é
  adquirido antes do boot do AVD, então uma segunda sessão falha rápido;
- `run_check`/`run_repack` recusam sessão `pending`/`running` e
  `run_async` tem guarda entre processos;
- cancelamento é idempotente, vive em `cancel.json`, sobrevive a saves
  do runner e é consumido/limpo em sucesso;
- `wait`/`wait_for_status` usam `progress.json` em vez de reler o estado
  inteiro a cada tick, e reconciliam sessão `running` órfã;
- o progresso por check grava só os sidecars pequenos de
  metadata/progresso, não o `session.json` completo; a verificação de
  cancelamento lê o sidecar;
- timeouts do MCP pedem cancelamento cooperativo e limitam o polling;
- `run_check`/`run_repack` em sessão cancelada são recusados.

Configuração e erros:

- `state.config` é atualizado em resume/persist (campos imutáveis de
  identidade são preservados);
- erros são escopados por execução (`run_id`) e não contaminam
  `error_code` de runs seguintes;
- reexecutar `static` com APK diferente limpa resultados/relatórios
  antigos e não regride uma sessão `basic`/`full`.

## Convenção de vereditos

Este é um contrato entre vetores. O resumo de cada check traz o `status`
consolidado mais os vereditos separados `detection` e `bypass`, para que
o consumidor nunca precise inferir um a partir do outro.

### Status e vereditos duais

- `status`: `OK` = proteção funcionou / resistiu; `FALHOU` = bypass venceu
  (ou o app falhou no check); `SKIP` = não exercitado, inconclusivo,
  evidência fraca ou lacuna de cobertura; `N/A` = sem proteção a
  contornar (sempre com motivo); `ERROR` = check não executou.
- `detection.status`: `detected`, `indicated` (estático/indireto),
  `suspected` (pinning com evidência fraca), `not_detected`,
  `inconclusive`, `not_applicable`.
- `bypass.status`: `bypassed`, `resisted`, `not_exercised` (proteção
  existe mas o bypass não foi avaliado), `not_applicable` (sem proteção a
  contornar).
- `SKIP`/`ERROR` significam cobertura ausente ou medição inconclusiva,
  nunca “ausência de proteção”. Morte genérica não é atribuída a um vetor
  sem evidência específica.

### Regras do contrato

1. **Auto-relato nunca é sucesso de bypass.** Logs de instalação/carga de
   hook (`hook_installed`, `hook_applied`, `observed`, “instalado”,
   “carregado”) não provam que a proteção foi derrotada. Sucesso exige
   neutralização concreta ou correlação com detecção visível ao app, e o
   app precisa permanecer comprovadamente vivo.
2. **Morte precisa de causa RASP atribuída.** `classify_failure` com
   `is_rasp=True` pode sustentar “proteção resistiu”; crash de
   instrumentação, start timeout, morte no baseline, morte causada pelo
   framework do operador e morte não classificada são inconclusivas
   (`None`), nunca `False`/“resistiu”. A classificação por vetor restringe
   as categorias permitidas (`ssl_pinning`: `tls`; `anti_proxy`:
   `proxy`/`vpn`).
3. **Consulta/leitura sem reação nunca derrota um bypass.** Uma consulta
   de proxy/VPN, de canal de emulador ou sonda de filesystem é indício,
   não proteção. Canais secundários/contexto de emulador nunca derrotam
   um bypass, e um caminho reportado ao mesmo tempo como mascarado e
   exposto não é contado duas vezes.
4. **Sem proteção → `N/A` com motivo.** Todo check que não encontra
   proteção no APK nem reação dinâmica define `protection_detected=False`,
   `bypass_successful=None` e um `bypass_skipped_reason`/`verdict_reason`.
   Nunca reporta `OK` (“proteção funcionou”) nem `FALHOU` (“bypass
   venceu”) em app limpo. Pinning fraco/suspeito vira `SKIP`, não “não
   detectado”.
5. **Sinais fracos/genéricos ficam como contexto.** Varreduras genéricas
   (`module_dir_scan`, `fd_scan`, `native_dir_scan`,
   `native_fd_symlink_scan`, `dl_iterate_phdr` isolado, tmp dir,
   `native_read_tracerpid`, `native_pread_tracerpid`) não sustentam
   veredito; owners estáticos de biblioteca/SDK são rebaixados; logcat é
   evidência de apoio.
6. **Vocabulário unificado de `evidence_strength`.**
   - SSL pinning (isolado e combinado): `pin`, `tls_only`, `config_only`,
     `none`. Só `pin` (caminho pin-específico exercitado) sustenta sucesso
     de unpinning; `tls_only`/`config_only`/`none` são
     inconclusivos/não exercitados.
   - Checks de hook: `neutralized`, `observed`, `hook_applied`,
     `hook_installed`, `none`. Só `neutralized` sustenta sucesso de
     bypass.
   - Proxy/emulador: `masked`, `observed`, `none`. Máscara real ou reação
     observada é exigida; consultas/instalado-only não contam como
     vitória.
7. **Auto-relato de repack/instrumentação não é detecção do alvo.** Tags
   de logcat do operador/módulo são filtradas da evidência do app e da
   classificação de sinais de vendor.

### Padrões de referência por check

| Check | O que conta como proteção | O que conta como sucesso de bypass | Inconclusivo / N/A |
|---|---|---|---|
| `anti_root` | Checagens fortes estáticas/dinâmicas de root; reação observada com consulta real | Neutralização correlacionada a uma consulta observada; app comprovadamente vivo | Consulta/instalação-only, morte não atribuída, sem proteção (`N/A`) |
| `anti_frida` | Evidência estática anti-Frida de alta confiança ou sinais de detecção dinâmica observados | Neutralização/detecção concreta correlacionada ao bypass, não logs de carga | Morte do agente/app (`ERROR`/inconclusivo), sem proteção (`N/A`) |
| `anti_hooking` | Detecção forte observada ou evidência estática forte | Só `neutralized`; `layer_incomplete` bloqueia sucesso; `observed`/`hook_installed`/`hook_applied` não são sucesso | Morte não atribuída, auditoria bloqueada, sem proteção (`N/A`) |
| `anti_tampering` | APIs de integridade estáticas ou leitura dinâmica de assinatura; sonda exige hook instalado + leitura real | Confirmação `tamper-applied` com o app sobrevivendo/utilizável; técnica não suportada → `SKIP` por lacuna | Liveness desconhecida, auditoria bloqueada, sem proteção (`N/A`) |
| `ssl_pinning` | Pinning estático confirmado (OkHttp, TrustManager, `<pin-set>` real no NSC, TrustKit, Flutter, nativo, WebView) | Evidência pin-específica (`pin`) com app vivo; host TLS genérico é só diagnóstico | `tls_only`/`config_only`/`none`, erros de TLS bloqueando handshake, morte por instrumentação/anti-Frida, estático fraco (`SKIP`), sem pinning (`N/A`) |
| `anti_proxy` | Consulta mais reação/veredito/máscara (Java, nativo, ambiente) | Neutralização/máscara real correlacionada a consulta observada; só morte proxy/VPN conta como resistência | Consulta-only, morte por root/outro vetor, app sem consulta proxy/VPN (`N/A`) |
| `anti_emulator` | Consulta/reacção em canal decisivo ou evidência estática decisiva | Máscara/neutralização decisiva; canais secundários nunca derrotam; caminho mascarado/exposto deduplicado; device físico mantém valores reais | Sinais de contexto, morte não classificada, sem proteção (`N/A`) |

Regras unificadas de observação também incluem: argumentos de telefonia
repassados, liveness de PID desconhecido continua `None`, termos de
contexto de fingerprint de emulador não são ameaça, nomes de input
`virtual` não são marcadores de device físico, marcadores/casamento de
host SSL são estreitos, pinning estático fraco só é promovido com
evidência dinâmica de pin, e erros parciais do perfil aparecem nos
resultados.

## Checks

### Estático

- O Droid ASC é o único motor; não existe fallback `builtin`/`off`/
  varredura de bytes.
- Perfil: DEX, libs nativas, manifesto, recursos, assets, bundles JS/
  Hermes, owners (`apk`, `library`, `third_party_sdk`, `unknown`),
  confiança e evidências.
- `effective` separa indício de contexto; owners de biblioteca/SDK são
  rebaixados; erros parciais do perfil são expostos na visão do vetor.
- Cache por hash do APK; `_PROFILE_MEMO` limitado por LRU. Perfis locais
  usam `--stage static --apk <arquivo>` (com `--package`).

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
  maps na mesma faixa de endereço, `dl_iterate_phdr`, RWX, netlink e
  `pread` de `TracerPid`.
- Sinais genéricos (`native_fd_symlink_scan`, `dl_iterate_phdr`
  isolado, tmp dir, read/pread TracerPid) ficam fora do veredito.
- Bypass nativo + fase Java; sucesso exige neutralização/evidência, não
  apenas “app vivo” ou auto-relatos de carga.
- Morte do agente é `ERROR`/inconclusiva, não detecção do app.
- O `frida-server` só é baixado após verificação SHA-256 contra o digest
  publicado da release (ou override `RASPILOT_FRIDA_SHA256`); entradas
  em cache são reconferidas.

### Anti-hooking

- Frameworks, módulos, processos, hooks Java/nativos e artefatos.
- Módulo ou Frida; instalação duplicada da camada Java é evitada.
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
- Técnicas não suportadas viram `SKIP` com lacuna de cobertura.
- Repack é o teste destrutivo separado (veja abaixo).

### SSL pinning

- Estático: OkHttp, TrustManager, NSC, TrustKit, Conscrypt/BoringSSL,
  Flutter, WebView e strings de pinning, com confiança/owner. NSC exige
  `<pin-set>` real; config vazia não é pinning. Evidência de
  `CertificatePinner` OkHttp exige pins configurados.
- Dinâmico: `CertificatePinner`, TrustManager, WebView, Flutter, verify
  customizado nativo (`SSL_set_custom_verify`) e módulos carregados tarde.
- Evidência separada: `tls_host_seen` (diagnóstico) vs `pin_bypassed`
  (pin-específico). Só o segundo sustenta sucesso.
- Erros de TLS/pinning no logcat bloqueiam sucesso; morte é classificada
  só com `allowed_categories=("tls",)`.
- Pinning fraco/suspeito vira `SKIP`, não “não detectado”; morte por
  instrumentação/anti-Frida é ambiente/inconclusiva.

### Anti-proxy/VPN

- Java: `ProxySelector`, `Proxy`, `LinkProperties`,
  `NetworkCapabilities`, `VpnService`, `Settings`, `NetworkInterface`.
- Nativo/ambiente: `getifaddrs`, `/proc/net/route` com
  `tun`/`ppp`/`wg`, `http_proxy`/`https_proxy`.
- Consulta sozinha é indício; proteção exige reação/veredito/máscara
  real. Máscara só é emitida para valores reais. `TRANSPORT_VPN` é
  resolvido pela constante da plataforma.
- Morte é classificada só por categorias proxy/VPN; ruído de app-kill é
  filtrado estruturalmente (pilha/backtrace real exigido).
- Apps que nunca consultam proxy/VPN ficam `N/A` com motivo.

### Anti-emulador

- Device: props, build, sensores, `/proc/cpuinfo`, `/sys/class/input`,
  `ro.hardware.egl`, `ro.build.characteristics`, ABI/ABI-list.
- App: canais decisivos e secundários; consulta em canal decisivo é
  indício, não detecção. Termos de contexto/fingerprint e nomes de input
  `virtual` não são ameaças fortes.
- Máscara adaptativa: devices físicos mantêm valores reais; perfil limpo
  só em AVD/emulador.
- Nativo `stat/open/openat/fdopen` e Java `Os.stat/access`, `File.*`;
  sondas de arquivo são agrupadas em uma chamada adb shell.
- Morte não classificada é inconclusiva; rechecagem pós-janela; canais
  secundários nunca derrotam um bypass.

### Repack (destrutivo)

Fluxo:

1. puxa e copia os APKs originais (base + splits);
2. observa o app original;
3. controle re-assinado sem alteração;
4. variantes com conteúdo alterado;
5. restaura o APK original.

Variantes:

- `asset`: asset marcador.
- `dex`: classe smali inofensiva.
- `resource`: recurso em `resources.arsc`.
- `manifest`: meta-data no manifesto.
- `gadget`: Frida Gadget + config + provider; `listen`, `wait`,
  `script`.

Controles:

- `resigned`: mesma base, novo assinante (ou `--tamper-key`).
- `rebuilt`: decodificado/reconstruído sem alterações.
- `gadget-control`: provider/libs sem carregar o Gadget.

Guardas:

- recusa APK já contaminado por marcadores de repack;
- em modo debug, recusa controle com o mesmo certificado do app
  instalado;
- `--apk` exige `aapt2`, package correto e o conjunto completo de splits;
- falha de assinatura de qualquer split aborta o build;
- `zipalign -p` + `-P 16` quando suportado, com verificação;
- `rebuilt-dex` + `dex` compartilham um decode;
- restauração falha preserva artefatos.

A etapa `full` chega ao repack só pela trava destrutiva (prompt da CLI
ou token MCP). `basic` nunca repacka. `--tamper-allow-reinstall` é
obrigatório no `--tamper-method repack` avulso: desinstalar apaga os
dados do app.

## MCP

Transporte stdio (default) ou Streamable HTTP. O servidor usa o SDK
oficial `mcp` 2.x. O gate de startup do servidor também exige Droid ASC;
sem ele, o servidor sai com a mesma mensagem clara da CLI.

Ferramentas:

| Ferramenta | Propósito |
|---|---|
| `raspilot_start_assessment` | Cria sessão e inicia avaliação `static`, `basic` ou `full` |
| `raspilot_status` / `raspilot_wait` | Status / espera (poll limitado) |
| `raspilot_cancel` | Cancelamento idempotente |
| `raspilot_list_sessions` | Lista sessões com dicas de ação pendente |
| `raspilot_get_report` / `raspilot_get_summary` | Relatório/resumo salvos (nunca geram) |
| `raspilot_generate_report` | Regenera JSON/HTML do estado salvo, sem device |
| `raspilot_list_resources` | URIs `raspilot://` |
| `raspilot_run_check` | Roda um check na sessão |
| `raspilot_check_*` | Atalhos por vetor |
| `raspilot_bypass_ssl_pinning` | Bypass SSL (exige fase de detecção concluída) |
| `raspilot_test_repack` | Repack destrutivo em duas etapas |

Campos e validação:

- `raspilot_start_assessment(package_name, device_id?, stage="full",
  mode?, only?, skip?, timeout?)`: `package_name` validado; `stage` deve
  ser `static`, `basic` ou `full`; `mode` é `detect`, `bypass` ou
  `stealth`; itens de `only`/`skip` devem estar em `KNOWN_CHECKS`
  (`anti_root`, `anti_frida`, `anti_hooking`, `anti_tampering`,
  `anti_emulator`, `anti_proxy`, `ssl_pinning`); `device_id` explícito ou
  `RASPILOT_DEVICE` é obrigatório em toda chamada de criação (o caminho
  estático sem device é a CLI `--stage static --apk`).
- `raspilot_run_check(session_id, check, mode?, timeout?)`: preserva os
  outros resultados; `mode="bypass"` exige que a sessão já tenha
  alcançado `basic` ou `full` (fase de detecção), senão
  `invalid_session_state`.
- `raspilot_test_repack(session_id, variants?, gadget?, confirmation?,
  timeout?)`: sem confirmação devolve token de uso único; com o token
  executa uma vez, vinculado a sessão/device/variantes/gadget. O app é
  desinstalado/reinstalado e os dados podem ser apagados.
- `raspilot_generate_report(session_id, write_html=True, timeout?)`
  regenera relatórios sem device.

Recursos: `raspilot://sessions`,
`raspilot://sessions/{id}/session.json`, `summary.json`, `report.json`,
`report.html`, `static.json` e `checks/{check}.json`. O `session.json`
servido é sanitizado (sem senhas/hash de token).

Códigos de erro: `invalid_argument`, `asc_unavailable`,
`session_not_found`, `session_busy`, `invalid_session_state`,
`confirmation_required`, `confirmation_expired`,
`confirmation_mismatch`, `invalid_confirmation`, `device_required`,
`device_mismatch`, `timeout`, `cancelled`, `interrupted`, `partial`,
`check_error`, `connect_error`, `pipeline_error`, `internal_error`,
`session_error`.

Equivalência CLI:

```bash
python main.py --package com.example.app --stage static --apk ./app.apk
python main.py --package com.example.app --stage basic
python main.py --package com.example.app --stage full
python main.py --session <SESSION_ID> --stage report
```

## Relatórios

`report.json`:

- `metadata`: ferramenta/versão, timestamp, device, package, id da
  sessão, `run.cli_args`, scripts, baseline, estático e resultado do
  repack.
- `summary`: por check, `status`, `detection`, `bypass`,
  `evidence_strength`, motivos de skip e lacunas de cobertura.
- `execution_log`: o que foi tentado/encontrado.
- `details`: resultado completo por check, incluindo evidências,
  observações, artefatos, cobertura e logcat.

`report.html` usa o mesmo documento. `summary.json` é a versão curta
para automação.

## Instrumentação

O módulo é um APK Xposed (`instrumentation/`) com camadas:

- `HookShield`: anti-hook.
- `RootShield`: root.
- `TamperShield`: assinatura/integridade.
- `EmulatorShield`: emulador.
- `ProxyShield`: proxy/VPN.
- `TlsShield`: CA de proxy/pinning no modo proxy bypass.
- `Evidence`: eventos de logcat (`RASPilotModule: EVT|...`).
- `ProxyShield` resolve `NetworkCapabilities.TRANSPORT_VPN` pela
  constante da plataforma, com fallback literal documentado.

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
variantes, `Runtime.exec`, `ProcessBuilder`, `SystemProperties`, package
manager/listagens, stack traces, `File.list/listFiles`, telefonia,
`Settings.Secure`, `NetworkCapabilities`, `ProxySelector`, `VpnService`
e TLS. Código puramente nativo não é coberto; o relatório expõe
`coverage.not_covered`.

## AVD

`--avd` sobe o AVD configurado, audita e o encerra no final. O lock do
device/AVD é adquirido antes do boot, então uma segunda sessão no mesmo
emulador falha rápido sem pagar o boot. `--avd-config` aponta para o JSON
de configuração; `--avd-check` valida o ambiente sem rodar a auditoria.
Use um AVD para ambientes descartáveis ou comportamento de emulador.

## Testes

```bash
pip install -r requirements-dev.txt
pytest -q
```

A suíte cobre CLI, sessões, MCP, checks, relatórios, scripts, contratos
de erro, a matriz WITHOUT-protection e smoke tests executáveis em Node
para os JS de bypass. Testes que dependem de Node/engine JS são pulados
quando o runtime não existe.

## Solução de problemas

| Sintoma | Solução |
|---|---|
| `adb não encontrado` | Instale platform-tools e ajuste o `PATH` |
| `UNAUTHORIZED` | Aceite a depuração USB |
| `droidasc` ausente / `asc_unavailable` | `pip install -r requirements.txt`; o Droid ASC é obrigatório |
| `frida-server não respondeu` | Atualize `frida`/`frida-tools` e tente de novo |
| `Estático: timeout` | Aumente `--static-timeout` |
| Sessão de etapa legada recusada | Crie uma nova sessão com `--stage static`, `basic` ou `full` |
| `build do módulo falhou` | Instale SDK/JDK ou use `--module-apk` |
| `apktool não encontrado` | Instale 3.x e rode `tools/setup_repack.sh` |
| MCP não lista tools | `pip install -r requirements-mcp.txt` |
| MCP `device_required` | Passe `device_id` ou `RASPILOT_DEVICE` |
| Restore do repack falhou | Artefatos são mantidos; reinstale manualmente |

## Limitações

- O repack é destrutivo e não cobre attestation server-side/Play
  Integrity.
- A análise estática mostra superfície, não comportamento.
- Se o app bloquear a instrumentação, o check pode virar `ERROR`/`SKIP`
  com motivo em vez de veredito.
- Cobertura nativa é parcial; Flutter/Cronet/QUIC, pinning nativo e
  checks puramente nativos podem aparecer como lacunas.
- Devices com root/Magisk/Vector/LSPosed mudam o baseline; use um device
  descartável para resultados reprodutíveis.
- O logcat é evidência de apoio; o veredito vem da correlação com
  baseline/controle e dos canais de observação do próprio check.
