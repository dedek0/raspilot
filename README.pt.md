# ✈ RASPilot

> 🇺🇸 [English version](README.md)

**Piloto automático de auditoria RASP para Android.** O RASPilot conecta
via ADB, executa verificações anti-root, anti-Frida, anti-hooking,
anti-tampering, anti-emulador, anti-proxy/VPN e SSL pinning, e gera
relatórios JSON/HTML. Também expõe tudo como servidor **MCP** para Claude
Code, OpenCode, Codex e outros harnesses.

- [Uso rápido](#uso-rápido) · [Etapas](#etapas) · [Checks](#checks) ·
  [MCP](#servidor-mcp) · [Limitações](#limitações) ·
  [Referência completa](REFERENCE.pt.md)

## Requisitos

- Python **3.10+**
- `adb` no `PATH` e device autorizado (`adb devices`)
- `frida`/`frida-tools` no host; no device, root para o `frida-server`
- **Droid ASC** (`droidasc`), instalado por `requirements.txt`; é
  obrigatório em toda etapa e todo check
- **Opcional:** Android SDK + JDK para o módulo de instrumentação
- **Opcional:** `apktool`/`zipalign`/`apksigner` para o repack

## Instalação

```bash
git clone https://github.com/dedek0/raspilot
cd raspilot

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# servidor MCP (opcional)
pip install -r requirements-mcp.txt
```

O Droid ASC não é um extra opcional: se faltar, CLI e MCP falham rápido
com mensagem clara antes de executar qualquer coisa.

Confira o device:

```bash
adb devices
```

## Uso rápido

Execute as etapas em ordem. A primeira pode rodar localmente a partir de
um APK, sem device; `basic` e `full` exigem device autorizado e root
para o `frida-server`.

```bash
# 1. Perfil estático do APK (Droid ASC; sem device com --apk)
python main.py --package com.example.app --stage static --apk ./app.apk

#... ou puxando o APK do device conectado
python main.py --package com.example.app --stage static

# 2. Perfil estático + detecção + bypass de todos os checks (sem repack)
python main.py --package com.example.app --stage basic

# 3. Basic + repack destrutivo (pergunta antes de desinstalar)
python main.py --package com.example.app --stage full

# Regenera JSON/HTML do estado salvo, sem device
python main.py --session <SESSION_ID> --stage report
```

Exemplos úteis:

```bash
# device específico
python main.py --package com.example.app --device-id emulator-5554 --stage basic

# retomar uma sessão existente
python main.py --session <SESSION_ID> --stage basic
```

### Flags principais

A ajuda principal mostra só as flags essenciais. Opções avançadas (seleção
de checks, janelas, métodos, caminhos de ferramentas e controles de repack)
estão documentadas em [REFERENCE.pt.md](REFERENCE.pt.md#cli).

| Flag | Para que serve |
|---|---|
| `--package` | Package do app alvo |
| `--stage` | `static`, `basic`, `full` ou `report` |
| `--device-id` | Serial ADB |
| `--apk` | APK local (pula o `adb pull`) |
| `--session` | Retoma uma sessão existente |

## Etapas

| Etapa | O que faz |
|---|---|
| `static` | Monta o perfil do APK com o Droid ASC; sem Frida e sem spawn do app. Com `--apk`, não precisa de device. |
| `basic` | Monta/reaproveita o perfil estático e roda detecção e bypass de todos os checks. Não roda repack; o relatório registra `"repack not executed: use --stage full"`. |
| `full` | Executa tudo do `basic` e depois oferece o repack destrutivo atrás da trava de confirmação. Sem confirmação (ou negada na CLI), o repack é pulado com motivo explícito e o restante do relatório é mantido. |
| `report` | Ação, não etapa analítica: regenera JSON/HTML do estado salvo sem device. Exige `--session`. |

`detect` e `bypass` são fases internas, não etapas para o usuário. Uma
sessão criada com as antigas etapas `detect`/`bypass` é recusada ao
retomar; crie uma nova sessão com `static`, `basic` ou `full`.

Cada execução cria uma sessão em `~/.raspilot/sessions/<id>/`:

```text
session.json         estado público (sem segredos)
meta.json            índice leve para listagem
progress.json        status/heartbeat para polling
cancel.json          pedido de cancelamento entre processos
pending_action.json  estado de confirmação de ação destrutiva
report.json          relatório JSON
summary.json         resumo por check
report.html          relatório visual
static.json          perfil estático
checks/              resultado bruto de cada check
artifacts/           artefatos do repack, quando mantidos
secrets.json         senhas de keystore (0600, uso interno)
```

Sessões são retomáveis e usam lock por sessão/device. Os status terminais
são `succeeded`, `succeeded_with_errors` (`error_code="partial"`),
`failed`, `cancelled` e `interrupted`; uma sessão cujo processo dono
desaparece é reconciliada para `interrupted`. A confirmação de repack usa
token de uso único vinculado ao payload, à sessão e ao device.

## Checks

| Check | O que faz |
|---|---|
| `static` | Perfil do APK pelo Droid ASC: DEX, nativas, manifesto, recursos, bundles e owners/confiança |
| `anti_root` | Detecta root no device e checagens de root no app; separa evidência forte de contexto |
| `anti_frida` | Detecta Frida/agente e reação do app; bypass nativo + Java quando aplicável |
| `anti_hooking` | Detecta frameworks/hooks e reação do app; módulo ou Frida |
| `anti_tampering` | Sonda de assinatura em memória (módulo/Frida), com cobertura de APIs modernas |
| `ssl_pinning` | Pinning estático/dinâmico (OkHttp, TrustManager, NSC, WebView, Flutter, nativo) |
| `anti_proxy` | Detecção de proxy/VPN (Java/nativo/ambiente); consulta sozinha não é proteção |
| `anti_emulator` | Detecção de emulador e máscara adaptativa; device físico mantém valores reais |
| `repack` | Teste destrutivo: re-assina/reinstala, variantes asset/dex/resource/manifest/gadget |

Os relatórios separam **detecção** e **bypass** por check. A convenção
unificada de vereditos é um contrato: auto-relato de instalação não é
sucesso de bypass, morte só conta quando atribuída ao RASP, consulta sem
reação nunca derrota um bypass, e app sem proteção é `N/A` com motivo.
Veja [REFERENCE.pt.md](REFERENCE.pt.md#convenção-de-vereditos).

## Repack (destrutivo)

No `full`, o repack roda depois dos checks somente após confirmação
explícita (prompt da CLI, ou token MCP de uso único). Ele desinstala e
reinstala o app, e **os dados são apagados**. Use um device/AVD
descartável. Variantes, controles, preparação do host e opções de repack
avulso estão em [REFERENCE.pt.md](REFERENCE.pt.md#repack-destrutivo).

## Servidor MCP

```bash
python mcp_server.py                 # stdio
python mcp_server.py --transport streamable-http --host 127.0.0.1 --port 8000
```

O transporte padrão é stdio. HTTP em host não-loopback exige bearer token.
As ferramentas operam por `session_id`; cada
`raspilot_start_assessment` exige `device_id` explícito ou
`RASPILOT_DEVICE` (para perfil estático sem device, use a CLI
`--stage static --apk`). `stage` aceita `static`, `basic` ou `full`. O
repack exige duas chamadas (pedido + token), e
`raspilot_generate_report` regenera relatórios sem device. Exemplos de
configuração em [examples/mcp/README.md](examples/mcp/README.md).

## Relatórios

- JSON/HTML no diretório de relatórios (default `reports/`).
- Cópia estável na sessão: `report.json`, `summary.json`, `report.html`.
- `metadata.session_id` identifica a sessão; `summary` traz status,
  vereditos `detection` e `bypass`, `evidence_strength` e motivos de skip
  por check; os detalhes incluem evidências, artefatos, cobertura e logcat.

## Solução de problemas

| Sintoma | Solução |
|---|---|
| `adb não encontrado` | Instale platform-tools e coloque no `PATH` |
| `UNAUTHORIZED` | Aceite a depuração USB no aparelho |
| `droidasc` ausente / `asc_unavailable` | `pip install -r requirements.txt`; o Droid ASC é obrigatório |
| `frida-server não respondeu` | `pip install -U frida frida-tools` e rode de novo |
| `Estático: timeout` | Aumente o timeout estático (opções avançadas da CLI, veja REFERENCE.pt.md) |
| Sessão de etapa legada recusada | Crie uma nova sessão com `--stage static`, `basic` ou `full` |
| `build do módulo falhou` | Instale SDK/JDK ou use um APK de módulo pré-compilado (veja REFERENCE.pt.md) |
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

Documentação completa (todas as flags, contrato de vereditos, ferramentas
MCP, controles de repack): [REFERENCE.pt.md](REFERENCE.pt.md).
