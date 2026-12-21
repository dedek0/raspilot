# RASPilot MCP — configuração

O servidor usa **stdio** por padrão, o transporte comum a Claude Code,
OpenCode, Codex e outros harnesses MCP. Substitua `/ABSOLUTE/PATH` pelo
caminho do repositório.

Comando genérico:

```bash
/ABSOLUTE/PATH/.venv/bin/python /ABSOLUTE/PATH/mcp_server.py
```

Variáveis:

| Variável | Uso |
|---|---|
| `RASPILOT_DEVICE` | serial padrão quando a tool não informa `device_id` |
| `RASPILOT_STATE_DIR` | diretório das sessões (default `~/.raspilot/sessions`) |
| `RASPILOT_OUTPUT_DIR` | diretório dos relatórios da CLI (default `reports/`) |
| `RASPILOT_TIMEOUT` | timeout padrão das tools bloqueantes, em segundos |
| `RASPILOT_MCP_TOKEN` | bearer token para transporte HTTP |
| `RASPILOT_LOG_LEVEL` | nível de log; logs vão para stderr |

## Claude Code

```bash
claude mcp add raspilot -- /ABSOLUTE/PATH/.venv/bin/python /ABSOLUTE/PATH/mcp_server.py
```

Ou copie `claude-code.json` para `.mcp.json` na raiz do projeto.

## OpenCode

Use o CLI (recomendado):

```bash
opencode mcp add raspilot --env RASPILOT_DEVICE=SERIAL \
  -- /ABSOLUTE/PATH/.venv/bin/python /ABSOLUTE/PATH/mcp_server.py
```

Ou configure manualmente em `opencode.json`/`~/.config/opencode/opencode.json`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "raspilot": {
        "type": "local",
        "command": [
          "/ABSOLUTE/PATH/.venv/bin/python",
          "/ABSOLUTE/PATH/mcp_server.py"
        ],
        "cwd": "/ABSOLUTE/PATH",
        "environment": {
          "RASPILOT_DEVICE": "SERIAL"
        }
      }
    }
  }
}
```

## Codex

Mescle `codex.toml` em `~/.codex/config.toml`.

## HTTP opcional

```bash
/ABSOLUTE/PATH/.venv/bin/python /ABSOLUTE/PATH/mcp_server.py \
  --transport streamable-http --host 127.0.0.1 --port 8000
```

Em host não-loopback o servidor exige `--auth-token`/`RASPILOT_MCP_TOKEN`.
Prefira manter HTTP atrás de um reverse proxy com TLS.

## Ferramentas

- `raspilot_start_assessment` (`stage`: `static`, `basic` ou `full`;
  `mode?`: `detect`, `bypass` ou `stealth`; `only?`/`skip?` validados
  contra `KNOWN_CHECKS`; `device_id` explícito ou `RASPILOT_DEVICE`)
- `raspilot_status`
- `raspilot_wait`
- `raspilot_cancel`
- `raspilot_list_sessions`
- `raspilot_get_report`
- `raspilot_generate_report`
- `raspilot_get_summary`
- `raspilot_list_resources`
- `raspilot_run_check`
- `raspilot_check_anti_root`
- `raspilot_check_anti_frida`
- `raspilot_check_anti_tampering`
- `raspilot_check_anti_emulator`
- `raspilot_check_anti_hooking`
- `raspilot_check_proxy_vpn`
- `raspilot_bypass_ssl_pinning` (exige a fase de detecção concluída:
  sessão em `basic`/`full`)
- `raspilot_test_repack` (destrutivo, duas etapas)

Recursos: `raspilot://sessions`,
`raspilot://sessions/{id}/session.json`, `summary.json`, `report.json`,
`report.html`, `static.json` e `checks/{check}.json`.

O fluxo começa com `raspilot_start_assessment` e usa `session_id` em
todas as chamadas. O `stage="full"` inclui o repack atrás da confirmação:
sem token ele registra o motivo e não desinstala o app; o repack destrutivo
exige duas chamadas (`raspilot_test_repack` para obter o token e outra com
`confirmation`). `raspilot_generate_report` regenera os relatórios sem
device.
