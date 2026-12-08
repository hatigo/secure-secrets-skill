# secure-secrets-skill

Agent Skill cross-platform (**Linux, macOS e Windows**) para coletar segredos (senhas, API keys, tokens, `sudo`, credenciais de login) **fora do chat e do histórico do terminal**, sem precisar abrir navegador no dia a dia.

Inspirado no fluxo `request_secret(delivery="file")` do T3 Code, portável para qualquer agente de código (Claude Code, Codex, Cursor, Antigravity, etc.) e com **zero dependências externas** (apenas Python 3.8+ stdlib).

## Instalação rápida

Com a CLI oficial de skills (instala automaticamente nos agentes detectados):

```bash
npx skills add hatigo/secure-secrets-skill
```

### Instalação manual

Copie `skills/secure-secrets/` para a pasta de skills do seu agente:

- **Claude Code:** `~/.claude/skills/secure-secrets` (ou `.claude/skills/secure-secrets` no projeto)
- **Codex CLI:** `~/.codex/skills/secure-secrets` (ou `.agents/skills/secure-secrets` no projeto)
- **Cursor:** `~/.cursor/skills/secure-secrets` (ou `.cursor/skills/secure-secrets` no projeto)
- **Antigravity:** pasta de skills do usuário ou `.agent/skills/secure-secrets` no workspace

## Modos de entrada (`--mode auto` por padrão)

No modo padrão (`--mode auto`), o script escolhe automaticamente a interface mais limpa e segura disponível:

1. **`tmux` (modal dentro do próprio terminal):** se o agente estiver rodando dentro do `tmux`, abre um `tmux display-popup` flutuante por cima da tela do agente, com digitação mascarada (`*`) e TTY 100% isolado — sem abrir navegador e funcionando inclusive via SSH.
2. **`dialog` (diálogo nativo do SO):** fora do `tmux` em ambiente desktop, abre apenas a caixinha mínima nativa de senha do sistema (`zenity` / `kdialog` no Linux, `osascript` no macOS, PowerShell WinForms no Windows) — sem abrir navegador.
3. **`web` (página web local efêmera `127.0.0.1`):** fallback automático para sessões SSH/headless sem `tmux` (ou quando chamado com `--mode web`), com URL de uso único, proteção CSRF, `CSP`, `X-Frame-Options: DENY` e `Cache-Control: no-store`.

> **Dica para Claude Code 100% no terminal:** inicie sua sessão dentro do `tmux` (`tmux new -s dev`, depois `claude`) — toda solicitação de segredo abrirá como uma caixinha modal direto sobre o terminal do Claude.

## Como funciona a proteção do arquivo

- **Linux:** grava em `/dev/shm` (RAM / `tmpfs`) ou `$XDG_RUNTIME_DIR` com permissão `0600` em diretório `0700`.
- **macOS:** `$TMPDIR` com `0600` / `0700`.
- **Windows:** `%TEMP%` com ACL restrita ao usuário atual via `icacls`.
- **Limpeza dupla:** `--cleanup <path>` sobrescreve o arquivo com zeros e apaga imediatamente; um worker desacoplado também remove automaticamente após `--ttl` segundos (padrão: 15 min).

## Teste manual

```bash
# Ver qual modo será escolhido no seu ambiente atual
python3 skills/secure-secrets/scripts/request_secret.py --detect

# Campo único (modo automático: tmux -> dialog -> web)
SECRET_FILE="$(python3 skills/secure-secrets/scripts/request_secret.py --label 'API Token' --reason 'Teste local')"
echo "Salvo em: $SECRET_FILE"
python3 skills/secure-secrets/scripts/request_secret.py --cleanup "$SECRET_FILE"

# Múltiplos campos
python3 skills/secure-secrets/scripts/request_secret.py \
  --label "Login" \
  --reason "Autenticar no registro" \
  --field "email:Email:text" \
  --field "password:Senha:secret"
```

## Requisitos

- Python 3.8+ (sem pacotes externos).
- Opcional para modal no terminal: `tmux` (Linux/macOS/WSL).
- Opcional para diálogo nativo no Linux: `zenity` ou `kdialog`.

## Licença

MIT
