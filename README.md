# secure-secrets-skill

Agent Skill cross-platform (**Linux, macOS e Windows**) para coletar segredos (senhas, API keys, tokens, `sudo`, credenciais de login) fora do chat e do histórico do terminal, com interface **dark minimalista** e zero dependências externas (apenas Python 3.8+ stdlib).

Funciona com Claude Code, Codex CLI, Cursor, Antigravity e qualquer outro agente compatível com Agent Skills.

## Instalação rápida

```bash
npx skills add hatigo/secure-secrets-skill
```

### Instalação manual

Copie `skills/secure-secrets/` para a pasta de skills do seu agente:

- **Claude Code:** `~/.claude/skills/secure-secrets` (Windows: `%USERPROFILE%\.claude\skills\secure-secrets`)
- **Codex CLI:** `~/.codex/skills/secure-secrets` (Windows: `%USERPROFILE%\.codex\skills\secure-secrets`)
- **Cursor:** `~/.cursor/skills/secure-secrets` (Windows: `%USERPROFILE%\.cursor\skills\secure-secrets`)
- **Projeto local:** `.claude/skills/secure-secrets` ou `.agents/skills/secure-secrets`

### Deixar sempre ativo por padrão no Claude Code (recomendado)

Skills são carregadas sob demanda. Para garantir que o Claude Code **sempre** use a `secure-secrets` automaticamente (inclusive em `sudo`, `401`, `docker login`, tokens, etc.), adicione uma regra curta em `~/.claude/rules/secure-secrets.md` (ou `~/.claude/CLAUDE.md`):

```markdown
- Whenever a task needs a password, API key, token, PIN, passphrase, `sudo` password, or login credential not already in the environment, ALWAYS invoke the `secure-secrets` skill instead of asking for the value in chat or handing off the command.
```

## Modos de entrada (`--mode auto` por padrão)

1. **`tmux` (modal dark no próprio terminal):** quando o agente roda dentro do `tmux` (Linux, macOS ou WSL), abre um `tmux display-popup` escuro e arredondado por cima do terminal, com entrada mascarada (`•`) e TTY isolado — sem abrir navegador, funcionando inclusive via SSH.
2. **`dialog` (diálogo nativo do SO):** fora do `tmux` no desktop, abre uma janela mínima de senha sem abrir navegador:
   - **Linux:** modal dark nativo em GTK4/Libadwaita (com fallback para `zenity` ou `kdialog`)
   - **macOS:** diálogo nativo via `osascript`
   - **Windows:** modal dark em PowerShell WinForms (com barra de título escura e botão Mostrar/Ocultar)
3. **`web` (página local dark `127.0.0.1`):** fallback automático para ambientes SSH/headless sem `tmux` (ou via `--mode web`), com URL de uso único, proteção CSRF, `CSP` e `Cache-Control: no-store`.

> **Dica para Claude Code 100% no terminal:** inicie dentro do `tmux` (`tmux new -s dev` e depois `claude`).

## Teste manual

### Linux / macOS
```bash
python3 skills/secure-secrets/scripts/request_secret.py --detect
SECRET_FILE="$(python3 skills/secure-secrets/scripts/request_secret.py --label 'API Token' --reason 'Teste local')"
sha256sum < "$SECRET_FILE"
python3 skills/secure-secrets/scripts/request_secret.py --cleanup "$SECRET_FILE"
```

### Windows (PowerShell)
```powershell
py -3 skills\secure-secrets\scripts\request_secret.py --detect
$f = py -3 skills\secure-secrets\scripts\request_secret.py --label "API Token" --reason "Teste local"
try { Get-FileHash -Path $f -Algorithm SHA256 } finally { py -3 skills\secure-secrets\scripts\request_secret.py --cleanup $f }
```

## Requisitos

- Python 3.8+ (sem pacotes externos).
- Opcional no Linux/macOS/WSL: `tmux` (para modal dentro do terminal) ou `zenity`/`kdialog` (no Linux fora do tmux).

## Licença

MIT
