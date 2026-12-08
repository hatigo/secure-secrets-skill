# secure-secrets-skill

Agent Skill cross-platform (**Linux, macOS e Windows**) para coletar segredos (senhas, API keys, tokens, `sudo`, credenciais de login) fora do chat e do terminal, usando uma **página web local efêmera (`127.0.0.1`)**.

Inspirado no fluxo `request_secret(delivery="file")` do T3 Code, mas portável para qualquer agente de código (Claude Code, Codex, Cursor, Antigravity, etc.) e com **zero dependências externas** (apenas Python 3.8+ stdlib).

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

## Como funciona

1. Quando o agente precisa de uma senha/token, ele executa `scripts/request_secret.py` em vez de pedir o valor no chat.
2. O script sobe um servidor HTTP temporário em `127.0.0.1:<porta-aleatoria>` com URL de uso único + token CSRF, validação de `Host`/`Origin`, `CSP`, `X-Frame-Options: DENY` e `Cache-Control: no-store`.
3. O navegador abre automaticamente (ou exibe a URL no `stderr` com `--no-open` para ambientes SSH/remotos).
4. Ao enviar o formulário, o servidor encerra imediatamente, grava o valor em um arquivo temporário privado e imprime **apenas o caminho do arquivo** no `stdout`:
   - **Linux:** `/dev/shm` (RAM / `tmpfs`) ou `$XDG_RUNTIME_DIR` com permissão `0600` em diretório `0700`.
   - **macOS:** `$TMPDIR` com `0600` / `0700`.
   - **Windows:** `%TEMP%` com ACL restrita ao usuário atual via `icacls`.
5. O agente consome o arquivo diretamente no comando (ex.: `sudo -S -p '' <cmd> < "$SECRET_FILE"` ou `gh auth login --with-token < "$SECRET_FILE"`) e limpa imediatamente com `--cleanup` (além de um TTL automático de 15 minutos como rede de segurança).

## Teste manual

```bash
# Campo único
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

## Licença

MIT
