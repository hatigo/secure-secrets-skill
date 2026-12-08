---
name: secure-secrets
description: "ALWAYS use this skill instead of asking in chat or handing off commands whenever a task needs a password, API key, access token, bearer token, PIN, passphrase, sudo password, or login credentials not already present in the environment (including sudo prompts, 401/403 authentication errors, gh auth, docker login, npm publish, ssh/openssl passphrases, database passwords, or missing secret env vars). Works on Linux, macOS, and Windows via a minimal dark local prompt outside chat/terminal history, returning only a private temporary file path."
---

# Secure Secrets (Linux, macOS & Windows)

Use this skill whenever a task needs a password, API key, token, PIN, pairing code, `sudo` password, or login credentials that are not already configured in the environment.

**Never ask the user to paste a secret into chat.** Always run `scripts/request_secret.py` (resolved relative to this skill's directory). In default `--mode auto`, it automatically chooses the cleanest local dark UI:

| Environment | Automatic UI (`--mode auto`) | Notes |
|---|---|---|
| Linux / macOS / WSL inside `tmux` | `tmux` floating modal | Renders inside the current terminal with masked `•` input; works over SSH |
| Linux desktop (X11 / Wayland) | `dialog` (GTK4/Libadwaita dark → `zenity`/`kdialog`) | Minimal forced-dark OS dialog, no browser |
| macOS desktop | `dialog` (`osascript`) | Native macOS password dialog, no browser |
| Windows desktop | `dialog` (PowerShell dark WinForms) | Native dark modal with Show/Hide toggle, no browser |
| Headless / SSH without `tmux` | `web` (`127.0.0.1` one-time dark form) | Prints URL to `stderr` for local/port-forwarded access |

## Strict Rules

1. **Never ask for raw secrets in chat.** Always call `scripts/request_secret.py`.
2. **Never read, print, or echo the secret file.** Never run `cat`, `head`, `tail`, `type`, `Get-Content` (alone), `echo`, or file-reading tools on the returned path.
3. **Run collect + consume + cleanup in one shell block** whenever possible (`trap ... EXIT` on Bash/Zsh; `try / finally` on PowerShell) so cleanup always runs even on failure.
4. **Prefer `stdin` or file/config flags** over command arguments so secrets stay out of `ps` / process listings.
5. **Respect user cancellation:**
   - Exit `0`: secret collected — proceed.
   - Exit `2`: user cancelled — stop immediately and do not retry unasked.
   - Exit `3`: timed out — inform the user and offer to retry.
   - Exit `1`: error — inspect `stderr` (never leaks secrets) and report clearly.
6. **Never copy secrets into project files, git commits, or logs.**

## Choosing Python by OS

- **Linux / macOS / WSL:** `python3 <skill_dir>/scripts/request_secret.py ...`
- **Windows (PowerShell / CMD):** `py -3 <skill_dir>\scripts\request_secret.py ...` (or `python` if `py` is unavailable)

## CLI Reference

### Single secret
Prints **only the absolute file path** to `stdout`:

```bash
python3 <skill_dir>/scripts/request_secret.py \
  --label "API Token" \
  --reason "Deploy to staging"
```

### Multiple fields (`name:label[:secret|text]`)
Prints compact JSON `{"dir": "...", "files": {"field": "/path/..."}}` to `stdout`:

```bash
python3 <skill_dir>/scripts/request_secret.py \
  --label "Registry Login" \
  --reason "Authenticate container registry" \
  --field "username:Username:text" \
  --field "password:Password:secret"
```

### Flags
- `--mode auto|tmux|dialog|web`: Force a specific UI mode (default `auto`).
- `--detect`: Print which mode `auto` will pick here and exit.
- `--url <https://...>`: Optional helper link (e.g. token creation page) shown in `tmux`/`web`.
- `--no-open`: Do not auto-open browser in `web` mode (use for SSH).
- `--timeout <sec>`: Wait timeout (default `300`).
- `--ttl <sec>`: Safety auto-delete timer if cleanup is skipped (default `900`).
- `--trailing-newline`: Append `\n` to saved secret file(s) if required by a tool.
- `--cleanup <path>`: Idempotently overwrite with zeros and remove a secret file or `agent-secret-*` directory.

---

## Recipes: Linux & macOS (Bash / Zsh)

### 1. `sudo` password (via `stdin` — safest)
```bash
SCRIPT="<skill_dir>/scripts/request_secret.py"
SECRET_FILE="$(python3 "$SCRIPT" --label 'Sudo' --reason 'Install system package')" || exit $?
trap 'python3 "$SCRIPT" --cleanup "$SECRET_FILE"' EXIT
sudo -S -p '' apt-get install -y jq < "$SECRET_FILE"
```

### 2. CLI accepting `--with-token` / `--password-stdin` (`gh`, `docker`, etc.)
```bash
SCRIPT="<skill_dir>/scripts/request_secret.py"
SECRET_FILE="$(python3 "$SCRIPT" --label 'GitHub Token' --reason 'Authenticate gh CLI')" || exit $?
trap 'python3 "$SCRIPT" --cleanup "$SECRET_FILE"' EXIT
gh auth login --with-token < "$SECRET_FILE"
```

### 3. `curl` Authorization header via `stdin` config (keeps token out of `ps`)
```bash
SCRIPT="<skill_dir>/scripts/request_secret.py"
SECRET_FILE="$(python3 "$SCRIPT" --label 'API Token' --reason 'Call private API')" || exit $?
trap 'python3 "$SCRIPT" --cleanup "$SECRET_FILE"' EXIT
printf 'header = "Authorization: Bearer %s"\n' "$(cat "$SECRET_FILE")" | curl -sS -K - https://api.example.com/v1/status
```

### 4. Scoped environment variable for a single command (no shell history leak)
```bash
SCRIPT="<skill_dir>/scripts/request_secret.py"
SECRET_FILE="$(python3 "$SCRIPT" --label 'NPM Token' --reason 'Publish package')" || exit $?
trap 'python3 "$SCRIPT" --cleanup "$SECRET_FILE"' EXIT
NPM_TOKEN="$(cat "$SECRET_FILE")" npm publish
```

### 5. Multi-field login without needing `jq` (Python stdlib JSON parsing)
```bash
SCRIPT="<skill_dir>/scripts/request_secret.py"
PAYLOAD="$(python3 "$SCRIPT" --label 'Docker Login' --reason 'Push image' --field 'user:Username:text' --field 'pass:Password:secret')" || exit $?
SECRET_DIR="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["dir"])' "$PAYLOAD")"
USER_FILE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["files"]["user"])' "$PAYLOAD")"
PASS_FILE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["files"]["pass"])' "$PAYLOAD")"
trap 'python3 "$SCRIPT" --cleanup "$SECRET_DIR"' EXIT
docker login -u "$(cat "$USER_FILE")" --password-stdin < "$PASS_FILE"
```

### 6. Positional argument CLI (last resort only)
```bash
SCRIPT="<skill_dir>/scripts/request_secret.py"
SECRET_FILE="$(python3 "$SCRIPT" --label 'ADB Pairing Code' --reason 'Pair device')" || exit $?
trap 'python3 "$SCRIPT" --cleanup "$SECRET_FILE"' EXIT
adb pair 192.168.1.10:37123 "$(cat "$SECRET_FILE")"
```

---

## Recipes: Windows (PowerShell)

Use `py -3` if available, otherwise `python`. Always wrap consumption in `try / finally` for guaranteed cleanup.

### 1. CLI reading from `stdin` (`gh`, `docker`, etc.)
```powershell
$Script = "<skill_dir>\scripts\request_secret.py"
$SecretFile = py -3 $Script --label "GitHub Token" --reason "Authenticate gh CLI"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
try {
  Get-Content -Raw -Path $SecretFile | gh auth login --with-token
} finally {
  py -3 $Script --cleanup $SecretFile
}
```

### 2. HTTP request with Bearer token (`Invoke-RestMethod`)
```powershell
$Script = "<skill_dir>\scripts\request_secret.py"
$SecretFile = py -3 $Script --label "API Token" --reason "Query private API"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
try {
  $headers = @{ Authorization = "Bearer $(Get-Content -Raw -Path $SecretFile)" }
  Invoke-RestMethod -Uri "https://api.example.com/v1/status" -Headers $headers
} finally {
  py -3 $Script --cleanup $SecretFile
}
```

### 3. Scoped environment variable for one command (cleared in `finally`)
```powershell
$Script = "<skill_dir>\scripts\request_secret.py"
$SecretFile = py -3 $Script --label "API Key" --reason "Run deployment CLI"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
try {
  $env:MY_API_KEY = Get-Content -Raw -Path $SecretFile
  my-deploy-cli deploy
} finally {
  Remove-Item Env:MY_API_KEY -ErrorAction SilentlyContinue
  py -3 $Script --cleanup $SecretFile
}
```

### 4. Multi-field login (`ConvertFrom-Json`)
```powershell
$Script = "<skill_dir>\scripts\request_secret.py"
$Payload = (py -3 $Script --label "Docker Login" --reason "Push image" --field "user:Username:text" --field "pass:Password:secret") | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
try {
  $user = Get-Content -Raw -Path $Payload.files.user
  Get-Content -Raw -Path $Payload.files.pass | docker login -u $user --password-stdin
} finally {
  py -3 $Script --cleanup $Payload.dir
}
```

> **Windows Git Bash / WSL note:** In Git Bash, prefer calling `python` with Windows paths or `cygpath -w`; in WSL, follow the Linux recipes (`tmux` works inside WSL, or `--mode web` opens via localhost).
