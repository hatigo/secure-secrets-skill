---
name: secure-secrets
description: Collect and use sensitive credentials (passwords, API keys, tokens, PINs, sudo passwords, login pairs) without exposing them in chat transcripts or terminal commands. Uses an ephemeral one-time localhost web form (works on Linux, macOS, and Windows) that saves secrets to a private temporary file and returns only the file path. Use whenever a task requires a secret that only the user has.
---

# Secure Secrets (Ephemeral Localhost Web Collector)

Use this skill whenever a task requires a password, API token, PIN, pairing code, `sudo` password, or login credentials that are not already configured in the environment.

**Never ask the user to paste a secret into the chat.** Instead, invoke the bundled cross-platform script `scripts/request_secret.py` (resolved relative to this skill's directory), which opens a one-time localhost web form, writes the secret to a private temporary file (RAM-backed `/dev/shm` on Linux when available; `0600` on POSIX; user-only ACL via `icacls` on Windows), and prints **only the file path** to `stdout`.

## Strict Security Rules

1. **Never ask for raw secrets in chat.** Always launch `scripts/request_secret.py`.
2. **Never inspect or print the secret file.** Never run `cat`, `head`, `tail`, `type`, `Get-Content`, `echo`, or file-reading tools on the returned path by itself.
3. **Prefer `stdin` or file-path flags** over command substitution so the value stays out of process arguments (`ps` / command line).
4. **Always clean up immediately after use** using `--cleanup <path>` (use `trap` in Bash/Zsh or `try / finally` in PowerShell). Files also auto-expire after `--ttl` seconds (default `900s`).
5. **Never pass a secret from an old thread** or copy it into tracked project files.

## Script Interface

Locate `request_secret.py` inside this skill's `scripts/` directory (`python3` on Linux/macOS, `python` or `py -3` on Windows).

### Single secret

```bash
python3 <skill_dir>/scripts/request_secret.py \
  --label "API Token" \
  --reason "Authenticate deployment CLI against staging"
```

- Opens the ephemeral one-time URL in the user's browser and prints the URL to `stderr` (so the user can also click it manually).
- Prints **only the absolute file path** to `stdout`.
- Exit codes: `0` = received, `2` = cancelled by user, `3` = timed out, `1` = error.

### Multiple fields (e.g., email + password)

Format: `--field "name:label[:secret|text]"` (`secret` is the default).

```bash
python3 <skill_dir>/scripts/request_secret.py \
  --label "Registry Login" \
  --reason "Authenticate with private container registry" \
  --field "username:Username:text" \
  --field "password:Password:secret"
```

Prints JSON to `stdout`:

```json
{"dir": "/dev/shm/agent-secret-...", "files": {"username": "...", "password": "..."}}
```

### Useful flags

- `--url <https://...>`: Adds a helper link on the form (e.g. token generation page).
- `--no-open`: Do not auto-open the browser (recommended for SSH/remote sessions; tell the user to open the printed localhost URL via SSH port forwarding or IDE port forwarding).
- `--timeout <sec>`: Wait timeout for submission (default `300`).
- `--ttl <sec>`: Auto-deletion timer for the temporary directory (default `900`).
- `--trailing-newline`: Append `\n` to saved secret file(s) if a tool strictly requires a trailing newline.
- `--cleanup <path>`: Securely zero-overwrite and delete the secret file (or the whole `agent-secret-*` directory).

## Usage Patterns

### Linux / macOS (Bash / Zsh)

**1. `sudo` password (via `stdin` — safest):**

```bash
SECRET_FILE="$(python3 <skill_dir>/scripts/request_secret.py --label 'Sudo password' --reason 'Install required system package')"
trap 'python3 <skill_dir>/scripts/request_secret.py --cleanup "$SECRET_FILE"' EXIT
sudo -S -p '' apt-get install -y jq < "$SECRET_FILE"
```

**2. CLI supporting `--password-stdin` (e.g. Docker / GitHub CLI):**

```bash
SECRET_FILE="$(python3 <skill_dir>/scripts/request_secret.py --label 'GitHub Token' --reason 'Authenticate gh CLI')"
trap 'python3 <skill_dir>/scripts/request_secret.py --cleanup "$SECRET_FILE"' EXIT
gh auth login --with-token < "$SECRET_FILE"
```

**3. CLI supporting a file/config argument (e.g. `curl` header via stdin/config):**

```bash
SECRET_FILE="$(python3 <skill_dir>/scripts/request_secret.py --label 'Bearer Token' --reason 'Query private API')"
trap 'python3 <skill_dir>/scripts/request_secret.py --cleanup "$SECRET_FILE"' EXIT
printf 'header = "Authorization: Bearer %s"\n' "$(cat "$SECRET_FILE")" | curl -sS -K - https://api.example.com/v1/status
```

**4. CLI that only accepts a positional argument (last resort):**

```bash
SECRET_FILE="$(python3 <skill_dir>/scripts/request_secret.py --label 'ADB Pairing Code' --reason 'Pair local Android device')"
trap 'python3 <skill_dir>/scripts/request_secret.py --cleanup "$SECRET_FILE"' EXIT
adb pair 192.168.1.10:37123 "$(cat "$SECRET_FILE")"
```

### Windows (PowerShell)

```powershell
$SecretFile = python <skill_dir>\scripts\request_secret.py --label "API Token" --reason "Authenticate CLI"
if ($LASTEXITCODE -ne 0) { throw "Secret request failed" }
try {
  Get-Content -Raw -Path $SecretFile | gh auth login --with-token
} finally {
  python <skill_dir>\scripts\request_secret.py --cleanup $SecretFile
}
```

> **Note:** On PowerShell, always pipe `Get-Content -Raw` directly into the consuming command (`|`) rather than printing it or storing the secret in a persistent output.

### Cleanup for multi-field mode

Pass the returned `dir` path to `--cleanup` to securely wipe and remove every field file at once:

```bash
python3 <skill_dir>/scripts/request_secret.py --cleanup "$SECRET_DIR"
```
