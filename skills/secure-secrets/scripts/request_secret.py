#!/usr/bin/env python3
"""Cross-platform private secret collector (Linux, macOS, Windows).

Collects sensitive values outside an AI agent's chat transcript and terminal
command history, writes each value to a private temporary file (RAM-backed on
Linux when available), and prints ONLY the file path(s) to stdout.

Collection modes (--mode):
  auto   (default) tmux popup -> native OS dialog -> ephemeral localhost web form
  tmux   floating modal inside the current terminal via `tmux display-popup`
  dialog native OS password dialog (zenity/kdialog, macOS osascript, Windows WinForms)
  web    ephemeral one-time localhost web form (127.0.0.1)
"""

from __future__ import annotations

import argparse
import getpass
import html
import json
import os
import platform
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


IS_WINDOWS = platform.system() == "Windows"
IS_MACOS = platform.system() == "Darwin"
IS_LINUX = platform.system() == "Linux"
DIR_PREFIX = "agent-secret-"


def parse_field_spec(spec: str) -> dict[str, Any]:
    """Parse 'name:label[:secret|text]' into a field definition."""
    parts = spec.split(":", 2)
    if len(parts) < 2 or not parts[0].strip() or not parts[1].strip():
        raise argparse.ArgumentTypeError(
            f"Invalid --field '{spec}'. Expected 'name:label' or 'name:label:secret|text'."
        )
    name = parts[0].strip()
    if not all(c.isalnum() or c in ("_", "-") for c in name):
        raise argparse.ArgumentTypeError(
            f"Invalid field name '{name}'. Use only letters, digits, '-' or '_'."
        )
    label = parts[1].strip()
    kind = parts[2].strip().lower() if len(parts) == 3 and parts[2].strip() else "secret"
    if kind not in ("secret", "text"):
        raise argparse.ArgumentTypeError(
            f"Invalid field type '{kind}' in '{spec}'. Use 'secret' or 'text'."
        )
    return {"name": name, "label": label, "secret": kind == "secret"}


def _base_temp_dir() -> Path:
    """Choose the safest temporary base directory for the current OS."""
    if IS_LINUX:
        for candidate in (Path("/dev/shm"), Path(os.environ.get("XDG_RUNTIME_DIR", ""))):
            if str(candidate) and candidate.is_dir() and os.access(candidate, os.W_OK | os.X_OK):
                return candidate
    return Path(tempfile.gettempdir())


def _storage_badge() -> str:
    """Short human-friendly badge describing where secrets are stored."""
    if IS_LINUX and str(_base_temp_dir()) in ("/dev/shm", os.environ.get("XDG_RUNTIME_DIR", "")):
        return "RAM tmpfs • 0600"
    if IS_WINDOWS:
        return "User ACL • Temp"
    return "Private • 0600"


def _restrict_windows_acl(path: Path) -> None:
    """Restrict a file or directory on Windows to the current user only."""
    principal = ""
    try:
        out = subprocess.check_output(
            ["whoami"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        if out:
            principal = out
    except (OSError, subprocess.SubprocessError):
        pass

    if not principal:
        username = os.environ.get("USERDOMAIN", "")
        user = os.environ.get("USERNAME", "")
        principal = f"{username}\\{user}" if username and user else user
    if not principal:
        return
    try:
        perm = f"{principal}:(OI)(CI)(F)" if path.is_dir() else f"{principal}:(R,W)"
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", perm],
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        pass


def create_secret_dir() -> Path:
    """Create a private 0700 directory for secret files."""
    base = _base_temp_dir()
    for _ in range(32):
        candidate = base / f"{DIR_PREFIX}{secrets.token_hex(12)}"
        try:
            if IS_WINDOWS:
                os.mkdir(candidate)
                _restrict_windows_acl(candidate)
            else:
                os.mkdir(candidate, 0o700)
                os.chmod(candidate, 0o700)
            return candidate
        except FileExistsError:
            continue
    raise RuntimeError("Failed to create a unique secret directory.")


def write_secret_file(directory: Path, name: str, value: str, trailing_newline: bool) -> Path:
    """Atomically create a private secret file and write its content."""
    file_path = directory / name
    data = (value + "\n" if trailing_newline else value).encode("utf-8")

    if IS_WINDOWS:
        fd = os.open(str(file_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        os.close(fd)
        _restrict_windows_acl(file_path)
        with open(file_path, "wb") as handle:
            handle.write(data)
    else:
        fd = os.open(str(file_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, data)
        finally:
            os.close(fd)

    return file_path


def secure_delete_file(path: Path) -> None:
    """Best-effort overwrite with zeros and unlink a secret file."""
    try:
        if not path.exists() or path.is_symlink():
            return
        st = path.stat()
        if stat.S_ISREG(st.st_mode):
            size = st.st_size
            if size > 0:
                try:
                    with open(path, "r+b") as handle:
                        handle.write(b"\x00" * size)
                        handle.flush()
                        os.fsync(handle.fileno())
                except OSError:
                    pass
            path.unlink(missing_ok=True)
    except OSError:
        pass


def cleanup_path(target: str) -> None:
    """Idempotently and securely remove a secret file or secret directory."""
    path = Path(target).resolve()
    is_secret_dir_name = path.name.startswith(DIR_PREFIX)
    is_inside_secret_dir = path.parent.name.startswith(DIR_PREFIX)

    if not is_secret_dir_name and not is_inside_secret_dir:
        raise ValueError(f"Refusing to delete path outside secret directory: {path}")

    if not path.exists():
        return

    if path.is_dir():
        for child in list(path.iterdir()):
            if child.is_file():
                secure_delete_file(child)
        shutil.rmtree(path, ignore_errors=True)
        return

    secure_delete_file(path)
    parent = path.parent
    try:
        if parent.is_dir() and not any(parent.iterdir()):
            parent.rmdir()
    except OSError:
        pass


def schedule_ttl_cleanup(directory: Path, ttl_seconds: int) -> None:
    """Spawn a detached background process to auto-delete the secret directory after TTL."""
    if ttl_seconds <= 0:
        return
    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--_ttl-worker",
        str(directory),
        str(ttl_seconds),
    ]
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if IS_WINDOWS:
        creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
        popen_kwargs["creationflags"] = creationflags
    else:
        popen_kwargs["start_new_session"] = True

    try:
        subprocess.Popen(cmd, **popen_kwargs)
    except OSError:
        pass


def run_ttl_worker(target_dir: str, seconds: int) -> int:
    """Wait up to `seconds`, exiting early if the directory is already cleaned up."""
    deadline = time.monotonic() + max(0, seconds)
    path = Path(target_dir)
    try:
        while True:
            if not path.exists():
                return 0
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(5.0, remaining))
        cleanup_path(target_dir)
    except Exception:
        pass
    return 0


# ---------------------------------------------------------------------------
# Availability detection
# ---------------------------------------------------------------------------

def _can_use_tmux() -> bool:
    return (
        not IS_WINDOWS
        and bool(os.environ.get("TMUX"))
        and shutil.which("tmux") is not None
    )


def _has_linux_gui() -> bool:
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def _detect_linux_dialog_backend() -> str | None:
    if not _has_linux_gui():
        return None
    if shutil.which("zenity"):
        return "zenity"
    if shutil.which("kdialog"):
        return "kdialog"
    return None


def _can_use_dialog() -> bool:
    if IS_LINUX:
        return _detect_linux_dialog_backend() is not None
    if IS_MACOS:
        return shutil.which("osascript") is not None
    if IS_WINDOWS:
        return (
            shutil.which("powershell") is not None
            or shutil.which("pwsh") is not None
        )
    return False


def choose_mode(requested: str) -> str:
    if requested != "auto":
        return requested
    if _can_use_tmux():
        return "tmux"
    if _can_use_dialog():
        return "dialog"
    return "web"


# ---------------------------------------------------------------------------
# Mode 1: tmux display-popup (polished floating terminal modal)
# ---------------------------------------------------------------------------

def _read_masked_tty(prompt: str, mask_char: str = "•") -> str:
    """Read a secret from a POSIX TTY, echoing a clean bullet per character."""
    if not sys.stdin.isatty():
        return getpass.getpass(prompt)

    try:
        import termios
        import tty
    except ImportError:
        return getpass.getpass(prompt)

    sys.stdout.write(prompt)
    sys.stdout.flush()
    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    chars: list[str] = []
    try:
        tty.setraw(fd)
        while True:
            ch = sys.stdin.read(1)
            if not ch:
                raise EOFError
            if ch in ("\r", "\n"):
                sys.stdout.write("\r\n")
                sys.stdout.flush()
                return "".join(chars)
            if ch == "\x03":  # Ctrl+C
                sys.stdout.write("\r\n")
                sys.stdout.flush()
                raise KeyboardInterrupt
            if ch == "\x04":  # Ctrl+D
                sys.stdout.write("\r\n")
                sys.stdout.flush()
                raise EOFError
            if ch == "\x1b":  # Esc
                sys.stdout.write("\r\n")
                sys.stdout.flush()
                raise KeyboardInterrupt
            if ch in ("\x7f", "\x08"):  # Backspace
                if chars:
                    chars.pop()
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
                continue
            if ch == "\x15":  # Ctrl+U (clear line)
                if chars:
                    sys.stdout.write("\b \b" * len(chars))
                    sys.stdout.flush()
                    chars.clear()
                continue
            if ord(ch) >= 32:
                chars.append(ch)
                sys.stdout.write(mask_char)
                sys.stdout.flush()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


def run_tmux_prompt_worker(secret_dir_str: str) -> int:
    """Run inside `tmux display-popup` with a clean, styled TUI prompt."""
    secret_dir = Path(secret_dir_str).resolve()
    spec_path = secret_dir / "_spec.json"

    if not secret_dir.name.startswith(DIR_PREFIX) or not spec_path.is_file():
        return 1

    try:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
    except Exception:
        return 1

    title = spec["title"]
    reason = spec["reason"]
    fields = spec["fields"]
    trailing_newline = bool(spec.get("trailing_newline", False))
    helper_url = spec.get("helper_url")
    ttl_seconds = int(spec.get("ttl", 900))

    cols = shutil.get_terminal_size(fallback=(66, 16)).columns
    inner_w = max(36, min(cols - 4, 64))

    bold = "\033[1m"
    dim = "\033[2m"
    cyan = "\033[38;5;75m"
    green = "\033[38;5;78m"
    amber = "\033[38;5;214m"
    slate = "\033[38;5;244m"
    white = "\033[97m"
    pill_bg = "\033[48;5;23m\033[38;5;121m"
    reset = "\033[0m"

    ttl_text = (
        f"TTL {ttl_seconds // 60}m"
        if ttl_seconds >= 60
        else (f"TTL {ttl_seconds}s" if ttl_seconds > 0 else "No TTL")
    )
    badge = f" {_storage_badge()} • {ttl_text} "
    rule = "─" * inner_w

    print()
    print(f"  {cyan}{bold}🔒 {title}{reset}")
    print(f"  {pill_bg}{badge}{reset}")
    print()
    for line in textwrap.wrap(reason, width=inner_w):
        print(f"  {white}{line}{reset}")
    if helper_url:
        print(f"  {cyan}↗ {helper_url}{reset}")
    print(f"  {slate}{rule}{reset}")
    print()

    values: dict[str, str] = {}
    total = len(fields)
    try:
        for idx, field in enumerate(fields, start=1):
            label = field["label"]
            is_secret = bool(field["secret"])
            step_prefix = f"{slate}[{idx}/{total}]{reset} " if total > 1 else ""
            while True:
                prompt = f"  {step_prefix}{bold}{label}{reset} {cyan}›{reset} "
                val = _read_masked_tty(prompt) if is_secret else input(prompt)
                if val:
                    values[field["name"]] = val
                    break
                print(f"  {amber}! Campo obrigatorio (Esc ou Ctrl+C para cancelar){reset}")

        for field in fields:
            name = field["name"]
            write_secret_file(secret_dir, name, values[name], trailing_newline)
        write_secret_file(secret_dir, "_done", "ok", False)

        print(f"\n  {green}{bold}✓ Segredo salvo fora do chat e do historico.{reset}")
        time.sleep(0.18)
        return 0
    except (KeyboardInterrupt, EOFError):
        print(f"\n  {amber}✕ Cancelado — nenhum segredo salvo.{reset}")
        time.sleep(0.15)
        return 2
    finally:
        values.clear()
        secure_delete_file(spec_path)


def _tmux_version() -> tuple[int, int]:
    try:
        out = subprocess.check_output(
            ["tmux", "-V"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).strip()
        ver_part = out.split()[-1].lstrip("v")
        nums = []
        for piece in ver_part.split(".")[:2]:
            digits = "".join(ch for ch in piece if ch.isdigit())
            nums.append(int(digits) if digits else 0)
        return (nums[0], nums[1] if len(nums) > 1 else 0)
    except Exception:
        return (0, 0)


def collect_via_tmux(
    *,
    title: str,
    reason: str,
    fields: list[dict[str, Any]],
    helper_url: str | None,
    trailing_newline: bool,
    timeout: int,
    ttl: int,
) -> tuple[str, Path | None, dict[str, str]]:
    """Open a styled floating `tmux display-popup` inside the current terminal."""
    if not _can_use_tmux():
        sys.stderr.write("Error: tmux mode requires running inside a tmux session.\n")
        return ("error", None, {})

    secret_dir = create_secret_dir()
    spec = {
        "title": title,
        "reason": reason,
        "fields": fields,
        "helper_url": helper_url,
        "trailing_newline": trailing_newline,
        "ttl": ttl,
    }
    spec_path = secret_dir / "_spec.json"
    done_path = secret_dir / "_done"

    try:
        write_secret_file(secret_dir, "_spec.json", json.dumps(spec), False)
        width = 70
        reason_lines = max(1, len(textwrap.wrap(reason, width=width - 6)))
        height = min(24, max(12, 9 + reason_lines + len(fields) * 2 + (1 if helper_url else 0)))

        ver = _tmux_version()
        cmd = ["tmux", "display-popup", "-E", "-w", str(width), "-h", str(height)]
        if ver >= (3, 3):
            cmd.extend([
                "-b", "rounded",
                "-S", "fg=colour75",
                "-T", " 🔒 Secure Secret  •  Enter envia  •  Esc cancela ",
            ])
        cmd.extend([sys.executable, str(Path(__file__).resolve()), "--_tmux-prompt", str(secret_dir)])

        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout if timeout > 0 else None,
        )
    except subprocess.TimeoutExpired:
        cleanup_path(str(secret_dir))
        return ("timeout", None, {})
    except Exception as exc:
        cleanup_path(str(secret_dir))
        sys.stderr.write(f"tmux popup failed: {exc}\n")
        return ("error", None, {})

    secure_delete_file(spec_path)
    if proc.returncode != 0 or not done_path.is_file():
        cleanup_path(str(secret_dir))
        return ("cancelled", None, {})

    secure_delete_file(done_path)
    written_files = {field["name"]: str(secret_dir / field["name"]) for field in fields}
    return ("ok", secret_dir, written_files)


# ---------------------------------------------------------------------------
# Mode 2: Native OS Dialog (Linux zenity/kdialog, macOS osascript, Windows WinForms)
# ---------------------------------------------------------------------------

def _collect_dialog_linux(
    *,
    title: str,
    reason: str,
    fields: list[dict[str, Any]],
    timeout: int,
) -> tuple[str, dict[str, str]]:
    backend = _detect_linux_dialog_backend()
    if not backend:
        return ("unavailable", {})

    timeout_arg = timeout if timeout > 0 else None
    footer_note = f"Salvo em {_storage_badge()} • Nunca entra no chat ou historico"

    if backend == "zenity":
        if len(fields) == 1:
            field = fields[0]
            body_text = f"{reason}\n\n{field['label']}\n({footer_note})"
            cmd = [
                "zenity",
                "--entry",
                "--modal",
                "--width=440",
                f"--title=🔒 {title}",
                f"--text={body_text}",
                "--ok-label=Enviar com seguranca",
                "--cancel-label=Cancelar",
            ]
            if field["secret"]:
                cmd.append("--hide-text")
            if timeout > 0:
                cmd.append(f"--timeout={timeout}")
            try:
                proc = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=timeout_arg,
                )
            except subprocess.TimeoutExpired:
                return ("timeout", {})
            if proc.returncode == 5:
                return ("timeout", {})
            if proc.returncode != 0:
                return ("cancelled", {})
            val = proc.stdout.rstrip("\r\n")
            if not val:
                return ("cancelled", {})
            return ("ok", {field["name"]: val})

        sep = "\x1f"
        cmd = [
            "zenity",
            "--forms",
            "--modal",
            "--width=460",
            f"--title=🔒 {title}",
            f"--text={reason}\n({footer_note})",
            f"--separator={sep}",
            "--ok-label=Enviar com seguranca",
            "--cancel-label=Cancelar",
        ]
        if timeout > 0:
            cmd.append(f"--timeout={timeout}")
        for field in fields:
            flag = "--add-password" if field["secret"] else "--add-entry"
            cmd.append(f"{flag}={field['label']}")
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=timeout_arg,
            )
        except subprocess.TimeoutExpired:
            return ("timeout", {})
        if proc.returncode == 5:
            return ("timeout", {})
        if proc.returncode != 0:
            return ("cancelled", {})
        raw = proc.stdout.rstrip("\r\n")
        parts = raw.split(sep)
        if len(parts) != len(fields) or any(not p for p in parts):
            return ("cancelled", {})
        return ("ok", {f["name"]: v for f, v in zip(fields, parts)})

    # kdialog fallback
    values: dict[str, str] = {}
    for field in fields:
        flag = "--password" if field["secret"] else "--inputbox"
        prompt_text = f"{reason}\n\n{field['label']}:\n({footer_note})"
        cmd = ["kdialog", "--title", f"🔒 {title}", flag, prompt_text]
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=timeout_arg,
            )
        except subprocess.TimeoutExpired:
            return ("timeout", {})
        if proc.returncode != 0:
            return ("cancelled", {})
        val = proc.stdout.rstrip("\r\n")
        if not val:
            return ("cancelled", {})
        values[field["name"]] = val
    return ("ok", values)


def _collect_dialog_macos(
    *,
    title: str,
    reason: str,
    fields: list[dict[str, Any]],
    timeout: int,
) -> tuple[str, dict[str, str]]:
    if shutil.which("osascript") is None:
        return ("unavailable", {})

    timeout_arg = timeout if timeout > 0 else None
    values: dict[str, str] = {}
    for field in fields:
        env = os.environ.copy()
        env["SECRET_TITLE"] = f"🔒 {title}"
        env["SECRET_PROMPT"] = (
            f"{reason}\n\n{field['label']}:\n"
            "(Salvo em arquivo privado 0600 • Nunca entra no chat)"
        )
        hidden = " with hidden answer" if field["secret"] else ""
        script = (
            'set dlgTitle to system attribute "SECRET_TITLE"\n'
            'set dlgPrompt to system attribute "SECRET_PROMPT"\n'
            f'set res to display dialog dlgPrompt with title dlgTitle default answer ""{hidden} '
            'with icon note buttons {"Cancelar", "Enviar"} default button "Enviar"\n'
            "return text returned of res"
        )
        try:
            proc = subprocess.run(
                ["osascript", "-e", script],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                env=env,
                timeout=timeout_arg,
            )
        except subprocess.TimeoutExpired:
            return ("timeout", {})
        if proc.returncode != 0:
            return ("cancelled", {})
        val = proc.stdout.rstrip("\r\n")
        if not val:
            return ("cancelled", {})
        values[field["name"]] = val
    return ("ok", values)


def _collect_dialog_windows(
    *,
    title: str,
    reason: str,
    fields: list[dict[str, Any]],
    timeout: int,
) -> tuple[str, dict[str, str]]:
    ps_bin = shutil.which("powershell") or shutil.which("pwsh")
    if not ps_bin:
        return ("unavailable", {})

    spec_json = json.dumps({"title": title, "reason": reason, "fields": fields})
    ps_script = r"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$raw = [Console]::In.ReadToEnd()
$spec = $raw | ConvertFrom-Json

$form = New-Object System.Windows.Forms.Form
$form.Text = "Secure Secret - " + $spec.title
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.TopMost = $true
$form.BackColor = [System.Drawing.Color]::FromArgb(248, 250, 252)
$form.Font = New-Object System.Drawing.Font("Segoe UI", 9.5)
$form.Width = 460

$y = 18
$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text = $spec.title
$lblTitle.Font = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
$lblTitle.ForeColor = [System.Drawing.Color]::FromArgb(15, 23, 42)
$lblTitle.Left = 20
$lblTitle.Top = $y
$lblTitle.Width = 404
$lblTitle.Height = 26
$form.Controls.Add($lblTitle)
$y += 30

$lblReason = New-Object System.Windows.Forms.Label
$lblReason.Text = $spec.reason
$lblReason.ForeColor = [System.Drawing.Color]::FromArgb(71, 85, 105)
$lblReason.Left = 20
$lblReason.Top = $y
$lblReason.Width = 404
$lblReason.Height = 38
$form.Controls.Add($lblReason)
$y += 44

$boxes = @{}
foreach ($f in $spec.fields) {
  $lbl = New-Object System.Windows.Forms.Label
  $lbl.Text = $f.label
  $lbl.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
  $lbl.ForeColor = [System.Drawing.Color]::FromArgb(30, 41, 59)
  $lbl.Left = 20
  $lbl.Top = $y
  $lbl.Width = 404
  $lbl.Height = 20
  $form.Controls.Add($lbl)
  $y += 22

  $tb = New-Object System.Windows.Forms.TextBox
  $tb.Left = 20
  $tb.Top = $y
  $tb.Width = if ($f.secret) { 324 } else { 404 }
  $tb.Font = New-Object System.Drawing.Font("Consolas", 10)
  if ($f.secret) { $tb.UseSystemPasswordChar = $true }
  $form.Controls.Add($tb)
  $boxes[$f.name] = $tb

  if ($f.secret) {
    $toggle = New-Object System.Windows.Forms.Button
    $toggle.Text = 'Mostrar'
    $toggle.Left = 350
    $toggle.Top = $y - 1
    $toggle.Width = 74
    $toggle.Height = 26
    $toggle.FlatStyle = 'Flat'
    $toggle.Tag = $tb
    $toggle.Add_Click({
      param($sender, $e)
      $box = $sender.Tag
      $box.UseSystemPasswordChar = -not $box.UseSystemPasswordChar
      $sender.Text = if ($box.UseSystemPasswordChar) { 'Mostrar' } else { 'Ocultar' }
    })
    $form.Controls.Add($toggle)
  }
  $y += 38
}

$lblNote = New-Object System.Windows.Forms.Label
$lblNote.Text = "Salvo em arquivo temporario privado (ACL do usuario) - nunca entra no chat."
$lblNote.Font = New-Object System.Drawing.Font("Segoe UI", 8)
$lblNote.ForeColor = [System.Drawing.Color]::FromArgb(100, 116, 139)
$lblNote.Left = 20
$lblNote.Top = $y
$lblNote.Width = 404
$lblNote.Height = 20
$form.Controls.Add($lblNote)
$y += 28

$btnCancel = New-Object System.Windows.Forms.Button
$btnCancel.Text = 'Cancelar'
$btnCancel.Left = 236
$btnCancel.Top = $y
$btnCancel.Width = 86
$btnCancel.Height = 32
$btnCancel.FlatStyle = 'Flat'
$btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$form.CancelButton = $btnCancel
$form.Controls.Add($btnCancel)

$btnOk = New-Object System.Windows.Forms.Button
$btnOk.Text = 'Enviar'
$btnOk.Left = 330
$btnOk.Top = $y
$btnOk.Width = 94
$btnOk.Height = 32
$btnOk.FlatStyle = 'Flat'
$btnOk.BackColor = [System.Drawing.Color]::FromArgb(37, 99, 235)
$btnOk.ForeColor = [System.Drawing.Color]::White
$btnOk.DialogResult = [System.Windows.Forms.DialogResult]::OK
$form.AcceptButton = $btnOk
$form.Controls.Add($btnOk)

$form.Height = $y + 84
$form.Add_Shown({ $form.Activate() })

if ($form.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) {
  exit 2
}

$out = @{}
foreach ($f in $spec.fields) {
  $v = $boxes[$f.name].Text
  if ([string]::IsNullOrEmpty($v)) { exit 2 }
  $out[$f.name] = $v
}
[Console]::Out.Write(($out | ConvertTo-Json -Compress))
"""
    try:
        proc = subprocess.run(
            [ps_bin, "-NoProfile", "-NonInteractive", "-STA", "-Command", ps_script],
            input=spec_json,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout if timeout > 0 else None,
        )
    except subprocess.TimeoutExpired:
        return ("timeout", {})
    except OSError:
        return ("unavailable", {})

    if proc.returncode != 0:
        return ("cancelled", {})
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return ("cancelled", {})
    return ("ok", {k: str(v) for k, v in parsed.items()})


def collect_via_dialog(
    *,
    title: str,
    reason: str,
    fields: list[dict[str, Any]],
    timeout: int,
) -> tuple[str, dict[str, str]]:
    if IS_LINUX:
        return _collect_dialog_linux(title=title, reason=reason, fields=fields, timeout=timeout)
    if IS_MACOS:
        return _collect_dialog_macos(title=title, reason=reason, fields=fields, timeout=timeout)
    if IS_WINDOWS:
        return _collect_dialog_windows(title=title, reason=reason, fields=fields, timeout=timeout)
    return ("unavailable", {})


# ---------------------------------------------------------------------------
# Mode 3: Ephemeral localhost web form (127.0.0.1)
# ---------------------------------------------------------------------------

def build_form_html(
    *,
    title: str,
    reason: str,
    fields: list[dict[str, Any]],
    csrf_token: str,
    submit_path: str,
    cancel_path: str,
    helper_url: str | None,
    ttl_seconds: int,
) -> str:
    """Render the self-contained polished HTML page for entering secret(s)."""
    safe_title = html.escape(title)
    safe_reason = html.escape(reason)
    ttl_label = (
        f"Auto-apaga em {ttl_seconds // 60} min"
        if ttl_seconds >= 60
        else (f"Auto-apaga em {ttl_seconds}s" if ttl_seconds > 0 else "Sem auto-expiracao")
    )

    helper_html = ""
    if helper_url and helper_url.startswith(("http://", "https://")):
        safe_url = html.escape(helper_url, quote=True)
        helper_html = (
            f'<p class="helper"><a href="{safe_url}" target="_blank" '
            f'rel="noopener noreferrer">Abrir pagina de referencia / login &nearr;</a></p>'
        )

    field_blocks: list[str] = []
    for idx, field in enumerate(fields):
        f_name = html.escape(field["name"], quote=True)
        f_label = html.escape(field["label"])
        is_secret = bool(field["secret"])
        input_type = "password" if is_secret else "text"
        autofocus = " autofocus" if idx == 0 else ""
        toggle_btn = (
            f'<button type="button" class="toggle" data-target="f-{f_name}" '
            f'aria-label="Mostrar ou ocultar">Mostrar</button>'
            if is_secret
            else ""
        )
        field_blocks.append(
            f"""
            <div class="field">
              <label for="f-{f_name}">{f_label}</label>
              <div class="input-row">
                <input
                  id="f-{f_name}"
                  name="{f_name}"
                  type="{input_type}"
                  autocomplete="off"
                  autocapitalize="off"
                  autocorrect="off"
                  spellcheck="false"
                  required{autofocus}
                />
                {toggle_btn}
              </div>
            </div>
            """
        )

    fields_html = "\n".join(field_blocks)

    return f"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{safe_title} — Secure Secret</title>
  <style>
    :root {{
      color-scheme: light dark;
      --bg: #f1f5f9;
      --card: #ffffff;
      --fg: #0f172a;
      --muted: #64748b;
      --border: #e2e8f0;
      --input-bg: #f8fafc;
      --accent: #2563eb;
      --accent-hover: #1d4ed8;
      --badge-bg: #ecfdf5;
      --badge-fg: #047857;
      --badge-border: #a7f3d0;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #0b0f17;
        --card: #131924;
        --fg: #f8fafc;
        --muted: #94a3b8;
        --border: #263142;
        --input-bg: #0d121b;
        --accent: #3b82f6;
        --accent-hover: #2563eb;
        --badge-bg: rgba(16, 185, 129, 0.12);
        --badge-fg: #34d399;
        --badge-border: rgba(52, 211, 153, 0.25);
      }}
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 20px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
      background: radial-gradient(circle at top, rgba(59, 130, 246, 0.08), transparent 55%), var(--bg);
      color: var(--fg);
    }}
    .card {{
      width: 100%;
      max-width: 452px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 28px;
      box-shadow: 0 20px 45px rgba(0, 0, 0, 0.18);
    }}
    .header {{
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 14px;
    }}
    .icon {{
      width: 40px;
      height: 40px;
      border-radius: 11px;
      display: grid;
      place-items: center;
      background: rgba(59, 130, 246, 0.14);
      color: var(--accent);
      flex-shrink: 0;
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 11.5px;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 999px;
      background: var(--badge-bg);
      color: var(--badge-fg);
      border: 1px solid var(--badge-border);
      margin-bottom: 14px;
    }}
    h1 {{ margin: 0; font-size: 19px; line-height: 1.25; letter-spacing: -0.01em; }}
    .reason {{ margin: 0 0 20px 0; font-size: 14px; color: var(--muted); line-height: 1.55; }}
    .helper {{ margin: -10px 0 18px 0; font-size: 13px; }}
    .helper a {{ color: var(--accent); text-decoration: none; font-weight: 500; }}
    .helper a:hover {{ text-decoration: underline; }}
    .field {{ margin-bottom: 16px; }}
    label {{ display: block; font-size: 13px; font-weight: 600; margin-bottom: 6px; }}
    .input-row {{ display: flex; gap: 8px; }}
    input {{
      flex: 1;
      padding: 11px 13px;
      font-size: 14px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--input-bg);
      color: var(--fg);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }}
    input:focus {{
      outline: none;
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.2);
    }}
    .toggle {{
      padding: 0 13px;
      font-size: 12px;
      font-weight: 500;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: transparent;
      color: var(--muted);
      cursor: pointer;
    }}
    .toggle:hover {{ color: var(--fg); border-color: var(--muted); }}
    .actions {{ display: flex; justify-content: flex-end; gap: 10px; margin-top: 22px; }}
    button.primary {{
      padding: 10px 18px;
      font-size: 14px;
      font-weight: 600;
      border-radius: 10px;
      border: none;
      background: var(--accent);
      color: #fff;
      cursor: pointer;
    }}
    button.primary:hover {{ background: var(--accent-hover); }}
    button.secondary {{
      padding: 10px 14px;
      font-size: 14px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: transparent;
      color: var(--fg);
      cursor: pointer;
    }}
    .footer {{
      margin-top: 18px;
      font-size: 12px;
      color: var(--muted);
      border-top: 1px solid var(--border);
      padding-top: 14px;
      line-height: 1.45;
    }}
  </style>
</head>
<body>
  <main class="card">
    <div class="badge">Localhost &bull; Uso unico &bull; {html.escape(_storage_badge())} &bull; {html.escape(ttl_label)}</div>
    <div class="header">
      <div class="icon" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
          <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
        </svg>
      </div>
      <h1>{safe_title}</h1>
    </div>
    <p class="reason">{safe_reason}</p>
    {helper_html}
    <form id="secret-form" method="POST" action="{html.escape(submit_path, quote=True)}" autocomplete="off">
      <input type="hidden" name="_csrf" value="{html.escape(csrf_token, quote=True)}" />
      {fields_html}
      <div class="actions">
        <button type="button" class="secondary" id="cancel-btn">Cancelar</button>
        <button type="submit" class="primary">Enviar com seguranca</button>
      </div>
    </form>
    <form id="cancel-form" method="POST" action="{html.escape(cancel_path, quote=True)}">
      <input type="hidden" name="_csrf" value="{html.escape(csrf_token, quote=True)}" />
    </form>
    <p class="footer">
      O valor vai apenas para um arquivo temporario privado local (nunca para o chat ou historico). Pressione <strong>Enter</strong> para enviar ou <strong>Esc</strong> para cancelar.
    </p>
  </main>
  <script>
    document.querySelectorAll(".toggle").forEach(function (btn) {{
      btn.addEventListener("click", function () {{
        var input = document.getElementById(btn.dataset.target);
        if (!input) return;
        var showing = input.type === "text";
        input.type = showing ? "password" : "text";
        btn.textContent = showing ? "Mostrar" : "Ocultar";
      }});
    }});
    document.getElementById("cancel-btn").addEventListener("click", function () {{
      document.getElementById("cancel-form").submit();
    }});
    document.addEventListener("keydown", function (ev) {{
      if (ev.key === "Escape") {{
        document.getElementById("cancel-form").submit();
      }}
    }});
  </script>
</body>
</html>"""


def build_result_html(title: str, message: str, ok: bool = True) -> str:
    """Render a minimal polished confirmation/cancellation page."""
    color = "#10b981" if ok else "#f59e0b"
    icon = (
        '<polyline points="20 6 9 17 4 12"></polyline>'
        if ok
        else '<line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line>'
    )
    return f"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{html.escape(title)}</title>
  <style>
    :root {{ color-scheme: light dark; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
      padding: 24px;
      text-align: center;
    }}
    .wrap {{ max-width: 380px; }}
    .circle {{
      width: 52px;
      height: 52px;
      border-radius: 999px;
      display: grid;
      place-items: center;
      margin: 0 auto 14px auto;
      background: {color}22;
      color: {color};
    }}
    h1 {{ font-size: 20px; margin: 0 0 8px 0; }}
    p {{ opacity: 0.75; font-size: 14px; line-height: 1.5; margin: 0; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="circle">
      <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">{icon}</svg>
    </div>
    <h1>{html.escape(title)}</h1>
    <p>{html.escape(message)}</p>
  </div>
</body>
</html>"""


def collect_via_web(
    *,
    title: str,
    reason: str,
    fields: list[dict[str, Any]],
    helper_url: str | None,
    port: int,
    timeout: int,
    ttl: int,
    no_open: bool,
) -> tuple[str, dict[str, str]]:
    """Start the ephemeral localhost server and return collected values."""
    url_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    form_path = f"/s/{url_token}"
    cancel_path = f"/s/{url_token}/cancel"

    done_event = threading.Event()
    state_lock = threading.Lock()
    result: dict[str, Any] = {"status": "timeout", "values": None, "finished": False}

    class EphemeralSecretServer(ThreadingHTTPServer):
        allow_reuse_address = False
        daemon_threads = True

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *msg_args: Any) -> None:  # noqa: A002
            return

        def _valid_host_and_origin(self) -> bool:
            srv_port = self.server.server_port
            allowed_hosts = {f"127.0.0.1:{srv_port}", f"localhost:{srv_port}"}
            host = self.headers.get("Host", "")
            if host not in allowed_hosts:
                return False
            origin = self.headers.get("Origin")
            if origin is not None:
                allowed_origins = {f"http://127.0.0.1:{srv_port}", f"http://localhost:{srv_port}"}
                if origin not in allowed_origins:
                    return False
            return True

        def _send_html(self, status: HTTPStatus, body: str) -> None:
            encoded = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.send_header("Pragma", "no-cache")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                "form-action 'self'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(encoded)
            self.wfile.flush()

        def do_GET(self) -> None:  # noqa: N802
            if not self._valid_host_and_origin():
                self.send_error(HTTPStatus.FORBIDDEN)
                return
            if self.path != form_path:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            with state_lock:
                already_finished = result["finished"]
            if already_finished:
                self._send_html(
                    HTTPStatus.GONE,
                    build_result_html("Link expirado", "Esta solicitacao ja foi concluida.", ok=False),
                )
                return

            page = build_form_html(
                title=title,
                reason=reason,
                fields=fields,
                csrf_token=csrf_token,
                submit_path=form_path,
                cancel_path=cancel_path,
                helper_url=helper_url,
                ttl_seconds=ttl,
            )
            self._send_html(HTTPStatus.OK, page)

        def do_POST(self) -> None:  # noqa: N802
            if not self._valid_host_and_origin():
                self.send_error(HTTPStatus.FORBIDDEN)
                return
            if self.path not in (form_path, cancel_path):
                self.send_error(HTTPStatus.NOT_FOUND)
                return

            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self.send_error(HTTPStatus.BAD_REQUEST)
                return
            if content_length <= 0 or content_length > 1024 * 1024:
                self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return

            raw_body = self.rfile.read(content_length).decode("utf-8", errors="replace")
            parsed = urllib.parse.parse_qs(raw_body, keep_blank_values=True)
            submitted_csrf = parsed.get("_csrf", [""])[0]
            if not secrets.compare_digest(submitted_csrf, csrf_token):
                self.send_error(HTTPStatus.FORBIDDEN)
                return

            action = ""
            missing_label = ""
            with state_lock:
                if result["finished"]:
                    action = "gone"
                elif self.path == cancel_path:
                    result["status"] = "cancelled"
                    result["finished"] = True
                    action = "cancelled"
                else:
                    values: dict[str, str] = {}
                    for field in fields:
                        val = parsed.get(field["name"], [""])[0]
                        if not val:
                            missing_label = field["label"]
                            action = "missing"
                            break
                        values[field["name"]] = val
                    if not action:
                        result["status"] = "ok"
                        result["values"] = values
                        result["finished"] = True
                        action = "ok"

            if action == "gone":
                self._send_html(
                    HTTPStatus.GONE,
                    build_result_html("Ja processado", "Esta solicitacao ja foi encerrada.", ok=False),
                )
                return
            if action == "missing":
                self._send_html(
                    HTTPStatus.BAD_REQUEST,
                    build_result_html(
                        "Campo obrigatorio",
                        f"O campo '{missing_label}' nao pode ficar vazio. Volte e tente novamente.",
                        ok=False,
                    ),
                )
                return
            if action == "cancelled":
                self._send_html(
                    HTTPStatus.OK,
                    build_result_html(
                        "Solicitacao cancelada",
                        "Nenhum segredo foi salvo. Voce ja pode fechar esta aba.",
                        ok=False,
                    ),
                )
                done_event.set()
                return

            self._send_html(
                HTTPStatus.OK,
                build_result_html(
                    "Segredo recebido com seguranca",
                    "Salvo em arquivo temporario privado. Voce ja pode fechar esta aba.",
                    ok=True,
                ),
            )
            done_event.set()

    server = EphemeralSecretServer(("127.0.0.1", port), Handler)
    bound_port = server.server_port
    url = f"http://127.0.0.1:{bound_port}{form_path}"

    serve_thread = threading.Thread(target=server.serve_forever, daemon=True)
    serve_thread.start()

    sys.stderr.write(f"Open this one-time local URL to provide '{title}':\n{url}\n")
    sys.stderr.flush()

    should_open = (not no_open) and (not IS_LINUX or _has_linux_gui())
    if should_open:
        try:
            webbrowser.open(url, new=2)
        except Exception:
            pass

    try:
        done_event.wait(timeout=timeout if timeout > 0 else None)
    except KeyboardInterrupt:
        result["status"] = "cancelled"
    finally:
        server.shutdown()
        server.server_close()

    values_out = result["values"] or {}
    result["values"] = None
    return (result["status"], values_out)


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------

def run_collector(args: argparse.Namespace) -> int:
    if args.field:
        fields = list(args.field)
        title = args.label or "Credenciais solicitadas"
        multi_mode = True
    else:
        if not args.label:
            sys.stderr.write("Error: provide --label or at least one --field.\n")
            return 1
        fields = [{"name": "secret", "label": args.label, "secret": True}]
        title = args.label
        multi_mode = False

    reason = args.reason or "Um agente local solicitou este segredo para executar um comando."
    mode = choose_mode(args.mode)

    if mode == "tmux":
        status, secret_dir, written_files = collect_via_tmux(
            title=title,
            reason=reason,
            fields=fields,
            helper_url=args.url,
            trailing_newline=args.trailing_newline,
            timeout=args.timeout,
            ttl=args.ttl,
        )
        if status == "cancelled":
            sys.stderr.write("Secret request cancelled by user.\n")
            return 2
        if status == "timeout":
            sys.stderr.write("Secret request timed out.\n")
            return 3
        if status != "ok" or secret_dir is None:
            return 1

        schedule_ttl_cleanup(secret_dir, args.ttl)
        if multi_mode or args.json:
            print(json.dumps({"dir": str(secret_dir), "files": written_files}))
        else:
            print(written_files["secret"])
        return 0

    values: dict[str, str] = {}
    status = "error"

    if mode == "dialog":
        status, values = collect_via_dialog(
            title=title,
            reason=reason,
            fields=fields,
            timeout=args.timeout,
        )
        if status == "unavailable":
            if args.mode == "dialog":
                sys.stderr.write("Error: no native OS dialog backend available.\n")
                return 1
            mode = "web"

    if mode == "web":
        status, values = collect_via_web(
            title=title,
            reason=reason,
            fields=fields,
            helper_url=args.url,
            port=args.port,
            timeout=args.timeout,
            ttl=args.ttl,
            no_open=args.no_open,
        )

    if status == "cancelled":
        sys.stderr.write("Secret request cancelled by user.\n")
        return 2
    if status == "timeout":
        sys.stderr.write("Secret request timed out.\n")
        return 3
    if status != "ok" or not values:
        sys.stderr.write("Secret request failed.\n")
        return 1

    secret_dir = create_secret_dir()
    written_files = {}
    try:
        for field in fields:
            name = field["name"]
            path = write_secret_file(
                secret_dir,
                name,
                values[name],
                trailing_newline=args.trailing_newline,
            )
            written_files[name] = str(path)
    except Exception as exc:
        cleanup_path(str(secret_dir))
        sys.stderr.write(f"Failed to write secret file: {exc}\n")
        return 1
    finally:
        values.clear()

    schedule_ttl_cleanup(secret_dir, args.ttl)

    if multi_mode or args.json:
        print(json.dumps({"dir": str(secret_dir), "files": written_files}))
    else:
        print(written_files["secret"])

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Collect a secret outside the chat/terminal history (tmux popup, native OS dialog, "
            "or ephemeral localhost web form) and save it to a private file."
        )
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "tmux", "dialog", "web"),
        default="auto",
        help="Input UI mode: auto (tmux -> dialog -> web), tmux, dialog, or web (default: auto).",
    )
    parser.add_argument("--label", help="Title / field label for single-secret mode.")
    parser.add_argument("--reason", help="Why the secret is needed (shown to the user).")
    parser.add_argument(
        "--field",
        action="append",
        type=parse_field_spec,
        help="Multi-field mode: 'name:label[:secret|text]'. Can be repeated.",
    )
    parser.add_argument("--url", help="Optional reference/sign-in URL shown as a helper link.")
    parser.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="Seconds to wait for user submission (default: 300).",
    )
    parser.add_argument(
        "--ttl",
        type=int,
        default=900,
        help="Seconds before auto-deleting the secret file (default: 900; 0 disables).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Localhost port for web mode (default: 0 = random free port).",
    )
    parser.add_argument(
        "--no-open",
        action="store_true",
        help="Do not auto-open the browser in web mode (useful over SSH).",
    )
    parser.add_argument(
        "--trailing-newline",
        action="store_true",
        help="Append a trailing newline to saved secret file(s).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output JSON even in single-secret mode.",
    )
    parser.add_argument(
        "--detect",
        action="store_true",
        help="Print which UI mode '--mode auto' will choose in this environment and exit.",
    )
    parser.add_argument(
        "--cleanup",
        metavar="PATH",
        help="Securely overwrite and remove a secret file or directory created by this script.",
    )
    parser.add_argument(
        "--_ttl-worker",
        nargs=2,
        metavar=("DIR", "SECONDS"),
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--_tmux-prompt",
        metavar="DIR",
        help=argparse.SUPPRESS,
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args._ttl_worker:
        target_dir, seconds_str = args._ttl_worker
        return run_ttl_worker(target_dir, int(seconds_str))

    if args._tmux_prompt:
        return run_tmux_prompt_worker(args._tmux_prompt)

    if args.detect:
        print(choose_mode("auto"))
        return 0

    if args.cleanup:
        try:
            cleanup_path(args.cleanup)
        except ValueError as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 1
        return 0

    return run_collector(args)


if __name__ == "__main__":
    raise SystemExit(main())
