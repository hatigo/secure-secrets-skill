#!/usr/bin/env python3
"""Cross-platform private secret collector (Linux, macOS, Windows).

Collects sensitive values outside an AI agent's chat transcript and terminal
command history, writes each value to a private temporary file (RAM-backed on
Linux when available), and prints ONLY the file path(s) to stdout.

Collection modes (--mode):
  auto   (default) tmux popup -> native OS dialog -> ephemeral localhost web form
  tmux   floating dark modal inside the current terminal via `tmux display-popup`
  dialog native OS password dialog (Linux zenity/kdialog, macOS osascript, Windows WinForms)
  web    ephemeral one-time dark localhost web form (127.0.0.1)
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


def _has_python_gtk() -> bool:
    try:
        import gi  # type: ignore[import-not-found]
        for ver in ("4.0", "3.0"):
            try:
                gi.require_version("Gtk", ver)
                return True
            except ValueError:
                continue
    except Exception:
        return False
    return False


def _detect_linux_dialog_backend() -> str | None:
    if not _has_linux_gui():
        return None
    if _has_python_gtk():
        return "gtk"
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
# Mode 1: tmux display-popup (minimal dark floating terminal modal)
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
    """Run inside `tmux display-popup` with a minimal dark TUI prompt."""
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

    cols = shutil.get_terminal_size(fallback=(64, 14)).columns
    inner_w = max(36, min(cols - 4, 62))

    bold = "\033[1m"
    fg_title = "\033[38;2;240;246;252m"
    fg_muted = "\033[38;2;139;148;158m"
    fg_rule = "\033[38;2;48;54;61m"
    fg_accent = "\033[38;2;88;166;255m"
    fg_ok = "\033[38;2;63;185;80m"
    fg_warn = "\033[38;2;210;153;34m"
    reset = "\033[0m"

    rule = "─" * inner_w

    print()
    print(f"  {fg_accent}{bold}🔒{reset} {fg_title}{bold}{title}{reset}")
    if reason:
        for line in textwrap.wrap(reason, width=inner_w):
            print(f"  {fg_muted}{line}{reset}")
    if helper_url:
        print(f"  {fg_accent}↗ {helper_url}{reset}")
    print(f"  {fg_rule}{rule}{reset}")
    print()

    values: dict[str, str] = {}
    total = len(fields)
    try:
        for idx, field in enumerate(fields, start=1):
            label = field["label"]
            is_secret = bool(field["secret"])
            step_prefix = f"{fg_muted}[{idx}/{total}]{reset} " if total > 1 else ""
            while True:
                prompt = f"  {step_prefix}{fg_title}{bold}{label}{reset} {fg_accent}›{reset} "
                val = _read_masked_tty(prompt) if is_secret else input(prompt)
                if val:
                    values[field["name"]] = val
                    break
                print(f"  {fg_warn}! Campo obrigatorio (Esc para cancelar){reset}")

        for field in fields:
            name = field["name"]
            write_secret_file(secret_dir, name, values[name], trailing_newline)
        write_secret_file(secret_dir, "_done", "ok", False)

        print(f"\n  {fg_ok}{bold}✓ Enviado{reset}")
        time.sleep(0.15)
        return 0
    except (KeyboardInterrupt, EOFError):
        print(f"\n  {fg_muted}Cancelado{reset}")
        time.sleep(0.12)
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
) -> tuple[str, Path | None, dict[str, str]]:
    """Open a minimal dark floating `tmux display-popup` inside the current terminal."""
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
    }
    spec_path = secret_dir / "_spec.json"
    done_path = secret_dir / "_done"

    try:
        write_secret_file(secret_dir, "_spec.json", json.dumps(spec), False)
        width = 66
        reason_lines = len(textwrap.wrap(reason, width=width - 6)) if reason else 0
        height = min(22, max(10, 7 + reason_lines + len(fields) * 2 + (1 if helper_url else 0)))

        ver = _tmux_version()
        cmd = ["tmux", "display-popup", "-E", "-w", str(width), "-h", str(height)]
        if ver >= (3, 3):
            cmd.extend([
                "-b", "rounded",
                "-s", "bg=#0d1117,fg=#e6edf3",
                "-S", "bg=#0d1117,fg=#30363d",
                "-T", " Enter envia • Esc cancela ",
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
# Mode 2: Native OS Dialog (Linux GTK4/Adw dark -> zenity/kdialog, macOS, Windows)
# ---------------------------------------------------------------------------

def _run_gtk4_dark_dialog(spec: dict[str, Any]) -> int:
    """Render a minimal forced-dark GTK4 (+ Libadwaita when available) dialog."""
    import gi  # type: ignore[import-not-found]

    gi.require_version("Gtk", "4.0")
    gi.require_version("Gdk", "4.0")
    from gi.repository import Gdk, Gio, GLib, Gtk  # type: ignore[import-not-found]

    has_adw = False
    Adw = None
    try:
        gi.require_version("Adw", "1")
        from gi.repository import Adw as _Adw  # type: ignore[import-not-found]
        Adw = _Adw
        has_adw = True
    except Exception:
        pass

    title = spec["title"]
    reason = spec.get("reason", "")
    fields = spec["fields"]
    timeout = int(spec.get("timeout", 300))

    css = b"""
    window, .secret-window {
      background-color: #0d1117;
      color: #f0f6fc;
    }
    headerbar {
      background-color: #0d1117;
      box-shadow: none;
      border-bottom: none;
      min-height: 28px;
    }
    .secret-title {
      font-size: 18px;
      font-weight: 700;
      color: #f0f6fc;
    }
    .secret-reason {
      font-size: 13px;
      color: #8b949e;
    }
    .secret-label {
      font-size: 12.5px;
      font-weight: 600;
      color: #c9d1d9;
    }
    entry, passwordentry {
      background-color: #161b22;
      color: #f0f6fc;
      border: 1px solid #30363d;
      border-radius: 10px;
      padding: 6px 10px;
      min-height: 36px;
      caret-color: #58a6ff;
    }
    entry:focus-within, passwordentry:focus-within {
      border-color: #3b82f6;
      box-shadow: 0 0 0 2px rgba(59, 130, 246, 0.25);
    }
    .secret-error {
      font-size: 12px;
      color: #f85149;
    }
    button.secret-cancel {
      background-color: #161b22;
      color: #c9d1d9;
      border: 1px solid #30363d;
      border-radius: 10px;
      padding: 8px 16px;
      font-weight: 500;
    }
    button.secret-cancel:hover {
      background-color: #21262d;
      color: #f0f6fc;
    }
    button.secret-submit {
      background-color: #2563eb;
      color: #ffffff;
      border: none;
      border-radius: 10px;
      padding: 8px 18px;
      font-weight: 600;
    }
    button.secret-submit:hover {
      background-color: #3b82f6;
    }
    """

    state: dict[str, Any] = {"code": 2, "values": None}
    app_id = f"io.github.hatigo.SecureSecret.p{os.getpid()}"
    flags = Gio.ApplicationFlags.NON_UNIQUE
    app = Adw.Application(application_id=app_id, flags=flags) if has_adw else Gtk.Application(application_id=app_id, flags=flags)

    def on_activate(application: Any) -> None:
        if has_adw and Adw is not None:
            Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_DARK)
        else:
            settings = Gtk.Settings.get_default()
            if settings is not None:
                try:
                    settings.set_property("gtk-interface-color-scheme", 2)  # DARK in GTK 4.20+
                except Exception:
                    try:
                        settings.set_property("gtk-application-prefer-dark-theme", True)
                    except Exception:
                        pass

        provider = Gtk.CssProvider()
        provider.load_from_data(css)
        display = Gdk.Display.get_default()
        if display is not None:
            Gtk.StyleContext.add_provider_for_display(
                display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )

        win = Adw.ApplicationWindow(application=application) if has_adw else Gtk.ApplicationWindow(application=application)
        win.set_title(title)
        win.set_default_size(430, -1)
        win.set_resizable(False)
        win.add_css_class("secret-window")

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)

        header = Adw.HeaderBar() if has_adw else Gtk.HeaderBar()
        if hasattr(header, "set_show_title"):
            header.set_show_title(False)
        else:
            header.set_title_widget(Gtk.Box())
        root.append(header)

        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        content.set_margin_top(4)
        content.set_margin_bottom(22)
        content.set_margin_start(24)
        content.set_margin_end(24)

        title_lbl = Gtk.Label(label=f"🔒  {title}")
        title_lbl.set_xalign(0.0)
        title_lbl.set_wrap(True)
        title_lbl.add_css_class("secret-title")
        content.append(title_lbl)

        if reason:
            reason_lbl = Gtk.Label(label=reason)
            reason_lbl.set_xalign(0.0)
            reason_lbl.set_wrap(True)
            reason_lbl.set_max_width_chars(48)
            reason_lbl.add_css_class("secret-reason")
            content.append(reason_lbl)

        err_lbl = Gtk.Label(label="")
        err_lbl.set_xalign(0.0)
        err_lbl.add_css_class("secret-error")
        err_lbl.set_visible(False)

        entries: list[tuple[dict[str, Any], Any]] = []
        for field in fields:
            field_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            lbl = Gtk.Label(label=field["label"])
            lbl.set_xalign(0.0)
            lbl.add_css_class("secret-label")
            field_box.append(lbl)

            if field["secret"]:
                entry = Gtk.PasswordEntry()
                entry.set_show_peek_icon(True)
            else:
                entry = Gtk.Entry()
            entry.set_hexpand(True)
            field_box.append(entry)
            content.append(field_box)
            entries.append((field, entry))

        content.append(err_lbl)

        def do_submit(*_args: Any) -> None:
            collected: dict[str, str] = {}
            for field, entry in entries:
                val = entry.get_text()
                if not val:
                    err_lbl.set_text(f"Preencha '{field['label']}'.")
                    err_lbl.set_visible(True)
                    entry.grab_focus()
                    return
                collected[field["name"]] = val
            state["code"] = 0
            state["values"] = collected
            win.close()

        def do_cancel(*_args: Any) -> None:
            state["code"] = 2
            win.close()

        for idx, (_field, entry) in enumerate(entries):
            if idx < len(entries) - 1:
                next_entry = entries[idx + 1][1]
                entry.connect("activate", lambda _w, nxt=next_entry: nxt.grab_focus())
            else:
                entry.connect("activate", do_submit)

        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        actions.set_halign(Gtk.Align.END)
        actions.set_margin_top(6)

        btn_cancel = Gtk.Button(label="Cancelar")
        btn_cancel.add_css_class("secret-cancel")
        btn_cancel.connect("clicked", do_cancel)
        actions.append(btn_cancel)

        btn_ok = Gtk.Button(label="Enviar")
        btn_ok.add_css_class("secret-submit")
        btn_ok.connect("clicked", do_submit)
        actions.append(btn_ok)

        content.append(actions)
        root.append(content)

        if has_adw:
            win.set_content(root)
        else:
            win.set_child(root)

        key_ctrl = Gtk.EventControllerKey()

        def on_key(_ctrl: Any, keyval: int, _keycode: int, _mod: Any) -> bool:
            if keyval == Gdk.KEY_Escape:
                do_cancel()
                return True
            return False

        key_ctrl.connect("key-pressed", on_key)
        win.add_controller(key_ctrl)

        if timeout > 0:
            def on_timeout() -> bool:
                state["code"] = 3
                win.close()
                return False

            GLib.timeout_add_seconds(timeout, on_timeout)

        win.present()
        if entries:
            entries[0][1].grab_focus()

    app.connect("activate", on_activate)
    app.run(None)

    if state["code"] == 0 and state["values"] is not None:
        sys.stdout.write(json.dumps(state["values"]))
        sys.stdout.flush()
    return int(state["code"])


def _run_gtk3_dark_dialog(spec: dict[str, Any]) -> int:
    """Fallback dark dialog for Linux systems with GTK3 PyGObject only."""
    import gi  # type: ignore[import-not-found]

    gi.require_version("Gtk", "3.0")
    from gi.repository import Gdk, GLib, Gtk  # type: ignore[import-not-found]

    settings = Gtk.Settings.get_default()
    if settings is not None:
        settings.set_property("gtk-application-prefer-dark-theme", True)

    css = b"""
    window { background-color: #0d1117; color: #f0f6fc; }
    entry { background-color: #161b22; color: #f0f6fc; border: 1px solid #30363d; border-radius: 8px; padding: 6px 10px; }
    """
    provider = Gtk.CssProvider()
    provider.load_from_data(css)
    screen = Gdk.Screen.get_default()
    if screen is not None:
        Gtk.StyleContext.add_provider_for_screen(
            screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

    title = spec["title"]
    reason = spec.get("reason", "")
    fields = spec["fields"]
    timeout = int(spec.get("timeout", 300))

    dialog = Gtk.Dialog(title=title)
    dialog.set_default_size(420, -1)
    dialog.set_resizable(False)
    dialog.add_button("Cancelar", Gtk.ResponseType.CANCEL)
    ok_btn = dialog.add_button("Enviar", Gtk.ResponseType.OK)
    ok_btn.get_style_context().add_class("suggested-action")
    dialog.set_default_response(Gtk.ResponseType.OK)

    area = dialog.get_content_area()
    area.set_spacing(10)
    area.set_border_width(18)

    if reason:
        lbl = Gtk.Label(label=reason)
        lbl.set_xalign(0.0)
        lbl.set_line_wrap(True)
        area.add(lbl)

    entries: list[tuple[dict[str, Any], Any]] = []
    for field in fields:
        lbl = Gtk.Label(label=field["label"])
        lbl.set_xalign(0.0)
        area.add(lbl)
        entry = Gtk.Entry()
        entry.set_visibility(not field["secret"])
        entry.set_activates_default(True)
        area.add(entry)
        entries.append((field, entry))

    timed_out = {"flag": False}
    if timeout > 0:
        def on_timeout() -> bool:
            timed_out["flag"] = True
            dialog.response(Gtk.ResponseType.CANCEL)
            return False
        GLib.timeout_add_seconds(timeout, on_timeout)

    dialog.show_all()
    if entries:
        entries[0][1].grab_focus()

    resp = dialog.run()
    values: dict[str, str] = {}
    if resp == Gtk.ResponseType.OK:
        for field, entry in entries:
            val = entry.get_text()
            if not val:
                dialog.destroy()
                return 2
            values[field["name"]] = val
        dialog.destroy()
        sys.stdout.write(json.dumps(values))
        sys.stdout.flush()
        return 0

    dialog.destroy()
    return 3 if timed_out["flag"] else 2


def run_gtk_dialog_worker() -> int:
    """Entry point for the isolated dark GTK dialog subprocess."""
    try:
        spec = json.loads(sys.stdin.read())
    except Exception:
        return 1

    try:
        return _run_gtk4_dark_dialog(spec)
    except Exception:
        pass
    try:
        return _run_gtk3_dark_dialog(spec)
    except Exception:
        return 4


def _collect_dialog_linux(
    *,
    title: str,
    reason: str,
    fields: list[dict[str, Any]],
    timeout: int,
) -> tuple[str, dict[str, str]]:
    if not _has_linux_gui():
        return ("unavailable", {})

    timeout_arg = timeout if timeout > 0 else None

    # 1. Preferred: forced-dark GTK4/Libadwaita (or GTK3) modal
    if _has_python_gtk():
        spec_json = json.dumps({
            "title": title,
            "reason": reason,
            "fields": fields,
            "timeout": timeout,
        })
        try:
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), "--_gtk-dialog"],
                input=spec_json,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=(timeout + 5) if timeout > 0 else None,
            )
            if proc.returncode == 0:
                parsed = json.loads(proc.stdout)
                return ("ok", {k: str(v) for k, v in parsed.items()})
            if proc.returncode == 2:
                return ("cancelled", {})
            if proc.returncode == 3:
                return ("timeout", {})
            # returncode 4 or unexpected error: fall through to zenity/kdialog
        except subprocess.TimeoutExpired:
            return ("timeout", {})
        except Exception:
            pass

    backend = "zenity" if shutil.which("zenity") else ("kdialog" if shutil.which("kdialog") else None)
    if not backend:
        return ("unavailable", {})

    env = os.environ.copy()
    env["GTK_THEME"] = "Adwaita:dark"

    if backend == "zenity":
        if len(fields) == 1:
            field = fields[0]
            body_text = reason if reason else field["label"]
            cmd = [
                "zenity",
                "--entry",
                "--modal",
                "--width=420",
                f"--title={title}",
                f"--text={body_text}",
                "--ok-label=Enviar",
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
                    env=env,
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
            "--width=440",
            f"--title={title}",
            f"--text={reason}",
            f"--separator={sep}",
            "--ok-label=Enviar",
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
                env=env,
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
        prompt_text = f"{reason}\n\n{field['label']}:" if reason else f"{field['label']}:"
        cmd = ["kdialog", "--title", title, flag, prompt_text]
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
        env["SECRET_TITLE"] = title
        env["SECRET_PROMPT"] = (
            f"{reason}\n\n{field['label']}:" if (reason and len(fields) > 1) else (reason or field["label"])
        )
        hidden = " with hidden answer" if field["secret"] else ""
        script = (
            'set dlgTitle to system attribute "SECRET_TITLE"\n'
            'set dlgPrompt to system attribute "SECRET_PROMPT"\n'
            f'set res to display dialog dlgPrompt with title dlgTitle default answer ""{hidden} '
            'buttons {"Cancelar", "Enviar"} default button "Enviar"\n'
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
if (-not [Environment]::UserInteractive) { exit 3 }
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$dwmType = @"
using System;
using System.Runtime.InteropServices;
public static class DarkTitleBar {
  [DllImport("dwmapi.dll")]
  private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
  public static void Enable(IntPtr hwnd) {
    try {
      int useDark = 1;
      DwmSetWindowAttribute(hwnd, 20, ref useDark, sizeof(int));
    } catch {}
  }
}
"@
try { Add-Type -TypeDefinition $dwmType -ErrorAction SilentlyContinue } catch {}

$raw = [Console]::In.ReadToEnd()
$spec = $raw | ConvertFrom-Json

$bg = [System.Drawing.Color]::FromArgb(13, 17, 23)
$inputBg = [System.Drawing.Color]::FromArgb(22, 27, 34)
$border = [System.Drawing.Color]::FromArgb(48, 54, 61)
$fg = [System.Drawing.Color]::FromArgb(240, 246, 252)
$muted = [System.Drawing.Color]::FromArgb(139, 148, 158)
$accent = [System.Drawing.Color]::FromArgb(37, 99, 235)

$form = New-Object System.Windows.Forms.Form
$form.Text = $spec.title
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.TopMost = $true
$form.BackColor = $bg
$form.ForeColor = $fg
$form.Font = New-Object System.Drawing.Font("Segoe UI", 9.5)
$form.Width = 448

$y = 20
$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text = $spec.title
$lblTitle.Font = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
$lblTitle.ForeColor = $fg
$lblTitle.Left = 22
$lblTitle.Top = $y
$lblTitle.Width = 388
$lblTitle.Height = 26
$form.Controls.Add($lblTitle)
$y += 28

if ($spec.reason) {
  $lblReason = New-Object System.Windows.Forms.Label
  $lblReason.Text = $spec.reason
  $lblReason.ForeColor = $muted
  $lblReason.Left = 22
  $lblReason.Top = $y
  $lblReason.Width = 388
  $lblReason.Height = 36
  $form.Controls.Add($lblReason)
  $y += 42
} else {
  $y += 8
}

$boxes = @{}
$firstBox = $null
foreach ($f in $spec.fields) {
  $lbl = New-Object System.Windows.Forms.Label
  $lbl.Text = $f.label
  $lbl.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
  $lbl.ForeColor = $fg
  $lbl.Left = 22
  $lbl.Top = $y
  $lbl.Width = 388
  $lbl.Height = 20
  $form.Controls.Add($lbl)
  $y += 22

  $tb = New-Object System.Windows.Forms.TextBox
  $tb.Left = 22
  $tb.Top = $y
  $tb.Width = if ($f.secret) { 308 } else { 388 }
  $tb.BackColor = $inputBg
  $tb.ForeColor = $fg
  $tb.BorderStyle = 'FixedSingle'
  $tb.Font = New-Object System.Drawing.Font("Consolas", 10.5)
  if ($f.secret) { $tb.UseSystemPasswordChar = $true }
  $form.Controls.Add($tb)
  $boxes[$f.name] = $tb
  if ($null -eq $firstBox) { $firstBox = $tb }

  if ($f.secret) {
    $toggle = New-Object System.Windows.Forms.Button
    $toggle.Text = 'Mostrar'
    $toggle.Left = 336
    $toggle.Top = $y - 1
    $toggle.Width = 74
    $toggle.Height = 26
    $toggle.FlatStyle = 'Flat'
    $toggle.BackColor = $inputBg
    $toggle.ForeColor = $muted
    $toggle.FlatAppearance.BorderColor = $border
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

$y += 6
$btnCancel = New-Object System.Windows.Forms.Button
$btnCancel.Text = 'Cancelar'
$btnCancel.Left = 222
$btnCancel.Top = $y
$btnCancel.Width = 88
$btnCancel.Height = 32
$btnCancel.FlatStyle = 'Flat'
$btnCancel.BackColor = $inputBg
$btnCancel.ForeColor = $fg
$btnCancel.FlatAppearance.BorderColor = $border
$btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$form.CancelButton = $btnCancel
$form.Controls.Add($btnCancel)

$btnOk = New-Object System.Windows.Forms.Button
$btnOk.Text = 'Enviar'
$btnOk.Left = 318
$btnOk.Top = $y
$btnOk.Width = 92
$btnOk.Height = 32
$btnOk.FlatStyle = 'Flat'
$btnOk.BackColor = $accent
$btnOk.ForeColor = [System.Drawing.Color]::White
$btnOk.FlatAppearance.BorderSize = 0
$btnOk.DialogResult = [System.Windows.Forms.DialogResult]::OK
$form.AcceptButton = $btnOk
$form.Controls.Add($btnOk)

$form.Height = $y + 84
$form.Add_Shown({
  try { [DarkTitleBar]::Enable($form.Handle) } catch {}
  $form.Activate()
  if ($null -ne $firstBox) { $firstBox.Focus() }
})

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

    if proc.returncode == 3:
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
# Mode 3: Ephemeral localhost dark web form (127.0.0.1)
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
) -> str:
    """Render a minimal dark HTML page for entering secret(s)."""
    safe_title = html.escape(title)
    safe_reason = html.escape(reason)

    helper_html = ""
    if helper_url and helper_url.startswith(("http://", "https://")):
        safe_url = html.escape(helper_url, quote=True)
        helper_html = (
            f'<p class="helper"><a href="{safe_url}" target="_blank" '
            f'rel="noopener noreferrer">Abrir link &nearr;</a></p>'
        )

    reason_html = f'<p class="reason">{safe_reason}</p>' if reason else ""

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
  <title>{safe_title}</title>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #090d14;
      --card: #111722;
      --fg: #f0f6fc;
      --muted: #8b949e;
      --border: #212936;
      --input-bg: #0b1018;
      --accent: #3b82f6;
      --accent-hover: #2563eb;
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
      max-width: 432px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 26px;
      box-shadow: 0 24px 50px rgba(0, 0, 0, 0.45);
    }}
    .header {{
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 10px;
    }}
    .icon {{
      width: 36px;
      height: 36px;
      border-radius: 10px;
      display: grid;
      place-items: center;
      background: rgba(59, 130, 246, 0.14);
      color: var(--accent);
      flex-shrink: 0;
    }}
    h1 {{ margin: 0; font-size: 18px; line-height: 1.3; letter-spacing: -0.01em; }}
    .reason {{ margin: 0 0 18px 0; font-size: 13.5px; color: var(--muted); line-height: 1.5; }}
    .helper {{ margin: -10px 0 16px 0; font-size: 13px; }}
    .helper a {{ color: var(--accent); text-decoration: none; }}
    .helper a:hover {{ text-decoration: underline; }}
    .field {{ margin-bottom: 15px; }}
    label {{ display: block; font-size: 12.5px; font-weight: 600; color: #c9d1d9; margin-bottom: 6px; }}
    .input-row {{ display: flex; gap: 8px; }}
    input {{
      flex: 1;
      padding: 10px 12px;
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
      box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.22);
    }}
    .toggle {{
      padding: 0 12px;
      font-size: 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--input-bg);
      color: var(--muted);
      cursor: pointer;
    }}
    .toggle:hover {{ color: var(--fg); border-color: #3b4656; }}
    .actions {{ display: flex; justify-content: flex-end; gap: 10px; margin-top: 20px; }}
    button.primary {{
      padding: 9px 18px;
      font-size: 13.5px;
      font-weight: 600;
      border-radius: 10px;
      border: none;
      background: var(--accent);
      color: #fff;
      cursor: pointer;
    }}
    button.primary:hover {{ background: var(--accent-hover); }}
    button.secondary {{
      padding: 9px 14px;
      font-size: 13.5px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: transparent;
      color: var(--muted);
      cursor: pointer;
    }}
    button.secondary:hover {{ color: var(--fg); }}
  </style>
</head>
<body>
  <main class="card">
    <div class="header">
      <div class="icon" aria-hidden="true">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
          <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
        </svg>
      </div>
      <h1>{safe_title}</h1>
    </div>
    {reason_html}
    {helper_html}
    <form id="secret-form" method="POST" action="{html.escape(submit_path, quote=True)}" autocomplete="off">
      <input type="hidden" name="_csrf" value="{html.escape(csrf_token, quote=True)}" />
      {fields_html}
      <div class="actions">
        <button type="button" class="secondary" id="cancel-btn">Cancelar</button>
        <button type="submit" class="primary">Enviar</button>
      </div>
    </form>
    <form id="cancel-form" method="POST" action="{html.escape(cancel_path, quote=True)}">
      <input type="hidden" name="_csrf" value="{html.escape(csrf_token, quote=True)}" />
    </form>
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
    """Render a minimal dark confirmation/cancellation page."""
    color = "#3fb950" if ok else "#d29922"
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
    :root {{ color-scheme: dark; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
      background: #090d14;
      color: #f0f6fc;
      padding: 24px;
      text-align: center;
    }}
    .wrap {{ max-width: 360px; }}
    .circle {{
      width: 48px;
      height: 48px;
      border-radius: 999px;
      display: grid;
      place-items: center;
      margin: 0 auto 14px auto;
      background: {color}22;
      color: {color};
    }}
    h1 {{ font-size: 19px; margin: 0 0 6px 0; }}
    p {{ color: #8b949e; font-size: 13.5px; line-height: 1.5; margin: 0; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="circle">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">{icon}</svg>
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
                    build_result_html("Ja processado", "Voce pode fechar esta aba.", ok=False),
                )
                return
            if action == "missing":
                self._send_html(
                    HTTPStatus.BAD_REQUEST,
                    build_result_html(
                        "Campo obrigatorio",
                        f"Preencha '{missing_label}' e tente novamente.",
                        ok=False,
                    ),
                )
                return
            if action == "cancelled":
                self._send_html(
                    HTTPStatus.OK,
                    build_result_html("Cancelado", "Voce pode fechar esta aba.", ok=False),
                )
                done_event.set()
                return

            self._send_html(
                HTTPStatus.OK,
                build_result_html("Enviado", "Voce pode fechar esta aba.", ok=True),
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
        title = args.label or "Credenciais"
        multi_mode = True
    else:
        if not args.label:
            sys.stderr.write("Error: provide --label or at least one --field.\n")
            return 1
        fields = [{"name": "secret", "label": args.label, "secret": True}]
        title = args.label
        multi_mode = False

    reason = args.reason or ""
    mode = choose_mode(args.mode)

    if mode == "tmux":
        status, secret_dir, written_files = collect_via_tmux(
            title=title,
            reason=reason,
            fields=fields,
            helper_url=args.url,
            trailing_newline=args.trailing_newline,
            timeout=args.timeout,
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
    parser.add_argument(
        "--_gtk-dialog",
        action="store_true",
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

    if args._gtk_dialog:
        return run_gtk_dialog_worker()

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
