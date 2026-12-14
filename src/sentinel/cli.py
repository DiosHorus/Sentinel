"""Interfaz de línea de comandos (`sentinel`) construida con `click` y `rich`.

Implementa el cliente IPC NDJSON sobre Unix Domain Socket (D-03) y los subcomandos
de Fase 1 y Fase 2 (PLAN.md §7.1, D-11, D-12, D-15, D-16):
- `sentinel start [PROFILE]`
- `sentinel status [--json]`
- `sentinel profiles list` / `sentinel profiles show <NAME>`
- `sentinel detect-window [--delay FLOAT] [--json]`
- `sentinel doctor [--json]`
- `sentinel emergency-unlock [-r TEXT] [-y]`
- `sentinel auth set-key` / `sentinel auth status` / `sentinel auth clear`
- `sentinel logs [--last] [--session ID] [-n LIMIT] [--json]`
- `sentinel history [-n LIMIT] [--json]`
- `sentinel unlock [--cli]`
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinel import __version__
from sentinel.ai import (
    InsecureSecretFileError,
    SecretStorageError,
    check_api_key_status,
    delete_api_key,
    store_api_key,
)
from sentinel.capture import purge_shm_dir
from sentinel.compositors import create_compositor_adapter, detect_compositor
from sentinel.config import (
    AppConfig,
    ConfigError,
    get_guard_socket_path,
    get_socket_path,
    get_state_path,
    load_config,
)
from sentinel.daemon.server import run_doctor_checks
from sentinel.daemon.state_machine import SessionStateMachine, StateTransitionError
from sentinel.models import (
    DoctorCheck,
    IPCAction,
    IPCRequest,
    IPCResponse,
    SessionOutcome,
    SessionRecord,
    SessionState,
    WindowInfo,
    build_status_bar_fields,
    format_duration,
    is_substantive_third_attempt,
    parse_duration,
    validate_offline_explanation,
)


class DaemonUnavailableError(RuntimeError):
    """El demonio `sentineld` no responde en el Unix Domain Socket."""


def _get_console(*, stderr: bool = False) -> Console:
    """Crea una instancia de Rich Console ligada al stream activo (amigable con CliRunner)."""
    return Console(stderr=stderr)


# ---------------------------------------------------------------------------
# Cliente IPC NDJSON sobre Unix Domain Socket (D-03)
# ---------------------------------------------------------------------------


def send_ipc_request(
    action: IPCAction | str,
    params: dict[str, Any] | None = None,
    *,
    socket_path: Path | None = None,
    timeout: float = 15.0,
) -> IPCResponse:
    """Envía una petición NDJSON a `sentineld` y devuelve la respuesta decodificada."""
    sock_path = socket_path or get_socket_path()
    request = IPCRequest(action=str(action), params=params or {})
    payload = request.to_ndjson()

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(str(sock_path))
            sock.sendall(payload)

            chunks: list[bytes] = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
                if b"\n" in data:
                    break
    except (FileNotFoundError, ConnectionRefusedError, PermissionError, OSError) as exc:
        raise DaemonUnavailableError(
            f"No se pudo conectar con sentineld en {sock_path}: {exc}"
        ) from exc

    raw = b"".join(chunks)
    if not raw.strip():
        raise DaemonUnavailableError("sentineld cerró la conexión sin responder.")

    first_line = raw.splitlines()[0]
    try:
        return IPCResponse.from_line(first_line)
    except (ValueError, json.JSONDecodeError) as exc:
        raise DaemonUnavailableError(f"Respuesta IPC malformada de sentineld: {exc}") from exc


def ensure_daemon_running(
    socket_path: Path | None = None,
    *,
    timeout: float = 3.0,
    poll_interval: float = 0.1,
) -> bool:
    """Garantiza que `sentineld` esté activo, lanzándolo en segundo plano si hace falta."""
    sock_path = socket_path or get_socket_path()
    try:
        resp = send_ipc_request(IPCAction.PING, socket_path=sock_path, timeout=0.5)
        if resp.ok:
            return True
    except DaemonUnavailableError:
        pass

    sock_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-m", "sentinel.daemon.server", "--socket", str(sock_path)]
    try:
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        raise DaemonUnavailableError(f"No se pudo iniciar sentineld: {exc}") from exc

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(poll_interval)
        try:
            resp = send_ipc_request(IPCAction.PING, socket_path=sock_path, timeout=0.5)
            if resp.ok:
                return True
        except DaemonUnavailableError:
            continue

    raise DaemonUnavailableError(
        f"sentineld no respondió en {sock_path} tras {timeout:.1f}s."
    )


# ---------------------------------------------------------------------------
# Auxiliares de UI y Fallback Local
# ---------------------------------------------------------------------------


def _is_guard_socket_active_sync(timeout: float = 0.25) -> bool:
    """Comprueba rápidamente sin bloquear si `sentinel-guard` responde en su Unix socket."""
    guard_sock = get_guard_socket_path()
    if not guard_sock.exists():
        return False
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(guard_sock))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _load_local_session_readonly() -> SessionRecord:
    """Lee el estado local sin fallar si `sentineld` está apagado o aún no existe estado."""
    state_path = get_state_path()
    if not state_path.is_file():
        return SessionRecord()
    machine = SessionStateMachine()
    return machine.load_or_init()


def _countdown_wait(seconds: int, console: Console) -> None:
    """Muestra una cuenta regresiva limpia para el respaldo Anti-Brick (D-16)."""
    remaining = max(0, int(seconds))
    if remaining == 0:
        return
    console.print(
        f"[yellow]Esperando {remaining}s de enfriamiento Anti-Brick...[/yellow]"
    )
    for sec in range(remaining, 0, -1):
        if sec == remaining or sec <= 5 or sec % 5 == 0:
            console.print(f"  [dim]Restan {sec}s...[/dim]")
        time.sleep(1.0)


def _confirm_emergency_unlock(auto_confirm: bool) -> bool:
    """Solicita confirmación interactiva `[s/N]` salvo que se pasara `--yes`."""
    if auto_confirm:
        return True
    answer = click.prompt("Confirmar desbloqueo [s/N]", default="n", show_default=False)
    return answer.strip().lower() in {"s", "si", "sí", "y", "yes"}


def _build_allowed_apps_snippet(window: WindowInfo) -> str:
    """Genera una línea lista para pegar dentro de `allowed_apps` en `config.toml`."""
    candidates: list[str] = []
    for raw in (window.app_class, window.desktop_file, window.app_name):
        cleaned = raw.strip()
        if cleaned.lower().endswith(".desktop"):
            cleaned = cleaned[:-8]
        if cleaned and cleaned not in candidates:
            candidates.append(cleaned)
    if not candidates:
        return "# No se detectó ningún identificador de aplicación"
    return ", ".join(f'"{item}"' for item in candidates)


# ---------------------------------------------------------------------------
# Grupo Principal CLI
# ---------------------------------------------------------------------------


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="sentinel")
def main() -> None:
    """sentinel — Bloqueador temporal de productividad para Linux Wayland."""


# ---------------------------------------------------------------------------
# sentinel start
# ---------------------------------------------------------------------------


@main.command("start")
@click.argument("profile", required=False, default=None)
@click.option(
    "-d",
    "--duration",
    default=None,
    help="Duración de la sesión (ej. 60m, 1h30m, 45s). Por defecto usa config.toml.",
)
@click.option(
    "-t",
    "--task",
    default=None,
    help="Descripción breve de la tarea objetivo.",
)
@click.option(
    "--dev-timeout",
    "dev_timeout",
    default=None,
    help="Techo máximo de seguridad para pruebas (autodesbloqueo garantizado, ej. 45s o 2m).",
)
@click.option(
    "--no-autostart",
    is_flag=True,
    default=False,
    help="No arrancar sentineld automáticamente si el socket no responde.",
)
def start_cmd(
    profile: str | None,
    duration: str | None,
    task: str | None,
    dev_timeout: str | None,
    no_autostart: bool,
) -> None:
    """Inicia una sesión de enfoque bloqueando aplicaciones fuera del perfil."""
    console = _get_console()

    try:
        config = load_config()
    except ConfigError as exc:
        raise click.ClickException(f"Error en configuración: {exc}") from exc

    if not config.profiles:
        raise click.ClickException("No hay perfiles configurados en config.toml.")

    if profile is None:
        table = Table(title="Perfiles disponibles")
        table.add_column("Perfil", style="bold cyan")
        table.add_column("Descripción")
        for name in sorted(config.profiles):
            prof_item = config.profiles[name]
            table.add_row(prof_item.name, prof_item.description or "-")
        console.print(table)
        profile = click.prompt(
            "Elige un perfil",
            type=click.Choice(sorted(config.profiles), case_sensitive=False),
        )

    try:
        selected_profile = config.get_profile(profile)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    duration_text = duration if duration is not None else config.general.default_duration
    try:
        duration_seconds = parse_duration(duration_text)
    except ValueError as exc:
        raise click.BadParameter(str(exc), param_hint="'-d' / '--duration'") from exc

    dev_timeout_seconds: int | None = None
    if dev_timeout is not None:
        try:
            dev_timeout_seconds = parse_duration(dev_timeout)
        except ValueError as exc:
            raise click.BadParameter(str(exc), param_hint="'--dev-timeout'") from exc

    if task is None or not task.strip():
        task = click.prompt("¿Qué tarea vas a realizar en esta sesión?")
    task_clean = task.strip()
    if not task_clean:
        raise click.ClickException("Debes indicar una descripción de tarea no vacía.")

    sock_path = get_socket_path()
    try:
        if not no_autostart:
            ensure_daemon_running(sock_path)
        resp = send_ipc_request(
            IPCAction.START,
            {
                "profile": selected_profile.name,
                "duration_seconds": duration_seconds,
                "task": task_clean,
                "dev_timeout_seconds": dev_timeout_seconds,
            },
            socket_path=sock_path,
        )
    except DaemonUnavailableError as exc:
        raise click.ClickException(str(exc)) from exc

    if not resp.ok:
        raise click.ClickException(resp.error or "No se pudo iniciar la sesión.")

    session_data = resp.data.get("session", {})
    allowed_count = len(session_data.get("allowed_apps", selected_profile.allowed_apps))
    planned_secs = int(session_data.get("planned_duration_seconds", duration_seconds))
    timer_mode = session_data.get("timer_mode", str(config.general.timer_mode))

    lines = [
        f"[bold]Perfil:[/bold] {selected_profile.name}",
        f"[bold]Tarea:[/bold] {session_data.get('task_description', task_clean)}",
        f"[bold]Duración:[/bold] {format_duration(planned_secs)} ({timer_mode})",
        f"[bold]Apps permitidas:[/bold] {allowed_count}",
    ]
    if dev_timeout_seconds is not None:
        lines.append(
            f"[bold yellow]Aviso --dev-timeout activo:[/bold yellow] "
            f"autodesbloqueo garantizado en {format_duration(dev_timeout_seconds)}."
        )

    console.print(
        Panel(
            "\n".join(lines),
            title="Sesión de enfoque iniciada",
            border_style="green",
        )
    )


# ---------------------------------------------------------------------------
# sentinel status
# ---------------------------------------------------------------------------


@main.command("status")
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Imprimir estado en JSON puro (útil para widgets de Plasma o Waybar).",
)
def status_cmd(as_json: bool) -> None:
    """Muestra el estado actual de la sesión de enfoque."""
    console = _get_console()
    sock_path = get_socket_path()

    try:
        resp = send_ipc_request(IPCAction.STATUS, socket_path=sock_path, timeout=3.0)
        if not resp.ok:
            raise click.ClickException(resp.error or "Error consultando el estado.")
        payload: dict[str, Any] = dict(resp.data)
        payload["daemon_running"] = True
        guard_active = bool(payload.get("guard_active", False))
        session_dict = dict(payload.get("session") or {})
        bar_fields = build_status_bar_fields(
            session_dict,
            daemon_running=True,
            guard_active=guard_active,
        )
        for key, value in bar_fields.items():
            payload.setdefault(key, value)
        payload.setdefault("guard_active", guard_active)
    except DaemonUnavailableError:
        record = _load_local_session_readonly()
        dev_remaining: float | None = None
        if record.dev_timeout_seconds is not None and record.is_enforcing:
            dev_remaining = max(0.0, float(record.dev_timeout_seconds) - record.dev_elapsed_seconds)
        guard_active = _is_guard_socket_active_sync()
        session_dict = record.to_dict()
        bar_fields = build_status_bar_fields(
            session_dict,
            daemon_running=False,
            guard_active=guard_active,
        )
        payload = {
            "daemon_running": False,
            "compositor": str(detect_compositor()),
            "enforcing": False,
            "dev_remaining_seconds": dev_remaining,
            "guard_active": guard_active,
            "session": session_dict,
            **bar_fields,
        }

    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False))
        return

    session = payload.get("session", {})
    state = str(session.get("state", SessionState.IDLE))
    daemon_running = bool(payload.get("daemon_running", False))
    compositor_name = str(payload.get("compositor", "unknown"))
    enforcing = bool(payload.get("enforcing", False))

    daemon_label = "[green]Activo[/green]" if daemon_running else "[yellow]Detenido[/yellow]"
    state_style = "green" if state == SessionState.ACTIVE else (
        "yellow" if state in {SessionState.PAUSED_SYSTEM, SessionState.PAUSED_OFF_TASK} else (
            "red" if state == SessionState.LOCKED_PENDING_EXPLANATION else "cyan"
        )
    )

    lines = [
        f"[bold]Demonio:[/bold] {daemon_label}   [bold]Compositor:[/bold] {compositor_name}",
        f"[bold]Estado:[/bold] [{state_style}]{state}[/{state_style}]   "
        f"[bold]Bloqueo activo:[/bold] {'Sí' if enforcing else 'No'}",
    ]
    if state != SessionState.IDLE:
        remaining_fmt = session.get("remaining_formatted") or format_duration(
            session.get("remaining_work_seconds", 0)
        )
        lines.extend(
            [
                f"[bold]Perfil:[/bold] {session.get('profile_name') or '-'}",
                f"[bold]Tarea:[/bold] {session.get('task_description') or '-'}",
                f"[bold]Tiempo restante:[/bold] {remaining_fmt}",
                f"[bold]Strikes:[/bold] {session.get('strikes', 0)}   "
                f"[bold]Intentos bloqueados:[/bold] {session.get('blocked_attempts', 0)}   "
                f"[bold]Chequeos:[/bold] {session.get('checks_performed', 0)}",
            ]
        )
        dev_rem = payload.get("dev_remaining_seconds")
        if dev_rem is not None:
            lines.append(
                f"[bold yellow]Dev-timeout restante:[/bold yellow] {format_duration(dev_rem)}"
            )
    else:
        outcome = session.get("outcome")
        if outcome:
            lines.append(f"[bold]Último resultado:[/bold] {outcome}")

    console.print(Panel("\n".join(lines), title="Estado de sentinel", border_style=state_style))


# ---------------------------------------------------------------------------
# sentinel profiles
# ---------------------------------------------------------------------------


@main.group("profiles")
def profiles_group() -> None:
    """Inspecciona los perfiles de productividad configurados en config.toml."""


@profiles_group.command("list")
def profiles_list_cmd() -> None:
    """Lista todos los perfiles definidos en la configuración."""
    console = _get_console()
    try:
        config = load_config()
    except ConfigError as exc:
        raise click.ClickException(f"Error cargando configuración: {exc}") from exc

    table = Table(title="Perfiles de sentinel")
    table.add_column("Perfil", style="bold cyan")
    table.add_column("Descripción")
    table.add_column("Apps permitidas", justify="right")
    table.add_column("Dominios bloqueados", justify="right")

    for name in sorted(config.profiles):
        prof = config.profiles[name]
        apps_preview = f"{len(prof.allowed_apps)} ({', '.join(prof.allowed_apps[:3])}{'...' if len(prof.allowed_apps) > 3 else ''})"
        domains_preview = (
            f"{len(prof.blocked_domains)}" if prof.blocked_domains else "0"
        )
        table.add_row(prof.name, prof.description or "-", apps_preview, domains_preview)

    console.print(table)


@profiles_group.command("show")
@click.argument("name")
def profiles_show_cmd(name: str) -> None:
    """Muestra el detalle completo de un perfil."""
    console = _get_console()
    try:
        config = load_config()
        prof = config.get_profile(name)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    apps_str = ", ".join(prof.allowed_apps) if prof.allowed_apps else "(ninguna)"
    domains_str = ", ".join(prof.blocked_domains) if prof.blocked_domains else "(ninguno)"
    guidelines_str = prof.ai_guidelines or "(sin directrices personalizadas)"

    body = "\n".join(
        [
            f"[bold]Descripción:[/bold] {prof.description or '-'}",
            "",
            f"[bold]Apps permitidas ({len(prof.allowed_apps)}):[/bold]\n{apps_str}",
            "",
            f"[bold]Dominios bloqueados ({len(prof.blocked_domains)}):[/bold]\n{domains_str}",
            "",
            f"[bold]Directrices IA (ai_guidelines):[/bold]\n{guidelines_str}",
        ]
    )
    console.print(Panel(body, title=f"Perfil: {prof.name}", border_style="cyan"))


# ---------------------------------------------------------------------------
# sentinel detect-window
# ---------------------------------------------------------------------------


@main.command("detect-window")
@click.option(
    "--delay",
    type=float,
    default=3.0,
    show_default=True,
    help="Segundos para enfocar la ventana que quieres inspeccionar.",
)
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Imprimir los metadatos de la ventana en JSON puro.",
)
def detect_window_cmd(delay: float, as_json: bool) -> None:
    """Detecta los identificadores Wayland (resourceClass/desktopFileName) de la ventana activa."""
    if delay < 0:
        raise click.BadParameter("El delay debe ser >= 0.", param_hint="'--delay'")

    console = _get_console()
    if not as_json:
        console.print(
            f"[cyan]Enfoca la ventana deseada... capturando metadatos en {delay:.1f}s.[/cyan]"
        )

    sock_path = get_socket_path()
    window: WindowInfo
    try:
        resp = send_ipc_request(
            IPCAction.DETECT_WINDOW,
            {"delay_seconds": delay},
            socket_path=sock_path,
            timeout=delay + 8.0,
        )
        if not resp.ok:
            raise click.ClickException(resp.error or "No se pudo detectar la ventana activa.")
        window = WindowInfo.from_dict(resp.data.get("window", {}))
    except DaemonUnavailableError:
        async def _detect_standalone() -> WindowInfo:
            adapter = create_compositor_adapter()
            await adapter.initialize()
            try:
                return await adapter.detect_active_window(delay_seconds=delay)
            finally:
                await adapter.shutdown()

        try:
            window = asyncio.run(_detect_standalone())
        except Exception as exc:
            raise click.ClickException(f"Error detectando ventana activa: {exc}") from exc

    snippet = _build_allowed_apps_snippet(window)
    if as_json:
        out = window.to_dict()
        out["allowed_apps_snippet"] = snippet
        click.echo(json.dumps(out, ensure_ascii=False))
        return

    table = Table(show_header=False, box=None)
    table.add_column("Campo", style="bold cyan")
    table.add_column("Valor")
    table.add_row("app_class", window.app_class or "-")
    table.add_row("desktop_file", window.desktop_file or "-")
    table.add_row("app_name", window.app_name or "-")
    table.add_row("title", window.title or "-")
    table.add_row("pid", str(window.pid) if window.pid is not None else "-")
    table.add_row("compositor", str(window.compositor))
    table.add_row("allowed_apps", snippet)

    console.print(Panel(table, title="Ventana Wayland detectada", border_style="green"))


# ---------------------------------------------------------------------------
# sentinel doctor
# ---------------------------------------------------------------------------


@main.command("doctor")
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Imprimir resultados del diagnóstico en JSON puro.",
)
@click.pass_context
def doctor_cmd(ctx: click.Context, as_json: bool) -> None:
    """Ejecuta diagnósticos del entorno Wayland, compositor, configuración y socket."""
    console = _get_console()
    sock_path = get_socket_path()

    checks: list[DoctorCheck]
    compositor_name: str
    daemon_running: bool

    try:
        resp = send_ipc_request(IPCAction.DOCTOR, socket_path=sock_path, timeout=5.0)
        if not resp.ok:
            raise click.ClickException(resp.error or "Error ejecutando doctor en el demonio.")
        checks = [DoctorCheck.from_dict(item) for item in resp.data.get("checks", [])]
        compositor_name = str(resp.data.get("compositor", detect_compositor()))
        daemon_running = True
    except DaemonUnavailableError:
        daemon_running = False

        async def _doctor_standalone() -> tuple[list[DoctorCheck], str]:
            try:
                cfg = load_config()
            except ConfigError as exc:
                return (
                    [
                        DoctorCheck(
                            name="config.toml",
                            ok=False,
                            detail=str(exc),
                            required=True,
                        )
                    ],
                    str(detect_compositor()),
                )
            adapter = create_compositor_adapter()
            result_checks = await run_doctor_checks(
                cfg,
                compositor=adapter,
                socket_path=sock_path,
            )
            return result_checks, str(adapter.kind)

        checks, compositor_name = asyncio.run(_doctor_standalone())

    all_required_ok = all(chk.ok for chk in checks if chk.required)

    if as_json:
        click.echo(
            json.dumps(
                {
                    "all_ok": all_required_ok,
                    "compositor": compositor_name,
                    "daemon_running": daemon_running,
                    "checks": [chk.to_dict() for chk in checks],
                },
                ensure_ascii=False,
            )
        )
        ctx.exit(0 if all_required_ok else 1)

    table = Table(title=f"Diagnóstico de sentinel (compositor: {compositor_name})")
    table.add_column("Comprobación", style="bold")
    table.add_column("Estado", justify="center")
    table.add_column("Detalle")

    for chk in checks:
        if chk.ok:
            badge = "[bold green]OK[/bold green]"
        elif chk.required:
            badge = "[bold red]FALLO[/bold red]"
        else:
            badge = "[bold yellow]INFO[/bold yellow]"
        table.add_row(chk.name, badge, chk.detail)

    console.print(table)
    ctx.exit(0 if all_required_ok else 1)


# ---------------------------------------------------------------------------
# sentinel emergency-unlock (D-16)
# ---------------------------------------------------------------------------


@main.command("emergency-unlock")
@click.option(
    "-r",
    "--reason",
    default=None,
    help="Motivo breve de la emergencia.",
)
@click.option(
    "-y",
    "--yes",
    "auto_confirm",
    is_flag=True,
    default=False,
    help="Confirmar automáticamente el desbloqueo tras la espera Anti-Brick.",
)
@click.option(
    "--socket",
    "socket_override",
    type=click.Path(path_type=Path),
    default=None,
    hidden=False,
    help="Ruta personalizada al Unix Domain Socket de sentineld.",
)
@click.pass_context
def emergency_unlock_cmd(
    ctx: click.Context,
    reason: str | None,
    auto_confirm: bool,
    socket_override: Path | None,
) -> None:
    """Aborta una sesión activa ante una emergencia real (evaluación IA <=8s o respaldo 30s)."""
    console = _get_console()

    if reason is None or not reason.strip():
        reason = click.prompt("Explica brevemente el motivo de la emergencia")
    reason_clean = reason.strip()
    if len(reason_clean) < 3:
        raise click.ClickException("Debes explicar brevemente un motivo real (mínimo 3 caracteres).")

    try:
        config = load_config()
    except ConfigError:
        config = AppConfig()

    sock_path = socket_override or get_socket_path()
    ipc_timeout = max(15.0, float(config.emergency.ai_timeout_sec) + 7.0)

    try:
        eval_resp = send_ipc_request(
            IPCAction.EMERGENCY_EVALUATE,
            {"reason": reason_clean},
            socket_path=sock_path,
            timeout=ipc_timeout,
        )
    except DaemonUnavailableError:
        # Respaldo Anti-Brick si sentineld no responde en el socket (D-16)
        wait_sec = config.emergency.fallback_wait_sec
        console.print(
            Panel(
                f"sentineld no responde en {sock_path}.\n"
                f"Se activa el respaldo Anti-Brick local ({wait_sec}s + confirmación simple).",
                title="Respaldo de emergencia sin demonio",
                border_style="yellow",
            )
        )
        _countdown_wait(wait_sec, console)
        if not _confirm_emergency_unlock(auto_confirm):
            console.print("[cyan]Desbloqueo de emergencia cancelado.[/cyan]")
            return

        async def _stop_compositor_standalone() -> None:
            adapter = create_compositor_adapter()
            await adapter.initialize()
            try:
                await adapter.stop_enforcement()
            finally:
                await adapter.shutdown()

        try:
            asyncio.run(_stop_compositor_standalone())
        except Exception as exc:
            console.print(f"[yellow]Aviso deteniendo compositor: {exc}[/yellow]")

        machine = SessionStateMachine()
        machine.load_or_init()
        guard_sock_path = get_guard_socket_path()
        if machine.session.state == SessionState.IDLE and guard_sock_path.exists():
            from sentinel.guard.client import read_authoritative_session

            auth_rec, _ = read_authoritative_session()
            if auth_rec is not None and auth_rec.is_enforcing:
                machine.restore_authoritative_session(auth_rec)

        if machine.session.state != SessionState.IDLE:
            try:
                machine.abort_emergency(reason_clean)
            except StateTransitionError:
                pass

        if guard_sock_path.exists() and machine.session.session_id:
            from sentinel.guard.client import GuardClient

            async def _end_guard_standalone() -> None:
                await GuardClient(socket_path=guard_sock_path).end_session(machine.session)

            try:
                asyncio.run(_end_guard_standalone())
            except Exception as exc:
                console.print(f"[yellow]Aviso notificando a sentinel-guard: {exc}[/yellow]")

        try:
            purge_shm_dir()
        except Exception:
            pass

        console.print(
            Panel(
                "Bloqueo detenido y estado local reiniciado a IDLE (ABORTED_EMERGENCY).",
                title="Desbloqueo de emergencia completado",
                border_style="green",
            )
        )
        return

    if not eval_resp.ok:
        if eval_resp.error_code == "REASON_REJECTED":
            console.print(
                Panel(
                    eval_resp.error or "Motivo rechazado por el evaluador de emergencia.",
                    title="Motivo rechazado",
                    border_style="red",
                )
            )
            ctx.exit(1)
        raise click.ClickException(
            eval_resp.error or "No se pudo evaluar la solicitud de emergencia."
        )

    if eval_resp.data.get("unlocked"):
        console.print(
            Panel(
                eval_resp.data.get("message")
                or "Emergencia validada. Sesión desbloqueada de inmediato.",
                title="Desbloqueo de emergencia aprobado",
                border_style="green",
            )
        )
        return

    if eval_resp.data.get("fallback_required"):
        wait_sec = int(
            eval_resp.data.get("fallback_wait_sec", config.emergency.fallback_wait_sec)
        )
        token = str(eval_resp.data.get("token") or "")
        info_msg = eval_resp.data.get("message") or (
            f"Respaldo Anti-Brick activo: espera {wait_sec}s y confirma el desbloqueo."
        )
        console.print(
            Panel(
                info_msg,
                title="Respaldo Anti-Brick (D-16)",
                border_style="yellow",
            )
        )
        _countdown_wait(wait_sec, console)
        confirmed = _confirm_emergency_unlock(auto_confirm)

        try:
            confirm_resp = send_ipc_request(
                IPCAction.EMERGENCY_CONFIRM,
                {
                    "token": token,
                    "reason": reason_clean,
                    "confirmed": confirmed,
                },
                socket_path=sock_path,
                timeout=10.0,
            )
        except DaemonUnavailableError as exc:
            raise click.ClickException(str(exc)) from exc

        if not confirm_resp.ok:
            raise click.ClickException(
                confirm_resp.error or "No se pudo confirmar el desbloqueo de emergencia."
            )

        if confirm_resp.data.get("cancelled") or not confirm_resp.data.get("unlocked"):
            console.print("[cyan]Desbloqueo de emergencia cancelado. La sesión continúa.[/cyan]")
            return

        console.print(
            Panel(
                "Sesión abortada (ABORTED_EMERGENCY). Entorno gráfico restaurado.",
                title="Desbloqueo de emergencia completado",
                border_style="green",
            )
        )
        return

    raise click.ClickException("Respuesta inesperada de sentineld durante emergency-unlock.")


# ---------------------------------------------------------------------------
# sentinel auth (Fase 2 — KDE Wallet / secrets.env 0600, D-11)
# ---------------------------------------------------------------------------


@main.group("auth")
def auth_group() -> None:
    """Gestiona la API Key de Gemini en KDE Wallet (`keyring`) o `secrets.env` (0600)."""


@auth_group.command("set-key")
@click.option(
    "--api-key",
    default=None,
    help="API Key de Gemini (si se omite, se solicitará de forma oculta).",
)
@click.option(
    "--fallback-file",
    is_flag=True,
    default=False,
    help="Guardar directamente en ~/.config/sentinel/secrets.env (0600) sin usar keyring.",
)
def auth_set_key_cmd(api_key: str | None, fallback_file: bool) -> None:
    """Guarda la API Key de Gemini de forma segura."""
    console = _get_console()

    key_value = api_key
    if key_value is None or not key_value.strip():
        key_value = click.prompt("Introduce tu Gemini API Key", hide_input=True)
    cleaned = key_value.strip()
    if not cleaned:
        raise click.ClickException("La API Key de Gemini no puede estar vacía.")

    try:
        backend = store_api_key(cleaned, prefer_keyring=not fallback_file)
    except (ValueError, SecretStorageError) as exc:
        raise click.ClickException(f"No se pudo guardar la API Key: {exc}") from exc

    backend_label = (
        "KDE Wallet / keyring" if backend == "keyring" else "secrets.env (0600)"
    )
    console.print(
        Panel(
            f"[bold]Almacenamiento:[/bold] {backend_label}\n"
            "La clave se guardó correctamente y nunca se escribirá en config.toml.",
            title="API Key de Gemini configurada",
            border_style="green",
        )
    )


@auth_group.command("status")
@click.pass_context
def auth_status_cmd(ctx: click.Context) -> None:
    """Muestra el estado actual de la API Key de Gemini sin exponerla."""
    console = _get_console()

    try:
        configured, detail = check_api_key_status()
    except InsecureSecretFileError as exc:
        console.print(
            Panel(
                str(exc),
                title="Error de seguridad en secrets.env",
                border_style="red",
            )
        )
        ctx.exit(1)
    except SecretStorageError as exc:
        raise click.ClickException(str(exc)) from exc

    if configured:
        console.print(
            Panel(
                detail,
                title="Estado de autenticación Gemini",
                border_style="green",
            )
        )
        return

    is_security_error = (
        "permisos inseguros" in detail.lower() or "error de seguridad" in detail.lower()
    )
    console.print(
        Panel(
            detail,
            title="Estado de autenticación Gemini",
            border_style="red" if is_security_error else "yellow",
        )
    )
    if is_security_error:
        ctx.exit(1)


@auth_group.command("clear")
def auth_clear_cmd() -> None:
    """Elimina la API Key de Gemini almacenada en KDE Wallet y/o secrets.env."""
    console = _get_console()

    try:
        delete_api_key()
    except SecretStorageError as exc:
        raise click.ClickException(f"No se pudo eliminar la API Key: {exc}") from exc

    console.print(
        Panel(
            "API Key de Gemini eliminada de KDE Wallet / keyring y secrets.env.",
            title="Credenciales eliminadas",
            border_style="cyan",
        )
    )


# ---------------------------------------------------------------------------
# sentinel logs (Fase 2 — Auditoría textual `.jsonl`, PLAN.md §3.5, §7.1)
# ---------------------------------------------------------------------------


def _format_log_timestamp(raw_ts: str) -> str:
    """Extrae una marca horaria compacta de un timestamp ISO 8601."""
    if not raw_ts:
        return "-"
    if "T" in raw_ts:
        time_part = raw_ts.split("T", 1)[1]
        for sep in ("+", "Z"):
            if sep in time_part:
                time_part = time_part.split(sep, 1)[0]
        return time_part[:8]
    return raw_ts[:19]


def _format_log_badge(entry: dict[str, Any]) -> str:
    verdict = entry.get("verdict")
    if verdict:
        verdict_str = str(verdict)
        if verdict_str == "ON_TASK":
            return "[green]ON_TASK[/green]"
        if verdict_str == "OFF_TASK":
            return "[bold red]OFF_TASK[/bold red]"
        if verdict_str == "UNCERTAIN":
            return "[yellow]UNCERTAIN[/yellow]"
        if verdict_str == "SKIPPED_OFFLINE":
            return "[cyan]SKIPPED_OFFLINE[/cyan]"
        return verdict_str
    return f"[dim]{entry.get('event') or 'event'}[/dim]"


def _format_log_summary(entry: dict[str, Any]) -> str:
    summary = str(entry.get("activity_summary") or "").strip()
    reason = str(entry.get("distraction_reason") or "").strip()
    if reason and summary and reason not in summary:
        return f"{reason} — {summary}"
    if reason:
        return reason
    if summary:
        return summary
    if entry.get("emergency_reason"):
        return f"Emergencia: {entry['emergency_reason']}"
    if entry.get("task_description"):
        return str(entry["task_description"])
    return "-"


def _format_log_strikes(entry: dict[str, Any]) -> str:
    strike_num = entry.get("strike_number")
    if strike_num is None:
        strike_num = entry.get("strikes", 0)
    strike_val = int(strike_num or 0)
    penalty_sec = int(entry.get("penalty_added_seconds") or 0)
    if penalty_sec > 0:
        return f"{strike_val} (+{penalty_sec // 60}m)"
    return str(strike_val) if strike_val > 0 else "-"


@main.command("logs")
@click.option(
    "--last",
    "show_last",
    is_flag=True,
    default=False,
    help="Mostrar el historial de la sesión más reciente (comportamiento por defecto).",
)
@click.option(
    "--session",
    "session_id",
    default=None,
    help="ID específico de la sesión a inspeccionar.",
)
@click.option(
    "-n",
    "--limit",
    type=int,
    default=50,
    show_default=True,
    help="Número máximo de registros recientes a mostrar.",
)
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Imprimir registros en JSON puro.",
)
def logs_cmd(
    show_last: bool,
    session_id: str | None,
    limit: int,
    as_json: bool,
) -> None:
    """Muestra los registros textuales de supervisión (.jsonl) de la última sesión o de un ID dado."""
    if limit < 1:
        raise click.BadParameter("El límite debe ser >= 1.", param_hint="'-n' / '--limit'")

    console = _get_console()
    target_session_id = (
        session_id.strip() if session_id is not None and session_id.strip() else None
    )
    if show_last and target_session_id is None:
        target_session_id = None

    sock_path = get_socket_path()
    resolved_id: str | None
    entries: list[dict[str, Any]]

    try:
        resp = send_ipc_request(
            IPCAction.LOGS,
            {"session_id": target_session_id, "limit": limit},
            socket_path=sock_path,
            timeout=5.0,
        )
        if not resp.ok:
            raise click.ClickException(resp.error or "Error consultando los registros de sesión.")
        resolved_id = resp.data.get("session_id")
        entries = list(resp.data.get("entries") or [])
    except DaemonUnavailableError:
        machine = SessionStateMachine()
        resolved_id, entries = machine.read_session_logs(
            target_session_id,
            limit=limit,
        )

    if as_json:
        click.echo(
            json.dumps(
                {
                    "session_id": resolved_id,
                    "entries": entries,
                },
                ensure_ascii=False,
            )
        )
        return

    if not entries:
        msg = (
            f"No se encontraron registros para la sesión {target_session_id!r}."
            if target_session_id
            else "No se encontraron registros de sesiones anteriores."
        )
        console.print(Panel(msg, title="Logs de sentinel", border_style="yellow"))
        return

    table = Table(title=f"Logs de sesión ({resolved_id or 'reciente'})")
    table.add_column("Hora", style="dim", no_wrap=True)
    table.add_column("Evento / Veredicto", no_wrap=True)
    table.add_column("Conf.", justify="right", no_wrap=True)
    table.add_column("App activa")
    table.add_column("Resumen / Motivo")
    table.add_column("Strikes", justify="right", no_wrap=True)

    for entry in entries:
        conf_raw = entry.get("confidence")
        conf_str = (
            f"{float(conf_raw):.2f}"
            if conf_raw is not None and entry.get("verdict") is not None
            else "-"
        )
        active_app = str(entry.get("active_app") or "-")
        table.add_row(
            _format_log_timestamp(str(entry.get("timestamp") or "")),
            _format_log_badge(entry),
            conf_str,
            active_app,
            _format_log_summary(entry),
            _format_log_strikes(entry),
        )

    console.print(table)


# ---------------------------------------------------------------------------
# sentinel history (Fase 4 — Estadísticas, sesiones y rachas, PLAN.md §7.1)
# ---------------------------------------------------------------------------


def _format_history_date(raw_ts: str | None) -> str:
    if not raw_ts:
        return "-"
    text = str(raw_ts).strip()
    if "T" in text:
        date_part, time_part = text.split("T", 1)
        return f"{date_part} {time_part[:5]}"
    return text[:16]


def _format_history_outcome(item: dict[str, Any]) -> str:
    outcome = item.get("outcome")
    if outcome == str(SessionOutcome.COMPLETED):
        return "[green]COMPLETED[/green]"
    if outcome == str(SessionOutcome.UNLOCKED_OFFLINE_FALLBACK):
        return "[cyan]UNLOCKED_OFFLINE[/cyan]"
    if outcome == str(SessionOutcome.UNLOCKED_MAX_ATTEMPTS):
        return "[cyan]UNLOCKED_MAX_ATTEMPTS[/cyan]"
    if outcome == str(SessionOutcome.ABORTED_EMERGENCY):
        return "[bold red]ABORTED_EMERGENCY[/bold red]"
    if outcome == str(SessionOutcome.ABORTED_DEV_TIMEOUT):
        return "[yellow]DEV_TIMEOUT[/yellow]"
    return f"[dim]{item.get('state') or 'EN_CURSO'}[/dim]"


@main.command("history")
@click.option(
    "-n",
    "--limit",
    type=int,
    default=20,
    show_default=True,
    help="Número máximo de sesiones recientes a mostrar.",
)
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Imprimir historial y rachas en JSON puro.",
)
def history_cmd(limit: int, as_json: bool) -> None:
    """Muestra el historial de sesiones pasadas, tiempo enfocado y rachas."""
    if limit < 1:
        raise click.BadParameter("El límite debe ser >= 1.", param_hint="'-n' / '--limit'")

    console = _get_console()
    sock_path = get_socket_path()

    try:
        resp = send_ipc_request(
            IPCAction.HISTORY,
            {"limit": limit},
            socket_path=sock_path,
            timeout=5.0,
        )
        if not resp.ok:
            raise click.ClickException(resp.error or "Error consultando el historial de sesiones.")
        history_data = dict(resp.data)
    except DaemonUnavailableError:
        machine = SessionStateMachine()
        history_data = machine.read_session_history(limit=limit)

    if as_json:
        click.echo(json.dumps(history_data, ensure_ascii=False))
        return

    summary = dict(history_data.get("summary") or {})
    sessions = list(history_data.get("sessions") or [])

    summary_lines = [
        (
            f"[bold]Racha actual:[/bold] {summary.get('current_streak', 0)}   "
            f"[bold]Mejor racha:[/bold] {summary.get('best_streak', 0)}   "
            f"[bold]Tiempo enfocado total:[/bold] {summary.get('total_focused_formatted', '0s')}"
        ),
        (
            f"[bold]Sesiones totales:[/bold] {summary.get('total_sessions', 0)}   "
            f"[bold]Completadas:[/bold] {summary.get('completed_sessions', 0)}   "
            f"[bold]Abortadas (emergencia):[/bold] {summary.get('aborted_sessions', 0)}"
        ),
    ]
    console.print(Panel("\n".join(summary_lines), title="Resumen histórico de Sentinel", border_style="cyan"))

    if not sessions:
        console.print(
            Panel(
                "Todavía no hay sesiones registradas en el historial.",
                title="Historial vacío",
                border_style="yellow",
            )
        )
        return

    table = Table(title=f"Últimas {len(sessions)} sesión(es)")
    table.add_column("Inicio (UTC)", style="dim")
    table.add_column("Perfil", style="bold cyan", no_wrap=True)
    table.add_column("Tarea", min_width=18, ratio=2)
    table.add_column("Dur.", justify="right")
    table.add_column("Resultado")
    table.add_column("Strikes", justify="right")
    table.add_column("Cheq.", justify="right")

    for item in sessions:
        task_text = str(item.get("task_description") or "-")
        if len(task_text) > 48:
            task_text = task_text[:45] + "..."
        table.add_row(
            _format_history_date(item.get("started_at") or item.get("last_event_at")),
            str(item.get("profile_name") or "-"),
            task_text,
            str(item.get("planned_formatted") or format_duration(item.get("planned_duration_seconds") or 0)),
            _format_history_outcome(item),
            str(item.get("strikes") or 0),
            str(item.get("checks_performed") or 0),
        )

    console.print(table)


# ---------------------------------------------------------------------------
# sentinel unlock (Fase 3 — Puerta de Salida GUI / --cli, PLAN.md §4, §6.3, §7.1)
# ---------------------------------------------------------------------------


def _render_exit_gate_summary(summary: dict[str, Any], console: Console) -> None:
    planned_fmt = str(
        summary.get("planned_formatted")
        or format_duration(summary.get("planned_duration_seconds", 0))
    )
    lines = [
        f"[bold]Perfil:[/bold] {summary.get('profile_name') or '-'}",
        f"[bold]Tarea declarada:[/bold] {summary.get('task_description') or '-'}",
        f"[bold]Duración cumplida:[/bold] {planned_fmt}",
        (
            f"[bold]Chequeos:[/bold] {summary.get('checks_performed', 0)} "
            f"(ON_TASK={summary.get('on_task_count', 0)}, "
            f"OFF_TASK={summary.get('off_task_count', 0)}, "
            f"UNCERTAIN={summary.get('uncertain_count', 0)}, "
            f"SKIPPED_OFFLINE={summary.get('skipped_offline_count', 0)})"
        ),
        (
            f"[bold]Strikes:[/bold] {summary.get('strikes', 0)}   "
            f"[bold]Intentos bloqueados:[/bold] {summary.get('blocked_attempts', 0)}"
        ),
    ]
    console.print(Panel("\n".join(lines), title="Puerta de Salida — Resumen de sesión", border_style="cyan"))


def _render_exit_gate_history(conversation: list[dict[str, Any]], console: Console) -> None:
    if not conversation:
        return
    history_lines: list[str] = []
    for turn in conversation:
        role = str(turn.get("role") or "").strip().lower()
        content = str(turn.get("content") or "").strip()
        if not content:
            continue
        label = "[bold cyan]Tú:[/bold cyan]" if role == "user" else "[bold yellow]Sentinel IA:[/bold yellow]"
        history_lines.append(f"{label} {content}")
    if history_lines:
        console.print(Panel("\n".join(history_lines), title="Historial de diálogo previo", border_style="dim"))


def _stop_compositor_and_purge_standalone(console: Console) -> None:
    async def _stop_compositor() -> None:
        adapter = create_compositor_adapter()
        await adapter.initialize()
        try:
            await adapter.stop_enforcement()
        finally:
            await adapter.shutdown()

    try:
        asyncio.run(_stop_compositor())
    except Exception as exc:
        console.print(f"[yellow]Aviso deteniendo compositor: {exc}[/yellow]")

    try:
        purge_shm_dir()
    except Exception:
        pass


def _invoke_emergency_from_unlock(
    ctx: click.Context,
    *,
    sock_path: Path,
    standalone: bool = False,
) -> bool:
    """Invoca `emergency-unlock` desde `sentinel unlock` sin abortar el bucle si se rechaza.

    Devuelve `True` si la sesión ya quedó desbloqueada (o si el demonio dejó de responder en modo IPC).
    """
    try:
        ctx.invoke(emergency_unlock_cmd, socket_override=sock_path)
    except click.exceptions.Exit:
        pass

    if standalone:
        reloaded = SessionStateMachine().load_or_init()
        return reloaded.state != SessionState.LOCKED_PENDING_EXPLANATION

    try:
        st = send_ipc_request(IPCAction.EXIT_GATE_STATUS, socket_path=sock_path, timeout=5.0)
    except DaemonUnavailableError:
        return True
    return bool(st.ok and not st.data.get("locked"))


def _unlock_standalone_offline(
    ctx: click.Context,
    config: AppConfig,
    sock_path: Path,
    console: Console,
) -> None:
    machine = SessionStateMachine()
    record = machine.load_or_init()
    if record.state != SessionState.LOCKED_PENDING_EXPLANATION:
        console.print(
            Panel(
                f"No hay ninguna sesión esperando en la Puerta de Salida (estado actual: {record.state}).",
                title="Puerta de Salida",
                border_style="cyan",
            )
        )
        return

    min_chars = config.exit_gate.offline_min_chars
    min_words = config.exit_gate.offline_min_unique_words
    cooldown_sec = config.exit_gate.offline_cooldown_sec

    _render_exit_gate_summary(machine.get_exit_gate_summary(), console)
    console.print(
        Panel(
            f"sentineld no responde en {sock_path}.\n"
            f"Modo Validación Offline local activo: escribe al menos {min_chars} caracteres "
            f"y {min_words} palabras distintas (cooldown: {cooldown_sec}s).",
            title="Puerta de Salida — Modo Offline Local",
            border_style="yellow",
        )
    )

    while True:
        explanation = click.prompt(
            "Explica con tus palabras qué hiciste, avanzaste o aprendiste (o escribe /emergencia)"
        ).strip()
        if explanation.lower() == "/emergencia":
            if _invoke_emergency_from_unlock(ctx, sock_path=sock_path, standalone=True):
                return
            continue

        val = validate_offline_explanation(
            explanation,
            min_chars=min_chars,
            min_unique_words=min_words,
        )
        if val.valid:
            break
        console.print(
            f"[red]{val.reason}[/red] "
            f"[dim](caracteres: {val.char_count}/{min_chars}, palabras únicas: {val.unique_word_count}/{min_words})[/dim]"
        )

    _countdown_wait(cooldown_sec, console)
    _stop_compositor_and_purge_standalone(console)

    try:
        machine.approve_exit_explanation(
            SessionOutcome.UNLOCKED_OFFLINE_FALLBACK,
            explanation=explanation,
        )
    except StateTransitionError:
        pass

    console.print(
        Panel(
            "Explicación offline validada. Sesión desbloqueada (UNLOCKED_OFFLINE_FALLBACK).",
            title="Sesión desbloqueada",
            border_style="green",
        )
    )


def _complete_offline_unlock_ipc(
    ctx: click.Context,
    *,
    initial_explanation: str,
    token: str,
    min_chars: int,
    min_words: int,
    cooldown_sec: int,
    sock_path: Path,
    console: Console,
) -> bool:
    """Completa el flujo de desbloqueo offline contra `sentineld`. Devuelve True si se desbloqueó."""
    candidate = initial_explanation.strip()
    while True:
        val = validate_offline_explanation(
            candidate,
            min_chars=min_chars,
            min_unique_words=min_words,
        )
        if val.valid:
            break
        console.print(
            f"[red]{val.reason}[/red] "
            f"[dim](caracteres: {val.char_count}/{min_chars}, palabras únicas: {val.unique_word_count}/{min_words})[/dim]"
        )
        candidate = click.prompt(
            f"Escribe una explicación completa (>={min_chars} chars, >={min_words} palabras distintas, o /emergencia)"
        ).strip()
        if candidate.lower() == "/emergencia":
            if _invoke_emergency_from_unlock(ctx, sock_path=sock_path, standalone=False):
                return True
            candidate = ""

    wait_sec = cooldown_sec
    active_token = token
    try:
        st = send_ipc_request(IPCAction.EXIT_GATE_STATUS, socket_path=sock_path, timeout=5.0)
        if st.ok:
            if not st.data.get("locked"):
                return True
            wait_sec = math.ceil(float(st.data.get("offline_remaining_wait_sec", cooldown_sec)))
            if st.data.get("offline_token"):
                active_token = str(st.data["offline_token"])
    except DaemonUnavailableError:
        pass

    _countdown_wait(max(0, int(wait_sec)), console)

    for _attempt in range(2):
        try:
            resp = send_ipc_request(
                IPCAction.EXIT_GATE_OFFLINE_UNLOCK,
                {"explanation": candidate, "token": active_token},
                socket_path=sock_path,
                timeout=10.0,
            )
        except DaemonUnavailableError as exc:
            raise click.ClickException(str(exc)) from exc

        if resp.ok and resp.data.get("unlocked"):
            console.print(
                Panel(
                    "Sesión desbloqueada en Modo Validación Offline (UNLOCKED_OFFLINE_FALLBACK).",
                    title="Sesión desbloqueada",
                    border_style="green",
                )
            )
            return True

        if resp.error_code == "WAIT_INCOMPLETE":
            extra_wait = math.ceil(float(resp.data.get("remaining_wait_sec", 1.0)))
            _countdown_wait(max(1, extra_wait), console)
            continue

        raise click.ClickException(resp.error or "No se pudo completar el desbloqueo offline.")

    raise click.ClickException("No se pudo completar el desbloqueo offline tras esperar el cooldown.")


def _complete_force_unlock_ipc(
    ctx: click.Context,
    *,
    initial_explanation: str,
    conversation: list[dict[str, Any]],
    token: str,
    cooldown_sec: int,
    max_attempts: int,
    sock_path: Path,
    console: Console,
) -> bool:
    """Completa el flujo de Reflexión Forzada tras agotar intentos IA. Devuelve True si se desbloqueó."""
    if not click.confirm(
        f"Se alcanzó el tope de {max_attempts} intentos IA. "
        f"¿Deseas esperar {cooldown_sec}s para activar el Desbloqueo por Reflexión Forzada?",
        default=True,
    ):
        return False

    candidate = initial_explanation.strip()
    if not is_substantive_third_attempt(candidate).valid:
        combined = " ".join(
            str(turn.get("content") or "").strip()
            for turn in conversation
            if turn.get("role") == "user" and str(turn.get("content") or "").strip()
        ).strip()
        if is_substantive_third_attempt(combined).valid:
            candidate = combined
        else:
            while not is_substantive_third_attempt(candidate).valid:
                val = is_substantive_third_attempt(candidate)
                console.print(f"[red]{val.reason}[/red]")
                candidate = click.prompt(
                    "Escribe un resumen coherente (>150 caracteres) para Reflexión Forzada (o escribe /emergencia)"
                ).strip()
                if candidate.lower() == "/emergencia":
                    if _invoke_emergency_from_unlock(ctx, sock_path=sock_path, standalone=False):
                        return True
                    candidate = ""

    wait_sec = cooldown_sec
    force_token = token
    try:
        st = send_ipc_request(
            IPCAction.EXIT_GATE_STATUS,
            socket_path=sock_path,
            timeout=5.0,
        )
        if st.ok:
            if not st.data.get("locked"):
                return True
            wait_sec = math.ceil(
                float(st.data.get("max_attempts_remaining_wait_sec", cooldown_sec))
            )
            if st.data.get("max_attempts_token"):
                force_token = str(st.data["max_attempts_token"])
    except DaemonUnavailableError:
        pass

    _countdown_wait(max(0, int(wait_sec)), console)

    for _attempt in range(2):
        try:
            force_resp = send_ipc_request(
                IPCAction.EXIT_GATE_FORCE_UNLOCK,
                {"explanation": candidate, "token": force_token},
                socket_path=sock_path,
                timeout=10.0,
            )
        except DaemonUnavailableError as exc:
            raise click.ClickException(str(exc)) from exc

        if force_resp.ok and force_resp.data.get("unlocked"):
            console.print(
                Panel(
                    "Desbloqueo por Reflexión Forzada completado (UNLOCKED_MAX_ATTEMPTS).",
                    title="Sesión desbloqueada",
                    border_style="green",
                )
            )
            return True

        if force_resp.error_code == "WAIT_INCOMPLETE":
            extra_wait = math.ceil(float(force_resp.data.get("remaining_wait_sec", 1.0)))
            _countdown_wait(max(1, extra_wait), console)
            continue

        raise click.ClickException(
            force_resp.error or "No se pudo completar el desbloqueo por reflexión forzada."
        )

    raise click.ClickException(
        "No se pudo completar el desbloqueo por reflexión forzada tras esperar el cooldown."
    )


@main.command("unlock")
@click.option(
    "--cli",
    "force_cli",
    is_flag=True,
    default=False,
    help="Completar la Puerta de Salida por terminal (sin abrir la ventana PyQt6).",
)
@click.option(
    "--no-ui",
    "no_ui",
    is_flag=True,
    default=False,
    help="Alias de --cli; omite la interfaz gráfica PyQt6.",
)
@click.option(
    "--socket",
    "socket_override",
    type=click.Path(path_type=Path),
    default=None,
    help="Ruta personalizada al Unix Domain Socket de sentineld.",
)
@click.pass_context
def unlock_cmd(
    ctx: click.Context,
    force_cli: bool,
    no_ui: bool,
    socket_override: Path | None,
) -> None:
    """Abre o completa la Puerta de Salida (GUI PyQt6 o modo terminal `--cli`)."""
    console = _get_console()
    sock_path = socket_override or get_socket_path()
    use_cli = bool(force_cli or no_ui)

    has_graphical_env = bool(os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY"))
    if not use_cli and has_graphical_env:
        try:
            from PyQt6 import QtWidgets as _QtWidgets  # type: ignore[import-untyped]
            from sentinel.ui.exit_gate import launch_exit_gate_ui

            _ = _QtWidgets.QDialog
        except Exception:
            console.print(
                "[dim]Interfaz gráfica PyQt6 no disponible; cambiando a modo terminal (--cli).[/dim]"
            )
        else:
            exit_code = int(launch_exit_gate_ui(socket_path=sock_path) or 0)
            ctx.exit(exit_code)

    try:
        config = load_config()
    except ConfigError:
        config = AppConfig()

    try:
        status_resp = send_ipc_request(
            IPCAction.EXIT_GATE_STATUS,
            socket_path=sock_path,
            timeout=5.0,
        )
    except DaemonUnavailableError:
        _unlock_standalone_offline(ctx, config, sock_path, console)
        return

    if not status_resp.ok:
        raise click.ClickException(
            status_resp.error or "No se pudo consultar el estado de la Puerta de Salida."
        )

    status_data = status_resp.data
    if not status_data.get("locked"):
        current_state = status_data.get("session", {}).get("state", SessionState.IDLE)
        console.print(
            Panel(
                f"La sesión no está bloqueada en la Puerta de Salida (estado actual: {current_state}).",
                title="Puerta de Salida",
                border_style="cyan",
            )
        )
        return

    _render_exit_gate_summary(dict(status_data.get("summary") or {}), console)
    _render_exit_gate_history(list(status_data.get("conversation") or []), console)

    submit_timeout = max(20.0, float(config.exit_gate.ai_timeout_sec) + 8.0)

    if status_data.get("offline_mode_active"):
        min_chars = int(status_data.get("offline_min_chars", config.exit_gate.offline_min_chars))
        min_words = int(
            status_data.get("offline_min_unique_words", config.exit_gate.offline_min_unique_words)
        )
        cooldown_sec = int(
            status_data.get("offline_cooldown_sec", config.exit_gate.offline_cooldown_sec)
        )
        offline_token = str(status_data.get("offline_token") or "")
        console.print(
            Panel(
                f"Modo Validación Offline activo: escribe al menos {min_chars} caracteres "
                f"y {min_words} palabras distintas (cooldown: {cooldown_sec}s).",
                title="Modo Validación Offline",
                border_style="yellow",
            )
        )
        first_input = click.prompt(
            "Explica con tus palabras qué hiciste, avanzaste o aprendiste (o escribe /emergencia)"
        ).strip()
        if first_input.lower() == "/emergencia":
            if _invoke_emergency_from_unlock(ctx, sock_path=sock_path, standalone=False):
                return
            first_input = ""
        if _complete_offline_unlock_ipc(
            ctx,
            initial_explanation=first_input,
            token=offline_token,
            min_chars=min_chars,
            min_words=min_words,
            cooldown_sec=cooldown_sec,
            sock_path=sock_path,
            console=console,
        ):
            return

    if status_data.get("max_attempts_ready"):
        cooldown = int(
            status_data.get(
                "max_attempts_cooldown_sec",
                config.exit_gate.max_attempts_cooldown_sec,
            )
        )
        max_attempts_init = int(
            status_data.get("max_ai_attempts", config.exit_gate.max_ai_attempts)
        )
        force_token_init = str(status_data.get("max_attempts_token") or "")
        if _complete_force_unlock_ipc(
            ctx,
            initial_explanation="",
            conversation=list(status_data.get("conversation") or []),
            token=force_token_init,
            cooldown_sec=cooldown,
            max_attempts=max_attempts_init,
            sock_path=sock_path,
            console=console,
        ):
            return

    while True:
        explanation = click.prompt(
            "Explica con tus palabras qué hiciste, avanzaste o aprendiste (o escribe /emergencia)"
        ).strip()
        if not explanation:
            console.print("[yellow]La explicación no puede estar vacía.[/yellow]")
            continue

        if explanation.lower() == "/emergencia":
            if _invoke_emergency_from_unlock(ctx, sock_path=sock_path, standalone=False):
                return
            continue

        try:
            submit_resp = send_ipc_request(
                IPCAction.EXIT_GATE_SUBMIT,
                {"explanation": explanation},
                socket_path=sock_path,
                timeout=submit_timeout,
            )
        except DaemonUnavailableError:
            _unlock_standalone_offline(ctx, config, sock_path, console)
            return

        if not submit_resp.ok:
            if submit_resp.error_code == "NOT_LOCKED":
                console.print("[green]La sesión ya fue desbloqueada.[/green]")
                return
            console.print(f"[red]{submit_resp.error or 'Error enviando explicación.'}[/red]")
            continue

        data = submit_resp.data
        if data.get("unlocked"):
            console.print(
                Panel(
                    f"{data.get('message') or 'Explicación aprobada.'}\n"
                    f"[bold]Resultado:[/bold] {data.get('outcome') or SessionOutcome.COMPLETED}",
                    title="Sesión completada",
                    border_style="green",
                )
            )
            return

        if data.get("offline_mode_active") or data.get("decision") == "OFFLINE_FALLBACK":
            min_chars = int(data.get("offline_min_chars", config.exit_gate.offline_min_chars))
            min_words = int(
                data.get("offline_min_unique_words", config.exit_gate.offline_min_unique_words)
            )
            cooldown_sec = int(
                data.get("offline_cooldown_sec", config.exit_gate.offline_cooldown_sec)
            )
            offline_token = str(data.get("token") or "")
            console.print(
                Panel(
                    str(
                        data.get("message")
                        or f"Modo Validación Offline activo (>={min_chars} chars, >={min_words} palabras distintas, {cooldown_sec}s)."
                    ),
                    title="Modo Validación Offline (D-13)",
                    border_style="yellow",
                )
            )
            if _complete_offline_unlock_ipc(
                ctx,
                initial_explanation=explanation,
                token=offline_token,
                min_chars=min_chars,
                min_words=min_words,
                cooldown_sec=cooldown_sec,
                sock_path=sock_path,
                console=console,
            ):
                return
            continue

        # ASK_FOLLOWUP
        attempts = int(data.get("attempts", 0))
        max_attempts = int(data.get("max_ai_attempts", config.exit_gate.max_ai_attempts))
        contradiction = bool(data.get("contradiction_detected", False))
        title = f"Repregunta IA — Intento {attempts}/{max_attempts}"
        if contradiction:
            title += " (posible contradicción)"
        console.print(
            Panel(
                str(data.get("message") or "Aporta un poco más de detalle sobre tu sesión."),
                title=title,
                border_style="yellow",
            )
        )

        if data.get("max_attempts_ready"):
            cooldown = int(
                data.get(
                    "max_attempts_cooldown_sec",
                    config.exit_gate.max_attempts_cooldown_sec,
                )
            )
            force_token = str(data.get("token") or "")
            if _complete_force_unlock_ipc(
                ctx,
                initial_explanation=explanation,
                conversation=list(data.get("conversation") or []),
                token=force_token,
                cooldown_sec=cooldown,
                max_attempts=max_attempts,
                sock_path=sock_path,
                console=console,
            ):
                return


if __name__ == "__main__":
    main()
