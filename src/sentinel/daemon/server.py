"""Demonio `asyncio` principal (`sentineld`), servidor IPC NDJSON y diagnósticos (PLAN.md §1.2, §1.3, §6.2)."""

from __future__ import annotations

import argparse
import asyncio
import hmac
import inspect
import json
import logging
import os
import secrets
import shutil
import signal
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from sentinel.ai import (
    AIAuthError,
    AISupervisorError,
    AITransientError,
    GeminiSupervisor,
    InsecureSecretFileError,
    SecretStorageError,
    VisionSupervisor,
    check_api_key_status,
    load_api_key,
)
from sentinel.capture import (
    CaptureError,
    ScreenCaptureBackend,
    create_capture_backend,
    purge_shm_dir,
)
from sentinel.compositors import (
    BlockEventCallback,
    CompositorAdapter,
    create_compositor_adapter,
    detect_compositor,
)
from sentinel.config import (
    AppConfig,
    ConfigError,
    get_guard_socket_path,
    get_shm_dir,
    get_socket_path,
    load_config,
)
from sentinel.daemon.power_monitor import PowerMonitor
from sentinel.daemon.scheduler import SupervisorScheduler
from sentinel.daemon.state_machine import SessionStateMachine, StateTransitionError
from sentinel.guard.client import GuardClient
from sentinel.models import (
    BlockAction,
    CompositorKind,
    DoctorCheck,
    EmergencyChallenge,
    ExitGateChallenge,
    ExitGateDecision,
    ExitGateEvaluation,
    IPCAction,
    IPCRequest,
    IPCResponse,
    SessionOutcome,
    SessionRecord,
    SessionState,
    WindowBlockEvent,
    build_status_bar_fields,
    format_duration,
    is_substantive_third_attempt,
    normalize_app_id,
    parse_duration,
    validate_offline_explanation,
)

logger = logging.getLogger(__name__)

EmergencyEvaluator = Callable[[str], Awaitable[tuple[bool, str]]]

_NOTIFY_DEBOUNCE_SECONDS = 5.0
_EMERGENCY_WAIT_TOLERANCE_SECONDS = 0.25
_EMERGENCY_TOKEN_EXTRA_TTL_SECONDS = 300.0
_EXIT_GATE_TOKEN_EXTRA_TTL_SECONDS = 86_400.0
_MAX_IPC_LINE_BYTES = 1_048_576
_DOCTOR_KEYRING_TIMEOUT_SECONDS = 3.0


class _UnavailableCaptureBackend(ScreenCaptureBackend):
    """Backend de respaldo cuando faltan binarios de captura (`spectacle`/`grim`) al arrancar."""

    def __init__(self, reason: str) -> None:
        self._reason = reason

    async def check_available(self) -> tuple[bool, str]:
        return False, self._reason

    async def capture_raw_png(
        self,
        output_path: Path,
        *,
        capture_monitors: str = "all",
    ) -> None:
        raise CaptureError(self._reason)


async def _is_unix_socket_active(socket_path: Path, *, timeout: float = 0.5) -> bool:
    """Verifica de forma 100% asíncrona si un proceso escucha activamente en `socket_path`."""
    if not socket_path.exists():
        return False
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(str(socket_path)),
            timeout=timeout,
        )
        return True
    except (ConnectionRefusedError, FileNotFoundError, TimeoutError, OSError):
        return False
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


def _is_dev_shm_tmpfs() -> bool:
    """Comprueba en `/proc/mounts` si `/dev/shm` está montado como `tmpfs`."""
    mounts_path = Path("/proc/mounts")
    if not mounts_path.is_file():
        return False
    try:
        for line in mounts_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == "/dev/shm":
                return parts[2] == "tmpfs"
    except OSError:
        return False
    return False


async def run_doctor_checks(
    config: AppConfig,
    compositor: CompositorAdapter | None = None,
    socket_path: Path | None = None,
) -> list[DoctorCheck]:
    """Ejecuta las comprobaciones de diagnóstico reutilizadas por IPC `doctor` y `sentinel doctor`."""
    checks: list[DoctorCheck] = []

    # 1. Python >= 3.12
    py_ver = sys.version_info
    py_ok = py_ver >= (3, 12)
    checks.append(
        DoctorCheck(
            name="Python >= 3.12",
            ok=py_ok,
            detail=f"Python {py_ver.major}.{py_ver.minor}.{py_ver.micro}",
            required=True,
        )
    )

    # 2. config.toml y perfiles
    profile_names = sorted(config.profiles)
    cfg_source = str(config.source_path) if config.source_path else "plantilla integrada"
    if profile_names:
        checks.append(
            DoctorCheck(
                name="Configuración y perfiles",
                ok=True,
                detail=f"{len(profile_names)} perfil(es) ({', '.join(profile_names)}) desde {cfg_source}",
                required=True,
            )
        )
    else:
        checks.append(
            DoctorCheck(
                name="Configuración y perfiles",
                ok=False,
                detail=f"No hay perfiles definidos en {cfg_source}",
                required=True,
            )
        )

    # 3. Sesión Wayland
    wayland_display = os.environ.get("WAYLAND_DISPLAY", "").strip()
    session_type = os.environ.get("XDG_SESSION_TYPE", "").strip()
    wayland_ok = bool(wayland_display) or session_type.lower() == "wayland"
    if wayland_ok:
        detail = (
            f"WAYLAND_DISPLAY={wayland_display or '(no definido)'}, "
            f"XDG_SESSION_TYPE={session_type or '(no definido)'}"
        )
    else:
        detail = (
            f"Sesión no Wayland detectada (WAYLAND_DISPLAY={wayland_display!r}, "
            f"XDG_SESSION_TYPE={session_type!r})"
        )
    checks.append(
        DoctorCheck(
            name="Sesión Wayland",
            ok=wayland_ok,
            detail=detail,
            required=True,
        )
    )

    # 4. Compositor (KWin 6 / Hyprland)
    adapter = compositor
    if adapter is None:
        try:
            adapter = create_compositor_adapter()
        except Exception as exc:
            detected = detect_compositor()
            checks.append(
                DoctorCheck(
                    name=f"Compositor ({detected})",
                    ok=False,
                    detail=f"No se pudo instanciar adaptador de compositor: {exc}",
                    required=True,
                )
            )
            adapter = None

    if adapter is not None:
        try:
            comp_ok, comp_detail = await adapter.check_available()
        except Exception as exc:
            comp_ok, comp_detail = False, f"Error verificando compositor: {exc}"
        checks.append(
            DoctorCheck(
                name=f"Compositor ({adapter.kind})",
                ok=bool(comp_ok),
                detail=str(comp_detail),
                required=True,
            )
        )

    # 5. /dev/shm (tmpfs escribible en RAM)
    shm_root = Path("/dev/shm")
    shm_ok = False
    shm_detail = "/dev/shm no existe o no es un directorio."
    if shm_root.is_dir():
        probe_dir = get_shm_dir()
        probe_file = probe_dir / f".doctor_probe_{os.getpid()}_{secrets.token_hex(4)}"
        created_dir = not probe_dir.exists()
        try:
            probe_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(probe_dir, 0o700)
            probe_file.write_bytes(b"ok")
            shm_ok = True
            usage = shutil.disk_usage(shm_root)
            free_mib = usage.free / (1024 * 1024)
            fs_label = "tmpfs" if _is_dev_shm_tmpfs() else "directorio escribible"
            shm_detail = f"/dev/shm ({fs_label}) escribible ({free_mib:.0f} MiB libres)"
        except OSError as exc:
            shm_ok = False
            shm_detail = f"No se puede escribir en {probe_dir}: {exc}"
        finally:
            try:
                probe_file.unlink(missing_ok=True)
            except OSError:
                pass
            if created_dir:
                try:
                    probe_dir.rmdir()
                except OSError:
                    pass
    checks.append(
        DoctorCheck(
            name="/dev/shm (RAM tmpfs)",
            ok=shm_ok,
            detail=shm_detail,
            required=True,
        )
    )

    # 6. Pillow (WebP en RAM)
    pillow_ok = False
    pillow_detail = "Pillow no instalado."
    try:
        import PIL
        from PIL import features as pil_features

        if pil_features.check("webp"):
            pillow_ok = True
            pillow_detail = f"Pillow {PIL.__version__} con soporte WebP en memoria"
        else:
            pillow_ok = False
            pillow_detail = f"Pillow {PIL.__version__} instalado pero sin soporte WebP"
    except Exception as exc:
        pillow_ok = False
        pillow_detail = f"Error importando Pillow: {exc}"
    checks.append(
        DoctorCheck(
            name="Pillow (WebP en RAM)",
            ok=pillow_ok,
            detail=pillow_detail,
            required=True,
        )
    )

    # 7. Herramienta de captura según compositor (spectacle en KWin 6 / grim en Hyprland)
    comp_kind = adapter.kind if adapter is not None else detect_compositor()
    if comp_kind == CompositorKind.KWIN6:
        try:
            cap_backend = create_capture_backend(CompositorKind.KWIN6)
            cap_ok, cap_detail = await cap_backend.check_available()
        except Exception as exc:
            cap_ok, cap_detail = False, f"Error verificando spectacle: {exc}"
        checks.append(
            DoctorCheck(
                name="Herramienta de captura (spectacle / KWin 6)",
                ok=bool(cap_ok),
                detail=str(cap_detail),
                required=bool(config.supervisor.enabled),
            )
        )
    elif comp_kind == CompositorKind.HYPRLAND:
        try:
            cap_backend = create_capture_backend(CompositorKind.HYPRLAND)
            cap_ok, cap_detail = await cap_backend.check_available()
        except Exception as exc:
            cap_ok, cap_detail = False, f"Error verificando grim: {exc}"
        checks.append(
            DoctorCheck(
                name="Herramienta de captura (grim / Hyprland)",
                ok=bool(cap_ok),
                detail=str(cap_detail),
                required=bool(config.supervisor.enabled),
            )
        )
    else:
        spectacle_bin = shutil.which("spectacle")
        grim_bin = shutil.which("grim")
        found_capture: list[str] = []
        if spectacle_bin:
            found_capture.append(f"spectacle ({spectacle_bin})")
        if grim_bin:
            found_capture.append(f"grim ({grim_bin})")
        checks.append(
            DoctorCheck(
                name="Herramienta de captura (spectacle / grim)",
                ok=bool(found_capture),
                detail=(
                    ", ".join(found_capture)
                    if found_capture
                    else "No se encontró spectacle ni grim (compositor desconocido)"
                ),
                required=False,
            )
        )

    # 8. API Key Gemini (KDE Wallet / secrets.env) sin bloquear el event loop
    try:
        key_ok, key_detail = await asyncio.wait_for(
            asyncio.to_thread(check_api_key_status),
            timeout=_DOCTOR_KEYRING_TIMEOUT_SECONDS,
        )
        if key_ok:
            checks.append(
                DoctorCheck(
                    name="API Key Gemini (KDE Wallet / secrets.env)",
                    ok=True,
                    detail=key_detail,
                    required=False,
                )
            )
        else:
            is_security_error = (
                "permisos inseguros" in key_detail.lower()
                or "error de seguridad" in key_detail.lower()
            )
            hint = key_detail
            if not is_security_error and "sentinel auth set-key" not in hint:
                hint = f"{hint} Ejecuta: sentinel auth set-key"
            checks.append(
                DoctorCheck(
                    name="API Key Gemini (KDE Wallet / secrets.env)",
                    ok=False,
                    detail=hint,
                    required=is_security_error,
                )
            )
    except TimeoutError:
        checks.append(
            DoctorCheck(
                name="API Key Gemini (KDE Wallet / secrets.env)",
                ok=False,
                detail=(
                    f"Tiempo de espera agotado (>{_DOCTOR_KEYRING_TIMEOUT_SECONDS:.0f}s) "
                    "consultando KDE Wallet / keyring (verifica si la cartera está desbloqueada)."
                ),
                required=False,
            )
        )
    except InsecureSecretFileError as exc:
        checks.append(
            DoctorCheck(
                name="API Key Gemini (KDE Wallet / secrets.env)",
                ok=False,
                detail=str(exc),
                required=True,
            )
        )
    except Exception as exc:
        checks.append(
            DoctorCheck(
                name="API Key Gemini (KDE Wallet / secrets.env)",
                ok=False,
                detail=f"No se pudo verificar API Key Gemini: {exc}",
                required=False,
            )
        )

    # 9. PyQt6 (Exit Gate GUI, opcional)
    pyqt_ok = False
    pyqt_detail = "PyQt6 no instalado (se usará `sentinel unlock --cli`)."
    try:
        from PyQt6 import QtCore, QtWidgets  # type: ignore[import-untyped]

        _ = QtWidgets.QDialog
        qt_ver = getattr(QtCore, "QT_VERSION_STR", "desconocida")
        pyqt_ok = True
        pyqt_detail = f"PyQt6 disponible (Qt {qt_ver})"
    except Exception as exc:
        pyqt_ok = False
        pyqt_detail = f"PyQt6 no disponible ({exc}); se usará `sentinel unlock --cli`"
    checks.append(
        DoctorCheck(
            name="PyQt6 (Exit Gate GUI)",
            ok=pyqt_ok,
            detail=pyqt_detail,
            required=False,
        )
    )

    # 10. notify-send (opcional)
    notify_bin = shutil.which("notify-send")
    checks.append(
        DoctorCheck(
            name="Notificaciones (notify-send)",
            ok=bool(notify_bin),
            detail=notify_bin if notify_bin else "notify-send no encontrado (opcional)",
            required=False,
        )
    )

    # 10. Socket de sentineld (opcional)
    target_socket = socket_path or get_socket_path()
    sock_active = await _is_unix_socket_active(target_socket)
    if sock_active:
        sock_detail = f"Activo y respondiendo en {target_socket}"
    elif target_socket.exists():
        sock_detail = f"Socket huérfano en {target_socket} (sentineld no responde)"
    else:
        sock_detail = f"Demonio no iniciado ({target_socket} no existe)"
    checks.append(
        DoctorCheck(
            name="Demonio sentineld",
            ok=sock_active,
            detail=sock_detail,
            required=False,
        )
    )

    # 11. Socket de sentinel-guard (root, opcional en Fase 4)
    guard_socket = get_guard_socket_path()
    guard_active = await _is_unix_socket_active(guard_socket)
    if guard_active:
        guard_detail = f"Activo y custodiando en {guard_socket}"
    elif guard_socket.exists():
        guard_detail = f"Socket huérfano en {guard_socket} (sentinel-guard no responde)"
    else:
        guard_detail = f"Servicio root no iniciado ({guard_socket} no existe)"
    checks.append(
        DoctorCheck(
            name="Guardián root (sentinel-guard)",
            ok=guard_active,
            detail=guard_detail,
            required=False,
        )
    )

    return checks


class SentinelDaemon:
    """Demonio de usuario `asyncio` para `sentinel` (Unix Socket NDJSON + Compositor + Energía)."""

    def __init__(
        self,
        config: AppConfig | None = None,
        *,
        socket_path: Path | None = None,
        state_machine: SessionStateMachine | None = None,
        compositor: CompositorAdapter | None = None,
        power_monitor: PowerMonitor | None = None,
        capture_backend: ScreenCaptureBackend | None = None,
        vision_supervisor: VisionSupervisor | None = None,
        scheduler: SupervisorScheduler | None = None,
        scheduler_enabled: bool | None = None,
        ai_emergency_evaluator: EmergencyEvaluator | None = None,
        ui_launcher: Callable[[], Awaitable[bool] | bool] | None = None,
        launch_ui_enabled: bool | None = None,
        guard_client: GuardClient | None = None,
        guard_enabled: bool | None = None,
        notify_enabled: bool = True,
        tick_interval_sec: float = 1.0,
        clock_monotonic: Callable[[], float] | None = None,
    ) -> None:
        self.config: AppConfig = config if config is not None else load_config()
        self.socket_path: Path = socket_path or get_socket_path()
        self.state_machine: SessionStateMachine = (
            state_machine if state_machine is not None else SessionStateMachine()
        )
        self.compositor: CompositorAdapter = (
            compositor if compositor is not None else create_compositor_adapter()
        )
        self.power_monitor: PowerMonitor = (
            power_monitor if power_monitor is not None else PowerMonitor()
        )
        if capture_backend is not None:
            self.capture_backend: ScreenCaptureBackend = capture_backend
        else:
            try:
                self.capture_backend = create_capture_backend(self.compositor.kind)
            except CaptureError as exc:
                logger.warning(
                    "Backend de captura no disponible al iniciar sentineld (%s); "
                    "continuando con respaldo no disponible.",
                    exc,
                )
                self.capture_backend = _UnavailableCaptureBackend(str(exc))
        self._owns_vision_supervisor: bool = vision_supervisor is None
        self.vision_supervisor: VisionSupervisor = (
            vision_supervisor
            if vision_supervisor is not None
            else GeminiSupervisor(
                model=self.config.supervisor.model,
                emergency_timeout_sec=float(self.config.emergency.ai_timeout_sec),
                exit_gate_timeout_sec=float(self.config.exit_gate.ai_timeout_sec),
            )
        )

        if scheduler_enabled is not None:
            self._scheduler_enabled: bool = bool(scheduler_enabled)
        elif (
            scheduler is not None
            or capture_backend is not None
            or vision_supervisor is not None
        ):
            self._scheduler_enabled = bool(self.config.supervisor.enabled)
        elif self.compositor.kind == CompositorKind.UNKNOWN:
            self._scheduler_enabled = False
        else:
            self._scheduler_enabled = bool(self.config.supervisor.enabled)

        self.scheduler: SupervisorScheduler = (
            scheduler
            if scheduler is not None
            else SupervisorScheduler(
                config=self.config,
                state_machine=self.state_machine,
                compositor=self.compositor,
                capture_backend=self.capture_backend,
                vision_supervisor=self.vision_supervisor,
                notify_cb=lambda title, body, urgency: self._schedule_notify(
                    title, body, urgency=urgency
                ),
            )
        )

        if ai_emergency_evaluator is not None:
            self._ai_emergency_evaluator: EmergencyEvaluator | None = ai_emergency_evaluator
        elif vision_supervisor is None and self.compositor.kind == CompositorKind.UNKNOWN:
            self._ai_emergency_evaluator = None
        else:
            self._ai_emergency_evaluator = self._default_ai_emergency_evaluator
        self._ui_launcher: Callable[[], Awaitable[bool] | bool] | None = ui_launcher
        if launch_ui_enabled is not None:
            self._launch_ui_enabled: bool = bool(launch_ui_enabled)
        elif ui_launcher is None and self.compositor.kind == CompositorKind.UNKNOWN:
            self._launch_ui_enabled = False
        else:
            self._launch_ui_enabled = True

        self._notify_enabled: bool = bool(notify_enabled)
        self._tick_interval_sec: float = max(0.05, float(tick_interval_sec))
        self._clock_monotonic: Callable[[], float] = (
            clock_monotonic
            if clock_monotonic is not None
            else self.state_machine._clock_monotonic
        )

        self._server: asyncio.AbstractServer | None = None
        self._ticker_task: asyncio.Task[None] | None = None
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._running: bool = False
        self._socket_owned: bool = False
        self._active_challenge: EmergencyChallenge | None = None
        self._offline_exit_challenge: ExitGateChallenge | None = None
        self._max_attempts_challenge: ExitGateChallenge | None = None
        self._exit_gate_lock: asyncio.Lock = asyncio.Lock()
        self._ui_process: asyncio.subprocess.Process | None = None
        self._notify_debounce: dict[str, float] = {}
        self._notify_missing_logged: bool = False
        if guard_client is not None:
            self.guard_client: GuardClient = guard_client
            self._guard_enabled: bool = True
        else:
            self.guard_client = GuardClient()
            if guard_enabled is not None:
                self._guard_enabled = bool(guard_enabled)
            elif os.environ.get("SENTINEL_GUARD_SOCKET"):
                self._guard_enabled = True
            elif self.compositor.kind == CompositorKind.UNKNOWN:
                self._guard_enabled = False
            else:
                self._guard_enabled = True
        self._last_guard_synced_signature: tuple[str, int, str] | None = None

    def _blocked_domains_for_session(self, session: SessionRecord) -> list[str]:
        if not session.profile_name:
            return []
        try:
            return list(self.config.get_profile(session.profile_name).blocked_domains)
        except ConfigError:
            return []

    async def _sync_guard_session(
        self,
        session: SessionRecord,
        *,
        force: bool = False,
    ) -> None:
        if not self._guard_enabled or not session.is_enforcing:
            return
        sig = (session.session_id, int(session.strikes), str(session.state))
        if not force and self._last_guard_synced_signature == sig:
            return
        domains = self._blocked_domains_for_session(session)
        if await self.guard_client.sync_session(session, blocked_domains=domains):
            self._last_guard_synced_signature = sig

    async def _sync_guard_end(self, session: SessionRecord) -> None:
        self._last_guard_synced_signature = None
        if not self._guard_enabled:
            return
        await self.guard_client.end_session(session)

    def _safe_purge_shm(self) -> None:
        """Purga `/dev/shm/sentinel_<uid>` ignorando errores si el directorio no existe (PLAN §3.5)."""
        try:
            purge_shm_dir()
        except Exception as exc:
            logger.debug("No se pudo purgar /dev/shm: %s", exc)

    async def _default_ai_emergency_evaluator(self, reason: str) -> tuple[bool, str]:
        """Evaluador D-16 por defecto conectado a `VisionSupervisor` (activa respaldo 30s si no hay API key)."""
        if self._owns_vision_supervisor:
            api_key = await asyncio.to_thread(load_api_key)
            if not api_key:
                raise AIAuthError("No hay API Key de Gemini configurada.")
        decision = await self.vision_supervisor.evaluate_emergency_reason(
            reason,
            task_description=self.state_machine.session.task_description,
        )
        return decision.approved, decision.message

    # ------------------------------------------------------------------
    # Ciclo de Vida del Demonio
    # ------------------------------------------------------------------

    async def start(self) -> None:
        """Inicializa estado persistente, compositor, monitor de energía, socket IPC y ticker."""
        if self._running:
            return

        self._offline_exit_challenge = None
        self._max_attempts_challenge = None
        self._safe_purge_shm()

        session = self.state_machine.load_or_init()
        if self.state_machine.tamper_detected:
            logger.warning("Se detectó manipulación en session.json; estado restaurado con seguridad.")

        if self._guard_enabled and not session.is_enforcing:
            auth_session: SessionRecord | None = None
            guard_status = await self.guard_client.get_status()
            if guard_status and isinstance(guard_status.get("session"), dict):
                try:
                    candidate = SessionRecord.from_dict(guard_status["session"])
                    if candidate.is_enforcing:
                        auth_session = candidate
                except (ValueError, TypeError, KeyError):
                    auth_session = None
            else:
                file_candidate, _ = self.guard_client.read_authoritative_state()
                if file_candidate is not None and file_candidate.is_enforcing:
                    auth_session = file_candidate

            if auth_session is not None:
                logger.warning(
                    "Estado local estaba en IDLE pero sentinel-guard custodia sesión activa %s; restaurando.",
                    auth_session.session_id,
                )
                session = self.state_machine.restore_authoritative_session(auth_session)

        block_cb: BlockEventCallback = self._on_window_blocked
        self.compositor.set_block_callback(block_cb)
        await self.compositor.initialize()

        if session.is_enforcing:
            logger.info(
                "Recuperando sesión activa %s (perfil=%s, estado=%s, restante=%s).",
                session.session_id,
                session.profile_name,
                session.state,
                format_duration(session.remaining_work_seconds),
            )
            await self._start_compositor_enforcement(
                session,
                exit_gate_only=(session.state == SessionState.LOCKED_PENDING_EXPLANATION),
            )
            await self._sync_guard_session(session, force=True)

        self.power_monitor.set_callback(self._on_power_state_changed)
        await self.power_monitor.start()

        await self._start_socket_server()
        self._running = True
        self._ticker_task = asyncio.create_task(self._ticker_loop(), name="sentinel-ticker")
        if self._scheduler_enabled:
            self.scheduler.start()
        if session.state == SessionState.LOCKED_PENDING_EXPLANATION:
            await self._launch_exit_gate_ui()
        logger.info(
            "sentineld iniciado (pid=%d, compositor=%s, socket=%s).",
            os.getpid(),
            self.compositor.kind,
            self.socket_path,
        )

    async def stop(self) -> None:
        """Detiene el ticker, guarda estado, cierra el socket y limpia recursos."""
        if not self._running and self._server is None and self._ticker_task is None:
            return

        self._running = False

        try:
            await self.scheduler.stop()
        except Exception:
            logger.exception("Error deteniendo SupervisorScheduler.")

        if self._ticker_task is not None:
            self._ticker_task.cancel()
            try:
                await self._ticker_task
            except asyncio.CancelledError:
                pass
            self._ticker_task = None

        await self.power_monitor.stop()

        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception as exc:
                logger.debug("Error cerrando servidor Unix Socket: %s", exc)
            self._server = None

        if self._socket_owned:
            try:
                self.socket_path.unlink(missing_ok=True)
            except OSError as exc:
                logger.debug("No se pudo eliminar socket %s: %s", self.socket_path, exc)
            self._socket_owned = False

        try:
            self.state_machine.persist()
        except Exception:
            logger.exception("Error persistiendo estado de sesión durante el apagado.")

        try:
            await self.compositor.shutdown()
        except Exception:
            logger.exception("Error cerrando adaptador de compositor.")

        if self._owns_vision_supervisor:
            try:
                await self.vision_supervisor.aclose()
            except Exception:
                logger.debug("Error cerrando cliente de VisionSupervisor.", exc_info=True)

        self._offline_exit_challenge = None
        self._max_attempts_challenge = None
        self._safe_purge_shm()

        if self._bg_tasks:
            tasks = list(self._bg_tasks)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self._bg_tasks.clear()

        logger.info("sentineld detenido limpiamente.")

    async def serve_forever(self) -> None:
        """Arranca el demonio y bloquea hasta recibir `SIGTERM` o `SIGINT`."""
        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()

        def _request_stop(sig_name: str) -> None:
            logger.info("Señal %s recibida; cerrando sentineld...", sig_name)
            stop_event.set()

        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, _request_stop, sig.name)
            except (NotImplementedError, RuntimeError):
                pass

        await self.start()
        try:
            await stop_event.wait()
        finally:
            for sig in (signal.SIGTERM, signal.SIGINT):
                try:
                    loop.remove_signal_handler(sig)
                except (NotImplementedError, RuntimeError):
                    pass
            await self.stop()

    # ------------------------------------------------------------------
    # Servidor Unix Domain Socket (NDJSON)
    # ------------------------------------------------------------------

    async def _start_socket_server(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)

        if self.socket_path.exists():
            if await _is_unix_socket_active(self.socket_path):
                raise RuntimeError(
                    f"Otro proceso sentineld ya está activo escuchando en {self.socket_path}."
                )
            logger.warning("Limpiando socket huérfano en %s.", self.socket_path)
            try:
                self.socket_path.unlink(missing_ok=True)
            except OSError as exc:
                raise RuntimeError(
                    f"No se pudo eliminar el socket huérfano {self.socket_path}: {exc}"
                ) from exc

        self._server = await asyncio.start_unix_server(
            self._handle_client,
            path=str(self.socket_path),
        )
        os.chmod(self.socket_path, 0o600)
        self._socket_owned = True

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                if len(line) > _MAX_IPC_LINE_BYTES:
                    resp = IPCResponse(
                        ok=False,
                        error="La petición IPC excede el tamaño máximo permitido.",
                        error_code="INVALID_REQUEST",
                    )
                    writer.write(resp.to_ndjson())
                    await writer.drain()
                    break

                try:
                    req = IPCRequest.from_line(line)
                except (ValueError, json.JSONDecodeError) as exc:
                    resp = IPCResponse(
                        ok=False,
                        error=str(exc),
                        error_code="INVALID_REQUEST",
                    )
                    writer.write(resp.to_ndjson())
                    await writer.drain()
                    continue

                resp = await self.handle_request(req)
                writer.write(resp.to_ndjson())
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
            pass
        except Exception:
            logger.exception("Error inesperado atendiendo cliente IPC.")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Despacho de Acciones IPC (models.IPCAction)
    # ------------------------------------------------------------------

    async def handle_request(self, req: IPCRequest) -> IPCResponse:
        """Procesa una petición `IPCRequest` y devuelve su `IPCResponse`."""
        try:
            action = IPCAction(req.action)
        except ValueError:
            return IPCResponse(
                ok=False,
                error=f"Acción IPC desconocida: {req.action!r}",
                error_code="UNKNOWN_ACTION",
                request_id=req.request_id,
            )

        handlers: dict[IPCAction, Callable[[IPCRequest], Awaitable[IPCResponse]]] = {
            IPCAction.PING: self._handle_ping,
            IPCAction.STATUS: self._handle_status,
            IPCAction.START: self._handle_start,
            IPCAction.PROFILES_LIST: self._handle_profiles_list,
            IPCAction.PROFILES_SHOW: self._handle_profiles_show,
            IPCAction.DETECT_WINDOW: self._handle_detect_window,
            IPCAction.DOCTOR: self._handle_doctor,
            IPCAction.EMERGENCY_EVALUATE: self._handle_emergency_evaluate,
            IPCAction.EMERGENCY_CONFIRM: self._handle_emergency_confirm,
            IPCAction.LOGS: self._handle_logs,
            IPCAction.HISTORY: self._handle_history,
            IPCAction.EXIT_GATE_STATUS: self._handle_exit_gate_status,
            IPCAction.EXIT_GATE_SUBMIT: self._handle_exit_gate_submit,
            IPCAction.EXIT_GATE_OFFLINE_UNLOCK: self._handle_exit_gate_offline_unlock,
            IPCAction.EXIT_GATE_FORCE_UNLOCK: self._handle_exit_gate_force_unlock,
        }

        try:
            return await handlers[action](req)
        except Exception as exc:
            logger.exception("Error procesando acción IPC %s.", action)
            return IPCResponse(
                ok=False,
                error=f"Error interno ejecutando {action}: {exc}",
                error_code="INTERNAL_ERROR",
                request_id=req.request_id,
            )

    async def _handle_ping(self, req: IPCRequest) -> IPCResponse:
        return IPCResponse(
            ok=True,
            data={
                "pong": True,
                "compositor": str(self.compositor.kind),
                "pid": os.getpid(),
            },
            request_id=req.request_id,
        )

    async def _handle_status(self, req: IPCRequest) -> IPCResponse:
        session = self.state_machine.session
        session_dict = session.to_dict()
        guard_active = (
            await self.guard_client.is_available() if self._guard_enabled else False
        )
        bar_fields = build_status_bar_fields(
            session_dict,
            daemon_running=True,
            guard_active=guard_active,
        )
        return IPCResponse(
            ok=True,
            data={
                "session": session_dict,
                "compositor": str(self.compositor.kind),
                "enforcing": bool(self.compositor.is_enforcing),
                "dev_remaining_seconds": self.state_machine.dev_remaining_seconds,
                "guard_active": guard_active,
                **bar_fields,
            },
            request_id=req.request_id,
        )

    async def _handle_start(self, req: IPCRequest) -> IPCResponse:
        profile_name = str(req.params.get("profile") or "").strip()
        if not profile_name:
            return IPCResponse(
                ok=False,
                error="Debes especificar un perfil en 'profile'.",
                error_code="INVALID_PARAMS",
                request_id=req.request_id,
            )

        try:
            profile = self.config.get_profile(profile_name)
        except ConfigError as exc:
            return IPCResponse(
                ok=False,
                error=str(exc),
                error_code="UNKNOWN_PROFILE",
                request_id=req.request_id,
            )

        raw_duration = req.params.get("duration_seconds")
        if raw_duration is None:
            duration_seconds = self.config.general.default_duration_seconds
        else:
            try:
                duration_seconds = parse_duration(raw_duration)
            except ValueError as exc:
                return IPCResponse(
                    ok=False,
                    error=str(exc),
                    error_code="INVALID_DURATION",
                    request_id=req.request_id,
                )

        task_description = str(req.params.get("task") or "").strip()
        if not task_description:
            return IPCResponse(
                ok=False,
                error="Debes indicar una descripción de tarea ('task') no vacía.",
                error_code="INVALID_TASK",
                request_id=req.request_id,
            )

        raw_dev_timeout = req.params.get("dev_timeout_seconds")
        dev_timeout_seconds: int | None = None
        if raw_dev_timeout is not None:
            try:
                dev_timeout_seconds = parse_duration(raw_dev_timeout)
            except ValueError as exc:
                return IPCResponse(
                    ok=False,
                    error=str(exc),
                    error_code="INVALID_DURATION",
                    request_id=req.request_id,
                )

        try:
            session = self.state_machine.start_session(
                profile,
                duration_seconds,
                task_description,
                timer_mode=self.config.general.timer_mode,
                dev_timeout_seconds=dev_timeout_seconds,
            )
        except StateTransitionError as exc:
            return IPCResponse(
                ok=False,
                error=str(exc),
                error_code="SESSION_ALREADY_ACTIVE",
                request_id=req.request_id,
            )
        except ValueError as exc:
            return IPCResponse(
                ok=False,
                error=str(exc),
                error_code="INVALID_PARAMS",
                request_id=req.request_id,
            )

        try:
            await self._start_compositor_enforcement(session, exit_gate_only=False)
        except Exception as exc:
            logger.exception("Fallo activando enforcement en compositor; revirtiendo a IDLE.")
            try:
                self.state_machine.abort_emergency(f"Error al iniciar compositor: {exc}")
            except StateTransitionError:
                pass
            return IPCResponse(
                ok=False,
                error=f"No se pudo activar el bloqueo en el compositor: {exc}",
                error_code="COMPOSITOR_ERROR",
                request_id=req.request_id,
            )

        await self._sync_guard_session(session, force=True)
        self._active_challenge = None
        self._offline_exit_challenge = None
        self._max_attempts_challenge = None
        self._notify_debounce.clear()
        if self._scheduler_enabled:
            self.scheduler.notify_session_started()
        self._schedule_notify(
            "sentinel",
            (
                f"🔒 Sesión iniciada ({profile.name} — {format_duration(duration_seconds)}): "
                f"{task_description}. Apps permitidas activas."
            ),
            urgency="normal",
        )

        return IPCResponse(
            ok=True,
            data={"session": session.to_dict()},
            request_id=req.request_id,
        )

    async def _handle_profiles_list(self, req: IPCRequest) -> IPCResponse:
        profiles = [prof.to_dict() for prof in self.config.profiles.values()]
        return IPCResponse(
            ok=True,
            data={"profiles": profiles},
            request_id=req.request_id,
        )

    async def _handle_profiles_show(self, req: IPCRequest) -> IPCResponse:
        name = str(req.params.get("name") or "").strip()
        if not name:
            return IPCResponse(
                ok=False,
                error="Falta el parámetro 'name'.",
                error_code="INVALID_PARAMS",
                request_id=req.request_id,
            )
        try:
            profile = self.config.get_profile(name)
        except ConfigError as exc:
            return IPCResponse(
                ok=False,
                error=str(exc),
                error_code="UNKNOWN_PROFILE",
                request_id=req.request_id,
            )
        return IPCResponse(
            ok=True,
            data={"profile": profile.to_dict()},
            request_id=req.request_id,
        )

    async def _handle_detect_window(self, req: IPCRequest) -> IPCResponse:
        raw_delay = req.params.get("delay_seconds", 3.0)
        try:
            if isinstance(raw_delay, bool):
                raise ValueError("delay_seconds no puede ser booleano.")
            delay_seconds = float(raw_delay)
            if delay_seconds < 0.0 or delay_seconds > 60.0:
                raise ValueError("delay_seconds debe estar entre 0 y 60 segundos.")
        except (TypeError, ValueError) as exc:
            return IPCResponse(
                ok=False,
                error=str(exc),
                error_code="INVALID_PARAMS",
                request_id=req.request_id,
            )

        try:
            window = await self.compositor.detect_active_window(delay_seconds=delay_seconds)
        except Exception as exc:
            return IPCResponse(
                ok=False,
                error=f"No se pudo detectar la ventana activa: {exc}",
                error_code="DETECT_WINDOW_ERROR",
                request_id=req.request_id,
            )

        return IPCResponse(
            ok=True,
            data={"window": window.to_dict()},
            request_id=req.request_id,
        )

    async def _handle_doctor(self, req: IPCRequest) -> IPCResponse:
        checks = await run_doctor_checks(
            self.config,
            compositor=self.compositor,
            socket_path=self.socket_path,
        )
        all_ok = all(check.ok for check in checks if check.required)
        return IPCResponse(
            ok=True,
            data={
                "checks": [check.to_dict() for check in checks],
                "all_ok": all_ok,
                "compositor": str(self.compositor.kind),
            },
            request_id=req.request_id,
        )

    async def _handle_emergency_evaluate(self, req: IPCRequest) -> IPCResponse:
        if self.state_machine.session.state == SessionState.IDLE:
            return IPCResponse(
                ok=False,
                error="No hay ninguna sesión activa.",
                error_code="NO_ACTIVE_SESSION",
                request_id=req.request_id,
            )

        origin_session_id = self.state_machine.session.session_id
        reason = str(req.params.get("reason") or "").strip()
        if len(reason) < 3:
            return IPCResponse(
                ok=False,
                error="Debes indicar un motivo real de emergencia (mínimo 3 caracteres).",
                error_code="INVALID_REASON",
                request_id=req.request_id,
            )

        fallback_reason_msg: str
        if self._ai_emergency_evaluator is not None:
            ai_timeout = float(self.config.emergency.ai_timeout_sec)
            try:
                approved, ai_message = await asyncio.wait_for(
                    self._ai_emergency_evaluator(reason),
                    timeout=ai_timeout,
                )
            except TimeoutError:
                logger.warning(
                    "Evaluación IA de emergencia excedió %.1fs; activando respaldo local.",
                    ai_timeout,
                )
                fallback_reason_msg = (
                    f"La evaluación por IA superó el límite de {self.config.emergency.ai_timeout_sec}s. "
                    f"Se activó el respaldo local ({self.config.emergency.fallback_wait_sec}s + confirmación)."
                )
            except Exception as exc:
                logger.warning("Error en evaluador IA de emergencia (%s); activando respaldo local.", exc)
                fallback_reason_msg = (
                    f"No se pudo contactar con la IA ({exc}). "
                    f"Se activó el respaldo local ({self.config.emergency.fallback_wait_sec}s + confirmación)."
                )
            else:
                current_session = self.state_machine.session
                if (
                    current_session.state == SessionState.IDLE
                    or current_session.session_id != origin_session_id
                ):
                    return IPCResponse(
                        ok=False,
                        error="No hay ninguna sesión activa.",
                        error_code="NO_ACTIVE_SESSION",
                        request_id=req.request_id,
                    )
                if approved:
                    self._active_challenge = None
                    self._offline_exit_challenge = None
                    self._max_attempts_challenge = None
                    session = self.state_machine.abort_emergency(reason)
                    await self._stop_compositor_enforcement()
                    await self._sync_guard_end(session)
                    self._safe_purge_shm()
                    self._schedule_notify(
                        "sentinel",
                        "🔓 Emergencia aprobada. Sesión abortada y aplicaciones restauradas.",
                        urgency="normal",
                    )
                    return IPCResponse(
                        ok=True,
                        data={
                            "unlocked": True,
                            "ai_approved": True,
                            "fallback_required": False,
                            "fallback_wait_sec": 0,
                            "token": None,
                            "message": ai_message or "Motivo aprobado por IA. Sesión desbloqueada.",
                            "session": session.to_dict(),
                        },
                        request_id=req.request_id,
                    )
                return IPCResponse(
                    ok=False,
                    error=ai_message or "El motivo de emergencia fue rechazado por la IA.",
                    error_code="REASON_REJECTED",
                    request_id=req.request_id,
                )
        else:
            fallback_reason_msg = (
                "Evaluador IA no activo (modo local Fase 1). "
                f"Espera {self.config.emergency.fallback_wait_sec}s y confirma para desbloquear."
            )

        current_session = self.state_machine.session
        if (
            current_session.state == SessionState.IDLE
            or current_session.session_id != origin_session_id
        ):
            return IPCResponse(
                ok=False,
                error="No hay ninguna sesión activa.",
                error_code="NO_ACTIVE_SESSION",
                request_id=req.request_id,
            )

        # Respaldo Anti-Brick D-16: espera corta configurable + confirmación simple.
        wait_sec = int(self.config.emergency.fallback_wait_sec)
        now = self._clock_monotonic()
        token = secrets.token_urlsafe(18)
        self._active_challenge = EmergencyChallenge(
            token=token,
            reason=reason,
            fallback_wait_sec=wait_sec,
            issued_at_monotonic=now,
            ready_at_monotonic=now + float(wait_sec),
            expires_at_monotonic=now + float(wait_sec) + _EMERGENCY_TOKEN_EXTRA_TTL_SECONDS,
        )

        return IPCResponse(
            ok=True,
            data={
                "unlocked": False,
                "ai_approved": False,
                "fallback_required": True,
                "fallback_wait_sec": wait_sec,
                "token": token,
                "message": fallback_reason_msg,
                "session": self.state_machine.session.to_dict(),
            },
            request_id=req.request_id,
        )

    async def _handle_emergency_confirm(self, req: IPCRequest) -> IPCResponse:
        if self.state_machine.session.state == SessionState.IDLE:
            return IPCResponse(
                ok=False,
                error="No hay ninguna sesión activa.",
                error_code="NO_ACTIVE_SESSION",
                request_id=req.request_id,
            )

        confirmed = bool(req.params.get("confirmed", False))
        token = str(req.params.get("token") or "")

        if not confirmed:
            if self._active_challenge is not None and (
                not token or hmac.compare_digest(self._active_challenge.token, token)
            ):
                self._active_challenge = None
            return IPCResponse(
                ok=True,
                data={
                    "unlocked": False,
                    "cancelled": True,
                    "session": self.state_machine.session.to_dict(),
                },
                request_id=req.request_id,
            )

        challenge = self._active_challenge
        if challenge is None or not token or not hmac.compare_digest(challenge.token, token):
            return IPCResponse(
                ok=False,
                error="Token de reto de emergencia inválido o inexistente.",
                error_code="INVALID_TOKEN",
                request_id=req.request_id,
            )

        now = self._clock_monotonic()
        if now > challenge.expires_at_monotonic:
            self._active_challenge = None
            return IPCResponse(
                ok=False,
                error="El reto de emergencia ha expirado; solicita uno nuevo.",
                error_code="TOKEN_EXPIRED",
                request_id=req.request_id,
            )

        remaining_wait = challenge.ready_at_monotonic - now
        if remaining_wait > _EMERGENCY_WAIT_TOLERANCE_SECONDS:
            return IPCResponse(
                ok=False,
                data={"remaining_wait_sec": round(remaining_wait, 2)},
                error=(
                    f"La espera de seguridad aún no finaliza "
                    f"(faltan {remaining_wait:.1f}s)."
                ),
                error_code="WAIT_INCOMPLETE",
                request_id=req.request_id,
            )

        override_reason = str(req.params.get("reason") or "").strip()
        final_reason = override_reason or challenge.reason
        self._active_challenge = None
        self._offline_exit_challenge = None
        self._max_attempts_challenge = None

        session = self.state_machine.abort_emergency(final_reason)
        await self._stop_compositor_enforcement()
        await self._sync_guard_end(session)
        self._safe_purge_shm()
        self._schedule_notify(
            "sentinel",
            "🔓 Sesión abortada por emergencia. Todas las aplicaciones han sido restauradas.",
            urgency="normal",
        )

        return IPCResponse(
            ok=True,
            data={
                "unlocked": True,
                "cancelled": False,
                "session": session.to_dict(),
            },
            request_id=req.request_id,
        )

    async def _handle_logs(self, req: IPCRequest) -> IPCResponse:
        raw_session_id = req.params.get("session_id")
        session_id = (
            str(raw_session_id).strip()
            if raw_session_id is not None and str(raw_session_id).strip()
            else None
        )
        raw_limit = req.params.get("limit", 100)
        if raw_limit is None:
            limit = 100
        else:
            if isinstance(raw_limit, bool) or not isinstance(raw_limit, int) or raw_limit < 0:
                return IPCResponse(
                    ok=False,
                    error="El parámetro 'limit' debe ser un entero >= 0.",
                    error_code="INVALID_PARAMS",
                    request_id=req.request_id,
                )
            limit = raw_limit

        resolved_id, entries = self.state_machine.read_session_logs(
            session_id,
            limit=limit,
        )
        return IPCResponse(
            ok=True,
            data={
                "session_id": resolved_id,
                "entries": entries,
            },
            request_id=req.request_id,
        )

    async def _handle_history(self, req: IPCRequest) -> IPCResponse:
        raw_limit = req.params.get("limit", 30)
        if raw_limit is None:
            limit = 30
        else:
            if isinstance(raw_limit, bool) or not isinstance(raw_limit, int) or raw_limit < 0:
                return IPCResponse(
                    ok=False,
                    error="El parámetro 'limit' debe ser un entero >= 0.",
                    error_code="INVALID_PARAMS",
                    request_id=req.request_id,
                )
            limit = raw_limit

        history_data = self.state_machine.read_session_history(limit=limit)
        return IPCResponse(
            ok=True,
            data=history_data,
            request_id=req.request_id,
        )

    # ------------------------------------------------------------------
    # Fase 3: Puerta de Salida (Exit Gate — D-13, PLAN.md §4, §6.3)
    # ------------------------------------------------------------------

    def _prune_expired_exit_challenges(self, now: float) -> None:
        if (
            self._offline_exit_challenge is not None
            and now > self._offline_exit_challenge.expires_at_monotonic
        ):
            self._offline_exit_challenge = None
        if (
            self._max_attempts_challenge is not None
            and now > self._max_attempts_challenge.expires_at_monotonic
        ):
            self._max_attempts_challenge = None

    def _clear_exit_gate_challenges(self) -> None:
        self._offline_exit_challenge = None
        self._max_attempts_challenge = None

    def _ensure_exit_challenge(
        self,
        *,
        mode: str,
        cooldown_sec: int,
    ) -> ExitGateChallenge:
        now = self._clock_monotonic()
        existing = (
            self._offline_exit_challenge
            if mode == "offline"
            else self._max_attempts_challenge
        )
        if existing is not None and now <= existing.expires_at_monotonic:
            return existing

        wait_sec = max(0, int(cooldown_sec))
        challenge = ExitGateChallenge(
            mode=mode,
            token=secrets.token_urlsafe(18),
            cooldown_sec=wait_sec,
            issued_at_monotonic=now,
            ready_at_monotonic=now + float(wait_sec),
            expires_at_monotonic=now + float(wait_sec) + _EXIT_GATE_TOKEN_EXTRA_TTL_SECONDS,
        )
        if mode == "offline":
            self._offline_exit_challenge = challenge
        else:
            self._max_attempts_challenge = challenge
        return challenge

    async def _launch_exit_gate_ui(self) -> bool:
        """Lanza la ventana PyQt6 de Puerta de Salida sin bloquear el event loop."""
        if not self._launch_ui_enabled:
            return False

        if self._ui_launcher is not None:
            try:
                result = self._ui_launcher()
                if inspect.isawaitable(result):
                    result = await result
                return bool(result)
            except Exception as exc:
                logger.warning("Error ejecutando ui_launcher de Exit Gate: %s", exc)
                return False

        if self._ui_process is not None and self._ui_process.returncode is None:
            return True

        try:
            self._ui_process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "sentinel.ui.exit_gate",
                "--socket",
                str(self.socket_path),
                start_new_session=True,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            return True
        except OSError as exc:
            logger.warning(
                "No se pudo lanzar sentinel.ui.exit_gate (%s); usa `sentinel unlock --cli`.",
                exc,
            )
            return False

    async def _handle_exit_gate_status(self, req: IPCRequest) -> IPCResponse:
        now = self._clock_monotonic()
        self._prune_expired_exit_challenges(now)

        session = self.state_machine.session
        locked = session.state == SessionState.LOCKED_PENDING_EXPLANATION
        offline_ch = self._offline_exit_challenge
        max_ch = self._max_attempts_challenge

        offline_rem = (
            max(0.0, offline_ch.ready_at_monotonic - now) if offline_ch is not None else 0.0
        )
        max_rem = (
            max(0.0, max_ch.ready_at_monotonic - now) if max_ch is not None else 0.0
        )

        return IPCResponse(
            ok=True,
            data={
                "locked": locked,
                "session": session.to_dict(),
                "summary": self.state_machine.get_exit_gate_summary(),
                "attempts": session.exit_attempts,
                "max_ai_attempts": self.config.exit_gate.max_ai_attempts,
                "conversation": [dict(item) for item in session.exit_conversation],
                "offline_mode_active": bool(offline_ch is not None),
                "offline_min_chars": self.config.exit_gate.offline_min_chars,
                "offline_min_unique_words": self.config.exit_gate.offline_min_unique_words,
                "offline_cooldown_sec": self.config.exit_gate.offline_cooldown_sec,
                "offline_token": offline_ch.token if offline_ch is not None else None,
                "offline_remaining_wait_sec": round(offline_rem, 2),
                "max_attempts_ready": bool(max_ch is not None),
                "max_attempts_cooldown_sec": self.config.exit_gate.max_attempts_cooldown_sec,
                "max_attempts_token": max_ch.token if max_ch is not None else None,
                "max_attempts_remaining_wait_sec": round(max_rem, 2),
            },
            request_id=req.request_id,
        )

    async def _handle_exit_gate_submit(self, req: IPCRequest) -> IPCResponse:
        async with self._exit_gate_lock:
            return await self._handle_exit_gate_submit_locked(req)

    async def _handle_exit_gate_submit_locked(self, req: IPCRequest) -> IPCResponse:
        session = self.state_machine.session
        if session.state != SessionState.LOCKED_PENDING_EXPLANATION:
            return IPCResponse(
                ok=False,
                error=f"La sesión no está esperando validación de salida (estado: {session.state}).",
                error_code="NOT_LOCKED",
                request_id=req.request_id,
            )

        explanation = str(req.params.get("explanation") or "").strip()
        if not explanation:
            return IPCResponse(
                ok=False,
                error="Debes escribir una explicación sobre lo que trabajaste en esta sesión.",
                error_code="INVALID_EXPLANATION",
                request_id=req.request_id,
            )

        origin_session_id = session.session_id
        timeline = self.state_machine.get_supervision_timeline()
        conversation_history = [dict(item) for item in session.exit_conversation]
        attempt_number = session.exit_attempts + 1
        max_attempts = int(self.config.exit_gate.max_ai_attempts)
        total_budget = max(0.5, float(self.config.exit_gate.ai_timeout_sec))

        loop = asyncio.get_running_loop()
        deadline = loop.time() + total_budget
        evaluation: ExitGateEvaluation | None = None
        fallback_reason: str | None = None

        try:
            if self._owns_vision_supervisor:
                rem_key = deadline - loop.time()
                if rem_key <= 0:
                    raise TimeoutError("Tiempo agotado antes de consultar la API key de Gemini.")
                try:
                    api_key = await asyncio.wait_for(
                        asyncio.to_thread(load_api_key),
                        timeout=rem_key,
                    )
                except SecretStorageError as exc:
                    raise AIAuthError(f"No se pudo acceder a la API key de Gemini: {exc}") from exc
                if not api_key:
                    raise AIAuthError("No hay API Key de Gemini configurada.")

            for try_idx in range(2):
                rem = deadline - loop.time()
                if rem <= 0:
                    raise TimeoutError(
                        f"La evaluación IA superó el límite de {self.config.exit_gate.ai_timeout_sec}s."
                    )
                attempt_timeout = (
                    min(rem, max(0.25, total_budget * 0.6))
                    if try_idx == 0
                    else rem
                )
                try:
                    evaluation = await asyncio.wait_for(
                        self.vision_supervisor.evaluate_exit_explanation(
                            task_description=session.task_description,
                            profile_name=session.profile_name,
                            planned_duration_seconds=session.planned_duration_seconds,
                            activity_timeline=timeline,
                            explanation=explanation,
                            conversation_history=conversation_history,
                            attempt_number=attempt_number,
                            max_attempts=max_attempts,
                        ),
                        timeout=attempt_timeout,
                    )
                    break
                except (AITransientError, TimeoutError) as exc:
                    if (
                        self.state_machine.session.session_id != origin_session_id
                        or self.state_machine.session.state != SessionState.LOCKED_PENDING_EXPLANATION
                    ):
                        break
                    if try_idx == 0 and (deadline - loop.time()) > 0.05:
                        logger.warning(
                            "Fallo transitorio en evaluación de Puerta de Salida (%s); reintentando 1 vez.",
                            exc,
                        )
                        continue
                    raise
        except (AIAuthError, NotImplementedError, AISupervisorError, TimeoutError) as exc:
            logger.warning(
                "Evaluación IA de Puerta de Salida no disponible (%s); activando Modo Offline.",
                exc,
            )
            fallback_reason = str(exc)

        current_session = self.state_machine.session
        if (
            current_session.session_id != origin_session_id
            or current_session.state != SessionState.LOCKED_PENDING_EXPLANATION
        ):
            return IPCResponse(
                ok=False,
                error="La sesión ya no está pendiente de desbloqueo.",
                error_code="NOT_LOCKED",
                request_id=req.request_id,
            )
        session = current_session

        if evaluation is None:
            challenge = self._ensure_exit_challenge(
                mode="offline",
                cooldown_sec=self.config.exit_gate.offline_cooldown_sec,
            )
            msg = (
                f"No se pudo validar con la IA ({fallback_reason or 'error desconocido'}). "
                f"Modo Validación Offline activado: escribe al menos "
                f"{self.config.exit_gate.offline_min_chars} caracteres "
                f"({self.config.exit_gate.offline_min_unique_words} palabras distintas) "
                f"y espera {self.config.exit_gate.offline_cooldown_sec}s."
            )
            return IPCResponse(
                ok=True,
                data={
                    "unlocked": False,
                    "decision": "OFFLINE_FALLBACK",
                    "message": msg,
                    "contradiction_detected": False,
                    "outcome": None,
                    "attempts": session.exit_attempts,
                    "max_ai_attempts": max_attempts,
                    "offline_mode_active": True,
                    "offline_min_chars": self.config.exit_gate.offline_min_chars,
                    "offline_min_unique_words": self.config.exit_gate.offline_min_unique_words,
                    "offline_cooldown_sec": self.config.exit_gate.offline_cooldown_sec,
                    "max_attempts_ready": bool(self._max_attempts_challenge is not None),
                    "max_attempts_cooldown_sec": self.config.exit_gate.max_attempts_cooldown_sec,
                    "token": challenge.token,
                    "conversation": [dict(item) for item in session.exit_conversation],
                    "session": session.to_dict(),
                },
                request_id=req.request_id,
            )

        if evaluation.decision == ExitGateDecision.APPROVE:
            approve_msg = evaluation.message or "Explicación aprobada. Sesión completada."
            attempts = self.state_machine.record_exit_attempt(
                explanation,
                approve_msg,
                increment_attempt=True,
                contradiction_detected=False,
            )
            completed_session = self.state_machine.approve_exit_explanation(
                SessionOutcome.COMPLETED,
                explanation=explanation,
            )
            await self._stop_compositor_enforcement()
            await self._sync_guard_end(completed_session)
            self._safe_purge_shm()
            self._active_challenge = None
            self._clear_exit_gate_challenges()
            self._schedule_notify(
                "sentinel",
                "✅ Puerta de Salida validada. ¡Sesión completada y aplicaciones desbloqueadas!",
                urgency="normal",
            )
            return IPCResponse(
                ok=True,
                data={
                    "unlocked": True,
                    "decision": str(ExitGateDecision.APPROVE),
                    "message": approve_msg,
                    "contradiction_detected": False,
                    "outcome": str(SessionOutcome.COMPLETED),
                    "attempts": attempts,
                    "max_ai_attempts": max_attempts,
                    "offline_mode_active": False,
                    "offline_min_chars": self.config.exit_gate.offline_min_chars,
                    "offline_min_unique_words": self.config.exit_gate.offline_min_unique_words,
                    "offline_cooldown_sec": self.config.exit_gate.offline_cooldown_sec,
                    "max_attempts_ready": False,
                    "max_attempts_cooldown_sec": self.config.exit_gate.max_attempts_cooldown_sec,
                    "token": None,
                    "conversation": [dict(item) for item in completed_session.exit_conversation],
                    "session": completed_session.to_dict(),
                },
                request_id=req.request_id,
            )

        # ASK_FOLLOWUP
        followup_msg = (
            evaluation.message
            or "Por favor, aporta un poco más de detalle sobre lo que trabajaste en esta sesión."
        )
        attempts = self.state_machine.record_exit_attempt(
            explanation,
            followup_msg,
            increment_attempt=True,
            contradiction_detected=evaluation.contradiction_detected,
        )

        token: str | None = None
        if attempts >= max_attempts:
            current_check = is_substantive_third_attempt(explanation)
            combined_user_text = " ".join(
                str(turn.get("content") or "")
                for turn in self.state_machine.session.exit_conversation
                if turn.get("role") == "user"
            )
            combined_check = (
                current_check
                if current_check.valid
                else is_substantive_third_attempt(combined_user_text)
            )
            if combined_check.valid:
                challenge = self._ensure_exit_challenge(
                    mode="max_attempts",
                    cooldown_sec=self.config.exit_gate.max_attempts_cooldown_sec,
                )
                token = challenge.token

        if token is None and self._max_attempts_challenge is not None:
            now = self._clock_monotonic()
            self._prune_expired_exit_challenges(now)
            if self._max_attempts_challenge is not None:
                token = self._max_attempts_challenge.token

        return IPCResponse(
            ok=True,
            data={
                "unlocked": False,
                "decision": str(ExitGateDecision.ASK_FOLLOWUP),
                "message": followup_msg,
                "contradiction_detected": bool(evaluation.contradiction_detected),
                "outcome": None,
                "attempts": attempts,
                "max_ai_attempts": max_attempts,
                "offline_mode_active": bool(self._offline_exit_challenge is not None),
                "offline_min_chars": self.config.exit_gate.offline_min_chars,
                "offline_min_unique_words": self.config.exit_gate.offline_min_unique_words,
                "offline_cooldown_sec": self.config.exit_gate.offline_cooldown_sec,
                "max_attempts_ready": bool(self._max_attempts_challenge is not None),
                "max_attempts_cooldown_sec": self.config.exit_gate.max_attempts_cooldown_sec,
                "token": token,
                "conversation": [dict(item) for item in self.state_machine.session.exit_conversation],
                "session": self.state_machine.session.to_dict(),
            },
            request_id=req.request_id,
        )

    async def _handle_exit_gate_offline_unlock(self, req: IPCRequest) -> IPCResponse:
        session = self.state_machine.session
        if session.state != SessionState.LOCKED_PENDING_EXPLANATION:
            return IPCResponse(
                ok=False,
                error=f"La sesión no está esperando validación de salida (estado: {session.state}).",
                error_code="NOT_LOCKED",
                request_id=req.request_id,
            )

        explanation = str(req.params.get("explanation") or "").strip()
        token = str(req.params.get("token") or "")

        validation = validate_offline_explanation(
            explanation,
            min_chars=self.config.exit_gate.offline_min_chars,
            min_unique_words=self.config.exit_gate.offline_min_unique_words,
        )
        if not validation.valid:
            return IPCResponse(
                ok=False,
                data={"validation": validation.to_dict()},
                error=validation.reason,
                error_code="OFFLINE_VALIDATION_FAILED",
                request_id=req.request_id,
            )

        challenge = self._offline_exit_challenge
        if challenge is None or not token or not hmac.compare_digest(challenge.token, token):
            return IPCResponse(
                ok=False,
                error="Token de desbloqueo offline inválido o inexistente.",
                error_code="INVALID_TOKEN",
                request_id=req.request_id,
            )

        now = self._clock_monotonic()
        if now > challenge.expires_at_monotonic:
            self._offline_exit_challenge = None
            return IPCResponse(
                ok=False,
                error="El token de desbloqueo offline ha expirado; solicita uno nuevo.",
                error_code="TOKEN_EXPIRED",
                request_id=req.request_id,
            )

        remaining_wait = challenge.ready_at_monotonic - now
        if remaining_wait > _EMERGENCY_WAIT_TOLERANCE_SECONDS:
            return IPCResponse(
                ok=False,
                data={"remaining_wait_sec": round(remaining_wait, 2)},
                error=(
                    f"El temporizador de reflexión offline aún no finaliza "
                    f"(faltan {remaining_wait:.1f}s)."
                ),
                error_code="WAIT_INCOMPLETE",
                request_id=req.request_id,
            )

        unlocked_session = self.state_machine.approve_exit_explanation(
            SessionOutcome.UNLOCKED_OFFLINE_FALLBACK,
            explanation=explanation,
        )
        await self._stop_compositor_enforcement()
        await self._sync_guard_end(unlocked_session)
        self._safe_purge_shm()
        self._active_challenge = None
        self._clear_exit_gate_challenges()
        self._schedule_notify(
            "sentinel",
            "✅ Sesión desbloqueada en Modo Validación Offline.",
            urgency="normal",
        )

        return IPCResponse(
            ok=True,
            data={
                "unlocked": True,
                "outcome": str(SessionOutcome.UNLOCKED_OFFLINE_FALLBACK),
                "session": unlocked_session.to_dict(),
            },
            request_id=req.request_id,
        )

    async def _handle_exit_gate_force_unlock(self, req: IPCRequest) -> IPCResponse:
        session = self.state_machine.session
        if session.state != SessionState.LOCKED_PENDING_EXPLANATION:
            return IPCResponse(
                ok=False,
                error=f"La sesión no está esperando validación de salida (estado: {session.state}).",
                error_code="NOT_LOCKED",
                request_id=req.request_id,
            )

        if session.exit_attempts < self.config.exit_gate.max_ai_attempts:
            return IPCResponse(
                ok=False,
                error=(
                    f"Aún no se alcanzó el máximo de {self.config.exit_gate.max_ai_attempts} "
                    f"intentos con IA (actual: {session.exit_attempts})."
                ),
                error_code="MAX_ATTEMPTS_NOT_REACHED",
                request_id=req.request_id,
            )

        explanation = str(req.params.get("explanation") or "").strip()
        token = str(req.params.get("token") or "")

        validation = is_substantive_third_attempt(explanation)
        final_explanation = explanation
        if not validation.valid:
            user_turns = [
                str(turn.get("content") or "").strip()
                for turn in session.exit_conversation
                if turn.get("role") == "user" and str(turn.get("content") or "").strip()
            ]
            if explanation and (not user_turns or user_turns[-1] != explanation):
                user_turns.append(explanation)
            combined_text = " ".join(user_turns).strip()
            combined_validation = is_substantive_third_attempt(combined_text)
            if combined_validation.valid:
                validation = combined_validation
                final_explanation = combined_text
            else:
                return IPCResponse(
                    ok=False,
                    data={"validation": validation.to_dict()},
                    error=validation.reason,
                    error_code="INSUFFICIENT_EXPLANATION",
                    request_id=req.request_id,
                )

        challenge = self._max_attempts_challenge
        if challenge is None or not token or not hmac.compare_digest(challenge.token, token):
            return IPCResponse(
                ok=False,
                error="Token de desbloqueo por reflexión forzada inválido o inexistente.",
                error_code="INVALID_TOKEN",
                request_id=req.request_id,
            )

        now = self._clock_monotonic()
        if now > challenge.expires_at_monotonic:
            self._max_attempts_challenge = None
            return IPCResponse(
                ok=False,
                error="El token de reflexión forzada ha expirado; envía un nuevo intento.",
                error_code="TOKEN_EXPIRED",
                request_id=req.request_id,
            )

        remaining_wait = challenge.ready_at_monotonic - now
        if remaining_wait > _EMERGENCY_WAIT_TOLERANCE_SECONDS:
            return IPCResponse(
                ok=False,
                data={"remaining_wait_sec": round(remaining_wait, 2)},
                error=(
                    f"El cooldown de reflexión forzada aún no finaliza "
                    f"(faltan {remaining_wait:.1f}s)."
                ),
                error_code="WAIT_INCOMPLETE",
                request_id=req.request_id,
            )

        unlocked_session = self.state_machine.approve_exit_explanation(
            SessionOutcome.UNLOCKED_MAX_ATTEMPTS,
            explanation=final_explanation,
        )
        await self._stop_compositor_enforcement()
        await self._sync_guard_end(unlocked_session)
        self._safe_purge_shm()
        self._active_challenge = None
        self._clear_exit_gate_challenges()
        self._schedule_notify(
            "sentinel",
            "✅ Sesión desbloqueada por Reflexión Forzada tras agotar intentos IA.",
            urgency="normal",
        )

        return IPCResponse(
            ok=True,
            data={
                "unlocked": True,
                "outcome": str(SessionOutcome.UNLOCKED_MAX_ATTEMPTS),
                "session": unlocked_session.to_dict(),
            },
            request_id=req.request_id,
        )

    # ------------------------------------------------------------------
    # Ticker, Compositor, Energía y Notificaciones Asíncronas
    # ------------------------------------------------------------------

    async def _ticker_loop(self) -> None:
        while self._running:
            await asyncio.sleep(self._tick_interval_sec)
            if not self._running:
                break
            try:
                await self._run_tick()
            except Exception:
                logger.exception("Error inesperado en tick del temporizador.")

    async def _run_tick(self) -> list[str]:
        session, events = self.state_machine.tick()
        for event in events:
            if event == "five_min_warning":
                self._schedule_notify(
                    "sentinel",
                    "⏳ Quedan 5 minutos. Ve preparando el cierre para explicar tu avance.",
                    urgency="normal",
                )
            elif event == "session_completed":
                self._active_challenge = None
                self._clear_exit_gate_challenges()
                await self._stop_compositor_enforcement()
                await self._sync_guard_end(session)
                self._safe_purge_shm()
                self._schedule_notify(
                    "sentinel",
                    "✅ ¡Sesión completada! Todas las aplicaciones han sido desbloqueadas.",
                    urgency="normal",
                )
            elif event == "dev_timeout_expired":
                self._active_challenge = None
                self._clear_exit_gate_challenges()
                await self._stop_compositor_enforcement()
                await self._sync_guard_end(session)
                self._safe_purge_shm()
                self._schedule_notify(
                    "sentinel",
                    "⏱️ Techo de seguridad (--dev-timeout) alcanzado. Sesión desbloqueada.",
                    urgency="normal",
                )
            elif event == "timer_expired_locked":
                self._clear_exit_gate_challenges()
                await self._start_compositor_enforcement(session, exit_gate_only=True)
                await self._sync_guard_session(session, force=True)
                self._schedule_notify(
                    "sentinel",
                    "🔒 Tiempo cumplido. Completa la Puerta de Salida para desbloquear.",
                    urgency="critical",
                )
                await self._launch_exit_gate_ui()
        if session.is_enforcing:
            await self._sync_guard_session(session)
        return events

    async def _start_compositor_enforcement(
        self,
        session: SessionRecord,
        *,
        exit_gate_only: bool = False,
    ) -> None:
        await self.compositor.start_enforcement(
            list(session.allowed_apps),
            exit_gate_only=exit_gate_only,
            insistence_threshold=self.config.penalties.insistence_close_threshold,
            insistence_window_sec=self.config.penalties.insistence_window_sec,
        )

    async def _stop_compositor_enforcement(self) -> None:
        try:
            await self.compositor.stop_enforcement()
        except Exception:
            logger.exception("Error deteniendo enforcement en el compositor.")

    def _on_power_state_changed(self, paused: bool, reason: str) -> None:
        if paused:
            if self.state_machine.pause_system(reason):
                logger.info("Reloj pausado por evento del sistema (%s).", reason)
        else:
            if self.state_machine.resume_system():
                logger.info("Reloj reanudado tras desbloqueo/despertar.")
                if self._scheduler_enabled:
                    self.scheduler.notify_system_resumed()

    def _on_window_blocked(self, event: WindowBlockEvent) -> None:
        self.state_machine.record_blocked_attempt()

        app_name = event.display_name()
        app_key = normalize_app_id(app_name)
        now = self._clock_monotonic()
        last_sent = self._notify_debounce.get(app_key, -1e9)
        if now - last_sent < _NOTIFY_DEBOUNCE_SECONDS:
            return
        self._notify_debounce[app_key] = now

        remaining = format_duration(self.state_machine.session.remaining_work_seconds)
        if event.action == BlockAction.CLOSED_INSISTENCE:
            body = f"🚫 {app_name} cerrado limpiamente por insistencia. Restan {remaining}."
        else:
            body = f"🚫 {app_name} bloqueado durante la sesión. Restan {remaining}."
        self._schedule_notify("sentinel", body, urgency="normal")

    def _schedule_notify(self, title: str, body: str, *, urgency: str = "normal") -> None:
        if not self._notify_enabled:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(self.send_notification(title, body, urgency=urgency))
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def send_notification(
        self,
        title: str,
        body: str,
        *,
        urgency: str = "normal",
    ) -> bool:
        """Envía una notificación de escritorio usando `notify-send` sin bloquear el event loop."""
        if not self._notify_enabled:
            return False
        try:
            proc = await asyncio.create_subprocess_exec(
                "notify-send",
                "-a",
                "sentinel",
                "-u",
                urgency,
                title,
                body,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except FileNotFoundError:
            if not self._notify_missing_logged:
                self._notify_missing_logged = True
                logger.debug("notify-send no está instalado; omitiendo notificaciones de escritorio.")
            return False
        except OSError as exc:
            logger.debug("No se pudo ejecutar notify-send: %s", exc)
            return False

        try:
            await asyncio.wait_for(proc.wait(), timeout=3.0)
            return proc.returncode == 0
        except TimeoutError:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), timeout=1.0)
            except (ProcessLookupError, TimeoutError):
                pass
            return False


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentineld",
        description="Demonio de sesión Wayland para sentinel (IPC Unix Socket + KWin 6 / Hyprland).",
    )
    parser.add_argument(
        "--socket",
        type=Path,
        default=None,
        help="Ruta personalizada al Unix Domain Socket (por defecto $XDG_RUNTIME_DIR/sentinel.sock).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Ruta personalizada a config.toml.",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default="INFO",
        help="Nivel de logging del demonio (por defecto INFO).",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """Punto de entrada CLI de `sentineld`."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        logger.error("Error cargando configuración: %s", exc)
        sys.exit(2)

    daemon = SentinelDaemon(config=config, socket_path=args.socket)
    try:
        asyncio.run(daemon.serve_forever())
    except KeyboardInterrupt:
        pass
    except RuntimeError as exc:
        logger.error("%s", exc)
        sys.exit(1)


if __name__ == "__main__":
    main()

