"""Planificador del Supervisor IA con Jitter impredecible, mini-ráfagas y strikes (PLAN.md §3.1-§3.5, §6.3, §7.3, D-08, D-12)."""

from __future__ import annotations

import asyncio
import inspect
import logging
import random
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from sentinel.ai import (
    AIAuthError,
    AISchemaError,
    AISupervisorError,
    AITransientError,
    VisionSupervisor,
)
from sentinel.capture import (
    CaptureError,
    EphemeralCaptureBatch,
    ScreenCaptureBackend,
)
from sentinel.compositors.base import CompositorAdapter
from sentinel.config import AppConfig, ConfigError
from sentinel.daemon.state_machine import SessionStateMachine
from sentinel.models import (
    CapturedFrame,
    SessionState,
    SupervisionLogEntry,
    SupervisionVerdict,
    SupervisorEvaluation,
    WindowInfo,
    is_browser_app,
    is_system_immutable_app,
)

logger = logging.getLogger(__name__)

NotifyCallback = Callable[[str, str, str], Any]

_POST_WARNING_SHORT_RECHECK_PROB = 0.15
_POST_WARNING_SHORT_MIN_SEC = 75.0
_POST_WARNING_SHORT_MAX_SEC = 130.0
_UNCERTAIN_MIN_SEC = 45.0
_UNCERTAIN_MAX_SEC = 75.0
_OFF_TASK_RECOVERY_MIN_SEC = 60.0
_OFF_TASK_RECOVERY_MAX_SEC = 90.0
_IDLE_POLL_SECONDS = 2.0

_SKIPPED_OFFLINE_SUMMARY = (
    "Chequeo omitido sin penalización (sin conexión, cuota 429 o API no disponible)."
)


class SupervisorScheduler:
    """Ejecuta mini-ráfagas aleatorias en `/dev/shm` y aplica strikes graduales (D-12)."""

    def __init__(
        self,
        *,
        config: AppConfig,
        state_machine: SessionStateMachine,
        compositor: CompositorAdapter,
        capture_backend: ScreenCaptureBackend,
        vision_supervisor: VisionSupervisor,
        notify_cb: NotifyCallback | None = None,
        rng: random.Random | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        retry_delay_sec: float = 10.0,
        shm_dir: Path | None = None,
        strict_tmpfs: bool = True,
    ) -> None:
        self.config: AppConfig = config
        self.state_machine: SessionStateMachine = state_machine
        self.compositor: CompositorAdapter = compositor
        self.capture_backend: ScreenCaptureBackend = capture_backend
        self.vision_supervisor: VisionSupervisor = vision_supervisor
        self._notify_cb: NotifyCallback | None = notify_cb
        self._rng: random.Random = rng if rng is not None else random.Random()
        self._sleep_fn: Callable[[float], Awaitable[None]] = sleep_fn
        self._retry_delay_sec: float = max(0.0, float(retry_delay_sec))
        self._shm_dir: Path | None = shm_dir
        self._strict_tmpfs: bool = bool(strict_tmpfs)

        self._running: bool = False
        self._task: asyncio.Task[None] | None = None
        self._wake_event: asyncio.Event = asyncio.Event()
        self._last_verdict: SupervisionVerdict | None = None
        self._was_paused_off_task: bool = False

    @property
    def is_running(self) -> bool:
        """Indica si el bucle del planificador está activo."""
        return self._running and self._task is not None and not self._task.done()

    # ------------------------------------------------------------------
    # Cálculo de Jitter Impredecible (PLAN.md §3.1 y §3.4)
    # ------------------------------------------------------------------

    def compute_next_delay(
        self,
        verdict: SupervisionVerdict | None,
        *,
        was_paused_off_task: bool = False,
    ) -> float:
        """Calcula el intervalo aleatorio en segundos hasta el próximo chequeo."""
        interval_min = float(self.config.supervisor.interval_min_sec)
        interval_max = float(self.config.supervisor.interval_max_sec)

        if verdict == SupervisionVerdict.UNCERTAIN:
            return self._rng.uniform(_UNCERTAIN_MIN_SEC, _UNCERTAIN_MAX_SEC)

        if verdict == SupervisionVerdict.OFF_TASK or (
            verdict is None
            and self.state_machine.session.state == SessionState.PAUSED_OFF_TASK
        ):
            return self._rng.uniform(_OFF_TASK_RECOVERY_MIN_SEC, _OFF_TASK_RECOVERY_MAX_SEC)

        if verdict == SupervisionVerdict.ON_TASK and was_paused_off_task:
            if self._rng.random() < _POST_WARNING_SHORT_RECHECK_PROB:
                return self._rng.uniform(_POST_WARNING_SHORT_MIN_SEC, _POST_WARNING_SHORT_MAX_SEC)
            return self._rng.uniform(interval_min, interval_max)

        return self._rng.uniform(interval_min, interval_max)

    # ------------------------------------------------------------------
    # Ciclo de Vida en Segundo Plano
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Inicia la tarea de fondo del planificador."""
        if self._running and self._task is not None and not self._task.done():
            return
        self._running = True
        self._wake_event.clear()
        self._task = asyncio.create_task(self._loop(), name="sentinel-supervisor-scheduler")

    async def stop(self) -> None:
        """Detiene limpiamente el bucle en segundo plano."""
        self._running = False
        self._wake_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    def notify_session_started(self) -> None:
        """Despierta el planificador para recalcular jitter al iniciar una sesión."""
        self._last_verdict = None
        self._was_paused_off_task = False
        self._wake_event.set()

    def notify_system_resumed(self) -> None:
        """Recalcula un nuevo jitter al despertar de suspensión o desbloqueo de pantalla (PLAN §7.3)."""
        self._wake_event.set()

    async def _interruptible_sleep(self, delay: float) -> bool:
        """Espera `delay` segundos o hasta recibir una señal en `_wake_event`.

        Devuelve `True` si fue interrumpido por `_wake_event`, `False` si el tiempo expiró.
        """
        if delay <= 0.0:
            return self._wake_event.is_set()

        if self._sleep_fn is asyncio.sleep:
            try:
                await asyncio.wait_for(self._wake_event.wait(), timeout=delay)
                return True
            except TimeoutError:
                return False

        sleep_task = asyncio.create_task(self._sleep_fn(delay))
        wake_task = asyncio.create_task(self._wake_event.wait())
        try:
            done, pending = await asyncio.wait(
                {sleep_task, wake_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            for pending_task in pending:
                pending_task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            return wake_task in done
        except asyncio.CancelledError:
            sleep_task.cancel()
            wake_task.cancel()
            await asyncio.gather(sleep_task, wake_task, return_exceptions=True)
            raise

    async def _loop(self) -> None:
        while self._running:
            self._wake_event.clear()
            state = self.state_machine.session.state
            if not self.config.supervisor.enabled or state not in {
                SessionState.ACTIVE,
                SessionState.PAUSED_OFF_TASK,
            }:
                try:
                    await asyncio.wait_for(self._wake_event.wait(), timeout=_IDLE_POLL_SECONDS)
                except TimeoutError:
                    pass
                continue

            delay = self.compute_next_delay(
                self._last_verdict,
                was_paused_off_task=self._was_paused_off_task,
            )
            self._was_paused_off_task = False
            logger.debug("Próximo chequeo de supervisión programado en %.1fs.", delay)

            interrupted = await self._interruptible_sleep(delay)
            if not self._running:
                break
            if interrupted:
                continue

            pre_state = self.state_machine.session.state
            if not self.config.supervisor.enabled or pre_state not in {
                SessionState.ACTIVE,
                SessionState.PAUSED_OFF_TASK,
            }:
                continue

            try:
                entry = await self.run_single_check()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Error inesperado durante un ciclo del SupervisorScheduler.")
                self._last_verdict = SupervisionVerdict.SKIPPED_OFFLINE
                continue

            if entry is not None:
                self._was_paused_off_task = (
                    pre_state == SessionState.PAUSED_OFF_TASK
                    and entry.verdict == SupervisionVerdict.ON_TASK
                )
                self._last_verdict = entry.verdict

    # ------------------------------------------------------------------
    # Ejecución de Un Chequeo Completo (Núcleo Auditable)
    # ------------------------------------------------------------------

    def _is_supervisable_state(self) -> bool:
        return self.state_machine.session.state in {
            SessionState.ACTIVE,
            SessionState.PAUSED_OFF_TASK,
        }

    def _is_same_supervisable_session(self, origin_session_id: str) -> bool:
        return (
            self.state_machine.session.session_id == origin_session_id
            and self._is_supervisable_state()
        )

    def _resolve_ai_guidelines(self, profile_name: str) -> str:
        if not profile_name:
            return ""
        try:
            return self.config.get_profile(profile_name).ai_guidelines
        except ConfigError:
            return ""

    async def _notify(self, title: str, body: str, urgency: str = "normal") -> None:
        if self._notify_cb is None:
            return
        try:
            result = self._notify_cb(title, body, urgency)
            if inspect.isawaitable(result):
                await result
        except Exception:
            logger.exception("Error ejecutando callback de notificación en SupervisorScheduler.")

    async def _detect_window_best_effort(self) -> WindowInfo | None:
        try:
            return await self.compositor.detect_active_window(delay_seconds=0.0)
        except asyncio.CancelledError:
            raise
        except Exception:
            return None

    async def run_single_check(self) -> SupervisionLogEntry | None:
        """Ejecuta una mini-ráfaga efímera en RAM, consulta a la IA y aplica consecuencias D-12.

        - Respeta `PAUSED_SYSTEM` e `IDLE` sin tomar capturas.
        - Garantiza borrado inmediato de `/dev/shm` en `async with EphemeralCaptureBatch`
          antes del reintento de 10s y tras cualquier error de red/cuota `429`/timeout.
        - Ante fallo definitivo o sin API key: registra `SKIPPED_OFFLINE` sin penalizar ni pausar.
        """
        if not self.config.supervisor.enabled or not self._is_supervisable_state():
            return None

        session = self.state_machine.session
        origin_session_id = session.session_id
        ai_guidelines = self._resolve_ai_guidelines(session.profile_name)
        burst_frames = max(1, int(self.config.supervisor.burst_frames))
        burst_spacing = float(self.config.supervisor.burst_spacing_sec)
        capture_monitors = self.config.general.capture_monitors
        max_image_width = int(self.config.supervisor.max_image_width)
        confidence_threshold = float(self.config.supervisor.confidence_threshold)

        last_active_window: WindowInfo | None = None
        last_browser_window: WindowInfo | None = None
        evaluation: SupervisorEvaluation | None = None

        for attempt in range(2):
            if not self._is_same_supervisable_session(origin_session_id):
                return None

            try:
                async with EphemeralCaptureBatch(
                    shm_dir=self._shm_dir,
                    strict_tmpfs=self._strict_tmpfs,
                ) as batch:
                    frames: list[CapturedFrame] = []
                    for idx in range(burst_frames):
                        if idx > 0:
                            await self._sleep_fn(burst_spacing)
                        if not self._is_same_supervisable_session(origin_session_id):
                            return None

                        active_win = await self._detect_window_best_effort()
                        if not self._is_same_supervisable_session(origin_session_id):
                            return None
                        if active_win is not None:
                            last_active_window = active_win
                            ids = active_win.identifiers()
                            if (
                                not active_win.is_special_system_window
                                and is_browser_app(ids)
                                and not is_system_immutable_app(ids)
                            ):
                                last_browser_window = active_win

                        frame = await self.capture_backend.capture_webp_frame(
                            batch,
                            idx,
                            offset_seconds=float(idx * burst_spacing),
                            capture_monitors=capture_monitors,
                            max_image_width=max_image_width,
                            active_window=active_win,
                        )
                        frames.append(frame)

                    if not self._is_same_supervisable_session(origin_session_id):
                        return None

                    current_session = self.state_machine.session
                    evaluation = await self.vision_supervisor.evaluate_burst(
                        task_description=current_session.task_description,
                        profile_name=current_session.profile_name,
                        ai_guidelines=ai_guidelines,
                        frames=frames,
                        confidence_threshold=confidence_threshold,
                    )
                break
            except asyncio.CancelledError:
                raise
            except (AITransientError, CaptureError, TimeoutError) as exc:
                # EphemeralCaptureBatch.__aexit__ ya eliminó todas las imágenes de /dev/shm.
                if attempt == 0:
                    logger.warning(
                        "Chequeo de supervisión falló (%s); reintentando en %.1fs.",
                        exc,
                        self._retry_delay_sec,
                    )
                    await self._sleep_fn(self._retry_delay_sec)
                    if not self._is_same_supervisable_session(origin_session_id):
                        return None
                    continue
                logger.warning(
                    "Reintento de supervisión falló (%s); omitiendo sin penalización (SKIPPED_OFFLINE).",
                    exc,
                )
                break
            except (AIAuthError, AISchemaError, AISupervisorError, Exception) as exc:
                # EphemeralCaptureBatch.__aexit__ ya eliminó todas las imágenes de /dev/shm.
                logger.warning(
                    "Supervisor IA no disponible (%s); omitiendo sin penalización (SKIPPED_OFFLINE).",
                    exc,
                )
                break

        if not self._is_same_supervisable_session(origin_session_id):
            return None

        last_active_app = ""
        last_active_title = ""
        if last_active_window is not None:
            last_active_app = (
                last_active_window.app_class
                or last_active_window.desktop_file
                or last_active_window.app_name
                or ""
            )
            last_active_title = last_active_window.title or ""

        if evaluation is None:
            if self.state_machine.session.state == SessionState.PAUSED_OFF_TASK:
                self.state_machine.resume_on_task()
                await self._notify(
                    "sentinel",
                    "⚠️ Sin conexión con el supervisor IA (modo offline). "
                    "Reloj reanudado manteniendo el bloqueo local de apps.",
                    "normal",
                )
            entry = SupervisionLogEntry(
                verdict=SupervisionVerdict.SKIPPED_OFFLINE,
                confidence=0.0,
                active_app=last_active_app,
                active_title=last_active_title,
                activity_summary=_SKIPPED_OFFLINE_SUMMARY,
                distraction_reason=None,
                strike_number=0,
                penalty_added_seconds=0,
                session_id=self.state_machine.session.session_id,
            )
            self.state_machine.record_supervision_check(entry)
            return entry

        verdict = evaluation.verdict

        if verdict == SupervisionVerdict.ON_TASK:
            if self.state_machine.session.state == SessionState.PAUSED_OFF_TASK:
                self.state_machine.resume_on_task()
                await self._notify(
                    "sentinel",
                    "✅ Actividad retomada. Reloj en marcha.",
                    "normal",
                )
            entry = SupervisionLogEntry(
                verdict=SupervisionVerdict.ON_TASK,
                confidence=evaluation.confidence,
                active_app=last_active_app,
                active_title=last_active_title,
                activity_summary=evaluation.activity_summary,
                distraction_reason=None,
                strike_number=0,
                penalty_added_seconds=0,
                session_id=self.state_machine.session.session_id,
            )
            self.state_machine.record_supervision_check(entry)
            return entry

        if verdict == SupervisionVerdict.UNCERTAIN:
            entry = SupervisionLogEntry(
                verdict=SupervisionVerdict.UNCERTAIN,
                confidence=evaluation.confidence,
                active_app=last_active_app,
                active_title=last_active_title,
                activity_summary=evaluation.activity_summary,
                distraction_reason=None,
                strike_number=0,
                penalty_added_seconds=0,
                session_id=self.state_machine.session.session_id,
            )
            self.state_machine.record_supervision_check(entry)
            return entry

        if verdict == SupervisionVerdict.OFF_TASK:
            was_already_paused = self.state_machine.session.state == SessionState.PAUSED_OFF_TASK
            reason = (
                (evaluation.distraction_reason or "").strip()
                or (evaluation.activity_summary or "").strip()
                or "Actividad fuera de la tarea declarada"
            )
            strike_num, added_sec = self.state_machine.apply_off_task_strike(
                repeat_add_minutes=self.config.penalties.repeat_strike_add_minutes,
                reason=reason,
            )

            if strike_num >= 2:
                offending_window = self._select_offending_window(
                    last_browser_window=last_browser_window,
                    last_active_window=last_active_window,
                )
                if offending_window is not None:
                    try:
                        await self.compositor.minimize_window(offending_window.window_id or None)
                    except Exception as exc:
                        logger.warning(
                            "No se pudo minimizar la ventana distractora (%s): %s",
                            offending_window.window_id,
                            exc,
                        )

            if not was_already_paused:
                if strike_num <= 1:
                    body = (
                        f"⚠️ Distracción detectada (Strike 1): {reason}. "
                        "Temporizador PAUSADO hasta confirmar que retomaste la tarea."
                    )
                else:
                    body = (
                        f"⚠️ Distracción reincidente (Strike {strike_num}): {reason}. "
                        f"Reloj PAUSADO y +{added_sec // 60}m de penalización."
                    )
                await self._notify("sentinel", body, "critical")

            entry = SupervisionLogEntry(
                verdict=SupervisionVerdict.OFF_TASK,
                confidence=evaluation.confidence,
                active_app=last_active_app,
                active_title=last_active_title,
                activity_summary=evaluation.activity_summary,
                distraction_reason=reason,
                strike_number=strike_num,
                penalty_added_seconds=added_sec,
                session_id=self.state_machine.session.session_id,
            )
            self.state_machine.record_supervision_check(entry)
            return entry

        # SKIPPED_OFFLINE devuelto explícitamente por un proveedor stub
        if self.state_machine.session.state == SessionState.PAUSED_OFF_TASK:
            self.state_machine.resume_on_task()
            await self._notify(
                "sentinel",
                "⚠️ Sin conexión con el supervisor IA (modo offline). "
                "Reloj reanudado manteniendo el bloqueo local de apps.",
                "normal",
            )
        entry = SupervisionLogEntry(
            verdict=SupervisionVerdict.SKIPPED_OFFLINE,
            confidence=evaluation.confidence,
            active_app=last_active_app,
            active_title=last_active_title,
            activity_summary=evaluation.activity_summary or _SKIPPED_OFFLINE_SUMMARY,
            distraction_reason=None,
            strike_number=0,
            penalty_added_seconds=0,
            session_id=self.state_machine.session.session_id,
        )
        self.state_machine.record_supervision_check(entry)
        return entry

    @staticmethod
    def _select_offending_window(
        *,
        last_browser_window: WindowInfo | None,
        last_active_window: WindowInfo | None,
    ) -> WindowInfo | None:
        """Elige preferentemente el navegador distractor o la última ventana activa no inmutable."""
        if (
            last_browser_window is not None
            and not last_browser_window.is_special_system_window
            and not is_system_immutable_app(last_browser_window.identifiers())
        ):
            return last_browser_window
        if (
            last_active_window is not None
            and not last_active_window.is_special_system_window
            and not is_system_immutable_app(last_active_window.identifiers())
        ):
            return last_active_window
        return None
