"""Pruebas de Fase 2: Jitter, SupervisorScheduler, Strikes D-12, Logs .jsonl y CLI auth/logs."""

from __future__ import annotations

import asyncio
import json
import os
import random
import stat
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import sentinel.ai.secrets as secrets_module
import sentinel.cli as cli_module
import sentinel.daemon.server as server_module
from sentinel.ai import (
    AIAuthError,
    AITransientError,
    VisionSupervisor,
)
from sentinel.capture import CaptureError, EphemeralCaptureBatch, ScreenCaptureBackend
from sentinel.compositors import NullCompositorAdapter
from sentinel.config import AppConfig, load_config_from_string
from sentinel.daemon.scheduler import SupervisorScheduler
from sentinel.daemon.server import SentinelDaemon, run_doctor_checks
from sentinel.daemon.state_machine import SessionStateMachine
from sentinel.models import (
    CapturedFrame,
    CompositorKind,
    EmergencyDecision,
    IPCAction,
    IPCRequest,
    IPCResponse,
    SessionState,
    SupervisionLogEntry,
    SupervisionVerdict,
    SupervisorEvaluation,
    TimerMode,
    WindowInfo,
)


# ---------------------------------------------------------------------------
# Dobles de Prueba Deterministas (0% red, 0% capturas reales de pantalla)
# ---------------------------------------------------------------------------


class FakeClock:
    def __init__(self, mono: float = 1000.0, epoch: float = 1_750_000_000.0) -> None:
        self._mono = mono
        self._epoch = epoch

    def monotonic(self) -> float:
        return self._mono

    def epoch(self) -> float:
        return self._epoch

    def advance(self, seconds: float) -> None:
        self._mono += seconds
        self._epoch += seconds


class FakeCompositor(NullCompositorAdapter):
    """Compositor simulado que reporta ventanas activas y registra `minimize_window`."""

    def __init__(self, active_window: WindowInfo | None = None) -> None:
        super().__init__()
        self.active_window = active_window

    async def detect_active_window(self, delay_seconds: float = 3.0) -> WindowInfo:
        if self.active_window is None:
            return await super().detect_active_window(delay_seconds=delay_seconds)
        return self.active_window


class FakeCaptureBackend(ScreenCaptureBackend):
    """Backend de captura sintético que escribe archivos `.webp` reales en `batch` sin subprocesos."""

    def __init__(self) -> None:
        self.capture_calls: int = 0
        self.created_paths: list[Path] = []

    async def check_available(self) -> tuple[bool, str]:
        return True, "fake-capture OK"

    async def capture_raw_png(self, output_path: Path, *, capture_monitors: str = "all") -> None:
        output_path.write_bytes(b"\x89PNG\r\n\x1a\nfake")

    async def capture_webp_frame(
        self,
        batch: EphemeralCaptureBatch,
        frame_index: int,
        *,
        offset_seconds: float = 0.0,
        capture_monitors: str = "all",
        max_image_width: int = 2304,
        webp_quality: int = 75,
        active_window: WindowInfo | None = None,
    ) -> CapturedFrame:
        self.capture_calls += 1
        webp_path = batch.new_frame_path(frame_index, ".webp")
        payload = f"RIFF-FAKE-WEBP-FRAME-{frame_index}".encode("ascii")
        fd = os.open(webp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        self.created_paths.append(webp_path)
        return CapturedFrame(
            index=frame_index,
            offset_seconds=offset_seconds,
            path=webp_path,
            width=2304,
            height=739,
            size_bytes=len(payload),
            active_window=active_window,
        )


class StubVisionSupervisor(VisionSupervisor):
    """Proveedor IA determinista con cola de respuestas o excepciones."""

    def __init__(
        self,
        responses: list[SupervisorEvaluation | Exception] | None = None,
        emergency_response: EmergencyDecision | Exception | None = None,
    ) -> None:
        self._responses: list[SupervisorEvaluation | Exception] = list(responses or [])
        self._emergency_response = emergency_response
        self.burst_calls: list[dict[str, Any]] = []
        self.emergency_calls: list[dict[str, Any]] = []

    async def evaluate_burst(
        self,
        *,
        task_description: str,
        profile_name: str,
        ai_guidelines: str,
        frames: Sequence[CapturedFrame],
        confidence_threshold: float = 0.75,
    ) -> SupervisorEvaluation:
        self.burst_calls.append(
            {
                "task_description": task_description,
                "profile_name": profile_name,
                "ai_guidelines": ai_guidelines,
                "frame_count": len(frames),
                "offsets": [f.offset_seconds for f in frames],
                "paths_existed_during_eval": [f.path.exists() for f in frames],
                "confidence_threshold": confidence_threshold,
            }
        )
        if not self._responses:
            raise AssertionError("StubVisionSupervisor no tenía más respuestas configuradas.")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    async def evaluate_emergency_reason(
        self,
        reason: str,
        *,
        task_description: str = "",
    ) -> EmergencyDecision:
        self.emergency_calls.append({"reason": reason, "task_description": task_description})
        if isinstance(self._emergency_response, Exception):
            raise self._emergency_response
        if self._emergency_response is not None:
            return self._emergency_response
        return EmergencyDecision(approved=True, message="Emergencia aprobada.")


class DummyPowerMonitor:
    def __init__(self) -> None:
        self._callback: Any = None

    @property
    def is_paused(self) -> bool:
        return False

    def set_callback(self, callback: Any) -> None:
        self._callback = callback

    async def start(self) -> None:
        pass

    async def stop(self) -> None:
        pass


def _build_test_config() -> AppConfig:
    return load_config_from_string(
        """
[general]
language = "es"
default_duration = "60m"
timer_mode = "active_time"
capture_monitors = "all"

[supervisor]
enabled = true
provider = "gemini"
model = "gemini-2.5-flash"
interval_min_sec = 180
interval_max_sec = 420
burst_frames = 3
burst_spacing_sec = 4
max_image_width = 2304
confidence_threshold = 0.75

[penalties]
first_strike = "freeze_timer"
repeat_strike_add_minutes = 5
insistence_close_threshold = 3
insistence_window_sec = 20

[emergency]
ai_timeout_sec = 8
fallback_wait_sec = 1

[profiles.python]
description = "Programación Python"
allowed_apps = ["code", "konsole", "app.zen_browser.zen"]
blocked_domains = ["tiktok.com"]
ai_guidelines = "Se permite programar Python, usar terminal y leer documentación técnica."
""".lstrip()
    )


def _make_state_machine(tmp_path: Path, clock: FakeClock) -> SessionStateMachine:
    sm = SessionStateMachine(
        state_path=tmp_path / "session.json",
        hmac_key_path=tmp_path / ".hmac_key",
        sessions_dir=tmp_path / "sessions",
        clock_monotonic=clock.monotonic,
        clock_epoch=clock.epoch,
    )
    sm.load_or_init()
    return sm


def _make_scheduler(
    tmp_path: Path,
    *,
    config: AppConfig | None = None,
    state_machine: SessionStateMachine | None = None,
    compositor: FakeCompositor | None = None,
    capture_backend: FakeCaptureBackend | None = None,
    vision_supervisor: StubVisionSupervisor | None = None,
    notifications: list[tuple[str, str, str]] | None = None,
    sleeps: list[float] | None = None,
    rng: random.Random | None = None,
    retry_delay_sec: float = 10.0,
) -> tuple[
    SupervisorScheduler,
    SessionStateMachine,
    FakeCompositor,
    FakeCaptureBackend,
    StubVisionSupervisor,
    Path,
    list[tuple[str, str, str]],
    list[float],
]:
    cfg = config or _build_test_config()
    clock = FakeClock()
    sm = state_machine or _make_state_machine(tmp_path, clock)
    comp = compositor or FakeCompositor(
        WindowInfo(
            window_id="win-code-1",
            app_class="code",
            desktop_file="code.desktop",
            title="scheduler.py — Visual Studio Code",
            compositor=CompositorKind.KWIN6,
        )
    )
    cap = capture_backend or FakeCaptureBackend()
    vis = vision_supervisor or StubVisionSupervisor()
    shm_dir = tmp_path / "fake_shm"
    notif_log = notifications if notifications is not None else []
    sleep_log = sleeps if sleeps is not None else []

    async def fake_sleep(delay: float) -> None:
        sleep_log.append(delay)

    scheduler = SupervisorScheduler(
        config=cfg,
        state_machine=sm,
        compositor=comp,
        capture_backend=cap,
        vision_supervisor=vis,
        notify_cb=lambda title, body, urgency: notif_log.append((title, body, urgency)),
        rng=rng or random.Random(42),
        sleep_fn=fake_sleep,
        retry_delay_sec=retry_delay_sec,
        shm_dir=shm_dir,
        strict_tmpfs=False,
    )
    return scheduler, sm, comp, cap, vis, shm_dir, notif_log, sleep_log


# ---------------------------------------------------------------------------
# 1. Pruebas unitarias de Jitter (PLAN.md §3.1 y §3.4)
# ---------------------------------------------------------------------------


def test_compute_next_delay_ranges_and_post_warning_probability(tmp_path: Path) -> None:
    scheduler, *_ = _make_scheduler(tmp_path, rng=random.Random(12345))

    # Inicio / ON_TASK / SKIPPED_OFFLINE -> [180, 420]
    for verdict in (None, SupervisionVerdict.ON_TASK, SupervisionVerdict.SKIPPED_OFFLINE):
        delays = [scheduler.compute_next_delay(verdict) for _ in range(200)]
        assert all(180.0 <= d <= 420.0 for d in delays)
        assert min(delays) < 220.0 and max(delays) > 380.0

    # UNCERTAIN -> [45, 75]
    uncertain_delays = [
        scheduler.compute_next_delay(SupervisionVerdict.UNCERTAIN) for _ in range(200)
    ]
    assert all(45.0 <= d <= 75.0 for d in uncertain_delays)

    # OFF_TASK -> [60, 90]
    off_task_delays = [
        scheduler.compute_next_delay(SupervisionVerdict.OFF_TASK) for _ in range(200)
    ]
    assert all(60.0 <= d <= 90.0 for d in off_task_delays)

    # Post-advertencia (PAUSED_OFF_TASK -> ON_TASK): ~15% corto [75, 130], ~85% normal [180, 420]
    samples = [
        scheduler.compute_next_delay(SupervisionVerdict.ON_TASK, was_paused_off_task=True)
        for _ in range(2000)
    ]
    short_rechecks = [d for d in samples if 75.0 <= d <= 130.0]
    normal_rechecks = [d for d in samples if 180.0 <= d <= 420.0]
    assert len(short_rechecks) + len(normal_rechecks) == 2000
    short_ratio = len(short_rechecks) / 2000.0
    assert 0.11 <= short_ratio <= 0.19, f"Proporción fuera del rango esperado (~0.15): {short_ratio}"


# ---------------------------------------------------------------------------
# 2. Pruebas unitarias de Strikes y Logs en SessionStateMachine (D-12)
# ---------------------------------------------------------------------------


def test_state_machine_strikes_gradual_wall_clock_and_logs(tmp_path: Path) -> None:
    clock = FakeClock()
    sm = _make_state_machine(tmp_path, clock)
    cfg = _build_test_config()
    sm.start_session(
        cfg.get_profile("python"),
        1800,
        "Estudiar asyncio",
        timer_mode=TimerMode.WALL_CLOCK,
    )
    initial_wall_end = sm.session.wall_clock_end_epoch
    assert initial_wall_end is not None

    # Strike 1: congela reloj, 0 segundos extra
    s1, added1 = sm.apply_off_task_strike(repeat_add_minutes=5, reason="YouTube ocio")
    assert (s1, added1) == (1, 0)
    assert sm.session.state == SessionState.PAUSED_OFF_TASK
    assert sm.session.strikes == 1
    assert sm.session.remaining_work_seconds == pytest.approx(1800.0)
    assert sm.session.wall_clock_end_epoch == pytest.approx(initial_wall_end)

    # Re-chequeo mientras ya estaba PAUSED_OFF_TASK: no apila strikes ni suma +5m
    s1_again, added1_again = sm.apply_off_task_strike(repeat_add_minutes=5, reason="Sigue igual")
    assert (s1_again, added1_again) == (1, 0)
    assert sm.session.state == SessionState.PAUSED_OFF_TASK
    assert sm.session.strikes == 1

    # Retoma trabajo -> vuelve a ACTIVE
    assert sm.resume_on_task() is True
    assert sm.session.state == SessionState.ACTIVE

    # Strike 2: congela reloj + suma +300s (+5m) tanto a remaining como a wall_clock_end_epoch
    s2, added2 = sm.apply_off_task_strike(repeat_add_minutes=5, reason="Reddit ocio")
    assert (s2, added2) == (2, 300)
    assert sm.session.state == SessionState.PAUSED_OFF_TASK
    assert sm.session.strikes == 2
    assert sm.session.remaining_work_seconds == pytest.approx(2100.0)
    assert sm.session.wall_clock_end_epoch == pytest.approx(initial_wall_end + 300.0)

    # Registro .jsonl con permisos 0600 y lectura posterior
    entry = SupervisionLogEntry(
        verdict=SupervisionVerdict.OFF_TASK,
        confidence=0.91,
        active_app="app.zen_browser.zen",
        active_title="Videos graciosos",
        activity_summary="Viendo videos de entretenimiento en el navegador.",
        distraction_reason="Reddit ocio",
        strike_number=2,
        penalty_added_seconds=300,
    )
    sm.record_supervision_check(entry)
    assert sm.session.checks_performed == 1
    assert sm.session.last_verdict == "OFF_TASK"
    assert sm.session.last_check_at == entry.timestamp

    log_file = sm.sessions_dir / f"{sm.session.session_id}.jsonl"
    assert log_file.is_file()
    assert stat.S_IMODE(log_file.stat().st_mode) == 0o600

    resolved_id, entries = sm.read_session_logs(limit=10)
    assert resolved_id == sm.session.session_id
    assert any(e.get("verdict") == "OFF_TASK" and e.get("strike_number") == 2 for e in entries)


# ---------------------------------------------------------------------------
# 3. Pruebas asíncronas de SupervisorScheduler.run_single_check()
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_scheduler_on_task_mini_burst_silent_and_cleans_shm(tmp_path: Path) -> None:
    vis = StubVisionSupervisor(
        responses=[
            SupervisorEvaluation(
                verdict=SupervisionVerdict.ON_TASK,
                confidence=0.94,
                activity_summary="Editando código Python en VS Code.",
                distraction_reason=None,
            )
        ]
    )
    scheduler, sm, _, cap, _, shm_dir, notifications, sleeps = _make_scheduler(
        tmp_path,
        vision_supervisor=vis,
    )
    cfg = _build_test_config()
    sm.start_session(cfg.get_profile("python"), 1800, "Implementar scheduler")

    entry = await scheduler.run_single_check()

    assert entry is not None
    assert entry.verdict == SupervisionVerdict.ON_TASK
    assert entry.active_app == "code"
    assert cap.capture_calls == 3
    assert sleeps == [4.0, 4.0]  # t=0s, +4s, +8s
    assert len(vis.burst_calls) == 1
    assert vis.burst_calls[0]["frame_count"] == 3
    assert vis.burst_calls[0]["offsets"] == [0.0, 4.0, 8.0]
    assert vis.burst_calls[0]["paths_existed_during_eval"] == [True, True, True]

    # Silencio total en ON_TASK
    assert notifications == []
    assert sm.session.state == SessionState.ACTIVE
    assert sm.session.strikes == 0

    # Borrado del 100% de archivos .webp en shm_dir
    assert shm_dir.exists()
    assert list(shm_dir.glob("*.webp")) == []
    assert list(shm_dir.iterdir()) == []
    assert all(not p.exists() for p in cap.created_paths)


@pytest.mark.asyncio
async def test_scheduler_strike1_resume_and_strike2_penalty_with_minimize(tmp_path: Path) -> None:
    zen_window = WindowInfo(
        window_id="win-zen-42",
        app_class="app.zen_browser.zen",
        desktop_file="app.zen_browser.zen.desktop",
        title="YouTube - Top 10 goles",
        compositor=CompositorKind.KWIN6,
    )
    comp = FakeCompositor(active_window=zen_window)
    vis = StubVisionSupervisor(
        responses=[
            # 1) Strike 1 -> OFF_TASK
            SupervisorEvaluation(
                verdict=SupervisionVerdict.OFF_TASK,
                confidence=0.92,
                activity_summary="Viendo video de fútbol en Zen Browser.",
                distraction_reason="Video de entretenimiento en YouTube",
            ),
            # 2) Re-chequeo aún distraído (sigue PAUSED_OFF_TASK sin apilar strike)
            SupervisorEvaluation(
                verdict=SupervisionVerdict.OFF_TASK,
                confidence=0.90,
                activity_summary="Sigue viendo video de fútbol.",
                distraction_reason="Video de entretenimiento en YouTube",
            ),
            # 3) Recuperación -> ON_TASK
            SupervisorEvaluation(
                verdict=SupervisionVerdict.ON_TASK,
                confidence=0.95,
                activity_summary="Regresó a programar en VS Code.",
                distraction_reason=None,
            ),
            # 4) Strike 2 reincidente -> OFF_TASK (+5m y minimiza Zen Browser)
            SupervisorEvaluation(
                verdict=SupervisionVerdict.OFF_TASK,
                confidence=0.93,
                activity_summary="Volvió a abrir videos de entretenimiento en Zen Browser.",
                distraction_reason="Reincidencia en YouTube ocio",
            ),
        ]
    )
    scheduler, sm, comp, _, _, shm_dir, notifications, _ = _make_scheduler(
        tmp_path,
        compositor=comp,
        vision_supervisor=vis,
    )
    cfg = _build_test_config()
    sm.start_session(cfg.get_profile("python"), 1800, "Estudiar asyncio")

    # 1) Strike 1
    e1 = await scheduler.run_single_check()
    assert e1 is not None and e1.verdict == SupervisionVerdict.OFF_TASK
    assert e1.strike_number == 1
    assert e1.penalty_added_seconds == 0
    assert sm.session.state == SessionState.PAUSED_OFF_TASK
    assert sm.session.strikes == 1
    assert sm.session.remaining_work_seconds == pytest.approx(1800.0)
    assert comp.minimized_windows == []
    assert len(notifications) == 1
    assert notifications[0][2] == "critical"
    assert "Strike 1" in notifications[0][1]

    # 2) Re-chequeo aún distraído -> no apila strikes ni suma tiempo ni repite notificación crítica
    e2 = await scheduler.run_single_check()
    assert e2 is not None and e2.verdict == SupervisionVerdict.OFF_TASK
    assert sm.session.state == SessionState.PAUSED_OFF_TASK
    assert sm.session.strikes == 1
    assert sm.session.remaining_work_seconds == pytest.approx(1800.0)
    assert len(notifications) == 1

    # 3) Recuperación ON_TASK -> reanuda a ACTIVE y notifica "Actividad retomada"
    e3 = await scheduler.run_single_check()
    assert e3 is not None and e3.verdict == SupervisionVerdict.ON_TASK
    assert sm.session.state == SessionState.ACTIVE
    assert len(notifications) == 2
    assert notifications[1][2] == "normal"
    assert "Actividad retomada" in notifications[1][1]

    # 4) Strike 2 reincidente -> congela, suma +300s (+5m) y minimiza ventana navegador
    e4 = await scheduler.run_single_check()
    assert e4 is not None and e4.verdict == SupervisionVerdict.OFF_TASK
    assert e4.strike_number == 2
    assert e4.penalty_added_seconds == 300
    assert sm.session.state == SessionState.PAUSED_OFF_TASK
    assert sm.session.strikes == 2
    assert sm.session.remaining_work_seconds == pytest.approx(2100.0)
    assert comp.minimized_windows == ["win-zen-42"]
    assert len(notifications) == 3
    assert notifications[2][2] == "critical"
    assert "Strike 2" in notifications[2][1]
    assert "+5m" in notifications[2][1]

    # Cero archivos residuales en shm
    assert list(shm_dir.iterdir()) == []


@pytest.mark.asyncio
async def test_scheduler_transient_429_deletes_shm_before_retry_and_logs_skipped_offline(
    tmp_path: Path,
) -> None:
    vis = StubVisionSupervisor(
        responses=[
            AITransientError("HTTP 429 quota exceeded", status_code=429),
            AITransientError("HTTP 429 quota exceeded (retry)", status_code=429),
        ]
    )
    shm_dir = tmp_path / "fake_shm"
    shm_counts_during_sleeps: list[tuple[float, int]] = []

    async def observing_sleep(delay: float) -> None:
        count = len(list(shm_dir.glob("*.webp"))) if shm_dir.exists() else 0
        shm_counts_during_sleeps.append((delay, count))

    cfg = _build_test_config()
    clock = FakeClock()
    sm = _make_state_machine(tmp_path, clock)
    sm.start_session(cfg.get_profile("python"), 1800, "Trabajo sin conexión")
    comp = FakeCompositor(
        WindowInfo(
            window_id="win-code-9",
            app_class="code",
            title="main.py - VS Code",
            compositor=CompositorKind.KWIN6,
        )
    )
    cap = FakeCaptureBackend()
    notifications: list[tuple[str, str, str]] = []

    scheduler = SupervisorScheduler(
        config=cfg,
        state_machine=sm,
        compositor=comp,
        capture_backend=cap,
        vision_supervisor=vis,
        notify_cb=lambda title, body, urgency: notifications.append((title, body, urgency)),
        rng=random.Random(7),
        sleep_fn=observing_sleep,
        retry_delay_sec=10.0,
        shm_dir=shm_dir,
        strict_tmpfs=False,
    )

    entry = await scheduler.run_single_check()

    assert entry is not None
    assert entry.verdict == SupervisionVerdict.SKIPPED_OFFLINE
    assert entry.active_app == "code"
    assert entry.strike_number == 0
    assert entry.penalty_added_seconds == 0

    # Reintentó 1 vez (2 lotes de 3 frames = 6 capturas)
    assert cap.capture_calls == 6
    assert len(vis.burst_calls) == 2

    # Verificar que ANTES de dormir los 10s del reintento, /dev/shm ya tenía 0 archivos .webp
    retry_sleeps = [cnt for delay, cnt in shm_counts_during_sleeps if delay == 10.0]
    assert retry_sleeps == [0]

    # Tras finalizar el reintento fallido, también 0 archivos residuales
    assert list(shm_dir.iterdir()) == []

    # NO congeló el reloj, NO sumó tiempo, NO sumó strikes, NO notificó
    assert sm.session.state == SessionState.ACTIVE
    assert sm.session.remaining_work_seconds == pytest.approx(1800.0)
    assert sm.session.strikes == 0
    assert notifications == []

    # Registrado en <session_id>.jsonl
    resolved_id, logs = sm.read_session_logs()
    assert resolved_id == sm.session.session_id
    assert any(item.get("verdict") == "SKIPPED_OFFLINE" for item in logs)


@pytest.mark.asyncio
async def test_scheduler_skips_capture_during_paused_system(tmp_path: Path) -> None:
    vis = StubVisionSupervisor(
        responses=[
            SupervisorEvaluation(
                verdict=SupervisionVerdict.ON_TASK,
                confidence=0.95,
                activity_summary="No debería invocarse",
            )
        ]
    )
    scheduler, sm, _, cap, _, shm_dir, notifications, _ = _make_scheduler(
        tmp_path,
        vision_supervisor=vis,
    )
    cfg = _build_test_config()
    sm.start_session(cfg.get_profile("python"), 1800, "Sesión pausada por pantalla bloqueada")
    assert sm.pause_system("screen_locked") is True
    assert sm.session.state == SessionState.PAUSED_SYSTEM

    entry = await scheduler.run_single_check()
    assert entry is None
    assert cap.capture_calls == 0
    assert vis.burst_calls == []
    assert notifications == []
    assert not shm_dir.exists() or list(shm_dir.iterdir()) == []


@pytest.mark.asyncio
async def test_scheduler_does_not_minimize_immutable_system_window(tmp_path: Path) -> None:
    plasma_win = WindowInfo(
        window_id="win-plasma-1",
        app_class="plasmashell",
        desktop_file="org.kde.plasmashell",
        title="Plasma",
        compositor=CompositorKind.KWIN6,
    )
    comp = FakeCompositor(active_window=plasma_win)
    vis = StubVisionSupervisor(
        responses=[
            SupervisorEvaluation(
                verdict=SupervisionVerdict.OFF_TASK,
                confidence=0.95,
                activity_summary="Distracción 1",
                distraction_reason="Distracción 1",
            ),
            SupervisorEvaluation(
                verdict=SupervisionVerdict.ON_TASK,
                confidence=0.95,
                activity_summary="Vuelta al trabajo",
            ),
            SupervisorEvaluation(
                verdict=SupervisionVerdict.OFF_TASK,
                confidence=0.95,
                activity_summary="Distracción 2",
                distraction_reason="Distracción 2",
            ),
        ]
    )
    scheduler, sm, comp, _, _, _, _, _ = _make_scheduler(
        tmp_path,
        compositor=comp,
        vision_supervisor=vis,
    )
    cfg = _build_test_config()
    sm.start_session(cfg.get_profile("python"), 1800, "Protección ventanas inmutables")

    await scheduler.run_single_check()
    await scheduler.run_single_check()
    await scheduler.run_single_check()

    assert sm.session.strikes == 2
    assert comp.minimized_windows == []


# ---------------------------------------------------------------------------
# 4. Pruebas de Integración en SentinelDaemon (IPC LOGS, Doctor Fase 2, D-16)
# ---------------------------------------------------------------------------


async def _send_async_ipc(
    socket_path: Path,
    action: IPCAction,
    params: dict[str, Any] | None = None,
) -> IPCResponse:
    reader, writer = await asyncio.open_unix_connection(str(socket_path))
    try:
        req = IPCRequest(action=str(action), params=params or {})
        writer.write(req.to_ndjson())
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=5.0)
        return IPCResponse.from_line(line)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


@pytest.mark.asyncio
async def test_daemon_ipc_logs_and_default_ai_emergency_evaluator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _build_test_config()
    sm = SessionStateMachine(
        state_path=tmp_path / "session.json",
        hmac_key_path=tmp_path / ".hmac_key",
        sessions_dir=tmp_path / "sessions",
    )
    vis = StubVisionSupervisor(
        emergency_response=EmergencyDecision(
            approved=True,
            message="Urgencia médica confirmada por IA.",
        )
    )
    sock_path = tmp_path / "sentinel.sock"
    daemon = SentinelDaemon(
        config=cfg,
        socket_path=sock_path,
        state_machine=sm,
        compositor=FakeCompositor(),
        power_monitor=DummyPowerMonitor(),  # type: ignore[arg-type]
        capture_backend=FakeCaptureBackend(),
        vision_supervisor=vis,
        scheduler_enabled=False,
        notify_enabled=False,
    )
    monkeypatch.setattr(server_module, "load_api_key", lambda: "AIzaFakeTestKey1234567890")

    await daemon.start()
    try:
        start_resp = await _send_async_ipc(
            sock_path,
            IPCAction.START,
            {"profile": "python", "duration_seconds": 1800, "task": "Probar IPC logs"},
        )
        assert start_resp.ok is True

        sm.record_supervision_check(
            SupervisionLogEntry(
                verdict=SupervisionVerdict.ON_TASK,
                confidence=0.96,
                active_app="code",
                activity_summary="Escribiendo pruebas en pytest.",
            )
        )

        logs_resp = await _send_async_ipc(sock_path, IPCAction.LOGS, {"limit": 20})
        assert logs_resp.ok is True
        assert logs_resp.data["session_id"] == sm.session.session_id
        assert any(e.get("verdict") == "ON_TASK" for e in logs_resp.data["entries"])

        # Evaluador D-16 por defecto usando vision_supervisor inyectado
        em_resp = await _send_async_ipc(
            sock_path,
            IPCAction.EMERGENCY_EVALUATE,
            {"reason": "Llamada médica urgente de la clínica"},
        )
        assert em_resp.ok is True
        assert em_resp.data["unlocked"] is True
        assert em_resp.data["ai_approved"] is True
        assert len(vis.emergency_calls) == 1
        assert vis.emergency_calls[0]["task_description"] == "Probar IPC logs"
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_doctor_phase2_checks_pillow_and_insecure_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _build_test_config()
    bad_secrets = tmp_path / "secrets.env"
    bad_secrets.write_text("GEMINI_API_KEY=AIzaSecretInsecure12345\n", encoding="utf-8")
    os.chmod(bad_secrets, 0o644)

    monkeypatch.setenv("SENTINEL_SECRETS_ENV_PATH", str(bad_secrets))
    monkeypatch.setattr(secrets_module, "_try_keyring_get", lambda: None)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("SENTINEL_GEMINI_API_KEY", raising=False)

    checks = await run_doctor_checks(
        cfg,
        compositor=NullCompositorAdapter(),
        socket_path=tmp_path / "nonexistent.sock",
    )
    by_name = {c.name: c for c in checks}
    assert "Pillow (WebP en RAM)" in by_name
    assert by_name["Pillow (WebP en RAM)"].ok is True
    assert by_name["Pillow (WebP en RAM)"].required is True

    key_check = by_name["API Key Gemini (KDE Wallet / secrets.env)"]
    assert key_check.ok is False
    assert key_check.required is True
    assert "0644" in key_check.detail or "inseguros" in key_check.detail.lower()


# ---------------------------------------------------------------------------
# 5. Pruebas CLI Fase 2: `sentinel auth` y `sentinel logs` (`CliRunner`)
# ---------------------------------------------------------------------------


def _isolate_cli_phase2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        """
[general]
language = "es"
default_duration = "60m"
timer_mode = "active_time"
capture_monitors = "all"

[profiles.python]
description = "Programación Python"
allowed_apps = ["code", "konsole", "app.zen_browser.zen"]
blocked_domains = ["tiktok.com"]
ai_guidelines = "Solo programación Python."
""".lstrip(),
        encoding="utf-8",
    )
    secrets_path = tmp_path / "config" / "secrets.env"
    monkeypatch.setenv("SENTINEL_CONFIG_PATH", str(cfg_path))
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SENTINEL_RUNTIME_DIR", str(tmp_path / "run"))
    monkeypatch.setenv("SENTINEL_SOCKET_PATH", str(tmp_path / "run" / "sentinel.sock"))
    monkeypatch.setenv("SENTINEL_SECRETS_ENV_PATH", str(secrets_path))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("SENTINEL_GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("HYPRLAND_INSTANCE_SIGNATURE", raising=False)
    monkeypatch.delenv("XDG_CURRENT_DESKTOP", raising=False)
    monkeypatch.delenv("XDG_SESSION_DESKTOP", raising=False)
    monkeypatch.delenv("DESKTOP_SESSION", raising=False)
    monkeypatch.delenv("KDE_FULL_SESSION", raising=False)
    monkeypatch.delenv("KDE_SESSION_VERSION", raising=False)

    # Aislar keyring del sistema real en pruebas CLI
    fake_store: dict[tuple[str, str], str] = {}

    def fake_get(service: str, account: str) -> str | None:
        return fake_store.get((service, account))

    def fake_set(service: str, account: str, value: str) -> None:
        fake_store[(service, account)] = value

    def fake_delete(service: str, account: str) -> None:
        fake_store.pop((service, account), None)

    monkeypatch.setattr(secrets_module.keyring, "get_password", fake_get)
    monkeypatch.setattr(secrets_module.keyring, "set_password", fake_set)
    monkeypatch.setattr(secrets_module.keyring, "delete_password", fake_delete)
    return secrets_path


def test_cli_auth_set_status_clear_keyring_and_fallback_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secrets_path = _isolate_cli_phase2(tmp_path, monkeypatch)
    runner = CliRunner()

    # 1) Estado inicial: sin clave
    st0 = runner.invoke(cli_module.main, ["auth", "status"])
    assert st0.exit_code == 0, st0.output
    assert "sentinel auth set-key" in st0.output

    # 2) Guardar en keyring (prompt oculto)
    raw_key = "AIzaSyTestSecretKey9876543210"
    set_kr = runner.invoke(cli_module.main, ["auth", "set-key"], input=f"{raw_key}\n")
    assert set_kr.exit_code == 0, set_kr.output
    assert "KDE Wallet / keyring" in set_kr.output
    assert raw_key not in set_kr.output

    # 3) Status muestra clave enmascarada (nunca completa)
    st1 = runner.invoke(cli_module.main, ["auth", "status"])
    assert st1.exit_code == 0, st1.output
    assert "AIza...****" in st1.output
    assert raw_key not in st1.output

    # 4) Borrar clave
    clr1 = runner.invoke(cli_module.main, ["auth", "clear"])
    assert clr1.exit_code == 0, clr1.output

    st2 = runner.invoke(cli_module.main, ["auth", "status"])
    assert st2.exit_code == 0, st2.output
    assert "No hay API key" in st2.output

    # 5) Guardar directamente en secrets.env (0600) con --fallback-file y --api-key
    set_file = runner.invoke(
        cli_module.main,
        ["auth", "set-key", "--api-key", raw_key, "--fallback-file"],
    )
    assert set_file.exit_code == 0, set_file.output
    assert "secrets.env (0600)" in set_file.output
    assert secrets_path.is_file()
    assert stat.S_IMODE(secrets_path.stat().st_mode) == 0o600

    st3 = runner.invoke(cli_module.main, ["auth", "status"])
    assert st3.exit_code == 0, st3.output
    assert "secrets.env (0600)" in st3.output
    assert "AIza...****" in st3.output
    assert raw_key not in st3.output

    # 6) Clear elimina secrets.env
    clr2 = runner.invoke(cli_module.main, ["auth", "clear"])
    assert clr2.exit_code == 0, clr2.output
    assert not secrets_path.exists()


def test_cli_logs_last_table_and_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isolate_cli_phase2(tmp_path, monkeypatch)
    runner = CliRunner()

    # Crear registros de sesión locales (demonio detenido)
    cfg = _build_test_config()
    sm = SessionStateMachine()
    sm.load_or_init()
    sm.start_session(cfg.get_profile("python"), 1800, "Estudiar pytest y Click")
    sid = sm.session.session_id

    sm.record_supervision_check(
        SupervisionLogEntry(
            verdict=SupervisionVerdict.ON_TASK,
            confidence=0.95,
            active_app="code",
            activity_summary="Escribiendo pruebas unitarias en VS Code.",
        )
    )
    sm.record_supervision_check(
        SupervisionLogEntry(
            verdict=SupervisionVerdict.OFF_TASK,
            confidence=0.89,
            active_app="app.zen_browser.zen",
            activity_summary="Viendo videos de entretenimiento.",
            distraction_reason="YouTube ocio",
            strike_number=2,
            penalty_added_seconds=300,
        )
    )

    # 1) Tabla Rich (`sentinel logs --last`)
    table_res = runner.invoke(cli_module.main, ["logs", "--last"])
    assert table_res.exit_code == 0, table_res.output
    assert "ON_TASK" in table_res.output
    assert "OFF_TASK" in table_res.output
    assert "YouTube ocio" in table_res.output
    assert "+5m" in table_res.output

    # 2) Salida JSON (`sentinel logs --json`)
    json_res = runner.invoke(cli_module.main, ["logs", "--json"])
    assert json_res.exit_code == 0, json_res.output
    parsed = json.loads(json_res.output)
    assert parsed["session_id"] == sid
    assert len(parsed["entries"]) >= 3  # session_started + 2 checks
    assert parsed["entries"][-1]["verdict"] == "OFF_TASK"

    # 3) Filtro por --session y -n 1
    limited_res = runner.invoke(
        cli_module.main,
        ["logs", "--session", sid, "-n", "1", "--json"],
    )
    assert limited_res.exit_code == 0, limited_res.output
    parsed_limited = json.loads(limited_res.output)
    assert parsed_limited["session_id"] == sid
    assert len(parsed_limited["entries"]) == 1
    assert parsed_limited["entries"][0]["verdict"] == "OFF_TASK"


# ---------------------------------------------------------------------------
# 6. Pruebas de Regresión QA Ronda 1 ([C-1], [C-2], [C-3])
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_scheduler_paused_off_task_429_resumes_clock_offline_without_soft_brick(
    tmp_path: Path,
) -> None:
    vis = StubVisionSupervisor(
        responses=[
            AITransientError("HTTP 429 quota exceeded", status_code=429),
            AITransientError("HTTP 429 quota exceeded (retry)", status_code=429),
        ]
    )
    scheduler, sm, _, cap, _, shm_dir, notifications, sleeps = _make_scheduler(
        tmp_path,
        vision_supervisor=vis,
    )
    cfg = _build_test_config()
    sm.start_session(cfg.get_profile("python"), 1800, "Trabajo con recuperación offline")

    # Simular que ya venía de Strike 1 (PAUSED_OFF_TASK)
    s1, added1 = sm.apply_off_task_strike(repeat_add_minutes=5, reason="YouTube")
    assert (s1, added1) == (1, 0)
    assert sm.session.state == SessionState.PAUSED_OFF_TASK

    # compute_next_delay tras reinicio de demonio (verdict=None) estando en PAUSED_OFF_TASK -> 60..90s
    restart_delays = [scheduler.compute_next_delay(None) for _ in range(50)]
    assert all(60.0 <= d <= 90.0 for d in restart_delays)

    entry = await scheduler.run_single_check()
    assert entry is not None
    assert entry.verdict == SupervisionVerdict.SKIPPED_OFFLINE

    # El reloj debe reanudarse a ACTIVE (jamás quedarse congelado por 429 / sin red)
    assert sm.session.state == SessionState.ACTIVE
    assert sm.session.strikes == 1
    assert sm.session.remaining_work_seconds == pytest.approx(1800.0)
    assert len(notifications) == 1
    assert "modo offline" in notifications[0][1].lower()
    assert "reanudado" in notifications[0][1].lower()
    assert cap.capture_calls == 6
    assert 10.0 in sleeps
    assert list(shm_dir.iterdir()) == []


@pytest.mark.asyncio
async def test_scheduler_direct_timeout_error_retries_once_and_cleans_shm(
    tmp_path: Path,
) -> None:
    vis = StubVisionSupervisor(
        responses=[
            TimeoutError("Socket read timed out"),
            SupervisorEvaluation(
                verdict=SupervisionVerdict.ON_TASK,
                confidence=0.91,
                activity_summary="Editando código Python tras reintento exitoso.",
            ),
        ]
    )
    shm_dir = tmp_path / "fake_shm"
    shm_counts_on_retry_sleep: list[int] = []

    async def observing_sleep(delay: float) -> None:
        if delay == 10.0:
            count = len(list(shm_dir.glob("*.webp"))) if shm_dir.exists() else 0
            shm_counts_on_retry_sleep.append(count)

    cfg = _build_test_config()
    clock = FakeClock()
    sm = _make_state_machine(tmp_path, clock)
    sm.start_session(cfg.get_profile("python"), 1800, "Prueba TimeoutError directo")
    cap = FakeCaptureBackend()

    scheduler = SupervisorScheduler(
        config=cfg,
        state_machine=sm,
        compositor=FakeCompositor(),
        capture_backend=cap,
        vision_supervisor=vis,
        rng=random.Random(99),
        sleep_fn=observing_sleep,
        retry_delay_sec=10.0,
        shm_dir=shm_dir,
        strict_tmpfs=False,
    )

    entry = await scheduler.run_single_check()
    assert entry is not None
    assert entry.verdict == SupervisionVerdict.ON_TASK
    assert cap.capture_calls == 6  # 3 del intento 1 + 3 del reintento
    assert len(vis.burst_calls) == 2
    assert shm_counts_on_retry_sleep == [0]
    assert list(shm_dir.iterdir()) == []


@pytest.mark.asyncio
async def test_scheduler_ignores_special_window_and_aborts_if_session_changes_mid_burst(
    tmp_path: Path,
) -> None:
    special_browser = WindowInfo(
        window_id="win-popup-1",
        app_class="app.zen_browser.zen",
        title="Popup",
        is_special_system_window=True,
        compositor=CompositorKind.KWIN6,
    )
    assert (
        SupervisorScheduler._select_offending_window(
            last_browser_window=special_browser,
            last_active_window=special_browser,
        )
        is None
    )

    cfg = _build_test_config()
    clock = FakeClock()
    sm = _make_state_machine(tmp_path, clock)
    sm.start_session(cfg.get_profile("python"), 1800, "Sesión original")

    async def swap_session_during_sleep(delay: float) -> None:
        # Simular que durante la ráfaga se abortó y arrancó otra sesión distinta
        sm.abort_emergency("Cambio de sesión")
        sm.start_session(cfg.get_profile("python"), 900, "Nueva sesión")

    vis = StubVisionSupervisor(
        responses=[
            SupervisorEvaluation(
                verdict=SupervisionVerdict.OFF_TASK,
                confidence=0.99,
                activity_summary="No debe aplicarse a la sesión nueva",
                distraction_reason="Obsoleto",
            )
        ]
    )
    shm_dir = tmp_path / "fake_shm"
    scheduler = SupervisorScheduler(
        config=cfg,
        state_machine=sm,
        compositor=FakeCompositor(),
        capture_backend=FakeCaptureBackend(),
        vision_supervisor=vis,
        rng=random.Random(1),
        sleep_fn=swap_session_during_sleep,
        shm_dir=shm_dir,
        strict_tmpfs=False,
    )

    result = await scheduler.run_single_check()
    assert result is None
    assert sm.session.state == SessionState.ACTIVE
    assert sm.session.strikes == 0
    assert vis.burst_calls == []
    assert list(shm_dir.iterdir()) == []


@pytest.mark.asyncio
async def test_daemon_handles_missing_capture_backend_gracefully(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _build_test_config()

    def failing_capture_factory(*args: Any, **kwargs: Any) -> ScreenCaptureBackend:
        raise CaptureError("Ni spectacle ni grim están instalados.")

    monkeypatch.setattr(server_module, "create_capture_backend", failing_capture_factory)

    daemon = SentinelDaemon(
        config=cfg,
        socket_path=tmp_path / "sentinel.sock",
        state_machine=SessionStateMachine(
            state_path=tmp_path / "session.json",
            hmac_key_path=tmp_path / ".hmac_key",
            sessions_dir=tmp_path / "sessions",
        ),
        compositor=NullCompositorAdapter(),
        power_monitor=DummyPowerMonitor(),  # type: ignore[arg-type]
        notify_enabled=False,
    )
    ok, detail = await daemon.capture_backend.check_available()
    assert ok is False
    assert "spectacle" in detail or "grim" in detail
    assert daemon._ai_emergency_evaluator is None


def test_cli_emergency_unlock_standalone_purges_shm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isolate_cli_phase2(tmp_path, monkeypatch)
    cfg = _build_test_config()
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8") + "\n[emergency]\nfallback_wait_sec = 0\n",
        encoding="utf-8",
    )
    sm = SessionStateMachine()
    sm.load_or_init()
    sm.start_session(cfg.get_profile("python"), 1200, "Sesión antes de caída")

    purge_called = False

    def fake_purge() -> int:
        nonlocal purge_called
        purge_called = True
        return 2

    monkeypatch.setattr(cli_module, "purge_shm_dir", fake_purge)
    runner = CliRunner()
    res = runner.invoke(
        cli_module.main,
        ["emergency-unlock", "-r", "Caída de sentineld", "-y"],
    )
    assert res.exit_code == 0, res.output
    assert purge_called is True

