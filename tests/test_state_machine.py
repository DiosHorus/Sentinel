"""Pruebas unitarias para `sentinel.daemon.state_machine`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinel.config import ProfileConfig
from sentinel.daemon.state_machine import SessionStateMachine, StateTransitionError
from sentinel.models import SessionOutcome, SessionState, TimerMode


class FakeClock:
    """Reloj inyectable determinista para monotonic y wall-clock epoch."""

    def __init__(self, monotonic_start: float = 1000.0, epoch_start: float = 1_750_000_000.0) -> None:
        self._mono = monotonic_start
        self._epoch = epoch_start

    def monotonic(self) -> float:
        return self._mono

    def epoch(self) -> float:
        return self._epoch

    def advance(self, seconds: float) -> None:
        self._mono += seconds
        self._epoch += seconds


def _sample_profile() -> ProfileConfig:
    return ProfileConfig(
        name="python",
        description="Sesión de desarrollo Python",
        allowed_apps=["code", "konsole", "app.zen_browser.zen"],
        blocked_domains=["tiktok.com"],
    )


def _make_machine(
    tmp_path: Path,
    clock: FakeClock,
    *,
    exit_gate_enabled: bool = False,
) -> SessionStateMachine:
    return SessionStateMachine(
        state_path=tmp_path / "session.json",
        hmac_key_path=tmp_path / ".hmac_key",
        sessions_dir=tmp_path / "sessions",
        exit_gate_enabled=exit_gate_enabled,
        clock_monotonic=clock.monotonic,
        clock_epoch=clock.epoch,
    )


def test_full_lifecycle_active_pause_system_resume_complete(tmp_path: Path) -> None:
    clock = FakeClock()
    sm = _make_machine(tmp_path, clock, exit_gate_enabled=False)
    rec = sm.load_or_init()
    assert rec.state == SessionState.IDLE

    # IDLE -> ACTIVE (10 minutos)
    sm.start_session(_sample_profile(), 600, "Estudiar asyncio")
    assert sm.session.state == SessionState.ACTIVE
    assert sm.session.remaining_work_seconds == pytest.approx(600.0)

    # No permite iniciar otra sesión mientras está activa
    with pytest.raises(StateTransitionError):
        sm.start_session(_sample_profile(), 300, "Otra sesión")

    # Trabaja 120s -> quedan 480s
    clock.advance(120.0)
    rec, events = sm.tick()
    assert rec.remaining_work_seconds == pytest.approx(480.0)
    assert events == []

    # ACTIVE -> PAUSED_SYSTEM (suspensión / Meta+L durante 300s)
    assert sm.pause_system("screen_locked") is True
    assert sm.session.state == SessionState.PAUSED_SYSTEM
    assert sm.session.last_pause_reason == "screen_locked"

    clock.advance(300.0)
    rec, events = sm.tick()
    # En active_time NO se descuenta tiempo durante PAUSED_SYSTEM
    assert rec.state == SessionState.PAUSED_SYSTEM
    assert rec.remaining_work_seconds == pytest.approx(480.0)
    assert events == []

    # PAUSED_SYSTEM -> ACTIVE
    assert sm.resume_system() is True
    assert sm.session.state == SessionState.ACTIVE

    # Avanza 200s -> quedan 280s (dispara aviso de 5 minutos)
    clock.advance(200.0)
    rec, events = sm.tick()
    assert rec.remaining_work_seconds == pytest.approx(280.0)
    assert "five_min_warning" in events
    assert rec.five_min_warning_sent is True

    # El aviso de 5 minutos no se repite en ticks posteriores
    clock.advance(80.0)
    rec, events = sm.tick()
    assert rec.remaining_work_seconds == pytest.approx(200.0)
    assert "five_min_warning" not in events

    # Avanza 200s finales -> completa sesión y vuelve a IDLE
    clock.advance(200.0)
    rec, events = sm.tick()
    assert rec.state == SessionState.IDLE
    assert rec.remaining_work_seconds == pytest.approx(0.0)
    assert rec.outcome == SessionOutcome.COMPLETED
    assert "session_completed" in events


def test_exit_gate_enabled_transitions_to_locked_and_approves(tmp_path: Path) -> None:
    clock = FakeClock()
    sm = _make_machine(tmp_path, clock, exit_gate_enabled=True)
    sm.load_or_init()
    sm.start_session(_sample_profile(), 120, "Repasar decoradores")

    # Duración <= 300s no debe disparar five_min_warning
    clock.advance(60.0)
    rec, events = sm.tick()
    assert "five_min_warning" not in events
    assert rec.remaining_work_seconds == pytest.approx(60.0)

    # Al llegar a 00:00 entra en LOCKED_PENDING_EXPLANATION
    clock.advance(60.0)
    rec, events = sm.tick()
    assert rec.state == SessionState.LOCKED_PENDING_EXPLANATION
    assert rec.is_enforcing is True
    assert rec.remaining_work_seconds == pytest.approx(0.0)
    assert "timer_expired_locked" in events

    # Aprobar explicación desbloquea y vuelve a IDLE
    done = sm.approve_exit_explanation(outcome=SessionOutcome.COMPLETED)
    assert done.state == SessionState.IDLE
    assert done.outcome == SessionOutcome.COMPLETED

    # Aprobar desde IDLE debe lanzar StateTransitionError
    with pytest.raises(StateTransitionError):
        sm.approve_exit_explanation()


def test_paused_off_task_freezes_active_timer(tmp_path: Path) -> None:
    clock = FakeClock()
    sm = _make_machine(tmp_path, clock)
    sm.load_or_init()
    sm.start_session(_sample_profile(), 600, "Refactorizar CLI")

    clock.advance(50.0)
    sm.tick()
    assert sm.session.remaining_work_seconds == pytest.approx(550.0)

    assert sm.pause_off_task() is True
    assert sm.session.state == SessionState.PAUSED_OFF_TASK

    # Mientras está PAUSED_OFF_TASK, el tiempo restante no avanza
    clock.advance(180.0)
    rec, events = sm.tick()
    assert rec.state == SessionState.PAUSED_OFF_TASK
    assert rec.remaining_work_seconds == pytest.approx(550.0)
    assert events == []

    # Al volver a trabajar, se reanuda el descuento
    assert sm.resume_on_task() is True
    assert sm.session.state == SessionState.ACTIVE
    clock.advance(50.0)
    rec, _ = sm.tick()
    assert rec.remaining_work_seconds == pytest.approx(500.0)


def test_dev_timeout_auto_unlocks_even_during_paused_system(tmp_path: Path) -> None:
    clock = FakeClock()
    sm = _make_machine(tmp_path, clock, exit_gate_enabled=True)
    sm.load_or_init()
    sm.start_session(
        _sample_profile(),
        3600,
        "Prueba segura con dev-timeout",
        timer_mode=TimerMode.ACTIVE_TIME,
        dev_timeout_seconds=45,
    )

    # Trabaja 15s y luego bloquea pantalla (PAUSED_SYSTEM)
    clock.advance(15.0)
    sm.tick()
    assert sm.pause_system("suspend") is True
    assert sm.session.state == SessionState.PAUSED_SYSTEM

    # Pasan 35s en PAUSED_SYSTEM -> total dev_elapsed = 50s >= 45s
    clock.advance(35.0)
    rec, events = sm.tick()
    assert rec.state == SessionState.IDLE
    assert rec.outcome == SessionOutcome.ABORTED_DEV_TIMEOUT
    assert rec.remaining_work_seconds == pytest.approx(0.0)
    assert "dev_timeout_expired" in events


def test_persistence_across_restart_and_hmac_tamper_protection(tmp_path: Path) -> None:
    clock = FakeClock()
    sm1 = _make_machine(tmp_path, clock)
    sm1.load_or_init()
    sm1.start_session(_sample_profile(), 1800, "Sesión persistente")

    # Trabaja 300s y persiste -> quedan 1500s
    clock.advance(300.0)
    sm1.tick()
    sm1.persist()
    assert sm1.session.remaining_work_seconds == pytest.approx(1500.0)

    # Reinicio simulado tras 2 horas apagado (active_time conserva 1500s)
    clock.advance(7200.0)
    sm2 = _make_machine(tmp_path, clock)
    loaded = sm2.load_or_init()
    assert sm2.tamper_detected is False
    assert loaded.state == SessionState.ACTIVE
    assert loaded.remaining_work_seconds == pytest.approx(1500.0)

    # Manipulación manual de session.json intentando bajar remaining_work_seconds a 5s
    state_file = tmp_path / "session.json"
    raw = json.loads(state_file.read_text(encoding="utf-8"))
    raw["remaining_work_seconds"] = 5.0
    state_file.write_text(json.dumps(raw), encoding="utf-8")

    # Al recargar debe detectar manipulación HMAC y restaurar >= planned_duration_seconds
    sm3 = _make_machine(tmp_path, clock)
    recovered = sm3.load_or_init()
    assert sm3.tamper_detected is True
    assert recovered.state == SessionState.ACTIVE
    assert recovered.remaining_work_seconds >= 1800.0


def test_corrupt_state_file_recovers_cleanly_to_idle(tmp_path: Path) -> None:
    clock = FakeClock()
    state_file = tmp_path / "session.json"
    state_file.write_text("{corrupted-json", encoding="utf-8")

    sm = _make_machine(tmp_path, clock)
    rec = sm.load_or_init()
    assert rec.state == SessionState.IDLE


def test_abort_emergency_and_record_blocked_attempt(tmp_path: Path) -> None:
    clock = FakeClock()
    sm = _make_machine(tmp_path, clock)
    sm.load_or_init()
    sm.start_session(_sample_profile(), 1200, "Preparar exposición")

    assert sm.record_blocked_attempt() == 1
    assert sm.record_blocked_attempt() == 2
    assert sm.session.blocked_attempts == 2

    aborted = sm.abort_emergency("Llamada médica urgente")
    assert aborted.state == SessionState.IDLE
    assert aborted.outcome == SessionOutcome.ABORTED_EMERGENCY
    assert aborted.emergency_reason == "Llamada médica urgente"

    # Debe haber quedado trazabilidad en sessions_dir
    session_logs = list((tmp_path / "sessions").glob("*.jsonl"))
    assert len(session_logs) >= 1

    # No se puede abortar si ya está en IDLE
    with pytest.raises(StateTransitionError):
        sm.abort_emergency("Sin sesión activa")
