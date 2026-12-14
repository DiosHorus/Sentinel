"""Suite completa de pruebas de Fase 3: Puerta de Salida (Exit Gate), PyQt6 y CLI `unlock`.

Cubre:
1. Validadores locales anti-relleno (`validate_offline_explanation`, `is_substantive_third_attempt`).
2. Transición persistente `ACTIVE -> LOCKED_PENDING_EXPLANATION`, enforcement `exit_gate_only=True`,
   disparo de `ui_launcher` y recuperación tras reinicio con HMAC.
3. Evaluación cruzada IA (`EXIT_GATE_SYSTEM_PROMPT` + `GeminiSupervisor.evaluate_exit_explanation`
   con `httpx.MockTransport`: Caso A contradicción, Caso B vago -> intento 2 `APPROVE`).
4. Tope de 3 intentos (`max_ai_attempts = 3`) y `EXIT_GATE_FORCE_UNLOCK` con cooldown determinista.
5. Fallback Offline automático en Puerta de Salida (D-13): 1 reintento ante 429/red, validación
   anti-relleno y cooldown con `EXIT_GATE_OFFLINE_UNLOCK`.
6. Escape Hatch `D-16` desde `LOCKED_PENDING_EXPLANATION` (aprobación IA y respaldo por timeout).
7. Pruebas CLI `sentinel unlock --cli` sin entorno gráfico (contra demonio real y standalone).
8. Smoke test headless de PyQt6 (`QT_QPA_PLATFORM=offscreen`) para `ExitGateWindow` y `EmergencyDialog`.
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Awaitable, Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from click.testing import CliRunner

import sentinel.cli as cli_module
from sentinel.ai import (
    AITransientError,
    EXIT_GATE_RESPONSE_SCHEMA,
    EXIT_GATE_SYSTEM_PROMPT,
    GeminiSupervisor,
    VisionSupervisor,
)
from sentinel.compositors import NullCompositorAdapter
from sentinel.config import AppConfig, load_config_from_string
from sentinel.daemon.server import SentinelDaemon
from sentinel.daemon.state_machine import SessionStateMachine
from sentinel.models import (
    CapturedFrame,
    EmergencyDecision,
    ExitGateDecision,
    ExitGateEvaluation,
    IPCAction,
    IPCRequest,
    IPCResponse,
    SessionOutcome,
    SessionState,
    SupervisionLogEntry,
    SupervisionVerdict,
    SupervisorEvaluation,
    is_substantive_third_attempt,
    validate_offline_explanation,
)

# ---------------------------------------------------------------------------
# Constantes y textos de prueba realistas
# ---------------------------------------------------------------------------

FAKE_API_KEY = "AIzaSyPhase3ExitGateFakeKey0123456789abc"

VALID_OFFLINE_EXPLANATION_ES = (
    "Durante esta sesión estuve implementando los endpoints asíncronos de autenticación "
    "en FastAPI usando dependencias inyectables y validaciones con Pydantic. Además revisé "
    "la documentación oficial sobre manejo de excepciones HTTP, corregí un error de ciclo "
    "de eventos al ejecutar pytest con httpx y dejé cubiertos varios casos límite con "
    "pruebas unitarias deterministas en la terminal."
)

VALID_THIRD_ATTEMPT_EXPLANATION_ES = (
    "Estuve depurando el cliente asíncrono en Python, corrigiendo timeouts de lectura en "
    "httpx, revisando respuestas JSON estructuradas y ejecutando pruebas automatizadas "
    "desde la terminal para confirmar cada flujo."
)


# ---------------------------------------------------------------------------
# Dobles de prueba deterministas (0% red real, 0% GUI real)
# ---------------------------------------------------------------------------


class FakeClock:
    """Reloj inyectable determinista para `monotonic` y `epoch`."""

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


class DummyPowerMonitor:
    """Stub sin D-Bus para aislar las pruebas de `SentinelDaemon`."""

    def __init__(self) -> None:
        self._callback: Any = None
        self.started = False

    @property
    def is_paused(self) -> bool:
        return False

    def set_callback(self, callback: Any) -> None:
        self._callback = callback

    async def start(self) -> None:
        self.started = True

    async def stop(self) -> None:
        self.started = False


class RecordingCompositorAdapter(NullCompositorAdapter):
    """Subclase de `NullCompositorAdapter` que registra cada llamada a `start/stop_enforcement`."""

    def __init__(self) -> None:
        super().__init__()
        self.start_calls: list[dict[str, Any]] = []
        self.stop_calls: int = 0

    @property
    def exit_gate_only(self) -> bool:
        return self._exit_gate_only

    async def start_enforcement(
        self,
        allowed_apps: Sequence[str],
        *,
        exit_gate_only: bool = False,
        insistence_threshold: int = 3,
        insistence_window_sec: int = 20,
    ) -> None:
        self.start_calls.append(
            {
                "allowed_apps": list(allowed_apps),
                "exit_gate_only": bool(exit_gate_only),
                "insistence_threshold": insistence_threshold,
                "insistence_window_sec": insistence_window_sec,
            }
        )
        await super().start_enforcement(
            allowed_apps,
            exit_gate_only=exit_gate_only,
            insistence_threshold=insistence_threshold,
            insistence_window_sec=insistence_window_sec,
        )

    async def stop_enforcement(self) -> None:
        self.stop_calls += 1
        await super().stop_enforcement()


class StubExitSupervisor(VisionSupervisor):
    """Supervisor IA determinista con cola de respuestas o errores para Exit Gate y D-16."""

    def __init__(
        self,
        *,
        exit_responses: Sequence[ExitGateEvaluation | Exception] = (),
        emergency_responses: Sequence[EmergencyDecision | Exception] = (),
    ) -> None:
        self._exit_responses: list[ExitGateEvaluation | Exception] = list(exit_responses)
        self._emergency_responses: list[EmergencyDecision | Exception] = list(emergency_responses)
        self.exit_calls: list[dict[str, Any]] = []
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
        return SupervisorEvaluation(
            verdict=SupervisionVerdict.ON_TASK,
            confidence=0.95,
            activity_summary="Editando código Python en VS Code.",
        )

    async def evaluate_emergency_reason(
        self,
        reason: str,
        *,
        task_description: str = "",
    ) -> EmergencyDecision:
        self.emergency_calls.append({"reason": reason, "task_description": task_description})
        if not self._emergency_responses:
            return EmergencyDecision(approved=True, message="Emergencia aprobada.")
        item = self._emergency_responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    async def evaluate_exit_explanation(
        self,
        *,
        task_description: str,
        profile_name: str,
        planned_duration_seconds: int,
        activity_timeline: Sequence[dict[str, Any]],
        explanation: str,
        conversation_history: Sequence[dict[str, str]] = (),
        attempt_number: int = 1,
        max_attempts: int = 3,
    ) -> ExitGateEvaluation:
        self.exit_calls.append(
            {
                "task_description": task_description,
                "profile_name": profile_name,
                "planned_duration_seconds": planned_duration_seconds,
                "activity_timeline": list(activity_timeline),
                "explanation": explanation,
                "conversation_history": [dict(t) for t in conversation_history],
                "attempt_number": attempt_number,
                "max_attempts": max_attempts,
            }
        )
        if not self._exit_responses:
            raise AssertionError("StubExitSupervisor no tenía más respuestas configuradas.")
        item = self._exit_responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _gemini_json_response(payload: dict[str, Any], status_code: int = 200) -> httpx.Response:
    """Construye una respuesta HTTP estilo Gemini generateContent con JSON estructurado."""
    body = {
        "candidates": [
            {
                "content": {
                    "role": "model",
                    "parts": [{"text": json.dumps(payload, ensure_ascii=False)}],
                }
            }
        ]
    }
    return httpx.Response(status_code=status_code, json=body)


def _build_test_config(
    *,
    max_ai_attempts: int = 3,
    offline_min_chars: int = 250,
    offline_min_unique_words: int = 25,
    offline_cooldown_sec: int = 3,
    max_attempts_cooldown_sec: int = 2,
    exit_ai_timeout_sec: int = 12,
    emergency_ai_timeout_sec: int = 2,
    emergency_fallback_wait_sec: int = 2,
) -> AppConfig:
    toml_text = f"""
[general]
language = "es"
default_duration = "30m"
timer_mode = "active_time"
capture_monitors = "all"

[supervisor]
enabled = false
provider = "gemini"
model = "gemini-2.5-flash"

[exit_gate]
max_ai_attempts = {max_ai_attempts}
offline_min_chars = {offline_min_chars}
offline_min_unique_words = {offline_min_unique_words}
offline_cooldown_sec = {offline_cooldown_sec}
max_attempts_cooldown_sec = {max_attempts_cooldown_sec}
ai_timeout_sec = {exit_ai_timeout_sec}

[emergency]
ai_timeout_sec = {emergency_ai_timeout_sec}
fallback_wait_sec = {emergency_fallback_wait_sec}

[profiles.python]
description = "Programación Python"
allowed_apps = ["code", "konsole", "app.zen_browser.zen"]
blocked_domains = ["tiktok.com"]
ai_guidelines = "Permitido programar Python, usar terminal y documentación técnica."
""".lstrip()
    return load_config_from_string(toml_text)


async def _send_async_ipc(
    socket_path: Path,
    action: IPCAction | str,
    params: dict[str, Any] | None = None,
) -> IPCResponse:
    reader, writer = await asyncio.open_unix_connection(str(socket_path))
    try:
        req = IPCRequest(action=str(action), params=params or {})
        writer.write(req.to_ndjson())
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=8.0)
        assert line, "El demonio cerró el socket sin enviar respuesta."
        return IPCResponse.from_line(line)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def _make_phase3_daemon(
    tmp_path: Path,
    *,
    clock: FakeClock | None = None,
    config: AppConfig | None = None,
    vision_supervisor: VisionSupervisor | None = None,
    ai_emergency_evaluator: Callable[[str], Awaitable[tuple[bool, str]]] | None = None,
    ui_launcher: Callable[[], Awaitable[bool] | bool] | None = None,
    launch_ui_enabled: bool | None = None,
) -> tuple[SentinelDaemon, Path, RecordingCompositorAdapter, SessionStateMachine, FakeClock]:
    clk = clock or FakeClock()
    cfg = config or _build_test_config()
    sm = SessionStateMachine(
        state_path=tmp_path / "session.json",
        hmac_key_path=tmp_path / ".hmac_key",
        sessions_dir=tmp_path / "sessions",
        clock_monotonic=clk.monotonic,
        clock_epoch=clk.epoch,
    )
    compositor = RecordingCompositorAdapter()
    socket_path = tmp_path / "sentinel.sock"
    daemon = SentinelDaemon(
        config=cfg,
        socket_path=socket_path,
        state_machine=sm,
        compositor=compositor,
        power_monitor=DummyPowerMonitor(),  # type: ignore[arg-type]
        vision_supervisor=vision_supervisor,
        scheduler_enabled=False,
        ai_emergency_evaluator=ai_emergency_evaluator,
        ui_launcher=ui_launcher,
        launch_ui_enabled=launch_ui_enabled,
        notify_enabled=False,
        tick_interval_sec=60.0,  # Controlado por _run_tick() para determinismo
        clock_monotonic=clk.monotonic,
    )
    return daemon, socket_path, compositor, sm, clk


async def _start_and_lock_session(
    daemon: SentinelDaemon,
    socket_path: Path,
    clock: FakeClock,
    *,
    duration_seconds: int = 120,
    task: str = "Construir API asíncrona en FastAPI y tests con pytest",
    timeline_entries: Sequence[SupervisionLogEntry] = (),
) -> None:
    resp = await _send_async_ipc(
        socket_path,
        IPCAction.START,
        {
            "profile": "python",
            "duration_seconds": duration_seconds,
            "task": task,
        },
    )
    assert resp.ok is True, resp.error
    for entry in timeline_entries:
        daemon.state_machine.record_supervision_check(entry)
    clock.advance(float(duration_seconds))
    events = await daemon._run_tick()
    assert "timer_expired_locked" in events
    assert daemon.state_machine.session.state == SessionState.LOCKED_PENDING_EXPLANATION


def _isolate_cli_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    offline_cooldown_sec: int = 0,
    max_attempts_cooldown_sec: int = 0,
) -> tuple[Path, Path]:
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        f"""
[general]
language = "es"
default_duration = "30m"
timer_mode = "active_time"
capture_monitors = "all"

[supervisor]
enabled = false

[exit_gate]
max_ai_attempts = 3
offline_min_chars = 250
offline_min_unique_words = 25
offline_cooldown_sec = {offline_cooldown_sec}
max_attempts_cooldown_sec = {max_attempts_cooldown_sec}
ai_timeout_sec = 8

[emergency]
ai_timeout_sec = 2
fallback_wait_sec = 0

[profiles.python]
description = "Programación Python"
allowed_apps = ["code", "konsole", "app.zen_browser.zen"]
blocked_domains = ["tiktok.com"]
ai_guidelines = "Solo programación Python y documentación técnica."
""".lstrip(),
        encoding="utf-8",
    )
    data_dir = tmp_path / "data"
    run_dir = tmp_path / "run"
    sock_path = run_dir / "sentinel.sock"

    monkeypatch.setenv("SENTINEL_CONFIG_PATH", str(cfg_path))
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(data_dir))
    monkeypatch.setenv("SENTINEL_RUNTIME_DIR", str(run_dir))
    monkeypatch.setenv("SENTINEL_SOCKET_PATH", str(sock_path))

    # Garantizar ausencia total de entorno gráfico / compositor real
    for var in (
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "HYPRLAND_INSTANCE_SIGNATURE",
        "XDG_CURRENT_DESKTOP",
        "XDG_SESSION_DESKTOP",
        "DESKTOP_SESSION",
        "KDE_FULL_SESSION",
        "KDE_SESSION_VERSION",
    ):
        monkeypatch.delenv(var, raising=False)

    return cfg_path, sock_path


@contextmanager
def _run_daemon_in_background_thread(
    *,
    config: AppConfig,
    socket_path: Path,
    data_dir: Path,
    vision_supervisor: VisionSupervisor,
    duration_seconds: int = 60,
    task: str = "Implementar endpoints asíncronos y pruebas",
) -> Iterator[dict[str, Any]]:
    """Ejecuta un `SentinelDaemon` real en un hilo aislado en estado `LOCKED_PENDING_EXPLANATION`."""
    ready_event = threading.Event()
    stop_signal: dict[str, Any] = {}
    error_holder: list[BaseException] = []
    state_holder: dict[str, Any] = {}

    def _runner() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        stop_async = asyncio.Event()
        stop_signal["loop"] = loop
        stop_signal["event"] = stop_async

        async def _main() -> None:
            clock = FakeClock()
            sm = SessionStateMachine(
                state_path=data_dir / "session.json",
                hmac_key_path=data_dir / ".hmac_key",
                sessions_dir=data_dir / "sessions",
                clock_monotonic=clock.monotonic,
                clock_epoch=clock.epoch,
            )
            compositor = RecordingCompositorAdapter()
            daemon = SentinelDaemon(
                config=config,
                socket_path=socket_path,
                state_machine=sm,
                compositor=compositor,
                power_monitor=DummyPowerMonitor(),  # type: ignore[arg-type]
                vision_supervisor=vision_supervisor,
                scheduler_enabled=False,
                launch_ui_enabled=False,
                notify_enabled=False,
                tick_interval_sec=60.0,
                clock_monotonic=clock.monotonic,
            )
            state_holder["daemon"] = daemon
            state_holder["compositor"] = compositor
            state_holder["state_machine"] = sm
            state_holder["clock"] = clock

            await daemon.start()
            try:
                sm.start_session(config.get_profile("python"), duration_seconds, task)
                await daemon._start_compositor_enforcement(sm.session, exit_gate_only=False)
                clock.advance(float(duration_seconds))
                await daemon._run_tick()
                assert sm.session.state == SessionState.LOCKED_PENDING_EXPLANATION
                ready_event.set()
                await stop_async.wait()
            finally:
                await daemon.stop()

        try:
            loop.run_until_complete(_main())
        except BaseException as exc:  # noqa: BLE001
            error_holder.append(exc)
            ready_event.set()
        finally:
            loop.close()

    thread = threading.Thread(target=_runner, name="sentinel-test-daemon", daemon=True)
    thread.start()
    assert ready_event.wait(timeout=5.0), "Timeout arrancando SentinelDaemon de prueba."
    if error_holder:
        raise error_holder[0]

    try:
        yield state_holder
    finally:
        loop_obj = stop_signal.get("loop")
        ev_obj = stop_signal.get("event")
        if loop_obj is not None and ev_obj is not None and not loop_obj.is_closed():
            loop_obj.call_soon_threadsafe(ev_obj.set)
        thread.join(timeout=5.0)
        assert not thread.is_alive(), "El hilo del demonio de prueba no terminó limpiamente."


# ---------------------------------------------------------------------------
# 1. Validadores locales anti-relleno (`models.py`)
# ---------------------------------------------------------------------------


def test_offline_validator_rejects_short_repetitions_and_gibberish() -> None:
    # Explicación corta (< 250 chars)
    short = validate_offline_explanation("Estuve programando en Python y leyendo docs.")
    assert short.valid is False
    assert short.char_count < 250
    assert "250" in short.reason

    # Repetición de un solo carácter ("a" * 300)
    repeated_char = validate_offline_explanation("a" * 300)
    assert repeated_char.valid is False
    assert "repeticiones" in repeated_char.reason.lower()

    # Repetición de pocas palabras ("estudio python " * 40)
    few_words = validate_offline_explanation("estudio python " * 40)
    assert few_words.valid is False
    assert few_words.unique_word_count == 2
    assert "palabras distintas" in few_words.reason.lower()

    # Keyboard-mash clásico ("asdf qwer zxcv hjkl " * 20)
    mash_repeat = validate_offline_explanation("asdf qwer zxcv hjkl " * 20)
    assert mash_repeat.valid is False

    # Keyboard-mash con >= 25 palabras distintas (>= 250 chars) para ejercitar el detector directo
    mash_unique_tokens = [
        f"{stem}{suffix}"
        for stem in ("asdf", "qwer", "zxcv", "hjkl", "fdsa", "rewq")
        for suffix in ("uno", "dos", "tres", "cuatro", "cinco", "seis")
    ]
    mash_unique = validate_offline_explanation(" ".join(mash_unique_tokens))
    assert mash_unique.char_count >= 250
    assert mash_unique.unique_word_count >= 25
    assert mash_unique.valid is False
    assert "relleno" in mash_unique.reason.lower() or "sin sentido" in mash_unique.reason.lower()

    # Relleno sin vocales con >= 25 palabras distintas (>= 250 chars)
    consonants = "bcdfghjklmnpqrstvwxz"
    no_vowel_words = [
        f"{consonants[i % 10]}{consonants[(i + 3) % 15]}{consonants[(i + 7) % 19]}"
        f"{consonants[(i + 11) % 20]}{consonants[(i + 13) % 17]}k"
        for i in range(45)
    ]
    no_vowels = validate_offline_explanation(" ".join(no_vowel_words))
    assert no_vowels.char_count >= 250
    assert no_vowels.unique_word_count >= 25
    assert no_vowels.valid is False
    assert "sin sentido" in no_vowels.reason.lower() or "relleno" in no_vowels.reason.lower()


def test_offline_validator_accepts_realistic_spanish_explanation() -> None:
    result = validate_offline_explanation(VALID_OFFLINE_EXPLANATION_ES)
    assert result.valid is True
    assert result.char_count >= 250
    assert result.unique_word_count >= 25
    assert result.to_dict()["valid"] is True


def test_is_substantive_third_attempt_thresholds() -> None:
    # Acepta texto coherente >= 150 chars y >= 15 palabras únicas (aunque sea < 250 chars)
    assert 150 <= len(VALID_THIRD_ATTEMPT_EXPLANATION_ES) < 250
    ok = is_substantive_third_attempt(VALID_THIRD_ATTEMPT_EXPLANATION_ES)
    assert ok.valid is True
    assert ok.char_count >= 150
    assert ok.unique_word_count >= 15

    # Rechaza texto < 150 chars
    short = is_substantive_third_attempt("Arreglé unos bugs en Python y corrí pytest.")
    assert short.valid is False
    assert short.char_count < 150

    # Rechaza repeticiones de pocas palabras aunque supere 150 chars
    repetitive = is_substantive_third_attempt("trabajé mucho en python hoy " * 12)
    assert repetitive.valid is False
    assert repetitive.unique_word_count < 15


# ---------------------------------------------------------------------------
# 2. Transición persistente ACTIVE -> LOCKED_PENDING_EXPLANATION y reinicio
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_active_to_locked_transition_enforces_exit_gate_and_recovers_on_restart(
    tmp_path: Path,
) -> None:
    clock = FakeClock()
    # Verificar que SessionStateMachine activa exit_gate_enabled=True por defecto
    sm_default = SessionStateMachine(
        state_path=tmp_path / "default_sm.json",
        hmac_key_path=tmp_path / ".default_hmac",
        sessions_dir=tmp_path / "default_sessions",
        clock_monotonic=clock.monotonic,
        clock_epoch=clock.epoch,
    )
    sm_default.load_or_init()
    sm_default.start_session(_build_test_config().get_profile("python"), 60, "Tarea corta")
    clock.advance(60.0)
    rec_default, ev_default = sm_default.tick()
    assert rec_default.state == SessionState.LOCKED_PENDING_EXPLANATION
    assert "timer_expired_locked" in ev_default

    # Ahora probar el ciclo completo sobre SentinelDaemon + recuperación tras reinicio
    daemon_dir = tmp_path / "daemon_restart"
    ui_launches_1: list[str] = []

    async def launcher_1() -> bool:
        ui_launches_1.append("launched_1")
        return True

    daemon1, sock1, comp1, sm1, clk1 = _make_phase3_daemon(
        daemon_dir,
        ui_launcher=launcher_1,
        launch_ui_enabled=True,
    )
    await daemon1.start()
    try:
        start_resp = await _send_async_ipc(
            sock1,
            IPCAction.START,
            {
                "profile": "python",
                "duration_seconds": 90,
                "task": "Refactorizar Puerta de Salida",
            },
        )
        assert start_resp.ok is True
        assert comp1.is_enforcing is True
        assert comp1.exit_gate_only is False
        assert ui_launches_1 == []

        # Avanzar reloj hasta 00:00 y ejecutar _run_tick()
        clk1.advance(90.0)
        events = await daemon1._run_tick()
        assert "timer_expired_locked" in events
        assert sm1.session.state == SessionState.LOCKED_PENDING_EXPLANATION
        assert sm1.session.remaining_work_seconds == pytest.approx(0.0)
        assert comp1.is_enforcing is True
        assert comp1.exit_gate_only is True
        assert comp1.start_calls[-1]["exit_gate_only"] is True
        assert ui_launches_1 == ["launched_1"]

        # Confirmar firma HMAC válida en session.json
        state_file = daemon_dir / "session.json"
        assert state_file.is_file()
        persisted = json.loads(state_file.read_text(encoding="utf-8"))
        assert persisted["state"] == str(SessionState.LOCKED_PENDING_EXPLANATION)
        assert persisted["hmac_sig"]
    finally:
        await daemon1.stop()

    # Reiniciar un nuevo SentinelDaemon apuntando al mismo state_path firmado HMAC
    ui_launches_2: list[str] = []

    def launcher_2() -> bool:
        ui_launches_2.append("launched_2")
        return True

    daemon2, sock2, comp2, sm2, _ = _make_phase3_daemon(
        daemon_dir,
        ui_launcher=launcher_2,
        launch_ui_enabled=True,
    )
    await daemon2.start()
    try:
        assert sm2.tamper_detected is False
        assert sm2.session.state == SessionState.LOCKED_PENDING_EXPLANATION
        assert comp2.is_enforcing is True
        assert comp2.exit_gate_only is True
        assert len(comp2.start_calls) == 1
        assert comp2.start_calls[0]["exit_gate_only"] is True
        assert ui_launches_2 == ["launched_2"]

        st = await _send_async_ipc(sock2, IPCAction.EXIT_GATE_STATUS)
        assert st.ok is True
        assert st.data["locked"] is True
        assert st.data["summary"]["task_description"] == "Refactorizar Puerta de Salida"
    finally:
        await daemon2.stop()


# ---------------------------------------------------------------------------
# 3. Evaluación cruzada IA (GeminiSupervisor + EXIT_GATE_SYSTEM_PROMPT)
# ---------------------------------------------------------------------------


def test_exit_gate_system_prompt_audit_forbids_revealing_log() -> None:
    prompt_lower = EXIT_GATE_SYSTEM_PROMPT.lower()
    # Regla estricta anti-pistas en caso de contradicción (PLAN.md §4.2, D-13)
    assert "prohibido revelar" in prompt_lower
    assert "contradic" in prompt_lower
    assert "no es un examen universitario" in prompt_lower
    assert "ask_followup" in prompt_lower
    assert "approve" in prompt_lower

    # Esquema JSON estructurado
    assert EXIT_GATE_RESPONSE_SCHEMA["properties"]["decision"]["enum"] == [
        "APPROVE",
        "ASK_FOLLOWUP",
    ]
    assert EXIT_GATE_RESPONSE_SCHEMA["properties"]["contradiction_detected"]["type"] == "BOOLEAN"
    assert set(EXIT_GATE_RESPONSE_SCHEMA["required"]) == {
        "decision",
        "message",
        "contradiction_detected",
    }


@pytest.mark.asyncio
async def test_gemini_exit_explanation_mock_transport_contradiction_and_vague_then_approve(
    tmp_path: Path,
) -> None:
    captured_requests: list[httpx.Request] = []
    captured_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        body = json.loads(request.content.decode("utf-8"))
        captured_bodies.append(body)
        user_text = body["contents"][0]["parts"][0]["text"]
        # Extraer la explicación actual al final del prompt
        current_expl = user_text.split("Explicación actual del usuario:", 1)[-1].lower()

        if "árboles binarios" in current_expl or "sql" in current_expl:
            return _gemini_json_response(
                {
                    "decision": "ASK_FOLLOWUP",
                    "message": (
                        "Los registros de actividad de la sesión no coinciden con árboles binarios "
                        "ni SQL. Describe honestamente qué estuviste construyendo realmente."
                    ),
                    "contradiction_detected": True,
                }
            )
        if "aprendí mucho" in current_expl and "fastapi" not in current_expl:
            return _gemini_json_response(
                {
                    "decision": "ASK_FOLLOWUP",
                    "message": (
                        "Es muy general. Menciona brevemente qué librería o problema concreto "
                        "estuviste trabajando en el editor y en la terminal."
                    ),
                    "contradiction_detected": False,
                }
            )
        return _gemini_json_response(
            {
                "decision": "APPROVE",
                "message": "Excelente resumen, coherente con tu sesión. ¡Desbloqueando!",
                "contradiction_detected": False,
            }
        )

    timeline_entries = [
        SupervisionLogEntry(
            verdict=SupervisionVerdict.ON_TASK,
            confidence=0.95,
            active_app="code",
            activity_summary="Editando rutas asíncronas de FastAPI en VS Code.",
        ),
        SupervisionLogEntry(
            verdict=SupervisionVerdict.ON_TASK,
            confidence=0.92,
            active_app="konsole",
            activity_summary="Ejecutando pruebas unitarias con pytest en Konsole.",
        ),
    ]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        supervisor = GeminiSupervisor(
            model="gemini-2.5-flash",
            api_key_loader=lambda: FAKE_API_KEY,
            http_client=http_client,
            exit_gate_timeout_sec=10.0,
        )

        # Caso A (contradicción directa contra GeminiSupervisor)
        timeline_dicts = [e.to_dict() for e in timeline_entries]
        eval_contradiction = await supervisor.evaluate_exit_explanation(
            task_description="Construir API FastAPI con pytest",
            profile_name="python",
            planned_duration_seconds=3600,
            activity_timeline=timeline_dicts,
            explanation="Estuve estudiando árboles binarios y consultas SQL todo el tiempo.",
            conversation_history=[],
            attempt_number=1,
            max_attempts=3,
        )
        assert eval_contradiction.decision == ExitGateDecision.ASK_FOLLOWUP
        assert eval_contradiction.contradiction_detected is True
        assert "fastapi" not in eval_contradiction.message.lower()

        req0 = captured_requests[0]
        assert req0.headers.get("x-goog-api-key") == FAKE_API_KEY
        assert FAKE_API_KEY not in str(req0.url)
        assert "key=" not in str(req0.url)
        assert captured_bodies[0]["generationConfig"]["responseSchema"] == EXIT_GATE_RESPONSE_SCHEMA
        prompt0 = captured_bodies[0]["contents"][0]["parts"][0]["text"]
        assert "Editando rutas asíncronas de FastAPI en VS Code." in prompt0
        assert "Ejecutando pruebas unitarias con pytest en Konsole." in prompt0
        assert "Intento actual: 1/3" in prompt0

        # Caso B (vago -> intento 2 aprobado end-to-end en SentinelDaemon)
        daemon, sock, comp, sm, clk = _make_phase3_daemon(
            tmp_path,
            vision_supervisor=supervisor,
        )
        await daemon.start()
        try:
            await _start_and_lock_session(
                daemon,
                sock,
                clk,
                duration_seconds=120,
                task="Construir API FastAPI con pytest",
                timeline_entries=timeline_entries,
            )

            # Intento 1: demasiado vago -> ASK_FOLLOWUP
            resp1 = await _send_async_ipc(
                sock,
                IPCAction.EXIT_GATE_SUBMIT,
                {"explanation": "Estudié Python y aprendí mucho."},
            )
            assert resp1.ok is True
            assert resp1.data["unlocked"] is False
            assert resp1.data["decision"] == str(ExitGateDecision.ASK_FOLLOWUP)
            assert resp1.data["contradiction_detected"] is False
            assert resp1.data["attempts"] == 1
            assert comp.is_enforcing is True
            assert sm.session.state == SessionState.LOCKED_PENDING_EXPLANATION

            # Intento 2: explicación concreta -> APPROVE -> IDLE (COMPLETED)
            resp2 = await _send_async_ipc(
                sock,
                IPCAction.EXIT_GATE_SUBMIT,
                {
                    "explanation": (
                        "Estuve armando endpoints asíncronos con FastAPI en VS Code y "
                        "corriendo la suite de pruebas con pytest desde Konsole."
                    )
                },
            )
            assert resp2.ok is True
            assert resp2.data["unlocked"] is True
            assert resp2.data["decision"] == str(ExitGateDecision.APPROVE)
            assert resp2.data["outcome"] == str(SessionOutcome.COMPLETED)
            assert resp2.data["session"]["state"] == str(SessionState.IDLE)
            assert sm.session.state == SessionState.IDLE
            assert sm.session.outcome == SessionOutcome.COMPLETED
            assert comp.is_enforcing is False

            # Verificar que la petición del intento 2 envió historial previo y attempt_number=2
            prompt2 = captured_bodies[-1]["contents"][0]["parts"][0]["text"]
            assert "Intento actual: 2/3" in prompt2
            assert "Historial previo de la conversación" in prompt2
            assert "Estudié Python y aprendí mucho." in prompt2
            assert "Editando rutas asíncronas de FastAPI en VS Code." in prompt2
            assert captured_requests[-1].headers.get("x-goog-api-key") == FAKE_API_KEY
        finally:
            await daemon.stop()


# ---------------------------------------------------------------------------
# 4. Tope de 3 intentos (`max_ai_attempts = 3`, PLAN.md §4.3)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_exit_gate_max_attempts_cooldown_and_force_unlock(tmp_path: Path) -> None:
    supervisor = StubExitSupervisor(
        exit_responses=[
            ExitGateEvaluation(
                decision=ExitGateDecision.ASK_FOLLOWUP,
                message="Aporta más detalle técnico (intento 1).",
                contradiction_detected=False,
            ),
            ExitGateEvaluation(
                decision=ExitGateDecision.ASK_FOLLOWUP,
                message="Describe qué pruebas corriste exactamente (intento 2).",
                contradiction_detected=False,
            ),
            ExitGateEvaluation(
                decision=ExitGateDecision.ASK_FOLLOWUP,
                message="Sigue faltando claridad sobre el resultado (intento 3).",
                contradiction_detected=False,
            ),
        ]
    )
    cfg = _build_test_config(max_ai_attempts=3, max_attempts_cooldown_sec=2)
    daemon, sock, comp, sm, clk = _make_phase3_daemon(
        tmp_path,
        config=cfg,
        vision_supervisor=supervisor,
    )
    await daemon.start()
    try:
        await _start_and_lock_session(daemon, sock, clk, duration_seconds=60)

        # Intentos 1 y 2 rechazados -> aún no se habilita Reflexión Forzada
        r1 = await _send_async_ipc(
            sock,
            IPCAction.EXIT_GATE_SUBMIT,
            {"explanation": VALID_THIRD_ATTEMPT_EXPLANATION_ES},
        )
        assert r1.ok is True
        assert r1.data["attempts"] == 1
        assert r1.data["max_attempts_ready"] is False

        r2 = await _send_async_ipc(
            sock,
            IPCAction.EXIT_GATE_SUBMIT,
            {"explanation": VALID_THIRD_ATTEMPT_EXPLANATION_ES},
        )
        assert r2.ok is True
        assert r2.data["attempts"] == 2
        assert r2.data["max_attempts_ready"] is False

        # Intento 3 rechazado con texto sustantivo (>150 chars coherentes) -> habilita token
        r3 = await _send_async_ipc(
            sock,
            IPCAction.EXIT_GATE_SUBMIT,
            {"explanation": VALID_THIRD_ATTEMPT_EXPLANATION_ES},
        )
        assert r3.ok is True
        assert r3.data["unlocked"] is False
        assert r3.data["attempts"] == 3
        assert r3.data["max_attempts_ready"] is True
        force_token = r3.data["token"]
        assert force_token

        # Intento prematuro antes de cumplir max_attempts_cooldown_sec -> WAIT_INCOMPLETE
        early = await _send_async_ipc(
            sock,
            IPCAction.EXIT_GATE_FORCE_UNLOCK,
            {
                "explanation": VALID_THIRD_ATTEMPT_EXPLANATION_ES,
                "token": force_token,
            },
        )
        assert early.ok is False
        assert early.error_code == "WAIT_INCOMPLETE"
        assert comp.is_enforcing is True
        assert sm.session.state == SessionState.LOCKED_PENDING_EXPLANATION

        # Avanzar el reloj inyectado más allá de max_attempts_cooldown_sec (2s)
        clk.advance(2.5)
        unlocked = await _send_async_ipc(
            sock,
            IPCAction.EXIT_GATE_FORCE_UNLOCK,
            {
                "explanation": VALID_THIRD_ATTEMPT_EXPLANATION_ES,
                "token": force_token,
            },
        )
        assert unlocked.ok is True
        assert unlocked.data["unlocked"] is True
        assert unlocked.data["outcome"] == str(SessionOutcome.UNLOCKED_MAX_ATTEMPTS)
        assert unlocked.data["session"]["state"] == str(SessionState.IDLE)
        assert sm.session.state == SessionState.IDLE
        assert sm.session.outcome == SessionOutcome.UNLOCKED_MAX_ATTEMPTS
        assert comp.is_enforcing is False
    finally:
        await daemon.stop()


# ---------------------------------------------------------------------------
# 5. Fallback Offline automático en la Puerta de Salida (D-13, PLAN.md §6.3)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_exit_gate_offline_fallback_retries_once_validates_and_unlocks(
    tmp_path: Path,
) -> None:
    supervisor = StubExitSupervisor(
        exit_responses=[
            AITransientError("HTTP 429 Too Many Requests (cuota agotada)", status_code=429),
            AITransientError("HTTP 429 Too Many Requests (reintento fallido)", status_code=429),
        ]
    )
    cfg = _build_test_config(
        offline_min_chars=250,
        offline_min_unique_words=25,
        offline_cooldown_sec=3,
    )
    daemon, sock, comp, sm, clk = _make_phase3_daemon(
        tmp_path,
        config=cfg,
        vision_supervisor=supervisor,
    )
    await daemon.start()
    try:
        await _start_and_lock_session(daemon, sock, clk, duration_seconds=60)

        # Enviar explicación -> demonio reintenta 1 vez (2 llamadas totales) y conmuta a OFFLINE_FALLBACK
        submit_resp = await _send_async_ipc(
            sock,
            IPCAction.EXIT_GATE_SUBMIT,
            {"explanation": "Estuve trabajando en la API de FastAPI."},
        )
        assert submit_resp.ok is True
        assert len(supervisor.exit_calls) == 2
        assert submit_resp.data["unlocked"] is False
        assert submit_resp.data["decision"] == "OFFLINE_FALLBACK"
        assert submit_resp.data["offline_mode_active"] is True
        offline_token = submit_resp.data["token"]
        assert offline_token

        # Texto corto o relleno -> OFFLINE_VALIDATION_FAILED
        bad_short = await _send_async_ipc(
            sock,
            IPCAction.EXIT_GATE_OFFLINE_UNLOCK,
            {"explanation": "Muy corto", "token": offline_token},
        )
        assert bad_short.ok is False
        assert bad_short.error_code == "OFFLINE_VALIDATION_FAILED"

        bad_filler = await _send_async_ipc(
            sock,
            IPCAction.EXIT_GATE_OFFLINE_UNLOCK,
            {"explanation": "asdf qwer zxcv hjkl " * 20, "token": offline_token},
        )
        assert bad_filler.ok is False
        assert bad_filler.error_code == "OFFLINE_VALIDATION_FAILED"

        # Texto válido pero cooldown incompleto -> WAIT_INCOMPLETE
        early = await _send_async_ipc(
            sock,
            IPCAction.EXIT_GATE_OFFLINE_UNLOCK,
            {"explanation": VALID_OFFLINE_EXPLANATION_ES, "token": offline_token},
        )
        assert early.ok is False
        assert early.error_code == "WAIT_INCOMPLETE"
        assert comp.is_enforcing is True

        # Avanzar reloj inyectado más allá de offline_cooldown_sec (3s) -> desbloqueo exitoso
        clk.advance(3.5)
        done = await _send_async_ipc(
            sock,
            IPCAction.EXIT_GATE_OFFLINE_UNLOCK,
            {"explanation": VALID_OFFLINE_EXPLANATION_ES, "token": offline_token},
        )
        assert done.ok is True
        assert done.data["unlocked"] is True
        assert done.data["outcome"] == str(SessionOutcome.UNLOCKED_OFFLINE_FALLBACK)
        assert done.data["session"]["state"] == str(SessionState.IDLE)
        assert sm.session.state == SessionState.IDLE
        assert sm.session.outcome == SessionOutcome.UNLOCKED_OFFLINE_FALLBACK
        assert comp.is_enforcing is False
    finally:
        await daemon.stop()


# ---------------------------------------------------------------------------
# 6. Escape Hatch D-16 desde LOCKED_PENDING_EXPLANATION
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_emergency_escape_hatch_from_locked_ai_approve_and_timeout_fallback(
    tmp_path: Path,
) -> None:
    # Subcaso A: Aprobación inmediata por IA en <= 8s desde LOCKED_PENDING_EXPLANATION
    supervisor_ok = StubExitSupervisor(
        emergency_responses=[
            EmergencyDecision(
                approved=True,
                message="Emergencia médica genuina confirmada. Desbloqueando de inmediato.",
            )
        ]
    )
    daemon_a, sock_a, comp_a, sm_a, clk_a = _make_phase3_daemon(
        tmp_path / "emergency_ok",
        config=_build_test_config(emergency_ai_timeout_sec=8, emergency_fallback_wait_sec=2),
        vision_supervisor=supervisor_ok,
    )
    await daemon_a.start()
    try:
        await _start_and_lock_session(daemon_a, sock_a, clk_a, duration_seconds=60)
        assert comp_a.exit_gate_only is True

        ev_ok = await _send_async_ipc(
            sock_a,
            IPCAction.EMERGENCY_EVALUATE,
            {"reason": "Llamada médica urgente de la clínica familiar"},
        )
        assert ev_ok.ok is True
        assert ev_ok.data["unlocked"] is True
        assert ev_ok.data["ai_approved"] is True
        assert ev_ok.data["fallback_required"] is False
        assert ev_ok.data["session"]["state"] == str(SessionState.IDLE)
        assert ev_ok.data["session"]["outcome"] == str(SessionOutcome.ABORTED_EMERGENCY)
        assert sm_a.session.state == SessionState.IDLE
        assert sm_a.session.outcome == SessionOutcome.ABORTED_EMERGENCY
        assert comp_a.is_enforcing is False
    finally:
        await daemon_a.stop()

    # Subcaso B: Timeout de IA desde LOCKED_PENDING_EXPLANATION -> respaldo local + confirmación
    async def slow_emergency_evaluator(reason: str) -> tuple[bool, str]:
        await asyncio.sleep(5.0)
        return True, "Demasiado tarde"

    daemon_b, sock_b, comp_b, sm_b, clk_b = _make_phase3_daemon(
        tmp_path / "emergency_timeout",
        config=_build_test_config(emergency_ai_timeout_sec=1, emergency_fallback_wait_sec=2),
        ai_emergency_evaluator=slow_emergency_evaluator,
    )
    await daemon_b.start()
    try:
        await _start_and_lock_session(daemon_b, sock_b, clk_b, duration_seconds=60)

        ev_fb = await _send_async_ipc(
            sock_b,
            IPCAction.EMERGENCY_EVALUATE,
            {"reason": "Se cortó la luz y debo guardar trabajo urgente"},
        )
        assert ev_fb.ok is True
        assert ev_fb.data["unlocked"] is False
        assert ev_fb.data["fallback_required"] is True
        assert ev_fb.data["fallback_wait_sec"] == 2
        token = ev_fb.data["token"]
        assert token

        # Confirmación prematura -> WAIT_INCOMPLETE
        early = await _send_async_ipc(
            sock_b,
            IPCAction.EMERGENCY_CONFIRM,
            {"token": token, "reason": "Se cortó la luz", "confirmed": True},
        )
        assert early.ok is False
        assert early.error_code == "WAIT_INCOMPLETE"
        assert comp_b.is_enforcing is True

        # Avanzar reloj inyectado y confirmar -> desbloqueo ABORTED_EMERGENCY
        clk_b.advance(2.5)
        confirm = await _send_async_ipc(
            sock_b,
            IPCAction.EMERGENCY_CONFIRM,
            {"token": token, "reason": "Se cortó la luz", "confirmed": True},
        )
        assert confirm.ok is True
        assert confirm.data["unlocked"] is True
        assert confirm.data["session"]["state"] == str(SessionState.IDLE)
        assert confirm.data["session"]["outcome"] == str(SessionOutcome.ABORTED_EMERGENCY)
        assert sm_b.session.state == SessionState.IDLE
        assert comp_b.is_enforcing is False
    finally:
        await daemon_b.stop()


# ---------------------------------------------------------------------------
# 7. Pruebas CLI `sentinel unlock --cli` (sin entorno gráfico)
# ---------------------------------------------------------------------------


def test_cli_unlock_against_real_daemon_ai_approved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, sock_path = _isolate_cli_env(tmp_path, monkeypatch, offline_cooldown_sec=0)
    cfg = _build_test_config(offline_cooldown_sec=0)
    supervisor = StubExitSupervisor(
        exit_responses=[
            ExitGateEvaluation(
                decision=ExitGateDecision.APPROVE,
                message="Buen avance con FastAPI y pytest. Desbloqueando.",
                contradiction_detected=False,
            )
        ]
    )

    with _run_daemon_in_background_thread(
        config=cfg,
        socket_path=sock_path,
        data_dir=tmp_path / "data",
        vision_supervisor=supervisor,
    ) as ctx:
        runner = CliRunner()
        res = runner.invoke(
            cli_module.main,
            ["unlock", "--cli"],
            input="Implementé endpoints FastAPI y ejecuté pytest en la terminal.\n",
        )
        assert res.exit_code == 0, res.output
        assert "COMPLETED" in res.output or "completada" in res.output.lower()
        assert ctx["state_machine"].session.state == SessionState.IDLE
        assert ctx["state_machine"].session.outcome == SessionOutcome.COMPLETED
        assert ctx["compositor"].is_enforcing is False


def test_cli_unlock_against_real_daemon_offline_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, sock_path = _isolate_cli_env(tmp_path, monkeypatch, offline_cooldown_sec=0)
    cfg = _build_test_config(offline_cooldown_sec=0)
    supervisor = StubExitSupervisor(
        exit_responses=[
            AITransientError("Sin conexión de red", status_code=None),
            AITransientError("Sin conexión de red (reintento)", status_code=None),
        ]
    )

    with _run_daemon_in_background_thread(
        config=cfg,
        socket_path=sock_path,
        data_dir=tmp_path / "data",
        vision_supervisor=supervisor,
    ) as ctx:
        runner = CliRunner()
        # 1a entrada corta dispara fallo IA -> Modo Offline y se rechaza localmente;
        # 2a entrada cumple >=250 chars y >=25 palabras distintas -> desbloquea
        res = runner.invoke(
            cli_module.main,
            ["unlock", "--cli"],
            input=f"Avancé poco hoy.\n{VALID_OFFLINE_EXPLANATION_ES}\n",
        )
        assert res.exit_code == 0, res.output
        assert "UNLOCKED_OFFLINE_FALLBACK" in res.output
        assert len(supervisor.exit_calls) == 2
        assert ctx["state_machine"].session.state == SessionState.IDLE
        assert ctx["state_machine"].session.outcome == SessionOutcome.UNLOCKED_OFFLINE_FALLBACK
        assert ctx["compositor"].is_enforcing is False


def test_cli_unlock_standalone_without_daemon_clears_locked_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isolate_cli_env(tmp_path, monkeypatch, offline_cooldown_sec=0)
    clock = FakeClock()
    sm = SessionStateMachine(
        clock_monotonic=clock.monotonic,
        clock_epoch=clock.epoch,
    )
    sm.load_or_init()
    cfg = _build_test_config(offline_cooldown_sec=0)
    sm.start_session(cfg.get_profile("python"), 60, "Sesión bloqueada sin demonio")
    clock.advance(60.0)
    rec, events = sm.tick()
    assert rec.state == SessionState.LOCKED_PENDING_EXPLANATION
    assert "timer_expired_locked" in events

    runner = CliRunner()
    res = runner.invoke(
        cli_module.main,
        ["unlock", "--cli"],
        input=f"{VALID_OFFLINE_EXPLANATION_ES}\n",
    )
    assert res.exit_code == 0, res.output
    assert "UNLOCKED_OFFLINE_FALLBACK" in res.output

    reloaded = SessionStateMachine().load_or_init()
    assert reloaded.state == SessionState.IDLE
    assert reloaded.outcome == SessionOutcome.UNLOCKED_OFFLINE_FALLBACK
    assert reloaded.exit_explanation == VALID_OFFLINE_EXPLANATION_ES


# ---------------------------------------------------------------------------
# 8. Smoke test headless de PyQt6 (`QT_QPA_PLATFORM=offscreen`)
# ---------------------------------------------------------------------------


def test_pyqt6_exit_gate_window_and_emergency_dialog_offscreen(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")

    from PyQt6.QtCore import Qt
    from PyQt6.QtGui import QCloseEvent
    from PyQt6.QtWidgets import QApplication

    from sentinel.ui.exit_gate import EmergencyDialog, ExitGateWindow

    existing_app = QApplication.instance()
    app = existing_app if isinstance(existing_app, QApplication) else QApplication(["sentinel-ui"])

    window = ExitGateWindow(auto_refresh=False)
    emergency_dialog: EmergencyDialog | None = None
    try:
        # Identidad Wayland + bandera WindowStaysOnTopHint
        assert app.applicationName() == "sentinel-ui"
        assert app.desktopFileName() == "org.sentinel.ui"
        assert bool(window.windowFlags() & Qt.WindowType.WindowStaysOnTopHint) is True
        assert window.isModal() is True
        assert window.is_unlocked is False

        # Cierre bloqueado mientras la sesión siga bloqueada
        close_ev = QCloseEvent()
        window.closeEvent(close_ev)
        assert close_ev.isAccepted() is False

        # Aplicar payload de estado con resumen y conversación
        window.apply_status_payload(
            {
                "locked": True,
                "session": {
                    "profile_name": "python",
                    "task_description": "Implementar cliente async httpx y tests",
                    "planned_duration_seconds": 3600,
                    "strikes": 1,
                },
                "summary": {
                    "profile_name": "python",
                    "task_description": "Implementar cliente async httpx y tests",
                    "planned_duration_seconds": 3600,
                    "planned_formatted": "1h 00m 00s",
                    "strikes": 1,
                    "on_task_count": 10,
                    "off_task_count": 1,
                    "uncertain_count": 0,
                    "skipped_offline_count": 0,
                },
                "attempts": 1,
                "max_ai_attempts": 3,
                "conversation": [
                    {"role": "user", "content": "Estudié Python hoy."},
                    {
                        "role": "assistant",
                        "content": "Menciona qué librería o módulo probaste en tu código.",
                    },
                ],
                "offline_mode_active": False,
                "offline_min_chars": 250,
                "offline_min_unique_words": 25,
                "offline_cooldown_sec": 60,
                "max_attempts_ready": False,
                "max_attempts_cooldown_sec": 120,
            }
        )
        assert "python" in window.summary_label.text()
        assert "Implementar cliente async httpx y tests" in window.summary_label.text()
        assert "10" in window.summary_label.text()
        conv_text = window.conversation_view.toPlainText()
        assert "Estudié Python hoy." in conv_text
        assert "Menciona qué librería o módulo probaste" in conv_text
        assert window.attempt_label.text() == "Intento 1 / 3"
        assert window.offline_panel.isHidden() is True
        assert window.force_panel.isHidden() is True

        # Activar Modo Validación Offline mediante apply_submit_payload
        window.apply_submit_payload(
            {
                "unlocked": False,
                "decision": "OFFLINE_FALLBACK",
                "message": "Sin conexión con Gemini. Modo Validación Offline activo.",
                "offline_mode_active": True,
                "offline_min_chars": 250,
                "offline_min_unique_words": 25,
                "offline_cooldown_sec": 0,
                "offline_remaining_wait_sec": 0,
                "token": "offline-tok-123",
            }
        )
        assert window.offline_panel.isHidden() is False
        # Con texto insuficiente el botón offline permanece deshabilitado
        window.explanation_input.setPlainText("Texto corto")
        assert window.offline_unlock_button.isEnabled() is False
        # Con texto válido (>=250 chars y >=25 palabras únicas) y cooldown 0s se habilita
        window.explanation_input.setPlainText(VALID_OFFLINE_EXPLANATION_ES)
        assert window.offline_unlock_button.isEnabled() is True

        # Verificar existencia y comportamiento headless de EmergencyDialog
        emergency_dialog = EmergencyDialog(parent=window)
        assert bool(emergency_dialog.windowFlags() & Qt.WindowType.WindowStaysOnTopHint) is True
        assert emergency_dialog.is_unlocked is False
        assert emergency_dialog.fallback_panel.isHidden() is True

        emergency_dialog.reason_input.setText("Urgencia médica familiar")
        emergency_dialog.apply_evaluate_response(
            IPCResponse(
                ok=True,
                data={
                    "unlocked": False,
                    "fallback_required": True,
                    "fallback_wait_sec": 0,
                    "token": "em-tok-123",
                    "message": "Respaldo local activo.",
                },
            )
        )
        assert emergency_dialog.fallback_panel.isHidden() is False
        assert emergency_dialog.confirm_button.isEnabled() is True

        emergency_dialog.apply_confirm_response(
            IPCResponse(ok=True, data={"unlocked": True, "cancelled": False})
        )
        assert emergency_dialog.is_unlocked is True
    finally:
        if emergency_dialog is not None:
            emergency_dialog.close()
            emergency_dialog.deleteLater()
        window._unlocked = True
        window.close()
        window.deleteLater()
        app.processEvents()
