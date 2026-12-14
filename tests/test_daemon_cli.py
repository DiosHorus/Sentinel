"""Pruebas de integración asíncronas para `SentinelDaemon` y pruebas CLI con `CliRunner`."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import sentinel.cli as cli_module
from sentinel.compositors import NullCompositorAdapter
from sentinel.config import AppConfig, load_config_from_string
from sentinel.daemon.server import SentinelDaemon
from sentinel.daemon.state_machine import SessionStateMachine
from sentinel.models import (
    DoctorCheck,
    IPCAction,
    IPCRequest,
    IPCResponse,
    SessionOutcome,
    SessionState,
)


class DummyPowerMonitor:
    """Stub sin D-Bus para aislar las pruebas de integración de `SentinelDaemon`."""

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


def _build_test_config(*, ai_timeout_sec: int = 8, fallback_wait_sec: int = 1) -> AppConfig:
    toml_text = f"""
[general]
language = "es"
default_duration = "30m"
timer_mode = "active_time"
capture_monitors = "all"

[emergency]
ai_timeout_sec = {ai_timeout_sec}
fallback_wait_sec = {fallback_wait_sec}

[profiles.python]
description = "Programación Python"
allowed_apps = ["code", "konsole", "app.zen_browser.zen"]
blocked_domains = ["tiktok.com", "x.com"]
ai_guidelines = "Permitido programar Python y leer documentación."

[profiles.estudio]
description = "Estudio académico"
allowed_apps = ["okular", "libreoffice", "zen"]
blocked_domains = ["twitch.tv"]
ai_guidelines = "Permitido leer apuntes y PDFs."
"""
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
        line = await asyncio.wait_for(reader.readline(), timeout=5.0)
        assert line, "El demonio cerró el socket sin enviar respuesta."
        return IPCResponse.from_line(line)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def _make_daemon(
    tmp_path: Path,
    *,
    ai_timeout_sec: int = 8,
    fallback_wait_sec: int = 1,
    ai_emergency_evaluator: Callable[[str], Awaitable[tuple[bool, str]]] | None = None,
) -> tuple[SentinelDaemon, Path, NullCompositorAdapter]:
    socket_path = tmp_path / "sentinel.sock"
    config = _build_test_config(
        ai_timeout_sec=ai_timeout_sec,
        fallback_wait_sec=fallback_wait_sec,
    )
    state_machine = SessionStateMachine(
        state_path=tmp_path / "session.json",
        hmac_key_path=tmp_path / ".hmac_key",
        sessions_dir=tmp_path / "sessions",
    )
    compositor = NullCompositorAdapter()
    daemon = SentinelDaemon(
        config=config,
        socket_path=socket_path,
        state_machine=state_machine,
        compositor=compositor,
        power_monitor=DummyPowerMonitor(),  # type: ignore[arg-type]
        ai_emergency_evaluator=ai_emergency_evaluator,
        notify_enabled=False,
    )
    return daemon, socket_path, compositor


# ---------------------------------------------------------------------------
# Integración asíncrona de SentinelDaemon sobre Unix Socket temporal
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_daemon_core_ipc_and_local_emergency_fallback(tmp_path: Path) -> None:
    daemon, socket_path, compositor = _make_daemon(tmp_path, fallback_wait_sec=1)
    await daemon.start()
    try:
        # 1) ping
        ping = await _send_async_ipc(socket_path, IPCAction.PING)
        assert ping.ok is True
        assert ping.data["pong"] is True

        # 2) profiles_list y profiles_show
        plist = await _send_async_ipc(socket_path, IPCAction.PROFILES_LIST)
        assert plist.ok is True
        names = {p["name"] for p in plist.data["profiles"]}
        assert {"python", "estudio"}.issubset(names)

        pshow = await _send_async_ipc(
            socket_path, IPCAction.PROFILES_SHOW, {"name": "python"}
        )
        assert pshow.ok is True
        assert pshow.data["profile"]["name"] == "python"

        # 3) doctor
        doc = await _send_async_ipc(socket_path, IPCAction.DOCTOR)
        assert doc.ok is True
        assert isinstance(doc.data["checks"], list)
        assert len(doc.data["checks"]) >= 1

        # 4) start y status
        started = await _send_async_ipc(
            socket_path,
            IPCAction.START,
            {
                "profile": "python",
                "duration_seconds": 1800,
                "task": "Implementar pruebas de integración",
                "dev_timeout_seconds": None,
            },
        )
        assert started.ok is True
        assert started.data["session"]["state"] == str(SessionState.ACTIVE)
        assert compositor.is_enforcing is True

        status = await _send_async_ipc(socket_path, IPCAction.STATUS)
        assert status.ok is True
        assert status.data["enforcing"] is True
        assert status.data["session"]["profile_name"] == "python"

        # 5) emergency_evaluate sin IA (Fase 1 -> respaldo Anti-Brick de 1s)
        ev = await _send_async_ipc(
            socket_path,
            IPCAction.EMERGENCY_EVALUATE,
            {"reason": "Llamada urgente de trabajo"},
        )
        assert ev.ok is True
        assert ev.data["unlocked"] is False
        assert ev.data["fallback_required"] is True
        assert ev.data["fallback_wait_sec"] == 1
        token = ev.data["token"]
        assert token

        # 6) Confirmación prematura -> rechazada con WAIT_INCOMPLETE
        early = await _send_async_ipc(
            socket_path,
            IPCAction.EMERGENCY_CONFIRM,
            {"token": token, "reason": "Llamada urgente de trabajo", "confirmed": True},
        )
        assert early.ok is False
        assert early.error_code == "WAIT_INCOMPLETE"
        assert compositor.is_enforcing is True

        # 7) Tras cumplir el tiempo de espera -> confirmación exitosa
        await asyncio.sleep(1.1)
        confirmed = await _send_async_ipc(
            socket_path,
            IPCAction.EMERGENCY_CONFIRM,
            {"token": token, "reason": "Llamada urgente de trabajo", "confirmed": True},
        )
        assert confirmed.ok is True
        assert confirmed.data["unlocked"] is True
        assert confirmed.data["cancelled"] is False
        assert confirmed.data["session"]["state"] == str(SessionState.IDLE)
        assert confirmed.data["session"]["outcome"] == str(SessionOutcome.ABORTED_EMERGENCY)
        assert compositor.is_enforcing is False
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_daemon_ai_emergency_evaluator_approve_reject_and_timeout(tmp_path: Path) -> None:
    # Caso A: Aprobación instantánea por IA
    async def approve_ai(reason: str) -> tuple[bool, str]:
        return True, f"Aprobado por urgencia real: {reason}"

    daemon_a, sock_a, comp_a = _make_daemon(
        tmp_path / "approve",
        ai_emergency_evaluator=approve_ai,
    )
    await daemon_a.start()
    try:
        start_resp = await _send_async_ipc(
            sock_a,
            IPCAction.START,
            {"profile": "python", "duration_seconds": 1200, "task": "Test AI approve"},
        )
        assert start_resp.ok is True

        eval_resp = await _send_async_ipc(
            sock_a,
            IPCAction.EMERGENCY_EVALUATE,
            {"reason": "Emergencia familiar imprevista"},
        )
        assert eval_resp.ok is True
        assert eval_resp.data["unlocked"] is True
        assert eval_resp.data["ai_approved"] is True
        assert eval_resp.data["fallback_required"] is False
        assert eval_resp.data["session"]["state"] == str(SessionState.IDLE)
        assert comp_a.is_enforcing is False
    finally:
        await daemon_a.stop()

    # Caso B: Rechazo de excusa vaga de procrastinación
    async def reject_ai(reason: str) -> tuple[bool, str]:
        return False, "Excusa vaga de procrastinación rechazada."

    daemon_b, sock_b, comp_b = _make_daemon(
        tmp_path / "reject",
        ai_emergency_evaluator=reject_ai,
    )
    await daemon_b.start()
    try:
        start_resp = await _send_async_ipc(
            sock_b,
            IPCAction.START,
            {"profile": "python", "duration_seconds": 1200, "task": "Test AI reject"},
        )
        assert start_resp.ok is True

        eval_resp = await _send_async_ipc(
            sock_b,
            IPCAction.EMERGENCY_EVALUATE,
            {"reason": "ya me aburri"},
        )
        assert eval_resp.ok is False
        assert eval_resp.error_code == "REASON_REJECTED"
        assert comp_b.is_enforcing is True
    finally:
        await daemon_b.stop()

    # Caso C: Timeout de IA > ai_timeout_sec -> activa respaldo Anti-Brick automáticamente
    async def slow_ai(reason: str) -> tuple[bool, str]:
        await asyncio.sleep(5.0)
        return True, "Demasiado tarde"

    daemon_c, sock_c, _ = _make_daemon(
        tmp_path / "timeout",
        ai_timeout_sec=1,
        fallback_wait_sec=1,
        ai_emergency_evaluator=slow_ai,
    )
    await daemon_c.start()
    try:
        start_resp = await _send_async_ipc(
            sock_c,
            IPCAction.START,
            {"profile": "python", "duration_seconds": 1200, "task": "Test AI timeout"},
        )
        assert start_resp.ok is True

        eval_resp = await _send_async_ipc(
            sock_c,
            IPCAction.EMERGENCY_EVALUATE,
            {"reason": "Se cayó internet y necesito revisar router"},
        )
        assert eval_resp.ok is True
        assert eval_resp.data["unlocked"] is False
        assert eval_resp.data["fallback_required"] is True
        assert eval_resp.data["token"]
    finally:
        await daemon_c.stop()


@pytest.mark.asyncio
async def test_daemon_dev_timeout_auto_unlocks_session(tmp_path: Path) -> None:
    daemon, socket_path, compositor = _make_daemon(tmp_path)
    await daemon.start()
    try:
        started = await _send_async_ipc(
            socket_path,
            IPCAction.START,
            {
                "profile": "python",
                "duration_seconds": 3600,
                "task": "Prueba segura dev-timeout",
                "dev_timeout_seconds": 1,
            },
        )
        assert started.ok is True
        assert compositor.is_enforcing is True

        # Esperar al ticker del demonio (1s) para autodesbloqueo por --dev-timeout
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 4.0
        final_status: dict[str, Any] = {}
        while loop.time() < deadline:
            resp = await _send_async_ipc(socket_path, IPCAction.STATUS)
            assert resp.ok is True
            final_status = resp.data
            if final_status["session"]["state"] == str(SessionState.IDLE):
                break
            await asyncio.sleep(0.15)

        assert final_status["session"]["state"] == str(SessionState.IDLE)
        assert final_status["session"]["outcome"] == str(SessionOutcome.ABORTED_DEV_TIMEOUT)
        assert final_status["enforcing"] is False
        assert compositor.is_enforcing is False
    finally:
        await daemon.stop()


# ---------------------------------------------------------------------------
# Pruebas CLI (`click.testing.CliRunner`) aisladas con `tmp_path` y `monkeypatch`
# ---------------------------------------------------------------------------


def _isolate_cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        """
[general]
language = "es"
default_duration = "45m"
timer_mode = "active_time"
capture_monitors = "all"

[emergency]
ai_timeout_sec = 8
fallback_wait_sec = 0

[profiles.python]
description = "Programación Python"
allowed_apps = ["code", "konsole", "app.zen_browser.zen"]
blocked_domains = ["tiktok.com"]
ai_guidelines = "Solo código Python y documentación técnica."

[profiles.estudio]
description = "Estudio e investigación"
allowed_apps = ["okular", "zen"]
blocked_domains = ["twitch.tv"]
ai_guidelines = "Lectura académica."
""".lstrip(),
        encoding="utf-8",
    )
    monkeypatch.setenv("SENTINEL_CONFIG_PATH", str(cfg_path))
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SENTINEL_RUNTIME_DIR", str(tmp_path / "run"))
    monkeypatch.setenv("SENTINEL_SOCKET_PATH", str(tmp_path / "run" / "sentinel.sock"))
    # Evitar detectar la sesión gráfica real del usuario
    monkeypatch.delenv("HYPRLAND_INSTANCE_SIGNATURE", raising=False)
    monkeypatch.delenv("XDG_CURRENT_DESKTOP", raising=False)
    monkeypatch.delenv("XDG_SESSION_DESKTOP", raising=False)
    monkeypatch.delenv("DESKTOP_SESSION", raising=False)
    monkeypatch.delenv("KDE_FULL_SESSION", raising=False)
    monkeypatch.delenv("KDE_SESSION_VERSION", raising=False)
    return cfg_path


def test_cli_profiles_list_and_show(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isolate_cli_env(tmp_path, monkeypatch)
    runner = CliRunner()

    list_res = runner.invoke(cli_module.main, ["profiles", "list"])
    assert list_res.exit_code == 0, list_res.output
    assert "python" in list_res.output
    assert "estudio" in list_res.output

    show_res = runner.invoke(cli_module.main, ["profiles", "show", "python"])
    assert show_res.exit_code == 0, show_res.output
    assert "Programación Python" in show_res.output
    assert "app.zen_browser.zen" in show_res.output
    assert "tiktok.com" in show_res.output
    assert "Solo código Python" in show_res.output

    missing_res = runner.invoke(cli_module.main, ["profiles", "show", "noexiste"])
    assert missing_res.exit_code != 0


def test_cli_status_json_when_daemon_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isolate_cli_env(tmp_path, monkeypatch)
    runner = CliRunner()

    res = runner.invoke(cli_module.main, ["status", "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    assert payload["daemon_running"] is False
    assert payload["enforcing"] is False
    assert payload["session"]["state"] == str(SessionState.IDLE)


def test_cli_doctor_json_and_table_exit_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isolate_cli_env(tmp_path, monkeypatch)
    runner = CliRunner()

    # Caso 1: Todos los chequeos requeridos pasan -> código de salida 0
    async def fake_checks_ok(*args: Any, **kwargs: Any) -> list[DoctorCheck]:
        return [
            DoctorCheck(name="Python", ok=True, detail="3.14", required=True),
            DoctorCheck(name="Compositor", ok=True, detail="Mock OK", required=True),
            DoctorCheck(name="notify-send", ok=False, detail="Opcional", required=False),
        ]

    monkeypatch.setattr(cli_module, "run_doctor_checks", fake_checks_ok)

    res_ok = runner.invoke(cli_module.main, ["doctor", "--json"])
    assert res_ok.exit_code == 0, res_ok.output
    parsed_ok = json.loads(res_ok.output)
    assert parsed_ok["all_ok"] is True
    assert parsed_ok["daemon_running"] is False
    assert len(parsed_ok["checks"]) == 3

    res_table = runner.invoke(cli_module.main, ["doctor"])
    assert res_table.exit_code == 0, res_table.output
    assert "Python" in res_table.output
    assert "OK" in res_table.output
    assert "INFO" in res_table.output

    # Caso 2: Falla un chequeo obligatorio -> código de salida 1
    async def fake_checks_fail(*args: Any, **kwargs: Any) -> list[DoctorCheck]:
        return [
            DoctorCheck(name="Python", ok=True, detail="3.14", required=True),
            DoctorCheck(name="Compositor", ok=False, detail="No disponible", required=True),
        ]

    monkeypatch.setattr(cli_module, "run_doctor_checks", fake_checks_fail)

    res_fail = runner.invoke(cli_module.main, ["doctor", "--json"])
    assert res_fail.exit_code == 1, res_fail.output
    parsed_fail = json.loads(res_fail.output)
    assert parsed_fail["all_ok"] is False


def test_cli_emergency_unlock_standalone_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isolate_cli_env(tmp_path, monkeypatch)
    # Persistir una sesión activa en disco para verificar limpieza standalone sin demonio
    sm = SessionStateMachine()
    sm.load_or_init()
    cfg = _build_test_config(fallback_wait_sec=0)
    sm.start_session(cfg.get_profile("python"), 1200, "Sesión bloqueada sin demonio")
    assert sm.session.state == SessionState.ACTIVE

    runner = CliRunner()
    res = runner.invoke(
        cli_module.main,
        ["emergency-unlock", "-r", "Fallo local simulado", "-y"],
    )
    assert res.exit_code == 0, res.output

    reloaded = SessionStateMachine()
    rec = reloaded.load_or_init()
    assert rec.state == SessionState.IDLE
    assert rec.outcome == SessionOutcome.ABORTED_EMERGENCY
    assert rec.emergency_reason == "Fallo local simulado"
