"""Pruebas de Fase 4: guardián privilegiado `sentinel-guard`, `/etc/hosts` + DoH, `systemd` y `history`."""

from __future__ import annotations

import ast
import asyncio
import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import sentinel.cli as cli_module
from sentinel.compositors import NullCompositorAdapter
from sentinel.config import AppConfig, load_config_from_string
from sentinel.daemon.server import SentinelDaemon, run_doctor_checks
from sentinel.daemon.state_machine import SessionStateMachine
from sentinel.guard import (
    DOH_CANARY_DOMAIN,
    HOSTS_BLOCK_END,
    HOSTS_BLOCK_START,
    GuardAction,
    GuardClient,
    SentinelGuardDaemon,
    apply_hosts_block,
    has_sentinel_block,
    normalize_blocked_domains,
    remove_hosts_block,
    sanitize_domain,
)
from sentinel.models import (
    IPCAction,
    IPCRequest,
    IPCResponse,
    SessionOutcome,
    SessionState,
    SupervisionLogEntry,
    SupervisionVerdict,
)


class DummyPowerMonitor:
    """Stub sin D-Bus para aislar pruebas de integración de `SentinelDaemon`."""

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


def _build_test_config(*, exit_gate_enabled: bool = True) -> AppConfig:
    toml_text = """
[general]
language = "es"
default_duration = "30m"
timer_mode = "active_time"
capture_monitors = "all"

[exit_gate]
max_ai_attempts = 3
offline_min_chars = 100
offline_min_unique_words = 15
offline_cooldown_sec = 0
max_attempts_cooldown_sec = 0
ai_timeout_sec = 5

[emergency]
ai_timeout_sec = 5
fallback_wait_sec = 0

[profiles.python]
description = "Programación Python"
allowed_apps = ["code", "konsole", "app.zen_browser.zen"]
blocked_domains = ["tiktok.com", "www.tiktok.com", "x.com"]
ai_guidelines = "Permitido programar Python y leer documentación."
"""
    _ = exit_gate_enabled
    return load_config_from_string(toml_text)


async def _send_raw_ipc(
    socket_path: Path,
    action: str,
    params: dict[str, Any] | None = None,
) -> IPCResponse:
    reader, writer = await asyncio.open_unix_connection(str(socket_path))
    try:
        req = IPCRequest(action=action, params=params or {})
        writer.write(req.to_ndjson())
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=5.0)
        assert line, "El socket cerró sin responder."
        return IPCResponse.from_line(line)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 1. Gestión atómica de `/etc/hosts` y Dominio Canario DoH (D-14)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_domain",
    [
        "",
        "   ",
        "tiktok.com\n1.2.3.4 evil.com",
        "tiktok.com # inline comment",
        "bad domain.com",
        "127.0.0.1",
        "::1",
        "localhost",
        "localhost.localdomain",
        "https://tiktok.com",
        "tiktok.com/feed",
        "-invalid.com",
        "nodot",
    ],
)
def test_sanitize_domain_rejects_malicious_inputs(bad_domain: str) -> None:
    with pytest.raises(ValueError):
        sanitize_domain(bad_domain)


def test_hosts_atomic_apply_preserves_custom_entries_and_adds_doh_canary(
    tmp_path: Path,
) -> None:
    hosts_file = tmp_path / "hosts"
    original = (
        "# Cabecera personalizada\n"
        "127.0.0.1 localhost\n"
        "::1 localhost\n"
        "10.10.0.5 workstation.local\n"
    )
    hosts_file.write_text(original, encoding="utf-8")

    flush_calls: list[list[str]] = []

    def fake_dns_runner(cmd: list[str]) -> int:
        flush_calls.append(cmd)
        return 0

    applied = apply_hosts_block(
        ["TikTok.com", "x.com", "tiktok.com"],
        hosts_path=hosts_file,
        flush_dns=True,
        dns_runner=fake_dns_runner,
    )
    assert applied is True
    assert has_sentinel_block(hosts_file) is True
    assert len(flush_calls) == 1
    assert flush_calls[0][-1] == "flush-caches"

    content = hosts_file.read_text(encoding="utf-8")
    assert "10.10.0.5 workstation.local" in content
    assert HOSTS_BLOCK_START in content
    assert HOSTS_BLOCK_END in content
    # Dominio canario DoH obligatorio (D-14) en IPv4 e IPv6
    assert f"0.0.0.0 {DOH_CANARY_DOMAIN}" in content
    assert f":: {DOH_CANARY_DOMAIN}" in content
    # Dominios bloqueados en IPv4 e IPv6 sin duplicados
    assert content.count("0.0.0.0 tiktok.com") == 1
    assert content.count(":: tiktok.com") == 1
    assert content.count("0.0.0.0 x.com") == 1
    assert content.count(":: x.com") == 1

    # Verificar permisos 0644 y ausencia de archivos temporales residuales
    assert stat.S_IMODE(hosts_file.stat().st_mode) == 0o644
    assert list(tmp_path.glob("*.tmp")) == []

    # Reaplicación idempotente + entrada extra agregada después del bloque
    hosts_file.write_text(content + "\n192.168.1.99 nas.local\n", encoding="utf-8")
    removed = remove_hosts_block(
        hosts_path=hosts_file,
        flush_dns=True,
        dns_runner=fake_dns_runner,
    )
    assert removed is True
    assert has_sentinel_block(hosts_file) is False
    assert len(flush_calls) == 2

    restored = hosts_file.read_text(encoding="utf-8")
    assert "127.0.0.1 localhost" in restored
    assert "10.10.0.5 workstation.local" in restored
    assert "192.168.1.99 nas.local" in restored
    assert HOSTS_BLOCK_START not in restored
    assert DOH_CANARY_DOMAIN not in restored


def test_normalize_empty_domains_returns_empty_and_removes_block(tmp_path: Path) -> None:
    assert normalize_blocked_domains([], include_doh_canary=True) == []
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text(
        f"127.0.0.1 localhost\n{HOSTS_BLOCK_START}\n0.0.0.0 x.com\n{HOSTS_BLOCK_END}\n",
        encoding="utf-8",
    )
    assert apply_hosts_block([], hosts_path=hosts_file, flush_dns=False) is True
    assert has_sentinel_block(hosts_file) is False


# ---------------------------------------------------------------------------
# 2. SentinelGuardDaemon: SO_PEERCRED, reconciliación, antitrampas y watchdog
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_guard_daemon_so_peercred_real_kernel_uid_check(tmp_path: Path) -> None:
    current_uid = os.getuid()
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    # Caso A: UID coincidente con el proceso actual -> autorizado
    guard_ok = SentinelGuardDaemon(
        socket_path=tmp_path / "guard_ok.sock",
        state_path=tmp_path / "var_ok" / "session.json",
        hosts_path=hosts_file,
        allowed_uid=current_uid,
        watchdog_enabled=False,
        flush_dns=False,
        allow_root_peer=False,
    )
    await guard_ok.start()
    try:
        ping = await _send_raw_ipc(guard_ok.socket_path, GuardAction.PING)
        assert ping.ok is True
        assert ping.data["pong"] is True
        assert ping.data["allowed_uid"] == current_uid
    finally:
        await guard_ok.stop()

    # Caso B: UID distinto del proceso actual -> kernel SO_PEERCRED devuelve current_uid -> rechazado
    other_uid = current_uid + 1 if current_uid != 0 else 1000
    guard_deny = SentinelGuardDaemon(
        socket_path=tmp_path / "guard_deny.sock",
        state_path=tmp_path / "var_deny" / "session.json",
        hosts_path=hosts_file,
        allowed_uid=other_uid,
        watchdog_enabled=False,
        flush_dns=False,
        allow_root_peer=False,
    )
    await guard_deny.start()
    try:
        denied = await _send_raw_ipc(guard_deny.socket_path, GuardAction.PING)
        assert denied.ok is False
        assert denied.error_code == "PERMISSION_DENIED"
    finally:
        await guard_deny.stop()


@pytest.mark.asyncio
async def test_guard_daemon_boot_cleanup_custody_permissions_and_tamper_guards(
    tmp_path: Path,
) -> None:
    hosts_file = tmp_path / "hosts"
    # Simular residuo en /etc/hosts tras un apagón brusco mientras no había sesión activa
    hosts_file.write_text(
        "127.0.0.1 localhost\n\n"
        f"{HOSTS_BLOCK_START}\n"
        f"0.0.0.0 {DOH_CANARY_DOMAIN}\n"
        "0.0.0.0 tiktok.com\n"
        f"{HOSTS_BLOCK_END}\n",
        encoding="utf-8",
    )
    guard_state = tmp_path / "var" / "session.json"
    guard = SentinelGuardDaemon(
        socket_path=tmp_path / "guard.sock",
        state_path=guard_state,
        hosts_path=hosts_file,
        allowed_uid=os.getuid(),
        watchdog_enabled=False,
        flush_dns=False,
    )
    await guard.start()
    try:
        # Al arrancar en IDLE debe limpiar el bloque residual y crear state_path con modo 0644
        assert has_sentinel_block(hosts_file) is False
        assert guard_state.is_file()
        assert stat.S_IMODE(guard_state.stat().st_mode) == 0o644

        # Intentar enviar IDLE directo por guard_sync_session -> rechazado
        bad_idle = await _send_raw_ipc(
            guard.socket_path,
            GuardAction.SYNC_SESSION,
            {"session": {"session_id": "s1", "state": "IDLE"}},
        )
        assert bad_idle.ok is False
        assert bad_idle.error_code == "INVALID_STATE_TRANSITION"

        # Sincronizar sesión activa válida
        sync_ok = await _send_raw_ipc(
            guard.socket_path,
            GuardAction.SYNC_SESSION,
            {
                "session": {
                    "session_id": "sess-guard-1",
                    "state": str(SessionState.ACTIVE),
                    "profile_name": "python",
                    "task_description": "Implementar guardián",
                    "allowed_apps": ["code"],
                    "planned_duration_seconds": 1800,
                    "remaining_work_seconds": 1800.0,
                },
                "blocked_domains": ["tiktok.com", "x.com"],
            },
        )
        assert sync_ok.ok is True
        assert sync_ok.data["hosts_active"] is True
        assert has_sentinel_block(hosts_file) is True
        assert f"0.0.0.0 {DOH_CANARY_DOMAIN}" in hosts_file.read_text(encoding="utf-8")

        # Intentar acortar planned_duration_seconds -> rechazado como manipulación
        shorten = await _send_raw_ipc(
            guard.socket_path,
            GuardAction.SYNC_SESSION,
            {
                "session": {
                    "session_id": "sess-guard-1",
                    "state": str(SessionState.ACTIVE),
                    "profile_name": "python",
                    "task_description": "Acortar duración",
                    "planned_duration_seconds": 60,
                    "remaining_work_seconds": 60.0,
                }
            },
        )
        assert shorten.ok is False
        assert shorten.error_code == "TAMPER_REJECTED"

        # Finalizar con session_id incorrecto -> rechazado
        bad_end = await _send_raw_ipc(
            guard.socket_path,
            GuardAction.END_SESSION,
            {"session_id": "otro-id", "outcome": str(SessionOutcome.COMPLETED)},
        )
        assert bad_end.ok is False
        assert bad_end.error_code == "ACTIVE_SESSION_MISMATCH"
        assert has_sentinel_block(hosts_file) is True

        # Finalizar con session_id correcto y outcome válido -> limpia /etc/hosts
        good_end = await _send_raw_ipc(
            guard.socket_path,
            GuardAction.END_SESSION,
            {"session_id": "sess-guard-1", "outcome": str(SessionOutcome.COMPLETED)},
        )
        assert good_end.ok is True
        assert good_end.data["hosts_active"] is False
        assert has_sentinel_block(hosts_file) is False
    finally:
        await guard.stop()


@pytest.mark.asyncio
async def test_guard_daemon_watchdog_revives_stopped_user_daemon_under_3s(
    tmp_path: Path,
) -> None:
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    alive_state = {"alive": True}
    revive_calls: list[float] = []

    async def probe_alive() -> bool:
        return alive_state["alive"]

    async def revive() -> bool:
        revive_calls.append(asyncio.get_running_loop().time())
        alive_state["alive"] = True
        return True

    guard = SentinelGuardDaemon(
        socket_path=tmp_path / "guard.sock",
        state_path=tmp_path / "var" / "session.json",
        hosts_path=hosts_file,
        allowed_uid=os.getuid(),
        watchdog_interval_sec=0.15,
        watchdog_enabled=True,
        flush_dns=False,
        is_user_daemon_alive=probe_alive,
        revive_user_daemon=revive,
    )
    await guard.start()
    try:
        # En IDLE no debe intentar revivir nada aunque probe devolviera False
        alive_state["alive"] = False
        await asyncio.sleep(0.35)
        assert len(revive_calls) == 0

        # Iniciar sesión activa
        alive_state["alive"] = True
        resp = await _send_raw_ipc(
            guard.socket_path,
            GuardAction.SYNC_SESSION,
            {
                "session": {
                    "session_id": "sess-wd-1",
                    "state": str(SessionState.ACTIVE),
                    "profile_name": "python",
                    "task_description": "Probar watchdog",
                    "planned_duration_seconds": 1800,
                    "remaining_work_seconds": 1800.0,
                },
                "blocked_domains": ["tiktok.com"],
            },
        )
        assert resp.ok is True

        # Simular detención abrupta de `sentineld` durante sesión activa
        t0 = asyncio.get_running_loop().time()
        alive_state["alive"] = False
        deadline = t0 + 2.5
        while asyncio.get_running_loop().time() < deadline and not revive_calls:
            await asyncio.sleep(0.05)

        assert len(revive_calls) >= 1
        assert (revive_calls[0] - t0) < 3.0
        assert guard.watchdog_revivals >= 1
    finally:
        await guard.stop()


# ---------------------------------------------------------------------------
# 3. Integración completa `SentinelDaemon` <-> `SentinelGuardDaemon`
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sentineld_and_guard_full_lifecycle_and_tamper_recovery(
    tmp_path: Path,
) -> None:
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    guard_sock = tmp_path / "guard.sock"
    guard_state = tmp_path / "var" / "session.json"

    guard = SentinelGuardDaemon(
        socket_path=guard_sock,
        state_path=guard_state,
        hosts_path=hosts_file,
        allowed_uid=os.getuid(),
        watchdog_enabled=False,
        flush_dns=False,
    )
    await guard.start()

    user_sock = tmp_path / "sentinel.sock"
    user_state_path = tmp_path / "user" / "session.json"
    user_hmac_path = tmp_path / "user" / ".hmac_key"
    user_sessions_dir = tmp_path / "user" / "sessions"
    config = _build_test_config()

    def _build_daemon() -> SentinelDaemon:
        return SentinelDaemon(
            config=config,
            socket_path=user_sock,
            state_machine=SessionStateMachine(
                state_path=user_state_path,
                hmac_key_path=user_hmac_path,
                sessions_dir=user_sessions_dir,
            ),
            compositor=NullCompositorAdapter(),
            power_monitor=DummyPowerMonitor(),  # type: ignore[arg-type]
            guard_client=GuardClient(socket_path=guard_sock, state_path=guard_state),
            guard_enabled=True,
            notify_enabled=False,
        )

    daemon = _build_daemon()
    await daemon.start()
    try:
        started = await _send_raw_ipc(
            user_sock,
            IPCAction.START,
            {"profile": "python", "duration_seconds": 1200, "task": "Probar integración guard"},
        )
        assert started.ok is True
        assert has_sentinel_block(hosts_file) is True
        hosts_text = hosts_file.read_text(encoding="utf-8")
        assert "0.0.0.0 tiktok.com" in hosts_text
        assert f"0.0.0.0 {DOH_CANARY_DOMAIN}" in hosts_text

        status = await _send_raw_ipc(user_sock, IPCAction.STATUS)
        assert status.ok is True
        assert status.data["guard_active"] is True
        assert status.data["alt"] == "active"
        assert "🔒 python" in status.data["text"]
    finally:
        await daemon.stop()

    # Simular que el usuario borró manualmente su session.json local intentando hacer trampa
    user_state_path.unlink(missing_ok=True)
    daemon_restarted = _build_daemon()
    await daemon_restarted.start()
    try:
        status2 = await _send_raw_ipc(user_sock, IPCAction.STATUS)
        assert status2.ok is True
        assert status2.data["session"]["state"] == str(SessionState.ACTIVE)
        assert status2.data["enforcing"] is True

        # Emergencia válida libera tanto sentineld como sentinel-guard y limpia /etc/hosts
        ev = await _send_raw_ipc(
            user_sock,
            IPCAction.EMERGENCY_EVALUATE,
            {"reason": "Fin de prueba controlada"},
        )
        assert ev.ok is True
        token = ev.data["token"]
        conf = await _send_raw_ipc(
            user_sock,
            IPCAction.EMERGENCY_CONFIRM,
            {"token": token, "reason": "Fin de prueba controlada", "confirmed": True},
        )
        assert conf.ok is True
        assert conf.data["unlocked"] is True
        assert has_sentinel_block(hosts_file) is False
        assert guard.session.state == SessionState.IDLE
    finally:
        await daemon_restarted.stop()
        await guard.stop()


# ---------------------------------------------------------------------------
# 4. `sentinel history`, rachas y `sentinel status --json` para barras de estado
# ---------------------------------------------------------------------------


def _write_session_jsonl(
    sessions_dir: Path,
    *,
    session_id: str,
    started_at: str,
    ended_at: str,
    profile: str,
    task: str,
    planned_seconds: int,
    remaining_seconds: float,
    outcome: SessionOutcome,
    strikes: int = 0,
    on_task_checks: int = 0,
    off_task_checks: int = 0,
) -> None:
    sessions_dir.mkdir(parents=True, exist_ok=True)
    events: list[dict[str, Any]] = [
        {
            "timestamp": started_at,
            "event": "session_started",
            "session_id": session_id,
            "state": "ACTIVE",
            "profile_name": profile,
            "task_description": task,
            "planned_duration_seconds": planned_seconds,
            "remaining_work_seconds": float(planned_seconds),
            "strikes": 0,
            "blocked_attempts": 0,
            "outcome": None,
        }
    ]
    for _ in range(on_task_checks):
        events.append(
            SupervisionLogEntry(
                session_id=session_id,
                timestamp=started_at,
                verdict=SupervisionVerdict.ON_TASK,
                confidence=0.95,
                active_app="code",
                activity_summary="Escribiendo tests",
            ).to_dict()
        )
    for idx in range(off_task_checks):
        events.append(
            SupervisionLogEntry(
                session_id=session_id,
                timestamp=started_at,
                verdict=SupervisionVerdict.OFF_TASK,
                confidence=0.92,
                active_app="zen",
                activity_summary="Red social",
                strike_number=idx + 1,
            ).to_dict()
        )
    terminal_event = (
        "aborted_emergency"
        if outcome == SessionOutcome.ABORTED_EMERGENCY
        else (
            "dev_timeout_expired"
            if outcome == SessionOutcome.ABORTED_DEV_TIMEOUT
            else "exit_explanation_approved"
        )
    )
    events.append(
        {
            "timestamp": ended_at,
            "event": terminal_event,
            "session_id": session_id,
            "state": "IDLE",
            "profile_name": profile,
            "task_description": task,
            "planned_duration_seconds": planned_seconds,
            "remaining_work_seconds": remaining_seconds,
            "strikes": strikes,
            "blocked_attempts": 2,
            "outcome": str(outcome),
        }
    )
    path = sessions_dir / f"{session_id}.jsonl"
    path.write_text(
        "\n".join(json.dumps(item, ensure_ascii=False) for item in events) + "\n",
        encoding="utf-8",
    )


def test_session_history_streaks_and_cli_history_and_status_bar_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data_dir = tmp_path / "data"
    sessions_dir = data_dir / "sessions"
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(_build_test_config().source_path or "", encoding="utf-8") if False else None
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(data_dir))
    monkeypatch.setenv("SENTINEL_RUNTIME_DIR", str(tmp_path / "run"))
    monkeypatch.setenv("SENTINEL_SOCKET_PATH", str(tmp_path / "run" / "sentinel.sock"))
    monkeypatch.setenv("SENTINEL_GUARD_SOCKET", str(tmp_path / "run" / "guard.sock"))

    # Cronología:
    # 1) COMPLETED -> racha=1, best=1
    # 2) UNLOCKED_OFFLINE_FALLBACK -> racha=2, best=2
    # 3) ABORTED_EMERGENCY -> racha=0, best=2
    # 4) ABORTED_DEV_TIMEOUT -> neutral (racha=0, best=2)
    # 5) COMPLETED -> racha=1, best=2
    _write_session_jsonl(
        sessions_dir,
        session_id="s1",
        started_at="2026-12-10T09:00:00+00:00",
        ended_at="2026-12-10T10:00:00+00:00",
        profile="python",
        task="Implementar API",
        planned_seconds=3600,
        remaining_seconds=0.0,
        outcome=SessionOutcome.COMPLETED,
        on_task_checks=3,
    )
    _write_session_jsonl(
        sessions_dir,
        session_id="s2",
        started_at="2026-12-11T09:00:00+00:00",
        ended_at="2026-12-11T09:30:00+00:00",
        profile="estudio",
        task="Leer paper Wayland",
        planned_seconds=1800,
        remaining_seconds=0.0,
        outcome=SessionOutcome.UNLOCKED_OFFLINE_FALLBACK,
    )
    _write_session_jsonl(
        sessions_dir,
        session_id="s3",
        started_at="2026-12-12T10:00:00+00:00",
        ended_at="2026-12-12T10:10:00+00:00",
        profile="python",
        task="Sesión abortada",
        planned_seconds=1800,
        remaining_seconds=1200.0,
        outcome=SessionOutcome.ABORTED_EMERGENCY,
        strikes=1,
        off_task_checks=1,
    )
    _write_session_jsonl(
        sessions_dir,
        session_id="s4",
        started_at="2026-12-13T11:00:00+00:00",
        ended_at="2026-12-13T11:01:00+00:00",
        profile="python",
        task="Prueba dev-timeout",
        planned_seconds=900,
        remaining_seconds=840.0,
        outcome=SessionOutcome.ABORTED_DEV_TIMEOUT,
    )
    _write_session_jsonl(
        sessions_dir,
        session_id="s5",
        started_at="2026-12-14T08:00:00+00:00",
        ended_at="2026-12-14T08:45:00+00:00",
        profile="python",
        task="Fase 4 guardián",
        planned_seconds=2700,
        remaining_seconds=0.0,
        outcome=SessionOutcome.COMPLETED,
        on_task_checks=2,
    )

    runner = CliRunner()
    res_json = runner.invoke(cli_module.main, ["history", "--json", "-n", "10"])
    assert res_json.exit_code == 0, res_json.output
    data = json.loads(res_json.output)
    summary = data["summary"]
    assert summary["total_sessions"] == 5
    assert summary["completed_sessions"] == 3
    assert summary["aborted_sessions"] == 1
    assert summary["dev_timeout_sessions"] == 1
    assert summary["current_streak"] == 1
    assert summary["best_streak"] == 2
    # 3600 + 1800 + (1800-1200) + (900-840) + 2700 = 8760s
    assert summary["total_focused_seconds"] == 8760
    assert data["sessions"][0]["session_id"] == "s5"

    res_table = runner.invoke(cli_module.main, ["history"])
    assert res_table.exit_code == 0, res_table.output
    assert "Resumen histórico de Sentinel" in res_table.output
    assert "Fase 4 guardián" in res_table.output

    # `sentinel status --json` expone campos Waybar/KDE Plasma incluso con demonio apagado
    res_status = runner.invoke(cli_module.main, ["status", "--json"])
    assert res_status.exit_code == 0, res_status.output
    status_payload = json.loads(res_status.output)
    assert status_payload["daemon_running"] is False
    assert status_payload["guard_active"] is False
    assert status_payload["alt"] == "idle"
    assert status_payload["class"] == "stopped"
    assert status_payload["percentage"] == 0
    assert "text" in status_payload and "tooltip" in status_payload


@pytest.mark.asyncio
async def test_doctor_includes_guard_check_and_respects_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTINEL_GUARD_SOCKET", str(tmp_path / "missing_guard.sock"))
    checks = await run_doctor_checks(
        _build_test_config(),
        compositor=NullCompositorAdapter(),
        socket_path=tmp_path / "missing_user.sock",
    )
    guard_checks = [chk for chk in checks if "sentinel-guard" in chk.name]
    assert len(guard_checks) == 1
    assert guard_checks[0].required is False
    assert guard_checks[0].ok is False


# ---------------------------------------------------------------------------
# 5. Auditoría estática de aislamiento D-02, unidades systemd y D-15
# ---------------------------------------------------------------------------


def test_guard_package_has_no_network_ai_capture_or_gui_imports() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    guard_dir = repo_root / "src" / "sentinel" / "guard"
    forbidden_roots = {
        "httpx",
        "keyring",
        "PyQt6",
        "PIL",
        "urllib",
        "http",
    }
    forbidden_prefixes = (
        "sentinel.ai",
        "sentinel.capture",
        "sentinel.ui",
    )

    for py_file in guard_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".", 1)[0]
                    assert root_mod not in forbidden_roots, f"{py_file.name} importa {alias.name}"
                    assert not alias.name.startswith(forbidden_prefixes), (
                        f"{py_file.name} importa {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                root_mod = node.module.split(".", 1)[0]
                assert root_mod not in forbidden_roots, f"{py_file.name} importa {node.module}"
                assert not node.module.startswith(forbidden_prefixes), (
                    f"{py_file.name} importa {node.module}"
                )


def test_systemd_units_and_installer_script_audit() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    user_unit = (repo_root / "systemd" / "sentineld.service").read_text(encoding="utf-8")
    guard_unit = (repo_root / "systemd" / "sentinel-guard.service").read_text(encoding="utf-8")
    installer = (repo_root / "scripts" / "install_services.sh").read_text(encoding="utf-8")

    assert "WantedBy=graphical-session.target" in user_unit
    assert "Restart=always" in user_unit
    assert "RestartSec=1" in user_unit

    assert "User=root" in guard_unit
    assert "PrivateNetwork=yes" in guard_unit
    assert "RuntimeDirectory=sentinel" in guard_unit
    assert "StateDirectory=sentinel" in guard_unit
    assert "WantedBy=multi-user.target" in guard_unit

    # Regla D-15: nunca manipular sudo, pkexec ni TTYs en comandos ejecutables
    executable_lines = "\n".join(
        line for line in installer.splitlines() if not line.lstrip().startswith("#")
    )
    for banned in ("pkexec", "chvt", "openvt", "/etc/sudoers", "/dev/tty"):
        assert banned not in executable_lines
    assert "sudo " not in executable_lines

    # Probar --dry-run en caliente sin modificar el sistema
    proc = subprocess.run(
        ["bash", str(repo_root / "scripts" / "install_services.sh"), "install-user", "--dry-run"],
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "sentineld.service" in proc.stdout
    assert "systemctl --user daemon-reload" in proc.stdout
