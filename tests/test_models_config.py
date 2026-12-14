"""Pruebas unitarias para `sentinel.models` y `sentinel.config`."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.config import (
    ConfigError,
    ensure_user_config,
    get_bundled_example_config_path,
    get_config_path,
    get_socket_path,
    load_config,
    load_config_from_string,
)
from sentinel.models import (
    SYSTEM_IMMUTABLE_APPS,
    IPCAction,
    IPCRequest,
    IPCResponse,
    SessionRecord,
    SessionState,
    TimerMode,
    WindowInfo,
    format_duration,
    is_app_allowed,
    is_system_immutable_app,
    normalize_app_id,
    parse_duration,
)


# ---------------------------------------------------------------------------
# parse_duration y format_duration
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("45s", 45),
        ("10m", 600),
        ("60m", 3600),
        ("1h", 3600),
        ("1h30m", 5400),
        ("1h 15m 20s", 4520),
        ("2d", 172800),
        ("120", 120),
        (90, 90),
        ("  2M  ", 120),
    ],
)
def test_parse_duration_valid(raw: str | int, expected: int) -> None:
    assert parse_duration(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "0s",
        "0",
        0,
        -10,
        "-5m",
        "abc",
        "10x",
        "1h-5m",
        True,
        False,
    ],
)
def test_parse_duration_invalid(raw: object) -> None:
    with pytest.raises(ValueError):
        parse_duration(raw)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [
        (0, "0s"),
        (-5, "0s"),
        (45, "45s"),
        (60, "1m 00s"),
        (2592, "43m 12s"),
        (3600, "1h 00m 00s"),
        (3900, "1h 05m 00s"),
        (3661.4, "1h 01m 01s"),
    ],
)
def test_format_duration(seconds: float | int, expected: str) -> None:
    assert format_duration(seconds) == expected


# ---------------------------------------------------------------------------
# Normalización y Lista Blanca de Aplicaciones (D-06, PLAN.md §2.2)
# ---------------------------------------------------------------------------


def test_normalize_app_id_and_immutable_apps() -> None:
    assert normalize_app_id("  Org.KDE.Konsole.desktop ") == "org.kde.konsole"
    assert normalize_app_id("app.zen_browser.zen.DESKTOP") == "app.zen_browser.zen"
    assert is_system_immutable_app(["org.kde.plasmashell.desktop"])
    assert is_system_immutable_app(["POLKIT-KDE-AUTHENTICATION-AGENT-1"])
    assert is_system_immutable_app(["sentinel-ui"])
    for new_sys_app in (
        "org.kde.spectacle",
        "spectacle",
        "org.kde.systemsettings",
        "systemsettings",
        "slurp",
        "swappy",
    ):
        assert is_system_immutable_app([new_sys_app])
    assert not is_system_immutable_app(["discord", "steam"])


def test_is_app_allowed_matching_rules() -> None:
    allowed = ["code", "org.kde.konsole", "app.zen_browser.zen"]

    # Coincidencia insensible a mayúsculas y sufijo .desktop
    assert is_app_allowed(["CODE"], allowed)
    assert is_app_allowed(["org.kde.konsole.desktop"], allowed)
    # Flatpak real (Zen Browser)
    assert is_app_allowed(["zen", "APP.ZEN_BROWSER.ZEN.desktop"], allowed)
    # Aplicación prohibida
    assert not is_app_allowed(["discord", "com.discordapp.Discord"], allowed)
    # Identificadores vacíos
    assert not is_app_allowed(["", "   "], allowed)


def test_is_app_allowed_system_immutable_and_exit_gate_only() -> None:
    allowed = ["code", "konsole"]

    for sys_app in (
        "plasmashell",
        "xdg-desktop-portal-kde",
        "kwalletd6",
        "sentinel-ui",
        "org.kde.spectacle",
        "spectacle",
        "org.kde.systemsettings",
        "systemsettings",
        "slurp",
        "swappy",
    ):
        assert sys_app in SYSTEM_IMMUTABLE_APPS
        assert is_app_allowed([sys_app], allowed, exit_gate_only=False)
        assert is_app_allowed([sys_app], allowed, exit_gate_only=True)

    # En modo Puerta de Salida (exit_gate_only=True), incluso las apps de trabajo se bloquean
    assert is_app_allowed(["code"], allowed, exit_gate_only=False)
    assert not is_app_allowed(["code"], allowed, exit_gate_only=True)
    assert not is_app_allowed(["konsole"], allowed, exit_gate_only=True)


# ---------------------------------------------------------------------------
# SessionRecord HMAC y detección de manipulación (PLAN.md §6.1)
# ---------------------------------------------------------------------------


def test_session_record_hmac_sign_verify_and_tamper_detection() -> None:
    key = b"super-secret-32-byte-hmac-key!!!"
    record = SessionRecord(
        state=SessionState.ACTIVE,
        profile_name="python",
        task_description="Escribir tests de sentinel",
        allowed_apps=["code", "konsole"],
        planned_duration_seconds=3600,
        remaining_work_seconds=2700.0,
    )

    # Sin firma debe fallar la verificación
    assert not record.verify_hmac(key)

    record.sign(key)
    assert record.hmac_sig
    assert record.verify_hmac(key)

    # Clave distinta falla
    assert not record.verify_hmac(b"another-key-completely-different")

    # Roundtrip por dict preserva la firma válida
    restored = SessionRecord.from_dict(record.to_dict())
    assert restored.verify_hmac(key)
    assert restored.is_enforcing is True

    # Manipulación manual de segundos restantes invalida la firma
    tampered_dict = record.to_dict()
    tampered_dict["remaining_work_seconds"] = 10.0
    tampered = SessionRecord.from_dict(tampered_dict)
    assert not tampered.verify_hmac(key)

    # Manipulación de estado también invalida la firma
    tampered_state = record.to_dict()
    tampered_state["state"] = str(SessionState.IDLE)
    assert not SessionRecord.from_dict(tampered_state).verify_hmac(key)


# ---------------------------------------------------------------------------
# IPCRequest / IPCResponse NDJSON (D-03) y WindowInfo
# ---------------------------------------------------------------------------


def test_ipc_request_and_response_ndjson_roundtrip() -> None:
    req = IPCRequest(
        action=IPCAction.START,
        params={"profile": "python", "duration_seconds": 1800, "task": "Pruebas"},
        request_id="req123",
    )
    wire = req.to_ndjson()
    assert wire.endswith(b"\n")
    parsed_req = IPCRequest.from_line(wire)
    assert parsed_req.action == "start"
    assert parsed_req.params["profile"] == "python"
    assert parsed_req.request_id == "req123"

    resp = IPCResponse(
        ok=False,
        data={"fallback_required": True},
        error="Motivo demasiado vago",
        error_code="REASON_REJECTED",
        request_id="req123",
    )
    resp_wire = resp.to_ndjson()
    assert resp_wire.endswith(b"\n")
    parsed_resp = IPCResponse.from_line(resp_wire.decode("utf-8"))
    assert parsed_resp.ok is False
    assert parsed_resp.error == "Motivo demasiado vago"
    assert parsed_resp.error_code == "REASON_REJECTED"
    assert parsed_resp.data == {"fallback_required": True}
    assert parsed_resp.request_id == "req123"


def test_ipc_invalid_payloads_raise() -> None:
    with pytest.raises(ValueError):
        IPCRequest.from_line('{"params": {}}')
    with pytest.raises(ValueError):
        IPCRequest.from_line('{"action": "ping", "params": ["not-a-dict"]}')
    with pytest.raises(ValueError):
        IPCResponse.from_line('{"data": {}}')


def test_window_info_identifiers_and_roundtrip() -> None:
    win = WindowInfo(
        window_id="0xabc",
        app_class="zen",
        app_name="zen",
        desktop_file="app.zen_browser.zen",
        title="Docs Python",
        pid=1234,
    )
    assert win.identifiers() == ["zen", "app.zen_browser.zen"]
    rebuilt = WindowInfo.from_dict(win.to_dict())
    assert rebuilt == win


# ---------------------------------------------------------------------------
# Configuración TOML (`config/config.example.toml` y errores `ConfigError`)
# ---------------------------------------------------------------------------


def test_load_example_config_file() -> None:
    example_path = get_bundled_example_config_path()
    assert example_path is not None and example_path.is_file()

    cfg = load_config(example_path)
    assert cfg.source_path == example_path
    assert cfg.general.language == "es"
    assert cfg.general.default_duration == "60m"
    assert cfg.general.default_duration_seconds == 3600
    assert cfg.general.timer_mode == TimerMode.ACTIVE_TIME
    assert cfg.general.capture_monitors == "all"
    assert cfg.penalties.insistence_close_threshold == 3
    assert cfg.penalties.insistence_window_sec == 20
    assert cfg.emergency.ai_timeout_sec == 8
    assert cfg.emergency.fallback_wait_sec == 30

    assert "python" in cfg.profiles
    assert "estudio" in cfg.profiles
    py_prof = cfg.get_profile("PYTHON")
    assert py_prof.name == "python"
    assert "app.zen_browser.zen" in py_prof.allowed_apps
    assert "tiktok.com" in py_prof.blocked_domains


def test_config_errors_on_invalid_inputs(tmp_path: Path) -> None:
    # Ruta explícita inexistente
    with pytest.raises(ConfigError):
        load_config(tmp_path / "no_existe.toml")

    # Sintaxis TOML rota
    with pytest.raises(ConfigError):
        load_config_from_string("[general\nlanguage = 'es'")

    # Duración por defecto inválida
    with pytest.raises(ConfigError):
        load_config_from_string('[general]\ndefault_duration = "0m"\n')

    # timer_mode inválido
    with pytest.raises(ConfigError):
        load_config_from_string('[general]\ntimer_mode = "magic"\n')

    # capture_monitors inválido
    with pytest.raises(ConfigError):
        load_config_from_string('[general]\ncapture_monitors = "none"\n')

    # interval_min_sec > interval_max_sec
    with pytest.raises(ConfigError):
        load_config_from_string(
            "[supervisor]\ninterval_min_sec = 500\ninterval_max_sec = 100\n"
        )

    # Perfil con allowed_apps vacío
    with pytest.raises(ConfigError):
        load_config_from_string(
            '[profiles.vacio]\ndescription = "Sin apps"\nallowed_apps = []\n'
        )

    # Booleano en campo entero
    with pytest.raises(ConfigError):
        load_config_from_string("[emergency]\nfallback_wait_sec = true\n")

    # Perfil inexistente
    cfg = load_config_from_string('[profiles.work]\nallowed_apps = ["code"]\n')
    with pytest.raises(ConfigError):
        cfg.get_profile("gaming")


def test_env_overrides_and_ensure_user_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_dir = tmp_path / "cfg"
    sock_path = tmp_path / "custom.sock"
    monkeypatch.setenv("SENTINEL_CONFIG_DIR", str(cfg_dir))
    monkeypatch.delenv("SENTINEL_CONFIG_PATH", raising=False)
    monkeypatch.setenv("SENTINEL_SOCKET_PATH", str(sock_path))

    assert get_config_path() == cfg_dir / "config.toml"
    assert get_socket_path() == sock_path

    created = ensure_user_config()
    assert created == cfg_dir / "config.toml"
    assert created.is_file()

    loaded = load_config()
    assert loaded.source_path == created
    assert "python" in loaded.profiles
