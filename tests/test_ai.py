"""Pruebas unitarias deterministas para el subsistema IA de `sentinel` (Fase 2)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import stat
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from keyring.errors import KeyringError, NoKeyringError

from sentinel.ai import (
    AIAuthError,
    AISchemaError,
    AITransientError,
    EMERGENCY_RESPONSE_SCHEMA,
    EMERGENCY_SYSTEM_PROMPT,
    KEYRING_ACCOUNT,
    KEYRING_SERVICE,
    SUPERVISOR_RESPONSE_SCHEMA,
    SUPERVISOR_SYSTEM_PROMPT,
    GeminiSupervisor,
    InsecureSecretFileError,
    build_emergency_user_prompt,
    build_supervisor_user_prompt,
    check_api_key_status,
    delete_api_key,
    load_api_key,
    sanitize_activity_summary,
    store_api_key,
)
from sentinel.ai import secrets as secrets_mod
from sentinel.models import (
    CapturedFrame,
    CompositorKind,
    SupervisionVerdict,
    WindowInfo,
)

# ---------------------------------------------------------------------------
# Helpers y Fixtures
# ---------------------------------------------------------------------------

FAKE_API_KEY = "AIzaSyTestFakeKey0123456789abcdefghijk"


def _make_frames(tmp_path: Path) -> list[CapturedFrame]:
    """Crea 3 fotogramas WebP sintéticos con metadatos cronológicos t=0s, +4s, +8s."""
    specs = [
        (0, 0.0, b"RIFF\x10\x00\x00\x00WEBPVP8 frame0", "code", "app.py - Visual Studio Code"),
        (1, 4.0, b"RIFF\x10\x00\x00\x00WEBPVP8 frame1", "zen", "asyncio — Python 3.14 Docs"),
        (2, 8.0, b"RIFF\x10\x00\x00\x00WEBPVP8 frame2", "konsole", "pytest -v — konsole"),
    ]
    frames: list[CapturedFrame] = []
    for idx, offset, payload, app_class, title in specs:
        fpath = tmp_path / f"batch_f{idx + 1}.webp"
        fpath.write_bytes(payload)
        frames.append(
            CapturedFrame(
                index=idx,
                offset_seconds=offset,
                path=fpath,
                width=2304,
                height=739,
                size_bytes=len(payload),
                active_window=WindowInfo(
                    window_id=f"win-{idx}",
                    app_class=app_class,
                    desktop_file=app_class,
                    title=title,
                    compositor=CompositorKind.KWIN6,
                ),
            )
        )
    return frames


def _gemini_json_response(structured_payload: dict[str, Any], status_code: int = 200) -> httpx.Response:
    """Construye una respuesta HTTP estilo Gemini generateContent con JSON estructurado."""
    body = {
        "candidates": [
            {
                "content": {
                    "role": "model",
                    "parts": [{"text": json.dumps(structured_payload, ensure_ascii=False)}],
                }
            }
        ]
    }
    return httpx.Response(status_code=status_code, json=body)


# ---------------------------------------------------------------------------
# Pruebas de `secrets.py` (KDE Wallet / keyring + secrets.env 0600)
# ---------------------------------------------------------------------------


def test_secrets_keyring_store_load_delete_and_status(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    vault: dict[tuple[str, str], str] = {}

    def fake_set(service: str, account: str, secret: str) -> None:
        vault[(service, account)] = secret

    def fake_get(service: str, account: str) -> str | None:
        return vault.get((service, account))

    def fake_delete(service: str, account: str) -> None:
        vault.pop((service, account), None)

    monkeypatch.setattr(secrets_mod.keyring, "set_password", fake_set)
    monkeypatch.setattr(secrets_mod.keyring, "get_password", fake_get)
    monkeypatch.setattr(secrets_mod.keyring, "delete_password", fake_delete)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("SENTINEL_GEMINI_API_KEY", raising=False)

    env_path = tmp_path / "secrets.env"
    backend = store_api_key(f"  {FAKE_API_KEY}  ", secrets_env_path=env_path, prefer_keyring=True)
    assert backend == "keyring"
    assert vault[(KEYRING_SERVICE, KEYRING_ACCOUNT)] == FAKE_API_KEY
    assert not env_path.exists()

    assert load_api_key(secrets_env_path=env_path, allow_env_var=False) == FAKE_API_KEY

    configured, status_msg = check_api_key_status(secrets_env_path=env_path)
    assert configured is True
    assert "KDE Wallet / keyring" in status_msg
    assert "AIza...****" in status_msg
    assert FAKE_API_KEY not in status_msg

    delete_api_key(secrets_env_path=env_path)
    assert load_api_key(secrets_env_path=env_path, allow_env_var=False) is None
    configured_after, _ = check_api_key_status(secrets_env_path=env_path)
    assert configured_after is False


def test_secrets_store_rejects_empty_api_key(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="vacía"):
        store_api_key("   ", secrets_env_path=tmp_path / "secrets.env")


def test_secrets_fallback_to_secrets_env_0600_when_keyring_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def failing_set(service: str, account: str, secret: str) -> None:
        raise NoKeyringError("No backend available")

    def failing_get(service: str, account: str) -> str | None:
        raise KeyringError("No backend available")

    monkeypatch.setattr(secrets_mod.keyring, "set_password", failing_set)
    monkeypatch.setattr(secrets_mod.keyring, "get_password", failing_get)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("SENTINEL_GEMINI_API_KEY", raising=False)

    env_path = tmp_path / "nested" / "secrets.env"
    backend = store_api_key(FAKE_API_KEY, secrets_env_path=env_path, prefer_keyring=True)
    assert backend == "secrets.env"
    assert env_path.is_file()

    mode = stat.S_IMODE(os.stat(env_path).st_mode)
    assert mode == 0o600
    assert env_path.read_text(encoding="utf-8") == f"GEMINI_API_KEY={FAKE_API_KEY}\n"

    assert load_api_key(secrets_env_path=env_path, allow_env_var=False) == FAKE_API_KEY

    ok, msg = check_api_key_status(secrets_env_path=env_path)
    assert ok is True
    assert "secrets.env (0600)" in msg
    assert FAKE_API_KEY not in msg


def test_secrets_rejects_insecure_permissions_0644(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(secrets_mod.keyring, "get_password", lambda s, a: None)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("SENTINEL_GEMINI_API_KEY", raising=False)

    env_path = tmp_path / "secrets.env"
    env_path.write_text(f"GEMINI_API_KEY={FAKE_API_KEY}\n", encoding="utf-8")
    os.chmod(env_path, 0o644)

    with pytest.raises(InsecureSecretFileError, match="0644"):
        load_api_key(secrets_env_path=env_path, allow_env_var=True)

    ok, msg = check_api_key_status(secrets_env_path=env_path)
    assert ok is False
    assert "Permisos inseguros" in msg
    assert FAKE_API_KEY not in msg


def test_secrets_env_var_fallback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(secrets_mod.keyring, "get_password", lambda s, a: None)
    monkeypatch.setenv("SENTINEL_GEMINI_API_KEY", FAKE_API_KEY)
    env_path = tmp_path / "missing_secrets.env"

    assert load_api_key(secrets_env_path=env_path, allow_env_var=True) == FAKE_API_KEY
    assert load_api_key(secrets_env_path=env_path, allow_env_var=False) is None


# ---------------------------------------------------------------------------
# Pruebas de `prompts.py` (Privacidad, anti-falsos-positivos, sanitización)
# ---------------------------------------------------------------------------


def test_prompts_contain_mandatory_privacy_and_temporal_rules(tmp_path: Path) -> None:
    verbatim_privacy = (
        "PROHIBIDO transcribir contraseñas, tokens, claves API, correos personales, saldos o "
        "contenido de mensajes privados que pudieran aparecer incidentalmente; redacta únicamente "
        "un resumen funcional de 1 oración sobre la actividad académica/técnica observada."
    )
    assert verbatim_privacy in SUPERVISOR_SYSTEM_PROMPT
    assert "t=0s, +4s, +8s" in SUPERVISOR_SYSTEM_PROMPT
    assert "Alt+Tab" in SUPERVISOR_SYSTEM_PROMPT
    assert "UNCERTAIN" in SUPERVISOR_SYSTEM_PROMPT

    assert "ya me aburrí" in EMERGENCY_SYSTEM_PROMPT
    assert "asdf" in EMERGENCY_SYSTEM_PROMPT

    assert SUPERVISOR_RESPONSE_SCHEMA["properties"]["verdict"]["enum"] == [
        "ON_TASK",
        "OFF_TASK",
        "UNCERTAIN",
    ]
    assert SUPERVISOR_RESPONSE_SCHEMA["properties"]["distraction_reason"]["nullable"] is True
    assert EMERGENCY_RESPONSE_SCHEMA["properties"]["approved"]["type"] == "BOOLEAN"

    frames = _make_frames(tmp_path)
    user_prompt = build_supervisor_user_prompt(
        task_description="Implementar cliente async httpx",
        profile_name="python",
        ai_guidelines="Permitido VS Code, documentación oficial y pytest.",
        frames=frames,
    )
    assert "Implementar cliente async httpx" in user_prompt
    assert "python" in user_prompt
    assert "Permitido VS Code" in user_prompt
    assert "t=+0s" in user_prompt
    assert "t=+4s" in user_prompt
    assert "t=+8s" in user_prompt
    assert "app.py - Visual Studio Code" in user_prompt

    emergency_prompt = build_emergency_user_prompt(
        "Llamada médica urgente", task_description="Estudiar asyncio"
    )
    assert "Llamada médica urgente" in emergency_prompt
    assert "Estudiar asyncio" in emergency_prompt


def test_sanitize_activity_summary_redacts_secrets_emails_and_truncates() -> None:
    dirty = (
        "Editando archivo con AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz1234, "
        "token sk-proj1234567890abcdef1234, github ghp_1234567890abcdefghij123456, "
        "header Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig, "
        "correo horus.dev@example.org y password=SuperSecret123!\nSegunda línea."
    )
    cleaned = sanitize_activity_summary(dirty)
    assert "AIzaSy" not in cleaned
    assert "sk-proj" not in cleaned
    assert "ghp_1234" not in cleaned
    assert "eyJhbGci" not in cleaned
    assert "horus.dev@example.org" not in cleaned
    assert "SuperSecret123" not in cleaned
    assert "\n" not in cleaned
    assert cleaned.count("[REDACTED]") >= 6

    long_text = "Estudiando Python y documentación técnica de asyncio " * 20
    truncated = sanitize_activity_summary(long_text)
    assert len(truncated) <= 280
    assert truncated.endswith("...")


# ---------------------------------------------------------------------------
# Pruebas de `gemini.py` con `httpx.MockTransport` (sin red real)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_gemini_evaluate_burst_on_task_headers_and_frames(tmp_path: Path) -> None:
    frames = _make_frames(tmp_path)
    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return _gemini_json_response(
            {
                "verdict": "ON_TASK",
                "confidence": 0.94,
                "activity_summary": (
                    "Editando código Python en VS Code y revisando docs con horus@example.com."
                ),
                "distraction_reason": None,
            }
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        supervisor = GeminiSupervisor(
            model="gemini-2.5-flash",
            api_key_loader=lambda: FAKE_API_KEY,
            http_client=client,
        )
        result = await supervisor.evaluate_burst(
            task_description="Escribir cliente async de Gemini",
            profile_name="python",
            ai_guidelines="Permitido código, terminal y documentación técnica.",
            frames=frames,
        )

    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.method == "POST"
    assert req.url.path.endswith("/models/gemini-2.5-flash:generateContent")
    # Regla crítica: API key SOLO en header x-goog-api-key, JAMÁS en la URL
    assert req.headers.get("x-goog-api-key") == FAKE_API_KEY
    assert FAKE_API_KEY not in str(req.url)
    assert "key=" not in str(req.url)

    body = json.loads(req.content.decode("utf-8"))
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    assert body["generationConfig"]["responseSchema"] == SUPERVISOR_RESPONSE_SCHEMA
    assert body["generationConfig"]["temperature"] == 0.1
    assert SUPERVISOR_SYSTEM_PROMPT in body["systemInstruction"]["parts"][0]["text"]

    parts = body["contents"][0]["parts"]
    assert len(parts) == 4  # 1 texto + 3 imágenes WebP
    image_parts = parts[1:]
    for idx, img_part in enumerate(image_parts):
        assert img_part["inline_data"]["mime_type"] == "image/webp"
        decoded = base64.b64decode(img_part["inline_data"]["data"])
        assert decoded == frames[idx].path.read_bytes()

    assert result.verdict == SupervisionVerdict.ON_TASK
    assert result.confidence == pytest.approx(0.94)
    assert result.distraction_reason is None
    # Sanitización aplicada sobre el resumen devuelto por el modelo
    assert "horus@example.com" not in result.activity_summary
    assert "[REDACTED]" in result.activity_summary


@pytest.mark.asyncio
async def test_gemini_evaluate_burst_off_task_confirmed(tmp_path: Path) -> None:
    frames = _make_frames(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        return _gemini_json_response(
            {
                "verdict": "OFF_TASK",
                "confidence": 0.91,
                "activity_summary": "Viendo video de entretenimiento en el segundo monitor.",
                "distraction_reason": "Video de entretenimiento no relacionado con Python.",
            }
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        supervisor = GeminiSupervisor(api_key_loader=lambda: FAKE_API_KEY, http_client=client)
        result = await supervisor.evaluate_burst(
            task_description="Estudiar asyncio",
            profile_name="python",
            ai_guidelines="Solo programación Python.",
            frames=frames,
            confidence_threshold=0.75,
        )

    assert result.verdict == SupervisionVerdict.OFF_TASK
    assert result.confidence == pytest.approx(0.91)
    assert result.distraction_reason == "Video de entretenimiento no relacionado con Python."


@pytest.mark.asyncio
async def test_gemini_degrades_low_confidence_off_task_to_uncertain(tmp_path: Path) -> None:
    frames = _make_frames(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        return _gemini_json_response(
            {
                "verdict": "OFF_TASK",
                "confidence": 0.62,
                "activity_summary": "Transición breve por portada de YouTube.",
                "distraction_reason": "Posible distracción en YouTube.",
            }
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        supervisor = GeminiSupervisor(api_key_loader=lambda: FAKE_API_KEY, http_client=client)
        result = await supervisor.evaluate_burst(
            task_description="Tutoriales de Python",
            profile_name="python",
            ai_guidelines="Permitidos tutoriales técnicos.",
            frames=frames,
            confidence_threshold=0.75,
        )

    assert result.verdict == SupervisionVerdict.UNCERTAIN
    assert result.confidence == pytest.approx(0.62)
    assert result.distraction_reason is None


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code", [429, 503])
async def test_gemini_maps_429_and_503_to_transient_error(
    tmp_path: Path, status_code: int
) -> None:
    frames = _make_frames(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code=status_code, json={"error": {"message": "busy"}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        supervisor = GeminiSupervisor(api_key_loader=lambda: FAKE_API_KEY, http_client=client)
        with pytest.raises(AITransientError) as exc_info:
            await supervisor.evaluate_burst(
                task_description="Estudiar Python",
                profile_name="python",
                ai_guidelines="",
                frames=frames,
            )
    assert exc_info.value.status_code == status_code


@pytest.mark.asyncio
async def test_gemini_maps_network_and_timeout_to_transient_error(tmp_path: Path) -> None:
    frames = _make_frames(tmp_path)

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(timeout_handler)) as client:
        supervisor = GeminiSupervisor(api_key_loader=lambda: FAKE_API_KEY, http_client=client)
        with pytest.raises(AITransientError):
            await supervisor.evaluate_burst(
                task_description="Estudiar Python",
                profile_name="python",
                ai_guidelines="",
                frames=frames,
            )

    def net_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("DNS lookup failed", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(net_handler)) as client:
        supervisor = GeminiSupervisor(api_key_loader=lambda: FAKE_API_KEY, http_client=client)
        with pytest.raises(AITransientError):
            await supervisor.evaluate_burst(
                task_description="Estudiar Python",
                profile_name="python",
                ai_guidelines="",
                frames=frames,
            )


@pytest.mark.asyncio
async def test_gemini_maps_missing_key_and_401_to_auth_error(tmp_path: Path) -> None:
    frames = _make_frames(tmp_path)

    supervisor_no_key = GeminiSupervisor(api_key_loader=lambda: None)
    with pytest.raises(AIAuthError, match="API key"):
        await supervisor_no_key.evaluate_burst(
            task_description="Estudiar Python",
            profile_name="python",
            ai_guidelines="",
            frames=frames,
        )

    def unauth_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code=401, json={"error": {"message": "API key not valid"}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(unauth_handler)) as client:
        supervisor = GeminiSupervisor(api_key_loader=lambda: FAKE_API_KEY, http_client=client)
        with pytest.raises(AIAuthError) as exc_info:
            await supervisor.evaluate_burst(
                task_description="Estudiar Python",
                profile_name="python",
                ai_guidelines="",
                frames=frames,
            )
    assert exc_info.value.status_code == 401


@pytest.mark.asyncio
async def test_gemini_maps_malformed_candidates_to_schema_error(tmp_path: Path) -> None:
    frames = _make_frames(tmp_path)

    def empty_candidates(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code=200, json={"candidates": []})

    async with httpx.AsyncClient(transport=httpx.MockTransport(empty_candidates)) as client:
        supervisor = GeminiSupervisor(api_key_loader=lambda: FAKE_API_KEY, http_client=client)
        with pytest.raises(AISchemaError):
            await supervisor.evaluate_burst(
                task_description="Estudiar Python",
                profile_name="python",
                ai_guidelines="",
                frames=frames,
            )

    def invalid_json_text(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            json={"candidates": [{"content": {"parts": [{"text": "{not valid json"}]}}]},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(invalid_json_text)) as client:
        supervisor = GeminiSupervisor(api_key_loader=lambda: FAKE_API_KEY, http_client=client)
        with pytest.raises(AISchemaError):
            await supervisor.evaluate_burst(
                task_description="Estudiar Python",
                profile_name="python",
                ai_guidelines="",
                frames=frames,
            )


@pytest.mark.asyncio
async def test_gemini_evaluate_emergency_reason_approve_and_reject() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("x-goog-api-key") == FAKE_API_KEY
        assert FAKE_API_KEY not in str(request.url)
        body = json.loads(request.content.decode("utf-8"))
        assert body["generationConfig"]["responseSchema"] == EMERGENCY_RESPONSE_SCHEMA
        prompt_text = body["contents"][0]["parts"][0]["text"]

        if "ya me aburrí" in prompt_text.lower():
            return _gemini_json_response(
                {
                    "approved": False,
                    "message": "El aburrimiento no es una emergencia real. Describe un motivo urgente.",
                }
            )
        return _gemini_json_response(
            {
                "approved": True,
                "message": "Emergencia familiar reconocida. Desbloqueando de inmediato.",
            }
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        supervisor = GeminiSupervisor(api_key_loader=lambda: FAKE_API_KEY, http_client=client)

        approved = await supervisor.evaluate_emergency_reason(
            "Me acaban de llamar por una urgencia familiar y debo salir ya",
            task_description="Estudiar asyncio",
        )
        assert approved.approved is True
        assert "Emergencia" in approved.message

        rejected = await supervisor.evaluate_emergency_reason(
            "ya me aburrí",
            task_description="Estudiar asyncio",
        )
        assert rejected.approved is False
        assert "emergencia" in rejected.message.lower()


@pytest.mark.asyncio
async def test_gemini_slow_api_key_loader_times_out_without_blocking_event_loop() -> None:
    """Verifica [B-1]: un keyring bloqueante no congela asyncio y respeta emergency_timeout_sec."""
    release_loader = threading.Event()

    def blocking_keyring_loader() -> str | None:
        release_loader.wait(timeout=2.0)
        return FAKE_API_KEY

    ticks = 0

    async def heartbeat() -> None:
        nonlocal ticks
        while True:
            ticks += 1
            await asyncio.sleep(0.01)

    supervisor = GeminiSupervisor(
        api_key_loader=blocking_keyring_loader,
        emergency_timeout_sec=0.12,
    )

    hb_task = asyncio.create_task(heartbeat())
    started = time.monotonic()
    try:
        with pytest.raises(AITransientError, match="API key"):
            await supervisor.evaluate_emergency_reason(
                "Llamada urgente familiar",
                task_description="Estudiar asyncio",
            )
        elapsed = time.monotonic() - started
    finally:
        release_loader.set()
        hb_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await hb_task

    assert elapsed < 0.5
    assert ticks >= 3


@pytest.mark.asyncio
async def test_gemini_deducts_key_lookup_time_from_http_timeout_budget() -> None:
    """Verifica que el tiempo gastado en api_key_loader se descuenta del timeout enviado a httpx."""
    recorded_timeouts: list[Any] = []

    class RecordingClient:
        async def post(self, url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float) -> httpx.Response:
            recorded_timeouts.append(timeout)
            return _gemini_json_response(
                {
                    "approved": True,
                    "message": "Emergencia aprobada.",
                }
            )

    def slow_but_within_budget() -> str | None:
        time.sleep(0.08)
        return FAKE_API_KEY

    supervisor = GeminiSupervisor(
        api_key_loader=slow_but_within_budget,
        http_client=RecordingClient(),  # type: ignore[arg-type]
        emergency_timeout_sec=0.4,
    )
    decision = await supervisor.evaluate_emergency_reason("Urgencia médica")
    assert decision.approved is True
    assert len(recorded_timeouts) == 1
    assert 0.0 < recorded_timeouts[0] <= 0.34

