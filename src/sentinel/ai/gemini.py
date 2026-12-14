"""Cliente asíncrono Gemini 2.5 Flash sobre REST oficial con Structured Outputs (`httpx`).

Cumple con PLAN.md §3.3, §3.4, §6.2, §6.3 y DECISIONES.md D-08, D-10, D-12, D-16:
- Envía la API key exclusivamente en el header `x-goog-api-key` (jamás en la URL).
- Codifica cada `CapturedFrame` (`image/webp`) en base64 dentro de `inline_data`.
- Aplica la regla local anti-falsos-positivos (`OFF_TASK` con `confidence < threshold` -> `UNCERTAIN`)
  y sanitiza localmente los textos devueltos antes de persistirlos en logs.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from collections.abc import Callable, Sequence
from typing import Any

import httpx

from sentinel.ai.base import (
    AIAuthError,
    AISchemaError,
    AISupervisorError,
    AITransientError,
    VisionSupervisor,
)
from sentinel.ai.prompts import (
    EMERGENCY_RESPONSE_SCHEMA,
    EMERGENCY_SYSTEM_PROMPT,
    EXIT_GATE_RESPONSE_SCHEMA,
    EXIT_GATE_SYSTEM_PROMPT,
    SUPERVISOR_RESPONSE_SCHEMA,
    SUPERVISOR_SYSTEM_PROMPT,
    build_emergency_user_prompt,
    build_exit_gate_user_prompt,
    build_supervisor_user_prompt,
    sanitize_activity_summary,
    sanitize_exit_gate_message,
)
from sentinel.ai.secrets import SecretStorageError, load_api_key
from sentinel.models import (
    CapturedFrame,
    EmergencyDecision,
    ExitGateDecision,
    ExitGateEvaluation,
    SupervisorEvaluation,
    SupervisionVerdict,
)

DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"

_ALLOWED_LLM_VERDICTS = frozenset(
    {
        SupervisionVerdict.ON_TASK,
        SupervisionVerdict.OFF_TASK,
        SupervisionVerdict.UNCERTAIN,
    }
)


class GeminiSupervisor(VisionSupervisor):
    """Implementación asíncrona de `VisionSupervisor` contra la API REST oficial de Gemini."""

    def __init__(
        self,
        *,
        model: str = DEFAULT_GEMINI_MODEL,
        api_key_loader: Callable[[], str | None] = load_api_key,
        http_client: httpx.AsyncClient | None = None,
        request_timeout_sec: float = 15.0,
        emergency_timeout_sec: float = 8.0,
        exit_gate_timeout_sec: float = 12.0,
        base_url: str = DEFAULT_GEMINI_BASE_URL,
    ) -> None:
        self._model = model.strip() or DEFAULT_GEMINI_MODEL
        self._api_key_loader = api_key_loader
        self._http_client = http_client
        self._owns_client = http_client is None
        self._request_timeout_sec = float(request_timeout_sec)
        self._emergency_timeout_sec = float(emergency_timeout_sec)
        self._exit_gate_timeout_sec = float(exit_gate_timeout_sec)
        self._base_url = base_url.rstrip("/")

    @property
    def model(self) -> str:
        return self._model

    def _endpoint_url(self) -> str:
        return f"{self._base_url}/models/{self._model}:generateContent"

    def _get_client(self) -> httpx.AsyncClient:
        if self._http_client is None:
            self._http_client = httpx.AsyncClient()
            self._owns_client = True
        return self._http_client

    async def _resolve_api_key(self, *, timeout_sec: float) -> str:
        if timeout_sec <= 0:
            raise AITransientError(
                "Tiempo de espera agotado antes de resolver la API key de Gemini."
            )
        try:
            key = await asyncio.wait_for(
                asyncio.to_thread(self._api_key_loader),
                timeout=timeout_sec,
            )
        except TimeoutError as exc:
            raise AITransientError(
                f"Tiempo de espera agotado al leer la API key de Gemini ({timeout_sec:g}s)."
            ) from exc
        except SecretStorageError as exc:
            raise AIAuthError(f"No se pudo acceder a la API key de Gemini: {exc}") from exc

        if not key or not key.strip():
            raise AIAuthError(
                "No hay API key de Gemini configurada. Ejecuta `sentinel auth set-key`."
            )
        return key.strip()

    async def _post_generate_content(
        self,
        payload: dict[str, Any],
        *,
        timeout_sec: float,
    ) -> dict[str, Any]:
        started_monotonic = time.monotonic()
        api_key = await self._resolve_api_key(timeout_sec=timeout_sec)
        remaining_timeout = timeout_sec - (time.monotonic() - started_monotonic)
        if remaining_timeout <= 0:
            raise AITransientError(
                f"Tiempo de espera agotado tras resolver la API key de Gemini ({timeout_sec:g}s)."
            )

        client = self._get_client()
        url = self._endpoint_url()
        headers = {
            "x-goog-api-key": api_key,
            "Content-Type": "application/json",
        }

        try:
            response = await client.post(
                url,
                headers=headers,
                json=payload,
                timeout=remaining_timeout,
            )
        except httpx.TimeoutException as exc:
            raise AITransientError(
                f"Tiempo de espera agotado al consultar Gemini ({timeout_sec:g}s)."
            ) from exc
        except httpx.RequestError as exc:
            raise AITransientError(f"Error de red al conectar con Gemini: {exc}") from exc

        status = response.status_code
        if status in (401, 403):
            raise AIAuthError(
                f"Autenticación rechazada por Gemini (HTTP {status}). Verifica tu API key.",
                status_code=status,
            )
        if status == 429:
            raise AITransientError(
                "Cuota o límite de tasa excedido en Gemini (HTTP 429).",
                status_code=429,
            )
        if 500 <= status <= 599:
            raise AITransientError(
                f"Error temporal del servidor de Gemini (HTTP {status}).",
                status_code=status,
            )
        if status < 200 or status >= 300:
            raise AISupervisorError(f"Error HTTP inesperado de Gemini ({status}).")

        try:
            data = response.json()
        except ValueError as exc:
            raise AISchemaError("La respuesta HTTP de Gemini no contiene JSON válido.") from exc

        if not isinstance(data, dict):
            raise AISchemaError("La respuesta raíz de Gemini debe ser un objeto JSON.")
        return data

    @staticmethod
    def _extract_structured_json(response_data: dict[str, Any]) -> dict[str, Any]:
        candidates = response_data.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            raise AISchemaError("La respuesta de Gemini no incluyó candidatos.")

        first = candidates[0]
        if not isinstance(first, dict):
            raise AISchemaError("Formato inválido del candidato devuelto por Gemini.")

        content = first.get("content")
        if not isinstance(content, dict):
            raise AISchemaError("El candidato de Gemini no contiene objeto 'content'.")

        parts = content.get("parts")
        if not isinstance(parts, list) or not parts:
            raise AISchemaError("El candidato de Gemini no contiene 'parts'.")

        text_chunks = [
            part["text"]
            for part in parts
            if isinstance(part, dict) and isinstance(part.get("text"), str)
        ]
        raw_text = "".join(text_chunks).strip()
        if not raw_text:
            raise AISchemaError("La respuesta de Gemini no contiene texto JSON en 'parts'.")

        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise AISchemaError(f"JSON estructurado inválido en la respuesta de Gemini: {exc}") from exc

        if not isinstance(parsed, dict):
            raise AISchemaError("El contenido JSON devuelto por Gemini debe ser un objeto.")
        return parsed

    @staticmethod
    def _encode_frame_part(frame: CapturedFrame) -> dict[str, Any]:
        try:
            raw_bytes = frame.path.read_bytes()
        except OSError as exc:
            raise AISupervisorError(
                f"No se pudo leer el fotograma efímero {frame.path}: {exc}"
            ) from exc

        encoded = base64.b64encode(raw_bytes).decode("ascii")
        return {
            "inline_data": {
                "mime_type": "image/webp",
                "data": encoded,
            }
        }

    async def evaluate_burst(
        self,
        *,
        task_description: str,
        profile_name: str,
        ai_guidelines: str,
        frames: Sequence[CapturedFrame],
        confidence_threshold: float = 0.75,
    ) -> SupervisorEvaluation:
        """Envía la mini-ráfaga WebP a Gemini y aplica sanitización + umbral anti-falsos-positivos."""
        if not frames:
            raise ValueError("Se requiere al menos un fotograma para evaluar la mini-ráfaga.")

        user_prompt = build_supervisor_user_prompt(
            task_description=task_description,
            profile_name=profile_name,
            ai_guidelines=ai_guidelines,
            frames=frames,
        )
        parts: list[dict[str, Any]] = [{"text": user_prompt}]
        for frame in frames:
            parts.append(self._encode_frame_part(frame))

        payload: dict[str, Any] = {
            "systemInstruction": {
                "parts": [{"text": SUPERVISOR_SYSTEM_PROMPT}],
            },
            "contents": [
                {
                    "role": "user",
                    "parts": parts,
                }
            ],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseSchema": SUPERVISOR_RESPONSE_SCHEMA,
                "temperature": 0.1,
            },
        }

        response_data = await self._post_generate_content(
            payload,
            timeout_sec=self._request_timeout_sec,
        )
        structured = self._extract_structured_json(response_data)

        raw_verdict = structured.get("verdict")
        if not isinstance(raw_verdict, str):
            raise AISchemaError("Falta el campo string 'verdict' en la respuesta de Gemini.")
        try:
            verdict = SupervisionVerdict(raw_verdict.strip().upper())
        except ValueError as exc:
            raise AISchemaError(f"Veredicto desconocido devuelto por Gemini: {raw_verdict!r}") from exc
        if verdict not in _ALLOWED_LLM_VERDICTS:
            raise AISchemaError(f"Veredicto no permitido para respuesta IA: {verdict}")

        raw_confidence = structured.get("confidence")
        if isinstance(raw_confidence, bool) or not isinstance(raw_confidence, (int, float)):
            raise AISchemaError("Falta el campo numérico 'confidence' en la respuesta de Gemini.")
        confidence = max(0.0, min(1.0, float(raw_confidence)))

        raw_summary = structured.get("activity_summary")
        if not isinstance(raw_summary, str):
            raise AISchemaError("Falta el campo string 'activity_summary' en la respuesta de Gemini.")
        summary = sanitize_activity_summary(raw_summary)

        raw_reason = structured.get("distraction_reason")
        if raw_reason is not None and not isinstance(raw_reason, str):
            raise AISchemaError("El campo 'distraction_reason' debe ser string o null.")
        distraction_reason = sanitize_activity_summary(raw_reason) if raw_reason else None
        if not distraction_reason:
            distraction_reason = None

        # Regla local anti-falsos-positivos (PLAN.md §3.4 y D-12)
        if verdict == SupervisionVerdict.OFF_TASK and confidence < confidence_threshold:
            verdict = SupervisionVerdict.UNCERTAIN
            distraction_reason = None
        elif verdict != SupervisionVerdict.OFF_TASK:
            distraction_reason = None

        return SupervisorEvaluation(
            verdict=verdict,
            confidence=confidence,
            activity_summary=summary,
            distraction_reason=distraction_reason,
        )

    async def evaluate_emergency_reason(
        self,
        reason: str,
        *,
        task_description: str = "",
    ) -> EmergencyDecision:
        """Evalúa con timeout estricto (default 8s) si el motivo de emergencia es genuino (D-16)."""
        payload: dict[str, Any] = {
            "systemInstruction": {
                "parts": [{"text": EMERGENCY_SYSTEM_PROMPT}],
            },
            "contents": [
                {
                    "role": "user",
                    "parts": [
                        {
                            "text": build_emergency_user_prompt(
                                reason,
                                task_description=task_description,
                            )
                        }
                    ],
                }
            ],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseSchema": EMERGENCY_RESPONSE_SCHEMA,
                "temperature": 0.1,
            },
        }

        response_data = await self._post_generate_content(
            payload,
            timeout_sec=self._emergency_timeout_sec,
        )
        structured = self._extract_structured_json(response_data)

        approved = structured.get("approved")
        if not isinstance(approved, bool):
            raise AISchemaError("Falta el campo booleano 'approved' en la respuesta de emergencia.")

        raw_message = structured.get("message")
        if not isinstance(raw_message, str):
            raise AISchemaError("Falta el campo string 'message' en la respuesta de emergencia.")
        message = sanitize_activity_summary(raw_message)
        if not message:
            message = (
                "Desbloqueo de emergencia aprobado."
                if approved
                else "Motivo insuficiente para desbloqueo inmediato."
            )

        return EmergencyDecision(approved=approved, message=message)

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
        """Evalúa la explicación de cierre cruzándola contra la cronología `.jsonl` (D-13)."""
        user_prompt = build_exit_gate_user_prompt(
            task_description=task_description,
            profile_name=profile_name,
            planned_duration_seconds=planned_duration_seconds,
            activity_timeline=activity_timeline,
            explanation=explanation,
            conversation_history=conversation_history,
            attempt_number=attempt_number,
            max_attempts=max_attempts,
        )
        payload: dict[str, Any] = {
            "systemInstruction": {
                "parts": [{"text": EXIT_GATE_SYSTEM_PROMPT}],
            },
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": user_prompt}],
                }
            ],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseSchema": EXIT_GATE_RESPONSE_SCHEMA,
                "temperature": 0.2,
            },
        }

        response_data = await self._post_generate_content(
            payload,
            timeout_sec=self._exit_gate_timeout_sec,
        )
        structured = self._extract_structured_json(response_data)

        raw_decision = structured.get("decision")
        if not isinstance(raw_decision, str):
            raise AISchemaError("Falta el campo string 'decision' en la respuesta de Exit Gate.")
        try:
            decision = ExitGateDecision(raw_decision.strip().upper())
        except ValueError as exc:
            raise AISchemaError(
                f"Decisión desconocida devuelta por Gemini en Exit Gate: {raw_decision!r}"
            ) from exc

        raw_message = structured.get("message")
        if not isinstance(raw_message, str):
            raise AISchemaError("Falta el campo string 'message' en la respuesta de Exit Gate.")
        message = sanitize_exit_gate_message(raw_message)
        if not message:
            message = (
                "Explicación aprobada. Sesión completada."
                if decision == ExitGateDecision.APPROVE
                else "Por favor, aporta un poco más de detalle sobre lo que trabajaste en esta sesión."
            )

        contradiction_detected = structured.get("contradiction_detected")
        if not isinstance(contradiction_detected, bool):
            raise AISchemaError(
                "Falta el campo booleano 'contradiction_detected' en la respuesta de Exit Gate."
            )

        if decision == ExitGateDecision.APPROVE:
            contradiction_detected = False

        return ExitGateEvaluation(
            decision=decision,
            message=message,
            contradiction_detected=contradiction_detected,
        )

    async def aclose(self) -> None:
        if self._http_client is not None and self._owns_client:
            await self._http_client.aclose()
            self._http_client = None
