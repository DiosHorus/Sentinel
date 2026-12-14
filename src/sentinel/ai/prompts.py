"""Prompts blindados, esquemas Structured Outputs y sanitización defensiva local.

Cumple con PLAN.md §3.4, §3.5, §4.2, §4.3, §6.2 y DECISIONES.md D-08, D-10, D-12, D-13, D-16.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from sentinel.models import CapturedFrame, format_duration

# ---------------------------------------------------------------------------
# Esquemas JSON para Structured Outputs de Gemini (responseSchema)
# ---------------------------------------------------------------------------

SUPERVISOR_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "verdict": {
            "type": "STRING",
            "enum": ["ON_TASK", "OFF_TASK", "UNCERTAIN"],
        },
        "confidence": {
            "type": "NUMBER",
        },
        "activity_summary": {
            "type": "STRING",
        },
        "distraction_reason": {
            "type": "STRING",
            "nullable": True,
        },
    },
    "required": ["verdict", "confidence", "activity_summary", "distraction_reason"],
}

EMERGENCY_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "approved": {
            "type": "BOOLEAN",
        },
        "message": {
            "type": "STRING",
        },
    },
    "required": ["approved", "message"],
}

EXIT_GATE_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "decision": {
            "type": "STRING",
            "enum": ["APPROVE", "ASK_FOLLOWUP"],
        },
        "message": {
            "type": "STRING",
        },
        "contradiction_detected": {
            "type": "BOOLEAN",
        },
    },
    "required": ["decision", "message", "contradiction_detected"],
}


# ---------------------------------------------------------------------------
# System Prompts Blindados (Privacidad + Anti-Falsos-Positivos + D-16)
# ---------------------------------------------------------------------------

SUPERVISOR_SYSTEM_PROMPT: str = """Eres el supervisor de productividad de Sentinel. Recibirás una mini-ráfaga cronológica de 3 fotogramas capturados en un lapso de 8 segundos (t=0s, +4s, +8s) que muestran el escritorio completo (ambos monitores en paralelo), junto con la tarea declarada, las directrices del perfil (`ai_guidelines`) y los metadatos de la ventana activa en cada instante.

Tu objetivo es clasificar la actividad observada en exactamente uno de tres veredictos:
- `ON_TASK`: El usuario trabaja de forma coherente con la tarea declarada y las directrices del perfil.
- `OFF_TASK`: Distracción clara y sostenida (por ejemplo: videos de entretenimiento no relacionados avanzando, redes sociales, feeds de ocio, streams, juegos o chat recreativo) en cualquiera de los monitores.
- `UNCERTAIN`: Evidencia ambigua, insuficiente o transición breve sin confirmación de distracción sostenida.

REGLA TEMPORAL ANTI-FALSOS-POSITIVOS (3 fotogramas en 8 segundos: t=0s, +4s, +8s):
- Evalúa la evolución temporal entre los 3 fotogramas en ambos monitores.
- Si solo 1 fotograma muestra una transición breve (como `Alt+Tab`, un buscador, cambio rápido de pestaña, o abrir la portada de YouTube antes de elegir un tutorial técnico) y los demás fotogramas muestran trabajo coherente con la tarea declarada y `ai_guidelines`, devuelve SIEMPRE `UNCERTAIN` (jamás `OFF_TASK`).
- Emite `OFF_TASK` únicamente cuando exista distracción inequívoca y sostenida en los fotogramas con confianza alta (`>= 0.75`).
- Si dudas sobre si un recurso (documentación, foro, video educativo, asistente IA) apoya la tarea, inclínate por `ON_TASK` o `UNCERTAIN`.

REGLA ESTRICTA DE PRIVACIDAD:
PROHIBIDO transcribir contraseñas, tokens, claves API, correos personales, saldos o contenido de mensajes privados que pudieran aparecer incidentalmente; redacta únicamente un resumen funcional de 1 oración sobre la actividad académica/técnica observada.

FORMATO DE RESPUESTA (JSON estricto):
- `verdict`: `"ON_TASK"`, `"OFF_TASK"` o `"UNCERTAIN"`.
- `confidence`: número entre `0.0` y `1.0`.
- `activity_summary`: 1 oración breve y funcional en español (sin datos sensibles).
- `distraction_reason`: motivo breve y concreto en español SOLO si `verdict == "OFF_TASK"`; en `ON_TASK` o `UNCERTAIN` debe ser `null`.
"""

EMERGENCY_SYSTEM_PROMPT: str = """Eres el evaluador de desbloqueo de emergencia (Escape Hatch) de Sentinel.
Tu trabajo es decidir en segundos si el motivo escrito por el usuario justifica abortar de inmediato su sesión activa de concentración.

CRITERIOS DE APROBACIÓN (`approved: true`):
- Urgencias reales e imprevistos genuinos: llamadas urgentes, emergencias o imprevistos familiares, médicos o laborales, necesidad real de salir o atender algo importante ahora mismo, o bloqueos técnicos genuinos que impiden continuar con la sesión.
- Ante un motivo serio, específico y verosímil de necesidad real, aprueba inmediatamente.

CRITERIOS DE RECHAZO (`approved: false`):
- Excusas vagas de procrastinación, aburrimiento o impulso momentáneo (por ejemplo: "ya me aburrí", "no tengo ganas", "quiero ver algo", "me dio pereza", "solo quiero revisar redes").
- Texto sin sentido, relleno o letras al azar (por ejemplo: "asdf", "12345", "aaa", "hola", ".").

FORMATO DE RESPUESTA (JSON estricto):
- `approved`: booleano (`true` o `false`).
- `message`: respuesta breve, clara y respetuosa en español explicando la aprobación o pidiendo un motivo real si fue rechazado.
"""

EXIT_GATE_SYSTEM_PROMPT: str = """Eres el evaluador de la Puerta de Salida (Exit Gate) de Sentinel.
Al terminar el tiempo de una sesión de enfoque, recibes:
1. El perfil activo, la tarea declarada y la duración cumplida.
2. La cronología textual resumida del registro de supervisión (`.jsonl`) de la sesión.
3. El historial de conversación previo de la Puerta de Salida (si hubo intentos anteriores) y la explicación actual del usuario.
4. El número de intento actual (`attempt_number` de `max_attempts`).

Tu objetivo es validar de forma justa, humana y honesta si la explicación del usuario es coherente con lo que realmente trabajó, sin volverte irracionalmente estricto ni regalar la respuesta si inventa otra actividad.

RÚBRICA DE EVALUACIÓN (Casos A, B y C):
- **Caso A — Invención contradictoria (`decision: "ASK_FOLLOWUP"`, `contradiction_detected: true`):**
  - Aplica cuando el usuario afirma haber trabajado en algo claramente distinto o contradictorio frente al registro `.jsonl` (por ejemplo: decir que estudió árboles binarios y SQL cuando la cronología muestra trabajo sostenido construyendo una API FastAPI).
  - **REGLA ESTRICTA ANTI-PISTAS:** PROHIBIDO revelar, enumerar, citar ni copiar entradas literales del registro visual/cronología en tu repregunta (no menciones resúmenes literales del `.jsonl`, nombres exactos de librerías/archivos ni URLs observadas para no soplar pistas que el usuario pueda copiar y pegar). Señala solo en términos generales que los registros de actividad no coinciden con lo declarado y pídele que explique honestamente qué estuvo haciendo o construyendo realmente.
- **Caso B — Explicación demasiado vaga (`decision: "ASK_FOLLOWUP"`, `contradiction_detected: false`):**
  - Aplica cuando la respuesta es genérica y carece de cualquier detalle mínimo sobre lo trabajado (por ejemplo: "estudié Python y aprendí mucho", "hice cosas", "trabajé en mi proyecto").
  - Formula **una sola pregunta concreta** y breve que invite a nombrar el concepto, archivo, problema o avance real de la sesión, sin filtrar ni enumerar el registro completo.
- **Caso C — Explicación honesta y coherente (`decision: "APPROVE"`, `contradiction_detected: false`):**
  - **NO es un examen universitario:** aprueba de inmediato (`APPROVE`) explicaciones informales, breves, con faltas de ortografía o errores tipográficos, dudas no resueltas o bloqueos frustrantes (por ejemplo: "intenté arreglar un bug con asyncio.gather pero me siguió dando error de event loop y leí la documentación"), así como tareas intermedias que hayan ocurrido entre dos capturas de 5 minutos, siempre que sean coherentes con la evidencia general de la sesión.
  - Si la cronología está vacía (por ejemplo, sesión corta o supervisión desactivada/offline), evalúa únicamente la coherencia básica con la tarea declarada con criterio benigno.

CALIBRACIÓN PROGRESIVA POR INTENTO (`attempt_number` / `max_attempts`):
- **Intento 1:** Evaluación estándar aplicando los casos A, B y C con sentido común.
- **Intento 2:** Criterio flexible considerando en conjunto la explicación inicial, el historial previo y la nueva aclaración; si ya ofrece suficiente sustancia coherente, aprueba (`APPROVE`).
- **Intento 3 (o último intento):** Umbral relajado de buena fe; si el usuario demuestra esfuerzo real y coherencia básica sin una contradicción flagrante, aprueba (`APPROVE`) para evitar rigidez excesiva.

REGLA ESTRICTA DE PRIVACIDAD:
PROHIBIDO transcribir o incluir contraseñas, tokens, claves API, correos personales o contenido privado en `message`.

FORMATO DE RESPUESTA (JSON estricto):
- `decision`: `"APPROVE"` o `"ASK_FOLLOWUP"`.
- `message`: mensaje claro, conciso y respetuoso en español (confirmando el desbloqueo si apruebas, o formulando una sola repregunta sin revelar el log si pides aclaración).
- `contradiction_detected`: `true` únicamente si detectaste una contradicción real frente al registro de actividad; en caso contrario `false`.
"""


# ---------------------------------------------------------------------------
# Constructores de Prompts de Usuario
# ---------------------------------------------------------------------------


def _format_offset(seconds: float) -> str:
    rounded = round(float(seconds), 2)
    if rounded.is_integer():
        return f"+{int(rounded)}s"
    return f"+{rounded:g}s"


def build_supervisor_user_prompt(
    task_description: str,
    profile_name: str,
    ai_guidelines: str,
    frames: Sequence[CapturedFrame],
) -> str:
    """Construye el prompt textual con tarea, perfil, directrices y metadatos cronológicos de frames."""
    guidelines_text = ai_guidelines.strip() or "(Sin directrices adicionales; apégate a la tarea declarada.)"
    lines = [
        f"Perfil activo: {profile_name.strip() or 'desconocido'}",
        f"Tarea declarada: {task_description.strip() or '(sin descripción)'}",
        f"Directrices del perfil (ai_guidelines):\n{guidelines_text}",
        "",
        f"Metadatos cronológicos de la mini-ráfaga ({len(frames)} fotogramas, ambos monitores):",
    ]

    for idx, frame in enumerate(frames, start=1):
        offset_str = _format_offset(frame.offset_seconds)
        if frame.active_window is not None:
            app_class = frame.active_window.app_class or frame.active_window.desktop_file or "desconocida"
            title = frame.active_window.title or "(sin título)"
            desktop_extra = (
                f", desktop={frame.active_window.desktop_file}"
                if frame.active_window.desktop_file
                and frame.active_window.desktop_file != app_class
                else ""
            )
            win_desc = f"app_class={app_class}{desktop_extra}, title={title!r}"
        else:
            win_desc = "app_class=desconocida, title='(sin metadatos)'"

        lines.append(
            f"- Fotograma {idx} (t={offset_str}, {frame.width}x{frame.height}): {win_desc}"
        )

    lines.append("")
    lines.append(
        "Analiza las imágenes adjuntas en orden cronológico aplicando las reglas de privacidad y "
        "anti-falsos-positivos, y responde únicamente con el JSON estructurado."
    )
    return "\n".join(lines)


def build_emergency_user_prompt(reason: str, task_description: str = "") -> str:
    """Construye el prompt textual para evaluar un motivo de desbloqueo de emergencia (D-16)."""
    lines: list[str] = []
    if task_description.strip():
        lines.append(f"Tarea de la sesión activa: {task_description.strip()}")
    lines.append(f"Motivo de emergencia declarado por el usuario: {reason.strip()!r}")
    lines.append("Evalúa si corresponde aprobar el desbloqueo inmediato y responde en JSON.")
    return "\n".join(lines)


def _compact_timestamp(raw_ts: str) -> str:
    if not raw_ts:
        return "-"
    if "T" in raw_ts:
        time_part = raw_ts.split("T", 1)[1]
        for sep in ("+", "Z"):
            if sep in time_part:
                time_part = time_part.split(sep, 1)[0]
        return time_part[:8]
    return raw_ts[:19]


def build_exit_gate_user_prompt(
    task_description: str,
    profile_name: str,
    planned_duration_seconds: int,
    activity_timeline: Sequence[dict[str, Any]],
    explanation: str,
    conversation_history: Sequence[dict[str, str]] = (),
    attempt_number: int = 1,
    max_attempts: int = 3,
) -> str:
    """Construye el prompt textual para la evaluación cruzada en la Puerta de Salida (D-13)."""
    duration_fmt = format_duration(planned_duration_seconds)
    attempt_num = max(1, int(attempt_number))
    max_att = max(1, int(max_attempts))

    if attempt_num <= 1:
        calibration_note = "Intento 1 (evaluación estándar)."
    elif attempt_num < max_att:
        calibration_note = (
            f"Intento {attempt_num} de {max_att} (criterio flexible considerando el historial previo)."
        )
    else:
        calibration_note = (
            f"Intento {attempt_num} de {max_att} (último intento: aplica umbral relajado de buena fe)."
        )

    lines: list[str] = [
        f"Perfil activo: {profile_name.strip() or 'desconocido'}",
        f"Tarea declarada: {task_description.strip() or '(sin descripción)'}",
        f"Duración cumplida: {duration_fmt} ({int(planned_duration_seconds)}s)",
        f"Intento actual: {attempt_num}/{max_att} — {calibration_note}",
        "",
        "Cronología resumida de supervisión (.jsonl — USO INTERNO, PROHIBIDO revelar literalmente):",
    ]

    if not activity_timeline:
        lines.append(
            "- (Sin registros de capturas visuales en esta sesión; evalúa coherencia con la tarea declarada.)"
        )
    else:
        for idx, entry in enumerate(activity_timeline, start=1):
            if not isinstance(entry, dict):
                continue
            ts = _compact_timestamp(str(entry.get("timestamp") or ""))
            verdict = str(entry.get("verdict") or "UNKNOWN").strip().upper()
            active_app = sanitize_activity_summary(str(entry.get("active_app") or "desconocida"))
            summary = sanitize_activity_summary(str(entry.get("activity_summary") or ""))
            reason = sanitize_activity_summary(str(entry.get("distraction_reason") or ""))
            parts = [f"#{idx} [{ts}] {verdict}", f"app={active_app}"]
            if summary:
                parts.append(f"resumen={summary}")
            if reason:
                parts.append(f"motivo_distracción={reason}")
            lines.append("- " + " | ".join(parts))

    if conversation_history:
        lines.append("")
        lines.append("Historial previo de la conversación en la Puerta de Salida:")
        for turn in conversation_history:
            if not isinstance(turn, dict):
                continue
            role_raw = str(turn.get("role") or "").strip().lower()
            role_label = "Usuario" if role_raw == "user" else "Evaluador"
            content = sanitize_exit_gate_message(str(turn.get("content") or ""), max_length=1200)
            if content:
                lines.append(f"- {role_label}: {content}")

    sanitized_explanation = sanitize_exit_gate_message(explanation, max_length=2500)
    lines.extend(
        [
            "",
            "Explicación actual del usuario:",
            sanitized_explanation or "(vacía)",
            "",
            "Evalúa la explicación aplicando la rúbrica (Casos A, B, C y calibración por intento) "
            "sin filtrar entradas del registro en tu repregunta, y responde únicamente en JSON.",
        ]
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Filtro Defensivo Local de Privacidad para Resúmenes Textuales
# ---------------------------------------------------------------------------

_MAX_SUMMARY_LENGTH = 280
_MAX_EXIT_GATE_MESSAGE_LENGTH = 800
_REDACTED = "[REDACTED]"

_SENSITIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Cabeceras / tokens Bearer
    re.compile(r"\bBearer\s+\S+", re.IGNORECASE),
    # Claves Google AI / GCP
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    # Claves OpenAI / Anthropic / prefijo sk-
    re.compile(r"\bsk-[0-9A-Za-z_-]{16,}"),
    # Tokens de GitHub (ghp_, gho_, ghu_, ghs_, ghr_)
    re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}"),
    # Asignaciones explícitas de contraseñas o secretos (password=..., passwd: ..., api_key=...)
    re.compile(
        r"\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[^\s'\",;]+['\"]?",
        re.IGNORECASE,
    ),
    # Direcciones de correo electrónico
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
)


def _redact_sensitive_text(text: str) -> str:
    """Redacta posibles secretos, tokens o correos electrónicos como `[REDACTED]`."""
    sanitized = str(text)
    for pattern in _SENSITIVE_PATTERNS:
        sanitized = pattern.sub(_REDACTED, sanitized)
    return sanitized


def sanitize_activity_summary(text: str) -> str:
    """Redacta posibles secretos/correos como `[REDACTED]` y normaliza a una línea <= 280 chars."""
    if not text:
        return ""

    sanitized = _redact_sensitive_text(text)
    single_line = " ".join(sanitized.split())
    if len(single_line) <= _MAX_SUMMARY_LENGTH:
        return single_line

    return single_line[: _MAX_SUMMARY_LENGTH - 3].rstrip() + "..."


def sanitize_exit_gate_message(
    text: str,
    *,
    max_length: int = _MAX_EXIT_GATE_MESSAGE_LENGTH,
) -> str:
    """Redacta posibles secretos sin truncar agresivamente repreguntas claras (>=600 chars)."""
    if not text:
        return ""

    sanitized = _redact_sensitive_text(text)
    normalized = " ".join(sanitized.split())
    limit = max(600, int(max_length))
    if len(normalized) <= limit:
        return normalized
    return normalized[: limit - 3].rstrip() + "..."
