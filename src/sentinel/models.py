"""Contratos de datos, estados de sesión, listas blancas inmutables y esquemas IPC (NDJSON / D-Bus).

Respeta las decisiones arquitectónicas D-01 a D-16 definidas en PLAN.md y DECISIONES.md.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any
from uuid import uuid4

# ---------------------------------------------------------------------------
# Constantes IPC (D-03) y Cuarentena Hyprland (D-06)
# ---------------------------------------------------------------------------

DBUS_SERVICE_NAME = "org.sentinel.Daemon"
DBUS_EVENTS_PATH = "/Events"
DBUS_EVENTS_INTERFACE = "org.sentinel.Daemon.Events"

KWIN_ENFORCER_PLUGIN_NAME = "sentinel_enforcer"
KWIN_DETECTOR_PLUGIN_NAME = "sentinel_detector"
KWIN_MINIMIZER_PLUGIN_NAME = "sentinel_minimizer"
HYPRLAND_QUARANTINE_WORKSPACE = "special:sentinel_quarantine"


# ---------------------------------------------------------------------------
# Protección Inmutable del Entorno Gráfico (PLAN.md §2.2, D-06)
# ---------------------------------------------------------------------------

SYSTEM_PROTECTED_WINDOW_TYPES: tuple[str, ...] = (
    "desktopWindow",
    "dock",
    "splash",
    "notification",
    "criticalNotification",
    "onScreenDisplay",
    "popupWindow",
    "tooltip",
    "utility",
    "menu",
    "dropdownMenu",
    "popupMenu",
    "comboBox",
    "dndIcon",
)

SYSTEM_IMMUTABLE_APPS: frozenset[str] = frozenset(
    {
        "plasmashell",
        "org.kde.plasmashell",
        "kded6",
        "org.kde.kded6",
        "kwin_wayland",
        "kwin",
        "ksmserver",
        "org.kde.ksmserver",
        "polkit-kde-authentication-agent-1",
        "org.kde.polkit-kde-authentication-agent-1",
        "hyprpolkitagent",
        "xdg-desktop-portal-kde",
        "org.freedesktop.impl.portal.desktop.kde",
        "xdg-desktop-portal-gtk",
        "org.freedesktop.impl.portal.desktop.gtk",
        "xdg-desktop-portal-hyprland",
        "kwalletd6",
        "org.kde.kwalletd6",
        "kwalletmanager5",
        "kscreenlocker_greet",
        "org.kde.kscreenlocker_greet",
        "hyprlock",
        "waybar",
        "mako",
        "dunst",
        "swaync",
        "sentinel-ui",
        "org.sentinel.ui",
        "org.kde.spectacle",
        "spectacle",
        "org.kde.systemsettings",
        "systemsettings",
        "slurp",
        "swappy",
    }
)


def normalize_app_id(identifier: str) -> str:
    """Normaliza un resourceClass, class o desktopFileName para comparación insensible a mayúsculas."""
    cleaned = identifier.strip().lower()
    if cleaned.endswith(".desktop"):
        cleaned = cleaned[: -len(".desktop")]
    return cleaned


def is_system_immutable_app(identifiers: Iterable[str]) -> bool:
    """Indica si alguno de los identificadores pertenece a la Lista Blanca Inmutable de Sistema."""
    for raw in identifiers:
        if not raw:
            continue
        if normalize_app_id(raw) in SYSTEM_IMMUTABLE_APPS:
            return True
    return False


def is_app_allowed(
    identifiers: Iterable[str],
    allowed_apps: Iterable[str],
    *,
    exit_gate_only: bool = False,
) -> bool:
    """Evalúa si una ventana está permitida según la lista blanca inmutable y el perfil activo."""
    normalized_ids = {normalize_app_id(item) for item in identifiers if item and item.strip()}
    if not normalized_ids:
        return False
    if normalized_ids & SYSTEM_IMMUTABLE_APPS:
        return True
    if exit_gate_only:
        return False
    normalized_allowed = {normalize_app_id(app) for app in allowed_apps if app and app.strip()}
    return bool(normalized_ids & normalized_allowed)


KNOWN_BROWSER_APPS: frozenset[str] = frozenset(
    {
        "zen",
        "app.zen_browser.zen",
        "firedragon",
        "org.garudalinux.firedragon",
        "firefox",
        "org.mozilla.firefox",
        "librewolf",
        "io.gitlab.librewolf-community",
        "chromium",
        "org.chromium.chromium",
        "google-chrome",
        "com.google.chrome",
        "brave",
        "brave-browser",
        "com.brave.browser",
        "falkon",
        "org.kde.falkon",
        "vivaldi",
        "microsoft-edge",
    }
)


def is_browser_app(identifiers: Iterable[str]) -> bool:
    """Indica si alguno de los identificadores corresponde a un navegador web conocido (D-12)."""
    for raw in identifiers:
        if raw and normalize_app_id(raw) in KNOWN_BROWSER_APPS:
            return True
    return False


# ---------------------------------------------------------------------------
# Utilidades de Duración y Tiempo
# ---------------------------------------------------------------------------

_DURATION_TOKEN_RE = re.compile(r"(\d+)\s*([smhd]?)", re.IGNORECASE)


def parse_duration(value: str | int) -> int:
    """Convierte expresiones como '45s', '10m', '1h30m', '60m' o enteros a segundos (> 0)."""
    if isinstance(value, bool):
        raise ValueError("La duración no puede ser booleana.")
    if isinstance(value, int):
        if value <= 0:
            raise ValueError(f"La duración debe ser mayor que 0 segundos (recibido: {value}).")
        return value

    text = str(value).strip().lower()
    if not text:
        raise ValueError("La duración no puede estar vacía.")

    if text.isdigit():
        seconds = int(text)
        if seconds <= 0:
            raise ValueError("La duración debe ser mayor que 0 segundos.")
        return seconds

    multipliers = {"s": 1, "": 1, "m": 60, "h": 3600, "d": 86400}
    pos = 0
    total = 0
    for match in _DURATION_TOKEN_RE.finditer(text):
        if text[pos : match.start()].strip():
            raise ValueError(f"Formato de duración inválido: {value!r}")
        amount = int(match.group(1))
        unit = match.group(2).lower()
        total += amount * multipliers[unit]
        pos = match.end()

    if pos == 0 or text[pos:].strip():
        raise ValueError(f"Formato de duración inválido: {value!r}")
    if total <= 0:
        raise ValueError(f"La duración debe ser mayor que 0 segundos (recibido: {value!r}).")
    return total


def format_duration(seconds: float | int) -> str:
    """Formatea segundos restantes en cadena legible como '43m 12s' o '1h 05m 00s'."""
    remaining = max(0, int(round(seconds)))
    hours, rem = divmod(remaining, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours}h {minutes:02d}m {secs:02d}s"
    if minutes > 0:
        return f"{minutes}m {secs:02d}s"
    return f"{secs}s"


def utc_now_iso() -> str:
    """Devuelve marca temporal ISO 8601 en UTC."""
    return datetime.now(UTC).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Enumeraciones de Estado, Compositores y Acciones IPC
# ---------------------------------------------------------------------------


class SessionState(StrEnum):
    """Estados oficiales de la máquina de estados (PLAN.md §4)."""

    IDLE = "IDLE"
    ACTIVE = "ACTIVE"
    PAUSED_OFF_TASK = "PAUSED_OFF_TASK"
    PAUSED_SYSTEM = "PAUSED_SYSTEM"
    LOCKED_PENDING_EXPLANATION = "LOCKED_PENDING_EXPLANATION"


class TimerMode(StrEnum):
    """Modo de cómputo del temporizador (D-15)."""

    ACTIVE_TIME = "active_time"
    WALL_CLOCK = "wall_clock"


class CompositorKind(StrEnum):
    """Compositores Wayland soportados nativamente (D-05)."""

    KWIN6 = "kwin6"
    HYPRLAND = "hyprland"
    UNKNOWN = "unknown"


class BlockAction(StrEnum):
    """Acciones tomadas sobre ventanas fuera de la lista blanca (D-06: jamás SIGKILL)."""

    ALLOWED = "ALLOWED"
    MINIMIZED = "MINIMIZED"
    QUARANTINED = "QUARANTINED"
    CLOSED_INSISTENCE = "CLOSED_INSISTENCE"


class SessionOutcome(StrEnum):
    """Resultado final de una sesión al volver a IDLE."""

    COMPLETED = "COMPLETED"
    ABORTED_EMERGENCY = "ABORTED_EMERGENCY"
    ABORTED_DEV_TIMEOUT = "ABORTED_DEV_TIMEOUT"
    UNLOCKED_OFFLINE_FALLBACK = "UNLOCKED_OFFLINE_FALLBACK"
    UNLOCKED_MAX_ATTEMPTS = "UNLOCKED_MAX_ATTEMPTS"


class SupervisionVerdict(StrEnum):
    """Veredicto emitido por el Supervisor IA o respaldo offline (PLAN.md §3.4, §6.3, D-12)."""

    ON_TASK = "ON_TASK"
    OFF_TASK = "OFF_TASK"
    UNCERTAIN = "UNCERTAIN"
    SKIPPED_OFFLINE = "SKIPPED_OFFLINE"


class ExitGateDecision(StrEnum):
    """Decisión estructurada de la IA en la Puerta de Salida (PLAN.md §4.2, D-13)."""

    APPROVE = "APPROVE"
    ASK_FOLLOWUP = "ASK_FOLLOWUP"


class IPCAction(StrEnum):
    """Comandos NDJSON soportados sobre $XDG_RUNTIME_DIR/sentinel.sock (D-03).

    Contratos de payload (`params` -> `data`):
    - `ping`: `{}` -> `{"pong": True, "compositor": str, "pid": int}`
    - `status`: `{}` -> `{"session": dict, "compositor": str, "enforcing": bool, "dev_remaining_seconds": float | None}`
    - `start`: `{"profile": str, "duration_seconds": int | None, "task": str, "dev_timeout_seconds": int | None}`
      -> `{"session": dict}`
    - `profiles_list`: `{}` -> `{"profiles": list[dict]}`
    - `profiles_show`: `{"name": str}` -> `{"profile": dict}`
    - `detect_window`: `{"delay_seconds": float}` -> `{"window": dict}`
    - `doctor`: `{}` -> `{"checks": list[dict], "all_ok": bool, "compositor": str}`
    - `emergency_evaluate`: `{"reason": str}` ->
      `{"unlocked": bool, "ai_approved": bool, "fallback_required": bool, "fallback_wait_sec": int, "token": str | None, "message": str, "session": dict | None}`
    - `emergency_confirm`: `{"token": str, "reason": str, "confirmed": bool}` ->
      `{"unlocked": bool, "cancelled": bool, "session": dict}`
    - `logs`: `{"session_id": str | None, "limit": int | None}` ->
      `{"session_id": str | None, "entries": list[dict]}`
    - `history`: `{"limit": int | None}` ->
      `{"sessions": list[dict], "summary": dict}`
    - `exit_gate_status`: `{}` ->
      `{"locked": bool, "session": dict, "summary": dict, "attempts": int, "max_ai_attempts": int, "conversation": list[dict], "offline_mode_active": bool, "offline_min_chars": int, "offline_min_unique_words": int, "offline_cooldown_sec": int, "offline_token": str | None, "offline_remaining_wait_sec": float, "max_attempts_ready": bool, "max_attempts_cooldown_sec": int, "max_attempts_token": str | None, "max_attempts_remaining_wait_sec": float}`
    - `exit_gate_submit`: `{"explanation": str}` ->
      `{"unlocked": bool, "decision": str, "message": str, "contradiction_detected": bool, "outcome": str | None, "attempts": int, "max_ai_attempts": int, "offline_mode_active": bool, "offline_min_chars": int, "offline_min_unique_words": int, "offline_cooldown_sec": int, "max_attempts_ready": bool, "max_attempts_cooldown_sec": int, "token": str | None, "conversation": list[dict], "session": dict}`
    - `exit_gate_offline_unlock`: `{"explanation": str, "token": str}` ->
      `{"unlocked": True, "outcome": "UNLOCKED_OFFLINE_FALLBACK", "session": dict}`
    - `exit_gate_force_unlock`: `{"explanation": str, "token": str}` ->
      `{"unlocked": True, "outcome": "UNLOCKED_MAX_ATTEMPTS", "session": dict}`
    """

    PING = "ping"
    STATUS = "status"
    START = "start"
    PROFILES_LIST = "profiles_list"
    PROFILES_SHOW = "profiles_show"
    DETECT_WINDOW = "detect_window"
    DOCTOR = "doctor"
    EMERGENCY_EVALUATE = "emergency_evaluate"
    EMERGENCY_CONFIRM = "emergency_confirm"
    LOGS = "logs"
    HISTORY = "history"
    EXIT_GATE_STATUS = "exit_gate_status"
    EXIT_GATE_SUBMIT = "exit_gate_submit"
    EXIT_GATE_OFFLINE_UNLOCK = "exit_gate_offline_unlock"
    EXIT_GATE_FORCE_UNLOCK = "exit_gate_force_unlock"


# ---------------------------------------------------------------------------
# Modelos de Ventana, Eventos, Diagnóstico y Sesión
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class WindowInfo:
    """Metadatos normalizados de una ventana Wayland (KWin 6 o Hyprland)."""

    window_id: str
    app_class: str
    app_name: str = ""
    desktop_file: str = ""
    title: str = ""
    pid: int | None = None
    workspace: str = ""
    is_transient: bool = False
    transient_for_id: str | None = None
    is_special_system_window: bool = False
    compositor: CompositorKind = CompositorKind.UNKNOWN

    def identifiers(self) -> list[str]:
        """Devuelve los identificadores candidatos para cruzar con `allowed_apps`."""
        seen: list[str] = []
        for candidate in (self.app_class, self.app_name, self.desktop_file):
            if candidate and candidate not in seen:
                seen.append(candidate)
        return seen

    def to_dict(self) -> dict[str, Any]:
        return {
            "window_id": self.window_id,
            "app_class": self.app_class,
            "app_name": self.app_name,
            "desktop_file": self.desktop_file,
            "title": self.title,
            "pid": self.pid,
            "workspace": self.workspace,
            "is_transient": self.is_transient,
            "transient_for_id": self.transient_for_id,
            "is_special_system_window": self.is_special_system_window,
            "compositor": str(self.compositor),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> WindowInfo:
        comp_raw = raw.get("compositor", CompositorKind.UNKNOWN)
        try:
            comp = CompositorKind(comp_raw)
        except ValueError:
            comp = CompositorKind.UNKNOWN
        return cls(
            window_id=str(raw.get("window_id", "")),
            app_class=str(raw.get("app_class", "")),
            app_name=str(raw.get("app_name", "")),
            desktop_file=str(raw.get("desktop_file", "")),
            title=str(raw.get("title", "")),
            pid=int(raw["pid"]) if raw.get("pid") is not None else None,
            workspace=str(raw.get("workspace", "")),
            is_transient=bool(raw.get("is_transient", False)),
            transient_for_id=(
                str(raw["transient_for_id"]) if raw.get("transient_for_id") is not None else None
            ),
            is_special_system_window=bool(raw.get("is_special_system_window", False)),
            compositor=comp,
        )


@dataclass(slots=True)
class WindowBlockEvent:
    """Evento emitido cuando un compositor bloquea o cierra limpiamente una ventana prohibida."""

    app_class: str
    desktop_file: str = ""
    title: str = ""
    action: BlockAction = BlockAction.MINIMIZED
    attempt_count: int = 1
    timestamp: str = field(default_factory=utc_now_iso)

    def display_name(self) -> str:
        return self.app_class or self.desktop_file or self.title or "Aplicación"

    def to_dict(self) -> dict[str, Any]:
        return {
            "app_class": self.app_class,
            "desktop_file": self.desktop_file,
            "title": self.title,
            "action": str(self.action),
            "attempt_count": self.attempt_count,
            "timestamp": self.timestamp,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> WindowBlockEvent:
        return cls(
            app_class=str(raw.get("app_class", "")),
            desktop_file=str(raw.get("desktop_file", "")),
            title=str(raw.get("title", "")),
            action=BlockAction(raw.get("action", BlockAction.MINIMIZED)),
            attempt_count=int(raw.get("attempt_count", 1)),
            timestamp=str(raw.get("timestamp") or utc_now_iso()),
        )


@dataclass(slots=True)
class DoctorCheck:
    """Resultado individual de diagnóstico de `sentinel doctor`."""

    name: str
    ok: bool
    detail: str
    required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "detail": self.detail,
            "required": self.required,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> DoctorCheck:
        return cls(
            name=str(raw["name"]),
            ok=bool(raw["ok"]),
            detail=str(raw.get("detail", "")),
            required=bool(raw.get("required", True)),
        )


@dataclass(slots=True)
class EmergencyChallenge:
    """Reto temporal de respaldo local (D-16: espera de 30s + confirmación simple)."""

    token: str
    reason: str
    fallback_wait_sec: int
    issued_at_monotonic: float
    ready_at_monotonic: float
    expires_at_monotonic: float


@dataclass(slots=True)
class SessionRecord:
    """Estado persistente de la sesión en `session.json` con firma de integridad HMAC (PLAN.md §6.1)."""

    session_id: str = field(default_factory=lambda: uuid4().hex)
    state: SessionState = SessionState.IDLE
    pre_pause_state: SessionState | None = None
    profile_name: str = ""
    task_description: str = ""
    allowed_apps: list[str] = field(default_factory=list)
    timer_mode: TimerMode = TimerMode.ACTIVE_TIME
    planned_duration_seconds: int = 0
    remaining_work_seconds: float = 0.0
    started_at: str | None = None
    updated_at: str | None = None
    wall_clock_end_epoch: float | None = None
    dev_timeout_seconds: int | None = None
    dev_elapsed_seconds: float = 0.0
    strikes: int = 0
    blocked_attempts: int = 0
    checks_performed: int = 0
    five_min_warning_sent: bool = False
    last_pause_reason: str | None = None
    last_verdict: str | None = None
    last_check_at: str | None = None
    exit_attempts: int = 0
    exit_conversation: list[dict[str, str]] = field(default_factory=list)
    exit_explanation: str | None = None
    outcome: SessionOutcome | None = None
    emergency_reason: str | None = None
    hmac_sig: str = ""

    @property
    def is_enforcing(self) -> bool:
        """Indica si el bloqueo de ventanas debe estar activo."""
        return self.state in {
            SessionState.ACTIVE,
            SessionState.PAUSED_OFF_TASK,
            SessionState.PAUSED_SYSTEM,
            SessionState.LOCKED_PENDING_EXPLANATION,
        }

    def payload_without_hmac(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "state": str(self.state),
            "pre_pause_state": str(self.pre_pause_state) if self.pre_pause_state else None,
            "profile_name": self.profile_name,
            "task_description": self.task_description,
            "allowed_apps": list(self.allowed_apps),
            "timer_mode": str(self.timer_mode),
            "planned_duration_seconds": self.planned_duration_seconds,
            "remaining_work_seconds": round(float(self.remaining_work_seconds), 3),
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "wall_clock_end_epoch": self.wall_clock_end_epoch,
            "dev_timeout_seconds": self.dev_timeout_seconds,
            "dev_elapsed_seconds": round(float(self.dev_elapsed_seconds), 3),
            "strikes": self.strikes,
            "blocked_attempts": self.blocked_attempts,
            "checks_performed": self.checks_performed,
            "five_min_warning_sent": self.five_min_warning_sent,
            "last_pause_reason": self.last_pause_reason,
            "last_verdict": self.last_verdict,
            "last_check_at": self.last_check_at,
            "exit_attempts": self.exit_attempts,
            "exit_conversation": [dict(item) for item in self.exit_conversation],
            "exit_explanation": self.exit_explanation,
            "outcome": str(self.outcome) if self.outcome else None,
            "emergency_reason": self.emergency_reason,
        }

    def compute_hmac(self, secret_key: bytes) -> str:
        canonical = json.dumps(
            self.payload_without_hmac(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hmac.new(secret_key, canonical, hashlib.sha256).hexdigest()

    def sign(self, secret_key: bytes) -> None:
        self.hmac_sig = self.compute_hmac(secret_key)

    def verify_hmac(self, secret_key: bytes) -> bool:
        if not self.hmac_sig:
            return False
        expected = self.compute_hmac(secret_key)
        return hmac.compare_digest(self.hmac_sig, expected)

    def to_dict(self) -> dict[str, Any]:
        payload = self.payload_without_hmac()
        payload["hmac_sig"] = self.hmac_sig
        payload["remaining_formatted"] = format_duration(self.remaining_work_seconds)
        payload["is_enforcing"] = self.is_enforcing
        return payload

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SessionRecord:
        pre_pause = raw.get("pre_pause_state")
        outcome_raw = raw.get("outcome")
        raw_conv = raw.get("exit_conversation") or []
        exit_conv: list[dict[str, str]] = []
        if isinstance(raw_conv, list):
            for entry in raw_conv:
                if isinstance(entry, dict):
                    exit_conv.append(
                        {
                            "role": str(entry.get("role", "")),
                            "content": str(entry.get("content", "")),
                            "timestamp": str(entry.get("timestamp", "")),
                        }
                    )
        return cls(
            session_id=str(raw.get("session_id") or uuid4().hex),
            state=SessionState(raw.get("state", SessionState.IDLE)),
            pre_pause_state=SessionState(pre_pause) if pre_pause else None,
            profile_name=str(raw.get("profile_name", "")),
            task_description=str(raw.get("task_description", "")),
            allowed_apps=[str(x) for x in raw.get("allowed_apps", [])],
            timer_mode=TimerMode(raw.get("timer_mode", TimerMode.ACTIVE_TIME)),
            planned_duration_seconds=int(raw.get("planned_duration_seconds", 0)),
            remaining_work_seconds=float(raw.get("remaining_work_seconds", 0.0)),
            started_at=raw.get("started_at"),
            updated_at=raw.get("updated_at"),
            wall_clock_end_epoch=(
                float(raw["wall_clock_end_epoch"])
                if raw.get("wall_clock_end_epoch") is not None
                else None
            ),
            dev_timeout_seconds=(
                int(raw["dev_timeout_seconds"])
                if raw.get("dev_timeout_seconds") is not None
                else None
            ),
            dev_elapsed_seconds=float(raw.get("dev_elapsed_seconds", 0.0)),
            strikes=int(raw.get("strikes", 0)),
            blocked_attempts=int(raw.get("blocked_attempts", 0)),
            checks_performed=int(raw.get("checks_performed", 0)),
            five_min_warning_sent=bool(raw.get("five_min_warning_sent", False)),
            last_pause_reason=raw.get("last_pause_reason"),
            last_verdict=raw.get("last_verdict"),
            last_check_at=raw.get("last_check_at"),
            exit_attempts=int(raw.get("exit_attempts", 0)),
            exit_conversation=exit_conv,
            exit_explanation=(
                str(raw["exit_explanation"])
                if raw.get("exit_explanation") is not None
                else None
            ),
            outcome=SessionOutcome(outcome_raw) if outcome_raw else None,
            emergency_reason=raw.get("emergency_reason"),
            hmac_sig=str(raw.get("hmac_sig", "")),
        )


# ---------------------------------------------------------------------------
# Modelos de Fase 2: Captura Efímera, Evaluación IA y Log de Supervisión
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class CapturedFrame:
    """Fotograma WebP efímero almacenado exclusivamente en `/dev/shm` (D-08, D-09, D-11)."""

    index: int
    offset_seconds: float
    path: Path
    width: int
    height: int
    size_bytes: int
    captured_at: str = field(default_factory=utc_now_iso)
    active_window: WindowInfo | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "offset_seconds": self.offset_seconds,
            "path": str(self.path),
            "width": self.width,
            "height": self.height,
            "size_bytes": self.size_bytes,
            "captured_at": self.captured_at,
            "active_window": self.active_window.to_dict() if self.active_window else None,
        }


@dataclass(slots=True)
class SupervisorEvaluation:
    """Respuesta estructurada del modelo de visión para una mini-ráfaga (PLAN.md §3.4)."""

    verdict: SupervisionVerdict
    confidence: float
    activity_summary: str
    distraction_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": str(self.verdict),
            "confidence": round(float(self.confidence), 4),
            "activity_summary": self.activity_summary,
            "distraction_reason": self.distraction_reason,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SupervisorEvaluation:
        reason = raw.get("distraction_reason")
        return cls(
            verdict=SupervisionVerdict(str(raw["verdict"]).strip().upper()),
            confidence=max(0.0, min(1.0, float(raw.get("confidence", 0.0)))),
            activity_summary=str(raw.get("activity_summary", "")).strip(),
            distraction_reason=str(reason).strip() if reason else None,
        )


@dataclass(slots=True)
class EmergencyDecision:
    """Veredicto estructurado de evaluación rápida de motivo de emergencia (D-16)."""

    approved: bool
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {"approved": bool(self.approved), "message": self.message}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> EmergencyDecision:
        return cls(
            approved=bool(raw.get("approved", False)),
            message=str(raw.get("message", "")).strip(),
        )


@dataclass(slots=True)
class SupervisionLogEntry:
    """Línea compacta de auditoría textual en `<session_id>.jsonl` sin imágenes (PLAN.md §3.5)."""

    verdict: SupervisionVerdict
    confidence: float
    active_app: str
    activity_summary: str
    active_title: str = ""
    distraction_reason: str | None = None
    strike_number: int = 0
    penalty_added_seconds: int = 0
    session_id: str = ""
    timestamp: str = field(default_factory=utc_now_iso)
    event: str = "supervision_check"

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "event": self.event,
            "session_id": self.session_id,
            "verdict": str(self.verdict),
            "confidence": round(float(self.confidence), 3),
            "active_app": self.active_app,
            "active_title": self.active_title,
            "activity_summary": self.activity_summary,
            "distraction_reason": self.distraction_reason,
            "strike_number": self.strike_number,
            "penalty_added_seconds": self.penalty_added_seconds,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SupervisionLogEntry:
        reason = raw.get("distraction_reason")
        return cls(
            timestamp=str(raw.get("timestamp") or utc_now_iso()),
            event=str(raw.get("event") or "supervision_check"),
            session_id=str(raw.get("session_id", "")),
            verdict=SupervisionVerdict(str(raw.get("verdict", SupervisionVerdict.UNCERTAIN))),
            confidence=float(raw.get("confidence", 0.0)),
            active_app=str(raw.get("active_app", "")),
            active_title=str(raw.get("active_title", "")),
            activity_summary=str(raw.get("activity_summary", "")),
            distraction_reason=str(reason) if reason else None,
            strike_number=int(raw.get("strike_number", 0)),
            penalty_added_seconds=int(raw.get("penalty_added_seconds", 0)),
        )


# ---------------------------------------------------------------------------
# Modelos y Validadores de Fase 3: Puerta de Salida (Exit Gate, D-13)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ExitGateEvaluation:
    """Evaluación estructurada de la explicación de cierre frente al log `.jsonl` (D-13)."""

    decision: ExitGateDecision
    message: str
    contradiction_detected: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": str(self.decision),
            "message": self.message,
            "contradiction_detected": bool(self.contradiction_detected),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ExitGateEvaluation:
        return cls(
            decision=ExitGateDecision(str(raw["decision"]).strip().upper()),
            message=str(raw.get("message", "")).strip(),
            contradiction_detected=bool(raw.get("contradiction_detected", False)),
        )


@dataclass(slots=True)
class OfflineValidationResult:
    """Resultado de la validación local anti-relleno en Modo Offline o 3er intento (D-13)."""

    valid: bool
    char_count: int
    unique_word_count: int
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": bool(self.valid),
            "char_count": int(self.char_count),
            "unique_word_count": int(self.unique_word_count),
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> OfflineValidationResult:
        return cls(
            valid=bool(raw.get("valid", False)),
            char_count=int(raw.get("char_count", 0)),
            unique_word_count=int(raw.get("unique_word_count", 0)),
            reason=str(raw.get("reason", "")),
        )


@dataclass(slots=True)
class ExitGateChallenge:
    """Reto temporal de reflexión para Modo Offline (60s) o Tope de Intentos (120s, D-13)."""

    mode: str
    token: str
    cooldown_sec: int
    issued_at_monotonic: float
    ready_at_monotonic: float
    expires_at_monotonic: float


_WORD_ALPHA_RE = re.compile(r"[a-zA-ZáéíóúüñÁÉÍÓÚÜÑ]{2,}")
_REPEAT_CHAR_RE = re.compile(r"(.)\1{4,}")
_VOWEL_RE = re.compile(r"[aeiouáéíóúüy]", re.IGNORECASE)
_KEYBOARD_MASH_RE = re.compile(r"(?:asdf|qwer|zxcv|hjkl|fdsa|rewq)", re.IGNORECASE)


def validate_offline_explanation(
    text: str,
    *,
    min_chars: int = 250,
    min_unique_words: int = 25,
) -> OfflineValidationResult:
    """Valida localmente la explicación en Modo Offline rechazando relleno y repeticiones (D-13)."""
    cleaned = " ".join((text or "").split())
    char_count = len(cleaned)
    words = [w.lower() for w in _WORD_ALPHA_RE.findall(cleaned)]
    unique_words = set(words)
    unique_count = len(unique_words)

    if char_count < min_chars:
        return OfflineValidationResult(
            valid=False,
            char_count=char_count,
            unique_word_count=unique_count,
            reason=(
                f"La explicación debe tener al menos {min_chars} caracteres "
                f"(actual: {char_count})."
            ),
        )

    if _REPEAT_CHAR_RE.search(cleaned):
        return OfflineValidationResult(
            valid=False,
            char_count=char_count,
            unique_word_count=unique_count,
            reason="Se detectaron repeticiones excesivas de caracteres.",
        )

    if unique_count < min_unique_words:
        return OfflineValidationResult(
            valid=False,
            char_count=char_count,
            unique_word_count=unique_count,
            reason=(
                f"La explicación debe incluir al menos {min_unique_words} palabras "
                f"distintas reales (actual: {unique_count})."
            ),
        )

    lexical_diversity = unique_count / max(1, len(words))
    if lexical_diversity < 0.30:
        return OfflineValidationResult(
            valid=False,
            char_count=char_count,
            unique_word_count=unique_count,
            reason="El texto parece repetitivo (baja diversidad de palabras).",
        )

    no_vowel_unique = sum(1 for word in unique_words if not _VOWEL_RE.search(word))
    keyboard_mash_hits = sum(1 for word in unique_words if _KEYBOARD_MASH_RE.search(word))
    if no_vowel_unique > (unique_count * 0.40) or keyboard_mash_hits > (unique_count * 0.25):
        return OfflineValidationResult(
            valid=False,
            char_count=char_count,
            unique_word_count=unique_count,
            reason="El texto contiene secuencias sin sentido o relleno de teclado.",
        )

    return OfflineValidationResult(
        valid=True,
        char_count=char_count,
        unique_word_count=unique_count,
        reason="Explicación válida.",
    )


def is_substantive_third_attempt(
    text: str,
    *,
    min_chars: int = 150,
    min_unique_words: int = 15,
) -> OfflineValidationResult:
    """Evalúa si un 3er intento tras rechazos IA es coherente (>150 chars reales, PLAN §4.3)."""
    return validate_offline_explanation(
        text,
        min_chars=min_chars,
        min_unique_words=min_unique_words,
    )


# ---------------------------------------------------------------------------
# Sobres IPC NDJSON (D-03)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class IPCRequest:
    """Mensaje de petición cliente -> `sentineld` codificado como una línea JSON (NDJSON)."""

    action: str
    params: dict[str, Any] = field(default_factory=dict)
    request_id: str = field(default_factory=lambda: uuid4().hex[:12])

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": str(self.action),
            "params": self.params,
            "request_id": self.request_id,
        }

    def to_ndjson(self) -> bytes:
        return (json.dumps(self.to_dict(), ensure_ascii=False) + "\n").encode("utf-8")

    @classmethod
    def from_line(cls, line: str | bytes) -> IPCRequest:
        text = line.decode("utf-8") if isinstance(line, bytes) else line
        raw = json.loads(text.strip())
        if not isinstance(raw, dict) or "action" not in raw:
            raise ValueError("Petición IPC inválida: falta el campo 'action'.")
        params = raw.get("params") or {}
        if not isinstance(params, dict):
            raise ValueError("Petición IPC inválida: 'params' debe ser un objeto JSON.")
        return cls(
            action=str(raw["action"]),
            params=params,
            request_id=str(raw.get("request_id") or uuid4().hex[:12]),
        )


@dataclass(slots=True)
class IPCResponse:
    """Mensaje de respuesta `sentineld` -> cliente codificado como una línea JSON (NDJSON)."""

    ok: bool
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    error_code: str | None = None
    request_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "data": self.data,
            "error": self.error,
            "error_code": self.error_code,
            "request_id": self.request_id,
        }

    def to_ndjson(self) -> bytes:
        return (json.dumps(self.to_dict(), ensure_ascii=False) + "\n").encode("utf-8")

    @classmethod
    def from_line(cls, line: str | bytes) -> IPCResponse:
        text = line.decode("utf-8") if isinstance(line, bytes) else line
        raw = json.loads(text.strip())
        if not isinstance(raw, dict) or "ok" not in raw:
            raise ValueError("Respuesta IPC inválida: falta el campo 'ok'.")
        return cls(
            ok=bool(raw["ok"]),
            data=dict(raw.get("data") or {}),
            error=str(raw["error"]) if raw.get("error") is not None else None,
            error_code=str(raw["error_code"]) if raw.get("error_code") is not None else None,
            request_id=str(raw["request_id"]) if raw.get("request_id") is not None else None,
        )


def build_status_bar_fields(
    session_dict: dict[str, Any],
    *,
    daemon_running: bool,
    guard_active: bool = False,
) -> dict[str, Any]:
    """Genera campos listos para widgets de KDE Plasma y módulos custom de Waybar."""
    state = str(session_dict.get("state", SessionState.IDLE))
    profile = str(session_dict.get("profile_name") or "").strip()
    task = str(session_dict.get("task_description") or "").strip()
    strikes = int(session_dict.get("strikes") or 0)
    blocked = int(session_dict.get("blocked_attempts") or 0)
    planned = int(session_dict.get("planned_duration_seconds") or 0)
    remaining = float(session_dict.get("remaining_work_seconds") or 0.0)
    remaining_fmt = str(session_dict.get("remaining_formatted") or format_duration(remaining))

    daemon_label = "activo" if daemon_running else "detenido"
    guard_label = "activo" if guard_active else "inactivo"

    if state == str(SessionState.IDLE):
        return {
            "text": "Sentinel: inactivo" if daemon_running else "Sentinel: apagado",
            "tooltip": (
                f"Sentinel — Sin sesión activa\n"
                f"Demonio: {daemon_label} | Guardián root: {guard_label}"
            ),
            "alt": "idle",
            "class": "idle" if daemon_running else "stopped",
            "percentage": 0,
        }

    if state == str(SessionState.LOCKED_PENDING_EXPLANATION):
        percentage = 100
        text = f"📝 Puerta de Salida ({profile})" if profile else "📝 Puerta de Salida"
        alt = "locked"
        css_class = "locked"
    elif state in {str(SessionState.PAUSED_OFF_TASK), str(SessionState.PAUSED_SYSTEM)}:
        percentage = (
            int(round(max(0.0, min(100.0, ((planned - remaining) / planned) * 100.0))))
            if planned > 0
            else 0
        )
        text = f"⏸ {profile} {remaining_fmt}" if profile else f"⏸ {remaining_fmt}"
        alt = (
            "paused_off_task"
            if state == str(SessionState.PAUSED_OFF_TASK)
            else "paused_system"
        )
        css_class = "paused"
    else:
        percentage = (
            int(round(max(0.0, min(100.0, ((planned - remaining) / planned) * 100.0))))
            if planned > 0
            else 0
        )
        text = f"🔒 {profile} {remaining_fmt}" if profile else f"🔒 {remaining_fmt}"
        alt = "active"
        css_class = "active"

    tooltip_lines = [
        f"Estado: {state} ({percentage}%)",
        f"Perfil: {profile or '-'}",
        f"Tarea: {task or '-'}",
        f"Restante: {remaining_fmt} / {format_duration(planned)}",
        f"Strikes: {strikes} | Bloqueos: {blocked}",
        f"Demonio: {daemon_label} | Guardián root: {guard_label}",
    ]
    return {
        "text": text,
        "tooltip": "\n".join(tooltip_lines),
        "alt": alt,
        "class": css_class,
        "percentage": percentage,
    }
