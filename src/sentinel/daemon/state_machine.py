"""Máquina de estados persistente, temporizador monótono y verificación HMAC (PLAN.md §4, §6.1, D-15)."""

from __future__ import annotations

import json
import logging
import os
import secrets
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sentinel.config import (
    ProfileConfig,
    get_hmac_key_path,
    get_sessions_dir,
    get_state_path,
)
from sentinel.models import (
    SessionOutcome,
    SessionRecord,
    SessionState,
    SupervisionLogEntry,
    SupervisionVerdict,
    TimerMode,
    format_duration,
    utc_now_iso,
)

logger = logging.getLogger(__name__)

_PERSIST_INTERVAL_SECONDS = 10.0
_FIVE_MIN_WARNING_SECONDS = 300.0
_HMAC_KEY_BYTES = 32


class StateTransitionError(RuntimeError):
    """Error lanzado al intentar una transición de estado de sesión inválida."""


class SessionStateMachine:
    """Gestiona el ciclo de vida, persistencia atómica e integridad HMAC de la sesión."""

    def __init__(
        self,
        state_path: Path | None = None,
        hmac_key_path: Path | None = None,
        sessions_dir: Path | None = None,
        *,
        exit_gate_enabled: bool = True,
        clock_monotonic: Callable[[], float] = time.monotonic,
        clock_epoch: Callable[[], float] = time.time,
    ) -> None:
        self._state_path: Path = state_path or get_state_path()
        self._hmac_key_path: Path = hmac_key_path or get_hmac_key_path()
        self._sessions_dir: Path = sessions_dir or get_sessions_dir()
        self._exit_gate_enabled: bool = bool(exit_gate_enabled)
        self._clock_monotonic: Callable[[], float] = clock_monotonic
        self._clock_epoch: Callable[[], float] = clock_epoch

        self.tamper_detected: bool = False
        self._loaded: bool = False
        self._secret_key: bytes | None = None
        self._session: SessionRecord = SessionRecord(state=SessionState.IDLE)
        self._last_tick_monotonic: float = self._clock_monotonic()
        self._unsaved_elapsed: float = 0.0

    @property
    def session(self) -> SessionRecord:
        """Devuelve el registro de sesión actual."""
        return self._session

    @property
    def state_path(self) -> Path:
        """Ruta del archivo de estado `session.json`."""
        return self._state_path

    @property
    def hmac_key_path(self) -> Path:
        """Ruta de la clave secreta HMAC."""
        return self._hmac_key_path

    @property
    def sessions_dir(self) -> Path:
        """Directorio de historiales `.jsonl` por sesión."""
        return self._sessions_dir

    @property
    def dev_remaining_seconds(self) -> float | None:
        """Segundos restantes del techo de seguridad `--dev-timeout` si está activo."""
        if not self._session.is_enforcing or self._session.dev_timeout_seconds is None:
            return None
        return max(0.0, float(self._session.dev_timeout_seconds) - self._session.dev_elapsed_seconds)

    # ------------------------------------------------------------------
    # Clave HMAC y Persistencia Atómica
    # ------------------------------------------------------------------

    def _ensure_secret_key(self) -> bytes:
        """Carga la clave HMAC (`0600`) o genera 32 bytes aleatorios si no existe."""
        if self._secret_key is not None:
            return self._secret_key

        if self._hmac_key_path.is_file():
            try:
                existing = self._hmac_key_path.read_bytes()
                if len(existing) >= 16:
                    try:
                        os.chmod(self._hmac_key_path, 0o600)
                    except OSError:
                        pass
                    self._secret_key = existing
                    return existing
                logger.warning(
                    "Clave HMAC en %s demasiado corta (%d bytes); regenerando.",
                    self._hmac_key_path,
                    len(existing),
                )
            except OSError as exc:
                logger.warning("No se pudo leer clave HMAC en %s: %s", self._hmac_key_path, exc)

        self._hmac_key_path.parent.mkdir(parents=True, exist_ok=True)
        new_key = secrets.token_bytes(_HMAC_KEY_BYTES)
        tmp_key_path = self._hmac_key_path.with_name(f"{self._hmac_key_path.name}.tmp")
        fd = os.open(tmp_key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(new_key)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_key_path, 0o600)
            os.replace(tmp_key_path, self._hmac_key_path)
            os.chmod(self._hmac_key_path, 0o600)
        except Exception:
            try:
                tmp_key_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

        self._secret_key = new_key
        return new_key

    def persist(self) -> None:
        """Firma `SessionRecord` con HMAC-SHA256 y lo escribe atómicamente en disco (`0600`)."""
        secret_key = self._ensure_secret_key()
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        self._session.updated_at = utc_now_iso()
        self._session.sign(secret_key)

        payload_bytes = (
            json.dumps(self._session.to_dict(), indent=2, ensure_ascii=False) + "\n"
        ).encode("utf-8")
        tmp_path = self._state_path.with_name(f"{self._state_path.name}.tmp")

        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self._state_path)
            os.chmod(self._state_path, 0o600)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

        self._unsaved_elapsed = 0.0

    def load_or_init(self) -> SessionRecord:
        """Carga `session.json` verificando integridad HMAC o inicializa en `IDLE`."""
        self.tamper_detected = False
        self._loaded = True
        secret_key = self._ensure_secret_key()

        if not self._state_path.is_file():
            self._session = SessionRecord(state=SessionState.IDLE)
            self.persist()
            self._last_tick_monotonic = self._clock_monotonic()
            self._unsaved_elapsed = 0.0
            return self._session

        try:
            raw_text = self._state_path.read_text(encoding="utf-8")
            raw_data = json.loads(raw_text)
            if not isinstance(raw_data, dict):
                raise ValueError("El archivo de sesión no contiene un objeto JSON.")
            record = SessionRecord.from_dict(raw_data)
        except (OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            logger.warning(
                "Estado corrupto en %s (%s); reiniciando a IDLE (anti-brick).",
                self._state_path,
                exc,
            )
            self._session = SessionRecord(state=SessionState.IDLE)
            self.persist()
            self._last_tick_monotonic = self._clock_monotonic()
            self._unsaved_elapsed = 0.0
            return self._session

        if not record.verify_hmac(secret_key):
            self.tamper_detected = True
            logger.warning(
                "Firma HMAC inválida en %s (posible manipulación manual de session.json).",
                self._state_path,
            )
            if record.is_enforcing and record.planned_duration_seconds > 0:
                record.remaining_work_seconds = max(
                    float(record.remaining_work_seconds),
                    float(record.planned_duration_seconds),
                )
                self._session = record
                self.persist()
            else:
                self._session = SessionRecord(state=SessionState.IDLE)
                self.persist()
        else:
            self._session = record

        self._last_tick_monotonic = self._clock_monotonic()
        self._unsaved_elapsed = 0.0
        return self._session

    def _record_session_event(
        self,
        event: str,
        extra: dict[str, Any] | None = None,
    ) -> None:
        """Registra un evento resumido en `~/.local/share/sentinel/sessions/<session_id>.jsonl`."""
        try:
            self._sessions_dir.mkdir(parents=True, exist_ok=True)
            log_path = self._sessions_dir / f"{self._session.session_id}.jsonl"
            entry: dict[str, Any] = {
                "timestamp": utc_now_iso(),
                "event": event,
                "session_id": self._session.session_id,
                "state": str(self._session.state),
                "profile_name": self._session.profile_name,
                "task_description": self._session.task_description,
                "planned_duration_seconds": self._session.planned_duration_seconds,
                "remaining_work_seconds": round(float(self._session.remaining_work_seconds), 3),
                "dev_timeout_seconds": self._session.dev_timeout_seconds,
                "dev_elapsed_seconds": round(float(self._session.dev_elapsed_seconds), 3),
                "strikes": self._session.strikes,
                "blocked_attempts": self._session.blocked_attempts,
                "outcome": str(self._session.outcome) if self._session.outcome else None,
                "emergency_reason": self._session.emergency_reason,
            }
            if extra:
                entry.update(extra)
            line = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")
            fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(line)
        except OSError as exc:
            logger.warning("No se pudo escribir historial de sesión en %s: %s", self._sessions_dir, exc)

    # ------------------------------------------------------------------
    # Transiciones de Estado y Temporizador
    # ------------------------------------------------------------------

    def start_session(
        self,
        profile: ProfileConfig,
        duration_seconds: int,
        task_description: str,
        *,
        timer_mode: TimerMode = TimerMode.ACTIVE_TIME,
        dev_timeout_seconds: int | None = None,
    ) -> SessionRecord:
        """Inicia una nueva sesión desde `IDLE` hacia `ACTIVE`."""
        if self._session.state != SessionState.IDLE:
            raise StateTransitionError(
                f"No se puede iniciar una sesión porque el estado actual es {self._session.state}."
            )
        if duration_seconds <= 0:
            raise ValueError(f"La duración debe ser mayor que 0 segundos (recibido: {duration_seconds}).")
        if dev_timeout_seconds is not None and dev_timeout_seconds <= 0:
            raise ValueError(
                f"dev_timeout_seconds debe ser mayor que 0 segundos (recibido: {dev_timeout_seconds})."
            )

        now_iso = utc_now_iso()
        wall_end: float | None = None
        if timer_mode == TimerMode.WALL_CLOCK:
            wall_end = self._clock_epoch() + float(duration_seconds)

        self._session = SessionRecord(
            state=SessionState.ACTIVE,
            pre_pause_state=None,
            profile_name=profile.name,
            task_description=task_description.strip(),
            allowed_apps=list(profile.allowed_apps),
            timer_mode=timer_mode,
            planned_duration_seconds=int(duration_seconds),
            remaining_work_seconds=float(duration_seconds),
            started_at=now_iso,
            updated_at=now_iso,
            wall_clock_end_epoch=wall_end,
            dev_timeout_seconds=int(dev_timeout_seconds) if dev_timeout_seconds is not None else None,
            dev_elapsed_seconds=0.0,
            strikes=0,
            blocked_attempts=0,
            checks_performed=0,
            five_min_warning_sent=False,
            last_pause_reason=None,
            exit_attempts=0,
            exit_conversation=[],
            exit_explanation=None,
            outcome=None,
            emergency_reason=None,
        )
        self._loaded = True
        self._last_tick_monotonic = self._clock_monotonic()
        self._unsaved_elapsed = 0.0
        self.persist()
        self._record_session_event("session_started")
        return self._session

    def tick(self) -> tuple[SessionRecord, list[str]]:
        """Avanza el reloj monotónico, evalúa `--dev-timeout` y genera eventos de transición."""
        now_mono = self._clock_monotonic()
        delta = max(0.0, now_mono - self._last_tick_monotonic)
        self._last_tick_monotonic = now_mono

        events: list[str] = []
        if not self._session.is_enforcing:
            return self._session, events

        # Techo absoluto de seguridad --dev-timeout (D-15): corre incluso en pausa.
        if self._session.dev_timeout_seconds is not None:
            self._session.dev_elapsed_seconds += delta
            if self._session.dev_elapsed_seconds >= float(self._session.dev_timeout_seconds):
                self._session.state = SessionState.IDLE
                self._session.pre_pause_state = None
                self._session.remaining_work_seconds = 0.0
                self._session.outcome = SessionOutcome.ABORTED_DEV_TIMEOUT
                self._session.last_pause_reason = None
                self._record_session_event("dev_timeout_expired")
                self.persist()
                events.append("dev_timeout_expired")
                return self._session, events

        if self._session.state == SessionState.ACTIVE:
            if self._session.timer_mode == TimerMode.ACTIVE_TIME:
                self._session.remaining_work_seconds = max(
                    0.0, self._session.remaining_work_seconds - delta
                )
            else:
                if self._session.wall_clock_end_epoch is None:
                    self._session.wall_clock_end_epoch = (
                        self._clock_epoch() + self._session.remaining_work_seconds
                    )
                self._session.remaining_work_seconds = max(
                    0.0, self._session.wall_clock_end_epoch - self._clock_epoch()
                )

            if (
                0.0 < self._session.remaining_work_seconds <= _FIVE_MIN_WARNING_SECONDS
                and self._session.planned_duration_seconds > _FIVE_MIN_WARNING_SECONDS
                and not self._session.five_min_warning_sent
            ):
                self._session.five_min_warning_sent = True
                events.append("five_min_warning")

            if self._session.remaining_work_seconds <= 0.0:
                self._session.remaining_work_seconds = 0.0
                if self._exit_gate_enabled:
                    self._session.state = SessionState.LOCKED_PENDING_EXPLANATION
                    self._session.pre_pause_state = None
                    self._record_session_event("timer_expired_locked")
                    self.persist()
                    events.append("timer_expired_locked")
                else:
                    self._session.state = SessionState.IDLE
                    self._session.pre_pause_state = None
                    self._session.outcome = SessionOutcome.COMPLETED
                    self._session.last_pause_reason = None
                    self._record_session_event("session_completed")
                    self.persist()
                    events.append("session_completed")
            else:
                self._unsaved_elapsed += delta
                if self._unsaved_elapsed >= _PERSIST_INTERVAL_SECONDS or "five_min_warning" in events:
                    self.persist()
        elif self._session.dev_timeout_seconds is not None:
            self._unsaved_elapsed += delta
            if self._unsaved_elapsed >= _PERSIST_INTERVAL_SECONDS:
                self.persist()

        return self._session, events

    def _sync_before_pause(self) -> None:
        """Sincroniza el tiempo acumulado justo antes de congelar el reloj."""
        now_mono = self._clock_monotonic()
        delta = max(0.0, now_mono - self._last_tick_monotonic)
        self._last_tick_monotonic = now_mono

        if self._session.dev_timeout_seconds is not None:
            self._session.dev_elapsed_seconds += delta

        if self._session.state == SessionState.ACTIVE:
            if self._session.timer_mode == TimerMode.ACTIVE_TIME:
                self._session.remaining_work_seconds = max(
                    0.0, self._session.remaining_work_seconds - delta
                )
            elif self._session.wall_clock_end_epoch is not None:
                self._session.remaining_work_seconds = max(
                    0.0, self._session.wall_clock_end_epoch - self._clock_epoch()
                )

    def pause_system(self, reason: str) -> bool:
        """Pausa la sesión por suspensión del sistema o bloqueo de pantalla."""
        if self._session.state not in {SessionState.ACTIVE, SessionState.PAUSED_OFF_TASK}:
            return False

        self._sync_before_pause()
        self._session.pre_pause_state = self._session.state
        self._session.state = SessionState.PAUSED_SYSTEM
        self._session.last_pause_reason = reason
        self.persist()
        return True

    def resume_system(self) -> bool:
        """Reanuda desde `PAUSED_SYSTEM` sin descontar segundos durante la suspensión."""
        if self._session.state != SessionState.PAUSED_SYSTEM:
            return False

        now_mono = self._clock_monotonic()
        delta = max(0.0, now_mono - self._last_tick_monotonic)
        if self._session.dev_timeout_seconds is not None:
            self._session.dev_elapsed_seconds += delta
        self._last_tick_monotonic = now_mono

        target = self._session.pre_pause_state
        if target not in {SessionState.ACTIVE, SessionState.PAUSED_OFF_TASK}:
            target = SessionState.ACTIVE

        self._session.state = target
        self._session.pre_pause_state = None
        self._session.last_pause_reason = None
        self.persist()
        return True

    def pause_off_task(self) -> bool:
        """Congela el temporizador al detectarse distracción (`ACTIVE` -> `PAUSED_OFF_TASK`)."""
        if self._session.state != SessionState.ACTIVE:
            return False

        self._sync_before_pause()
        self._session.state = SessionState.PAUSED_OFF_TASK
        self._session.last_pause_reason = "off_task"
        self.persist()
        return True

    def resume_on_task(self) -> bool:
        """Reanuda el temporizador al confirmar retorno a la tarea (`PAUSED_OFF_TASK` -> `ACTIVE`)."""
        if self._session.state != SessionState.PAUSED_OFF_TASK:
            return False

        now_mono = self._clock_monotonic()
        delta = max(0.0, now_mono - self._last_tick_monotonic)
        if self._session.dev_timeout_seconds is not None:
            self._session.dev_elapsed_seconds += delta
        self._last_tick_monotonic = now_mono

        self._session.state = SessionState.ACTIVE
        self._session.last_pause_reason = None
        self.persist()
        return True

    def record_exit_attempt(
        self,
        user_text: str,
        assistant_message: str,
        *,
        increment_attempt: bool = True,
        contradiction_detected: bool = False,
    ) -> int:
        """Registra un turno de diálogo en la Puerta de Salida (`LOCKED_PENDING_EXPLANATION`)."""
        if self._session.state != SessionState.LOCKED_PENDING_EXPLANATION:
            raise StateTransitionError(
                f"No se puede registrar un intento de salida desde el estado {self._session.state}."
            )

        now_iso = utc_now_iso()
        cleaned_user = user_text.strip()
        cleaned_assistant = assistant_message.strip()

        self._session.exit_conversation.append(
            {
                "role": "user",
                "content": cleaned_user,
                "timestamp": now_iso,
            }
        )
        self._session.exit_conversation.append(
            {
                "role": "assistant",
                "content": cleaned_assistant,
                "timestamp": now_iso,
            }
        )

        if increment_attempt:
            self._session.exit_attempts += 1

        self._record_session_event(
            "exit_attempt",
            {
                "attempt_number": self._session.exit_attempts,
                "user_text": cleaned_user[:500],
                "assistant_message": cleaned_assistant[:500],
                "contradiction_detected": bool(contradiction_detected),
            },
        )
        self.persist()
        return self._session.exit_attempts

    def approve_exit_explanation(
        self,
        outcome: SessionOutcome = SessionOutcome.COMPLETED,
        *,
        explanation: str | None = None,
    ) -> SessionRecord:
        """Desbloquea la sesión desde `LOCKED_PENDING_EXPLANATION` hacia `IDLE`."""
        if self._session.state != SessionState.LOCKED_PENDING_EXPLANATION:
            raise StateTransitionError(
                f"No se puede aprobar explicación desde el estado {self._session.state}."
            )

        if explanation is not None:
            self._session.exit_explanation = explanation.strip()

        cleaned_expl = self._session.exit_explanation
        trimmed_expl = cleaned_expl[:1000] if cleaned_expl else None

        self._session.state = SessionState.IDLE
        self._session.pre_pause_state = None
        self._session.remaining_work_seconds = 0.0
        self._session.outcome = outcome
        self._session.last_pause_reason = None
        self._record_session_event(
            "exit_explanation_approved",
            {
                "outcome": str(outcome),
                "explanation": trimmed_expl,
                "exit_attempts": self._session.exit_attempts,
            },
        )
        self.persist()
        return self._session

    def get_supervision_timeline(self) -> list[dict[str, Any]]:
        """Devuelve únicamente los registros de supervisión visual de la sesión actual."""
        _, entries = self.read_session_logs(self._session.session_id, limit=10_000)
        return [
            entry
            for entry in entries
            if entry.get("event") == "supervision_check" or entry.get("verdict") is not None
        ]

    def get_exit_gate_summary(self) -> dict[str, Any]:
        """Calcula el resumen consolidado de la sesión para mostrar en la Puerta de Salida."""
        timeline = self.get_supervision_timeline()
        on_task_count = 0
        off_task_count = 0
        uncertain_count = 0
        skipped_offline_count = 0

        for entry in timeline:
            verdict = str(entry.get("verdict") or "").strip().upper()
            if verdict == str(SupervisionVerdict.ON_TASK):
                on_task_count += 1
            elif verdict == str(SupervisionVerdict.OFF_TASK):
                off_task_count += 1
            elif verdict == str(SupervisionVerdict.UNCERTAIN):
                uncertain_count += 1
            elif verdict == str(SupervisionVerdict.SKIPPED_OFFLINE):
                skipped_offline_count += 1

        return {
            "profile_name": self._session.profile_name,
            "task_description": self._session.task_description,
            "planned_duration_seconds": self._session.planned_duration_seconds,
            "planned_formatted": format_duration(self._session.planned_duration_seconds),
            "strikes": self._session.strikes,
            "blocked_attempts": self._session.blocked_attempts,
            "checks_performed": max(self._session.checks_performed, len(timeline)),
            "on_task_count": on_task_count,
            "off_task_count": off_task_count,
            "uncertain_count": uncertain_count,
            "skipped_offline_count": skipped_offline_count,
        }

    def record_blocked_attempt(self) -> int:
        """Incrementa el contador de intentos de abrir aplicaciones bloqueadas."""
        self._session.blocked_attempts += 1
        return self._session.blocked_attempts

    # ------------------------------------------------------------------
    # Fase 2: Motor de Strikes Graduales (D-12) y Log `.jsonl` (PLAN §3.4, §3.5)
    # ------------------------------------------------------------------

    def apply_off_task_strike(
        self,
        *,
        repeat_add_minutes: int = 5,
        reason: str | None = None,
    ) -> tuple[int, int]:
        """Aplica penalización gradual ante veredicto `OFF_TASK` confirmado (D-12).

        - Desde `ACTIVE`:
          - Incrementa `strikes`.
          - Strike 1: congela el reloj (`PAUSED_OFF_TASK`), `added_seconds = 0`.
          - Strike 2+: congela el reloj (`PAUSED_OFF_TASK`) y suma `+repeat_add_minutes`
            a `remaining_work_seconds` (y a `wall_clock_end_epoch` si aplica).
        - Desde `PAUSED_OFF_TASK` (re-chequeo de recuperación aún distraído):
          - Mantiene `PAUSED_OFF_TASK` sin apilar strikes ni sumar tiempo extra.
        """
        if self._session.state == SessionState.PAUSED_OFF_TASK:
            return self._session.strikes, 0

        if self._session.state != SessionState.ACTIVE:
            return self._session.strikes, 0

        self._sync_before_pause()
        self._session.strikes += 1
        added_seconds = 0
        if self._session.strikes >= 2:
            added_seconds = max(0, int(repeat_add_minutes) * 60)
            if added_seconds > 0:
                self._session.remaining_work_seconds += float(added_seconds)
                if (
                    self._session.timer_mode == TimerMode.WALL_CLOCK
                    and self._session.wall_clock_end_epoch is not None
                ):
                    self._session.wall_clock_end_epoch += float(added_seconds)

        self._session.state = SessionState.PAUSED_OFF_TASK
        cleaned_reason = reason.strip() if reason and reason.strip() else "off_task"
        self._session.last_pause_reason = cleaned_reason
        self.persist()
        return self._session.strikes, added_seconds

    def record_supervision_check(self, entry: SupervisionLogEntry) -> None:
        """Registra un chequeo del Supervisor IA en `<session_id>.jsonl` (`0600`) y persiste."""
        self._session.checks_performed += 1
        self._session.last_verdict = str(entry.verdict)
        self._session.last_check_at = entry.timestamp
        entry.session_id = self._session.session_id

        try:
            self._sessions_dir.mkdir(parents=True, exist_ok=True)
            log_path = self._sessions_dir / f"{self._session.session_id}.jsonl"
            line = (
                json.dumps(
                    entry.to_dict(),
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                + "\n"
            ).encode("utf-8")
            fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(line)
            try:
                os.chmod(log_path, 0o600)
            except OSError:
                pass
        except OSError as exc:
            logger.warning(
                "No se pudo escribir chequeo de supervisión en %s: %s",
                self._sessions_dir,
                exc,
            )

        self.persist()

    def restore_authoritative_session(self, record: SessionRecord) -> SessionRecord:
        """Restaura el estado de sesión desde la copia autoritativa de `sentinel-guard`."""
        restored = SessionRecord.from_dict(record.to_dict())
        self._session = restored
        self._loaded = True
        self._last_tick_monotonic = self._clock_monotonic()
        self._unsaved_elapsed = 0.0
        self.persist()
        return self._session

    def read_session_history(self, *, limit: int = 30) -> dict[str, Any]:
        """Reconstruye el historial de sesiones y métricas de racha desde `sessions/*.jsonl`."""
        completed_outcomes = {
            str(SessionOutcome.COMPLETED),
            str(SessionOutcome.UNLOCKED_OFFLINE_FALLBACK),
            str(SessionOutcome.UNLOCKED_MAX_ATTEMPTS),
        }
        terminal_events = {
            "session_completed",
            "exit_explanation_approved",
            "aborted_emergency",
            "dev_timeout_expired",
        }

        all_sessions: list[dict[str, Any]] = []
        if self._sessions_dir.is_dir():
            for log_path in self._sessions_dir.glob("*.jsonl"):
                if not log_path.is_file():
                    continue
                try:
                    lines = log_path.read_text(encoding="utf-8").splitlines()
                except OSError as exc:
                    logger.warning("No se pudo leer historial %s: %s", log_path, exc)
                    continue

                entries: list[dict[str, Any]] = []
                for raw_line in lines:
                    text = raw_line.strip()
                    if not text:
                        continue
                    try:
                        parsed = json.loads(text)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(parsed, dict):
                        entries.append(parsed)

                if not entries:
                    continue

                session_id = log_path.stem
                started_at: str | None = None
                ended_at: str | None = None
                last_event_at: str | None = None
                profile_name = ""
                task_description = ""
                planned_duration_seconds = 0
                remaining_work_seconds = 0.0
                latest_state = str(SessionState.IDLE)
                outcome: str | None = None
                emergency_reason: str | None = None
                strikes = 0
                blocked_attempts = 0
                checks_performed = 0
                on_task_count = 0
                off_task_count = 0
                uncertain_count = 0
                skipped_offline_count = 0

                for entry in entries:
                    ts = str(entry.get("timestamp") or "").strip()
                    if ts:
                        if started_at is None:
                            started_at = ts
                        last_event_at = ts

                    if entry.get("session_id"):
                        session_id = str(entry["session_id"])

                    event_name = str(entry.get("event") or "").strip()
                    if event_name == "session_started" and ts:
                        started_at = ts

                    if entry.get("profile_name") and not profile_name:
                        profile_name = str(entry["profile_name"])
                    if entry.get("task_description") and not task_description:
                        task_description = str(entry["task_description"])
                    if entry.get("planned_duration_seconds") is not None:
                        planned_duration_seconds = max(
                            planned_duration_seconds,
                            int(entry["planned_duration_seconds"] or 0),
                        )
                    if entry.get("remaining_work_seconds") is not None:
                        remaining_work_seconds = float(entry["remaining_work_seconds"])

                    if entry.get("state"):
                        latest_state = str(entry["state"])
                    if entry.get("outcome"):
                        outcome = str(entry["outcome"])
                    if entry.get("emergency_reason"):
                        emergency_reason = str(entry["emergency_reason"])
                    if entry.get("reason") and event_name == "aborted_emergency":
                        emergency_reason = str(entry["reason"])

                    strikes = max(
                        strikes,
                        int(entry.get("strikes") or 0),
                        int(entry.get("strike_number") or 0),
                    )
                    blocked_attempts = max(
                        blocked_attempts,
                        int(entry.get("blocked_attempts") or 0),
                    )

                    if event_name in terminal_events and ts:
                        ended_at = ts

                    verdict = entry.get("verdict")
                    if event_name == "supervision_check" or verdict is not None:
                        checks_performed += 1
                        verdict_str = str(verdict or "").strip().upper()
                        if verdict_str == str(SupervisionVerdict.ON_TASK):
                            on_task_count += 1
                        elif verdict_str == str(SupervisionVerdict.OFF_TASK):
                            off_task_count += 1
                        elif verdict_str == str(SupervisionVerdict.UNCERTAIN):
                            uncertain_count += 1
                        elif verdict_str == str(SupervisionVerdict.SKIPPED_OFFLINE):
                            skipped_offline_count += 1

                if (
                    self._session.session_id == session_id
                    and self._session.state != SessionState.IDLE
                ):
                    latest_state = str(self._session.state)
                    strikes = max(strikes, self._session.strikes)
                    blocked_attempts = max(blocked_attempts, self._session.blocked_attempts)
                    remaining_work_seconds = float(self._session.remaining_work_seconds)
                    if self._session.profile_name:
                        profile_name = self._session.profile_name
                    if self._session.task_description:
                        task_description = self._session.task_description
                    if self._session.planned_duration_seconds > 0:
                        planned_duration_seconds = self._session.planned_duration_seconds

                if outcome in completed_outcomes:
                    focused_seconds = max(0, planned_duration_seconds)
                else:
                    focused_seconds = max(
                        0,
                        int(round(float(planned_duration_seconds) - float(remaining_work_seconds))),
                    )

                all_sessions.append(
                    {
                        "session_id": session_id,
                        "started_at": started_at,
                        "ended_at": ended_at,
                        "last_event_at": last_event_at or started_at,
                        "profile_name": profile_name,
                        "task_description": task_description,
                        "planned_duration_seconds": planned_duration_seconds,
                        "planned_formatted": format_duration(planned_duration_seconds),
                        "focused_seconds": focused_seconds,
                        "focused_formatted": format_duration(focused_seconds),
                        "state": latest_state,
                        "outcome": outcome,
                        "emergency_reason": emergency_reason,
                        "strikes": strikes,
                        "blocked_attempts": blocked_attempts,
                        "checks_performed": checks_performed,
                        "on_task_count": on_task_count,
                        "off_task_count": off_task_count,
                        "uncertain_count": uncertain_count,
                        "skipped_offline_count": skipped_offline_count,
                    }
                )

        all_sessions.sort(
            key=lambda item: (
                str(item.get("started_at") or item.get("last_event_at") or ""),
                str(item.get("session_id") or ""),
            )
        )

        current_streak = 0
        best_streak = 0
        completed_sessions = 0
        aborted_sessions = 0
        dev_timeout_sessions = 0
        active_sessions = 0
        total_focused_seconds = 0

        for item in all_sessions:
            outcome = item.get("outcome")
            total_focused_seconds += int(item.get("focused_seconds") or 0)
            if outcome in completed_outcomes:
                completed_sessions += 1
                current_streak += 1
                best_streak = max(best_streak, current_streak)
            elif outcome == str(SessionOutcome.ABORTED_EMERGENCY):
                aborted_sessions += 1
                current_streak = 0
            elif outcome == str(SessionOutcome.ABORTED_DEV_TIMEOUT):
                dev_timeout_sessions += 1
            elif item.get("state") != str(SessionState.IDLE):
                active_sessions += 1

        newest_first = list(reversed(all_sessions))
        limited = newest_first[:limit] if limit > 0 else []

        return {
            "sessions": limited,
            "summary": {
                "total_sessions": len(all_sessions),
                "completed_sessions": completed_sessions,
                "aborted_sessions": aborted_sessions,
                "dev_timeout_sessions": dev_timeout_sessions,
                "active_sessions": active_sessions,
                "total_focused_seconds": total_focused_seconds,
                "total_focused_formatted": format_duration(total_focused_seconds),
                "current_streak": current_streak,
                "best_streak": best_streak,
            },
        }

    def read_session_logs(
        self,
        session_id: str | None = None,
        *,
        limit: int = 100,
    ) -> tuple[str | None, list[dict[str, Any]]]:
        """Lee las últimas líneas JSONL de una sesión (o la más reciente si `session_id` es `None`)."""
        resolved_id: str | None = None
        log_path: Path | None = None

        if session_id is not None and session_id.strip():
            cleaned_id = session_id.strip()
            if "/" in cleaned_id or "\\" in cleaned_id or ".." in cleaned_id:
                return cleaned_id, []
            resolved_id = cleaned_id
            candidate = self._sessions_dir / f"{cleaned_id}.jsonl"
            if candidate.is_file():
                log_path = candidate
        else:
            current_path = self._sessions_dir / f"{self._session.session_id}.jsonl"
            if self._session.state != SessionState.IDLE and current_path.is_file():
                resolved_id = self._session.session_id
                log_path = current_path
            elif self._sessions_dir.is_dir():
                candidates = [p for p in self._sessions_dir.glob("*.jsonl") if p.is_file()]
                if candidates:
                    newest = max(
                        candidates,
                        key=lambda p: (p.stat().st_mtime_ns, p.name),
                    )
                    resolved_id = newest.stem
                    log_path = newest
                elif current_path.is_file():
                    resolved_id = self._session.session_id
                    log_path = current_path

        if log_path is None or not log_path.is_file():
            return resolved_id, []

        entries: list[dict[str, Any]] = []
        try:
            raw_lines = log_path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            logger.warning("No se pudo leer el log %s: %s", log_path, exc)
            return resolved_id, []

        for raw_line in raw_lines:
            text = raw_line.strip()
            if not text:
                continue
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                logger.warning("Línea JSONL corrupta ignorada en %s.", log_path)
                continue
            if isinstance(parsed, dict):
                entries.append(parsed)

        if limit <= 0:
            return resolved_id, []
        return resolved_id, entries[-limit:]

    def abort_emergency(self, reason: str) -> SessionRecord:
        """Aborta la sesión desde cualquier estado activo hacia `IDLE` (D-16)."""
        if not self._loaded and self._state_path.is_file():
            self.load_or_init()
        if self._session.state == SessionState.IDLE:
            raise StateTransitionError("No hay ninguna sesión activa para abortar por emergencia.")

        cleaned_reason = reason.strip()
        self._session.state = SessionState.IDLE
        self._session.pre_pause_state = None
        self._session.remaining_work_seconds = 0.0
        self._session.outcome = SessionOutcome.ABORTED_EMERGENCY
        self._session.emergency_reason = cleaned_reason
        self._session.last_pause_reason = None
        self._record_session_event("aborted_emergency", {"reason": cleaned_reason})
        self.persist()
        return self._session
