"""Interfaz abstracta y jerarquía de errores para proveedores de supervisión IA (D-10)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from types import TracebackType
from typing import Any

from sentinel.models import (
    CapturedFrame,
    EmergencyDecision,
    ExitGateEvaluation,
    SupervisorEvaluation,
)


class AISupervisorError(RuntimeError):
    """Error base para fallos del subsistema de supervisión IA."""


class AITransientError(AISupervisorError):
    """Error transitorio (timeout, red caída, DNS, HTTP 429 sin cuota o HTTP 5xx).

    Según PLAN.md §6.3, estos errores nunca deben congelar ni penalizar el temporizador.
    """

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class AIAuthError(AISupervisorError):
    """Falta la API key o el proveedor rechazó las credenciales (HTTP 401/403)."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class AISchemaError(AISupervisorError):
    """La respuesta del modelo está vacía, incompleta o no cumple el esquema JSON esperado."""


class VisionSupervisor(ABC):
    """Contrato asíncrono para proveedores multimodales de supervisión visual y emergencias."""

    @abstractmethod
    async def evaluate_burst(
        self,
        *,
        task_description: str,
        profile_name: str,
        ai_guidelines: str,
        frames: Sequence[CapturedFrame],
        confidence_threshold: float = 0.75,
    ) -> SupervisorEvaluation:
        """Evalúa una mini-ráfaga cronológica de capturas frente a la tarea declarada."""

    @abstractmethod
    async def evaluate_emergency_reason(
        self,
        reason: str,
        *,
        task_description: str = "",
    ) -> EmergencyDecision:
        """Evalúa rápidamente si un motivo de emergencia amerita abortar la sesión (D-16)."""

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
        """Evalúa la explicación de cierre frente a la cronología `.jsonl` de la sesión (D-13)."""
        raise NotImplementedError(
            f"{type(self).__name__} no implementa evaluate_exit_explanation()."
        )

    async def aclose(self) -> None:
        """Libera recursos HTTP/red asociados al proveedor."""
        return None

    async def __aenter__(self) -> VisionSupervisor:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.aclose()
