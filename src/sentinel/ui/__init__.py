"""Interfaz gráfica PyQt6 para la Puerta de Salida (Exit Gate) de `sentinel`."""

from __future__ import annotations

from sentinel.ui.exit_gate import (
    EmergencyDialog,
    ExitGateWindow,
    launch_exit_gate_ui,
    main,
)

__all__ = [
    "EmergencyDialog",
    "ExitGateWindow",
    "launch_exit_gate_ui",
    "main",
]
