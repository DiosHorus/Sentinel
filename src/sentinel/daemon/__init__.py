"""Subpaquete del demonio `asyncio` de `sentinel` (máquina de estados, energía, planificador y servidor IPC)."""

from __future__ import annotations

from sentinel.daemon.power_monitor import PowerMonitor, PowerStateCallback
from sentinel.daemon.scheduler import SupervisorScheduler
from sentinel.daemon.server import SentinelDaemon, main, run_doctor_checks
from sentinel.daemon.state_machine import SessionStateMachine, StateTransitionError

__all__ = [
    "SentinelDaemon",
    "PowerMonitor",
    "PowerStateCallback",
    "SessionStateMachine",
    "StateTransitionError",
    "SupervisorScheduler",
    "main",
    "run_doctor_checks",
]
