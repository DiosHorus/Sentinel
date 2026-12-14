"""Interfaz base y fábrica de adaptadores para compositores Wayland (D-05, D-06)."""

from __future__ import annotations

import asyncio
import inspect
import logging
import os
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Mapping, Sequence

from sentinel.models import CompositorKind, WindowBlockEvent, WindowInfo

logger = logging.getLogger(__name__)

BlockEventCallback = Callable[[WindowBlockEvent], Awaitable[None] | None]


class CompositorError(RuntimeError):
    """Error operativo al interactuar con el compositor Wayland."""


class CompositorAdapter(ABC):
    """Contrato abstracto para controlar ventanas de forma orientada a eventos (0% polling)."""

    def __init__(self, *, on_block: BlockEventCallback | None = None) -> None:
        self._on_block: BlockEventCallback | None = on_block

    @property
    @abstractmethod
    def kind(self) -> CompositorKind:
        """Identificador del compositor gestionado por este adaptador."""

    @property
    @abstractmethod
    def is_enforcing(self) -> bool:
        """Indica si el bloqueo de lista blanca se encuentra actualmente activo."""

    def set_block_callback(self, callback: BlockEventCallback | None) -> None:
        """Registra o reemplaza el callback invocado cuando se bloquea o cierra una ventana."""
        self._on_block = callback

    async def _emit_block_event(self, event: WindowBlockEvent) -> None:
        """Despacha un `WindowBlockEvent` soportando callbacks síncronos y asíncronos."""
        callback = self._on_block
        if callback is None:
            return
        try:
            result = callback(event)
            if inspect.isawaitable(result):
                await result
        except Exception:
            logger.exception("Error ejecutando callback on_block en adaptador %s", self.kind)

    async def initialize(self) -> None:
        """Inicializa recursos asíncronos persistentes (no-op por defecto)."""

    async def shutdown(self) -> None:
        """Detiene el bloqueo y libera recursos del adaptador."""
        await self.stop_enforcement()

    @abstractmethod
    async def check_available(self) -> tuple[bool, str]:
        """Diagnóstico asíncrono no bloqueante para `sentinel doctor`."""

    @abstractmethod
    async def start_enforcement(
        self,
        allowed_apps: Sequence[str],
        *,
        exit_gate_only: bool = False,
        insistence_threshold: int = 3,
        insistence_window_sec: int = 20,
    ) -> None:
        """Activa el control de ventanas en el compositor según la lista blanca."""

    @abstractmethod
    async def stop_enforcement(self) -> None:
        """Desactiva el control de ventanas y restaura el estado normal del escritorio."""

    @abstractmethod
    async def detect_active_window(self, delay_seconds: float = 3.0) -> WindowInfo:
        """Espera `delay_seconds` y devuelve los metadatos de la ventana enfocada."""

    async def minimize_window(self, window_id: str | None = None) -> bool:
        """Minimiza o aísla suavemente una ventana distractora en Strike 2+ (D-12, jamás SIGKILL)."""
        return False


class NullCompositorAdapter(CompositorAdapter):
    """Adaptador neutro para `CompositorKind.UNKNOWN` o pruebas sin sesión gráfica."""

    def __init__(self, *, on_block: BlockEventCallback | None = None) -> None:
        super().__init__(on_block=on_block)
        self._enforcing = False
        self._allowed_apps: tuple[str, ...] = ()
        self._exit_gate_only = False
        self._insistence_threshold = 3
        self._insistence_window_sec = 20
        self.minimized_windows: list[str] = []

    @property
    def kind(self) -> CompositorKind:
        return CompositorKind.UNKNOWN

    @property
    def is_enforcing(self) -> bool:
        return self._enforcing

    async def check_available(self) -> tuple[bool, str]:
        return (
            False,
            "No se detectó un compositor Wayland soportado (KDE Plasma 6 / KWin 6 o Hyprland).",
        )

    async def start_enforcement(
        self,
        allowed_apps: Sequence[str],
        *,
        exit_gate_only: bool = False,
        insistence_threshold: int = 3,
        insistence_window_sec: int = 20,
    ) -> None:
        self._allowed_apps = tuple(allowed_apps)
        self._exit_gate_only = bool(exit_gate_only)
        self._insistence_threshold = int(insistence_threshold)
        self._insistence_window_sec = int(insistence_window_sec)
        self._enforcing = True
        logger.warning(
            "NullCompositorAdapter activo: no hay compositor Wayland soportado para bloquear ventanas."
        )

    async def stop_enforcement(self) -> None:
        self._enforcing = False
        self._allowed_apps = ()
        self._exit_gate_only = False

    async def detect_active_window(self, delay_seconds: float = 3.0) -> WindowInfo:
        if delay_seconds > 0:
            await asyncio.sleep(delay_seconds)
        raise CompositorError(
            "No hay ningún compositor Wayland soportado (KWin 6 o Hyprland) para detectar la ventana activa."
        )

    async def minimize_window(self, window_id: str | None = None) -> bool:
        self.minimized_windows.append(window_id or "active")
        return True


def detect_compositor(env: Mapping[str, str] | None = None) -> CompositorKind:
    """Detecta automáticamente el compositor Wayland activo a partir del entorno de sesión."""
    environ = os.environ if env is None else env

    if environ.get("HYPRLAND_INSTANCE_SIGNATURE", "").strip():
        return CompositorKind.HYPRLAND

    desktop_values = (
        environ.get("XDG_CURRENT_DESKTOP", ""),
        environ.get("XDG_SESSION_DESKTOP", ""),
        environ.get("DESKTOP_SESSION", ""),
    )
    tokens: set[str] = set()
    for raw_value in desktop_values:
        for part in raw_value.split(":"):
            cleaned = part.strip().lower()
            if cleaned:
                tokens.add(cleaned)

    if any("hyprland" in token for token in tokens):
        return CompositorKind.HYPRLAND

    if any(
        token in {"kde", "plasma", "plasmawayland", "kwin"}
        or "kde" in token
        or "plasma" in token
        for token in tokens
    ):
        return CompositorKind.KWIN6

    if environ.get("KDE_FULL_SESSION", "").strip().lower() in {"true", "1", "yes"}:
        return CompositorKind.KWIN6

    if environ.get("KDE_SESSION_VERSION", "").strip() == "6":
        return CompositorKind.KWIN6

    return CompositorKind.UNKNOWN


def create_compositor_adapter(
    kind: CompositorKind | None = None,
    *,
    on_block: BlockEventCallback | None = None,
) -> CompositorAdapter:
    """Instancia el adaptador adecuado según `kind` o la detección automática del entorno."""
    resolved = detect_compositor() if kind is None else kind

    if resolved is CompositorKind.KWIN6:
        from sentinel.compositors.kwin6 import KWin6Adapter

        return KWin6Adapter(on_block=on_block)

    if resolved is CompositorKind.HYPRLAND:
        from sentinel.compositors.hyprland import HyprlandAdapter

        return HyprlandAdapter(on_block=on_block)

    return NullCompositorAdapter(on_block=on_block)
