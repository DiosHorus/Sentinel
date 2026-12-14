"""Adaptadores nativos de compositores Wayland (KDE Plasma 6 / KWin 6 y Hyprland)."""

from __future__ import annotations

from sentinel.compositors.base import (
    BlockEventCallback,
    CompositorAdapter,
    CompositorError,
    NullCompositorAdapter,
    create_compositor_adapter,
    detect_compositor,
)
from sentinel.compositors.hyprland import HyprlandAdapter
from sentinel.compositors.kwin6 import KWin6Adapter

__all__ = [
    "BlockEventCallback",
    "CompositorAdapter",
    "CompositorError",
    "NullCompositorAdapter",
    "KWin6Adapter",
    "HyprlandAdapter",
    "detect_compositor",
    "create_compositor_adapter",
]
