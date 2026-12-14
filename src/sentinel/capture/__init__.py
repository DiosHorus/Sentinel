"""Subsistema de capturas efímeras en RAM (`/dev/shm`) y backends Wayland silenciosos."""

from __future__ import annotations

from sentinel.capture.backends import (
    GrimBackend,
    ScreenCaptureBackend,
    SpectacleBackend,
    create_capture_backend,
    process_image_to_webp_bytes,
)
from sentinel.capture.ephemeral import (
    CaptureError,
    EphemeralCaptureBatch,
    is_tmpfs_path,
    purge_shm_dir,
)

__all__ = [
    "CaptureError",
    "is_tmpfs_path",
    "purge_shm_dir",
    "EphemeralCaptureBatch",
    "process_image_to_webp_bytes",
    "ScreenCaptureBackend",
    "SpectacleBackend",
    "GrimBackend",
    "create_capture_backend",
]
