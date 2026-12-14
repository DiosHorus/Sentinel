"""Backends silenciosos de captura Wayland (`spectacle` y `grim`) y compresión WebP en RAM.

Implementa las decisiones D-07, D-08, D-09 y D-11:
- 100% asíncrono mediante `asyncio.create_subprocess_exec` (sin `subprocess.run` ni `SIGKILL`).
- Captura PNG crudo en `/dev/shm`, lectura inmediata a RAM, `unlink` en `finally` y conversión
  a WebP 100% en memoria con `PIL.Image` + `io.BytesIO`.
- Reescala monitores duales (`3840x1232` -> `2304x739`) preservando relación de aspecto exacta.
"""

from __future__ import annotations

import asyncio
import io
import os
import shutil
from abc import ABC, abstractmethod
from collections.abc import Sequence
from pathlib import Path

from PIL import Image, UnidentifiedImageError

from sentinel.capture.ephemeral import (
    CaptureError,
    EphemeralCaptureBatch,
    atomic_write_bytes_0600,
)
from sentinel.compositors import detect_compositor
from sentinel.models import CapturedFrame, CompositorKind, WindowInfo

VALID_CAPTURE_MONITORS = frozenset({"all", "active"})


def process_image_to_webp_bytes(
    raw_bytes: bytes,
    *,
    max_width: int = 2304,
    quality: int = 75,
) -> tuple[bytes, int, int]:
    """Convierte bytes de imagen (PNG/etc.) a WebP 100% en memoria con Pillow.

    Si `width > max_width`, reescala preservando la relación de aspecto exacta mediante
    `Image.Resampling.LANCZOS` (`new_height = max(1, round(height * (max_width / width)))`).
    Devuelve `(webp_bytes, final_width, final_height)`.
    """
    if not raw_bytes:
        raise CaptureError("Los bytes de imagen de entrada están vacíos.")
    if max_width < 1:
        raise CaptureError(f"max_width debe ser >= 1 (recibido: {max_width}).")
    if not (1 <= quality <= 100):
        raise CaptureError(f"quality debe estar entre 1 y 100 (recibido: {quality}).")

    try:
        with Image.open(io.BytesIO(raw_bytes)) as opened:
            opened.load()
            img: Image.Image = opened
            width, height = img.size
            if width <= 0 or height <= 0:
                raise CaptureError(f"Dimensiones de imagen inválidas: {width}x{height}.")

            if width > max_width:
                new_width = max_width
                new_height = max(1, round(height * (max_width / width)))
                img = img.resize((new_width, new_height), Image.Resampling.LANCZOS)

            has_alpha = img.mode in {"RGBA", "LA", "PA"} or (
                img.mode == "P" and "transparency" in img.info
            )
            if has_alpha:
                if img.mode != "RGBA":
                    img = img.convert("RGBA")
            elif img.mode != "RGB":
                img = img.convert("RGB")

            final_width, final_height = img.size
            output_buf = io.BytesIO()
            img.save(output_buf, format="WEBP", quality=quality)
            webp_bytes = output_buf.getvalue()
    except CaptureError:
        raise
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise CaptureError(f"No se pudo decodificar o comprimir la imagen a WebP: {exc}") from exc

    if not webp_bytes:
        raise CaptureError("La codificación WebP produjo una salida vacía.")

    return webp_bytes, final_width, final_height


async def _run_capture_subprocess(
    cmd: Sequence[str],
    output_path: Path,
    *,
    timeout_sec: float,
    tool_label: str,
) -> None:
    """Ejecuta un binario de captura de forma asíncrona sin `SIGKILL` y valida el archivo generado."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise CaptureError(f"No se encontró el binario de captura '{cmd[0]}'.") from exc
    except OSError as exc:
        raise CaptureError(f"No se pudo iniciar {tool_label}: {exc}") from exc

    try:
        _stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
    except TimeoutError as exc:
        if proc.returncode is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except TimeoutError:
                pass
        raise CaptureError(
            f"{tool_label} excedió el tiempo máximo de {timeout_sec:.1f}s al capturar pantalla."
        ) from exc
    except asyncio.CancelledError:
        if proc.returncode is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
        raise

    if proc.returncode != 0:
        err_text = (stderr or b"").decode("utf-8", errors="replace").strip()
        detail = f": {err_text}" if err_text else ""
        raise CaptureError(f"{tool_label} terminó con código {proc.returncode}{detail}")

    try:
        stat = output_path.stat()
    except OSError as exc:
        raise CaptureError(
            f"{tool_label} finalizó con código 0 pero no generó el archivo esperado: {output_path}"
        ) from exc

    if stat.st_size <= 0:
        raise CaptureError(f"{tool_label} generó un archivo vacío: {output_path}")

    try:
        os.chmod(output_path, 0o600)
    except OSError:
        pass


class ScreenCaptureBackend(ABC):
    """Interfaz base para adaptadores silenciosos de captura de pantalla Wayland."""

    @abstractmethod
    async def check_available(self) -> tuple[bool, str]:
        """Comprueba si el binario de captura está disponible en el sistema."""

    @abstractmethod
    async def capture_raw_png(
        self,
        output_path: Path,
        *,
        capture_monitors: str = "all",
    ) -> None:
        """Captura la pantalla como PNG crudo en `output_path` (dentro de `/dev/shm`)."""

    async def capture_webp_frame(
        self,
        batch: EphemeralCaptureBatch,
        frame_index: int,
        *,
        offset_seconds: float = 0.0,
        capture_monitors: str = "all",
        max_image_width: int = 2304,
        webp_quality: int = 75,
        active_window: WindowInfo | None = None,
    ) -> CapturedFrame:
        """Captura un frame en RAM, borra el PNG crudo de inmediato y guarda WebP `0600`."""
        raw_path = batch.new_raw_temp_path(frame_index, ".png")
        try:
            await self.capture_raw_png(raw_path, capture_monitors=capture_monitors)
            try:
                raw_bytes = raw_path.read_bytes()
            except OSError as exc:
                raise CaptureError(f"No se pudo leer la captura temporal {raw_path}: {exc}") from exc
            if not raw_bytes:
                raise CaptureError(f"La captura temporal {raw_path} está vacía.")
        finally:
            raw_path.unlink(missing_ok=True)

        webp_bytes, width, height = await asyncio.to_thread(
            process_image_to_webp_bytes,
            raw_bytes,
            max_width=max_image_width,
            quality=webp_quality,
        )

        webp_path = batch.new_frame_path(frame_index, ".webp")
        atomic_write_bytes_0600(
            webp_path,
            webp_bytes,
            temp_prefix=f".raw_{batch.batch_id}_webp_",
        )

        return CapturedFrame(
            index=frame_index,
            offset_seconds=offset_seconds,
            path=webp_path,
            width=width,
            height=height,
            size_bytes=len(webp_bytes),
            active_window=active_window,
        )


class SpectacleBackend(ScreenCaptureBackend):
    """Backend silencioso para KDE Plasma 6 / KWin 6 usando `spectacle -b -n` (D-07, D-09)."""

    def __init__(self, *, binary: str = "spectacle", timeout_sec: float = 10.0) -> None:
        self._binary = binary
        self._timeout_sec = timeout_sec

    async def check_available(self) -> tuple[bool, str]:
        resolved = shutil.which(self._binary)
        if resolved:
            return True, f"spectacle disponible ({resolved})"
        return False, f"Binario '{self._binary}' no encontrado en PATH."

    async def capture_raw_png(
        self,
        output_path: Path,
        *,
        capture_monitors: str = "all",
    ) -> None:
        if capture_monitors not in VALID_CAPTURE_MONITORS:
            raise CaptureError(
                f"capture_monitors inválido: {capture_monitors!r} (usa 'all' o 'active')."
            )
        mode_flag = "-f" if capture_monitors == "all" else "-m"
        cmd = [self._binary, mode_flag, "-b", "-n", "-o", str(output_path)]
        await _run_capture_subprocess(
            cmd,
            output_path,
            timeout_sec=self._timeout_sec,
            tool_label="spectacle",
        )


class GrimBackend(ScreenCaptureBackend):
    """Backend silencioso para Hyprland usando `grim` (D-07, D-09)."""

    def __init__(
        self,
        *,
        binary: str = "grim",
        timeout_sec: float = 10.0,
        output_name: str | None = None,
    ) -> None:
        self._binary = binary
        self._timeout_sec = timeout_sec
        self._output_name = output_name

    async def check_available(self) -> tuple[bool, str]:
        resolved = shutil.which(self._binary)
        if resolved:
            return True, f"grim disponible ({resolved})"
        return False, f"Binario '{self._binary}' no encontrado en PATH."

    async def capture_raw_png(
        self,
        output_path: Path,
        *,
        capture_monitors: str = "all",
        output_name: str | None = None,
    ) -> None:
        if capture_monitors not in VALID_CAPTURE_MONITORS:
            raise CaptureError(
                f"capture_monitors inválido: {capture_monitors!r} (usa 'all' o 'active')."
            )

        selected_output = output_name
        if selected_output is None and capture_monitors == "active":
            selected_output = self._output_name

        if selected_output:
            cmd = [self._binary, "-o", selected_output, str(output_path)]
        else:
            cmd = [self._binary, str(output_path)]

        await _run_capture_subprocess(
            cmd,
            output_path,
            timeout_sec=self._timeout_sec,
            tool_label="grim",
        )


def create_capture_backend(compositor_kind: CompositorKind | None = None) -> ScreenCaptureBackend:
    """Fábrica del backend de captura adecuado para el compositor Wayland activo."""
    kind = compositor_kind if compositor_kind is not None else detect_compositor()

    if kind == CompositorKind.HYPRLAND:
        return GrimBackend()
    if kind == CompositorKind.KWIN6:
        return SpectacleBackend()

    if shutil.which("spectacle"):
        return SpectacleBackend()
    if shutil.which("grim"):
        return GrimBackend()

    raise CaptureError(
        "No se pudo determinar un backend de captura Wayland disponible ('spectacle' o 'grim')."
    )
