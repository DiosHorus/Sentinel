"""Gestión de capturas efímeras 100% en RAM (`/dev/shm`, `tmpfs`) con limpieza garantizada.

Implementa la decisión D-11 y PLAN.md §3.5:
- Verificación real contra `/proc/mounts` de que la ruta reside en `tmpfs` (jamás SSD/NVMe).
- Directorio exclusivo por usuario (`/dev/shm/sentinel_<uid>`) con permisos estrictos `0700`.
- Escrituras atómicas de fotogramas con permisos `0600`.
- Limpieza determinista idempotente (`cleanup()`) en context managers síncronos y asíncronos,
  incluso ante `RuntimeError`, `TimeoutError` o `asyncio.CancelledError`.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from types import TracebackType
from typing import Literal
from uuid import uuid4

from sentinel.config import get_shm_dir

PROC_MOUNTS_PATH = Path("/proc/mounts")

_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")


class CaptureError(RuntimeError):
    """Error al capturar, procesar o gestionar archivos efímeros en `/dev/shm`."""


def _unescape_mount_path(raw: str) -> str:
    """Decodifica secuencias octales de `/proc/mounts` (p. ej. `\\040` -> espacio)."""
    return _OCTAL_ESCAPE_RE.sub(lambda match: chr(int(match.group(1), 8)), raw)


def is_tmpfs_path(path: Path, *, mounts_path: Path | None = None) -> bool:
    """Verifica mediante `/proc/mounts` que `path` resida en un filesystem `tmpfs`.

    Resuelve symlinks en los prefijos existentes y busca el punto de montaje más específico
    (prefijo más largo; ante montajes apilados en el mismo punto prevalece el último).
    Devuelve `False` si falla la lectura de `/proc/mounts` (fail-closed).
    """
    resolved = str(Path(path).expanduser().resolve(strict=False))
    mounts_file = mounts_path if mounts_path is not None else PROC_MOUNTS_PATH

    try:
        content = mounts_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False

    best_len = -1
    best_fstype = ""

    for line in content.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) < 3:
            continue

        mountpoint = _unescape_mount_path(parts[1])
        fstype = parts[2]

        normalized_mp = "/" if mountpoint == "/" else mountpoint.rstrip("/")
        if normalized_mp == "/":
            matches = True
        else:
            matches = resolved == normalized_mp or resolved.startswith(normalized_mp + "/")

        if matches and len(normalized_mp) >= best_len:
            best_len = len(normalized_mp)
            best_fstype = fstype

    return best_fstype == "tmpfs"


def _is_residual_capture_name(name: str) -> bool:
    """Indica si un nombre de archivo corresponde a residuos de capturas efímeras."""
    return (
        name.startswith("batch_")
        or name.startswith(".raw_")
        or name.endswith(".webp")
        or name.endswith(".png")
    )


def purge_shm_dir(shm_dir: Path | None = None, *, strict_tmpfs: bool = False) -> int:
    """Purga archivos residuales (`batch_*`, `.raw_*`, `*.webp`, `*.png`) dentro de `shm_dir`.

    Usa `get_shm_dir()` (`/dev/shm/sentinel_<uid>`) por defecto. Si el directorio existe,
    fuerza permisos `0700` y elimina los archivos residuales devolviendo el total borrado.
    """
    target = (shm_dir if shm_dir is not None else get_shm_dir()).expanduser()

    if target.is_symlink():
        raise CaptureError(f"El directorio efímero no puede ser un enlace simbólico: {target}")

    if strict_tmpfs and not is_tmpfs_path(target):
        raise CaptureError(
            f"Se rechazó la purga fuera de tmpfs (strict_tmpfs=True): {target}"
        )

    if not target.exists():
        return 0
    if not target.is_dir():
        raise CaptureError(f"La ruta efímera existe pero no es un directorio: {target}")

    os.chmod(target, 0o700)

    removed = 0
    for entry in target.iterdir():
        if not _is_residual_capture_name(entry.name):
            continue
        if not (entry.is_file() or entry.is_symlink()):
            continue
        try:
            os.unlink(entry)
            removed += 1
        except FileNotFoundError:
            continue
    return removed


def atomic_write_bytes_0600(dest: Path, data: bytes, *, temp_prefix: str = ".raw_tmp_") -> None:
    """Escribe `data` de forma atómica en `dest` con permisos estrictos `0600` desde su creación."""
    dest_parent = dest.parent
    tmp_path = dest_parent / f"{temp_prefix}{uuid4().hex[:8]}.tmp"

    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dest)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
        raise


def _normalize_ext(ext: str) -> str:
    cleaned = ext.strip()
    if cleaned and not cleaned.startswith("."):
        return f".{cleaned}"
    return cleaned


class EphemeralCaptureBatch:
    """Gestor de lote efímero en RAM (`/dev/shm`) con borrado determinista en salida/error."""

    def __init__(self, shm_dir: Path | None = None, *, strict_tmpfs: bool = True) -> None:
        target = (shm_dir if shm_dir is not None else get_shm_dir()).expanduser()

        if target.is_symlink():
            raise CaptureError(f"El directorio efímero no puede ser un enlace simbólico: {target}")

        if strict_tmpfs and not is_tmpfs_path(target):
            raise CaptureError(
                f"La ruta efímera {target} no reside en un filesystem tmpfs (/dev/shm)."
            )

        target.mkdir(parents=True, exist_ok=True, mode=0o700)
        if target.is_symlink() or not target.is_dir():
            raise CaptureError(f"No se pudo inicializar un directorio efímero seguro: {target}")
        os.chmod(target, 0o700)

        self._shm_dir: Path = target
        self._strict_tmpfs: bool = strict_tmpfs
        self._batch_id: str = uuid4().hex[:12]
        self._tracked_paths: list[Path] = []

    @property
    def batch_id(self) -> str:
        return self._batch_id

    @property
    def shm_dir(self) -> Path:
        return self._shm_dir

    @property
    def tracked_paths(self) -> list[Path]:
        return list(self._tracked_paths)

    def register_path(self, path: Path) -> Path:
        """Registra una ruta adicional perteneciente a este lote para su limpieza garantizada."""
        candidate = Path(path)
        if candidate not in self._tracked_paths:
            self._tracked_paths.append(candidate)
        return candidate

    def new_frame_path(self, frame_index: int, ext: str = ".webp") -> Path:
        """Registra y devuelve `shm_dir / f'batch_{batch_id}_f{frame_index + 1}{ext}'`."""
        if frame_index < 0:
            raise ValueError(f"frame_index debe ser >= 0 (recibido: {frame_index}).")
        suffix = _normalize_ext(ext)
        path = self._shm_dir / f"batch_{self._batch_id}_f{frame_index + 1}{suffix}"
        return self.register_path(path)

    def new_raw_temp_path(self, frame_index: int, ext: str = ".png") -> Path:
        """Registra y devuelve `shm_dir / f'.raw_{batch_id}_f{frame_index + 1}{ext}'`."""
        if frame_index < 0:
            raise ValueError(f"frame_index debe ser >= 0 (recibido: {frame_index}).")
        suffix = _normalize_ext(ext)
        path = self._shm_dir / f".raw_{self._batch_id}_f{frame_index + 1}{suffix}"
        return self.register_path(path)

    def cleanup(self) -> int:
        """Elimina de forma idempotente todos los archivos registrados y residuos del `batch_id`."""
        removed = 0
        seen: set[Path] = set()

        for tracked in self._tracked_paths:
            seen.add(tracked)
            try:
                os.unlink(tracked)
                removed += 1
            except FileNotFoundError:
                continue
            except OSError:
                continue

        if self._shm_dir.exists() and self._shm_dir.is_dir() and not self._shm_dir.is_symlink():
            for entry in self._shm_dir.iterdir():
                if self._batch_id not in entry.name:
                    continue
                if entry in seen:
                    continue
                if not (entry.is_file() or entry.is_symlink()):
                    continue
                try:
                    os.unlink(entry)
                    removed += 1
                except FileNotFoundError:
                    continue
                except OSError:
                    continue

        return removed

    def __enter__(self) -> EphemeralCaptureBatch:
        if not self._shm_dir.exists():
            self._shm_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self._shm_dir, 0o700)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> Literal[False]:
        self.cleanup()
        return False

    async def __aenter__(self) -> EphemeralCaptureBatch:
        return self.__enter__()

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> Literal[False]:
        self.cleanup()
        return False
