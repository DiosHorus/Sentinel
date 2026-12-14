"""Pruebas unitarias y asíncronas para `sentinel.capture` (RAM `/dev/shm` y backends Wayland)."""

from __future__ import annotations

import asyncio
import io
import os
import shutil
import stat
from collections.abc import Generator
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from PIL import Image

import sentinel.capture.backends as backends_mod
import sentinel.capture.ephemeral as ephemeral_mod
from sentinel.capture import (
    CaptureError,
    EphemeralCaptureBatch,
    GrimBackend,
    ScreenCaptureBackend,
    SpectacleBackend,
    create_capture_backend,
    is_tmpfs_path,
    process_image_to_webp_bytes,
    purge_shm_dir,
)
from sentinel.models import CapturedFrame, CompositorKind, WindowInfo

# ---------------------------------------------------------------------------
# Helpers y Fixtures
# ---------------------------------------------------------------------------


def _make_png_bytes(width: int = 320, height: int = 180, mode: str = "RGB") -> bytes:
    """Genera una imagen PNG sintética en memoria (sin tocar el escritorio real)."""
    color: Any = (35, 110, 195, 255) if mode == "RGBA" else (35, 110, 195)
    img = Image.new(mode, (width, height), color=color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@pytest.fixture
def shm_test_dir() -> Generator[Path, None, None]:
    """Subdirectorio aislado dentro de `/dev/shm` con limpieza garantizada al finalizar."""
    path = Path("/dev/shm") / f"sentinel_test_{os.getuid()}_{uuid4().hex[:8]}"
    try:
        yield path
    finally:
        if path.exists():
            shutil.rmtree(path, ignore_errors=True)


class _FakeAsyncProcess:
    """Simula un `asyncio.subprocess.Process` para probar backends sin ejecutar binarios reales."""

    def __init__(
        self,
        *,
        returncode: int = 0,
        stdout: bytes = b"",
        stderr: bytes = b"",
        delay_sec: float = 0.0,
        on_communicate: Any = None,
    ) -> None:
        self.returncode: int | None = None
        self._final_rc = returncode
        self._stdout = stdout
        self._stderr = stderr
        self._delay_sec = delay_sec
        self._on_communicate = on_communicate
        self.terminated = False
        self.killed = False

    async def communicate(self) -> tuple[bytes, bytes]:
        if self._delay_sec > 0:
            await asyncio.sleep(self._delay_sec)
        if self._on_communicate is not None:
            self._on_communicate()
        self.returncode = self._final_rc
        return self._stdout, self._stderr

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = -15

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    async def wait(self) -> int:
        if self.returncode is None:
            self.returncode = self._final_rc
        return self.returncode


# ---------------------------------------------------------------------------
# 1. Verificación tmpfs (/proc/mounts) y purge_shm_dir
# ---------------------------------------------------------------------------


def test_is_tmpfs_path_accepts_dev_shm_and_rejects_disk_path(tmp_path: Path) -> None:
    assert is_tmpfs_path(Path("/dev/shm")) is True
    assert is_tmpfs_path(Path(f"/dev/shm/sentinel_{os.getuid()}/sub")) is True

    # Simulación de /proc/mounts con puntos de montaje anidados (prefijo más específico)
    fake_mounts = tmp_path / "proc_mounts"
    fake_mounts.write_text(
        "\n".join(
            [
                "/dev/nvme0n1p2 / btrfs rw,ssd 0 0",
                "devtmpfs /dev devtmpfs rw 0 0",
                "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0",
                "/dev/nvme0n1p3 /dev/shm/ssd_bind ext4 rw 0 0",
                "tmpfs /mnt/my\\040ram tmpfs rw 0 0",
                "/dev/nvme0n1p4 /var/tmp btrfs rw 0 0",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    assert is_tmpfs_path(Path("/dev/shm/sentinel_1000"), mounts_path=fake_mounts) is True
    assert is_tmpfs_path(Path("/dev/shm/ssd_bind/frame.webp"), mounts_path=fake_mounts) is False
    assert is_tmpfs_path(Path("/mnt/my ram/batch_1.webp"), mounts_path=fake_mounts) is True
    assert is_tmpfs_path(Path("/var/tmp/sentinel_1000"), mounts_path=fake_mounts) is False
    assert is_tmpfs_path(Path("/home/horus/capturas"), mounts_path=fake_mounts) is False


def test_strict_tmpfs_rejects_non_tmpfs_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_mounts = tmp_path / "proc_mounts"
    fake_mounts.write_text(
        "/dev/nvme0n1p2 / btrfs rw,ssd 0 0\n"
        "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(ephemeral_mod, "PROC_MOUNTS_PATH", fake_mounts)

    disk_target = tmp_path / "persistent_dir"
    with pytest.raises(CaptureError, match="tmpfs"):
        EphemeralCaptureBatch(shm_dir=disk_target, strict_tmpfs=True)

    # No debe haber creado el directorio en disco persistente
    assert not disk_target.exists()

    # Con strict_tmpfs=False sí permite un directorio de prueba
    with EphemeralCaptureBatch(shm_dir=disk_target, strict_tmpfs=False) as batch:
        assert batch.shm_dir == disk_target
        assert stat.S_IMODE(disk_target.stat().st_mode) == 0o700


def test_purge_shm_dir_cleans_residuals_and_enforces_0700(shm_test_dir: Path) -> None:
    shm_test_dir.mkdir(parents=True, mode=0o755)
    os.chmod(shm_test_dir, 0o755)

    (shm_test_dir / "batch_abc_f1.webp").write_bytes(b"webp1")
    (shm_test_dir / ".raw_abc_f1.png").write_bytes(b"png1")
    (shm_test_dir / "orphan.webp").write_bytes(b"webp2")
    (shm_test_dir / "orphan.png").write_bytes(b"png2")
    untouched = shm_test_dir / "keep_note.txt"
    untouched.write_text("no borrar", encoding="utf-8")

    removed = purge_shm_dir(shm_test_dir, strict_tmpfs=True)

    assert removed == 4
    assert stat.S_IMODE(shm_test_dir.stat().st_mode) == 0o700
    assert list(shm_test_dir.iterdir()) == [untouched]
    assert purge_shm_dir(shm_test_dir, strict_tmpfs=True) == 0


# ---------------------------------------------------------------------------
# 2. EphemeralCaptureBatch en /dev/shm (permisos 0700/0600 y limpieza en fallos)
# ---------------------------------------------------------------------------


def test_ephemeral_batch_sync_normal_and_exception(shm_test_dir: Path) -> None:
    with EphemeralCaptureBatch(shm_dir=shm_test_dir, strict_tmpfs=True) as batch:
        assert stat.S_IMODE(batch.shm_dir.stat().st_mode) == 0o700
        f1 = batch.new_frame_path(0)
        r1 = batch.new_raw_temp_path(0)
        extra = batch.shm_dir / f"stray_{batch.batch_id}_extra.bin"
        f1.write_bytes(b"frame1")
        r1.write_bytes(b"raw1")
        extra.write_bytes(b"extra")

        assert f1.name == f"batch_{batch.batch_id}_f1.webp"
        assert r1.name == f".raw_{batch.batch_id}_f1.png"
        assert f1 in batch.tracked_paths
        assert r1 in batch.tracked_paths

    # Salida normal: 100% borrado
    assert list(shm_test_dir.iterdir()) == []
    # Idempotencia de cleanup()
    assert batch.cleanup() == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: RuntimeError("fallo de red simulado"),
        lambda: TimeoutError("timeout de API simulado"),
        lambda: asyncio.CancelledError("tarea cancelada"),
    ],
)
async def test_ephemeral_batch_async_cleans_all_files_on_errors(
    shm_test_dir: Path,
    exc_factory: Any,
) -> None:
    created_paths: list[Path] = []

    with pytest.raises((RuntimeError, TimeoutError, asyncio.CancelledError)):
        async with EphemeralCaptureBatch(shm_dir=shm_test_dir, strict_tmpfs=True) as batch:
            assert stat.S_IMODE(batch.shm_dir.stat().st_mode) == 0o700
            for idx in range(3):
                frame_p = batch.new_frame_path(idx)
                raw_p = batch.new_raw_temp_path(idx)
                frame_p.write_bytes(b"webp-data")
                raw_p.write_bytes(b"png-data")
                created_paths.extend([frame_p, raw_p])
            # Archivo residual no registrado explícitamente pero con batch_id
            stray = batch.shm_dir / f".tmp_{batch.batch_id}_residual"
            stray.write_bytes(b"residual")
            created_paths.append(stray)
            raise exc_factory()

    assert all(not p.exists() for p in created_paths)
    assert list(shm_test_dir.iterdir()) == []


# ---------------------------------------------------------------------------
# 3. Procesamiento WebP en RAM (doble monitor 3840x1232 -> 2304x739)
# ---------------------------------------------------------------------------


def test_process_image_to_webp_bytes_dual_monitor_resize() -> None:
    raw_png = _make_png_bytes(3840, 1232, mode="RGB")

    webp_bytes, width, height = process_image_to_webp_bytes(
        raw_png,
        max_width=2304,
        quality=75,
    )

    assert (width, height) == (2304, 739)
    assert len(webp_bytes) > 0

    with Image.open(io.BytesIO(webp_bytes)) as decoded:
        assert decoded.format == "WEBP"
        assert decoded.size == (2304, 739)


def test_process_image_to_webp_bytes_preserves_small_image_and_rgba() -> None:
    raw_png = _make_png_bytes(1280, 720, mode="RGBA")
    webp_bytes, width, height = process_image_to_webp_bytes(raw_png, max_width=2304, quality=80)

    assert (width, height) == (1280, 720)
    with Image.open(io.BytesIO(webp_bytes)) as decoded:
        assert decoded.format == "WEBP"
        assert decoded.size == (1280, 720)


def test_process_image_to_webp_bytes_rejects_corrupt_input() -> None:
    with pytest.raises(CaptureError):
        process_image_to_webp_bytes(b"not-an-image")
    with pytest.raises(CaptureError):
        process_image_to_webp_bytes(b"")


# ---------------------------------------------------------------------------
# 4. SpectacleBackend y GrimBackend (mock de asyncio.create_subprocess_exec)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_spectacle_backend_all_and_active_modes_and_0600_perms(
    shm_test_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded_cmds: list[tuple[str, ...]] = []
    png_payload = _make_png_bytes(3840, 1232)

    async def fake_exec(*cmd: str, **_kwargs: Any) -> _FakeAsyncProcess:
        recorded_cmds.append(cmd)
        out_path = Path(cmd[-1])
        return _FakeAsyncProcess(
            returncode=0,
            on_communicate=lambda: out_path.write_bytes(png_payload),
        )

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    backend = SpectacleBackend()
    active_win = WindowInfo(
        window_id="win-1",
        app_class="code",
        desktop_file="com.microsoft.VSCode",
        title="backends.py - Sentinel",
        compositor=CompositorKind.KWIN6,
    )

    async with EphemeralCaptureBatch(shm_dir=shm_test_dir, strict_tmpfs=True) as batch:
        frame_all = await backend.capture_webp_frame(
            batch,
            0,
            offset_seconds=0.0,
            capture_monitors="all",
            max_image_width=2304,
            webp_quality=75,
            active_window=active_win,
        )
        frame_active = await backend.capture_webp_frame(
            batch,
            1,
            offset_seconds=4.0,
            capture_monitors="active",
            max_image_width=2304,
            webp_quality=75,
            active_window=active_win,
        )

        # Verifica flags exactos de Spectacle (-f -b -n -o y -m -b -n -o)
        assert recorded_cmds[0][:5] == ("spectacle", "-f", "-b", "-n", "-o")
        assert recorded_cmds[1][:5] == ("spectacle", "-m", "-b", "-n", "-o")

        # Verifica CapturedFrame, dimensiones, permisos 0600 y ausencia total de PNG crudos
        for frame in (frame_all, frame_active):
            assert isinstance(frame, CapturedFrame)
            assert (frame.width, frame.height) == (2304, 739)
            assert frame.path.is_file()
            assert frame.size_bytes == frame.path.stat().st_size
            assert stat.S_IMODE(frame.path.stat().st_mode) == 0o600
            assert frame.active_window == active_win

        remaining_names = sorted(p.name for p in shm_test_dir.iterdir())
        assert remaining_names == sorted([frame_all.path.name, frame_active.path.name])
        assert not any(name.startswith(".raw_") for name in remaining_names)

    # Al salir del contexto async with, no queda ningún archivo
    assert list(shm_test_dir.iterdir()) == []


@pytest.mark.asyncio
async def test_grim_backend_default_and_output_option(
    shm_test_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded_cmds: list[tuple[str, ...]] = []
    png_payload = _make_png_bytes(1920, 1080)

    async def fake_exec(*cmd: str, **_kwargs: Any) -> _FakeAsyncProcess:
        recorded_cmds.append(cmd)
        out_path = Path(cmd[-1])
        return _FakeAsyncProcess(
            returncode=0,
            on_communicate=lambda: out_path.write_bytes(png_payload),
        )

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    backend_all = GrimBackend()
    backend_active = GrimBackend(output_name="HDMI-A-1")

    async with EphemeralCaptureBatch(shm_dir=shm_test_dir, strict_tmpfs=True) as batch:
        f0 = await backend_all.capture_webp_frame(batch, 0, capture_monitors="all")
        f1 = await backend_active.capture_webp_frame(batch, 1, capture_monitors="active")
        f2 = await backend_all.capture_webp_frame(batch, 2, capture_monitors="active")

        assert recorded_cmds[0][0] == "grim"
        assert len(recorded_cmds[0]) == 2  # ["grim", output_path]
        assert recorded_cmds[1][:3] == ("grim", "-o", "HDMI-A-1")
        assert len(recorded_cmds[2]) == 2  # Fallback limpio a escritorio completo

        for frame in (f0, f1, f2):
            assert (frame.width, frame.height) == (1920, 1080)
            assert stat.S_IMODE(frame.path.stat().st_mode) == 0o600

    assert list(shm_test_dir.iterdir()) == []


@pytest.mark.asyncio
async def test_raw_png_deleted_when_subprocess_fails_or_compression_fails(
    shm_test_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Caso A: el subproceso escribe basura parcial y devuelve código de error != 0
    async def failing_exec(*cmd: str, **_kwargs: Any) -> _FakeAsyncProcess:
        out_path = Path(cmd[-1])
        return _FakeAsyncProcess(
            returncode=1,
            stderr=b"KWin screenshot denied",
            on_communicate=lambda: out_path.write_bytes(b"partial"),
        )

    monkeypatch.setattr(asyncio, "create_subprocess_exec", failing_exec)
    backend = SpectacleBackend()

    async with EphemeralCaptureBatch(shm_dir=shm_test_dir, strict_tmpfs=True) as batch:
        with pytest.raises(CaptureError, match="código 1"):
            await backend.capture_webp_frame(batch, 0)
        # El PNG crudo temporal debe haberse eliminado inmediatamente en el finally interno
        assert list(shm_test_dir.iterdir()) == []

    # Caso B: el subproceso tiene éxito escribiendo un PNG, pero falla la compresión a WebP
    png_payload = _make_png_bytes(640, 360)

    async def ok_exec(*cmd: str, **_kwargs: Any) -> _FakeAsyncProcess:
        out_path = Path(cmd[-1])
        return _FakeAsyncProcess(
            returncode=0,
            on_communicate=lambda: out_path.write_bytes(png_payload),
        )

    def boom_compress(*_args: Any, **_kwargs: Any) -> tuple[bytes, int, int]:
        raise CaptureError("fallo simulado de compresión WebP")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", ok_exec)
    monkeypatch.setattr(backends_mod, "process_image_to_webp_bytes", boom_compress)

    async with EphemeralCaptureBatch(shm_dir=shm_test_dir, strict_tmpfs=True) as batch:
        with pytest.raises(CaptureError, match="compresión WebP"):
            await backend.capture_webp_frame(batch, 0)
        # Aun dentro del bloque `async with`, el .raw_*.png ya no existe
        assert list(shm_test_dir.iterdir()) == []


@pytest.mark.asyncio
async def test_backend_timeout_uses_terminate_never_sigkill(
    shm_test_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created_procs: list[_FakeAsyncProcess] = []

    async def slow_exec(*_cmd: str, **_kwargs: Any) -> _FakeAsyncProcess:
        proc = _FakeAsyncProcess(returncode=0, delay_sec=5.0)
        created_procs.append(proc)
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", slow_exec)
    backend = SpectacleBackend(timeout_sec=0.05)

    async with EphemeralCaptureBatch(shm_dir=shm_test_dir, strict_tmpfs=True) as batch:
        with pytest.raises(CaptureError, match="tiempo máximo"):
            await backend.capture_webp_frame(batch, 0)

    assert len(created_procs) == 1
    assert created_procs[0].terminated is True
    assert created_procs[0].killed is False
    assert list(shm_test_dir.iterdir()) == []


# ---------------------------------------------------------------------------
# 5. Fábrica create_capture_backend y disponibilidad
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_capture_backend_and_check_available(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert isinstance(create_capture_backend(CompositorKind.KWIN6), SpectacleBackend)
    assert isinstance(create_capture_backend(CompositorKind.HYPRLAND), GrimBackend)

    monkeypatch.setattr(backends_mod, "detect_compositor", lambda: CompositorKind.HYPRLAND)
    assert isinstance(create_capture_backend(), GrimBackend)

    monkeypatch.setattr(backends_mod, "detect_compositor", lambda: CompositorKind.UNKNOWN)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/spectacle" if name == "spectacle" else None)
    fallback = create_capture_backend()
    assert isinstance(fallback, SpectacleBackend)
    ok, detail = await fallback.check_available()
    assert ok is True
    assert "spectacle" in detail

    monkeypatch.setattr(shutil, "which", lambda _name: None)
    with pytest.raises(CaptureError):
        create_capture_backend(CompositorKind.UNKNOWN)

    grim = GrimBackend()
    ok_grim, _ = await grim.check_available()
    assert ok_grim is False
    assert isinstance(grim, ScreenCaptureBackend)
