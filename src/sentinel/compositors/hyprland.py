"""Adaptador nativo asíncrono para Hyprland vía sockets Unix IPC (D-05, D-06)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from sentinel.compositors.base import BlockEventCallback, CompositorAdapter, CompositorError
from sentinel.models import (
    HYPRLAND_QUARANTINE_WORKSPACE,
    BlockAction,
    CompositorKind,
    WindowBlockEvent,
    WindowInfo,
    is_app_allowed,
    normalize_app_id,
)

logger = logging.getLogger(__name__)

_MAX_PARENT_DEPTH = 8
_OPEN_ACTIVATE_DEDUP_SECONDS = 0.15
_SOCKET_TIMEOUT_SECONDS = 3.0


def _normalize_address(address: str) -> str:
    """Normaliza una dirección hexadecimal de ventana Hyprland al formato `0x...`."""
    cleaned = str(address).strip().lower()
    if not cleaned:
        return ""
    if not cleaned.startswith("0x"):
        cleaned = f"0x{cleaned}"
    return cleaned


def _extract_workspace_target(client: Mapping[str, Any]) -> str:
    """Extrae el identificador de workspace adecuado para `movetoworkspacesilent`."""
    ws = client.get("workspace")
    if isinstance(ws, Mapping):
        name = str(ws.get("name", "")).strip()
        ws_id = ws.get("id")
        if name:
            if name.startswith("special:") or name.startswith("name:") or name.lstrip("-").isdigit():
                return name
            if isinstance(ws_id, int) and ws_id > 0:
                return str(ws_id)
            return f"name:{name}"
        if isinstance(ws_id, int) and ws_id > 0:
            return str(ws_id)
    elif isinstance(ws, str) and ws.strip():
        return ws.strip()
    return ""


def _client_identifiers(client: Mapping[str, Any]) -> list[str]:
    """Recopila los identificadores de clase/desktop disponibles de un cliente Hyprland."""
    ids: list[str] = []
    for key in ("class", "initialClass", "desktopFileName", "desktop_file"):
        raw = client.get(key)
        if isinstance(raw, str) and raw.strip():
            ids.append(raw.strip())
    return ids


def _client_parent_address(client: Mapping[str, Any]) -> str:
    """Devuelve la dirección normalizada de la ventana padre si el cliente declara relación modal/transitoria."""
    for key in ("transientFor", "transient_for", "parent", "parentAddress"):
        raw = client.get(key)
        if isinstance(raw, str) and raw.strip():
            return _normalize_address(raw)
    return ""


class HyprlandAdapter(CompositorAdapter):
    """Adaptador 100% asíncrono para Hyprland usando `.socket.sock` y `.socket2.sock` sin subprocesos."""

    def __init__(
        self,
        *,
        on_block: BlockEventCallback | None = None,
        control_socket_path: Path | str | None = None,
        event_socket_path: Path | str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(on_block=on_block)
        self._control_socket_override = (
            Path(control_socket_path) if control_socket_path is not None else None
        )
        self._event_socket_override = (
            Path(event_socket_path) if event_socket_path is not None else None
        )
        self._env_override = dict(env) if env is not None else None

        self._enforcing = False
        self._allowed_apps: tuple[str, ...] = ()
        self._exit_gate_only = False
        self._insistence_threshold = 3
        self._insistence_window_sec = 20

        self._event_task: asyncio.Task[None] | None = None
        self._quarantined_workspaces: dict[str, str] = {}
        self._last_allowed_address: str | None = None
        self._attempts_by_app: dict[str, list[float]] = {}
        self._last_open_by_addr: dict[str, float] = {}
        self._lifecycle_lock = asyncio.Lock()

    @property
    def kind(self) -> CompositorKind:
        return CompositorKind.HYPRLAND

    @property
    def is_enforcing(self) -> bool:
        return self._enforcing

    def resolve_socket_paths(self) -> tuple[Path | None, Path | None]:
        """Resuelve `.socket.sock` y `.socket2.sock` priorizando `$XDG_RUNTIME_DIR/hypr` con fallback a `/tmp/hypr`."""
        ctrl = self._control_socket_override
        ev = self._event_socket_override
        if ctrl is not None and ev is not None:
            return (ctrl, ev)

        environ = os.environ if self._env_override is None else self._env_override
        signature = environ.get("HYPRLAND_INSTANCE_SIGNATURE", "").strip()
        if not signature:
            return (ctrl, ev)

        xdg_runtime = environ.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}"
        candidates = [
            Path(xdg_runtime) / "hypr" / signature,
            Path("/tmp/hypr") / signature,
        ]

        selected_base = candidates[0]
        for base in candidates:
            if (base / ".socket.sock").exists() or (base / ".socket2.sock").exists():
                selected_base = base
                break

        return (
            ctrl if ctrl is not None else (selected_base / ".socket.sock"),
            ev if ev is not None else (selected_base / ".socket2.sock"),
        )

    async def _send_command(self, command: str, *, timeout: float = _SOCKET_TIMEOUT_SECONDS) -> str:
        """Envía un comando IPC por `.socket.sock` usando `asyncio.open_unix_connection`."""
        ctrl_path, _ = self.resolve_socket_paths()
        if ctrl_path is None:
            raise CompositorError(
                "No se encontró el socket de control de Hyprland (HYPRLAND_INSTANCE_SIGNATURE no definido)."
            )

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(ctrl_path)),
                timeout=timeout,
            )
        except Exception as exc:
            raise CompositorError(
                f"No se pudo conectar al socket de control de Hyprland ({ctrl_path}): {exc}"
            ) from exc

        try:
            writer.write(command.encode("utf-8"))
            await writer.drain()
            if writer.can_write_eof():
                writer.write_eof()
            raw = await asyncio.wait_for(reader.read(), timeout=timeout)
            return raw.decode("utf-8", errors="replace")
        except Exception as exc:
            raise CompositorError(
                f"Error ejecutando comando {command!r} sobre Hyprland IPC ({ctrl_path}): {exc}"
            ) from exc
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _get_clients(self) -> list[dict[str, Any]]:
        payload = await self._send_command("j/clients")
        if not payload.strip():
            return []
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise CompositorError(f"Respuesta JSON inválida de `j/clients`: {exc}") from exc
        if not isinstance(parsed, list):
            raise CompositorError("Respuesta inesperada de `j/clients`: se esperaba una lista JSON.")
        return [item for item in parsed if isinstance(item, dict)]

    async def _get_active_window(self) -> dict[str, Any]:
        payload = await self._send_command("j/activewindow")
        if not payload.strip():
            return {}
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise CompositorError(f"Respuesta JSON inválida de `j/activewindow`: {exc}") from exc
        if not isinstance(parsed, dict):
            return {}
        return parsed

    async def _dispatch(self, dispatch_args: str) -> str:
        return await self._send_command(f"dispatch {dispatch_args}")

    def _is_client_allowed(
        self,
        client: Mapping[str, Any],
        all_clients: Sequence[Mapping[str, Any]],
    ) -> bool:
        """Evalúa permiso directo (`SYSTEM_IMMUTABLE_APPS` + `allowed_apps`) y herencia modal/hija."""
        if is_app_allowed(
            _client_identifiers(client),
            self._allowed_apps,
            exit_gate_only=self._exit_gate_only,
        ):
            return True

        by_addr = {
            _normalize_address(c.get("address", "")): c
            for c in all_clients
            if c.get("address")
        }

        # 1) Cadena explícita transientFor / parent (máx. 8 niveles anti-ciclos)
        current: Mapping[str, Any] = client
        visited: set[str] = set()
        for _ in range(_MAX_PARENT_DEPTH):
            cur_addr = _normalize_address(current.get("address", ""))
            if cur_addr:
                if cur_addr in visited:
                    break
                visited.add(cur_addr)
            parent_addr = _client_parent_address(current)
            if not parent_addr or parent_addr == cur_addr:
                break
            parent = by_addr.get(parent_addr)
            if parent is None:
                break
            if is_app_allowed(
                _client_identifiers(parent),
                self._allowed_apps,
                exit_gate_only=self._exit_gate_only,
            ):
                return True
            current = parent

        # 2) Ventana flotante/modal que comparte PID con una ventana padre permitida
        is_modal_or_floating = bool(
            client.get("floating") or client.get("transient") or client.get("is_transient")
        )
        pid = client.get("pid")
        cur_addr = _normalize_address(client.get("address", ""))
        if is_modal_or_floating and isinstance(pid, int) and pid > 0:
            for sibling in all_clients:
                sib_addr = _normalize_address(sibling.get("address", ""))
                if sib_addr == cur_addr:
                    continue
                if sibling.get("pid") == pid and is_app_allowed(
                    _client_identifiers(sibling),
                    self._allowed_apps,
                    exit_gate_only=self._exit_gate_only,
                ):
                    return True

        return False

    def _record_insistence_attempt(self, app_key: str, now_mono: float) -> int:
        cutoff = now_mono - float(self._insistence_window_sec)
        history = [ts for ts in self._attempts_by_app.get(app_key, []) if ts >= cutoff]
        history.append(now_mono)
        self._attempts_by_app[app_key] = history
        return len(history)

    async def _enforce_client(
        self,
        client: Mapping[str, Any],
        all_clients: Sequence[Mapping[str, Any]],
        *,
        event_source: str,
    ) -> None:
        addr = _normalize_address(client.get("address", ""))
        if not addr:
            return

        if self._is_client_allowed(client, all_clients):
            ws_target = _extract_workspace_target(client)
            if ws_target != HYPRLAND_QUARANTINE_WORKSPACE:
                self._last_allowed_address = addr
            return

        ws_target = _extract_workspace_target(client)
        if ws_target and ws_target != HYPRLAND_QUARANTINE_WORKSPACE:
            self._quarantined_workspaces.setdefault(addr, ws_target)

        if event_source == "initial":
            if ws_target != HYPRLAND_QUARANTINE_WORKSPACE:
                await self._dispatch(
                    f"movetoworkspacesilent {HYPRLAND_QUARANTINE_WORKSPACE},address:{addr}"
                )
            return

        now_mono = time.monotonic()
        if event_source == "activewindowv2":
            last_open = self._last_open_by_addr.pop(addr, None)
            if last_open is not None and (now_mono - last_open) < _OPEN_ACTIVATE_DEDUP_SECONDS:
                if ws_target != HYPRLAND_QUARANTINE_WORKSPACE:
                    await self._dispatch(
                        f"movetoworkspacesilent {HYPRLAND_QUARANTINE_WORKSPACE},address:{addr}"
                    )
                return
        elif event_source == "openwindow":
            self._last_open_by_addr[addr] = now_mono

        app_class = str(client.get("class") or client.get("initialClass") or "")
        title = str(client.get("title") or client.get("initialTitle") or "")
        app_key = normalize_app_id(app_class) or "unknown"
        attempts = self._record_insistence_attempt(app_key, now_mono)

        if attempts >= self._insistence_threshold:
            action = BlockAction.CLOSED_INSISTENCE
            await self._dispatch(f"closewindow address:{addr}")
            self._quarantined_workspaces.pop(addr, None)
        else:
            action = BlockAction.QUARANTINED
            await self._dispatch(
                f"movetoworkspacesilent {HYPRLAND_QUARANTINE_WORKSPACE},address:{addr}"
            )

        if self._last_allowed_address and self._last_allowed_address != addr:
            live_addrs = {
                _normalize_address(c.get("address", ""))
                for c in all_clients
                if c.get("address")
            }
            if not live_addrs or self._last_allowed_address in live_addrs:
                try:
                    await self._dispatch(f"focuswindow address:{self._last_allowed_address}")
                except CompositorError:
                    logger.debug(
                        "No se pudo devolver el foco a %s en Hyprland.",
                        self._last_allowed_address,
                    )

        event = WindowBlockEvent(
            app_class=app_class,
            desktop_file="",
            title=title,
            action=action,
            attempt_count=attempts,
        )
        await self._emit_block_event(event)

    async def _handle_event_line(self, line: str) -> None:
        if ">>" not in line or not self._enforcing:
            return
        event_name, payload = line.split(">>", 1)
        event_name = event_name.strip()

        if event_name == "closewindow":
            closed_addr = _normalize_address(payload)
            if closed_addr:
                self._quarantined_workspaces.pop(closed_addr, None)
                self._last_open_by_addr.pop(closed_addr, None)
                if self._last_allowed_address == closed_addr:
                    self._last_allowed_address = None
            return

        if event_name == "openwindow":
            parts = payload.split(",", 3)
            if len(parts) < 3:
                return
            addr = _normalize_address(parts[0])
            ws_name = parts[1].strip()
            win_class = parts[2].strip()
            win_title = parts[3].strip() if len(parts) > 3 else ""

            clients = await self._get_clients()
            matched = next(
                (c for c in clients if _normalize_address(c.get("address", "")) == addr),
                None,
            )
            if matched is None:
                matched = {
                    "address": addr,
                    "class": win_class,
                    "initialClass": win_class,
                    "title": win_title,
                    "workspace": {"name": ws_name},
                    "floating": False,
                }
            await self._enforce_client(matched, clients, event_source="openwindow")
            return

        if event_name == "activewindowv2":
            addr = _normalize_address(payload)
            if not addr:
                return
            clients = await self._get_clients()
            matched = next(
                (c for c in clients if _normalize_address(c.get("address", "")) == addr),
                None,
            )
            if matched is None:
                return
            await self._enforce_client(matched, clients, event_source="activewindowv2")

    async def _listen_events(
        self,
        initial_conn: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None,
    ) -> None:
        """Escucha en vivo `.socket2.sock` con reconexión limpia mientras el bloqueo esté activo."""
        pending_conn = initial_conn
        while self._enforcing:
            _, event_path = self.resolve_socket_paths()
            if pending_conn is None and event_path is None:
                logger.error("Socket de eventos de Hyprland no disponible.")
                return

            writer: asyncio.StreamWriter | None = None
            try:
                if pending_conn is not None:
                    reader, writer = pending_conn
                    pending_conn = None
                else:
                    assert event_path is not None
                    reader, writer = await asyncio.open_unix_connection(str(event_path))

                while self._enforcing:
                    raw_line = await reader.readline()
                    if not raw_line:
                        break
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    try:
                        await self._handle_event_line(line)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        logger.exception("Error procesando evento Hyprland: %s", line)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if not self._enforcing:
                    break
                logger.warning(
                    "Conexión interrumpida con socket de eventos Hyprland (%s): %s. Reintentando...",
                    event_path,
                    exc,
                )
                await asyncio.sleep(0.5)
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

    async def check_available(self) -> tuple[bool, str]:
        """Comprueba la presencia de los sockets IPC y realiza una consulta de solo lectura."""
        ctrl_path, event_path = self.resolve_socket_paths()
        if ctrl_path is None or event_path is None:
            return (
                False,
                "Hyprland no detectado: variable HYPRLAND_INSTANCE_SIGNATURE no definida.",
            )
        if not ctrl_path.exists():
            return (False, f"No existe el socket de control de Hyprland: {ctrl_path}")
        if not event_path.exists():
            return (False, f"No existe el socket de eventos de Hyprland: {event_path}")

        try:
            await self._send_command("j/activewindow", timeout=2.0)
            return (True, f"Hyprland disponible vía IPC ({ctrl_path}).")
        except Exception as exc:
            return (False, f"Error comunicándose con Hyprland IPC ({ctrl_path}): {exc}")

    async def start_enforcement(
        self,
        allowed_apps: Sequence[str],
        *,
        exit_gate_only: bool = False,
        insistence_threshold: int = 3,
        insistence_window_sec: int = 20,
    ) -> None:
        """Realiza un barrido inicial de cuarentena e inicia la escucha de `.socket2.sock`."""
        if insistence_threshold < 1:
            raise ValueError("insistence_threshold debe ser >= 1.")
        if insistence_window_sec < 1:
            raise ValueError("insistence_window_sec debe ser >= 1.")

        async with self._lifecycle_lock:
            self._allowed_apps = tuple(allowed_apps)
            self._exit_gate_only = bool(exit_gate_only)
            self._insistence_threshold = int(insistence_threshold)
            self._insistence_window_sec = int(insistence_window_sec)

            if self._event_task is not None and not self._event_task.done():
                self._enforcing = False
                self._event_task.cancel()
                try:
                    await self._event_task
                except asyncio.CancelledError:
                    pass
                self._event_task = None

            clients = await self._get_clients()
            active = await self._get_active_window()
            active_addr = _normalize_address(active.get("address", ""))

            if active_addr and self._is_client_allowed(active, clients):
                self._last_allowed_address = active_addr

            for client in clients:
                if self._is_client_allowed(client, clients):
                    addr = _normalize_address(client.get("address", ""))
                    if not self._last_allowed_address and addr:
                        self._last_allowed_address = addr

            for client in clients:
                await self._enforce_client(client, clients, event_source="initial")

            if active_addr and not self._is_client_allowed(active, clients):
                if self._last_allowed_address and self._last_allowed_address != active_addr:
                    try:
                        await self._dispatch(f"focuswindow address:{self._last_allowed_address}")
                    except CompositorError:
                        pass

            initial_conn: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None
            _, event_path = self.resolve_socket_paths()
            if event_path is not None and event_path.exists():
                try:
                    initial_conn = await asyncio.wait_for(
                        asyncio.open_unix_connection(str(event_path)),
                        timeout=_SOCKET_TIMEOUT_SECONDS,
                    )
                except Exception as exc:
                    logger.warning(
                        "Conexión inicial diferida al socket de eventos Hyprland (%s): %s",
                        event_path,
                        exc,
                    )

            self._enforcing = True
            self._event_task = asyncio.create_task(
                self._listen_events(initial_conn=initial_conn),
                name="sentinel-hyprland-events",
            )

    async def stop_enforcement(self) -> None:
        """Cancela la escucha de `.socket2.sock` y devuelve las ventanas en cuarentena a su workspace original."""
        async with self._lifecycle_lock:
            self._enforcing = False

            if self._event_task is not None:
                self._event_task.cancel()
                try:
                    await self._event_task
                except asyncio.CancelledError:
                    pass
                self._event_task = None

            if self._quarantined_workspaces:
                live_addrs: set[str] | None = None
                try:
                    clients = await self._get_clients()
                    live_addrs = {
                        _normalize_address(c.get("address", ""))
                        for c in clients
                        if c.get("address")
                    }
                except CompositorError:
                    live_addrs = None

                for addr, orig_ws in list(self._quarantined_workspaces.items()):
                    if not orig_ws:
                        continue
                    if live_addrs is not None and addr not in live_addrs:
                        continue
                    try:
                        await self._dispatch(f"movetoworkspacesilent {orig_ws},address:{addr}")
                    except CompositorError as exc:
                        logger.warning(
                            "No se pudo restaurar la ventana %s al workspace %s: %s",
                            addr,
                            orig_ws,
                            exc,
                        )

            self._quarantined_workspaces.clear()
            self._attempts_by_app.clear()
            self._last_open_by_addr.clear()
            self._last_allowed_address = None

    async def detect_active_window(self, delay_seconds: float = 3.0) -> WindowInfo:
        """Espera `delay_seconds` y consulta `j/activewindow` en Hyprland."""
        if delay_seconds > 0:
            await asyncio.sleep(delay_seconds)

        data = await self._get_active_window()
        addr = _normalize_address(data.get("address", ""))
        app_class = str(data.get("class", "")).strip()
        if not addr and not app_class:
            raise CompositorError("No hay ninguna ventana activa en Hyprland en este momento.")

        pid_raw = data.get("pid")
        pid_val = int(pid_raw) if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) else None
        parent_addr = _client_parent_address(data)

        return WindowInfo(
            window_id=addr,
            app_class=app_class,
            app_name=str(data.get("initialClass", "")),
            desktop_file=str(data.get("desktopFileName", "")),
            title=str(data.get("title", "")),
            pid=pid_val,
            workspace=_extract_workspace_target(data),
            is_transient=bool(data.get("transient") or data.get("floating") or parent_addr),
            transient_for_id=parent_addr or None,
            is_special_system_window=False,
            compositor=CompositorKind.HYPRLAND,
        )

    async def minimize_window(self, window_id: str | None = None) -> bool:
        """Aísla suavemente la ventana distractora en `special:sentinel_quarantine` (Strike 2+, D-12)."""
        try:
            target: Mapping[str, Any] | None = None
            if window_id:
                norm_id = _normalize_address(window_id)
                clients = await self._get_clients()
                target = next(
                    (c for c in clients if _normalize_address(c.get("address", "")) == norm_id),
                    None,
                )
            else:
                active = await self._get_active_window()
                if active.get("address"):
                    target = active

            if not target:
                return False
            if is_app_allowed(_client_identifiers(target), (), exit_gate_only=True):
                # Jamás minimizar componentes críticos inmutables
                return False

            addr = _normalize_address(str(target.get("address", "")))
            if not addr:
                return False
            ws_target = _extract_workspace_target(target)
            if ws_target and ws_target != HYPRLAND_QUARANTINE_WORKSPACE:
                self._quarantined_workspaces.setdefault(addr, ws_target)
            await self._dispatch(
                f"movetoworkspacesilent {HYPRLAND_QUARANTINE_WORKSPACE},address:{addr}"
            )
            if self._last_allowed_address and self._last_allowed_address != addr:
                try:
                    await self._dispatch(f"focuswindow address:{self._last_allowed_address}")
                except CompositorError:
                    pass
            return True
        except Exception as exc:
            logger.warning("No se pudo aislar ventana distractora en Hyprland: %s", exc)
            return False
