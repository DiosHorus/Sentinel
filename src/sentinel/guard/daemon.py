"""Demonio privilegiado mínimo (`sentinel-guard`): custodia de estado, `/etc/hosts` y watchdog.

Restricciones de seguridad (D-02, D-14, D-15, PLAN.md §1.2 y §5):
- Sin red (corriendo además bajo `PrivateNetwork=yes` en systemd), sin IA, sin GUI.
- Autenticación estricta de clientes IPC vía `SO_PEERCRED` del kernel Linux.
- No toca `sudo`, `pkexec` ni conmutación de TTY (`Ctrl+Alt+F3`).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import shutil
import signal
import socket
import struct
import sys
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from sentinel.config import get_guard_socket_path, get_guard_state_path
from sentinel.guard.hosts import (
    DEFAULT_HOSTS_PATH,
    apply_hosts_block,
    has_sentinel_block,
    normalize_blocked_domains,
    remove_hosts_block,
)
from sentinel.models import (
    IPCRequest,
    IPCResponse,
    SessionOutcome,
    SessionRecord,
    SessionState,
    utc_now_iso,
)

logger = logging.getLogger(__name__)

_MAX_IPC_LINE_BYTES = 1_048_576
_DEFAULT_WATCHDOG_INTERVAL_SEC = 1.5
_MIN_REVIVE_COOLDOWN_SEC = 2.0
_VALID_END_OUTCOMES = frozenset({str(item) for item in SessionOutcome})

PeerCredsExtractor = Callable[[asyncio.StreamWriter], tuple[int, int, int]]
UserDaemonProbe = Callable[[], Awaitable[bool]]
UserDaemonReviver = Callable[[], Awaitable[bool]]


class GuardAction:
    """Acciones IPC internas entre `sentineld` y `sentinel-guard`."""

    PING = "guard_ping"
    STATUS = "guard_status"
    SYNC_SESSION = "guard_sync_session"
    END_SESSION = "guard_end_session"


def extract_peer_credentials(writer: asyncio.StreamWriter) -> tuple[int, int, int]:
    """Obtiene `(pid, uid, gid)` reales del proceso par mediante `SO_PEERCRED` en Linux."""
    raw_sock = writer.get_extra_info("socket")
    if raw_sock is None:
        raise PermissionError("El transporte IPC no expone descriptor de socket Unix.")
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is None:
        raise PermissionError("SO_PEERCRED no está soportado en esta plataforma.")
    raw = raw_sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", raw)
    return int(pid), int(uid), int(gid)


async def _is_unix_socket_alive(socket_path: Path, *, timeout: float = 0.4) -> bool:
    """Comprueba de forma no bloqueante si el socket del demonio está aceptando conexiones."""
    if not socket_path.exists():
        return False
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(str(socket_path)),
            timeout=timeout,
        )
        return True
    except (ConnectionRefusedError, FileNotFoundError, TimeoutError, OSError):
        return False
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


def _resolve_default_uid() -> int:
    raw = os.environ.get("SENTINEL_GUARD_UID", "").strip()
    if raw:
        return int(raw)
    return 1000


class SentinelGuardDaemon:
    """Guardián privilegiado mínimo (`sentinel-guard`) con `SO_PEERCRED`, `/etc/hosts` y watchdog."""

    def __init__(
        self,
        *,
        socket_path: Path | None = None,
        state_path: Path | None = None,
        hosts_path: Path = DEFAULT_HOSTS_PATH,
        allowed_uid: int | None = None,
        user_socket_path: Path | None = None,
        watchdog_interval_sec: float = _DEFAULT_WATCHDOG_INTERVAL_SEC,
        watchdog_enabled: bool = True,
        flush_dns: bool = True,
        allow_root_peer: bool = True,
        peer_creds_extractor: PeerCredsExtractor | None = None,
        is_user_daemon_alive: UserDaemonProbe | None = None,
        revive_user_daemon: UserDaemonReviver | None = None,
    ) -> None:
        self.socket_path: Path = socket_path or get_guard_socket_path()
        self.state_path: Path = state_path or get_guard_state_path()
        self.hosts_path: Path = hosts_path
        self.allowed_uid: int = (
            int(allowed_uid) if allowed_uid is not None else _resolve_default_uid()
        )
        self.user_socket_path: Path = (
            user_socket_path
            if user_socket_path is not None
            else Path(f"/run/user/{self.allowed_uid}/sentinel.sock")
        )
        self.watchdog_interval_sec: float = max(0.1, float(watchdog_interval_sec))
        self.watchdog_enabled: bool = bool(watchdog_enabled)
        self.flush_dns: bool = bool(flush_dns)
        self.allow_root_peer: bool = bool(allow_root_peer)

        self._peer_creds_extractor: PeerCredsExtractor = (
            peer_creds_extractor or extract_peer_credentials
        )
        self._is_user_daemon_alive_cb: UserDaemonProbe = (
            is_user_daemon_alive or self._default_is_user_daemon_alive
        )
        self._revive_user_daemon_cb: UserDaemonReviver = (
            revive_user_daemon or self._default_revive_user_daemon
        )

        self._session: SessionRecord = SessionRecord(state=SessionState.IDLE)
        self._blocked_domains: list[str] = []
        self._server: asyncio.AbstractServer | None = None
        self._watchdog_task: asyncio.Task[None] | None = None
        self._socket_owned: bool = False
        self._running: bool = False
        self._state_lock: asyncio.Lock = asyncio.Lock()
        self._watchdog_revivals: int = 0
        self._last_revive_monotonic: float = -1e9

    @property
    def session(self) -> SessionRecord:
        return self._session

    @property
    def blocked_domains(self) -> list[str]:
        return list(self._blocked_domains)

    @property
    def watchdog_revivals(self) -> int:
        return self._watchdog_revivals

    # ------------------------------------------------------------------
    # Persistencia autoritativa en `/var/lib/sentinel/session.json` (`0644`)
    # ------------------------------------------------------------------

    def _persist_authoritative_state(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state_path.parent, 0o755)
        except OSError:
            pass

        payload = self._session.to_dict()
        payload["blocked_domains"] = list(self._blocked_domains)
        payload["guard_updated_at"] = utc_now_iso()
        payload["allowed_uid"] = self.allowed_uid
        raw_bytes = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

        tmp_path = self.state_path.with_name(f".{self.state_path.name}.tmp")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, self.state_path)
            os.chmod(self.state_path, 0o644)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def _load_authoritative_state(self) -> None:
        if not self.state_path.is_file():
            self._session = SessionRecord(state=SessionState.IDLE)
            self._blocked_domains = []
            self._persist_authoritative_state()
            return

        try:
            raw_data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(raw_data, dict):
                raise ValueError("El archivo de estado no es un objeto JSON.")
            record = SessionRecord.from_dict(raw_data)
            raw_domains = raw_data.get("blocked_domains") or []
            if not isinstance(raw_domains, list):
                raw_domains = []
            cleaned_domains = normalize_blocked_domains(
                [str(d) for d in raw_domains if str(d).strip()],
                include_doh_canary=False,
            )
            self._session = record
            self._blocked_domains = cleaned_domains if record.is_enforcing else []
        except (OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            logger.warning(
                "Estado autoritativo corrupto en %s (%s); limpiando a IDLE.",
                self.state_path,
                exc,
            )
            self._session = SessionRecord(state=SessionState.IDLE)
            self._blocked_domains = []
            self._persist_authoritative_state()

    # ------------------------------------------------------------------
    # Ciclo de Vida y Reconciliación al Arranque (PLAN §5.2)
    # ------------------------------------------------------------------

    async def start(self) -> None:
        if self._running:
            return

        self._load_authoritative_state()

        if self._session.is_enforcing:
            logger.info(
                "Sesión activa recuperada al arrancar sentinel-guard (id=%s, estado=%s).",
                self._session.session_id,
                self._session.state,
            )
            if self._blocked_domains:
                await asyncio.to_thread(
                    apply_hosts_block,
                    self._blocked_domains,
                    hosts_path=self.hosts_path,
                    include_doh_canary=True,
                    flush_dns=self.flush_dns,
                )
        else:
            self._blocked_domains = []
            removed = await asyncio.to_thread(
                remove_hosts_block,
                hosts_path=self.hosts_path,
                flush_dns=self.flush_dns,
            )
            if removed:
                logger.info(
                    "Bloque residual en %s limpiado al arrancar sentinel-guard (sesión IDLE).",
                    self.hosts_path,
                )

        await self._start_socket_server()
        self._running = True
        if self.watchdog_enabled:
            self._watchdog_task = asyncio.create_task(
                self._watchdog_loop(),
                name="sentinel-guard-watchdog",
            )
        logger.info(
            "sentinel-guard iniciado (pid=%d, socket=%s, allowed_uid=%d).",
            os.getpid(),
            self.socket_path,
            self.allowed_uid,
        )

    async def stop(self) -> None:
        if not self._running and self._server is None and self._watchdog_task is None:
            return

        self._running = False
        if self._watchdog_task is not None:
            self._watchdog_task.cancel()
            try:
                await self._watchdog_task
            except asyncio.CancelledError:
                pass
            self._watchdog_task = None

        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception as exc:
                logger.debug("Error cerrando socket de sentinel-guard: %s", exc)
            self._server = None

        if self._socket_owned:
            try:
                self.socket_path.unlink(missing_ok=True)
            except OSError:
                pass
            self._socket_owned = False

        try:
            self._persist_authoritative_state()
        except Exception:
            logger.exception("Error guardando estado autoritativo al apagar sentinel-guard.")

        logger.info("sentinel-guard detenido.")

    async def serve_forever(self) -> None:
        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()

        def _request_stop(sig_name: str) -> None:
            logger.info("Señal %s recibida; deteniendo sentinel-guard...", sig_name)
            stop_event.set()

        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, _request_stop, sig.name)
            except (NotImplementedError, RuntimeError):
                pass

        await self.start()
        try:
            await stop_event.wait()
        finally:
            for sig in (signal.SIGTERM, signal.SIGINT):
                try:
                    loop.remove_signal_handler(sig)
                except (NotImplementedError, RuntimeError):
                    pass
            await self.stop()

    # ------------------------------------------------------------------
    # Servidor Unix Socket + Autenticación SO_PEERCRED
    # ------------------------------------------------------------------

    async def _start_socket_server(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.socket_path.parent, 0o755)
        except OSError:
            pass

        if self.socket_path.exists():
            if await _is_unix_socket_alive(self.socket_path):
                raise RuntimeError(
                    f"Otro proceso sentinel-guard ya escucha en {self.socket_path}."
                )
            try:
                self.socket_path.unlink(missing_ok=True)
            except OSError as exc:
                raise RuntimeError(
                    f"No se pudo limpiar socket huérfano {self.socket_path}: {exc}"
                ) from exc

        self._server = await asyncio.start_unix_server(
            self._handle_client,
            path=str(self.socket_path),
            limit=_MAX_IPC_LINE_BYTES,
        )
        # El directorio /run/sentinel es 0755 y SO_PEERCRED autentica estrictamente el UID en cada conexión.
        try:
            os.chmod(self.socket_path, 0o666)
        except OSError:
            pass
        self._socket_owned = True

    def _is_peer_authorized(self, uid: int) -> bool:
        if uid == self.allowed_uid:
            return True
        if self.allow_root_peer and uid == 0:
            return True
        return False

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            try:
                peer_pid, peer_uid, _ = self._peer_creds_extractor(writer)
            except Exception as exc:
                err = IPCResponse(
                    ok=False,
                    error=f"Fallo verificando credenciales SO_PEERCRED: {exc}",
                    error_code="PERMISSION_DENIED",
                )
                writer.write(err.to_ndjson())
                await writer.drain()
                return

            if not self._is_peer_authorized(peer_uid):
                logger.warning(
                    "Conexión rechazada por SO_PEERCRED en sentinel-guard (uid=%d, pid=%d, esperado=%d).",
                    peer_uid,
                    peer_pid,
                    self.allowed_uid,
                )
                denied = IPCResponse(
                    ok=False,
                    error=(
                        f"UID {peer_uid} no autorizado para operar sentinel-guard "
                        f"(esperado UID={self.allowed_uid})."
                    ),
                    error_code="PERMISSION_DENIED",
                )
                writer.write(denied.to_ndjson())
                await writer.drain()
                return

            while True:
                try:
                    raw_line = await reader.readline()
                except ValueError:
                    resp = IPCResponse(
                        ok=False,
                        error="Mensaje NDJSON demasiado largo.",
                        error_code="PAYLOAD_TOO_LARGE",
                    )
                    writer.write(resp.to_ndjson())
                    await writer.drain()
                    break

                if not raw_line:
                    break
                if not raw_line.strip():
                    continue

                resp = await self._dispatch_line(raw_line)
                writer.write(resp.to_ndjson())
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError):
            pass
        except Exception:
            logger.exception("Error inesperado atendiendo cliente IPC de sentinel-guard.")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _dispatch_line(self, raw_line: bytes) -> IPCResponse:
        try:
            req = IPCRequest.from_line(raw_line)
        except ValueError as exc:
            return IPCResponse(
                ok=False,
                error=f"Petición NDJSON inválida: {exc}",
                error_code="INVALID_REQUEST",
            )

        handlers = {
            GuardAction.PING: self._handle_ping,
            GuardAction.STATUS: self._handle_status,
            GuardAction.SYNC_SESSION: self._handle_sync_session,
            GuardAction.END_SESSION: self._handle_end_session,
        }
        handler = handlers.get(req.action)
        if handler is None:
            return IPCResponse(
                ok=False,
                error=f"Acción guard IPC desconocida: {req.action!r}",
                error_code="UNKNOWN_ACTION",
                request_id=req.request_id,
            )

        try:
            return await handler(req)
        except Exception as exc:
            logger.exception("Error ejecutando acción guard %s.", req.action)
            return IPCResponse(
                ok=False,
                error=f"Error interno ejecutando {req.action}: {exc}",
                error_code="INTERNAL_ERROR",
                request_id=req.request_id,
            )

    async def _handle_ping(self, req: IPCRequest) -> IPCResponse:
        return IPCResponse(
            ok=True,
            data={
                "pong": True,
                "pid": os.getpid(),
                "allowed_uid": self.allowed_uid,
                "enforcing": self._session.is_enforcing,
            },
            request_id=req.request_id,
        )

    async def _handle_status(self, req: IPCRequest) -> IPCResponse:
        async with self._state_lock:
            hosts_active = await asyncio.to_thread(has_sentinel_block, self.hosts_path)
            return IPCResponse(
                ok=True,
                data={
                    "session": self._session.to_dict(),
                    "blocked_domains": list(self._blocked_domains),
                    "hosts_active": hosts_active,
                    "watchdog_revivals": self._watchdog_revivals,
                    "allowed_uid": self.allowed_uid,
                },
                request_id=req.request_id,
            )

    async def _handle_sync_session(self, req: IPCRequest) -> IPCResponse:
        raw_session = req.params.get("session")
        if not isinstance(raw_session, dict):
            return IPCResponse(
                ok=False,
                error="Falta objeto 'session' válido en guard_sync_session.",
                error_code="INVALID_PARAMS",
                request_id=req.request_id,
            )

        try:
            incoming = SessionRecord.from_dict(raw_session)
        except (ValueError, TypeError, KeyError) as exc:
            return IPCResponse(
                ok=False,
                error=f"Registro de sesión inválido: {exc}",
                error_code="INVALID_PARAMS",
                request_id=req.request_id,
            )

        if not incoming.is_enforcing:
            return IPCResponse(
                ok=False,
                error=(
                    "guard_sync_session solo acepta estados activos/bloqueados; "
                    "usa guard_end_session para finalizar."
                ),
                error_code="INVALID_STATE_TRANSITION",
                request_id=req.request_id,
            )

        raw_domains = req.params.get("blocked_domains")
        if raw_domains is None:
            cleaned_domains: list[str] | None = None
        elif isinstance(raw_domains, list):
            try:
                cleaned_domains = normalize_blocked_domains(
                    [str(d) for d in raw_domains if str(d).strip()],
                    include_doh_canary=False,
                )
            except ValueError as exc:
                return IPCResponse(
                    ok=False,
                    error=f"Dominio bloqueado inválido: {exc}",
                    error_code="INVALID_DOMAIN",
                    request_id=req.request_id,
                )
        else:
            return IPCResponse(
                ok=False,
                error="'blocked_domains' debe ser una lista.",
                error_code="INVALID_PARAMS",
                request_id=req.request_id,
            )

        async with self._state_lock:
            if self._session.is_enforcing:
                if incoming.session_id != self._session.session_id:
                    return IPCResponse(
                        ok=False,
                        error=(
                            f"Ya existe una sesión activa ({self._session.session_id}) "
                            "custodiada por sentinel-guard."
                        ),
                        error_code="ACTIVE_SESSION_MISMATCH",
                        request_id=req.request_id,
                    )
                if incoming.planned_duration_seconds < self._session.planned_duration_seconds:
                    return IPCResponse(
                        ok=False,
                        error="No se permite acortar la duración planificada durante una sesión activa.",
                        error_code="TAMPER_REJECTED",
                        request_id=req.request_id,
                    )

            effective_domains = (
                cleaned_domains if cleaned_domains is not None else list(self._blocked_domains)
            )
            domains_changed = (not self._session.is_enforcing) or (
                effective_domains != self._blocked_domains
            )

            self._session = incoming
            self._blocked_domains = effective_domains
            self._persist_authoritative_state()

            if domains_changed or (
                effective_domains and not await asyncio.to_thread(has_sentinel_block, self.hosts_path)
            ):
                await asyncio.to_thread(
                    apply_hosts_block,
                    effective_domains,
                    hosts_path=self.hosts_path,
                    include_doh_canary=True,
                    flush_dns=self.flush_dns,
                )

            hosts_active = await asyncio.to_thread(has_sentinel_block, self.hosts_path)
            return IPCResponse(
                ok=True,
                data={
                    "session": self._session.to_dict(),
                    "blocked_domains": list(self._blocked_domains),
                    "hosts_active": hosts_active,
                },
                request_id=req.request_id,
            )

    async def _handle_end_session(self, req: IPCRequest) -> IPCResponse:
        session_id = str(req.params.get("session_id") or "").strip()
        outcome = str(req.params.get("outcome") or "").strip()
        if not session_id or outcome not in _VALID_END_OUTCOMES:
            return IPCResponse(
                ok=False,
                error="Se requiere 'session_id' y un 'outcome' de cierre válido.",
                error_code="INVALID_PARAMS",
                request_id=req.request_id,
            )

        raw_session = req.params.get("session")
        async with self._state_lock:
            if (
                self._session.is_enforcing
                and self._session.session_id
                and session_id != self._session.session_id
            ):
                return IPCResponse(
                    ok=False,
                    error=(
                        f"El session_id {session_id!r} no coincide con la sesión custodiada "
                        f"{self._session.session_id!r}."
                    ),
                    error_code="ACTIVE_SESSION_MISMATCH",
                    request_id=req.request_id,
                )

            final_record: SessionRecord | None = None
            if isinstance(raw_session, dict):
                try:
                    candidate = SessionRecord.from_dict(raw_session)
                    if candidate.session_id == session_id:
                        final_record = candidate
                except (ValueError, TypeError, KeyError):
                    final_record = None

            if final_record is not None:
                final_record.state = SessionState.IDLE
                final_record.pre_pause_state = None
                final_record.remaining_work_seconds = 0.0
                final_record.outcome = SessionOutcome(outcome)
                self._session = final_record
            else:
                self._session.session_id = session_id
                self._session.state = SessionState.IDLE
                self._session.pre_pause_state = None
                self._session.remaining_work_seconds = 0.0
                self._session.outcome = SessionOutcome(outcome)

            self._blocked_domains = []
            self._persist_authoritative_state()
            await asyncio.to_thread(
                remove_hosts_block,
                hosts_path=self.hosts_path,
                flush_dns=self.flush_dns,
            )

            return IPCResponse(
                ok=True,
                data={
                    "ended": True,
                    "hosts_active": False,
                    "session": self._session.to_dict(),
                },
                request_id=req.request_id,
            )

    # ------------------------------------------------------------------
    # Watchdog (<3s) para reactivar `sentineld.service` si cae en sesión activa
    # ------------------------------------------------------------------

    async def _default_is_user_daemon_alive(self) -> bool:
        return await _is_unix_socket_alive(self.user_socket_path, timeout=0.4)

    async def _default_revive_user_daemon(self) -> bool:
        systemctl_bin = shutil.which("systemctl")
        if systemctl_bin is None:
            return False
        proc = await asyncio.create_subprocess_exec(
            systemctl_bin,
            f"--machine={self.allowed_uid}@.host",
            "--user",
            "start",
            "sentineld.service",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            _, stderr_bytes = await asyncio.wait_for(proc.communicate(), timeout=2.5)
        except TimeoutError:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
            return False
        if proc.returncode != 0:
            err_msg = (stderr_bytes or b"").decode("utf-8", errors="ignore").strip()
            logger.warning(
                "No se pudo reactivar sentineld.service vía systemctl (rc=%d): %s",
                proc.returncode,
                err_msg,
            )
            return False
        return True

    async def check_and_revive_once(self) -> bool:
        """Comprueba si `sentineld` sigue activo durante sesión custodiada y lo reactiva si cayó."""
        if not self._session.is_enforcing:
            return False

        try:
            alive = await self._is_user_daemon_alive_cb()
        except Exception as exc:
            logger.debug("Error comprobando vida de sentineld: %s", exc)
            alive = False

        if alive:
            return False

        now = time.monotonic()
        if (now - self._last_revive_monotonic) < min(_MIN_REVIVE_COOLDOWN_SEC, self.watchdog_interval_sec):
            return False

        self._last_revive_monotonic = now
        logger.warning(
            "sentineld no responde mientras la sesión %s sigue activa (%s); reactivando servicio...",
            self._session.session_id,
            self._session.state,
        )
        revived = await self._revive_user_daemon_cb()
        if revived:
            self._watchdog_revivals += 1
        return bool(revived)

    async def _watchdog_loop(self) -> None:
        while self._running:
            await asyncio.sleep(self.watchdog_interval_sec)
            if not self._running:
                break
            try:
                await self.check_and_revive_once()
            except Exception:
                logger.exception("Error inesperado en watchdog de sentinel-guard.")


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-guard",
        description="Guardián privilegiado mínimo de Sentinel (SO_PEERCRED, /etc/hosts, watchdog).",
    )
    parser.add_argument(
        "--socket",
        type=Path,
        default=None,
        help="Ruta al Unix Socket del guardián (por defecto /run/sentinel/guard.sock).",
    )
    parser.add_argument(
        "--state-path",
        type=Path,
        default=None,
        help="Ruta al archivo autoritativo session.json (por defecto /var/lib/sentinel/session.json).",
    )
    parser.add_argument(
        "--hosts-path",
        type=Path,
        default=DEFAULT_HOSTS_PATH,
        help="Ruta al archivo hosts del sistema (por defecto /etc/hosts).",
    )
    parser.add_argument(
        "--uid",
        type=int,
        default=None,
        help="UID autorizado por SO_PEERCRED (por defecto 1000 o SENTINEL_GUARD_UID).",
    )
    parser.add_argument(
        "--user-socket",
        type=Path,
        default=None,
        help="Ruta al socket de sentineld del usuario para el watchdog.",
    )
    parser.add_argument(
        "--watchdog-interval",
        type=float,
        default=_DEFAULT_WATCHDOG_INTERVAL_SEC,
        help="Intervalo de vigilancia en segundos (por defecto 1.5s, <3s).",
    )
    parser.add_argument(
        "--no-watchdog",
        action="store_true",
        default=False,
        help="Desactivar la tarea watchdog de sentineld.",
    )
    parser.add_argument(
        "--no-dns-flush",
        action="store_true",
        default=False,
        help="No invocar resolvectl flush-caches al actualizar hosts.",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default="INFO",
        help="Nivel de logging (por defecto INFO).",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """Punto de entrada CLI de `sentinel-guard`."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    daemon = SentinelGuardDaemon(
        socket_path=args.socket,
        state_path=args.state_path,
        hosts_path=args.hosts_path,
        allowed_uid=args.uid,
        user_socket_path=args.user_socket,
        watchdog_interval_sec=args.watchdog_interval,
        watchdog_enabled=not args.no_watchdog,
        flush_dns=not args.no_dns_flush,
    )
    try:
        asyncio.run(daemon.serve_forever())
    except KeyboardInterrupt:
        pass
    except RuntimeError as exc:
        logger.error("%s", exc)
        sys.exit(1)


if __name__ == "__main__":
    main()
