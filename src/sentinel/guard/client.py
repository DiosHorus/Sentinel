"""Cliente IPC ligero y lectura autoritativa hacia `sentinel-guard` (`/run/sentinel/guard.sock`)."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from sentinel.config import get_guard_socket_path, get_guard_state_path
from sentinel.guard.daemon import GuardAction
from sentinel.models import IPCRequest, IPCResponse, SessionOutcome, SessionRecord

logger = logging.getLogger(__name__)


def read_authoritative_session(
    state_path: Path | None = None,
) -> tuple[SessionRecord | None, list[str]]:
    """Lee `/var/lib/sentinel/session.json` (`0644`) si existe y es válido."""
    target = state_path or get_guard_state_path()
    if not target.is_file():
        return None, []
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None, []
        record = SessionRecord.from_dict(raw)
        domains_raw = raw.get("blocked_domains") or []
        domains = [str(d) for d in domains_raw] if isinstance(domains_raw, list) else []
        return record, domains
    except (OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        logger.debug("No se pudo leer estado autoritativo en %s: %s", target, exc)
        return None, []


class GuardClient:
    """Cliente asíncrono tolerante a fallos para comunicarse con `sentinel-guard`."""

    def __init__(
        self,
        *,
        socket_path: Path | None = None,
        state_path: Path | None = None,
        timeout: float = 1.5,
    ) -> None:
        self.socket_path: Path = socket_path or get_guard_socket_path()
        self.state_path: Path = state_path or get_guard_state_path()
        self.timeout: float = max(0.2, float(timeout))

    async def _send(self, action: str, params: dict[str, Any] | None = None) -> IPCResponse | None:
        if not self.socket_path.exists():
            return None

        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(self.socket_path)),
                timeout=self.timeout,
            )
            req = IPCRequest(action=action, params=params or {})
            writer.write(req.to_ndjson())
            await writer.drain()
            raw_line = await asyncio.wait_for(reader.readline(), timeout=self.timeout)
            if not raw_line:
                return None
            return IPCResponse.from_line(raw_line)
        except (ConnectionRefusedError, FileNotFoundError, TimeoutError, OSError, ValueError) as exc:
            logger.debug("GuardClient (%s) no disponible: %s", action, exc)
            return None
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    async def is_available(self) -> bool:
        """Devuelve `True` si `sentinel-guard` responde en `guard.sock`."""
        resp = await self._send(GuardAction.PING)
        return bool(resp is not None and resp.ok and resp.data.get("pong"))

    async def get_status(self) -> dict[str, Any] | None:
        """Consulta el estado completo del guardián o devuelve `None` si no está corriendo."""
        resp = await self._send(GuardAction.STATUS)
        if resp is None or not resp.ok:
            return None
        return dict(resp.data)

    async def sync_session(
        self,
        session: SessionRecord,
        *,
        blocked_domains: Iterable[str] | None = None,
    ) -> bool:
        """Sincroniza sesión activa y dominios bloqueados con `sentinel-guard`."""
        if not session.is_enforcing:
            return False
        params: dict[str, Any] = {"session": session.to_dict()}
        if blocked_domains is not None:
            params["blocked_domains"] = [str(d) for d in blocked_domains]
        resp = await self._send(GuardAction.SYNC_SESSION, params)
        if resp is None:
            return False
        if not resp.ok:
            logger.warning("sentinel-guard rechazó sincronización de sesión: %s", resp.error)
            return False
        return True

    async def end_session(self, session: SessionRecord) -> bool:
        """Notifica fin válido o emergencia de sesión para limpiar `/etc/hosts`."""
        outcome = str(session.outcome or SessionOutcome.ABORTED_EMERGENCY)
        resp = await self._send(
            GuardAction.END_SESSION,
            {
                "session_id": session.session_id,
                "outcome": outcome,
                "session": session.to_dict(),
            },
        )
        if resp is None:
            return False
        if not resp.ok:
            logger.warning("sentinel-guard rechazó cierre de sesión: %s", resp.error)
            return False
        return True

    def read_authoritative_state(self) -> tuple[SessionRecord | None, list[str]]:
        """Lee de disco `/var/lib/sentinel/session.json` (`0644`)."""
        return read_authoritative_session(self.state_path)
