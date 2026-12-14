"""Monitor asíncrono D-Bus de suspensión del sistema y bloqueo de pantalla (PLAN.md §7.3, D-15)."""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections.abc import Awaitable, Callable
from typing import Any

logger = logging.getLogger(__name__)

PowerStateCallback = Callable[[bool, str], Awaitable[None] | None]

_DBUS_DESTINATION = "org.freedesktop.DBus"
_DBUS_PATH = "/org/freedesktop/DBus"
_DBUS_INTERFACE = "org.freedesktop.DBus"

_LOGIN1_PATH = "/org/freedesktop/login1"
_LOGIN1_INTERFACE = "org.freedesktop.login1.Manager"
_LOGIN1_SIGNAL = "PrepareForSleep"

_SCREENSAVER_DESTINATION = "org.freedesktop.ScreenSaver"
_SCREENSAVER_INTERFACE = "org.freedesktop.ScreenSaver"
_SCREENSAVER_PATHS: tuple[str, ...] = ("/ScreenSaver", "/org/freedesktop/ScreenSaver")
_SCREENSAVER_SIGNAL = "ActiveChanged"


class PowerMonitor:
    """Escucha eventos de suspensión (`login1`) y bloqueo de pantalla (`ScreenSaver`) vía `dbus-fast`."""

    def __init__(self, callback: PowerStateCallback | None = None) -> None:
        self._callback: PowerStateCallback | None = callback
        self._sleeping: bool = False
        self._screen_locked: bool = False
        self._was_paused: bool = False
        self._started: bool = False

        self._system_bus: Any = None
        self._session_bus: Any = None
        self._system_handler: Callable[[Any], Any] | None = None
        self._session_handler: Callable[[Any], Any] | None = None
        self._pending_tasks: set[asyncio.Task[Any]] = set()

    @property
    def is_paused(self) -> bool:
        """Indica si el sistema está suspendido o con la pantalla bloqueada."""
        return self._sleeping or self._screen_locked

    def set_callback(self, callback: PowerStateCallback | None) -> None:
        """Registra o reemplaza el callback notificado al cambiar el estado de pausa."""
        self._callback = callback

    async def start(self) -> None:
        """Conecta a los buses D-Bus de sistema y sesión con degradación elegante."""
        if self._started:
            return
        self._started = True

        try:
            from dbus_fast import BusType, Message, MessageType
            from dbus_fast.aio import MessageBus
        except Exception as exc:
            logger.warning("dbus_fast no disponible; PowerMonitor deshabilitado: %s", exc)
            return

        await self._connect_system_bus(MessageBus, BusType, Message, MessageType)
        await self._connect_session_bus(MessageBus, BusType, Message, MessageType)

    async def stop(self) -> None:
        """Desconecta los buses D-Bus y limpia tareas pendientes."""
        self._started = False

        if self._system_bus is not None:
            try:
                if self._system_handler is not None:
                    self._system_bus.remove_message_handler(self._system_handler)
            except Exception as exc:
                logger.debug("Error removiendo handler de System Bus: %s", exc)
            try:
                self._system_bus.disconnect()
            except Exception as exc:
                logger.debug("Error desconectando System Bus: %s", exc)
            self._system_bus = None
            self._system_handler = None

        if self._session_bus is not None:
            try:
                if self._session_handler is not None:
                    self._session_bus.remove_message_handler(self._session_handler)
            except Exception as exc:
                logger.debug("Error removiendo handler de Session Bus: %s", exc)
            try:
                self._session_bus.disconnect()
            except Exception as exc:
                logger.debug("Error desconectando Session Bus: %s", exc)
            self._session_bus = None
            self._session_handler = None

        if self._pending_tasks:
            tasks = list(self._pending_tasks)
            await asyncio.gather(*tasks, return_exceptions=True)
            self._pending_tasks.clear()

    # ------------------------------------------------------------------
    # Conexiones D-Bus (100% Asíncronas)
    # ------------------------------------------------------------------

    async def _connect_system_bus(
        self,
        message_bus_cls: Any,
        bus_type: Any,
        message_cls: Any,
        message_type: Any,
    ) -> None:
        bus: Any = None
        try:
            bus = await message_bus_cls(bus_type=bus_type.SYSTEM).connect()
            match_rule = (
                f"type='signal',interface='{_LOGIN1_INTERFACE}',"
                f"member='{_LOGIN1_SIGNAL}',path='{_LOGIN1_PATH}'"
            )
            await bus.call(
                message_cls(
                    destination=_DBUS_DESTINATION,
                    path=_DBUS_PATH,
                    interface=_DBUS_INTERFACE,
                    member="AddMatch",
                    signature="s",
                    body=[match_rule],
                )
            )

            def _on_system_message(msg: Any) -> None:
                if (
                    msg.message_type == message_type.SIGNAL
                    and msg.interface == _LOGIN1_INTERFACE
                    and msg.member == _LOGIN1_SIGNAL
                    and msg.path == _LOGIN1_PATH
                    and msg.body
                ):
                    self.handle_prepare_for_sleep(bool(msg.body[0]))

            bus.add_message_handler(_on_system_message)
            self._system_bus = bus
            self._system_handler = _on_system_message
            logger.debug("PowerMonitor suscrito a org.freedesktop.login1.Manager.PrepareForSleep.")
        except Exception as exc:
            logger.debug("No se pudo conectar al System Bus D-Bus (login1): %s", exc)
            if bus is not None:
                try:
                    bus.disconnect()
                except Exception:
                    pass

    async def _connect_session_bus(
        self,
        message_bus_cls: Any,
        bus_type: Any,
        message_cls: Any,
        message_type: Any,
    ) -> None:
        bus: Any = None
        try:
            bus = await message_bus_cls(bus_type=bus_type.SESSION).connect()
            for ss_path in _SCREENSAVER_PATHS:
                match_rule = (
                    f"type='signal',interface='{_SCREENSAVER_INTERFACE}',"
                    f"member='{_SCREENSAVER_SIGNAL}',path='{ss_path}'"
                )
                await bus.call(
                    message_cls(
                        destination=_DBUS_DESTINATION,
                        path=_DBUS_PATH,
                        interface=_DBUS_INTERFACE,
                        member="AddMatch",
                        signature="s",
                        body=[match_rule],
                    )
                )

            valid_paths = set(_SCREENSAVER_PATHS)

            def _on_session_message(msg: Any) -> None:
                if (
                    msg.message_type == message_type.SIGNAL
                    and msg.interface == _SCREENSAVER_INTERFACE
                    and msg.member == _SCREENSAVER_SIGNAL
                    and msg.path in valid_paths
                    and msg.body
                ):
                    self.handle_screensaver_active_changed(bool(msg.body[0]))

            bus.add_message_handler(_on_session_message)
            self._session_bus = bus
            self._session_handler = _on_session_message

            # Consultar estado inicial de bloqueo de pantalla (/ScreenSaver -> /org/freedesktop/ScreenSaver).
            for ss_path in _SCREENSAVER_PATHS:
                try:
                    reply = await bus.call(
                        message_cls(
                            destination=_SCREENSAVER_DESTINATION,
                            path=ss_path,
                            interface=_SCREENSAVER_INTERFACE,
                            member="GetActive",
                        )
                    )
                    if reply.message_type == message_type.METHOD_RETURN and reply.body:
                        self.handle_screensaver_active_changed(bool(reply.body[0]))
                        logger.debug(
                            "Estado inicial de ScreenSaver consultado en %s: active=%s",
                            ss_path,
                            bool(reply.body[0]),
                        )
                        break
                except Exception as exc:
                    logger.debug("GetActive falló en %s: %s", ss_path, exc)

            logger.debug("PowerMonitor suscrito a org.freedesktop.ScreenSaver.ActiveChanged.")
        except Exception as exc:
            logger.debug("No se pudo conectar al Session Bus D-Bus (ScreenSaver): %s", exc)
            if bus is not None:
                try:
                    bus.disconnect()
                except Exception:
                    pass

    # ------------------------------------------------------------------
    # Combinación de Estados y Despacho de Callback
    # ------------------------------------------------------------------

    def handle_prepare_for_sleep(self, sleeping: bool) -> None:
        """Actualiza el estado de suspensión (`PrepareForSleep`)."""
        self._update_state(sleeping=bool(sleeping))

    def handle_screensaver_active_changed(self, active: bool) -> None:
        """Actualiza el estado de bloqueo de pantalla (`ActiveChanged`)."""
        self._update_state(screen_locked=bool(active))

    def _update_state(
        self,
        *,
        sleeping: bool | None = None,
        screen_locked: bool | None = None,
    ) -> None:
        pause_reason = "resumed"
        if sleeping is not None:
            self._sleeping = sleeping
            if self._sleeping:
                pause_reason = "suspend"
        if screen_locked is not None:
            self._screen_locked = screen_locked
            if self._screen_locked:
                pause_reason = "screen_locked"

        now_paused = self.is_paused
        if now_paused == self._was_paused:
            return

        self._was_paused = now_paused
        if now_paused:
            if pause_reason == "resumed":
                pause_reason = "suspend" if self._sleeping else "screen_locked"
            self._emit(True, pause_reason)
        else:
            self._emit(False, "resumed")

    def _emit(self, paused: bool, reason: str) -> None:
        callback = self._callback
        if callback is None:
            return
        try:
            result = callback(paused, reason)
        except Exception:
            logger.exception("Error síncrono en callback de PowerMonitor.")
            return

        if inspect.isawaitable(result):
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                logger.warning("No hay event loop activo para ejecutar callback asíncrono de PowerMonitor.")
                return
            task = loop.create_task(self._run_awaitable(result))
            self._pending_tasks.add(task)
            task.add_done_callback(self._pending_tasks.discard)

    @staticmethod
    async def _run_awaitable(coro: Awaitable[Any]) -> None:
        try:
            await coro
        except Exception:
            logger.exception("Error asíncrono en callback de PowerMonitor.")
