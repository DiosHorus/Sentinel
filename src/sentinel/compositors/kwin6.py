"""Adaptador nativo asíncrono para KDE Plasma 6 / KWin 6 vía D-Bus (D-03, D-05, D-06)."""

from __future__ import annotations

import asyncio
from importlib import resources
import json
import logging
import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from dbus_fast import BusType, Message, MessageType, NameFlag, RequestNameReply
from dbus_fast.aio import MessageBus
from dbus_fast.service import ServiceInterface, dbus_method

from sentinel.compositors.base import BlockEventCallback, CompositorAdapter, CompositorError
from sentinel.config import get_runtime_work_dir
from sentinel.models import (
    DBUS_EVENTS_INTERFACE,
    DBUS_EVENTS_PATH,
    DBUS_SERVICE_NAME,
    KWIN_DETECTOR_PLUGIN_NAME,
    KWIN_ENFORCER_PLUGIN_NAME,
    KWIN_MINIMIZER_PLUGIN_NAME,
    SYSTEM_IMMUTABLE_APPS,
    SYSTEM_PROTECTED_WINDOW_TYPES,
    BlockAction,
    CompositorKind,
    WindowBlockEvent,
    WindowInfo,
    normalize_app_id,
)

logger = logging.getLogger(__name__)

KWIN_DBUS_SERVICE = "org.kde.KWin"
KWIN_SCRIPTING_PATH = "/Scripting"
KWIN_SCRIPTING_INTERFACE = "org.kde.kwin.Scripting"
KWIN_SCRIPT_INTERFACE = "org.kde.kwin.Script"

_TEMPLATE_PATH = Path(__file__).with_name("kwin_enforcer.js.tpl")
_DETECT_TIMEOUT_SECONDS = 3.0


def _atomic_write_private(path: Path, content: str) -> None:
    """Escribe un archivo de forma atómica con permisos 0600 dentro de su directorio padre."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.replace(tmp_path, path)


class _SentinelEventsInterface(ServiceInterface):
    """Interfaz D-Bus `/Events` expuesta por `sentineld` para recibir llamadas `callDBus` de KWin 6."""

    def __init__(self, adapter: KWin6Adapter) -> None:
        super().__init__(DBUS_EVENTS_INTERFACE)
        self._adapter = adapter

    @dbus_method()
    def NotifyBlocked(
        self,
        app_class: "s",
        desktop_file: "s",
        title: "s",
        action: "s",
        attempt_count: "i",
    ):
        try:
            parsed_action = BlockAction(str(action))
        except ValueError:
            parsed_action = BlockAction.MINIMIZED

        event = WindowBlockEvent(
            app_class=str(app_class),
            desktop_file=str(desktop_file),
            title=str(title),
            action=parsed_action,
            attempt_count=max(1, int(attempt_count)),
        )
        self._adapter._schedule_block_event(event)

    @dbus_method()
    def ReportDetectedWindow(self, payload_json: "s"):
        self._adapter._resolve_detected_window(str(payload_json))


class KWin6Adapter(CompositorAdapter):
    """Adaptador orientado a eventos para KWin 6 (KDE Plasma 6 Wayland) 100% asíncrono con `dbus_fast`."""

    def __init__(
        self,
        *,
        on_block: BlockEventCallback | None = None,
        work_dir: Path | None = None,
        bus: MessageBus | None = None,
    ) -> None:
        super().__init__(on_block=on_block)
        self._work_dir_override = work_dir
        self._bus: MessageBus | None = bus
        self._owns_bus = bus is None
        self._dbus_exported = False
        self._service_name_acquired = False
        self._events_interface: _SentinelEventsInterface | None = None
        self._enforcing = False
        self._enforcer_script_path: Path | None = None
        self._pending_detect_future: asyncio.Future[WindowInfo] | None = None
        self._background_tasks: set[asyncio.Task[Any]] = set()
        self._lifecycle_lock = asyncio.Lock()
        self._detect_lock = asyncio.Lock()

    @property
    def kind(self) -> CompositorKind:
        return CompositorKind.KWIN6

    @property
    def is_enforcing(self) -> bool:
        return self._enforcing

    def _get_work_dir(self) -> Path:
        if self._work_dir_override is not None:
            self._work_dir_override.mkdir(parents=True, exist_ok=True, mode=0o700)
            return self._work_dir_override
        return get_runtime_work_dir()

    @classmethod
    def render_enforcer_script(
        cls,
        allowed_apps: Sequence[str],
        *,
        exit_gate_only: bool = False,
        insistence_threshold: int = 3,
        insistence_window_sec: int = 20,
        dbus_service: str = DBUS_SERVICE_NAME,
    ) -> str:
        """Renderiza `kwin_enforcer.js.tpl` con la configuración activa para KWin 6."""
        if insistence_threshold < 1:
            raise ValueError("insistence_threshold debe ser >= 1.")
        if insistence_window_sec < 1:
            raise ValueError("insistence_window_sec debe ser >= 1.")

        try:
            template = (
                resources.files("sentinel.compositors")
                .joinpath("kwin_enforcer.js.tpl")
                .read_text(encoding="utf-8")
            )
        except Exception:
            template = _TEMPLATE_PATH.read_text(encoding="utf-8")

        normalized_allowed = sorted(
            {normalize_app_id(app) for app in allowed_apps if app and app.strip()}
        )
        immutable_apps = sorted(SYSTEM_IMMUTABLE_APPS)
        protected_types = list(SYSTEM_PROTECTED_WINDOW_TYPES)
        if "specialWindow" not in protected_types:
            protected_types.append("specialWindow")

        replacements = {
            "__ALLOWED_APPS_JSON__": json.dumps(normalized_allowed, ensure_ascii=False),
            "__IMMUTABLE_APPS_JSON__": json.dumps(immutable_apps, ensure_ascii=False),
            "__PROTECTED_TYPES_JSON__": json.dumps(protected_types, ensure_ascii=False),
            "__EXIT_GATE_ONLY_JSON__": json.dumps(bool(exit_gate_only)),
            "__INSISTENCE_THRESHOLD_JSON__": json.dumps(int(insistence_threshold)),
            "__INSISTENCE_WINDOW_MS_JSON__": json.dumps(int(insistence_window_sec) * 1000),
            "__DBUS_SERVICE_JSON__": json.dumps(str(dbus_service), ensure_ascii=False),
            "__DBUS_EVENTS_PATH_JSON__": json.dumps(DBUS_EVENTS_PATH, ensure_ascii=False),
            "__DBUS_EVENTS_INTERFACE_JSON__": json.dumps(DBUS_EVENTS_INTERFACE, ensure_ascii=False),
        }

        rendered = template
        for token, value in replacements.items():
            rendered = rendered.replace(token, value)

        return rendered

    @classmethod
    def render_detector_script(cls, target_bus_name: str) -> str:
        """Genera un script efímero de KWin 6 que reporta `workspace.activeWindow` vía `callDBus`."""
        protected_types = list(SYSTEM_PROTECTED_WINDOW_TYPES)
        if "specialWindow" not in protected_types:
            protected_types.append("specialWindow")

        return (
            "(function () {\n"
            '    "use strict";\n'
            f"    var TARGET_BUS = {json.dumps(str(target_bus_name), ensure_ascii=False)};\n"
            f"    var EVENTS_PATH = {json.dumps(DBUS_EVENTS_PATH, ensure_ascii=False)};\n"
            f"    var EVENTS_IFACE = {json.dumps(DBUS_EVENTS_INTERFACE, ensure_ascii=False)};\n"
            f"    var PROTECTED_TYPES = {json.dumps(protected_types, ensure_ascii=False)};\n"
            "    var win = workspace.activeWindow;\n"
            "    var payload = { found: false };\n"
            "    if (win && !win.deleted) {\n"
            "        var isSpecial = Boolean(win.specialWindow);\n"
            "        if (!isSpecial) {\n"
            "            for (var i = 0; i < PROTECTED_TYPES.length; i += 1) {\n"
            "                if (win[PROTECTED_TYPES[i]]) {\n"
            "                    isSpecial = true;\n"
            "                    break;\n"
            "                }\n"
            "            }\n"
            "        }\n"
            '        var wsName = "";\n'
            "        if (win.desktops && win.desktops.length > 0 && win.desktops[0]) {\n"
            '            wsName = win.desktops[0].name ? String(win.desktops[0].name) : "";\n'
            "        }\n"
            "        payload = {\n"
            "            found: true,\n"
            '            window_id: win.internalId ? String(win.internalId) : "",\n'
            '            app_class: win.resourceClass ? String(win.resourceClass) : "",\n'
            '            app_name: win.resourceName ? String(win.resourceName) : "",\n'
            '            desktop_file: win.desktopFileName ? String(win.desktopFileName) : "",\n'
            '            title: win.caption ? String(win.caption) : "",\n'
            '            pid: typeof win.pid === "number" ? win.pid : null,\n'
            "            workspace: wsName,\n"
            "            is_transient: Boolean(win.transient),\n"
            "            transient_for_id: (win.transientFor && win.transientFor.internalId) ? String(win.transientFor.internalId) : null,\n"
            "            is_special_system_window: isSpecial\n"
            "        };\n"
            "    }\n"
            '    callDBus(TARGET_BUS, EVENTS_PATH, EVENTS_IFACE, "ReportDetectedWindow", JSON.stringify(payload));\n'
            "})();\n"
        )

    def _schedule_block_event(self, event: WindowBlockEvent) -> None:
        """Agenda la ejecución asíncrona de `_emit_block_event` sin bloquear el despacho D-Bus."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            logger.warning("Evento NotifyBlocked recibido sin bucle asyncio activo: %s", event)
            return

        task = loop.create_task(self._emit_block_event(event))
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    def _resolve_detected_window(self, payload_json: str) -> None:
        """Resuelve el Future pendiente de `detect_active_window` con la respuesta de KWin."""
        fut = self._pending_detect_future
        if fut is None or fut.done():
            return

        try:
            raw = json.loads(payload_json)
        except json.JSONDecodeError as exc:
            fut.set_exception(CompositorError(f"JSON inválido recibido desde KWin detector: {exc}"))
            return

        if not isinstance(raw, dict) or not raw.get("found"):
            fut.set_exception(
                CompositorError("No se encontró ninguna ventana activa en KWin en este momento.")
            )
            return

        pid_raw = raw.get("pid")
        pid_val = int(pid_raw) if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) else None
        transient_for = raw.get("transient_for_id")

        info = WindowInfo(
            window_id=str(raw.get("window_id", "")),
            app_class=str(raw.get("app_class", "")),
            app_name=str(raw.get("app_name", "")),
            desktop_file=str(raw.get("desktop_file", "")),
            title=str(raw.get("title", "")),
            pid=pid_val,
            workspace=str(raw.get("workspace", "")),
            is_transient=bool(raw.get("is_transient", False)),
            transient_for_id=str(transient_for) if transient_for else None,
            is_special_system_window=bool(raw.get("is_special_system_window", False)),
            compositor=CompositorKind.KWIN6,
        )
        fut.set_result(info)

    async def initialize(self) -> None:
        """Conecta al Session Bus, exporta `/Events` y solicita `org.sentinel.Daemon` de forma tolerante."""
        if self._bus is None:
            self._bus = await MessageBus(bus_type=BusType.SESSION).connect()
            self._owns_bus = True

        if not self._dbus_exported:
            self._events_interface = _SentinelEventsInterface(self)
            self._bus.export(DBUS_EVENTS_PATH, self._events_interface)
            self._dbus_exported = True

        if not self._service_name_acquired:
            try:
                reply = await self._bus.request_name(DBUS_SERVICE_NAME, NameFlag.DO_NOT_QUEUE)
                if reply in {RequestNameReply.PRIMARY_OWNER, RequestNameReply.ALREADY_OWNER}:
                    self._service_name_acquired = True
                else:
                    logger.debug(
                        "Nombre D-Bus %s ya está ocupado (%s); se usará %s cuando aplique.",
                        DBUS_SERVICE_NAME,
                        reply,
                        self._bus.unique_name,
                    )
            except Exception as exc:
                logger.debug(
                    "No se pudo adquirir el nombre D-Bus %s (%s); continuando con %s.",
                    DBUS_SERVICE_NAME,
                    exc,
                    self._bus.unique_name,
                )

    async def shutdown(self) -> None:
        """Detiene el bloqueo (solo si este adaptador lo activó), limpia tareas y desconecta el bus D-Bus."""
        if self._enforcing:
            try:
                await self.stop_enforcement()
            except Exception:
                logger.exception("Error deteniendo enforcement de KWin 6 durante shutdown.")

        if self._background_tasks:
            pending = list(self._background_tasks)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            self._background_tasks.clear()

        if self._bus is not None:
            if self._dbus_exported and self._events_interface is not None:
                try:
                    self._bus.unexport(DBUS_EVENTS_PATH, self._events_interface)
                except Exception:
                    logger.debug("Error desexportando interfaz D-Bus %s.", DBUS_EVENTS_PATH)
                self._dbus_exported = False
                self._events_interface = None

            if self._owns_bus:
                try:
                    self._bus.disconnect()
                except Exception:
                    logger.debug("Error desconectando MessageBus de KWin 6.")
                self._bus = None
                self._service_name_acquired = False

    async def _dbus_call(
        self,
        bus: MessageBus,
        destination: str,
        path: str,
        interface: str,
        member: str,
        signature: str = "",
        body: list[Any] | None = None,
    ) -> list[Any]:
        msg = Message(
            destination=destination,
            path=path,
            interface=interface,
            member=member,
            signature=signature,
            body=body if body is not None else [],
        )
        reply = await bus.call(msg)
        if reply is None:
            raise CompositorError(
                f"Sin respuesta D-Bus desde {destination} {path} {interface}.{member}."
            )
        if reply.message_type == MessageType.ERROR:
            detail = ", ".join(str(x) for x in reply.body) if reply.body else str(reply.error_name)
            raise CompositorError(
                f"Error D-Bus en {destination} {path} {interface}.{member}: {detail}"
            )
        return list(reply.body)

    async def _is_script_loaded(self, bus: MessageBus, plugin_name: str) -> bool:
        body = await self._dbus_call(
            bus,
            KWIN_DBUS_SERVICE,
            KWIN_SCRIPTING_PATH,
            KWIN_SCRIPTING_INTERFACE,
            "isScriptLoaded",
            signature="s",
            body=[plugin_name],
        )
        return bool(body and body[0])

    async def _load_script(self, bus: MessageBus, script_path: Path, plugin_name: str) -> int:
        body = await self._dbus_call(
            bus,
            KWIN_DBUS_SERVICE,
            KWIN_SCRIPTING_PATH,
            KWIN_SCRIPTING_INTERFACE,
            "loadScript",
            signature="ss",
            body=[str(script_path), plugin_name],
        )
        if not body:
            raise CompositorError(f"KWin loadScript no devolvió script_id para {plugin_name}.")
        script_id = int(body[0])
        if script_id < 0:
            raise CompositorError(
                f"KWin rechazó la carga del script {plugin_name!r} (script_id={script_id})."
            )
        return script_id

    async def _run_script(self, bus: MessageBus, script_id: int) -> None:
        script_path = f"{KWIN_SCRIPTING_PATH}/Script{script_id}"
        await self._dbus_call(
            bus,
            KWIN_DBUS_SERVICE,
            script_path,
            KWIN_SCRIPT_INTERFACE,
            "run",
        )

    async def _unload_script(self, bus: MessageBus, plugin_name: str) -> bool:
        body = await self._dbus_call(
            bus,
            KWIN_DBUS_SERVICE,
            KWIN_SCRIPTING_PATH,
            KWIN_SCRIPTING_INTERFACE,
            "unloadScript",
            signature="s",
            body=[plugin_name],
        )
        return bool(body and body[0])

    async def check_available(self) -> tuple[bool, str]:
        """Verifica de forma no intrusiva si `org.kde.KWin /Scripting` responde en el Session Bus."""
        bus = self._bus
        ephemeral = False
        try:
            if bus is None:
                bus = await MessageBus(bus_type=BusType.SESSION).connect()
                ephemeral = True
            loaded = await self._is_script_loaded(bus, KWIN_ENFORCER_PLUGIN_NAME)
            state_note = "script enforcer cargado" if loaded else "listo para cargar scripts"
            return (True, f"KWin 6 disponible vía D-Bus ({KWIN_DBUS_SERVICE} {KWIN_SCRIPTING_PATH}; {state_note}).")
        except Exception as exc:
            return (False, f"KWin 6 no disponible en D-Bus ({KWIN_DBUS_SERVICE}): {exc}")
        finally:
            if ephemeral and bus is not None:
                try:
                    bus.disconnect()
                except Exception:
                    pass

    async def start_enforcement(
        self,
        allowed_apps: Sequence[str],
        *,
        exit_gate_only: bool = False,
        insistence_threshold: int = 3,
        insistence_window_sec: int = 20,
    ) -> None:
        """Renderiza, carga y ejecuta `sentinel_enforcer` únicamente en su propio `/Scripting/Script{id}`."""
        async with self._lifecycle_lock:
            await self.initialize()
            assert self._bus is not None

            target_service = (
                DBUS_SERVICE_NAME
                if self._service_name_acquired
                else (self._bus.unique_name or DBUS_SERVICE_NAME)
            )
            script_source = self.render_enforcer_script(
                allowed_apps,
                exit_gate_only=exit_gate_only,
                insistence_threshold=insistence_threshold,
                insistence_window_sec=insistence_window_sec,
                dbus_service=target_service,
            )

            script_path = self._get_work_dir() / "enforcer.js"
            _atomic_write_private(script_path, script_source)

            if await self._is_script_loaded(self._bus, KWIN_ENFORCER_PLUGIN_NAME):
                await self._unload_script(self._bus, KWIN_ENFORCER_PLUGIN_NAME)

            script_id = await self._load_script(self._bus, script_path, KWIN_ENFORCER_PLUGIN_NAME)
            await self._run_script(self._bus, script_id)

            self._enforcer_script_path = script_path
            self._enforcing = True

    async def stop_enforcement(self) -> None:
        """Descarga `sentinel_enforcer` de KWin 6 y elimina el script temporal."""
        async with self._lifecycle_lock:
            bus = self._bus
            ephemeral = False
            try:
                if bus is None:
                    bus = await MessageBus(bus_type=BusType.SESSION).connect()
                    ephemeral = True
                if await self._is_script_loaded(bus, KWIN_ENFORCER_PLUGIN_NAME):
                    await self._unload_script(bus, KWIN_ENFORCER_PLUGIN_NAME)
            except Exception as exc:
                logger.warning(
                    "No se pudo descargar el script %s de KWin: %s",
                    KWIN_ENFORCER_PLUGIN_NAME,
                    exc,
                )
            finally:
                if ephemeral and bus is not None:
                    try:
                        bus.disconnect()
                    except Exception:
                        pass

            if self._enforcer_script_path is not None:
                try:
                    self._enforcer_script_path.unlink(missing_ok=True)
                except OSError:
                    pass
                self._enforcer_script_path = None

            self._enforcing = False

    async def detect_active_window(self, delay_seconds: float = 3.0) -> WindowInfo:
        """Espera `delay_seconds`, inyecta `detector.js` con `bus.unique_name` y devuelve `WindowInfo`."""
        if delay_seconds > 0:
            await asyncio.sleep(delay_seconds)

        async with self._detect_lock:
            ephemeral_bus = self._bus is None
            await self.initialize()
            assert self._bus is not None

            target_bus_name = self._bus.unique_name or DBUS_SERVICE_NAME
            detector_script = self.render_detector_script(target_bus_name)
            detector_path = self._get_work_dir() / "detector.js"
            _atomic_write_private(detector_path, detector_script)

            loop = asyncio.get_running_loop()
            future: asyncio.Future[WindowInfo] = loop.create_future()
            self._pending_detect_future = future

            try:
                if await self._is_script_loaded(self._bus, KWIN_DETECTOR_PLUGIN_NAME):
                    await self._unload_script(self._bus, KWIN_DETECTOR_PLUGIN_NAME)

                script_id = await self._load_script(
                    self._bus, detector_path, KWIN_DETECTOR_PLUGIN_NAME
                )
                await self._run_script(self._bus, script_id)

                try:
                    return await asyncio.wait_for(future, timeout=_DETECT_TIMEOUT_SECONDS)
                except TimeoutError as exc:
                    raise CompositorError(
                        "Tiempo de espera agotado (3s) esperando respuesta de KWin para detectar la ventana activa."
                    ) from exc
            finally:
                self._pending_detect_future = None
                try:
                    if self._bus is not None and await self._is_script_loaded(
                        self._bus, KWIN_DETECTOR_PLUGIN_NAME
                    ):
                        await self._unload_script(self._bus, KWIN_DETECTOR_PLUGIN_NAME)
                except Exception:
                    logger.debug("No se pudo descargar %s tras detect_active_window.", KWIN_DETECTOR_PLUGIN_NAME)

                try:
                    detector_path.unlink(missing_ok=True)
                except OSError:
                    pass

                if ephemeral_bus and self._bus is not None:
                    if self._dbus_exported and self._events_interface is not None:
                        try:
                            self._bus.unexport(DBUS_EVENTS_PATH, self._events_interface)
                        except Exception:
                            pass
                        self._dbus_exported = False
                        self._events_interface = None
                    if self._owns_bus:
                        try:
                            self._bus.disconnect()
                        except Exception:
                            pass
                        self._bus = None
                        self._service_name_acquired = False

    @classmethod
    def render_minimizer_script(cls, window_id: str | None = None) -> str:
        """Genera un script efímero de KWin 6 para minimizar la ventana distractora (Strike 2+, D-12)."""
        protected_types = list(SYSTEM_PROTECTED_WINDOW_TYPES)
        if "specialWindow" not in protected_types:
            protected_types.append("specialWindow")
        immutable_apps = sorted(SYSTEM_IMMUTABLE_APPS)
        target_id_json = json.dumps(str(window_id or ""), ensure_ascii=False)

        return (
            "(function () {\n"
            '    "use strict";\n'
            f"    var TARGET_ID = {target_id_json};\n"
            f"    var IMMUTABLE = {json.dumps(immutable_apps, ensure_ascii=False)};\n"
            f"    var PROTECTED_TYPES = {json.dumps(protected_types, ensure_ascii=False)};\n"
            "    function norm(v) {\n"
            '        if (!v) { return ""; }\n'
            '        var t = String(v).trim().toLowerCase();\n'
            '        if (t.length >= 8 && t.slice(-8) === ".desktop") { t = t.slice(0, -8); }\n'
            "        return t;\n"
            "    }\n"
            "    function isProtected(w) {\n"
            "        if (!w || w.deleted || w.specialWindow) { return true; }\n"
            "        for (var i = 0; i < PROTECTED_TYPES.length; i += 1) {\n"
            "            if (w[PROTECTED_TYPES[i]]) { return true; }\n"
            "        }\n"
            "        var ids = [norm(w.resourceClass), norm(w.resourceName), norm(w.desktopFileName)];\n"
            "        for (var j = 0; j < ids.length; j += 1) {\n"
            "            if (ids[j] && IMMUTABLE.indexOf(ids[j]) !== -1) { return true; }\n"
            "        }\n"
            "        return false;\n"
            "    }\n"
            "    var target = null;\n"
            "    if (TARGET_ID) {\n"
            "        var all = workspace.windowList();\n"
            "        for (var k = 0; k < all.length; k += 1) {\n"
            "            if (all[k] && String(all[k].internalId) === TARGET_ID) {\n"
            "                target = all[k];\n"
            "                break;\n"
            "            }\n"
            "        }\n"
            "    } else {\n"
            "        target = workspace.activeWindow;\n"
            "    }\n"
            "    if (target && !isProtected(target) && !target.minimized) {\n"
            "        target.minimized = true;\n"
            "    }\n"
            "})();\n"
        )

    async def minimize_window(self, window_id: str | None = None) -> bool:
        """Minimiza de forma segura la ventana indicada (o la activa) en KWin 6 sin usar SIGKILL."""
        bus = self._bus
        ephemeral = False
        minimizer_path = self._get_work_dir() / "minimizer.js"
        try:
            if bus is None:
                bus = await MessageBus(bus_type=BusType.SESSION).connect()
                ephemeral = True
            _atomic_write_private(minimizer_path, self.render_minimizer_script(window_id))
            if await self._is_script_loaded(bus, KWIN_MINIMIZER_PLUGIN_NAME):
                await self._unload_script(bus, KWIN_MINIMIZER_PLUGIN_NAME)
            script_id = await self._load_script(bus, minimizer_path, KWIN_MINIMIZER_PLUGIN_NAME)
            await self._run_script(bus, script_id)
            return True
        except Exception as exc:
            logger.warning("No se pudo minimizar ventana distractora en KWin 6: %s", exc)
            return False
        finally:
            try:
                if bus is not None and await self._is_script_loaded(bus, KWIN_MINIMIZER_PLUGIN_NAME):
                    await self._unload_script(bus, KWIN_MINIMIZER_PLUGIN_NAME)
            except Exception:
                pass
            try:
                minimizer_path.unlink(missing_ok=True)
            except OSError:
                pass
            if ephemeral and bus is not None:
                try:
                    bus.disconnect()
                except Exception:
                    pass
