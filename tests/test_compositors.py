"""Pruebas unitarias y asíncronas para `sentinel.compositors` (KWin 6 y Hyprland)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from sentinel.compositors import (
    HyprlandAdapter,
    KWin6Adapter,
    NullCompositorAdapter,
    create_compositor_adapter,
    detect_compositor,
)
from sentinel.models import (
    DBUS_SERVICE_NAME,
    HYPRLAND_QUARANTINE_WORKSPACE,
    SYSTEM_IMMUTABLE_APPS,
    BlockAction,
    CompositorKind,
    WindowBlockEvent,
)


# ---------------------------------------------------------------------------
# Detección de compositor y fábrica
# ---------------------------------------------------------------------------


def test_detect_compositor_kde_hyprland_and_unknown() -> None:
    assert detect_compositor({"XDG_CURRENT_DESKTOP": "KDE"}) == CompositorKind.KWIN6
    assert (
        detect_compositor({"XDG_SESSION_DESKTOP": "plasma", "KDE_FULL_SESSION": "true"})
        == CompositorKind.KWIN6
    )
    assert (
        detect_compositor({"HYPRLAND_INSTANCE_SIGNATURE": "abc123_1700000"})
        == CompositorKind.HYPRLAND
    )
    assert (
        detect_compositor(
            {
                "HYPRLAND_INSTANCE_SIGNATURE": "abc123_1700000",
                "XDG_CURRENT_DESKTOP": "Hyprland",
            }
        )
        == CompositorKind.HYPRLAND
    )
    assert detect_compositor({}) == CompositorKind.UNKNOWN
    assert detect_compositor({"XDG_CURRENT_DESKTOP": "GNOME"}) == CompositorKind.UNKNOWN


def test_create_compositor_adapter_factory() -> None:
    assert isinstance(create_compositor_adapter(CompositorKind.KWIN6), KWin6Adapter)
    assert isinstance(create_compositor_adapter(CompositorKind.HYPRLAND), HyprlandAdapter)
    assert isinstance(
        create_compositor_adapter(CompositorKind.UNKNOWN), NullCompositorAdapter
    )


# ---------------------------------------------------------------------------
# Auditoría estática del script JS de KWin 6 (D-05, D-06)
# ---------------------------------------------------------------------------


def test_kwin6_render_enforcer_script_static_audit() -> None:
    script = KWin6Adapter.render_enforcer_script(
        ["code", "app.zen_browser.zen", "org.kde.konsole"],
        exit_gate_only=False,
        insistence_threshold=3,
        insistence_window_sec=20,
        dbus_service=DBUS_SERVICE_NAME,
    )

    # API oficial de KWin 6 obligatoria
    for required_symbol in (
        "workspace.windowList",
        "workspace.windowActivated",
        "workspace.windowAdded",
        "callDBus",
        "transientFor",
        "window.minimized",
        "window.closeWindow",
        DBUS_SERVICE_NAME,
    ):
        assert required_symbol in script, f"Falta símbolo KWin 6 obligatorio: {required_symbol}"

    # Apps permitidas del perfil incluidas
    assert "code" in script
    assert "app.zen_browser.zen" in script

    # Lista Blanca Inmutable de Sistema presente en el script
    for immutable in (
        "plasmashell",
        "org.kde.polkit-kde-authentication-agent-1",
        "xdg-desktop-portal-kde",
        "kwalletd6",
        "sentinel-ui",
        "org.kde.spectacle",
        "spectacle",
        "org.kde.systemsettings",
        "systemsettings",
        "slurp",
        "swappy",
    ):
        assert immutable in SYSTEM_IMMUTABLE_APPS
        assert immutable in script, f"Falta app inmutable de sistema en JS: {immutable}"

    # Prohibido usar API obsoleta de KWin 5
    for forbidden_kwin5 in (
        "clientList",
        "activeClient",
        "clientActivated",
        "clientAdded",
    ):
        assert forbidden_kwin5 not in script, f"Símbolo KWin 5 prohibido encontrado: {forbidden_kwin5}"

    # Prohibido matar procesos con SIGKILL / kill -9 (D-06)
    for forbidden_kill in ("SIGKILL", "kill -9", "killall"):
        assert forbidden_kill not in script


def test_kwin6_render_enforcer_script_exit_gate_only() -> None:
    script = KWin6Adapter.render_enforcer_script(
        ["code"],
        exit_gate_only=True,
        insistence_threshold=3,
        insistence_window_sec=20,
    )
    assert "true" in script.lower()
    assert "sentinel-ui" in script


@pytest.mark.asyncio
async def test_kwin6_events_interface_introspect_and_shutdown_preserves_enforcer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sentinel.compositors.kwin6 import _SentinelEventsInterface

    class _FakeBus:
        def __init__(self) -> None:
            self.calls: list[Any] = []
            self.unexported: list[str] = []
            self.disconnected = False

        async def call(self, msg: Any) -> Any:
            self.calls.append(msg)
            raise AssertionError("No debería enviarse ninguna llamada D-Bus en shutdown pasivo.")

        def unexport(self, path: str, iface: Any = None) -> None:
            self.unexported.append(path)

        def disconnect(self) -> None:
            self.disconnected = True

    fake_bus = _FakeBus()
    adapter = KWin6Adapter(bus=fake_bus)  # type: ignore[arg-type]

    # Verifica instanciación e introspección D-Bus en dbus-fast sin errores de firma
    iface = _SentinelEventsInterface(adapter)
    introspection = iface.introspect()
    method_names = {m.name for m in introspection.methods}
    assert "NotifyBlocked" in method_names
    assert "ReportDetectedWindow" in method_names

    # shutdown() con is_enforcing == False NO debe llamar a stop_enforcement() ni descargar sentinel_enforcer
    stop_called = False

    async def fake_stop_enforcement() -> None:
        nonlocal stop_called
        stop_called = True

    monkeypatch.setattr(adapter, "stop_enforcement", fake_stop_enforcement)
    assert adapter.is_enforcing is False
    await adapter.shutdown()
    assert stop_called is False
    assert fake_bus.calls == []


# ---------------------------------------------------------------------------
# Mock asíncrono de sockets IPC de Hyprland (.socket.sock y .socket2.sock)
# ---------------------------------------------------------------------------


class MockHyprlandIPC:
    """Servidor Unix mockeado que simula `.socket.sock` y `.socket2.sock` de Hyprland."""

    def __init__(self, tmp_path: Path) -> None:
        self.control_socket = tmp_path / ".socket.sock"
        self.event_socket = tmp_path / ".socket2.sock"
        self.commands: list[str] = []
        self.clients: dict[str, dict[str, Any]] = {}
        self.active_address: str | None = None
        self._control_server: asyncio.AbstractServer | None = None
        self._event_server: asyncio.AbstractServer | None = None
        self._event_writers: list[asyncio.StreamWriter] = []
        self.event_client_connected = asyncio.Event()

    def add_client(
        self,
        address: str,
        app_class: str,
        title: str,
        workspace: int = 1,
        pid: int = 1000,
    ) -> dict[str, Any]:
        addr = address if address.startswith("0x") else f"0x{address}"
        client = {
            "address": addr,
            "mapped": True,
            "hidden": False,
            "at": [0, 0],
            "size": [1280, 720],
            "workspace": {"id": workspace, "name": str(workspace)},
            "floating": False,
            "monitor": 0,
            "class": app_class,
            "initialClass": app_class,
            "title": title,
            "initialTitle": title,
            "pid": pid,
            "xwayland": False,
            "pinned": False,
            "fullscreen": 0,
            "focusHistoryID": 0,
        }
        self.clients[addr] = client
        return client

    async def start(self) -> None:
        self._control_server = await asyncio.start_unix_server(
            self._handle_control, path=str(self.control_socket)
        )
        self._event_server = await asyncio.start_unix_server(
            self._handle_event_client, path=str(self.event_socket)
        )

    async def stop(self) -> None:
        for writer in list(self._event_writers):
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        self._event_writers.clear()
        for srv in (self._control_server, self._event_server):
            if srv is not None:
                srv.close()
                await srv.wait_closed()

    async def emit_event(self, event_line: str) -> None:
        payload = (event_line.rstrip("\n") + "\n").encode("utf-8")
        for writer in list(self._event_writers):
            writer.write(payload)
            await writer.drain()

    async def _handle_event_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self._event_writers.append(writer)
        self.event_client_connected.set()
        try:
            await reader.read()
        except asyncio.CancelledError:
            pass
        finally:
            if writer in self._event_writers:
                self._event_writers.remove(writer)

    async def _handle_control(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw = await reader.read(65536)
            cmd = raw.decode("utf-8", errors="replace").strip()
            self.commands.append(cmd)

            if cmd == "j/clients":
                response = json.dumps(list(self.clients.values())).encode("utf-8")
            elif cmd == "j/activewindow":
                active = (
                    self.clients.get(self.active_address, {})
                    if self.active_address
                    else {}
                )
                response = json.dumps(active).encode("utf-8")
            elif cmd == "j/version":
                response = json.dumps({"branch": "main", "commit": "mock"}).encode("utf-8")
            elif cmd.startswith("dispatch movetoworkspacesilent "):
                arg = cmd[len("dispatch movetoworkspacesilent ") :]
                if "," in arg:
                    ws_target, addr_spec = arg.split(",", 1)
                    addr = addr_spec.replace("address:", "").strip()
                    if addr in self.clients:
                        ws_clean = ws_target.strip()
                        ws_id = int(ws_clean) if ws_clean.isdigit() else -99
                        self.clients[addr]["workspace"] = {"id": ws_id, "name": ws_clean}
                response = b"ok"
            else:
                response = b"ok"

            writer.write(response)
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def _wait_until(predicate: Any, timeout: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("Tiempo agotado esperando condición asíncrona en HyprlandAdapter.")


@pytest.mark.asyncio
async def test_hyprland_quarantine_immutable_insistence_and_restore(tmp_path: Path) -> None:
    mock_hypr = MockHyprlandIPC(tmp_path)
    mock_hypr.add_client("0x100", "code", "main.py - VS Code", workspace=1, pid=101)
    mock_hypr.add_client("0x101", "waybar", "waybar", workspace=1, pid=102)
    mock_hypr.active_address = "0x100"
    await mock_hypr.start()

    events: list[WindowBlockEvent] = []

    def on_block(ev: WindowBlockEvent) -> None:
        events.append(ev)

    adapter = HyprlandAdapter(
        on_block=on_block,
        control_socket_path=mock_hypr.control_socket,
        event_socket_path=mock_hypr.event_socket,
    )

    try:
        available, _ = await adapter.check_available()
        assert available is True

        # Probar detect_active_window
        detected = await adapter.detect_active_window(delay_seconds=0.0)
        assert detected.app_class == "code"
        assert detected.compositor == CompositorKind.HYPRLAND

        # Iniciar enforcement
        await adapter.start_enforcement(
            ["code"],
            insistence_threshold=3,
            insistence_window_sec=20,
        )
        assert adapter.is_enforcing is True
        await asyncio.wait_for(mock_hypr.event_client_connected.wait(), timeout=2.0)

        # Ni code ni waybar (app inmutable) deben haber sido bloqueados
        assert not any("0x100" in c and "movetoworkspacesilent" in c for c in mock_hypr.commands)
        assert not any("0x101" in c and "movetoworkspacesilent" in c for c in mock_hypr.commands)

        # 1) App inmutable nueva (hyprpolkitagent) -> permitida siempre
        mock_hypr.add_client("0x102", "hyprpolkitagent", "Autenticación", workspace=1, pid=103)
        await mock_hypr.emit_event("openwindow>>102,1,hyprpolkitagent,Autenticación")
        await asyncio.sleep(0.08)
        assert not any("0x102" in c and "movetoworkspacesilent" in c for c in mock_hypr.commands)
        assert events == []

        # 2) App prohibida (discord) -> intento 1 -> cuarentena en special:sentinel_quarantine
        mock_hypr.add_client("0x200", "discord", "Discord", workspace=1, pid=200)
        await mock_hypr.emit_event("openwindow>>200,1,discord,Discord")
        await _wait_until(lambda: len(events) >= 1)
        assert events[0].action == BlockAction.QUARANTINED
        assert any(
            "movetoworkspacesilent" in cmd
            and HYPRLAND_QUARANTINE_WORKSPACE in cmd
            and "0x200" in cmd
            for cmd in mock_hypr.commands
        )

        # 3) Intento 2 con discord en <20s (superando el debounce de dedup de 0.25s) -> sigue cuarentena
        await asyncio.sleep(0.3)
        mock_hypr.clients["0x200"]["workspace"] = {"id": 1, "name": "1"}
        await mock_hypr.emit_event("activewindowv2>>200")
        await _wait_until(lambda: len(events) >= 2)
        assert events[1].action == BlockAction.QUARANTINED
        assert not any("closewindow" in cmd and "0x200" in cmd for cmd in mock_hypr.commands)

        # 4) Intento 3 con discord en <20s -> cierre limpio (closewindow, jamás SIGKILL)
        await asyncio.sleep(0.3)
        mock_hypr.clients["0x200"]["workspace"] = {"id": 1, "name": "1"}
        await mock_hypr.emit_event("activewindowv2>>200")
        await _wait_until(lambda: len(events) >= 3)
        assert events[2].action == BlockAction.CLOSED_INSISTENCE
        assert any("closewindow" in cmd and "0x200" in cmd for cmd in mock_hypr.commands)

        # 5) Otra app prohibida (steam en workspace 2) queda en cuarentena para probar restauración
        mock_hypr.add_client("0x400", "steam", "Steam", workspace=2, pid=400)
        await mock_hypr.emit_event("openwindow>>400,2,steam,Steam")
        await _wait_until(
            lambda: any(
                HYPRLAND_QUARANTINE_WORKSPACE in cmd and "0x400" in cmd
                for cmd in mock_hypr.commands
            )
        )

        # 6) Detener enforcement -> restaura steam a su workspace original (2)
        cmd_count_before_stop = len(mock_hypr.commands)
        await adapter.stop_enforcement()
        assert adapter.is_enforcing is False
        restore_cmds = mock_hypr.commands[cmd_count_before_stop:]
        assert any(
            "movetoworkspacesilent" in cmd
            and "0x400" in cmd
            and HYPRLAND_QUARANTINE_WORKSPACE not in cmd
            and "2" in cmd
            for cmd in restore_cmds
        )
    finally:
        await adapter.shutdown()
        await mock_hypr.stop()
