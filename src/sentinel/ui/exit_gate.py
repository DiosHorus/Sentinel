"""Ventana modal PyQt6 para la Puerta de Salida (`sentinel-ui`, PLAN.md §4, §6.2, §6.3).

Características principales:
- Identidad Wayland fija (`applicationName="sentinel-ui"`, `desktopFileName="org.sentinel.ui"`)
  para que KWin 6 y Hyprland la reconozcan dentro de `SYSTEM_IMMUTABLE_APPS`.
- Modal siempre encima (`Qt.WindowType.WindowStaysOnTopHint | Qt.WindowType.Dialog`),
  bloqueando cierre por `X` o `Esc` mientras la sesión siga bloqueada.
- Comunicación IPC NDJSON sobre Unix Domain Socket 100% no bloqueante mediante `QThread`.
- Soporte completo para evaluación cruzada IA, Modo Reflexión Forzada (`max_ai_attempts`),
  Modo Validación Offline (`D-13`) y diálogo discreto de Emergencia (`D-16`).
"""

from __future__ import annotations

import argparse
import html
import json
import math
import socket
import sys
import weakref
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QObject, Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import QCloseEvent, QKeyEvent
from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from sentinel.config import get_socket_path, load_config
from sentinel.models import (
    ExitGateDecision,
    IPCAction,
    IPCRequest,
    IPCResponse,
    format_duration,
    is_substantive_third_attempt,
    validate_offline_explanation,
)

WAYLAND_APP_NAME = "sentinel-ui"
WAYLAND_DESKTOP_FILE_NAME = "org.sentinel.ui"


class IPCClientError(RuntimeError):
    """Error al comunicarse con `sentineld` por el Unix Domain Socket NDJSON."""


def configure_qt_application(app: QApplication) -> QApplication:
    """Fija la identidad Wayland requerida por KWin 6 / Hyprland (`SYSTEM_IMMUTABLE_APPS`)."""
    app.setApplicationName(WAYLAND_APP_NAME)
    app.setDesktopFileName(WAYLAND_DESKTOP_FILE_NAME)
    app.setApplicationDisplayName("Sentinel — Puerta de Salida")
    return app


def _send_ipc(
    action: IPCAction | str,
    params: dict[str, Any] | None = None,
    *,
    socket_path: Path | None = None,
    timeout: float = 25.0,
) -> IPCResponse:
    """Envía una petición NDJSON ligera a `sentineld` sobre `AF_UNIX`."""
    target_path = socket_path or get_socket_path()
    request = IPCRequest(action=str(action), params=params or {})
    payload = request.to_ndjson()

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(str(target_path))
            sock.sendall(payload)

            chunks: list[bytes] = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
                if b"\n" in data:
                    break
    except (FileNotFoundError, ConnectionRefusedError, PermissionError, OSError) as exc:
        raise IPCClientError(
            f"No se pudo conectar con sentineld en {target_path}: {exc}"
        ) from exc

    raw = b"".join(chunks)
    if not raw.strip():
        raise IPCClientError("sentineld cerró la conexión sin enviar respuesta.")

    first_line = raw.splitlines()[0]
    try:
        return IPCResponse.from_line(first_line)
    except (ValueError, json.JSONDecodeError) as exc:
        raise IPCClientError(f"Respuesta IPC inválida de sentineld: {exc}") from exc


class _IPCWorker(QThread):
    """Trabajador `QThread` que ejecuta peticiones IPC fuera del hilo gráfico de Qt."""

    finished_response = pyqtSignal(object)
    failed_error = pyqtSignal(str)

    def __init__(
        self,
        action: IPCAction | str,
        params: dict[str, Any] | None = None,
        *,
        socket_path: Path | None = None,
        timeout: float = 25.0,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._action = action
        self._params = dict(params or {})
        self._socket_path = socket_path
        self._timeout = float(timeout)

    def run(self) -> None:
        try:
            response = _send_ipc(
                self._action,
                self._params,
                socket_path=self._socket_path,
                timeout=self._timeout,
            )
        except Exception as exc:  # noqa: BLE001
            self.failed_error.emit(str(exc))
            return
        self.finished_response.emit(response)


_RUNNING_WORKERS: set[_IPCWorker] = set()


def _disconnect_worker_signals(worker: _IPCWorker) -> None:
    """Desconecta señales de respuesta/error de un `_IPCWorker` sin fallar si no hay receptores."""
    for sig in (worker.finished_response, worker.failed_error):
        try:
            sig.disconnect()
        except TypeError:
            pass


_DIALOG_STYLESHEET = """
QDialog {
    background-color: #161922;
    color: #e6ebf5;
    font-size: 13px;
}
QLabel#titleLabel {
    font-size: 20px;
    font-weight: 700;
    color: #f4f7ff;
}
QLabel#subtitleLabel {
    font-size: 12px;
    color: #9ba7be;
}
QLabel#sectionHeader {
    font-size: 13px;
    font-weight: 600;
    color: #cfd8eb;
}
QLabel#attemptLabel {
    font-size: 12px;
    font-weight: 600;
    color: #8ab4f8;
    padding: 3px 8px;
    border-radius: 6px;
    background-color: #20283a;
}
QFrame#summaryCard {
    background-color: #1e2330;
    border: 1px solid #2d3548;
    border-radius: 8px;
}
QFrame#offlinePanel {
    background-color: #182635;
    border: 1px solid #2b5b84;
    border-radius: 8px;
}
QFrame#forcePanel {
    background-color: #2c2118;
    border: 1px solid #8a5a2b;
    border-radius: 8px;
}
QFrame#fallbackPanel {
    background-color: #2a2118;
    border: 1px solid #8a5a2b;
    border-radius: 8px;
}
QTextBrowser, QPlainTextEdit, QLineEdit {
    background-color: #10131a;
    color: #edf2fc;
    border: 1px solid #30394d;
    border-radius: 6px;
    padding: 8px;
    selection-background-color: #3b6fd8;
}
QTextBrowser:focus, QPlainTextEdit:focus, QLineEdit:focus {
    border: 1px solid #5c8df6;
}
QPushButton {
    background-color: #273043;
    color: #e6ebf5;
    border: 1px solid #38445e;
    border-radius: 6px;
    padding: 8px 14px;
    font-weight: 600;
}
QPushButton:hover:enabled {
    background-color: #323e57;
}
QPushButton:disabled {
    background-color: #1c212c;
    color: #677288;
    border-color: #262d3d;
}
QPushButton#primaryButton {
    background-color: #2d66d6;
    color: #ffffff;
    border: 1px solid #447be8;
}
QPushButton#primaryButton:hover:enabled {
    background-color: #3a75e8;
}
QPushButton#offlineButton {
    background-color: #1f6f99;
    color: #ffffff;
    border: 1px solid #3187b5;
}
QPushButton#offlineButton:hover:enabled {
    background-color: #2784b5;
}
QPushButton#forceButton {
    background-color: #b5651d;
    color: #ffffff;
    border: 1px solid #cf7a2d;
}
QPushButton#forceButton:hover:enabled {
    background-color: #cc7424;
}
QPushButton#emergencyButton {
    background-color: transparent;
    color: #a89999;
    border: 1px solid #4d3538;
    font-weight: 500;
    padding: 6px 10px;
}
QPushButton#emergencyButton:hover:enabled {
    background-color: #3a1f24;
    color: #f3c4c8;
    border-color: #8f3b44;
}
QLabel#statusLabel {
    padding: 6px 10px;
    border-radius: 6px;
    background-color: #1b202c;
    color: #c7d2e6;
}
QLabel#counterLabel {
    font-size: 12px;
    color: #9ba7be;
}
"""


class EmergencyDialog(QDialog):
    """Diálogo discreto de Escape Hatch de Emergencia (D-16, PLAN.md §6.2)."""

    def __init__(
        self,
        *,
        socket_path: Path | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._socket_path = socket_path
        self._unlocked = False
        self._busy = False
        self._fallback_token: str | None = None
        self._fallback_reason: str = ""
        self._fallback_remaining_sec: int = 0
        self._active_workers: list[_IPCWorker] = []

        self.setWindowTitle("Sentinel — Salida de Emergencia")
        self.setWindowFlags(Qt.WindowType.WindowStaysOnTopHint | Qt.WindowType.Dialog)
        self.setModal(True)
        self.setMinimumSize(480, 280)
        self.setStyleSheet(_DIALOG_STYLESHEET)

        self._countdown_timer = QTimer(self)
        self._countdown_timer.setInterval(1000)
        self._countdown_timer.timeout.connect(self._on_countdown_tick)

        self._build_ui()
        self._update_controls()

    @property
    def is_unlocked(self) -> bool:
        """Indica si el flujo de emergencia desbloqueó efectivamente la sesión."""
        return self._unlocked

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        title = QLabel("Salida de Emergencia", self)
        title.setObjectName("titleLabel")
        root.addWidget(title)

        desc = QLabel(
            "Explica brevemente el motivo real de la emergencia. "
            "Si es una urgencia válida, la IA desbloqueará de inmediato; "
            "si no hay red o la API tarda más de 8s, se activará el respaldo local.",
            self,
        )
        desc.setWordWrap(True)
        desc.setObjectName("subtitleLabel")
        root.addWidget(desc)

        self.reason_input = QLineEdit(self)
        self.reason_input.setPlaceholderText(
            "Ej. Llamada urgente, imprevisto familiar/laboral o bloqueo técnico real..."
        )
        self.reason_input.textChanged.connect(self._update_controls)
        self.reason_input.returnPressed.connect(self._on_evaluate_clicked)
        root.addWidget(self.reason_input)

        action_row = QHBoxLayout()
        self.evaluate_button = QPushButton("Evaluar Emergencia", self)
        self.evaluate_button.setObjectName("primaryButton")
        self.evaluate_button.clicked.connect(self._on_evaluate_clicked)
        action_row.addWidget(self.evaluate_button)

        self.cancel_button = QPushButton("Cancelar", self)
        self.cancel_button.clicked.connect(self.reject)
        action_row.addWidget(self.cancel_button)
        root.addLayout(action_row)

        # Panel de respaldo Anti-Brick (espera de 30s + confirmación simple)
        self.fallback_panel = QFrame(self)
        self.fallback_panel.setObjectName("fallbackPanel")
        fallback_layout = QVBoxLayout(self.fallback_panel)
        fallback_layout.setContentsMargins(12, 10, 12, 10)
        fallback_layout.setSpacing(8)

        self.countdown_label = QLabel("Respaldo local activo.", self.fallback_panel)
        self.countdown_label.setWordWrap(True)
        fallback_layout.addWidget(self.countdown_label)

        self.confirm_button = QPushButton("Confirmar Desbloqueo", self.fallback_panel)
        self.confirm_button.setObjectName("forceButton")
        self.confirm_button.clicked.connect(self._on_confirm_clicked)
        fallback_layout.addWidget(self.confirm_button)

        self.fallback_panel.setVisible(False)
        root.addWidget(self.fallback_panel)

        self.status_label = QLabel("", self)
        self.status_label.setObjectName("statusLabel")
        self.status_label.setWordWrap(True)
        self.status_label.setVisible(False)
        root.addWidget(self.status_label)

        root.addStretch(1)

    def _set_status(self, text: str, *, is_error: bool = False) -> None:
        self.status_label.setText(text)
        self.status_label.setVisible(bool(text))
        if is_error:
            self.status_label.setStyleSheet(
                "QLabel#statusLabel { background-color: #3a1d22; color: #f7c5ca; "
                "border: 1px solid #8a3540; padding: 6px 10px; border-radius: 6px; }"
            )
        else:
            self.status_label.setStyleSheet("")

    def _update_controls(self) -> None:
        reason_ok = len(self.reason_input.text().strip()) >= 3
        self.reason_input.setEnabled(not self._busy)
        self.evaluate_button.setEnabled(reason_ok and not self._busy)
        self.cancel_button.setEnabled(not self._busy)
        can_confirm = (
            bool(self._fallback_token)
            and self._fallback_remaining_sec <= 0
            and not self._busy
        )
        self.confirm_button.setEnabled(can_confirm)

    def _start_worker(
        self,
        action: IPCAction,
        params: dict[str, Any],
        *,
        on_response: Any,
        on_error: Any,
        timeout: float = 15.0,
    ) -> None:
        self._busy = True
        self._update_controls()
        worker = _IPCWorker(
            action,
            params,
            socket_path=self._socket_path,
            timeout=timeout,
            parent=None,
        )
        _RUNNING_WORKERS.add(worker)
        self._active_workers.append(worker)
        owner_ref = weakref.ref(self)

        def _cleanup() -> None:
            _disconnect_worker_signals(worker)
            _RUNNING_WORKERS.discard(worker)
            owner = owner_ref()
            if owner is not None and worker in owner._active_workers:
                owner._active_workers.remove(worker)
            worker.deleteLater()

        worker.finished_response.connect(on_response)
        worker.failed_error.connect(on_error)
        worker.finished.connect(_cleanup)
        worker.start()

    def _on_evaluate_clicked(self) -> None:
        reason = self.reason_input.text().strip()
        if len(reason) < 3 or self._busy:
            return
        self._fallback_reason = reason
        self._set_status("Evaluando motivo de emergencia...")
        self._start_worker(
            IPCAction.EMERGENCY_EVALUATE,
            {"reason": reason},
            on_response=self.apply_evaluate_response,
            on_error=self._on_ipc_error,
            timeout=16.0,
        )

    def apply_evaluate_response(self, response: IPCResponse) -> None:
        """Aplica la respuesta IPC de `emergency_evaluate` sobre la interfaz del diálogo."""
        self._busy = False
        if not response.ok:
            message = response.error or str(response.data.get("message") or "Motivo rechazado.")
            if response.error_code == "REASON_REJECTED":
                self._set_status(f"Motivo rechazado: {message}", is_error=True)
            else:
                self._set_status(f"Error: {message}", is_error=True)
            self._update_controls()
            return

        data = response.data or {}
        if data.get("unlocked") is True:
            self._countdown_timer.stop()
            self._unlocked = True
            self._set_status(str(data.get("message") or "Emergencia aprobada. Desbloqueando..."))
            self._update_controls()
            self.accept()
            return

        if data.get("fallback_required") is True:
            self._fallback_token = (
                str(data["token"]) if data.get("token") is not None else self._fallback_token
            )
            if not self._fallback_reason:
                self._fallback_reason = self.reason_input.text().strip()
            raw_wait = data.get("fallback_wait_sec", 30)
            self._fallback_remaining_sec = max(0, int(math.ceil(float(raw_wait))))
            self.fallback_panel.setVisible(True)
            msg = str(
                data.get("message")
                or "Respaldo local activado: espera la cuenta regresiva y confirma el desbloqueo."
            )
            self._set_status(msg)
            self._refresh_countdown_text()
            if self._fallback_remaining_sec > 0:
                self._countdown_timer.start()
            else:
                self._countdown_timer.stop()
            self._update_controls()
            return

        self._set_status(
            str(data.get("message") or "No se aprobó el desbloqueo de emergencia."),
            is_error=True,
        )
        self._update_controls()

    def _refresh_countdown_text(self) -> None:
        if self._fallback_remaining_sec > 0:
            self.countdown_label.setText(
                f"Respaldo local (D-16): espera {format_duration(self._fallback_remaining_sec)} "
                "para habilitar la confirmación de desbloqueo."
            )
        else:
            self.countdown_label.setText(
                "Espera completada. Pulsa «Confirmar Desbloqueo» para abortar la sesión."
            )

    def _on_countdown_tick(self) -> None:
        if self._fallback_remaining_sec > 0:
            self._fallback_remaining_sec -= 1
        self._refresh_countdown_text()
        if self._fallback_remaining_sec <= 0:
            self._countdown_timer.stop()
        self._update_controls()

    def _on_confirm_clicked(self) -> None:
        if not self._fallback_token or self._fallback_remaining_sec > 0 or self._busy:
            return
        reason = self.reason_input.text().strip() or self._fallback_reason
        self._set_status("Confirmando desbloqueo de emergencia...")
        self._start_worker(
            IPCAction.EMERGENCY_CONFIRM,
            {
                "token": self._fallback_token,
                "reason": reason,
                "confirmed": True,
            },
            on_response=self.apply_confirm_response,
            on_error=self._on_ipc_error,
            timeout=12.0,
        )

    def apply_confirm_response(self, response: IPCResponse) -> None:
        """Aplica la respuesta IPC de `emergency_confirm`."""
        self._busy = False
        if not response.ok:
            if response.error_code == "WAIT_INCOMPLETE":
                raw_wait = response.data.get("remaining_wait_sec", 1)
                self._fallback_remaining_sec = max(1, int(math.ceil(float(raw_wait))))
                self.fallback_panel.setVisible(True)
                self._refresh_countdown_text()
                self._countdown_timer.start()
            elif response.error_code in {"TOKEN_EXPIRED", "INVALID_TOKEN"}:
                self._fallback_token = None
                self._fallback_remaining_sec = 0
                self._countdown_timer.stop()
                self.fallback_panel.setVisible(False)
            self._set_status(response.error or "No se pudo confirmar la emergencia.", is_error=True)
            self._update_controls()
            return

        data = response.data or {}
        if data.get("unlocked") is True:
            self._countdown_timer.stop()
            self._unlocked = True
            self.accept()
            return

        self._set_status("La emergencia fue cancelada o no pudo completarse.", is_error=True)
        self._update_controls()

    def _on_ipc_error(self, error_text: str) -> None:
        self._busy = False
        self._set_status(
            f"Error de comunicación con sentineld: {error_text}",
            is_error=True,
        )
        self._update_controls()

    def _detach_and_wait_workers(self) -> None:
        for worker in list(self._active_workers):
            _disconnect_worker_signals(worker)
            if worker.isRunning():
                worker.wait(500)
        self._active_workers.clear()

    def reject(self) -> None:
        if self._busy and not self._unlocked:
            self._set_status(
                "Espera a que finalice la consulta de emergencia en curso antes de cerrar."
            )
            return
        super().reject()

    def keyPressEvent(self, event: QKeyEvent | None) -> None:
        if (
            event is not None
            and event.key() == Qt.Key.Key_Escape
            and self._busy
            and not self._unlocked
        ):
            event.ignore()
            self._set_status(
                "Espera a que finalice la consulta de emergencia en curso antes de cerrar."
            )
            return
        super().keyPressEvent(event)

    def closeEvent(self, event: QCloseEvent | None) -> None:
        if self._busy and not self._unlocked:
            if event is not None:
                event.ignore()
            self._set_status(
                "Espera a que finalice la consulta de emergencia en curso antes de cerrar."
            )
            return
        self._countdown_timer.stop()
        self._detach_and_wait_workers()
        if event is not None:
            event.accept()

    def done(self, result: int) -> None:
        self._countdown_timer.stop()
        self._detach_and_wait_workers()
        super().done(result)


class ExitGateWindow(QDialog):
    """Ventana modal PyQt6 siempre encima para la Puerta de Salida (`sentinel-ui`)."""

    def __init__(
        self,
        *,
        socket_path: Path | None = None,
        auto_refresh: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        app = QApplication.instance()
        if isinstance(app, QApplication):
            configure_qt_application(app)

        super().__init__(parent)
        self._socket_path = socket_path
        self._unlocked = False
        self._busy = False

        # Valores por defecto alineados con `ExitGateConfig` (D-13)
        try:
            cfg = load_config().exit_gate
            self._max_ai_attempts = cfg.max_ai_attempts
            self._offline_min_chars = cfg.offline_min_chars
            self._offline_min_unique_words = cfg.offline_min_unique_words
            self._offline_cooldown_sec = cfg.offline_cooldown_sec
            self._max_attempts_cooldown_sec = cfg.max_attempts_cooldown_sec
        except Exception:  # noqa: BLE001
            self._max_ai_attempts = 3
            self._offline_min_chars = 250
            self._offline_min_unique_words = 25
            self._offline_cooldown_sec = 60
            self._max_attempts_cooldown_sec = 120

        self._attempts = 0
        self._conversation: list[dict[str, str]] = []
        self._offline_mode_active = False
        self._offline_token: str | None = None
        self._offline_remaining_sec = 0

        self._max_attempts_ready = False
        self._max_attempts_token: str | None = None
        self._force_remaining_sec = 0

        self._active_workers: list[_IPCWorker] = []

        self.setWindowTitle("Sentinel — Puerta de Salida")
        self.setWindowFlags(Qt.WindowType.WindowStaysOnTopHint | Qt.WindowType.Dialog)
        self.setModal(True)
        self.setMinimumSize(720, 620)
        self.setStyleSheet(_DIALOG_STYLESHEET)

        self._offline_timer = QTimer(self)
        self._offline_timer.setInterval(1000)
        self._offline_timer.timeout.connect(self._on_offline_tick)

        self._force_timer = QTimer(self)
        self._force_timer.setInterval(1000)
        self._force_timer.timeout.connect(self._on_force_tick)

        self._build_ui()
        self._update_validation_state()

        if auto_refresh:
            QTimer.singleShot(0, self.refresh_status)

    @property
    def is_unlocked(self) -> bool:
        """Indica si la sesión ya fue desbloqueada y la ventana puede cerrarse."""
        return self._unlocked

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(12)

        # Encabezado
        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)

        title = QLabel("Puerta de Salida — Validación de Sesión", self)
        title.setObjectName("titleLabel")
        title_box.addWidget(title)

        subtitle = QLabel(
            "El temporizador llegó a 00:00. Explica tu avance para desbloquear el equipo.",
            self,
        )
        subtitle.setObjectName("subtitleLabel")
        title_box.addWidget(subtitle)
        header_row.addLayout(title_box, 1)

        self.attempt_label = QLabel(f"Intento 0 / {self._max_ai_attempts}", self)
        self.attempt_label.setObjectName("attemptLabel")
        self.attempt_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        header_row.addWidget(self.attempt_label, 0, Qt.AlignmentFlag.AlignTop)
        root.addLayout(header_row)

        # Panel de Resumen de Sesión
        self.summary_panel = QFrame(self)
        self.summary_panel.setObjectName("summaryCard")
        summary_layout = QVBoxLayout(self.summary_panel)
        summary_layout.setContentsMargins(14, 10, 14, 10)
        summary_layout.setSpacing(4)

        summary_title = QLabel("Resumen de la Sesión", self.summary_panel)
        summary_title.setObjectName("sectionHeader")
        summary_layout.addWidget(summary_title)

        self.summary_label = QLabel(
            "Cargando resumen de sesión...",
            self.summary_panel,
        )
        self.summary_label.setWordWrap(True)
        self.summary_label.setTextFormat(Qt.TextFormat.RichText)
        summary_layout.addWidget(self.summary_label)
        root.addWidget(self.summary_panel)

        # Historial de Diálogo IA
        conv_header = QLabel("Diálogo con el Evaluador IA", self)
        conv_header.setObjectName("sectionHeader")
        root.addWidget(conv_header)

        self.conversation_view = QTextBrowser(self)
        self.conversation_view.setReadOnly(True)
        self.conversation_view.setOpenExternalLinks(False)
        self.conversation_view.setMinimumHeight(130)
        self.conversation_view.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Expanding,
        )
        self.conversation_view.setHtml(
            "<p style='color:#8c98b0;'>Aún no hay mensajes. Escribe tu explicación abajo "
            "y pulsa <b>Validar y Desbloquear</b>.</p>"
        )
        root.addWidget(self.conversation_view, 2)

        # Campo de Explicación Multilínea
        prompt_label = QLabel(
            "Explica con tus palabras qué hiciste, qué avanzaste o qué aprendiste durante esta sesión:",
            self,
        )
        prompt_label.setObjectName("sectionHeader")
        prompt_label.setWordWrap(True)
        root.addWidget(prompt_label)

        self.explanation_input = QPlainTextEdit(self)
        self.explanation_input.setPlaceholderText(
            "Explica con tus palabras qué hiciste, qué avanzaste o qué aprendiste durante esta sesión:"
        )
        self.explanation_input.setMinimumHeight(110)
        self.explanation_input.textChanged.connect(self._update_validation_state)
        root.addWidget(self.explanation_input, 2)

        counter_row = QHBoxLayout()
        self.counter_label = QLabel("0 caracteres · 0 palabras únicas", self)
        self.counter_label.setObjectName("counterLabel")
        counter_row.addWidget(self.counter_label, 1)

        self.submit_button = QPushButton("Validar y Desbloquear", self)
        self.submit_button.setObjectName("primaryButton")
        self.submit_button.clicked.connect(self._on_submit_clicked)
        counter_row.addWidget(self.submit_button)
        root.addLayout(counter_row)

        # Panel de Modo Reflexión Forzada (max_ai_attempts agotados, PLAN.md §4.3)
        self.force_panel = QFrame(self)
        self.force_panel.setObjectName("forcePanel")
        force_layout = QVBoxLayout(self.force_panel)
        force_layout.setContentsMargins(14, 10, 14, 10)
        force_layout.setSpacing(8)

        force_title = QLabel("Modo Reflexión Forzada (Límite de Intentos IA)", self.force_panel)
        force_title.setObjectName("sectionHeader")
        force_layout.addWidget(force_title)

        self.force_status_label = QLabel("", self.force_panel)
        self.force_status_label.setWordWrap(True)
        force_layout.addWidget(self.force_status_label)

        self.force_unlock_button = QPushButton(
            "Desbloquear por Reflexión Forzada",
            self.force_panel,
        )
        self.force_unlock_button.setObjectName("forceButton")
        self.force_unlock_button.clicked.connect(self._on_force_unlock_clicked)
        force_layout.addWidget(self.force_unlock_button)

        self.force_panel.setVisible(False)
        root.addWidget(self.force_panel)

        # Panel de Modo Validación Offline (D-13, PLAN.md §6.3)
        self.offline_panel = QFrame(self)
        self.offline_panel.setObjectName("offlinePanel")
        offline_layout = QVBoxLayout(self.offline_panel)
        offline_layout.setContentsMargins(14, 10, 14, 10)
        offline_layout.setSpacing(8)

        offline_title = QLabel("Modo Validación Offline (Respaldo Local)", self.offline_panel)
        offline_title.setObjectName("sectionHeader")
        offline_layout.addWidget(offline_title)

        self.offline_requirements_label = QLabel("", self.offline_panel)
        self.offline_requirements_label.setWordWrap(True)
        offline_layout.addWidget(self.offline_requirements_label)

        self.offline_countdown_label = QLabel("", self.offline_panel)
        self.offline_countdown_label.setWordWrap(True)
        offline_layout.addWidget(self.offline_countdown_label)

        self.offline_unlock_button = QPushButton(
            "Desbloquear (Modo Offline)",
            self.offline_panel,
        )
        self.offline_unlock_button.setObjectName("offlineButton")
        self.offline_unlock_button.clicked.connect(self._on_offline_unlock_clicked)
        offline_layout.addWidget(self.offline_unlock_button)

        self.offline_panel.setVisible(False)
        root.addWidget(self.offline_panel)

        # Banner de estado / errores / avisos de bloqueo
        self.status_label = QLabel("", self)
        self.status_label.setObjectName("statusLabel")
        self.status_label.setWordWrap(True)
        self.status_label.setVisible(False)
        root.addWidget(self.status_label)

        # Barra inferior discreta (Emergencia + Actualizar)
        footer_row = QHBoxLayout()
        self.emergency_button = QPushButton("Emergencia", self)
        self.emergency_button.setObjectName("emergencyButton")
        self.emergency_button.clicked.connect(self._open_emergency_dialog)
        footer_row.addWidget(self.emergency_button, 0, Qt.AlignmentFlag.AlignLeft)

        footer_row.addStretch(1)

        self.refresh_button = QPushButton("Actualizar estado", self)
        self.refresh_button.clicked.connect(self.refresh_status)
        footer_row.addWidget(self.refresh_button, 0, Qt.AlignmentFlag.AlignRight)
        root.addLayout(footer_row)

    # -----------------------------------------------------------------------
    # Bloqueo de cierre (X / Esc) mientras la sesión no esté desbloqueada
    # -----------------------------------------------------------------------

    def _notify_cannot_close(self) -> None:
        self._set_status(
            "No puedes cerrar esta ventana mientras la sesión siga bloqueada. "
            "Valida tu explicación para desbloquear o utiliza el botón «Emergencia».",
            level="warning",
        )

    def closeEvent(self, event: QCloseEvent | None) -> None:
        if not self._unlocked:
            if event is not None:
                event.ignore()
            self._notify_cannot_close()
            return
        self._stop_timers()
        self._detach_and_wait_workers()
        if event is not None:
            event.accept()

    def reject(self) -> None:
        if not self._unlocked:
            self._notify_cannot_close()
            return
        self._stop_timers()
        super().reject()

    def done(self, result: int) -> None:
        self._stop_timers()
        self._detach_and_wait_workers()
        super().done(result)

    def keyPressEvent(self, event: QKeyEvent | None) -> None:
        if (
            event is not None
            and event.key() == Qt.Key.Key_Escape
            and not self._unlocked
        ):
            event.ignore()
            self._notify_cannot_close()
            return
        super().keyPressEvent(event)

    def _stop_timers(self) -> None:
        self._offline_timer.stop()
        self._force_timer.stop()

    def _detach_and_wait_workers(self) -> None:
        for worker in list(self._active_workers):
            _disconnect_worker_signals(worker)
            if worker.isRunning():
                worker.wait(500)
        self._active_workers.clear()

    # -----------------------------------------------------------------------
    # Helpers de UI y renderizado
    # -----------------------------------------------------------------------

    def _set_status(self, message: str, *, level: str = "info") -> None:
        self.status_label.setText(message)
        self.status_label.setVisible(bool(message))
        if level == "error":
            self.status_label.setStyleSheet(
                "QLabel#statusLabel { background-color: #3a1d22; color: #f7c5ca; "
                "border: 1px solid #8a3540; padding: 6px 10px; border-radius: 6px; }"
            )
        elif level == "warning":
            self.status_label.setStyleSheet(
                "QLabel#statusLabel { background-color: #382a17; color: #f7deb3; "
                "border: 1px solid #966c2c; padding: 6px 10px; border-radius: 6px; }"
            )
        elif level == "success":
            self.status_label.setStyleSheet(
                "QLabel#statusLabel { background-color: #163325; color: #b9f0d0; "
                "border: 1px solid #2b7a52; padding: 6px 10px; border-radius: 6px; }"
            )
        else:
            self.status_label.setStyleSheet("")

    def _render_summary(self, summary: dict[str, Any], session: dict[str, Any]) -> None:
        profile = html.escape(
            str(summary.get("profile_name") or session.get("profile_name") or "—")
        )
        task = html.escape(
            str(
                summary.get("task_description")
                or session.get("task_description")
                or "(sin tarea declarada)"
            )
        )
        planned_formatted = summary.get("planned_formatted")
        if not planned_formatted:
            planned_sec = summary.get(
                "planned_duration_seconds",
                session.get("planned_duration_seconds", 0),
            )
            planned_formatted = format_duration(int(planned_sec or 0))
        planned_html = html.escape(str(planned_formatted))

        on_task = int(summary.get("on_task_count", 0))
        off_task = int(summary.get("off_task_count", 0))
        uncertain = int(summary.get("uncertain_count", 0))
        skipped = int(summary.get("skipped_offline_count", 0))
        strikes = int(summary.get("strikes", session.get("strikes", 0)))

        self.summary_label.setText(
            f"<b>Perfil:</b> {profile} &nbsp;|&nbsp; "
            f"<b>Duración cumplida:</b> {planned_html} &nbsp;|&nbsp; "
            f"<b>Strikes:</b> {strikes}<br>"
            f"<b>Meta declarada:</b> {task}<br>"
            f"<b>Chequeos IA:</b> ON_TASK: <b>{on_task}</b> · "
            f"OFF_TASK: <b>{off_task}</b> · "
            f"UNCERTAIN: <b>{uncertain}</b> · "
            f"SKIPPED_OFFLINE: <b>{skipped}</b>"
        )

    def _render_conversation(self, conversation: list[dict[str, Any]]) -> None:
        if not conversation:
            self.conversation_view.setHtml(
                "<p style='color:#8c98b0;'>Aún no hay intercambios registrados. "
                "Describe tu progreso abajo para iniciar la evaluación.</p>"
            )
            return

        blocks: list[str] = []
        for entry in conversation:
            role = str(entry.get("role", "")).strip().lower()
            content = html.escape(str(entry.get("content", "")).strip()).replace("\n", "<br>")
            if not content:
                continue
            if role == "user":
                blocks.append(
                    "<div style='margin-bottom:8px; padding:8px; "
                    "background-color:#1b2436; border-left:3px solid #4f86f7;'>"
                    "<b style='color:#8ab4f8;'>Tú:</b><br>"
                    f"{content}</div>"
                )
            else:
                blocks.append(
                    "<div style='margin-bottom:8px; padding:8px; "
                    "background-color:#221f30; border-left:3px solid #a78bfa;'>"
                    "<b style='color:#c4b5fd;'>Sentinel IA:</b><br>"
                    f"{content}</div>"
                )

        self.conversation_view.setHtml("".join(blocks))
        scrollbar = self.conversation_view.verticalScrollBar()
        if scrollbar is not None:
            scrollbar.setValue(scrollbar.maximum())

    def _update_attempt_label(self) -> None:
        self.attempt_label.setText(f"Intento {self._attempts} / {self._max_ai_attempts}")

    def _update_validation_state(self) -> None:
        text = self.explanation_input.toPlainText()
        offline_result = validate_offline_explanation(
            text,
            min_chars=self._offline_min_chars,
            min_unique_words=self._offline_min_unique_words,
        )
        third_result = is_substantive_third_attempt(text)

        self.counter_label.setText(
            f"{offline_result.char_count} caracteres · "
            f"{offline_result.unique_word_count} palabras únicas"
        )

        # Controles principales
        has_text = bool(text.strip())
        self.explanation_input.setEnabled(not self._busy and not self._unlocked)
        self.submit_button.setEnabled(
            has_text and not self._busy and not self._unlocked
        )
        self.emergency_button.setEnabled(not self._busy and not self._unlocked)
        self.refresh_button.setEnabled(not self._busy and not self._unlocked)

        # Panel Modo Validación Offline
        if self._offline_mode_active:
            status_mark = "Cumplido" if offline_result.valid else offline_result.reason
            self.offline_requirements_label.setText(
                f"Requisitos: >= {self._offline_min_chars} caracteres "
                f"(actual: {offline_result.char_count}) · "
                f">= {self._offline_min_unique_words} palabras únicas "
                f"(actual: {offline_result.unique_word_count}) · "
                f"Filtro anti-relleno: {status_mark}"
            )
            if self._offline_remaining_sec > 0:
                self.offline_countdown_label.setText(
                    f"Tiempo de reflexión restante: "
                    f"{format_duration(self._offline_remaining_sec)}"
                )
            else:
                self.offline_countdown_label.setText(
                    "Tiempo de reflexión completado (0s)."
                )
            self.offline_unlock_button.setEnabled(
                offline_result.valid
                and self._offline_remaining_sec <= 0
                and not self._busy
                and not self._unlocked
            )
        else:
            self.offline_unlock_button.setEnabled(False)

        # Panel Modo Reflexión Forzada
        if self._max_attempts_ready:
            coherence_text = (
                "Explicación coherente (>150 caracteres) verificada."
                if third_result.valid
                else third_result.reason
            )
            if self._force_remaining_sec > 0:
                wait_text = (
                    f"Cooldown restante: {format_duration(self._force_remaining_sec)}."
                )
            else:
                wait_text = "Cooldown completado (0s)."
            self.force_status_label.setText(f"{wait_text} {coherence_text}")
            self.force_unlock_button.setEnabled(
                third_result.valid
                and self._force_remaining_sec <= 0
                and not self._busy
                and not self._unlocked
            )
        else:
            self.force_unlock_button.setEnabled(False)

    # -----------------------------------------------------------------------
    # Aplicación de payloads IPC (públicos para inspección y tests headless)
    # -----------------------------------------------------------------------

    def apply_status_payload(self, data: dict[str, Any]) -> None:
        """Actualiza toda la ventana a partir del payload de `exit_gate_status`."""
        session = data.get("session") if isinstance(data.get("session"), dict) else {}
        summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
        self._render_summary(summary, session)

        if "max_ai_attempts" in data and data["max_ai_attempts"] is not None:
            self._max_ai_attempts = max(1, int(data["max_ai_attempts"]))
        if "attempts" in data and data["attempts"] is not None:
            self._attempts = max(0, int(data["attempts"]))
        self._update_attempt_label()

        conv = data.get("conversation")
        if isinstance(conv, list):
            self._conversation = [dict(item) for item in conv if isinstance(item, dict)]
            self._render_conversation(self._conversation)

        if "offline_min_chars" in data and data["offline_min_chars"] is not None:
            self._offline_min_chars = int(data["offline_min_chars"])
        if "offline_min_unique_words" in data and data["offline_min_unique_words"] is not None:
            self._offline_min_unique_words = int(data["offline_min_unique_words"])
        if "offline_cooldown_sec" in data and data["offline_cooldown_sec"] is not None:
            self._offline_cooldown_sec = max(0, int(data["offline_cooldown_sec"]))
        if "max_attempts_cooldown_sec" in data and data["max_attempts_cooldown_sec"] is not None:
            self._max_attempts_cooldown_sec = max(0, int(data["max_attempts_cooldown_sec"]))

        # Si ya no está bloqueada, permitir cierre limpio
        if data.get("locked") is False:
            self._unlocked = True
            self._stop_timers()
            self._set_status("La sesión ya está desbloqueada.", level="success")
            self._update_validation_state()
            self.accept()
            return

        # Modo Validación Offline
        offline_active = bool(data.get("offline_mode_active", False))
        if offline_active:
            raw_wait = data.get("offline_remaining_wait_sec", self._offline_cooldown_sec)
            token = data.get("offline_token") or data.get("token")
            self._activate_offline_mode(
                remaining_wait_sec=float(raw_wait or 0.0),
                token=str(token) if token else self._offline_token,
            )
        else:
            self._offline_mode_active = False
            self._offline_token = None
            self._offline_remaining_sec = 0
            self._offline_timer.stop()
            self.offline_panel.setVisible(False)

        # Modo Reflexión Forzada
        max_ready = bool(data.get("max_attempts_ready", False))
        if max_ready:
            raw_wait = data.get("max_attempts_remaining_wait_sec", self._max_attempts_cooldown_sec)
            token = data.get("max_attempts_token") or data.get("token")
            self._activate_force_mode(
                remaining_wait_sec=float(raw_wait or 0.0),
                token=str(token) if token else self._max_attempts_token,
            )
            self._prefill_force_explanation_if_needed()
        else:
            self._max_attempts_ready = False
            self._max_attempts_token = None
            self._force_remaining_sec = 0
            self._force_timer.stop()
            self.force_panel.setVisible(False)

        self._update_validation_state()

    def apply_submit_payload(self, data: dict[str, Any]) -> None:
        """Aplica el payload de respuesta de `exit_gate_submit`."""
        if "max_ai_attempts" in data and data["max_ai_attempts"] is not None:
            self._max_ai_attempts = max(1, int(data["max_ai_attempts"]))
        if "attempts" in data and data["attempts"] is not None:
            self._attempts = max(0, int(data["attempts"]))
        self._update_attempt_label()

        if "offline_min_chars" in data and data["offline_min_chars"] is not None:
            self._offline_min_chars = int(data["offline_min_chars"])
        if "offline_min_unique_words" in data and data["offline_min_unique_words"] is not None:
            self._offline_min_unique_words = int(data["offline_min_unique_words"])
        if "offline_cooldown_sec" in data and data["offline_cooldown_sec"] is not None:
            self._offline_cooldown_sec = max(0, int(data["offline_cooldown_sec"]))
        if "max_attempts_cooldown_sec" in data and data["max_attempts_cooldown_sec"] is not None:
            self._max_attempts_cooldown_sec = max(0, int(data["max_attempts_cooldown_sec"]))

        conv = data.get("conversation")
        if isinstance(conv, list):
            self._conversation = [dict(item) for item in conv if isinstance(item, dict)]
            self._render_conversation(self._conversation)

        decision = str(data.get("decision", "")).strip().upper()
        message = str(data.get("message", "")).strip()

        if data.get("unlocked") is True or decision == ExitGateDecision.APPROVE:
            self._unlocked = True
            self._stop_timers()
            self._set_status(
                message or "Explicación aprobada. Desbloqueando sesión...",
                level="success",
            )
            self._update_validation_state()
            self.accept()
            return

        if not self._conversation and message:
            self._conversation.append({"role": "assistant", "content": message})
            self._render_conversation(self._conversation)

        offline_active = bool(data.get("offline_mode_active", False)) or (
            decision == "OFFLINE_FALLBACK"
        )
        max_ready = bool(data.get("max_attempts_ready", False))

        if offline_active:
            raw_wait = data.get("offline_remaining_wait_sec", self._offline_cooldown_sec)
            token = data.get("offline_token") or data.get("token")
            self._activate_offline_mode(
                remaining_wait_sec=float(raw_wait or 0.0),
                token=str(token) if token else self._offline_token,
            )
            self._set_status(
                message or "Sin conexión o cuota de IA. Modo Validación Offline activado.",
                level="warning",
            )
        elif max_ready:
            raw_wait = data.get("max_attempts_remaining_wait_sec", self._max_attempts_cooldown_sec)
            token = data.get("max_attempts_token") or data.get("token")
            self._activate_force_mode(
                remaining_wait_sec=float(raw_wait or 0.0),
                token=str(token) if token else self._max_attempts_token,
            )
            self._prefill_force_explanation_if_needed()
            self._set_status(
                message
                or "Se alcanzó el límite de intentos IA. Reflexión Forzada disponible tras el cooldown.",
                level="warning",
            )
        else:
            contradiction = bool(data.get("contradiction_detected", False))
            self._set_status(
                message or "La IA solicitó una aclaración adicional.",
                level="warning" if contradiction else "info",
            )
            self.explanation_input.clear()
            self.explanation_input.setFocus()

        self._update_validation_state()

    def _activate_offline_mode(
        self,
        *,
        remaining_wait_sec: float,
        token: str | None,
    ) -> None:
        self._offline_mode_active = True
        if token:
            self._offline_token = token
        self._offline_remaining_sec = max(0, int(math.ceil(remaining_wait_sec)))
        self.offline_panel.setVisible(True)
        if self._offline_remaining_sec > 0:
            self._offline_timer.start()
        else:
            self._offline_timer.stop()

    def _activate_force_mode(
        self,
        *,
        remaining_wait_sec: float,
        token: str | None,
    ) -> None:
        self._max_attempts_ready = True
        if token:
            self._max_attempts_token = token
        self._force_remaining_sec = max(0, int(math.ceil(remaining_wait_sec)))
        self.force_panel.setVisible(True)
        if self._force_remaining_sec > 0:
            self._force_timer.start()
        else:
            self._force_timer.stop()

    def _combined_user_conversation_text(self) -> str:
        """Concatena los turnos `role == 'user'` del historial para Reflexión Forzada."""
        turns = [
            str(entry.get("content", "")).strip()
            for entry in self._conversation
            if str(entry.get("role", "")).strip().lower() == "user"
            and str(entry.get("content", "")).strip()
        ]
        return "\n\n".join(turns)

    def _prefill_force_explanation_if_needed(self) -> None:
        """Pre-rellena `explanation_input` con el acumulado multi-turno si el 3er turno es corto."""
        current = self.explanation_input.toPlainText().strip()
        if is_substantive_third_attempt(current).valid:
            return
        combined = self._combined_user_conversation_text()
        if not combined:
            return
        if current and current not in combined:
            candidate = f"{combined}\n\n{current}"
        else:
            candidate = combined
        if len(candidate) > len(current):
            self.explanation_input.setPlainText(candidate)

    # -----------------------------------------------------------------------
    # Temporizadores de cooldown (Offline y Reflexión Forzada)
    # -----------------------------------------------------------------------

    def _on_offline_tick(self) -> None:
        if self._offline_remaining_sec > 0:
            self._offline_remaining_sec -= 1
        if self._offline_remaining_sec <= 0:
            self._offline_timer.stop()
        self._update_validation_state()

    def _on_force_tick(self) -> None:
        if self._force_remaining_sec > 0:
            self._force_remaining_sec -= 1
        if self._force_remaining_sec <= 0:
            self._force_timer.stop()
        self._update_validation_state()

    # -----------------------------------------------------------------------
    # Acciones IPC asíncronas (QThread)
    # -----------------------------------------------------------------------

    def _start_worker(
        self,
        action: IPCAction,
        params: dict[str, Any] | None,
        *,
        on_response: Any,
        on_error: Any,
        timeout: float = 25.0,
    ) -> None:
        self._busy = True
        self._update_validation_state()
        worker = _IPCWorker(
            action,
            params,
            socket_path=self._socket_path,
            timeout=timeout,
            parent=None,
        )
        _RUNNING_WORKERS.add(worker)
        self._active_workers.append(worker)
        owner_ref = weakref.ref(self)

        def _cleanup() -> None:
            _disconnect_worker_signals(worker)
            _RUNNING_WORKERS.discard(worker)
            owner = owner_ref()
            if owner is not None and worker in owner._active_workers:
                owner._active_workers.remove(worker)
            worker.deleteLater()

        worker.finished_response.connect(on_response)
        worker.failed_error.connect(on_error)
        worker.finished.connect(_cleanup)
        worker.start()

    def refresh_status(self) -> None:
        """Consulta `exit_gate_status` al demonio sin bloquear el hilo de UI."""
        if self._busy or self._unlocked:
            return
        self._set_status("Consultando estado de la sesión...")
        self._start_worker(
            IPCAction.EXIT_GATE_STATUS,
            {},
            on_response=self._on_status_response,
            on_error=self._on_ipc_error,
            timeout=10.0,
        )

    def _on_status_response(self, response: IPCResponse) -> None:
        self._busy = False
        if not response.ok:
            self._set_status(
                response.error or "Error al consultar el estado de la Puerta de Salida.",
                level="error",
            )
            self._update_validation_state()
            return
        self._set_status("")
        self.apply_status_payload(response.data or {})

    def _on_submit_clicked(self) -> None:
        explanation = self.explanation_input.toPlainText().strip()
        if not explanation or self._busy or self._unlocked:
            return
        self._set_status("Evaluando tu explicación con la evidencia de la sesión...")
        self._start_worker(
            IPCAction.EXIT_GATE_SUBMIT,
            {"explanation": explanation},
            on_response=self._on_submit_response,
            on_error=self._on_ipc_error,
            timeout=30.0,
        )

    def _on_submit_response(self, response: IPCResponse) -> None:
        self._busy = False
        if not response.ok:
            if response.error_code == "NOT_LOCKED":
                self._unlocked = True
                self._stop_timers()
                self._set_status("La sesión ya no está bloqueada.", level="success")
                self._update_validation_state()
                self.accept()
                return
            self._set_status(
                response.error or "No se pudo validar la explicación.",
                level="error",
            )
            self._update_validation_state()
            return
        self.apply_submit_payload(response.data or {})

    def _on_offline_unlock_clicked(self) -> None:
        explanation = self.explanation_input.toPlainText().strip()
        if (
            not self._offline_mode_active
            or self._offline_remaining_sec > 0
            or self._busy
            or self._unlocked
        ):
            return
        check = validate_offline_explanation(
            explanation,
            min_chars=self._offline_min_chars,
            min_unique_words=self._offline_min_unique_words,
        )
        if not check.valid:
            self._set_status(check.reason, level="warning")
            self._update_validation_state()
            return

        self._set_status("Desbloqueando en Modo Offline...")
        self._start_worker(
            IPCAction.EXIT_GATE_OFFLINE_UNLOCK,
            {
                "explanation": explanation,
                "token": self._offline_token or "",
            },
            on_response=self._on_unlock_response,
            on_error=self._on_ipc_error,
            timeout=12.0,
        )

    def _on_force_unlock_clicked(self) -> None:
        explanation = self.explanation_input.toPlainText().strip()
        if (
            not self._max_attempts_ready
            or self._force_remaining_sec > 0
            or self._busy
            or self._unlocked
        ):
            return
        check = is_substantive_third_attempt(explanation)
        if not check.valid:
            self._set_status(check.reason, level="warning")
            self._update_validation_state()
            return

        self._set_status("Completando desbloqueo por Reflexión Forzada...")
        self._start_worker(
            IPCAction.EXIT_GATE_FORCE_UNLOCK,
            {
                "explanation": explanation,
                "token": self._max_attempts_token or "",
            },
            on_response=self._on_unlock_response,
            on_error=self._on_ipc_error,
            timeout=12.0,
        )

    def _on_unlock_response(self, response: IPCResponse) -> None:
        self._busy = False
        if not response.ok:
            if response.error_code == "NOT_LOCKED":
                self._unlocked = True
                self._stop_timers()
                self.accept()
                return
            if response.error_code in {"TOKEN_EXPIRED", "INVALID_TOKEN"}:
                self._offline_token = None
                self._max_attempts_token = None
                self._set_status(
                    response.error
                    or "El token de desbloqueo expiró o es inválido. Actualizando estado...",
                    level="warning",
                )
                self._update_validation_state()
                self.refresh_status()
                return
            if response.error_code == "WAIT_INCOMPLETE":
                raw_wait = response.data.get("remaining_wait_sec", 1)
                wait_sec = max(1, int(math.ceil(float(raw_wait))))
                if self._offline_mode_active:
                    self._offline_remaining_sec = wait_sec
                    self._offline_timer.start()
                if self._max_attempts_ready:
                    self._force_remaining_sec = wait_sec
                    self._force_timer.start()
            self._set_status(
                response.error or "No se pudo completar el desbloqueo.",
                level="error",
            )
            self._update_validation_state()
            return

        data = response.data or {}
        if data.get("unlocked") is True:
            self._unlocked = True
            self._stop_timers()
            self._set_status("Sesión desbloqueada correctamente.", level="success")
            self._update_validation_state()
            self.accept()
            return

        self._set_status("Respuesta inesperada al desbloquear.", level="error")
        self._update_validation_state()

    def _on_ipc_error(self, error_text: str) -> None:
        self._busy = False
        self._set_status(
            f"Error de conexión con sentineld: {error_text}. "
            "Puedes reintentar o usar «sentinel unlock --cli» en terminal.",
            level="error",
        )
        self._update_validation_state()

    def _open_emergency_dialog(self) -> None:
        if self._busy or self._unlocked:
            return
        dialog = EmergencyDialog(socket_path=self._socket_path, parent=self)
        result = dialog.exec()
        if result == int(QDialog.DialogCode.Accepted) and dialog.is_unlocked:
            self._unlocked = True
            self._stop_timers()
            self._set_status("Sesión abortada por emergencia.", level="success")
            self._update_validation_state()
            self.accept()


def launch_exit_gate_ui(
    *,
    socket_path: Path | None = None,
    argv: list[str] | None = None,
) -> int:
    """Inicializa `QApplication` con identidad Wayland y ejecuta `ExitGateWindow`."""
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        app = existing
    else:
        qt_argv = list(argv) if argv is not None else [WAYLAND_APP_NAME]
        app = QApplication(qt_argv)
    configure_qt_application(app)

    window = ExitGateWindow(socket_path=socket_path, auto_refresh=True)
    result = window.exec()
    if window.is_unlocked or result == int(QDialog.DialogCode.Accepted):
        return 0
    return 1


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=WAYLAND_APP_NAME,
        description="Interfaz modal PyQt6 de la Puerta de Salida de Sentinel.",
    )
    parser.add_argument(
        "--socket",
        type=Path,
        default=None,
        help="Ruta opcional al Unix Domain Socket de sentineld.",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """Entrypoint de consola `sentinel-ui`."""
    parser = _build_arg_parser()
    args, remaining = parser.parse_known_args(argv)
    qt_argv = [WAYLAND_APP_NAME, *remaining]
    exit_code = launch_exit_gate_ui(socket_path=args.socket, argv=qt_argv)
    raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
