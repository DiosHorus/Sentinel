"""Almacenamiento seguro de la API Key de Gemini en KDE Wallet (`keyring`) con respaldo `secrets.env` (`0600`).

Cumple con PLAN.md §3.3 y DECISIONES.md D-11:
- Prioriza KDE Wallet / Secret Service a través de `keyring`.
- Como respaldo para sesiones TTY o sin backend keyring activo, guarda en `~/.config/sentinel/secrets.env`
  usando escritura atómica con permisos estrictos `0600`.
- En lectura, aborta inmediatamente con `InsecureSecretFileError` si `secrets.env` expone permisos de grupo
  u otros usuarios (`(st_mode & 0o077) != 0`).
"""

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path
from uuid import uuid4

import keyring
from keyring.errors import KeyringError, PasswordDeleteError

from sentinel.config import get_secrets_env_path

logger = logging.getLogger(__name__)

KEYRING_SERVICE = "sentinel"
KEYRING_ACCOUNT = "gemini_api_key"

_PRIMARY_ENV_KEY = "GEMINI_API_KEY"
_ENV_VAR_CANDIDATES: tuple[str, ...] = ("SENTINEL_GEMINI_API_KEY", "GEMINI_API_KEY")


class SecretStorageError(RuntimeError):
    """Error base al leer, escribir o eliminar secretos locales de `sentinel`."""


class InsecureSecretFileError(SecretStorageError):
    """Se lanza cuando `secrets.env` tiene permisos más permisivos que `0600` (`0o077`)."""


def mask_api_key(api_key: str) -> str:
    """Devuelve una representación enmascarada segura que nunca expone la clave completa."""
    cleaned = api_key.strip()
    if len(cleaned) < 8:
        return "****"
    return f"{cleaned[:4]}...****"


def _validate_secrets_file_permissions(path: Path) -> None:
    """Verifica permisos estrictos `0600`/`0400` en `secrets.env` (PLAN.md §3.3)."""
    try:
        st = os.stat(path)
    except OSError as exc:
        raise SecretStorageError(f"No se pudo inspeccionar {path}: {exc}") from exc

    if not stat.S_ISREG(st.st_mode):
        raise SecretStorageError(f"La ruta de secretos no es un archivo regular: {path}")

    mode = stat.S_IMODE(st.st_mode)
    if (st.st_mode & 0o077) != 0:
        raise InsecureSecretFileError(
            f"Permisos inseguros ({mode:04o}) en {path}: el archivo es accesible por grupo u otros "
            f"usuarios. Corrige los permisos con `chmod 600 {path}`."
        )


def _parse_secrets_env_text(content: str) -> str | None:
    """Extrae `GEMINI_API_KEY` (o `SENTINEL_GEMINI_API_KEY`) desde un archivo estilo `.env`."""
    parsed: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1].strip()
        if key and value:
            parsed[key] = value

    for candidate in (_PRIMARY_ENV_KEY, "SENTINEL_GEMINI_API_KEY"):
        if candidate in parsed and parsed[candidate]:
            return parsed[candidate]
    return None


def _read_key_from_secrets_env(path: Path) -> str | None:
    """Valida permisos de `secrets.env` y extrae la API key."""
    _validate_secrets_file_permissions(path)
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SecretStorageError(f"No se pudo leer {path}: {exc}") from exc
    return _parse_secrets_env_text(content)


def _write_secrets_env_atomic(path: Path, api_key: str) -> None:
    """Escribe `secrets.env` de forma atómica con permisos estrictos `0600` sin ventana TOCTOU."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SecretStorageError(f"No se pudo crear el directorio {path.parent}: {exc}") from exc

    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{uuid4().hex[:8]}.tmp"
    payload = f"{_PRIMARY_ENV_KEY}={api_key}\n".encode("utf-8")
    fd: int | None = None
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except OSError as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise SecretStorageError(f"Error al escribir {path} con permisos 0600: {exc}") from exc


def _try_keyring_get() -> str | None:
    """Consulta la clave en KDE Wallet / `keyring` capturando fallos de backend."""
    try:
        value = keyring.get_password(KEYRING_SERVICE, KEYRING_ACCOUNT)
    except (KeyringError, OSError, RuntimeError) as exc:
        logger.debug("Backend keyring no disponible al leer API key: %s", exc)
        return None
    if not value:
        return None
    cleaned = value.strip()
    return cleaned or None


def store_api_key(
    api_key: str,
    *,
    secrets_env_path: Path | None = None,
    prefer_keyring: bool = True,
) -> str:
    """Guarda la API key en KDE Wallet (`keyring`) o en `secrets.env` (`0600`) como respaldo.

    Returns:
        `"keyring"` si se guardó en el gestor de secretos del sistema, o `"secrets.env"` si se
        almacenó en el archivo de respaldo con permisos estrictos `0600`.
    """
    if not isinstance(api_key, str) or not api_key.strip():
        raise ValueError("La API key de Gemini no puede estar vacía.")
    cleaned = api_key.strip()
    if "\n" in cleaned or "\r" in cleaned:
        raise ValueError("La API key de Gemini no puede contener saltos de línea.")

    if prefer_keyring:
        try:
            keyring.set_password(KEYRING_SERVICE, KEYRING_ACCOUNT, cleaned)
            return "keyring"
        except (KeyringError, OSError, RuntimeError) as exc:
            logger.warning(
                "No se pudo guardar la API key en keyring (%s); usando respaldo secrets.env (0600).",
                exc,
            )

    target_path = secrets_env_path or get_secrets_env_path()
    _write_secrets_env_atomic(target_path, cleaned)
    return "secrets.env"


def load_api_key(
    *,
    secrets_env_path: Path | None = None,
    allow_env_var: bool = True,
) -> str | None:
    """Carga la API key en orden de prioridad: `keyring` -> `secrets.env` (`0600`) -> entorno.

    Raises:
        InsecureSecretFileError: Si `secrets.env` existe con permisos accesibles por grupo u otros.
    """
    key_from_keyring = _try_keyring_get()
    if key_from_keyring:
        return key_from_keyring

    env_path = secrets_env_path or get_secrets_env_path()
    if env_path.exists():
        key_from_file = _read_key_from_secrets_env(env_path)
        if key_from_file:
            return key_from_file

    if allow_env_var:
        for var_name in _ENV_VAR_CANDIDATES:
            raw = os.environ.get(var_name)
            if raw and raw.strip():
                return raw.strip()

    return None


def delete_api_key(*, secrets_env_path: Path | None = None) -> None:
    """Elimina la API key almacenada en `keyring` y/o en `secrets.env`."""
    try:
        keyring.delete_password(KEYRING_SERVICE, KEYRING_ACCOUNT)
    except (PasswordDeleteError, KeyringError, OSError, RuntimeError) as exc:
        logger.debug("No se eliminó clave de keyring (ausente o sin backend): %s", exc)

    env_path = secrets_env_path or get_secrets_env_path()
    if not env_path.exists():
        return

    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise SecretStorageError(f"No se pudo leer {env_path} para eliminar la clave: {exc}") from exc

    kept_lines: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("export "):
            stripped = stripped[len("export ") :].strip()
        key_name = stripped.split("=", 1)[0].strip() if "=" in stripped else ""
        if key_name in {_PRIMARY_ENV_KEY, "SENTINEL_GEMINI_API_KEY"}:
            continue
        kept_lines.append(line)

    has_meaningful_content = any(
        item.strip() and not item.strip().startswith("#") for item in kept_lines
    )
    if not has_meaningful_content:
        try:
            env_path.unlink(missing_ok=True)
        except OSError as exc:
            raise SecretStorageError(f"No se pudo eliminar {env_path}: {exc}") from exc
        return

    tmp_path = env_path.parent / f".{env_path.name}.{os.getpid()}.{uuid4().hex[:8]}.tmp"
    content = ("\n".join(kept_lines) + "\n").encode("utf-8")
    fd: int | None = None
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, 0o600)
        os.write(fd, content)
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp_path, env_path)
        os.chmod(env_path, 0o600)
    except OSError as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise SecretStorageError(f"No se pudo actualizar {env_path}: {exc}") from exc


def check_api_key_status(*, secrets_env_path: Path | None = None) -> tuple[bool, str]:
    """Comprueba el estado de la API key sin exponer nunca el valor completo.

    Si `secrets.env` existe con permisos inseguros, devuelve `(False, <detalle de seguridad>)`.
    """
    key_from_keyring = _try_keyring_get()
    if key_from_keyring:
        return (
            True,
            f"Configurada en KDE Wallet / keyring ({mask_api_key(key_from_keyring)})",
        )

    env_path = secrets_env_path or get_secrets_env_path()
    if env_path.exists():
        try:
            key_from_file = _read_key_from_secrets_env(env_path)
        except InsecureSecretFileError as exc:
            return (False, f"Error de seguridad: {exc}")
        except SecretStorageError as exc:
            return (False, f"Error al leer secrets.env: {exc}")

        if key_from_file:
            return (
                True,
                f"Configurada en secrets.env (0600) ({mask_api_key(key_from_file)})",
            )

    for var_name in _ENV_VAR_CANDIDATES:
        raw = os.environ.get(var_name)
        if raw and raw.strip():
            return (
                True,
                f"Configurada vía variable de entorno {var_name} ({mask_api_key(raw)})",
            )

    return (
        False,
        "No hay API key de Gemini configurada. Ejecuta `sentinel auth set-key`.",
    )
