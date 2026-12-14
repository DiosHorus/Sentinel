"""Carga, validación y resolución de rutas XDG para `config.toml` (D-04, D-11, D-15, D-16)."""

from __future__ import annotations

import os
import shutil
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentinel.models import TimerMode, parse_duration


class ConfigError(ValueError):
    """Error de sintaxis o validación semántica en `config.toml`."""


# ---------------------------------------------------------------------------
# Resolución de Rutas Estándar XDG (con overrides por variables de entorno)
# ---------------------------------------------------------------------------


def get_config_dir() -> Path:
    """Directorio de configuración (`~/.config/sentinel` por defecto)."""
    override = os.environ.get("SENTINEL_CONFIG_DIR")
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".config")
    return base / "sentinel"


def get_config_path() -> Path:
    """Ruta al archivo `config.toml` del usuario."""
    override = os.environ.get("SENTINEL_CONFIG_PATH")
    if override:
        return Path(override).expanduser()
    return get_config_dir() / "config.toml"


def get_secrets_env_path() -> Path:
    """Ruta al archivo opcional `secrets.env` (`0600`) de respaldo para sesiones sin keyring (D-11)."""
    override = os.environ.get("SENTINEL_SECRETS_ENV_PATH")
    if override:
        return Path(override).expanduser()
    return get_config_dir() / "secrets.env"


def get_data_dir() -> Path:
    """Directorio de estado persistente e historial (`~/.local/share/sentinel`)."""
    override = os.environ.get("SENTINEL_DATA_DIR")
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".local" / "share")
    return base / "sentinel"


def get_state_path() -> Path:
    """Ruta al archivo de estado monótono de sesión (`session.json`)."""
    return get_data_dir() / "session.json"


def get_hmac_key_path() -> Path:
    """Ruta a la clave secreta local (`0600`) para firmar `session.json`."""
    return get_data_dir() / ".hmac_key"


def get_sessions_dir() -> Path:
    """Directorio para historiales `.jsonl` de sesiones."""
    return get_data_dir() / "sessions"


def get_runtime_dir() -> Path:
    """Directorio runtime en tmpfs (`/run/user/<uid>`)."""
    override = os.environ.get("SENTINEL_RUNTIME_DIR")
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg:
        return Path(xdg)
    return Path(f"/run/user/{os.getuid()}")


def get_socket_path() -> Path:
    """Ruta del Unix Domain Socket IPC (`$XDG_RUNTIME_DIR/sentinel.sock`)."""
    override = os.environ.get("SENTINEL_SOCKET_PATH")
    if override:
        return Path(override).expanduser()
    return get_runtime_dir() / "sentinel.sock"


def get_runtime_work_dir() -> Path:
    """Directorio temporal `0700` en `$XDG_RUNTIME_DIR/sentinel` para scripts dinámicos de KWin."""
    work_dir = get_runtime_dir() / "sentinel"
    work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(work_dir, 0o700)
    except OSError:
        pass
    return work_dir


def get_shm_dir() -> Path:
    """Ruta del directorio efímero en RAM pura (`/dev/shm/sentinel_<uid>`, D-11)."""
    return Path(f"/dev/shm/sentinel_{os.getuid()}")


def get_guard_socket_path() -> Path:
    """Ruta del Unix Domain Socket del guardián privilegiado (`/run/sentinel/guard.sock`)."""
    override = os.environ.get("SENTINEL_GUARD_SOCKET")
    if override:
        return Path(override).expanduser()
    return Path("/run/sentinel/guard.sock")


def get_guard_state_path() -> Path:
    """Ruta al estado autoritativo custodiado por root (`/var/lib/sentinel/session.json`)."""
    override = os.environ.get("SENTINEL_GUARD_STATE_PATH")
    if override:
        return Path(override).expanduser()
    return Path("/var/lib/sentinel/session.json")


def get_bundled_example_config_path() -> Path | None:
    """Localiza `config/config.example.toml` en el árbol del proyecto si está disponible."""
    # `src/sentinel/config.py` -> parents[2] es la raíz del repositorio en editable/source tree
    repo_candidate = Path(__file__).resolve().parents[2] / "config" / "config.example.toml"
    if repo_candidate.is_file():
        return repo_candidate
    cwd_candidate = Path.cwd() / "config" / "config.example.toml"
    if cwd_candidate.is_file():
        return cwd_candidate
    return None


# ---------------------------------------------------------------------------
# Secciones Tipadas de Configuración
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class GeneralConfig:
    language: str = "es"
    default_duration: str = "60m"
    timer_mode: TimerMode = TimerMode.ACTIVE_TIME
    capture_monitors: str = "all"

    @property
    def default_duration_seconds(self) -> int:
        return parse_duration(self.default_duration)


@dataclass(slots=True)
class SupervisorConfig:
    enabled: bool = True
    provider: str = "gemini"
    model: str = "gemini-2.5-flash"
    interval_min_sec: int = 180
    interval_max_sec: int = 420
    burst_frames: int = 3
    burst_spacing_sec: int = 4
    max_image_width: int = 2304
    confidence_threshold: float = 0.75


@dataclass(slots=True)
class PenaltiesConfig:
    first_strike: str = "freeze_timer"
    repeat_strike_add_minutes: int = 5
    insistence_close_threshold: int = 3
    insistence_window_sec: int = 20


@dataclass(slots=True)
class ExitGateConfig:
    max_ai_attempts: int = 3
    offline_min_chars: int = 250
    offline_min_unique_words: int = 25
    offline_cooldown_sec: int = 60
    max_attempts_cooldown_sec: int = 120
    ai_timeout_sec: int = 12


@dataclass(slots=True)
class EmergencyConfig:
    ai_timeout_sec: int = 8
    fallback_wait_sec: int = 30


@dataclass(slots=True)
class ProfileConfig:
    name: str
    description: str = ""
    allowed_apps: list[str] = field(default_factory=list)
    blocked_domains: list[str] = field(default_factory=list)
    ai_guidelines: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "allowed_apps": list(self.allowed_apps),
            "blocked_domains": list(self.blocked_domains),
            "ai_guidelines": self.ai_guidelines,
        }


@dataclass(slots=True)
class AppConfig:
    general: GeneralConfig = field(default_factory=GeneralConfig)
    supervisor: SupervisorConfig = field(default_factory=SupervisorConfig)
    penalties: PenaltiesConfig = field(default_factory=PenaltiesConfig)
    exit_gate: ExitGateConfig = field(default_factory=ExitGateConfig)
    emergency: EmergencyConfig = field(default_factory=EmergencyConfig)
    profiles: dict[str, ProfileConfig] = field(default_factory=dict)
    source_path: Path | None = None

    def get_profile(self, name: str) -> ProfileConfig:
        if name in self.profiles:
            return self.profiles[name]
        lower_map = {k.lower(): v for k, v in self.profiles.items()}
        if name.lower() in lower_map:
            return lower_map[name.lower()]
        available = ", ".join(sorted(self.profiles)) or "(ninguno)"
        raise ConfigError(f"El perfil {name!r} no existe. Perfiles disponibles: {available}")


# ---------------------------------------------------------------------------
# Perfiles por Defecto Integrados (Fallback si aún no existe ~/.config/sentinel/config.toml)
# ---------------------------------------------------------------------------

_DEFAULT_CONFIG_TOML = """
[general]
language = "es"
default_duration = "60m"
timer_mode = "active_time"
capture_monitors = "all"

[supervisor]
enabled = true
provider = "gemini"
model = "gemini-2.5-flash"
interval_min_sec = 180
interval_max_sec = 420
burst_frames = 3
burst_spacing_sec = 4
max_image_width = 2304
confidence_threshold = 0.75

[penalties]
first_strike = "freeze_timer"
repeat_strike_add_minutes = 5
insistence_close_threshold = 3
insistence_window_sec = 20

[exit_gate]
max_ai_attempts = 3
offline_min_chars = 250
offline_min_unique_words = 25
offline_cooldown_sec = 60
max_attempts_cooldown_sec = 120
ai_timeout_sec = 12

[emergency]
ai_timeout_sec = 8
fallback_wait_sec = 30

[profiles.python]
description = "Programación y estudio de Python"
allowed_apps = [
    "code", "com.microsoft.VSCode",
    "antigravity", "antigravity-ide",
    "konsole", "org.kde.konsole",
    "kitty", "foot", "footclient",
    "zen", "app.zen_browser.zen",
    "firedragon", "org.garudalinux.firedragon",
    "firefox", "librewolf",
    "dolphin", "org.kde.dolphin",
    "okular", "org.kde.okular",
]
blocked_domains = [
    "tiktok.com", "www.tiktok.com",
    "x.com", "twitter.com",
    "instagram.com", "www.instagram.com",
    "facebook.com", "www.facebook.com",
    "twitch.tv", "www.twitch.tv",
]
ai_guidelines = "Se permite programar, usar la terminal, leer documentación técnica y tutoriales de Python."

[profiles.estudio]
description = "Lectura, apuntes e investigación académica"
allowed_apps = [
    "okular", "org.kde.okular",
    "libreoffice", "org.libreoffice.LibreOffice",
    "zen", "app.zen_browser.zen",
    "firedragon", "org.garudalinux.firedragon",
    "firefox", "librewolf",
    "dolphin", "org.kde.dolphin",
    "konsole", "org.kde.konsole", "kitty",
]
blocked_domains = [
    "tiktok.com", "www.tiktok.com",
    "x.com", "twitter.com",
    "instagram.com", "www.instagram.com",
    "twitch.tv", "www.twitch.tv",
]
ai_guidelines = "Permitido leer PDFs, tomar apuntes, investigar el tema declarado y ver clases educativas."
"""


# ---------------------------------------------------------------------------
# Parseo y Validación Estricta
# ---------------------------------------------------------------------------


def _expect_section(raw: dict[str, Any], key: str) -> dict[str, Any]:
    val = raw.get(key, {})
    if not isinstance(val, dict):
        raise ConfigError(f"La sección [{key}] debe ser una tabla TOML.")
    return val


def _expect_int(section: dict[str, Any], key: str, default: int, *, minimum: int | None = None) -> int:
    val = section.get(key, default)
    if isinstance(val, bool) or not isinstance(val, int):
        raise ConfigError(f"El parámetro '{key}' debe ser un entero (recibido: {val!r}).")
    if minimum is not None and val < minimum:
        raise ConfigError(f"El parámetro '{key}' debe ser >= {minimum} (recibido: {val}).")
    return val


def _expect_float(
    section: dict[str, Any],
    key: str,
    default: float,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    val = section.get(key, default)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ConfigError(f"El parámetro '{key}' debe ser numérico (recibido: {val!r}).")
    fval = float(val)
    if minimum is not None and fval < minimum:
        raise ConfigError(f"El parámetro '{key}' debe ser >= {minimum} (recibido: {fval}).")
    if maximum is not None and fval > maximum:
        raise ConfigError(f"El parámetro '{key}' debe ser <= {maximum} (recibido: {fval}).")
    return fval


def _expect_str_list(section: dict[str, Any], key: str, *, allow_empty: bool = True) -> list[str]:
    val = section.get(key, [])
    if not isinstance(val, list) or any(not isinstance(item, str) or not item.strip() for item in val):
        raise ConfigError(f"El parámetro '{key}' debe ser una lista de cadenas no vacías.")
    cleaned = [item.strip() for item in val]
    if not allow_empty and not cleaned:
        raise ConfigError(f"La lista '{key}' no puede estar vacía.")
    return cleaned


def parse_config_dict(raw: dict[str, Any], *, source_path: Path | None = None) -> AppConfig:
    """Valida un diccionario TOML ya decodificado y construye un `AppConfig`."""
    gen_raw = _expect_section(raw, "general")
    default_duration = str(gen_raw.get("default_duration", "60m"))
    try:
        parse_duration(default_duration)
    except ValueError as exc:
        raise ConfigError(f"[general].default_duration inválido: {exc}") from exc

    timer_mode_raw = str(gen_raw.get("timer_mode", TimerMode.ACTIVE_TIME))
    try:
        timer_mode = TimerMode(timer_mode_raw)
    except ValueError as exc:
        raise ConfigError(
            f"[general].timer_mode inválido ({timer_mode_raw!r}); usa 'active_time' o 'wall_clock'."
        ) from exc

    capture_monitors = str(gen_raw.get("capture_monitors", "all"))
    if capture_monitors not in {"all", "active"}:
        raise ConfigError("[general].capture_monitors debe ser 'all' o 'active'.")

    general = GeneralConfig(
        language=str(gen_raw.get("language", "es")),
        default_duration=default_duration,
        timer_mode=timer_mode,
        capture_monitors=capture_monitors,
    )

    sup_raw = _expect_section(raw, "supervisor")
    enabled_val = sup_raw.get("enabled", True)
    if not isinstance(enabled_val, bool):
        raise ConfigError("[supervisor].enabled debe ser booleano.")
    interval_min = _expect_int(sup_raw, "interval_min_sec", 180, minimum=10)
    interval_max = _expect_int(sup_raw, "interval_max_sec", 420, minimum=10)
    if interval_min > interval_max:
        raise ConfigError("[supervisor].interval_min_sec no puede superar interval_max_sec.")

    supervisor = SupervisorConfig(
        enabled=enabled_val,
        provider=str(sup_raw.get("provider", "gemini")),
        model=str(sup_raw.get("model", "gemini-2.5-flash")),
        interval_min_sec=interval_min,
        interval_max_sec=interval_max,
        burst_frames=_expect_int(sup_raw, "burst_frames", 3, minimum=1),
        burst_spacing_sec=_expect_int(sup_raw, "burst_spacing_sec", 4, minimum=1),
        max_image_width=_expect_int(sup_raw, "max_image_width", 2304, minimum=320),
        confidence_threshold=_expect_float(
            sup_raw, "confidence_threshold", 0.75, minimum=0.0, maximum=1.0
        ),
    )

    pen_raw = _expect_section(raw, "penalties")
    penalties = PenaltiesConfig(
        first_strike=str(pen_raw.get("first_strike", "freeze_timer")),
        repeat_strike_add_minutes=_expect_int(pen_raw, "repeat_strike_add_minutes", 5, minimum=0),
        insistence_close_threshold=_expect_int(pen_raw, "insistence_close_threshold", 3, minimum=1),
        insistence_window_sec=_expect_int(pen_raw, "insistence_window_sec", 20, minimum=1),
    )

    eg_raw = _expect_section(raw, "exit_gate")
    exit_gate = ExitGateConfig(
        max_ai_attempts=_expect_int(eg_raw, "max_ai_attempts", 3, minimum=1),
        offline_min_chars=_expect_int(eg_raw, "offline_min_chars", 250, minimum=10),
        offline_min_unique_words=_expect_int(eg_raw, "offline_min_unique_words", 25, minimum=5),
        offline_cooldown_sec=_expect_int(eg_raw, "offline_cooldown_sec", 60, minimum=0),
        max_attempts_cooldown_sec=_expect_int(eg_raw, "max_attempts_cooldown_sec", 120, minimum=0),
        ai_timeout_sec=_expect_int(eg_raw, "ai_timeout_sec", 12, minimum=1),
    )

    em_raw = _expect_section(raw, "emergency")
    emergency = EmergencyConfig(
        ai_timeout_sec=_expect_int(em_raw, "ai_timeout_sec", 8, minimum=1),
        fallback_wait_sec=_expect_int(em_raw, "fallback_wait_sec", 30, minimum=0),
    )

    profiles_raw = _expect_section(raw, "profiles")
    profiles: dict[str, ProfileConfig] = {}
    for prof_name, prof_data in profiles_raw.items():
        if not isinstance(prof_data, dict):
            raise ConfigError(f"[profiles.{prof_name}] debe ser una tabla TOML.")
        allowed_apps = _expect_str_list(prof_data, "allowed_apps", allow_empty=False)
        blocked_domains = (
            _expect_str_list(prof_data, "blocked_domains", allow_empty=True)
            if "blocked_domains" in prof_data
            else []
        )
        profiles[prof_name] = ProfileConfig(
            name=prof_name,
            description=str(prof_data.get("description", "")),
            allowed_apps=allowed_apps,
            blocked_domains=blocked_domains,
            ai_guidelines=str(prof_data.get("ai_guidelines", "")).strip(),
        )

    return AppConfig(
        general=general,
        supervisor=supervisor,
        penalties=penalties,
        exit_gate=exit_gate,
        emergency=emergency,
        profiles=profiles,
        source_path=source_path,
    )


def load_config_from_string(toml_text: str, *, source_path: Path | None = None) -> AppConfig:
    """Parsea y valida configuración TOML desde una cadena."""
    try:
        raw = tomllib.loads(toml_text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Error de sintaxis TOML: {exc}") from exc
    return parse_config_dict(raw, source_path=source_path)


def load_config(path: Path | None = None) -> AppConfig:
    """Carga `config.toml`.

    Si `path` se especifica explícitamente y no existe, lanza `ConfigError`.
    Si `path` es `None`, intenta leer `~/.config/sentinel/config.toml`; si aún no fue creado,
    usa `config/config.example.toml` (si existe en el árbol) o la plantilla por defecto integrada.
    """
    if path is not None:
        if not path.is_file():
            raise ConfigError(f"No existe el archivo de configuración: {path}")
        return load_config_from_string(path.read_text(encoding="utf-8"), source_path=path)

    user_path = get_config_path()
    if user_path.is_file():
        return load_config_from_string(user_path.read_text(encoding="utf-8"), source_path=user_path)

    bundled = get_bundled_example_config_path()
    if bundled is not None:
        return load_config_from_string(bundled.read_text(encoding="utf-8"), source_path=bundled)

    return load_config_from_string(_DEFAULT_CONFIG_TOML, source_path=None)


def ensure_user_config(target_path: Path | None = None) -> Path:
    """Garantiza que exista `config.toml` en el directorio del usuario copiando la plantilla base."""
    dest = target_path or get_config_path()
    if dest.is_file():
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    bundled = get_bundled_example_config_path()
    if bundled is not None:
        shutil.copyfile(bundled, dest)
    else:
        dest.write_text(_DEFAULT_CONFIG_TOML.lstrip(), encoding="utf-8")
    return dest
