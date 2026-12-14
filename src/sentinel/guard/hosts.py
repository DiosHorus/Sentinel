"""Gestión atómica de `/etc/hosts` y dominio canario DoH (`D-14`, `PLAN.md` §5.2)."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Iterable
from pathlib import Path

logger = logging.getLogger(__name__)

DEFAULT_HOSTS_PATH = Path("/etc/hosts")
HOSTS_BLOCK_START = "# >>> SENTINEL-START >>>"
HOSTS_BLOCK_END = "# <<< SENTINEL-END <<<"
DOH_CANARY_DOMAIN = "use-application-dns.net"

_HOSTS_FILE_MODE = 0o644
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FORBIDDEN_RAW_CHARS = ("\n", "\r", "\t", "\x00", "#")
_RESERVED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
        "ip6-allhosts",
    }
)

CommandRunner = Callable[[list[str]], subprocess.CompletedProcess[str] | int | bool]


def sanitize_domain(raw: str) -> str:
    """Valida y normaliza un nombre de dominio para impedir inyección en `/etc/hosts`."""
    if not isinstance(raw, str):
        raise ValueError(f"El dominio debe ser una cadena de texto, recibido: {type(raw).__name__}")
    if any(ch in raw for ch in _FORBIDDEN_RAW_CHARS):
        raise ValueError(f"Dominio inválido con caracteres prohibidos: {raw!r}")

    candidate = raw.strip()
    if not candidate or any(ch.isspace() for ch in candidate):
        raise ValueError(f"Dominio vacío o con espacios: {raw!r}")

    if candidate.endswith("."):
        candidate = candidate[:-1]
    candidate = candidate.lower()

    if not candidate or len(candidate) > 253:
        raise ValueError(f"Longitud de dominio inválida: {raw!r}")
    if candidate in _RESERVED_HOSTNAMES:
        raise ValueError(f"No se permite bloquear el nombre reservado {candidate!r}.")
    if "://" in candidate or "/" in candidate or ":" in candidate:
        raise ValueError(f"El dominio no debe incluir esquema, puerto ni ruta: {raw!r}")

    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        raise ValueError(f"Se requiere un nombre de dominio DNS, no una IP literal: {raw!r}")

    labels = candidate.split(".")
    if len(labels) < 2:
        raise ValueError(f"El dominio debe incluir TLD (ej. ejemplo.com): {raw!r}")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise ValueError(f"Etiqueta DNS inválida en dominio {raw!r}: {label!r}")

    return candidate


def normalize_blocked_domains(
    domains: Iterable[str],
    *,
    include_doh_canary: bool = True,
) -> list[str]:
    """Valida, deduplica y opcionalmente añade el dominio canario DoH (`use-application-dns.net`)."""
    normalized: list[str] = []
    seen: set[str] = set()

    for raw in domains:
        domain = sanitize_domain(raw)
        if domain not in seen:
            seen.add(domain)
            normalized.append(domain)

    if not normalized:
        return []

    if include_doh_canary and DOH_CANARY_DOMAIN not in seen:
        normalized.append(DOH_CANARY_DOMAIN)

    return normalized


def strip_sentinel_block(content: str) -> tuple[str, bool]:
    """Elimina cualquier bloque delimitado por Sentinel preservando el resto de `/etc/hosts`."""
    lines = content.splitlines()
    kept: list[str] = []
    inside_block = False
    found_block = False

    for line in lines:
        stripped = line.strip()
        if stripped == HOSTS_BLOCK_START:
            inside_block = True
            found_block = True
            # Evita acumular líneas en blanco artificiales justo antes del bloque insertado.
            while kept and not kept[-1].strip():
                kept.pop()
            continue
        if inside_block:
            if stripped == HOSTS_BLOCK_END:
                inside_block = False
            continue
        kept.append(line)

    if not found_block:
        return content, False

    while kept and not kept[-1].strip():
        kept.pop()

    cleaned = "\n".join(kept) + "\n" if kept else ""
    return cleaned, True


def render_hosts_block(
    domains: Iterable[str],
    *,
    include_doh_canary: bool = True,
) -> str:
    """Genera el bloque delimitado para `/etc/hosts` con IPv4 (`0.0.0.0`) e IPv6 (`::`)."""
    normalized = normalize_blocked_domains(domains, include_doh_canary=include_doh_canary)
    if not normalized:
        return ""

    block_lines = [HOSTS_BLOCK_START]
    for domain in normalized:
        block_lines.append(f"0.0.0.0 {domain}")
        block_lines.append(f":: {domain}")
    block_lines.append(HOSTS_BLOCK_END)
    return "\n".join(block_lines) + "\n"


def has_sentinel_block(hosts_path: Path = DEFAULT_HOSTS_PATH) -> bool:
    """Indica si `hosts_path` contiene actualmente marcadores de Sentinel."""
    if not hosts_path.is_file():
        return False
    try:
        text = hosts_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    return any(line.strip() == HOSTS_BLOCK_START for line in text.splitlines())


def _atomic_write_hosts(hosts_path: Path, content: str) -> None:
    """Escribe `content` en `hosts_path` mediante archivo temporal + `fsync` + `os.replace` (`0644`)."""
    hosts_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = hosts_path.with_name(f".{hosts_path.name}.sentinel.tmp")
    payload = content.encode("utf-8")

    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, _HOSTS_FILE_MODE)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, _HOSTS_FILE_MODE)
        os.replace(tmp_path, hosts_path)
        os.chmod(hosts_path, _HOSTS_FILE_MODE)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def flush_dns_cache(
    *,
    runner: CommandRunner | None = None,
) -> bool:
    """Ejecuta `resolvectl flush-caches` si `resolvectl` está disponible en el sistema."""
    cmd = [shutil.which("resolvectl") or "resolvectl", "flush-caches"]
    if runner is None and shutil.which("resolvectl") is None:
        logger.debug("resolvectl no encontrado; omitiendo limpieza de caché DNS.")
        return False

    try:
        if runner is not None:
            result = runner(cmd)
            if isinstance(result, bool):
                return result
            if isinstance(result, int):
                return result == 0
            return getattr(result, "returncode", 1) == 0

        completed = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5.0,
            check=False,
        )
        if completed.returncode != 0:
            logger.debug(
                "resolvectl flush-caches devolvió %d: %s",
                completed.returncode,
                (completed.stderr or "").strip(),
            )
            return False
        return True
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("No se pudo limpiar caché DNS con resolvectl: %s", exc)
        return False


def apply_hosts_block(
    domains: Iterable[str],
    *,
    hosts_path: Path = DEFAULT_HOSTS_PATH,
    include_doh_canary: bool = True,
    flush_dns: bool = True,
    dns_runner: CommandRunner | None = None,
) -> bool:
    """Aplica atómicamente el bloque de dominios bloqueados en `hosts_path` (+ DoH canario D-14)."""
    block = render_hosts_block(domains, include_doh_canary=include_doh_canary)
    if not block:
        return remove_hosts_block(
            hosts_path=hosts_path,
            flush_dns=flush_dns,
            dns_runner=dns_runner,
        )

    existing = ""
    if hosts_path.is_file():
        existing = hosts_path.read_text(encoding="utf-8")

    base_content, _ = strip_sentinel_block(existing)
    if base_content and not base_content.endswith("\n"):
        base_content += "\n"
    separator = "\n" if base_content.strip() else ""
    new_content = f"{base_content}{separator}{block}"

    if new_content != existing:
        _atomic_write_hosts(hosts_path, new_content)

    if flush_dns:
        flush_dns_cache(runner=dns_runner)
    return True


def remove_hosts_block(
    *,
    hosts_path: Path = DEFAULT_HOSTS_PATH,
    flush_dns: bool = True,
    dns_runner: CommandRunner | None = None,
) -> bool:
    """Elimina atómicamente el bloque de Sentinel de `hosts_path` si está presente."""
    if not hosts_path.is_file():
        return False

    existing = hosts_path.read_text(encoding="utf-8")
    cleaned, removed = strip_sentinel_block(existing)
    if not removed:
        return False

    _atomic_write_hosts(hosts_path, cleaned)
    if flush_dns:
        flush_dns_cache(runner=dns_runner)
    return True
