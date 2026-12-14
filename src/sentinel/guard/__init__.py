"""Subsistema de endurecimiento antitrampas (`sentinel-guard`).

Mantiene separación estricta de privilegios (D-02): este paquete no importa red,
IA, capturas de pantalla ni PyQt6.
"""

from __future__ import annotations

from sentinel.guard.client import GuardClient, read_authoritative_session
from sentinel.guard.daemon import (
    GuardAction,
    SentinelGuardDaemon,
    extract_peer_credentials,
)
from sentinel.guard.hosts import (
    DEFAULT_HOSTS_PATH,
    DOH_CANARY_DOMAIN,
    HOSTS_BLOCK_END,
    HOSTS_BLOCK_START,
    apply_hosts_block,
    flush_dns_cache,
    has_sentinel_block,
    normalize_blocked_domains,
    remove_hosts_block,
    render_hosts_block,
    sanitize_domain,
    strip_sentinel_block,
)

__all__ = [
    "DEFAULT_HOSTS_PATH",
    "DOH_CANARY_DOMAIN",
    "GuardAction",
    "GuardClient",
    "HOSTS_BLOCK_END",
    "HOSTS_BLOCK_START",
    "SentinelGuardDaemon",
    "apply_hosts_block",
    "extract_peer_credentials",
    "flush_dns_cache",
    "has_sentinel_block",
    "normalize_blocked_domains",
    "read_authoritative_session",
    "remove_hosts_block",
    "render_hosts_block",
    "sanitize_domain",
    "strip_sentinel_block",
]
