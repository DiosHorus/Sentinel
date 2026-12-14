"""Subsistema IA de `sentinel`: secretos en KDE Wallet, prompts blindados y cliente Gemini."""

from __future__ import annotations

from sentinel.ai.base import (
    AIAuthError,
    AISchemaError,
    AISupervisorError,
    AITransientError,
    VisionSupervisor,
)
from sentinel.ai.gemini import (
    DEFAULT_GEMINI_BASE_URL,
    DEFAULT_GEMINI_MODEL,
    GeminiSupervisor,
)
from sentinel.ai.prompts import (
    EMERGENCY_RESPONSE_SCHEMA,
    EMERGENCY_SYSTEM_PROMPT,
    EXIT_GATE_RESPONSE_SCHEMA,
    EXIT_GATE_SYSTEM_PROMPT,
    SUPERVISOR_RESPONSE_SCHEMA,
    SUPERVISOR_SYSTEM_PROMPT,
    build_emergency_user_prompt,
    build_exit_gate_user_prompt,
    build_supervisor_user_prompt,
    sanitize_activity_summary,
    sanitize_exit_gate_message,
)
from sentinel.ai.secrets import (
    KEYRING_ACCOUNT,
    KEYRING_SERVICE,
    InsecureSecretFileError,
    SecretStorageError,
    check_api_key_status,
    delete_api_key,
    load_api_key,
    mask_api_key,
    store_api_key,
)

__all__ = [
    "AIAuthError",
    "AISchemaError",
    "AISupervisorError",
    "AITransientError",
    "DEFAULT_GEMINI_BASE_URL",
    "DEFAULT_GEMINI_MODEL",
    "EMERGENCY_RESPONSE_SCHEMA",
    "EMERGENCY_SYSTEM_PROMPT",
    "EXIT_GATE_RESPONSE_SCHEMA",
    "EXIT_GATE_SYSTEM_PROMPT",
    "GeminiSupervisor",
    "InsecureSecretFileError",
    "KEYRING_ACCOUNT",
    "KEYRING_SERVICE",
    "SUPERVISOR_RESPONSE_SCHEMA",
    "SUPERVISOR_SYSTEM_PROMPT",
    "SecretStorageError",
    "VisionSupervisor",
    "build_emergency_user_prompt",
    "build_exit_gate_user_prompt",
    "build_supervisor_user_prompt",
    "check_api_key_status",
    "delete_api_key",
    "load_api_key",
    "mask_api_key",
    "sanitize_activity_summary",
    "sanitize_exit_gate_message",
    "store_api_key",
]
