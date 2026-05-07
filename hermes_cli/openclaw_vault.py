"""Optional Vault-backed env overlay using the local OpenClaw resolver.

This lets Hermes consume a small set of provider/channel secrets from the
same Vault-agent listener setup that OpenClaw already uses on this machine.
The overlay is intentionally conservative:

- it only fills missing/empty Hermes env vars
- it is best-effort and silently no-ops when the resolver is unavailable
- it does not rewrite the user's ``~/.hermes/.env`` file
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Iterable


DEFAULT_OPENCLAW_VAULT_RESOLVER = Path.home() / ".config" / "openclaw" / "vault-resolver-agent.sh"
_ENV_DISABLE = "HERMES_DISABLE_OPENCLAW_VAULT"
_ENV_RESOLVER_PATH = "HERMES_OPENCLAW_VAULT_RESOLVER"

# Hermes env var -> OpenClaw resolver secret id.
OPENCLAW_VAULT_ENV_MAP: dict[str, str] = {
    "ANTHROPIC_API_KEY": "anthropic/token",
    "OPENROUTER_API_KEY": "openrouter/token",
    "GOOGLE_API_KEY": "google/api_key",
    "GEMINI_API_KEY": "google/api_key",
    "ELEVENLABS_API_KEY": "elevenlabs/api-key",
    "SLACK_APP_TOKEN": "slack/app-token",
    "SLACK_BOT_TOKEN": "slack/bot-token",
    "TELEGRAM_BOT_TOKEN": "telegram/token",
    "BRAVE_API_KEY": "brave/api_key",
}


def _truthy(value: str | None) -> bool:
    return bool(value and value.strip().lower() in {"1", "true", "yes", "on"})


def get_openclaw_vault_resolver_path() -> Path:
    override = os.getenv(_ENV_RESOLVER_PATH, "").strip()
    return Path(override) if override else DEFAULT_OPENCLAW_VAULT_RESOLVER


def can_use_openclaw_vault_overlay() -> bool:
    if _truthy(os.getenv(_ENV_DISABLE)):
        return False
    resolver = get_openclaw_vault_resolver_path()
    return resolver.is_file() and os.access(resolver, os.X_OK)


def resolve_openclaw_vault_env(
    env_names: Iterable[str],
    *,
    timeout_s: float = 5.0,
) -> dict[str, str]:
    if not can_use_openclaw_vault_overlay():
        return {}

    requested: list[tuple[str, str]] = []
    seen_ids: set[str] = set()
    for env_name in env_names:
        secret_id = OPENCLAW_VAULT_ENV_MAP.get(env_name)
        if not secret_id or secret_id in seen_ids:
            continue
        requested.append((env_name, secret_id))
        seen_ids.add(secret_id)
    if not requested:
        return {}

    try:
        proc = subprocess.run(
            [str(get_openclaw_vault_resolver_path())],
            input=json.dumps({"ids": [secret_id for _, secret_id in requested]}),
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
            env={"HOME": os.getenv("HOME", str(Path.home()))},
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}

    if proc.returncode != 0 or not proc.stdout.strip():
        return {}

    try:
        payload = json.loads(proc.stdout)
        values = payload.get("values")
    except (json.JSONDecodeError, AttributeError):
        return {}
    if not isinstance(values, dict):
        return {}

    resolved: dict[str, str] = {}
    for env_name, secret_id in requested:
        value = values.get(secret_id)
        if isinstance(value, str) and value.strip():
            resolved[env_name] = value
    return resolved


def overlay_missing_env_vars(base_env: dict[str, str]) -> dict[str, str]:
    missing = [name for name in OPENCLAW_VAULT_ENV_MAP if not base_env.get(name, "").strip()]
    if not missing:
        return base_env
    overlaid = resolve_openclaw_vault_env(missing)
    if not overlaid:
        return base_env
    merged = dict(base_env)
    merged.update(overlaid)
    return merged


def populate_process_env_from_openclaw_vault() -> dict[str, str]:
    missing = [name for name in OPENCLAW_VAULT_ENV_MAP if not os.getenv(name, "").strip()]
    if not missing:
        return {}
    resolved = resolve_openclaw_vault_env(missing)
    for key, value in resolved.items():
        os.environ[key] = value
    return resolved
