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
import ssl
import subprocess
import time
from base64 import urlsafe_b64decode
from pathlib import Path
from typing import Any, Iterable
from urllib.error import URLError
from urllib.request import Request, urlopen


DEFAULT_OPENCLAW_VAULT_RESOLVER = Path.home() / ".config" / "openclaw" / "vault-resolver-agent.sh"
_ENV_DISABLE = "HERMES_DISABLE_OPENCLAW_VAULT"
_ENV_RESOLVER_PATH = "HERMES_OPENCLAW_VAULT_RESOLVER"
DEFAULT_VAULT_ADDR = "https://10.40.0.77:8200"
DEFAULT_VAULT_AGENT_ADDR = "https://127.0.0.1:8212"
DEFAULT_VAULT_CACERT = "/etc/ssl/certs/vault-ca.pem"
DEFAULT_VAULT_KV_SECRET = "kv-admin/openclaw/openai"
DEFAULT_VAULT_APPROLE_MOUNT = "approle"
DEFAULT_VAULT_CODEX_APPROLE_PATH = Path.home() / ".config" / "openclaw" / "vault-codex-approle"
DEFAULT_VAULT_CODEX_APPROLE_FALLBACK = Path.home() / ".openclaw" / "agents" / "main" / "agent" / ".vault-approle"
_TOKEN_EXPIRY_BUFFER_S = 300
_vault_token_cache: dict[str, Any] = {"token": "", "expires_at": 0.0}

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

OPENCLAW_VAULT_CODEX_STATE_MAP: dict[str, str] = {
    "access_token": "openai/access_token",
    "refresh_token": "openai/refresh_token",
    "id_token": "openai/id_token",
    "account_id": "openai/account_id",
    "last_refresh": "openai/last_refresh",
    "auth_mode": "openai/auth_mode",
}


def _truthy(value: str | None) -> bool:
    return bool(value and value.strip().lower() in {"1", "true", "yes", "on"})


def _base64url_decode(payload: str) -> bytes:
    padding = "=" * (-len(payload) % 4)
    return urlsafe_b64decode(payload + padding)


def get_openclaw_vault_resolver_path() -> Path:
    override = os.getenv(_ENV_RESOLVER_PATH, "").strip()
    return Path(override) if override else DEFAULT_OPENCLAW_VAULT_RESOLVER


def can_use_openclaw_vault_overlay() -> bool:
    if _truthy(os.getenv(_ENV_DISABLE)):
        return False
    resolver = get_openclaw_vault_resolver_path()
    return resolver.is_file() and os.access(resolver, os.X_OK)


def _read_vault_approle_creds() -> tuple[str, str] | None:
    for path in (DEFAULT_VAULT_CODEX_APPROLE_PATH, DEFAULT_VAULT_CODEX_APPROLE_FALLBACK):
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError:
            continue
        role_id = ""
        secret_id = ""
        for line in raw.splitlines():
            if line.startswith("role_id="):
                role_id = line.partition("=")[2].strip()
            elif line.startswith("secret_id="):
                secret_id = line.partition("=")[2].strip()
        if role_id and secret_id:
            return role_id, secret_id
    return None


def _vault_ssl_context(base_url: str = "") -> ssl.SSLContext:
    hostname = ""
    try:
        hostname = base_url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].strip().lower()
    except Exception:
        hostname = ""
    if hostname.endswith("vault.taildffa1.ts.net"):
        return ssl.create_default_context()
    ca_cert = os.getenv("VAULT_CACERT", DEFAULT_VAULT_CACERT).strip() or DEFAULT_VAULT_CACERT
    if os.path.isfile(ca_cert):
        return ssl.create_default_context(cafile=ca_cert)
    return ssl.create_default_context()


def _vault_json_request(
    base_url: str,
    path: str,
    *,
    method: str,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    timeout_s: float = 10.0,
) -> Any:
    body_bytes = None
    request_headers = dict(headers or {})
    if body is not None:
        body_bytes = json.dumps(body).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
        request_headers["Content-Length"] = str(len(body_bytes))
    request = Request(f"{base_url.rstrip('/')}{path}", data=body_bytes, headers=request_headers, method=method)
    with urlopen(request, timeout=timeout_s, context=_vault_ssl_context(base_url)) as response:
        raw = response.read().decode("utf-8")
    return json.loads(raw) if raw else None


def _vault_secret_api_path() -> str:
    secret = os.getenv("VAULT_KV_SECRET", DEFAULT_VAULT_KV_SECRET).strip() or DEFAULT_VAULT_KV_SECRET
    mount, _, remainder = secret.partition("/")
    return f"/v1/{mount}/data/{remainder}"


def _vault_addr_candidates(*, include_agent: bool = False) -> list[str]:
    candidates: list[str] = []
    if include_agent:
        agent_addr = os.getenv("VAULT_AGENT_ADDR", DEFAULT_VAULT_AGENT_ADDR).strip() or DEFAULT_VAULT_AGENT_ADDR
        candidates.append(agent_addr)
        if DEFAULT_VAULT_AGENT_ADDR not in candidates:
            candidates.append(DEFAULT_VAULT_AGENT_ADDR)
    vault_addr = os.getenv("VAULT_ADDR", DEFAULT_VAULT_ADDR).strip() or DEFAULT_VAULT_ADDR
    if vault_addr == DEFAULT_VAULT_ADDR:
        candidates.append(vault_addr)
    else:
        candidates.append(DEFAULT_VAULT_ADDR)
        candidates.append(vault_addr)
    deduped: list[str] = []
    for candidate in candidates:
        if candidate and candidate not in deduped:
            deduped.append(candidate)
    return deduped


def _get_vault_token(*, timeout_s: float = 10.0) -> str:
    now = time.time()
    token = str(_vault_token_cache.get("token") or "").strip()
    expires_at = float(_vault_token_cache.get("expires_at") or 0.0)
    if token and now < expires_at - _TOKEN_EXPIRY_BUFFER_S:
        return token

    creds = _read_vault_approle_creds()
    if not creds:
        raise RuntimeError("vault-oauth: AppRole credentials not found")
    role_id, secret_id = creds
    mount = os.getenv("VAULT_APPROLE_MOUNT", DEFAULT_VAULT_APPROLE_MOUNT).strip() or DEFAULT_VAULT_APPROLE_MOUNT
    payload = None
    last_error: Exception | None = None
    for base_url in _vault_addr_candidates():
        try:
            payload = _vault_json_request(
                base_url,
                f"/v1/auth/{mount}/login",
                method="POST",
                body={"role_id": role_id, "secret_id": secret_id},
                timeout_s=timeout_s,
            )
            break
        except Exception as exc:  # pragma: no cover - exercised via fallback behavior
            last_error = exc
    if payload is None:
        raise RuntimeError(f"vault-oauth: AppRole login failed: {last_error}")
    auth = payload.get("auth") if isinstance(payload, dict) else None
    client_token = auth.get("client_token") if isinstance(auth, dict) else None
    lease_duration = auth.get("lease_duration") if isinstance(auth, dict) else None
    if not isinstance(client_token, str) or not client_token.strip():
        raise RuntimeError("vault-oauth: AppRole login did not return a client_token")
    ttl_s = float(lease_duration) if isinstance(lease_duration, (int, float)) else 3600.0
    _vault_token_cache["token"] = client_token.strip()
    _vault_token_cache["expires_at"] = now + ttl_s
    return _vault_token_cache["token"]


def can_use_openclaw_vault_codex_oauth_store() -> bool:
    if _truthy(os.getenv(_ENV_DISABLE)):
        return False
    return _read_vault_approle_creds() is not None


def _decode_jwt_expiry_ms(token: str) -> int | None:
    parts = token.split(".")
    if len(parts) < 2:
        return None
    try:
        payload = json.loads(_base64url_decode(parts[1]).decode("utf-8"))
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    exp = payload.get("exp") if isinstance(payload, dict) else None
    return int(exp * 1000) if isinstance(exp, (int, float)) and exp > 0 else None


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


def _resolve_openclaw_vault_ids(
    secret_ids: Iterable[str],
    *,
    timeout_s: float = 5.0,
) -> dict[str, str]:
    if not can_use_openclaw_vault_overlay():
        return {}

    requested: list[str] = []
    seen_ids: set[str] = set()
    for secret_id in secret_ids:
        normalized = str(secret_id or "").strip()
        if not normalized or normalized in seen_ids:
            continue
        requested.append(normalized)
        seen_ids.add(normalized)
    if not requested:
        return {}

    try:
        proc = subprocess.run(
            [str(get_openclaw_vault_resolver_path())],
            input=json.dumps({"ids": requested}),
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
    for secret_id in requested:
        value = values.get(secret_id)
        if isinstance(value, str) and value.strip():
            resolved[secret_id] = value
    return resolved


def resolve_openclaw_vault_codex_state(*, timeout_s: float = 5.0) -> dict[str, Any]:
    # An explicitly supplied resolver is usually a test fixture or a deliberate
    # operator override. Prefer it over the direct Vault AppRole path so local
    # AppRole credentials cannot leak into isolated tests or override a caller's
    # selected resolver.
    prefer_resolver = bool(os.getenv(_ENV_RESOLVER_PATH, "").strip())

    if not prefer_resolver and can_use_openclaw_vault_codex_oauth_store():
        try:
            token = _get_vault_token(timeout_s=max(timeout_s, 10.0))
            headers = {"X-Vault-Token": token}
            for base_url in _vault_addr_candidates(include_agent=True):
                payload = _vault_json_request(
                    base_url,
                    _vault_secret_api_path(),
                    method="GET",
                    headers=headers,
                    timeout_s=max(timeout_s, 10.0),
                )
                data = payload.get("data", {}).get("data") if isinstance(payload, dict) else None
                if not isinstance(data, dict):
                    continue
                tokens = data.get("tokens") if isinstance(data.get("tokens"), dict) else {}
                access_token = str(tokens.get("access_token") or data.get("access_token") or "").strip()
                refresh_token = str(tokens.get("refresh_token") or data.get("refresh_token") or "").strip()
                if not access_token or not refresh_token:
                    continue
                state: dict[str, Any] = {
                    "tokens": {
                        "access_token": access_token,
                        "refresh_token": refresh_token,
                    },
                    "auth_mode": str(data.get("auth_mode") or "chatgpt").strip() or "chatgpt",
                }
                id_token = str(tokens.get("id_token") or data.get("id_token") or "").strip()
                account_id = str(tokens.get("account_id") or data.get("account_id") or "").strip()
                last_refresh = str(data.get("last_refresh") or "").strip()
                expires_ms = data.get("expires_ms")
                if id_token:
                    state["tokens"]["id_token"] = id_token
                if account_id:
                    state["account_id"] = account_id
                if last_refresh:
                    state["last_refresh"] = last_refresh
                if isinstance(expires_ms, (int, float)) and expires_ms > 0:
                    state["expires_ms"] = int(expires_ms)
                else:
                    decoded_exp = _decode_jwt_expiry_ms(access_token)
                    if decoded_exp:
                        state["expires_ms"] = decoded_exp
                return state
        except (OSError, RuntimeError, TimeoutError, URLError, ValueError):
            pass

    values = _resolve_openclaw_vault_ids(OPENCLAW_VAULT_CODEX_STATE_MAP.values(), timeout_s=timeout_s)
    access_token = values.get(OPENCLAW_VAULT_CODEX_STATE_MAP["access_token"], "").strip()
    refresh_token = values.get(OPENCLAW_VAULT_CODEX_STATE_MAP["refresh_token"], "").strip()
    if not access_token or not refresh_token:
        return {}

    state: dict[str, Any] = {
        "tokens": {
            "access_token": access_token,
            "refresh_token": refresh_token,
        },
        "auth_mode": values.get(OPENCLAW_VAULT_CODEX_STATE_MAP["auth_mode"], "").strip() or "chatgpt",
    }

    id_token = values.get(OPENCLAW_VAULT_CODEX_STATE_MAP["id_token"], "").strip()
    account_id = values.get(OPENCLAW_VAULT_CODEX_STATE_MAP["account_id"], "").strip()
    last_refresh = values.get(OPENCLAW_VAULT_CODEX_STATE_MAP["last_refresh"], "").strip()
    if id_token:
        state["tokens"]["id_token"] = id_token
    if account_id:
        state["account_id"] = account_id
    if last_refresh:
        state["last_refresh"] = last_refresh
    return state


def write_openclaw_vault_codex_state(
    state: dict[str, Any],
    *,
    profile_id: str = "openai-codex:default",
    timeout_s: float = 10.0,
) -> bool:
    if not can_use_openclaw_vault_codex_oauth_store():
        return False

    tokens = state.get("tokens") if isinstance(state.get("tokens"), dict) else {}
    access_token = str(tokens.get("access_token") or "").strip()
    refresh_token = str(tokens.get("refresh_token") or "").strip()
    if not access_token or not refresh_token:
        return False

    payload = {
        "data": {
            "OPENAI_API_KEY": None,
            "profile_id": profile_id,
            "last_refresh": str(state.get("last_refresh") or "").strip() or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "auth_mode": str(state.get("auth_mode") or "chatgpt").strip() or "chatgpt",
            "tokens": {
                "access_token": access_token,
                "refresh_token": refresh_token,
            },
        }
    }
    id_token = str(tokens.get("id_token") or "").strip()
    account_id = str(state.get("account_id") or tokens.get("account_id") or "").strip()
    expires_ms = state.get("expires_ms")
    if id_token:
        payload["data"]["tokens"]["id_token"] = id_token
    if account_id:
        payload["data"]["tokens"]["account_id"] = account_id
    if isinstance(expires_ms, (int, float)) and expires_ms > 0:
        payload["data"]["expires_ms"] = int(expires_ms)

    token = _get_vault_token(timeout_s=timeout_s)
    _vault_json_request(
        _vault_addr_candidates()[-1],
        _vault_secret_api_path(),
        method="POST",
        headers={"X-Vault-Token": token},
        body=payload,
        timeout_s=timeout_s,
    )
    return True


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
