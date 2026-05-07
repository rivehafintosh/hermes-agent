import json
import os
from pathlib import Path

from hermes_cli.openclaw_vault import (
    DEFAULT_OPENCLAW_VAULT_RESOLVER,
    OPENCLAW_VAULT_ENV_MAP,
    can_use_openclaw_vault_overlay,
    overlay_missing_env_vars,
    populate_process_env_from_openclaw_vault,
    resolve_openclaw_vault_env,
)


def test_overlay_missing_env_vars_merges_resolved_values(monkeypatch, tmp_path):
    resolver = tmp_path / "resolver.sh"
    resolver.write_text("#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"protocolVersion\":1,\"values\":{\"openrouter/token\":\"sk-or-test\"}}'\n", encoding="utf-8")
    resolver.chmod(0o700)

    monkeypatch.setenv("HERMES_OPENCLAW_VAULT_RESOLVER", str(resolver))

    merged = overlay_missing_env_vars({"OPENAI_API_KEY": "already-set"})

    assert merged["OPENAI_API_KEY"] == "already-set"
    assert merged["OPENROUTER_API_KEY"] == "sk-or-test"


def test_overlay_missing_env_vars_preserves_explicit_values(monkeypatch, tmp_path):
    resolver = tmp_path / "resolver.sh"
    resolver.write_text("#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"protocolVersion\":1,\"values\":{\"openrouter/token\":\"from-vault\"}}'\n", encoding="utf-8")
    resolver.chmod(0o700)

    monkeypatch.setenv("HERMES_OPENCLAW_VAULT_RESOLVER", str(resolver))

    merged = overlay_missing_env_vars({"OPENROUTER_API_KEY": "from-dotenv"})

    assert merged["OPENROUTER_API_KEY"] == "from-dotenv"


def test_populate_process_env_from_openclaw_vault_sets_missing_only(monkeypatch, tmp_path):
    resolver = tmp_path / "resolver.sh"
    resolver.write_text(
        "#!/bin/sh\n"
        "cat >/dev/null\n"
        "printf '%s\\n' "
        "'{\"protocolVersion\":1,\"values\":{\"openrouter/token\":\"vault-or\",\"elevenlabs/api-key\":\"vault-11\"}}'\n",
        encoding="utf-8",
    )
    resolver.chmod(0o700)

    monkeypatch.setenv("HERMES_OPENCLAW_VAULT_RESOLVER", str(resolver))
    monkeypatch.setenv("OPENROUTER_API_KEY", "dotenv-or")
    monkeypatch.delenv("ELEVENLABS_API_KEY", raising=False)

    resolved = populate_process_env_from_openclaw_vault()

    assert os.environ["OPENROUTER_API_KEY"] == "dotenv-or"
    assert os.environ["ELEVENLABS_API_KEY"] == "vault-11"
    assert resolved == {"ELEVENLABS_API_KEY": "vault-11"}


def test_resolve_openclaw_vault_env_noops_when_disabled(monkeypatch):
    monkeypatch.setenv("HERMES_DISABLE_OPENCLAW_VAULT", "1")
    monkeypatch.delenv("HERMES_OPENCLAW_VAULT_RESOLVER", raising=False)

    assert can_use_openclaw_vault_overlay() is False
    assert resolve_openclaw_vault_env(["OPENROUTER_API_KEY"]) == {}


def test_default_resolver_path_shape():
    assert DEFAULT_OPENCLAW_VAULT_RESOLVER.name == "vault-resolver-agent.sh"
    assert OPENCLAW_VAULT_ENV_MAP["OPENROUTER_API_KEY"] == "openrouter/token"
