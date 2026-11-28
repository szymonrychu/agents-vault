import os

import pytest

from agents_vault.settings import load_settings

pytestmark = pytest.mark.critical

REQUIRED = {
    "VAULT_DATABASE_URL": "postgresql://u:p@db/vault",
    "VAULT_ORCHESTRATOR_URL": "http://agents-orchestrator-services:8002",
    "VAULT_ORCHESTRATOR_TOKEN": "orch-secret",
    "VAULT_NAMESPACE": "agents",
}


def test_repr_hides_secrets(monkeypatch):
    for key in list(os.environ):
        if key.startswith("VAULT_"):
            monkeypatch.delenv(key)
    for key, value in REQUIRED.items():
        monkeypatch.setenv(key, value)
    text = repr(load_settings())
    assert "orch-secret" not in text
    assert "postgresql://u:p" not in text
