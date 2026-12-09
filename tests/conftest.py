"""Réglages communs aux tests."""
import pytest


@pytest.fixture(autouse=True)
def _no_block_notifications(request, monkeypatch):
    """Les notifications de blocage d'IP ne doivent pas fausser les tests des alertes (qui comptent les envois).

    Seul ``test_blocklist`` vérifie ces notifications ; il garde donc le comportement réel."""
    if request.module.__name__.endswith("test_blocklist"):
        return
    from backend.services import blocklist
    monkeypatch.setattr(blocklist, "_notify", lambda *a, **k: None)
