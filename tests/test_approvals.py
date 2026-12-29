"""One-time approvals using a fresh local ledger per test."""
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from sovereign_shield.hitl import HITLApproval


def ledger(tmp_path):
    return HITLApproval(high_impact_actions={"review"}, ledger_path=tmp_path / "ledger.json")


def test_two_clients_can_only_consume_one_authorization(tmp_path):
    a = ledger(tmp_path)
    data = {"ticket": 123, "note": "draft"}
    ticket = a.check_action(" review ", data)["approval_id"]
    assert a.approve(ticket)[0]
    b = ledger(tmp_path)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda h: h.execute_approved(ticket, "REVIEW", data)[0], [a, b]))
    assert sorted(results) == [False, True]
    assert not ledger(tmp_path).execute_approved(ticket, "REVIEW", data)[0]


def test_parameter_types_and_copy_isolation(tmp_path):
    h = ledger(tmp_path)
    ticket = h.check_action("REVIEW", 1)["approval_id"]
    h.get_pending()[ticket]["status"] = "approved"
    assert not h.execute_approved(ticket, "REVIEW", 1)[0]
    assert h.approve(ticket)[0]
    assert not h.execute_approved(ticket, "REVIEW", "1")[0]
    assert not h.execute_approved(ticket, "REVIEW", True)[0]
    assert h.execute_approved(ticket, "REVIEW", 1)[0]


def test_failed_persistence_never_returns_permission(tmp_path, monkeypatch):
    h = ledger(tmp_path)
    ticket = h.check_action("REVIEW", "draft")["approval_id"]
    assert h.approve(ticket)[0]

    def unavailable():
        raise OSError("unavailable")

    monkeypatch.setattr(h, "_save_ledger", unavailable)
    with pytest.raises(OSError):
        h.execute_approved(ticket, "REVIEW", "draft")
    assert ledger(tmp_path).stats["approved"] == 1


def test_corrupt_storage_is_never_silently_discarded(tmp_path):
    path = tmp_path / "ledger.json"
    path.write_text("invalid", encoding="utf-8")
    with pytest.raises(ValueError):
        ledger(tmp_path)
    assert path.read_text(encoding="utf-8") == "invalid"


def test_expiry_applies_during_authorization(tmp_path, monkeypatch):
    h = ledger(tmp_path)
    ticket = h.check_action("REVIEW", "memo")["approval_id"]
    expiry = h.get_pending()[ticket]["expires_at"]
    assert h.approve(ticket)[0]
    monkeypatch.setattr(time, "time", lambda: expiry)
    assert not h.execute_approved(ticket, "REVIEW", "memo")[0]
    assert not h.stats["approved"]
