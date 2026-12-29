"""Stateful policy must match explicit configuration, including empty policies."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import sqlite3

import pytest

from sovereign_shield import Firewall, TruthGuard


def test_empty_allowlist_differs_from_no_list_and_rejects_malformed_ids():
    assert Firewall().gate("alice")[0]
    assert not Firewall(allowed_users=[]).gate("alice")[0]
    original = ["alice"]
    gate = Firewall(allowed_users=original)
    original.append("bob")
    assert not gate.gate("bob")[0]
    for uid in ("", " ", None, True, [], {}):
        assert not gate.gate(uid)[0]
    assert Firewall(allowed_users=[123]).gate(123)[0]
    assert not Firewall(allowed_users=[123]).gate("123")[0]


@pytest.mark.parametrize("kwargs", [
    {"window": 0}, {"window": float("nan")}, {"rate_limit": True},
    {"rate_limit": -1}, {"allowed_users": "alice"}, {"block_duration": -1},
    {"ledger_path": ""}, {"ledger_path": ":memory:"},
])
def test_firewall_rejects_invalid_policy(kwargs):
    with pytest.raises(ValueError):
        Firewall(**kwargs)


def test_one_window_across_instances_and_restarts(tmp_path):
    path = tmp_path / "ledger.sqlite"
    def build():
        return Firewall(rate_limit=3, window=60, ledger_path=path)
    gates = [build() for _ in range(5)]
    with ThreadPoolExecutor(5) as pool:
        results = list(pool.map(lambda g: g.gate("private-user")[0], gates))
    assert sum(results) == 3
    assert not build().gate("private-user")[0]
    assert build().gate("other")[0]
    assert b"private-user" not in path.read_bytes()


@pytest.mark.parametrize("durable", [False, True])
def test_firewall_respects_block_expiry(monkeypatch, tmp_path, durable):
    import sovereign_shield.firewall as module
    from types import SimpleNamespace
    now = [1000.0]
    clock = lambda: now[0]
    monkeypatch.setattr(module, "time", SimpleNamespace(time=clock, monotonic=clock))
    firewall = Firewall(rate_limit=1, window=10, block_duration=20,
                        ledger_path=(tmp_path / "window.db") if durable else None)
    assert firewall.gate("alice")[0]
    assert not firewall.gate("alice")[0]
    now[0] += 11
    assert not firewall.gate("alice")[0]
    now[0] += 9
    assert firewall.gate("alice")[0]


def test_missing_ledger_does_not_open_a_new_quota(tmp_path):
    path = tmp_path / "ledger.db"
    firewall = Firewall(ledger_path=path)
    assert firewall.gate("alice")[0]
    path.unlink()
    assert not firewall.gate("alice")[0]


PRICE = "The ticket is currently $1.50."
OTHER = "The ticket is currently $150."


def test_tool_activity_is_not_evidence_for_a_claim():
    guard = TruthGuard(db_path=":memory:")
    guard.record_tool_use("session", "SEARCH", "find a train", result_summary=PRICE)
    assert not guard.check_answer("session", PRICE)[0]
    guard.record_tool_use("session", "SEARCH", verified_claims=[PRICE])
    assert guard.check_answer("session", PRICE)[0]
    assert not guard.check_answer("session", OTHER)[0]
    assert not guard.check_answer("other", PRICE)[0]
    assert not guard.check_answer("session", PRICE + " " + OTHER)[0]
    guard.end_session("session")
    assert not guard.check_answer("session", PRICE)[0]
    assert guard.stats["active_sessions"] == 0
    guard.close()


def test_hedge_only_applies_to_one_statement():
    guard = TruthGuard(db_path=":memory:")
    assert guard.check_answer("one", "I think the fare is $5.")[0]
    assert not guard.check_answer("one", "I think the fare is $5. " + OTHER)[0]
    assert guard.check_answer("one", "Good morning")[0]
    assert not guard.check_answer("one", "")[0]
    guard.close()


def test_zero_tools_cannot_grant_evidence(tmp_path):
    db = tmp_path / "facts.db"
    guard = TruthGuard(db_path=db)
    guard.store_verified_fact(PRICE, "confirmed price", "SEARCH")
    restricted = TruthGuard(db_path=db, verification_tools=set())
    assert not restricted.check_answer("session", PRICE)[0]
    with pytest.raises(ValueError):
        restricted.record_tool_use("session", "SEARCH", verified_claims=[PRICE])
    with pytest.raises(ValueError):
        restricted.store_verified_fact(PRICE, "price sheet", "SEARCH")


def test_cache_honors_decimal_points_and_time_to_live(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import sovereign_shield.truth_guard as module
    now = [1000.0]
    monkeypatch.setattr(module, "time", SimpleNamespace(time=lambda: now[0]))
    guard = TruthGuard(db_path=tmp_path / "facts.db", retention_days=1)
    guard.store_verified_fact(PRICE, "price sheet", "SEARCH", ttl_days=1)
    assert guard.check_answer("session", PRICE)[0]
    assert not guard.check_answer("session", OTHER)[0]
    now[0] += 86401
    assert not guard.check_answer("session", PRICE)[0]
    assert guard.stats["cached_facts"] == 0
    assert guard.stats["total_checks"] == 1


def test_recorded_text_is_opt_in(tmp_path):
    db = tmp_path / "truth.db"
    guard = TruthGuard(db_path=db)
    guard.record_tool_use("private-room", "SEARCH", "private query", "private text")
    guard.store_verified_fact(PRICE, "private source", "SEARCH")
    guard.check_answer("private-room", OTHER)
    with closing(sqlite3.connect(db)) as conn:
        dump = "\n".join(conn.iterdump())
    for item in ["private-room", "private query", "private text", "private source", PRICE, OTHER]:
        assert item not in dump
    assert TruthGuard(db_path=db).check_answer("new", PRICE)[0]


def test_disabled_and_zero_history_are_explicit(tmp_path):
    path = tmp_path / "off.db"
    assert TruthGuard(db_path=path, enabled=False).check_answer("test", PRICE)[0]
    assert not path.exists()
    guard = TruthGuard(db_path=":memory:", retention_days=0)
    guard.record_tool_use("test", "SEARCH", verified_claims=[PRICE])
    assert guard.check_answer("test", PRICE)[0]
    assert guard.stats["total_checks"] == 0
    guard.close()
