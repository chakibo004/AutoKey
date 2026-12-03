"""Tests for security/replay_protection.py - Member 5 (Faiyaj)"""
from datetime import datetime, timedelta, timezone

from sender.command import create_command
from security.replay_protection import (
    ReplayStore, validate_sequence_number, validate_timestamp,
    check_command, update_sequence_number, accept_command,
)


def iso(offset_seconds=0):
    """Current UTC time (plus an offset) in Member 1's ISO 8601 format."""
    t = datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)
    return t.isoformat().replace("+00:00", "Z")


def make_cmd(seq, offset_seconds=0, vehicle_id="CAR-001", command="UNLOCK"):
    return create_command(vehicle_id, command, seq, iso(offset_seconds))


def test_accepts_new_command():
    store = ReplayStore()
    ok, reason = accept_command(store, make_cmd(1))
    assert ok and reason == "OK"
    assert store.get_last("CAR-001") == 1


def test_rejects_replayed_command():
    store = ReplayStore()
    cmd = make_cmd(5)
    assert accept_command(store, cmd)[0] is True
    ok, reason = accept_command(store, cmd)          # exact same command again
    assert ok is False and "replay" in reason


def test_rejects_old_sequence_number():
    store = ReplayStore()
    accept_command(store, make_cmd(10))
    assert validate_sequence_number(store, "CAR-001", 9) is False
    assert validate_sequence_number(store, "CAR-001", 10) is False
    assert validate_sequence_number(store, "CAR-001", 11) is True


def test_rejects_expired_command():
    store = ReplayStore()
    ok, reason = accept_command(store, make_cmd(1, offset_seconds=-120))   # 2 min old
    assert ok is False and "timestamp" in reason
    assert store.get_last("CAR-001") == 0


def test_rejects_future_timestamp():
    assert validate_timestamp(iso(60)) is False


def test_accepts_small_clock_difference():
    assert validate_timestamp(iso(2)) is True
    assert validate_timestamp(iso(-20)) is True


def test_accepts_plus_zero_offset_format():
    t = datetime.now(timezone.utc).isoformat()       # "...+00:00" form
    assert validate_timestamp(t) is True


def test_rejects_bad_values():
    store = ReplayStore()
    assert validate_sequence_number(store, "CAR-001", "5") is False
    assert validate_sequence_number(store, "CAR-001", 0) is False
    assert validate_sequence_number(store, "CAR-001", True) is False
    assert validate_timestamp("yesterday") is False
    assert validate_timestamp("2026-11-25T21:00:00") is False   # no timezone
    assert validate_timestamp(1795140000) is False              # not a string


def test_check_does_not_update_counter():
    store = ReplayStore()
    ok, _ = check_command(store, make_cmd(3))
    assert ok and store.get_last("CAR-001") == 0
    update_sequence_number(store, "CAR-001", 3)
    assert store.get_last("CAR-001") == 3


def test_counters_are_separate_per_vehicle():
    store = ReplayStore()
    accept_command(store, make_cmd(7, vehicle_id="CAR-001"))
    assert accept_command(store, make_cmd(1, vehicle_id="CAR-002"))[0] is True


def test_missing_field_rejected():
    store = ReplayStore()
    ok, reason = check_command(store, {"vehicle_id": "CAR-001", "sequence_number": 1})
    assert ok is False and reason == "missing field"
