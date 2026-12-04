from datetime import datetime, timedelta, timezone

from sender.command import create_command
from security.replay_protection import ReplayStore, accept_command, check_command


def make_cmd(seq, offset_seconds=0):
    t = datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)
    return create_command("CAR-001", "UNLOCK", seq, t.isoformat().replace("+00:00", "Z"))


def test_accepts_new_command():
    store = ReplayStore()
    assert accept_command(store, make_cmd(1)) == (True, "OK")
    assert store.get_last("CAR-001") == 1


def test_rejects_replayed_command():
    store = ReplayStore()
    cmd = make_cmd(5)
    accept_command(store, cmd)
    ok, _ = accept_command(store, cmd)
    assert not ok


def test_rejects_old_sequence_number():
    store = ReplayStore()
    accept_command(store, make_cmd(10))
    assert not accept_command(store, make_cmd(9))[0]


def test_rejects_expired_command():
    store = ReplayStore()
    ok, _ = accept_command(store, make_cmd(1, offset_seconds=-120))
    assert not ok
    assert store.get_last("CAR-001") == 0


def test_check_does_not_update_counter():
    store = ReplayStore()
    assert check_command(store, make_cmd(3))[0]
    assert store.get_last("CAR-001") == 0
