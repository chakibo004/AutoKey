"""Replay protection for AutoKey (Member 5).

A command is accepted only if its sequence_number is higher than the last
accepted one for that vehicle and its timestamp is recent.
"""

from datetime import datetime, timezone

MAX_AGE_SECONDS = 30
MAX_FUTURE_SECONDS = 5


class ReplayStore:
    """Last accepted sequence_number per vehicle."""

    def __init__(self):
        self._last_sequence = {}

    def get_last(self, vehicle_id):
        return self._last_sequence.get(vehicle_id, 0)

    def set_last(self, vehicle_id, sequence_number):
        self._last_sequence[vehicle_id] = sequence_number


def _parse_timestamp(timestamp):
    if not isinstance(timestamp, str):
        return None
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.utcoffset() is not None else None


def validate_sequence_number(store, vehicle_id, sequence_number):
    if not isinstance(sequence_number, int) or isinstance(sequence_number, bool):
        return False
    return sequence_number > max(store.get_last(vehicle_id), 0)


def validate_timestamp(timestamp, now=None,
                       max_age=MAX_AGE_SECONDS, max_future=MAX_FUTURE_SECONDS):
    parsed = _parse_timestamp(timestamp)
    if parsed is None:
        return False
    now = now or datetime.now(timezone.utc)
    age = (now - parsed).total_seconds()
    return -max_future <= age <= max_age


def check_command(store, command, now=None):
    """Return (True, "OK") or (False, reason). Does not update the counter."""
    vehicle_id = command.get("vehicle_id")
    sequence_number = command.get("sequence_number")
    timestamp = command.get("timestamp")

    if vehicle_id is None or sequence_number is None or timestamp is None:
        return False, "missing field"
    if not validate_sequence_number(store, vehicle_id, sequence_number):
        return False, "replayed or old sequence number"
    if not validate_timestamp(timestamp, now):
        return False, "expired or invalid timestamp"
    return True, "OK"


def update_sequence_number(store, vehicle_id, sequence_number):
    """Call only after the command's signature has been verified."""
    store.set_last(vehicle_id, sequence_number)


def accept_command(store, command, now=None):
    ok, reason = check_command(store, command, now)
    if ok:
        update_sequence_number(store, command["vehicle_id"], command["sequence_number"])
    return ok, reason
