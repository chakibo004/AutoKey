"""
security/replay_protection.py  -  Member 5 (Faiyaj)

Stops REPLAY ATTACKS: an attacker records a valid "UNLOCK" command and sends
it again later. The old command still has a valid signature, so the vehicle
needs extra checks:

1. Rolling sequence counter: a new command must have a HIGHER sequence_number
   than the last command the vehicle accepted for that vehicle_id.
2. Timestamp window: the command must be recent (at most MAX_AGE_SECONDS old,
   and not more than MAX_FUTURE_SECONDS in the future).

Order on the vehicle:
    unwrap key -> decrypt -> verify signature -> check_command() -> execute
    -> update_sequence_number()
The counter is updated ONLY after the signature is verified. Otherwise an
attacker could send a fake command with a huge sequence_number and block all
real commands.

Timestamps follow Member 1's format: an ISO 8601 string with a timezone,
e.g. "2026-11-25T21:00:00Z" or "2026-11-25T21:00:00+00:00".
"""

from datetime import datetime, timezone

MAX_AGE_SECONDS = 30      # older commands are rejected
MAX_FUTURE_SECONDS = 5    # small allowance for slightly different clocks


class ReplayStore:
    """Remembers the last accepted sequence_number for each vehicle."""

    def __init__(self):
        self._last_sequence = {}

    def get_last(self, vehicle_id):
        return self._last_sequence.get(vehicle_id, 0)   # 0 = nothing accepted yet

    def set_last(self, vehicle_id, sequence_number):
        self._last_sequence[vehicle_id] = sequence_number


def _parse_timestamp(timestamp):
    """Turn Member 1's ISO 8601 string into a timezone-aware datetime, or None."""
    if not isinstance(timestamp, str):
        return None
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.utcoffset() is None:
        return None
    return parsed


def validate_sequence_number(store: ReplayStore, vehicle_id, sequence_number) -> bool:
    """True if sequence_number is a positive integer higher than the last accepted one."""
    if not isinstance(sequence_number, int) or isinstance(sequence_number, bool):
        return False
    if sequence_number < 1:
        return False
    return sequence_number > store.get_last(vehicle_id)


def validate_timestamp(timestamp, now=None,
                       max_age=MAX_AGE_SECONDS, max_future=MAX_FUTURE_SECONDS) -> bool:
    """True if the ISO 8601 timestamp is within the allowed time window."""
    parsed = _parse_timestamp(timestamp)
    if parsed is None:
        return False
    if now is None:
        now = datetime.now(timezone.utc)
    age = (now - parsed).total_seconds()
    return -max_future <= age <= max_age


def check_command(store: ReplayStore, command: dict, now=None):
    """
    Run both replay checks on a command whose signature was ALREADY verified.
    Returns (True, "OK") or (False, reason). Does NOT update the counter.
    """
    if not isinstance(command, dict):
        return False, "command is not a dictionary"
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


def update_sequence_number(store: ReplayStore, vehicle_id, sequence_number) -> None:
    """Call only AFTER the command has been fully authenticated and accepted."""
    store.set_last(vehicle_id, sequence_number)


def accept_command(store: ReplayStore, command: dict, now=None):
    """Check the command and, if it passes, update the counter."""
    ok, reason = check_command(store, command, now)
    if ok:
        update_sequence_number(store, command["vehicle_id"], command["sequence_number"])
    return ok, reason
