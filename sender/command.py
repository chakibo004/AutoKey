
import json
from datetime import datetime


ALLOWED_COMMANDS = {"LOCK", "UNLOCK", "START"}


def create_command(vehicle_id, command, sequence_number, timestamp):
    
    # Create a remote vehicle command.

    if not isinstance(vehicle_id, str) or not vehicle_id.strip():
        raise ValueError("Vehicle ID must be a non-empty string")

    if command not in ALLOWED_COMMANDS:
        raise ValueError("Invalid vehicle command")

    if not isinstance(sequence_number, int) or isinstance(sequence_number, bool) or sequence_number < 1:
        raise ValueError("Sequence number must be a positive integer")

    if not isinstance(timestamp, str):
        raise ValueError("Timestamp must be a string")

    try:
        parsed_timestamp = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )
        if parsed_timestamp.utcoffset() is None:
            raise ValueError("Timestamp must include a timezone")
    except ValueError:
        raise ValueError("Timestamp must be a valid ISO 8601 timestamp")

    return {
        "vehicle_id": vehicle_id,
        "command": command,
        "sequence_number": sequence_number,
        "timestamp": timestamp
    }


def serialize_command(command):

    # Convert a command dictionary into consistent JSON bytes.

    if not isinstance(command, dict):
        raise TypeError("Command must be a dictionary")

    required_fields = {
        "vehicle_id",
        "command",
        "sequence_number",
        "timestamp"
    }

    if set(command.keys()) != required_fields:
        raise ValueError("Command must contain exactly the required fields")

    serialized = json.dumps(
        command,
        sort_keys=True,
        separators=(",", ":")
    )

    return serialized.encode("utf-8")
