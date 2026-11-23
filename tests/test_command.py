
import pytest

from sender.command import create_command, serialize_command


def test_create_command():
    command = create_command(
        "CAR_001",
        "UNLOCK",
        1,
        "2026-11-20T13:00:00Z"
    )

    assert command["vehicle_id"] == "CAR_001"
    assert command["command"] == "UNLOCK"
    assert command["sequence_number"] == 1


def test_invalid_command():
    with pytest.raises(ValueError):
        create_command(
            "CAR_001",
            "FLY",
            1,
            "2026-11-20T13:00:00Z"
        )


def test_invalid_sequence_number():
    with pytest.raises(ValueError):
        create_command(
            "CAR_001",
            "UNLOCK",
            -1,
            "2026-11-20T13:00:00Z"
        )


def test_serialize_command():
    command = create_command(
        "CAR_001",
        "UNLOCK",
        1,
        "2026-11-20T13:00:00Z"
    )

    result = serialize_command(command)

    assert isinstance(result, bytes)
    assert b"CAR_001" in result


def test_consistent_serialization():
    command = create_command(
        "CAR_001",
        "UNLOCK",
        1,
        "2026-11-20T13:00:00Z"
    )

    assert serialize_command(command) == serialize_command(command)
