
import pytest

from crypto.hashing import hash_command


def test_hash_command():
    message = b'{"command":"UNLOCK"}'

    result = hash_command(message)

    assert isinstance(result, str)
    assert len(result) == 64


def test_same_input_same_hash():
    message = b'{"command":"UNLOCK"}'

    assert hash_command(message) == hash_command(message)


def test_modified_command_different_hash():
    command1 = b'{"command":"UNLOCK"}'
    command2 = b'{"command":"LOCK"}'

    assert hash_command(command1) != hash_command(command2)


def test_invalid_input():
    with pytest.raises(TypeError):
        hash_command("UNLOCK")
