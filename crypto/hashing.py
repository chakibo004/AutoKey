
import hashlib


def hash_command(serialized_command):
    
    # Generate a SHA-256 hash of a serialized command.

    if not isinstance(serialized_command, bytes):
        raise TypeError("Serialized command must be bytes")

    return hashlib.sha256(serialized_command).hexdigest()
