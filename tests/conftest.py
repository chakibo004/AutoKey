import pytest

from crypto.signatures import generate_owner_keypair


@pytest.fixture(scope="session")
def owner_keypair():
    return generate_owner_keypair()