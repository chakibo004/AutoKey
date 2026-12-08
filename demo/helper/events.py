"""Optional event hook for the web presentation (demo/web/).

The launchers call emit("something_happened", key=value, ...) at interesting
moments. By default this does NOTHING, so the three-terminal demo prints exactly
what it always printed.

The web bridge (demo/web/server.py) turns the hook on by starting each launcher
with the environment variable AUTOKEY_EVENTS=<udp port>. Each event is then also
sent as one small JSON datagram to 127.0.0.1:<port>, where the bridge forwards
it to the browser. Only data that the launcher already prints in its own
terminal is ever emitted.
"""

import json
import os
import socket
import time

_PORT = os.environ.get("AUTOKEY_EVENTS")
_ROLE = os.environ.get("AUTOKEY_ROLE", "")   # "car", "phone" or "attacker"
_SOCKET = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) if _PORT else None


def enabled() -> bool:
    return _SOCKET is not None


def emit(event: str, **data) -> None:
    """Send one event to the web bridge, or do nothing when the hook is off."""
    if _SOCKET is None:
        return
    message = {"event": event, "source": _ROLE, "time": time.time(), **data}
    try:
        _SOCKET.sendto(json.dumps(message, default=str).encode("utf-8"), ("127.0.0.1", int(_PORT)))
    except OSError:
        pass  # the presentation must never break the real demo
