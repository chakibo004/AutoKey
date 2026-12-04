#!/usr/bin/env bash
# AutoKey demo launcher: one terminal each for the car, the attacker, and the phone.
#
# Order matters:
#   1. the car must be listening before the attacker forwards to it,
#   2. the attacker must be listening before the phone connects to it.
#
# The phone is pointed at the ATTACKER on port 6000, not at the car directly.
# That is what puts the man-in-the-middle on the path, so its capture and the
# attack menu actually see traffic.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEMO="$ROOT/demo"

if [[ -x "$ROOT/.venv/bin/python" ]]; then
    PY="$ROOT/.venv/bin/python"
else
    PY="python3"
fi

if ! [[ -f "$ROOT/keys/ca/ca_cert.pem" ]]; then
    echo "Manufacturer CA missing. Creating it with demo/generate_ca.py ..." >&2
    (cd "$DEMO" && "$PY" generate_ca.py)
fi
# Each launcher provisions its OWN key pair + certificate on first run.

open_terminal() {
    local title="$1"
    shift
    local body="$*"
    if command -v gnome-terminal >/dev/null 2>&1; then
        gnome-terminal --title="$title" -- bash -c \
            "cd '$DEMO' && $body; echo; echo 'Session ended. Press Enter to close.'; read"
    elif command -v xterm >/dev/null 2>&1; then
        xterm -T "$title" -e bash -c \
            "cd '$DEMO' && $body; echo; echo 'Session ended. Press Enter to close.'; read" &
    else
        echo "No gnome-terminal or xterm found. Open three terminals and run:" >&2
        echo "  1) $PY demo/Launch_Car.py" >&2
        echo "  2) $PY demo/Attacker_Proxy.py" >&2
        echo "  3) $PY demo/Launch_phone.py --port 6000" >&2
        exit 1
    fi
}

open_terminal "AutoKey - Car"      "$PY Launch_Car.py"
sleep 1
open_terminal "AutoKey - Attacker" "$PY Attacker_Proxy.py"
sleep 1
open_terminal "AutoKey - Phone"    "$PY Launch_phone.py --port 6000"

echo
echo "Launched three terminals:"
echo "  Car      -> port 5000"
echo "  Attacker -> proxy on 6000, forwarding to the car on 5000"
echo "  Phone    -> connects to the ATTACKER on 6000"
echo
echo "Send one UNLOCK from the phone so the attacker captures a packet,"
echo "then drive the attack menu from the attacker terminal."
