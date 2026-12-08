#!/usr/bin/env python3
"""Web bridge for the "Steal This Car" presentation.

What it does, in four lines:
  1. Starts the REAL demo processes: Launch_Car.py (port 5000), Attacker_Proxy.py
     (port 6000 -> 5000) and Launch_phone.py --port 6000, exactly like run_demo.sh.
  2. Drives them by typing menu choices into their stdin ("1" = UNLOCK, ...).
  3. Receives the JSON events they emit (demo/helper/events.py, UDP on localhost).
  4. Forwards every event to the browser over a websocket.

No cryptography happens here. The bridge only starts processes, types menu
keys and relays events. Each process's normal terminal output is written to
demo/web/logs/<name>.log so you can still read it.

    python demo/web/server.py            # then open http://localhost:8765
    python demo/web/server.py --record   # also save demo/web/recording.json
    python demo/web/server.py --replay   # no processes: play recording.json (?replay=1)
"""

import argparse
import asyncio
import json
import os
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

from aiohttp import WSMsgType, web

WEB = Path(__file__).resolve().parent
DEMO = WEB.parent
REPO = DEMO.parent
KEYS = REPO / "keys"
LOGS = WEB / "logs"
RECORDING = WEB / "recording.json"

HTTP_PORT = 8765
CAR_PORTS = (5000, 5050)    # macOS AirPlay Receiver often holds 5000 -> fall back to 5050
EVENT_PORT = 8799           # UDP port the launchers send their events to
STEP_TIMEOUT = 20           # seconds to wait for a process to answer

# The five checks the car runs, in order (demo/helper/demo_protocol.py,
# process_command, then security/replay_protection.py, check_command).
GATES = ["unwrap", "gcm", "signature", "sequence", "timestamp"]


def failed_gate(step_failed: str | None, reason: str | None) -> int | None:
    """Map the car's real step_failed/reason onto one of the five gates."""
    if step_failed is None:
        return None
    if step_failed == "replay":
        return 4 if reason == "expired or invalid timestamp" else 3
    return {"unwrap": 0, "gcm": 1, "signature": 2}.get(step_failed, 0)


# --------------------------------------------------------------------- processes

PIDS = LOGS / "pids.json"


def remember_pid(role: str, pid: int) -> None:
    """Note each child's PID so a crashed bridge can clean up on its next start."""
    pids = json.loads(PIDS.read_text()) if PIDS.exists() else {}
    pids[role] = pid
    PIDS.write_text(json.dumps(pids))


def kill_leftovers() -> None:
    """Stop launchers left running by a previous bridge (they would hold ports 5000/6000)."""
    if not PIDS.exists():
        return
    for role, pid in json.loads(PIDS.read_text()).items():
        try:
            if sys.platform == "win32":
                subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
            else:
                os.kill(pid, 15)
        except (OSError, ProcessLookupError):
            pass
    PIDS.unlink()


class DemoProcess:
    """One launcher (car, attacker or phone) running as a child process."""

    def __init__(self, role: str, script: str, args: list[str]):
        self.role = role
        self.script = script
        self.args = args
        self.proc = None

    def start(self) -> None:
        LOGS.mkdir(exist_ok=True)
        env = dict(os.environ)
        env["AUTOKEY_EVENTS"] = str(EVENT_PORT)   # turns the optional hook on
        env["AUTOKEY_ROLE"] = self.role
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        log = open(LOGS / f"{self.role}.log", "a", encoding="utf-8")
        log.write(f"\n===== {time.strftime('%H:%M:%S')}  {self.script} {' '.join(self.args)} =====\n")
        log.flush()
        self.proc = subprocess.Popen(
            [sys.executable, self.script, *self.args],
            cwd=DEMO,                      # same working folder as run_demo.sh
            env=env,
            stdin=subprocess.PIPE,
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        remember_pid(self.role, self.proc.pid)

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def log_tail(self, lines: int = 30) -> str:
        path = LOGS / f"{self.role}.log"
        if not path.exists():
            return ""
        text = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(text[-lines:])

    def type(self, keys: str) -> None:
        """Type one menu choice, as a presenter would in the terminal."""
        if not self.alive():
            raise RuntimeError(f"the {self.role} process is not running")
        self.proc.stdin.write(keys + "\n")
        self.proc.stdin.flush()

    async def stop(self, graceful: bool = True) -> None:
        if not self.alive():
            return
        if graceful:
            # "q" closes the socket cleanly, so the proxy sees a normal hang-up.
            try:
                self.type("q")
            except (OSError, RuntimeError):
                pass
            for _ in range(30):
                if not self.alive():
                    return
                await asyncio.sleep(0.1)
        self.proc.terminate()
        for _ in range(30):
            if not self.alive():
                return
            await asyncio.sleep(0.1)
        self.proc.kill()


# ------------------------------------------------------------------------ bridge

class Bridge:
    def __init__(self, record: bool, car_port: int = 5000):
        self.record = record
        self.car_port = car_port
        self.clients: set[web.WebSocketResponse] = set()
        self.waiters: list[tuple[set[str], asyncio.Future]] = []
        self.lock = asyncio.Lock()
        self.pki = True
        self.car = self.attacker = self.phone = None
        self.segments: list[dict] = []     # recording: one segment per action
        self.state = {"pki": True, "next_sequence": 1, "last_sequence": 0,
                      "captured": False, "swap_armed": False, "busy": False,
                      "car_fingerprint": None, "pairing": None}

    # ----- events in (from the launchers) and out (to the browser)

    def on_event(self, event: dict) -> None:
        """Called for every event, from a launcher or from the bridge itself."""
        name = event["event"]
        self._track_state(event)
        self._broadcast(event)
        if name == "car_result":           # expand into one event per gate
            for gate_event in self._gate_events(event):
                self._broadcast(gate_event)
        for names, future in list(self.waiters):
            if name in names and not future.done():
                future.set_result(event)

    def bridge_event(self, name: str, **data) -> None:
        self.on_event({"event": name, "source": "bridge", "time": time.time(), **data})

    def _gate_events(self, result: dict) -> list[dict]:
        stop = failed_gate(result.get("step_failed"), result.get("reason"))
        events = []
        for index, gate in enumerate(GATES):
            base = {"source": "bridge", "time": time.time(), "gate": index, "name": gate}
            if stop is not None and index == stop:
                events.append({"event": "gate_failed", **base,
                               "step_failed": result.get("step_failed"),
                               "reason": result.get("reason")})
                break
            events.append({"event": "gate_passed", **base})
        return events

    def _track_state(self, event: dict) -> None:
        name = event["event"]
        if name == "car_listening":
            self.state["last_sequence"] = 0       # ReplayStore lives in memory
            self.state["pki"] = event.get("pki", self.pki)
            self.state["car_fingerprint"] = event.get("fingerprint")
            self.state["pairing"] = None
        elif name == "phone_paired":
            self.state["pairing"] = {"pki": event.get("pki")}
            self.state["next_sequence"] = event.get("next_sequence", 1)
        elif name == "phone_pairing_failed":
            self.state["pairing"] = None
        elif name == "car_result" and event.get("last_sequence") is not None:
            self.state["last_sequence"] = event["last_sequence"]
        elif name in ("phone_paired", "phone_result") and event.get("next_sequence"):
            self.state["next_sequence"] = event["next_sequence"]
        elif name == "packet_captured":
            self.state["captured"] = True
        elif name == "swap_armed":
            self.state["swap_armed"] = True
        elif name == "swap_disarmed":
            self.state["swap_armed"] = False

    def _broadcast(self, event: dict) -> None:
        if self.segments:
            segment = self.segments[-1]
            segment["events"].append({"dt": round(time.time() - segment["start"], 3), **event})
        text = json.dumps(event, default=str)
        for ws in list(self.clients):
            asyncio.ensure_future(ws.send_str(text))

    async def wait_for(self, names: set[str], timeout: float = STEP_TIMEOUT) -> dict:
        future = asyncio.get_running_loop().create_future()
        entry = (names, future)
        self.waiters.append(entry)
        try:
            return await asyncio.wait_for(future, timeout)
        finally:
            self.waiters.remove(entry)

    def expect(self, *names: str):
        """Start listening BEFORE triggering an action, so no event is missed."""
        return asyncio.ensure_future(self.wait_for(set(names)))

    # ----- starting and stopping the three processes

    def _pki_args(self) -> list[str]:
        return [] if self.pki else ["--no-pki"]

    async def _await_startup(self, process: DemoProcess, pending: asyncio.Future) -> dict:
        """Wait for a startup event, and stop early if that process has already exited."""
        try:
            while not pending.done():
                if not process.alive():
                    pending.cancel()
                    try:
                        await pending
                    except (asyncio.CancelledError, TimeoutError):
                        pass
                    raise SystemExit(
                        f"The {process.role} stopped during startup.\n"
                        f"Last lines of demo/web/logs/{process.role}.log:\n{process.log_tail()}"
                    )
                await asyncio.sleep(0.2)
            return pending.result()
        except TimeoutError:
            raise SystemExit(
                f"Timed out waiting for the {process.role}.\n"
                f"Last lines of demo/web/logs/{process.role}.log:\n{process.log_tail()}"
            ) from None

    async def start_car(self) -> None:
        self.car = DemoProcess("car", "Launch_Car.py", ["--port", str(self.car_port), *self._pki_args()])
        listening = self.expect("car_listening")
        self.car.start()
        await self._await_startup(self.car, listening)

    async def start_attacker(self) -> None:
        self.attacker = DemoProcess("attacker", "Attacker_Proxy.py", ["--car-port", str(self.car_port)])
        ready = self.expect("proxy_listening")
        self.attacker.start()
        await self._await_startup(self.attacker, ready)

    async def start_phone(self) -> dict:
        """Start the phone; it pairs through the proxy. Returns the pairing outcome."""
        self.phone = DemoProcess("phone", "Launch_phone.py", ["--port", "6000", *self._pki_args()])
        outcome = self.expect("phone_paired", "phone_pairing_failed")
        self.phone.start()
        return await self._await_startup(self.phone, outcome)

    async def stop_all(self) -> None:
        for process in (self.phone, self.attacker, self.car):
            if process is not None:
                await process.stop(graceful=process is not self.car)

    async def start_all(self) -> None:
        self.bridge_event("pki_on" if self.pki else "pki_off")
        await self.stop_all()
        self.state.update(captured=False, swap_armed=False, next_sequence=1)
        await self.start_car()
        await self.start_attacker()
        await self.start_phone()
        self.bridge_event("ready", **self.state)

    async def restart_car_and_phone(self) -> dict:
        """Restart both together: the car's sequence counter lives in memory."""
        await self.phone.stop()
        await self.car.stop(graceful=False)
        await asyncio.sleep(0.3)
        await self.start_car()
        return await self.start_phone()

    # ----- presenter actions

    async def handle(self, request: dict) -> None:
        if self.lock.locked():
            self.bridge_event("busy", note="Still running the previous step.")
            return
        async with self.lock:
            action = request.get("action")
            label = f"{action}:{request.get('command') or request.get('n') or ''}"
            self.segments.append({"action": label, "start": time.time(), "events": []})
            self.state["busy"] = True
            self.bridge_event("action_started", action=label)
            try:
                if action == "phone":
                    await self.phone_command(request["command"])
                elif action == "attack":
                    await self.attack(int(request["n"]))
                elif action == "pki":
                    self.pki = not self.pki
                    await self.start_all()
                elif action == "reset":
                    await self.start_all()
            except (asyncio.TimeoutError, RuntimeError) as error:
                self.bridge_event("ui_error", message=f"{label}: {error or 'timed out'}")
            finally:
                self.state["busy"] = False
                self.bridge_event("action_done", action=label, **self.state)
                if self.record:
                    self.save_recording()

    async def phone_command(self, command: str) -> None:
        key = {"UNLOCK": "1", "LOCK": "2", "START": "3"}[command]
        done = self.expect("phone_result")
        self.phone.type(key)
        await done

    async def attack(self, number: int) -> None:
        if number == 5:
            await self.attack_certificate_swap()
            return
        if number == 4 and not (KEYS / "owner" / "owner_private.pem").exists():
            self.bridge_event("ui_error", message="Attack 4 needs keys/owner/owner_private.pem "
                              "(the phone creates it on first run). Press R to restart the phone.")
            return
        finished = self.expect("attack_result", "ca_refused", "ca_issued", "attack_unavailable")
        self.attacker.type(str(number))
        await finished

    async def attack_certificate_swap(self) -> None:
        """Attack 5: arm the swap, then make the phone pair again THROUGH the proxy."""
        armed = self.expect("swap_armed")
        self.attacker.type("5")
        await armed
        self.bridge_event("scene", note="Swap armed. Restarting car + phone so the phone re-pairs.")
        outcome = await self.restart_car_and_phone()
        if outcome["event"] == "phone_pairing_failed":
            # Certificates ON: the phone refused the impostor. Put things back.
            self.bridge_event("attack5_blocked", reason=outcome.get("reason"))
            await asyncio.sleep(3)
            disarmed = self.expect("swap_disarmed")
            self.attacker.type("d")
            await disarmed
            await self.start_phone()
            self.bridge_event("recovered", **self.state)
            return
        # Certificates OFF: the phone trusted the attacker's key. Send a command.
        self.bridge_event("scene", note="The phone paired with the ATTACKER's key. Sending UNLOCK.")
        await self.phone_command("UNLOCK")

    def save_recording(self) -> None:
        RECORDING.write_text(json.dumps({"segments": self.segments}, indent=1, default=str))


# ------------------------------------------------------------------ web plumbing

class EventProtocol(asyncio.DatagramProtocol):
    def __init__(self, bridge: Bridge):
        self.bridge = bridge

    def datagram_received(self, data, addr):
        try:
            self.bridge.on_event(json.loads(data.decode("utf-8")))
        except (ValueError, KeyError):
            pass


async def websocket(request: web.Request) -> web.WebSocketResponse:
    bridge: Bridge = request.app["bridge"]
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    bridge.clients.add(ws)
    await ws.send_str(json.dumps({"event": "hello", "source": "bridge", **bridge.state}))
    try:
        async for message in ws:
            if message.type == WSMsgType.TEXT:
                asyncio.ensure_future(bridge.handle(json.loads(message.data)))
    finally:
        bridge.clients.discard(ws)
    return ws


async def index(request: web.Request) -> web.FileResponse:
    return web.FileResponse(WEB / "static" / "index.html")


async def recording(request: web.Request) -> web.Response:
    if not RECORDING.exists():
        return web.json_response({"segments": []})
    return web.FileResponse(RECORDING)


def pick_car_port() -> int:
    """Use port 5000 like run_demo.sh, or 5050 if something (AirPlay) already holds it."""
    for port in CAR_PORTS:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                # SO_REUSEADDR: a port the car used a moment ago (TIME_WAIT) is free to reuse;
                # only a program really LISTENING on it (e.g. AirPlay on 5000) makes it busy.
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(("0.0.0.0", port))
                return port
            except OSError:
                print(f"Port {port} is busy, trying the next one.")
    raise SystemExit("Ports 5000 and 5050 are both busy. Run: pkill -f Launch_Car.py  then retry.")


def ensure_ca() -> None:
    registry = KEYS / "ca" / "registry.json"
    registry_ok = False
    if registry.exists():
        try:
            parsed = json.loads(registry.read_text())
            registry_ok = isinstance(parsed, dict) and "CAR_001" in parsed
        except json.JSONDecodeError:
            registry_ok = False
    if (KEYS / "ca" / "ca_cert.pem").exists() and registry_ok:
        return
    print("Manufacturer CA or registry missing. Creating it with demo/generate_ca.py ...")
    subprocess.run([sys.executable, "generate_ca.py"], cwd=DEMO, check=True)


async def main(open_browser: bool, record: bool, replay: bool) -> None:
    LOGS.mkdir(exist_ok=True)
    kill_leftovers()
    bridge = Bridge(record, 0 if replay else pick_car_port())
    if not replay:
        ensure_ca()
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(lambda: EventProtocol(bridge),
                                            local_addr=("127.0.0.1", EVENT_PORT))
    @web.middleware
    async def no_cache(request, handler):
        # Never let the browser keep an old copy of the page or its scripts.
        response = await handler(request)
        response.headers['Cache-Control'] = 'no-store'
        return response
    app = web.Application(middlewares=[no_cache])
    app["bridge"] = bridge
    app.router.add_get("/", index)
    app.router.add_get("/ws", websocket)
    app.router.add_get("/recording.json", recording)
    app.router.add_static("/static", WEB / "static")
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", HTTP_PORT).start()

    url = f"http://localhost:{HTTP_PORT}/"
    if replay:
        # Fallback mode: only serve the page; it plays demo/web/recording.json.
        url += "?replay=1"
    else:
        bridge.segments.append({"action": "startup", "start": time.time(), "events": []})
        try:
            await bridge.start_all()
        except BaseException:
            await bridge.stop_all()
            raise
        print(f"Car on port {bridge.car_port}, attacker proxy on 6000, phone -> 6000.")
    print(f"AutoKey presentation ready at {url}  (Ctrl+C to stop)")
    print(f"Process logs: {LOGS}")
    if open_browser:
        webbrowser.open(url)
    try:
        await asyncio.Event().wait()
    finally:
        if not replay:
            await bridge.stop_all()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AutoKey web presentation bridge")
    parser.add_argument("--open", action="store_true", help="open the browser when ready")
    parser.add_argument("--record", action="store_true",
                        help="save every step to demo/web/recording.json (for ?replay=1)")
    parser.add_argument("--replay", action="store_true",
                        help="do not start the demo processes; play recording.json instead")
    args = parser.parse_args()
    try:
        asyncio.run(main(args.open, args.record, args.replay))
    except KeyboardInterrupt:
        print("\nPresentation stopped.")
