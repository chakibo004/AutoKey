"""Panel layout for the phone and vehicle demo logs."""

import shutil
import sys

_USE_COLOR = sys.stdout.isatty()


def _paint(text: str, code: str) -> str:
    if not _USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def _width() -> int:
    return max(72, min(100, shutil.get_terminal_size((88, 24)).columns))


def _rule(title: str, width: int) -> str:
    label = f" {title} "
    fill = width - len(label) - 2
    if fill < 2:
        return f"┌{label[: width - 2]}┐"
    return f"┌{label}{'─' * fill}┐"


def _line(text: str, width: int) -> str:
    room = width - 4
    if len(text) <= room:
        return f"│ {text.ljust(room)} │"
    chunks = [text[index : index + room] for index in range(0, len(text), room)]
    return "\n".join(f"│ {chunk.ljust(room)} │" for chunk in chunks)


def _hex_lines(data: bytes, width: int) -> list[str]:
    room = width - 4
    groups = [data.hex()[index : index + 2] for index in range(0, len(data.hex()), 2)]
    lines = []
    current = ""
    for group in groups:
        piece = group if not current else " " + group
        if len(current) + len(piece) > room:
            lines.append(current)
            current = group
        else:
            current += piece
    if current:
        lines.append(current)
    return lines or [""]


def panel(title: str, blocks: list[tuple]) -> None:
    """Print a boxed panel.

    Each block is ("text", str), ("kv", label, value), or ("hex", label, bytes).
    """
    width = _width()
    print()
    print(_paint(_rule(title, width), "1;36"))
    for block in blocks:
        kind = block[0]
        if kind == "gap":
            print(_line("", width))
            continue
        if kind == "text":
            for row in str(block[1]).splitlines() or [""]:
                print(_line(row, width))
            continue
        if kind == "kv":
            label, value = block[1], block[2]
            print(_line(f"{label:<22} {value}", width))
            continue
        if kind == "hex":
            label, data = block[1], block[2]
            print(_line(_paint(f"{label}   {len(data)} bytes", "2"), width))
            for row in _hex_lines(data, width):
                print(_line(row, width))
    print("└" + "─" * (width - 2) + "┘")


def status(accepted: bool, message: str) -> None:
    title = "ACCEPTED" if accepted else "REJECTED"
    panel(title, [("text", message)])


def banner(title: str, subtitle: str) -> None:
    panel(title, [("text", subtitle)])


def menu(lines: list[str]) -> None:
    panel("AUTOKEY", [("text", line) for line in lines])
