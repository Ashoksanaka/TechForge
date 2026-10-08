"""Mask comments and string literals so matching sees only code tokens."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MaskedSource:
    original: str
    masked: str
    lines: tuple[str, ...]
    masked_lines: tuple[str, ...]


def mask_source(text: str) -> MaskedSource:
    chars: list[str] = []
    i = 0
    n = len(text)
    in_line = False
    in_block = False
    in_string = False
    in_char = False
    quote = ""
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line:
            if ch == "\n":
                in_line = False
                chars.append("\n")
            else:
                chars.append(" ")
            i += 1
            continue
        if in_block:
            if ch == "*" and nxt == "/":
                chars.extend([" ", " "])
                i += 2
                in_block = False
            else:
                chars.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if in_string or in_char:
            if ch == "\\" and i + 1 < n:
                chars.extend([" ", " "])
                i += 2
                continue
            if ch == quote:
                chars.append(" ")
                in_string = False
                in_char = False
                quote = ""
            else:
                chars.append("\n" if ch == "\n" else " ")
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line = True
            chars.extend([" ", " "])
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block = True
            chars.extend([" ", " "])
            i += 2
            continue
        if ch == '"':
            in_string = True
            quote = '"'
            chars.append(" ")
            i += 1
            continue
        if ch == "'":
            in_char = True
            quote = "'"
            chars.append(" ")
            i += 1
            continue
        chars.append(ch)
        i += 1
    masked = "".join(chars)
    return MaskedSource(
        original=text,
        masked=masked,
        lines=tuple(text.splitlines()),
        masked_lines=tuple(masked.splitlines()),
    )


def line_at(source: MaskedSource, line: int) -> str:
    if line < 1 or line > len(source.lines):
        return ""
    return source.lines[line - 1]


def offset_to_line(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1
