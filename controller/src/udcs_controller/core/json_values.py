"""An upper bound on the JSON values in a body, counted before anything parses it.

What a parsed body costs follows its number of values, not its size: 16 MiB of `[],` is
362 MiB of Python lists. Every value but the outermost follows a `[`, `{` or `,`, so those,
outside strings, bound the values. Counting them costs a fraction of parsing them.
"""

from __future__ import annotations

_SLICE = 64 * 1024  # bounds what one step of a large piece allocates


class ValueCounter:
    """Fed a UTF-8 JSON text piece by piece. On text that is not JSON the count is still
    exact up to the first error, which is as far as a parser builds anything."""

    def __init__(self) -> None:
        self.count = 0
        self._in_string = 0
        self._backslash = b""  # an escape whose second character is in the next piece

    def feed(self, piece: bytes) -> int:
        for start in range(0, len(piece), _SLICE):
            # Without escape pairs, every quote that is left opens or closes a string.
            text = self._backslash + piece[start : start + _SLICE]
            text = text.replace(rb"\\", b"").replace(rb"\"", b"")
            self._backslash = b"\\" if text.endswith(b"\\") else b""
            parts = text.removesuffix(b"\\").split(b'"')
            outside = b"".join(parts[self._in_string :: 2])
            self.count += outside.count(b",") + outside.count(b"[") + outside.count(b"{")
            self._in_string ^= (len(parts) - 1) & 1
        return self.count
