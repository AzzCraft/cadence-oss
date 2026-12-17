"""Legacy Python serialization reference retained for historical tests.

This helper preserves the bytes expected by existing Python fixtures. It is
not a cross-language byte-equivalence or RFC 8785/JCS contract. The runtime
implementation lives at ``cadence-core/internal/canonicaljson/``; string
escaping and number formatting may differ from this helper. New wire-format
claims require the selected protocol's contract and conformance tests.

Historical Python rules:
    - object keys sorted lexicographically (UTF-8 codepoint order)
    - strings escaped with the JSON spec subset (no \\u for non-ASCII unless
      necessary)
    - integers serialised without trailing ``.0``
    - floats serialised with ``repr``-equivalent shortest round-trip form
    - no insignificant whitespace
"""

from __future__ import annotations

import json
import math
from typing import Any


def canonicalize(value: Any) -> bytes:
    return _encode(value).encode("utf-8")


def _encode(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("NaN/Infinity not allowed in canonical JSON")
        # Preserve the historical Python encoding of int-valued floats.
        if value.is_integer():
            return str(int(value))
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode(v) for v in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0])
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _encode(v) for k, v in items) + "}"
    raise TypeError(f"cannot canonicalize {type(value).__name__}")
