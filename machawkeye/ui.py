"""Tiny terminal rendering helpers (no third-party deps)."""
import json
import os
import shutil
import sys
from typing import Any, Dict, List, Sequence

USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

SEV_COLOR = {"critical": "1;97;41", "high": "1;91", "medium": "1;93", "low": "36", "info": "37", "none": "90"}


def c(text: str, code: str) -> str:
    if not USE_COLOR:
        return text
    return "\033[%sm%s\033[0m" % (code, text)


def sev(s: str) -> str:
    return c(s.upper().ljust(8), SEV_COLOR.get(s, "0"))


def bold(t: str) -> str:
    return c(t, "1")


def dim(t: str) -> str:
    return c(t, "90")


def _cell(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        return json.dumps(v)
    return str(v).replace("\n", " ")


def table(columns: Sequence[str], rows: Sequence[Sequence[Any]], max_width: int = 0) -> str:
    if not columns:
        return "(no columns)"
    width = max_width or shutil.get_terminal_size((160, 40)).columns
    cells = [[_cell(v) for v in r] for r in rows]
    widths = [len(col) for col in columns]
    for r in cells:
        for i, v in enumerate(r):
            widths[i] = max(widths[i], len(v))
    # shrink the widest columns until it fits
    total = sum(widths) + 3 * (len(widths) - 1)
    while total > width and max(widths) > 12:
        i = widths.index(max(widths))
        widths[i] -= 1
        total -= 1

    def fmt(vals):
        out = []
        for i, v in enumerate(vals):
            if len(v) > widths[i]:
                v = v[: widths[i] - 1] + "…"
            out.append(v.ljust(widths[i]))
        return " | ".join(out).rstrip()

    lines = [bold(fmt(list(columns))), "-+-".join("-" * w for w in widths)]
    lines += [fmt(r) for r in cells]
    return "\n".join(lines)


def kv(pairs: List[tuple], indent: int = 2) -> str:
    w = max((len(k) for k, _ in pairs), default=0)
    return "\n".join(" " * indent + dim(k.ljust(w)) + "  " + _cell(v) for k, v in pairs)


def banner() -> str:
    art = r"""
  __  __            _   _                _    _____
 |  \/  | __ _  ___| | | | __ ___      _| | _| ____|_   _  ___
 | |\/| |/ _` |/ __| |_| |/ _` \ \ /\ / / |/ /  _| | | | |/ _ \
 | |  | | (_| | (__|  _  | (_| |\ V  V /|   <| |__| |_| |  __/
 |_|  |_|\__,_|\___|_| |_|\__,_| \_/\_/ |_|\_\_____\__, |\___|
                                                   |___/ v2"""
    return c(art, "1;94")
