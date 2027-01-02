"""Apple's Target Flags: did a proof of concept really get what it claims?

* TCC flag: both TCC databases have an ``integrity_flag``. ``tccutil flag check`` prints ``modified`` once it was
  changed, which proves write access to the database. Changing it grants nothing.
* Commpage flag: random values chosen at boot. A crash log with the target value in a register proves register
  control, a fault at the target address proves a controlled access, a jump to it proves code execution.

See https://security.apple.com/bounty/target-flags/. Nothing here changes a flag: resetting is left to the user.
"""
from __future__ import annotations

import json
import platform
import re
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional

from . import system

DATABASES = ("user", "system")
SYSTEM_TCC_DB = "/Library/Application Support/com.apple.TCC/TCC.db"
RESET = "tccutil flag reset"

# start of the comm page as a normal process sees it
COMMPAGE = {"arm64": 0x0000000FFFFFC000, "x86_64": 0x00007FFFFFE00000}
COMMPAGE_FIELDS = {"value": 0x320, "address": 0x328, "kernel_value": 0x330, "kernel_address": 0x338}


# --------------------------------------------------------------------------
# TCC flag
# --------------------------------------------------------------------------
def parse_tcc_flag(text: str) -> Dict[str, str]:
    """``User: default`` / ``System: modified`` -> {"user": "default", "system": "modified"}"""
    return {m.group(1).lower(): m.group(2).lower()
            for m in re.finditer(r"^\s*(User|System)\s*:\s*(\w+)", text, re.M | re.I)}


def tcc_flag(run_as: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    """State of both flags, {} where macOS has no such command. The exit code is 1 for an untouched flag."""
    try:
        p = subprocess.run(["tccutil", "flag", "check"], capture_output=True, text=True, timeout=30, **(run_as or {}))
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_tcc_flag(p.stdout + "\n" + p.stderr)


def has_full_disk_access() -> bool:
    """Whether this process, and so the commands it starts, may already open a TCC database."""
    try:
        with open(SYSTEM_TCC_DB, "rb") as fh:
            fh.read(16)
        return True
    except OSError:
        return False


def sip_enabled() -> bool:
    return "enabled" in system.run(["csrutil", "status"]).lower()


def judge(before: Dict[str, str], after: Dict[str, str], fda: bool, sip: bool) -> Dict[str, Any]:
    """Compare the flags around a proof of concept. ``proven`` only when nothing else explains the change."""
    out: Dict[str, Any] = {"before": before, "after": after, "changed": [], "proven": [], "notes": []}
    if not before or not after:
        out["notes"].append("this macOS has no `tccutil flag check`")
        return out
    for db in DATABASES:
        if before.get(db) == "modified":
            out["notes"].append("the %s flag was already modified: run `%s`, then repeat" % (db, RESET))
        elif after.get(db) == "modified":
            out["changed"].append(db)
            if db == "user" and fda:
                out["notes"].append("the user flag changed, but this terminal has Full Disk Access, which already "
                                    "allows it: remove that permission or start the test with `open`")
            elif not sip:
                out["notes"].append("the %s flag changed, but SIP is not enabled: repeat with SIP on" % db)
            else:
                out["proven"].append(db)
    return out


def run_poc(cmd: str, run_as: Optional[Dict[str, Any]] = None, timeout: int = 120, settle: float = 5.0,
            check: Optional[Callable[[], Dict[str, str]]] = None) -> Dict[str, Any]:
    """Run the user's own proof of concept between two flag checks."""
    check = check or (lambda: tcc_flag(run_as))
    before = check()
    if not before:
        return dict(judge({}, {}, False, False), ran=False)
    ran: Dict[str, Any] = {"ran": True, "exit": None, "output": ""}
    try:
        p = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, **(run_as or {}))
        ran["exit"], ran["output"] = p.returncode, p.stdout.decode("utf-8", "replace")[-4000:]
    except subprocess.TimeoutExpired as exc:
        ran["output"] = (exc.stdout or b"").decode("utf-8", "replace")[-4000:]
        ran["timeout"] = True
    except OSError as exc:
        ran["output"] = str(exc)
    # the part that writes may be a service that is still working when the command returns
    end = time.time() + settle
    after = check()
    while after == before and time.time() < end:
        time.sleep(0.5)
        after = check()
    return dict(judge(before, after, has_full_disk_access(), sip_enabled()), **ran)


# --------------------------------------------------------------------------
# Commpage flag
# --------------------------------------------------------------------------
_READER = ("import ctypes,sys\n"
           "print(' '.join('%x' % ctypes.c_uint64.from_address(int(a, 16)).value for a in sys.argv[1:]))")


def commpage_targets() -> Dict[str, int]:
    """Target values of this boot, {} where macOS does not have them. Read in a child: a bad address kills it."""
    base = COMMPAGE.get(platform.machine())
    if not system.IS_MACOS or not base:
        return {}
    out = system.run([sys.executable, "-c", _READER] + ["%x" % (base + o) for o in COMMPAGE_FIELDS.values()]).split()
    if len(out) != len(COMMPAGE_FIELDS):
        return {}
    vals = dict(zip(COMMPAGE_FIELDS, (int(x, 16) for x in out)))
    return vals if vals["value"] and vals["address"] else {}


def read_crash(path: str) -> Dict[str, Any]:
    """Registers of the crashed thread of an ``.ips`` report."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    head, _, body = text.partition("\n")
    try:
        d = json.loads(body) if body.lstrip().startswith("{") else json.loads(text)
    except ValueError:
        raise ValueError("%s is not an .ips crash report of a program" % path)
    threads = d.get("threads") or []
    i = d.get("faultingThread")
    th = threads[i] if isinstance(i, int) and i < len(threads) else next((t for t in threads if t.get("triggered")), None)
    if not th or not th.get("threadState"):
        raise ValueError("%s has no crashed thread with registers" % path)
    regs: Dict[str, int] = {}
    for name, v in th["threadState"].items():
        if name == "x" and isinstance(v, list):
            regs.update({"x%d" % n: r["value"] for n, r in enumerate(v) if isinstance(r, dict) and "value" in r})
        elif isinstance(v, dict) and isinstance(v.get("value"), int):
            regs[name] = v["value"]
    return {"process": d.get("procPath") or d.get("procName") or "?", "time": d.get("captureTime", ""), "registers": regs}


NOT_CONTROL = {"pc", "rip", "far", "cr2", "esr", "err", "trap", "cpsr", "rfl", "rflags"}


def crash_level(regs: Dict[str, int], targets: Dict[str, int]) -> Dict[str, Any]:
    """Strongest control the crash proves: code, access, register, partial or none."""
    value, address = targets["value"], targets["address"]
    pc = regs.get("pc", regs.get("rip"))
    if pc == address:
        return {"level": "code", "detail": "the program counter is the target address"}
    if address in (regs.get("far"), regs.get("cr2")):
        return {"level": "access", "detail": "the access that failed was at the target address"}
    general = {k: v for k, v in regs.items() if k not in NOT_CONTROL}
    full = sorted(k for k, v in general.items() if v == value)
    if full:
        return {"level": "register", "detail": "target value in %s" % ", ".join(full)}
    # Apple gives a partial reward for more than 32 controlled bits
    part = sorted(k for k, v in general.items() if v and any(
        (v ^ value) & m == 0 for m in (0x0000FFFFFFFFFFFF, 0xFFFFFFFFFFFF0000)))
    if part:
        return {"level": "partial", "detail": "48 bits of the target value in %s" % ", ".join(part)}
    return {"level": "none", "detail": "no register holds the target of this boot (the values change on every restart)"}


def describe(res: Dict[str, Any]) -> List[str]:
    """Lines for the terminal and the checklist."""
    out = ["%s flag: %s -> %s" % (db, res["before"].get(db), res["after"].get(db)) for db in DATABASES if res["before"]]
    if res["proven"]:
        out.append("PROVEN: the test wrote to the %s TCC database" % " and ".join(res["proven"]))
    elif res["before"] and not res["changed"]:
        out.append("not proven: no flag changed")
    return out + res["notes"]
