"""What an attacker can reach, read from files: sandbox profiles, driver classes and network listeners.

A scan keeps these next to the binaries, so that two scans can be compared. The sandbox profiles are Scheme programs:
the text is read here, not evaluated. A rule inside a condition is kept with the condition, and a rule that a macro
builds is kept as the call. For what macOS really allows a sandboxed app, see ``reach``.
"""
from __future__ import annotations

import os
import plistlib
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

MAX_PROFILE = 4 << 20
MAX_TEXT = 1000

TOKEN_RE = re.compile(r';[^\n]*|#\|.*?\|#|(#?"(?:[^"\\]|\\.)*"|[()]|[\'`]|,@?|[^\s()"\';`,]+)', re.S)
# filters that take several values: each value becomes a rule of its own, so that one more name is one more row
LIST_FILTERS = {"global-name", "global-name-prefix", "global-name-regex", "local-name", "local-name-prefix",
                "xpc-service-name", "xpc-service-name-prefix", "literal", "subpath", "prefix", "regex",
                "home-literal", "home-subpath", "home-prefix", "home-regex", "iokit-user-client-class",
                "iokit-registry-entry-class", "iokit-connection", "preference-domain", "sysctl-name",
                "sysctl-name-prefix", "sysctl-name-regex", "ipc-posix-name", "ipc-posix-name-prefix",
                "appleevent-destination", "notification-name", "extension", "extension-class", "process-path",
                "syscall-number", "syscall-unix", "mach-message-name", "machtrap-number", "kernel-mig-routine",
                "fcntl-command", "socket-option-name", "iokit-method-number", "ioctl-command"}
QUIET_MODIFIERS = {"no-log", "no-report", "report", "telemetry", "telemetry-backtrace", "send-signal", "message",
                   "no-callout", "partial-symbolication"}

Rule = Tuple[str, str, str, str]  # action, operation, filter, condition


# --------------------------------------------------------------------------
# Sandbox profiles
# --------------------------------------------------------------------------
def parse_sexp(text: str) -> List[Any]:
    """Nested lists of strings. Never raises: missing or extra brackets are ignored."""
    top: List[Any] = []
    stack = [top]
    for m in TOKEN_RE.finditer(text):
        tok = m.group(1)
        if tok is None or tok in ("'", "`", ",", ",@"):
            continue
        if tok == "(":
            new: List[Any] = []
            stack[-1].append(new)
            stack.append(new)
        elif tok == ")":
            if len(stack) > 1:
                stack.pop()
        else:
            stack[-1].append(tok)
    return top


def show(form: Any) -> str:
    return form if isinstance(form, str) else "(" + " ".join(show(x) for x in form) + ")"


def _unquote(s: str) -> str:
    return s[1:-1] if len(s) > 1 and s[0] == s[-1] == '"' else s


def defined_macros(forms: List[Any]) -> Set[str]:
    out = set()
    for f in forms:
        if isinstance(f, list) and f:
            if f[0] == "define" and len(f) > 1 and isinstance(f[1], list) and f[1] and isinstance(f[1][0], str):
                out.add(f[1][0])
            out |= defined_macros([x for x in f if isinstance(x, list)])
    return out


def _filters(form: List[Any]) -> List[str]:
    if isinstance(form[0], str) and form[0] in LIST_FILTERS and len(form) > 2 \
            and all(isinstance(x, str) for x in form[1:]):
        return ["(%s %s)" % (form[0], x) for x in form[1:]]
    return [show(form)]


def profile_rules(forms: List[Any], macros: Iterable[str] = ()) -> Set[Rule]:
    """Every allow/deny of a profile, one row per operation and filter, plus its imports and macro calls."""
    out: Set[Rule] = set()
    known = set(macros) | defined_macros(forms)

    def emit(action: str, op: str, filt: str, conds: Tuple[str, ...]) -> None:
        out.add((action, op, filt[:MAX_TEXT], " and ".join(conds)[:MAX_TEXT]))

    def walk(form: Any, conds: Tuple[str, ...]) -> None:
        if not isinstance(form, list) or not form:
            return
        head, rest = form[0], form[1:]
        if not isinstance(head, str):
            for x in form:
                walk(x, conds)
        elif head in ("allow", "deny"):
            ops, filters, nested, extra = [], [], [], conds
            for x in rest:
                if isinstance(x, str):
                    ops.append(x)
                elif not x:
                    continue
                elif x[0] == "with":
                    if len(x) > 1 and show(x[1]) not in QUIET_MODIFIERS:
                        extra += (show(x),)
                elif x[0] == "apply-message-filter":
                    nested.append(x)
                else:
                    filters += _filters(x)
            for op in ops:
                for filt in filters or [""]:
                    emit(head, op, filt, extra)
            for x in nested:
                walk(x[1:], conds + ("messages to " + (" ".join(filters) or "any service"),))
        elif head == "import":
            emit("import", "", _unquote(show(rest[0])) if rest else "", conds)
        elif head == "if":
            test = show(rest[0]) if rest else ""
            for i, x in enumerate(rest[1:]):
                walk(x, conds + (test if i == 0 else "(not %s)" % test,))
        elif head in ("when", "unless", "with-filter"):
            test = show(rest[0]) if rest else ""
            for x in rest[1:]:
                walk(x, conds + ("(not %s)" % test if head == "unless" else test,))
        elif head == "cond":
            for clause in rest:
                if isinstance(clause, list) and clause:
                    for x in clause[1:]:
                        walk(x, conds + (show(clause[0]),))
        elif head == "define":
            name = rest[0] if rest else ""
            inside = (("in macro " + show(name[0]),) if isinstance(name, list) and name else ())
            for x in rest[1:]:
                walk(x, conds + inside)
        else:
            if head in known:
                emit("call", head, " ".join(show(x) for x in rest), conds)
            for x in rest:
                walk(x, conds)

    for f in forms:
        walk(f, ())
    return out


def _short(path: str, sysroot: str) -> str:
    """The path on the scanned system. The same file may sit in a cryptex in one version and outside in another."""
    root = sysroot.rstrip("/")
    if root and path.startswith(root + "/"):
        path = path[len(root):]
    return re.sub(r"^/(System/Cryptexes|private/preboot/Cryptexes)/(OS|App)(?=/)", "", path)


def read_profiles(paths: Iterable[str], sysroot: str = "/") -> Dict[str, Set[Rule]]:
    parsed: Dict[str, List[List[Any]]] = {}
    for p in paths:
        try:
            with open(p, "rb") as fh:
                data = fh.read(MAX_PROFILE)
        except OSError:
            continue
        if b"\0" in data[:4096]:
            continue
        parsed.setdefault(_short(p, sysroot), []).append(parse_sexp(data.decode("utf-8", "replace")))
    macros: Set[str] = set()
    for texts in parsed.values():
        for forms in texts:
            macros |= defined_macros(forms)
    return {p: set().union(*(profile_rules(forms, macros) for forms in texts)) for p, texts in parsed.items()}


# --------------------------------------------------------------------------
# Drivers
# --------------------------------------------------------------------------
def read_drivers(plists: Iterable[str], sysroot: str = "/") -> List[Tuple[str, str, str, str, str]]:
    """(bundle id, path, kind, class, provider). A user client is what a program opens to talk to the driver."""
    out = set()
    for p in plists:
        try:
            with open(p, "rb") as fh:
                pl = plistlib.load(fh)
        except Exception:
            continue
        persons = pl.get("IOKitPersonalities") if isinstance(pl, dict) else None
        if not isinstance(persons, dict):
            continue
        where = _short(p, sysroot)
        where = re.sub(r"(/Contents)?/Info\.plist$", "", where)
        for per in persons.values():
            if not isinstance(per, dict):
                continue
            provider = str(per.get("IOProviderClass") or "")
            for kind, key in (("driver", "IOClass"), ("user client", "IOUserClientClass"),
                              ("DriverKit class", "IOUserClass")):
                if isinstance(per.get(key), str) and per[key]:
                    out.add((str(pl.get("CFBundleIdentifier", "")), where, kind, per[key], provider))
    return sorted(out)


# --------------------------------------------------------------------------
# Network listeners
# --------------------------------------------------------------------------
LOCAL_NAMES = ("127.", "::1", "localhost", "fe80::1%lo0")
DYNAMIC_PORT = 49152
NETSTAT_RE = re.compile(r"^(tcp|udp)\S*\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s+(?:([A-Z][A-Z_0-9]+)\s+)?(?:\d+\s+){4}"
                        r"(?:(\S.*?):)?(\d+)\s")


def job_listeners(j: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """(protocol, port, scope) of the network sockets that launchd opens for a job."""
    out = set()
    socks = j.get("socket_defs") or {}
    for v in socks.values():
        for s in v if isinstance(v, list) else [v]:
            if not isinstance(s, dict) or s.get("SockPathName") or s.get("SecureSocketWithKey") \
                    or s.get("SockPassive") is False or not s.get("SockServiceName"):
                continue
            proto = "udp" if s.get("SockType") == "dgram" or s.get("SockProtocol") == "UDP" else "tcp"
            node = str(s.get("SockNodeName") or "")
            out.add((proto, str(s["SockServiceName"]), "this Mac only" if node.startswith(LOCAL_NAMES) else "network"))
    return sorted(out)


def parse_netstat(text: str, by_pid: Dict[int, str]) -> Set[Tuple[str, str, str, str]]:
    """(program, protocol, port, scope) from ``netstat -anv``. Ports that change at every start read "dynamic"."""
    out = set()
    for line in text.splitlines():
        m = NETSTAT_RE.match(line + " ")
        if not m:
            continue
        proto, local, foreign, state, name, pid = m.groups()
        host, _, port = local.rpartition(".")
        if not port.isdigit() or (proto == "tcp" and state != "LISTEN") or (proto == "udp" and foreign != "*.*"):
            continue
        out.add((by_pid.get(int(pid)) or name or "pid " + pid, proto,
                 "dynamic" if int(port) >= DYNAMIC_PORT else port,
                 "this Mac only" if host.startswith(LOCAL_NAMES) else "network"))
    return out


# --------------------------------------------------------------------------
# Storage
# --------------------------------------------------------------------------
def store(con, profiles: Dict[str, Set[Rule]], drivers: List[Tuple[str, str, str, str, str]],
          listeners: Iterable[Tuple[str, str, str, str, str]]) -> Dict[str, int]:
    con.executemany("INSERT INTO sandbox_rules VALUES (?,?,?,?,?)",
                    [(p,) + r for p, rules in sorted(profiles.items()) for r in sorted(rules)])
    con.executemany("INSERT INTO drivers VALUES (?,?,?,?,?)", drivers)
    listeners = sorted(set(listeners))
    con.executemany("INSERT INTO listeners VALUES (?,?,?,?,?)", listeners)
    return {"profiles": len(profiles), "rules": sum(len(r) for r in profiles.values()), "drivers": len(drivers),
            "listeners": len(listeners)}


def closure(imports: Dict[str, Set[str]], start: Optional[str]) -> Set[str]:
    """A profile and everything it imports. Imports name a file, with or without its folder."""
    by_name: Dict[str, str] = {}
    for p in sorted(imports, reverse=True):
        by_name[os.path.basename(p)] = p
    out: Set[str] = set()
    todo = [start] if start else []
    while todo:
        p = todo.pop()
        if p in out:
            continue
        out.add(p)
        todo += [by_name[os.path.basename(i)] for i in imports.get(p, ()) if os.path.basename(i) in by_name]
    return out
