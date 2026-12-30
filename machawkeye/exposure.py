"""``machawkeye surface``: what a web page, a sandboxed app or a remote sender can reach, from one scan.

It says where to look (by fuzzing or by reading), not that something is wrong, so nothing is stored as a finding.
Profiles are read as text: conditions are shown, not evaluated, so every list is an upper bound.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Iterable, List, Set, Tuple

from . import bounty, db, patterns, reach, surface

APP_PROFILE = "application.sb"
WEB_PROFILE_RE = re.compile(r"WebKit|WebProcess|WebContent", re.I)
AREAS = ("browser", "kernel", "network")
PAGE = "web page process"
APP = "sandboxed app"

STRING_RE = re.compile(r'#?"((?:[^"\\]|\\.)*)"')
MACH_RE = re.compile(r'\(global-name((?:\s+"[^"]+")+)\)')
IOKIT_RE = re.compile(r'\(iokit-(user-client-class|registry-entry-class|connection)((?:\s+"[^"]+")+)\)')
NOT_RE = re.compile(r"\((?:require-not|not) \((?:[^()]|\([^()]*\))*\)\)")
MACRO_RE = re.compile(r"in macro (\S+)")

# Entitlements of programs that receive something a remote sender starts
REMOTE_RIGHTS = (
    ("com.apple.private.ids.messaging", 60, "receives messages addressed to a phone number or an Apple Account (IDS)"),
    ("com.apple.private.ids.session", 55, "takes part in calls and sessions started by others (IDS)"),
    ("com.apple.private.aps-connection-initiate", 30, "receives push notifications"),
)
# Extension points that read a file nobody opened
FILE_READERS = {"com.apple.quicklook.preview": "draws previews of files",
                "com.apple.quicklook.thumbnail": "draws thumbnails of files",
                "com.apple.quicklook.thumbnail.secure": "draws thumbnails of files",
                "com.apple.spotlight.import": "reads new files to index them"}


def web_process(profile: str) -> str:
    name = os.path.basename(profile)
    if "GPU" in name:
        return "GPU process"
    if "Network" in name:
        return "network process"
    if re.search(r"WebProcess|WebContent", name):
        return PAGE
    return re.sub(r"^com\.apple\.|\.sb$", "", name)


# --------------------------------------------------------------------------
# Profiles
# --------------------------------------------------------------------------
def _mach(text: str) -> Set[str]:
    return {n for m in MACH_RE.finditer(text) for n in STRING_RE.findall(m.group(1))}


def _iokit(text: str) -> Set[Tuple[str, str]]:
    return {(m.group(1), n) for m in IOKIT_RE.finditer(text) for n in STRING_RE.findall(m.group(2))}


def named(profiles: Dict[str, Set[surface.Rule]], start: str) -> Dict[str, Dict[Any, Dict[str, Any]]]:
    """Mach services and driver classes that a profile and its imports name in allow rules.

    {"mach": {name: how}, "iokit": {(kind, class): how}}, where how is {"cond", "imported", "denied"}. A name that is
    allowed without a condition somewhere has no condition.
    """
    imports = {p: {r[2] for r in rules if r[0] == "import"} for p, rules in profiles.items()}
    files = surface.closure(imports, start)
    out: Dict[str, Dict[Any, Dict[str, Any]]] = {"mach": {}, "iokit": {}}
    denied: Dict[str, Set[Any]] = {"mach": set(), "iokit": set()}
    # macros whose body opens one of the two: the names are in the calls
    macros: Dict[str, Set[str]] = {}
    for p in files:
        for action, op, _f, cond in profiles.get(p, ()):
            kind = _kind(op)
            if action == "allow" and kind:
                for m in MACRO_RE.findall(cond):
                    macros.setdefault(m, set()).add(kind)

    def add(kind: str, key: Any, cond: str, imported: bool) -> None:
        had = out[kind].get(key)
        rank = (bool(cond), imported)
        if had is None or rank < (bool(had["cond"]), had["imported"]):
            out[kind][key] = {"cond": cond, "imported": imported, "denied": False}

    for p in sorted(files):
        for action, op, filt, cond in sorted(profiles.get(p, ())):
            if action == "call":
                for kind in macros.get(op, ()):
                    note = "through macro %s" % op + (" and " + cond if cond else "")
                    for s in STRING_RE.findall(filt):
                        if kind == "mach" and s.count(".") > 1 and "/" not in s:
                            add(kind, s, note, p != start)
                        elif kind == "iokit" and re.fullmatch(r"\w+", s):
                            add(kind, ("user-client-class", s), note, p != start)
                continue
            kind = _kind(op)
            if not kind or action not in ("allow", "deny"):
                continue
            find = _mach if kind == "mach" else _iokit
            keys = find(NOT_RE.sub("", filt)) or find(NOT_RE.sub("", cond))  # with-filter keeps the class in cond
            if action == "deny":
                if not cond:
                    denied[kind] |= keys
                continue
            if filt.startswith("(require-all") and not cond:
                cond = "only together with: " + filt
            for k in keys:
                add(kind, k, cond, p != start)
    for kind, keys in denied.items():
        for k in keys & set(out[kind]):
            out[kind][k]["denied"] = True
    return out


def _kind(op: str) -> str:
    return "mach" if op.startswith("mach-lookup") else "iokit" if op.startswith("iokit-open") else ""


def _penalty(how: Dict[str, Any]) -> int:
    return (15 if how["cond"] else 0) + (15 if how["imported"] else 0) + (40 if how["denied"] else 0)


# --------------------------------------------------------------------------
# The three areas
# --------------------------------------------------------------------------
def _start(profiles: Iterable[str], name: str) -> str:
    return next((p for p in sorted(profiles) if os.path.basename(p) == name), "")


def browser(con, profiles: Dict[str, Set[surface.Rule]], sysroot: str = "/") -> Dict[str, Any]:
    rows: Dict[str, Dict[str, Any]] = {}
    counts = {}
    for p in sorted(x for x in profiles if WEB_PROFILE_RE.search(x)):
        who = web_process(p)
        names = named(profiles, p)["mach"]
        if not names:
            continue
        counts[who] = {"profile": p, "own": sum(not h["imported"] for h in names.values()), "all": len(names)}
        for n, how in names.items():
            rows.setdefault(n, {"name": n, "from": {}})["from"][who] = how
    served = {}
    for s in reach.services(con):
        if s["name"] in rows and (s["name"] not in served or s["path"]):
            served[s["name"]] = s
    judged: Dict[str, Dict[str, Any]] = {}
    for n, r in rows.items():
        s = served.get(n) or {}
        r.update(program=surface._short(s.get("path") or s.get("program") or "", sysroot), user=s.get("user") or "", root=False, sandbox="",
                 mig=False, inputs=[], checks=[])
        if s.get("path"):
            j = judged.get(s["path"])
            if j is None:
                f = json.loads(s["facts"] or "{}")
                f["bundle_info"] = json.loads(s["details"] or "{}") if s["details"] else {}
                j = judged[s["path"]] = reach.judge(f)
            r.update({k: j[k] for k in ("root", "sandbox", "mig", "inputs", "checks")})
        r["weight"] = max((60 if w == PAGE else 40) - _penalty(h) for w, h in r["from"].items())
        if r["program"]:
            r["weight"] += 15 * r["root"] + 10 * r["mig"] + 10 * (not r["sandbox"]) + 5 * bool(r["inputs"])
    items = sorted(rows.values(), key=lambda r: (-r["weight"], r["name"]))
    return {"processes": counts, "items": items}


def kernel(con, profiles: Dict[str, Set[surface.Rule]]) -> Dict[str, Any]:
    drivers: Dict[Tuple[str, str], List[Dict[str, str]]] = {}
    total = set()
    for bid, path, kind, cls in con.execute("SELECT bundle_id, path, kind, class FROM drivers"):
        drivers.setdefault(("user-client-class" if kind == "user client" else "registry-entry-class", cls), []).append(
            {"bundle_id": bid, "path": path})
        if kind == "user client":
            total.add(cls)
    who_of = [(p, web_process(p)) for p in sorted(profiles) if WEB_PROFILE_RE.search(p)]
    app = _start(profiles, APP_PROFILE)
    if app:
        who_of.append((app, APP))
    rows: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for p, who in who_of:
        for (kind, cls), how in named(profiles, p)["iokit"].items():
            if kind == "connection":  # older name of the same filter
                kind = "user-client-class"
            r = rows.setdefault((kind, cls), {"class": cls, "kind": kind, "from": {}})
            had = r["from"].get(who)
            if had is None or _penalty(how) < _penalty(had):
                r["from"][who] = how
    for key, r in rows.items():
        r["drivers"] = sorted({d["path"] for d in drivers.get(key, ())})
        r["apple"] = all(d["bundle_id"].startswith("com.apple.") for d in drivers.get(key, ()))
        r["weight"] = max({PAGE: 90, APP: 70}.get(w, 60) - _penalty(h) for w, h in r["from"].items()) \
            + (5 if r["kind"] == "user-client-class" else 0)
    found = {k[1] for k in rows if k[0] == "user-client-class"}
    return {"classes": len(total), "opened": len(total & found),
            "items": sorted(rows.values(), key=lambda r: (-r["weight"], r["class"]))}


def network(con, sysroot: str = "/") -> Dict[str, Any]:
    items: List[Dict[str, Any]] = []
    bins = {}
    root = sysroot.rstrip("/")

    def facts(path: str) -> Dict[str, Any]:
        """Root, own sandbox and vendor of a program; empty when it is not in the scan."""
        if path not in bins:
            r = con.execute("SELECT b.facts, b.is_apple, b.run_as_root, bu.details FROM binaries b LEFT JOIN bundles bu "
                            "ON bu.path=b.bundle WHERE b.path IN (?,?) OR b.realpath=?", (path, root + path, path)).fetchone()
            if r:
                f = json.loads(r["facts"] or "{}")
                f["bundle_info"] = json.loads(r["details"] or "{}") if r["details"] else {}
                bins[path] = {"root": bool(r["run_as_root"]), "sandbox": patterns.is_sandboxed(f),
                              "apple": bool(r["is_apple"]), "extracts": "unarchive" in (f.get("imports") or {})}
            else:
                bins[path] = {}
        return bins[path]

    def add(way: str, weight: int, path: str, text: str, **more) -> None:
        f = facts(path)
        if f:
            weight += 15 * f["root"] + 10 * (not f["sandbox"]) + 10 * f["extracts"] - 30 * (not f["apple"])
        items.append(dict(way=way, weight=weight, program=surface._short(path, sysroot), text=text, root=f.get("root", False),
                          sandbox=f.get("sandbox", ""), extracts=f.get("extracts", False),
                          apple=f.get("apple", path.startswith(("/System/", "/usr/")) and not path.startswith("/usr/local/")), known=bool(f), **more))

    # 1. nobody clicks: a message, a push or a file that only arrives
    rights: Dict[str, Dict[str, int]] = {}
    for path, key in con.execute("SELECT b.path, e.key FROM entitlements e JOIN binaries b ON b.id=e.binary_id "
                                 "WHERE e.key LIKE 'com.apple.private.ids.%' OR e.key LIKE 'com.apple.private.aps-%'"):
        for prefix, w, _t in REMOTE_RIGHTS:
            if key == prefix or key.startswith(prefix + "."):
                rights.setdefault(path, {})[prefix] = w
    text_of = {p: t for p, _w, t in REMOTE_RIGHTS}
    for path, got in rights.items():
        best = sorted(got, key=lambda k: -got[k])
        add("no click", got[best[0]], path, "; ".join(text_of[k] for k in best), rights=best)
    for bundle, details in con.execute("SELECT path, details FROM bundles"):
        d = json.loads(details or "{}")
        what = FILE_READERS.get(d.get("extension_point") or "")
        if not what and bundle.endswith((".mdimporter", ".qlgenerator")):
            what = FILE_READERS["com.apple.spotlight.import" if bundle.endswith(".mdimporter")
                                else "com.apple.quicklook.preview"]
        if what:
            r = con.execute("SELECT path FROM binaries WHERE bundle=? ORDER BY length(path) LIMIT 1", (bundle,)).fetchone()
            types = d.get("extension_types") or []
            add("no click", 25, r[0] if r else bundle, what + (" (%s%s)" % (
                ", ".join(types[:4]), ", ..." if len(types) > 4 else "") if types else ""), types=types)
    # 2. open ports
    ports: Dict[Tuple[str, str], Set[str]] = {}
    for program, proto, port, scope in con.execute("SELECT program, proto, port, scope FROM listeners"):
        ports.setdefault((program, scope), set()).add("%s %s" % (proto, port))
    for (program, scope), ps in ports.items():
        add("open port", 45 if scope == "network" else 5, program, "listens on %s (%s)" % (", ".join(sorted(ps)), scope),
            ports=sorted(ps), scope=scope)
    # 3. one click
    for bundle, schemes, types in con.execute("SELECT path, url_schemes, document_types FROM bundles"):
        schemes, types = ([x for x in (v or "").split(",") if x] for v in (schemes, types))
        if not schemes and not types:
            continue
        r = con.execute("SELECT path FROM binaries WHERE bundle=? ORDER BY is_helper_tool, length(path) LIMIT 1",
                        (bundle,)).fetchone()
        parts = ["%s %s%s" % (label, ", ".join(v[:6]), " and %d more" % (len(v) - 6) if len(v) > 6 else "")
                 for label, v in (("links", schemes), ("files", types)) if v]
        add("one click", 25 if schemes else 10, r[0] if r else bundle, "opens " + "; ".join(parts), schemes=schemes,
            types=types)
    items.sort(key=lambda x: (-x["weight"], x["program"], x["text"]))
    ways: Dict[str, int] = {}
    for x in items:
        ways[x["way"]] = ways.get(x["way"], 0) + 1
    return {"ways": ways, "items": items}


def build(con) -> Dict[str, Any]:
    meta = db.get_meta(con)
    root = str(meta.get("sysroot") or "/")
    notes = []
    profiles: Dict[str, Set[surface.Rule]] = {}
    if not isinstance(meta.get("surface"), dict):
        notes.append("this scan was made by a version that did not keep sandbox profiles, driver classes and "
                     "listeners: scan again")
    else:
        for r in con.execute("SELECT profile, action, op, filter, cond FROM sandbox_rules"):
            profiles.setdefault(r[0], set()).add(tuple(r)[1:])
        if not any(WEB_PROFILE_RE.search(p) for p in profiles):
            notes.append("no WebKit profile in this scan: scan the whole system, or add its Frameworks folders")
        if not meta.get("live"):
            notes.append("not a scan of a running Mac: only the ports that launchd opens are known")
    out = {"notes": notes, "browser": browser(con, profiles, root), "kernel": kernel(con, profiles),
           "network": network(con, root)}
    rewards = {c["id"]: c.get("reward") or bounty.REWARDS[c["bucket"]]["reward"] for c in bounty.CATEGORIES}
    for a in AREAS:
        out[a]["reward"] = rewards[a]
    return out
