"""Diff two scans (e.g. before/after a macOS update or between betas).

New entitlements, new daemons/mach services, dropped hardening and new
findings are where fresh bugs live: Apple ships new attack surface every
release and this shows it in seconds. ``categories`` sorts what is new by the row of Apple's bounty it could belong to.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Iterable, List, Set, Tuple

from . import bounty, db, surface
from .knowledge import lookup_entitlement


# Groups of imports that decide who may use a service. One that appears in an update is often a silent fix.
CLIENT_CHECKS = {"client_entitlement": "a client entitlement check", "msg_audit_token": "the audit token of each message",
                 "dynamic_code": "a check of the running client's signature", "self_sandbox": "its own sandbox"}


WEB_PROFILE_RE = re.compile(r"WebKit|WebProcess|WebContent", re.I)
APP_PROFILE = "application.sb"
BETA_BUILD_RE = re.compile(r"[a-z]$")


def _load(path: str):
    con = db.readonly(path)
    meta = db.get_meta(con)
    root = str(meta.get("sysroot") or "/").rstrip("/")

    def rel(p):  # so that two disk images mounted in different places can be compared
        return p[len(root):] if root and p and p.startswith(root + "/") else p
    bins = {}
    for r in con.execute("SELECT path, identifier, entitlements, hardened_runtime, lib_validation_off, "
                         "has_launch_constraints, is_apple, risk_score, cdhash, run_as_root, is_running FROM binaries"):
        d = dict(r)
        d["entitlements"] = json.loads(d["entitlements"] or "{}")
        d["checks"] = set()
        d["path"] = rel(d["path"])
        bins[d["path"]] = d
    for p, grp in con.execute("SELECT DISTINCT b.path, i.grp FROM imports i JOIN binaries b ON b.id=i.binary_id "
                              "WHERE i.grp IN (%s)" % ",".join("?" * len(CLIENT_CHECKS)), list(CLIENT_CHECKS)):
        bins[rel(p)]["checks"].add(grp)
    mach = {r[0]: (r[1], rel(r[2])) for r in con.execute(
        "SELECT m.name, m.user, j.program FROM mach_services m LEFT JOIN launchd_jobs j ON j.id=m.job_id")}
    jobs = {r[0]: (r[1], r[2], rel(r[3])) for r in con.execute("SELECT label, domain, user, program FROM launchd_jobs")}
    finds = {(r[0], rel(r[1])): (r[2], r[3], r[4])
             for r in con.execute("SELECT rule, path, severity, title, bounty FROM findings")}
    surf = _load_surface(con, meta, rel)
    con.close()
    return bins, mach, jobs, finds, meta, surf


def _load_surface(con, meta: Dict[str, Any], rel) -> Dict[str, Any]:
    out: Dict[str, Any] = {"recorded": isinstance(meta.get("surface"), dict), "profiles": {}, "drivers": set(),
                           "listeners": set(), "reach": {}, "handlers": {}}
    for r in con.execute("SELECT path, bundle_id, url_schemes, document_types FROM bundles"):
        key = r[1] or rel(r[0])
        h = out["handlers"].setdefault(key, {"path": rel(r[0]), "schemes": set(), "types": set()})
        h["schemes"] |= {x for x in (r[2] or "").split(",") if x}
        h["types"] |= {x for x in (r[3] or "").split(",") if x}
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "sandbox_reach" in tables:
        for name, who in con.execute("SELECT name, who FROM sandbox_reach"):
            if not who.startswith("pid "):  # another process in every scan
                out["reach"].setdefault(who, set()).add(name)
    if out["recorded"]:
        for r in con.execute("SELECT profile, action, op, filter, cond FROM sandbox_rules"):
            out["profiles"].setdefault(r[0], set()).add(tuple(r)[1:])
        out["drivers"] = {tuple(r) for r in con.execute("SELECT bundle_id, kind, class, path FROM drivers")}
        out["listeners"] = {tuple(r) for r in con.execute("SELECT source, program, proto, port, scope FROM listeners")}
    return out


def diff(old_path: str, new_path: str) -> Dict[str, Any]:
    ob, om, oj, of, ometa, osurf = _load(old_path)
    nb, nm, nj, nf, nmeta, nsurf = _load(new_path)
    out: Dict[str, Any] = {
        "old": {"path": old_path, "os": ometa.get("os", {}), "binaries": len(ob)},
        "new": {"path": new_path, "os": nmeta.get("os", {}), "binaries": len(nb)},
    }
    added = sorted(set(nb) - set(ob))
    out["added_binaries"] = [{"path": p, "entitlements": len(nb[p]["entitlements"]), "risk": nb[p]["risk_score"]}
                             for p in added]
    out["removed_binaries"] = sorted(set(ob) - set(nb))
    ent_changes, hardening = [], []
    old_knows_checks = any(b["checks"] & {"dynamic_code", "msg_audit_token", "self_sandbox"} for b in ob.values())
    out["running_changes"] = []
    for p in sorted(set(nb) & set(ob)):
        o, n = ob[p], nb[p]
        # root only because a process was seen running: a difference between two moments, not between two systems
        if o["run_as_root"] != n["run_as_root"] and o["run_as_root"] == o["is_running"] \
                and n["run_as_root"] == n["is_running"]:
            out["running_changes"].append({"path": p, "root_in": "new" if n["run_as_root"] else "old"})
        oe, ne = o["entitlements"], n["entitlements"]
        add = {k: ne[k] for k in ne if k not in oe}
        rem = sorted(k for k in oe if k not in ne)
        chg = {k: {"old": oe[k], "new": ne[k]} for k in ne if k in oe and oe[k] != ne[k]}
        if add or rem or chg:
            weight = max([lookup_entitlement(k)[0] for k in list(add) + list(chg) if lookup_entitlement(k)] or [0])
            ent_changes.append({"path": p, "added": add, "removed": rem, "changed": chg, "weight": weight})
        for fld, label in (("hardened_runtime", "hardened runtime"), ("has_launch_constraints", "launch constraints")):
            if o[fld] and not n[fld]:
                hardening.append({"path": p, "change": "lost " + label})
            elif n[fld] and not o[fld]:
                hardening.append({"path": p, "change": "gained " + label})
        # a scan made before these groups existed has none of them: that is not a change
        if old_knows_checks:
            hardening += [{"path": p, "change": "gained " + CLIENT_CHECKS[c] + " (possible silent fix: look at older "
                           "releases and at similar services)"} for c in sorted(n["checks"] - o["checks"])]
            hardening += [{"path": p, "change": "lost " + CLIENT_CHECKS[c]} for c in sorted(o["checks"] - n["checks"])]
        if n["lib_validation_off"] and not o["lib_validation_off"]:
            hardening.append({"path": p, "change": "library validation now OFF"})
    # entitlements on brand new binaries count as "added" too
    for p in added:
        if nb[p]["entitlements"]:
            weight = max([lookup_entitlement(k)[0] for k in nb[p]["entitlements"] if lookup_entitlement(k)] or [0])
            ent_changes.append({"path": p, "added": nb[p]["entitlements"], "removed": [], "changed": {},
                                "weight": weight, "new_binary": True})
    ent_changes.sort(key=lambda x: -x["weight"])
    out["entitlement_changes"] = ent_changes
    out["hardening_changes"] = hardening
    out["added_mach_services"] = [{"name": m, "user": nm[m][0], "program": nm[m][1]} for m in sorted(set(nm) - set(om))]
    out["removed_mach_services"] = sorted(set(om) - set(nm))
    out["added_jobs"] = [{"label": l, "domain": nj[l][0], "user": nj[l][1], "program": nj[l][2]}
                         for l in sorted(set(nj) - set(oj))]
    out["removed_jobs"] = sorted(set(oj) - set(nj))
    out["new_findings"] = sorted(({"rule": k[0], "path": k[1], "severity": v[0], "title": v[1],
                                   "bounty": v[2]}
                                  for k, v in nf.items() if k not in of),
                                 key=lambda x: ["critical", "high", "medium", "low", "info"].index(x["severity"]))
    out["fixed_findings"] = [{"rule": k[0], "path": k[1], "severity": v[0], "title": v[1]}
                             for k, v in of.items() if k not in nf]
    out["notes"] = _notes(ometa, nmeta, osurf, nsurf)
    out["categories"] = _categories(out, ob, nb, nm, osurf, nsurf)
    return out


# --------------------------------------------------------------------------
# What is new, by bounty category
# --------------------------------------------------------------------------
def _notes(ometa: Dict[str, Any], nmeta: Dict[str, Any], old: Dict[str, Any], new: Dict[str, Any]) -> List[str]:
    out = []

    def scope(m):
        root = str(m.get("sysroot") or "/").rstrip("/")
        roots = {(r[len(root):] or "/") if root and str(r).startswith(root) else r for r in m.get("roots") or []}
        return sorted(r for r in roots if not r.startswith("/System/Cryptexes/"))  # added by the scan when they exist
    if scope(ometa) != scope(nmeta) or ometa.get("include_libraries") != nmeta.get("include_libraries"):
        out.append("the two scans did not cover the same folders: part of what looks new or gone may only be that")
    for name, s in (("older", old), ("newer", new)):
        if not s["recorded"]:
            out.append("the %s scan was made by a version that did not keep sandbox profiles, driver classes and "
                       "listeners: scan again to compare them" % name)
    if old["recorded"] and new["recorded"]:
        for k in ("profiles", "drivers"):
            if bool(old[k]) != bool(new[k]):
                out.append("only one scan has %s: they are not compared"
                           % {"profiles": "sandbox profiles", "drivers": "driver classes"}[k])
        if bool(ometa.get("live")) != bool(nmeta.get("live")):
            out.append("only one scan was made on a running Mac: open ports are not compared")
    if set(old["reach"]) != set(new["reach"]):
        out.append("`machawkeye reach` was run on only one scan: run it on both to compare what macOS really allows")
    if BETA_BUILD_RE.search(str((nmeta.get("os") or {}).get("build") or "")):
        out.append(bounty.BETA_BONUS)
    return out


def _entitlement_category(key: str) -> str:
    if ".tcc." in key or "rootless.storage" in key or "private.security.storage" in key:
        return "tcc"
    if "syspolicy" in key or "quarantine" in key:
        return "gatekeeper"
    if "temporary-exception" in key or "no-sandbox" in key:
        return "sandbox"
    if "iokit" in key or ".kernel." in key or "kext" in key:
        return "kernel"
    return "logic"


def _group(rules: Iterable[Tuple[str, str, str, str]]) -> List[Tuple[str, str, str, List[str]]]:
    """Rules that differ only in their filter, together: (action, operation, condition, filters)."""
    out: Dict[Tuple[str, str, str], List[str]] = {}
    for action, op, filt, cond in rules:
        out.setdefault((action, op, cond), []).append(filt)
    return [k + (sorted(v),) for k, v in sorted(out.items())]


def _names(rules: Iterable[Tuple[str, str, str, str]]) -> Set[str]:
    """Mach services that allow rules name one by one."""
    out = set()
    for action, op, filt, _c in rules:
        if action == "allow" and op.startswith("mach-lookup"):
            out.update(re.findall(r'\(global-name "([^"]+)"\)', filt))
    return out


def _categories(d: Dict[str, Any], ob, nb, nm, old: Dict[str, Any], new: Dict[str, Any]) -> List[Dict[str, Any]]:
    items: Dict[str, List[Dict[str, Any]]] = {c["id"]: [] for c in bounty.CATEGORIES}
    by_bucket = {c["bucket"]: c["id"] for c in bounty.CATEGORIES if c["bucket"]}

    def add(cat: str, weight: int, kind: str, text: str, **more) -> None:
        items[cat].append(dict(weight=weight, kind=kind, text=text, **more))

    def vendor(path: str, cat: str) -> str:
        """Apple pays only for Apple's programs."""
        b = nb.get(path) or ob.get(path)
        return "third_party" if b and not b["is_apple"] else cat

    # findings
    for x in d["new_findings"]:
        cat = by_bucket.get(bounty.bucket(x), "logic")
        w = {"critical": 100, "high": 80, "medium": 50, "low": 20}.get(x["severity"], 5)
        add(cat, w, "finding", "%s: %s" % (x["title"], x["path"]), severity=x["severity"], path=x["path"], rule=x["rule"])
    # entitlements, only those with a known value
    for x in d["entitlement_changes"]:
        for key in list(x["added"]) + list(x["changed"]):
            known = lookup_entitlement(key)
            if known and known[0]:
                add(vendor(x["path"], _entitlement_category(key)), known[0], "entitlement", "%s%s %s %s (%s)" % (
                    x["path"], " (new program)" if x.get("new_binary") else "",
                    "gained" if key in x["added"] else "changed", key, known[1]), path=x["path"], entitlement=key)
    for x in d["hardening_changes"]:
        lost = not x["change"].startswith("gained")
        if lost or "silent fix" in x["change"]:
            add(vendor(x["path"], "logic"), 60 if lost else 45, "hardening", "%s %s" % (x["path"], x["change"]),
                path=x["path"])

    # sandbox profiles
    op, np = old["profiles"], new["profiles"]
    app: Set[str] = set()
    app_names: Set[str] = set()
    web_names: Set[str] = set()

    def serves(name: str) -> str:
        user, program = nm.get(name, ("", ""))
        return "%s (%s%s)" % (name, "root, " if user == "root" else "", program) if program else name
    if np:
        imports = {p: {r[2] for r in rules if r[0] == "import"} for p, rules in list(op.items()) + list(np.items())}
        app = surface.closure(imports, next((p for p in sorted(imports) if os.path.basename(p) == APP_PROFILE), None))
        for p, rules in np.items():
            if p in app:
                app_names |= _names(rules)
            elif WEB_PROFILE_RE.search(p):
                web_names |= _names(rules)
    if op and np:
        for p in sorted(set(op) | set(np)):
            o, n = op.get(p, set()), np.get(p, set())
            gained, gone = n - o, o - n
            who = "app" if p in app else "web" if WEB_PROFILE_RE.search(p) else "own"
            if who == "own" and not (o and n):
                if n:
                    add("sandbox", 10, "profile", "new sandbox profile %s (%d rules)" % (p, len(n)), profile=p)
                continue
            # the same rule under another condition: one line, not one that appears and one that goes
            before = {r[:3]: r[3] for r in sorted(gone)}
            moved = {r for r in gained if r[:3] in before}
            for action, oper, filt, cond in sorted(moved) if who != "own" else ():
                add("browser" if who == "web" else "sandbox", 45, "profile", "%s: %s %s %s now when [%s], before when [%s]" % (
                    os.path.basename(p), action, oper, filt, cond[:120] or "always",
                    before[(action, oper, filt)][:120] or "always"), profile=p, condition=cond)
            same = {r[:3] for r in moved}
            gained, gone = gained - moved, {r for r in gone if r[:3] not in same}
            for looser, rules in ((True, {r for r in gained if r[0] in ("allow", "call")} | {r for r in gone if r[0] == "deny"}),
                                  (False, {r for r in gone if r[0] in ("allow", "call")} | {r for r in gained if r[0] == "deny"})):
                for action, oper, cond, filters in _group(rules):
                    new_side = (action == "deny") != looser
                    cat = "browser" if who == "web" else "sandbox"
                    if who == "app" and oper.startswith("iokit"):
                        cat = "kernel"
                    weight = {"app": 75, "web": 75, "own": 25}[who] - (0 if looser else 15) - (10 if cond else 0)
                    if who == "own" and not looser:
                        weight = 15
                    shown = []
                    for flt in filters:
                        m = re.fullmatch(r'\(global-name "([^"]+)"\)', flt)
                        shown.append(serves(m.group(1)) if m and looser else flt)
                    text = "%s: %s %s %s%s%s" % (
                        os.path.basename(p), "now has" if new_side else "no longer has", action, oper,
                        " " + ", ".join(x for x in shown[:8] if x) if any(shown) else "",
                        " and %d more" % (len(shown) - 8) if len(shown) > 8 else "")
                    if cond:
                        text += " [when %s]" % cond[:160]
                    if not looser:
                        text += " (stricter: possible silent fix)"
                    add(cat, weight, "profile", text, profile=p, looser=looser, filters=filters, condition=cond)
    # what macOS really answered
    for who in sorted(set(old["reach"]) & set(new["reach"])):
        for name in sorted(new["reach"][who] - old["reach"][who]):
            add("sandbox", 85, "reach", "macOS now lets %s call %s" % (
                "any sandboxed app" if who == "app" else "a sandboxed app with ordinary entitlements", serves(name)))
        for name in sorted(old["reach"][who] - new["reach"][who]):
            add("sandbox", 60, "reach", "macOS no longer lets %s call %s (possible silent fix)" % (
                "any sandboxed app" if who == "app" else "a sandboxed app with ordinary entitlements", name))

    # services
    reachable = set().union(*new["reach"].values()) if new["reach"] else app_names
    for x in d["added_mach_services"]:
        root, name = x["user"] == "root", x["name"]
        where = "%s service %s: %s" % ("new root" if root else "new", name, x["program"] or "?")
        if name in web_names:
            add("browser", 70, "service", where + " (named in a WebKit profile)")
        elif name in reachable:
            add("sandbox", 80 if root else 70, "service", where + " (named in the App Sandbox profile or reachable)")
        elif root:
            add(vendor(x["program"], "logic"), 40, "service", where)
    for x in d["added_jobs"]:
        if x["user"] == "root" and not any(s["program"] == x["program"] for s in d["added_mach_services"]):
            add(vendor(x["program"], "logic"), 30, "job", "new root job %s: %s" % (x["label"], x["program"] or "?"))

    # drivers
    if old["drivers"] and new["drivers"]:
        had = {x[1:3] for x in old["drivers"]}
        opened = {r[2] for p in app for r in np.get(p, ()) if r[0] == "allow" and r[1].startswith("iokit-open")}
        fresh: Dict[Tuple[str, str], Tuple[str, str]] = {}
        for bid, kind, cls, path in sorted(new["drivers"]):
            if (kind, cls) not in had:
                fresh.setdefault((kind, cls), (bid, path))
        for (kind, cls), (bid, path) in fresh.items():
            cat = "kernel" if bid.startswith("com.apple.") else "third_party"
            named = any('"%s"' % cls in o for o in opened)
            add(cat, 70 if named else 55 if kind == "user client" else 35, "driver", "new %s class %s in %s%s" % (
                kind, cls, path, " (sandboxed apps may open it)" if named else ""))

    # network
    if old["recorded"] and new["recorded"]:
        live = {s for s in ("launchd", "seen open") if any(x[0] == s for x in old["listeners"])
                and any(x[0] == s for x in new["listeners"])}
        for src, program, proto, port, scope in sorted(new["listeners"] - old["listeners"]):
            if src in live:
                add(vendor(program, "network"), 65 if scope == "network" else 25, "listener", "%s %s %s port %s, %s%s" % (
                    program, "waits on" if src == "launchd" else "was listening on", proto, port, scope,
                    "" if src == "launchd" else " (seen while scanning, may depend on the moment)"))
    for key, h in sorted(new["handlers"].items()):
        o = old["handlers"].get(key)
        cat = "network" if key.startswith("com.apple.") or h["path"].startswith("/System/") else "third_party"
        schemes, types = h["schemes"] - (o["schemes"] if o else set()), h["types"] - (o["types"] if o else set())
        if schemes:
            add(cat, 50, "url scheme", "%s opens %s links%s" % (h["path"], ", ".join(sorted(schemes)[:8]),
                                                                "" if o else " (new bundle)"), values=sorted(schemes))
        if types:
            more = " and %d more" % (len(types) - 8) if len(types) > 8 else ""
            add(cat, 30, "document type", "%s opens %s%s files%s" % (h["path"], ", ".join(sorted(types)[:8]), more,
                                                                    "" if o else " (new bundle)"), values=sorted(types))
    out = []
    for c in bounty.CATEGORIES:
        rows = sorted(items[c["id"]], key=lambda x: (-x["weight"], x["text"]))
        out.append({"id": c["id"], "title": c["title"], "items": rows,
                    "reward": c.get("reward") or bounty.REWARDS[c["bucket"]]["reward"]})
    return out
