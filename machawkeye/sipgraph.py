"""SIP inheritance graph.

A process with ``com.apple.rootless.install.heritable`` passes its right to
modify SIP-protected locations to every process it spawns, and those to theirs.
Each descendant is therefore SIP-capable attack surface even though it holds no
entitlement itself (``shove`` launched by ``system_installd`` in the Floro bug).

Edges ``parent -> child`` come from:

* ``path``      the parent contains the child's absolute path (or its bundle path)
                and imports a spawn API (posix_spawn, NSTask, exec*, system, popen)
* ``name``      the child sits in Resources/Helpers/Support of a framework or bundle
                the parent links / lives in, and the parent contains the child's
                file name as a string (``NSBundle pathForResource:@"shove"``)
* ``sibling``   helper next to the parent in its own framework's Resources, name not
                found (the spawn code may live in the framework, i.e. the shared cache):
                low-confidence lead, shown by default
* ``bundle``    helper of a linked framework, name not found (``--low`` only)
* ``observed``  seen at runtime (``machawkeye watch`` / traces): confirmed

Scripts referenced by path are nodes too (an attacker-writable script run by a
SIP-heritable parent is a direct SIP bypass).
"""
from __future__ import annotations

import json
import mmap
import os
from collections import deque
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from . import db as dbm
from . import rules

CONF_ORDER = {"observed": 0, "path": 1, "name": 2, "sibling": 3, "bundle": 4}
CONFIDENCE = {"observed": "confirmed", "path": "high", "name": "medium", "sibling": "low", "bundle": "low"}
HELPER_DIRS = ("/Resources/", "/Helpers/", "/Support/", "/MacOS/", "/Executables/", "/bin/", "/libexec/")
INHERIT_RULES = {"SIP-FLAG-OPS", "FS-TMP-RACE", "SIP-INHERITOR-WRITABLE", "SIP-INHERITOR-INTERPRETER"}
INTERPRETERS = {"sh", "bash", "zsh", "dash", "csh", "tcsh", "ksh", "perl", "python", "python3", "ruby",
                "osascript", "node", "env"}
MAX_DEPTH = 6
# helper names too common to prove a reference by themselves
GENERIC_NAMES = {"helper", "update", "updater", "agent", "daemon", "service", "server", "client", "tool", "main",
                 "launcher", "install", "installer", "setup", "run", "start", "test", "info", "version", "debug"}


def _container(path: str) -> str:
    """Enclosing .framework / .app / .bundle / .xpc directory ('' if none)."""
    parts = path.split("/")
    for i in range(len(parts) - 1, 0, -1):
        if parts[i].endswith((".framework", ".app", ".bundle", ".xpc", ".appex", ".plugin")):
            return "/".join(parts[:i + 1])
    return ""


def _contains(path: str, needles: Iterable[bytes]) -> Set[bytes]:
    found: Set[bytes] = set()
    needles = [n for n in needles if n]
    if not needles:
        return found
    try:
        with open(path, "rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            if size == 0:
                return found
            with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                for n in needles:
                    if mm.find(b"\x00" + n + b"\x00") >= 0 or mm.find(b"/" + n + b"\x00") >= 0:
                        found.add(n)
    except (OSError, ValueError):
        pass
    return found


class Graph:
    def __init__(self, con, sysroot: Optional[str] = None):
        self.con = con
        if sysroot is None:
            try:
                sysroot = dbm.get_meta(con).get("sysroot") or "/"
            except Exception:
                sysroot = "/"
        self.sysroot = sysroot
        self.nodes: Dict[str, Dict[str, Any]] = {}      # path -> binary row (+facts)
        self.by_real: Dict[str, str] = {}
        self.by_bundle: Dict[str, str] = {}             # bundle path -> main executable path
        self.by_container: Dict[str, List[str]] = {}    # framework/bundle -> helper executables inside
        self.scripts: Dict[str, Dict[str, Any]] = {}
        self.observed: Dict[str, List[Tuple[str, str]]] = {}
        self.heritable: Set[str] = set(roots(con))
        self._load()

    def _load(self):
        for r in self.con.execute("SELECT id, path, realpath, bundle, facts, is_apple, writable, writable_reason "
                                  "FROM binaries WHERE filetype = 'execute'"):
            d = dict(r)
            self.nodes[d["path"]] = d
            if d["realpath"]:
                self.by_real[d["realpath"]] = d["path"]
            facts = json.loads(d["facts"] or "{}")
            if facts.get("is_bundle_main") and d["bundle"]:
                self.by_bundle[d["bundle"]] = d["path"]
            c = _container(d["path"])
            if c and any(h in d["path"][len(c):] for h in HELPER_DIRS):
                self.by_container.setdefault(c, []).append(d["path"])
        for r in self.con.execute("SELECT path, interpreter, writable, writable_reason FROM scripts"):
            self.scripts[r["path"]] = dict(r)
        try:
            for r in self.con.execute("SELECT parent_path, child_path, args FROM exec_observations"):
                self.observed.setdefault(r["parent_path"], []).append((r["child_path"], r["args"]))
        except Exception:
            pass

    def facts(self, path: str) -> Dict[str, Any]:
        n = self.nodes.get(path)
        if not n:
            return {}
        if "_facts" not in n:
            n["_facts"] = json.loads(n["facts"] or "{}")
        return n["_facts"]

    def resolve(self, p: str) -> Optional[str]:
        p = p.rstrip("/")
        if p in self.nodes:
            return p
        if p in self.by_real:
            return self.by_real[p]
        if p in self.by_bundle:
            return self.by_bundle[p]
        rp = os.path.realpath(p)
        if rp in self.by_real:
            return self.by_real[rp]
        return None

    def children(self, path: str) -> List[Dict[str, Any]]:
        """Edges out of ``path`` (deduplicated, best confidence kept)."""
        f = self.facts(path)
        spawns = bool((f.get("imports") or {}).get("process_spawn"))
        out: Dict[str, Dict[str, Any]] = {}

        def add(child, kind, ev, node_kind="binary"):
            if child == path:
                return
            cur = out.get(child)
            if cur is None or CONF_ORDER[kind] < CONF_ORDER[cur["kind"]]:
                out[child] = {"child": child, "kind": kind, "confidence": CONFIDENCE[kind], "evidence": ev,
                              "node_kind": node_kind}

        for child, args in self.observed.get(path, []):
            add(self.resolve(child) or child, "observed", {"args": args},
                "script" if child in self.scripts else "binary")
        if spawns:
            for s in (f.get("path_strings") or []) + (f.get("interesting_strings") or []):
                if not s.startswith("/"):
                    continue
                if self.sysroot not in ("", "/"):
                    s = os.path.join(self.sysroot, s.lstrip("/"))
                s0 = s.split(" ")[0] if s.split(" ")[0] in self.nodes or s.split(" ")[0] in self.scripts else s
                tgt = self.resolve(s0)
                if tgt:
                    add(tgt, "path", {"string": s})
                elif s0 in self.scripts:
                    add(s0, "path", {"string": s}, "script")
        # a heritable root needs no spawn import of its own: daemons often spawn through their framework,
        # which lives in the dyld shared cache (system_installd -> PackageKit -> shove). A plain helper
        # without spawn imports does not fan out to its neighbours.
        if not spawns and path not in self.heritable:
            return sorted(out.values(), key=lambda e: (CONF_ORDER[e["kind"]], e["child"]))
        containers = set()
        own = _container(path)
        if own:
            containers.add(own)
        for d in f.get("dylibs") or []:
            for cand in (d.get("resolved") or "", d.get("raw") or ""):
                if cand.startswith("/") and self.sysroot not in ("", "/") and not cand.startswith(self.sysroot):
                    cand = os.path.join(self.sysroot, cand.lstrip("/"))
                c = _container(cand)
                if c.endswith(".framework"):
                    containers.add(c)
        cands = []
        for c in containers:
            cands += [p for p in self.by_container.get(c, []) if p != path]
        if cands:
            names = {os.path.basename(p).encode(): p for p in cands
                     if len(os.path.basename(p)) >= 4 and os.path.basename(p).lower() not in GENERIC_NAMES}
            hits = _contains(path, list(names))
            for n, p in names.items():
                if n in hits:
                    add(p, "name", {"string": n.decode(), "container": _container(p)})
                elif own and _container(p) == own and "/Resources/" in p and "/Resources/" in path:
                    # helper next to the parent in its own framework's Resources (system_installd / shove):
                    # the spawn code often lives in the framework (shared cache), so the name is not here
                    add(p, "sibling", {"container": own})
                else:
                    add(p, "bundle", {"container": _container(p)})
        return sorted(out.values(), key=lambda e: (CONF_ORDER[e["kind"]], e["child"]))


def known_starter(con, path: str) -> bool:
    """Does anything we know of start ``path``: a launchd job, a mach client, an app, a CLI, an XPC host?"""
    if "/XPCServices/" in path or ".app/Contents/MacOS/" in path or "/bin/" in path or "/sbin/" in path:
        return True
    return bool(con.execute(
        "SELECT 1 FROM binaries b WHERE b.path=? AND (EXISTS (SELECT 1 FROM launchd_jobs j WHERE j.binary_id=b.id "
        "OR j.program=b.path) OR EXISTS (SELECT 1 FROM mach_services m WHERE m.binary_id=b.id))", (path,)).fetchone())


def roots(con) -> List[str]:
    rows = con.execute("SELECT b.path FROM binaries b JOIN entitlements e ON e.binary_id=b.id "
                       "WHERE e.key='com.apple.rootless.install.heritable' AND e.value NOT IN ('false', '0') "
                       "ORDER BY b.path").fetchall()
    return [r[0] for r in rows]


def build(con, include_low: bool = False, write: bool = True, sysroot: Optional[str] = None) -> Dict[str, Any]:
    """Compute edges + inheritors from every heritable root, store them and the inheritor findings."""
    g = Graph(con, sysroot)
    edges: List[Dict[str, Any]] = []
    inheritors: Dict[str, Dict[str, Any]] = {}
    for root in roots(con):
        if root not in g.nodes:
            continue
        q = deque([(root, 0, [root])])
        seen = {root}
        while q:
            node, depth, chain = q.popleft()
            if depth >= MAX_DEPTH or node not in g.nodes:
                continue
            for e in g.children(node):
                if e["kind"] == "bundle" and not include_low:
                    continue
                edges.append(dict(e, parent=node))
                child = e["child"]
                if child in seen:
                    continue
                seen.add(child)
                # a chain is as strong as its weakest edge
                kinds = [e["kind"]] + ([inheritors[(node, root)]["kind"]] if (node, root) in inheritors else [])
                kind = max(kinds, key=lambda k: CONF_ORDER[k])
                inheritors[(child, root)] = {"path": child, "root": root, "depth": depth + 1, "via": chain + [child],
                                             "kind": kind, "confidence": CONFIDENCE[kind],
                                             "node_kind": e["node_kind"]}
                q.append((child, depth + 1, chain + [child]))
    # entitled heritable roots are not "inheritors" of themselves
    rset = set(roots(con))
    inheritors = {k: v for k, v in inheritors.items() if k[0] not in rset}
    best: Dict[str, Dict[str, Any]] = {}
    for v in inheritors.values():
        cur = best.get(v["path"])
        if cur is None or (CONF_ORDER[v["kind"]], v["depth"]) < (CONF_ORDER[cur["kind"]], cur["depth"]):
            best[v["path"]] = v
    findings = _inheritor_findings(g, best)
    if write:
        _store(con, g, edges, inheritors, findings)
    return {"roots": roots(con), "edges": edges, "inheritors": list(inheritors.values()), "findings": findings}


def _inheritor_findings(g: Graph, inheritors: Dict[str, Dict[str, Any]]) -> List[Tuple[str, Any]]:
    out: List[Tuple[str, Any]] = []
    for path, inh in inheritors.items():
        started = inh["confidence"] == "confirmed" or known_starter(g.con, inh["root"])
        src = {"root": inh["root"], "depth": inh["depth"], "via": inh["via"], "confidence": inh["confidence"],
               "root_has_known_starter": started}
        if inh["node_kind"] == "script":
            sc = g.scripts.get(path, {})
            if sc.get("writable"):
                out.append((path, rules.Finding(
                    "SIP-INHERITOR-WRITABLE", "Attacker-writable script runs with inherited SIP rights", "critical",
                    "sip", "%s is executed by SIP-heritable %s and the attacker can modify it (%s): SIP bypass."
                    % (path, inh["root"], sc.get("writable_reason")), src,
                    "Edit the script, trigger the parent (`machawkeye triggers`), write into a SIP-protected path.",
                    rules.BOUNTY["logic"], [rules.REFERENCES["sip"]])))
            continue
        node = g.nodes.get(path)
        if not node:
            continue
        f = dict(g.facts(path))
        f["sip_inherited_from"] = src
        sev_cap = {"confirmed": None, "high": None, "medium": "high", "low": "medium"}[inh["confidence"]]
        found = [x for x in rules.evaluate(f) if x.rule in ("SIP-FLAG-OPS", "FS-TMP-RACE")]
        if node.get("writable"):
            found.append(rules.Finding(
                "SIP-INHERITOR-WRITABLE", "Attacker-writable binary runs with inherited SIP rights", "critical", "sip",
                "%s is spawned by SIP-heritable %s and the attacker can replace it (%s)."
                % (path, inh["root"], node.get("writable_reason")), src,
                "Replace it, trigger the parent, write into a SIP-protected path.", rules.BOUNTY["logic"],
                [rules.REFERENCES["sip"]]))
        if os.path.basename(path) in INTERPRETERS:
            found.append(rules.Finding(
                "SIP-INHERITOR-INTERPRETER", "Interpreter %s runs with inherited SIP rights" % os.path.basename(path),
                "high", "sip",
                "SIP-heritable %s runs %s: its environment and startup files (zsh .zshenv/ZDOTDIR, BASH_ENV, "
                "PERL5OPT, PYTHONPATH...) or script arguments may be attacker-controlled (Shrootless pattern)."
                % (inh["root"], path), src,
                "sudo machawkeye verify <id> --trace 60 (look at the child's args / env / cwd).",
                rules.BOUNTY["logic"], [rules.REFERENCES["sip"]]))
        for x in found:
            if not started and x.rule != "SIP-INHERITOR-WRITABLE" and x.severity in ("critical", "high"):
                x.severity = "medium"  # running the child yourself gives no SIP rights: its root must run first
                x.detail += (" Nothing we know of starts %s (no launchd job, mach service or direct launch), "
                             "so first find who runs it." % os.path.basename(inh["root"]))
            if sev_cap and rules.SEVERITY_ORDER.index(x.severity) < rules.SEVERITY_ORDER.index(sev_cap):
                x.severity = sev_cap  # weak edge: cap until a trace confirms it
            x.evidence = dict(x.evidence, inherited_from=src)
            out.append((path, x))
    return out


def _store(con, g: Graph, edges, inheritors, findings) -> None:
    con.execute("DELETE FROM spawn_edges")
    con.execute("DELETE FROM sip_inheritors")
    ids = {p: n["id"] for p, n in g.nodes.items()}
    con.executemany("INSERT INTO spawn_edges VALUES (?,?,?,?,?,?,?)",
                    [(ids.get(e["parent"]), e["parent"], ids.get(e["child"]), e["child"], e["kind"], e["confidence"],
                      json.dumps(e["evidence"])) for e in edges])
    con.executemany("INSERT INTO sip_inheritors VALUES (?,?,?,?,?,?,?,?)",
                    [(i["path"], ids.get(i["path"]), i["root"], ids.get(i["root"]), i["depth"], json.dumps(i["via"]),
                      i["confidence"], i["node_kind"]) for i in inheritors.values()])
    # replace previous inheritance-derived findings (findings with evidence.inherited_from)
    con.execute("DELETE FROM findings WHERE rule IN ('SIP-INHERITOR-WRITABLE', 'SIP-INHERITOR-INTERPRETER') "
                "OR (rule IN ('SIP-FLAG-OPS', 'FS-TMP-RACE') AND evidence LIKE '%\"inherited_from\"%')")
    for path, x in findings:
        bid = ids.get(path)
        # a binary may already carry the same rule from its own entitlements: keep that one
        if bid and con.execute("SELECT 1 FROM findings WHERE binary_id=? AND rule=?", (bid, x.rule)).fetchone():
            continue
        dbm.insert_findings(con, bid, path, [x.to_dict()])
    con.commit()


def tree(con, root: Optional[str] = None) -> List[Dict[str, Any]]:
    """Stored edges as a forest for display."""
    rows = [dict(r) for r in con.execute("SELECT * FROM spawn_edges ORDER BY parent_path, confidence")]
    inh = {r["path"]: dict(r) for r in con.execute("SELECT * FROM sip_inheritors")}
    rts = [root] if root else roots(con)
    out = []
    for r in rts:
        out.append({"root": r, "edges": [e for e in rows if e["parent_path"] == r or
                                         (e["parent_path"] in inh and inh[e["parent_path"]]["root_path"] == r)]})
    return out
