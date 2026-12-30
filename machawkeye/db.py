"""SQLite storage. One file per scan, query it with SQL, the CLI or the web UI.

A legacy-compatible ``executables`` VIEW keeps the old MacHawkEye queries
(privileged / injectable / noLibVal / allowDyldEnv ...) working.
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, Iterable, List, Optional

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS binaries (
    id INTEGER PRIMARY KEY,
    path TEXT UNIQUE,
    realpath TEXT,
    filetype TEXT,
    archs TEXT,
    size INTEGER,
    owner TEXT, grp TEXT, mode TEXT,
    suid INTEGER, sgid INTEGER,
    writable INTEGER, writable_reason TEXT,
    identifier TEXT, team_id TEXT, signer TEXT,
    signed INTEGER, adhoc INTEGER, is_apple INTEGER, platform_binary INTEGER,
    hardened_runtime INTEGER, cs_flags INTEGER, cs_flag_names TEXT,
    lib_validation_off INTEGER, dyld_env_allowed INTEGER, get_task_allow INTEGER,
    has_launch_constraints INTEGER, restrict_segment INTEGER,
    cdhash TEXT, in_trust_cache INTEGER, trust_cache_category INTEGER,
    entitlements TEXT,           -- JSON
    tcc_services TEXT,           -- comma separated (entitlements + TCC.db)
    mach_services TEXT,          -- comma separated
    bundle TEXT, bundle_id TEXT,
    is_running INTEGER, run_as_root INTEGER, is_daemon INTEGER, is_helper_tool INTEGER,
    xattrs TEXT, acl TEXT,
    prize_score INTEGER, risk_score INTEGER, risk_level TEXT,
    privileged TEXT, privileged_reasons TEXT, injectable TEXT, injectable_reasons TEXT,
    findings_count INTEGER,
    facts TEXT                   -- full JSON dossier
);
CREATE INDEX IF NOT EXISTS idx_bin_risk ON binaries(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_bin_ident ON binaries(identifier);

CREATE TABLE IF NOT EXISTS entitlements (
    binary_id INTEGER, key TEXT, value TEXT,
    PRIMARY KEY (binary_id, key)
);
CREATE INDEX IF NOT EXISTS idx_ent_key ON entitlements(key);

CREATE TABLE IF NOT EXISTS dylibs (
    binary_id INTEGER, raw TEXT, kind TEXT, resolved TEXT, status TEXT,
    relative INTEGER, hijackable INTEGER, reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_dylib_bin ON dylibs(binary_id);

CREATE TABLE IF NOT EXISTS imports (binary_id INTEGER, grp TEXT, symbol TEXT);
CREATE INDEX IF NOT EXISTS idx_imports ON imports(grp, symbol);

CREATE TABLE IF NOT EXISTS launchd_jobs (
    id INTEGER PRIMARY KEY, label TEXT, plist_path TEXT, domain TEXT, program TEXT, program_args TEXT,
    user TEXT, run_at_load INTEGER, keep_alive INTEGER, disabled INTEGER,
    plist_writable INTEGER, program_writable INTEGER, program_missing_creatable INTEGER,
    writable_args TEXT, bundle TEXT, binary_id INTEGER, details TEXT
);

CREATE TABLE IF NOT EXISTS mach_services (name TEXT, job_id INTEGER, binary_id INTEGER, domain TEXT, user TEXT);
CREATE INDEX IF NOT EXISTS idx_mach ON mach_services(name);

CREATE TABLE IF NOT EXISTS bundles (
    path TEXT PRIMARY KEY, bundle_id TEXT, name TEXT, version TEXT,
    is_electron INTEGER, electron_fuses TEXT, url_schemes TEXT, document_types TEXT,
    xpc_services TEXT, privileged_executables TEXT, usage_descriptions TEXT, details TEXT
);

CREATE TABLE IF NOT EXISTS tcc (client TEXT, client_type INTEGER, service TEXT, auth_value INTEGER,
                                indirect TEXT, db TEXT, binary_id INTEGER);
CREATE TABLE IF NOT EXISTS processes (pid INTEGER, user TEXT, path TEXT, binary_id INTEGER);
CREATE TABLE IF NOT EXISTS auth_rules (name TEXT, class TEXT, grp TEXT, comment TEXT);
CREATE TABLE IF NOT EXISTS scripts (path TEXT PRIMARY KEY, interpreter TEXT, owner TEXT, mode TEXT,
                                    writable INTEGER, writable_reason TEXT);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY, binary_id INTEGER, path TEXT, rule TEXT, title TEXT, severity TEXT, score INTEGER,
    category TEXT, detail TEXT, evidence TEXT, hint TEXT, bounty TEXT, refs TEXT,
    status TEXT DEFAULT 'new', notes TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_find_sev ON findings(score DESC);
CREATE INDEX IF NOT EXISTS idx_find_rule ON findings(rule);

CREATE TABLE IF NOT EXISTS verifications (
    id INTEGER PRIMARY KEY, finding_id INTEGER, ts TEXT, verdict TEXT, severity_before TEXT,
    severity_after TEXT, os_build TEXT, summary TEXT, checks TEXT, options TEXT);

CREATE TABLE IF NOT EXISTS spawn_edges (
    parent_id INTEGER, parent_path TEXT, child_id INTEGER, child_path TEXT, kind TEXT, confidence TEXT,
    evidence TEXT);
CREATE TABLE IF NOT EXISTS sip_inheritors (
    path TEXT, binary_id INTEGER, root_path TEXT, root_id INTEGER, depth INTEGER, via TEXT, confidence TEXT,
    node_kind TEXT);
CREATE TABLE IF NOT EXISTS exec_observations (
    parent_path TEXT, child_path TEXT, args TEXT, euid INTEGER, chain TEXT, count INTEGER, first_seen TEXT,
    PRIMARY KEY (parent_path, child_path, args));
CREATE TABLE IF NOT EXISTS sandbox_reach (name TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS sandbox_rules (profile TEXT, action TEXT, op TEXT, filter TEXT, cond TEXT);
CREATE TABLE IF NOT EXISTS drivers (bundle_id TEXT, path TEXT, kind TEXT, class TEXT, provider TEXT);
CREATE TABLE IF NOT EXISTS listeners (source TEXT, program TEXT, proto TEXT, port TEXT, scope TEXT);
CREATE TABLE IF NOT EXISTS triggers (
    path TEXT, cmd TEXT, source TEXT, verified INTEGER, ts TEXT, PRIMARY KEY (path, cmd));

DROP VIEW IF EXISTS executables;
CREATE VIEW executables AS SELECT
    path, archs AS Architectures, identifier, is_apple AS isAppleBin, team_id AS teamid,
    cs_flags AS flags, cs_flag_names AS flagsString, entitlements, tcc_services AS tccPerms,
    suid AS isSUID, sgid AS isSGID, acl AS acls, xattrs AS xAttrs, is_running AS isRunning,
    mach_services AS machServices, cdhash, in_trust_cache AS inTC, trust_cache_category AS TCcategory,
    is_daemon AS isDaemon, lib_validation_off AS noLibVal, dyld_env_allowed AS allowDyldEnv,
    (hardened_runtime OR restrict_segment) AS isRestricted,
    COALESCE(json_extract(entitlements, '$."com.apple.security.temporary-exception.sbpl"'), '') AS sandboxDefinition,
    privileged, privileged_reasons AS privilegedReasons, injectable, injectable_reasons AS injectableReasons,
    risk_score, risk_level
FROM binaries;
"""


LATE_DDL = SCHEMA[SCHEMA.index("CREATE TABLE IF NOT EXISTS verifications"):SCHEMA.index("DROP VIEW")].strip()


def connect(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    try:  # databases from before `verify` existed
        con.executescript(LATE_DDL)
    except sqlite3.Error:
        pass
    return con


def init(path: str, fresh: bool = True) -> sqlite3.Connection:
    con = connect(path)
    if fresh:
        for (name,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
            if not name.startswith("sqlite_"):
                con.execute('DROP TABLE IF EXISTS "%s"' % name)
    con.executescript(SCHEMA)
    con.execute("PRAGMA journal_mode=WAL")
    set_meta(con, "schema_version", SCHEMA_VERSION)
    return con


def set_meta(con, key: str, value: Any) -> None:
    con.execute("INSERT OR REPLACE INTO scan_meta(key, value) VALUES (?, ?)",
                (key, value if isinstance(value, str) else json.dumps(value)))


def get_meta(con) -> Dict[str, Any]:
    out = {}
    for r in con.execute("SELECT key, value FROM scan_meta"):
        try:
            out[r["key"]] = json.loads(r["value"])
        except (ValueError, TypeError):
            out[r["key"]] = r["value"]
    return out


def _j(o) -> str:
    return json.dumps(o, default=str, sort_keys=True)


def insert_binary(con, f: Dict[str, Any], findings: List[Dict[str, Any]]) -> int:
    tcc = sorted({p["key"] for p in f.get("prizes", []) if p["source"].startswith("tcc")})
    priv_reasons = []
    for p in f.get("prizes", []):
        if p["cap"] not in priv_reasons:
            priv_reasons.append(p["cap"])
    inj_reasons = (f.get("lib_validation_off_reasons", []) + f.get("dyld_env_reasons", [])
                   + (["get-task-allow"] if f.get("get_task_allow") else [])
                   + (["hijackable dylib"] if any(d.get("hijackable") for d in f.get("dylibs") or []) else [])
                   + (["electron"] if (f.get("bundle_info") or {}).get("is_electron") and f.get("is_bundle_main")
                      else []))
    row = dict(
        path=f["path"], realpath=f.get("realpath"), filetype=f.get("filetype"), archs=",".join(f.get("archs") or []),
        size=f.get("size"), owner=f.get("owner"), grp=f.get("group"), mode=f.get("mode"),
        suid=int(bool(f.get("suid"))), sgid=int(bool(f.get("sgid"))),
        writable=int(bool(f.get("writable"))), writable_reason=f.get("writable_reason", ""),
        identifier=f.get("identifier", ""), team_id=f.get("team_id", ""), signer=f.get("signer", ""),
        signed=int(bool(f.get("signed"))), adhoc=int(bool(f.get("adhoc"))), is_apple=int(bool(f.get("is_apple"))),
        platform_binary=int(bool(f.get("platform_binary"))), hardened_runtime=int(bool(f.get("hardened_runtime"))),
        cs_flags=f.get("cs_flags", 0), cs_flag_names=",".join(f.get("cs_flag_names") or []),
        lib_validation_off=int(bool(f.get("lib_validation_off"))), dyld_env_allowed=int(bool(f.get("dyld_env_allowed"))),
        get_task_allow=int(bool(f.get("get_task_allow"))), has_launch_constraints=int(bool(f.get("has_launch_constraints"))),
        restrict_segment=int(bool(f.get("restrict_segment"))), cdhash=f.get("cdhash", ""),
        in_trust_cache=int(bool(f.get("in_trust_cache"))), trust_cache_category=f.get("trust_cache_category"),
        entitlements=_j(f.get("entitlements") or {}), tcc_services=",".join(tcc),
        mach_services=",".join(f.get("mach_services") or []), bundle=f.get("bundle", ""),
        bundle_id=(f.get("bundle_info") or {}).get("bundle_id", ""),
        is_running=int(bool(f.get("running"))), run_as_root=int(bool(f.get("run_as_root"))),
        is_daemon=int(bool(f.get("is_daemon"))), is_helper_tool=int(bool(f.get("is_helper_tool"))),
        xattrs=",".join(f.get("xattrs") or []), acl=f.get("acl", ""),
        prize_score=f.get("prize_score", 0), risk_score=f.get("risk_score", 0), risk_level=f.get("risk_level", "none"),
        privileged=f.get("privileged"), privileged_reasons=", ".join(priv_reasons[:12]),
        injectable=f.get("injectable"), injectable_reasons=", ".join(inj_reasons),
        findings_count=len(findings), facts=_j({k: v for k, v in f.items() if k != "bundle_info"}),
    )
    cols = ",".join(row)
    cur = con.execute("INSERT OR REPLACE INTO binaries(%s) VALUES (%s)" % (cols, ",".join("?" * len(row))),
                      list(row.values()))
    bid = cur.lastrowid
    con.executemany("INSERT OR REPLACE INTO entitlements(binary_id, key, value) VALUES (?,?,?)",
                    [(bid, k, _j(v)) for k, v in (f.get("entitlements") or {}).items()])
    con.executemany("INSERT INTO dylibs VALUES (?,?,?,?,?,?,?,?)",
                    [(bid, d["raw"], d["kind"], d.get("resolved", ""), d.get("status", ""), int(d.get("relative", 0)),
                      int(d.get("hijackable", 0)), d.get("reason", "")) for d in f.get("dylibs") or []])
    con.executemany("INSERT INTO imports VALUES (?,?,?)",
                    [(bid, g, s) for g, syms in (f.get("imports") or {}).items() for s in syms])
    insert_findings(con, bid, f["path"], findings)
    return bid


def insert_findings(con, bid: Optional[int], path: str, findings: List[Dict[str, Any]]) -> None:
    con.executemany(
        "INSERT INTO findings(binary_id, path, rule, title, severity, score, category, detail, evidence, hint, "
        "bounty, refs) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        [(bid, path, x["rule"], x["title"], x["severity"], x["score"], x["category"], x["detail"],
          _j(x["evidence"]), x["hint"], x["bounty"], _j(x["refs"])) for x in findings])


def insert_bundle(con, b: Dict[str, Any]) -> None:
    con.execute(
        "INSERT OR REPLACE INTO bundles VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (b["path"], b.get("bundle_id"), b.get("name"), b.get("version"), int(bool(b.get("is_electron"))),
         _j(b.get("electron_fuses") or {}), ",".join(b.get("url_schemes") or []),
         ",".join(b.get("document_types") or []), _j(b.get("xpc_services") or []),
         _j(b.get("privileged_executables") or {}), _j(b.get("usage_descriptions") or {}), _j(b)))


def insert_job(con, j: Dict[str, Any], binary_id: Optional[int]) -> int:
    cur = con.execute(
        "INSERT INTO launchd_jobs(label, plist_path, domain, program, program_args, user, run_at_load, keep_alive, "
        "disabled, plist_writable, program_writable, program_missing_creatable, writable_args, bundle, binary_id, "
        "details) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (j["label"], j["plist_path"], j["domain"], j["program"], _j(j["program_args"]), j["user"],
         int(j["run_at_load"]), int(j["keep_alive"]), int(j["disabled"]), int(j["plist_writable"]),
         int(j["program_writable"]), int(j["program_missing_creatable"]), _j(j["writable_args"]), j.get("bundle", ""),
         binary_id, _j(j)))
    jid = cur.lastrowid
    con.executemany("INSERT INTO mach_services VALUES (?,?,?,?,?)",
                    [(m, jid, binary_id, j["domain"], j["user"]) for m in j["mach_services"]])
    return jid


def query(con, sql: str, params: Iterable[Any] = (), limit: Optional[int] = None) -> Dict[str, Any]:
    cur = con.execute(sql, tuple(params))
    cols = [d[0] for d in cur.description] if cur.description else []
    rows = cur.fetchmany(limit) if limit else cur.fetchall()
    return {"columns": cols, "rows": [list(r) for r in rows]}


def readonly(path: str) -> sqlite3.Connection:
    con = sqlite3.connect("file:%s?mode=ro" % path, uri=True, check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con
