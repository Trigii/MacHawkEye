"""Read-side helpers over a scan DB, shared by CLI, shell, web UI and reports."""
from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List, Optional

from . import db
from .rules import SEVERITY_ORDER


def _rows(cur) -> List[Dict[str, Any]]:
    return [dict(r) for r in cur.fetchall()]


def overview(con: sqlite3.Connection) -> Dict[str, Any]:
    meta = db.get_meta(con)
    one = lambda sql: con.execute(sql).fetchone()[0]
    sev = {r["severity"]: r["n"] for r in con.execute(
        "SELECT severity, COUNT(*) n FROM findings GROUP BY severity")}
    rules = _rows(con.execute(
        "SELECT rule, COUNT(*) n, MAX(score) max_score FROM findings GROUP BY rule ORDER BY max_score DESC, n DESC"))
    cats = _rows(con.execute("SELECT category, COUNT(*) n FROM findings GROUP BY category ORDER BY n DESC"))
    return {
        "meta": meta,
        "counts": {
            "binaries": one("SELECT COUNT(*) FROM binaries"),
            "apple": one("SELECT COUNT(*) FROM binaries WHERE is_apple=1"),
            "third_party": one("SELECT COUNT(*) FROM binaries WHERE is_apple=0"),
            "with_entitlements": one("SELECT COUNT(DISTINCT binary_id) FROM entitlements"),
            "injectable_high": one("SELECT COUNT(*) FROM binaries WHERE injectable='High'"),
            "privileged_high": one("SELECT COUNT(*) FROM binaries WHERE privileged='High'"),
            "launchd_jobs": one("SELECT COUNT(*) FROM launchd_jobs"),
            "mach_services": one("SELECT COUNT(*) FROM mach_services"),
            "helpers": one("SELECT COUNT(*) FROM binaries WHERE is_helper_tool=1"),
            "electron": one("SELECT COUNT(*) FROM bundles WHERE is_electron=1"),
            "running": one("SELECT COUNT(*) FROM binaries WHERE is_running=1"),
            "findings": one("SELECT COUNT(*) FROM findings"),
        },
        "severity": {s: sev.get(s, 0) for s in SEVERITY_ORDER},
        "rules": rules,
        "categories": cats,
        "top_binaries": _rows(con.execute(
            "SELECT id, path, risk_score, risk_level, privileged, injectable, findings_count, is_apple "
            "FROM binaries WHERE risk_score>0 ORDER BY risk_score DESC, prize_score DESC LIMIT 15")),
    }


def findings(con, severity: Optional[List[str]] = None, rule: Optional[str] = None, category: Optional[str] = None,
             vendor: Optional[str] = None, search: Optional[str] = None, status: Optional[str] = None,
             limit: int = 500, offset: int = 0) -> List[Dict[str, Any]]:
    where, params = [], []
    if severity:
        where.append("f.severity IN (%s)" % ",".join("?" * len(severity)))
        params += severity
    if rule:
        where.append("f.rule LIKE ?")
        params.append(rule.replace("*", "%"))
    if category:
        where.append("f.category = ?")
        params.append(category)
    if vendor == "apple":
        where.append("b.is_apple = 1")
    elif vendor == "third-party":
        where.append("COALESCE(b.is_apple, 0) = 0")
    if status:
        where.append("f.status = ?")
        params.append(status)
    if search:
        where.append("(f.path LIKE ? OR f.title LIKE ? OR b.identifier LIKE ?)")
        params += ["%" + search + "%"] * 3
    sql = ("SELECT f.id, f.binary_id, f.path, f.rule, f.title, f.severity, f.score, f.category, f.detail, f.hint, "
           "f.bounty, f.evidence, f.refs, f.status, f.notes, COALESCE(b.is_apple, 0) AS is_apple, b.signer, "
           "b.identifier, (SELECT v.verdict FROM verifications v WHERE v.finding_id=f.id ORDER BY v.id DESC LIMIT 1) "
           "AS verdict FROM findings f LEFT JOIN binaries b ON b.id=f.binary_id")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY f.score DESC, f.rule, f.path LIMIT ? OFFSET ?"
    out = _rows(con.execute(sql, params + [limit, offset]))
    for r in out:
        r["evidence"] = json.loads(r["evidence"] or "{}")
        r["refs"] = json.loads(r["refs"] or "[]")
    return out


def binaries(con, search: Optional[str] = None, flt: Optional[str] = None, order: str = "risk",
             limit: int = 300, offset: int = 0) -> List[Dict[str, Any]]:
    where, params = [], []
    if search:
        where.append("(path LIKE ? OR identifier LIKE ? OR signer LIKE ? OR bundle_id LIKE ?)")
        params += ["%" + search + "%"] * 4
    filters = {
        "apple": "is_apple=1", "third-party": "is_apple=0", "root": "run_as_root=1", "suid": "(suid=1 OR sgid=1)",
        "running": "is_running=1", "helpers": "is_helper_tool=1", "daemons": "is_daemon=1",
        "injectable": "injectable='High'", "privileged": "privileged='High'", "no-lv": "lib_validation_off=1",
        "entitled": "entitlements != '{}'", "writable": "writable=1",
    }
    if flt in filters:
        where.append(filters[flt])
    orders = {"risk": "risk_score DESC, prize_score DESC", "prize": "prize_score DESC", "path": "path"}
    sql = ("SELECT id, path, identifier, signer, is_apple, risk_score, risk_level, privileged, injectable, "
           "findings_count, run_as_root, is_running, mach_services FROM binaries")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY %s LIMIT ? OFFSET ?" % orders.get(order, orders["risk"])
    return _rows(con.execute(sql, params + [limit, offset]))


def binary(con, key: str) -> Optional[Dict[str, Any]]:
    row = None
    if str(key).isdigit():
        row = con.execute("SELECT * FROM binaries WHERE id=?", (int(key),)).fetchone()
    if row is None:
        row = con.execute("SELECT * FROM binaries WHERE path=?", (key,)).fetchone()
    if row is None:
        row = con.execute("SELECT * FROM binaries WHERE path LIKE ? ORDER BY risk_score DESC LIMIT 1",
                          ("%" + str(key) + "%",)).fetchone()
    if row is None:
        return None
    b = dict(row)
    b["facts"] = json.loads(b.get("facts") or "{}")
    b["entitlements"] = json.loads(b.get("entitlements") or "{}")
    b["findings"] = findings_for(con, b["id"])
    b["dylibs"] = _rows(con.execute("SELECT * FROM dylibs WHERE binary_id=?", (b["id"],)))
    b["jobs"] = _rows(con.execute("SELECT label, plist_path, domain, user, run_at_load, keep_alive, plist_writable, "
                                  "program_writable FROM launchd_jobs WHERE binary_id=?", (b["id"],)))
    b["tcc"] = _rows(con.execute("SELECT * FROM tcc WHERE binary_id=?", (b["id"],)))
    bun = con.execute("SELECT details FROM bundles WHERE path=?", (b.get("bundle") or "",)).fetchone()
    b["bundle_info"] = json.loads(bun[0]) if bun else {}
    return b


def findings_for(con, binary_id: int) -> List[Dict[str, Any]]:
    out = _rows(con.execute("SELECT * FROM findings WHERE binary_id=? ORDER BY score DESC", (binary_id,)))
    for r in out:
        r["evidence"] = json.loads(r["evidence"] or "{}")
        r["refs"] = json.loads(r["refs"] or "[]")
    return out


def entitlement_holders(con, pattern: str, limit: int = 1000) -> List[Dict[str, Any]]:
    like = pattern.replace("*", "%")
    if "%" not in like:
        like = "%" + like + "%"
    return _rows(con.execute(
        "SELECT b.id, b.path, e.key, e.value, b.is_apple, b.injectable, b.risk_level FROM entitlements e "
        "JOIN binaries b ON b.id=e.binary_id WHERE e.key LIKE ? ORDER BY e.key, b.path LIMIT ?", (like, limit)))


def mach_service(con, pattern: str) -> List[Dict[str, Any]]:
    return _rows(con.execute(
        "SELECT m.name, m.domain, m.user, j.program, j.plist_path, b.id AS binary_id, b.risk_level "
        "FROM mach_services m LEFT JOIN launchd_jobs j ON j.id=m.job_id LEFT JOIN binaries b ON b.id=m.binary_id "
        "WHERE m.name LIKE ? ORDER BY m.name", ("%" + pattern.replace("*", "%") + "%",)))


def set_finding_status(con, fid: int, status: str, notes: Optional[str] = None) -> None:
    if notes is None:
        con.execute("UPDATE findings SET status=? WHERE id=?", (status, fid))
    else:
        con.execute("UPDATE findings SET status=?, notes=? WHERE id=?", (status, notes, fid))
    con.commit()
