"""Diff two scans (e.g. before/after a macOS update or between betas).

New entitlements, new daemons/mach services, dropped hardening and new
findings are where fresh bugs live: Apple ships new attack surface every
release and this shows it in seconds.
"""
from __future__ import annotations

import json
from typing import Any, Dict

from . import db
from .knowledge import lookup_entitlement


# Groups of imports that decide who may use a service. One that appears in an update is often a silent fix.
CLIENT_CHECKS = {"client_entitlement": "a client entitlement check", "msg_audit_token": "the audit token of each message",
                 "dynamic_code": "a check of the running client's signature", "self_sandbox": "its own sandbox"}


def _load(path: str):
    con = db.readonly(path)
    bins = {}
    for r in con.execute("SELECT path, identifier, entitlements, hardened_runtime, lib_validation_off, "
                         "has_launch_constraints, is_apple, risk_score, cdhash, run_as_root, is_running FROM binaries"):
        d = dict(r)
        d["entitlements"] = json.loads(d["entitlements"] or "{}")
        d["checks"] = set()
        bins[d["path"]] = d
    for p, grp in con.execute("SELECT DISTINCT b.path, i.grp FROM imports i JOIN binaries b ON b.id=i.binary_id "
                              "WHERE i.grp IN (%s)" % ",".join("?" * len(CLIENT_CHECKS)), list(CLIENT_CHECKS)):
        bins[p]["checks"].add(grp)
    mach = {r[0]: (r[1], r[2]) for r in con.execute(
        "SELECT m.name, m.user, j.program FROM mach_services m LEFT JOIN launchd_jobs j ON j.id=m.job_id")}
    jobs = {r[0]: (r[1], r[2], r[3]) for r in con.execute("SELECT label, domain, user, program FROM launchd_jobs")}
    finds = {(r[0], r[1]): (r[2], r[3]) for r in con.execute("SELECT rule, path, severity, title FROM findings")}
    meta = db.get_meta(con)
    con.close()
    return bins, mach, jobs, finds, meta


def diff(old_path: str, new_path: str) -> Dict[str, Any]:
    ob, om, oj, of, ometa = _load(old_path)
    nb, nm, nj, nf, nmeta = _load(new_path)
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
    out["new_findings"] = sorted(({"rule": k[0], "path": k[1], "severity": v[0], "title": v[1]}
                                  for k, v in nf.items() if k not in of),
                                 key=lambda x: ["critical", "high", "medium", "low", "info"].index(x["severity"]))
    out["fixed_findings"] = [{"rule": k[0], "path": k[1], "severity": v[0], "title": v[1]}
                             for k, v in of.items() if k not in nf]
    return out
