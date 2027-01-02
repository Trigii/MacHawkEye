"""machawkeye command line: one tool for scanning, hunting, diffing and reporting."""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from dataclasses import asdict
from typing import Any, Dict, List

from . import bounty, __version__, db, queries, report, rules, ui, views
from .rules import SEVERITY_ORDER

DEFAULT_DB = os.environ.get("MACHAWKEYE_DB", "machawkeye.db")


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------
def print_overview(con) -> None:
    ov = views.overview(con)
    m, cnt = ov["meta"], ov["counts"]
    o = m.get("os") or {}
    print(ui.bold("System  ") + " ".join(str(o.get(k, "")) for k in ("product", "version", "build", "arch")).strip())
    if o.get("sip"):
        print(ui.bold("SIP     ") + o["sip"])
    print(ui.bold("Scan    ") + "%s, %ss, attacker model user '%s'" % (m.get("started"), m.get("elapsed_seconds"),
                                                                       m.get("principal")))
    print(ui.bold("Assets  ") + "%(binaries)d binaries (%(apple)d Apple / %(third_party)d 3rd party), "
          "%(launchd_jobs)d launchd jobs, %(mach_services)d mach services, %(helpers)d helpers, "
          "%(electron)d Electron apps, %(running)d running" % cnt)
    print(ui.bold("Findings ") + "  ".join("%s %d" % (ui.sev(s).strip(), n) for s, n in ov["severity"].items()))
    for w in m.get("warnings") or []:
        print(ui.c("  ! " + w, "33"))
    if ov["top_binaries"]:
        print()
        print(ui.bold("Top targets"))
        print(ui.table(["risk", "level", "priv", "inject", "#", "path"],
                       [[b["risk_score"], b["risk_level"], b["privileged"], b["injectable"], b["findings_count"],
                         b["path"]] for b in ov["top_binaries"]]))


def print_findings(rows: List[Dict[str, Any]], verbose: bool = False) -> None:
    if not rows:
        print(ui.dim("no findings match"))
        return
    for f in rows:
        print("%s %s %s" % (ui.sev(f["severity"]), ui.dim("#%d" % f["id"]), ui.bold(f["title"])))
        print("         %s  %s" % (f["path"], ui.dim("[%s]" % f["rule"])))
        if verbose:
            print("         " + f["detail"])
            if f.get("hint"):
                for line in f["hint"].splitlines():
                    print("         " + ui.c("$ " + line, "32"))
            print("         " + ui.dim(f.get("bounty", "")))
            lab = bounty.label(f)
            if lab:
                print("         " + ui.dim("reward: " + lab["reward"]))
            print()


def print_binary(b: Dict[str, Any]) -> None:
    f = b["facts"]
    print(ui.bold(b["path"]))
    print(ui.kv([
        ("risk", "%s (%s)  privileged=%s injectable=%s" % (b["risk_score"], b["risk_level"], b["privileged"],
                                                          b["injectable"])),
        ("signature", "%s | id=%s team=%s %s" % (b.get("signer") or ("ad-hoc" if b.get("adhoc") else "unsigned"),
                                                 b.get("identifier"), b.get("team_id") or "-",
                                                 "| APPLE" if b.get("is_apple") else "")),
        ("cs flags", b.get("cs_flag_names")),
        ("hardening", "runtime=%s LV-off=%s dyld-env=%s restrict-seg=%s launch-constraints=%s"
         % (bool(b["hardened_runtime"]), bool(b["lib_validation_off"]), bool(b["dyld_env_allowed"]),
            bool(b["restrict_segment"]), bool(b["has_launch_constraints"]))),
        ("file", "%s %s:%s %s%s%s" % (b.get("archs"), b.get("owner"), b.get("grp"), b.get("mode"),
                                      " SUID" if b.get("suid") else "", " SGID" if b.get("sgid") else "")),
        ("writable", b.get("writable_reason") or "no"),
        ("runs as root", f.get("root_reason") or "no"),
        ("running", ", ".join("%s(%s)" % (p["pid"], p["user"]) for p in f.get("running") or []) or "no"),
        ("mach services", b.get("mach_services") or "-"),
        ("bundle", "%s %s" % (b.get("bundle") or "-", b.get("bundle_id") or "")),
        ("cdhash", b.get("cdhash")),
        ("trust cache", "yes (cat %s)" % b.get("trust_cache_category") if b.get("in_trust_cache") else "no/unknown"),
    ]))
    if f.get("prizes"):
        print(ui.bold("\nPrize (what you get inside it)"))
        for p in f["prizes"][:15]:
            print("  %3d  %-38s %s" % (p["weight"], p["cap"][:38], ui.dim(p["source"] + " " + p["key"])))
    if b["entitlements"]:
        print(ui.bold("\nEntitlements"))
        for k, v in sorted(b["entitlements"].items()):
            print("  %s = %s" % (k, ui.dim(json.dumps(v)[:200])))
    if f.get("launch_constraints"):
        print(ui.bold("\nLaunch constraints") + " " + json.dumps(f["launch_constraints"])[:300])
    if b["dylibs"]:
        print(ui.bold("\nDylibs"))
        for d in b["dylibs"]:
            mark = ui.c(" HIJACKABLE", "1;91") if d["hijackable"] else ""
            print("  %-8s %-11s %s%s %s" % (d["kind"], d["status"], d["raw"], mark,
                                            ui.dim("-> " + d["resolved"]) if d["resolved"] != d["raw"] else ""))
    imp = f.get("imports") or {}
    if imp:
        print(ui.bold("\nInteresting imports"))
        for g, syms in imp.items():
            print("  %-16s %s" % (g, ", ".join(syms)))
    if f.get("xpc_selectors"):
        print(ui.bold("\nXPC-looking selectors") + " (%d)" % len(f["xpc_selectors"]))
        for s in f["xpc_selectors"][:40]:
            print("  " + s)
    if f.get("interesting_strings"):
        print(ui.bold("\nInteresting strings"))
        for s in f["interesting_strings"][:30]:
            print("  " + s)
    if b["jobs"]:
        print(ui.bold("\nlaunchd"))
        for j in b["jobs"]:
            print("  %s [%s] user=%s %s" % (j["label"], j["domain"], j["user"], j["plist_path"]))
    bi = b.get("bundle_info") or {}
    if bi.get("url_schemes") or bi.get("is_electron"):
        print(ui.bold("\nBundle surface"))
        if bi.get("url_schemes"):
            print("  URL schemes: " + ", ".join(bi["url_schemes"]))
        if bi.get("is_electron"):
            print("  Electron fuses: " + json.dumps(bi.get("electron_fuses")))
    print(ui.bold("\nFindings (%d)" % len(b["findings"])))
    for x in b["findings"]:
        x.setdefault("is_apple", b.get("is_apple"))
    print_findings(b["findings"], verbose=True)


def print_result(res: Dict[str, Any], fmt: str = "table") -> None:
    if fmt == "json":
        print(json.dumps([dict(zip(res["columns"], r)) for r in res["rows"]], indent=2, default=str))
    elif fmt == "csv":
        w = csv.writer(sys.stdout)
        w.writerow(res["columns"])
        w.writerows(res["rows"])
    else:
        print(ui.table(res["columns"], res["rows"]))
        print(ui.dim("(%d rows)" % len(res["rows"])))


def print_diff(d: Dict[str, Any], category: str = "", limit: int = 25) -> None:
    def osl(x):
        o = x.get("os") or {}
        return "%s %s" % (o.get("version", "?"), o.get("build", ""))
    print(ui.bold("Diff %s -> %s" % (osl(d["old"]), osl(d["new"]))))
    print("binaries: +%d -%d" % (len(d["added_binaries"]), len(d["removed_binaries"])))
    for note in d["notes"]:
        print(ui.dim("note: " + note))
    print(ui.bold("\nWhat to read first, by bounty category") + ui.dim(" (amounts read %s, %s)" % (
        bounty.AS_OF, bounty.CATEGORIES_URL)))
    for c in d["categories"]:
        if category and c["id"] != category:
            continue
        print(ui.bold("\n%s (%d)" % (c["title"], len(c["items"]))) + "  " + ui.dim(c["id"]))
        if c["items"]:
            print(ui.dim("  " + c["reward"]))
        shown = c["items"] if category else c["items"][:limit]
        for x in shown:
            print("  %3d  %s%s" % (x["weight"], ui.sev(x["severity"]) + " " if x.get("severity") else "", x["text"]))
        if len(c["items"]) > len(shown):
            print(ui.dim("  ... %d more: --category %s" % (len(c["items"]) - len(shown), c["id"])))
    if category:
        return
    print(ui.bold("\nEverything that changed"))
    sections = [
        ("New findings", [("%s %s  %s" % (ui.sev(x["severity"]), x["title"], x["path"])) for x in d["new_findings"]]),
        ("Entitlement changes", ["[%3d] %s%s  +%s -%s ~%s" % (x["weight"], x["path"], " (NEW)" if x.get("new_binary") else "",
                                                             list(x["added"])[:6], x["removed"][:6], list(x["changed"])[:6])
                                 for x in d["entitlement_changes"][:80]]),
        ("Hardening changes", ["%s: %s" % (x["path"], x["change"]) for x in d["hardening_changes"]]),
        ("New mach services", ["%s (%s) %s" % (x["name"], x["user"], x["program"]) for x in d["added_mach_services"]]),
        ("New launchd jobs", ["%s [%s] %s" % (x["label"], x["domain"], x["program"]) for x in d["added_jobs"]]),
        ("Seen running as root in only one scan (findings on these may differ for that reason alone)",
         ["%s: %s scan" % (x["path"], x["root_in"]) for x in d["running_changes"]]),
        ("Fixed findings", ["%s %s" % (x["title"], x["path"]) for x in d["fixed_findings"]]),
    ]
    for title, lines in sections:
        print(ui.bold("\n%s (%d)" % (title, len(lines))))
        for line in lines[:100]:
            print("  " + line)


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------
def _open(path: str):
    if not os.path.exists(path):
        sys.exit("database %s not found: run `machawkeye scan -o %s` first" % (path, path))
    return db.connect(path)


def cmd_scan(a) -> int:
    from .scanner import ScanOptions, scan, DEFAULT_EXCLUDES
    if not a.quiet:
        print(ui.banner(), file=sys.stderr)
    opts = ScanOptions(roots=a.roots or ["/"], sysroot=os.path.abspath(a.sysroot) if a.sysroot else "/",
                       output=a.output, as_uid=a.as_uid, include_libraries=a.include_libraries,
                       jobs=a.jobs, tcc_dbs=a.tcc_db or [], auth_db=a.auth_db, trust_cache=a.trust_cache,
                       processes=not a.no_processes, launchd=not a.no_launchd, quiet=a.quiet, limit=a.limit,
                       excludes=DEFAULT_EXCLUDES + [os.path.abspath(os.path.expanduser(e)) for e in a.exclude or []],
                       disabled_rules=a.disable_rule or [], system_only=a.system_only,
                       include_home_noise=a.include_home_noise)
    scan(opts)
    con = db.connect(a.output)
    if not a.quiet:
        print()
        print_overview(con)
        print()
        print_findings(views.findings(con, severity=["critical", "high"], limit=25))
        print(ui.dim("\nNext: machawkeye shell -d %s   |   machawkeye serve -d %s" % (a.output, a.output)))
    if a.serve:
        from .server import serve
        serve(a.output, a.host, a.port, open_browser=True)
    return 0


def cmd_overview(a) -> int:
    print_overview(_open(a.db))
    return 0


def cmd_findings(a) -> int:
    con = _open(a.db)
    sev = None
    if a.min_severity:
        sev = SEVERITY_ORDER[: SEVERITY_ORDER.index(a.min_severity) + 1]
    rows = views.findings(con, severity=sev, rule=a.rule, category=a.category, vendor=a.vendor, search=a.search,
                          limit=a.limit)
    if a.json:
        print(json.dumps(rows, indent=2, default=str))
    else:
        print_findings(rows, verbose=a.verbose)
    return 0


def cmd_show(a) -> int:
    b = views.binary(_open(a.db), a.target)
    if not b:
        print("no binary matches %r" % a.target)
        return 1
    if a.json:
        print(json.dumps(b, indent=2, default=str))
    else:
        print_binary(b)
    return 0


def cmd_analyze(a) -> int:
    """Analyse files directly (no DB): great for binaries pulled from an IPSW."""
    from .analyzer import analyze_file
    from .system import Principal
    who = Principal.current()
    for p in a.files:
        f = analyze_file(os.path.abspath(p), who)
        f["launchd_jobs"], f["tcc_grants"], f["mach_services"], f["bundle_info"] = [], [], [], {}
        found = rules.evaluate(f)
        rules.summarize(f, found)
        if a.json:
            print(json.dumps({"facts": f, "findings": [x.to_dict() for x in found]}, indent=2, default=str))
            continue
        b = {"path": f["path"], "facts": f, "entitlements": f.get("entitlements") or {}, "dylibs":
             [dict(d, hijackable=int(d["hijackable"])) for d in f.get("dylibs") or []], "jobs": [], "bundle_info": {},
             "findings": [dict(x.to_dict(), id=i) for i, x in enumerate(found)], "grp": f.get("group"),
             "mach_services": "", "bundle_id": ""}
        for k in ("risk_score", "risk_level", "privileged", "injectable", "signer", "adhoc", "identifier", "team_id",
                  "is_apple", "cs_flag_names", "hardened_runtime", "lib_validation_off", "dyld_env_allowed",
                  "restrict_segment", "has_launch_constraints", "archs", "owner", "mode", "suid", "sgid",
                  "writable_reason", "bundle", "cdhash", "in_trust_cache", "trust_cache_category"):
            b[k] = f.get(k)
        b["archs"] = ",".join(f.get("archs") or [])
        b["cs_flag_names"] = ",".join(f.get("cs_flag_names") or [])
        print_binary(b)
        print()
    return 0


def cmd_ent(a) -> int:
    rows = views.entitlement_holders(_open(a.db), a.pattern)
    print(ui.table(["key", "path", "value", "apple", "inject", "risk"],
                   [[r["key"], r["path"], r["value"][:80], r["is_apple"], r["injectable"], r["risk_level"]]
                    for r in rows]))
    print(ui.dim("(%d)" % len(rows)))
    return 0


def cmd_mach(a) -> int:
    rows = views.mach_service(_open(a.db), a.pattern)
    print(ui.table(["service", "domain", "user", "program", "risk"],
                   [[r["name"], r["domain"], r["user"], r["program"], r["risk_level"]] for r in rows]))
    return 0


def cmd_query(a) -> int:
    con = _open(a.db)
    sql = a.sql
    q = queries.by_id(sql)
    if q:
        sql = q["sql"]
    print_result(db.query(con, sql), a.format)
    return 0


def cmd_queries(a) -> int:
    cat = None
    for q in queries.QUERIES:
        if q["category"] != cat:
            cat = q["category"]
            print(ui.bold("\n" + cat))
        print("  %-22s %s" % (q["id"], q["title"]))
    print(ui.dim("\nrun one: machawkeye query <id>"))
    return 0


def cmd_rules(a) -> int:
    for r in rules.rules_catalog():
        print("%-32s %s" % (r["id"], r["description"]))
    return 0


def cmd_methods(a) -> int:
    """How past bugs were found, and what this scan has of each kind."""
    from .precedents import METHODS, coverage, markdown
    if a.md:
        print(markdown(), end="")
        return 0
    counts = {}
    if a.db or os.path.exists(DEFAULT_DB):
        con = _open(a.db or DEFAULT_DB)
        counts = coverage(con)
        con.close()
    chosen = [m for m in METHODS if not a.id or m.id == a.id]
    if not chosen:
        sys.exit("no method '%s'. Available: %s" % (a.id, ", ".join(m.id for m in METHODS)))
    if a.json:
        print(json.dumps([dict(asdict(m), findings=counts.get(m.id, {})) for m in chosen], indent=2))
        return 0
    for m in chosen:
        have = counts.get(m.id) or {}
        tail = "  " + " ".join("%s:%d" % (s, have[s]) for s in SEVERITY_ORDER if have.get(s)) if have else ""
        print("%-16s %s%s" % (ui.bold(m.id), m.title, ui.dim(tail)))
        print("  ask:        " + m.question)
        if m.false_lead:
            print("  false lead: " + m.false_lead)
        print("  looks for:  " + ", ".join(m.rules))
        for c in m.cases:
            print("  - %s: %s" % (c.id, c.what))
            if a.id or a.verbose:
                if c.found:
                    print("      found by: " + c.found)
                print("      " + ui.dim(c.url))
        print()
    return 0


def cmd_pkg(a) -> int:
    from . import pkgscan
    keep = pkgscan.SEVERITIES[:pkgscan.SEVERITIES.index(a.min_severity) + 1]
    sip_rules = pkgscan.load_sip_rules()
    found = [pkgscan.read(p, sip_rules) for p in pkgscan.find_packages(a.paths)]
    if not found:
        sys.exit("no packages found in %s" % ", ".join(a.paths))
    if a.json:
        print(json.dumps([p.to_dict() for p in found], indent=2))
        return 0
    seen: Dict[str, str] = {}
    for p in found:
        # the same script is shipped in many packages: show it once
        fresh, repeated = [], set()
        for i in p.issues:
            if i["severity"] not in keep:
                continue
            key = "%s|%s" % (os.path.basename(i["script"]), i["code"])
            if seen.setdefault(key, p.path) == p.path:
                fresh.append(i)
            else:
                repeated.add(seen[key])
        if not (fresh or repeated or p.warnings or a.verbose):
            continue
        print(ui.bold(p.path))
        who = p.signer or "no certificate found"
        print("  signed by: %s%s" % (who, "  -> Apple certificate: its scripts may run with SIP rights"
                                     if p.apple_signed else ""))
        for script, answer in p.keeps_sip.items():
            print("  keeps the SIP right: %s  %s" % (answer, script))
        for w in p.warnings:
            print("  warning: " + w)
        for i in fresh:
            print("  %s %s:%d  %s%s" % (ui.sev(i["severity"]), i["script"], i["line"], i["issue"],
                                        "" if i["entry"] else "  (helper script: check that it is used)"))
            print("      " + ui.dim(i["code"]))
        if repeated:
            print("  same lines as in: " + ", ".join(sorted(repeated)[:5]))
        print()
    n = sum(1 for p in found for i in p.issues if i["severity"] in keep)
    print("%d package(s), %d script(s), %d issue(s). Certificates are read, not verified: use `pkgutil "
          "--check-signature`." % (len(found), sum(len(p.scripts) for p in found), n))
    return 0


def cmd_diff(a) -> int:
    from .diff import diff
    d = diff(a.old, a.new)
    if a.json:
        print(json.dumps(d, indent=2, default=str))
    else:
        print_diff(d, a.category or "")
    return 0


def cmd_report(a) -> int:
    out = report.render(_open(a.db), a.format, a.min_severity, a.finding, db_path=a.db)
    if a.output:
        with open(a.output, "w") as fh:
            fh.write(out)
        print("report written to %s" % a.output)
    else:
        print(out)
    return 0


def cmd_flag(a) -> int:
    from . import flags
    if a.crash:
        targets = flags.commpage_targets()
        if a.target:
            targets = {"value": int(a.target[0], 16), "address": int(a.target[1], 16)}
        if not targets:
            sys.exit("this system has no commpage flag: pass --target VALUE ADDRESS")
        try:
            crash = flags.read_crash(a.crash)
        except (OSError, ValueError) as exc:
            sys.exit(str(exc))
        res = flags.crash_level(crash["registers"], targets)
        print(json.dumps(dict(res, process=crash["process"], time=crash["time"]), indent=2) if a.json else
              "%s: %s" % (res["level"], res["detail"]))
        return 0 if res["level"] != "none" else 1
    if a.poc:
        res = flags.run_poc(a.poc)
        print(json.dumps(res, indent=2) if a.json else "\n".join(flags.describe(res)))
        return 0 if res["proven"] else 1
    state = flags.tcc_flag()
    if a.json:
        print(json.dumps({"tcc": state, "full_disk_access": flags.has_full_disk_access()}, indent=2))
    elif state:
        for name, value in state.items():
            print("%s TCC flag: %s" % (name, value))
        if flags.has_full_disk_access():
            print("this terminal has Full Disk Access: a change of the user flag from here proves nothing")
    else:
        print("this system has no `tccutil flag check`")
    return 0 if state else 1


def cmd_reach(a) -> int:
    from . import reach, verify
    con = _open(a.db)
    meta = db.get_meta(con)
    if (meta.get("sysroot") or "/") != "/":
        sys.exit("this scan is of another system: only that Mac can say what its sandbox allows")
    who = verify._meta_principal(meta)
    gid, gids = verify._principal_ids(who)
    try:
        res = reach.live([r[0] for r in con.execute("SELECT DISTINCT name FROM mach_services")], a.pid,
                         verify._run_as(who.uid, gid, gids))
    except reach.ReachError as exc:
        sys.exit(str(exc))
    ranked = reach.rank(con, res["reach"], res["sandboxed"])
    saved = reach.store(con, res["reach"], ranked, res["sandboxed"])
    for p in ranked["programs"]:
        del p["facts"]
    if a.json:
        print(json.dumps(ranked, indent=2))
        return 0
    total = con.execute("SELECT COUNT(DISTINCT name) FROM mach_services").fetchone()[0]
    for w, n in ranked["counts"].items():
        print("%s: %d of %d services" % (w, n, total))
    if ranked["unknown"]:
        print(ui.dim("%d reachable services belong to programs that are not in this scan" % len(ranked["unknown"])))
    by = {}
    for p in ranked["programs"]:
        by[p["severity"]] = by.get(p["severity"], 0) + 1
    print("%d programs: %s" % (len(ranked["programs"]), ", ".join("%d %s" % (by[s], s) for s in SEVERITY_ORDER if s in by)))
    print()
    for p in ranked["programs"]:
        if p["severity"] == "info" and not a.all:
            continue
        print("%s %s  %s" % (ui.sev(p["severity"]), ui.bold(p["path"]), "root" if p["root"] else p["user"] or ""))
        print("         services: " + ", ".join(n + ("" if w != reach.PUBLIC else " (needs an entitlement)")
                                                for n, w in sorted(p["services"].items())))
        print("         gains: %s" % p["prize"] + ("; sandbox: " + p["sandbox"] if p["sandbox"] else ""))
        if p["mig"]:
            print("         also: a MIG server, so memory bugs are possible (fuzzing target)")
        if p["partial"]:
            print("         note: %d launchd jobs run this program: see which of them the check covers" % p["jobs"])
        for label, items in (("takes", p["inputs"]), ("checks", p["checks"])):
            if items:
                print("         %s: %s" % (label, "; ".join(items)))
    if not a.pid:
        print(ui.dim("%d findings saved with rule %s" % (saved, reach.RULE)))
    return 0


def _how(h: Dict[str, Any]) -> str:
    parts = (["denied elsewhere in the profile"] if h["denied"] else []) + (["imported profile"] if h["imported"] else []) \
        + (["when " + (h["cond"] if len(h["cond"]) < 240 else h["cond"][:240].rsplit(" ", 1)[0] + " ...")] if h["cond"] else [])
    return " [%s]" % "; ".join(parts) if parts else ""


def print_surface(s: Dict[str, Any], areas, limit: int = 25) -> None:
    for note in s["notes"]:
        print(ui.dim("note: " + note))

    def who(r):
        return "; ".join(w + _how(h) for w, h in r["from"].items())

    def about(r):
        return ", ".join((["root" + (" and also as the user" if r.get("also_user") else "")] if r["root"] else []) + ["its own sandbox" if r["sandbox"] else "no sandbox seen"])
    for area in areas:
        d = s[area]
        rows = []
        if area == "browser":
            title = "Browser: system services that the processes of a web page may call"
            head = ["%s: names %d services, %d with its imports" % (w, c["own"], c["all"]) for w, c in d["processes"].items()]
            for r in d["items"]:
                rows.append((r, "%s  %s" % (ui.bold(r["name"]), "%s (%s)" % (r["program"], about(r)) if r["program"]
                                            else "program not in this scan"),
                             ["from: " + who(r)] + (["a MIG server: memory bugs are possible (fuzzing target)"]
                                                    if r["mig"] else [])
                             + (["takes: " + "; ".join(r["inputs"])] if r["inputs"] else [])))
        elif area == "kernel":
            title = "Kernel: driver classes that a sandboxed app or a web page may open"
            head = ["%d user-client classes in the driver files, %d of them named by these profiles" % (d["classes"], d["opened"])]
            for r in d["items"]:
                where = ", ".join(r["drivers"][:3]) or "no driver file names it (it may be set in code)"
                rows.append((r, "%s (%s)  %s%s" % (ui.bold(r["class"]), "user client" if r["kind"] == "user-client-class"
                                                 else "driver", where, "" if r["apple"] else "  third party"),
                             ["from: " + who(r)]))
        else:
            title = "Network: programs that handle what a remote sender provides"
            head = ["%s: %d" % kv for kv in sorted(d["ways"].items())]
            for r in d["items"]:
                rows.append((r, "%s  %s" % (ui.bold(r["program"]), r["way"]), [
                    r["text"], (about(r) if r["known"] else "program not in this scan")
                    + ("; extracts archives" if r["extracts"] else "") + ("" if r["apple"] else "; not Apple's: no reward")]))
        print(ui.bold("\n" + title))
        print(ui.dim("  reward: " + d["reward"]))
        for h in head:
            print("  " + h)
        shown = rows[:limit] if limit else rows
        for r, line, more in shown:
            print("  %3d  %s" % (r["weight"], line))
            for m in more:
                print("       " + m)
        if len(rows) > len(shown):
            print(ui.dim("  ... %d more: machawkeye surface %s --all" % (len(rows) - len(shown), area)))
    print(ui.dim("\nThe number is an order for reading, not a severity. Profiles are read as text, so these are upper bounds."))


def cmd_surface(a) -> int:
    from . import exposure
    s = exposure.build(_open(a.db))
    areas = [a.area] if a.area else list(exposure.AREAS)
    if a.json:
        print(json.dumps({k: v for k, v in s.items() if k == "notes" or k in areas}, indent=2))
    else:
        print_surface(s, areas, 0 if a.all else 25)
    return 0


def print_bench(res) -> None:
    ctl = res["controls"]
    print(ui.bold("%s %s" % (res["os"].get("version", ""), res["os"].get("build", ""))) + "  " + res["handler"])
    if not ctl["marks_ok"]:
        print("  INVALID: the control apps did not show the expected marks")
    if ctl["marks_ok"] and ctl["launch_ok"] is not False:
        print("  controls passed: the unmarked app has no mark%s, the marked one has it%s"
              % (("", "") if ctl["launch_ok"] is None else (" and ran", " and was blocked")))
    if ctl["launch_ok"] is False:
        print("  INVALID launches: unmarked control %s, marked control %s"
              % tuple("ran" if ctl[k]["ran"] else "did not run" for k in ("unmarked", "marked"))
              + ("" if ctl.get("end_ran", True) else "; the unmarked control no longer ran at the end"))
    for r in res["results"]:
        extra = "" if r.get("ran") is None else ", ran" if r["ran"] else ", did not run"
        print("  %-11s %-16s marks %s%s  %s" % (r["verdict"].upper(), r["case"], r.get("marks", "-"), extra, ui.dim(r["what"])))
        if r.get("missing"):
            print("      without the mark: " + ", ".join(r["missing"][:6]))
        for s in r.get("steps") or []:
            if not s["marked"]:
                print("      inner archive without the mark: " + s["file"])
    for case, why in res["skipped"].items():
        print("  %-11s %-16s %s" % ("SKIPPED", case, why))


def cmd_gkbench(a) -> int:
    from . import gkbench, system
    try:
        if a.action == "build":
            m = gkbench.build(a.dir, a.case)
            print("%d test files in %s" % (len(m["cases"]), os.path.join(m["folder"], "corpus")))
            for case, why in m["skipped"].items():
                print("  skipped %s: %s" % (case, why))
            return 0
        if not system.IS_MACOS:
            sys.exit("gkbench %s needs macOS" % a.action)
        if a.action == "serve":
            srv = gkbench.server(a.dir, a.port)
            print("Open http://127.0.0.1:%d/ in Safari and download the files. Then: machawkeye gkbench check "
                  "~/Downloads --launch" % srv.server_address[1])
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                srv.server_close()
            return 0
        if a.action == "check":
            res = gkbench.check(a.where or "~/Downloads", a.dir, a.launch)
        else:
            res = gkbench.run(a.dir, a.launch, a.handler or "", a.timeout, a.case,
                              log=lambda s: print(ui.dim("[*] " + s), file=sys.stderr))
        old = None
        if a.compare:
            with open(a.compare) as fh:
                old = json.load(fh)
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
    if a.output:
        with open(a.output, "w") as fh:
            json.dump(res, fh, indent=2)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print_bench(res)
    if old:
        for line in gkbench.compare(old, res) or ["no case changed"]:
            print("changed: " + line if ":" in line else line)
    return 0


def cmd_verify(a) -> int:
    from . import verify
    con = _open(a.db)
    if a.target:
        targets = verify.resolve_finding(con, a.target)
    else:
        targets = [f for f in views.findings(con, severity=SEVERITY_ORDER[:SEVERITY_ORDER.index(a.min_severity) + 1],
                                             limit=a.limit)]
    if not targets:
        print("no finding matches %r" % (a.target or a.min_severity))
        return 1
    if a.target and not a.target.isdigit() and len(targets) > 1 and not a.all:
        print("%d findings match; use an id or --all:" % len(targets))
        for f in targets[:40]:
            print("  #%-5d %-22s %-8s %s" % (f["id"], f["rule"], f["severity"], f["path"]))
        return 1
    if a.probe_tmp and not a.trace:
        a.trace = 30
    opts = {"probe": a.probe, "trace": a.trace, "trigger_cmd": a.trigger_cmd, "probe_tmp": a.probe_tmp,
            "poc": a.poc}
    out = []
    for f in targets:
        v = verify.verify_finding(con, f, opts)
        if not a.no_save:
            verify.save(con, v, opts)
        if a.json:
            out.append(v.to_dict())
        else:
            verify.print_verification(v, ui)
            print()
    con.close()
    if a.json:
        print(json.dumps(out, indent=2, default=str))
    elif not a.no_save:
        print(ui.dim("saved: severities updated, `machawkeye report --finding <id>` includes the checklist"))
    return 0


def _render_paths(paths, a) -> None:
    from . import correlate
    if getattr(a, "json", False):
        print(json.dumps({"summary": correlate.summary(paths), "paths": [p.to_dict() for p in paths]},
                         indent=2, default=str))
    elif getattr(a, "md", False):
        print(correlate.render_markdown(paths, limit=a.limit))
    else:
        correlate.render_text(paths, ui, limit=a.limit, verbose=a.verbose)


def cmd_paths(a) -> int:
    from . import correlate
    con = _open(a.db)
    paths = correlate.attack_paths(con, min_severity=a.min_severity, limit=a.limit, db_path=a.db)
    _render_paths(paths, a)
    if not (a.json or a.md):
        print(ui.dim("verify the leads automatically: machawkeye auto --no-scan --active -d %s" % a.db))
    return 0


def cmd_auto(a) -> int:
    from . import auto
    from .scanner import ScanOptions, scan, DEFAULT_EXCLUDES
    if not a.quiet:
        print(ui.banner(), file=sys.stderr)
    dbpath = a.output
    if not a.no_scan:
        print(ui.bold("[1/4] scanning") + (" (system locations only)" if not a.full else " (full /)"),
              file=sys.stderr)
        opts = ScanOptions(roots=a.roots or ["/"], sysroot=os.path.abspath(a.sysroot) if a.sysroot else "/",
                           output=dbpath, as_uid=a.as_uid, jobs=a.jobs, system_only=not a.full,
                           excludes=DEFAULT_EXCLUDES + [os.path.abspath(os.path.expanduser(e)) for e in a.exclude or []],
                           tcc_dbs=a.tcc_db or [], auth_db=a.auth_db, quiet=a.quiet, limit=a.scan_limit)
        scan(opts)
    elif not os.path.exists(dbpath):
        sys.exit("database %s not found: run without --no-scan, or point -o/--output at a scan" % dbpath)
    con = db.connect(dbpath)
    log = (lambda s: None) if a.quiet else (lambda s: print(ui.dim("[*] " + s), file=sys.stderr))
    if not a.quiet:
        print(ui.bold("[2/4] correlating attack paths") + (ui.dim("  (--active: verifying live)") if a.active else ""),
              file=sys.stderr)
    res = auto.run(con, {"active": a.active, "min_severity": a.min_severity, "limit": a.limit,
                         "active_limit": a.active_limit, "db_path": dbpath}, log=log)
    if not a.quiet:
        print(ui.bold("[3/4] ranked attack paths"), file=sys.stderr)
        print(file=sys.stderr)
    paths = res["paths"]
    if a.output_report:
        from . import correlate
        with open(a.output_report, "w") as fh:
            fh.write(correlate.render_markdown(paths, limit=a.limit))
        print("attack-path report written to %s" % a.output_report, file=sys.stderr)
    _render_paths(paths, a)
    if not (a.json or a.md):
        tip = "machawkeye auto --no-scan --active -d %s   # run the probes for you" % dbpath
        print(ui.dim("\n[4/4] next: %s" % (tip if not a.active else
                                           "machawkeye serve -d %s --open   # explore in the dashboard" % dbpath)))
    if a.serve:
        from .server import serve
        serve(dbpath, a.host, a.port, open_browser=True)
    return 0


def cmd_fstrace(a) -> int:
    from . import fstrace, macho, system
    from .verify import _principal_ids, _run_as
    who = system.Principal.for_uid(a.as_uid) if a.as_uid is not None else system.Principal.current()
    gid, gids = _principal_ids(who)
    probe = None
    if a.probe_tmp:
        try:
            probe = macho.parse(a.path).preferred.interesting_strings
        except Exception as exc:
            print("cannot read strings for --probe-tmp: %s" % exc, file=sys.stderr)
            probe = []
    print("[machawkeye] tracing %s for %ds as uid %d%s..." % (a.path, a.seconds, who.uid,
                                                             " with canary symlinks" if probe else ""),
          file=sys.stderr)
    res = fstrace.run_trace(a.path, a.seconds, a.trigger_cmd, who, _run_as(who.uid, gid, gids), probe, a.dump)
    if res.get("error"):
        print("error: " + res["error"], file=sys.stderr)
        return 1
    flagged = fstrace.assess(res, who, a.privileged)
    empty = fstrace.empty_reason(res)
    if empty:
        print("warning: %s. This says nothing about whether the target is safe." % empty, file=sys.stderr)
    if a.json:
        print(json.dumps({"flagged": flagged, "activity": fstrace.summarize_paths(res, 1000),
                          "children": res["children"], "probe_tmp": res.get("probe_tmp"),
                          "target_pids": res["target_pids"], "seed_pids": res.get("seed_pids", []),
                          "parents": res.get("parents", []), "trigger": res.get("trigger"),
                          "events": res.get("events", 0), "events_subscribed": res.get("events_subscribed", []),
                          "eslogger_stderr": res.get("eslogger_stderr", ""), "empty_reason": empty}, indent=2, default=str))
        return 0
    print(ui.bold("events: ") + "%d from eslogger (%s)" % (res.get("events", 0), " ".join(res.get("events_subscribed", []))))
    if res.get("eslogger_stderr", "").strip():
        print(ui.dim("eslogger: " + res["eslogger_stderr"].strip()))
    if res.get("trigger"):
        print(ui.bold("trigger: ") + json.dumps(res["trigger"])[:600])
    print(ui.bold("target pids: ") + (", ".join(map(str, res["target_pids"])) or "none (did it run?)"))
    if res["children"]:
        print(ui.bold("children:"))
        for c in res["children"][:40]:
            print("  euid %-4s %s" % (c.get("euid"), " ".join(map(str, c["args"][:10])) or c["path"]))
    rows = [(r["op"], r.get("euid"), ",".join(r.get("flags") or []), r.get("path"), r.get("source") or "")
            for r in fstrace.summarize_paths(res, 200)]
    print(ui.bold("file activity (%d unique):" % len(rows)))
    print(ui.table(["op", "euid", "flags", "path", "source"], rows))
    print(ui.bold("flagged (%d):" % len(flagged)))
    for fl in flagged:
        print("  %s %-8s %s  %s" % (ui.sev(fl["severity"]), fl["op"], fl.get("path"), fl["issue"]))
    for r in res.get("probe_tmp") or []:
        print("  canary %s: planted=%s touched=%s followed=%s decoy-writes=%s" % (
            r["path"], r["planted"], r.get("process_touched_path"), r.get("followed_symlink"),
            r.get("wrote_into_decoy_dir")))
    return 0


def _short(p: str, n: int = 100) -> str:
    return p if len(p) <= n else "…" + p[-(n - 1):]


def cmd_sipgraph(a) -> int:
    from . import sipgraph
    con = _open(a.db)
    if a.rebuild or not con.execute("SELECT COUNT(*) FROM spawn_edges").fetchone()[0]:
        g = sipgraph.build(con, include_low=a.low)
        print(ui.dim("graph rebuilt: %d roots, %d edges, %d inheritors, %d inherited findings"
                     % (len(g["roots"]), len(g["edges"]), len(g["inheritors"]), len(g["findings"]))))
    edges = {}
    for r in con.execute("SELECT parent_path, child_path, kind, confidence FROM spawn_edges"):
        edges.setdefault(r[0], []).append(dict(r))
    roots = [a.root] if a.root else sipgraph.roots(con)
    if a.root:
        b = views.binary(con, a.root)
        roots = [b["path"]] if b else roots
    if a.json:
        print(json.dumps({"roots": roots, "edges": [e for v in edges.values() for e in v],
                          "inheritors": [dict(r) for r in con.execute("SELECT * FROM sip_inheritors")]}, indent=2))
        return 0
    flagged = {r[0]: r[1] for r in con.execute(
        "SELECT path, GROUP_CONCAT(rule || ':' || severity) FROM findings WHERE rule IN ('SIP-FLAG-OPS', "
        "'FS-TMP-RACE', 'SIP-INHERITOR-WRITABLE', 'SIP-INHERITOR-INTERPRETER') GROUP BY path")}
    shown = 0
    for r in roots:
        kids = edges.get(r, [])
        if not kids and not a.all:
            continue
        shown += 1
        print(ui.bold(_short(r)) + "  " + ui.dim("(rootless.install.heritable)"))

        def walk(node, depth, seen):
            for e in edges.get(node, []):
                c = e["child_path"]
                mark = ui.c(" ← " + flagged[c], "1;91") if c in flagged else ""
                print("  " + "   " * depth + "└─ %s %s%s" % (_short(c, 90), ui.dim("[%s/%s]" % (e["kind"],
                                                                                     e["confidence"])), mark))
                if c not in seen and depth < 5:
                    walk(c, depth + 1, seen | {c})
        walk(r, 0, {r})
    if not shown:
        print("no heritable root spawns anything we could resolve (use --all to list roots, --low for weak edges)")
        if a.root:
            _explain_root(con, roots[0])
    return 0


def _explain_root(con, path) -> None:
    """Say why a root has no children: not heritable, not scanned, no helpers next to it..."""
    from . import sipgraph
    row = con.execute("SELECT id FROM binaries WHERE path=?", (path,)).fetchone()
    if not row:
        print(ui.dim("  %s is not in the database (scan it, e.g. scan --paths %s)" % (path, os.path.dirname(path))))
        return
    heritable = path in set(sipgraph.roots(con))
    own = sipgraph._container(path)
    helpers = [r[0] for r in con.execute("SELECT path FROM binaries WHERE path LIKE ? AND path != ?",
                                         (own + "/%", path))] if own else []
    print(ui.dim("  resolved: %s" % path))
    print(ui.dim("  rootless.install.heritable: %s" % ("yes" if heritable else "no (not a SIP-heritable root)")))
    print(ui.dim("  container: %s, other executables scanned in it: %d%s" % (
        own or "-", len(helpers), (" (" + ", ".join(os.path.basename(h) for h in helpers[:8]) + ")") if helpers else "")))


def cmd_triggers(a) -> int:
    from . import triggers
    con = _open(a.db)
    try:
        info = triggers.auto(con, a.target, a.per) if a.auto else triggers.discover(con, a.target, deep=not a.fast)
    except KeyError as exc:
        print(exc)
        return 1
    if a.json:
        print(json.dumps(info, indent=2, default=str))
        return 0
    print(ui.bold("triggers for ") + info["path"])
    if not info["candidates"]:
        print("  nothing found statically: run `sudo machawkeye watch -t 600` while using the Mac, then retry")
    for c in info["candidates"]:
        print("  %-10s %-9s %-6s %s" % (c["source"], c["confidence"], c["safety"], c["detail"]))
        if c["cmd"]:
            print("      " + ui.dim("$ " + c["cmd"]))
    if info.get("self_starts"):
        print(ui.c("  note: the target starts on its own during a no-trigger baseline (busy system daemon); "
                   "a candidate that 'starts' it is not credited as a verified trigger.", "33"))
    for t in info.get("tried", []):
        if t.get("credited"):
            verdict = ui.c("VERIFIED TRIGGER", "1;92")
        elif t["started_target"]:
            verdict = ui.c("ran, but coincidental (self-starting)", "33")
        else:
            verdict = "no"
        print("  tried %-60s -> %s%s" % (t["cmd"], verdict, (" (" + t["error"] + ")") if t["error"] else ""))
    return 0


def cmd_watch(a) -> int:
    from . import fstrace
    con = _open(a.db)
    print("[machawkeye] watching every exec/fork for %ds (Ctrl+C to stop early)... use the Mac normally: open apps, "
          "install/update software, change settings" % a.seconds, file=sys.stderr)
    res = fstrace.run_watch(a.seconds, a.dump)
    if res.get("error"):
        print("error: " + res["error"], file=sys.stderr)
        return 1
    n = fstrace.store_observations(con, res["observations"])
    print("%d events, %d parent->child pairs stored" % (res["events"], n))
    from . import sipgraph
    g = sipgraph.build(con)
    print("SIP graph rebuilt with observed edges: %d inheritors" % len(g["inheritors"]))
    interesting = set(sipgraph.roots(con)) | {r[0] for r in con.execute("SELECT path FROM sip_inheritors")} | \
        {r[0] for r in con.execute("SELECT path FROM findings WHERE severity IN ('critical','high')")}
    hits = [o for o in res["observations"] if o["child"] in interesting or o["parent"] in interesting]
    if hits:
        print(ui.bold("observed around interesting binaries:"))
        for o in hits[:80]:
            print("  %s -> %s  (euid %s, %dx)  %s" % (_short(o["parent"], 60), _short(o["child"], 60), o.get("euid"),
                                                       o["count"], ui.dim(o["args"][:120])))
    return 0


def cmd_serve(a) -> int:
    from .server import serve
    _open(a.db)
    serve(a.db, a.host, a.port, open_browser=a.open)
    return 0


def cmd_shell(a) -> int:
    from .shell import Shell
    Shell(a.db).cmdloop()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="machawkeye", description="macOS attack-surface & privilege escalation hunter")
    p.add_argument("--version", action="version",
                   version="machawkeye %s (%s)" % (__version__, os.path.dirname(os.path.abspath(__file__))))
    sub = p.add_subparsers(dest="cmd")

    def add_db(sp):
        sp.add_argument("-d", "--db", default=DEFAULT_DB, help="scan database (default %(default)s)")

    s = sub.add_parser("scan", help="scan the system (or paths) and build the database")
    s.add_argument("roots", nargs="*", help="paths to scan (default /)")
    s.add_argument("-o", "--output", default=DEFAULT_DB)
    s.add_argument("-j", "--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    s.add_argument("--as-uid", type=int, help="model this uid as the attacker (default: invoking user)")
    s.add_argument("--sysroot", help="analyse a mounted/copied macOS filesystem offline (e.g. /Volumes/Target)")
    s.add_argument("--include-libraries", action="store_true", help="also analyse dylibs/bundles/kexts")
    s.add_argument("--tcc-db", action="append", help="readable TCC.db copy (repeatable)")
    s.add_argument("--auth-db", help="readable copy of /var/db/auth.db")
    s.add_argument("--trust-cache", action="store_true", help="parse trust caches (needs pyimg4 + trustcache)")
    s.add_argument("--no-processes", action="store_true")
    s.add_argument("--no-launchd", action="store_true")
    s.add_argument("--system-only", action="store_true",
                   help="only OS/app/daemon locations (/Applications, /System, /Library, /usr, /opt, ~/Applications...) "
                        "plus every launchd program, running process and helper; skips user files (fast)")
    s.add_argument("--include-home-noise", action="store_true",
                   help="do not skip CloudStorage/iCloud/caches/containers inside home folders")
    s.add_argument("--exclude", action="append", help="extra directory to skip (repeatable)")
    s.add_argument("--disable-rule", action="append", help="rule id to skip (repeatable)")
    s.add_argument("--limit", type=int, help="stop after N Mach-O files (quick tests)")
    s.add_argument("--serve", action="store_true", help="open the web dashboard when done")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("overview", help="scan summary + top targets")
    add_db(s)
    s.set_defaults(fn=cmd_overview)

    s = sub.add_parser("findings", help="list findings")
    add_db(s)
    s.add_argument("-s", "--min-severity", choices=SEVERITY_ORDER, default="low")
    s.add_argument("-r", "--rule", help="rule id (wildcards with *)")
    s.add_argument("-c", "--category")
    s.add_argument("--vendor", choices=["apple", "third-party"])
    s.add_argument("--search")
    s.add_argument("-n", "--limit", type=int, default=200)
    s.add_argument("-v", "--verbose", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_findings)

    s = sub.add_parser("show", help="full dossier of a binary (path, substring or id)")
    add_db(s)
    s.add_argument("target")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_show)

    s = sub.add_parser("analyze", help="analyse Mach-O files directly, no database")
    s.add_argument("files", nargs="+")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_analyze)

    s = sub.add_parser("ent", help="who holds an entitlement (substring or wildcard)")
    add_db(s)
    s.add_argument("pattern")
    s.set_defaults(fn=cmd_ent)

    s = sub.add_parser("mach", help="find mach services (who serves them, as which user)")
    add_db(s)
    s.add_argument("pattern")
    s.set_defaults(fn=cmd_mach)

    s = sub.add_parser("query", help="run SQL or a saved query id")
    add_db(s)
    s.add_argument("sql")
    s.add_argument("-f", "--format", choices=["table", "json", "csv"], default="table")
    s.set_defaults(fn=cmd_query)

    s = sub.add_parser("queries", help="list saved hunting queries")
    s.set_defaults(fn=cmd_queries)

    s = sub.add_parser("rules", help="list detection rules")
    s.set_defaults(fn=cmd_rules)

    s = sub.add_parser("methods", help="how past macOS bugs were found, and the findings of each kind in a scan")
    s.add_argument("id", nargs="?", help="show one method in full")
    s.add_argument("-d", "--db", help="scan database (default: %s if it exists)" % DEFAULT_DB)
    s.add_argument("-v", "--verbose", action="store_true", help="show how each bug was found and its link")
    s.add_argument("--json", action="store_true")
    s.add_argument("--md", action="store_true", help="print the whole catalogue as Markdown")
    s.set_defaults(fn=cmd_methods)

    s = sub.add_parser("pkg", help="read the scripts of installer packages and flag known mistakes (nothing is run)")
    s.add_argument("paths", nargs="+", help=".pkg files, expanded packages or folders to search")
    s.add_argument("-s", "--min-severity", choices=["high", "medium", "low"], default="medium")
    s.add_argument("-v", "--verbose", action="store_true", help="also list packages without issues")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_pkg)

    s = sub.add_parser("diff", help="compare two scans (e.g. macOS updates)")
    s.add_argument("old")
    s.add_argument("new")
    s.add_argument("--category", choices=[c["id"] for c in bounty.CATEGORIES],
                   help="only what is new in this bounty category, without a limit")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_diff)

    s = sub.add_parser("report", help="export md/html/json/sarif, or a bounty draft for one finding")
    add_db(s)
    s.add_argument("-f", "--format", choices=["md", "html", "json", "sarif"], default="md")
    s.add_argument("-s", "--min-severity", choices=SEVERITY_ORDER, default="low")
    s.add_argument("--finding", type=int, help="finding id: produce a bug bounty report draft")
    s.add_argument("-o", "--output")
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("verify", help="re-check findings on the live system and build a verification checklist")
    add_db(s)
    s.add_argument("target", nargs="?", help="finding id, path substring or rule id (default: all >= --min-severity)")
    s.add_argument("--all", action="store_true", help="verify every finding matching a path/rule")
    s.add_argument("-s", "--min-severity", choices=SEVERITY_ORDER, default="high")
    s.add_argument("-n", "--limit", type=int, default=50)
    s.add_argument("--probe", action="store_true",
                   help="active, harmless tests (e.g. spawn suspended + task_for_pid as the attacker uid)")
    s.add_argument("--trace", type=int, default=0, metavar="SECONDS",
                   help="watch child processes with eslogger for N seconds (sudo + Full Disk Access)")
    s.add_argument("--trigger-cmd", help="command run as the attacker user during --trace to make the target run")
    s.add_argument("--probe-tmp", action="store_true",
                   help="during --trace, plant canary symlinks / decoy dirs on predictable non-existing temp paths "
                        "and check whether the target follows them (cleaned up after; use a VM snapshot)")
    s.add_argument("--poc", metavar="COMMAND",
                   help="run your proof of concept as the attacker user and check whether it changed Apple's TCC flag")
    s.add_argument("--no-save", action="store_true", help="do not store results / adjust severities")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("flag", help="Apple's Target Flags: check that a proof of concept proves what it claims")
    s.add_argument("--poc", metavar="COMMAND", help="run this command between two checks of the TCC flag")
    s.add_argument("--crash", metavar="FILE.ips", help="look for the commpage target of this boot in a crash report")
    s.add_argument("--target", nargs=2, metavar=("VALUE", "ADDRESS"), help="target in hex, for a crash of another boot")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_flag)

    s = sub.add_parser("reach", help="ask macOS which system services a sandboxed app may call, and rank them")
    add_db(s)
    s.add_argument("--pid", type=int, help="ask about this running process instead (for example WebContent)")
    s.add_argument("--all", action="store_true", help="also show programs with nothing that looks useful")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_reach)

    s = sub.add_parser("surface", help="what a web page, a sandboxed app or a remote sender can reach (from a scan)")
    add_db(s)
    s.add_argument("area", nargs="?", choices=["browser", "kernel", "network"], help="only this part")
    s.add_argument("--all", action="store_true", help="every row (default: the first 25 of each part)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_surface)

    s = sub.add_parser("gkbench", help="Gatekeeper test bench: harmless apps in many containers (use a VM)")
    s.add_argument("action", choices=["build", "run", "serve", "check"])
    s.add_argument("where", nargs="?", help="check: folder with the opened downloads (default ~/Downloads)")
    s.add_argument("--dir", default="~/mhe-gkbench", help="folder for the test files (default %(default)s)")
    s.add_argument("--case", action="append", help="only this case (repeatable)")
    s.add_argument("--launch", action="store_true",
                   help="also open the apps to see whether they run. Shows Gatekeeper dialogs: never press Open")
    s.add_argument("--handler", metavar="COMMAND",
                   help="open the archives with this command instead; {in} is the archive and {out} its folder")
    s.add_argument("--timeout", type=float, default=30, help="seconds to wait for each archive")
    s.add_argument("--port", type=int, default=8765, help="serve: local port")
    s.add_argument("--compare", metavar="OLD.json", help="list the cases that differ from an earlier run")
    s.add_argument("-o", "--output", help="save the result as JSON")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_gkbench)

    s = sub.add_parser("auto", help="autonomous hunt: scan + correlate attack paths + (optionally) verify them live")
    s.add_argument("roots", nargs="*", help="paths to scan (default: system locations)")
    s.add_argument("-o", "--output", default=DEFAULT_DB, help="scan database to write/reuse (default %(default)s)")
    s.add_argument("-d", "--db", dest="output", help="alias for --output")
    s.add_argument("--no-scan", action="store_true", help="reuse the database in --output instead of scanning")
    s.add_argument("--full", action="store_true", help="scan all of / (slower); default is system locations only")
    s.add_argument("--active", action="store_true",
                   help="verify the top paths on the live Mac (harmless probes + eslogger traces; sudo)")
    s.add_argument("--active-limit", type=int, default=15, help="how many top paths to verify with --active")
    s.add_argument("-s", "--min-severity", choices=SEVERITY_ORDER, default="medium")
    s.add_argument("-n", "--limit", type=int, default=60, help="max attack paths to show")
    s.add_argument("--as-uid", type=int, help="model this uid as the attacker (default: invoking user)")
    s.add_argument("--sysroot", help="analyse a mounted/copied macOS filesystem offline")
    s.add_argument("-j", "--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    s.add_argument("--tcc-db", action="append")
    s.add_argument("--auth-db")
    s.add_argument("--exclude", action="append", help="extra directory to skip (repeatable)")
    s.add_argument("--scan-limit", type=int, help="stop the scan after N Mach-O files (quick smoke test)")
    s.add_argument("--output-report", metavar="FILE", help="also write the paths as a Markdown report")
    s.add_argument("--serve", action="store_true", help="open the web dashboard when done")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("-v", "--verbose", action="store_true", help="show the confirm-it commands for each path")
    s.add_argument("--json", action="store_true")
    s.add_argument("--md", action="store_true", help="print the paths as Markdown")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(fn=cmd_auto)

    s = sub.add_parser("paths", help="correlated attack paths from an existing scan (door -> pivots -> prize)")
    add_db(s)
    s.add_argument("-s", "--min-severity", choices=SEVERITY_ORDER, default="medium")
    s.add_argument("-n", "--limit", type=int, default=60)
    s.add_argument("-v", "--verbose", action="store_true", help="show the confirm-it commands")
    s.add_argument("--json", action="store_true")
    s.add_argument("--md", action="store_true", help="print as Markdown")
    s.set_defaults(fn=cmd_paths)

    s = sub.add_parser("sipgraph", help="SIP inheritance graph: what SIP-heritable binaries spawn, recursively")
    add_db(s)
    s.add_argument("--root", help="only this heritable binary (path, substring or id)")
    s.add_argument("--rebuild", action="store_true")
    s.add_argument("--low", action="store_true", help="include low-confidence edges (helpers in linked frameworks)")
    s.add_argument("--all", action="store_true", help="also list roots with no resolved children")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_sipgraph)

    s = sub.add_parser("triggers", help="how a binary gets started (launchd, parents, XPC hosts, references)")
    add_db(s)
    s.add_argument("target", help="binary path, substring or id")
    s.add_argument("--auto", action="store_true",
                   help="try the safe candidates under eslogger and store the one that starts the target (sudo)")
    s.add_argument("--per", type=int, default=12, help="seconds per candidate with --auto")
    s.add_argument("--fast", action="store_true", help="skip scanning other binaries for references")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_triggers)

    s = sub.add_parser("watch", help="record who starts what (eslogger exec/fork) for N seconds into the DB")
    add_db(s)
    s.add_argument("-t", "--seconds", type=int, default=300)
    s.add_argument("--dump", help="save raw eslogger events")
    s.set_defaults(fn=cmd_watch)

    s = sub.add_parser("fstrace", help="filesystem activity of any binary (eslogger), flags attacker-abusable ops")
    s.add_argument("path", help="executable to watch (its children are followed too)")
    s.add_argument("-t", "--seconds", type=int, default=30)
    s.add_argument("--trigger-cmd", help="command run as the attacker user to make the target run")
    s.add_argument("--probe-tmp", action="store_true", help="plant canary symlinks on predictable temp paths")
    s.add_argument("--as-uid", type=int, help="attacker uid (default: the sudo invoking user)")
    s.add_argument("--dump", help="also save the raw eslogger JSON lines to this file")
    s.add_argument("--privileged", action="store_true",
                   help="treat the target as privileged even if its euid is not 0 (SIP-heritable / entitled)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_fstrace)

    s = sub.add_parser("serve", help="local web dashboard")
    add_db(s)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--open", action="store_true", help="open the browser")
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("shell", help="interactive hunting shell")
    add_db(s)
    s.set_defaults(fn=cmd_shell)
    return p


def main(argv=None) -> int:
    p = build_parser()
    a = p.parse_args(argv)
    if not a.cmd:
        # interactive by default
        if os.path.exists(DEFAULT_DB):
            from .shell import Shell
            Shell(DEFAULT_DB).cmdloop()
            return 0
        print(ui.banner())
        p.print_help()
        print("\nQuick start:\n  machawkeye scan -o machawkeye.db      # full system scan\n"
              "  machawkeye shell                      # interactive hunting\n"
              "  machawkeye serve --open               # web dashboard")
        return 0
    try:
        return a.fn(a) or 0
    except BrokenPipeError:
        # a closed pipe (e.g. `... | head`): silence the flush-at-exit error too
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return 0
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except __import__("sqlite3").OperationalError as exc:
        if "readonly" in str(exc).lower() or "read-only" in str(exc).lower():
            db_arg = getattr(a, "db", None) or getattr(a, "output", None) or DEFAULT_DB
            print("error: the database '%s' is read-only for this user. It was probably created with `sudo`; "
                  "re-run this command with `sudo`, or `sudo chown $(id -u) '%s'` to own it."
                  % (db_arg, db_arg), file=sys.stderr)
            return 1
        raise
